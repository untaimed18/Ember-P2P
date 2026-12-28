use std::net::{IpAddr, Ipv4Addr};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key as ChaChaKey, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};

// ---------------------------------------------------------------------------
// Rendezvous-protocol Ed25519 signing. Mirrors the verification helpers
// in `rendezvous-server/src/main.rs`. The server pins each id to its
// pubkey on first `/register` and refuses any later `/register`,
// `/unregister`, or `/v3/punch/*` action that doesn't
// carry a valid signature for that pinned pubkey — closing the squat
// attack where an attacker could compute a victim's id (just SHA256
// of the friend's BLAKE3 hash, both public) and POST a fake address
// for it. The signed messages each include a domain-separation prefix,
// an op tag, and a timestamp so the server can also reject replays.
// ---------------------------------------------------------------------------

const RDV_DOMAIN: &[u8] = b"ember-rdv-v1";
const OP_REGISTER: u8 = 0x01;
const OP_UNREGISTER: u8 = 0x02;
const OP_RELAY_TICKET_ACCEPT: u8 = 0x09;
const OP_RELAY_TICKET_STATUS: u8 = 0x0a;
const OP_CAPABILITY_REGISTER: u8 = 0x0c;
const OP_CAPABILITY_LOOKUP: u8 = 0x0d;
const OP_RELAY_MAILBOX_OFFER: u8 = 0x0e;
const OP_RELAY_MAILBOX_POLL: u8 = 0x0f;
const RDV_V4_DOMAIN: &[u8] = b"ember-rdv-v4";
const OP_IDENTITY_LOOKUP_V4: u8 = 0x20;
const OP_CAPABILITY_REGISTER_V4: u8 = 0x21;
const OP_CAPABILITY_LOOKUP_V4: u8 = 0x22;
const OP_CHANNEL_USERNAME_V4: u8 = 0x26;
/// Superseded by [`OP_CHANNEL_NAME_DISPLAY_V4`], which also commits to the
/// published display string. Still sent as a fallback to servers that predate
/// that message; the value must never be reused for anything else.
const OP_CHANNEL_NAME_V4: u8 = 0x27;
const OP_CHANNEL_DELETE_V4: u8 = 0x28;
const OP_CHANNEL_NOMINEE_V4: u8 = 0x29;
const OP_CHANNEL_HANDOVER_V4: u8 = 0x2a;
const OP_CHANNEL_NAME_DISPLAY_V4: u8 = 0x2b;
const OP_CHANNEL_RENAME_V4: u8 = 0x2c;
const SIGNED_IP_V4: u8 = 4;
const SIGNED_IP_V6: u8 = 6;

fn encode_signed_ip(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => {
            let mut out = Vec::with_capacity(5);
            out.push(SIGNED_IP_V4);
            out.extend_from_slice(&v4.octets());
            out
        }
        IpAddr::V6(v6) => {
            let mut out = Vec::with_capacity(17);
            out.push(SIGNED_IP_V6);
            out.extend_from_slice(&v6.octets());
            out
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RendezvousProtocol {
    LegacyV3,
    IpBoundV4,
}

fn explicit_version_unsupported(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::NOT_FOUND
            | reqwest::StatusCode::METHOD_NOT_ALLOWED
            | reqwest::StatusCode::GONE
            | reqwest::StatusCode::NOT_IMPLEMENTED
            | reqwest::StatusCode::UPGRADE_REQUIRED
    )
}

/// How long a negotiated protocol version is trusted before re-probing.
///
/// The answer only changes when the server is upgraded, so an hour is
/// conservative. Before this was cached, every presence lookup, register and
/// relay call re-probed `/v4/protocol` over its own connection first — and the
/// channel-neighbour dialler starts up to four lookups a second, so a single
/// client could spend a dozen requests per second re-asking a question whose
/// answer had not changed since startup.
const RENDEZVOUS_PROTOCOL_TTL: std::time::Duration = std::time::Duration::from_secs(3600);

/// What a rendezvous server advertised on `/v4/protocol`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ServerFeatures {
    pub protocol: RendezvousProtocol,
    /// Accepts `ember3:` intro registrations proved with an `intro_key`. An
    /// older or third-party server only accepts the legacy pubkey-derived
    /// intro and refuses anything else.
    pub sealed_intro: bool,
    /// Holds sealed chat for a friend who is offline (`/v4/chat-mailbox/*`).
    pub chat_mailbox: bool,
    /// Probes the caller's own ports from outside (`/v4/reachability`).
    pub reachability: bool,
    /// Its hourly probe budget's 429 says `"reason": "hourly"`, so any other
    /// 429 from `/v4/reachability` is the general limit. Without this, every
    /// 429 from it is the hourly budget.
    pub reachability_hourly_reason: bool,
    /// Takes several registrations, or lookups, in one request
    /// (`/v4/presence/register-batch`, `/v4/presence/lookup-batch`).
    pub presence_batch: bool,
}

type ProtocolCache =
    tokio::sync::RwLock<std::collections::HashMap<String, (ServerFeatures, std::time::Instant)>>;

fn protocol_cache() -> &'static ProtocolCache {
    static CACHE: std::sync::OnceLock<ProtocolCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// Record a successfully negotiated version. Only definite answers are cached
/// — a transport failure leaves the cache alone so the next call re-probes
/// rather than pinning a guess for the whole TTL.
async fn remember_protocol(base_url: &str, features: ServerFeatures) {
    let mut cache = protocol_cache().write().await;
    let now = std::time::Instant::now();
    cache.retain(|_, (_, at)| now.duration_since(*at) < RENDEZVOUS_PROTOCOL_TTL);
    if cache.len() >= RENDEZVOUS_CLIENT_CACHE_MAX {
        cache.clear();
    }
    cache.insert(base_url.to_string(), (features, now));
}

/// The server advertised sealed intro but refused one anyway. Treat it as
/// legacy-only until the cached answer expires, which is also when sealed
/// registration is retried.
async fn mark_sealed_intro_unsupported(base_url: &str) {
    if let Some((features, _)) = protocol_cache().write().await.get_mut(base_url) {
        features.sealed_intro = false;
    }
}

/// The server advertised batched presence and no longer knows it, as after it was
/// put back to an earlier version: asked one at a time from here on. Left to the
/// cached answer, nobody could find us or be found for up to an hour.
async fn mark_presence_batch_unsupported(base_url: &str) {
    if let Some((features, _)) = protocol_cache().write().await.get_mut(base_url) {
        features.presence_batch = false;
    }
}

fn is_unknown_route(status: reqwest::StatusCode) -> bool {
    matches!(status, reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED)
}

/// Rendezvous servers that have answered `/v4/protocol` with version 4, kept
/// in the data folder across runs. Legacy v3 signs addresses without the IP
/// they were sent from, so a server on this list that later claims to lack v4
/// is refused rather than downgraded.
const V4_SERVERS_FILE: &str = "rendezvous-v4-servers.json";
const V4_SERVERS_MAX: usize = 64;
const MAX_V4_SERVERS_FILE_BYTES: u64 = 64 * 1024;

type V4Servers = tokio::sync::Mutex<std::collections::BTreeSet<String>>;

fn v4_server_key(base_url: &str) -> String {
    base_url.trim().trim_end_matches('/').to_ascii_lowercase()
}

fn v4_servers_path() -> std::path::PathBuf {
    crate::storage::paths::resolve_data_dir().join(V4_SERVERS_FILE)
}

fn load_v4_servers(path: &std::path::Path) -> std::collections::BTreeSet<String> {
    let too_large = std::fs::metadata(path).is_ok_and(|meta| meta.len() > MAX_V4_SERVERS_FILE_BYTES);
    if too_large {
        warn!("Rendezvous: {} is implausibly large; ignoring it", path.display());
        return Default::default();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return Default::default();
    };
    match serde_json::from_slice::<Vec<String>>(&bytes) {
        Ok(urls) => urls
            .iter()
            .map(|url| v4_server_key(url))
            .take(V4_SERVERS_MAX)
            .collect(),
        Err(error) => {
            warn!("Rendezvous: {} is unparseable ({error}); ignoring it", path.display());
            Default::default()
        }
    }
}

fn save_v4_servers(
    path: &std::path::Path,
    servers: &std::collections::BTreeSet<String>,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(servers).map_err(std::io::Error::other)?;
    crate::security::atomic_write(path, &bytes, true)
}

fn legacy_fallback_allowed(servers: &std::collections::BTreeSet<String>, base_url: &str) -> bool {
    !servers.contains(&v4_server_key(base_url))
}

async fn v4_servers() -> &'static V4Servers {
    static SERVERS: tokio::sync::OnceCell<V4Servers> = tokio::sync::OnceCell::const_new();
    SERVERS
        .get_or_init(|| async {
            let path = v4_servers_path();
            let loaded = tokio::task::spawn_blocking(move || load_v4_servers(&path))
                .await
                .unwrap_or_default();
            tokio::sync::Mutex::new(loaded)
        })
        .await
}

/// Held across the write so two first sightings cannot save over each other.
async fn remember_v4_server(base_url: &str) {
    let key = v4_server_key(base_url);
    let mut servers = v4_servers().await.lock().await;
    if servers.contains(&key) || servers.len() >= V4_SERVERS_MAX {
        return;
    }
    servers.insert(key);
    let snapshot = servers.clone();
    let path = v4_servers_path();
    let saved = tokio::task::spawn_blocking(move || save_v4_servers(&path, &snapshot))
        .await
        .map_err(std::io::Error::other)
        .and_then(|result| result);
    if let Err(error) = saved {
        warn!("Rendezvous: could not record a v4 server: {error}");
    }
}

pub(crate) async fn negotiate_protocol(base_url: &str) -> Result<RendezvousProtocol, String> {
    Ok(negotiate_server_features(base_url).await?.protocol)
}

pub(crate) async fn negotiate_server_features(base_url: &str) -> Result<ServerFeatures, String> {
    require_https(base_url)?;
    {
        let cache = protocol_cache().read().await;
        if let Some((features, at)) = cache.get(base_url) {
            if at.elapsed() < RENDEZVOUS_PROTOCOL_TTL {
                return Ok(*features);
            }
        }
    }
    let response = client(base_url)
        .await?
        .get(format!("{}/v4/protocol", base_url.trim_end_matches('/')))
        .send()
        .await
        .map_err(|error| format!("rendezvous protocol probe failed: {error}"))?;
    if response.status().is_success() {
        let body: serde_json::Value =
            serde_json::from_slice(&read_bounded_bytes(response, MAX_RESPONSE_BYTES).await?)
                .map_err(|error| format!("rendezvous protocol probe bad body: {error}"))?;
        return if body["version"].as_u64() == Some(4) {
            let features = ServerFeatures {
                protocol: RendezvousProtocol::IpBoundV4,
                sealed_intro: body["sealed_intro"].as_bool() == Some(true),
                chat_mailbox: body["chat_mailbox"].as_bool() == Some(true),
                reachability: body["reachability"].as_bool() == Some(true),
                reachability_hourly_reason: body["reachability_hourly_reason"].as_bool() == Some(true),
                presence_batch: body["presence_batch"].as_bool() == Some(true),
            };
            remember_v4_server(base_url).await;
            remember_protocol(base_url, features).await;
            Ok(features)
        } else {
            Err("rendezvous protocol probe returned an unsupported version".to_string())
        };
    }
    if explicit_version_unsupported(response.status()) {
        let fallback_allowed = {
            let servers = v4_servers().await.lock().await;
            legacy_fallback_allowed(&servers, base_url)
        };
        if !fallback_allowed {
            warn!("Rendezvous: server spoke v4 before and now claims to lack it; refusing legacy v3");
            return Err(format!(
                "rendezvous protocol probe returned {} from a server that spoke v4 before",
                response.status()
            ));
        }
        debug!("Rendezvous: server explicitly lacks v4; using bounded legacy v3 compatibility");
        let features = ServerFeatures {
            protocol: RendezvousProtocol::LegacyV3,
            sealed_intro: false,
            chat_mailbox: false,
            reachability: false,
            reachability_hourly_reason: false,
            presence_batch: false,
        };
        remember_protocol(base_url, features).await;
        Ok(features)
    } else {
        Err(format!(
            "rendezvous protocol probe returned {}",
            response.status()
        ))
    }
}
/// The initiator gives the responder this total window to accept an offered
/// ticket. The network loop polls frequently enough to leave multiple
/// attempts inside this period, even when one request reaches its timeout.
pub(crate) const FRIEND_RELAY_TICKET_INITIATOR_WAIT: std::time::Duration =
    std::time::Duration::from_secs(45);
/// How often we ask whether anyone offers us a relay. Everyone running Ember
/// asks, so it is most of what the server does: once a second only while
/// offers are coming, since each poll brings a page of them and the rest wait
/// (see [`relay_poll_interval`]).
pub(crate) const FRIEND_RELAY_TICKET_RESPONDER_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(4);
pub(crate) const FRIEND_RELAY_TICKET_BUSY_POLL_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(1);
/// How long after an offer the next ones are asked for at the busy pace.
pub(crate) const FRIEND_RELAY_TICKET_BUSY_FOR: std::time::Duration = std::time::Duration::from_secs(30);

/// The pace of relay offer polls when the last offer came `since` ago.
pub(crate) fn relay_poll_interval(since: Option<std::time::Duration>) -> std::time::Duration {
    if since.is_some_and(|since| since < FRIEND_RELAY_TICKET_BUSY_FOR) {
        FRIEND_RELAY_TICKET_BUSY_POLL_INTERVAL
    } else {
        FRIEND_RELAY_TICKET_RESPONDER_POLL_INTERVAL
    }
}
/// Outer bound on one whole mailbox poll. Must cover both of
/// `poll_friend_relay_tickets`' attempts at [`FRIEND_RELAY_MAILBOX_POLL_TIMEOUT`]
/// each: a shorter one cancelled a cold poll before the client was cached, so
/// every later poll was cold too and tickets were never seen.
pub(crate) const FRIEND_RELAY_TICKET_POLL_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(17);
pub(crate) const FRIEND_RELAY_TICKET_ACTION_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(10);
const RELAY_TICKET_READ_NONCE_DOMAIN: &[u8] = b"ember-relay-ticket-read-nonce-v1\0";
const RELAY_MAILBOX_ENVELOPE_VERSION: u8 = 1;
const RELAY_MAILBOX_NONCE_LEN: usize = 24;

pub(crate) fn is_transient_relay_ticket_read_error(error: &str) -> bool {
    [
        "status 408",
        "status 425",
        "status 429",
        "status 500",
        "status 502",
        "status 503",
        "status 504",
    ]
    .iter()
    .any(|status| error.contains(status))
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_id_raw(ember_hash: &[u8; 16]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ember_hash);
    let out = hasher.finalize();
    let mut buf = [0u8; 32];
    buf.copy_from_slice(&out);
    buf
}

fn signing_key_from_secret(secret: &[u8; 32]) -> SigningKey {
    SigningKey::from_bytes(secret)
}

/// Builds the exact byte sequence a registrant signs (and that the
/// server / lookup callers re-verify against). Factored out of
/// `sign_register` so `lookup`'s response-verification path can
/// reconstruct the identical message without re-deriving a signature.
/// Mirrors `rendezvous-server/src/main.rs::build_register_msg`.
fn build_register_msg(
    id_raw: &[u8; 32],
    port: u16,
    ip4: [u8; 4],
    pubkey: &[u8; 32],
    ts: i64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(RDV_DOMAIN.len() + 1 + 32 + 2 + 4 + 32 + 8);
    m.extend_from_slice(RDV_DOMAIN);
    m.push(OP_REGISTER);
    m.extend_from_slice(id_raw);
    m.extend_from_slice(&port.to_le_bytes());
    m.extend_from_slice(&ip4);
    m.extend_from_slice(pubkey);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn sign_register(
    secret: &[u8; 32],
    pubkey: &[u8; 32],
    id_raw: &[u8; 32],
    port: u16,
    ip4: [u8; 4],
    ts: i64,
) -> Signature {
    let m = build_register_msg(id_raw, port, ip4, pubkey, ts);
    use ed25519_dalek::Signer;
    signing_key_from_secret(secret).sign(&m)
}

/// Re-derives the rendezvous id from a pubkey and checks it matches
/// the id we looked up. Mirrors the server-side derivation chain
/// `pubkey -> ember_hash (BLAKE3 truncated) -> id (SHA256)` — see
/// `rendezvous-server/src/main.rs::pubkey_matches_id`. This is what
/// lets `lookup` trust a pubkey it has never seen before: the id
/// itself is a one-way function of the pubkey, so a pubkey that
/// hashes to the id we asked for could only have been chosen by
/// whoever controls the corresponding private key (or by brute-force
/// preimage search, which SHA256/BLAKE3 make infeasible).
pub(crate) fn pubkey_matches_id(pubkey: &[u8; 32], claimed_id: &str) -> bool {
    let pk_blake = blake3::hash(pubkey);
    let ember_hash = &pk_blake.as_bytes()[..16];
    let mut sha = Sha256::new();
    sha.update(ember_hash);
    let derived = hex::encode(sha.finalize());
    derived.eq_ignore_ascii_case(claimed_id)
}

/// Strict Ed25519 verification (rejects malleable signatures /
/// small-subgroup attacks), matching the server's verifier.
fn ed25519_verify_lookup(pubkey: &[u8; 32], message: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(message, &signature).is_ok()
}

fn sign_unregister(secret: &[u8; 32], id_raw: &[u8; 32], ts: i64) -> Signature {
    let mut m = Vec::with_capacity(RDV_DOMAIN.len() + 1 + 32 + 8);
    m.extend_from_slice(RDV_DOMAIN);
    m.push(OP_UNREGISTER);
    m.extend_from_slice(id_raw);
    m.extend_from_slice(&ts.to_le_bytes());
    use ed25519_dalek::Signer;
    signing_key_from_secret(secret).sign(&m)
}

fn build_relay_ticket_action_msg(
    operation: u8,
    identity_id: &[u8; 32],
    ticket_id: &[u8; 32],
    nonce: &[u8; 16],
    ts: i64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(RDV_DOMAIN.len() + 1 + 32 + 32 + 16 + 8);
    m.extend_from_slice(RDV_DOMAIN);
    m.push(operation);
    m.extend_from_slice(identity_id);
    m.extend_from_slice(ticket_id);
    m.extend_from_slice(nonce);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn build_capability_register_v3_msg(
    capability: &[u8; 32],
    epoch: i64,
    port: u16,
    ip4: [u8; 4],
    pubkey: &[u8; 32],
    peer_pubkey: &[u8; 32],
    ts: i64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(RDV_DOMAIN.len() + 1 + 32 + 8 + 2 + 4 + 32 + 32 + 8);
    m.extend_from_slice(RDV_DOMAIN);
    m.push(OP_CAPABILITY_REGISTER);
    m.extend_from_slice(capability);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&port.to_le_bytes());
    m.extend_from_slice(&ip4);
    m.extend_from_slice(pubkey);
    m.extend_from_slice(peer_pubkey);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn build_capability_register_v4_msg(
    capability: &[u8; 32],
    epoch: i64,
    port: u16,
    signed_ip: &[u8],
    pubkey: &[u8; 32],
    peer_pubkey: &[u8; 32],
    ts: i64,
) -> Vec<u8> {
    let mut m =
        Vec::with_capacity(RDV_V4_DOMAIN.len() + 1 + 32 + 8 + 2 + signed_ip.len() + 32 + 32 + 8);
    m.extend_from_slice(RDV_V4_DOMAIN);
    m.push(OP_CAPABILITY_REGISTER_V4);
    m.extend_from_slice(capability);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&port.to_le_bytes());
    m.extend_from_slice(signed_ip);
    m.extend_from_slice(pubkey);
    m.extend_from_slice(peer_pubkey);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn build_identity_lookup_v4_msg(
    target_id: &[u8; 32],
    requester_id: &[u8; 32],
    requester_pubkey: &[u8; 32],
    nonce: &[u8; 16],
    ts: i64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(RDV_V4_DOMAIN.len() + 1 + 32 + 32 + 32 + 16 + 8);
    m.extend_from_slice(RDV_V4_DOMAIN);
    m.push(OP_IDENTITY_LOOKUP_V4);
    m.extend_from_slice(target_id);
    m.extend_from_slice(requester_id);
    m.extend_from_slice(requester_pubkey);
    m.extend_from_slice(nonce);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn build_capability_lookup_v3_msg(
    capability: &[u8; 32],
    epoch: i64,
    requester_id: &[u8; 32],
    requester_pubkey: &[u8; 32],
    nonce: &[u8; 16],
    ts: i64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(RDV_DOMAIN.len() + 1 + 32 + 8 + 32 + 32 + 16 + 8);
    m.extend_from_slice(RDV_DOMAIN);
    m.push(OP_CAPABILITY_LOOKUP);
    m.extend_from_slice(capability);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(requester_id);
    m.extend_from_slice(requester_pubkey);
    m.extend_from_slice(nonce);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn build_capability_lookup_v4_msg(
    capability: &[u8; 32],
    epoch: i64,
    requester_id: &[u8; 32],
    requester_pubkey: &[u8; 32],
    nonce: &[u8; 16],
    ts: i64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(RDV_V4_DOMAIN.len() + 1 + 32 + 8 + 32 + 32 + 16 + 8);
    m.extend_from_slice(RDV_V4_DOMAIN);
    m.push(OP_CAPABILITY_LOOKUP_V4);
    m.extend_from_slice(capability);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(requester_id);
    m.extend_from_slice(requester_pubkey);
    m.extend_from_slice(nonce);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn build_relay_mailbox_offer_msg(
    initiator_id: &[u8; 32],
    responder_id: &[u8; 32],
    capability: &[u8; 32],
    epoch: i64,
    ticket_id: &[u8; 32],
    envelope: &[u8],
    nonce: &[u8; 16],
    ts: i64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(RDV_DOMAIN.len() + 1 + 32 * 4 + 8 + 4 + envelope.len() + 16 + 8);
    m.extend_from_slice(RDV_DOMAIN);
    m.push(OP_RELAY_MAILBOX_OFFER);
    m.extend_from_slice(initiator_id);
    m.extend_from_slice(responder_id);
    m.extend_from_slice(capability);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(ticket_id);
    m.extend_from_slice(&(envelope.len() as u32).to_le_bytes());
    m.extend_from_slice(envelope);
    m.extend_from_slice(nonce);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn build_relay_mailbox_poll_msg(responder_id: &[u8; 32], nonce: &[u8; 16], ts: i64) -> Vec<u8> {
    let mut m = Vec::with_capacity(RDV_DOMAIN.len() + 1 + 32 + 16 + 8);
    m.extend_from_slice(RDV_DOMAIN);
    m.push(OP_RELAY_MAILBOX_POLL);
    m.extend_from_slice(responder_id);
    m.extend_from_slice(nonce);
    m.extend_from_slice(&ts.to_le_bytes());
    m
}

fn random_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

fn stable_relay_ticket_read_nonce(secret: &[u8; 32], scope: &[u8]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(RELAY_TICKET_READ_NONCE_DOMAIN);
    hasher.update(secret);
    hasher.update(scope);
    let digest = hasher.finalize();
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&digest[..16]);
    nonce
}

fn valid_ticket_secret(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_ticket_response_field(value: &str, field: &str) -> Result<(), String> {
    if valid_ticket_secret(value) {
        Ok(())
    } else {
        Err(format!(
            "rendezvous relay ticket response has invalid {field}"
        ))
    }
}

pub(crate) fn current_timestamp() -> i64 {
    now_unix_secs()
}

/// Hard byte cap on rendezvous responses. Every payload this client
/// consumes is a small JSON blob (a signed lookup result — ip, port,
/// pubkey, ts, sig — is well under 512 bytes; relay invite list is
/// bounded server-side). 8 KiB leaves >15x headroom
/// over the largest realistic response while making us decisively
/// hostile to a malicious or misbehaving rendezvous that tries to
/// stream megabytes at us. The previous 64 KiB cap was chosen for
/// "future-proof" reasons but no current code path needs that much
/// — the smaller cap matches main and shrinks the DoS surface.
const MAX_RESPONSE_BYTES: usize = 8 * 1024;
/// Public directory listings are larger than a single signed lookup. 256 KiB
/// still bounds a malicious dump while covering a few thousand rooms.
const MAX_DIRECTORY_RESPONSE_BYTES: usize = 256 * 1024;

pub fn hashed_id(ember_hash: &[u8; 16]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ember_hash);
    hex::encode(hasher.finalize())
}

/// How long a validated, DNS-pinned rendezvous client is reused before its pin
/// is re-resolved.
///
/// Long enough that the mailbox poll (1 Hz) and the channel-neighbour dialler
/// share one pool instead of opening a fresh connection each time; short
/// enough that a rendezvous host that moves is picked up in minutes.
const RENDEZVOUS_CLIENT_TTL: std::time::Duration = std::time::Duration::from_secs(300);

/// Budget for one friend-relay mailbox poll attempt, including the DNS
/// resolution `client` may have to do on a cache miss.
const FRIEND_RELAY_MAILBOX_POLL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Cap on distinct rendezvous URLs kept in the client cache. In practice there
/// is one; the bound is only so a caller looping over URLs cannot grow it.
const RENDEZVOUS_CLIENT_CACHE_MAX: usize = 8;

struct CachedClient {
    client: reqwest::Client,
    built_at: std::time::Instant,
}

fn client_cache() -> &'static tokio::sync::RwLock<std::collections::HashMap<String, CachedClient>> {
    static CACHE: std::sync::OnceLock<
        tokio::sync::RwLock<std::collections::HashMap<String, CachedClient>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// A validated, certificate- and DNS-pinned HTTP client for `rendezvous_url`.
///
/// Cached, because this used to build a brand-new `reqwest::Client` on every
/// call. A client owns its connection pool and the pool dies with it, so each
/// caller got zero keep-alive reuse — and the friend-relay mailbox poll calls
/// this once a second for the life of the session, i.e. ~86,400 DNS lookups
/// and ~86,400 full TCP+TLS handshakes per client per day against one server.
/// Cloning a `reqwest::Client` shares the pool, so handing out clones is what
/// makes connection reuse and TLS session resumption actually apply.
pub(crate) async fn client(rendezvous_url: &str) -> Result<reqwest::Client, String> {
    {
        let cache = client_cache().read().await;
        if let Some(hit) = cache.get(rendezvous_url) {
            if hit.built_at.elapsed() < RENDEZVOUS_CLIENT_TTL {
                return Ok(hit.client.clone());
            }
        }
    }
    let (_, host, addrs) = crate::security::validate_fetch_url(rendezvous_url)
        .await
        .map_err(|e| format!("rendezvous URL rejected: {e}"))?;
    let built = crate::security::build_pinned_client(&host, &rendezvous_pin(&addrs))
        .map_err(|e| format!("failed to build hardened rendezvous HTTP client: {e}"))?;
    {
        let mut cache = client_cache().write().await;
        // Expired rows first; only then the blunt cap, so a live entry is not
        // shed while stale ones sit beside it.
        cache.retain(|_, entry| entry.built_at.elapsed() < RENDEZVOUS_CLIENT_TTL);
        if cache.len() >= RENDEZVOUS_CLIENT_CACHE_MAX {
            cache.clear();
        }
        cache.insert(
            rendezvous_url.to_string(),
            CachedClient {
                client: built.clone(),
                built_at: std::time::Instant::now(),
            },
        );
    }
    Ok(built)
}

/// The addresses a rendezvous client may connect to: IPv4 only when the
/// server has any. The server refuses punch and presence registrations that
/// sign an IPv4 address but arrive over IPv6, and IPv4 first in the pin list
/// is not enough: the connector races IPv6 after a few hundred milliseconds
/// without an IPv4 connection, and the pooled IPv6 one then carries every
/// request for the life of the cached client.
fn rendezvous_pin(addrs: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
    let v4 = ipv4_only(addrs);
    if v4.is_empty() {
        addrs.to_vec()
    } else {
        v4
    }
}

/// Reject non-HTTPS rendezvous URLs before we send any traffic. The
/// rendezvous flow gives a peer the IP/port we'll connect to for a
/// friend session — over plaintext HTTP, a network-position attacker
/// could rewrite the response and steer the connection to an
/// attacker-controlled host. The HTTP client is also built with
/// `https_only(true)` (above), which catches redirects to `http://`,
/// but checking up-front gives a clearer error message.
fn require_https(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") {
        Ok(())
    } else {
        Err(format!(
            "rendezvous URL must use https:// (got: {})",
            // Show the scheme part only; don't echo the whole URL into
            // the user-visible error since it can be long.
            trimmed.split("://").next().unwrap_or("<empty>")
        ))
    }
}

/// Read the response body with a hard byte cap. Protects against a hostile
/// or misbehaving rendezvous server that might otherwise stream megabytes of
/// JSON at us.
async fn read_bounded_bytes(resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len as usize > limit {
            return Err(format!(
                "rendezvous response too large: {len} bytes (max {limit})"
            ));
        }
    }
    let mut stream = resp.bytes_stream();
    use futures::StreamExt;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("rendezvous read failed: {e}"))?;
        if buf.len().saturating_add(chunk.len()) > limit {
            return Err(format!("rendezvous response exceeded {limit}-byte cap"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Result of a successful classic `/register`. Presence-layer intro and
/// pairwise posts are reported here so callers can treat "on the server"
/// as distinct from "friends can look us up".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RegistrationOutcome {
    /// Some intro entry (sealed or legacy) is live.
    pub intro_ok: bool,
    /// The `ember3:` intro is live, so a current friend code finds us.
    pub sealed_intro_ok: bool,
    /// The legacy pubkey-derived intro is live: the server lacks sealed
    /// intro, or friends we hold no public key for still need it.
    pub legacy_intro_ok: bool,
    pub pairwise_attempted: usize,
    pub pairwise_failed: usize,
    /// Public keys learned this round for friends we only had a hash for.
    /// The caller persists them so pairwise presence covers those friends.
    pub backfilled_pubkeys: Vec<([u8; 16], [u8; 32])>,
    /// Hash-only friends whose key lookup missed this round.
    pub backfill_missed: Vec<[u8; 16]>,
    /// Mutual friends we hold no key for and have stopped publishing the
    /// legacy intro for, so they cannot find us until they get our current
    /// friend code. Empty while the legacy intro is up for any reason.
    pub legacy_stranded_friends: Vec<[u8; 16]>,
    /// The server saw another running instance of our identity register since
    /// this one last did: the same identity is online on another device.
    /// Always false against a server that predates the check.
    pub elsewhere: bool,
    /// The server refused some of it for being over our requests a minute.
    pub rate_limited: bool,
}

/// A random id for this run of Ember, sent with each registration so the
/// server can tell two devices of one identity from one device moving.
fn presence_instance() -> &'static str {
    static INSTANCE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    INSTANCE.get_or_init(|| {
        let mut id = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut id);
        hex::encode(id)
    })
}

impl RegistrationOutcome {
    pub(crate) fn pairwise_succeeded(&self) -> usize {
        self.pairwise_attempted.saturating_sub(self.pairwise_failed)
    }

    /// Every pairwise POST we issued failed (and we issued at least one).
    pub(crate) fn all_pairwise_failed(&self) -> bool {
        self.pairwise_attempted > 0 && self.pairwise_failed == self.pairwise_attempted
    }

    /// Lookup tries intro first, then pairwise, and skips 404s. Existing
    /// friends are treated as blocked only when *both* paths missed: intro
    /// failed and every pairwise attempt failed. Intro-only failure degrades
    /// one-sided friend-code adds.
    ///
    /// `pairwise_attempted == 0` is *not* treated as blocked. That count
    /// conflates "no friends" with "friends exist but none have exchanged a
    /// v2 identity key" (`get_friend_public_keys` yields nothing for hash-only
    /// relationships). In the latter case an intro failure does hide us from
    /// everyone, but this helper still returns false — matching prior
    /// behavior, not a claim that hash-only friends can still find us.
    pub(crate) fn existing_friends_blocked(&self) -> bool {
        !self.intro_ok && self.all_pairwise_failed()
    }

    /// Diagnosable reason when presence was incomplete. `None` is full
    /// success. The frontend currently only keys off `discoverable` and
    /// `initial`; callers attach this so a later UI can surface degraded
    /// states without treating them as outright failure.
    pub(crate) fn degraded_reason(&self) -> Option<&'static str> {
        let intro_bad = !self.intro_ok;
        let pairwise_any = self.pairwise_failed > 0;
        match (intro_bad, self.all_pairwise_failed(), pairwise_any) {
            // Reachable, but only through the pubkey-derived intro: a
            // current friend code does not find us on this server.
            (false, false, false) if !self.sealed_intro_ok => Some("sealed_intro_unavailable"),
            (false, false, false) => None,
            (true, false, false) => Some("intro_presence_failed"),
            (false, false, true) => Some("pairwise_presence_partial"),
            (false, true, _) => Some("pairwise_presence_failed"),
            (true, false, true) => Some("presence_partial"),
            (true, true, _) => Some("presence_registration_failed"),
        }
    }
}

/// Register our presence with the rendezvous server.
///
/// `pubkey` and `secret_key` are the node's Ed25519 identity keypair —
/// the pubkey is sent to the server and pinned to `id`, the secret key
/// signs the request so future re-registrations or unregistrations can
/// be authenticated. The server enforces that any later request for
/// this id MUST come from this same keypair, which is what blocks
/// the squat-and-steer attack on the rendezvous /register endpoint.
///
/// `external_ip` is REQUIRED. The server has no `client_ip` fallback
/// anymore (a VPN / split-tunnel user's HTTPS to rendezvous can egress
/// from a different address than their P2P listener, so pinning to the
/// connection address would steer every friend lookup at an
/// unreachable host). Callers must therefore wait until the firewall
/// checker / KAD probe has produced a confirmed IPv4 address before
/// invoking this function.
///
/// `port` is the TCP listener friends dial. `udp_port` is advertised
/// only on channel-neighbor capabilities so gossip peers DHT-PING the
/// Ember UDP socket instead of opening a friend TCP session.
/// `channel_neighbors` are `(channel_id, peer_pubkey)` pairs.
///
/// `Ok` means the classic `/register` POST succeeded — the node is on
/// the server and later heartbeats / courtesy unregister should run.
/// The protocol probe runs *before* that POST, so a probe failure is
/// `Err` with nothing registered (404/405/410/501/426 still fall back
/// to LegacyV3 rather than failing). Intro and pairwise presence are
/// reported on [`RegistrationOutcome`] rather than collapsed into that
/// boolean: lookup does not depend on the intro entry, and a pairwise
/// miss is what actually hides us from the affected friends.
///
/// `hash_only` describes friends we hold no public key for: those in
/// `backfill` get an identity lookup once we are on the server (the lookup
/// requires that), with keys found coming back on the outcome; the legacy
/// intro stays published while any of `legacy_dependents` is still keyless.
#[allow(clippy::too_many_arguments)]
pub async fn register(
    base_url: &str,
    ember_hash: &[u8; 16],
    port: u16,
    udp_port: u16,
    external_ip: Ipv4Addr,
    pubkey: &[u8; 32],
    secret_key: &[u8; 32],
    friend_identities: &[([u8; 16], [u8; 32])],
    channel_neighbors: &[([u8; 16], [u8; 32])],
    hash_only: &HashOnlyFriends,
) -> Result<RegistrationOutcome, String> {
    require_https(base_url)?;
    // Probe *before* the mutating POST. A later `?` on GET /v4/protocol used
    // to return Err after `/register` had already succeeded, so the caller
    // treated a registered node as unregistered and retried the POST every
    // 10s. Failure here now genuinely means we never registered. 404/405/410/
    // 501/426 still map to LegacyV3 inside `negotiate_protocol`.
    let features = negotiate_server_features(base_url).await?;
    let protocol = features.protocol;
    let url = format!("{}/register", base_url.trim_end_matches('/'));
    let id = hashed_id(ember_hash);
    let id_raw = sha256_id_raw(ember_hash);
    let ts = current_timestamp();
    let signed_ip4 = external_ip.octets();
    let sig = sign_register(secret_key, pubkey, &id_raw, port, signed_ip4, ts);
    let body = serde_json::json!({
        "id": id,
        "port": port,
        "ip": external_ip.to_string(),
        "pubkey": hex::encode(pubkey),
        "ts": ts,
        "sig": hex::encode(sig.to_bytes()),
        "instance": presence_instance(),
    });
    let resp = client(base_url)
        .await?
        .post(&url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("rendezvous register failed: {e}"))?;
    if resp.status().is_success() {
        // A server that predates the check answers with no body.
        let elsewhere = read_bounded_bytes(resp, MAX_RESPONSE_BYTES)
            .await
            .ok()
            .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
            .and_then(|answer| answer.get("elsewhere").and_then(serde_json::Value::as_bool))
            .unwrap_or(false);
        // Don't leak the hashed friend ID or our public IP at `info!` level:
        // user-facing logs should not deanonymize the identity. Keep a terse
        // success message at info and the identifying bits at debug.
        debug!("Rendezvous: registered {}… (ip={})", &id[..8], external_ip);
        let epoch = crate::network::ember::crypto::pairwise_capability_epoch(ts);

        // Learn keys for hash-only friends so pairwise presence can cover
        // them. Needs our own registration above, which the identity lookup
        // checks for.
        let mut friend_identities = friend_identities.to_vec();
        let mut backfilled_pubkeys = Vec::new();
        let mut backfill_missed = Vec::new();
        for target in &hash_only.backfill {
            match fetch_identity_pubkey_authenticated(base_url, target, ember_hash, pubkey, secret_key)
                .await
            {
                Ok(Some(key))
                    if crate::network::ember::crypto::verify_ember_hash_binding(&key, target) =>
                {
                    backfilled_pubkeys.push((*target, key));
                    friend_identities.push((*target, key));
                }
                Ok(_) => backfill_missed.push(*target),
                Err(error) => {
                    debug!("Rendezvous: key lookup for a hash-only friend failed: {error}");
                    backfill_missed.push(*target);
                }
            }
        }
        let hash_only_remaining = hash_only
            .legacy_dependents
            .iter()
            .any(|hash| !backfilled_pubkeys.iter().any(|(learned, _)| learned == hash));

        // Friend-code intro presence. Registered before pairwise entries so
        // one-sided Add Friend can find us. Lookup tries intro *and* pairwise
        // and skips 404, so a failed intro only degrades friend-code adds —
        // existing keyed friends still resolve via pairwise. Report it on the
        // outcome; do not fail the register.
        let mut sealed_available = features.sealed_intro;
        let mut sealed_intro_ok = false;
        match crate::network::friend_intro::own_intro_secret() {
            Some(intro_secret) if sealed_available => {
                let (intro_capability, intro_key) =
                    intro_presence_registration(pubkey, &intro_secret, epoch);
                match register_capability_presence(
                    base_url,
                    &intro_capability,
                    epoch,
                    port,
                    external_ip,
                    pubkey,
                    pubkey, // self-bound; server marks open_intro
                    secret_key,
                    protocol,
                    IntroProof::Sealed(&intro_key),
                )
                .await
                {
                    Ok(()) => sealed_intro_ok = true,
                    Err(error) if error.sealed_intro_rejected() => {
                        warn!(
                            "Rendezvous rejected the sealed intro ({error}); registering the legacy intro instead until the server is re-probed"
                        );
                        mark_sealed_intro_unsupported(base_url).await;
                        sealed_available = false;
                    }
                    Err(error) => warn!(
                        "Sealed intro registration failed ({error}); retrying on the next heartbeat"
                    ),
                }
            }
            Some(_) => {}
            None => warn!("Sealed intro registration skipped: intro secret not loaded"),
        }
        let legacy_intro_ok = if legacy_intro_needed(sealed_available, hash_only_remaining) {
            if !sealed_available {
                note_legacy_only_server(base_url);
            }
            match register_capability_presence(
                base_url,
                &crate::network::ember::crypto::derive_legacy_intro_presence_capability(
                    pubkey, epoch,
                ),
                epoch,
                port,
                external_ip,
                pubkey,
                pubkey,
                secret_key,
                protocol,
                IntroProof::Legacy,
            )
            .await
            {
                Ok(()) => true,
                Err(error) => {
                    warn!("Legacy intro presence registration failed: {error}");
                    false
                }
            }
        } else {
            false
        };
        let intro_ok = sealed_intro_ok || legacy_intro_ok;

        // Public presence is never indexed by the stable Friend ID. Register
        // one opaque rotating capability for each friend whose public key is
        // available; hash-only relationships are covered by the legacy intro
        // until the backfill above supplies their key. Each capability is
        // its own entry on the server, so they go a few at a time.
        let mut pairwise_targets: Vec<_> = friend_identities
            .iter()
            .filter_map(|(friend_hash, friend_pubkey)| {
                crate::network::ember::crypto::derive_pairwise_presence_capability(
                    secret_key,
                    friend_pubkey,
                    pubkey,
                    epoch,
                )
                .map(|capability| (*friend_hash, capability, *friend_pubkey))
            })
            .collect();
        order_pairwise_targets(&mut pairwise_targets, &pairwise_missed_last_beat());
        let items: Vec<PresenceItem> = pairwise_targets
            .iter()
            .map(|(_, capability, friend_pubkey)| PresenceItem {
                capability: *capability,
                port,
                peer_pubkey: *friend_pubkey,
                intro: IntroProof::None,
            })
            .collect();
        let who = PresenceOwner { base_url, epoch, external_ip, pubkey, secret_key, features };
        let results = who.register_all(&items).await;
        // Only of friends' entries, and only where the next heartbeat costs a few
        // requests: one at a time it would be over the limit again, and take
        // from the lookups of friends each time. Those left out go first then.
        let rate_limited = features.presence_batch && results.iter().any(PresenceRegisterError::is_rate_limit);
        let pairwise: Vec<([u8; 16], Result<(), PresenceRegisterError>)> =
            pairwise_targets.iter().map(|(friend_hash, _, _)| *friend_hash).zip(results).collect();
        let pairwise_attempted = pairwise.len();
        let mut pairwise_failed = 0usize;
        let mut last_pairwise_error: Option<String> = None;
        let mut missed = std::collections::HashSet::new();
        for (friend_hash, error) in pairwise
            .into_iter()
            .filter_map(|(friend_hash, result)| result.err().map(|error| (friend_hash, error)))
        {
            pairwise_failed += 1;
            last_pairwise_error = Some(error.to_string());
            missed.insert(friend_hash);
        }
        note_pairwise_missed(missed);
        // Channel gossip neighbors resolve over Ember UDP, not the friend
        // TCP listener. Capability `port` is per-entry, so these sit
        // alongside friend slots without changing `/register`.
        if udp_port > 0 {
            let neighbors: Vec<PresenceItem> = channel_neighbors
                .iter()
                .filter_map(|(channel_id, neighbor_pubkey)| {
                    let capability = crate::network::ember::channel::derive_channel_presence_capability(
                        secret_key,
                        neighbor_pubkey,
                        pubkey,
                        channel_id,
                        epoch,
                    )?;
                    Some(PresenceItem {
                        capability,
                        port: udp_port,
                        peer_pubkey: *neighbor_pubkey,
                        intro: IntroProof::None,
                    })
                })
                .collect();
            for error in who.register_all(&neighbors).await.into_iter().filter_map(Result::err) {
                debug!("Channel presence registration failed: {error}");
            }
        }
        // Each feed we publish, for followers who find no source for its
        // list. After the friends' entries, so they are what a busy rate
        // limit refuses last. Sealed like the intro: a server that refuses
        // sealed intros gets none.
        if sealed_available {
            let ours = crate::network::feed_reach::own_feeds();
            let keys: Vec<([u8; 32], [u8; 32])> = ours
                .iter()
                .map(|salt| crate::network::ember::crypto::derive_feed_presence_capability(pubkey, salt, epoch))
                .collect();
            let feeds: Vec<PresenceItem> = keys
                .iter()
                .map(|(capability, epoch_key)| PresenceItem {
                    capability: *capability,
                    port,
                    peer_pubkey: *pubkey,
                    intro: IntroProof::Sealed(epoch_key),
                })
                .collect();
            let registered: Vec<Option<[u8; 16]>> = ours
                .iter()
                .zip(who.register_all(&feeds).await)
                .map(|(salt, result)| match result {
                    Ok(()) => Some(*salt),
                    Err(error) => {
                        debug!("Feed presence registration failed: {error}");
                        None
                    }
                })
                .collect();
            crate::network::feed_reach::note_registered(ours, registered.into_iter().flatten().collect());
        } else {
            crate::network::feed_reach::note_registered(crate::network::feed_reach::own_feeds(), Vec::new());
        }
        if let Some(error) = last_pairwise_error {
            if pairwise_failed == pairwise_attempted {
                warn!(
                    "Rendezvous: all {pairwise_attempted} pairwise presence registration(s) failed (last error: {error})"
                );
            } else {
                warn!(
                    "Rendezvous: {pairwise_failed}/{pairwise_attempted} pairwise presence registration(s) failed (last error: {error})"
                );
            }
        }
        let outcome = RegistrationOutcome {
            intro_ok,
            sealed_intro_ok,
            legacy_intro_ok,
            pairwise_attempted,
            pairwise_failed,
            backfilled_pubkeys,
            backfill_missed,
            legacy_stranded_friends: Vec::new(),
            elsewhere,
            rate_limited,
        };
        if outcome.existing_friends_blocked() {
            debug!(
                "Rendezvous: registered on port {port}, but intro and all pairwise presence registrations failed — existing friends cannot resolve us"
            );
        } else if !sealed_intro_ok || pairwise_failed > 0 {
            debug!(
                "Rendezvous: registered on port {port} with degraded presence (sealed_intro={sealed_intro_ok}, legacy_intro={legacy_intro_ok}, pairwise {}/{pairwise_attempted})",
                outcome.pairwise_succeeded()
            );
        } else {
            info!("Rendezvous: registration succeeded on port {port}");
        }
        Ok(outcome)
    } else {
        let status = resp.status();
        Err(format!("rendezvous register returned {status}"))
    }
}

/// Authenticated v4 identity lookup. Falls back to the unauthenticated GET
/// `/v3/identity/{id}` oracle when protocol negotiation yields LegacyV3 — that
/// route still exists for old clients during rollout.
pub(crate) async fn fetch_identity_pubkey_authenticated(
    base_url: &str,
    target_ember_hash: &[u8; 16],
    our_ember_hash: &[u8; 16],
    our_pubkey: &[u8; 32],
    our_secret_key: &[u8; 32],
) -> Result<Option<[u8; 32]>, String> {
    require_https(base_url)?;
    match negotiate_protocol(base_url).await? {
        RendezvousProtocol::LegacyV3 => {
            return fetch_identity_pubkey(base_url, target_ember_hash).await;
        }
        RendezvousProtocol::IpBoundV4 => {}
    }
    let target_id = hashed_id(target_ember_hash);
    let target_raw = sha256_id_raw(target_ember_hash);
    let requester_id = hashed_id(our_ember_hash);
    let requester_raw = sha256_id_raw(our_ember_hash);
    let ts = current_timestamp();
    let nonce = random_nonce();
    let signed = build_identity_lookup_v4_msg(&target_raw, &requester_raw, our_pubkey, &nonce, ts);
    use ed25519_dalek::Signer;
    let sig = signing_key_from_secret(our_secret_key).sign(&signed);
    let resp = client(base_url)
        .await?
        .post(format!(
            "{}/v4/identity/lookup",
            base_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "target_id": target_id,
            "requester_id": requester_id,
            "requester_pubkey": hex::encode(our_pubkey),
            "nonce": hex::encode(nonce),
            "ts": ts,
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|e| format!("rendezvous identity lookup failed: {e}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(format!(
            "rendezvous identity lookup returned {}",
            resp.status()
        ));
    }
    let body: serde_json::Value =
        serde_json::from_slice(&read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?)
            .map_err(|e| format!("rendezvous identity lookup bad body: {e}"))?;
    let mut pubkey = [0u8; 32];
    if hex::decode_to_slice(body["pubkey"].as_str().unwrap_or_default(), &mut pubkey).is_err()
        || !pubkey_matches_id(&pubkey, &target_id)
    {
        return Err("rendezvous identity lookup returned an invalid identity binding".to_string());
    }
    Ok(Some(pubkey))
}

/// Temporary legacy-v3 identity lookup used only after `/v4/protocol`
/// explicitly reports unsupported. Callers must prefer
/// [`fetch_identity_pubkey_authenticated`].
pub(crate) async fn fetch_identity_pubkey(
    base_url: &str,
    ember_hash: &[u8; 16],
) -> Result<Option<[u8; 32]>, String> {
    require_https(base_url)?;
    let id = hashed_id(ember_hash);
    let response = client(base_url)
        .await?
        .get(format!(
            "{}/v3/identity/{id}",
            base_url.trim_end_matches('/')
        ))
        .send()
        .await
        .map_err(|error| format!("legacy rendezvous identity lookup failed: {error}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(format!(
            "legacy rendezvous identity lookup returned {}",
            response.status()
        ));
    }
    let body: serde_json::Value =
        serde_json::from_slice(&read_bounded_bytes(response, MAX_RESPONSE_BYTES).await?)
            .map_err(|error| format!("legacy rendezvous identity lookup bad body: {error}"))?;
    let mut pubkey = [0u8; 32];
    if hex::decode_to_slice(body["pubkey"].as_str().unwrap_or_default(), &mut pubkey).is_err()
        || !pubkey_matches_id(&pubkey, &id)
    {
        return Err("legacy rendezvous identity lookup returned invalid binding".to_string());
    }
    Ok(Some(pubkey))
}

/// Friends we hold no public key for, as far as one registration is
/// concerned: which of them still keep the legacy intro published, and which
/// to look up this round.
#[derive(Debug, Clone, Default)]
pub(crate) struct HashOnlyFriends {
    pub legacy_dependents: Vec<[u8; 16]>,
    pub backfill: Vec<[u8; 16]>,
}

/// Whether to register the legacy pubkey-derived intro alongside (or instead
/// of) the sealed one. It is readable by anyone who has seen our public key,
/// so it is only advertised while something depends on it: a server that
/// cannot take the sealed form, or mutual friends we hold no public key for —
/// they cannot get a pairwise entry and would otherwise lose us entirely.
fn legacy_intro_needed(sealed_available: bool, legacy_dependents_remaining: bool) -> bool {
    !sealed_available || legacy_dependents_remaining
}

/// Warn once per process that this server only takes the legacy intro;
/// every heartbeat after that says so at debug.
fn note_legacy_only_server(base_url: &str) {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        warn!(
            "Rendezvous server {base_url} does not support sealed intro presence; registering the legacy intro, so anyone who knows our public key can find our address there. Current friend codes will not locate us until the server is upgraded."
        );
    } else {
        debug!("Rendezvous: legacy-only intro on {base_url}");
    }
}

/// Our sealed intro capability for `epoch`, with the epoch key the server
/// verifies it against.
fn intro_presence_registration(
    pubkey: &[u8; 32],
    intro_secret: &[u8; crate::network::ember::crypto::INTRO_SECRET_LEN],
    epoch: i64,
) -> ([u8; 32], [u8; 32]) {
    crate::network::ember::crypto::derive_sealed_intro_presence_capability(
        pubkey,
        intro_secret,
        epoch,
    )
}

/// How a capability registration claims open-intro presence, if at all.
#[derive(Clone, Copy, Debug)]
enum IntroProof<'a> {
    None,
    /// Pubkey-derived; the server recomputes it with no extra field.
    Legacy,
    /// Secret-derived, proved by this epoch key.
    Sealed(&'a [u8; 32]),
}

#[derive(Debug)]
struct PresenceRegisterError {
    status: Option<reqwest::StatusCode>,
    message: String,
}

impl PresenceRegisterError {
    /// The server refused the sealed intro proof itself (the rendezvous
    /// server's `SEALED_INTRO_REJECTED`). Its generic 400s and 403s — a stale
    /// timestamp, our registration lost to a server restart — say nothing
    /// about sealed support and must not trigger a downgrade.
    fn sealed_intro_rejected(&self) -> bool {
        self.status == Some(reqwest::StatusCode::UNPROCESSABLE_ENTITY)
    }

    fn of_status(status: reqwest::StatusCode) -> Self {
        Self { status: Some(status), message: format!("pairwise presence register returned {status}") }
    }

    fn is_rate_limit(result: &Result<(), Self>) -> bool {
        matches!(result, Err(error) if error.status == Some(reqwest::StatusCode::TOO_MANY_REQUESTS))
    }
}

impl From<String> for PresenceRegisterError {
    fn from(message: String) -> Self {
        Self {
            status: None,
            message,
        }
    }
}

impl std::fmt::Display for PresenceRegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Furthest ahead of the wall clock a capability registration is signed. The
/// server accepts ±300 s, and friends verifying the proof on lookup accept
/// [`MAX_LOOKUP_SIG_AGE_SECS`]; a few seconds is all the ordering below needs.
const CAPABILITY_TS_MAX_LEAD_SECS: i64 = 5;
/// Capabilities whose last signed second is remembered. Only ones signed at
/// or after the current second are kept, so this is a burst bound, not a
/// history.
const CAPABILITY_TS_MAX_TRACKED: usize = 4_096;

/// Capability registrations in flight at once in [`register`]: well inside
/// the server's per-network connection limit.
const PRESENCE_REGISTER_CONCURRENCY: usize = 4;

/// Friends whose pairwise presence the last heartbeat failed to register.
///
/// The server rate-limits one address, and a heartbeat registers every friend
/// and room neighbor in the same order. Past the limit the same friends at the
/// end were refused on every beat, so they never found us at all. They go
/// first on the next beat instead, which spreads a shortfall around rather
/// than leaving it on the same few.
static PAIRWISE_MISSED: std::sync::Mutex<Option<std::collections::HashSet<[u8; 16]>>> =
    std::sync::Mutex::new(None);

fn pairwise_missed_last_beat() -> std::collections::HashSet<[u8; 16]> {
    PAIRWISE_MISSED
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .unwrap_or_default()
}

fn note_pairwise_missed(missed: std::collections::HashSet<[u8; 16]>) {
    *PAIRWISE_MISSED.lock().unwrap_or_else(|p| p.into_inner()) = Some(missed);
}

/// Friends the last beat missed first, keeping the order otherwise.
fn order_pairwise_targets<T, U>(
    targets: &mut [([u8; 16], T, U)],
    missed: &std::collections::HashSet<[u8; 16]>,
) {
    targets.sort_by_key(|(friend_hash, _, _)| !missed.contains(friend_hash));
}

/// Last second each capability was signed at, for [`next_capability_ts`].
static CAPABILITY_LAST_SIGNED_TS: std::sync::Mutex<std::collections::BTreeMap<[u8; 32], i64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Timestamp for the next registration of `capability`: strictly after the
/// last one signed for it, where the lead allows.
///
/// The server refuses a registration whose timestamp does not exceed the
/// stored one unless every field matches, since timestamps cannot order two
/// proofs signed in the same second. A heartbeat followed within that second
/// by an address change would otherwise 409, leaving the old address
/// published until the next heartbeat.
fn next_capability_ts(
    last_signed: &mut std::collections::BTreeMap<[u8; 32], i64>,
    capability: &[u8; 32],
    now: i64,
) -> i64 {
    // Anything signed before `now` cannot push `now` forward.
    last_signed.retain(|_, last| *last >= now);
    let ts = match last_signed.get(capability) {
        Some(&last) => last
            .saturating_add(1)
            .clamp(now, now.saturating_add(CAPABILITY_TS_MAX_LEAD_SECS)),
        None => now,
    };
    if last_signed.len() < CAPABILITY_TS_MAX_TRACKED || last_signed.contains_key(capability) {
        let entry = last_signed.entry(*capability).or_insert(ts);
        *entry = (*entry).max(ts);
    }
    ts
}

/// One capability to register: who may look it up, and the port it gives.
struct PresenceItem<'a> {
    capability: [u8; 32],
    port: u16,
    peer_pubkey: [u8; 32],
    intro: IntroProof<'a>,
}

/// Registrations the server takes in one request.
const PRESENCE_REGISTER_BATCH: usize = 32;

/// Whose presence a heartbeat registers, and where.
struct PresenceOwner<'a> {
    base_url: &'a str,
    epoch: i64,
    external_ip: Ipv4Addr,
    pubkey: &'a [u8; 32],
    secret_key: &'a [u8; 32],
    features: ServerFeatures,
}

impl PresenceOwner<'_> {
    /// Register each of `items`, several to a request where the server takes
    /// that. The results are in the order of the items. Once the server says we
    /// are over our requests a minute the rest are not sent: they would be
    /// refused too, and count against the next ones.
    async fn register_all(&self, items: &[PresenceItem<'_>]) -> Vec<Result<(), PresenceRegisterError>> {
        let limited = std::sync::atomic::AtomicBool::new(false);
        let refused = || Err(PresenceRegisterError::of_status(reqwest::StatusCode::TOO_MANY_REQUESTS));
        let mut batched = self.features.presence_batch;
        if batched {
            let mut results = Vec::with_capacity(items.len());
            for chunk in items.chunks(PRESENCE_REGISTER_BATCH) {
                if limited.load(std::sync::atomic::Ordering::Relaxed) {
                    results.extend(chunk.iter().map(|_| refused()));
                    continue;
                }
                let answers = self.register_batch(chunk).await;
                if answers.iter().any(|answer| {
                    answer.as_ref().is_err_and(|error| error.status.is_some_and(is_unknown_route))
                }) {
                    mark_presence_batch_unsupported(self.base_url).await;
                    batched = false;
                    break;
                }
                if answers.iter().any(PresenceRegisterError::is_rate_limit) {
                    limited.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                results.extend(answers);
            }
            if batched {
                return results;
            }
        }
        let mut results = Vec::with_capacity(items.len());
        for chunk in items.chunks(PRESENCE_REGISTER_CONCURRENCY) {
            let sent: Vec<_> = chunk.iter().map(|item| self.register_one(item, &limited)).collect();
            results.extend(futures::future::join_all(sent).await);
        }
        results
    }

    async fn register_one(
        &self,
        item: &PresenceItem<'_>,
        limited: &std::sync::atomic::AtomicBool,
    ) -> Result<(), PresenceRegisterError> {
        if limited.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(PresenceRegisterError::of_status(reqwest::StatusCode::TOO_MANY_REQUESTS));
        }
        let result = register_capability_presence(
            self.base_url,
            &item.capability,
            self.epoch,
            item.port,
            self.external_ip,
            self.pubkey,
            &item.peer_pubkey,
            self.secret_key,
            self.features.protocol,
            item.intro,
        )
        .await;
        if PresenceRegisterError::is_rate_limit(&result) {
            limited.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        result
    }

    async fn register_batch(&self, items: &[PresenceItem<'_>]) -> Vec<Result<(), PresenceRegisterError>> {
        let bodies: Vec<serde_json::Value> = items
            .iter()
            .map(|item| {
                let ts = next_capability_ts(
                    &mut CAPABILITY_LAST_SIGNED_TS.lock().unwrap_or_else(|p| p.into_inner()),
                    &item.capability,
                    current_timestamp(),
                );
                build_capability_presence_request(
                    &item.capability,
                    self.epoch,
                    item.port,
                    self.external_ip,
                    self.pubkey,
                    &item.peer_pubkey,
                    self.secret_key,
                    self.features.protocol,
                    item.intro,
                    ts,
                )
                .1
            })
            .collect();
        let sent = async {
            let resp = client(self.base_url)
                .await?
                .post(format!("{}/v4/presence/register-batch", self.base_url.trim_end_matches('/')))
                .json(&bodies)
                .send()
                .await
                .map_err(|e| format!("presence batch register failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(PresenceRegisterError::of_status(resp.status()));
            }
            let answer = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?;
            serde_json::from_slice::<Vec<u16>>(&answer)
                .ok()
                .filter(|statuses| statuses.len() == items.len())
                .ok_or_else(|| PresenceRegisterError::from("presence batch register: bad answer".to_string()))
        }
        .await;
        match sent {
            Ok(statuses) => statuses
                .into_iter()
                .map(|status| match reqwest::StatusCode::from_u16(status) {
                    Ok(status) if status.is_success() => Ok(()),
                    Ok(status) => Err(PresenceRegisterError::of_status(status)),
                    Err(_) => Err(PresenceRegisterError::from("presence batch register: bad status".to_string())),
                })
                .collect(),
            Err(error) => items
                .iter()
                .map(|_| Err(PresenceRegisterError { status: error.status, message: error.message.clone() }))
                .collect(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn register_capability_presence(
    base_url: &str,
    capability: &[u8; 32],
    epoch: i64,
    port: u16,
    external_ip: Ipv4Addr,
    pubkey: &[u8; 32],
    peer_pubkey: &[u8; 32],
    secret_key: &[u8; 32],
    protocol: RendezvousProtocol,
    intro: IntroProof<'_>,
) -> Result<(), PresenceRegisterError> {
    let ts = next_capability_ts(
        &mut CAPABILITY_LAST_SIGNED_TS
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        capability,
        current_timestamp(),
    );
    let (route, body) = build_capability_presence_request(
        capability,
        epoch,
        port,
        external_ip,
        pubkey,
        peer_pubkey,
        secret_key,
        protocol,
        intro,
        ts,
    );
    let resp = client(base_url)
        .await?
        .post(format!("{}{}", base_url.trim_end_matches('/'), route,))
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("pairwise presence register failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(PresenceRegisterError::of_status(resp.status()));
    }
    Ok(())
}

/// Route and JSON body for a capability registration. A sealed intro also
/// carries the epoch key the server checks the capability against.
#[allow(clippy::too_many_arguments)]
fn build_capability_presence_request(
    capability: &[u8; 32],
    epoch: i64,
    port: u16,
    external_ip: Ipv4Addr,
    pubkey: &[u8; 32],
    peer_pubkey: &[u8; 32],
    secret_key: &[u8; 32],
    protocol: RendezvousProtocol,
    intro: IntroProof<'_>,
    ts: i64,
) -> (&'static str, serde_json::Value) {
    use ed25519_dalek::Signer;
    let (route, signed, legacy_sig) = match protocol {
        RendezvousProtocol::LegacyV3 => (
            "/v3/presence/register",
            build_capability_register_v3_msg(
                capability,
                epoch,
                port,
                external_ip.octets(),
                pubkey,
                peer_pubkey,
                ts,
            ),
            None,
        ),
        RendezvousProtocol::IpBoundV4 => {
            // Carry the exact legacy proof in the authenticated v4 admission.
            // The server stores both versions atomically while charging one
            // logical registration, so old clients remain compatible without
            // a second rate-limited HTTP mutation.
            let legacy_signed = build_capability_register_v3_msg(
                capability,
                epoch,
                port,
                external_ip.octets(),
                pubkey,
                peer_pubkey,
                ts,
            );
            (
                "/v4/presence/register",
                build_capability_register_v4_msg(
                    capability,
                    epoch,
                    port,
                    &encode_signed_ip(IpAddr::V4(external_ip)),
                    pubkey,
                    peer_pubkey,
                    ts,
                ),
                Some(signing_key_from_secret(secret_key).sign(&legacy_signed)),
            )
        }
    };
    let sig = signing_key_from_secret(secret_key).sign(&signed);
    let mut body = serde_json::json!({
        "capability": hex::encode(capability),
        "epoch": epoch,
        "port": port,
        "ip": external_ip.to_string(),
        "pubkey": hex::encode(pubkey),
        "peer_pubkey": hex::encode(peer_pubkey),
        "ts": ts,
        "sig": hex::encode(sig.to_bytes()),
        "intro": !matches!(intro, IntroProof::None),
    });
    let fields = body.as_object_mut().expect("presence body is an object");
    if let Some(legacy_sig) = legacy_sig {
        fields.insert(
            "legacy_sig".to_string(),
            serde_json::Value::String(hex::encode(legacy_sig.to_bytes())),
        );
    }
    if let IntroProof::Sealed(intro_key) = intro {
        fields.insert(
            "intro_key".to_string(),
            serde_json::Value::String(hex::encode(intro_key)),
        );
    }
    (route, body)
}

/// Look up a friend on the rendezvous server.
/// Returns `Some((ip, port))` if the friend is currently registered, `None` if not found.
///
/// The response is cryptographically authenticated, not just
/// transport-secured: the server has no signing key of its own, so it
/// can only ever return an (ip, port, pubkey, ts) tuple accompanied by
/// the registrant's own Ed25519 signature over that exact tuple
/// (produced once, at `/register` time, and replayed verbatim by the
/// server on every `/lookup`). We verify the pubkey derives to the id
/// we asked for AND that the signature checks out under that pubkey
/// before trusting the ip/port at all. That closes the hole where a
/// compromised, malicious, or MITM'd rendezvous server could steer a
/// friend-connect session at an arbitrary attacker-controlled host —
/// `require_https` + `https_only(true)` alone only guarantee the
/// response came from the configured host, not that the host told the
/// truth.
///
/// On top of that, and independent of the above: we refuse to hand
/// back addresses that would make the caller connect to loopback /
/// link-local / private / unspecified / reserved IPs — those could
/// steer a friend-connect session into the local host, the LAN, or an
/// attacker-chosen internal network. The rendezvous server is expected
/// to filter these at registration time (see
/// `rendezvous-server/src/main.rs::register`), but mirroring the check
/// on the client side closes the gap if a future server change
/// regresses it.
/// Upper bound on how old a lookup response's signed `ts` may be.
/// Defense-in-depth against a compromised/misbehaving rendezvous
/// server replaying a stale-but-still-validly-signed registration
/// after the real peer has moved or gone offline: the server is
/// already supposed to expire presence entries after `ENTRY_TTL`
/// (300s, see `rendezvous-server/src/main.rs`), so this just mirrors
/// that with headroom for clock skew and in-flight latency rather
/// than trusting the server to enforce it correctly forever.
const MAX_LOOKUP_SIG_AGE_SECS: i64 = 600;

/// Whether a lookup response's signed `ts` is too far from local time to trust.
///
/// `ts` arrives as an unvalidated `i64` from the rendezvous server's JSON, so it
/// spans the full range including `i64::MIN`. `[profile.release]` sets
/// `overflow-checks = true`, so a plain `now - ts` panics in shipped builds on a
/// value a compromised operator or MITM picks — the exact adversary the signature
/// freshness check exists to defend against. Saturating both steps keeps an
/// implausible timestamp a *refusal* instead of an abort.
fn lookup_signature_age_exceeded(now: i64, ts: i64) -> bool {
    now.saturating_sub(ts).saturating_abs() > MAX_LOOKUP_SIG_AGE_SECS
}

pub async fn lookup(
    base_url: &str,
    our_ember_hash: &[u8; 16],
    our_pubkey: &[u8; 32],
    our_secret_key: &[u8; 32],
    friend_hash: &[u8; 16],
) -> Result<Option<(Ipv4Addr, u16)>, String> {
    require_https(base_url)?;
    // A key is the friend's for good, and proves itself against their ID, so
    // it is asked for once. Not where each capability is a request of its own:
    // there, no key says in one that they are offline.
    static KNOWN: std::sync::LazyLock<parking_lot::Mutex<std::collections::HashMap<[u8; 16], [u8; 32]>>> =
        std::sync::LazyLock::new(Default::default);
    const KNOWN_MAX: usize = 2_000;
    let batched = negotiate_server_features(base_url).await?.presence_batch;
    let known = KNOWN.lock().get(friend_hash).copied().filter(|_| batched);
    let friend_pubkey = match known {
        Some(key) => key,
        None => {
            let Some(key) = fetch_identity_pubkey_authenticated(
                base_url,
                friend_hash,
                our_ember_hash,
                our_pubkey,
                our_secret_key,
            )
            .await?
            else {
                return Ok(None);
            };
            let mut known = KNOWN.lock();
            if known.len() < KNOWN_MAX {
                known.insert(*friend_hash, key);
            }
            key
        }
    };
    let friend_id = hashed_id(friend_hash);
    let now = current_timestamp();
    let current_epoch = crate::network::ember::crypto::pairwise_capability_epoch(now);
    let intro_secret = crate::network::friend_intro::friend_intro_secret(friend_hash);
    let candidates = friend_lookup_candidates(
        our_pubkey,
        our_secret_key,
        &friend_pubkey,
        intro_secret.as_ref(),
        current_epoch,
    );
    lookup_capability_entries(
        base_url,
        our_ember_hash,
        our_pubkey,
        our_secret_key,
        &friend_pubkey,
        &friend_id,
        candidates,
    )
    .await
}

/// Capabilities to try for a friend, as `(capability, epoch, proof_peer)`.
///
/// Pairwise first: it is what an established friend answers on. Then the
/// sealed intro when their `ember3:` code gave us the secret; otherwise the
/// legacy pubkey-only intro, which only a peer on an older build still
/// registers. For intro proofs the registrant signs `peer_pubkey = owner`;
/// for pairwise they sign `peer_pubkey` = the authorized friend (us).
fn friend_lookup_candidates(
    our_pubkey: &[u8; 32],
    our_secret_key: &[u8; 32],
    friend_pubkey: &[u8; 32],
    intro_secret: Option<&[u8; crate::network::ember::crypto::INTRO_SECRET_LEN]>,
    current_epoch: i64,
) -> Vec<([u8; 32], i64, [u8; 32])> {
    use crate::network::ember::crypto;
    let mut candidates = Vec::with_capacity(4);
    for epoch in [current_epoch, current_epoch - 1] {
        if let Some(pairwise) = crypto::derive_pairwise_presence_capability(
            our_secret_key,
            friend_pubkey,
            friend_pubkey,
            epoch,
        ) {
            candidates.push((pairwise, epoch, *our_pubkey));
        }
        let intro = match intro_secret {
            Some(secret) => {
                crypto::derive_sealed_intro_presence_capability(friend_pubkey, secret, epoch).0
            }
            None => crypto::derive_legacy_intro_presence_capability(friend_pubkey, epoch),
        };
        candidates.push((intro, epoch, *friend_pubkey));
    }
    candidates
}

/// Look up a channel gossip neighbor whose Ed25519 pubkey is already known
/// from a DHT presence record. Skips the friend identity oracle and uses
/// the channel-bound pairwise capability so a room neighbor cannot read
/// a friend presence slot.
pub async fn lookup_channel_presence(
    base_url: &str,
    our_ember_hash: &[u8; 16],
    our_pubkey: &[u8; 32],
    our_secret_key: &[u8; 32],
    peer_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
) -> Result<Option<(Ipv4Addr, u16)>, String> {
    require_https(base_url)?;
    let peer_hash = crate::network::ember::channel::channel_id_from_pubkey(peer_pubkey);
    let peer_id = hashed_id(&peer_hash);
    let now = current_timestamp();
    let current_epoch = crate::network::ember::crypto::pairwise_capability_epoch(now);
    let mut candidates: Vec<([u8; 32], i64, [u8; 32])> = Vec::with_capacity(2);
    for epoch in [current_epoch, current_epoch - 1] {
        if let Some(capability) =
            crate::network::ember::channel::derive_channel_presence_capability(
                our_secret_key,
                peer_pubkey,
                peer_pubkey,
                channel_id,
                epoch,
            )
        {
            candidates.push((capability, epoch, *our_pubkey));
        }
    }
    lookup_capability_entries(
        base_url,
        our_ember_hash,
        our_pubkey,
        our_secret_key,
        peer_pubkey,
        &peer_id,
        candidates,
    )
    .await
}

/// Look up the publisher of the feed `salt` by the feed's presence
/// capability, which only holders of its link can compute. The answer is
/// checked as a friend's is: signed by `publisher_pubkey` over the address.
pub async fn lookup_feed_presence(
    base_url: &str,
    our_ember_hash: &[u8; 16],
    our_pubkey: &[u8; 32],
    our_secret_key: &[u8; 32],
    publisher_pubkey: &[u8; 32],
    salt: &[u8; 16],
) -> Result<Option<(Ipv4Addr, u16)>, String> {
    require_https(base_url)?;
    let publisher_hash = crate::network::ember::crypto::node_id_from_ed25519_bytes(publisher_pubkey)
        .ok_or_else(|| "feed publisher key is not a valid identity".to_string())?;
    let current_epoch = crate::network::ember::crypto::pairwise_capability_epoch(current_timestamp());
    let candidates = [current_epoch, current_epoch - 1]
        .into_iter()
        .map(|epoch| {
            let (capability, _) =
                crate::network::ember::crypto::derive_feed_presence_capability(publisher_pubkey, salt, epoch);
            (capability, epoch, *publisher_pubkey)
        })
        .collect();
    lookup_capability_entries(
        base_url,
        our_ember_hash,
        our_pubkey,
        our_secret_key,
        publisher_pubkey,
        &hashed_id(&publisher_hash),
        candidates,
    )
    .await
}

/// Register our presence for `peer_pubkey` alone, under the pairwise
/// capability the two keys share, so `peer_pubkey` may punch back to us. A
/// follower does this before punching a feed's publisher, who is not its
/// friend and so has no such entry from the heartbeat. Lapses with the entry
/// TTL.
pub async fn register_peer_presence(
    base_url: &str,
    our_pubkey: &[u8; 32],
    our_secret_key: &[u8; 32],
    peer_pubkey: &[u8; 32],
    port: u16,
    external_ip: Ipv4Addr,
) -> Result<(), String> {
    require_https(base_url)?;
    let protocol = negotiate_protocol(base_url).await?;
    let epoch = crate::network::ember::crypto::pairwise_capability_epoch(current_timestamp());
    let capability = crate::network::ember::crypto::derive_pairwise_presence_capability(
        our_secret_key,
        peer_pubkey,
        our_pubkey,
        epoch,
    )
    .ok_or_else(|| "could not derive pairwise presence capability".to_string())?;
    register_capability_presence(
        base_url,
        &capability,
        epoch,
        port,
        external_ip,
        our_pubkey,
        peer_pubkey,
        our_secret_key,
        protocol,
        IntroProof::None,
    )
    .await
    .map_err(|e| e.to_string())
}

async fn lookup_capability_entries(
    base_url: &str,
    our_ember_hash: &[u8; 16],
    our_pubkey: &[u8; 32],
    our_secret_key: &[u8; 32],
    expected_pubkey: &[u8; 32],
    expected_id: &str,
    candidates: Vec<([u8; 32], i64, [u8; 32])>,
) -> Result<Option<(Ipv4Addr, u16)>, String> {
    let requester_id = hashed_id(our_ember_hash);
    let requester_raw = sha256_id_raw(our_ember_hash);
    let features = negotiate_server_features(base_url).await?;
    let protocol = features.protocol;
    let log_id = if expected_id.len() >= 8 {
        &expected_id[..8]
    } else {
        expected_id
    };

    let mut successful: Option<(serde_json::Value, [u8; 32], i64, [u8; 32])> = None;
    let mut batch: Vec<serde_json::Value> = Vec::with_capacity(candidates.len());
    for &(capability, epoch, proof_peer_pubkey) in &candidates {
        let nonce = random_nonce();
        let ts = current_timestamp();
        let (route, signed) = match protocol {
            RendezvousProtocol::LegacyV3 => (
                "/v3/presence/lookup",
                build_capability_lookup_v3_msg(
                    &capability,
                    epoch,
                    &requester_raw,
                    our_pubkey,
                    &nonce,
                    ts,
                ),
            ),
            RendezvousProtocol::IpBoundV4 => (
                "/v4/presence/lookup",
                build_capability_lookup_v4_msg(
                    &capability,
                    epoch,
                    &requester_raw,
                    our_pubkey,
                    &nonce,
                    ts,
                ),
            ),
        };
        use ed25519_dalek::Signer;
        let sig = signing_key_from_secret(our_secret_key).sign(&signed);
        let request = serde_json::json!({
            "capability": hex::encode(capability),
            "epoch": epoch,
            "requester_id": requester_id,
            "requester_pubkey": hex::encode(our_pubkey),
            "nonce": hex::encode(nonce),
            "ts": ts,
            "sig": hex::encode(sig.to_bytes()),
        });
        if features.presence_batch {
            batch.push(request);
            continue;
        }
        let resp = client(base_url)
            .await?
            .post(format!("{}{}", base_url.trim_end_matches('/'), route,))
            .json(&request)
            .send()
            .await
            .map_err(|e| format!("pairwise presence lookup failed: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            continue;
        }
        if !resp.status().is_success() {
            return Err(format!(
                "pairwise presence lookup returned {}",
                resp.status()
            ));
        }
        let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?;
        let body: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("rendezvous lookup bad body: {e}"))?;
        successful = Some((body, capability, epoch, proof_peer_pubkey));
        break;
    }
    if !batch.is_empty() {
        let resp = client(base_url)
            .await?
            .post(format!("{}/v4/presence/lookup-batch", base_url.trim_end_matches('/')))
            .json(&batch)
            .send()
            .await
            .map_err(|e| format!("pairwise presence lookup failed: {e}"))?;
        if is_unknown_route(resp.status()) {
            mark_presence_batch_unsupported(base_url).await;
            return Box::pin(lookup_capability_entries(
                base_url,
                our_ember_hash,
                our_pubkey,
                our_secret_key,
                expected_pubkey,
                expected_id,
                candidates,
            ))
            .await;
        }
        if !resp.status().is_success() {
            return Err(format!("pairwise presence lookup returned {}", resp.status()));
        }
        let bytes = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?;
        let answers: Vec<serde_json::Value> =
            serde_json::from_slice(&bytes).map_err(|e| format!("rendezvous lookup bad body: {e}"))?;
        successful = answers
            .into_iter()
            .zip(candidates)
            .find(|(body, _)| !body.is_null())
            .map(|(body, (capability, epoch, proof_peer))| (body, capability, epoch, proof_peer));
    }
    let Some((body, capability, epoch, proof_peer_pubkey)) = successful else {
        return Ok(None);
    };
    if body["acknowledged"].as_bool() != Some(true)
        || body["capability"].as_str() != Some(hex::encode(capability).as_str())
        || body["epoch"].as_i64() != Some(epoch)
    {
        return Err("pairwise presence lookup acknowledgement mismatch".to_string());
    }
    let ip_str = body["ip"].as_str().unwrap_or_default();
    let raw_port = body["port"].as_u64().unwrap_or_default();
    if raw_port == 0 || raw_port > u16::MAX as u64 {
        debug!(
            "Rendezvous: lookup for {log_id}… returned invalid port: {raw_port}"
        );
        return Ok(None);
    }
    let port = raw_port as u16;

    // Authenticate the response before trusting anything in it. The
    // rendezvous server itself holds no long-term signing key we can
    // pin — instead, the response must carry the registrant's OWN
    // Ed25519 signature (produced at `/register` time and replayed
    // verbatim by the server) over exactly this (id, port, ip,
    // pubkey, ts) tuple. Two checks, both required:
    //   1. `pubkey` must derive to the `id` we asked for (one-way
    //      hash chain — see `pubkey_matches_id`), so a malicious or
    //      compromised server can't substitute a different keypair
    //      it controls.
    //   2. The signature over the reconstructed message must verify
    //      under that pubkey, so the server can't substitute a
    //      different ip/port/ts for the real registrant's pubkey
    //      without the registrant's private key.
    // Without this, a compromised/malicious rendezvous operator (or
    // a MITM that somehow defeats `https_only`) could steer a friend
    // connection at an arbitrary attacker-controlled host — the
    // routability filter below only blocks *local-network* targets,
    // not arbitrary internet hosts.
    let pubkey_hex = body["pubkey"].as_str().unwrap_or_default();
    let sig_hex = body["sig"].as_str().unwrap_or_default();
    let ts = body["ts"].as_i64().unwrap_or_default();

    let mut pubkey = [0u8; 32];
    let mut sig = [0u8; 64];
    let pubkey_ok = hex::decode_to_slice(pubkey_hex, &mut pubkey).is_ok();
    let sig_ok = hex::decode_to_slice(sig_hex, &mut sig).is_ok();
    if !pubkey_ok || !sig_ok {
        warn!(
            "Rendezvous: lookup for {log_id}… missing/malformed auth fields; refusing to connect"
        );
        return Ok(None);
    }
    if pubkey != *expected_pubkey || !pubkey_matches_id(&pubkey, expected_id) {
        warn!(
            "Rendezvous: lookup for {log_id}… pubkey does not derive to requested id; refusing to connect (server may be compromised)"
        );
        return Ok(None);
    }
    let now = current_timestamp();
    if lookup_signature_age_exceeded(now, ts) {
        warn!(
            "Rendezvous: lookup for {log_id}… returned a stale signed registration (ts={ts}); refusing to connect"
        );
        return Ok(None);
    }

    if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
        let proof_version = body["proof_version"]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .unwrap_or(match protocol {
                RendezvousProtocol::LegacyV3 => 3,
                RendezvousProtocol::IpBoundV4 => 0,
            });
        let msg = match proof_version {
            3 => build_capability_register_v3_msg(
                &capability,
                epoch,
                port,
                ip.octets(),
                &pubkey,
                &proof_peer_pubkey,
                ts,
            ),
            4 => build_capability_register_v4_msg(
                &capability,
                epoch,
                port,
                &encode_signed_ip(IpAddr::V4(ip)),
                &pubkey,
                &proof_peer_pubkey,
                ts,
            ),
            _ => {
                warn!("Rendezvous: lookup for {log_id}… returned unknown proof version");
                return Ok(None);
            }
        };
        if !ed25519_verify_lookup(&pubkey, &msg, &sig) {
            warn!(
                "Rendezvous: lookup for {log_id}… signature verification failed; refusing to connect (server may be compromised)"
            );
            return Ok(None);
        }
        if port > 0 && is_routable_public_v4(ip) {
            // Friend IP/port is effectively PII — keep it at debug rather than
            // info so it doesn't land in user-shared log bundles by default.
            debug!("Rendezvous: presence found for {log_id}… at {ip}:{port}");
            return Ok(Some((ip, port)));
        }
        if port > 0 {
            warn!(
                "Rendezvous: lookup for {log_id}… returned non-public IP ({ip}); refusing to connect"
            );
            return Ok(None);
        }
    }
    debug!("Rendezvous: lookup for {log_id}… returned unparseable data");
    Ok(None)
}

/// Returns true only for IPv4 addresses that are safe to dial as a
/// remote peer: not unspecified, not loopback, not multicast, not
/// broadcast, not link-local, not private (RFC 1918 / CGN), not
/// documentation/benchmark/reserved ranges. Mirrors (and intentionally
/// duplicates, for locality) the server-side filter in
/// `rendezvous-server/src/main.rs::register`.
fn is_routable_public_v4(ip: Ipv4Addr) -> bool {
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || ip.is_private()
        || ip.is_documentation()
    {
        return false;
    }
    let octets = ip.octets();
    // 0.0.0.0/8 (already covered by is_unspecified for /32, but block
    // the whole /8 per RFC 1122).
    if octets[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 — Carrier-grade NAT (RFC 6598). Not reserved by
    // `is_private()` in stable Rust.
    if octets[0] == 100 && (64..=127).contains(&octets[1]) {
        return false;
    }
    // 240.0.0.0/4 — reserved/future use.
    if octets[0] >= 240 {
        return false;
    }
    // 198.18.0.0/15 — benchmark.
    if octets[0] == 198 && (octets[1] == 18 || octets[1] == 19) {
        return false;
    }
    true
}

#[cfg(test)]
mod registration_outcome_tests {
    use super::RegistrationOutcome;

    fn outcome(intro_ok: bool, attempted: usize, failed: usize) -> RegistrationOutcome {
        RegistrationOutcome {
            intro_ok,
            sealed_intro_ok: intro_ok,
            pairwise_attempted: attempted,
            pairwise_failed: failed,
            ..Default::default()
        }
    }

    #[test]
    fn a_legacy_only_intro_is_reported_as_degraded() {
        let legacy_only = RegistrationOutcome {
            intro_ok: true,
            legacy_intro_ok: true,
            pairwise_attempted: 2,
            ..Default::default()
        };
        assert!(!legacy_only.existing_friends_blocked());
        assert_eq!(legacy_only.degraded_reason(), Some("sealed_intro_unavailable"));
        let both = RegistrationOutcome {
            sealed_intro_ok: true,
            ..legacy_only
        };
        assert_eq!(both.degraded_reason(), None);
    }

    #[test]
    fn intro_only_failure_does_not_block_existing_friends() {
        assert!(!outcome(false, 3, 0).existing_friends_blocked());
        assert!(!outcome(false, 0, 0).existing_friends_blocked());
        assert_eq!(
            outcome(false, 3, 0).degraded_reason(),
            Some("intro_presence_failed")
        );
    }

    #[test]
    fn total_pairwise_failure_blocks_only_when_intro_also_missed() {
        assert!(outcome(false, 4, 4).existing_friends_blocked());
        assert!(!outcome(true, 4, 4).existing_friends_blocked());
        assert_eq!(
            outcome(false, 4, 4).degraded_reason(),
            Some("presence_registration_failed")
        );
        assert_eq!(
            outcome(true, 4, 4).degraded_reason(),
            Some("pairwise_presence_failed")
        );
    }

    #[test]
    fn partial_pairwise_failure_is_degraded_not_blocked() {
        let o = outcome(false, 5, 2);
        assert!(!o.existing_friends_blocked());
        assert_eq!(o.pairwise_succeeded(), 3);
        assert_eq!(o.degraded_reason(), Some("presence_partial"));
    }
}

#[cfg(test)]
mod intro_presence_tests {
    use super::*;
    use crate::network::ember::crypto;

    fn identity(seed: u8) -> ([u8; 32], [u8; 32]) {
        let key = crypto::signing_key_from_bytes(&[seed; 32]);
        (key.to_bytes(), key.verifying_key().to_bytes())
    }

    #[test]
    fn rendezvous_registers_the_sealed_intro_with_a_verifiable_key() {
        let (secret_key, pubkey) = identity(9);
        let intro_secret = [0x5Au8; crypto::INTRO_SECRET_LEN];
        let epoch = 1_234;
        let (capability, intro_key) = intro_presence_registration(&pubkey, &intro_secret, epoch);
        assert_ne!(
            capability,
            crypto::derive_legacy_intro_presence_capability(&pubkey, epoch),
            "the sealed intro must not be the pubkey-derived one"
        );
        for protocol in [RendezvousProtocol::LegacyV3, RendezvousProtocol::IpBoundV4] {
            let (route, body) = build_capability_presence_request(
                &capability,
                epoch,
                4662,
                Ipv4Addr::new(8, 8, 4, 4),
                &pubkey,
                &pubkey,
                &secret_key,
                protocol,
                IntroProof::Sealed(&intro_key),
                1_700_000_000,
            );
            assert!(route.ends_with("/presence/register"));
            assert_eq!(body["intro"], serde_json::Value::Bool(true));
            assert_eq!(body["capability"], hex::encode(capability));
            assert_eq!(body["peer_pubkey"], hex::encode(pubkey));
            let mut sent_key = [0u8; 32];
            hex::decode_to_slice(body["intro_key"].as_str().unwrap(), &mut sent_key).unwrap();
            assert_eq!(
                crypto::derive_sealed_intro_capability_from_key(&pubkey, &sent_key, epoch),
                capability,
                "the server must be able to verify the capability from the sent key"
            );
            assert!(
                !body.to_string().contains(&hex::encode(intro_secret)),
                "the long-lived intro secret must never be sent to the server"
            );
        }
    }

    #[test]
    fn pairwise_registration_carries_no_intro_fields() {
        let (secret_key, pubkey) = identity(3);
        let (_, friend) = identity(4);
        let (_, body) = build_capability_presence_request(
            &[0xA7; 32],
            5,
            4662,
            Ipv4Addr::new(8, 8, 4, 4),
            &pubkey,
            &friend,
            &secret_key,
            RendezvousProtocol::IpBoundV4,
            IntroProof::None,
            1_700_000_000,
        );
        assert_eq!(body["intro"], serde_json::Value::Bool(false));
        assert!(body.get("intro_key").is_none());
        assert!(body.get("legacy_sig").is_some());
    }

    #[test]
    fn a_legacy_intro_registration_claims_intro_without_a_key() {
        let (secret_key, pubkey) = identity(3);
        let epoch = 5;
        let capability = crypto::derive_legacy_intro_presence_capability(&pubkey, epoch);
        let (_, body) = build_capability_presence_request(
            &capability,
            epoch,
            4662,
            Ipv4Addr::new(8, 8, 4, 4),
            &pubkey,
            &pubkey,
            &secret_key,
            RendezvousProtocol::IpBoundV4,
            IntroProof::Legacy,
            1_700_000_000,
        );
        assert_eq!(body["intro"], serde_json::Value::Bool(true));
        assert!(
            body.get("intro_key").is_none(),
            "an old server recomputes the legacy derivation with nothing else"
        );
    }

    #[test]
    fn the_legacy_intro_is_only_advertised_while_something_needs_it() {
        assert!(!legacy_intro_needed(true, false), "sealed server, every friend keyed");
        assert!(legacy_intro_needed(false, false), "server cannot take the sealed form");
        assert!(legacy_intro_needed(true, true), "hash-only friends would lose us");
        assert!(legacy_intro_needed(false, true));
    }

    #[test]
    fn only_a_sealed_specific_rejection_downgrades() {
        let failed = |status| PresenceRegisterError {
            status: Some(status),
            message: String::new(),
        };
        assert!(failed(reqwest::StatusCode::UNPROCESSABLE_ENTITY).sealed_intro_rejected());
        for generic in [
            reqwest::StatusCode::FORBIDDEN,
            reqwest::StatusCode::BAD_REQUEST,
            reqwest::StatusCode::TOO_MANY_REQUESTS,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(!failed(generic).sealed_intro_rejected(), "{generic}");
        }
        assert!(!PresenceRegisterError::from("timeout".to_string()).sealed_intro_rejected());
    }

    #[tokio::test]
    async fn a_refused_sealed_intro_marks_the_server_legacy_until_reprobed() {
        let url = "https://sealed-intro-refusal.test";
        remember_protocol(
            url,
            ServerFeatures {
                protocol: RendezvousProtocol::IpBoundV4,
                sealed_intro: true,
                chat_mailbox: false,
                reachability: false,
                reachability_hourly_reason: false,
            presence_batch: false,
            },
        )
        .await;
        assert!(negotiate_server_features(url).await.unwrap().sealed_intro);
        mark_sealed_intro_unsupported(url).await;
        let features = negotiate_server_features(url).await.unwrap();
        assert!(!features.sealed_intro);
        assert_eq!(features.protocol, RendezvousProtocol::IpBoundV4);
    }

    #[test]
    fn lookup_uses_the_sealed_intro_only_with_the_friends_secret() {
        let (our_secret, our_pubkey) = identity(1);
        let (_, friend) = identity(2);
        let intro_secret = [0x33u8; crypto::INTRO_SECRET_LEN];
        let epoch = 77;

        let with_secret =
            friend_lookup_candidates(&our_pubkey, &our_secret, &friend, Some(&intro_secret), epoch);
        let without_secret =
            friend_lookup_candidates(&our_pubkey, &our_secret, &friend, None, epoch);
        assert_eq!(with_secret.len(), 4);
        assert_eq!(without_secret.len(), 4);

        for e in [epoch, epoch - 1] {
            let sealed = crypto::derive_sealed_intro_presence_capability(&friend, &intro_secret, e).0;
            let legacy = crypto::derive_legacy_intro_presence_capability(&friend, e);
            let pairwise =
                crypto::derive_pairwise_presence_capability(&our_secret, &friend, &friend, e)
                    .unwrap();
            assert!(with_secret.contains(&(sealed, e, friend)));
            assert!(!with_secret.iter().any(|(cap, ..)| *cap == legacy));
            assert!(without_secret.contains(&(legacy, e, friend)));
            assert!(!without_secret.iter().any(|(cap, ..)| *cap == sealed));
            assert!(with_secret.contains(&(pairwise, e, our_pubkey)));
            assert!(without_secret.contains(&(pairwise, e, our_pubkey)));
        }
        assert_eq!(with_secret[0].1, epoch, "the current epoch is tried first");
        assert_eq!(with_secret[0].2, our_pubkey, "pairwise leads within an epoch");
    }
}

#[cfg(test)]
mod lookup_filter_tests {
    use super::*;

    #[test]
    fn rejects_unspecified_loopback_private() {
        assert!(!is_routable_public_v4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(172, 16, 1, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(255, 255, 255, 255)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(224, 0, 0, 1)));
        // Docs: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
        assert!(!is_routable_public_v4(Ipv4Addr::new(192, 0, 2, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(198, 51, 100, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(203, 0, 113, 1)));
        // CGN, benchmark, reserved
        assert!(!is_routable_public_v4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(!is_routable_public_v4(Ipv4Addr::new(240, 0, 0, 1)));
    }

    #[test]
    fn accepts_real_public_ips() {
        assert!(is_routable_public_v4(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(is_routable_public_v4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(is_routable_public_v4(Ipv4Addr::new(93, 184, 216, 34)));
    }

    /// `ts` is unvalidated server-supplied JSON, so the extremes of `i64` are
    /// reachable input. With `overflow-checks = true` on release builds a plain
    /// subtraction aborts the process instead of refusing the lookup.
    #[test]
    fn extreme_signed_timestamps_are_refused_not_panicked_on() {
        let now = current_timestamp();
        assert!(lookup_signature_age_exceeded(now, i64::MIN));
        assert!(lookup_signature_age_exceeded(now, i64::MAX));
        // A far-future `ts` must be refused too, not treated as fresh.
        assert!(lookup_signature_age_exceeded(
            now,
            now.saturating_add(MAX_LOOKUP_SIG_AGE_SECS + 1)
        ));
        assert!(lookup_signature_age_exceeded(
            now,
            now.saturating_sub(MAX_LOOKUP_SIG_AGE_SECS + 1)
        ));
    }

    #[test]
    fn fresh_signed_timestamps_are_accepted() {
        let now = current_timestamp();
        assert!(!lookup_signature_age_exceeded(now, now));
        assert!(!lookup_signature_age_exceeded(now, now - 60));
        assert!(!lookup_signature_age_exceeded(
            now,
            now - MAX_LOOKUP_SIG_AGE_SECS
        ));
    }

    #[test]
    fn channel_neighbor_id_matches_rendezvous_pubkey_binding() {
        let sk = SigningKey::from_bytes(&[7; 32]);
        let pk = sk.verifying_key().to_bytes();
        let node_id = crate::network::ember::channel::channel_id_from_pubkey(&pk);
        assert!(pubkey_matches_id(&pk, &hashed_id(&node_id)));
    }

    #[test]
    fn relay_mailbox_poll_contains_only_self_identity() {
        let self_id = [0x11; 32];
        let nonce = [0x22; 16];
        let message = build_relay_mailbox_poll_msg(&self_id, &nonce, 7);
        assert_eq!(message.len(), RDV_DOMAIN.len() + 1 + 32 + 16 + 8);
        assert_eq!(
            &message[RDV_DOMAIN.len() + 1..RDV_DOMAIN.len() + 1 + 32],
            &self_id
        );
        let friend_canary = [0xAB; 32];
        assert!(!message
            .windows(friend_canary.len())
            .any(|window| window == friend_canary));
    }

    #[test]
    fn relay_mailbox_envelope_is_recipient_bound_and_tamper_evident() {
        let alice = SigningKey::from_bytes(&[7; 32]);
        let bob = SigningKey::from_bytes(&[9; 32]);
        let alice_pub = alice.verifying_key().to_bytes();
        let bob_pub = bob.verifying_key().to_bytes();
        let alice_hash =
            crate::network::ember::crypto::node_id_from_public_key(&alice.verifying_key());
        let bob_hash = crate::network::ember::crypto::node_id_from_public_key(&bob.verifying_key());
        let epoch = 5;
        let capability = crate::network::ember::crypto::derive_pairwise_presence_capability(
            &alice.to_bytes(),
            &bob_pub,
            &bob_pub,
            epoch,
        )
        .unwrap();
        let ticket_id = "55".repeat(32);
        let envelope = encrypt_relay_mailbox_envelope(
            &alice_hash,
            &alice_pub,
            &bob_hash,
            &bob_pub,
            &capability,
            epoch,
            &ticket_id,
            &alice.to_bytes(),
            "friend",
            None,
        )
        .unwrap();
        let offer = decrypt_relay_mailbox_envelope(
            &bob_hash,
            &bob.to_bytes(),
            &capability,
            &ticket_id,
            &envelope,
        )
        .unwrap();
        assert_eq!(offer.initiator_id, hashed_id(&alice_hash));
        assert_eq!(offer.channel_id, None);
        assert_eq!(offer.feed_salt, None);
        assert!(!offer.introduction);

        // Someone with bob's code but not on his list names the capability only
        // that code gives, and is told from one who made theirs up.
        let secret = [0x5C; crate::network::ember::crypto::INTRO_SECRET_LEN];
        crate::network::friend_intro::set_own_intro_secret(secret);
        let introduced = |secret: &[u8; crate::network::ember::crypto::INTRO_SECRET_LEN]| {
            let capability =
                crate::network::ember::crypto::derive_sealed_intro_presence_capability(&bob_pub, secret, epoch).0;
            let envelope = encrypt_relay_mailbox_envelope(
                &alice_hash,
                &alice_pub,
                &bob_hash,
                &bob_pub,
                &capability,
                epoch,
                &ticket_id,
                &alice.to_bytes(),
                "friend-request",
                None,
            )
            .unwrap();
            decrypt_relay_mailbox_envelope(&bob_hash, &bob.to_bytes(), &capability, &ticket_id, &envelope)
        };
        let request = introduced(&secret).unwrap();
        assert!(request.introduction);
        assert_eq!(request.initiator_id, hashed_id(&alice_hash));
        assert!(introduced(&[0x5D; crate::network::ember::crypto::INTRO_SECRET_LEN]).is_err(), "an old code");

        let mut tampered = envelope;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(decrypt_relay_mailbox_envelope(
            &bob_hash,
            &bob.to_bytes(),
            &capability,
            &ticket_id,
            &tampered,
        )
        .is_err());
    }
}

/// Unregister our presence from the rendezvous server (graceful shutdown).
///
/// `secret_key` signs an unregister request so the server can verify
/// the call came from the same identity that registered. Mirrors the
/// `register` signing scheme — the server pins pubkey on register,
/// then re-checks on every state-mutating request for that id.
pub async fn unregister(
    base_url: &str,
    ember_hash: &[u8; 16],
    secret_key: &[u8; 32],
) -> Result<(), String> {
    require_https(base_url)?;
    let url = format!("{}/unregister", base_url.trim_end_matches('/'));
    let id = hashed_id(ember_hash);
    let id_raw = sha256_id_raw(ember_hash);
    let ts = current_timestamp();
    let sig = sign_unregister(secret_key, &id_raw, ts);
    let resp = client(base_url)
        .await?
        .delete(&url)
        .json(&serde_json::json!({
            "id": id,
            "ts": ts,
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|e| format!("rendezvous unregister failed: {e}"))?;
    if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
        debug!("Rendezvous: unregistered {}…", &id[..8]);
        Ok(())
    } else {
        let status = resp.status();
        Err(format!("rendezvous unregister returned {status}"))
    }
}

/// Capability granted to the identity that offered a friend relay ticket.
/// Keep the token out of logs: it authorizes exactly one WebSocket join.
pub struct FriendRelayTicketOffer {
    pub ticket_id: String,
    pub initiator_token: String,
}

/// An unaccepted friend or channel relay ticket visible only to its signed responder.
pub struct PendingFriendRelayTicket {
    pub ticket_id: String,
    pub initiator_id: String,
    /// Set when the mailbox envelope is a channel-capability offer. Friend
    /// tickets keep this `None` and still require `friend_hashes` admission.
    pub channel_id: Option<[u8; 16]>,
    /// Set when it is a follower asking for the list of our feed with this
    /// salt, under that feed's presence capability.
    pub feed_salt: Option<[u8; 16]>,
    /// From someone who holds our current Friend Code, to hand us a request.
    pub introduction: bool,
}

/// Who a relay mailbox offer is from, and what for.
#[derive(Debug, PartialEq, Eq)]
struct MailboxOffer {
    initiator_id: String,
    channel_id: Option<[u8; 16]>,
    feed_salt: Option<[u8; 16]>,
    introduction: bool,
}

/// One bounded page of authenticated self-mailbox offers.
pub struct FriendRelayTicketPollPage {
    pub tickets: Vec<PendingFriendRelayTicket>,
}

fn relay_mailbox_aad(responder_raw: &[u8; 32], capability: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RDV_DOMAIN.len() + 32 + 32);
    aad.extend_from_slice(RDV_DOMAIN);
    aad.extend_from_slice(responder_raw);
    aad.extend_from_slice(capability);
    aad
}

fn encrypt_relay_mailbox_envelope(
    initiator_ember_hash: &[u8; 16],
    initiator_pubkey: &[u8; 32],
    responder_ember_hash: &[u8; 16],
    responder_pubkey: &[u8; 32],
    capability: &[u8; 32],
    epoch: i64,
    ticket_id: &str,
    secret_key: &[u8; 32],
    purpose: &str,
    channel_id: Option<&[u8; 16]>,
) -> Result<Vec<u8>, String> {
    let key = crate::network::ember::crypto::derive_pairwise_capability(
        secret_key,
        responder_pubkey,
        b"relay-mailbox",
        epoch,
    )
    .ok_or_else(|| "could not derive responder mailbox key".to_string())?;
    let mut body = serde_json::json!({
        "initiator_id": hashed_id(initiator_ember_hash),
        "initiator_pubkey": hex::encode(initiator_pubkey),
        "ticket_id": ticket_id,
        "purpose": purpose,
        "epoch": epoch,
    });
    if let Some(channel_id) = channel_id {
        body["channel_id"] = serde_json::Value::String(hex::encode(channel_id));
    }
    let plaintext = serde_json::to_vec(&body)
        .map_err(|e| format!("could not serialize relay mailbox offer: {e}"))?;
    let responder_raw = sha256_id_raw(responder_ember_hash);
    let aad = relay_mailbox_aad(&responder_raw, capability);
    let mut nonce = [0u8; RELAY_MAILBOX_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(&key));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "could not encrypt relay mailbox offer".to_string())?;
    let mut envelope = Vec::with_capacity(1 + 8 + 32 + RELAY_MAILBOX_NONCE_LEN + ciphertext.len());
    envelope.push(RELAY_MAILBOX_ENVELOPE_VERSION);
    envelope.extend_from_slice(&epoch.to_le_bytes());
    envelope.extend_from_slice(initiator_pubkey);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

fn decrypt_relay_mailbox_envelope(
    responder_ember_hash: &[u8; 16],
    responder_secret_key: &[u8; 32],
    capability: &[u8; 32],
    expected_ticket_id: &str,
    envelope: &[u8],
) -> Result<MailboxOffer, String> {
    const HEADER: usize = 1 + 8 + 32 + RELAY_MAILBOX_NONCE_LEN;
    if envelope.len() < HEADER + 16 || envelope[0] != RELAY_MAILBOX_ENVELOPE_VERSION {
        return Err("invalid relay mailbox envelope".to_string());
    }
    let epoch = i64::from_le_bytes(
        envelope[1..9]
            .try_into()
            .map_err(|_| "invalid relay mailbox epoch")?,
    );
    let sender_pubkey: [u8; 32] = envelope[9..41]
        .try_into()
        .map_err(|_| "invalid relay mailbox sender key")?;
    let key = crate::network::ember::crypto::derive_pairwise_capability(
        responder_secret_key,
        &sender_pubkey,
        b"relay-mailbox",
        epoch,
    )
    .ok_or_else(|| "could not derive relay mailbox key".to_string())?;
    let responder_pubkey = signing_key_from_secret(responder_secret_key)
        .verifying_key()
        .to_bytes();
    let aad = relay_mailbox_aad(&sha256_id_raw(responder_ember_hash), capability);
    let plaintext = XChaCha20Poly1305::new(ChaChaKey::from_slice(&key))
        .decrypt(
            XNonce::from_slice(&envelope[41..HEADER]),
            Payload {
                msg: &envelope[HEADER..],
                aad: &aad,
            },
        )
        .map_err(|_| "relay mailbox authentication failed".to_string())?;
    let body: serde_json::Value = serde_json::from_slice(&plaintext)
        .map_err(|_| "invalid relay mailbox plaintext".to_string())?;
    let initiator_id = body["initiator_id"].as_str().unwrap_or_default();
    if body["epoch"].as_i64() != Some(epoch)
        || body["ticket_id"].as_str() != Some(expected_ticket_id)
        || body["initiator_pubkey"].as_str() != Some(hex::encode(sender_pubkey).as_str())
        || !pubkey_matches_id(&sender_pubkey, initiator_id)
    {
        return Err("relay mailbox signed context mismatch".to_string());
    }
    let purpose = body["purpose"].as_str().unwrap_or_default();
    let mut feed_salt = None;
    let channel_id = match purpose {
        "feed-list" => {
            feed_salt = Some(
                crate::network::feed_reach::own_feed_for_capability(&responder_pubkey, epoch, capability)
                    .ok_or_else(|| "relay mailbox capability mismatch".to_string())?,
            );
            None
        }
        "friend-request" => {
            let ours = crate::network::friend_intro::own_intro_secret().map(|secret| {
                crate::network::ember::crypto::derive_sealed_intro_presence_capability(
                    &responder_pubkey,
                    &secret,
                    epoch,
                )
                .0
            });
            if ours != Some(*capability) {
                return Err("relay mailbox capability mismatch".to_string());
            }
            None
        }
        "friend" => {
            let expected = crate::network::ember::crypto::derive_pairwise_presence_capability(
                responder_secret_key,
                &sender_pubkey,
                &responder_pubkey,
                epoch,
            )
            .ok_or_else(|| "could not derive relay mailbox capability".to_string())?;
            if expected != *capability {
                return Err("relay mailbox capability mismatch".to_string());
            }
            None
        }
        "channel" => {
            let mut channel_id = [0u8; 16];
            hex::decode_to_slice(body["channel_id"].as_str().unwrap_or_default(), &mut channel_id)
                .map_err(|_| "invalid channel relay mailbox id".to_string())?;
            let expected = crate::network::ember::channel::derive_channel_presence_capability(
                responder_secret_key,
                &sender_pubkey,
                &responder_pubkey,
                &channel_id,
                epoch,
            )
            .ok_or_else(|| "could not derive channel relay mailbox capability".to_string())?;
            if expected != *capability {
                return Err("relay mailbox capability mismatch".to_string());
            }
            Some(channel_id)
        }
        _ => return Err("relay mailbox signed context mismatch".to_string()),
    };
    Ok(MailboxOffer {
        initiator_id: initiator_id.to_owned(),
        channel_id,
        feed_salt,
        introduction: purpose == "friend-request",
    })
}

fn sign_relay_ticket_message(secret: &[u8; 32], message: &[u8]) -> Signature {
    use ed25519_dalek::Signer;
    signing_key_from_secret(secret).sign(message)
}

fn ticket_id_raw(ticket_id: &str) -> Result<[u8; 32], String> {
    let mut raw = [0u8; 32];
    if !valid_ticket_secret(ticket_id) || hex::decode_to_slice(ticket_id, &mut raw).is_err() {
        return Err("invalid rendezvous relay ticket id".to_string());
    }
    Ok(raw)
}

/// A ticket is binary data encoded as hex. Normalize its textual form before
/// using it in a signed URL path or carrying it into relay admission, so
/// uppercase and lowercase spellings cannot diverge from server token
/// derivation.
fn canonical_ticket_id(ticket_id: &str) -> Result<String, String> {
    ticket_id_raw(ticket_id)?;
    Ok(ticket_id.to_ascii_lowercase())
}

/// Offer a relay only for the fixed `friend` purpose. The server binds both
/// registered identities and returns the initiator's one-time join token.
pub async fn offer_friend_relay_ticket(
    base_url: &str,
    initiator_ember_hash: &[u8; 16],
    responder_ember_hash: &[u8; 16],
    initiator_pubkey: &[u8; 32],
    secret_key: &[u8; 32],
) -> Result<FriendRelayTicketOffer, String> {
    offer_relay_ticket(
        base_url,
        initiator_ember_hash,
        responder_ember_hash,
        initiator_pubkey,
        secret_key,
        OfferPurpose::Friend,
    )
    .await
}

/// Offer a relay to someone whose Friend Code we hold and who has not added us
/// back, to hand them our friend request, under the capability only that code's
/// `intro_secret` gives. A build that does not know the purpose ignores it.
pub async fn offer_introduction_relay_ticket(
    base_url: &str,
    initiator_ember_hash: &[u8; 16],
    responder_ember_hash: &[u8; 16],
    initiator_pubkey: &[u8; 32],
    secret_key: &[u8; 32],
    intro_secret: &[u8; crate::network::ember::crypto::INTRO_SECRET_LEN],
) -> Result<FriendRelayTicketOffer, String> {
    offer_relay_ticket(
        base_url,
        initiator_ember_hash,
        responder_ember_hash,
        initiator_pubkey,
        secret_key,
        OfferPurpose::Introduction(intro_secret),
    )
    .await
}

/// Offer a relay to the publisher of the feed `salt`, for its list, under the
/// feed's presence capability (see
/// [`crate::network::ember::crypto::derive_feed_presence_capability`]). The
/// publisher accepts it for a list of its own and nothing else.
pub async fn offer_feed_relay_ticket(
    base_url: &str,
    initiator_ember_hash: &[u8; 16],
    publisher_ember_hash: &[u8; 16],
    initiator_pubkey: &[u8; 32],
    secret_key: &[u8; 32],
    salt: &[u8; 16],
) -> Result<FriendRelayTicketOffer, String> {
    offer_relay_ticket(
        base_url,
        initiator_ember_hash,
        publisher_ember_hash,
        initiator_pubkey,
        secret_key,
        OfferPurpose::FeedList(salt),
    )
    .await
}

/// What a relay offer is for, which decides the capability it names.
#[derive(Clone, Copy)]
enum OfferPurpose<'a> {
    Friend,
    Channel(&'a [u8; 16]),
    FeedList(&'a [u8; 16]),
    Introduction(&'a [u8; crate::network::ember::crypto::INTRO_SECRET_LEN]),
}

/// Offer a rendezvous WebSocket relay bound to a channel presence capability.
/// Never uses the friend pairwise capability or `friend_hashes`.
pub async fn offer_channel_relay_ticket(
    base_url: &str,
    initiator_ember_hash: &[u8; 16],
    responder_ember_hash: &[u8; 16],
    initiator_pubkey: &[u8; 32],
    secret_key: &[u8; 32],
    channel_id: &[u8; 16],
) -> Result<FriendRelayTicketOffer, String> {
    offer_relay_ticket(
        base_url,
        initiator_ember_hash,
        responder_ember_hash,
        initiator_pubkey,
        secret_key,
        OfferPurpose::Channel(channel_id),
    )
    .await
}

/// A friend relay offer (`channel_id` `None`, bound to the pairwise presence
/// capability) or a room one (bound to that room's presence capability).
///
/// The current epoch first, then the previous: for up to a presence heartbeat
/// after a rollover the server holds only the responder's previous-epoch
/// capability and refuses an offer naming the current one with 403, as it does
/// punch registrations. The 403 comes before the server admits the request, so
/// the first attempt consumes nothing the second needs.
async fn offer_relay_ticket(
    base_url: &str,
    initiator_ember_hash: &[u8; 16],
    responder_ember_hash: &[u8; 16],
    initiator_pubkey: &[u8; 32],
    secret_key: &[u8; 32],
    purpose: OfferPurpose<'_>,
) -> Result<FriendRelayTicketOffer, String> {
    require_https(base_url)?;
    let what = match purpose {
        OfferPurpose::Friend => "relay ticket offer",
        OfferPurpose::Channel(_) => "channel relay ticket offer",
        OfferPurpose::FeedList(_) => "feed relay ticket offer",
        OfferPurpose::Introduction(_) => "friend request relay ticket offer",
    };
    let initiator_id = hashed_id(initiator_ember_hash);
    let responder_id = hashed_id(responder_ember_hash);
    let initiator_raw = sha256_id_raw(initiator_ember_hash);
    let responder_raw = sha256_id_raw(responder_ember_hash);
    let responder_pubkey = fetch_identity_pubkey_authenticated(
        base_url,
        responder_ember_hash,
        initiator_ember_hash,
        initiator_pubkey,
        secret_key,
    )
    .await?
    .ok_or_else(|| "relay responder has no registered v2 identity".to_string())?;
    let current_epoch =
        crate::network::ember::crypto::pairwise_capability_epoch(current_timestamp());
    let (initiator_id, responder_id) = (&initiator_id, &responder_id);
    with_previous_epoch_on_403(current_epoch, what, move |epoch| async move {
        let capability = match purpose {
            OfferPurpose::Channel(channel_id) => crate::network::ember::channel::derive_channel_presence_capability(
                secret_key,
                &responder_pubkey,
                &responder_pubkey,
                channel_id,
                epoch,
            )
            .ok_or_else(|| "could not derive channel relay responder capability".to_string())?,
            OfferPurpose::Friend => crate::network::ember::crypto::derive_pairwise_presence_capability(
                secret_key,
                &responder_pubkey,
                &responder_pubkey,
                epoch,
            )
            .ok_or_else(|| "could not derive relay responder capability".to_string())?,
            OfferPurpose::FeedList(salt) => {
                crate::network::ember::crypto::derive_feed_presence_capability(&responder_pubkey, salt, epoch).0
            }
            OfferPurpose::Introduction(secret) => {
                crate::network::ember::crypto::derive_sealed_intro_presence_capability(&responder_pubkey, secret, epoch).0
            }
        };
        let (purpose_name, channel_id) = match purpose {
            OfferPurpose::Friend => ("friend", None),
            OfferPurpose::Channel(channel_id) => ("channel", Some(channel_id)),
            OfferPurpose::FeedList(_) => ("feed-list", None),
            OfferPurpose::Introduction(_) => ("friend-request", None),
        };
        let mut ticket_raw = [0u8; 32];
        OsRng.fill_bytes(&mut ticket_raw);
        let ticket_id = hex::encode(ticket_raw);
        let envelope = encrypt_relay_mailbox_envelope(
            initiator_ember_hash,
            initiator_pubkey,
            responder_ember_hash,
            &responder_pubkey,
            &capability,
            epoch,
            &ticket_id,
            secret_key,
            purpose_name,
            channel_id,
        )?;
        let ts = current_timestamp();
        let nonce = random_nonce();
        let signed = build_relay_mailbox_offer_msg(
            &initiator_raw,
            &responder_raw,
            &capability,
            epoch,
            &ticket_raw,
            &envelope,
            &nonce,
            ts,
        );
        let sig = sign_relay_ticket_message(secret_key, &signed);
        let url = format!("{}/v4/relay-mailbox/offer", base_url.trim_end_matches('/'));
        let resp = client(base_url)
            .await?
            .post(&url)
            .json(&serde_json::json!({
                "initiator_id": initiator_id,
                "responder_id": responder_id,
                "capability": hex::encode(capability),
                "epoch": epoch,
                "ticket_id": ticket_id,
                "envelope": hex::encode(envelope),
                "ts": ts,
                "nonce": hex::encode(nonce),
                "sig": hex::encode(sig.to_bytes()),
            }))
            .send()
            .await
            .map_err(|e| format!("{what}: {e}"))?;
        if !resp.status().is_success() {
            return Ok(Err(resp.status()));
        }
        let body: serde_json::Value =
            serde_json::from_slice(&read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?)
                .map_err(|e| format!("{what} bad body: {e}"))?;
        let returned_ticket_id =
            canonical_ticket_id(body["ticket_id"].as_str().unwrap_or_default())?;
        if returned_ticket_id != ticket_id {
            return Err(format!("{what} acknowledgement mismatch"));
        }
        let initiator_token = body["initiator_token"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        validate_ticket_response_field(&ticket_id, "ticket_id")?;
        validate_ticket_response_field(&initiator_token, "initiator_token")?;
        Ok(Ok(FriendRelayTicketOffer {
            ticket_id,
            initiator_token,
        }))
    })
    .await
}

/// `attempt` under `current_epoch`'s capability, then once under the previous
/// epoch's if the server refused the first with 403. `attempt` answers `Ok(Err)`
/// with the status of a request the server refused.
async fn with_previous_epoch_on_403<T, F, Fut>(
    current_epoch: i64,
    what: &str,
    mut attempt: F,
) -> Result<T, String>
where
    F: FnMut(i64) -> Fut,
    Fut: std::future::Future<Output = Result<Result<T, reqwest::StatusCode>, String>>,
{
    let mut status = reqwest::StatusCode::FORBIDDEN;
    for epoch in [current_epoch, current_epoch - 1] {
        match attempt(epoch).await? {
            Ok(value) => return Ok(value),
            Err(reqwest::StatusCode::FORBIDDEN) => {}
            Err(refused) => {
                status = refused;
                break;
            }
        }
    }
    Err(format!("{what}: status {status}"))
}

/// One page of the chat mailbox: at most 32 sealed entries of up to 4608
/// bytes, hex encoded.
const MAX_CHAT_MAILBOX_RESPONSE_BYTES: usize = 512 * 1024;
const CHAT_MAILBOX_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// A sealed entry collected from a chat mailbox box.
#[derive(Debug, Clone)]
pub struct ChatMailboxItem {
    pub mailbox: [u8; 32],
    pub id: [u8; 16],
    pub blob: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct ChatMailboxPage {
    pub items: Vec<ChatMailboxItem>,
    /// More entries are waiting than this page carried.
    pub more: bool,
}

/// What the server found probing our own ports from outside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReachabilityAnswer {
    /// The address it probed: ours, as it saw the request.
    pub ip: String,
    /// `open`, `closed` (refused) or `timeout`.
    pub tcp: String,
    /// It sent the UDP probe; whether it arrived is ours to tell.
    pub udp_sent: bool,
    /// The server's clock when it answered, Unix seconds; 0 when absent.
    pub server_time: i64,
}

/// How a request for the outside-in probe ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reachability {
    Probed(ReachabilityAnswer),
    /// The server does not offer it.
    Unsupported,
    /// It does, but not for the address the request came from: IPv6, or
    /// one behind a proxy in front of the server. `server_time` as in
    /// [`ReachabilityAnswer`].
    Declined { server_time: i64 },
    /// This address has had its checks for the hour.
    RateLimited,
    /// The server's general per-address limit, which passes within a minute.
    Busy,
}

/// Ask the server to connect back to `tcp_port` and send the UDP probe
/// carrying `nonce` to `udp_port`, on the address the request comes from.
pub async fn request_reachability(
    base_url: &str,
    tcp_port: u16,
    udp_port: u16,
    nonce: &[u8; 16],
) -> Result<Reachability, String> {
    require_https(base_url)?;
    let features = negotiate_server_features(base_url).await?;
    if !features.reachability {
        return Ok(Reachability::Unsupported);
    }
    let url = format!("{}/v4/reachability", base_url.trim_end_matches('/'));
    let answer = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let resp = ipv4_client(base_url)
            .await?
            .post(&url)
            .json(&serde_json::json!({
                "tcp_port": tcp_port,
                "udp_port": udp_port,
                "nonce": hex::encode(nonce),
            }))
            .send()
            .await
            .map_err(|e| format!("reachability: {e}"))?;
        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let refusal = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await.unwrap_or_default();
            return Ok(refusal_from(features.reachability_hourly_reason, &refusal));
        }
        if !resp.status().is_success() {
            return Err(format!("reachability: status {}", resp.status()));
        }
        serde_json::from_slice::<serde_json::Value>(&read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?)
            .map(|body| reachability_from(&body))
            .map_err(|e| format!("reachability bad body: {e}"))
    })
    .await
    .map_err(|_| "reachability timed out".to_string())??;
    Ok(answer)
}

/// A client for `base_url` that reaches it over IPv4 only. The server probes
/// the address a request comes from and declines an IPv6 one, since Ember
/// does not listen on IPv6; a dual-stack machine would otherwise often ask
/// over IPv6 and never be probed. Not cached: it serves one doctor run.
async fn ipv4_client(base_url: &str) -> Result<reqwest::Client, String> {
    let (_, host, addrs) = crate::security::validate_fetch_url(base_url)
        .await
        .map_err(|e| format!("rendezvous URL rejected: {e}"))?;
    let v4 = ipv4_only(&addrs);
    if v4.is_empty() {
        return Err("reachability: the server has no IPv4 address".to_string());
    }
    crate::security::build_pinned_client(&host, &v4)
        .map_err(|e| format!("failed to build hardened rendezvous HTTP client: {e}"))
}

fn ipv4_only(addrs: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
    addrs.iter().copied().filter(std::net::SocketAddr::is_ipv4).collect()
}

/// What a 429 from `/v4/reachability` means. A server that advertises
/// `reachability_hourly_reason` says `"reason": "hourly"` for its hourly probe
/// budget, and any other 429 from it is the general per-minute limit. One that
/// does not may refuse for the hour with no body at all, so every 429 from it
/// is the hourly budget.
fn refusal_from(hourly_reason_advertised: bool, body: &[u8]) -> Reachability {
    if !hourly_reason_advertised
        || serde_json::from_slice::<serde_json::Value>(body).is_ok_and(|v| v["reason"] == "hourly")
    {
        Reachability::RateLimited
    } else {
        Reachability::Busy
    }
}

fn reachability_from(body: &serde_json::Value) -> Reachability {
    let server_time = body["server_time"].as_i64().unwrap_or(0);
    // Servers from before the field probed every caller.
    if body["available"].as_bool() == Some(false) {
        return Reachability::Declined { server_time };
    }
    Reachability::Probed(ReachabilityAnswer {
        ip: body["ip"].as_str().unwrap_or_default().to_string(),
        tcp: body["tcp"].as_str().unwrap_or("timeout").to_string(),
        udp_sent: body["udp_sent"].as_bool() == Some(true),
        server_time,
    })
}

#[cfg(test)]
mod reachability_tests {
    use super::{refusal_from, Reachability};

    /// From a server that labels its hourly refusal, only that reads as
    /// "used up for the hour"; the general per-minute limit, which answers
    /// 429 with no body, is busy and passes.
    #[test]
    fn a_labelling_server_is_hourly_only_when_it_says_so() {
        assert_eq!(refusal_from(true, br#"{"reason":"hourly","server_time":1}"#), Reachability::RateLimited);
        assert_eq!(refusal_from(true, b""), Reachability::Busy);
        assert_eq!(refusal_from(true, b"Too Many Requests"), Reachability::Busy);
        assert_eq!(refusal_from(true, br#"{"reason":"general"}"#), Reachability::Busy);
    }

    /// A server that does not label its refusals may send the hourly one
    /// with no body, so any 429 from it is the hourly budget.
    #[test]
    fn an_unlabelling_server_is_hourly_whatever_its_429_says() {
        for body in [&b""[..], b"Too Many Requests", br#"{"reason":"general"}"#, br#"{"reason":"hourly"}"#] {
            assert_eq!(refusal_from(false, body), Reachability::RateLimited);
        }
    }

    /// The probe is asked for over IPv4 alone, whatever else the server's
    /// name resolves to.
    #[test]
    fn the_probe_request_is_pinned_to_ipv4_addresses() {
        let addrs: Vec<std::net::SocketAddr> = ["[2a09:8280:1::1]:443", "66.241.124.1:443", "[::1]:443", "1.2.3.4:443"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let v4 = super::ipv4_only(&addrs);
        assert_eq!(v4, vec![addrs[1], addrs[3]]);
        assert!(super::ipv4_only(&addrs[..1]).is_empty());
    }

    /// The shared client never races to IPv6 when the server has an IPv4
    /// address, and still reaches an IPv6-only server.
    #[test]
    fn the_rendezvous_client_is_pinned_to_ipv4_when_there_is_any() {
        let addrs: Vec<std::net::SocketAddr> = ["[2a09:8280:1::1]:443", "66.241.124.1:443", "[2a09:8280:1::2]:443"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        assert_eq!(super::rendezvous_pin(&addrs), vec![addrs[1]]);
        let v6_only = [addrs[0], addrs[2]];
        assert_eq!(super::rendezvous_pin(&v6_only), v6_only.to_vec());
    }
}

/// Whether the server holds sealed chat for offline friends.
pub async fn chat_mailbox_supported(base_url: &str) -> bool {
    negotiate_server_features(base_url)
        .await
        .is_ok_and(|features| features.chat_mailbox)
}

async fn chat_mailbox_post(
    base_url: &str,
    route: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, String> {
    require_https(base_url)?;
    let url = format!("{}{route}", base_url.trim_end_matches('/'));
    tokio::time::timeout(CHAT_MAILBOX_TIMEOUT, async {
        let resp = client(base_url)
            .await?
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("chat mailbox {route}: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("chat mailbox {route}: status {}", resp.status()));
        }
        serde_json::from_slice(&read_bounded_bytes(resp, MAX_CHAT_MAILBOX_RESPONSE_BYTES).await?)
            .map_err(|e| format!("chat mailbox {route} bad body: {e}"))
    })
    .await
    .map_err(|_| format!("chat mailbox {route} timed out"))?
}

/// Whether a [`chat_mailbox_put`] error is the server refusing the box, or
/// this sender's address, room for more (507), rather than being busy or
/// unreachable: other boxes may still take theirs.
pub fn chat_mailbox_full(error: &str) -> bool {
    error.contains(": status 507")
}

/// Leave a sealed entry in `mailbox`. Returns the id the server filed it
/// under, which deleting it again takes.
pub async fn chat_mailbox_put(
    base_url: &str,
    mailbox: &[u8; 32],
    blob: &[u8],
) -> Result<[u8; 16], String> {
    let body = chat_mailbox_post(
        base_url,
        "/v4/chat-mailbox/put",
        serde_json::json!({ "box": hex::encode(mailbox), "blob": hex::encode(blob) }),
    )
    .await?;
    let mut id = [0u8; 16];
    hex::decode_to_slice(body["id"].as_str().unwrap_or_default(), &mut id)
        .map_err(|_| "chat mailbox put: no entry id in the answer".to_string())?;
    Ok(id)
}

/// Entries waiting in any of `boxes`. Entries the server sends for a box not
/// asked for, or that do not decode, are dropped here.
pub async fn chat_mailbox_fetch(base_url: &str, boxes: &[[u8; 32]]) -> Result<ChatMailboxPage, String> {
    let body = chat_mailbox_post(
        base_url,
        "/v4/chat-mailbox/fetch",
        serde_json::json!({ "boxes": boxes.iter().map(hex::encode).collect::<Vec<_>>() }),
    )
    .await?;
    let mut page = ChatMailboxPage {
        items: Vec::new(),
        more: body["more"].as_bool() == Some(true),
    };
    for item in body["items"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let mut mailbox = [0u8; 32];
        let mut id = [0u8; 16];
        if hex::decode_to_slice(item["box"].as_str().unwrap_or_default(), &mut mailbox).is_err()
            || hex::decode_to_slice(item["id"].as_str().unwrap_or_default(), &mut id).is_err()
            || !boxes.contains(&mailbox)
        {
            continue;
        }
        let Ok(blob) = hex::decode(item["blob"].as_str().unwrap_or_default()) else {
            continue;
        };
        page.items.push(ChatMailboxItem { mailbox, id, blob });
    }
    Ok(page)
}

/// Remove collected entries from `mailbox`.
pub async fn chat_mailbox_delete(
    base_url: &str,
    mailbox: &[u8; 32],
    ids: &[[u8; 16]],
) -> Result<(), String> {
    chat_mailbox_post(
        base_url,
        "/v4/chat-mailbox/delete",
        serde_json::json!({
            "box": hex::encode(mailbox),
            "ids": ids.iter().map(hex::encode).collect::<Vec<_>>(),
        }),
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod chat_mailbox_tests {
    use super::chat_mailbox_full;

    #[test]
    fn only_a_refused_box_is_full() {
        let status = |code: reqwest::StatusCode| format!("chat mailbox /v4/chat-mailbox/put: status {code}");
        assert!(chat_mailbox_full(&status(reqwest::StatusCode::INSUFFICIENT_STORAGE)));
        assert!(!chat_mailbox_full(&status(reqwest::StatusCode::SERVICE_UNAVAILABLE)));
        assert!(!chat_mailbox_full(&status(reqwest::StatusCode::TOO_MANY_REQUESTS)));
        assert!(!chat_mailbox_full("chat mailbox /v4/chat-mailbox/put timed out"));
    }
}

/// Poll tickets addressed to this registered identity. The server never
/// returns a responder bearer token here; the client must explicitly accept a
/// known friend's offer first. The request contains only the responder's own
/// mailbox ID; sender identity and purpose remain inside the authenticated
/// encrypted envelope and are filtered locally.
pub async fn poll_friend_relay_tickets(
    base_url: &str,
    responder_ember_hash: &[u8; 16],
    secret_key: &[u8; 32],
) -> Result<FriendRelayTicketPollPage, String> {
    require_https(base_url)?;
    let responder_id = hashed_id(responder_ember_hash);
    let responder_raw = sha256_id_raw(responder_ember_hash);
    // Keep (nonce, ts) stable across a single logical poll attempt so a lost
    // HTTP response can be retried as an Idempotent read of the same mailbox
    // page instead of advancing the server cursor again.
    let ts = current_timestamp();
    let mut nonce_scope = Vec::with_capacity(b"poll".len() + responder_raw.len());
    nonce_scope.extend_from_slice(b"mailbox-v4");
    nonce_scope.extend_from_slice(&responder_raw);
    let nonce = stable_relay_ticket_read_nonce(secret_key, &nonce_scope);
    let signed = build_relay_mailbox_poll_msg(&responder_raw, &nonce, ts);
    let sig = sign_relay_ticket_message(secret_key, &signed);
    let url = format!("{}/v4/relay-mailbox/poll", base_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "responder_id": responder_id,
        "ts": ts,
        "nonce": hex::encode(nonce),
        "sig": hex::encode(sig.to_bytes()),
    });

    let mut last_error = None;
    for attempt in 0..2 {
        // Has to clear the DNS budget inside `validate_fetch_url`, which
        // `client` may spend on a cache miss. At one second it could not: on a
        // cold or slow resolver every attempt timed out before the request was
        // ever sent, so relay tickets were never received and nothing said so.
        // Still well inside the caller's 1 Hz cadence in the warm case, which
        // is now the common one.
        match tokio::time::timeout(FRIEND_RELAY_MAILBOX_POLL_TIMEOUT, async {
            let resp = client(base_url)
                .await?
                .post(&url)
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("relay ticket poll: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("relay ticket poll: status {}", resp.status()));
            }
            parse_friend_relay_mailbox_response(resp, responder_ember_hash, secret_key).await
        })
        .await
        {
            Ok(Ok(page)) => return Ok(page),
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => last_error = Some("friend relay mailbox poll timed out".to_string()),
        }
        if attempt == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    Err(last_error.unwrap_or_else(|| "relay ticket poll failed".to_string()))
}

/// A relay mailbox page: up to eight tickets whose envelopes the server takes
/// at up to 2 KiB each, hex-encoded. Read under [`MAX_RESPONSE_BYTES`], two
/// oversized offers anyone holding our intro capability can send made every
/// poll fail, real friends' tickets with it.
const MAX_RELAY_MAILBOX_RESPONSE_BYTES: usize = 48 * 1024;

async fn parse_friend_relay_mailbox_response(
    resp: reqwest::Response,
    responder_ember_hash: &[u8; 16],
    secret_key: &[u8; 32],
) -> Result<FriendRelayTicketPollPage, String> {
    let body: serde_json::Value =
        serde_json::from_slice(&read_bounded_bytes(resp, MAX_RELAY_MAILBOX_RESPONSE_BYTES).await?)
            .map_err(|e| format!("relay mailbox poll bad body: {e}"))?;
    let items = body["tickets"]
        .as_array()
        .ok_or_else(|| "relay mailbox poll missing tickets".to_string())?;
    let mut tickets = Vec::with_capacity(items.len());
    for item in items {
        let ticket_id = canonical_ticket_id(item["ticket_id"].as_str().unwrap_or_default())?;
        let mut capability = [0u8; 32];
        if hex::decode_to_slice(
            item["capability"].as_str().unwrap_or_default(),
            &mut capability,
        )
        .is_err()
        {
            continue;
        }
        let envelope = match hex::decode(item["envelope"].as_str().unwrap_or_default()) {
            Ok(envelope) => envelope,
            Err(_) => continue,
        };
        match decrypt_relay_mailbox_envelope(
            responder_ember_hash,
            secret_key,
            &capability,
            &ticket_id,
            &envelope,
        ) {
            Ok(offer) => {
                tickets.push(PendingFriendRelayTicket {
                    ticket_id,
                    initiator_id: offer.initiator_id,
                    channel_id: offer.channel_id,
                    feed_salt: offer.feed_salt,
                    introduction: offer.introduction,
                });
                continue;
            }
            Err(error) => {
                debug!("Ignoring unauthenticated relay mailbox item: {error}");
                continue;
            }
        };
    }
    Ok(FriendRelayTicketPollPage { tickets })
}

/// Accept a ticket after the caller has verified its initiator is a known
/// friend. This is the only endpoint that returns the responder role token.
pub async fn accept_friend_relay_ticket(
    base_url: &str,
    responder_ember_hash: &[u8; 16],
    ticket_id: &str,
    secret_key: &[u8; 32],
) -> Result<String, String> {
    require_https(base_url)?;
    let identity_id = hashed_id(responder_ember_hash);
    let identity_raw = sha256_id_raw(responder_ember_hash);
    let ticket_id = canonical_ticket_id(ticket_id)?;
    let ticket_raw = ticket_id_raw(&ticket_id)?;
    let ts = current_timestamp();
    let nonce = random_nonce();
    let signed = build_relay_ticket_action_msg(
        OP_RELAY_TICKET_ACCEPT,
        &identity_raw,
        &ticket_raw,
        &nonce,
        ts,
    );
    let sig = sign_relay_ticket_message(secret_key, &signed);
    let url = format!(
        "{}/v2/relay-tickets/{ticket_id}/accept",
        base_url.trim_end_matches('/')
    );
    let resp = client(base_url)
        .await?
        .post(&url)
        .json(&serde_json::json!({
            "identity_id": identity_id,
            "ts": ts,
            "nonce": hex::encode(nonce),
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|e| format!("relay ticket accept: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("relay ticket accept: status {}", resp.status()));
    }
    let body: serde_json::Value =
        serde_json::from_slice(&read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?)
            .map_err(|e| format!("relay ticket accept bad body: {e}"))?;
    let token = body["responder_token"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    validate_ticket_response_field(&token, "responder_token")?;
    Ok(token)
}

/// Read the offer state as its signed initiator. A client must wait for
/// `accepted` before using its one-time initiator token.
pub async fn friend_relay_ticket_accepted(
    base_url: &str,
    initiator_ember_hash: &[u8; 16],
    ticket_id: &str,
    secret_key: &[u8; 32],
) -> Result<bool, String> {
    require_https(base_url)?;
    let identity_id = hashed_id(initiator_ember_hash);
    let identity_raw = sha256_id_raw(initiator_ember_hash);
    let ticket_id = canonical_ticket_id(ticket_id)?;
    let ticket_raw = ticket_id_raw(&ticket_id)?;
    let ts = current_timestamp();
    let mut nonce_scope = Vec::with_capacity(b"status".len() + ticket_raw.len());
    nonce_scope.extend_from_slice(b"status");
    nonce_scope.extend_from_slice(&ticket_raw);
    let nonce = stable_relay_ticket_read_nonce(secret_key, &nonce_scope);
    let signed = build_relay_ticket_action_msg(
        OP_RELAY_TICKET_STATUS,
        &identity_raw,
        &ticket_raw,
        &nonce,
        ts,
    );
    let sig = sign_relay_ticket_message(secret_key, &signed);
    let url = format!(
        "{}/v2/relay-tickets/{ticket_id}/status",
        base_url.trim_end_matches('/')
    );
    let resp = client(base_url)
        .await?
        .post(&url)
        .json(&serde_json::json!({
            "identity_id": identity_id,
            "ts": ts,
            "nonce": hex::encode(nonce),
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|e| format!("relay ticket status: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("relay ticket status: status {}", resp.status()));
    }
    let body: serde_json::Value =
        serde_json::from_slice(&read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await?)
            .map_err(|e| format!("relay ticket status bad body: {e}"))?;
    match body["status"].as_str() {
        Some("accepted") => Ok(true),
        Some("offered") => Ok(false),
        _ => Err("relay ticket status response is invalid".to_string()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChannelRegistryError {
    Unavailable,
    Taken,
    Forbidden,
    Invalid,
    /// The room was renamed within the registry's rename interval.
    TooSoon,
    /// The server predates the operation (no such route).
    Unsupported,
}

fn map_registry_status(status: reqwest::StatusCode) -> ChannelRegistryError {
    if status == reqwest::StatusCode::CONFLICT {
        ChannelRegistryError::Taken
    } else if status == reqwest::StatusCode::TOO_EARLY {
        ChannelRegistryError::TooSoon
    } else if status == reqwest::StatusCode::FORBIDDEN {
        ChannelRegistryError::Forbidden
    } else if status == reqwest::StatusCode::BAD_REQUEST {
        ChannelRegistryError::Invalid
    } else {
        ChannelRegistryError::Unavailable
    }
}

fn build_channel_username_v4_msg(pubkey: &[u8; 32], name: &str, ts: i64) -> Vec<u8> {
    let mut message = Vec::with_capacity(RDV_V4_DOMAIN.len() + 1 + 32 + name.len() + 8);
    message.extend_from_slice(RDV_V4_DOMAIN);
    message.push(OP_CHANNEL_USERNAME_V4);
    message.extend_from_slice(pubkey);
    message.extend_from_slice(name.as_bytes());
    message.extend_from_slice(&ts.to_le_bytes());
    message
}

/// The key the registry files a channel name under: its
/// `normalize_channel_name`, which is [`strip_invisible`] then a full Unicode
/// lowercase. Two names with the same key are one name there, so a change
/// between them is a re-casing rather than a rename.
pub(crate) fn channel_name_registry_key(name: &str) -> String {
    strip_invisible(name).to_lowercase()
}

/// Mirror of the rendezvous server's `strip_invisible`, so the display string
/// this client signs is byte-identical to the one the server derives from the
/// same request and stores. The two must not drift: a mismatch makes the
/// signature fail to verify and the claim 403.
fn strip_invisible(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && *c != '\0' && is_not_bidi_or_zero_width(*c))
        .collect::<String>()
        .trim()
        .to_string()
}

fn is_not_bidi_or_zero_width(c: char) -> bool {
    !matches!(
        c,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'
            | '\u{202B}'
            | '\u{202C}'
            | '\u{202D}'
            | '\u{202E}'
            | '\u{2066}'
            | '\u{2067}'
            | '\u{2068}'
            | '\u{2069}'
            | '\u{FEFF}'
            | '\u{061C}'
            // Zl / Zp. Not `char::is_control()`, so nothing else removes them,
            // and a name pasted out of a PDF or word processor carries them.
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Channel-name claim that also commits to the display string the directory
/// publishes. See the server's `build_channel_name_display_v4_msg` for why the
/// normalised-only form was not enough.
fn build_channel_name_display_v4_msg(
    channel_id: &[u8; 16],
    pubkey: &[u8; 32],
    normalized: &str,
    display: &str,
    private: bool,
    ts: i64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        RDV_V4_DOMAIN.len() + 1 + 16 + 32 + 4 + normalized.len() + 4 + display.len() + 1 + 8,
    );
    message.extend_from_slice(RDV_V4_DOMAIN);
    message.push(OP_CHANNEL_NAME_DISPLAY_V4);
    message.extend_from_slice(channel_id);
    message.extend_from_slice(pubkey);
    message.extend_from_slice(&(normalized.len() as u32).to_le_bytes());
    message.extend_from_slice(normalized.as_bytes());
    message.extend_from_slice(&(display.len() as u32).to_le_bytes());
    message.extend_from_slice(display.as_bytes());
    message.push(u8::from(private));
    message.extend_from_slice(&ts.to_le_bytes());
    message
}

/// The pre-display channel-name claim. Kept only for the fallback in
/// [`claim_channel_name`] against a server that cannot verify the newer form.
fn build_channel_name_legacy_v4_msg(
    channel_id: &[u8; 16],
    pubkey: &[u8; 32],
    name: &str,
    private: bool,
    ts: i64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(RDV_V4_DOMAIN.len() + 1 + 16 + 32 + name.len() + 1 + 8);
    message.extend_from_slice(RDV_V4_DOMAIN);
    message.push(OP_CHANNEL_NAME_V4);
    message.extend_from_slice(channel_id);
    message.extend_from_slice(pubkey);
    message.extend_from_slice(name.as_bytes());
    message.push(u8::from(private));
    message.extend_from_slice(&ts.to_le_bytes());
    message
}

/// A rename: the display-committing claim's layout under its own opcode, so a
/// claim — which the owner loop re-sends on a timer — can never be read as one.
fn build_channel_rename_v4_msg(
    channel_id: &[u8; 16],
    pubkey: &[u8; 32],
    normalized: &str,
    display: &str,
    private: bool,
    ts: i64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(
        RDV_V4_DOMAIN.len() + 1 + 16 + 32 + 4 + normalized.len() + 4 + display.len() + 1 + 8,
    );
    message.extend_from_slice(RDV_V4_DOMAIN);
    message.push(OP_CHANNEL_RENAME_V4);
    message.extend_from_slice(channel_id);
    message.extend_from_slice(pubkey);
    message.extend_from_slice(&(normalized.len() as u32).to_le_bytes());
    message.extend_from_slice(normalized.as_bytes());
    message.extend_from_slice(&(display.len() as u32).to_le_bytes());
    message.extend_from_slice(display.as_bytes());
    message.push(u8::from(private));
    message.extend_from_slice(&ts.to_le_bytes());
    message
}

fn build_channel_delete_v4_msg(channel_id: &[u8; 16], pubkey: &[u8; 32], ts: i64) -> Vec<u8> {
    let mut message = Vec::with_capacity(RDV_V4_DOMAIN.len() + 1 + 16 + 32 + 8);
    message.extend_from_slice(RDV_V4_DOMAIN);
    message.push(OP_CHANNEL_DELETE_V4);
    message.extend_from_slice(channel_id);
    message.extend_from_slice(pubkey);
    message.extend_from_slice(&ts.to_le_bytes());
    message
}

fn build_channel_nominee_v4_msg(
    channel_id: &[u8; 16],
    pubkey: &[u8; 32],
    nominee: &[u8; 32],
    claim_after_days: u32,
    ts: i64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(RDV_V4_DOMAIN.len() + 1 + 16 + 32 + 32 + 4 + 8);
    message.extend_from_slice(RDV_V4_DOMAIN);
    message.push(OP_CHANNEL_NOMINEE_V4);
    message.extend_from_slice(channel_id);
    message.extend_from_slice(pubkey);
    message.extend_from_slice(nominee);
    message.extend_from_slice(&claim_after_days.to_le_bytes());
    message.extend_from_slice(&ts.to_le_bytes());
    message
}

fn build_channel_handover_v4_msg(
    old_channel_id: &[u8; 16],
    new_channel_id: &[u8; 16],
    new_pubkey: &[u8; 32],
    signer: &[u8; 32],
    ts: i64,
) -> Vec<u8> {
    let mut message = Vec::with_capacity(RDV_V4_DOMAIN.len() + 1 + 16 + 16 + 32 + 32 + 8);
    message.extend_from_slice(RDV_V4_DOMAIN);
    message.push(OP_CHANNEL_HANDOVER_V4);
    message.extend_from_slice(old_channel_id);
    message.extend_from_slice(new_channel_id);
    message.extend_from_slice(new_pubkey);
    message.extend_from_slice(signer);
    message.extend_from_slice(&ts.to_le_bytes());
    message
}

/// Tell the registry who may inherit this room's name if we stop refreshing it.
/// Signed with the **channel** key. `nominee` of `None` withdraws.
pub(crate) async fn register_channel_nominee(
    base_url: &str,
    channel_id: &[u8; 16],
    pubkey: &[u8; 32],
    secret: &[u8; 32],
    nominee: Option<&[u8; 32]>,
    claim_after_days: u32,
) -> Result<(), ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    use ed25519_dalek::Signer;
    let ts = current_timestamp();
    let nominee_bytes = nominee.copied().unwrap_or([0u8; 32]);
    let days = if nominee.is_some() { claim_after_days } else { 0 };
    let signed =
        build_channel_nominee_v4_msg(channel_id, pubkey, &nominee_bytes, days, ts);
    let sig = signing_key_from_secret(secret).sign(&signed);
    let resp = client(base_url)
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?
        .post(format!(
            "{}/v4/channels/nominee",
            base_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "channel_id": hex::encode(channel_id),
            "pubkey": hex::encode(pubkey),
            "nominee": nominee.map(hex::encode).unwrap_or_default(),
            "claim_after_days": days,
            "ts": ts,
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?;
    if resp.status().is_success() {
        let _ = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await;
        return Ok(());
    }
    Err(map_registry_status(resp.status()))
}

/// Move a room's registry name onto its successor room.
///
/// `signer_secret` is the **old channel** key for an explicit transfer, or the
/// nominee's **user** key for a takeover — the server applies the matching rule
/// and only lets the nominee through once the owner's claim has gone stale.
pub(crate) async fn handover_channel_name(
    base_url: &str,
    old_channel_id: &[u8; 16],
    new_channel_id: &[u8; 16],
    new_pubkey: &[u8; 32],
    signer_pubkey: &[u8; 32],
    signer_secret: &[u8; 32],
) -> Result<(), ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    use ed25519_dalek::Signer;
    let ts = current_timestamp();
    let signed = build_channel_handover_v4_msg(
        old_channel_id,
        new_channel_id,
        new_pubkey,
        signer_pubkey,
        ts,
    );
    let sig = signing_key_from_secret(signer_secret).sign(&signed);
    let resp = client(base_url)
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?
        .post(format!(
            "{}/v4/channels/handover",
            base_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "old_channel_id": hex::encode(old_channel_id),
            "new_channel_id": hex::encode(new_channel_id),
            "new_pubkey": hex::encode(new_pubkey),
            "signer": hex::encode(signer_pubkey),
            "ts": ts,
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?;
    if resp.status().is_success() {
        let _ = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await;
        return Ok(());
    }
    Err(map_registry_status(resp.status()))
}

/// Claim or rename this device's Channel username. `name` must already be the
/// normalised lowercase form the server stores.
pub(crate) async fn claim_channel_username(
    base_url: &str,
    pubkey: &[u8; 32],
    secret: &[u8; 32],
    name: &str,
) -> Result<(), ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    use ed25519_dalek::Signer;
    let ts = current_timestamp();
    let signed = build_channel_username_v4_msg(pubkey, name, ts);
    let sig = signing_key_from_secret(secret).sign(&signed);
    let resp = client(base_url)
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?
        .post(format!(
            "{}/v4/channels/username",
            base_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "pubkey": hex::encode(pubkey),
            "name": name,
            "ts": ts,
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?;
    if resp.status().is_success() {
        let _ = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await;
        return Ok(());
    }
    Err(map_registry_status(resp.status()))
}

/// Claim a unique channel name with the **channel** key.
pub(crate) async fn claim_channel_name(
    base_url: &str,
    channel_id: &[u8; 16],
    pubkey: &[u8; 32],
    secret: &[u8; 32],
    name: &str,
    private: bool,
) -> Result<(), ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    use ed25519_dalek::Signer;
    let ts = current_timestamp();
    // The server derives both of these from the `name` field below, so they
    // have to be computed the same way here: the key it will file the claim
    // under, and the display string it will publish. Signing only the former
    // left the published bytes uncovered by any signature.
    let display = strip_invisible(name);
    let signed_name = channel_name_registry_key(name);
    let key = signing_key_from_secret(secret);

    let post = |signed: Vec<u8>| {
        let sig = key.sign(&signed);
        async move {
            client(base_url)
                .await
                .map_err(|_| ChannelRegistryError::Unavailable)?
                .post(format!(
                    "{}/v4/channels/name",
                    base_url.trim_end_matches('/')
                ))
                .json(&serde_json::json!({
                    "channel_id": hex::encode(channel_id),
                    "pubkey": hex::encode(pubkey),
                    "name": name,
                    "private": private,
                    "ts": ts,
                    "sig": hex::encode(sig.to_bytes()),
                }))
                .send()
                .await
                .map_err(|_| ChannelRegistryError::Unavailable)
        }
    };

    let resp = post(build_channel_name_display_v4_msg(
        channel_id,
        pubkey,
        &signed_name,
        &display,
        private,
        ts,
    ))
    .await?;
    if resp.status().is_success() {
        let _ = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await;
        return Ok(());
    }
    // A rendezvous server that predates the display-committing message cannot
    // verify it and answers 403. Fall back to the legacy form so a client that
    // upgrades ahead of its server can still claim a name — at the cost, on
    // that server only, of the name being published in its normalised form.
    if resp.status() == reqwest::StatusCode::FORBIDDEN {
        let _ = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await;
        let legacy = post(build_channel_name_legacy_v4_msg(
            channel_id,
            pubkey,
            &signed_name,
            private,
            ts,
        ))
        .await?;
        if legacy.status().is_success() {
            let _ = read_bounded_bytes(legacy, MAX_RESPONSE_BYTES).await;
            return Ok(());
        }
        return Err(map_registry_status(legacy.status()));
    }
    Err(map_registry_status(resp.status()))
}

/// Rename a room's registry name with the **channel** key.
///
/// A claim for a different name is refused outright, so this is the only way
/// a room's name changes. Asking for the name the room already holds is a
/// refresh there, which makes a retry after a lost answer safe.
pub(crate) async fn rename_channel_name(
    base_url: &str,
    channel_id: &[u8; 16],
    pubkey: &[u8; 32],
    secret: &[u8; 32],
    name: &str,
    private: bool,
) -> Result<(), ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    use ed25519_dalek::Signer;
    let ts = current_timestamp();
    let display = strip_invisible(name);
    let signed = build_channel_rename_v4_msg(
        channel_id,
        pubkey,
        &channel_name_registry_key(name),
        &display,
        private,
        ts,
    );
    let sig = signing_key_from_secret(secret).sign(&signed);
    let resp = client(base_url)
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?
        .post(format!(
            "{}/v4/channels/rename",
            base_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "channel_id": hex::encode(channel_id),
            "pubkey": hex::encode(pubkey),
            "name": name,
            "private": private,
            "ts": ts,
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?;
    let status = resp.status();
    let _ = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await;
    if status.is_success() {
        return Ok(());
    }
    Err(map_rename_status(status))
}

/// A server that predates `/v4/channels/rename` has no such route: axum
/// answers 404, or 405 behind a proxy that matches the path prefix.
fn map_rename_status(status: reqwest::StatusCode) -> ChannelRegistryError {
    if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::METHOD_NOT_ALLOWED {
        ChannelRegistryError::Unsupported
    } else {
        map_registry_status(status)
    }
}

/// Tombstone a room. Signed with the **channel** key so the server cannot
/// invent deletes.
pub(crate) async fn delete_channel_registry(
    base_url: &str,
    channel_id: &[u8; 16],
    pubkey: &[u8; 32],
    secret: &[u8; 32],
) -> Result<(), ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    use ed25519_dalek::Signer;
    let ts = current_timestamp();
    let signed = build_channel_delete_v4_msg(channel_id, pubkey, ts);
    let sig = signing_key_from_secret(secret).sign(&signed);
    let resp = client(base_url)
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?
        .post(format!(
            "{}/v4/channels/delete",
            base_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "channel_id": hex::encode(channel_id),
            "pubkey": hex::encode(pubkey),
            "ts": ts,
            "sig": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?;
    if resp.status().is_success() {
        let _ = read_bounded_bytes(resp, MAX_RESPONSE_BYTES).await;
        return Ok(());
    }
    Err(map_registry_status(resp.status()))
}

#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct DirectoryChannel {
    pub channel_id: String,
    pub pubkey: String,
    pub name: String,
}

/// Pages of `/v4/channels/directory` followed per browse. The cursor comes
/// from the server, so both this and [`MAX_DIRECTORY_ROOMS`] bound what a
/// hostile one can make a single Discover download and hold.
const MAX_DIRECTORY_PAGES: usize = 10;
const MAX_DIRECTORY_ROOMS: usize = 5_000;
/// Longest cursor echoed back to the server; anything longer is not one of
/// ours and ends the walk.
const MAX_DIRECTORY_CURSOR_LEN: usize = 256;

#[derive(Debug, Default)]
struct DirectoryPage {
    channels: Vec<DirectoryChannel>,
    next_cursor: Option<String>,
}

fn parse_directory_page(bytes: &[u8]) -> Result<DirectoryPage, ChannelRegistryError> {
    let body: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| ChannelRegistryError::Unavailable)?;
    let channels = match body.get("channels") {
        Some(list) => serde_json::from_value(list.clone())
            .map_err(|_| ChannelRegistryError::Unavailable)?,
        None => Vec::new(),
    };
    // `next` is the `/v4/channels/deleted` spelling; accept either so the
    // client does not care which one the server settled on.
    let next_cursor = body
        .get("next_cursor")
        .or_else(|| body.get("next"))
        .and_then(|v| v.as_str())
        .filter(|c| !c.is_empty() && c.len() <= MAX_DIRECTORY_CURSOR_LEN)
        .map(str::to_owned);
    Ok(DirectoryPage {
        channels,
        next_cursor,
    })
}

/// Follow directory cursors until the server stops offering one, a bound is
/// hit, or the server misbehaves.
///
/// Only the first page is load-bearing: once rooms are in hand, a later page
/// failing or timing out returns what was gathered rather than throwing it
/// away, since Discover merges DHT results on top either way.
async fn walk_directory_pages<F, Fut>(mut fetch_page: F) -> Result<Vec<DirectoryChannel>, ChannelRegistryError>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: std::future::Future<Output = Result<DirectoryPage, ChannelRegistryError>>,
{
    let mut out: Vec<DirectoryChannel> = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    let mut seen_cursors = std::collections::HashSet::new();
    let mut cursor: Option<String> = None;
    for page_index in 0..MAX_DIRECTORY_PAGES {
        let page = match fetch_page(cursor.clone()).await {
            Ok(page) => page,
            Err(error) if page_index == 0 => return Err(error),
            Err(_) => break,
        };
        let page_was_empty = page.channels.is_empty();
        for listing in page.channels {
            if out.len() >= MAX_DIRECTORY_ROOMS {
                return Ok(out);
            }
            if seen_ids.insert(listing.channel_id.to_ascii_lowercase()) {
                out.push(listing);
            }
        }
        match page.next_cursor {
            // A repeated cursor or an empty page with a cursor would otherwise
            // spin us to the page bound re-downloading the same rows.
            Some(next) if !page_was_empty && seen_cursors.insert(next.clone()) => {
                cursor = Some(next);
            }
            _ => break,
        }
    }
    Ok(out)
}

/// Fetch the public directory, following pages until `budget` runs out.
///
/// The budget covers the whole walk, not each page, so a paged directory costs
/// Discover no more wall-clock than the single-page one did.
pub(crate) async fn fetch_channel_directory(
    base_url: &str,
    budget: std::time::Duration,
) -> Result<Vec<DirectoryChannel>, ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    let deadline = tokio::time::Instant::now() + budget;
    let url = reqwest::Url::parse(&format!(
        "{}/v4/channels/directory",
        base_url.trim_end_matches('/')
    ))
    .map_err(|_| ChannelRegistryError::Unavailable)?;
    let http = tokio::time::timeout_at(deadline, client(base_url))
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?
        .map_err(|_| ChannelRegistryError::Unavailable)?;
    walk_directory_pages(|cursor| {
        let mut page_url = url.clone();
        if let Some(cursor) = cursor.as_deref() {
            // Percent-encoded, so a hostile cursor cannot smuggle in extra
            // query parameters.
            page_url.query_pairs_mut().append_pair("cursor", cursor);
        }
        let request = http.get(page_url);
        async move {
            tokio::time::timeout_at(deadline, async move {
                let resp = request
                    .send()
                    .await
                    .map_err(|_| ChannelRegistryError::Unavailable)?;
                if !resp.status().is_success() {
                    return Err(map_registry_status(resp.status()));
                }
                let bytes = read_bounded_bytes(resp, MAX_DIRECTORY_RESPONSE_BYTES)
                    .await
                    .map_err(|_| ChannelRegistryError::Unavailable)?;
                parse_directory_page(&bytes)
            })
            .await
            .map_err(|_| ChannelRegistryError::Unavailable)?
        }
    })
    .await
}

/// Pages of `/v4/channels/deleted` this will follow before giving up.
///
/// The server hands back at most 2,000 ids per page and caps its tombstone set
/// at 100,000, so 50 pages covers a full registry. The bound matters because
/// the cursor comes from the server: a misbehaving or hostile one could
/// otherwise keep answering with a full page and a fresh cursor forever.
const MAX_DELETED_ID_PAGES: usize = 50;

/// The registry's deleted rooms, as far as [`MAX_DELETED_ID_PAGES`] reaches.
/// Enough to hide rooms from Discover or refuse a join.
pub(crate) async fn fetch_deleted_channel_ids(
    base_url: &str,
) -> Result<Vec<String>, ChannelRegistryError> {
    fetch_deleted_channel_id_pages(base_url).await.map(|(ids, _)| ids)
}

/// [`fetch_deleted_channel_ids`], refused when the page bound cut it short.
///
/// For owned-room recovery, which puts back any room the list lacks: deleting
/// a room that holds a name is tombstoned past the registry's cap, so a full
/// registry can run past what the bound reaches.
pub(crate) async fn fetch_complete_deleted_channel_ids(
    base_url: &str,
) -> Result<Vec<String>, ChannelRegistryError> {
    match fetch_deleted_channel_id_pages(base_url).await? {
        (ids, true) => Ok(ids),
        (_, false) => Err(ChannelRegistryError::Unavailable),
    }
}

/// The ids, and whether the server said they were all of them.
pub(crate) async fn fetch_deleted_channel_id_pages(
    base_url: &str,
) -> Result<(Vec<String>, bool), ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    let base = base_url.trim_end_matches('/');
    let http = client(base_url)
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?;
    let mut out: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;

    for _ in 0..MAX_DELETED_ID_PAGES {
        let url = match &cursor {
            Some(after) => format!(
                "{base}/v4/channels/deleted?after={}",
                urlencoding_hex(after)
            ),
            None => format!("{base}/v4/channels/deleted"),
        };
        let resp = http
            .get(url)
            .send()
            .await
            .map_err(|_| ChannelRegistryError::Unavailable)?;
        if !resp.status().is_success() {
            return Err(map_registry_status(resp.status()));
        }
        let body: serde_json::Value = serde_json::from_slice(
            &read_bounded_bytes(resp, MAX_DIRECTORY_RESPONSE_BYTES)
                .await
                .map_err(|_| ChannelRegistryError::Unavailable)?,
        )
        .map_err(|_| ChannelRegistryError::Unavailable)?;
        let Some(list) = body.get("ids") else {
            return Ok((out, true));
        };
        let page: Vec<String> = serde_json::from_value(list.clone())
            .map_err(|_| ChannelRegistryError::Unavailable)?;
        let page_was_empty = page.is_empty();
        out.extend(page);
        // A server that predates paging sends no `next` and the loop ends on
        // the first pass, exactly as before.
        let next = body
            .get("next")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .filter(|next| !next.is_empty());
        match next {
            // Refuse to walk backwards or in place: the cursor must advance, or
            // a server answering with a constant `next` would loop us until the
            // page bound.
            Some(next) if !page_was_empty && cursor.as_deref().is_none_or(|c| next.as_str() > c) => {
                cursor = Some(next);
            }
            _ => return Ok((out, true)),
        }
    }
    Ok((out, false))
}

/// An owner's signed delete of a room, as the registry keeps it with the
/// room's tombstone. Not to be believed until [`delete_proof_valid`] says so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeleteProof {
    pub(crate) channel_id: [u8; 16],
    pub(crate) pubkey: [u8; 32],
    pub(crate) ts: i64,
    pub(crate) sig: [u8; 64],
}

/// Pages of `/v4/channels/deleted/proofs` followed. The server serves 500 a
/// page, so this reaches 50,000 deleted rooms; past it, a room is left marked
/// deleted rather than removed.
const MAX_DELETE_PROOF_PAGES: usize = 100;

/// Whether `proof` is the room's own key deleting the room: the key is the one
/// the room's id is the hash of, and it signed the delete request.
pub(crate) fn delete_proof_valid(proof: &DeleteProof) -> bool {
    if crate::network::ember::channel::channel_id_from_pubkey(&proof.pubkey) != proof.channel_id {
        return false;
    }
    let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&proof.pubkey) else {
        return false;
    };
    let signed = build_channel_delete_v4_msg(&proof.channel_id, &proof.pubkey, proof.ts);
    key.verify_strict(&signed, &ed25519_dalek::Signature::from_bytes(&proof.sig))
        .is_ok()
}

fn parse_delete_proof(entry: &serde_json::Value) -> Option<DeleteProof> {
    let mut channel_id = [0u8; 16];
    hex::decode_to_slice(entry.get("channel_id")?.as_str()?, &mut channel_id).ok()?;
    let mut pubkey = [0u8; 32];
    hex::decode_to_slice(entry.get("pubkey")?.as_str()?, &mut pubkey).ok()?;
    let mut sig = [0u8; 64];
    hex::decode_to_slice(entry.get("sig")?.as_str()?, &mut sig).ok()?;
    Some(DeleteProof {
        channel_id,
        pubkey,
        ts: entry.get("ts")?.as_i64()?,
        sig,
    })
}

/// Every signed delete the registry keeps, as far as
/// [`MAX_DELETE_PROOF_PAGES`] reaches. Whole pages, never a lookup by id:
/// asking for the rooms this device was in would tell the server which they
/// are. A server that predates proofs answers 404, which reads as none.
pub(crate) async fn fetch_delete_proofs(base_url: &str) -> Result<Vec<DeleteProof>, ChannelRegistryError> {
    require_https(base_url).map_err(|_| ChannelRegistryError::Unavailable)?;
    let base = base_url.trim_end_matches('/');
    let http = client(base_url)
        .await
        .map_err(|_| ChannelRegistryError::Unavailable)?;
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_DELETE_PROOF_PAGES {
        let url = match &cursor {
            Some(after) => format!("{base}/v4/channels/deleted/proofs?after={}", urlencoding_hex(after)),
            None => format!("{base}/v4/channels/deleted/proofs"),
        };
        let resp = http
            .get(url)
            .send()
            .await
            .map_err(|_| ChannelRegistryError::Unavailable)?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(out);
        }
        if !resp.status().is_success() {
            return Err(map_registry_status(resp.status()));
        }
        let body: serde_json::Value = serde_json::from_slice(
            &read_bounded_bytes(resp, MAX_DIRECTORY_RESPONSE_BYTES)
                .await
                .map_err(|_| ChannelRegistryError::Unavailable)?,
        )
        .map_err(|_| ChannelRegistryError::Unavailable)?;
        let Some(page) = body.get("proofs").and_then(|v| v.as_array()) else {
            return Ok(out);
        };
        let page_was_empty = page.is_empty();
        out.extend(page.iter().filter_map(parse_delete_proof));
        let next = body
            .get("next")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .filter(|next| !next.is_empty());
        match next {
            Some(next) if !page_was_empty && cursor.as_deref().is_none_or(|c| next.as_str() > c) => {
                cursor = Some(next);
            }
            _ => return Ok(out),
        }
    }
    Ok(out)
}

/// Percent-encode a cursor for use in a query string.
///
/// The server only ever emits lowercase hex ids and rejects anything else, so
/// in practice nothing needs escaping — this exists so a malformed cursor from
/// a hostile server cannot inject additional query parameters into the next
/// request we build from it.
fn urlencoding_hex(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(64)
        .collect()
}

#[cfg(test)]
mod relay_ticket_tests {
    use super::*;

    /// Run [`with_previous_epoch_on_403`] against a server answering `answers`
    /// in turn, and report the epochs it was asked under.
    async fn offer_against(
        answers: Vec<Result<&'static str, reqwest::StatusCode>>,
    ) -> (Result<&'static str, String>, Vec<i64>) {
        let answers = std::sync::Mutex::new(std::collections::VecDeque::from(answers));
        let asked = std::sync::Mutex::new(Vec::new());
        let result = with_previous_epoch_on_403(100, "relay ticket offer", |epoch| {
            asked.lock().unwrap().push(epoch);
            let answer = answers.lock().unwrap().pop_front().expect("asked past the last answer");
            async move { Ok(answer) }
        })
        .await;
        (result, asked.into_inner().unwrap())
    }

    /// For up to a heartbeat after a rollover the server holds only the
    /// responder's previous-epoch capability, so a 403 is tried once more
    /// under it, and nothing else is retried.
    #[tokio::test]
    async fn a_relay_offer_refused_with_403_is_retried_once_under_the_previous_epoch() {
        let (result, asked) = offer_against(vec![Ok("ticket")]).await;
        assert_eq!((result, asked), (Ok("ticket"), vec![100]));

        let (result, asked) =
            offer_against(vec![Err(reqwest::StatusCode::FORBIDDEN), Ok("ticket")]).await;
        assert_eq!((result, asked), (Ok("ticket"), vec![100, 99]));

        let forbidden = reqwest::StatusCode::FORBIDDEN;
        let (result, asked) = offer_against(vec![Err(forbidden), Err(forbidden)]).await;
        assert_eq!(result, Err("relay ticket offer: status 403 Forbidden".to_string()));
        assert_eq!(asked, vec![100, 99], "two epochs, then it gives up");

        let (result, asked) = offer_against(vec![Err(reqwest::StatusCode::CONFLICT)]).await;
        assert_eq!(result, Err("relay ticket offer: status 409 Conflict".to_string()));
        assert_eq!(asked, vec![100], "only a capability refusal is worth another epoch");

        let (result, asked) = offer_against(vec![
            Err(forbidden),
            Err(reqwest::StatusCode::TOO_MANY_REQUESTS),
        ])
        .await;
        assert_eq!(result, Err("relay ticket offer: status 429 Too Many Requests".to_string()));
        assert_eq!(asked, vec![100, 99]);
    }

    /// This mirrors the rendezvous server's `strip_invisible`, and a
    /// divergence is silent and total: the client signs over a string the
    /// server never derives, so the claim 403s on the new message, 403s again
    /// on the legacy fallback, and the user sees no reason why. U+2028/U+2029
    /// are the easy ones to miss — they are `Zl`/`Zp`, not `is_control()`, so
    /// only the explicit list removes them, and they ride in on text pasted
    /// from a PDF or word processor.
    #[test]
    fn the_invisible_char_filter_matches_the_rendezvous_server() {
        for c in [
            '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}',
            '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
            '\u{FEFF}', '\u{061C}', '\u{2028}', '\u{2029}',
        ] {
            assert_eq!(
                strip_invisible(&format!("Lo{c}bby")),
                "Lobby",
                "U+{:04X} must be stripped exactly as the server strips it",
                c as u32
            );
        }
        // Ordinary text, including non-Latin, is untouched.
        assert_eq!(strip_invisible("  Lobby  "), "Lobby");
        assert_eq!(strip_invisible("ロビー"), "ロビー");
    }

    /// The server lowercases the whole of Unicode, not just ASCII, so names
    /// differing only in non-ASCII case are one registry name.
    #[test]
    fn the_registry_key_folds_case_like_the_server() {
        assert_eq!(channel_name_registry_key(" Ca\u{200B}FÉ "), "café");
        assert_eq!(channel_name_registry_key("ΛΌΜΠΙ"), channel_name_registry_key("λόμπι"));
        assert_ne!(channel_name_registry_key("Lobby"), channel_name_registry_key("Lοbby"));
    }

    #[test]
    fn a_missing_rename_route_reads_as_an_old_server() {
        assert_eq!(
            map_rename_status(reqwest::StatusCode::NOT_FOUND),
            ChannelRegistryError::Unsupported
        );
        assert_eq!(
            map_rename_status(reqwest::StatusCode::METHOD_NOT_ALLOWED),
            ChannelRegistryError::Unsupported
        );
        assert_eq!(map_rename_status(reqwest::StatusCode::TOO_EARLY), ChannelRegistryError::TooSoon);
        assert_eq!(map_rename_status(reqwest::StatusCode::CONFLICT), ChannelRegistryError::Taken);
    }

    #[test]
    fn current_privacy_operation_codes_are_stable() {
        assert_eq!(OP_RELAY_TICKET_ACCEPT, 0x09);
        assert_eq!(OP_RELAY_TICKET_STATUS, 0x0a);
        assert_eq!(OP_CAPABILITY_REGISTER, 0x0c);
        assert_eq!(OP_CAPABILITY_LOOKUP, 0x0d);
        assert_eq!(OP_RELAY_MAILBOX_OFFER, 0x0e);
        assert_eq!(OP_RELAY_MAILBOX_POLL, 0x0f);
        assert_eq!(OP_IDENTITY_LOOKUP_V4, 0x20);
        assert_eq!(OP_CAPABILITY_REGISTER_V4, 0x21);
        assert_eq!(OP_CAPABILITY_LOOKUP_V4, 0x22);
        assert_eq!(OP_CHANNEL_USERNAME_V4, 0x26);
        assert_eq!(OP_CHANNEL_NAME_V4, 0x27);
        assert_eq!(OP_CHANNEL_DELETE_V4, 0x28);
        assert_eq!(OP_CHANNEL_NOMINEE_V4, 0x29);
        assert_eq!(OP_CHANNEL_HANDOVER_V4, 0x2a);
        assert_eq!(OP_CHANNEL_NAME_DISPLAY_V4, 0x2b);
        assert_eq!(OP_CHANNEL_RENAME_V4, 0x2c);
    }

    #[test]
    fn signed_ip_encoding_prefixes_family_tag() {
        let v4 = encode_signed_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
        assert_eq!(v4, vec![SIGNED_IP_V4, 203, 0, 113, 10]);
    }

    #[test]
    fn legacy_and_v4_presence_payload_vectors_are_unambiguous() {
        let capability = [1; 32];
        let pubkey = [2; 32];
        let peer = [3; 32];
        let legacy =
            build_capability_register_v3_msg(&capability, 7, 4662, [8, 8, 4, 4], &pubkey, &peer, 9);
        let v4 = build_capability_register_v4_msg(
            &capability,
            7,
            4662,
            &[SIGNED_IP_V4, 8, 8, 4, 4],
            &pubkey,
            &peer,
            9,
        );
        assert_eq!(&legacy[..RDV_DOMAIN.len()], RDV_DOMAIN);
        assert_eq!(legacy[RDV_DOMAIN.len()], OP_CAPABILITY_REGISTER);
        assert_eq!(&v4[..RDV_V4_DOMAIN.len()], RDV_V4_DOMAIN);
        assert_eq!(v4[RDV_V4_DOMAIN.len()], OP_CAPABILITY_REGISTER_V4);
        assert_eq!(legacy.len() + 1, v4.len());
        assert_ne!(legacy, v4);
    }

    #[test]
    fn new_client_falls_back_only_for_explicit_unsupported_version() {
        for status in [
            reqwest::StatusCode::NOT_FOUND,
            reqwest::StatusCode::METHOD_NOT_ALLOWED,
            reqwest::StatusCode::GONE,
            reqwest::StatusCode::NOT_IMPLEMENTED,
            reqwest::StatusCode::UPGRADE_REQUIRED,
        ] {
            assert!(explicit_version_unsupported(status));
        }
        assert!(!explicit_version_unsupported(
            reqwest::StatusCode::FORBIDDEN
        ));
        assert!(!explicit_version_unsupported(
            reqwest::StatusCode::UNAUTHORIZED
        ));
        assert!(!explicit_version_unsupported(
            reqwest::StatusCode::TOO_MANY_REQUESTS
        ));
    }

    fn v4_servers_test_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ember-rdv-v4-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_server_seen_on_v4_survives_a_restart_and_is_never_downgraded() {
        let dir = v4_servers_test_dir("restart");
        let path = dir.join(V4_SERVERS_FILE);
        let mut servers = std::collections::BTreeSet::new();
        servers.insert(v4_server_key("https://rdv.example.org/"));
        save_v4_servers(&path, &servers).unwrap();

        let reloaded = load_v4_servers(&path);
        assert!(!legacy_fallback_allowed(&reloaded, "https://rdv.example.org"));
        assert!(!legacy_fallback_allowed(&reloaded, " HTTPS://RDV.example.org/ "));
        assert!(
            legacy_fallback_allowed(&reloaded, "https://old-rdv.example.org"),
            "a server never seen on v4 keeps legacy v3"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_missing_or_damaged_v4_server_list_allows_legacy_v3() {
        let dir = v4_servers_test_dir("damaged");
        let path = dir.join(V4_SERVERS_FILE);
        assert!(load_v4_servers(&path).is_empty());

        std::fs::write(&path, b"{not json").unwrap();
        assert!(load_v4_servers(&path).is_empty());

        let oversized = vec![b' '; MAX_V4_SERVERS_FILE_BYTES as usize + 1];
        std::fs::write(&path, oversized).unwrap();
        assert!(load_v4_servers(&path).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_outer_poll_timeout_covers_both_mailbox_attempts() {
        assert!(FRIEND_RELAY_TICKET_POLL_TIMEOUT > FRIEND_RELAY_MAILBOX_POLL_TIMEOUT * 2);
    }

    #[test]
    fn responder_poll_has_multiple_attempts_inside_initiator_wait() {
        assert!(
            FRIEND_RELAY_TICKET_RESPONDER_POLL_INTERVAL + FRIEND_RELAY_TICKET_POLL_TIMEOUT
                < FRIEND_RELAY_TICKET_INITIATOR_WAIT
        );
    }

    #[test]
    fn canonical_ticket_ids_have_one_textual_form() {
        let lower = "ab".repeat(32);
        let upper = lower.to_ascii_uppercase();
        assert_eq!(canonical_ticket_id(&upper).unwrap(), lower);
        assert!(canonical_ticket_id("not-a-ticket").is_err());
    }

    #[test]
    fn ticket_read_nonces_are_stable_and_scope_bound() {
        let secret = [7u8; 32];
        let poll = stable_relay_ticket_read_nonce(&secret, b"poll-scope");
        assert_eq!(poll, stable_relay_ticket_read_nonce(&secret, b"poll-scope"));
        assert_ne!(
            poll,
            stable_relay_ticket_read_nonce(&secret, b"status-scope")
        );
    }

    #[test]
    fn mailbox_poll_signature_binds_only_responder_nonce_and_time() {
        let responder = [1u8; 32];
        let nonce = [4u8; 16];
        let first = build_relay_mailbox_poll_msg(&responder, &nonce, 5);
        assert_ne!(first, build_relay_mailbox_poll_msg(&[2u8; 32], &nonce, 5));
        assert_ne!(
            first,
            build_relay_mailbox_poll_msg(&responder, &[5u8; 16], 5)
        );
        assert_ne!(first, build_relay_mailbox_poll_msg(&responder, &nonce, 6));
    }

    #[test]
    fn transient_ticket_read_statuses_are_retryable() {
        assert!(is_transient_relay_ticket_read_error(
            "relay ticket status: status 429 Too Many Requests"
        ));
        assert!(is_transient_relay_ticket_read_error(
            "relay ticket poll: status 503 Service Unavailable"
        ));
        assert!(!is_transient_relay_ticket_read_error(
            "relay ticket status: status 403 Forbidden"
        ));
    }
}

#[cfg(test)]
mod delete_proof_tests {
    use super::*;
    use ed25519_dalek::Signer;

    fn signed(seed: u8, ts: i64) -> (DeleteProof, ed25519_dalek::SigningKey) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let channel_id = crate::network::ember::channel::channel_id_from_pubkey(&pubkey);
        let sig = key.sign(&build_channel_delete_v4_msg(&channel_id, &pubkey, ts)).to_bytes();
        (DeleteProof { channel_id, pubkey, ts, sig }, key)
    }

    #[test]
    fn a_delete_signed_by_the_rooms_own_key_checks_out() {
        let (proof, _) = signed(7, 1_700_000_000);
        assert!(delete_proof_valid(&proof));
    }

    #[test]
    fn a_delete_the_server_could_make_up_does_not() {
        let (proof, _) = signed(7, 1_700_000_000);
        // Another key's signature, put under this room.
        let (other, _) = signed(8, 1_700_000_000);
        assert!(!delete_proof_valid(&DeleteProof { sig: other.sig, ..proof.clone() }));
        // A real delete of another room, moved onto this one.
        assert!(!delete_proof_valid(&DeleteProof { channel_id: other.channel_id, ..proof.clone() }));
        // The right key, but not the one this room's id is the hash of.
        assert!(!delete_proof_valid(&DeleteProof { pubkey: other.pubkey, ..proof.clone() }));
        // The time it was signed at is part of what was signed.
        assert!(!delete_proof_valid(&DeleteProof { ts: proof.ts + 1, ..proof.clone() }));
        // The registry spells it in JSON; malformed entries are skipped.
        let entry = serde_json::json!({
            "channel_id": hex::encode(proof.channel_id),
            "pubkey": hex::encode(proof.pubkey),
            "ts": proof.ts,
            "sig": hex::encode(proof.sig),
        });
        assert_eq!(parse_delete_proof(&entry), Some(proof));
        assert_eq!(parse_delete_proof(&serde_json::json!({ "channel_id": "zz" })), None);
    }
}

#[cfg(test)]
mod directory_paging_tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    fn room(n: usize) -> DirectoryChannel {
        DirectoryChannel {
            channel_id: format!("{n:032x}"),
            pubkey: String::new(),
            name: format!("room {n}"),
        }
    }

    fn page(range: std::ops::Range<usize>, next: Option<&str>) -> Result<DirectoryPage, ChannelRegistryError> {
        Ok(DirectoryPage {
            channels: range.map(room).collect(),
            next_cursor: next.map(str::to_owned),
        })
    }

    /// Serve `pages` in order and record the cursor each request carried.
    async fn walk(
        pages: Vec<Result<DirectoryPage, ChannelRegistryError>>,
    ) -> (Result<Vec<DirectoryChannel>, ChannelRegistryError>, Vec<Option<String>>) {
        let pages = Arc::new(Mutex::new(VecDeque::from(pages)));
        let asked = Arc::new(Mutex::new(Vec::new()));
        let result = walk_directory_pages(|cursor| {
            asked.lock().unwrap().push(cursor);
            let next = pages
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| panic!("walked past the last served page"));
            async move { next }
        })
        .await;
        let asked = asked.lock().unwrap().clone();
        (result, asked)
    }

    #[tokio::test]
    async fn a_server_without_cursors_is_one_page() {
        let (rooms, asked) = walk(vec![page(0..3, None)]).await;
        assert_eq!(rooms.unwrap().len(), 3);
        assert_eq!(asked, vec![None]);
    }

    #[tokio::test]
    async fn follows_next_cursor_until_the_last_page() {
        let (rooms, asked) = walk(vec![
            page(0..2, Some("c1")),
            page(2..4, Some("c2")),
            page(4..5, None),
        ])
        .await;
        assert_eq!(rooms.unwrap().len(), 5);
        assert_eq!(asked, vec![None, Some("c1".into()), Some("c2".into())]);
    }

    #[tokio::test]
    async fn a_repeated_cursor_ends_the_walk() {
        let (rooms, asked) = walk(vec![page(0..2, Some("same")), page(2..4, Some("same"))]).await;
        assert_eq!(rooms.unwrap().len(), 4);
        assert_eq!(asked.len(), 2);
    }

    #[tokio::test]
    async fn an_endless_server_is_cut_off_at_the_page_bound() {
        let pages = (0..MAX_DIRECTORY_PAGES)
            .map(|i| {
                let next = format!("c{i}");
                page(i * 10..i * 10 + 10, Some(&next))
            })
            .collect();
        let (rooms, asked) = walk(pages).await;
        assert_eq!(rooms.unwrap().len(), MAX_DIRECTORY_PAGES * 10);
        assert_eq!(asked.len(), MAX_DIRECTORY_PAGES);
    }

    #[tokio::test]
    async fn the_room_bound_caps_the_total() {
        let per_page = MAX_DIRECTORY_ROOMS / 2 + 1;
        let (rooms, asked) = walk(vec![
            page(0..per_page, Some("c1")),
            page(per_page..2 * per_page, Some("c2")),
        ])
        .await;
        assert_eq!(rooms.unwrap().len(), MAX_DIRECTORY_ROOMS);
        assert_eq!(asked.len(), 2);
    }

    #[tokio::test]
    async fn rows_repeated_across_pages_are_listed_once() {
        let (rooms, _) = walk(vec![page(0..3, Some("c1")), page(2..5, None)]).await;
        assert_eq!(rooms.unwrap().len(), 5);
    }

    #[tokio::test]
    async fn a_failed_first_page_is_an_error_but_a_later_one_keeps_what_arrived() {
        let (first, _) = walk(vec![Err(ChannelRegistryError::Unavailable)]).await;
        assert_eq!(first.unwrap_err(), ChannelRegistryError::Unavailable);

        let (later, _) = walk(vec![page(0..2, Some("c1")), Err(ChannelRegistryError::Unavailable)]).await;
        assert_eq!(later.unwrap().len(), 2);
    }

    #[test]
    fn parses_either_cursor_spelling_and_drops_junk() {
        let row = r#"{"channel_id":"ab","pubkey":"cd","name":"x"}"#;
        let a = parse_directory_page(format!(r#"{{"channels":[{row}],"next_cursor":"k"}}"#).as_bytes()).unwrap();
        assert_eq!((a.channels.len(), a.next_cursor.as_deref()), (1, Some("k")));
        let b = parse_directory_page(format!(r#"{{"channels":[{row}],"next":"k"}}"#).as_bytes()).unwrap();
        assert_eq!(b.next_cursor.as_deref(), Some("k"));
        let c = parse_directory_page(br#"{"channels":[],"next_cursor":null}"#).unwrap();
        assert!(c.next_cursor.is_none());
        let long = "a".repeat(MAX_DIRECTORY_CURSOR_LEN + 1);
        let d = parse_directory_page(format!(r#"{{"channels":[],"next_cursor":"{long}"}}"#).as_bytes()).unwrap();
        assert!(d.next_cursor.is_none());
    }
}

#[cfg(test)]
mod pairwise_order_tests {
    use super::order_pairwise_targets;
    use std::collections::HashSet;

    /// A friend the rate limit refused last beat is registered first on the
    /// next, so a shortfall does not land on the same friends every time.
    #[test]
    fn friends_missed_last_beat_go_first() {
        let mut targets: Vec<([u8; 16], (), ())> = (1..=5u8).map(|n| ([n; 16], (), ())).collect();
        order_pairwise_targets(&mut targets, &HashSet::from([[4; 16], [5; 16]]));
        let order: Vec<u8> = targets.iter().map(|(hash, _, _)| hash[0]).collect();
        assert_eq!(order, vec![4, 5, 1, 2, 3]);
        order_pairwise_targets(&mut targets, &HashSet::new());
        let order: Vec<u8> = targets.iter().map(|(hash, _, _)| hash[0]).collect();
        assert_eq!(order, vec![4, 5, 1, 2, 3], "nothing missed keeps the order");
    }
}

#[cfg(test)]
mod capability_ts_tests {
    use super::*;
    use std::collections::BTreeMap;

    const NOW: i64 = 1_800_000_000;
    const A: [u8; 32] = [1; 32];
    const B: [u8; 32] = [2; 32];

    #[test]
    fn a_second_registration_in_the_same_second_is_signed_later() {
        let mut last = BTreeMap::new();
        assert_eq!(next_capability_ts(&mut last, &A, NOW), NOW);
        assert_eq!(
            next_capability_ts(&mut last, &A, NOW),
            NOW + 1,
            "an equal timestamp with a new address is a 409 on the server"
        );
        assert_eq!(next_capability_ts(&mut last, &A, NOW), NOW + 2);
    }

    #[test]
    fn capabilities_are_ordered_independently() {
        let mut last = BTreeMap::new();
        assert_eq!(next_capability_ts(&mut last, &A, NOW), NOW);
        assert_eq!(
            next_capability_ts(&mut last, &B, NOW),
            NOW,
            "one heartbeat's burst of friends must not push each other ahead"
        );
    }

    #[test]
    fn the_wall_clock_wins_once_it_catches_up() {
        let mut last = BTreeMap::new();
        next_capability_ts(&mut last, &A, NOW);
        next_capability_ts(&mut last, &A, NOW);
        assert_eq!(next_capability_ts(&mut last, &A, NOW + 10), NOW + 10);
        assert_eq!(last.len(), 1);
        next_capability_ts(&mut last, &B, NOW + 20);
        assert!(!last.contains_key(&A), "entries behind the clock are dropped");
    }

    #[test]
    fn the_lead_over_the_wall_clock_is_capped() {
        let mut last = BTreeMap::new();
        let mut signed = Vec::new();
        for _ in 0..20 {
            signed.push(next_capability_ts(&mut last, &A, NOW));
        }
        assert!(signed.iter().all(|&ts| ts <= NOW + CAPABILITY_TS_MAX_LEAD_SECS));
        assert_eq!(*signed.last().unwrap(), NOW + CAPABILITY_TS_MAX_LEAD_SECS);
        assert!(signed.windows(2).all(|w| w[1] >= w[0]), "never goes backwards");
    }

    #[test]
    fn a_clock_stepping_back_never_signs_behind_what_was_sent() {
        let mut last = BTreeMap::new();
        assert_eq!(next_capability_ts(&mut last, &A, NOW), NOW);
        assert_eq!(next_capability_ts(&mut last, &A, NOW - 1), NOW + 1);
    }

    #[test]
    fn the_table_is_bounded() {
        let mut last = BTreeMap::new();
        for i in 0..CAPABILITY_TS_MAX_TRACKED + 10 {
            let mut cap = [0u8; 32];
            cap[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert_eq!(next_capability_ts(&mut last, &cap, NOW), NOW);
        }
        assert_eq!(last.len(), CAPABILITY_TS_MAX_TRACKED);
    }
}
