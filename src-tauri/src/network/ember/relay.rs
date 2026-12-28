use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tracing::{debug, info, warn};

const MSG_RELAY_REQUEST: u8 = 0x01;
const MSG_RELAY_ACCEPT: u8 = 0x02;
const MSG_RELAY_CONNECT: u8 = 0x03;
// 0x05 was RELAY_CLOSE, which a relay sent after ACCEPT when it could not
// reach the target. Current relays answer REJECT instead; 1.7.0 relays still
// send it, so the number is retired, not free.
const MSG_RELAY_REJECT: u8 = 0x06;

/// Wire version for signed RELAY_REQUEST payloads (PoP).
pub const RELAY_REQUEST_VERSION: u8 = 2;
/// Fixed payload size for v2: version(1) + target(6) + file(16) +
/// attestation_hash(32) + pubkey(32) + ember_hash(16) + nonce(16) + sig(64).
pub const RELAY_REQUEST_V2_PAYLOAD_LEN: usize = 183;
/// v2 plus the target's node id, which the relay requires the far end of its
/// dial to prove. Sent only to relays whose attestation carries
/// [`super::RELAY_ATTESTATION_CAP_PINNED_TARGET`]: a 1.7.0 relay accepts no
/// length but v2's.
pub const RELAY_REQUEST_VERSION_PINNED: u8 = 3;
pub const RELAY_REQUEST_V3_PAYLOAD_LEN: usize = RELAY_REQUEST_V2_PAYLOAD_LEN + 16;
const RELAY_REQUEST_NONCE_LEN: usize = 16;
const RELAY_REQUEST_SIGNATURE_DOMAIN: &[u8] = b"ember-relay-request-v2\0";
const RELAY_REQUEST_PINNED_SIGNATURE_DOMAIN: &[u8] = b"ember-relay-request-v3\0";
/// Reject reasons for RELAY_REJECT payload.
const REJECT_CAPACITY: u8 = 0x01;
const REJECT_BAD_TARGET: u8 = 0x02;
const REJECT_AUTH: u8 = 0x03;
const REJECT_BAD_SIGNATURE: u8 = 0x04;
/// The relay could not reach the target. A 1.7.0 initiator reads an unknown
/// reason as a plain refusal, which is also the right reading.
const REJECT_TARGET_UNREACHABLE: u8 = 0x05;
/// How long a (requester pubkey, nonce) pair is remembered to block replays.
const RELAY_REQUEST_NONCE_TTL: Duration = Duration::from_secs(10 * 60);
/// Nonces remembered per requester identity, and identities tracked at once.
///
/// The replay cache used to be one global map with a single 4,096-entry cap
/// that failed closed, so any peer able to send ~7 signed RELAY_REQUESTs a
/// second for ten minutes filled it and every *other* peer's honest request
/// was refused (as `REJECT_BAD_SIGNATURE`, which reads like a client bug).
/// Splitting the budget per identity means a flood only evicts the flooder's
/// own history; the product of the two caps keeps the worst-case footprint at
/// the same 4,096 entries.
const MAX_NONCES_PER_REQUESTER: usize = 16;
const MAX_RELAY_REQUEST_NONCE_IDENTITIES: usize = 256;

/// Build a hardened reqwest client for relay/punch HTTP calls.
///
/// M8: previously each helper called `reqwest::Client::new()`,
/// which omitted `https_only`, `no_proxy`, and any body-size
/// guard — strictly weaker than the rendezvous client built in
/// `network/rendezvous.rs::client()`. The relay/punch endpoints
/// hit the same rendezvous server, so they should be subject to
/// the same defense-in-depth posture: refuse to follow a redirect
/// onto plain HTTP, never route through an environment proxy, and
/// hard-cap the request timeout. The body size is bounded
/// indirectly by reqwest's default response cap and the very small
/// JSON shapes these endpoints accept; if a future endpoint needs
/// larger bodies, add an explicit `bytes_per_response` cap here.
///
/// The rendezvous module's cached client, so the punch poll shares its
/// connection pool instead of resolving DNS and doing a TLS handshake on
/// every poll.
async fn relay_http_client(rendezvous_url: &str) -> Result<reqwest::Client, String> {
    crate::network::rendezvous::client(rendezvous_url).await
}

/// Defense-in-depth: refuse to contact a non-HTTPS rendezvous/relay URL.
/// `relay_http_client()` already sets `https_only(true)`, but this makes the
/// requirement explicit at each call site and also covers the (near-
/// impossible) builder-failure fallback client.
fn require_https(url: &str) -> Result<(), String> {
    if url.starts_with("https://") {
        Ok(())
    } else {
        Err(format!("refusing non-HTTPS rendezvous/relay URL: {url}"))
    }
}

/// Rendezvous/relay endpoints return tiny JSON shapes; 64 KiB is generous.
const MAX_RENDEZVOUS_JSON_BYTES: usize = 64 * 1024;

/// Read a response body into memory with a hard cap, then deserialize it.
/// `reqwest::Response::json()` buffers the whole body with no size limit, so
/// a malicious or compromised rendezvous server could OOM us by streaming an
/// unbounded body. Stream chunks and bail once the cap is exceeded.
async fn read_json_capped<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
    max_bytes: usize,
    ctx: &str,
) -> Result<T, String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("{ctx}: {e}"))? {
        if buf.len() + chunk.len() > max_bytes {
            return Err(format!("{ctx}: response exceeds {max_bytes} byte cap"));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| format!("{ctx} parse: {e}"))
}
/// Per-direction byte ceiling for a single relay session. Picked to be
/// large enough that real file transfers (eD2K parts are ~9.5 MiB,
/// whole files commonly hundreds of MiB to several GiB) complete
/// without bumping into this cap, while still bounding the worst-case
/// uplink that a misbehaving peer can extract from a relay node — in
/// combination with `MAX_CONCURRENT_RELAY_SESSIONS = 4` and
/// `RELAY_MAX_DURATION = 2h`, the relay's effective uplink ceiling is
/// `4 sessions * 2 dirs * 8 GiB = 64 GiB per 2h window`. The previous
/// constant (`512 KiB`) was misleadingly named "bandwidth limit" but
/// applied as a total-bytes cap via `AsyncRead::take`, which silently
/// stalled every LowID-to-LowID transfer past ~512 KiB per direction.
const RELAY_MAX_BYTES_PER_DIRECTION: u64 = 8 * 1024 * 1024 * 1024;
const MAX_CONCURRENT_RELAY_SESSIONS: usize = 4;
/// Hard ceiling on the user-configurable session count. Well above any
/// sensible donation, low enough that a typo in config.json cannot turn the
/// node into an unbounded proxy.
const MAX_RELAY_SESSIONS_CEILING: usize = 64;
/// Sessions one requester may hold at once. Below the default total so that one
/// friend, however many transfers it has queued, leaves the others a slot.
pub(super) const MAX_RELAY_SESSIONS_PER_REQUESTER: usize = 2;
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const RELAY_MAX_DURATION: Duration = Duration::from_secs(7200);
/// Age at which cleanup reaps an active session. Past the longest a bridge can
/// run counted from its session's creation: the target connect and the ACCEPT
/// write come before the bridge's own `RELAY_MAX_DURATION`.
const RELAY_ACTIVE_BACKSTOP: Duration = Duration::from_secs(RELAY_MAX_DURATION.as_secs() + 600);
/// How long a bridge may move nothing in either direction before it is torn
/// down. eMule drops a silent client socket well inside this, so an eD2K session
/// that is still alive has sent something by then.
const RELAY_BRIDGE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const RELAY_BRIDGE_IDLE_CHECK: Duration = Duration::from_secs(10);
/// How long an ended bridge waits for each peer to acknowledge what was still
/// on its way to it.
const RELAY_BRIDGE_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WS_RELAY_FRAME: usize = 16 * 1024;

/// A relay session between two LowID peers through an intermediary.
#[derive(Debug)]
pub struct RelaySession {
    pub session_id: u32,
    /// The requester's handshake-proven Ember node id.
    pub requester: [u8; 16],
    pub initiator_ip: Ipv4Addr,
    pub initiator_port: u16,
    pub target_ip: Ipv4Addr,
    pub target_port: u16,
    pub file_hash: [u8; 16],
    pub state: RelaySessionState,
    pub created: Instant,
    pub last_activity: Instant,
    pub bytes_relayed: u64,
    /// What the bridge has moved and not yet added to `bytes_relayed`. Shared
    /// with the bridge task, so the totals count a session as it runs rather
    /// than only once it ends: a relay can carry hundreds of MiB over an hour.
    moving: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RelaySessionState {
    /// Waiting for target peer to connect to the relay.
    WaitingForTarget,
    /// Both peers connected; actively relaying data.
    Active,
}

impl RelaySession {
    pub fn new(
        session_id: u32,
        requester: [u8; 16],
        initiator_ip: Ipv4Addr,
        initiator_port: u16,
        target_ip: Ipv4Addr,
        target_port: u16,
        file_hash: [u8; 16],
    ) -> Self {
        let now = Instant::now();
        Self {
            session_id,
            requester,
            initiator_ip,
            initiator_port,
            target_ip,
            target_port,
            file_hash,
            state: RelaySessionState::WaitingForTarget,
            created: now,
            last_activity: now,
            bytes_relayed: 0,
            moving: std::sync::Arc::default(),
        }
    }

    /// An active session is ended and credited by its bridge task, whose
    /// `RELAY_MAX_DURATION` starts only after ACCEPT, so reaping it on this
    /// session's clock lost its bytes and freed its slot while it still ran.
    /// [`RELAY_ACTIVE_BACKSTOP`] only catches a bridge task that ended without
    /// removing it.
    fn is_expired_at(&self, now: Instant) -> bool {
        let age = now.saturating_duration_since(self.created);
        match self.state {
            RelaySessionState::WaitingForTarget => {
                age > RELAY_MAX_DURATION
                    || now.saturating_duration_since(self.last_activity) > RELAY_IDLE_TIMEOUT
            }
            RelaySessionState::Active => age > RELAY_ACTIVE_BACKSTOP,
        }
    }

    pub fn mark_active(&mut self) {
        self.state = RelaySessionState::Active;
        self.last_activity = Instant::now();
    }

    #[cfg(test)]
    pub fn add_relayed_bytes(&mut self, count: u64) {
        self.bytes_relayed += count;
        self.last_activity = Instant::now();
    }

    /// The counter the bridge adds each chunk to as it lands.
    pub fn bridge_counter(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.moving.clone()
    }

    /// Bytes relayed so far, the bridge's running count included.
    pub fn bytes_so_far(&self) -> u64 {
        self.bytes_relayed + self.moving.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Move the bridge's running count into `bytes_relayed`.
    fn settle(&mut self) {
        self.bytes_relayed += self.moving.swap(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// One-line routing description used in relay lifecycle logs. Reading the
    /// endpoint/file metadata here is also what keeps these fields live — they
    /// are the relay's audit trail of which peers a session bridged and for
    /// which file hash.
    pub fn describe(&self) -> String {
        format!(
            "session {} {}:{} -> {}:{} file {}",
            self.session_id,
            self.initiator_ip,
            self.initiator_port,
            self.target_ip,
            self.target_port,
            hex::encode(self.file_hash),
        )
    }
}

/// Nonces recently seen from one requester identity, with the time each
/// arrived so the identity's *own* oldest entry is the one dropped when it
/// reaches [`MAX_NONCES_PER_REQUESTER`].
struct RequesterNonces {
    seen: HashMap<[u8; 16], Instant>,
    last_activity: Instant,
}

/// Manages relay sessions when this node acts as a relay for others.
pub struct RelayManager {
    sessions: HashMap<u32, RelaySession>,
    attestation_hashes: HashMap<[u8; 32], u64>,
    /// Recently seen nonces per requester pubkey, to reject replays of
    /// otherwise-valid signed RELAY_REQUESTs within [`RELAY_REQUEST_NONCE_TTL`].
    recent_request_nonces: HashMap<[u8; 32], RequesterNonces>,
    next_session_id: u32,
    total_bytes_relayed: u64,
    /// Whether we carry traffic for other peers at all. Mirrors
    /// `AppSettings::relay_for_peers`.
    enabled: bool,
    /// Concurrent session ceiling, from `AppSettings::max_relay_sessions`.
    max_sessions: usize,
}

impl RelayManager {
    pub fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            attestation_hashes: HashMap::new(),
            recent_request_nonces: HashMap::new(),
            next_session_id: 1,
            total_bytes_relayed: 0,
            enabled: true,
            max_sessions: MAX_CONCURRENT_RELAY_SESSIONS,
        }
    }

    /// Apply the user's relay policy. Existing sessions are left to finish:
    /// cutting live transfers mid-flight would punish the peer for a setting
    /// change they cannot see, and the ceiling is enforced on admission
    /// anyway, so the count drains naturally.
    pub fn set_policy(&mut self, enabled: bool, max_sessions: u32) {
        self.enabled = enabled;
        // What we already advertised stays in peers' candidate lists until it
        // expires. Forgetting it makes their requests the refusal they drop us
        // for, not the capacity one they retry, and keeps turning the setting
        // back on from reviving attestations signed before it went off.
        if !enabled {
            self.attestation_hashes.clear();
        }
        // `max_relay_sessions` is config.json-only, so it never passes through
        // the settings screen's clamps. Bound it here: each session can move
        // `RELAY_MAX_BYTES_PER_DIRECTION` in each direction, so an absurd
        // value is a self-inflicted uplink and memory problem rather than a
        // useful configuration.
        self.max_sessions = match max_sessions {
            0 => MAX_CONCURRENT_RELAY_SESSIONS,
            n => (n as usize).min(MAX_RELAY_SESSIONS_CEILING),
        };
    }

    pub fn set_current_attestation_hash(&mut self, hash: [u8; 32], expires_at_unix: u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.attestation_hashes.retain(|_, exp| *exp > now);
        self.attestation_hashes.insert(hash, expires_at_unix);
    }

    fn accepts_attestation_hash(&mut self, hash: &[u8; 32]) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.attestation_hashes.retain(|_, exp| *exp > now);
        self.attestation_hashes.contains_key(hash)
    }

    /// Returns `true` if this nonce is fresh for `pubkey` and records it,
    /// `false` on replay.
    ///
    /// Every limit here is charged to the identity that signed the request,
    /// never to the cache as a whole: a requester that overruns its own
    /// nonce quota loses its own oldest entry, and one that has been quiet
    /// longest is the identity dropped when we are tracking too many.
    ///
    /// No amount of traffic from one identity can turn another's honest request
    /// away: the identity ceiling evicts rather than refuses, and a requester
    /// whose history was dropped has its next nonce treated as fresh and
    /// accepted. What that eviction *does* cross identities — contrary to what
    /// this comment used to claim — is the replay window: 256 throwaway keys
    /// shorten someone else's, not just their own. Reaching that costs the
    /// attacker a captured request the relay itself has seen, since the
    /// attestation hash is bound into the signed transcript and the request
    /// travels inside QUIC.
    fn consume_request_nonce(&mut self, pubkey: &[u8; 32], nonce: &[u8; 16]) -> bool {
        let now = Instant::now();
        // Expire stale nonces, then forget identities left with none.
        self.recent_request_nonces.retain(|_, entry| {
            entry
                .seen
                .retain(|_, seen| now.duration_since(*seen) < RELAY_REQUEST_NONCE_TTL);
            !entry.seen.is_empty()
        });

        if !self.recent_request_nonces.contains_key(pubkey)
            && self.recent_request_nonces.len() >= MAX_RELAY_REQUEST_NONCE_IDENTITIES
        {
            if let Some(idlest) = self
                .recent_request_nonces
                .iter()
                .min_by_key(|(_, entry)| entry.last_activity)
                .map(|(key, _)| *key)
            {
                self.recent_request_nonces.remove(&idlest);
            }
        }

        let entry = self
            .recent_request_nonces
            .entry(*pubkey)
            .or_insert_with(|| RequesterNonces {
                seen: HashMap::new(),
                last_activity: now,
            });
        if entry.seen.contains_key(nonce) {
            return false;
        }
        if entry.seen.len() >= MAX_NONCES_PER_REQUESTER {
            if let Some(oldest) = entry
                .seen
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(key, _)| *key)
            {
                entry.seen.remove(&oldest);
            }
        }
        entry.seen.insert(*nonce, now);
        entry.last_activity = now;
        true
    }

    /// Create a new relay session if capacity allows.
    pub fn create_session(
        &mut self,
        requester: [u8; 16],
        initiator_ip: Ipv4Addr,
        initiator_port: u16,
        target_ip: Ipv4Addr,
        target_port: u16,
        file_hash: [u8; 16],
    ) -> Option<u32> {
        if !self.enabled {
            debug!("RelayManager: relaying for other peers is disabled by settings");
            return None;
        }
        if self.sessions.len() >= self.max_sessions {
            debug!(
                "RelayManager: at capacity ({} of {} sessions)",
                self.sessions.len(),
                self.max_sessions
            );
            return None;
        }
        let held = self
            .sessions
            .values()
            .filter(|session| session.requester == requester)
            .count();
        if held >= MAX_RELAY_SESSIONS_PER_REQUESTER {
            debug!(
                "RelayManager: requester {} already holds {held} sessions",
                hex::encode(requester)
            );
            return None;
        }

        let id = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1);

        let session = RelaySession::new(
            id,
            requester,
            initiator_ip,
            initiator_port,
            target_ip,
            target_port,
            file_hash,
        );
        info!("RelayManager: created {}", session.describe());
        self.sessions.insert(id, session);
        Some(id)
    }

    pub fn get_session_mut(&mut self, id: u32) -> Option<&mut RelaySession> {
        self.sessions.get_mut(&id)
    }

    /// Removes a session and folds its `bytes_relayed` into the cumulative
    /// lifetime total before returning it. Every call site removes a
    /// session because it's ending (normal completion, error, or explicit
    /// teardown) — without folding here, only `cleanup()`'s expiry path
    /// contributed to `total_bytes_relayed()`, so sessions that ended any
    /// other way (the common case) silently dropped their bytes from the
    /// lifetime counter reported in stats/logs.
    pub fn remove_session(&mut self, id: u32) -> Option<RelaySession> {
        let mut session = self.sessions.remove(&id)?;
        session.settle();
        self.total_bytes_relayed += session.bytes_relayed;
        Some(session)
    }

    /// Clean up expired sessions.
    pub fn cleanup(&mut self) -> Vec<u32> {
        self.cleanup_at(Instant::now())
    }

    fn cleanup_at(&mut self, now: Instant) -> Vec<u32> {
        let expired: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.is_expired_at(now))
            .map(|(id, _)| *id)
            .collect();

        for id in &expired {
            if let Some(session) = self.remove_session(*id) {
                info!(
                    "RelayManager: expired {} ({} bytes relayed)",
                    session.describe(),
                    session.bytes_relayed
                );
            }
        }
        expired
    }

    pub fn active_count(&self) -> usize {
        self.sessions.len()
    }

    /// Sessions carried at once at most; 0 while relaying is off.
    pub fn session_limit(&self) -> usize {
        if self.enabled { self.max_sessions } else { 0 }
    }

    pub fn total_bytes_relayed(&self) -> u64 {
        self.total_bytes_relayed + self.sessions.values().map(RelaySession::bytes_so_far).sum::<u64>()
    }
}

/// Encode a relay protocol message.
pub fn encode_relay_message(msg_type: u8, session_id: u32, payload: &[u8]) -> Vec<u8> {
    // The wire framing uses a u16 length prefix. Every relay control message
    // stays well under that — ACCEPT is empty, REJECT is 1 byte,
    // CONNECT carries a 16-byte file hash, and REQUEST is a fixed 183-byte
    // signed v2 payload — but assert it so a future caller that overflows
    // the prefix (which would silently corrupt the framing) is caught in
    // debug builds rather than producing undecodable messages.
    debug_assert!(
        payload.len() <= u16::MAX as usize,
        "relay message payload {} exceeds u16 length prefix",
        payload.len()
    );
    let len = payload.len() as u16;
    let mut buf = Vec::with_capacity(7 + payload.len());
    buf.push(msg_type);
    buf.extend_from_slice(&session_id.to_le_bytes());
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Decode a relay protocol message header. Returns (msg_type, session_id, payload).
pub fn decode_relay_message(data: &[u8]) -> Option<(u8, u32, &[u8])> {
    if data.len() < 7 {
        return None;
    }
    let msg_type = data[0];
    let session_id = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let payload_len = u16::from_le_bytes([data[5], data[6]]) as usize;
    if data.len() < 7 + payload_len {
        return None;
    }
    Some((msg_type, session_id, &data[7..7 + payload_len]))
}

/// Decode just the 7-byte relay header. Used by the QUIC accept loop
/// where we have only read the fixed-size header and still need to
/// know how much body to `read_exact` next; calling
/// [`decode_relay_message`] on the bare header would always fail for
/// any message with a non-zero `payload_len` (e.g. `RELAY_REQUEST`),
/// which previously broke peer-relay accept entirely.
///
/// Returns `(msg_type, session_id, payload_len)`. Always succeeds when
/// `data.len() >= 7`.
pub fn decode_relay_header(data: &[u8]) -> Option<(u8, u32, u16)> {
    if data.len() < 7 {
        return None;
    }
    let msg_type = data[0];
    let session_id = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let payload_len = u16::from_le_bytes([data[5], data[6]]);
    Some((msg_type, session_id, payload_len))
}

/// Parsed + verified RELAY_REQUEST fields (signature already checked).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRequest {
    pub target_ip: Ipv4Addr,
    /// The port the relay dials over QUIC.
    pub target_port: u16,
    pub file_hash: [u8; 16],
    pub attestation_hash: [u8; 32],
    pub requester_pubkey: [u8; 32],
    pub requester_ember_hash: [u8; 16],
    pub nonce: [u8; 16],
    /// v3 only: the node id the target must prove in the QUIC handshake.
    pub target_node_id: Option<[u8; 16]>,
}

#[allow(clippy::too_many_arguments)]
fn build_relay_request_signed_message(
    session_id: u32,
    attestation_hash: &[u8; 32],
    target_ip: Ipv4Addr,
    target_port: u16,
    file_hash: &[u8; 16],
    requester_pubkey: &[u8; 32],
    requester_ember_hash: &[u8; 16],
    nonce: &[u8; 16],
    target_node_id: Option<&[u8; 16]>,
) -> Vec<u8> {
    let domain = if target_node_id.is_some() {
        RELAY_REQUEST_PINNED_SIGNATURE_DOMAIN
    } else {
        RELAY_REQUEST_SIGNATURE_DOMAIN
    };
    let mut msg = Vec::with_capacity(domain.len() + 4 + 32 + 4 + 2 + 16 + 32 + 16 + 16 + 16);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(&session_id.to_le_bytes());
    msg.extend_from_slice(attestation_hash);
    msg.extend_from_slice(&target_ip.octets());
    msg.extend_from_slice(&target_port.to_le_bytes());
    msg.extend_from_slice(file_hash);
    msg.extend_from_slice(requester_pubkey);
    msg.extend_from_slice(requester_ember_hash);
    msg.extend_from_slice(nonce);
    if let Some(node_id) = target_node_id {
        msg.extend_from_slice(node_id);
    }
    msg
}

/// Build a signed RELAY_REQUEST (proof-of-possession): v3 when
/// `target_node_id` is given, v2 otherwise.
///
/// The requester signs a domain-separated message binding session id,
/// the relay's public ERAT attestation hash, target, file hash, and a
/// fresh nonce. The attestation hash alone is no longer accepted as a
/// bearer credential.
#[allow(clippy::too_many_arguments)]
pub fn build_relay_request(
    session_id: u32,
    target_ip: Ipv4Addr,
    target_port: u16,
    file_hash: &[u8; 16],
    attestation_hash: &[u8; 32],
    requester_pubkey: &[u8; 32],
    requester_ember_hash: &[u8; 16],
    requester_secret_key: &[u8; 32],
    target_node_id: Option<&[u8; 16]>,
) -> Vec<u8> {
    use rand::RngCore;

    let mut nonce = [0u8; RELAY_REQUEST_NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let signed = build_relay_request_signed_message(
        session_id,
        attestation_hash,
        target_ip,
        target_port,
        file_hash,
        requester_pubkey,
        requester_ember_hash,
        &nonce,
        target_node_id,
    );
    let signing_key = super::crypto::signing_key_from_bytes(requester_secret_key);
    let signature = super::crypto::sign(&signing_key, &signed);

    let (version, len) = if target_node_id.is_some() {
        (RELAY_REQUEST_VERSION_PINNED, RELAY_REQUEST_V3_PAYLOAD_LEN)
    } else {
        (RELAY_REQUEST_VERSION, RELAY_REQUEST_V2_PAYLOAD_LEN)
    };
    let mut payload = Vec::with_capacity(len);
    payload.push(version);
    payload.extend_from_slice(&target_ip.octets());
    payload.extend_from_slice(&target_port.to_le_bytes());
    payload.extend_from_slice(file_hash);
    payload.extend_from_slice(attestation_hash);
    payload.extend_from_slice(requester_pubkey);
    payload.extend_from_slice(requester_ember_hash);
    payload.extend_from_slice(&nonce);
    if let Some(node_id) = target_node_id {
        payload.extend_from_slice(node_id);
    }
    payload.extend_from_slice(&signature);
    debug_assert_eq!(payload.len(), len);
    encode_relay_message(MSG_RELAY_REQUEST, session_id, &payload)
}

/// Whether `len` is the payload length of a RELAY_REQUEST version we accept.
fn relay_request_payload_len_ok(len: usize) -> bool {
    len == RELAY_REQUEST_V2_PAYLOAD_LEN || len == RELAY_REQUEST_V3_PAYLOAD_LEN
}

/// Parse and cryptographically verify a v2 or v3 RELAY_REQUEST payload.
///
/// Does **not** check attestation-hash membership or nonce replay —
/// those are policy checks owned by [`RelayManager`] on the accept path.
pub fn parse_and_verify_relay_request(
    session_id: u32,
    payload: &[u8],
) -> Result<RelayRequest, &'static str> {
    let pinned = match (payload.first(), payload.len()) {
        (Some(&RELAY_REQUEST_VERSION), RELAY_REQUEST_V2_PAYLOAD_LEN) => false,
        (Some(&RELAY_REQUEST_VERSION_PINNED), RELAY_REQUEST_V3_PAYLOAD_LEN) => true,
        (Some(&RELAY_REQUEST_VERSION | &RELAY_REQUEST_VERSION_PINNED), _) => {
            return Err("unexpected relay request payload length");
        }
        _ => return Err("unsupported relay request version"),
    };
    let target_ip = Ipv4Addr::new(payload[1], payload[2], payload[3], payload[4]);
    let target_port = u16::from_le_bytes([payload[5], payload[6]]);
    let mut file_hash = [0u8; 16];
    file_hash.copy_from_slice(&payload[7..23]);
    let mut attestation_hash = [0u8; 32];
    attestation_hash.copy_from_slice(&payload[23..55]);
    let mut requester_pubkey = [0u8; 32];
    requester_pubkey.copy_from_slice(&payload[55..87]);
    let mut requester_ember_hash = [0u8; 16];
    requester_ember_hash.copy_from_slice(&payload[87..103]);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&payload[103..119]);
    let target_node_id = pinned.then(|| {
        let mut node_id = [0u8; 16];
        node_id.copy_from_slice(&payload[119..135]);
        node_id
    });
    let sig_at = if pinned { 135 } else { 119 };
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&payload[sig_at..sig_at + 64]);

    if !super::crypto::verify_ember_hash_binding(&requester_pubkey, &requester_ember_hash) {
        return Err("requester pubkey does not bind to ember_hash");
    }
    let Some(vk) = super::crypto::verifying_key_from_bytes(&requester_pubkey) else {
        return Err("invalid requester pubkey");
    };
    let signed = build_relay_request_signed_message(
        session_id,
        &attestation_hash,
        target_ip,
        target_port,
        &file_hash,
        &requester_pubkey,
        &requester_ember_hash,
        &nonce,
        target_node_id.as_ref(),
    );
    if !super::crypto::verify(&vk, &signed, &signature) {
        return Err("bad relay request signature");
    }
    Ok(RelayRequest {
        target_ip,
        target_port,
        file_hash,
        attestation_hash,
        requester_pubkey,
        requester_ember_hash,
        nonce,
        target_node_id,
    })
}

/// Build a RELAY_ACCEPT message.
pub fn build_relay_accept(session_id: u32) -> Vec<u8> {
    encode_relay_message(MSG_RELAY_ACCEPT, session_id, &[])
}

/// Build a RELAY_REJECT message.
pub fn build_relay_reject(session_id: u32, reason: u8) -> Vec<u8> {
    encode_relay_message(MSG_RELAY_REJECT, session_id, &[reason])
}

/// How long a relay holds a connection open for its REJECT to be read.
const REJECT_DELIVERY_TIMEOUT: Duration = Duration::from_secs(2);

/// Send a REJECT and keep the connection until the initiator has read it.
///
/// Returning drops the last handle on the connection, and quinn closes it on
/// the spot, discarding what is still queued, so the initiator saw the
/// connection drop instead of the answer. It then counted a working relay as
/// unreachable and never learned that the relay had refused it.
async fn send_relay_reject(send: &mut quinn::SendStream, session_id: u32, reason: u8) {
    let reject = build_relay_reject(session_id, reason);
    if write_relay_control(send, &reject, "send reject").await.is_ok() {
        let _ = send.finish();
        let _ = tokio::time::timeout(REJECT_DELIVERY_TIMEOUT, send.stopped()).await;
    }
}

/// Build a RELAY_CONNECT message sent to the target peer,
/// carrying the file_hash so the target knows what to serve.
pub fn build_relay_connect(session_id: u32, file_hash: &[u8; 16]) -> Vec<u8> {
    encode_relay_message(MSG_RELAY_CONNECT, session_id, file_hash)
}

const PUNCH_RDV_DOMAIN: &[u8] = b"ember-rdv-v1";
const OP_PUNCH_REGISTER_V3: u8 = 0x10;
const OP_PUNCH_POLL_V3: u8 = 0x11;
const OP_PUNCH_ACK_V3: u8 = 0x12;
const PUNCH_RDV_V4_DOMAIN: &[u8] = b"ember-rdv-v4";
const OP_PUNCH_REGISTER_V4: u8 = 0x23;
const OP_PUNCH_POLL_V4: u8 = 0x24;
const OP_PUNCH_ACK_V4: u8 = 0x25;
const PUNCH_PROOF_TTL_SECS: i64 = 30;
const PUNCH_PROOF_CLOCK_SKEW_SECS: i64 = 300;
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

fn punch_identity(ember_hash: &[u8; 16]) -> (String, [u8; 32]) {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(ember_hash);
    let raw: [u8; 32] = digest.into();
    (hex::encode(raw), raw)
}

fn punch_nonce() -> [u8; 16] {
    use rand::RngCore;
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}

fn sign_punch(secret_key: &[u8; 32], message: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(secret_key)
        .sign(message)
        .to_bytes()
}

fn our_punch_pubkey(secret_key: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(secret_key)
        .verifying_key()
        .to_bytes()
}

fn punch_register_wire(
    protocol: crate::network::rendezvous::RendezvousProtocol,
) -> (&'static [u8], u8, &'static str) {
    match protocol {
        crate::network::rendezvous::RendezvousProtocol::LegacyV3 => {
            (PUNCH_RDV_DOMAIN, OP_PUNCH_REGISTER_V3, "/v3/punch/register")
        }
        crate::network::rendezvous::RendezvousProtocol::IpBoundV4 => (
            PUNCH_RDV_V4_DOMAIN,
            OP_PUNCH_REGISTER_V4,
            "/v4/punch/register",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_punch_register_message(
    protocol: crate::network::rendezvous::RendezvousProtocol,
    from_id: &[u8; 32],
    target_id: &[u8; 32],
    capability: &[u8; 32],
    epoch: i64,
    port: u16,
    advertised_ip: IpAddr,
    nat_type: u8,
    nonce: &[u8; 16],
    ts: i64,
) -> Vec<u8> {
    let (domain, operation, _) = punch_register_wire(protocol);
    let signed_ip = (protocol == crate::network::rendezvous::RendezvousProtocol::IpBoundV4)
        .then(|| encode_signed_ip(advertised_ip));
    let mut signed = Vec::with_capacity(
        domain.len() + 1 + 32 * 3 + 8 + 2 + signed_ip.as_ref().map_or(0, Vec::len) + 1 + 16 + 8,
    );
    signed.extend_from_slice(domain);
    signed.push(operation);
    signed.extend_from_slice(from_id);
    signed.extend_from_slice(target_id);
    signed.extend_from_slice(capability);
    signed.extend_from_slice(&epoch.to_le_bytes());
    signed.extend_from_slice(&port.to_le_bytes());
    if let Some(signed_ip) = signed_ip {
        signed.extend_from_slice(&signed_ip);
    }
    signed.push(nat_type);
    signed.extend_from_slice(nonce);
    signed.extend_from_slice(&ts.to_le_bytes());
    signed
}

/// Register a signed hole-punch request under the rotating pairwise
/// capability shared with the target friend. `advertised_ip` is bound into
/// the signature and must match the rendezvous-observed client address.
pub async fn register_punch_with_ip(
    rendezvous_url: &str,
    from_ember_hash: &[u8; 16],
    target_ember_hash: &[u8; 16],
    port: u16,
    nat_type: u8,
    advertised_ip: IpAddr,
    secret_key: &[u8; 32],
    our_ember_hash_for_identity: &[u8; 16],
) -> Result<(), String> {
    require_https(rendezvous_url)?;
    if matches!(advertised_ip, IpAddr::V6(_)) {
        return Err("punch registration rejects IPv6 until end-to-end verify lands".to_string());
    }
    let ts = crate::network::rendezvous::current_timestamp();
    let epoch = super::crypto::pairwise_capability_epoch(ts);
    let our_pubkey = our_punch_pubkey(secret_key);
    let target_pubkey = crate::network::rendezvous::fetch_identity_pubkey_authenticated(
        rendezvous_url,
        target_ember_hash,
        our_ember_hash_for_identity,
        &our_pubkey,
        secret_key,
    )
    .await?
    .ok_or_else(|| "punch target has no registered v2 identity".to_string())?;
    // The target registers the current epoch's capability on its presence
    // heartbeat, every two minutes, so for up to that long after a rollover
    // the server only holds the previous epoch's and refuses the current one
    // with 403. The refusal comes before the replay mark, and the target reads
    // whichever epoch an entry carries, so the previous one is tried next.
    let mut last_err = String::new();
    for epoch in [epoch, epoch - 1] {
        let capability = super::crypto::derive_pairwise_presence_capability(
            secret_key,
            &target_pubkey,
            &target_pubkey,
            epoch,
        )
        .ok_or_else(|| "could not derive pairwise punch capability".to_string())?;
        match register_punch_status(
            rendezvous_url,
            from_ember_hash,
            target_ember_hash,
            capability,
            epoch,
            port,
            nat_type,
            advertised_ip,
            secret_key,
        )
        .await?
        {
            status if status.is_success() => return Ok(()),
            reqwest::StatusCode::FORBIDDEN => last_err = "punch register: status 403 Forbidden".to_string(),
            status => return Err(format!("punch register: status {status}")),
        }
    }
    Err(last_err)
}

/// Send one punch registration under a pre-derived capability and report the
/// server's answer, which callers read to retry the previous epoch on 403.
///
/// Room neighbours call this directly with their channel capability, skipping
/// the friend identity oracle so a room peer cannot be confused with a friend
/// punch slot.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn register_punch_status(
    rendezvous_url: &str,
    from_ember_hash: &[u8; 16],
    target_ember_hash: &[u8; 16],
    capability: [u8; 32],
    epoch: i64,
    port: u16,
    nat_type: u8,
    advertised_ip: IpAddr,
    secret_key: &[u8; 32],
) -> Result<reqwest::StatusCode, String> {
    require_https(rendezvous_url)?;
    let protocol = crate::network::rendezvous::negotiate_protocol(rendezvous_url).await?;
    if matches!(advertised_ip, IpAddr::V6(_)) {
        return Err("punch registration rejects IPv6 until end-to-end verify lands".to_string());
    }
    let (from_id, from_raw) = punch_identity(from_ember_hash);
    let (target_id, target_raw) = punch_identity(target_ember_hash);
    let ts = crate::network::rendezvous::current_timestamp();
    let nonce = punch_nonce();
    let (_, _, route) = punch_register_wire(protocol);
    let signed = build_punch_register_message(
        protocol,
        &from_raw,
        &target_raw,
        &capability,
        epoch,
        port,
        advertised_ip,
        nat_type,
        &nonce,
        ts,
    );
    let sig = sign_punch(secret_key, &signed);
    let mut body = serde_json::json!({
        "from_id": from_id,
        "target_id": target_id,
        "capability": hex::encode(capability),
        "epoch": epoch,
        "port": port,
        "nat_type": nat_type,
        "ts": ts,
        "nonce": hex::encode(nonce),
        "sig": hex::encode(sig),
    });
    if protocol == crate::network::rendezvous::RendezvousProtocol::IpBoundV4 {
        body.as_object_mut().expect("JSON object").insert(
            "ip".to_string(),
            serde_json::Value::String(advertised_ip.to_string()),
        );
    }
    let client = relay_http_client(rendezvous_url).await?;
    let resp = client
        .post(format!("{}{}", rendezvous_url.trim_end_matches('/'), route))
        .json(&body)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("punch register: {e}"))?;
    Ok(resp.status())
}

/// Verify initiator register proof returned by punch poll before dialing.
pub fn verify_punch_register_proof(
    info: &PunchInfo,
    protocol: crate::network::rendezvous::RendezvousProtocol,
) -> Result<(), String> {
    use ed25519_dalek::{Signature, VerifyingKey};
    match protocol {
        crate::network::rendezvous::RendezvousProtocol::LegacyV3 => {
            // Legacy polls never carried an IP-bound register proof. Accept only
            // the expected wire version so a v3 client cannot be confused by a
            // spoofed proof_version field into skipping checks it does not have.
            if info.proof_version != 3 {
                return Err("punch proof: legacy poll requires proof_version 3".to_string());
            }
            Ok(())
        }
        crate::network::rendezvous::RendezvousProtocol::IpBoundV4 => {
            // IpBoundV4's threat model includes a lying rendezvous. Never fail
            // open on a claimed legacy proof_version — require the IP-bound
            // signature over the dial endpoint.
            if info.proof_version != 4 {
                return Err("punch proof: v4 poll requires IP-bound proof_version 4".to_string());
            }
            verify_punch_proof_freshness(
                info.register_ts,
                info.epoch,
                crate::network::rendezvous::current_timestamp(),
            )?;
            if info.from_id.len() != 64 || !info.from_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("punch proof: invalid from_id".to_string());
            }
            let mut from_raw = [0u8; 32];
            hex::decode_to_slice(&info.from_id, &mut from_raw)
                .map_err(|_| "punch proof: invalid from_id".to_string())?;
            if !crate::network::rendezvous::pubkey_matches_id(&info.from_pubkey, &info.from_id) {
                return Err("punch proof: from_pubkey does not match from_id".to_string());
            }
            let ip: IpAddr = info
                .ip
                .parse()
                .map_err(|_| "punch proof: invalid ip".to_string())?;
            if matches!(ip, IpAddr::V6(_)) {
                return Err("punch proof: IPv6 unsupported".to_string());
            }
            let Ok(target_raw) = hex::decode(&info.target_id_raw_hex) else {
                return Err("punch proof: missing target binding".to_string());
            };
            if target_raw.len() != 32 {
                return Err("punch proof: invalid target binding".to_string());
            }
            let mut target = [0u8; 32];
            target.copy_from_slice(&target_raw);
            let signed = build_punch_register_message(
                crate::network::rendezvous::RendezvousProtocol::IpBoundV4,
                &from_raw,
                &target,
                &info.capability,
                info.epoch,
                info.port,
                ip,
                info.nat_type,
                &info.register_nonce,
                info.register_ts,
            );
            let Ok(vk) = VerifyingKey::from_bytes(&info.from_pubkey) else {
                return Err("punch proof: invalid from_pubkey".to_string());
            };
            let signature = Signature::from_bytes(&info.register_sig);
            vk.verify_strict(&signed, &signature)
                .map_err(|_| "punch proof: register signature invalid".to_string())
        }
    }
}

fn verify_punch_proof_freshness(register_ts: i64, epoch: i64, now: i64) -> Result<(), String> {
    let age = now.saturating_sub(register_ts);
    if !(-PUNCH_PROOF_CLOCK_SKEW_SECS..=PUNCH_PROOF_TTL_SECS + PUNCH_PROOF_CLOCK_SKEW_SECS).contains(&age)
    {
        return Err(
            "punch proof: register timestamp is stale or too far in the future".to_string(),
        );
    }
    let current_epoch = super::crypto::pairwise_capability_epoch(now);
    if epoch != current_epoch && epoch != current_epoch - 1 {
        return Err("punch proof: capability epoch is not current or previous".to_string());
    }
    Ok(())
}

/// Mailbox senders a dedicated poller is waiting on right now, by the hashed id
/// the mailbox reports, counted so overlapping waits on one sender nest.
///
/// One identity has one punch mailbox, and several pollers read it: the
/// responder tick, a friend connect waiting on its friend's reply, a room
/// punch waiting on its neighbour's. Only the waiting poller can tell such an
/// entry is its own, so the responder, which acknowledges what it cannot use,
/// leaves an awaited sender's entries to it.
fn awaited_punch_senders() -> &'static parking_lot::Mutex<HashMap<String, usize>> {
    static AWAITED: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, usize>>> =
        std::sync::OnceLock::new();
    AWAITED.get_or_init(Default::default)
}

/// Marks a mailbox sender as awaited until dropped.
pub struct AwaitedPunchSender(String);

impl Drop for AwaitedPunchSender {
    fn drop(&mut self) {
        let mut awaited = awaited_punch_senders().lock();
        if let Some(count) = awaited.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                awaited.remove(&self.0);
            }
        }
    }
}

/// Wait on entries from `from_id` (a mailbox's hashed sender id).
pub fn await_punch_from(from_id: String) -> AwaitedPunchSender {
    *awaited_punch_senders().lock().entry(from_id.clone()).or_insert(0) += 1;
    AwaitedPunchSender(from_id)
}

/// Whether some poller is waiting on entries from `from_id`.
pub fn punch_sender_awaited(from_id: &str) -> bool {
    awaited_punch_senders().lock().contains_key(from_id)
}

/// Signed self-mailbox poll. No friend list or stable target candidates are
/// sent; the returned capability is checked by the caller against its local
/// friend relationship before acknowledgement.
pub async fn poll_punch(
    rendezvous_url: &str,
    our_ember_hash: &[u8; 16],
    secret_key: &[u8; 32],
) -> Result<Option<PunchInfo>, String> {
    require_https(rendezvous_url)?;
    let protocol = crate::network::rendezvous::negotiate_protocol(rendezvous_url).await?;
    let (domain, operation, route) = match protocol {
        crate::network::rendezvous::RendezvousProtocol::LegacyV3 => {
            (PUNCH_RDV_DOMAIN, OP_PUNCH_POLL_V3, "/v3/punch/poll")
        }
        crate::network::rendezvous::RendezvousProtocol::IpBoundV4 => {
            (PUNCH_RDV_V4_DOMAIN, OP_PUNCH_POLL_V4, "/v4/punch/poll")
        }
    };
    let (target_id, target_raw) = punch_identity(our_ember_hash);
    let client = relay_http_client(rendezvous_url).await?;
    // The server refuses a poll that arrives after a later-signed one from the
    // same key, and the responder tick, a friend connect and a room punch all
    // poll this one mailbox. Signing and sending one at a time keeps them in
    // order, where racing lost whichever crossed the other in flight.
    static POLL_IN_ORDER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let in_order = POLL_IN_ORDER.lock().await;
    let ts = crate::network::rendezvous::current_timestamp();
    let nonce = punch_nonce();
    let mut signed = Vec::with_capacity(domain.len() + 1 + 32 + 16 + 8);
    signed.extend_from_slice(domain);
    signed.push(operation);
    signed.extend_from_slice(&target_raw);
    signed.extend_from_slice(&nonce);
    signed.extend_from_slice(&ts.to_le_bytes());
    let sig = sign_punch(secret_key, &signed);
    let resp = client
        .post(format!("{}{}", rendezvous_url.trim_end_matches('/'), route))
        .json(&serde_json::json!({
            "target_id": target_id,
            "ts": ts,
            "nonce": hex::encode(nonce),
            "sig": hex::encode(sig),
        }))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("punch poll: {e}"))?;
    drop(in_order);

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(format!("punch poll: status {}", resp.status()));
    }

    let body: serde_json::Value =
        read_json_capped(resp, MAX_RENDEZVOUS_JSON_BYTES, "punch poll").await?;
    let mut capability = [0u8; 32];
    hex::decode_to_slice(
        body["capability"].as_str().unwrap_or_default(),
        &mut capability,
    )
    .map_err(|_| "punch poll: invalid capability".to_string())?;
    let proof_version = body["proof_version"]
        .as_u64()
        .and_then(|value| u8::try_from(value).ok())
        .unwrap_or(match protocol {
            crate::network::rendezvous::RendezvousProtocol::LegacyV3 => 3,
            crate::network::rendezvous::RendezvousProtocol::IpBoundV4 => 0,
        });
    let mut register_nonce = [0u8; 16];
    let mut register_sig = [0u8; 64];
    let mut from_pubkey = [0u8; 32];
    if proof_version == 4 {
        hex::decode_to_slice(
            body["register_nonce"].as_str().unwrap_or_default(),
            &mut register_nonce,
        )
        .map_err(|_| "punch poll: invalid register_nonce".to_string())?;
        hex::decode_to_slice(
            body["register_sig"].as_str().unwrap_or_default(),
            &mut register_sig,
        )
        .map_err(|_| "punch poll: invalid register_sig".to_string())?;
        hex::decode_to_slice(
            body["from_pubkey"].as_str().unwrap_or_default(),
            &mut from_pubkey,
        )
        .map_err(|_| "punch poll: invalid from_pubkey".to_string())?;
    }
    let info = PunchInfo {
        punch_id: body["punch_id"].as_str().unwrap_or("").to_string(),
        from_id: body["from_id"].as_str().unwrap_or("").to_string(),
        ip: body["ip"].as_str().unwrap_or("").to_string(),
        port: u16::try_from(body["port"].as_u64().unwrap_or(0)).unwrap_or(0),
        nat_type: u8::try_from(body["nat_type"].as_u64().unwrap_or(5)).unwrap_or(5),
        capability,
        epoch: body["epoch"]
            .as_i64()
            .ok_or_else(|| "punch poll: missing capability epoch".to_string())?,
        proof_version,
        register_ts: if proof_version == 4 {
            body["register_ts"]
                .as_i64()
                .ok_or_else(|| "punch poll: missing register_ts".to_string())?
        } else {
            0
        },
        register_nonce,
        register_sig,
        from_pubkey,
        target_id_raw_hex: hex::encode(target_raw),
    };
    verify_punch_register_proof(&info, protocol)?;
    Ok(Some(info))
}

pub async fn ack_punch(
    rendezvous_url: &str,
    our_ember_hash: &[u8; 16],
    punch_id: &str,
    capability: &[u8; 32],
    epoch: i64,
    secret_key: &[u8; 32],
) -> Result<(), String> {
    require_https(rendezvous_url)?;
    let protocol = crate::network::rendezvous::negotiate_protocol(rendezvous_url).await?;
    if punch_id.len() != 64 || !punch_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("punch ack: invalid punch id".to_string());
    }
    let mut punch_raw = [0u8; 32];
    hex::decode_to_slice(punch_id, &mut punch_raw)
        .map_err(|_| "punch ack: invalid punch id".to_string())?;
    let (target_id, target_raw) = punch_identity(our_ember_hash);
    let ts = crate::network::rendezvous::current_timestamp();
    let nonce = punch_nonce();
    let (domain, operation, route) = match protocol {
        crate::network::rendezvous::RendezvousProtocol::LegacyV3 => {
            (PUNCH_RDV_DOMAIN, OP_PUNCH_ACK_V3, "/v3/punch/ack")
        }
        crate::network::rendezvous::RendezvousProtocol::IpBoundV4 => {
            (PUNCH_RDV_V4_DOMAIN, OP_PUNCH_ACK_V4, "/v4/punch/ack")
        }
    };
    let mut signed = Vec::with_capacity(domain.len() + 1 + 32 * 3 + 8 + 16 + 8);
    signed.extend_from_slice(domain);
    signed.push(operation);
    signed.extend_from_slice(&target_raw);
    signed.extend_from_slice(capability);
    signed.extend_from_slice(&epoch.to_le_bytes());
    signed.extend_from_slice(&punch_raw);
    signed.extend_from_slice(&nonce);
    signed.extend_from_slice(&ts.to_le_bytes());
    let sig = sign_punch(secret_key, &signed);
    let response = relay_http_client(rendezvous_url)
        .await?
        .post(format!("{}{}", rendezvous_url.trim_end_matches('/'), route))
        .json(&serde_json::json!({
            "target_id": target_id,
            "capability": hex::encode(capability),
            "epoch": epoch,
            "punch_id": punch_id.to_ascii_lowercase(),
            "ts": ts,
            "nonce": hex::encode(nonce),
            "sig": hex::encode(sig),
        }))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|error| format!("punch ack: {error}"))?;
    if response.status().is_success() || response.status() == reqwest::StatusCode::NOT_FOUND {
        Ok(())
    } else {
        Err(format!("punch ack: status {}", response.status()))
    }
}

#[derive(Debug, Clone)]
pub struct PunchInfo {
    pub punch_id: String,
    pub from_id: String,
    pub ip: String,
    pub port: u16,
    pub nat_type: u8,
    pub capability: [u8; 32],
    pub epoch: i64,
    pub proof_version: u8,
    pub register_ts: i64,
    pub register_nonce: [u8; 16],
    pub register_sig: [u8; 64],
    pub from_pubkey: [u8; 32],
    /// Hex-encoded target id raw bytes used when verifying the register proof.
    pub target_id_raw_hex: String,
}

#[cfg(test)]
mod dial_error_tests {
    use super::*;

    /// The distinction the failure counter depends on. A refusal means the relay
    /// answered and is working; only unreachable or protocol-breaking outcomes
    /// are its fault. Getting this backwards would evict the busiest relays
    /// first, and let one unreachable source empty the candidate list.
    #[test]
    fn only_unreachable_or_misbehaving_dials_blame_the_relay() {
        assert!(RelayDialError::unreachable("handshake failed").relay_at_fault);
        assert!(!RelayDialError::refused("at capacity").relay_at_fault);
        let busy = RelayDialError::busy("at capacity");
        assert!(busy.relay_busy && !busy.relay_at_fault && !busy.refused_us);
        // Carries its text through for logging either way.
        assert_eq!(
            RelayDialError::refused("at capacity").to_string(),
            "at capacity"
        );
    }
}

/// Why a relay dial failed, and whether the relay is answerable for it.
#[derive(Debug, Clone)]
pub struct RelayDialError {
    pub reason: String,
    /// `true` only when the relay was unreachable or broke the protocol.
    ///
    /// A relay that answers correctly is working, even when the answer is no:
    /// "at capacity" is what a *popular* relay says, and "bad target" is about
    /// the source we asked it to reach, not about the relay. Counting those as
    /// the relay's failures would evict the busiest and most useful relays
    /// first, and one unreachable source could walk the whole candidate list
    /// and empty it.
    pub relay_at_fault: bool,
    /// The relay declined *us*, not this request: it serves only its friends,
    /// so asking it again will get the same answer.
    pub refused_us: bool,
    /// The relay is at capacity, overall or for us, so asking it again soon
    /// will get the same answer.
    pub relay_busy: bool,
}

impl RelayDialError {
    /// The relay could not be reached, did not answer, or misbehaved.
    fn unreachable(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            relay_at_fault: true,
            refused_us: false,
            relay_busy: false,
        }
    }

    /// The relay answered properly and declined.
    fn refused(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            relay_at_fault: false,
            refused_us: false,
            relay_busy: false,
        }
    }

    /// The relay answered properly and will not serve this requester at all.
    fn refused_requester(reason: impl Into<String>) -> Self {
        Self {
            refused_us: true,
            ..Self::refused(reason)
        }
    }

    /// The relay answered properly that it has no session to spare.
    fn busy(reason: impl Into<String>) -> Self {
        Self {
            relay_busy: true,
            ..Self::refused(reason)
        }
    }
}

impl std::fmt::Display for RelayDialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// Connect to a relay-capable peer over QUIC and negotiate a relay session.
/// Returns the QUIC streams on success.
///
/// `target_port` is the port the relay dials over QUIC. `target_node_id`, when
/// given, sends a v3 request the relay pins its dial to, so it must only be
/// given for a relay that advertises
/// [`super::RELAY_ATTESTATION_CAP_PINNED_TARGET`].
#[allow(clippy::too_many_arguments)]
pub async fn connect_to_peer_relay(
    endpoint: &quinn::Endpoint,
    relay_addr: SocketAddr,
    target_ip: Ipv4Addr,
    target_port: u16,
    target_node_id: Option<[u8; 16]>,
    file_hash: &[u8; 16],
    attestation_hash: &[u8; 32],
    requester_pubkey: &[u8; 32],
    requester_ember_hash: &[u8; 16],
    requester_secret_key: &[u8; 32],
    pin: Option<(&[u8], &[u8], [u8; 16])>,
) -> Result<(quinn::SendStream, quinn::RecvStream), RelayDialError> {
    info!("Relay: connecting to peer relay at {relay_addr}");

    // The pinned handshake is where a fabricated attestation comes apart: it
    // names an address whose occupant cannot present the signing identity. That
    // makes this failure the relay's, and the one worth counting.
    // Bounded so the whole dial, handshake plus the relay's answer, fits the
    // broker's 30 s attempt timeout; left to quinn's idle timeout, a late answer
    // found its attempt already expired and was dropped.
    let conn = tokio::time::timeout(
        RELAY_HANDSHAKE_TIMEOUT,
        super::quic::connect_pinned(endpoint, relay_addr, "ember-relay", pin),
    )
    .await
    .map_err(|_| RelayDialError::unreachable("relay QUIC handshake timed out"))?
    .map_err(|e| {
        // A relay refuses a handshake when it is full, but the refusal comes
        // before any certificate, so anyone at the address can send it: the
        // relay is passed over for a while and still charged.
        RelayDialError {
            relay_busy: handshake_refused(&e),
            ..RelayDialError::unreachable(format!("relay QUIC handshake failed: {e}"))
        }
    })?;
    let lost = |reason: String| {
        if closed_for_capacity(&conn) {
            RelayDialError::busy(format!("relay at capacity: {reason}"))
        } else {
            RelayDialError::unreachable(reason)
        }
    };

    let (mut send, mut recv) = tokio::time::timeout(RELAY_CONTROL_TIMEOUT, conn.open_bi())
        .await
        .map_err(|_| RelayDialError::unreachable("relay open_bi timed out"))?
        .map_err(|e| lost(format!("relay open_bi failed: {e}")))?;

    let session_id = rand::random::<u32>();
    let request = build_relay_request(
        session_id,
        target_ip,
        target_port,
        file_hash,
        attestation_hash,
        requester_pubkey,
        requester_ember_hash,
        requester_secret_key,
        target_node_id.as_ref(),
    );

    tokio::time::timeout(RELAY_CONTROL_TIMEOUT, send.write_all(&request))
        .await
        .map_err(|_| RelayDialError::unreachable("relay write request timed out"))?
        .map_err(|e| lost(format!("relay write request: {e}")))?;

    // Read header first (always 7 bytes: msg_type | session_id | payload_len),
    // then drain the payload by length so we don't desynchronize the
    // stream if a future protocol revision (or non-conforming relay)
    // ever sends a non-empty accept/reject body. Cap payload to 64 KiB
    // to avoid reading an attacker-chosen huge `payload_len` into
    // memory.
    let mut resp_header = [0u8; 7];
    read_relay_control_within(&mut recv, &mut resp_header, "relay read response", RELAY_RESPONSE_TIMEOUT)
        .await
        .map_err(lost)?;
    let payload_len = u16::from_le_bytes([resp_header[5], resp_header[6]]) as usize;
    if payload_len > 64 * 1024 {
        return Err(RelayDialError::unreachable(format!(
            "relay response payload_len {payload_len} exceeds 64 KiB cap"
        )));
    }
    let mut payload_buf = vec![0u8; payload_len];
    if payload_len > 0 {
        read_relay_control(&mut recv, &mut payload_buf, "relay read response payload")
            .await
            .map_err(lost)?;
    }
    let mut full = Vec::with_capacity(7 + payload_len);
    full.extend_from_slice(&resp_header);
    full.extend_from_slice(&payload_buf);

    let (msg_type, returned_sid, payload) = decode_relay_message(&full)
        .ok_or_else(|| RelayDialError::unreachable("invalid relay response"))?;

    if msg_type == MSG_RELAY_REJECT {
        // Payload is a single reason byte (see `build_relay_reject`):
        // 0x01 capacity, 0x02 bad target, 0x03 auth/attestation, 0x04 bad PoP,
        // 0x05 target unreachable.
        //
        // All of these are a working relay answering us, so none is counted
        // against it. Capacity in particular is what the most-used relays say,
        // and a bad target is a statement about the source we named.
        let reason = payload.first().copied();
        // `REJECT_AUTH` is also the answer to a non-friend requester, which is
        // most of the relays public EPX tells us about.
        if reason == Some(REJECT_AUTH) {
            return Err(RelayDialError::refused_requester(
                "relay peer rejected request: not a friend, or unknown attestation",
            ));
        }
        if reason == Some(REJECT_CAPACITY) {
            return Err(RelayDialError::busy("relay peer rejected request: at capacity"));
        }
        return Err(RelayDialError::refused(match reason {
            Some(REJECT_BAD_TARGET) => {
                "relay peer rejected request: invalid/non-public target".to_string()
            }
            Some(REJECT_TARGET_UNREACHABLE) => {
                "relay peer rejected request: could not reach the source".to_string()
            }
            Some(REJECT_BAD_SIGNATURE) => {
                "relay peer rejected request: bad requester signature or replay".to_string()
            }
            Some(other) => format!("relay peer rejected request: reason 0x{other:02X}"),
            None => "relay peer rejected request".to_string(),
        }));
    }
    if msg_type != MSG_RELAY_ACCEPT {
        return Err(RelayDialError::unreachable(format!(
            "unexpected relay response type: {msg_type}"
        )));
    }
    // The relay echoes back our session ID; a mismatch here means either a
    // desynchronized/multiplexed response on this connection or a relay
    // implementation that doesn't preserve it — either way we can't trust
    // the ACCEPT actually corresponds to the request we just sent.
    if returned_sid != session_id {
        return Err(RelayDialError::unreachable(format!(
            "relay accept echoed mismatched session id: expected {session_id}, got {returned_sid}"
        )));
    }

    info!("Relay: peer relay accepted at {relay_addr}, session {session_id}");
    Ok((send, recv))
}

/// WebSocket adapter that implements AsyncRead + AsyncWrite over a
/// tokio-tungstenite WebSocket stream.
pub struct WsStream {
    inner: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl WsStream {
    pub fn new(
        ws: tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> Self {
        Self {
            inner: ws,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }
}

/// Tear down an unused server-relay hop. Used when a friend-connect race
/// has already authenticated on another transport so this socket must not
/// linger on the pinned rendezvous process.
pub async fn close_server_relay(mut stream: WsStream) {
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
}

/// Best-effort cleanup when a friend-connect punch wins after a relay ticket
/// was already offered.
///
/// The rendezvous server has no cancel/withdraw route. Live endpoints are
/// mailbox offer/poll, ticket accept/status, and `/v2/relay/{id}` join.
/// Join requires the ticket to already be `accepted`, so the initiator cannot
/// consume an unused offer by connecting and closing. The abandoned offer
/// remains until the server's `RELAY_TICKET_TTL` (90 s). In that window the
/// friend's mailbox poller may still accept it and spend a pinned-server
/// inbound slot on a hop nobody will join.
#[allow(clippy::unused_async)]
pub async fn abandon_offered_friend_relay_ticket(_ticket_id: &str) {}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let remaining = &self.read_buf[self.read_pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.read_pos += to_copy;
            if self.read_pos >= self.read_buf.len() {
                self.read_buf.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        // Drain non-data WebSocket frames (Ping/Pong/Text/etc.) in a
        // single poll without waking ourselves up — the old code called
        // `wake_by_ref()` and returned `Poll::Pending`, which makes the
        // runtime re-poll immediately and pegs a core at 100% whenever
        // the peer sends frames we don't care about. `tokio-tungstenite`
        // handles ping/pong internally by default, but a buggy or
        // hostile peer could still emit Text frames and we'd spin.
        // Looping here also means we only return `Poll::Pending` when
        // the underlying socket really is out of data.
        loop {
            match Stream::poll_next(Pin::new(&mut self.inner), cx) {
                Poll::Ready(Some(Ok(msg))) => {
                    use tokio_tungstenite::tungstenite::Message;
                    match msg {
                        Message::Binary(data) => {
                            if data.len() > MAX_WS_RELAY_FRAME {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    format!(
                                        "relay websocket frame too large: {} bytes",
                                        data.len()
                                    ),
                                )));
                            }
                            // An empty binary frame is legal WebSocket but
                            // carries no data, and returning here having
                            // filled nothing is the `AsyncRead` signal for
                            // end-of-stream — `tokio::io::copy` would stop
                            // and the relayed transfer would truncate while
                            // looking like a clean completion. Treat it like
                            // the other non-data frames below.
                            if data.is_empty() {
                                continue;
                            }
                            let to_copy = data.len().min(buf.remaining());
                            buf.put_slice(&data[..to_copy]);
                            if to_copy < data.len() {
                                self.read_buf = data[to_copy..].to_vec();
                                self.read_pos = 0;
                            }
                            return Poll::Ready(Ok(()));
                        }
                        // Close and stream-end both surface as EOF
                        // (zero bytes filled). Subsequent polls will
                        // return EOF again via `Poll::Ready(None)`.
                        Message::Close(_) => return Poll::Ready(Ok(())),
                        // Text, Ping, Pong, Frame: not data we should
                        // propagate through an AsyncRead. Drop and
                        // read the next frame in the same poll call.
                        _ => continue,
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(std::io::Error::other(e)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        use tokio_tungstenite::tungstenite::Message;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let write_len = buf.len().min(MAX_WS_RELAY_FRAME);
        let msg = Message::Binary(buf[..write_len].to_vec().into());
        match Sink::poll_ready(Pin::new(&mut self.inner), cx) {
            Poll::Ready(Ok(())) => match Sink::start_send(Pin::new(&mut self.inner), msg) {
                Ok(()) => Poll::Ready(Ok(write_len)),
                Err(e) => Poll::Ready(Err(std::io::Error::other(e))),
            },
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(std::io::Error::other(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Sink::<tokio_tungstenite::tungstenite::Message>::poll_flush(
            Pin::new(&mut self.inner),
            cx,
        ) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(std::io::Error::other(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Sink::<tokio_tungstenite::tungstenite::Message>::poll_close(
            Pin::new(&mut self.inner),
            cx,
        ) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(std::io::Error::other(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Timeout for the relay node to connect to the target peer.
///
/// The relay answers the request only after this, so it stays inside a 1.7.0
/// initiator's [`RELAY_CONTROL_TIMEOUT`] read and our own
/// [`RELAY_RESPONSE_TIMEOUT`].
const RELAY_TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an initiator waits for the relay's answer, which a current relay
/// sends once it has reached the target.
const RELAY_RESPONSE_TIMEOUT: Duration = Duration::from_secs(20);
/// How long an initiator gives the QUIC handshake to a relay.
const RELAY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
// The relay must answer inside both initiators' reads: a 1.7.0 initiator's
// control read and our own response read.
const _: () = assert!(
    RELAY_TARGET_CONNECT_TIMEOUT.as_secs() < RELAY_CONTROL_TIMEOUT.as_secs()
        && RELAY_TARGET_CONNECT_TIMEOUT.as_secs() < RELAY_RESPONSE_TIMEOUT.as_secs()
);
const _: () = assert!(
    RELAY_ACTIVE_BACKSTOP.as_secs()
        > RELAY_TARGET_CONNECT_TIMEOUT.as_secs()
            + RELAY_CONTROL_TIMEOUT.as_secs()
            + RELAY_MAX_DURATION.as_secs()
);
/// Bound every control-plane stream open/read/write after the QUIC handshake.
/// Data-plane relay copies remain governed by `RELAY_MAX_DURATION`.
const RELAY_CONTROL_TIMEOUT: Duration = Duration::from_secs(15);

async fn read_relay_control(
    recv: &mut quinn::RecvStream,
    buffer: &mut [u8],
    context: &str,
) -> Result<(), String> {
    read_relay_control_within(recv, buffer, context, RELAY_CONTROL_TIMEOUT).await
}

async fn read_relay_control_within(
    recv: &mut quinn::RecvStream,
    buffer: &mut [u8],
    context: &str,
    timeout: Duration,
) -> Result<(), String> {
    tokio::time::timeout(timeout, recv.read_exact(buffer))
        .await
        .map_err(|_| format!("{context}: timed out"))?
        .map_err(|e| format!("{context}: {e}"))
}

async fn write_relay_control(
    send: &mut quinn::SendStream,
    buffer: &[u8],
    context: &str,
) -> Result<(), String> {
    match tokio::time::timeout(RELAY_CONTROL_TIMEOUT, send.write_all(buffer)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            let _ = send.reset(0u32.into());
            Err(format!("{context}: {e}"))
        }
        Err(_) => {
            let _ = send.reset(0u32.into());
            Err(format!("{context}: timed out"))
        }
    }
}

/// A relay target must be a globally-routable IPv4 unicast address.
///
/// The relay dials whatever `target_ip:target_port` the initiator puts in the
/// RELAY_REQUEST. Without this filter a malicious initiator could point the
/// relay at loopback, RFC1918, link-local or other reserved ranges and use the
/// operator's node as an SSRF / internal-port-scan proxy into its own LAN.
/// Only public unicast targets are dialable.
fn is_public_relay_target(ip: Ipv4Addr) -> bool {
    !crate::security::is_special_use_v4(ip)
}

/// Why a signed RELAY_REQUEST may not be served, or `None` when it may.
/// Decides only who is asking; the destination is judged by
/// [`relay_target_refusal`] and capacity by [`RelayManager::create_session`].
///
/// `connection_node_id` is the identity recovered from the certificate quinn
/// proved possession of during the QUIC handshake, `signed_ember_hash` the
/// identity bound into the request's signature, and `is_friend` whether that
/// identity is in the user's friend list.
///
/// Two things have to hold. First, the connection must belong to the identity
/// that signed: the signature alone proves possession of *an* Ember key at
/// some point in the past, and the whole signed payload is replayable by
/// anyone holding a copy of it once its nonce falls out of the per-identity
/// replay cache (that cache evicts rather than refuses, by design — see
/// [`RelayManager::consume_request_nonce`]). Both values are
/// `BLAKE3(ed25519_pub)[..16]`, so comparing them is exact.
///
/// Second, the requester must be a friend. Carrying someone else's transfer
/// spends this node's uplink, a session slot and a QUIC connection to a
/// caller-chosen address; possession of the relay attestation hash is not a
/// relationship that justifies that, because attestations are gossiped onward
/// in EPX relay-offer blocks and so reach every peer that has seen one of ours
/// and every peer *they* passed it to. Server-side relay is already
/// friends-only, so this keeps the two transports on one policy. Strangers
/// still use this endpoint for the relay-target handoff and hole-punched
/// direct connections; neither goes through this gate.
fn relay_requester_refusal(
    connection_node_id: Option<[u8; 16]>,
    signed_ember_hash: [u8; 16],
    is_friend: bool,
) -> Option<&'static str> {
    if connection_node_id != Some(signed_ember_hash) {
        return Some("signed identity is not the connection's authenticated node id");
    }
    if !is_friend {
        return Some("requester is not a friend");
    }
    None
}

/// Why a RELAY_REQUEST's target may not be dialled, or `None` when it may.
///
/// Every constraint on the destination has to be decided here: once
/// `connect_relay_target` hands back its streams the session is a raw byte
/// pipe with no further checkpoint, and the destination is whatever the
/// *initiator* named — never an address this node discovered for itself.
/// The reason is returned as text so a refusal log identifies the rule that
/// fired, which `REJECT_BAD_TARGET` alone cannot (a port-0 typo and a
/// deliberate LAN probe are the same byte on the wire).
///
/// Not decided here: the operator's `ipfilter.dat` ranges and the enforced
/// ban set. The accept path applies those next, through
/// [`RelayAddressPolicy::outbound_refusal`], unconditionally on the filter because
/// a relay target is an outbound dial to an address a remote peer chose.
fn relay_target_refusal(
    target_ip: Ipv4Addr,
    target_port: u16,
    requester: SocketAddr,
) -> Option<&'static str> {
    if target_port == 0 {
        return Some("port 0 is not a dialable endpoint");
    }
    if !is_public_relay_target(target_ip) {
        return Some("not a globally-routable unicast address");
    }
    // A request naming the address it arrived from asks this node to dial the
    // requester back and bridge it to itself. No honest transfer needs that,
    // and serving it spends a session slot plus two directions of
    // `RELAY_MAX_BYTES_PER_DIRECTION` looping a peer's own bytes. The remote
    // is unwrapped through `to_ipv4_mapped` so a dual-stack accept reporting
    // `::ffff:a.b.c.d` compares equal to the four octets on the wire.
    let requester_v4 = match requester.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    if requester_v4 == Some(target_ip) && requester.port() == target_port {
        return Some("target is the requester's own address");
    }
    None
}

/// The operator's own address policy, as the QUIC accept path sees it.
///
/// `ipfilter.dat` and the enforced ban set live on the network task's
/// `NetworkState`, which this task has no access to — so both are published
/// here as the same shared handles the eD2K TCP listener already reads, and for
/// the same reason. Without them the Ember transport quietly ignored every
/// range and every ban the user configured: a blocked host could open a QUIC
/// session, and a friend could name one as a relay target and have this node
/// dial it.
#[derive(Clone)]
pub struct RelayAddressPolicy {
    pub ip_filter: crate::network::kad::ip_filter::SharedIpFilter,
    pub banned_ips: crate::network::ed2k::upload::SharedBannedIps,
    /// Mirrors `AppSettings::filter_incoming_connections`, read per connection
    /// so the Security page's toggle takes effect without a restart.
    pub filter_incoming: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl RelayAddressPolicy {
    /// Why an inbound peer at `ip` may not be admitted, or `None` when it may.
    ///
    /// The filter honours `filter_incoming_connections` because that toggle is
    /// precisely a statement about inbound traffic; the ban set does not,
    /// because a ban is never conditional. Both fail closed on a poisoned
    /// lock, matching the eD2K accept loop: a policy that cannot be read has
    /// to be treated as "refuse", or a panic elsewhere silently disables it.
    fn inbound_refusal(&self, ip: Ipv4Addr) -> Option<&'static str> {
        if self
            .filter_incoming
            .load(std::sync::atomic::Ordering::Relaxed)
            && self.ip_filter_blocks(ip)
        {
            return Some("address is blocked by ipfilter.dat");
        }
        self.ban_refusal(ip)
    }

    /// Why an outbound dial to `ip` may not be made, or `None` when it may.
    ///
    /// Unconditional on the filter, unlike [`Self::inbound_refusal`]: an
    /// outbound connection is always filtered (see
    /// `AppSettings::filter_incoming_connections`, whose "off" position means
    /// "outbound only"). This matters most for a relay target, which is an
    /// address a *remote* peer chose and this node dials on its behalf.
    fn outbound_refusal(&self, ip: Ipv4Addr) -> Option<&'static str> {
        if self.ip_filter_blocks(ip) {
            return Some("target is blocked by ipfilter.dat");
        }
        self.ban_refusal(ip)
    }

    /// Note that `IpFilterSnapshot::is_blocked` reports *everything* blocked
    /// while the filter is enabled but its ranges have not been applied yet
    /// (`enabled && !ranges_ready`). That is deliberate there, and it means
    /// relaying is unavailable for the short window between enabling the filter
    /// and `ipfilter.dat` being loaded or confirmed absent — the same
    /// fail-closed window inbound eD2K TCP sits in, and a better answer than
    /// serving a peer the list would have rejected.
    fn ip_filter_blocks(&self, ip: Ipv4Addr) -> bool {
        match self.ip_filter.read() {
            Ok(snapshot) => snapshot.is_blocked(ip),
            Err(_poisoned) => {
                warn!("IP filter lock poisoned while checking {ip} for Ember QUIC; refusing");
                true
            }
        }
    }

    fn ban_refusal(&self, ip: Ipv4Addr) -> Option<&'static str> {
        match self.banned_ips.read() {
            Ok(banned) => banned.contains(&ip).then_some("address is banned"),
            Err(_poisoned) => {
                warn!("Ban list lock poisoned while checking {ip} for Ember QUIC; refusing");
                Some("ban list is unreadable")
            }
        }
    }
}

/// The IPv4 view of a QUIC peer address, unwrapping the `::ffff:a.b.c.d` form a
/// dual-stack socket reports so address policy sees the four octets on the wire.
///
/// `None` for a native IPv6 peer, which callers treat as "no policy to apply"
/// rather than as a refusal. That is not a gap being waved through: both
/// `ipfilter.dat` ranges and the enforced ban set are keyed by `Ipv4Addr`, so
/// there is literally nothing configured for such a peer to match. Giving
/// either structure an IPv6 half is what would make a refusal meaningful here.
fn quic_peer_ipv4(addr: IpAddr) -> Option<Ipv4Addr> {
    match addr {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

/// Maximum number of in-flight QUIC accept tasks. The semaphore is
/// taken **before** spawning to bound pre-auth work — without this,
/// a peer flooding QUIC connections could exhaust scheduler/memory
/// regardless of `RelayManager::MAX_CONCURRENT_RELAY_SESSIONS`
/// (which only kicks in *after* the spawned task has read and
/// parsed the first message).
///
/// The permit is held for the **lifetime of the accepted session**: relay
/// bridges keep it in their task, while direct/relay-target handoffs transfer
/// it with both stream halves into the upload subsystem. The cap therefore
/// bounds relays, hole-punched direct connections, and in-progress handshakes.
/// Sized at 64 to leave room for normal traffic spikes while still being
/// orders of magnitude below a real scheduler/memory exhaustion threshold.
const QUIC_ACCEPT_INFLIGHT_CAP: usize = 64;
const QUIC_ACCEPT_RESERVED_FRIENDS: usize = 8;
const QUIC_ACCEPT_ORDINARY_CAP: usize = QUIC_ACCEPT_INFLIGHT_CAP - QUIC_ACCEPT_RESERVED_FRIENDS;
/// Concurrent handshakes when ordinary session slots are full, so a friend can
/// prove identity before spending a reserved session permit.
const QUIC_HANDSHAKE_OVERFLOW_CAP: usize = 16;
const QUIC_PENDING_PER_IP: usize = 4;
const QUIC_ACTIVE_PER_PRINCIPAL: usize = 4;
const QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const QUIC_FIRST_STREAM_TIMEOUT: Duration = Duration::from_secs(8);
/// Close reasons for a connection the accept loop has no room for. It closes
/// before reading a request, so no REJECT can carry that answer, and 1.7.0
/// relays send the same bytes.
const CLOSE_FRIEND_RESERVE: &[u8] = b"friend reserve requires pinned identity";
const CLOSE_NO_SESSION_CAPACITY: &[u8] = b"no session capacity";
const CLOSE_PRINCIPAL_CAP: &[u8] = b"active principal session cap reached";

/// Whether a dial failed because the far end turned the handshake away, as
/// one with no room for it does before it proves who it is.
pub(in crate::network) fn handshake_refused(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<quinn::ConnectionError>(),
        Some(quinn::ConnectionError::ConnectionClosed(close))
            if close.error_code == quinn::TransportErrorCode::CONNECTION_REFUSED
    )
}

/// Whether the far end closed `conn` for want of room.
pub(in crate::network) fn closed_for_capacity(conn: &quinn::Connection) -> bool {
    matches!(
        conn.close_reason(),
        Some(quinn::ConnectionError::ApplicationClosed(close))
            if [CLOSE_FRIEND_RESERVE, CLOSE_NO_SESSION_CAPACITY, CLOSE_PRINCIPAL_CAP]
                .contains(&close.reason.as_ref())
    )
}

enum PreSessionPermit {
    Ordinary(tokio::sync::OwnedSemaphorePermit),
    HandshakeOverflow(tokio::sync::OwnedSemaphorePermit),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuicIncomingAddressPolicy {
    /// Blocked, and nothing proves the source sent it: drop without a reply.
    Ignore,
    /// Blocked, at an address that has proven itself: refuse.
    Refuse,
    Retry,
    ApplyAdmissionLimits,
}

/// What to do with an inbound QUIC connection, before any per-IP accounting.
///
/// The ban list and IP filter come before Retry. A Retry is a send to an
/// address nothing has validated, and answering a blocked one gives it a
/// reply it was never owed — anything that treats "we sent to it" as a signal
/// would then count it. A blocked source with an unproven address gets
/// nothing at all, since a refusal would be the same send.
fn quic_incoming_address_policy(
    remote_address_validated: bool,
    blocked: bool,
) -> QuicIncomingAddressPolicy {
    match (blocked, remote_address_validated) {
        (true, false) => QuicIncomingAddressPolicy::Ignore,
        (true, true) => QuicIncomingAddressPolicy::Refuse,
        (false, false) => QuicIncomingAddressPolicy::Retry,
        (false, true) => QuicIncomingAddressPolicy::ApplyAdmissionLimits,
    }
}

struct PendingIpGuard {
    counts: std::sync::Arc<parking_lot::Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for PendingIpGuard {
    fn drop(&mut self) {
        let mut counts = self.counts.lock();
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ActiveSessionPrincipal {
    Friend([u8; 16]),
    Ip(IpAddr),
}

struct ActiveSessionGuard {
    counts: std::sync::Arc<parking_lot::Mutex<HashMap<ActiveSessionPrincipal, usize>>>,
    principal: ActiveSessionPrincipal,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        let mut counts = self.counts.lock();
        if let Some(count) = counts.get_mut(&self.principal) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.principal);
            }
        }
    }
}

fn try_acquire_active_session(
    counts: &std::sync::Arc<parking_lot::Mutex<HashMap<ActiveSessionPrincipal, usize>>>,
    principal: ActiveSessionPrincipal,
) -> Option<std::sync::Arc<ActiveSessionGuard>> {
    let mut locked = counts.lock();
    let count = locked.entry(principal).or_insert(0);
    if *count >= QUIC_ACTIVE_PER_PRINCIPAL {
        return None;
    }
    *count += 1;
    drop(locked);
    Some(std::sync::Arc::new(ActiveSessionGuard {
        counts: counts.clone(),
        principal,
    }))
}

struct QuicSessionGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
    _active: std::sync::Arc<ActiveSessionGuard>,
}

struct GuardedRead<R> {
    inner: R,
    _guard: std::sync::Arc<QuicSessionGuard>,
}

impl<R: AsyncRead + Unpin> AsyncRead for GuardedRead<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

struct GuardedWrite<W> {
    inner: W,
    _guard: std::sync::Arc<QuicSessionGuard>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for GuardedWrite<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const RELAY_PACE_CHUNK: usize = 16 * 1024;
/// How long a paced bridge may go without winning any upload allowance
/// before the session is torn down.
///
/// Pacing makes starvation reachable: with a small cap and busy file-upload
/// slots, `yield_then_take_upload` can wait indefinitely. The bridge watchdog
/// ([`relay_bridge_stalled`]) would end such a session too; failing here first
/// names the cause.
const RELAY_STALL_TIMEOUT: Duration = Duration::from_secs(120);

/// Copy `reader` → `writer`, yielding to file-upload slots when a cap is set.
///
/// `tokio::io::copy` would drain the uplink as fast as TCP/QUIC allow, on
/// top of the token bucket file uploads already live in. HighID nodes that
/// serve as a Kad buddy are also the nodes that donate relay, so an
/// unmetered bridge looked like "buddy serving killed my upload speed".
///
/// Each chunk is also added to `moved` as it lands, which is what the bridge's
/// progress watchdog reads and what the session is credited with when it ends
/// in an error, as most eD2K sessions do.
async fn copy_yielding_to_file_uploads<R, W>(
    reader: &mut R,
    writer: &mut W,
    limiter: &crate::bandwidth::limiter::BandwidthLimiter,
    max_bytes: u64,
    moved: &std::sync::atomic::AtomicU64,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_PACE_CHUNK];
    let mut copied = 0u64;
    loop {
        if copied >= max_bytes {
            break;
        }
        let want = ((max_bytes - copied) as usize).min(buf.len());
        let n = reader.read(&mut buf[..want]).await?;
        if n == 0 {
            break;
        }
        if tokio::time::timeout(RELAY_STALL_TIMEOUT, limiter.yield_then_take_upload(n as u64))
            .await
            .is_err()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "relay starved: file uploads hold the whole upload cap",
            ));
        }
        writer.write_all(&buf[..n]).await?;
        copied += n as u64;
        moved.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(copied)
}

/// Resolves once `moved` has stood still for `idle`, checking every `check`.
///
/// Covers what neither copy direction can see alone: a read that never returns
/// because the far side went silent, and a write parked on flow control
/// because nobody is reading.
async fn relay_bridge_stalled(
    moved: &std::sync::atomic::AtomicU64,
    idle: Duration,
    check: Duration,
) {
    let mut seen = moved.load(std::sync::atomic::Ordering::Relaxed);
    let mut since = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(check).await;
        let now = moved.load(std::sync::atomic::Ordering::Relaxed);
        if now != seen {
            seen = now;
            since = tokio::time::Instant::now();
        } else if since.elapsed() >= idle {
            return;
        }
    }
}

/// What the accept loop needs in order to serve a chat attachment.
///
/// The loop runs detached from `NetworkState`, so the two things a grant lookup
/// needs travel to it as handles, the way the operator's filter already does.
/// `our_ed25519_seed` is here because the capability on a stream request is a
/// pairwise derivation: the peer's public key comes off its certificate, and
/// this is the other half.
#[derive(Clone)]
pub struct AttachServeContext {
    pub db: std::sync::Arc<crate::storage::database::Database>,
    pub our_ed25519_seed: [u8; 32],
    /// For the sender's own progress bar: the friend reading the file is the
    /// only one who knows how far it has got, and this is where it is read.
    pub app_handle: crate::host::AppHandle,
}

/// The grant table room transfers are served from. The event loop owns the
/// transfers; this is the part of them the accept task can see.
#[derive(Clone)]
pub struct RoomXferServeContext {
    pub grants: super::xfer::StreamGrants,
}

/// Both serve contexts, for a carrier other than the QUIC accept loop: the
/// upload listener's secure TCP sessions, which are the fallback when a
/// recipient cannot reach our QUIC port.
#[derive(Clone)]
pub struct FileStreamServe {
    pub chat: AttachServeContext,
    pub room: RoomXferServeContext,
}

/// Serve a friend's chat-attachment request on a stream whose carrier has
/// proved the friend's identity: the QUIC certificate, or the secure TCP
/// stream's Noise handshake. `header` is the request's first seven bytes,
/// already read to tell what the stream is.
///
/// `None` when the peer is not a friend. Otherwise the serve result, and the
/// progress the carrier settles once it knows whether every byte arrived —
/// which each carrier learns its own way. What was sent counts against the
/// friend in `credits` (see [`note_sent_over_ember`]).
#[allow(clippy::too_many_arguments)]
pub async fn serve_chat_attachment_stream<R, W>(
    ctx: &AttachServeContext,
    friends: &crate::app_state::SharedFriendHashes,
    peer_id: [u8; 16],
    peer_pubkey: [u8; 32],
    recv: &mut R,
    send: &mut W,
    header: &[u8; 7],
    limiter: &crate::bandwidth::limiter::BandwidthLimiter,
    credits: Option<&SharedCredits>,
) -> Option<(anyhow::Result<u64>, crate::network::chat_attach::ServeProgress)>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    // Friendship is checked here as well as by the grant. A grant only exists
    // for a friend, but a removed friend's grant would otherwise outlive the
    // friendship until it expired.
    if !friends.read().await.contains(&peer_id) {
        debug!(
            "Refusing attachment stream from non-friend {}",
            hex::encode(peer_id)
        );
        return None;
    }
    let peer_hex = hex::encode(peer_id);
    let mut progress = crate::network::chat_attach::ServeProgress::default();
    let served = super::attach_stream::serve_attachment(
        recv,
        send,
        header,
        |xfer_id| {
            let now = chrono::Utc::now().timestamp();
            let (path, size, root_hex) =
                ctx.db
                    .chat_attachment_grant(&hex::encode(xfer_id), &peer_hex, now)?;
            let mut root = [0u8; 32];
            hex::decode_to_slice(&root_hex, &mut root).ok()?;
            let capability =
                super::attach::derive_attach_capability(&ctx.our_ed25519_seed, &peer_pubkey, xfer_id)?;
            Some((std::path::PathBuf::from(path), size, root, capability))
        },
        |xfer_id, position, size| {
            // Removing the friend has to end a stream already running, as it
            // refuses the next one. A contended lock is not a removal; the
            // next chunk looks again.
            let still_friend = friends
                .try_read()
                .map_or(true, |set| set.contains(&peer_id));
            still_friend
                && progress.note(&ctx.db, &ctx.app_handle, xfer_id, &peer_hex, position, size)
        },
        Some(limiter),
    )
    .await;
    // In the default log either way: the friend's side says why its receive
    // stopped, and this is the only record of where ours did.
    let (reached, size) = progress.reached();
    match &served {
        Ok(0) => debug!("No live attachment grant for {peer_hex}"),
        Ok(bytes) => info!("Chat attachment: served {bytes} byte(s) to {peer_hex}"),
        Err(e) => info!(
            "Chat attachment: stream to {peer_hex} stopped at {reached} of {size} bytes: {e}"
        ),
    }
    note_sent_over_ember(credits, Some(peer_id), served.as_ref().ok().copied()).await;
    Some((served, progress))
}

/// The credit ledger a file stream's serve records what it sent in.
pub type SharedCredits = std::sync::Arc<tokio::sync::RwLock<crate::network::ed2k::credits::CreditManager>>;

/// Count `sent` bytes, sent to the Ember identity `peer` over one of Ember's
/// own streams, against the eD2K user hash it is proven to own, as an upload
/// to it over eD2K would count. Nothing when either is unknown.
async fn note_sent_over_ember(credits: Option<&SharedCredits>, peer: Option<[u8; 16]>, sent: Option<u64>) {
    if let (Some(credits), Some(peer), Some(sent)) = (credits, peer, sent) {
        credits.write().await.add_uploaded_over_ember(&peer, sent);
    }
}

/// Serve a room member's transfer request on a stream whose carrier has proved
/// the member's key. Not a friend check: the grant names the member the file
/// was offered to, so only that member can read it — and only while the event
/// loop still holds the transfer.
pub async fn serve_room_transfer_stream<R, W>(
    ctx: &RoomXferServeContext,
    peer_pubkey: [u8; 32],
    recv: &mut R,
    send: &mut W,
    header: &[u8; 7],
    limiter: &crate::bandwidth::limiter::BandwidthLimiter,
    credits: Option<&SharedCredits>,
) -> anyhow::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let grants = ctx.grants.clone();
    let mut progress = None;
    let mut started_at = None;
    let served = super::attach_stream::serve_stream(
        super::attach::ROOM_XFER_STREAM_MSG_TYPE,
        recv,
        send,
        header,
        |xfer_id| {
            let (grant, grant_progress) = super::xfer::stream_grant_for(&grants, xfer_id, &peer_pubkey)?;
            progress = Some(grant_progress);
            Some(grant)
        },
        // Called only once the request's tag has verified.
        |xfer_id, position, _size| {
            started_at.get_or_insert(position);
            super::xfer::note_stream_served(&grants, xfer_id, &peer_pubkey, position)
        },
        Some(limiter),
    )
    .await;
    match &served {
        Ok(0) => debug!("No live room transfer grant for this member"),
        Ok(bytes) => debug!("Ember Transfer: streamed {bytes} byte(s)"),
        Err(e) => debug!("Room transfer stream failed: {e}"),
    }
    let counted = match (&served, progress, started_at) {
        (Ok(sent), Some(progress), Some(from)) => progress.count_served(from, from.saturating_add(*sent)),
        _ => 0,
    };
    let peer = super::crypto::node_id_from_ed25519_bytes(&peer_pubkey);
    note_sent_over_ember(credits, peer, Some(counted).filter(|&bytes| bytes > 0)).await;
    served
}

/// Serve a follower's request for a file of a feed we publish (see
/// `network::feed_direct`). Anyone may ask, friend or not: a feed is public to
/// whoever has its link, and the request names the file by an id only the
/// link and the list let one compute. A few at a time, lists apart from
/// files, and a share of them to one `follower` (its proven node id, with the
/// address it asks from where the carrier knows it); past that the request is
/// refused as busy, and the follower asks again later. Returns the stream's
/// id once this follower has been sent the whole file, over this stream and
/// those before it, for the caller to count the download once the follower
/// says it has it. With `lists_only`, as over the server relay, only a
/// feed's list is served.
pub async fn serve_feed_stream<R, W>(
    recv: &mut R,
    send: &mut W,
    header: &[u8; 7],
    follower: impl Into<crate::network::feed_direct::Caller>,
    limiter: &crate::bandwidth::limiter::BandwidthLimiter,
    credits: Option<&SharedCredits>,
    lists_only: bool,
) -> anyhow::Result<Option<[u8; 16]>>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let caller: crate::network::feed_direct::Caller = follower.into();
    let follower = caller.node;
    let busy = std::sync::atomic::AtomicBool::new(false);
    let mut streamed: Option<([u8; 16], u64)> = None;
    let mut sent = 0u64;
    let served = super::attach_stream::serve_feed_stream(
        recv,
        send,
        header,
        |xfer_id| {
            let file = crate::network::feed_direct::served(xfer_id, lists_only);
            busy.store(file == Err(super::attach::AttachStreamStatus::Busy), std::sync::atomic::Ordering::Relaxed);
            file
        },
        // Taken once the file's chunk list is ready, so a dialer that sends
        // nothing, asks for nothing we serve, or waits on a hash, holds none.
        |xfer_id| {
            let list = crate::network::feed_direct::is_list(xfer_id);
            let slot = crate::network::feed_direct::serve_slot(caller, list);
            busy.store(slot.is_none(), std::sync::atomic::Ordering::Relaxed);
            slot.ok_or(super::attach::AttachStreamStatus::Busy)
        },
        |xfer_id, position, size| {
            let (_, from) = *streamed.get_or_insert((*xfer_id, position));
            sent = position.saturating_sub(from).min(size);
            true
        },
        Some(limiter),
    )
    .await;
    match &served {
        Ok(0) if busy.load(std::sync::atomic::Ordering::Relaxed) => debug!("Feed stream refused as busy: no slot free, or the file's checks not ready"),
        Ok(0) => debug!("No feed file of ours under the id a follower asked for"),
        Ok(bytes) => debug!("Feed stream: served {bytes} byte(s)"),
        Err(e) => debug!("Feed stream failed: {e}"),
    }
    note_sent_over_ember(credits, follower, served.as_ref().ok().copied()).await;
    let whole = streamed.and_then(|(xfer_id, _)| {
        let follower = follower?;
        crate::network::feed_direct::note_served(&xfer_id, follower, sent).then_some(xfer_id)
    });
    served.map(|_| whole)
}

/// How long a sender holds an attachment connection open after the last chunk,
/// waiting for the friend to confirm it has every byte.
const ATTACH_DELIVERY_TIMEOUT: Duration = Duration::from_secs(30);

/// Wait for a finished attachment stream to reach the friend.
///
/// True once the friend has acknowledged every byte, or has closed the
/// connection saying the file arrived — it closes the moment it has the last
/// chunk, and that close can overtake the acknowledgement. Anything else, the
/// timeout included, is not delivery.
async fn attachment_delivered(send: &quinn::SendStream) -> bool {
    match tokio::time::timeout(ATTACH_DELIVERY_TIMEOUT, send.stopped()).await {
        Ok(Ok(None)) => true,
        Ok(Err(quinn::StoppedError::ConnectionLost(
            quinn::ConnectionError::ApplicationClosed(close),
        ))) => close.reason.as_ref() == super::attach::ATTACH_CLOSE_RECEIVED,
        _ => false,
    }
}

/// The next connection on `endpoint`, or never when there is none.
async fn accept_or_wait(endpoint: Option<&quinn::Endpoint>) -> Option<quinn::Incoming> {
    match endpoint {
        Some(endpoint) => endpoint.accept().await,
        None => std::future::pending().await,
    }
}

/// Run the QUIC accept loop. Handles six kinds of inbound QUIC connections:
///   4. **Chat attachment** — a friend is fetching a file we offered them in
///      chat. Dispatched on [`super::attach::ATTACH_STREAM_MSG_TYPE`] and
///      authorized by the certificate identity plus the grant; see
///      [`super::attach_stream::serve_attachment`].
///   5. **Room transfer** — a room member is fetching a file we offered them.
///      Dispatched on [`super::attach::ROOM_XFER_STREAM_MSG_TYPE`] and
///      authorized the same way against [`RoomXferServeContext::grants`].
///   6. **Feed file** — a follower is fetching a file of a feed we publish.
///      Dispatched on [`super::attach::FEED_STREAM_MSG_TYPE`] and authorized
///      by the file being in one; see [`serve_feed_stream`].
///
/// The original three:
///   1. **RELAY_REQUEST** — peer wants us to relay a LowID transfer (existing relay logic)
///   2. **RELAY_CONNECT** — a relay node is forwarding a client to us (relay target)
///   3. **Raw eMule bytes** — hole-punched direct connection
///
/// Cases 2 and 3 both mean *we* are the firewalled source being reached by a
/// downloader (via a relay operator, or directly via a successful hole
/// punch) — we remain the upload/server role at the eD2K protocol level, so
/// both hand their stream to the upload listener's `InboundStreamRequest`
/// path rather than `kad_callback_tx` (which only adopts sources for *our
/// own* pending downloads and has no consumer for a connection with no
/// matching active download).
#[allow(clippy::too_many_arguments)]
pub async fn run_quic_accept_loop(
    endpoint: std::sync::Arc<quinn::Endpoint>,
    // Accepted from on the same terms and under the same caps, which is why
    // one loop takes both rather than each endpoint running its own.
    legacy_endpoint: Option<std::sync::Arc<quinn::Endpoint>>,
    relay_manager: std::sync::Arc<tokio::sync::Mutex<RelayManager>>,
    inbound_stream_tx: tokio::sync::mpsc::Sender<
        crate::network::ed2k::upload::InboundStreamRequest,
    >,
    friend_hashes: crate::app_state::SharedFriendHashes,
    address_policy: RelayAddressPolicy,
    bandwidth_limiter: std::sync::Arc<crate::bandwidth::limiter::BandwidthLimiter>,
    attach_serve: Option<AttachServeContext>,
    room_serve: Option<RoomXferServeContext>,
    credits: Option<SharedCredits>,
) {
    info!("QUIC accept loop started on {:?}", endpoint.local_addr());
    let ordinary_sem = std::sync::Arc::new(tokio::sync::Semaphore::new(QUIC_ACCEPT_ORDINARY_CAP));
    let reserved_sem =
        std::sync::Arc::new(tokio::sync::Semaphore::new(QUIC_ACCEPT_RESERVED_FRIENDS));
    let handshake_overflow_sem =
        std::sync::Arc::new(tokio::sync::Semaphore::new(QUIC_HANDSHAKE_OVERFLOW_CAP));
    let pending_ip_counts =
        std::sync::Arc::new(parking_lot::Mutex::new(HashMap::<IpAddr, usize>::new()));
    let active_session_counts = std::sync::Arc::new(parking_lot::Mutex::new(HashMap::<
        ActiveSessionPrincipal,
        usize,
    >::new()));
    loop {
        let incoming = tokio::select! {
            accepted = endpoint.accept() => match accepted {
                Some(inc) => inc,
                None => {
                    info!("QUIC accept loop: endpoint closed");
                    break;
                }
            },
            Some(inc) = accept_or_wait(legacy_endpoint.as_deref()) => inc,
        };

        let remote_ip = incoming.remote_address().ip();
        // Before any per-IP accounting or handshake work: the operator's filter
        // and ban list apply to this transport exactly as they do to inbound
        // eD2K TCP. A blocked peer is not asked to prove its address, it is
        // turned away.
        let refusal =
            quic_peer_ipv4(remote_ip).and_then(|peer_v4| address_policy.inbound_refusal(peer_v4));
        match quic_incoming_address_policy(incoming.remote_address_validated(), refusal.is_some()) {
            QuicIncomingAddressPolicy::Ignore => {
                debug!(
                    "QUIC accept: dropping unvalidated inbound from {remote_ip}: {}",
                    refusal.unwrap_or_default()
                );
                incoming.ignore();
                continue;
            }
            QuicIncomingAddressPolicy::Refuse => {
                debug!(
                    "QUIC accept: refusing inbound from {remote_ip}: {}",
                    refusal.unwrap_or_default()
                );
                incoming.refuse();
                continue;
            }
            QuicIncomingAddressPolicy::Retry => {
                let remote = incoming.remote_address();
                if let Err(error) = incoming.retry() {
                    debug!("QUIC accept: failed to issue Retry to {remote}: {error}");
                }
                continue;
            }
            QuicIncomingAddressPolicy::ApplyAdmissionLimits => {}
        }
        {
            let mut counts = pending_ip_counts.lock();
            let count = counts.entry(remote_ip).or_insert(0);
            if *count >= QUIC_PENDING_PER_IP {
                drop(counts);
                incoming.refuse();
                continue;
            }
            *count += 1;
        }
        let pending_ip_guard = PendingIpGuard {
            counts: pending_ip_counts.clone(),
            ip: remote_ip,
        };

        // Prefer an ordinary session slot. If none remain, admit a short-lived
        // handshake overflow permit so a friend can prove identity before we
        // spend a reserved session slot (non-friends never hold reserved).
        let pre_session = match ordinary_sem.clone().try_acquire_owned() {
            Ok(permit) => PreSessionPermit::Ordinary(permit),
            Err(_) => match handshake_overflow_sem.clone().try_acquire_owned() {
                Ok(permit) => PreSessionPermit::HandshakeOverflow(permit),
                Err(_) => {
                    debug!(
                        "QUIC accept: at concurrency cap, refusing inbound from {:?}",
                        incoming.remote_address(),
                    );
                    drop(pending_ip_guard);
                    incoming.refuse();
                    continue;
                }
            },
        };

        let ordinary_sem = ordinary_sem.clone();
        let reserved_sem = reserved_sem.clone();
        let mgr = relay_manager.clone();
        let ep = endpoint.clone();
        let cb_tx = inbound_stream_tx.clone();
        let friends = friend_hashes.clone();
        let active_counts = active_session_counts.clone();
        let policy = address_policy.clone();
        let limiter = bandwidth_limiter.clone();
        let attach_serve = attach_serve.clone();
        let room_serve = room_serve.clone();
        let credits = credits.clone();
        let accepted_at = tokio::time::Instant::now();
        tokio::spawn(async move {
            let pending_ip_guard = pending_ip_guard;
            let conn = match tokio::time::timeout_at(accepted_at + QUIC_HANDSHAKE_TIMEOUT, incoming)
                .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    debug!("Relay accept: handshake failed: {e}");
                    return;
                }
                Err(_) => {
                    debug!("Relay accept: handshake deadline exceeded for {remote_ip}");
                    return;
                }
            };
            // Handshake finished — release per-IP pending so long relays do not
            // starve other peers behind the same NAT address.
            drop(pending_ip_guard);

            let remote = conn.remote_address();
            debug!("Relay accept: new QUIC connection from {remote}");
            let peer_node_id = super::quic::connection_node_id(&conn);
            let known_friend = match peer_node_id {
                Some(node_id) => friends.read().await.contains(&node_id),
                None => false,
            };

            let session_permit = match pre_session {
                PreSessionPermit::Ordinary(permit) => permit,
                PreSessionPermit::HandshakeOverflow(_overflow) => {
                    if !known_friend {
                        conn.close(0u32.into(), CLOSE_FRIEND_RESERVE);
                        return;
                    }
                    match reserved_sem.try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => match ordinary_sem.try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => {
                                conn.close(0u32.into(), CLOSE_NO_SESSION_CAPACITY);
                                return;
                            }
                        },
                    }
                }
            };
            let principal = match (known_friend, peer_node_id) {
                (true, Some(node_id)) => ActiveSessionPrincipal::Friend(node_id),
                _ => ActiveSessionPrincipal::Ip(remote_ip),
            };
            let Some(active_session_guard) = try_acquire_active_session(&active_counts, principal)
            else {
                conn.close(0u32.into(), CLOSE_PRINCIPAL_CAP);
                return;
            };
            // The same shared guard follows handed-off streams into the upload
            // subsystem. For relay bridges it remains local to this task.
            // Either way, the ordinary/reserved permit and principal count are
            // released together exactly once when the final guard clone drops.
            let session_guard = std::sync::Arc::new(QuicSessionGuard {
                _permit: session_permit,
                _active: active_session_guard,
            });

            let (mut init_send, mut init_recv) = match tokio::time::timeout_at(
                accepted_at + QUIC_FIRST_STREAM_TIMEOUT,
                conn.accept_bi(),
            )
            .await
            {
                Ok(Ok(streams)) => streams,
                Ok(Err(e)) => {
                    debug!("Relay accept: accept_bi failed from {remote}: {e}");
                    return;
                }
                Err(_) => {
                    debug!("Relay accept: timed out waiting for a stream from {remote}");
                    return;
                }
            };

            // Read the first 7 bytes to determine connection type.
            // Relay framing: [msg_type(1) | session_id(4 LE) | payload_len(2 LE)]
            // eMule protocol: first byte >= 0xC5 (0xE3=ED2K, 0xC5=eMule, 0xD4=packed)
            let mut header = [0u8; 7];
            if let Err(e) =
                read_relay_control(&mut init_recv, &mut header, "read initial header").await
            {
                debug!("QUIC accept: failed to read header from {remote}: {e}");
                return;
            }

            let msg_type = header[0];

            if msg_type == super::attach::ATTACH_STREAM_MSG_TYPE {
                // A friend fetching a file we offered them in chat. Two things
                // have to hold, and the certificate is the load-bearing one:
                // the dialer's node id comes off the key the TLS handshake
                // proved possession of, and an Ember node id is
                // BLAKE3(ed25519_pub)[..16] — the same sixteen bytes a friend is
                // known by. The grant is then looked up for *that* peer, so a
                // friend cannot spend another friend's transfer.
                // Only friends are ever granted a chat attachment, and the
                // handshake already said whether this is one. A stranger is
                // closed here, before the request is read or any grant looked
                // up for them.
                if !known_friend {
                    debug!("QUIC accept: attachment stream from {remote} refused: not a friend");
                    conn.close(0u32.into(), b"attachments are for friends");
                    return;
                }
                let Some(ctx) = attach_serve else {
                    debug!("QUIC accept: attachment stream from {remote} but attachments are off");
                    return;
                };
                let (Some(peer_id), Some(peer_pubkey)) = (
                    peer_node_id,
                    super::quic::connection_ed25519_pubkey(&conn),
                ) else {
                    debug!("QUIC accept: attachment stream from {remote} has no Ember identity");
                    return;
                };
                let Some((served, progress)) = serve_chat_attachment_stream(
                    &ctx,
                    &friends,
                    peer_id,
                    peer_pubkey,
                    &mut init_recv,
                    &mut init_send,
                    &header,
                    limiter.as_ref(),
                    credits.as_ref(),
                )
                .await
                else {
                    return;
                };
                // The stream is the whole conversation, but returning drops the
                // last handle on the connection, and quinn closes it on the spot
                // — discarding whatever is still queued, which after a fast
                // write loop can be most of the file. Hold it until the friend
                // has it all.
                let _ = init_send.finish();
                let delivered = attachment_delivered(&init_send).await;
                progress.finish(&ctx.db, &ctx.app_handle, served.is_ok() && delivered);
                return;
            }

            if msg_type == super::attach::ROOM_XFER_STREAM_MSG_TYPE {
                // A room member fetching a file we offered them. Not a friend
                // check: the grant names the member it was offered to, and the
                // dialer's key comes off the certificate the handshake proved,
                // so only that member can read it — and only while the event
                // loop still holds the transfer.
                let Some(ctx) = room_serve else {
                    debug!("QUIC accept: room transfer stream from {remote} but it is off");
                    return;
                };
                let Some(peer_pubkey) = super::quic::connection_ed25519_pubkey(&conn) else {
                    debug!("QUIC accept: room transfer stream from {remote} has no Ember identity");
                    return;
                };
                let _ = serve_room_transfer_stream(
                    &ctx,
                    peer_pubkey,
                    &mut init_recv,
                    &mut init_send,
                    &header,
                    limiter.as_ref(),
                    credits.as_ref(),
                )
                .await;
                // As for an attachment: returning drops the connection, and
                // quinn would discard whatever is still queued.
                let _ = init_send.finish();
                let _ = attachment_delivered(&init_send).await;
                return;
            }

            if msg_type == super::attach::FEED_STREAM_MSG_TYPE {
                // A follower fetching a file of a feed we publish. No identity
                // check: a feed is public, and the request's id is the grant.
                // The certificate names who it was, for the download count.
                let finished = serve_feed_stream(
                    &mut init_recv,
                    &mut init_send,
                    &header,
                    crate::network::feed_direct::Caller { node: peer_node_id, address: Some(remote_ip) },
                    limiter.as_ref(),
                    credits.as_ref(),
                    false,
                )
                .await;
                let _ = init_send.finish();
                let delivered = attachment_delivered(&init_send).await;
                if let (Ok(Some(xfer_id)), true, Some(follower)) = (finished, delivered, peer_node_id) {
                    crate::network::feed_direct::note_downloaded(&xfer_id, follower);
                }
                return;
            }

            if msg_type == MSG_RELAY_REQUEST {
                // === Peer relay request: initiator wants us to relay ===
                // We have only read the 7-byte header, so call the
                // header-only decoder rather than `decode_relay_message`,
                // which requires the full body to be present.
                let (_mt, peer_session_id, payload_len) = match decode_relay_header(&header) {
                    Some(decoded) => decoded,
                    None => {
                        debug!("QUIC accept: invalid RELAY_REQUEST header from {remote}");
                        return;
                    }
                };
                if !relay_request_payload_len_ok(payload_len as usize) {
                    debug!(
                        "QUIC accept: RELAY_REQUEST from {remote} has unexpected payload_len {payload_len} (want {RELAY_REQUEST_V2_PAYLOAD_LEN} or {RELAY_REQUEST_V3_PAYLOAD_LEN}; v1 hash-only requests are rejected)"
                    );
                    // Echo reject when we can (session id is in the header).
                    send_relay_reject(&mut init_send, peer_session_id, REJECT_AUTH).await;
                    return;
                }

                let mut payload_buf = vec![0u8; payload_len as usize];
                if let Err(e) = read_relay_control(
                    &mut init_recv,
                    &mut payload_buf,
                    "read relay request payload",
                )
                .await
                {
                    debug!("QUIC accept: failed to read request payload from {remote}: {e}");
                    return;
                }

                let verified =
                    match parse_and_verify_relay_request(peer_session_id, &payload_buf) {
                        Ok(req) => req,
                        Err(reason) => {
                            debug!("QUIC accept: refusing relay request from {remote}: {reason}");
                            send_relay_reject(&mut init_send, peer_session_id, REJECT_BAD_SIGNATURE).await;
                            return;
                        }
                    };

                // Who is asking decides whether we relay at all: a valid
                // signature over a public attestation hash is not authority to
                // spend this node's uplink on a caller-chosen destination.
                if let Some(reason) = relay_requester_refusal(
                    peer_node_id,
                    verified.requester_ember_hash,
                    known_friend,
                ) {
                    debug!(
                        "QUIC accept: refusing relay request from {remote} ({}): {reason}",
                        hex::encode(verified.requester_ember_hash)
                    );
                    send_relay_reject(&mut init_send, peer_session_id, REJECT_AUTH).await;
                    return;
                }

                // Refuse destinations we must not dial (SSRF/scan guard), and
                // then the ones the operator has told us not to reach: a relay
                // target is an outbound dial to an address a *remote* peer
                // chose, so `ipfilter.dat` applies unconditionally here — the
                // `filter_incoming_connections` toggle is about inbound only.
                if let Some(reason) =
                    relay_target_refusal(verified.target_ip, verified.target_port, remote)
                        .or_else(|| policy.outbound_refusal(verified.target_ip))
                {
                    debug!(
                        "QUIC accept: refusing relay to target {}:{} from {remote}: {reason}",
                        verified.target_ip, verified.target_port
                    );
                    send_relay_reject(&mut init_send, peer_session_id, REJECT_BAD_TARGET).await;
                    return;
                }

                // Decide under the lock, write outside it. `init_send` is the
                // write half of a stream the *peer* opened, so the peer controls
                // its flow-control credit and can stall the write indefinitely.
                // Holding this guard across that write froze the whole network
                // event loop, which takes the same mutex on its relay-cleanup
                // tick — one connection advertising zero credit was enough.
                let reject_reason = {
                    let mut mgr_lock = mgr.lock().await;
                    if !mgr_lock.enabled {
                        debug!(
                            "QUIC accept: refusing relay request from {remote}: relaying for peers is off"
                        );
                        Some(REJECT_AUTH)
                    } else if !mgr_lock.accepts_attestation_hash(&verified.attestation_hash) {
                        debug!(
                            "QUIC accept: refusing relay request from {remote}: unknown or expired attestation hash"
                        );
                        Some(REJECT_AUTH)
                    } else if !mgr_lock
                        .consume_request_nonce(&verified.requester_pubkey, &verified.nonce)
                    {
                        debug!("QUIC accept: refusing relay request from {remote}: replayed nonce");
                        Some(REJECT_BAD_SIGNATURE)
                    } else {
                        None
                    }
                };
                if let Some(reason) = reject_reason {
                    send_relay_reject(&mut init_send, peer_session_id, reason).await;
                    return;
                }

                bridge_relay_request(
                    &mgr,
                    &ep,
                    init_send,
                    init_recv,
                    peer_session_id,
                    verified,
                    remote,
                    &limiter,
                )
                .await;
            } else if msg_type == MSG_RELAY_CONNECT {
                // === Relay target: a relay node is forwarding a client to us ===
                let payload_len = u16::from_le_bytes([header[5], header[6]]) as usize;
                if payload_len != 16 {
                    debug!(
                        "QUIC accept: RELAY_CONNECT payload length {payload_len} from {remote} (expected 16)"
                    );
                    return;
                }
                let mut file_hash = [0u8; 16];
                if let Err(e) =
                    read_relay_control(&mut init_recv, &mut file_hash, "read relay file hash").await
                {
                    debug!(
                        "QUIC accept: failed to read RELAY_CONNECT file hash from {remote}: {e}"
                    );
                    return;
                }

                info!(
                    "QUIC accept: relay-target connection from {remote}, file {}",
                    hex::encode(file_hash)
                );

                let req = crate::network::ed2k::upload::InboundStreamRequest {
                    peer_addr: remote,
                    reader: Box::new(GuardedRead {
                        inner: init_recv,
                        _guard: session_guard.clone(),
                    }),
                    writer: Box::new(GuardedWrite {
                        inner: init_send,
                        _guard: session_guard.clone(),
                    }),
                    // We are the relay *target*, i.e. the peer being reached;
                    // the initiator drives the eD2K handshake.
                    serve_friend_ember_hash: None,
                    // `remote` is the relay node, not the peer behind it.
                    relayed: true,
                    friend_relay: false,
                };
                if let Err(e) = cb_tx.try_send(req) {
                    debug!("QUIC accept: dropping relay-target stream from {remote}: {e}");
                }
            } else {
                // === Hole-punch or other direct connection ===
                info!(
                    "QUIC accept: direct connection from {remote} (first byte 0x{:02X})",
                    header[0]
                );

                let chained = std::io::Cursor::new(header.to_vec()).chain(init_recv);
                let req = crate::network::ed2k::upload::InboundStreamRequest {
                    peer_addr: remote,
                    reader: Box::new(GuardedRead {
                        inner: chained,
                        _guard: session_guard.clone(),
                    }),
                    writer: Box::new(GuardedWrite {
                        inner: init_send,
                        _guard: session_guard.clone(),
                    }),
                    // The peer that dialed us drives the eD2K handshake, so an
                    // accepted punch is always the inbound role. The serve role
                    // belongs to whichever side *initiated* a transfer punch,
                    // and that side never arrives through this accept loop.
                    serve_friend_ember_hash: None,
                    relayed: false,
                    friend_relay: false,
                };
                if let Err(e) = cb_tx.try_send(req) {
                    debug!("QUIC accept: dropping direct stream from {remote}: {e}");
                }
            }
        });
    }
    // The main endpoint closing is what ends the loop; the legacy one goes
    // with it, so its sessions close cleanly too.
    if let Some(legacy) = legacy_endpoint {
        legacy.close(0u32.into(), b"shutting down");
    }
}

/// Serve a RELAY_REQUEST that has passed every check on who is asking and
/// where to: take a session, reach the target, and only then ACCEPT and bridge.
#[allow(clippy::too_many_arguments)]
async fn bridge_relay_request(
    mgr: &tokio::sync::Mutex<RelayManager>,
    ep: &quinn::Endpoint,
    mut init_send: quinn::SendStream,
    init_recv: quinn::RecvStream,
    peer_session_id: u32,
    verified: RelayRequest,
    remote: SocketAddr,
    limiter: &crate::bandwidth::limiter::BandwidthLimiter,
) {
    let initiator_ip = match remote.ip() {
        std::net::IpAddr::V4(v4) => v4,
        _ => {
            debug!("QUIC accept: non-IPv4 remote {remote}");
            return;
        }
    };
    let initiator_port = remote.port();
    let target_ip = verified.target_ip;
    let target_port = verified.target_port;
    let file_hash = verified.file_hash;

    // As for the accept path's rejects: the capacity refusal must not
    // write while holding the manager lock.
    let session_id = {
        let created = {
            let mut mgr_lock = mgr.lock().await;
            mgr_lock.create_session(
                verified.requester_ember_hash,
                initiator_ip,
                initiator_port,
                target_ip,
                target_port,
                file_hash,
            )
        };
        match created {
            Some(sid) => sid,
            None => {
                send_relay_reject(&mut init_send, peer_session_id, REJECT_CAPACITY).await;
                debug!("QUIC accept: at capacity, rejected relay from {remote}");
                return;
            }
        }
    };

    info!(
        "Relay session {session_id}: request from {initiator_ip}:{initiator_port}, connecting to target {target_ip}:{target_port}"
    );

    // Target first, ACCEPT after. The initiator takes ACCEPT as a
    // working relay and starts speaking eD2K on the stream, so an
    // ACCEPT sent before the target answered turned every unreachable
    // target into a recorded success: its CLOSE arrived as the reply
    // to the initiator's Hello, and the relay's failure count was
    // cleared each time.
    let target_addr = SocketAddr::new(std::net::IpAddr::V4(target_ip), target_port);

    let target_result = tokio::time::timeout(
        RELAY_TARGET_CONNECT_TIMEOUT,
        connect_relay_target(
            ep,
            target_addr,
            session_id,
            &file_hash,
            verified.requester_ember_hash,
            verified.target_node_id,
        ),
    )
    .await;

    let unreachable = match &target_result {
        Ok(Ok(_)) => None,
        Ok(Err(e)) => Some(format!("target connect failed: {e}")),
        Err(_) => Some("target connect timed out".to_string()),
    };
    if let Some(why) = unreachable {
        info!("Relay session {session_id}: {why}");
        mgr.lock().await.remove_session(session_id);
        send_relay_reject(&mut init_send, peer_session_id, REJECT_TARGET_UNREACHABLE).await;
        return;
    }
    let Ok(Ok((mut tgt_send, tgt_recv))) = target_result else {
        return;
    };

    let moved = {
        let mut mgr_lock = mgr.lock().await;
        let counter = mgr_lock.get_session_mut(session_id).map(|session| {
            session.mark_active();
            session.bridge_counter()
        });
        if counter.is_some() {
            info!(
                "Relay session {session_id}: bridging ({} active sessions)",
                mgr_lock.active_count()
            );
        }
        counter
    };
    let Some(moved) = moved else {
        // Cleanup can reap the slot while the target connect is in
        // flight; bridging without it would leave the later
        // `remove_session` as a no-op. Nothing is accepted yet, so
        // the initiator still reads this as a refusal.
        let _ = tgt_send.finish();
        send_relay_reject(&mut init_send, peer_session_id, REJECT_CAPACITY).await;
        return;
    };

    let accept_msg = build_relay_accept(peer_session_id);
    if let Err(e) =
        write_relay_control(&mut init_send, &accept_msg, "send ACCEPT").await
    {
        debug!("QUIC accept: failed to send ACCEPT to {remote}: {e}");
        mgr.lock().await.remove_session(session_id);
        let _ = tgt_send.finish();
        return;
    }

    let bw_limit = RELAY_MAX_BYTES_PER_DIRECTION;
    let relay_result = tokio::time::timeout(RELAY_MAX_DURATION, async {
        let mut i2t_limited = init_recv.take(bw_limit);
        let mut t2i_limited = tgt_recv.take(bw_limit);
        // Each direction's end is passed on when it is reached, not once both
        // are: a peer that finishes and waits for the other side to do the same
        // would otherwise hold the session until the idle timeout.
        let i2t = async {
            let copied = copy_yielding_to_file_uploads(
                &mut i2t_limited,
                &mut tgt_send,
                limiter,
                bw_limit,
                &moved,
            )
            .await?;
            let _ = tgt_send.finish();
            Ok::<_, std::io::Error>(copied)
        };
        let t2i = async {
            let copied = copy_yielding_to_file_uploads(
                &mut t2i_limited,
                &mut init_send,
                limiter,
                bw_limit,
                &moved,
            )
            .await?;
            let _ = init_send.finish();
            Ok::<_, std::io::Error>(copied)
        };

        tokio::select! {
            joined = async { tokio::try_join!(i2t, t2i) } => match joined {
                Ok((i2t_bytes, t2i_bytes)) => {
                    if i2t_bytes >= bw_limit || t2i_bytes >= bw_limit {
                        info!(
                            "Relay session {session_id}: per-direction byte ceiling reached (i→t: {i2t_bytes}B, t→i: {t2i_bytes}B)"
                        );
                    } else {
                        info!(
                            "Relay session {session_id}: completed (i→t: {i2t_bytes}B, t→i: {t2i_bytes}B)"
                        );
                    }
                }
                Err(e) => {
                    debug!("Relay session {session_id}: IO error during relay: {e}");
                }
            },
            () = relay_bridge_stalled(
                &moved,
                RELAY_BRIDGE_IDLE_TIMEOUT,
                RELAY_BRIDGE_IDLE_CHECK,
            ) => {
                info!(
                    "Relay session {session_id}: nothing moved for {}s, closing the bridge",
                    RELAY_BRIDGE_IDLE_TIMEOUT.as_secs()
                );
            }
        }
    })
    .await;
    if relay_result.is_err() {
        debug!("Relay session {session_id}: max duration reached");
    }
    // Returning drops both connections, and quinn discards whatever they still
    // hold unsent, as it did the REJECT in `send_relay_reject`.
    let _ = init_send.finish();
    let _ = tgt_send.finish();
    let _ = tokio::time::timeout(RELAY_BRIDGE_DRAIN_TIMEOUT, async {
        tokio::join!(init_send.stopped(), tgt_send.stopped())
    })
    .await;

    {
        let mut mgr_lock = mgr.lock().await;
        if let Some(session) = mgr_lock.remove_session(session_id) {
            info!(
                "Relay session {session_id} ended: {} bytes relayed ({} active, {} total relayed)",
                session.bytes_relayed,
                mgr_lock.active_count(),
                mgr_lock.total_bytes_relayed(),
            );
        }
    }
}

/// Connect to a target peer for relay bridging. Sends RELAY_CONNECT to
/// inform the target that this is a relayed connection.
///
/// `requester_node_id` is the handshake-proven identity of the peer that asked
/// for the bridge, used to establish that the far end is somebody else.
/// `expected_target` is the identity a v3 request names, which the far end
/// must then be.
async fn connect_relay_target(
    endpoint: &quinn::Endpoint,
    target_addr: SocketAddr,
    session_id: u32,
    file_hash: &[u8; 16],
    requester_node_id: [u8; 16],
    expected_target: Option<[u8; 16]>,
) -> Result<(quinn::SendStream, quinn::RecvStream), String> {
    let conn = endpoint
        .connect(target_addr, "ember-relay")
        .map_err(|e| format!("target connect error: {e}"))?
        .await
        .map_err(|e| format!("target QUIC handshake failed with {target_addr}: {e}"))?;

    // The completed handshake is the last point at which the far end can be
    // identified: after this the session is an opaque byte pipe. The initiator
    // supplied only an address, so recover who actually answered there from
    // the certificate quinn has already proved possession of, rather than
    // treating "something completed TLS on that port" as the target.
    //
    // A v2 RELAY_REQUEST carries no expected node id, so for those this is not
    // a pin: an initiator that names the wrong address reaches whichever Ember
    // node lives there.
    let Some(target_node_id) = super::quic::connection_node_id(&conn) else {
        conn.close(0u32.into(), b"relay target has no ember identity");
        return Err(format!(
            "target {target_addr} has no verifiable Ember identity"
        ));
    };
    if expected_target.is_some_and(|expected| expected != target_node_id) {
        conn.close(0u32.into(), b"relay target is not the named node");
        return Err(format!(
            "target {target_addr} is {}, not the node the request named",
            hex::encode(target_node_id)
        ));
    }
    // A target that turns out to be the requester itself — same identity on a
    // different address, so the address-level check on the accept path cannot
    // see it — is asking this node to loop its bytes back to it, at the cost
    // of a session slot and two directions of `RELAY_MAX_BYTES_PER_DIRECTION`.
    if target_node_id == requester_node_id {
        conn.close(0u32.into(), b"relay target is the requester");
        return Err(format!(
            "target {target_addr} is the requesting peer itself"
        ));
    }

    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("target open_bi failed: {e}"))?;

    let connect_msg = build_relay_connect(session_id, file_hash);
    send.write_all(&connect_msg)
        .await
        .map_err(|e| format!("target write RELAY_CONNECT: {e}"))?;

    debug!("Relay: connected to target {target_addr} for session {session_id}");
    Ok((send, recv))
}

fn validate_server_relay_ticket_id(ticket_id: &str) -> Result<(), String> {
    if ticket_id.len() == 64 && ticket_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err("invalid server-relay ticket id".to_string())
    }
}

fn canonical_server_relay_ticket_id(ticket_id: &str) -> Result<String, String> {
    validate_server_relay_ticket_id(ticket_id)?;
    Ok(ticket_id.to_ascii_lowercase())
}

/// Connect to the rendezvous server's WebSocket relay endpoint.
/// Returns a WsStream that implements AsyncRead + AsyncWrite.
pub async fn connect_server_relay(
    rendezvous_url: &str,
    ticket_id: &str,
    role_token: &str,
) -> Result<WsStream, String> {
    let ticket_id = canonical_server_relay_ticket_id(ticket_id)?;
    if role_token.len() != 64 || !role_token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("invalid server-relay role token".to_string());
    }

    // Validate HTTPS and resolve exactly once through the shared SSRF guard.
    // `connect_async` would resolve the hostname again after this check,
    // reopening a DNS-rebinding window. Instead, connect the TCP socket to one
    // of these validated addresses and hand that socket to the TLS upgrader.
    let (validated_url, host, addrs) = crate::security::validate_fetch_url(rendezvous_url)
        .await
        .map_err(|e| format!("rendezvous URL rejected: {e}"))?;
    let mut ws_url = reqwest::Url::parse(&validated_url)
        .map_err(|e| format!("invalid validated rendezvous URL: {e}"))?;
    ws_url
        .set_scheme("wss")
        .map_err(|_| "failed to construct secure relay WebSocket URL".to_string())?;
    let relay_path = format!(
        "{}/v2/relay/{ticket_id}",
        ws_url.path().trim_end_matches('/')
    );
    ws_url.set_path(&relay_path);
    ws_url.set_query(None);
    ws_url.set_fragment(None);

    info!("Relay: connecting to pinned server relay host {host}");

    // Bound all address attempts together so a long DNS answer cannot multiply
    // the connect timeout. No hostname is passed to TcpStream, so this performs
    // no second DNS lookup.
    let tcp_stream = tokio::time::timeout(RELAY_CONTROL_TIMEOUT, async {
        let mut last_error = None;
        for addr in &addrs {
            match crate::net_bind::tcp_connect(*addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last_error = Some(e),
            }
        }
        Err(last_error
            .map(|e| format!("all validated rendezvous addresses failed: {e}"))
            .unwrap_or_else(|| "rendezvous hostname resolved to no addresses".to_string()))
    })
    .await
    .map_err(|_| "server relay TCP connection timed out".to_string())??;
    tcp_stream
        .set_nodelay(true)
        .map_err(|e| format!("failed to configure server relay TCP socket: {e}"))?;

    // `client_async_tls_with_config` derives both TLS SNI and the HTTP Host
    // header from `ws_url`, while using the already-connected pinned socket.
    // This preserves normal certificate verification without another lookup.
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut request = ws_url
        .as_str()
        .into_client_request()
        .map_err(|e| format!("failed to construct relay WebSocket request: {e}"))?;
    let authorization = format!("Bearer {role_token}")
        .parse()
        .map_err(|_| "failed to construct relay authorization header".to_string())?;
    request.headers_mut().insert("authorization", authorization);

    let (ws_stream, _response) = tokio::time::timeout(
        RELAY_CONTROL_TIMEOUT,
        tokio_tungstenite::client_async_tls_with_config(
            request,
            tcp_stream,
            // Enforced as frames are read. The defaults allow 64 MiB, which
            // tungstenite buffers in full before the `MAX_WS_RELAY_FRAME`
            // check on the read path ever sees it.
            Some(
                tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
                    .max_message_size(Some(MAX_WS_RELAY_FRAME))
                    .max_frame_size(Some(MAX_WS_RELAY_FRAME)),
            ),
            None,
        ),
    )
    .await
    .map_err(|_| "server relay TLS/WebSocket handshake timed out".to_string())?
    .map_err(|e| {
        // Do not include `ws_url`: its path contains a relay ticket id.
        // The header carries the one-time bearer capability and must never
        // appear in logs or surfaced error strings.
        let rendered = format!("{e}");
        if rendered.contains("404") {
            "WS relay connect failed: 404 Not Found (deployed rendezvous is missing the authenticated v2 relay route; redeploy the server)".to_string()
        } else {
            format!("WS relay connect failed: {rendered}")
        }
    })?;

    info!("Relay: server relay connected");
    Ok(WsStream::new(ws_stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_message_round_trip() {
        let original = encode_relay_message(MSG_RELAY_CONNECT, 42, b"hello world");
        let (msg_type, session_id, payload) = decode_relay_message(&original).unwrap();
        assert_eq!(msg_type, MSG_RELAY_CONNECT);
        assert_eq!(session_id, 42);
        assert_eq!(payload, b"hello world");
    }

    #[test]
    fn relay_request_v2_round_trip_and_verifies() {
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let port = 4662u16;
        let file_hash = [0xAA; 16];
        let attestation_hash = [0xBB; 32];
        let sk = super::super::crypto::signing_key_from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let ember_hash = super::super::crypto::node_id_from_public_key(&sk.verifying_key());
        let secret = sk.to_bytes();

        let msg = build_relay_request(
            1,
            ip,
            port,
            &file_hash,
            &attestation_hash,
            &pk,
            &ember_hash,
            &secret,
            None,
        );
        let (msg_type, sid, payload) = decode_relay_message(&msg).unwrap();
        assert_eq!(msg_type, MSG_RELAY_REQUEST);
        assert_eq!(sid, 1);
        assert_eq!(payload.len(), RELAY_REQUEST_V2_PAYLOAD_LEN);
        let parsed = parse_and_verify_relay_request(1, payload).unwrap();
        assert_eq!(parsed.target_ip, ip);
        assert_eq!(parsed.target_port, port);
        assert_eq!(parsed.file_hash, file_hash);
        assert_eq!(parsed.attestation_hash, attestation_hash);
        assert_eq!(parsed.requester_pubkey, pk);
        assert_eq!(parsed.requester_ember_hash, ember_hash);
        assert_eq!(parsed.target_node_id, None);
    }

    /// v3 carries the target's node id under the signature, and the two
    /// versions' signatures cannot stand in for each other.
    #[test]
    fn relay_request_v3_carries_a_signed_target_id() {
        let sk = super::super::crypto::signing_key_from_bytes(&[8u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let ember_hash = super::super::crypto::node_id_from_public_key(&sk.verifying_key());
        let secret = sk.to_bytes();
        let target = [0x5Au8; 16];
        let msg = build_relay_request(
            3,
            Ipv4Addr::new(1, 2, 3, 4),
            4700,
            &[0xAA; 16],
            &[0xBB; 32],
            &pk,
            &ember_hash,
            &secret,
            Some(&target),
        );
        let (_, sid, payload) = decode_relay_message(&msg).unwrap();
        assert_eq!(payload.len(), RELAY_REQUEST_V3_PAYLOAD_LEN);
        let parsed = parse_and_verify_relay_request(sid, payload).unwrap();
        assert_eq!(parsed.target_node_id, Some(target));
        assert_eq!(parsed.target_port, 4700);

        let mut other_target = payload.to_vec();
        other_target[119] ^= 0x01;
        assert!(
            parse_and_verify_relay_request(sid, &other_target).is_err(),
            "the target id is under the signature"
        );

        // A v3 body relabelled v2 and cut to v2's length keeps v2's layout up
        // to the nonce, but the signature bytes are the node id and the domain
        // differs, so it cannot verify.
        let mut downgraded = payload[..RELAY_REQUEST_V2_PAYLOAD_LEN].to_vec();
        downgraded[0] = RELAY_REQUEST_VERSION;
        downgraded[119..183].copy_from_slice(&payload[135..199]);
        assert!(parse_and_verify_relay_request(sid, &downgraded).is_err());

        let mut wrong_length = payload.to_vec();
        wrong_length[0] = RELAY_REQUEST_VERSION;
        assert!(parse_and_verify_relay_request(sid, &wrong_length).is_err());
    }

    #[test]
    fn relay_request_v2_rejects_tampered_payload() {
        let sk = super::super::crypto::signing_key_from_bytes(&[9u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let ember_hash = super::super::crypto::node_id_from_public_key(&sk.verifying_key());
        let secret = sk.to_bytes();
        let msg = build_relay_request(
            42,
            Ipv4Addr::new(8, 8, 8, 8),
            4662,
            &[1u8; 16],
            &[2u8; 32],
            &pk,
            &ember_hash,
            &secret,
            None,
        );
        let (_, sid, payload) = decode_relay_message(&msg).unwrap();
        let mut bad = payload.to_vec();
        bad[7] ^= 0xFF; // flip a file_hash byte under the signature
        assert!(parse_and_verify_relay_request(sid, &bad).is_err());
    }

    #[test]
    fn relay_request_v2_rejects_binding_mismatch() {
        let sk = super::super::crypto::signing_key_from_bytes(&[3u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let secret = sk.to_bytes();
        let wrong_hash = [0xABu8; 16];
        let msg = build_relay_request(
            7,
            Ipv4Addr::new(1, 1, 1, 1),
            4662,
            &[0u8; 16],
            &[0u8; 32],
            &pk,
            &wrong_hash,
            &secret,
            None,
        );
        let (_, sid, payload) = decode_relay_message(&msg).unwrap();
        assert!(parse_and_verify_relay_request(sid, payload).is_err());
    }

    /// A verified signature is proof of identity, not of a relationship. The
    /// attestation hash a requester signs over is gossiped in EPX relay-offer
    /// blocks, so treating a valid v2 request as sufficient made the relay an
    /// open Ember-QUIC proxy for anyone who had ever seen one.
    #[test]
    fn relay_requester_refusal_requires_a_bound_friend_identity() {
        let friend = [0x11u8; 16];
        let stranger = [0x22u8; 16];

        assert_eq!(relay_requester_refusal(Some(friend), friend, true), None);

        // Knowing the hash is not enough without the friendship.
        assert!(relay_requester_refusal(Some(stranger), stranger, false).is_some());
        // Nor is claiming a friend's identity from a connection that cannot
        // produce its key — the replayed-request case.
        assert!(relay_requester_refusal(Some(stranger), friend, true).is_some());
        // A connection with no recoverable Ember identity can never match.
        assert!(relay_requester_refusal(None, friend, true).is_some());
    }

    /// The destination is entirely initiator-chosen, so these rules are the
    /// only thing standing between a relay request and a QUIC connection to
    /// an address of the requester's choosing.
    #[test]
    fn relay_target_refusal_rejects_unroutable_and_self_bridge_targets() {
        let requester: SocketAddr = "198.51.100.7:4662".parse().unwrap();
        let public = Ipv4Addr::new(8, 8, 8, 8);

        assert_eq!(relay_target_refusal(public, 4662, requester), None);
        assert!(relay_target_refusal(public, 0, requester).is_some());
        assert!(relay_target_refusal(Ipv4Addr::new(10, 0, 0, 5), 4662, requester).is_some());
        assert!(relay_target_refusal(Ipv4Addr::LOCALHOST, 4662, requester).is_some());
        assert!(relay_target_refusal(Ipv4Addr::new(169, 254, 1, 1), 4662, requester).is_some());

        // Bridging a peer to its own endpoint carries nothing.
        let looping: SocketAddr = "8.8.8.8:4662".parse().unwrap();
        assert!(relay_target_refusal(public, 4662, looping).is_some());
        // Same peer as a dual-stack accept reports it.
        let mapped: SocketAddr = "[::ffff:8.8.8.8]:4662".parse().unwrap();
        assert!(relay_target_refusal(public, 4662, mapped).is_some());
        // A second client on that host is still a distinct endpoint, so the
        // self-bridge rule must key off the full address, not just the IP.
        assert_eq!(relay_target_refusal(public, 4670, looping), None);
    }

    /// The operator's `ipfilter.dat` and ban list are configured once and are
    /// expected to hold for every transport. The Ember QUIC path consulted
    /// neither, so a blocked host could open a session, and a relay target —
    /// an address a remote peer names for this node to dial — was checked only
    /// for being publicly routable.
    #[test]
    fn address_policy_applies_the_operators_filter_and_bans() {
        use crate::network::kad::ip_filter::IpFilterSnapshot;
        use std::sync::atomic::{AtomicBool, AtomicU64};

        let blocked = Ipv4Addr::new(203, 0, 113, 9);
        let allowed = Ipv4Addr::new(8, 8, 8, 8);
        let banned = Ipv4Addr::new(198, 51, 100, 4);
        let range = u32::from(blocked);

        let policy = RelayAddressPolicy {
            ip_filter: std::sync::Arc::new(std::sync::RwLock::new(IpFilterSnapshot {
                ranges: vec![(range, range)],
                range_hits: vec![AtomicU64::new(0)],
                enabled: true,
                block_private: true,
                ranges_ready: true,
                hit_counter: AtomicU64::new(0),
                special_hit_counter: AtomicU64::new(0),
            })),
            banned_ips: std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashSet::from([banned]),
            )),
            filter_incoming: std::sync::Arc::new(AtomicBool::new(false)),
        };

        // Inbound filtering is what `filter_incoming_connections` governs, so
        // with it off a filtered range may still connect to us…
        assert_eq!(policy.inbound_refusal(blocked), None);
        // …while an outbound dial is filtered unconditionally, which is the
        // case that matters for a caller-chosen relay target.
        assert!(policy.outbound_refusal(blocked).is_some());

        policy
            .filter_incoming
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(policy.inbound_refusal(blocked).is_some());

        // A ban is never conditional on that toggle, in either direction.
        policy
            .filter_incoming
            .store(false, std::sync::atomic::Ordering::Relaxed);
        assert!(policy.inbound_refusal(banned).is_some());
        assert!(policy.outbound_refusal(banned).is_some());

        assert_eq!(policy.inbound_refusal(allowed), None);
        assert_eq!(policy.outbound_refusal(allowed), None);

        // A dual-stack accept reports IPv4 peers as `::ffff:a.b.c.d`; policy
        // has to see the four octets, or every check silently passes.
        assert_eq!(
            quic_peer_ipv4("::ffff:198.51.100.4".parse().unwrap()),
            Some(banned)
        );
    }

    #[test]
    fn v4_punch_proof_round_trip_reuses_registration_transcript() {
        let secret = [0x37; 32];
        let public = our_punch_pubkey(&secret);
        let ember_hash = super::super::crypto::node_id_from_public_key(
            &ed25519_dalek::VerifyingKey::from_bytes(&public).unwrap(),
        );
        let (from_id, from_raw) = punch_identity(&ember_hash);
        let target_raw = [0x42; 32];
        let capability = [0xA5; 32];
        let now = crate::network::rendezvous::current_timestamp();
        let epoch = super::super::crypto::pairwise_capability_epoch(now);
        let nonce = [0x19; 16];
        let ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let signed = build_punch_register_message(
            crate::network::rendezvous::RendezvousProtocol::IpBoundV4,
            &from_raw,
            &target_raw,
            &capability,
            epoch,
            4662,
            ip,
            1,
            &nonce,
            now,
        );
        let info = PunchInfo {
            punch_id: "11".repeat(32),
            from_id,
            ip: ip.to_string(),
            port: 4662,
            nat_type: 1,
            capability,
            epoch,
            proof_version: 4,
            register_ts: now,
            register_nonce: nonce,
            register_sig: sign_punch(&secret, &signed),
            from_pubkey: public,
            target_id_raw_hex: hex::encode(target_raw),
        };
        verify_punch_register_proof(
            &info,
            crate::network::rendezvous::RendezvousProtocol::IpBoundV4,
        )
        .expect("v4 server proof verifies");

        let mut tampered = info;
        tampered.port += 1;
        assert!(verify_punch_register_proof(
            &tampered,
            crate::network::rendezvous::RendezvousProtocol::IpBoundV4,
        )
        .is_err());
    }

    #[test]
    fn v4_punch_poll_rejects_legacy_proof_version_fail_open() {
        let info = PunchInfo {
            punch_id: "11".repeat(32),
            from_id: "22".repeat(32),
            ip: "8.8.8.8".to_string(),
            port: 4662,
            nat_type: 1,
            capability: [0xA5; 32],
            epoch: 1,
            proof_version: 3,
            register_ts: 0,
            register_nonce: [0; 16],
            register_sig: [0; 64],
            from_pubkey: [0; 32],
            target_id_raw_hex: hex::encode([0x42; 32]),
        };
        let err = verify_punch_register_proof(
            &info,
            crate::network::rendezvous::RendezvousProtocol::IpBoundV4,
        )
        .expect_err("v4 must not accept proof_version 3");
        assert!(err.contains("proof_version 4"));
    }

    #[test]
    fn v4_punch_registration_matches_server_transcript_vector() {
        let transcript = build_punch_register_message(
            crate::network::rendezvous::RendezvousProtocol::IpBoundV4,
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 32],
            0x0102_0304_0506_0708,
            0x1234,
            IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)),
            5,
            &[0x44; 16],
            0x1112_1314_1516_1718,
        );
        assert_eq!(
            hex::encode(transcript),
            "656d6265722d7264762d76342311111111111111111111111111111111111111111111111111111111111111112222222222222222222222222222222222222222222222222222222222222222333333333333333333333333333333333333333333333333333333333333333308070605040302013412040808040405444444444444444444444444444444441817161514131211"
        );
    }

    #[test]
    fn relay_manager_rejects_replayed_request_nonce() {
        let mut mgr = RelayManager::new();
        let pk = [5u8; 32];
        let nonce = [6u8; 16];
        assert!(mgr.consume_request_nonce(&pk, &nonce));
        assert!(!mgr.consume_request_nonce(&pk, &nonce));
    }

    /// The replay cache used to be one global map that failed closed, so a
    /// single peer spending every slot on fresh nonces took the relay out of
    /// service for everyone else. Quotas are per identity now: a flooder can
    /// only evict its own history.
    #[test]
    fn one_requester_cannot_exhaust_the_relay_nonce_cache_for_others() {
        let mut mgr = RelayManager::new();
        let flooder = [1u8; 32];

        // Far more fresh nonces than any cap in play, all from one identity.
        for i in 0..(MAX_NONCES_PER_REQUESTER * MAX_RELAY_REQUEST_NONCE_IDENTITIES * 2) {
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(
                mgr.consume_request_nonce(&flooder, &nonce),
                "a fresh nonce from the same identity is never a replay"
            );
        }

        let honest = [2u8; 32];
        let honest_nonce = [7u8; 16];
        assert!(
            mgr.consume_request_nonce(&honest, &honest_nonce),
            "one peer's flood must not deny service to another"
        );
        assert!(
            !mgr.consume_request_nonce(&honest, &honest_nonce),
            "replay protection still holds for the peers we serve"
        );

        // Churning identities is just as cheap for an attacker, so the
        // identity ceiling has to evict rather than refuse too.
        for i in 0..(MAX_RELAY_REQUEST_NONCE_IDENTITIES * 2) {
            let mut pubkey = [0xAAu8; 32];
            pubkey[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(mgr.consume_request_nonce(&pubkey, &[9u8; 16]));
        }
        assert!(
            mgr.consume_request_nonce(&honest, &[8u8; 16]),
            "no amount of churn may turn an honest requester away"
        );

        // And the whole cache stays bounded by the two caps.
        assert!(mgr.recent_request_nonces.len() <= MAX_RELAY_REQUEST_NONCE_IDENTITIES);
        for entry in mgr.recent_request_nonces.values() {
            assert!(entry.seen.len() <= MAX_NONCES_PER_REQUESTER);
        }
    }

    #[test]
    fn server_relay_ticket_path_is_canonicalized() {
        let lower = "ab".repeat(32);
        assert_eq!(
            canonical_server_relay_ticket_id(&lower.to_ascii_uppercase()).unwrap(),
            lower
        );
        assert!(canonical_server_relay_ticket_id("invalid").is_err());
    }

    #[test]
    fn relay_manager_retains_unexpired_attestation_hashes() {
        let mut mgr = RelayManager::new();
        let current = [1u8; 32];
        let previous = [2u8; 32];
        let unknown = [3u8; 32];
        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        mgr.set_current_attestation_hash(previous, expires);
        mgr.set_current_attestation_hash(current, expires);
        assert!(mgr.accepts_attestation_hash(&current));
        assert!(mgr.accepts_attestation_hash(&previous));
        assert!(!mgr.accepts_attestation_hash(&unknown));
    }

    #[test]
    fn turning_relaying_off_forgets_what_was_advertised() {
        let mut mgr = RelayManager::new();
        let hash = [1u8; 32];
        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 60;
        mgr.set_current_attestation_hash(hash, expires);
        mgr.set_policy(true, 0);
        assert!(mgr.accepts_attestation_hash(&hash));
        mgr.set_policy(false, 0);
        mgr.set_policy(true, 0);
        assert!(
            !mgr.accepts_attestation_hash(&hash),
            "an attestation signed before relaying went off must not come back with it"
        );
    }

    #[test]
    fn active_relay_ignores_waiting_session_idle_timeout() {
        let mut session = RelaySession::new(
            1,
            [0xA1; 16],
            Ipv4Addr::new(1, 2, 3, 4),
            4662,
            Ipv4Addr::new(5, 6, 7, 8),
            4663,
            [1u8; 16],
        );
        let idle = session.last_activity + RELAY_IDLE_TIMEOUT + Duration::from_secs(1);
        assert!(session.is_expired_at(idle));

        session.mark_active();
        let idle = session.last_activity + RELAY_IDLE_TIMEOUT + Duration::from_secs(1);
        assert!(
            !session.is_expired_at(idle),
            "active bridges remain tracked until the hard duration cap"
        );
    }

    #[test]
    fn relay_accept_decode() {
        let msg = build_relay_accept(99);
        let (t, sid, payload) = decode_relay_message(&msg).unwrap();
        assert_eq!(t, MSG_RELAY_ACCEPT);
        assert_eq!(sid, 99);
        assert!(payload.is_empty());
    }

    #[test]
    fn relay_manager_session_lifecycle() {
        let mut mgr = RelayManager::new();
        assert_eq!(mgr.active_count(), 0);

        let sid = mgr
            .create_session(
                [0xA1; 16],
                Ipv4Addr::new(1, 2, 3, 4),
                4662,
                Ipv4Addr::new(5, 6, 7, 8),
                4663,
                [1u8; 16],
            )
            .unwrap();

        assert_eq!(mgr.active_count(), 1);
        assert!(mgr.get_session_mut(sid).is_some());

        mgr.get_session_mut(sid).unwrap().mark_active();
        mgr.get_session_mut(sid).unwrap().add_relayed_bytes(1000);
        assert_eq!(mgr.get_session_mut(sid).unwrap().bytes_relayed, 1000);

        mgr.remove_session(sid);
        assert_eq!(mgr.active_count(), 0);
    }

    #[test]
    fn a_running_bridge_counts_before_it_ends_and_only_once() {
        let mut mgr = RelayManager::new();
        let sid = mgr
            .create_session(
                [0xA3; 16],
                Ipv4Addr::new(1, 2, 3, 4),
                4662,
                Ipv4Addr::new(5, 6, 7, 8),
                4663,
                [4u8; 16],
            )
            .unwrap();
        let session = mgr.get_session_mut(sid).unwrap();
        session.mark_active();
        let bridge = session.bridge_counter();
        bridge.fetch_add(4096, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(mgr.total_bytes_relayed(), 4096, "a session counts while it runs");

        bridge.fetch_add(1024, std::sync::atomic::Ordering::Relaxed);
        let removed = mgr.remove_session(sid).unwrap();
        assert_eq!(removed.bytes_relayed, 5120);
        assert_eq!(mgr.total_bytes_relayed(), 5120, "ending it does not count it twice");
    }

    #[test]
    fn remove_session_folds_bytes_into_cumulative_total() {
        let mut mgr = RelayManager::new();
        assert_eq!(mgr.total_bytes_relayed(), 0);

        let sid = mgr
            .create_session(
                [0xA1; 16],
                Ipv4Addr::new(1, 2, 3, 4),
                4662,
                Ipv4Addr::new(5, 6, 7, 8),
                4663,
                [2u8; 16],
            )
            .unwrap();
        mgr.get_session_mut(sid).unwrap().add_relayed_bytes(500);

        let removed = mgr.remove_session(sid);
        assert_eq!(removed.map(|s| s.bytes_relayed), Some(500));
        assert_eq!(
            mgr.total_bytes_relayed(),
            500,
            "bytes from a normally-ended session must count toward the lifetime total, \
             not just sessions reaped by cleanup()"
        );

        // A second session's bytes accumulate on top rather than replacing.
        let sid2 = mgr
            .create_session(
                [0xA2; 16],
                Ipv4Addr::new(9, 9, 9, 9),
                4662,
                Ipv4Addr::new(5, 6, 7, 8),
                4663,
                [3u8; 16],
            )
            .unwrap();
        mgr.get_session_mut(sid2).unwrap().add_relayed_bytes(250);
        mgr.remove_session(sid2);
        assert_eq!(mgr.total_bytes_relayed(), 750);
    }

    #[test]
    fn relay_manager_capacity_limit() {
        let mut mgr = RelayManager::new();
        for i in 0..MAX_CONCURRENT_RELAY_SESSIONS {
            let mut ip_bytes = [0u8; 4];
            ip_bytes[3] = (i + 1) as u8;
            assert!(mgr
                .create_session(
                    [i as u8; 16],
                    Ipv4Addr::from(ip_bytes),
                    4662,
                    Ipv4Addr::new(10, 10, 10, 10),
                    4663,
                    [i as u8; 16],
                )
                .is_some());
        }
        // Next one should fail
        assert!(mgr
            .create_session(
                [0xFF; 16],
                Ipv4Addr::new(99, 99, 99, 99),
                4662,
                Ipv4Addr::new(10, 10, 10, 10),
                4663,
                [0xFF; 16],
            )
            .is_none());
    }

    /// One requester, however many transfers it has, cannot take every slot.
    #[test]
    fn one_requester_holds_at_most_its_share_of_the_relay() {
        let mut mgr = RelayManager::new();
        let greedy = [0xB1; 16];
        let open = |mgr: &mut RelayManager, requester: [u8; 16], port: u16| {
            mgr.create_session(
                requester,
                Ipv4Addr::new(1, 2, 3, 4),
                port,
                Ipv4Addr::new(10, 10, 10, 10),
                4663,
                [7u8; 16],
            )
        };
        let mut held = Vec::new();
        for port in 0..MAX_RELAY_SESSIONS_PER_REQUESTER as u16 {
            held.push(open(&mut mgr, greedy, 5000 + port).expect("within its share"));
        }
        assert!(open(&mut mgr, greedy, 6000).is_none(), "over its share");
        assert!(
            open(&mut mgr, [0xB2; 16], 6001).is_some(),
            "another requester still gets a slot"
        );
        mgr.remove_session(held[0]);
        assert!(open(&mut mgr, greedy, 6002).is_some(), "an ended session frees its slot");
    }

    /// A bridge that moves nothing is closed after the idle limit, and one that
    /// keeps moving is not.
    #[tokio::test]
    async fn a_silent_bridge_is_closed_and_a_busy_one_is_not() {
        let idle = Duration::from_millis(200);
        let check = Duration::from_millis(20);
        let moved = std::sync::atomic::AtomicU64::new(0);
        let started = tokio::time::Instant::now();
        relay_bridge_stalled(&moved, idle, check).await;
        assert!(started.elapsed() >= idle);

        let moved = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let feeder = {
            let moved = moved.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(check).await;
                    moved.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            })
        };
        let busy =
            tokio::time::timeout(idle * 4, relay_bridge_stalled(&moved, idle, check)).await;
        feeder.abort();
        assert!(busy.is_err(), "a bridge still moving bytes is left alone");
    }

    /// The bytes a session is credited with are the ones that crossed, even when
    /// it ends in an error rather than a clean close.
    #[tokio::test]
    async fn copied_bytes_are_counted_as_they_land() {
        let limiter = crate::bandwidth::limiter::BandwidthLimiter::new(0, 0);
        let moved = std::sync::atomic::AtomicU64::new(0);
        let mut reader: &[u8] = &[5u8; RELAY_PACE_CHUNK * 3 + 17];
        let mut writer = Vec::new();
        let copied = copy_yielding_to_file_uploads(
            &mut reader,
            &mut writer,
            &limiter,
            u64::MAX,
            &moved,
        )
        .await
        .unwrap();
        assert_eq!(copied, (RELAY_PACE_CHUNK * 3 + 17) as u64);
        assert_eq!(moved.load(std::sync::atomic::Ordering::Relaxed), copied);
    }

    #[test]
    fn quic_pending_guard_releases_per_ip_count() {
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        let counts = std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new()));
        counts.lock().insert(ip, 1);
        {
            let _guard = PendingIpGuard {
                counts: counts.clone(),
                ip,
            };
            assert_eq!(counts.lock().get(&ip), Some(&1));
        }
        assert!(!counts.lock().contains_key(&ip));
        assert_eq!(
            QUIC_ACCEPT_ORDINARY_CAP + QUIC_ACCEPT_RESERVED_FRIENDS,
            QUIC_ACCEPT_INFLIGHT_CAP
        );
        const _: () = assert!(QUIC_HANDSHAKE_OVERFLOW_CAP > 0);
        assert_eq!(QUIC_PENDING_PER_IP, 4);
    }

    #[test]
    fn active_session_guard_caps_and_releases_principal() {
        let counts = std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let principal = ActiveSessionPrincipal::Ip("203.0.113.9".parse().unwrap());
        let mut guards = Vec::new();
        for _ in 0..QUIC_ACTIVE_PER_PRINCIPAL {
            guards.push(
                try_acquire_active_session(&counts, principal)
                    .expect("principal remains below active cap"),
            );
        }
        assert!(try_acquire_active_session(&counts, principal).is_none());
        guards.pop();
        assert!(try_acquire_active_session(&counts, principal).is_some());
    }

    #[test]
    fn friend_identity_principals_do_not_share_nat_cap() {
        let counts = std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let alice = ActiveSessionPrincipal::Friend([1; 16]);
        let bob = ActiveSessionPrincipal::Friend([2; 16]);
        let _alice = try_acquire_active_session(&counts, alice).unwrap();
        let _bob = try_acquire_active_session(&counts, bob).unwrap();
        assert_eq!(counts.lock().len(), 2);
    }

    #[tokio::test]
    async fn handed_off_stream_holds_session_permit_until_both_halves_drop() {
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let counts = std::sync::Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let principal = ActiveSessionPrincipal::Ip("8.8.8.8".parse().unwrap());
        let active = try_acquire_active_session(&counts, principal).unwrap();
        let guard = std::sync::Arc::new(QuicSessionGuard {
            _permit: permit,
            _active: active,
        });
        let reader = GuardedRead {
            inner: tokio::io::empty(),
            _guard: guard.clone(),
        };
        let writer = GuardedWrite {
            inner: tokio::io::sink(),
            _guard: guard.clone(),
        };
        drop(guard);

        assert_eq!(semaphore.available_permits(), 0);
        assert_eq!(counts.lock().get(&principal), Some(&1));
        drop(reader);
        assert_eq!(semaphore.available_permits(), 0);
        assert_eq!(counts.lock().get(&principal), Some(&1));
        drop(writer);
        assert_eq!(semaphore.available_permits(), 1);
        assert!(!counts.lock().contains_key(&principal));
    }

    #[test]
    fn punch_proof_freshness_accepts_boundaries_and_current_epochs() {
        let now = 9_000;
        let epoch = super::super::crypto::pairwise_capability_epoch(now);
        assert!(verify_punch_proof_freshness(now, epoch, now).is_ok());
        assert!(verify_punch_proof_freshness(
            now - PUNCH_PROOF_TTL_SECS - PUNCH_PROOF_CLOCK_SKEW_SECS,
            epoch - 1,
            now,
        )
        .is_ok());
        assert!(
            verify_punch_proof_freshness(now + PUNCH_PROOF_CLOCK_SKEW_SECS, epoch, now,).is_ok()
        );
    }

    #[test]
    fn punch_proof_freshness_rejects_historical_replay_and_old_epoch() {
        let now = 9_000;
        let epoch = super::super::crypto::pairwise_capability_epoch(now);
        assert!(verify_punch_proof_freshness(
            now - PUNCH_PROOF_TTL_SECS - PUNCH_PROOF_CLOCK_SKEW_SECS - 1,
            epoch,
            now,
        )
        .is_err());
        assert!(verify_punch_proof_freshness(now, epoch - 2, now).is_err());
    }

    #[test]
    fn unvalidated_quic_incoming_retries_before_ip_accounting() {
        let mut pending_by_ip = HashMap::<IpAddr, usize>::new();
        let policy = quic_incoming_address_policy(false, false);
        if policy == QuicIncomingAddressPolicy::ApplyAdmissionLimits {
            pending_by_ip.insert("203.0.113.99".parse().unwrap(), 1);
        }
        assert_eq!(policy, QuicIncomingAddressPolicy::Retry);
        assert!(pending_by_ip.is_empty());
        assert_eq!(
            quic_incoming_address_policy(true, false),
            QuicIncomingAddressPolicy::ApplyAdmissionLimits
        );
    }

    /// A banned or filtered source is never sent a Retry: unvalidated, it gets
    /// nothing at all, and only a source that proved its address is refused.
    #[test]
    fn a_blocked_quic_incoming_is_turned_away_before_any_retry() {
        assert_eq!(
            quic_incoming_address_policy(false, true),
            QuicIncomingAddressPolicy::Ignore
        );
        assert_eq!(
            quic_incoming_address_policy(true, true),
            QuicIncomingAddressPolicy::Refuse
        );
    }

    /// A bridge still inside its own two hours outlives its session's clock,
    /// which started before the target connect; cleanup leaves it for the
    /// bridge to credit and remove, and reaps only one whose task is gone.
    #[test]
    fn cleanup_leaves_an_active_bridge_to_credit_its_own_bytes() {
        // Judged from ahead rather than with sessions dated back, which a
        // machine up for less than two hours cannot do.
        let past_max = |created: Instant| created + RELAY_MAX_DURATION + Duration::from_secs(25);
        let past_backstop = |created: Instant| created + RELAY_ACTIVE_BACKSTOP + Duration::from_secs(1);
        let mut mgr = RelayManager::new();
        let open = |mgr: &mut RelayManager, requester: u8| {
            mgr.create_session(
                [requester; 16],
                Ipv4Addr::new(1, 2, 3, 4),
                4662,
                Ipv4Addr::new(5, 6, 7, 8),
                4663,
                [1u8; 16],
            )
            .unwrap()
        };

        let bridging = open(&mut mgr, 1);
        let session = mgr.get_session_mut(bridging).unwrap();
        session.mark_active();
        let at = past_max(session.created);
        assert!(mgr.cleanup_at(at).is_empty(), "the bridge still owns this session");
        mgr.get_session_mut(bridging).unwrap().add_relayed_bytes(1234);
        mgr.remove_session(bridging);
        assert_eq!(mgr.total_bytes_relayed(), 1234);

        let orphaned = open(&mut mgr, 2);
        let session = mgr.get_session_mut(orphaned).unwrap();
        session.mark_active();
        let at = past_backstop(session.created);
        assert_eq!(mgr.cleanup_at(at), vec![orphaned], "a session no bridge removed is reaped");

        let waiting = open(&mut mgr, 3);
        let session = mgr.get_session_mut(waiting).unwrap();
        let at = past_max(session.created);
        session.last_activity = at;
        assert_eq!(mgr.cleanup_at(at), vec![waiting], "a session never bridged keeps the old limit");
    }

    struct LoopbackPeer {
        secret: [u8; 32],
        pubkey: [u8; 32],
        node_id: [u8; 16],
        endpoint: quinn::Endpoint,
        addr: SocketAddr,
    }

    async fn loopback_peer() -> LoopbackPeer {
        let signing = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
        let secret = signing.to_bytes();
        let (cert, key) = super::super::quic::generate_self_signed_cert(&secret).unwrap();
        let (endpoint, _) = super::super::quic::build_server_client_endpoint(&cert, &key, 0, false)
            .await
            .unwrap();
        let addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            endpoint.local_addr().unwrap().port(),
        );
        LoopbackPeer {
            secret,
            pubkey: signing.verifying_key().to_bytes(),
            node_id: super::super::crypto::node_id_from_public_key(&signing.verifying_key()),
            endpoint,
            addr,
        }
    }

    /// Ask `relay` over the real initiator path to bridge to `target`, naming
    /// `target_node_id` so the relay pins its dial.
    async fn request_relay(
        initiator: &LoopbackPeer,
        relay: &LoopbackPeer,
        target: &LoopbackPeer,
        target_node_id: [u8; 16],
    ) -> Result<(quinn::SendStream, quinn::RecvStream), RelayDialError> {
        connect_to_peer_relay(
            &initiator.endpoint,
            relay.addr,
            Ipv4Addr::LOCALHOST,
            target.addr.port(),
            Some(target_node_id),
            &[0x42; 16],
            &[0x33; 32],
            &initiator.pubkey,
            &initiator.node_id,
            &initiator.secret,
            None,
        )
        .await
    }

    /// The relay's half of one RELAY_REQUEST, past the checks on who is asking
    /// and where to, which refuse any loopback target.
    async fn serve_one_relay_request(
        relay: quinn::Endpoint,
        mgr: std::sync::Arc<tokio::sync::Mutex<RelayManager>>,
    ) {
        let conn = relay.accept().await.unwrap().await.unwrap();
        let (send, mut recv) = conn.accept_bi().await.unwrap();
        let mut header = [0u8; 7];
        recv.read_exact(&mut header).await.unwrap();
        let (_, session_id, len) = decode_relay_header(&header).unwrap();
        let mut payload = vec![0u8; len as usize];
        recv.read_exact(&mut payload).await.unwrap();
        let verified = parse_and_verify_relay_request(session_id, &payload).unwrap();
        let limiter = crate::bandwidth::limiter::BandwidthLimiter::new(0, 0);
        bridge_relay_request(
            &mgr,
            &relay,
            send,
            recv,
            session_id,
            verified,
            conn.remote_address(),
            &limiter,
        )
        .await;
    }

    /// ACCEPT is what the initiator takes as a working relay, so it must not
    /// arrive before the relay has reached the target. The target holds its
    /// handshake back; an ACCEPT sent first would be read while it waits. The
    /// session is then bridged and credited with what crossed it.
    #[tokio::test]
    async fn the_relay_accepts_only_once_the_target_is_reached() {
        let initiator = loopback_peer().await;
        let relay = loopback_peer().await;
        let target = loopback_peer().await;
        let answering = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let target_task = {
            let endpoint = target.endpoint.clone();
            let answering = answering.clone();
            tokio::spawn(async move {
                let incoming = endpoint.accept().await.unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
                answering.store(true, std::sync::atomic::Ordering::SeqCst);
                let conn = incoming.await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let mut connect = [0u8; 23];
                recv.read_exact(&mut connect).await.unwrap();
                assert_eq!(connect[0], MSG_RELAY_CONNECT);
                assert_eq!(&connect[7..], &[0x42; 16]);
                let mut ping = [0u8; 4];
                recv.read_exact(&mut ping).await.unwrap();
                send.write_all(&ping).await.unwrap();
                send.finish().unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(10), conn.closed()).await;
            })
        };
        let mgr = std::sync::Arc::new(tokio::sync::Mutex::new(RelayManager::new()));
        let relay_task = tokio::spawn(serve_one_relay_request(relay.endpoint.clone(), mgr.clone()));

        let (mut send, mut recv) = request_relay(&initiator, &relay, &target, target.node_id)
            .await
            .expect("the relay reached the target");
        assert!(
            answering.load(std::sync::atomic::Ordering::SeqCst),
            "ACCEPT arrived before the target was reached"
        );

        send.write_all(b"ping").await.unwrap();
        let mut echoed = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"ping");
        send.finish().unwrap();
        tokio::time::timeout(Duration::from_secs(10), relay_task)
            .await
            .expect("the bridge ends once both sides have finished")
            .unwrap();
        let mgr = mgr.lock().await;
        assert_eq!(mgr.active_count(), 0);
        assert_eq!(mgr.total_bytes_relayed(), 8);
        target_task.abort();
    }

    /// A target that cannot be reached, here one proving another node than the
    /// request named, is answered with REJECT and never ACCEPT, so the
    /// initiator does not blame the relay and the session slot is released.
    #[tokio::test]
    async fn the_relay_rejects_when_it_cannot_reach_the_target() {
        let initiator = loopback_peer().await;
        let relay = loopback_peer().await;
        let target = loopback_peer().await;
        let target_task = {
            let endpoint = target.endpoint.clone();
            tokio::spawn(async move {
                while let Some(incoming) = endpoint.accept().await {
                    if let Ok(conn) = incoming.await {
                        conn.closed().await;
                    }
                }
            })
        };
        let mgr = std::sync::Arc::new(tokio::sync::Mutex::new(RelayManager::new()));
        let relay_task = tokio::spawn(serve_one_relay_request(relay.endpoint.clone(), mgr.clone()));

        let refused = request_relay(&initiator, &relay, &target, [0xEE; 16])
            .await
            .expect_err("the relay must not accept");
        assert!(!refused.relay_at_fault, "{}", refused.reason);
        assert!(refused.reason.contains("could not reach the source"), "{}", refused.reason);
        tokio::time::timeout(Duration::from_secs(10), relay_task).await.unwrap().unwrap();
        assert_eq!(mgr.lock().await.active_count(), 0);
        target_task.abort();
    }

    /// The REJECT is read by the initiator even though the relay drops the
    /// connection straight after sending it, which would otherwise discard it
    /// and look like an unreachable relay.
    #[tokio::test]
    async fn a_reject_reaches_the_initiator_before_the_connection_closes() {
        let initiator = loopback_peer().await;
        let relay = loopback_peer().await;
        let target = loopback_peer().await;
        let relay_task = {
            let endpoint = relay.endpoint.clone();
            tokio::spawn(async move {
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let mut header = [0u8; 7];
                recv.read_exact(&mut header).await.unwrap();
                let (_, session_id, len) = decode_relay_header(&header).unwrap();
                let mut payload = vec![0u8; len as usize];
                recv.read_exact(&mut payload).await.unwrap();
                send_relay_reject(&mut send, session_id, REJECT_CAPACITY).await;
            })
        };

        let refused = request_relay(&initiator, &relay, &target, target.node_id)
            .await
            .expect_err("the relay refused");
        assert!(refused.relay_busy, "{}", refused.reason);
        assert!(!refused.relay_at_fault, "{}", refused.reason);
        relay_task.await.unwrap();
    }

    /// A relay with no room turns a dial away before any REJECT can be sent:
    /// by refusing the handshake, which anyone at its address could send and so
    /// is still charged to it, or by closing the connection the handshake
    /// proved is its own, which is a busy relay and nothing more.
    #[tokio::test]
    async fn a_relay_turning_a_dial_away_for_room_reads_as_busy() {
        let initiator = loopback_peer().await;
        let relay = loopback_peer().await;
        let target = loopback_peer().await;
        let relay_task = {
            let endpoint = relay.endpoint.clone();
            tokio::spawn(async move {
                endpoint.accept().await.unwrap().refuse();
                let conn = endpoint.accept().await.unwrap().await.unwrap();
                conn.close(0u32.into(), CLOSE_PRINCIPAL_CAP);
            })
        };

        let refused = request_relay(&initiator, &relay, &target, target.node_id)
            .await
            .expect_err("the handshake was refused");
        assert!(refused.relay_busy && refused.relay_at_fault, "{}", refused.reason);
        let closed = request_relay(&initiator, &relay, &target, target.node_id)
            .await
            .expect_err("the connection was closed");
        assert!(closed.relay_busy && !closed.relay_at_fault, "{}", closed.reason);
        relay_task.await.unwrap();
    }

    /// A direction the target finishes is passed on at once, while the
    /// initiator's is still open, and what the relay still holds for the
    /// initiator when the bridge ends arrives instead of going down with the
    /// connection.
    #[tokio::test]
    async fn a_finished_direction_reaches_the_initiator_whole_and_at_once() {
        const REPLY_LEN: usize = 1024 * 1024;
        for initiator_finishes_first in [false, true] {
            let initiator = loopback_peer().await;
            let relay = loopback_peer().await;
            let target = loopback_peer().await;
            let target_task = {
                let endpoint = target.endpoint.clone();
                tokio::spawn(async move {
                    let conn = endpoint.accept().await.unwrap().await.unwrap();
                    let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                    let mut connect_and_ping = [0u8; 23 + 4];
                    recv.read_exact(&mut connect_and_ping).await.unwrap();
                    send.write_all(&vec![0x5A; REPLY_LEN]).await.unwrap();
                    send.finish().unwrap();
                    let _ = send.stopped().await;
                    let _ = tokio::time::timeout(Duration::from_secs(10), conn.closed()).await;
                })
            };
            let mgr = std::sync::Arc::new(tokio::sync::Mutex::new(RelayManager::new()));
            let relay_task =
                tokio::spawn(serve_one_relay_request(relay.endpoint.clone(), mgr.clone()));

            let (mut send, mut recv) = request_relay(&initiator, &relay, &target, target.node_id)
                .await
                .expect("the relay reached the target");
            send.write_all(b"ping").await.unwrap();
            let bridge_ended = async {
                tokio::time::timeout(Duration::from_secs(10), relay_task)
                    .await
                    .expect("the bridge ends once both sides have finished")
                    .unwrap();
            };
            let reply = if initiator_finishes_first {
                send.finish().unwrap();
                bridge_ended.await;
                recv.read_to_end(REPLY_LEN).await
            } else {
                let reply = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(REPLY_LEN))
                    .await
                    .expect("the target's end was passed on");
                send.finish().unwrap();
                bridge_ended.await;
                reply
            };
            assert_eq!(
                reply.expect("everything the target sent arrived").len(),
                REPLY_LEN,
                "initiator_finishes_first={initiator_finishes_first}"
            );
            assert_eq!(mgr.lock().await.total_bytes_relayed(), (4 + REPLY_LEN) as u64);
            target_task.abort();
        }
    }

    /// With a v3 request the relay bridges only to the node it names: a
    /// certificate proving any other identity at that address is refused, and
    /// the named one is reached and told which file is wanted.
    #[tokio::test]
    async fn connect_relay_target_refuses_a_target_proving_another_node() {
        let relay = loopback_peer().await;
        let target = loopback_peer().await;
        let (seen_tx, mut seen_rx) = tokio::sync::mpsc::channel::<[u8; 23]>(4);
        let target_task = {
            let endpoint = target.endpoint.clone();
            tokio::spawn(async move {
                while let Some(incoming) = endpoint.accept().await {
                    let seen_tx = seen_tx.clone();
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        if let Ok((_send, mut recv)) = conn.accept_bi().await {
                            let mut connect = [0u8; 23];
                            if recv.read_exact(&mut connect).await.is_ok() {
                                let _ = seen_tx.send(connect).await;
                            }
                        }
                        conn.closed().await;
                    });
                }
            })
        };
        let requester = [0xAA; 16];

        let wrong = connect_relay_target(
            &relay.endpoint,
            target.addr,
            7,
            &[0x42; 16],
            requester,
            Some([0xEE; 16]),
        )
        .await;
        assert!(wrong.is_err_and(|e| e.contains("not the node the request named")));

        let (_send, _recv) = connect_relay_target(
            &relay.endpoint,
            target.addr,
            7,
            &[0x42; 16],
            requester,
            Some(target.node_id),
        )
        .await
        .expect("the named node is reached");
        let connect = tokio::time::timeout(Duration::from_secs(10), seen_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_relay_message(&connect),
            Some((MSG_RELAY_CONNECT, 7, &[0x42u8; 16][..]))
        );
        target_task.abort();
    }
}
