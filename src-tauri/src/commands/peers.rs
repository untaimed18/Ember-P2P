// Only the `debug_assertions` harness commands below build an address from
// parts; everything production reaches goes through the network task.
#[cfg(debug_assertions)]
use std::net::{IpAddr, SocketAddr};

use crate::app_state::AppState;
use crate::commands::errors::{await_reply, bounded_send, coded, coded_ctx};
use crate::network::ember::crypto::INTRO_SECRET_LEN;
#[cfg(debug_assertions)]
use crate::network::ember::dht::publish::SignedRecord;
use crate::network::{
    EmberDhtContactInfo, EmberDhtSearchInfo, EmberDhtStoreInfo, NetworkCommand,
    PeerReputationInfo, ReputationStatsInfo,
};
#[cfg(debug_assertions)]
use crate::network::{EmberMaintenanceResult, EmberPublishResult};
use crate::security::MAX_FRIEND_NICKNAME_CHARS;
use crate::types::EmberDiagnostics;
use crate::types::*;
use crate::host::Emitter;

/// Result returned by the `ember_ping_peer` harness command — either
/// the round-trip time of the matching `Pong` or the reason the
/// transport could not deliver it. Gated with that command.
#[cfg(debug_assertions)]
#[derive(serde::Serialize)]
pub struct EmberPingResult {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result returned by the `ember_dht_find_node` harness command — the
/// contacts a single peer answered with for a target ID, or the reason
/// the lookup failed. `rtt_ms` is an approximate round trip measured
/// across the IPC + network hop (dev signal, not a precise metric).
#[cfg(debug_assertions)]
#[derive(serde::Serialize)]
pub struct EmberDhtFindResult {
    pub success: bool,
    pub contacts: Vec<EmberDhtContactInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Default round-trip timeout in milliseconds for `ember_ping_peer`.
/// Matches what the harness defaults the TS side to; explicit value
/// here so the backend has a sane bound even if the caller omits it.
/// Read only by the `debug_assertions` harness commands, so compiled out of
/// release with them.
#[cfg(debug_assertions)]
const DEFAULT_EMBER_PING_TIMEOUT_MS: u64 = 5_000;
#[cfg(debug_assertions)]
const MIN_EMBER_PING_TIMEOUT_MS: u64 = 100;
#[cfg(debug_assertions)]
const MAX_EMBER_PING_TIMEOUT_MS: u64 = 60_000;

/// Default timeout for an iterative lookup — longer than a single-hop
/// find because it runs several `FIND_NODE` rounds across the network.
#[cfg(debug_assertions)]
const DEFAULT_EMBER_LOOKUP_TIMEOUT_MS: u64 = 30_000;

/// Result of the `ember_dht_publish_keyword` harness command: the DHT key
/// the record landed under and how many nodes acknowledged storing it.
#[cfg(debug_assertions)]
#[derive(serde::Serialize)]
pub struct EmberDhtPublishResult {
    pub success: bool,
    /// Hex of the 16-byte DHT key the record was published under.
    pub key: String,
    /// Nodes that acked the `STORE_RECORD`.
    pub stored_on: usize,
    /// Nodes the record was sent to.
    pub targets: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One signed record returned by `ember_dht_find_value`, flattened for
/// IPC. Only records whose publisher signature verified are surfaced.
#[cfg(debug_assertions)]
#[derive(serde::Serialize)]
pub struct EmberDhtRecordInfo {
    /// Record type byte (`0x01` keyword, `0x02` source).
    pub record_type: u8,
    pub file_name: String,
    pub file_size: u64,
    /// Hex of the 16-byte legacy/ed2k file hash carried by the record.
    pub file_hash: String,
    /// Hex of the publisher's Ed25519 public key.
    pub publisher: String,
    /// Publisher's Unix timestamp on the record.
    pub timestamp: i64,
}

/// Result of the `ember_dht_find_value` harness command: the verified
/// records discovered for a keyword, or the reason the lookup failed.
#[cfg(debug_assertions)]
#[derive(serde::Serialize)]
pub struct EmberDhtFindValueResult {
    pub success: bool,
    pub records: Vec<EmberDhtRecordInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of the `ember_dht_run_maintenance` harness command: how much
/// work the forced maintenance cycle kicked off (slice 6).
#[cfg(debug_assertions)]
#[derive(serde::Serialize)]
pub struct EmberDhtMaintenanceResult {
    pub success: bool,
    pub buckets_refreshed: usize,
    pub liveness_pings_sent: usize,
    pub records_republished: usize,
    pub announces_sent: usize,
    pub kad_bridge_pings_sent: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Whether a friend name, as it will be stored, is over the one limit
/// inbound requests are held to as well.
fn friend_nickname_too_long(nick: &str) -> bool {
    nick.chars().count() > MAX_FRIEND_NICKNAME_CHARS
}

fn parse_user_hash(hex_str: &str) -> Result<[u8; 16], String> {
    parse_16_byte_hash(
        hex_str,
        "peers_user_hash_invalid",
        "User hash must be 32 hex characters (16 bytes)",
    )
}

/// Same shape as a user hash but reported as a file hash, so a malformed one
/// does not tell the user to check a field they never touched.
fn parse_file_hash(hex_str: &str) -> Result<[u8; 16], String> {
    parse_16_byte_hash(
        hex_str,
        "peers_file_hash_invalid",
        "File hash must be 32 hex characters (16 bytes)",
    )
}

fn parse_16_byte_hash(
    hex_str: &str,
    code: &'static str,
    message: &'static str,
) -> Result<[u8; 16], String> {
    if hex_str.len() != 32 || !hex_str.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(coded(code, message));
    }
    let bytes = hex::decode(hex_str)
        .map_err(|_| coded("peers_invalid_hex_string", "Invalid hex string"))?;
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&bytes);
    Ok(hash)
}

/// A friend code in any accepted form, reduced to what `add_friend` needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedFriendCode {
    /// Lowercase hex Friend ID.
    pub canonical: String,
    pub hash: [u8; 16],
    pub pubkey: Option<[u8; 32]>,
    /// Only an `ember3:` code carries one. Without it the only intro lookup
    /// left is the legacy pubkey-only one, which current builds no longer
    /// answer.
    pub intro_secret: Option<[u8; INTRO_SECRET_LEN]>,
}

/// `ember3:<Friend ID>:<public key>:<intro secret>`, all lowercase hex.
pub(crate) fn format_friend_code(
    hash: &[u8; 16],
    pubkey: &[u8; 32],
    intro_secret: &[u8; INTRO_SECRET_LEN],
) -> String {
    format!(
        "ember3:{}:{}:{}",
        hex::encode(hash),
        hex::encode(pubkey),
        hex::encode(intro_secret)
    )
}

/// Strip `prefix` in any case, as the deep-link handler detects it: `Ember2:`
/// was once routed here as a friend code and then refused as a malformed ID.
fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

fn invalid_friend_code() -> String {
    coded("peers_user_hash_invalid", "Friend code has an invalid format")
}

/// Parse the `<hash>:<pubkey>` body shared by `ember2:` and `ember3:` and
/// check the key BLAKE3-binds to the hash.
fn parse_bound_identity(hash_hex: &str, pubkey_hex: &str) -> Result<(String, [u8; 16], [u8; 32]), String> {
    let hash_hex = hash_hex.to_ascii_lowercase();
    let hash = parse_user_hash(&hash_hex)?;
    let mut pubkey = [0u8; 32];
    if hex::decode_to_slice(pubkey_hex, &mut pubkey).is_err()
        || !crate::network::ember::crypto::verify_ember_hash_binding(&pubkey, &hash)
    {
        return Err(coded(
            "peers_user_hash_invalid",
            "Friend code public key does not match its Friend ID",
        ));
    }
    Ok((hash_hex, hash, pubkey))
}

pub(crate) fn parse_friend_code(value: &str) -> Result<ParsedFriendCode, String> {
    let trimmed = value.trim();
    if let Some(rest) = strip_prefix_ignore_case(trimmed, "ember3:") {
        let fields: Vec<&str> = rest.split(':').collect();
        let [hash_hex, pubkey_hex, secret_hex] = fields.as_slice() else {
            return Err(invalid_friend_code());
        };
        let (canonical, hash, pubkey) = parse_bound_identity(hash_hex, pubkey_hex)?;
        let mut intro_secret = [0u8; INTRO_SECRET_LEN];
        if secret_hex.len() != INTRO_SECRET_LEN * 2
            || hex::decode_to_slice(secret_hex, &mut intro_secret).is_err()
            || intro_secret == [0u8; INTRO_SECRET_LEN]
        {
            return Err(invalid_friend_code());
        }
        return Ok(ParsedFriendCode {
            canonical,
            hash,
            pubkey: Some(pubkey),
            intro_secret: Some(intro_secret),
        });
    }
    if let Some(rest) = strip_prefix_ignore_case(trimmed, "ember2:") {
        let fields: Vec<&str> = rest.split(':').collect();
        let [hash_hex, pubkey_hex] = fields.as_slice() else {
            return Err(invalid_friend_code());
        };
        let (canonical, hash, pubkey) = parse_bound_identity(hash_hex, pubkey_hex)?;
        return Ok(ParsedFriendCode {
            canonical,
            hash,
            pubkey: Some(pubkey),
            intro_secret: None,
        });
    }
    let canonical = trimmed.to_ascii_lowercase();
    // A bare Ed25519 key, which is what "Copy member ID" in a room puts on the
    // clipboard. Pasting that here used to fail on the length check, so the two
    // halves of the same identity disagreed about what counted as an ID.
    // Unambiguous against a hash — 64 hex characters against 32 — and better
    // than one, because the key arrives already bound rather than having to be
    // learned on first contact.
    if canonical.len() == 64 {
        let mut pubkey = [0u8; 32];
        let hash = hex::decode_to_slice(&canonical, &mut pubkey)
            .ok()
            .and_then(|()| crate::network::ember::crypto::node_id_from_ed25519_bytes(&pubkey));
        return match hash {
            Some(hash) => Ok(ParsedFriendCode {
                canonical: hex::encode(hash),
                hash,
                pubkey: Some(pubkey),
                intro_secret: None,
            }),
            None => Err(coded(
                "peers_user_hash_invalid",
                "That is not a valid Ember public key",
            )),
        };
    }
    let hash = parse_user_hash(&canonical)?;
    Ok(ParsedFriendCode {
        canonical,
        hash,
        pubkey: None,
        intro_secret: None,
    })
}

#[derive(serde::Serialize)]
pub struct FriendInfo {
    pub user_hash: String,
    /// The name to show: the user's label when they set one, else the
    /// friend's own name.
    pub nickname: String,
    /// The user's label for this friend, empty when they set none.
    pub alias: String,
    /// What the friend calls themselves, as their last verified session said;
    /// the name shown until a session has said it.
    pub self_name: String,
    pub added_at: i64,
    pub last_ip: String,
    pub last_port: u16,
    pub last_seen: i64,
    pub mutual: bool,
    /// They removed us and have not added us back. Our row is one-sided
    /// until they do.
    pub removed_you: bool,
    /// Their Ember last said it reads replies, edits and reactions.
    pub chat_v2: bool,
}

#[derive(serde::Serialize)]
pub struct BlockedInfo {
    pub user_hash: String,
    /// Whatever the user last knew them by, copied out of the friend or
    /// request row before blocking deleted it. May be empty for an identity
    /// blocked before a nickname was ever recorded.
    pub nickname: String,
    pub blocked_at: i64,
}

#[derive(serde::Serialize)]
pub struct FriendRequestInfo {
    pub sender_hash: String,
    pub sender_nickname: String,
    pub received_at: i64,
    /// `true` iff the peer's advertised Ed25519 public key
    /// BLAKE3-bound to `sender_hash` at request-emit time. Used by
    /// the Friends UI to render a verification badge so users can
    /// distinguish requests backed by cryptographic identity from
    /// older unverified paths.
    pub verified: bool,
    /// So many wait that some new ones are turned away. The same on each.
    pub list_full: bool,
}

/// The name [`add_friend`] stores, empty for none. Bidi, zero-width and
/// control formatters come off: the list neutralises them when drawing, but a
/// stored one comes back whenever the name is copied or exported. A name the
/// peer goes by (`name_is_theirs`) loses the site tag an Ember adds to it for
/// eMule, as every name a peer gives does before it is stored.
fn friend_name_to_store(nickname: &str, name_is_theirs: bool) -> String {
    let nick = crate::security::sanitize_display_name(nickname);
    // What `sanitize_display_name` gives for an empty name.
    if nick == "Anonymous" {
        return String::new();
    }
    if name_is_theirs {
        crate::types::without_nickname_site_tag(&nick).to_string()
    } else {
        nick
    }
}

#[ember_macros::command]
pub async fn add_friend(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    nickname: Option<String>,
    // The name is one the peer goes by (a room nickname, an eD2K Hello name)
    // rather than one the user typed: it only stands in for theirs, and is
    // not kept as the user's label once they say what they are called.
    name_is_theirs: Option<bool>,
) -> Result<(), String> {
    // Completes a pending friend request, the grant `accept_friend_request`
    // keeps to the main window.
    crate::commands::chat_window::require_main_window(&window)?;
    let ParsedFriendCode {
        canonical,
        hash,
        pubkey: friend_pubkey,
        intro_secret,
    } = parse_friend_code(&user_hash_hex)?;
    let name_is_theirs = name_is_theirs.unwrap_or(false);
    let nick = friend_name_to_store(&nickname.unwrap_or_default(), name_is_theirs);
    if friend_nickname_too_long(&nick) {
        return Err(coded_ctx(
            "peers_nickname_too_long",
            format!("Nickname too long (max {MAX_FRIEND_NICKNAME_CHARS} characters)"),
            MAX_FRIEND_NICKNAME_CHARS,
        ));
    }

    let our_ember_hash = hex::encode(state.identity.ember_hash);
    if canonical == our_ember_hash {
        return Err(coded(
            "peers_cannot_add_self",
            "You cannot add yourself as a friend",
        ));
    }

    // Refuse rather than quietly lifting the block. Adding a blocked identity
    // is nearly always a code pasted without recognising whose it is, and
    // silently undoing an earlier decision is the one outcome the user has no
    // way to notice afterwards.
    {
        let db = state.db.clone();
        let db_hash = canonical.clone();
        let blocked = tokio::task::spawn_blocking(move || db.is_friend_blocked(&db_hash))
            .await
            .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("peers_failed_block_lookup", "Failed to check blocks", e))?;
        if blocked {
            return Err(coded(
                "peers_identity_blocked",
                "That identity is blocked. Unblock it first to add them as a friend.",
            ));
        }
    }

    let max_friends = crate::types::MAX_FRIENDS;

    let newly_inserted = {
        let mut friends = state.friend_hashes.write().await;
        if friends.len() >= max_friends && !friends.contains(&hash) {
            return Err(coded_ctx("peers_friend_limit_reached", format!("Friend limit reached ({max_friends}). Remove a friend to add another."), max_friends));
        }
        // `insert` returns false if the hash was already present (e.g. a
        // re-add / nickname update). Track that so a DB failure only rolls
        // back an entry we actually added — never evicts a pre-existing
        // friend from the in-memory set.
        friends.insert(hash)
    };

    let db = state.db.clone();
    let db_hash = canonical.clone();
    let db_nick = nick.clone();
    let db_alias = if name_is_theirs {
        String::new()
    } else {
        nick.clone()
    };
    let db_result = tokio::task::spawn_blocking(move || {
        db.add_friend_named(&db_hash, &db_alias, &db_nick, friend_pubkey.as_ref())
    })
    .await;
    let became_mutual = match db_result {
        Ok(Ok(None)) => {
            if newly_inserted {
                state.friend_hashes.write().await.remove(&hash);
            }
            return Err(coded(
                "peers_identity_blocked",
                "That identity is blocked. Unblock it first to add them as a friend.",
            ));
        }
        Ok(Ok(Some(mutual))) => mutual,
        Ok(Err(e)) => {
            if newly_inserted {
                state.friend_hashes.write().await.remove(&hash);
            }
            return Err(coded_ctx(
                "peers_failed_save_friend",
                "Failed to save friend",
                e,
            ));
        }
        Err(e) => {
            if newly_inserted {
                state.friend_hashes.write().await.remove(&hash);
            }
            return Err(coded_ctx("peers_task_error", "Task error", e));
        }
    };

    if became_mutual {
        state.mutual_friend_hashes.write().await.insert(hash);
        {
            let db = state.db.clone();
            let db_hash = canonical.clone();
            let blocked = tokio::task::spawn_blocking(move || db.is_friend_blocked(&db_hash))
                .await
                .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
                .map_err(|e| {
                    coded_ctx("peers_failed_block_lookup", "Failed to check blocks", e)
                })?;
            if blocked {
                tear_down_friend(&state, hash).await?;
                return Err(coded(
                    "peers_identity_blocked",
                    "That identity is blocked. Unblock it first to add them as a friend.",
                ));
            }
        }
        revoke_mutual_if_withdrawn(&state, hash, &canonical).await;
    }

    // Registered before the lookup below is queued, which is the first thing
    // that needs it. The in-memory copy is what lookups read; the row only
    // carries it across restarts, so a failed write is not worth failing the
    // add over. Not kept when this add made us mutual with a key in hand:
    // they already register pairwise presence for us (see
    // `friends::register_presence` for the same rule on later promotions).
    if let Some(secret) = intro_secret.filter(|_| !(became_mutual && friend_pubkey.is_some())) {
        crate::network::friend_intro::remember_friend_intro_secret(hash, secret);
        let db = state.db.clone();
        let db_hash = canonical.clone();
        match tokio::task::spawn_blocking(move || db.set_friend_intro_secret(&db_hash, &secret))
            .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!("Failed to persist friend intro secret: {e}"),
            Err(e) => tracing::warn!("Friend intro secret task failed: {e}"),
        }
    }

    // Friend is already persisted to the DB above; the network task
    // only needs the hash to start the auto-connect search. If the
    // command channel is briefly saturated we'd rather log a warning
    // than fail the whole add — the friend IS added either way and
    // the next periodic friend-search cycle (or restart) will pick
    // them up. Returning Err here used to make the UI flag
    // "add friend failed" even though the DB row was successfully
    // written.
    // Refresh our presence (intro + pairwise for this friend) before
    // looking them up, so they can find us without waiting ~120s.
    let _ = state
        .network_tx
        .try_send(NetworkCommand::ForceRendezvousRegister);
    if let Err(e) = state
        .network_tx
        .try_send(NetworkCommand::FindFriendAndConnect { ember_hash: hash })
    {
        tracing::warn!(
            "Friend added to DB, but auto-connect search was not enqueued (channel full): {e}"
        );
    }
    // A code without their intro secret cannot find a current build on the
    // rendezvous until they add us back, which is the case for every member
    // added from a room. Ask them through a room we share instead.
    if let (Some(pubkey), None, false) = (friend_pubkey, intro_secret, became_mutual) {
        crate::commands::channels::send_room_friend_request(&state, pubkey, true).await;
    }

    Ok(())
}

#[ember_macros::command]
pub async fn remove_friend(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;

    let db = state.db.clone();
    let db_hash = canonical;
    let owes_retraction = tokio::task::spawn_blocking(move || db.remove_friend(&db_hash))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_remove_friend", "Failed to remove friend", e))?;

    // They never accepted, so a request of ours is still sitting on their
    // Friends page. Ask the network task to withdraw it before the teardown
    // below revokes the session it could have used. Dropping this on a full
    // channel is safe: the queued row is what guarantees delivery, and the
    // retry sweep picks it up.
    if owes_retraction {
        if let Err(e) = state
            .network_tx
            .try_send(NetworkCommand::RetractFriendRequest { ember_hash: hash })
        {
            tracing::debug!(
                "Friend-request withdrawal deferred to the retry sweep (channel full): {e}"
            );
        }
    } else if let Err(e) = state
        .network_tx
        .try_send(NetworkCommand::NotifyFriendRemoved { ember_hash: hash })
    {
        // A mutual friend is told instead; nothing is owed to anyone else,
        // which the network task finds for itself.
        tracing::debug!("Removal notice deferred to the retry sweep (channel full): {e}");
    }

    // The code of someone whose request is being withdrawn is what reaches them
    // behind a firewall: kept, in memory, until they have heard.
    let intro_secret = owes_retraction
        .then(|| crate::network::friend_intro::friend_intro_secret(&hash))
        .flatten();
    tear_down_friend(&state, hash).await?;
    if let Some(secret) = intro_secret {
        crate::network::friend_intro::remember_friend_intro_secret(hash, secret);
    }
    // Best effort: the friendship is already gone, and an override left behind
    // only applies if this hash is ever added again.
    if let Err(e) = super::settings::clear_friend_overrides(&app, &state, &hash).await {
        tracing::warn!("Could not clear a removed friend's settings: {e}");
    }
    Ok(())
}

/// Undo an in-memory mutual grant whose friend row was removed (or blocked)
/// after the grant committed but before it reached `mutual_friend_hashes`.
/// Removal clears the set as its last act, so a grant landing after that
/// would otherwise outlive the friendship until restart.
async fn revoke_mutual_if_withdrawn(state: &AppState, hash: [u8; 16], canonical: &str) {
    let db = state.db.clone();
    let db_hash = canonical.to_string();
    let still_mutual =
        tokio::task::spawn_blocking(move || db.is_unblocked_mutual_friend(&db_hash)).await;
    // A failed lookup keeps the grant: the row was committed moments ago, and
    // `mutual_friend_access` also requires live friend membership.
    if matches!(still_mutual, Ok(Ok(false))) {
        state.mutual_friend_hashes.write().await.remove(&hash);
    }
}

/// Revoke every live grant held by a friend whose database rows have just
/// been deleted. Shared by removal and blocking, which differ only in what
/// they write; the access being withdrawn is identical.
async fn tear_down_friend(state: &AppState, hash: [u8; 16]) -> Result<(), String> {
    state.friend_hashes.write().await.remove(&hash);
    crate::network::friend_intro::forget_friend_intro_secret(&hash);
    // Drop the mutual grant in the same breath, so browse and friends-only
    // serving stop immediately rather than at the next restart.
    state.mutual_friend_hashes.write().await.remove(&hash);
    // Revoke sockets synchronously before waiting on the network task so a
    // saturated command queue can never extend access.  The bounded
    // send/ack below then confirms pending browse/chat/priority state was
    // centrally cleared too.
    crate::network::ed2k::upload::revoke_all_secure_sessions(hash);
    let (tx, rx) = tokio::sync::oneshot::channel();
    if let Err(e) = bounded_send(
        &state.network_tx,
        NetworkCommand::FriendRemoved {
            ember_hash: hash,
            tx,
        },
    )
    .await
    {
        tracing::warn!(
            "Friend removed from DB, but live network teardown was not queued: {e}"
        );
        return Ok(());
    }
    if let Err(e) = await_reply(
        rx,
        "peers_friend_removal_not_acknowledged",
        "Friend was removed, but live network teardown was not acknowledged",
    )
    .await
    {
        tracing::warn!("Friend removed from DB, but live network teardown was not acknowledged: {e}");
    }
    Ok(())
}

/// Block an identity: tear the friendship down and refuse everything that
/// arrives from them afterwards.
///
/// Removal alone was never enough to make someone stop. The row is deleted,
/// so nothing records the decision, and the same peer can send a fresh
/// request immediately — which, for a user who has turned approval off, puts
/// them straight back to mutual without a prompt.
#[ember_macros::command]
pub async fn block_friend(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;

    let db = state.db.clone();
    let db_hash = canonical;
    tokio::task::spawn_blocking(move || db.block_friend(&db_hash))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_block_friend", "Failed to block", e))?;

    tear_down_friend(&state, hash).await?;
    if let Err(e) = super::settings::clear_friend_overrides(&app, &state, &hash).await {
        tracing::warn!("Could not clear a blocked friend's settings: {e}");
    }
    Ok(())
}

#[ember_macros::command]
pub async fn unblock_friend(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let canonical = user_hash_hex.to_lowercase();
    parse_user_hash(&canonical)?;

    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.unblock_friend(&canonical))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_unblock_friend", "Failed to unblock", e))?;
    Ok(())
}

#[ember_macros::command]
pub async fn get_blocked_friends(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<BlockedInfo>, String> {
    let db = state.db.clone();
    let rows = tokio::task::spawn_blocking(move || db.get_blocked_friends())
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_get_blocked", "Failed to load blocks", e))?;
    Ok(rows
        .into_iter()
        .map(|(user_hash, nickname, blocked_at)| BlockedInfo {
            user_hash,
            nickname,
            blocked_at,
        })
        .collect())
}

/// Set the user's own label for a friend. An empty name clears it, and the
/// card goes back to the name the friend chose.
#[ember_macros::command]
pub async fn update_friend_nickname(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    nickname: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    // L20: same sanitisation pass as `add_friend` so a rename to
    // an injected bidi/zero-width payload doesn't slip past.
    let cleaned = crate::security::sanitize_display_name(&nickname);
    let cleaned = if cleaned == "Anonymous" && nickname.trim().is_empty() {
        String::new()
    } else {
        cleaned
    };
    if friend_nickname_too_long(&cleaned) {
        return Err(coded_ctx(
            "peers_nickname_too_long",
            format!("Nickname too long (max {MAX_FRIEND_NICKNAME_CHARS} characters)"),
            MAX_FRIEND_NICKNAME_CHARS,
        ));
    }
    let canonical = user_hash_hex.to_lowercase();
    parse_user_hash(&canonical)?;

    let db = state.db.clone();
    let db_hash = canonical;
    let db_nick = cleaned;
    let updated =
        tokio::task::spawn_blocking(move || db.set_friend_alias(&db_hash, &db_nick))
            .await
            .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("peers_failed_update_friend", "Failed to update friend", e))?;
    // Returning Err for "no matching row" rather than the previous
    // silent success: the UI used to accept the result and write the
    // typed nickname into local state, then `loadFriends()` would
    // overwrite it back to the original. The failure mode looked like
    // a UI bug ("rename didn't stick") but was really a backend
    // contract problem — the friend may have been removed from
    // another window while the user was editing.
    if !updated {
        return Err(coded(
            "peers_friend_no_longer_exists",
            "Friend no longer exists",
        ));
    }
    Ok(())
}

#[ember_macros::command]
pub async fn get_friends(state: crate::host::State<'_, AppState>) -> Result<Vec<FriendInfo>, String> {
    let db = state.db.clone();
    let (rows, removed_you, chat_v2) = tokio::task::spawn_blocking(move || {
        Ok::<_, anyhow::Error>((db.get_friends_full()?, db.friends_removed_us()?, db.chat_v2_friends()?))
    })
    .await
    .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("peers_failed_load_friends", "Failed to load friends", e))?;

    Ok(rows
        .into_iter()
        .map(
            |(
                user_hash,
                nickname,
                added_at,
                last_ip,
                last_port,
                last_seen,
                mutual,
                alias,
                self_name,
            )| {
                FriendInfo {
                    removed_you: removed_you.contains(&user_hash),
                    chat_v2: chat_v2.contains(&user_hash),
                    user_hash,
                    nickname,
                    alias,
                    self_name,
                    added_at,
                    last_ip,
                    last_port,
                    last_seen,
                    mutual,
                }
            },
        )
        .collect())
}

#[ember_macros::command]
pub fn get_my_ember_hash(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
) -> Result<String, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let intro_secret = crate::network::friend_intro::own_intro_secret()
        .unwrap_or(state.identity.intro_secret);
    Ok(format_friend_code(
        &state.identity.ember_hash,
        &state.identity.ed25519_public_key,
        &intro_secret,
    ))
}

/// Mint a new intro secret, so every friend code shared so far stops
/// locating us. Returns the new code.
#[ember_macros::command]
pub async fn reset_friend_code(
    app: crate::host::AppHandle,
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
) -> Result<String, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let data_dir = crate::storage::paths::resolve_data_dir_with_app(&app);
    let secret = tokio::task::spawn_blocking(move || {
        crate::storage::identity::NodeIdentity::rotate_intro_secret(&data_dir)
    })
    .await
    .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
    .map_err(|e| {
        coded_ctx(
            "peers_friend_code_reset_failed",
            "Failed to reset your friend code",
            e,
        )
    })?;
    crate::network::friend_intro::set_own_intro_secret(secret);
    // Replace the advertised intro now rather than at the next heartbeat. The
    // old one still expires on its own within the server's entry TTL.
    let _ = state
        .network_tx
        .try_send(NetworkCommand::ForceRendezvousRegister);
    Ok(format_friend_code(
        &state.identity.ember_hash,
        &state.identity.ed25519_public_key,
        &secret,
    ))
}

#[derive(serde::Serialize)]
pub struct ChatMessageInfo {
    pub id: i64,
    pub direction: String,
    pub message: String,
    pub timestamp: i64,
    pub read: bool,
    /// `"delivered"`, `"queued"`, or `"failed"`. Received messages are always
    /// delivered; only outbound ones can sit in another state.
    pub delivery: String,
    /// The friend has opened this outbound message. Received rows are false.
    pub seen: bool,
    /// When this disappearing message is deleted, in Unix seconds, once its
    /// timer has started; `None` otherwise.
    pub expires_at: Option<i64>,
    /// The message id, hex: what a reply, an edit or a reaction names. Every
    /// sent message has one; a received one has one when the friend's Ember
    /// sent it.
    pub msg_id: Option<String>,
    /// The id of the message this one answers, hex.
    pub reply_to: Option<String>,
    /// When it was last edited, in Unix seconds.
    pub edited_at: Option<i64>,
    /// Our reaction and the friend's, as codes from 1 to 20.
    pub my_reaction: Option<u8>,
    pub their_reaction: Option<u8>,
    /// Queued, with a copy waiting on the server for the friend to collect.
    pub on_server: bool,
    /// Its text could not be opened: `message` is only a placeholder.
    pub unavailable: bool,
}

impl From<crate::storage::database::FriendChatRow> for ChatMessageInfo {
    fn from(row: crate::storage::database::FriendChatRow) -> Self {
        Self {
            id: row.id,
            direction: row.direction,
            message: row.message,
            timestamp: row.timestamp,
            read: row.read,
            delivery: delivery_label(row.delivery),
            seen: row.seen,
            expires_at: row.expires_at,
            msg_id: row.msg_id,
            reply_to: row.reply_to,
            edited_at: row.edited_at,
            my_reaction: row.my_reaction,
            their_reaction: row.their_reaction,
            on_server: row.on_server,
            unavailable: row.unavailable,
        }
    }
}

/// How long after sending a message we may edit it, as in channels.
const CHAT_EDIT_WINDOW_SECS: i64 = crate::network::ember::channel::CHANNEL_EDIT_WINDOW_SECS;

/// Refuse what goes to a friend who removed us: they take none of it. The
/// conversation stays readable here.
pub(crate) async fn refuse_if_removed_you(state: &AppState, friend_hex: &str) -> Result<(), String> {
    let db = state.db.clone();
    let removed = tokio::task::spawn_blocking(move || db.friends_removed_us())
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_load_friends", "Failed to load friends", e))?;
    if removed.contains(friend_hex) {
        return Err(coded(
            "peers_friend_removed_you",
            "They removed you as a friend, so nothing more can be sent to them",
        ));
    }
    Ok(())
}

/// A message id as the UI names it, hex, back to bytes.
fn parse_chat_msg_id(hex_id: &str) -> Result<[u8; 16], String> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(hex_id.trim(), &mut out)
        .map_err(|_| coded("peers_chat_message_unknown", "That message is not in this conversation"))?;
    Ok(out)
}

/// A disappearing message whose timer just started.
#[derive(serde::Serialize)]
pub struct ChatExpiryInfo {
    pub id: i64,
    pub expires_at: i64,
}

/// Delete the whole conversation with a friend from this device. Their copy is
/// theirs; the confirmation in the UI says so.
#[ember_macros::command]
pub async fn delete_chat_history(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
) -> Result<(), String> {
    let canonical = user_hash_hex.to_lowercase();
    parse_user_hash(&canonical)?;
    let db = state.db.clone();
    let friend = canonical.clone();
    tokio::task::spawn_blocking(move || db.delete_chat_history(&friend))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_delete_chat", "Failed to delete the conversation", e))?;
    // Take back anything left for them in the chat mailbox before they
    // collect it. Best effort here; every round does it anyway.
    let _ = state.network_tx.try_send(NetworkCommand::ChatMailboxRound);
    // Every view of it — the dock and the Friends page can both have it open —
    // and the unread badge, which would otherwise count what is gone.
    let _ = app.emit("ember:chat-cleared", serde_json::json!({ "user_hash": canonical }));
    Ok(())
}

/// Delete one message of a conversation from this device. A message still
/// waiting to be sent is withdrawn, so it never goes.
#[ember_macros::command]
pub async fn delete_chat_message(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    id: i64,
) -> Result<(), String> {
    let canonical = user_hash_hex.to_lowercase();
    parse_user_hash(&canonical)?;
    let db = state.db.clone();
    let friend = canonical.clone();
    tokio::task::spawn_blocking(move || db.delete_chat_message(&friend, id))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_delete_message", "Failed to delete the message", e))?;
    let _ = state.network_tx.try_send(NetworkCommand::ChatMailboxRound);
    let _ = app.emit(
        "ember:chat-removed",
        serde_json::json!({ "user_hash": canonical, "ids": [id], "xfer_ids": [] }),
    );
    Ok(())
}

/// Map the stored `chat_messages.delivery` integer to the string the UI uses.
/// An unrecognised value is reported as delivered so a future state added by a
/// newer build degrades into "nothing to act on" rather than a false alarm.
fn delivery_label(delivery: i64) -> String {
    match delivery {
        crate::storage::database::CHAT_QUEUED => "queued".to_string(),
        crate::storage::database::CHAT_FAILED => "failed".to_string(),
        _ => "delivered".to_string(),
    }
}

#[ember_macros::command]
pub async fn send_chat_message(
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    message: String,
    // The message this one answers, by its message id (hex).
    reply_to: Option<String>,
    // The id (hex) to send it under. The same for every try at one message, so
    // that one which seemed to fail and had not is not sent twice.
    msg_id: Option<String>,
) -> Result<ChatSendResult, String> {
    let msg_id = msg_id.filter(|id| !id.trim().is_empty()).map(|id| parse_chat_msg_id(&id)).transpose()?;
    if message.is_empty() || message.len() > 4096 {
        return Err(coded(
            "peers_message_size_invalid",
            "Message must be between 1 and 4096 bytes",
        ));
    }
    // L20: strip control / bidi-override / zero-width / variation
    // selector code points from outbound chat. Inbound chat is
    // already protected from visual reordering by the `<bdi>`
    // wrapping in `ChatConversation.svelte` (M14), but the underlying
    // text would still carry the override characters across the
    // wire and into the recipient's database. Sanitising on
    // egress means our peers see only the visible content and
    // never store the spoofing primitive.
    let cleaned = crate::security::sanitize_chat_text(&message);
    if cleaned.trim().is_empty() {
        return Err(coded(
            "peers_message_empty_after_sanitisation",
            "Message is empty after sanitisation",
        ));
    }
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded("peers_not_friend", "Can only chat with friends"));
    }
    refuse_if_removed_you(&state, &canonical).await?;
    // A reply names a message of this conversation, either way.
    let reply_to = match reply_to.filter(|id| !id.trim().is_empty()) {
        None => None,
        Some(hex_id) => {
            let parent = parse_chat_msg_id(&hex_id)?;
            let db = state.db.clone();
            let friend = canonical.clone();
            let known = tokio::task::spawn_blocking(move || {
                Ok::<_, anyhow::Error>(
                    db.chat_row_by_msg_id(&friend, &parent, "received")?.is_some()
                        || db.chat_row_by_msg_id(&friend, &parent, "sent")?.is_some(),
                )
            })
            .await
            .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("peers_failed_load_messages", "Failed to load messages", e))?;
            if !known {
                return Err(coded("peers_chat_message_unknown", "That message is not in this conversation"));
            }
            Some(parent)
        }
    };
    // Refuse before anything goes over the wire. The database rejects the write
    // while chat is locked, but the network path runs first and independently:
    // the message would reach the friend, this command would report it
    // delivered, and it would then vanish on reload because nothing could store
    // it. Declining outright is what the locked banner already promises.
    {
        let db = state.db.clone();
        let locked = tokio::task::spawn_blocking(move || db.chat_locked())
            .await
            .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?;
        if locked {
            return Err(coded(
                "peers_chat_locked",
                "Chat history is locked because its encryption key could not be recovered. \
                 Restore the key file from backup to send messages.",
            ));
        }
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    bounded_send(
        &state.network_tx,
        NetworkCommand::SendChatMessage {
            ember_hash: hash,
            message: cleaned.clone(),
            reply_to,
            msg_id,
            tx,
        },
    )
    .await?;
    match await_reply(rx, "peers_no_response", "No response").await? {
        Ok(()) => Ok(ChatSendResult {
            delivery: "delivered".to_string(),
            id: None,
            msg_id: None,
        }),
        // An earlier try of it went out after all, maybe with nothing on screen to
        // show for it: named, so that there is.
        Err(reason) if reason.starts_with("ChatAlreadyDelivered:") => {
            let id = reason
                .strip_prefix("ChatAlreadyDelivered:")
                .and_then(|raw| raw.parse::<i64>().ok());
            Ok(ChatSendResult {
                delivery: "delivered".to_string(),
                id,
                msg_id: queued_msg_id(&state, &canonical, id).await,
            })
        }
        // The network task persisted the message before attempting its live
        // writer handoff. Avoid inserting a second identical outbox row.
        Err(reason) if reason.starts_with("ChatAlreadyQueued:") => {
            // The prefix alone is the network task's assertion that the durable
            // row exists, so an unparseable id is a reporting problem, not a
            // send failure. Returning Err here would tell the user the message
            // was lost while it is in fact queued for the next session.
            let id = reason
                .strip_prefix("ChatAlreadyQueued:")
                .and_then(|raw| raw.parse::<i64>().ok());
            if id.is_none() {
                tracing::warn!("Queued chat reply carried an unparseable row id: {reason}");
            }
            Ok(ChatSendResult {
                delivery: "queued".to_string(),
                id,
                msg_id: queued_msg_id(&state, &canonical, id).await,
            })
        }
        Err(reason) if chat_failure_is_permanent(&reason) => Err(code_permanent_chat_failure(reason)),
        Err(reason) => {
            // Every remaining failure means "we could not reach them right
            // now" — offline, a dial in flight, a dead channel. Keep the
            // message instead of discarding it, and let the next established
            // session flush it. Persisting here rather than inside the network
            // task means one place covers all of those paths.
            let db = state.db.clone();
            let friend_hex = canonical.clone();
            let ttl_secs = state.config.read().await.settings.chat_disappear_secs_for(&hash);
            let queued_id = tokio::task::spawn_blocking(move || {
                db.queue_outbound_chat_once(
                    &friend_hex,
                    &cleaned,
                    ttl_secs,
                    crate::storage::database::ChatRowMeta { msg_id, reply_to },
                )
            })
            .await
            .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("peers_failed_queue_message", "Failed to queue message", e))?
            .id;
            tracing::info!("Queued chat message for offline friend {canonical}: {reason}");
            Ok(ChatSendResult {
                delivery: "queued".to_string(),
                id: Some(queued_id),
                msg_id: queued_msg_id(&state, &canonical, Some(queued_id)).await,
            })
        }
    }
}

/// Drop a sent message the outbox gave up on, after Resend put its text out as
/// a new one. Without this the failed copy came back on the next load, next to
/// the one that was delivered.
#[ember_macros::command]
pub async fn discard_failed_chat_message(
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    id: i64,
) -> Result<(), String> {
    let canonical = user_hash_hex.to_lowercase();
    parse_user_hash(&canonical)?;
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.delete_failed_chat_message(&canonical, id))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| {
            coded_ctx(
                "peers_failed_discard_message",
                "Failed to remove the failed message",
                e,
            )
        })?;
    Ok(())
}

#[derive(serde::Serialize)]
pub struct ChatSendResult {
    /// `"delivered"` when the message reached a live session, `"queued"` when
    /// it was stored for the next time the friend is reachable.
    pub delivery: String,
    /// Durable chat row id for queued sends. Lets the frontend reconcile a
    /// delivery event that races the optimistic queued bubble.
    pub id: Option<i64>,
    /// The queued message's id, hex, so the bubble can be replied to, edited
    /// or reacted to before a reload.
    pub msg_id: Option<String>,
}

/// The message id of row `id`, for a queued send's result.
async fn queued_msg_id(state: &AppState, friend_hex: &str, id: Option<i64>) -> Option<String> {
    let id = id?;
    let db = state.db.clone();
    let friend = friend_hex.to_string();
    tokio::task::spawn_blocking(move || db.chat_row_meta(&friend, &[id]))
        .await
        .ok()?
        .ok()?
        .get(&id)
        .map(|(msg_id, _)| hex::encode(msg_id))
}

/// Whether a chat send failure is worth retrying later.
///
/// Only genuinely terminal conditions are excluded from the queue; anything
/// reachability-related is queued, because retrying is exactly the point.
///
/// These strings are produced by the `SendChatMessage` handler in
/// `network/mod.rs`. Matching is case-insensitive on a distinctive fragment so
/// a reworded message degrades into "queued and retried" rather than a hang —
/// and `chat_failure_classification` below pins the exact wording under test
/// so a rename cannot silently change behaviour.
fn chat_failure_is_permanent(reason: &str) -> bool {
    let lowered = reason.to_ascii_lowercase();
    // Chat switched off, no longer a friend, or a peer key that cannot produce
    // an envelope. None of these improve by waiting.
    lowered.contains("chatencryptfailed")
        || lowered.contains("can only chat with friends")
        || lowered.contains("chat is disabled")
}

/// The composer shows a permanent failure as it comes back, so the network
/// task's bare English becomes a code the frontend translates.
/// `ChatEncryptFailed` passes through: it is already a key `translateError`
/// recognises.
fn code_permanent_chat_failure(reason: String) -> String {
    let lowered = reason.to_ascii_lowercase();
    if lowered.contains("can only chat with friends") {
        coded("peers_not_friend", "Can only chat with friends")
    } else if lowered.contains("chat is disabled for this friend") {
        coded(
            "peers_attach_disabled_friend",
            "Chatting with this friend is turned off in your settings for them",
        )
    } else if lowered.contains("chat is disabled") {
        coded(
            "peers_attach_disabled",
            "Chatting with friends is turned off in Settings",
        )
    } else {
        reason
    }
}

/// Whether chat history is sealed because its encryption key could not be
/// recovered.
///
/// The rest of the app opens and works normally in that state, so without
/// asking, the UI would show every conversation as empty and every send as
/// failing with no indication why.
#[ember_macros::command]
pub async fn is_chat_locked(state: crate::host::State<'_, AppState>) -> Result<bool, String> {
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.chat_locked())
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))
}

#[ember_macros::command]
pub async fn get_chat_messages(
    state: crate::host::State<'_, AppState>,
    friend_hash: String,
    limit: Option<i64>,
    before_id: Option<i64>,
) -> Result<Vec<ChatMessageInfo>, String> {
    let friend_hash = friend_hash.to_lowercase();
    let eh = parse_user_hash(&friend_hash)?;
    if !state.friend_hashes.read().await.contains(&eh) {
        return Err(coded("peers_not_friend", "Can only load chat for friends"));
    }
    let db = state.db.clone();
    let lim = limit.unwrap_or(50).clamp(1, 200);
    let rows =
        tokio::task::spawn_blocking(move || db.get_chat_messages(&friend_hash, lim, before_id))
            .await
            .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("peers_failed_load_messages", "Failed to load messages", e))?;
    Ok(rows.into_iter().map(ChatMessageInfo::from).collect())
}

/// The message of this conversation with message id `msg_id`, either way,
/// for the quote above a reply whose message is not loaded. `None` once it
/// is gone.
#[ember_macros::command]
pub async fn get_chat_reply_target(
    state: crate::host::State<'_, AppState>,
    friend_hash: String,
    msg_id: String,
) -> Result<Option<ChatMessageInfo>, String> {
    let friend_hash = friend_hash.to_lowercase();
    let eh = parse_user_hash(&friend_hash)?;
    if !state.friend_hashes.read().await.contains(&eh) {
        return Err(coded("peers_not_friend", "Can only load chat for friends"));
    }
    let target = parse_chat_msg_id(&msg_id)?;
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || {
        let row = match db.chat_row_by_msg_id(&friend_hash, &target, "received")? {
            Some(found) => Some(found),
            None => db.chat_row_by_msg_id(&friend_hash, &target, "sent")?,
        };
        Ok::<_, anyhow::Error>(match row {
            Some((id, _)) => db.chat_row(&friend_hash, id)?.map(ChatMessageInfo::from),
            None => None,
        })
    })
    .await
    .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("peers_failed_load_messages", "Failed to load messages", e))
}

/// Change the text of a message we sent, within [`CHAT_EDIT_WINDOW_SECS`] of
/// sending it, for a friend whose Ember shows edits. The friend hears of it
/// now, or when they are next online.
#[ember_macros::command]
pub async fn edit_chat_message(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    id: i64,
    message: String,
) -> Result<(), String> {
    if message.is_empty() || message.len() > 4096 {
        return Err(coded("peers_message_size_invalid", "Message must be between 1 and 4096 bytes"));
    }
    let cleaned = crate::security::sanitize_chat_text(&message);
    if cleaned.trim().is_empty() {
        return Err(coded("peers_message_empty_after_sanitisation", "Message is empty after sanitisation"));
    }
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded("peers_not_friend", "Can only chat with friends"));
    }
    refuse_if_removed_you(&state, &canonical).await?;
    let db = state.db.clone();
    let friend = canonical.clone();
    let text = cleaned.clone();
    let now = chrono::Utc::now().timestamp();
    tokio::task::spawn_blocking(move || {
        if db.chat_locked() {
            return Ok(Err(coded("peers_chat_locked", "Chat history is locked")));
        }
        if !db.chat_v2_friends()?.contains(&friend) {
            return Ok(Err(coded("peers_chat_v2_unsupported", "Their Ember cannot show edits")));
        }
        let Some(row) = db.chat_row(&friend, id)? else {
            return Ok(Err(coded("peers_chat_message_unknown", "That message is not in this conversation")));
        };
        if row.direction != "sent" || row.msg_id.is_none() {
            return Ok(Err(coded("peers_chat_edit_not_yours", "Only a message you sent can be edited")));
        }
        if now.saturating_sub(row.timestamp) > CHAT_EDIT_WINDOW_SECS {
            return Ok(Err(coded(
                "peers_chat_edit_window_closed",
                "A message can be edited only for 15 minutes after it is sent",
            )));
        }
        let owed = Some(crate::network::ed2k::messages::EMBER_EXT_CHAT_EDIT);
        db.edit_chat_message_owing(&friend, id, &text, now, owed)?;
        Ok::<_, anyhow::Error>(Ok(()))
    })
    .await
    .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("peers_failed_edit_message", "Failed to edit the message", e))??;
    let _ = state.network_tx.try_send(NetworkCommand::FlushChatSignals { ember_hash: hash });
    // A copy waiting on the server is replaced now rather than at the next
    // round, before the friend collects what it said.
    let _ = state.network_tx.try_send(NetworkCommand::ChatMailboxRound);
    let _ = app.emit(
        "ember:chat-edited",
        serde_json::json!({ "user_hash": canonical, "id": id, "message": cleaned, "edited_at": now }),
    );
    Ok(())
}

/// React to a message the friend sent, replacing our reaction before; 0
/// withdraws it. For a friend whose Ember shows reactions; they hear of it
/// now, or when they are next online.
#[ember_macros::command]
pub async fn set_chat_reaction(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    id: i64,
    reaction: u8,
) -> Result<(), String> {
    if reaction > crate::network::ember::channel::REACTION_CURATED_MAX {
        return Err(coded("peers_chat_reaction_invalid", "That reaction is not one Ember offers"));
    }
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded("peers_not_friend", "Can only chat with friends"));
    }
    refuse_if_removed_you(&state, &canonical).await?;
    let db = state.db.clone();
    let friend = canonical.clone();
    let now = chrono::Utc::now().timestamp();
    let (mine, theirs) = tokio::task::spawn_blocking(move || {
        if !db.chat_v2_friends()?.contains(&friend) {
            return Ok(Err(coded("peers_chat_v2_unsupported", "Their Ember cannot show reactions")));
        }
        let Some(row) = db.chat_row(&friend, id)? else {
            return Ok(Err(coded("peers_chat_message_unknown", "That message is not in this conversation")));
        };
        if row.direction != "received" || row.msg_id.is_none() {
            return Ok(Err(coded("peers_chat_reaction_own", "You can react only to their messages")));
        }
        let owed = crate::network::ed2k::messages::EMBER_EXT_CHAT_REACT;
        db.set_our_chat_reaction(&friend, id, reaction, now, owed)?;
        Ok::<_, anyhow::Error>(Ok(db.chat_reactions(&[id])?.get(&id).copied().unwrap_or_default()))
    })
    .await
    .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("peers_failed_react", "Failed to set the reaction", e))??;
    let _ = state.network_tx.try_send(NetworkCommand::FlushChatSignals { ember_hash: hash });
    let _ = app.emit(
        "ember:chat-reactions",
        serde_json::json!({ "user_hash": canonical, "id": id, "mine": mine, "theirs": theirs }),
    );
    Ok(())
}

/// Offer one of our shared files to a friend.
///
/// This only sends an invitation over the existing friend session. The
/// recipient decides whether to accept, and if they do they start an ordinary
/// download — we never push bytes at someone who did not ask.
#[ember_macros::command]
pub async fn offer_file_to_friend(
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    file_hash: String,
) -> Result<(), String> {
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded("peers_not_friend", "Can only send files to friends"));
    }
    let file = parse_file_hash(&file_hash.to_lowercase())?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    bounded_send(
        &state.network_tx,
        NetworkCommand::OfferFileToFriend {
            ember_hash: hash,
            file_hash: file,
            tx,
        },
    )
    .await?;
    await_reply(rx, "peers_no_response", "No response").await?
}

#[ember_macros::command]
pub async fn mark_messages_read(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    friend_hash: String,
) -> Result<Vec<ChatExpiryInfo>, String> {
    let friend_hash = friend_hash.to_lowercase();
    let eh = parse_user_hash(&friend_hash)?;
    if !state.friend_hashes.read().await.contains(&eh) {
        return Err(coded("peers_not_friend", "Can only mark chat for friends"));
    }
    let db = state.db.clone();
    let marked_hash = friend_hash.clone();
    // Reading is what starts a received message's disappearing timer, so the
    // timers this started go back to the view that read them.
    let (started, up_to) = tokio::task::spawn_blocking(move || {
        let started = db.mark_messages_read(&marked_hash)?;
        // The newest row this covered. One stored since is still unread, and
        // its badge must stand.
        let up_to = db.get_chat_messages(&marked_hash, 8, None).ok().map(|rows| {
            rows.iter()
                .filter(|row| row.direction == "received" && !row.read)
                .map(|row| row.id - 1)
                .min()
                .or_else(|| rows.first().map(|row| row.id))
                .unwrap_or(0)
        });
        Ok::<_, anyhow::Error>((started, up_to))
    })
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| {
            coded_ctx(
                "peers_failed_mark_messages_read",
                "Failed to mark messages read",
                e,
            )
        })?;
    // Every window and browser tab counts unread for itself.
    let _ = app.emit(
        "ember:chats-marked-read",
        serde_json::json!({ "chats": [{ "user_hash": friend_hash, "up_to": up_to, "left": 0 }] }),
    );
    let send_receipt = {
        let cfg = state.config.read().await;
        cfg.settings.read_receipts_with(&eh)
    };
    if send_receipt {
        let _ = bounded_send(&state.network_tx, NetworkCommand::SendChatReadReceipt { ember_hash: eh }).await;
    }
    Ok(started
        .into_iter()
        .map(|(id, expires_at)| ChatExpiryInfo { id, expires_at })
        .collect())
}

/// Tell every window and browser tab that a friend's file offer was accepted
/// or dismissed in one of them, or, with no `file_hash`, that all of that
/// friend's offers went, and keep it no longer.
#[ember_macros::command]
pub async fn dismiss_file_offer(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    user_hash: String,
    file_hash: Option<String>,
) -> Result<(), String> {
    let user_hash = user_hash.to_lowercase();
    parse_user_hash(&user_hash)?;
    let file_hash = file_hash.map(|hash| hash.to_lowercase());
    if let Some(hash) = &file_hash {
        parse_file_hash(hash)?;
    }
    let (db, friend, file) = (state.db.clone(), user_hash.clone(), file_hash.clone());
    if let Ok(Err(e)) =
        tokio::task::spawn_blocking(move || db.forget_file_offers(&friend, file.as_deref())).await
    {
        tracing::warn!("Could not forget an answered file offer: {e}");
    }
    let _ = app.emit(
        "ember:file-offer-dismissed",
        serde_json::json!({ "user_hash": user_hash, "file_hash": file_hash }),
    );
    Ok(())
}

/// A file a friend offered, waiting for an answer.
#[derive(serde::Serialize)]
pub struct WaitingFileOffer {
    pub user_hash: String,
    #[serde(flatten)]
    pub offer: crate::storage::database::StoredFileOffer,
}

/// The files friends have offered that wait for an answer, oldest first.
#[ember_macros::command]
pub async fn get_file_offers(state: crate::host::State<'_, AppState>) -> Result<Vec<WaitingFileOffer>, String> {
    let db = state.db.clone();
    let now = chrono::Utc::now().timestamp();
    let rows = tokio::task::spawn_blocking(move || db.waiting_file_offers(now))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_load_messages", "Failed to load file offers", e))?;
    Ok(rows.into_iter().map(|(user_hash, offer)| WaitingFileOffer { user_hash, offer }).collect())
}

/// Tell a friend we are (or have stopped) composing. Live only; ignored if
/// they are not currently reachable.
#[ember_macros::command]
pub async fn send_chat_typing(
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    typing: bool,
) -> Result<(), String> {
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded("peers_not_friend", "Can only chat with friends"));
    }
    bounded_send(
        &state.network_tx,
        NetworkCommand::SendChatTyping {
            ember_hash: hash,
            typing,
        },
    )
    .await
}

#[ember_macros::command]
pub async fn get_unread_message_counts(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<(String, i64, i64)>, String> {
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.unread_message_counts())
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| {
            coded_ctx(
                "peers_failed_get_unread_counts",
                "Failed to get unread counts",
                e,
            )
        })
}

/// Mark every friend conversation read but for the disappearing messages not
/// yet opened, whose timers only reading may start, and return what is left
/// unread. No read receipts go: one goes when a conversation is opened, which
/// is what it reports.
#[ember_macros::command]
pub async fn mark_all_chats_read(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<(String, i64, i64)>, String> {
    let db = state.db.clone();
    let (before, left) = tokio::task::spawn_blocking(move || {
        let before = db.unread_message_counts()?;
        let left = db.mark_all_chats_read()?;
        Ok::<_, anyhow::Error>((before, left))
    })
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| {
            coded_ctx(
                "peers_failed_mark_messages_read",
                "Failed to mark messages read",
                e,
            )
        })?;
    // As `mark_messages_read` does, for every conversation that had any.
    let chats: Vec<serde_json::Value> = before
        .iter()
        .map(|(hash, _, newest)| {
            let (count, newest_left) = left
                .iter()
                .find(|(other, _, _)| other == hash)
                .map_or((0, 0), |(_, count, newest)| (*count, *newest));
            serde_json::json!({ "user_hash": hash, "up_to": (*newest).max(newest_left), "left": count })
        })
        .collect();
    if !chats.is_empty() {
        let _ = app.emit("ember:chats-marked-read", serde_json::json!({ "chats": chats }));
    }
    Ok(left)
}

#[ember_macros::command]
pub async fn get_friend_requests(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<FriendRequestInfo>, String> {
    let db = state.db.clone();
    let (rows, list_full) = tokio::task::spawn_blocking(move || {
        Ok::<_, anyhow::Error>((db.get_friend_requests()?, db.relayed_friend_requests_full()?))
    })
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| {
            coded_ctx(
                "peers_failed_load_friend_requests",
                "Failed to load friend requests",
                e,
            )
        })?;

    Ok(rows
        .into_iter()
        .map(
            |(sender_hash, sender_nickname, received_at, _ip, _port, verified)| FriendRequestInfo {
                sender_hash,
                sender_nickname,
                received_at,
                verified,
                list_full,
            },
        )
        .collect())
}

#[ember_macros::command]
pub async fn accept_friend_request(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    sender_hash: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let canonical = sender_hash.to_lowercase();
    let hash = parse_user_hash(&canonical)?;

    let our_ember_hash = hex::encode(state.identity.ember_hash);
    if canonical == our_ember_hash {
        return Err(coded(
            "peers_cannot_add_self",
            "You cannot add yourself as a friend",
        ));
    }

    let max_friends = crate::types::MAX_FRIENDS;

    let newly_inserted = {
        let mut friends = state.friend_hashes.write().await;
        if friends.len() >= max_friends && !friends.contains(&hash) {
            return Err(coded_ctx("peers_friend_limit_reached", format!("Friend limit reached ({max_friends}). Remove a friend to add another."), max_friends));
        }
        // Only roll back below if we actually added a new entry, so a DB
        // failure can't evict a friend who was already in the set.
        friends.insert(hash)
    };

    // Atomic DB write: nickname pull from the matching friend_request
    // row, INSERT/UPDATE friend with `mutual = 1` and the address
    // captured at request time, DELETE the request — all in one
    // transaction. Replaces three independent execute() calls that
    // could half-succeed and leave an orphan unmutual friend in the
    // DB while the in-memory friend_hashes set was rolled back. See
    // `Database::accept_friend_request` for details.
    let db = state.db.clone();
    let c2 = canonical.clone();
    let db_result = tokio::task::spawn_blocking(move || db.accept_friend_request(&c2)).await;
    let request_addr = match db_result {
        Ok(Ok(addr)) => addr,
        Ok(Err(e)) => {
            if newly_inserted {
                state.friend_hashes.write().await.remove(&hash);
            }
            return Err(coded_ctx(
                "peers_failed_accept_friend_request",
                "Failed to accept friend request",
                e,
            ));
        }
        Err(e) => {
            if newly_inserted {
                state.friend_hashes.write().await.remove(&hash);
            }
            return Err(coded_ctx("peers_task_error", "Task error", e));
        }
    };

    // The DB transaction above committed `mutual = 1`, so this friend may now
    // browse us and reach friends-only files. Mirror that into the live set
    // the wire checks against, rather than waiting for a restart to reload it.
    state.mutual_friend_hashes.write().await.insert(hash);

    // Then confirm nothing blocked them while we were granting it. Accept and
    // block can be in flight together — the request row is on screen for
    // both — and blocking clears this set as its last act, so an accept that
    // finished afterwards would put a blocked identity straight back into it.
    //
    // Checking *after* the insert is what settles this rather than merely
    // narrowing it: a block always writes its row before clearing the set, so
    // either this read sees the row and undoes the grant, or the block's own
    // teardown has yet to run and will clear it for us. Whichever order the
    // two land in, the identity ends up out of the set.
    //
    // The grant is briefly live in between, for as long as one indexed lookup
    // takes. Closing that too would mean holding the `mutual_friend_hashes`
    // write guard across a database read, stalling every browse and
    // friends-only serving check behind SQLite — a poor trade against a
    // window this small, which needs accept and block dispatched against one
    // identity at the same instant to open at all, and which the Friends page
    // already prevents by disabling one while the other is in flight.
    {
        let db = state.db.clone();
        let db_hash = canonical.clone();
        let blocked = tokio::task::spawn_blocking(move || db.is_friend_blocked(&db_hash))
            .await
            .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("peers_failed_block_lookup", "Failed to check blocks", e))?;
        if blocked {
            tear_down_friend(&state, hash).await?;
            return Err(coded(
                "peers_identity_blocked",
                "That identity is blocked. Unblock it first to add them as a friend.",
            ));
        }
    }
    revoke_mutual_if_withdrawn(&state, hash, &canonical).await;

    // Reuse the IP/port the requester left in their friend_requests
    // row (captured by `add_friend_request` at receive time). Without
    // this, every accept paid for a fresh rendezvous round trip even
    // though we already had a known-good address moments ago.
    // `request_addr` may be `None` for requests that arrived without
    // an address (legacy data migrated up); fall back to the rendezvous
    // path in that case.
    let has_seed_addr = request_addr
        .as_ref()
        .map(|(_, ip, port)| !ip.is_empty() && *port > 0)
        .unwrap_or(false);
    if has_seed_addr {
        // We've already written `last_ip` / `last_port` inside the
        // transaction above; the network task's `SendChatMessage` /
        // `BrowseFriend` paths read those columns directly when the
        // user starts a conversation, so no extra plumbing is needed
        // here. Trigger a friend-search anyway so the friend goes
        // online immediately after the first dial succeeds.
    }

    // Same rationale as `add_friend`: the friend row is already
    // committed to the DB, so a full network channel just means
    // auto-connect waits for the next friend-search cycle. Don't
    // surface that as an "accept failed" error to the UI when the
    // accept itself succeeded.
    // Refresh our presence (intro + pairwise for this friend) before
    // looking them up, so they can find us without waiting ~120s.
    let _ = state
        .network_tx
        .try_send(NetworkCommand::ForceRendezvousRegister);
    if let Err(e) = state
        .network_tx
        .try_send(NetworkCommand::FindFriendAndConnect { ember_hash: hash })
    {
        tracing::warn!("Friend request accepted in DB, but auto-connect search was not enqueued (channel full): {e}");
    }

    Ok(())
}

#[ember_macros::command]
pub async fn reject_friend_request(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    sender_hash: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    // Validate identically to `accept_friend_request` so a malformed
    // hash is rejected before it reaches the database. The DB path
    // uses bound parameters and is safe today, but consistency makes
    // the contract obvious and protects against future refactors.
    let hash = parse_user_hash(&sender_hash)?;
    let canonical = sender_hash.to_lowercase();
    let db = state.db.clone();
    // Deletes the request and copies its address into the decline queue in one
    // transaction, for the reason the withdrawal queue exists: the request row
    // holds the only address we have for somebody who is not a friend, so it
    // has to be taken at the moment of removal or the courier has nowhere to
    // dial. `false` means we have no usable address — the rejection still
    // stands locally, it simply cannot be delivered.
    let owes_decline = tokio::task::spawn_blocking(move || {
        db.reject_and_queue_friend_decline(&canonical)
    })
    .await
    .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
    .map_err(|e| {
        coded_ctx(
            "peers_failed_reject_friend_request",
            "Failed to reject friend request",
            e,
        )
    })?;

    // Dropping this on a full channel is safe: the queued row is what
    // guarantees delivery, and the retry sweep picks it up.
    if owes_decline {
        if let Err(e) = state
            .network_tx
            .try_send(NetworkCommand::DeclineFriendRequest { ember_hash: hash })
        {
            tracing::debug!("Friend-request decline deferred to the retry sweep (channel full): {e}");
        }
    }
    Ok(())
}

/// Reject every request waiting. Each sender is told when they next connect, or
/// as the retry sweep gets to them, a few at a time: dialled all at once, a
/// list filled by one person would have us calling a hundred addresses.
#[ember_macros::command]
pub async fn reject_all_friend_requests(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.reject_all_friend_requests())
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_reject_friend_request", "Failed to reject friend request", e))?;
    Ok(())
}

#[ember_macros::command]
pub async fn is_friend_discoverable(state: crate::host::State<'_, AppState>) -> Result<bool, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::IsFriendDiscoverable { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

/// Whether this identity is online on another device too, as the last
/// rendezvous registration found.
#[ember_macros::command]
pub async fn is_identity_online_elsewhere(state: crate::host::State<'_, AppState>) -> Result<bool, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::IsIdentityOnlineElsewhere { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

#[ember_macros::command]
pub async fn get_online_friends(state: crate::host::State<'_, AppState>) -> Result<Vec<String>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetOnlineFriends { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

/// Online friends that set a status, by lowercase hex hash. A friend absent
/// from the map is online or offline as `get_online_friends` says.
#[ember_macros::command]
pub async fn get_friend_statuses(
    state: crate::host::State<'_, AppState>,
) -> Result<std::collections::HashMap<String, crate::types::FriendStatus>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetFriendStatuses { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    let statuses: Vec<(String, crate::types::FriendStatus)> =
        await_reply(rx, "peers_no_response", "No response").await?;
    Ok(statuses.into_iter().collect())
}

#[derive(serde::Serialize)]
pub struct IdleAwayInfo {
    /// Friends see us Away now because we have been idle.
    pub active: bool,
    /// This build can tell how long we have been idle at all.
    pub supported: bool,
}

/// Never an error: whether this build can read idle time does not depend on
/// the network loop, and the Settings page would otherwise call a busy loop
/// an unsupported system. `active` falls back to false, which the next
/// `ember:idle-away` event corrects.
#[ember_macros::command]
pub async fn get_idle_away(state: crate::host::State<'_, AppState>) -> Result<IdleAwayInfo, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let active = match state.network_tx.try_send(NetworkCommand::GetIdleAway { tx }) {
        Ok(()) => await_reply(rx, "peers_no_response", "No response").await.unwrap_or(false),
        Err(_) => false,
    };
    Ok(IdleAwayInfo {
        active,
        supported: crate::idle::supported(),
    })
}

#[ember_macros::command]
pub async fn retry_friend_search(
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
) -> Result<(), String> {
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded(
            "peers_not_friend",
            "Can only retry search for friends",
        ));
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    bounded_send(
        &state.network_tx,
        NetworkCommand::RetryFriendSearch {
            ember_hash: hash,
            tx,
        },
    )
    .await?;
    await_reply(rx, "peers_no_response", "No response").await?
}

#[ember_macros::command]
pub async fn browse_friend(
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    request_id: String,
    filter: Option<BrowseFilterArg>,
) -> Result<(), String> {
    if request_id.is_empty() || request_id.len() > 128 {
        return Err(coded(
            "peers_invalid_browse_request",
            "Invalid browse request",
        ));
    }
    let canonical = user_hash_hex.to_lowercase();
    let hash = parse_user_hash(&canonical)?;
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded("peers_not_friend", "Can only browse friends"));
    }
    if !state.mutual_friend_hashes.read().await.contains(&hash) {
        return Err(coded(
            "peers_not_mutual",
            "Browse is only available after both of you have accepted the friendship",
        ));
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    bounded_send(
        &state.network_tx,
        NetworkCommand::BrowseFriend {
            ember_hash: hash,
            request_id,
            filter: filter.map(BrowseFilterArg::into_filter),
            tx,
        },
    )
    .await?;
    // A friend with no live session is connected first, and the reply only
    // comes once that has finished: a direct dial of up to 15 s, then a punch
    // and relay phase of up to 60 s. The usual 10 s reply window gave up on
    // every firewalled friend before the relay could land, and the response
    // that arrived afterwards had nobody waiting for it.
    match tokio::time::timeout(BROWSE_CONNECT_REPLY_TIMEOUT, rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(coded("peers_no_response", "No response")),
        Err(_) => Err(coded("network_timeout", "The network is not responding")),
    }
}

/// What the browse dialog asks a friend to filter their listing by.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowseFilterArg {
    #[serde(default)]
    text: String,
    /// One of the dialog's type filters: `Audio`, `Video`, `Image`, `Archive`,
    /// `Document`, `Program`, `CD/DVD` or `Collection`.
    #[serde(default)]
    file_type: Option<String>,
}

impl BrowseFilterArg {
    fn into_filter(self) -> crate::network::ed2k::multi_source::BrowseFilter {
        // The dialog's names for what `infer_file_type` calls them, so the
        // friend files each extension as the dialog does.
        let file_type = self.file_type.as_deref().and_then(|name| match name {
            "Audio" | "Video" | "Image" => Some(name.to_string()),
            "Archive" => Some("Arc".into()),
            "Document" => Some("Doc".into()),
            "Program" => Some("Pro".into()),
            "CD/DVD" => Some("Iso".into()),
            "Collection" => Some("EmuleCollection".into()),
            _ => None,
        });
        crate::network::ed2k::multi_source::BrowseFilter {
            text: self.text.chars().take(128).collect(),
            constraints: crate::network::ember::dht::messages::ValueConstraints {
                file_type,
                ..Default::default()
            },
        }
    }
}

/// The longest [`browse_friend`] waits for the connect behind it: the direct
/// dial and the whole punch-and-relay phase, with room for the lookups.
const BROWSE_CONNECT_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);

#[ember_macros::command]
pub async fn cancel_browse_friend(
    state: crate::host::State<'_, AppState>,
    user_hash_hex: String,
    request_id: String,
) -> Result<(), String> {
    let hash = parse_user_hash(&user_hash_hex.to_lowercase())?;
    if request_id.is_empty() || request_id.len() > 128 {
        return Err(coded(
            "peers_invalid_browse_request",
            "Invalid browse request",
        ));
    }
    if !state.friend_hashes.read().await.contains(&hash) {
        return Err(coded(
            "peers_not_friend",
            "Can only cancel a friend browse",
        ));
    }
    bounded_send(
        &state.network_tx,
        NetworkCommand::CancelBrowseFriend {
            ember_hash: hash,
            request_id,
        },
    )
    .await
}

/// Browse the shared files of an eD2K peer (a download source, upload peer,
/// queued client, or known client), as eMule's "View Files" does. Returns once
/// the browse has started; its files arrive as `source-browse:result`, or
/// `source-browse:error`.
#[ember_macros::command]
pub async fn browse_source(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    transfer_id: Option<String>,
    ip: String,
    port: u16,
    user_hash: Option<String>,
    awaiting_callback: bool,
    request_id: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let transfer_id = transfer_id.filter(|id| !id.is_empty());
    if request_id.is_empty()
        || request_id.len() > 128
        || transfer_id.as_ref().is_some_and(|id| id.len() > 256)
        || ip.len() > 45
    {
        return Err(coded("source_browse_invalid", "Invalid browse request"));
    }
    let user_hash = match user_hash.filter(|h| !h.is_empty()) {
        Some(hex) => Some(parse_user_hash(&hex.to_lowercase())?),
        None => None,
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    bounded_send(
        &state.network_tx,
        NetworkCommand::BrowseSource {
            transfer_id,
            ip,
            port,
            user_hash,
            awaiting_callback,
            request_id,
            tx,
        },
    )
    .await?;
    await_reply(rx, "source_browse_failed", "Could not browse this user").await?
}

#[ember_macros::command]
pub async fn cancel_browse_source(
    window: crate::host::WebviewWindow,
    request_id: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    crate::network::ed2k::source_browse::cancel(&request_id);
    Ok(())
}

async fn resolve_kad_host(input: &str, port: u16) -> Result<String, String> {
    if let Ok(ip) = input.parse::<std::net::Ipv4Addr>() {
        if crate::security::is_special_use_v4(ip) {
            return Err(coded(
                "peers_cannot_connect_private",
                "Cannot connect to private/loopback addresses",
            ));
        }
        return Ok(input.to_string());
    }
    let addr = crate::net_bind::lookup_host((input, port))
        .await
        .map_err(|_| {
            coded(
                "peers_failed_resolve_host",
                "Failed to resolve host address",
            )
        })?
        .find(|addr| addr.is_ipv4())
        .ok_or_else(|| {
            coded_ctx(
                "peers_no_ipv4_address",
                format!("No IPv4 address found for {input}:{port}"),
                format!("{input}:{port}"),
            )
        })?;
    if crate::security::is_private_ip(addr.ip()) {
        return Err(coded(
            "peers_hostname_resolves_private",
            "Hostname resolves to a private/loopback address",
        ));
    }
    Ok(addr.ip().to_string())
}

#[ember_macros::command]
pub async fn get_network_stats(state: crate::host::State<'_, AppState>) -> Result<NetworkStats, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetNetworkStatsSnapshot { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "peers_failed_get_network_stats",
        "Failed to get network stats",
    )
    .await
}

#[ember_macros::command]
pub async fn ban_peer(state: crate::host::State<'_, AppState>, peer_id: String) -> Result<(), String> {
    if peer_id.len() != 32 || !peer_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(coded(
            "peers_invalid_peer_id",
            "Invalid peer ID (expected 32 hex characters)",
        ));
    }

    let db = state.db.clone();
    let pid = peer_id.clone();
    tokio::task::spawn_blocking(move || db.ban_peer(&pid))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_ban_peer", "Failed to ban peer", e))?;

    // Ban is already persisted to the DB above; the network task only
    // needs the peer ID to drop any active connections. If the channel
    // is full a current connection may linger briefly, but the ban
    // itself takes effect on next reconnect via the persistent banlist.
    if let Err(e) = state.network_tx.try_send(NetworkCommand::BanPeer {
        peer_id_hex: peer_id,
    }) {
        tracing::warn!(
            "Peer banned in DB, but live-connection drop was not enqueued (channel full): {e}"
        );
    }

    Ok(())
}

#[ember_macros::command]
pub async fn unban_peer(state: crate::host::State<'_, AppState>, peer_id: String) -> Result<(), String> {
    if peer_id.len() != 32 || !peer_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(coded(
            "peers_invalid_peer_id",
            "Invalid peer ID (expected 32 hex characters)",
        ));
    }

    let db = state.db.clone();
    let pid = peer_id.clone();
    tokio::task::spawn_blocking(move || db.unban_peer(&pid))
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("peers_failed_unban_peer", "Failed to unban peer", e))?;

    // Unban is already persisted to the DB above; the network task
    // notification only refreshes the in-memory banned-IPs cache. If
    // the channel is full the cache catches up on next refresh cycle
    // — the user shouldn't see "unban failed" when the row is gone.
    if let Err(e) = state.network_tx.try_send(NetworkCommand::UnbanPeer {
        peer_id_hex: peer_id,
    }) {
        tracing::warn!(
            "Peer unbanned in DB, but cache refresh was not enqueued (channel full): {e}"
        );
    }

    Ok(())
}

/// A peer the user banned, as the Security page lists it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BannedPeerInfo {
    /// The id the ban was placed under: the peer's eD2K user hash, hex.
    pub user_hash: String,
    /// Last name and client software the peer's credit record saw; empty
    /// when we never learned them.
    pub name: String,
    pub client_software: String,
    /// Addresses recorded against the ban, `ip:port`.
    pub addresses: Vec<String>,
}

#[ember_macros::command]
pub async fn get_banned_peers(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<BannedPeerInfo>, String> {
    let db = state.db.clone();
    let rows = tokio::task::spawn_blocking(move || db.get_banned_peers())
        .await
        .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
        .map_err(|e| {
            coded_ctx(
                "peers_failed_load_banned_peers",
                "Failed to load banned peers",
                e,
            )
        })?;
    Ok(rows
        .into_iter()
        .map(|(user_hash, addresses, name, client_software)| BannedPeerInfo {
            user_hash,
            name,
            client_software,
            addresses,
        })
        .collect())
}

/// A ban Ember placed by itself, as the Security page lists it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AutoBanInfo {
    /// Empty for a ban on an identity no address is on record for.
    pub address: String,
    /// The identity banned with it, hex, or empty.
    pub user_hash: String,
    pub name: String,
    pub client_software: String,
    /// `corrupt`, `flood`, `protocol` or `behavior`; the page has the words.
    pub reason: &'static str,
    /// Unix seconds.
    pub expires_at: i64,
}

/// Which of the page's reasons a stored one is.
fn auto_ban_reason(stored: &str) -> &'static str {
    if stored.starts_with("corruption") {
        "corrupt"
    } else if stored.starts_with("protocol") {
        "protocol"
    } else {
        "flood"
    }
}

#[ember_macros::command]
pub async fn get_automatic_bans(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<AutoBanInfo>, String> {
    // The network task keeps those for behaviour. An unanswered question is an
    // error, not a list without them.
    let (tx, rx) = tokio::sync::oneshot::channel();
    bounded_send(&state.network_tx, NetworkCommand::ListBehaviourBans { tx }).await?;
    let for_behaviour = await_reply(rx, "peers_no_response", "No response").await?;
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<AutoBanInfo>> {
        let mut bans: Vec<AutoBanInfo> = db
            .list_auto_bans()?
            .into_iter()
            .map(|(address, reason, expires_at)| AutoBanInfo {
                address,
                user_hash: String::new(),
                name: String::new(),
                client_software: String::new(),
                reason: auto_ban_reason(&reason),
                expires_at,
            })
            .collect();
        for (ip, user_hash, until) in for_behaviour {
            let (name, client_software) = match &user_hash {
                Some(hash) => db.credit_name(hash)?,
                None => Default::default(),
            };
            let address = ip.map(|ip| ip.to_string()).unwrap_or_default();
            let user_hash = user_hash.map(hex::encode).unwrap_or_default();
            let expires_at = i64::try_from(until).unwrap_or(i64::MAX);
            // One address, one row, however many reasons it is shut out for.
            if let Some(row) = bans.iter_mut().find(|row| !address.is_empty() && row.address == address) {
                row.expires_at = row.expires_at.max(expires_at);
                (row.user_hash, row.name, row.client_software) = (user_hash, name, client_software);
                continue;
            }
            bans.push(AutoBanInfo { address, user_hash, name, client_software, reason: "behavior", expires_at });
        }
        Ok(bans)
    })
    .await
    .map_err(|e| coded_ctx("peers_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("peers_failed_load_banned_peers", "Failed to load banned peers", e))
}

/// Lift a ban from [`get_automatic_bans`], named by what it was listed with.
/// False when a ban the user placed keeps the peer out all the same.
#[ember_macros::command]
pub async fn lift_automatic_ban(
    state: crate::host::State<'_, AppState>,
    address: String,
    user_hash: String,
) -> Result<bool, String> {
    let invalid = || coded("peers_invalid_peer_id", "Invalid peer ID (expected 32 hex characters)");
    let ip = match address.as_str() {
        "" => None,
        text => Some(text.parse::<std::net::Ipv4Addr>().map_err(|_| invalid())?),
    };
    let user_hash: Option<[u8; 16]> = match user_hash.as_str() {
        "" => None,
        text => Some(hex::decode(text).ok().and_then(|bytes| bytes.try_into().ok()).ok_or_else(invalid)?),
    };
    if ip.is_none() && user_hash.is_none() {
        return Err(invalid());
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    bounded_send(
        &state.network_tx,
        NetworkCommand::LiftAutoBan { ip, user_hash, tx },
    )
    .await?;
    await_reply(rx, "peers_no_response", "No response")
        .await?
        .map_err(|e| coded_ctx("peers_failed_lift_ban", "Failed to lift the ban", e))
}

#[ember_macros::command]
pub fn kad_connect(state: crate::host::State<'_, AppState>) -> Result<(), String> {
    state
        .network_tx
        .try_send(NetworkCommand::KadConnect)
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    Ok(())
}

#[ember_macros::command]
pub async fn kad_bootstrap_ip(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    ip: String,
    port: u16,
) -> Result<String, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    if ip.is_empty() {
        return Err(coded("peers_ip_required", "IP address is required"));
    }
    if port == 0 {
        return Err(coded(
            "peers_port_must_be_positive",
            "Port must be greater than 0",
        ));
    }
    let resolved_ip = resolve_kad_host(&ip, port).await?;

    // K0: await the real outcome from the network task via oneshot so the UI
    // reports "sent"/"failed" based on what actually happened, not merely
    // that the command was enqueued.
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::KadBootstrapIp {
            ip: resolved_ip,
            port,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "peers_bootstrap_worker_dropped",
        "Bootstrap worker dropped the request",
    )
    .await?
}

#[ember_macros::command]
pub async fn kad_bootstrap_url(
    state: crate::host::State<'_, AppState>,
    url: String,
) -> Result<String, String> {
    // Validate up front so an obviously-bad URL (non-https, private address,
    // unresolvable host) fails fast with a clear error before we enqueue. The
    // network task re-validates this URL and every redirect hop via
    // `fetch_pinned_get`, so this is purely an early-rejection convenience.
    let (validated_url, _host, _resolved_addrs) =
        crate::security::validate_fetch_url(&url)
            .await
            .map_err(|e| coded_ctx("peers_bootstrap_url_invalid", "Invalid bootstrap URL", e))?;

    // Downloaded and parsed here, on the IPC task, rather than inside the
    // network task's command arm. The fetch alone is bounded only by the pinned
    // client's 60s-per-hop timeout, and it was followed by a 10 MiB stream, a
    // temp-file write and a *synchronous* `load_nodes_dat` read — all inside
    // `tokio::select!`, so pasting one bootstrap link parked UDP receive, all
    // the periodic timers and every other IPC request for a minute or more.
    // The network task now only does what needs its state: insert the contacts
    // and send the bootstrap requests.
    let contacts = fetch_bootstrap_contacts(&validated_url).await?;

    // K0: same oneshot pattern as kad_bootstrap_ip — this is what lets the
    // UI show "Loaded N contacts" on success and a useful error on failure
    // instead of always toasting "Fetching…" on enqueue.
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::KadBootstrapContacts { contacts, tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    // Not the short CMD_REPLY_TIMEOUT used elsewhere: the arm sends up to
    // twenty bootstrap datagrams behind whatever else the loop is doing. We
    // still cap it — a bare `rx.await` would hang the IPC call forever if the
    // network task ever dropped the oneshot without replying.
    match tokio::time::timeout(std::time::Duration::from_secs(90), rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(coded(
            "peers_bootstrap_worker_dropped",
            "Bootstrap worker dropped the request",
        )),
        Err(_) => Err(coded(
            "peers_bootstrap_timeout",
            "Bootstrap timed out waiting for the network task",
        )),
    }
}

/// Download a `nodes.dat` from `url` and parse it into contacts the network
/// task can insert directly.
///
/// Runs on the calling IPC task so none of it lands in the network `select!`.
/// The body is capped before it is buffered, and the parse itself is
/// synchronous file IO, so it goes to the blocking pool rather than stalling
/// this runtime worker.
///
/// Every contact comes back unproven. A URL-supplied file is an unproven seed
/// list whatever its bytes claim, and honouring a `verified` bit would let one
/// pasted link put contacts straight into lookup and publish target selection.
async fn fetch_bootstrap_contacts(
    url: &str,
) -> Result<Vec<crate::network::kad::types::KadContact>, String> {
    /// A real `nodes.dat` is tens of kilobytes; this only exists so a hostile
    /// or misconfigured host cannot stream until memory runs out.
    const MAX_NODES_BYTES: usize = 10 * 1024 * 1024;

    // `fetch_pinned_get` re-validates the URL and every redirect hop against
    // the private-IP rules, so a malicious redirect can't pivot this fetch onto
    // an internal host.
    let resp = crate::security::fetch_pinned_get(url)
        .await
        .map_err(|e| coded_ctx("peers_bootstrap_fetch_failed", "Bootstrap fetch failed", e))?;
    if !resp.status().is_success() {
        return Err(coded_ctx(
            "peers_bootstrap_fetch_failed",
            "Bootstrap fetch failed",
            format!("HTTP {} from {url}", resp.status().as_u16()),
        ));
    }

    let mut body: Vec<u8> = Vec::new();
    {
        use futures::StreamExt;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let data = chunk.map_err(|e| {
                coded_ctx("peers_bootstrap_fetch_failed", "Bootstrap fetch failed", e)
            })?;
            body.extend_from_slice(&data);
            if body.len() > MAX_NODES_BYTES {
                return Err(coded_ctx(
                    "peers_bootstrap_fetch_failed",
                    "Bootstrap fetch failed",
                    format!("response exceeded {MAX_NODES_BYTES} bytes"),
                ));
            }
        }
    }

    let downloaded = body.len();
    let mut contacts = tokio::task::spawn_blocking(move || {
        // `load_nodes_dat` only reads from a path, so the body has to be spilled
        // to a file first. The name has to be unique per call, not per second:
        // this runs on the IPC task now rather than on the serialized network
        // loop, so two clicks in the same second are genuinely concurrent and a
        // timestamped name had them writing, parsing and deleting each other's
        // file. Process id plus a monotonic counter is unique within a process,
        // and the pid distinguishes concurrent instances.
        static NEXT_TMP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = NEXT_TMP_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // A random part too: on Linux the temp dir is shared, and a name
        // another local user could predict they could also create first.
        let tmp_path = std::env::temp_dir().join(format!(
            "ember-nodes-{}-{unique}-{:016x}.dat",
            std::process::id(),
            rand::random::<u64>()
        ));
        // Created exclusively, so a symlink planted at the name is refused
        // rather than followed.
        {
            use std::io::Write as _;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&tmp_path)
                .map_err(|e| format!("failed to create temp nodes.dat: {e}"))?;
            if let Err(e) = file.write_all(&body) {
                drop(file);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!("failed to write temp nodes.dat: {e}"));
            }
        }
        let parsed = crate::network::kad::bootstrap::load_nodes_dat(&tmp_path);
        let _ = std::fs::remove_file(&tmp_path);
        parsed.map_err(|e| format!("parsed {downloaded} bytes but the file is not a valid nodes.dat: {e}"))
    })
    .await
    .map_err(|e| {
        coded_ctx(
            "peers_bootstrap_parse_failed",
            "Could not read the bootstrap file",
            e,
        )
    })?
    .map_err(|e| {
        coded_ctx(
            "peers_bootstrap_parse_failed",
            "Could not read the bootstrap file",
            e,
        )
    })?;

    if contacts.is_empty() {
        return Err(coded(
            "peers_bootstrap_no_contacts",
            "The bootstrap file contained no contacts",
        ));
    }
    crate::network::kad::bootstrap::mark_contacts_unproven(&mut contacts);
    Ok(contacts)
}

#[ember_macros::command]
pub async fn kad_bootstrap_clients(state: crate::host::State<'_, AppState>) -> Result<(), String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::KadBootstrapClients { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "peers_failed_bootstrap_contacts",
        "Failed to bootstrap from contacts",
    )
    .await?
    .map(|_| ())
}

#[ember_macros::command]
pub async fn kad_recheck_firewall(state: crate::host::State<'_, AppState>) -> Result<(), String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::RecheckFirewall { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "peers_failed_start_firewall_recheck",
        "Failed to start firewall recheck",
    )
    .await?
    .map(|_| ())
}

#[ember_macros::command]
pub async fn get_kad_contacts(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<KadContactInfo>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetKadContactsSnapshot { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "peers_failed_get_kad_contacts",
        "Failed to get KAD contacts",
    )
    .await
}

#[ember_macros::command]
pub async fn get_kad_searches(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<KadSearchInfo>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetKadSearchesSnapshot { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(
        rx,
        "peers_failed_get_kad_searches",
        "Failed to get KAD searches",
    )
    .await
}

/// User-initiated cancellation for an active KAD search. Accepts the
/// id as a string so the JS side can safely pass a u64 without the
/// 2^53-bit precision problem. Returns `()` on success; a missing/
/// invalid id or a completed search that has already been pruned both
/// surface as `Ok(())` so the UI can refresh idempotently.
#[ember_macros::command]
pub fn kad_cancel_search(state: crate::host::State<'_, AppState>, id: String) -> Result<(), String> {
    let parsed: u64 = id
        .parse()
        .map_err(|_| coded("peers_invalid_search_id", "Invalid search id"))?;
    state
        .network_tx
        .try_send(NetworkCommand::CancelKadSearch { id: parsed })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    Ok(())
}

/// Look up reputation for many peers in one round trip. The backend's
/// `ReputationTracker` runs in-memory and is consulted for ban decisions;
/// this and [`get_reputation_stats`] are the IPC surface that exposes its
/// state to the UI.
///
/// The Known Clients table needs a Trust badge per visible row and refreshes
/// them on a timer, so a per-hash command put a hundred entries into the
/// bounded network command channel every eight seconds and starved unrelated
/// commands into `network_busy`. Every answer comes from the same in-memory
/// tracker, so the fan-out bought nothing.
///
/// Malformed hashes are skipped rather than failing the whole request: the
/// caller is rendering a table, and one bad row must not blank the other
/// nine hundred and ninety-nine. Absent peers come back as `null`.
#[ember_macros::command]
pub async fn get_peer_reputation_batch(
    state: crate::host::State<'_, AppState>,
    user_hashes: Vec<String>,
) -> Result<std::collections::HashMap<String, Option<PeerReputationInfo>>, String> {
    /// Matches the display limit of the table this serves, so one call can
    /// cover a full page without the renderer being able to ask for more.
    const MAX_REPUTATION_BATCH: usize = 1_000;
    let parsed: Vec<[u8; 16]> = user_hashes
        .iter()
        .take(MAX_REPUTATION_BATCH)
        .filter_map(|h| parse_user_hash(&h.to_lowercase()).ok())
        .collect();
    if parsed.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetPeerReputationBatch {
            user_hashes: parsed,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

/// Aggregate reputation-tracker stats for the security / statistics UI.
#[ember_macros::command]
pub async fn get_reputation_stats(
    state: crate::host::State<'_, AppState>,
) -> Result<ReputationStatsInfo, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetReputationStats { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

/// Developer / harness-facing diagnostic counters for the Ember mesh:
/// EPX event counts, broker punch / relay outcomes, and the size of
/// the mesh peer cache. Distinct from `get_network_stats` (which carries
/// the EmberDHT status-bar gauges) so heavy diagnostic counters stay off
/// the hot poll path.
#[ember_macros::command]
pub async fn get_ember_diagnostics(
    state: crate::host::State<'_, AppState>,
) -> Result<EmberDiagnostics, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetEmberDiagnostics { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

/// Send an Ember-native `Ping` to a peer over the Noise transport and
/// wait up to `timeout_ms` for the matching `Pong`. Used to verify the
/// feature-flagged native transport end-to-end.
///
/// `peer_pubkey_hex` is **optional**. When provided, it must be the
/// 64-char hex encoding of the peer's `local_noise_public_key` (also
/// returned by `get_ember_diagnostics`). When omitted (or empty), the
/// network task looks the pubkey up in the cache populated from KAD
/// source publishes — the production path. A cache miss is reported
/// as a clear error so the harness can distinguish "we don't know
/// this peer" from "Noise handshake failed".
///
/// `peer_ip` is parsed as an IPv4 / IPv6 literal — DNS is
/// intentionally not resolved here, since the harness deals in
/// `127.0.0.1` and explicit addresses only.
///
/// Registered only under `debug_assertions`, so the definition is gated too —
/// its `ember_dht_*` siblings already were, and leaving these two ungated left
/// them (and everything only they call) compiled into release builds as
/// unreachable code.
#[cfg(debug_assertions)]
#[ember_macros::command]
pub async fn ember_ping_peer(
    state: crate::host::State<'_, AppState>,
    peer_ip: String,
    peer_port: u16,
    peer_pubkey_hex: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<EmberPingResult, String> {
    let timeout = timeout_ms
        .unwrap_or(DEFAULT_EMBER_PING_TIMEOUT_MS)
        .clamp(MIN_EMBER_PING_TIMEOUT_MS, MAX_EMBER_PING_TIMEOUT_MS);

    if peer_port == 0 {
        return Err(coded(
            "peers_peer_port_must_be_positive",
            "peer_port must be > 0",
        ));
    }

    let ip: IpAddr = peer_ip.parse().map_err(|e| {
        coded_ctx(
            "peers_invalid_peer_ip",
            format!("Invalid peer_ip '{peer_ip}'"),
            e,
        )
    })?;
    require_public_ember_peer_ip(
        ip,
        "Cannot ping private, loopback, or special-use addresses",
    )?;
    let addr = SocketAddr::new(ip, peer_port);

    // Treat both an absent field and an empty string as "look it up
    // from the KAD-fed Noise key cache". The IPC layer can't
    // distinguish those two on the JS side cleanly, so collapsing
    // them here keeps the two valid invocations
    // (`ember_ping_peer({...})` with no pubkey and
    // `ember_ping_peer({..., peerPubkeyHex: ''})`) both working.
    let peer_pubkey: Option<[u8; 32]> = match peer_pubkey_hex.as_deref() {
        Some(s) if !s.is_empty() => Some(parse_key32("peer_pubkey_hex", s)?),
        _ => None,
    };

    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::SendEmberPing {
            addr,
            peer_pubkey,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    let scheduled = match await_reply(
        rx,
        "peers_no_response_from_network",
        "No response from network",
    )
    .await?
    {
        Ok(p) => p,
        Err(e) => {
            return Ok(EmberPingResult {
                success: false,
                rtt_ms: None,
                error: Some(e),
            })
        }
    };

    match tokio::time::timeout(std::time::Duration::from_millis(timeout), scheduled.pong_rx).await {
        Ok(Ok(rtt)) => Ok(EmberPingResult {
            success: true,
            rtt_ms: Some(rtt.as_secs_f64() * 1_000.0),
            error: None,
        }),
        Ok(Err(_)) => Ok(EmberPingResult {
            success: false,
            rtt_ms: None,
            error: Some("Network task dropped pong oneshot".into()),
        }),
        Err(_) => Ok(EmberPingResult {
            success: false,
            rtt_ms: None,
            error: Some(format!("Timed out after {timeout} ms")),
        }),
    }
}

/// Parse a 64-char hex string into a 32-byte key (Ed25519 / X25519).
/// Only the harness commands take a key as a hex argument, so this is
/// compiled out of release builds with them.
#[cfg(debug_assertions)]
fn parse_key32(label: &str, hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        coded_ctx(
            "peers_pubkey_invalid_hex",
            format!("{label} is not valid hex"),
            e,
        )
    })?;
    if bytes.len() != 32 {
        return Err(coded_ctx(
            "peers_pubkey_wrong_length",
            format!("{label} must decode to 32 bytes, got {}", bytes.len()),
            bytes.len(),
        ));
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&bytes);
    Ok(k)
}

/// Local multi-node harnesses intentionally target loopback/LAN peers, but a
/// production webview must not be able to turn a diagnostic IPC command into
/// an outbound probe of private or special-use infrastructure.
///
/// These three are reachable only from the harness commands, all of which are
/// `debug_assertions`-only, so they are gated with them, and the check itself
/// with its tests too. The guard is not thereby weakened: the only callers it
/// ever protected are the commands a release build no longer has.
#[cfg(debug_assertions)]
fn ember_harness_mode() -> bool {
    cfg!(debug_assertions) || std::env::var_os("EMBER_HARNESS").is_some()
}

#[cfg(any(test, debug_assertions))]
fn require_public_ember_peer_ip_for_mode(
    ip: std::net::IpAddr,
    harness_mode: bool,
    message: &'static str,
) -> Result<(), String> {
    if !harness_mode && crate::security::is_private_ip(ip) {
        return Err(coded("peers_cannot_ping_private", message));
    }
    Ok(())
}

#[cfg(debug_assertions)]
fn require_public_ember_peer_ip(ip: IpAddr, message: &'static str) -> Result<(), String> {
    require_public_ember_peer_ip_for_mode(ip, ember_harness_mode(), message)
}

/// Parse a 32-char hex string into a 16-byte Ember node ID / lookup
/// target. Only the `debug_assertions` DHT harness commands take a
/// node-id hex argument, so this is compiled out of release builds.
#[cfg(debug_assertions)]
fn parse_node_id16(label: &str, hex_str: &str) -> Result<[u8; 16], String> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        coded_ctx(
            "peers_target_invalid_hex",
            format!("{label} is not valid hex"),
            e,
        )
    })?;
    if bytes.len() != 16 {
        return Err(coded_ctx(
            "peers_target_wrong_length",
            format!("{label} must decode to 16 bytes, got {}", bytes.len()),
            bytes.len(),
        ));
    }
    let mut k = [0u8; 16];
    k.copy_from_slice(&bytes);
    Ok(k)
}

/// Snapshot the Ember DHT routing table — the contacts this node has learned
/// from signed PING/PONG traffic, or been seeded with. Backs the contacts
/// table on the Ember Network page. Peer addresses are omitted so the
/// webview never sees them.
#[ember_macros::command]
pub async fn get_ember_dht_contacts(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<EmberDhtContactInfo>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetEmberDhtContacts { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

/// Snapshot in-flight Ember DHT iterative searches (slice 16).
#[ember_macros::command]
pub async fn get_ember_dht_searches(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<EmberDhtSearchInfo>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetEmberDhtSearches { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

/// Snapshot live Ember DHT store keys (slice 16).
#[ember_macros::command]
pub async fn get_ember_dht_store(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<EmberDhtStoreInfo>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::GetEmberDhtStore { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await
}

/// Manually seed an Ember DHT contact from a peer's address, Ed25519 public
/// key, and Noise public key. The node ID is derived from the Ed25519 key.
///
/// No UI calls this today — the overlay bootstraps itself through the KAD
/// bridge, peer exchange, and DHT gossip. It is kept as the one way to
/// introduce two nodes directly, which is what a local multi-node test needs
/// when neither can reach KAD.
#[cfg(debug_assertions)]
#[ember_macros::command]
pub async fn add_ember_dht_contact(
    state: crate::host::State<'_, AppState>,
    peer_ip: String,
    peer_port: u16,
    ed25519_pubkey_hex: String,
    noise_pubkey_hex: String,
) -> Result<(), String> {
    if peer_port == 0 {
        return Err(coded(
            "peers_peer_port_must_be_positive",
            "peer_port must be > 0",
        ));
    }
    let ip: IpAddr = peer_ip.parse().map_err(|e| {
        coded_ctx(
            "peers_invalid_peer_ip",
            format!("Invalid peer_ip '{peer_ip}'"),
            e,
        )
    })?;
    require_public_ember_peer_ip(
        ip,
        "Cannot add a private, loopback, or special-use DHT contact",
    )?;
    let ed25519_pub = parse_key32("ed25519_pubkey_hex", ed25519_pubkey_hex.trim())?;
    let noise_pub = parse_key32("noise_pubkey_hex", noise_pubkey_hex.trim())?;

    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::AddEmberDhtContact {
            addr: SocketAddr::new(ip, peer_port),
            ed25519_pub,
            noise_pub,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "peers_no_response", "No response").await?
}

/// Send an Ember DHT `PING` to a peer over the Noise transport and wait
/// for the matching `PONG`. Mirrors [`ember_ping_peer`] but exercises
/// the DHT PING/PONG path, so a successful round trip also seeds both
/// nodes' routing tables. `peer_pubkey_hex` is the peer's **Noise**
/// key; when omitted it is resolved from the KAD-fed cache.
#[cfg(debug_assertions)]
#[ember_macros::command]
pub async fn ember_dht_ping_peer(
    state: crate::host::State<'_, AppState>,
    peer_ip: String,
    peer_port: u16,
    peer_pubkey_hex: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<EmberPingResult, String> {
    let timeout = timeout_ms
        .unwrap_or(DEFAULT_EMBER_PING_TIMEOUT_MS)
        .clamp(MIN_EMBER_PING_TIMEOUT_MS, MAX_EMBER_PING_TIMEOUT_MS);

    if peer_port == 0 {
        return Err(coded(
            "peers_peer_port_must_be_positive",
            "peer_port must be > 0",
        ));
    }

    let ip: IpAddr = peer_ip.parse().map_err(|e| {
        coded_ctx(
            "peers_invalid_peer_ip",
            format!("Invalid peer_ip '{peer_ip}'"),
            e,
        )
    })?;
    require_public_ember_peer_ip(
        ip,
        "Cannot ping a private, loopback, or special-use DHT peer",
    )?;
    let addr = SocketAddr::new(ip, peer_port);

    let peer_pubkey: Option<[u8; 32]> = match peer_pubkey_hex.as_deref() {
        Some(s) if !s.is_empty() => Some(parse_key32("peer_pubkey_hex", s)?),
        _ => None,
    };

    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::SendEmberDhtPing {
            addr,
            peer_pubkey,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    let scheduled = match await_reply(
        rx,
        "peers_no_response_from_network",
        "No response from network",
    )
    .await?
    {
        Ok(p) => p,
        Err(e) => {
            return Ok(EmberPingResult {
                success: false,
                rtt_ms: None,
                error: Some(e),
            })
        }
    };

    match tokio::time::timeout(std::time::Duration::from_millis(timeout), scheduled.pong_rx).await {
        Ok(Ok(rtt)) => Ok(EmberPingResult {
            success: true,
            rtt_ms: Some(rtt.as_secs_f64() * 1_000.0),
            error: None,
        }),
        Ok(Err(_)) => Ok(EmberPingResult {
            success: false,
            rtt_ms: None,
            error: Some("Network task dropped pong oneshot".into()),
        }),
        Err(_) => Ok(EmberPingResult {
            success: false,
            rtt_ms: None,
            error: Some(format!("Timed out after {timeout} ms")),
        }),
    }
}

/// Send a single Ember DHT `FIND_NODE` to a peer and return the contacts
/// it answers with (its k closest to `target_hex`). This is one hop —
/// the iterative, multi-hop lookup driver that loops this primitive
/// lands in a later slice. `target_hex` is an optional 32-char (16-byte)
/// node ID; when blank the network task picks a random target so the
/// caller just sees "what does this peer know". `peer_pubkey_hex` is the
/// peer's **Noise** key; when omitted it is resolved from the KAD-fed
/// cache.
#[cfg(debug_assertions)]
#[ember_macros::command]
pub async fn ember_dht_find_node(
    state: crate::host::State<'_, AppState>,
    peer_ip: String,
    peer_port: u16,
    target_hex: Option<String>,
    peer_pubkey_hex: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<EmberDhtFindResult, String> {
    let timeout = timeout_ms
        .unwrap_or(DEFAULT_EMBER_PING_TIMEOUT_MS)
        .clamp(MIN_EMBER_PING_TIMEOUT_MS, MAX_EMBER_PING_TIMEOUT_MS);

    if peer_port == 0 {
        return Err(coded(
            "peers_peer_port_must_be_positive",
            "peer_port must be > 0",
        ));
    }

    let ip: IpAddr = peer_ip.parse().map_err(|e| {
        coded_ctx(
            "peers_invalid_peer_ip",
            format!("Invalid peer_ip '{peer_ip}'"),
            e,
        )
    })?;
    require_public_ember_peer_ip(
        ip,
        "Cannot query a private, loopback, or special-use DHT peer",
    )?;
    let addr = SocketAddr::new(ip, peer_port);

    let peer_pubkey: Option<[u8; 32]> = match peer_pubkey_hex.as_deref() {
        Some(s) if !s.is_empty() => Some(parse_key32("peer_pubkey_hex", s)?),
        _ => None,
    };

    let target: Option<[u8; 16]> = match target_hex.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Some(parse_node_id16("target_hex", s)?),
        _ => None,
    };

    let started = std::time::Instant::now();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::SendEmberDhtFindNode {
            addr,
            peer_pubkey,
            target,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    let scheduled = match await_reply(
        rx,
        "peers_no_response_from_network",
        "No response from network",
    )
    .await?
    {
        Ok(p) => p,
        Err(e) => {
            return Ok(EmberDhtFindResult {
                success: false,
                contacts: Vec::new(),
                rtt_ms: None,
                error: Some(e),
            })
        }
    };

    match tokio::time::timeout(
        std::time::Duration::from_millis(timeout),
        scheduled.contacts_rx,
    )
    .await
    {
        Ok(Ok(contacts)) => Ok(EmberDhtFindResult {
            success: true,
            contacts,
            rtt_ms: Some(started.elapsed().as_secs_f64() * 1_000.0),
            error: None,
        }),
        Ok(Err(_)) => Ok(EmberDhtFindResult {
            success: false,
            contacts: Vec::new(),
            rtt_ms: None,
            error: Some("Network task dropped contacts oneshot".into()),
        }),
        Err(_) => Ok(EmberDhtFindResult {
            success: false,
            contacts: Vec::new(),
            rtt_ms: None,
            error: Some(format!("Timed out after {timeout} ms")),
        }),
    }
}

/// Run an **iterative** Ember DHT lookup for `target_hex` — the
/// multi-hop discovery that loops `FIND_NODE` across the closest
/// contacts it learns until it converges, returning the closest
/// contacts that responded. Unlike `ember_dht_find_node` (one peer, one
/// hop) this needs no peer address: it seeds from the local routing
/// table, so DHT-ping or seed at least one contact first. `target_hex`
/// is an optional 32-char (16-byte) node ID; blank ⇒ a random target
/// (a self-style probe that broadens the routing table).
#[cfg(debug_assertions)]
#[ember_macros::command]
pub async fn ember_dht_iterative_find_node(
    state: crate::host::State<'_, AppState>,
    target_hex: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<EmberDhtFindResult, String> {
    let timeout = timeout_ms
        .unwrap_or(DEFAULT_EMBER_LOOKUP_TIMEOUT_MS)
        .clamp(MIN_EMBER_PING_TIMEOUT_MS, MAX_EMBER_PING_TIMEOUT_MS);

    let target: Option<[u8; 16]> = match target_hex.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => Some(parse_node_id16("target_hex", s)?),
        _ => None,
    };

    let started = std::time::Instant::now();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::SendEmberDhtIterativeFindNode { target, tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    let scheduled = match await_reply(
        rx,
        "peers_no_response_from_network",
        "No response from network",
    )
    .await?
    {
        Ok(p) => p,
        Err(e) => {
            return Ok(EmberDhtFindResult {
                success: false,
                contacts: Vec::new(),
                rtt_ms: None,
                error: Some(e),
            })
        }
    };

    match tokio::time::timeout(
        std::time::Duration::from_millis(timeout),
        scheduled.contacts_rx,
    )
    .await
    {
        Ok(Ok(contacts)) => Ok(EmberDhtFindResult {
            success: true,
            contacts,
            rtt_ms: Some(started.elapsed().as_secs_f64() * 1_000.0),
            error: None,
        }),
        Ok(Err(_)) => Ok(EmberDhtFindResult {
            success: false,
            contacts: Vec::new(),
            rtt_ms: None,
            error: Some("Network task dropped lookup oneshot".into()),
        }),
        Err(_) => Ok(EmberDhtFindResult {
            success: false,
            contacts: Vec::new(),
            rtt_ms: None,
            error: Some(format!("Lookup timed out after {timeout} ms")),
        }),
    }
}

/// Publish a signed keyword record into the Ember DHT: the network task
/// signs the record with our identity and `STORE`s it on the closest
/// contacts it knows, returning how many acknowledged. `file_hash_hex` is
/// an optional 32-char (16-byte) hash; blank ⇒ a random one (handy for
/// dev-publishing distinct test records). Seed/ping at least one contact
/// first or there will be no nodes to store on.
#[cfg(debug_assertions)]
#[ember_macros::command]
pub async fn ember_dht_publish_keyword(
    state: crate::host::State<'_, AppState>,
    keyword: String,
    file_name: String,
    file_size: u64,
    file_hash_hex: Option<String>,
    timeout_ms: Option<u64>,
) -> Result<EmberDhtPublishResult, String> {
    let keyword = keyword.trim().to_string();
    if keyword.is_empty() {
        return Err(coded("peers_keyword_empty", "Keyword must not be empty"));
    }

    let timeout = timeout_ms
        .unwrap_or(DEFAULT_EMBER_LOOKUP_TIMEOUT_MS)
        .clamp(MIN_EMBER_PING_TIMEOUT_MS, MAX_EMBER_PING_TIMEOUT_MS);

    let file_hash: [u8; 16] = match file_hash_hex.as_deref().map(str::trim) {
        Some(s) if !s.is_empty() => parse_node_id16("file_hash_hex", s)?,
        _ => rand::random(),
    };

    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::PublishEmberKeyword {
            keyword,
            file_name,
            file_size,
            file_hash,
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    let scheduled = match await_reply(
        rx,
        "peers_no_response_from_network",
        "No response from network",
    )
    .await?
    {
        Ok(p) => p,
        Err(e) => {
            return Ok(EmberDhtPublishResult {
                success: false,
                key: String::new(),
                stored_on: 0,
                targets: 0,
                error: Some(e),
            })
        }
    };

    let key = scheduled.key.clone();
    match tokio::time::timeout(
        std::time::Duration::from_millis(timeout),
        scheduled.result_rx,
    )
    .await
    {
        Ok(Ok(EmberPublishResult { stored_on, targets, .. })) => Ok(EmberDhtPublishResult {
            success: stored_on > 0,
            key,
            stored_on,
            targets,
            error: if stored_on == 0 {
                Some("No node acknowledged storing the record".into())
            } else {
                None
            },
        }),
        Ok(Err(_)) => Ok(EmberDhtPublishResult {
            success: false,
            key,
            stored_on: 0,
            targets: 0,
            error: Some("Network task dropped publish oneshot".into()),
        }),
        Err(_) => Ok(EmberDhtPublishResult {
            success: false,
            key,
            stored_on: 0,
            targets: 0,
            error: Some(format!("Publish timed out after {timeout} ms")),
        }),
    }
}

/// Run an iterative Ember DHT `FIND_VALUE` lookup for `keyword`: the
/// network task drives a multi-hop search that gathers signed records
/// for the keyword's key, returning the ones whose publisher signature
/// verifies. Seeds from the local routing table, so DHT-ping or seed at
/// least one contact first.
#[cfg(debug_assertions)]
#[ember_macros::command]
pub async fn ember_dht_find_value(
    state: crate::host::State<'_, AppState>,
    keyword: String,
    timeout_ms: Option<u64>,
) -> Result<EmberDhtFindValueResult, String> {
    let keyword = keyword.trim().to_string();
    if keyword.is_empty() {
        return Err(coded("peers_keyword_empty", "Keyword must not be empty"));
    }

    let timeout = timeout_ms
        .unwrap_or(DEFAULT_EMBER_LOOKUP_TIMEOUT_MS)
        .clamp(MIN_EMBER_PING_TIMEOUT_MS, MAX_EMBER_PING_TIMEOUT_MS);

    let started = std::time::Instant::now();
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::FindEmberValue { keyword, tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    let scheduled = match await_reply(
        rx,
        "peers_no_response_from_network",
        "No response from network",
    )
    .await?
    {
        Ok(p) => p,
        Err(e) => {
            return Ok(EmberDhtFindValueResult {
                success: false,
                records: Vec::new(),
                rtt_ms: None,
                error: Some(e),
            })
        }
    };

    match tokio::time::timeout(
        std::time::Duration::from_millis(timeout),
        scheduled.answer_rx,
    )
    .await
    {
        Ok(Ok(answer)) => {
            // Re-verify each blob's publisher signature and dedupe by
            // (publisher, file_hash) so the same record relayed by
            // several nodes shows once.
            let mut seen: std::collections::HashSet<([u8; 32], [u8; 16])> =
                std::collections::HashSet::new();
            let mut records = Vec::new();
            for blob in &answer.records {
                if let Some(rec) = SignedRecord::from_value_blob(blob) {
                    if seen.insert((rec.publisher_key, rec.file_hash)) {
                        records.push(EmberDhtRecordInfo {
                            record_type: rec.record_type,
                            file_name: rec.file_name,
                            file_size: rec.file_size,
                            file_hash: hex::encode(rec.file_hash),
                            publisher: hex::encode(rec.publisher_key),
                            timestamp: rec.timestamp,
                        });
                    }
                }
            }
            Ok(EmberDhtFindValueResult {
                success: true,
                records,
                rtt_ms: Some(started.elapsed().as_secs_f64() * 1_000.0),
                error: None,
            })
        }
        Ok(Err(_)) => Ok(EmberDhtFindValueResult {
            success: false,
            records: Vec::new(),
            rtt_ms: None,
            error: Some("Network task dropped value-lookup oneshot".into()),
        }),
        Err(_) => Ok(EmberDhtFindValueResult {
            success: false,
            records: Vec::new(),
            rtt_ms: None,
            error: Some(format!("Lookup timed out after {timeout} ms")),
        }),
    }
}

/// Force one Ember DHT maintenance cycle (slice 6): refresh stale buckets,
/// liveness-ping stale contacts, and republish locally-stored records. The
/// network task runs the same cycle automatically on a timer; this dev
/// command triggers it on demand (ignoring staleness gates) so the
/// behaviour can be observed immediately. The returned tally is what the
/// cycle *initiated* — evictions and refresh results land asynchronously
/// and surface in `get_ember_diagnostics`.
#[cfg(debug_assertions)]
#[ember_macros::command]
pub async fn ember_dht_run_maintenance(
    state: crate::host::State<'_, AppState>,
) -> Result<EmberDhtMaintenanceResult, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::RunEmberMaintenance { tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;

    match await_reply(
        rx,
        "peers_no_response_from_network",
        "No response from network",
    )
    .await?
    {
        Ok(EmberMaintenanceResult {
            buckets_refreshed,
            liveness_pings_sent,
            records_republished,
            announces_sent,
            kad_bridge_pings_sent,
            ..
        }) => Ok(EmberDhtMaintenanceResult {
            success: true,
            buckets_refreshed,
            liveness_pings_sent,
            records_republished,
            announces_sent,
            kad_bridge_pings_sent,
            error: None,
        }),
        Err(e) => Ok(EmberDhtMaintenanceResult {
            success: false,
            buckets_refreshed: 0,
            liveness_pings_sent: 0,
            records_republished: 0,
            announces_sent: 0,
            kad_bridge_pings_sent: 0,
            error: Some(e),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        chat_failure_is_permanent, code_permanent_chat_failure, format_friend_code,
        friend_name_to_store, friend_nickname_too_long, parse_friend_code, require_public_ember_peer_ip_for_mode,
        INTRO_SECRET_LEN,
    };

    /// A name a friend request brings in can always be saved again from the
    /// rename box, whatever script it is in.
    #[test]
    fn an_inbound_friend_name_is_never_too_long_to_save() {
        for long in ["名".repeat(200), "é".repeat(200), "💬".repeat(200), "A".repeat(200)] {
            let inbound = crate::security::sanitize_inbound_friend_nickname(&long);
            assert!(!friend_nickname_too_long(&inbound), "{inbound}");
        }
        assert!(!friend_nickname_too_long(&"名".repeat(64)));
        assert!(friend_nickname_too_long(&"名".repeat(65)));
    }

    /// A name the peer goes by is stored without the site tag their Ember
    /// gave eMule, however long the name; one the user typed is kept as typed.
    #[test]
    fn a_peers_name_is_stored_without_the_site_tag() {
        let tagged = crate::types::ed2k_nickname("Brady", true);
        assert_eq!(friend_name_to_store(&tagged, true), "Brady");
        assert_eq!(friend_name_to_store(&tagged, false), tagged);
        let long = "B".repeat(60);
        let stored = friend_name_to_store(&crate::types::ed2k_nickname(&long, true), true);
        assert_eq!(stored, long);
        assert!(!friend_nickname_too_long(&stored));
        assert_eq!(friend_name_to_store("Bra\u{202E}dy", true), "Brady");
        assert_eq!(friend_name_to_store("  ", true), "");
    }

    /// "Copy member ID" in a room yields a bare Ed25519 key. Add Friend has to
    /// take the same string back, or the two halves of one identity disagree
    /// about what an ID is.
    #[test]
    fn a_bare_member_key_is_accepted_and_carries_its_own_hash() {
        let key = crate::network::ember::crypto::signing_key_from_bytes(&[7u8; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let expected = crate::network::ember::crypto::node_id_from_ed25519_bytes(&pubkey)
            .expect("a generated key is on the curve");

        let bare =
            parse_friend_code(&hex::encode(pubkey)).expect("a bare member key is a friend code");
        assert_eq!(bare.hash, expected);
        assert_eq!(bare.canonical, hex::encode(expected));
        assert_eq!(
            bare.pubkey,
            Some(pubkey),
            "the key must come through, not just the hash it derives"
        );
        assert_eq!(bare.intro_secret, None);

        // Same identity written the long way round must land on the same row.
        let via_code =
            parse_friend_code(&format!("ember2:{}:{}", hex::encode(expected), hex::encode(pubkey)))
                .expect("the ember2 form still parses");
        assert_eq!(via_code, bare);
    }

    #[test]
    fn the_ember2_prefix_is_accepted_in_any_case() {
        let key = crate::network::ember::crypto::signing_key_from_bytes(&[7u8; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let hash = crate::network::ember::crypto::node_id_from_ed25519_bytes(&pubkey)
            .expect("a generated key is on the curve");
        let body = format!("{}:{}", hex::encode(hash), hex::encode(pubkey));
        for prefix in ["ember2:", "EMBER2:", "Ember2:", "eMbEr2:"] {
            let parsed = parse_friend_code(&format!("{prefix}{body}"))
                .unwrap_or_else(|e| panic!("{prefix} was refused: {e}"));
            assert_eq!((parsed.hash, parsed.pubkey), (hash, Some(pubkey)));
        }
        assert!(parse_friend_code("Ember2:").is_err());
        assert!(parse_friend_code("émber2:").is_err());
    }

    fn sample_identity(seed: u8) -> ([u8; 16], [u8; 32]) {
        let key = crate::network::ember::crypto::signing_key_from_bytes(&[seed; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let hash = crate::network::ember::crypto::node_id_from_ed25519_bytes(&pubkey)
            .expect("a generated key is on the curve");
        (hash, pubkey)
    }

    #[test]
    fn an_ember3_code_round_trips_with_its_intro_secret() {
        let (hash, pubkey) = sample_identity(9);
        let secret = [0xA5u8; INTRO_SECRET_LEN];
        let code = format_friend_code(&hash, &pubkey, &secret);
        assert!(code.starts_with("ember3:"));
        assert_eq!(code.len(), "ember3:".len() + 32 + 1 + 64 + 1 + INTRO_SECRET_LEN * 2);

        let parsed = parse_friend_code(&code).expect("a v3 code parses");
        assert_eq!(parsed.canonical, hex::encode(hash));
        assert_eq!(parsed.hash, hash);
        assert_eq!(parsed.pubkey, Some(pubkey));
        assert_eq!(parsed.intro_secret, Some(secret));

        let shouted = format!("  EMBER3:{}  ", code["ember3:".len()..].to_ascii_uppercase());
        assert_eq!(parse_friend_code(&shouted).expect("any case, padded"), parsed);

        // The v2 and bare forms of the same identity land on the same row,
        // just without the secret.
        let v2 = parse_friend_code(&format!("ember2:{}:{}", hex::encode(hash), hex::encode(pubkey)))
            .unwrap();
        assert_eq!((v2.canonical.as_str(), v2.intro_secret), (parsed.canonical.as_str(), None));
        assert_eq!(parse_friend_code(&hex::encode(hash)).unwrap().canonical, parsed.canonical);
        assert_eq!(parse_friend_code(&hex::encode(pubkey)).unwrap().canonical, parsed.canonical);
    }

    #[test]
    fn an_ember3_code_keeps_the_hash_binding_check() {
        let (hash, _) = sample_identity(9);
        let (_, other_pubkey) = sample_identity(10);
        let secret = [0xA5u8; INTRO_SECRET_LEN];
        let err = parse_friend_code(&format_friend_code(&hash, &other_pubkey, &secret))
            .expect_err("a key that does not bind to the hash is refused");
        assert!(err.contains("does not match"), "unexpected error: {err}");
    }

    #[test]
    fn malformed_ember3_codes_are_refused() {
        let (hash, pubkey) = sample_identity(9);
        let h = hex::encode(hash);
        let k = hex::encode(pubkey);
        let s = "a5".repeat(INTRO_SECRET_LEN);
        for bad in [
            "ember3:".to_string(),
            format!("ember3:{h}"),
            format!("ember3:{h}:{k}"),
            format!("ember3:{h}:{k}:"),
            format!("ember3:{h}:{k}:{s}:"),
            format!("ember3:{h}:{k}:{s}:extra"),
            format!("ember3:{h}:{k}:{}", &s[..s.len() - 2]),
            format!("ember3:{h}:{k}:{s}00"),
            format!("ember3:{h}:{k}:{}", "zz".repeat(INTRO_SECRET_LEN)),
            format!("ember3:{h}:{k}:{}", "00".repeat(INTRO_SECRET_LEN)),
            format!("ember3:{}:{k}:{s}", &h[..30]),
            format!("ember3:{h}:{}:{s}", &k[..62]),
            format!("ember2:{h}:{k}:{s}"),
            format!("ember4:{h}:{k}:{s}"),
        ] {
            assert!(parse_friend_code(&bad).is_err(), "{bad} should be refused");
        }
    }

    /// The bare-key branch is keyed on length, so the shapes either side of it
    /// have to keep behaving: a 16-byte hash is still a friend code, and
    /// anything that is neither shape is still refused rather than guessed at.
    #[test]
    fn a_bare_key_does_not_widen_what_else_counts_as_a_friend_code() {
        assert!(
            parse_friend_code(&"ab".repeat(16)).is_ok(),
            "a 32-hex user hash is still the other accepted shape"
        );
        assert!(
            parse_friend_code(&"zz".repeat(32)).is_err(),
            "64 characters that are not hex are not a key"
        );
        assert!(
            parse_friend_code(&"ab".repeat(20)).is_err(),
            "a length between the two shapes is neither"
        );
        assert!(parse_friend_code("").is_err());
    }

    /// The exact strings the `SendChatMessage` handler returns. Pinned here so
    /// renaming one on the network side fails this test instead of silently
    /// turning a permanent failure into a message queued forever.
    #[test]
    fn chat_failure_classification_matches_network_wording() {
        for permanent in [
            "Chat is disabled in Friends settings",
            "Chat is disabled for this friend",
            "Can only chat with friends",
            "ChatEncryptFailed",
        ] {
            assert!(
                chat_failure_is_permanent(permanent),
                "{permanent:?} must not be queued for retry"
            );
        }

        for transient in [
            "Friend is offline",
            "Connecting to friend, please retry in a moment",
            "Auto-connect failed: connection refused",
            "Connection channel full",
            "Connection to friend closed",
            "Failed to send on new connection",
        ] {
            assert!(
                !chat_failure_is_permanent(transient),
                "{transient:?} must be queued and retried"
            );
        }
    }

    #[test]
    fn permanent_chat_failures_reach_the_composer_coded() {
        for (reason, code) in [
            ("Chat is disabled in Friends settings", "peers_attach_disabled"),
            ("Chat is disabled for this friend", "peers_attach_disabled_friend"),
            ("Can only chat with friends", "peers_not_friend"),
        ] {
            let coded: serde_json::Value =
                serde_json::from_str(&code_permanent_chat_failure(reason.to_string()))
                    .expect("a coded error");
            assert_eq!(coded["code"], code, "{reason:?}");
        }
        assert_eq!(
            code_permanent_chat_failure("ChatEncryptFailed".to_string()),
            "ChatEncryptFailed"
        );
    }

    #[test]
    fn explicit_ember_peer_targets_are_public_outside_the_harness() {
        let message = "private peer";
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)),
        ] {
            assert!(
                require_public_ember_peer_ip_for_mode(ip, false, message).is_err(),
                "{ip} must be rejected outside the local harness"
            );
            assert!(
                require_public_ember_peer_ip_for_mode(ip, true, message).is_ok(),
                "{ip} must remain available to the local harness"
            );
        }
    }

    #[test]
    fn explicit_ember_peer_accepts_public_ip_outside_the_harness() {
        assert!(require_public_ember_peer_ip_for_mode(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            false,
            "public peer",
        )
        .is_ok());
    }
}
