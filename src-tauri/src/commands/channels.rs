//! Ember Channels: create, join, list, and local chat.
//!
//! DHT publish/search is forwarded to the network task. Channel peers are
//! never added to `friend_hashes`.

use std::time::{Duration, Instant};

use rand::rngs::OsRng;
use rand::RngCore;
use crate::host::Emitter;

use crate::app_state::AppState;
use crate::commands::errors::{await_reply, coded, coded_ctx, CMD_SEND_TIMEOUT};
use crate::network::ember::channel::{
    self, ChannelIdentity, ChannelInvite, CHANNEL_KIND_PRIVATE, CHANNEL_KIND_PUBLIC,
};
use crate::network::ember::dht::publish::{
    ChannelLanguages, ModerationTail, SignedRecord, CHANNEL_BAN_LIST_MAX, CHANNEL_MOD_LIST_MAX,
    CHANNEL_NAME_MAX, CHANNEL_PIN_MAX, CHANNEL_WELCOME_MAX,
};
use crate::network::ember::dht::search::RawLookup;
use crate::network::channel_membership::{OfferedKey, OfferedKeyOutcome, RotatingRoom};
use crate::network::channel_presence::{self, RoomMarks};
use crate::network::ember::crypto;
use crate::network::{EmberPublishPending, EmberPublishResult, NetworkCommand};
use crate::storage::database::{
    CachedChannel, ChannelEditOutcome, ChannelReplyLookup, ChannelReplyParent, Database,
    OwnerEditCommit, StoredChannel, StoredChannelMember,
};
#[cfg(feature = "desktop")]
use tauri_plugin_dialog::DialogExt;

/// Room names are bounded in characters, not only by the record's bytes: a
/// byte cap alone would give an English name 64 characters and a CJK one 21.
/// Thirty-two is as far as the characters can go before [`MAX_CHANNEL_NAME`]
/// is what decides for most scripts anyway; the list shows some 26 whole and
/// ellipsises the rest.
///
/// Builds from before this was raised trim a longer name to their own twenty
/// characters when it arrives (see [`discovered_room_name`] and the invite
/// path), so a long name reads cut short there rather than failing to join.
const MAX_CHANNEL_NAME_CHARS: usize = 32;

/// Rooms one device may own at once, counting every room it has created and
/// not deleted.
///
/// Aimed at scripted name-grabbing rather than at people: a room reserves its
/// name on Rendezvous, so hundreds of throwaway rooms squat hundreds of words
/// and crowd Discover. Ten is well past what anyone runs by hand, and deleting
/// a room gives the slot straight back. Joining rooms is not capped — that
/// costs the namespace nothing, and the gossip layer already tapers off past a
/// handful (`CHANNEL_RENDEZVOUS_MAX_CHANNELS`).
///
/// A local count, so a patched build can ignore it. That is the right split:
/// this stops the accident and the casual script, and the per-IP ceiling on
/// name claims at Rendezvous is what answers a determined one.
const MAX_OWNED_CHANNELS: i64 = 10;

/// Slow-mode delays an owner may choose, in seconds. 0 is off.
///
/// A closed set rather than a free number so every member reads the same
/// wait off the same record, and so the UI cannot offer something the
/// backend would clamp to a different value behind the user's back.
pub(crate) const SLOW_MODE_CHOICES: [u16; 6] = [0, 5, 10, 30, 60, 300];

/// Messages this device will originate into one room per minute.
///
/// Sits above [`channel::CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC`], which bounds a
/// burst, and below any rate a person sustains: twenty a minute is a fast
/// conversation, and a hundred is a script. Per room, because being talkative
/// in two rooms is not spam in either.
///
/// Deliberately enforced when *sending* rather than when receiving. A receiver
/// that dropped what it judged excessive would leave members holding different
/// halves of the same conversation with no way to tell; refusing our own send
/// tells the one person who can do something about it.
const LOCAL_SEND_PER_MINUTE: usize = 20;

/// Byte ceiling the published record imposes whatever the character count
/// says, and the one Rendezvous reserves names under. Twenty-two CJK
/// characters satisfy the character cap and still overrun this. Not raised
/// with the character cap: an invite carrying a longer name is one older
/// builds refuse to parse.
const MAX_CHANNEL_NAME: usize = 64;
/// How far ahead of the clock a reaction may be stamped to stay newer than the
/// one it replaces. Well inside what `gossip_timestamp_ok` lets through.
const REACTION_MAX_LEAD_SECS: i64 = 30;
const MAX_CHANNEL_MESSAGE: usize = 4096;
const DEFAULT_FIND_TIMEOUT_MS: u64 = 30_000;
/// Tombstone directory is a hint, not membership. The HTTP client can sit
/// on a 60s request timeout; join must not.
const DELETED_DIRECTORY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
/// Public listings are a hint too. Discover must still walk DHT shards when
/// Rendezvous is slow; five seconds is enough for a healthy directory and
/// short enough that a hung one cannot sit on the HTTP client's 60s budget.
const DIRECTORY_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Same reasoning for every other Rendezvous round-trip a command awaits:
/// worth asking, not worth the HTTP client's full 60s budget with the user
/// watching. Applied through [`registry_call`].
const REGISTRY_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(serde::Serialize)]
pub struct ChannelInfo {
    pub channel_id: String,
    pub pubkey: String,
    pub name: String,
    pub visibility: String,
    pub is_owner: bool,
    pub topic: String,
    pub welcome: String,
    pub joined_at: i64,
    pub last_active: i64,
    /// Members in the room now, including us: `channel_presence::present_count`
    /// for the rooms `list_channels` returns that we are in, and those seen
    /// inside the presence window for any other row.
    pub member_count: i64,
    /// Everyone on this device's roster for the room, present or not; see
    /// `StoredChannel::roster_count`. Stable enough to rank rooms by.
    pub roster_count: i64,
    pub unread: i64,
    pub you_are_banned: bool,
    pub you_are_moderator: bool,
    pub successor_id: String,
    pub predecessor_id: String,
    /// Owner-nominated successor (64-char hex), empty when unset.
    pub successor_nominee: String,
    /// Days of owner silence before that nomination may be claimed; 0 disables.
    pub claim_after_days: i64,
    /// When the owner last republished. The UI counts the claim window from it.
    pub moderation_updated_at: i64,
    /// Whether this device may claim the room right now: it is the nominee and
    /// the owner has been silent past the window.
    pub can_claim: bool,
    /// A private room whose content key has rotated past what we hold, so we
    /// cannot read new traffic until the epoch record sealed to us arrives. Also
    /// what a stale invite looks like from the inside.
    pub key_behind: bool,
    /// Owner's user pubkey (64-char hex), empty until a signed moderation
    /// record naming them has been applied. Used so the roster can hide Ban
    /// on the owner rather than only refusing it on the wire.
    pub owner_pubkey: String,
    /// This device is currently inside the room.
    pub in_room: bool,
    /// Owner has permanently deleted this room.
    pub deleted: bool,
    /// The registry lists this room, which we do not own, as deleted, and no
    /// signed delete from its owner has been seen yet to remove it with. It
    /// cannot be joined; it can be removed from the list.
    pub deleted_by_owner: bool,
    /// Only the owner may hand out invites for this room.
    pub invites_owner_only: bool,
    /// Seconds a member must wait between messages; 0 when slow mode is off.
    pub slow_mode_secs: i64,
    /// Only the owner and moderators may post.
    pub announce_only: bool,
    /// Hex wire ids of the owner's pinned messages, oldest pin first.
    pub pinned_msg_ids: Vec<String>,
    /// The room's default language code, empty for none.
    pub language: String,
    /// Lines sent here that this build cannot show, because they need a newer
    /// Ember. Cleared when the user dismisses the notice.
    pub newer_lines: i64,
    /// The room's current key was sealed to us in a way only a newer Ember can
    /// open, so new messages stay locked until this device updates.
    pub newer_key: bool,
    /// Members send this room's messages in an envelope only a newer Ember
    /// reads, so some of what they say never arrives here. Cleared with
    /// `newer_lines` when the user dismisses the notice.
    pub newer_envelope: bool,
}

impl ChannelInfo {
    /// Fill in what in this room needs a newer Ember.
    fn with_newer(mut self, status: crate::storage::database::ChannelNewerStatus) -> Self {
        self.newer_lines = status.lines;
        self.newer_key = self.key_behind && status.key;
        self.newer_envelope = status.envelope;
        self
    }

    fn from_stored(row: StoredChannel, you_are_banned: bool, you_are_moderator: bool) -> Self {
        let key_behind =
            row.visibility == CHANNEL_KIND_PRIVATE && row.key_epoch_wanted > row.key_epoch;
        Self {
            channel_id: row.channel_id,
            pubkey: row.pubkey,
            name: row.name,
            visibility: row.visibility,
            is_owner: row.is_owner,
            topic: row.topic,
            welcome: row.welcome,
            joined_at: row.joined_at,
            last_active: row.last_active,
            member_count: row.member_count,
            roster_count: row.roster_count,
            unread: row.unread,
            you_are_banned,
            you_are_moderator,
            key_behind,
            can_claim: false,
            moderation_updated_at: row.moderation_updated_at,
            successor_nominee: row.successor_nominee,
            claim_after_days: row.claim_after_days,
            successor_id: row.successor_id,
            predecessor_id: row.predecessor_id,
            owner_pubkey: row.owner_pubkey,
            in_room: row.in_room,
            deleted: row.deleted,
            deleted_by_owner: false,
            invites_owner_only: row.invites_owner_only,
            slow_mode_secs: row.slow_mode_secs,
            announce_only: row.announce_only,
            pinned_msg_ids: row.pinned_msg_ids,
            language: row.language,
            newer_lines: 0,
            newer_key: false,
            newer_envelope: false,
        }
    }

    /// Fill in the two facts that depend on who we are and what time it is.
    ///
    /// Mirrors the checks in `claim_channel_ownership`, including the confirmed
    /// silence one, so the button is not offered for an action that would be
    /// refused — or worse, accepted locally and refused by everyone else.
    fn with_viewer(
        mut self,
        our_pubkey_hex: &str,
        moderation_updated_at: i64,
        moderation_checked_at: i64,
    ) -> Self {
        self.can_claim = !self.is_owner
            && !self.you_are_banned
            && self.successor_id.is_empty()
            && self.claim_after_days > 0
            && moderation_updated_at > 0
            && channel::owner_silence_is_confirmed(moderation_checked_at)
            && self.successor_nominee.eq_ignore_ascii_case(our_pubkey_hex)
            && chrono::Utc::now().timestamp().saturating_sub(moderation_updated_at)
                >= self.claim_after_days.saturating_mul(86_400);
        self
    }
}

#[derive(serde::Serialize)]
pub struct ChannelMemberInfo {
    pub member_pubkey: String,
    pub nickname: String,
    pub last_seen: i64,
    /// When they were last heard live on the mesh this session, 0 if never.
    pub live_seen: i64,
    /// When they signed off, by their own clock; 0 while no sign-off stands.
    pub signed_off_at: i64,
    /// The stretch over which every member there would have been heard
    /// (`channel_presence::RoomHeard`), the same on every row. The page needs
    /// it to tell a member's silence from our own.
    pub room_heard_since: i64,
    pub room_heard_at: i64,
    pub banned: bool,
    /// The ban is the owner's, which a moderator may not lift.
    pub banned_by_owner: bool,
    pub is_self: bool,
    pub moderator: bool,
    /// `BLAKE3(pubkey)[..16]` hex — the Friend ID for this member. Empty when
    /// the stored key is not a valid Ed25519 point.
    pub ember_hash: String,
    /// The language the member publishes in their presence, a code from
    /// `CHANNEL_LANGUAGES`; empty when they publish none.
    pub language: String,
    /// A second language they publish beside it; empty for none.
    pub language2: String,
}

fn ember_hash_for_member_pubkey(hex_pk: &str) -> String {
    let Ok(bytes) = hex::decode(hex_pk) else {
        return String::new();
    };
    let Ok(pk) = <[u8; 32]>::try_from(bytes) else {
        return String::new();
    };
    crypto::node_id_from_ed25519_bytes(&pk)
        .map(hex::encode)
        .unwrap_or_default()
}

impl ChannelMemberInfo {
    fn from_stored(row: StoredChannelMember, is_self: bool, marks: &RoomMarks) -> Self {
        let ember_hash = ember_hash_for_member_pubkey(&row.member_pubkey);
        let mark = marks.mark_hex(&row.member_pubkey);
        Self {
            member_pubkey: row.member_pubkey,
            nickname: row.nickname,
            // The table is a few seconds behind what we have heard.
            last_seen: row.last_seen.max(mark.live_seen),
            live_seen: mark.live_seen,
            signed_off_at: mark.signed_off_at,
            room_heard_since: marks.heard.since,
            room_heard_at: marks.heard.at,
            banned: row.banned,
            banned_by_owner: false,
            is_self,
            moderator: row.moderator,
            ember_hash,
            language: row.language,
            language2: row.language2,
        }
    }
}

#[derive(serde::Serialize)]
pub struct ChannelMessageInfo {
    pub id: i64,
    pub sender_pubkey: String,
    pub direction: String,
    pub message: String,
    pub timestamp: i64,
    pub read: bool,
    /// When the author last revised this line, or 0 if they never did.
    pub edited_at: i64,
    /// Wire identity of the line. Exposed because a reaction arriving live names
    /// the message this way, and the local row id means nothing to the peer that
    /// sent it — so the UI needs it to match the two up.
    pub msg_id: String,
    /// `delivered` / `queued` / `failed`, the same vocabulary friend chat uses.
    /// Received lines are always delivered. A sent line is queued until the
    /// flood reaches somebody, and failed once the retry gives up.
    pub delivery: String,
    /// Wire id of the line this one replies to, or `None` for a plain line.
    /// Signed by the author as part of the text (see
    /// [`channel::with_reply_trailer`]); `message` is the body without it.
    pub reply_to: Option<String>,
    /// The parent was written by this device's identity, so the reply is
    /// addressed to us the way a mention is. False whenever the parent is not
    /// held here, since nothing else says who wrote it.
    pub reply_to_me: bool,
    /// The parent as this device holds it, for drawing the quote.
    pub reply_parent: Option<ChannelReplyParent>,
    /// The parent was removed from this device rather than never received.
    pub reply_parent_deleted: bool,
}

/// The stored `delivery` integer as the UI names it.
fn channel_delivery_label(delivery: i64) -> String {
    crate::storage::database::Database::delivery_label(delivery).to_string()
}

/// Whether a reply's parent was written by `mine`, our own identity in hex.
fn reply_parent_is_mine(parent: Option<&ChannelReplyParent>, mine: &str) -> bool {
    parent.is_some_and(|parent| parent.sender_pubkey.eq_ignore_ascii_case(mine))
}

impl ChannelMessageInfo {
    fn from_row(row: crate::storage::database::ChannelMessageRow, mine: &str) -> Self {
        Self {
            id: row.id,
            sender_pubkey: row.sender_pubkey,
            direction: row.direction,
            message: row.message,
            timestamp: row.timestamp,
            read: row.read,
            edited_at: row.edited_at,
            msg_id: row.msg_id,
            delivery: channel_delivery_label(row.delivery),
            reply_to_me: reply_parent_is_mine(row.reply_parent.as_ref(), mine),
            reply_to: row.reply_to,
            reply_parent: row.reply_parent,
            reply_parent_deleted: row.reply_parent_deleted,
        }
    }
}

/// Reaction tally for one line, as the UI draws it.
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
pub struct ChannelReactionInfo {
    pub msg_id: String,
    /// One entry per curated reaction somebody holds, in code order so chips do
    /// not trade places as counts change.
    pub reactions: Vec<ChannelReactionTally>,
    /// This device's own reaction, so the button can show as pressed. 0 is none.
    pub mine: u8,
}

/// How many members hold one reaction on one line, and a few of who they are.
#[derive(Debug, serde::Serialize, PartialEq, Eq)]
pub struct ChannelReactionTally {
    pub reaction: u8,
    pub count: u32,
    /// Member keys, this device's first when it is among them and the rest in
    /// the order they reacted. Capped at [`REACTION_MEMBERS_SHOWN`]: the label
    /// names a handful and says "and N others" for the remainder, and a busy
    /// room should not ship its whole roster per chip on every refresh.
    pub members: Vec<String>,
}

/// Member keys carried per chip. More than any label names.
const REACTION_MEMBERS_SHOWN: usize = 8;

#[derive(serde::Serialize)]
pub struct ChannelInviteInfo {
    pub uri: String,
    pub channel_id: String,
    pub name: String,
    pub private: bool,
}

#[derive(Clone, serde::Serialize)]
pub struct GatheredChannelInfo {
    pub channel_id: String,
    pub pubkey: String,
    pub name: String,
    pub private: bool,
    pub joined: bool,
    /// Members announcing themselves in the room right now, or `None` when we
    /// could not find out. A confirmed 0 and an unanswered probe have to stay
    /// distinguishable, or a card can never drop a count it has outlived.
    pub member_count: Option<i64>,
    /// Default language code from the room's signed listing, empty for none.
    pub language: String,
    /// How many of those present are on our friends list, when the room's
    /// size was read. Discover never folds away a room a friend is in.
    pub friends_present: Option<i64>,
    /// When this device first saw the listing, if it has seen it before.
    /// Floods of advertising rooms are new; a room listed for weeks is not.
    pub listed_since: Option<i64>,
}

pub(crate) async fn require_ember(state: &AppState) -> Result<(), String> {
    if !state.config.read().await.settings.ember_native_enabled {
        return Err(coded(
            "channels_ember_disabled",
            "Channels require the Ember Network to be on",
        ));
    }
    Ok(())
}

fn sanitize_channel_name(name: &str) -> Result<String, String> {
    let cleaned = crate::security::sanitize_display_name(name);
    // Against the raw name, not `cleaned`: sanitising stands "Anonymous" in for
    // a name with nothing visible in it, so one typed entirely in zero-width or
    // direction marks would otherwise claim a room called "Anonymous".
    let visible = name.chars().any(|c| {
        !c.is_whitespace() && !c.is_control() && !crate::security::is_invisible_or_bidi_control_pub(c)
    });
    if cleaned.is_empty() || !visible {
        return Err(coded(
            "channels_name_invalid",
            "Channel name must not be empty",
        ));
    }
    if cleaned.chars().count() > MAX_CHANNEL_NAME_CHARS {
        return Err(coded_ctx(
            "channels_name_too_long",
            format!("Room name too long (max {MAX_CHANNEL_NAME_CHARS} characters)"),
            MAX_CHANNEL_NAME_CHARS,
        ));
    }
    // Only reachable from a caller that is not the compose form, which stops
    // at the character cap. Reported the same way: both mean "shorten it".
    if cleaned.len() > MAX_CHANNEL_NAME {
        return Err(coded_ctx(
            "channels_name_too_long",
            format!("Room name too long (max {MAX_CHANNEL_NAME} bytes)"),
            MAX_CHANNEL_NAME_CHARS,
        ));
    }
    Ok(cleaned)
}

const CHANNEL_USERNAME_MIN: usize = 2;
pub(crate) const CHANNEL_USERNAME_MAX: usize = 12;

/// Letters and numbers only, 2–12 characters, never Anonymous. Returns the
/// display form (original case); the claim key is the lowercase of that.
pub(crate) fn sanitize_channel_username(name: &str) -> Result<String, String> {
    let cleaned: String = name
        .chars()
        .filter(|c| {
            !c.is_control() && *c != '\0' && !crate::security::is_invisible_or_bidi_control_pub(*c)
        })
        .collect::<String>()
        .trim()
        .to_string();
    let valid = cleaned.len() >= CHANNEL_USERNAME_MIN
        && cleaned.len() <= CHANNEL_USERNAME_MAX
        && cleaned.chars().all(|c| c.is_ascii_alphanumeric())
        && !cleaned.eq_ignore_ascii_case("anonymous");
    if !valid {
        return Err(coded(
            "channels_username_invalid",
            "Channel username must be 2–12 letters or numbers",
        ));
    }
    Ok(cleaned)
}

fn username_claim_key(display: &str) -> String {
    display.to_lowercase()
}

/// What a Rendezvous registry call was doing, so its refusal reads right.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RegistryOp {
    /// Claiming the channel username.
    Username,
    /// Claiming or renaming a channel name.
    Name,
    /// Deleting a channel.
    Delete,
}

fn registry_fail(err: crate::network::rendezvous::ChannelRegistryError, op: RegistryOp) -> String {
    use crate::network::rendezvous::ChannelRegistryError as E;
    match err {
        E::Taken if op == RegistryOp::Username => coded(
            "channels_username_taken",
            "That name is already taken",
        ),
        E::Taken => coded("channels_name_taken", "That name is already taken"),
        E::Forbidden if op == RegistryOp::Delete => coded(
            "channels_delete_forbidden",
            "Only the channel owner can delete this channel",
        ),
        E::Forbidden => coded(
            "channels_registry_forbidden",
            "Ember Rendezvous refused this change: only the owner of this channel or name can make it",
        ),
        E::Invalid if op == RegistryOp::Delete => coded(
            "channels_registry_rejected",
            "Ember Rendezvous rejected this request",
        ),
        E::Invalid => coded(
            "channels_registry_invalid",
            "Ember Rendezvous didn't accept that name. Choose a different one",
        ),
        E::Unavailable => coded(
            "channels_registry_unavailable",
            "Ember Rendezvous can't be reached; try again when online",
        ),
        E::TooSoon => coded(
            "channels_rename_too_soon",
            "A channel can be renamed once a day",
        ),
        E::Unsupported => coded(
            "channels_rename_unsupported",
            "Renaming channels isn't available on this server yet",
        ),
    }
}

pub(crate) async fn rendezvous_url(state: &AppState) -> String {
    state.config.read().await.settings.rendezvous_url.clone()
}

/// Bound a Rendezvous call.
///
/// The pinned HTTP client waits up to 60s for a response, which is a sane
/// ceiling for a background task and far too long for anything a user is
/// sitting in front of. A timeout reports `Unavailable` — indistinguishable,
/// from the caller's point of view, from the unreachable registry it probably
/// is, and already mapped to a message telling them to try again when online.
async fn registry_call<T>(
    fut: impl std::future::Future<
        Output = Result<T, crate::network::rendezvous::ChannelRegistryError>,
    >,
) -> Result<T, crate::network::rendezvous::ChannelRegistryError> {
    tokio::time::timeout(REGISTRY_CALL_TIMEOUT, fut)
        .await
        .unwrap_or(Err(
            crate::network::rendezvous::ChannelRegistryError::Unavailable,
        ))
}

pub(crate) async fn require_channel_username(state: &AppState) -> Result<String, String> {
    let name = state.config.read().await.settings.channel_username.clone();
    if name.trim().is_empty() {
        return Err(coded(
            "channels_username_required",
            "Choose a Channel username before creating or joining a room",
        ));
    }
    sanitize_channel_username(&name)
}

async fn persist_channel_username(state: &AppState, username: &str) -> Result<(), String> {
    let _guard = state.settings_save_lock.lock().await;
    let (new_settings, save_data) = {
        let config = state.config.read().await;
        let mut new_settings = config.settings.clone();
        new_settings.channel_username = username.to_string();
        new_settings.settings_revision = config.settings.settings_revision.saturating_add(1);
        let data = config.prepare_save_settings(&new_settings).map_err(|e| {
            coded_ctx(
                "settings_serialize_failed",
                "Failed to serialize settings",
                e,
            )
        })?;
        (new_settings, data)
    };
    tokio::task::spawn_blocking(move || {
        crate::storage::config::AppConfig::write_to_disk(&save_data.0, &save_data.1, &save_data.2)
    })
    .await
    .map_err(|e| coded_ctx("settings_transaction_task_failed", "Save failed", e))?
    .map_err(|e| coded_ctx("settings_save_failed", "Save failed", e))?;
    state.config.write().await.settings = new_settings.clone();
    // The network loop keeps its own copy of settings. Without this it keeps
    // publishing (or skipping) presence under the old handle until the next
    // Settings save or restart — and an empty handle makes the republish
    // path return without scanning any room.
    let _ = state
        .network_tx
        .try_send(NetworkCommand::UpdateSettings {
            settings: Box::new(new_settings),
        });
    apply_channel_username_locally(state, username).await;
    Ok(())
}

/// Rename our own roster rows to match a newly chosen Channel username.
///
/// Presence republish is *not* kicked from here. Clearing the stamps before
/// the network loop has swapped its settings copy lets it publish the old
/// handle into the newly-due slots. The loop does that work when it applies
/// `UpdateSettings`.
pub(crate) async fn apply_channel_username_locally(state: &AppState, username: &str) {
    let pk = hex::encode(state.identity.ed25519_public_key);
    let db = state.db.clone();
    let username = username.to_string();
    // Off the async worker: the write waits on the connection lock the
    // network loop holds for its own database work.
    let outcome =
        tokio::task::spawn_blocking(move || db.rename_self_channel_member(&pk, &username)).await;
    if let Ok(Err(e)) = outcome {
        tracing::warn!(error = %e, "could not rename our own room roster rows");
    }
}

/// Relabel our own roster rows with newly chosen languages, so a member list
/// opened before the next presence publish already shows them. The publish
/// itself is the network loop's, when it applies `UpdateSettings`, for the
/// reason [`apply_channel_username_locally`] gives.
pub(crate) async fn apply_channel_language_locally(
    app: &crate::host::AppHandle,
    state: &AppState,
    languages: ChannelLanguages,
) {
    let pk = hex::encode(state.identity.ed25519_public_key);
    let db = state.db.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        db.set_self_channel_member_language(
            &pk,
            languages.primary.unwrap_or(""),
            languages.secondary.unwrap_or(""),
        )
    })
    .await;
    match outcome {
        Ok(Ok(rooms)) => {
            for room in rooms {
                let _ = app.emit("ember:channel-members", serde_json::json!({ "channel_id": room }));
            }
        }
        Ok(Err(e)) => tracing::warn!(error = %e, "could not relabel our own room roster rows"),
        Err(_) => {}
    }
}

/// Our Channel languages as the settings hold them now.
async fn channel_language_setting(state: &AppState) -> ChannelLanguages {
    state.config.read().await.settings.channel_languages()
}

/// Claim `username` on Rendezvous and return the stored display form.
pub(crate) async fn claim_username_on_registry(
    state: &AppState,
    username: &str,
) -> Result<String, String> {
    let display = sanitize_channel_username(username)?;
    let key = username_claim_key(&display);
    let url = rendezvous_url(state).await;
    registry_call(crate::network::rendezvous::claim_channel_username(
        &url,
        &state.identity.ed25519_public_key,
        &state.identity.ed25519_secret_key,
        &key,
    ))
    .await
    .map_err(|e| registry_fail(e, RegistryOp::Username))?;
    Ok(display)
}

fn coded_has_code(err: &str, code: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(err)
        .ok()
        .and_then(|value| value.get("code")?.as_str().map(|found| found == code))
        .unwrap_or(false)
}

/// Re-assert this device's claim on its Channel username before publishing
/// presence under it.
///
/// A refusal fails the caller: presence carries this handle to everyone in the
/// room, so going ahead with one the registry has since given to somebody else
/// is how a member ends up wearing another's name. An unreachable or slow
/// registry is not a refusal — the local handle stands and the daily refresh in
/// `maybe_publish_channel_presence` tries again.
async fn reassert_channel_username(state: &AppState, username: &str) -> Result<String, String> {
    match claim_username_on_registry(state, username).await {
        Ok(display) => Ok(display),
        // `registry_call` reports a timeout as unavailable, so this one arm
        // covers both "the registry said nothing" cases.
        Err(e) if coded_has_code(&e, "channels_registry_unavailable") => Ok(username.to_string()),
        Err(e) => Err(e),
    }
}

fn sanitize_topic(topic: &str) -> Result<String, String> {
    let cleaned = crate::security::sanitize_remote_text(topic, CHANNEL_NAME_MAX);
    Ok(truncate_bytes(cleaned, CHANNEL_NAME_MAX))
}

fn sanitize_welcome(welcome: &str) -> Result<String, String> {
    let cleaned = crate::security::sanitize_remote_text(welcome, CHANNEL_WELCOME_MAX);
    Ok(truncate_bytes(cleaned, CHANNEL_WELCOME_MAX))
}

fn message_too_long() -> String {
    coded(
        "channels_message_size_invalid",
        "Message must be between 1 and 4096 bytes",
    )
}

fn truncate_bytes(s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub(crate) fn parse_member_pubkey(hex_str: &str) -> Result<[u8; 32], String> {
    let canonical = hex_str.trim().to_ascii_lowercase();
    let bytes = hex::decode(&canonical).map_err(|_| {
        coded(
            "channels_member_invalid",
            "Invalid member key",
        )
    })?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        coded(
            "channels_member_invalid",
            "Invalid member key",
        )
    })
}

pub(crate) fn parse_channel_id(hex_str: &str) -> Result<String, String> {
    let canonical = hex_str.trim().to_ascii_lowercase();
    if canonical.len() != 32 || hex::decode(&canonical).map(|b| b.len()).unwrap_or(0) != 16 {
        return Err(coded(
            "channels_invite_invalid",
            "Invalid channel id",
        ));
    }
    Ok(canonical)
}

/// The 16 raw bytes of an already-canonical channel id, for the signing and
/// framing calls that want them rather than the hex.
fn channel_id_bytes(canonical: &str) -> Result<[u8; 16], String> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(canonical, &mut out)
        .map_err(|_| coded("channels_not_found", "Channel not found"))?;
    Ok(out)
}

/// The 16 raw bytes of a stored message's wire id.
///
/// A row copied across a handoff carries a synthetic id (`handoff-<room>-<n>`)
/// rather than 16 hex bytes, because the original was signed against the old
/// room and cannot be re-served under the new one. Those lines are therefore not
/// addressable on the wire, which is exactly why editing or reacting to one has
/// to fail here rather than flood a frame nobody can match.
fn parse_msg_id(msg_id: &str) -> Result<[u8; 16], String> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(msg_id, &mut out).map_err(|_| {
        coded(
            "channels_message_not_addressable",
            "This message cannot be edited or reacted to",
        )
    })?;
    Ok(out)
}

/// Write our own row into `channel_members`. Not optional: gossip fanout picks
/// neighbors out of that table and bails when it is empty, so a room without
/// this row is joined in name only. `fail_code` lets the caller keep its own
/// translated framing (create vs join).
async fn record_self_member(
    state: &AppState,
    channel_id: &str,
    nickname: &str,
    fail_code: &'static str,
) -> Result<(), String> {
    let languages = channel_language_setting(state).await;
    let db = state.db.clone();
    let id = channel_id.to_string();
    let pk = hex::encode(state.identity.ed25519_public_key);
    let nick = nickname.to_string();
    tokio::task::spawn_blocking(move || {
        db.upsert_channel_member_with_language(
            &id,
            &pk,
            &nick,
            Some((languages.primary.unwrap_or(""), languages.secondary.unwrap_or(""))),
            chrono::Utc::now().timestamp(),
            Some(&pk),
        )
        .map(|_| ())
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx(fail_code, "Could not record your membership", e))
}

/// Drop a room whose member row could not be written. Nothing has been
/// published at that point, so leaving no trace lets the user simply retry
/// instead of owning a room that can never mesh.
async fn discard_partial_channel(state: &AppState, channel_id: &str) {
    let db = state.db.clone();
    let id = channel_id.to_string();
    // As `forget_channel` does: a ban on us that a forget kept must survive a
    // rejoin that failed half way, or the next attempt walks straight back in.
    let our_pubkey = hex::encode(state.identity.ed25519_public_key);
    let outcome =
        tokio::task::spawn_blocking(move || db.delete_channel(&id, Some(&our_pubkey))).await;
    let failure = match outcome {
        Ok(Ok(_)) => return,
        Ok(Err(e)) => e.to_string(),
        Err(e) => e.to_string(),
    };
    tracing::warn!(
        channel_id = %channel_id,
        error = %failure,
        "could not roll back a channel whose member row failed to write"
    );
}

/// A new room's claim on its name was granted or refused.
async fn settle_name_claim(state: &AppState, name_key: String) {
    let db = state.db.clone();
    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || db.forget_unsettled_name_claim(&name_key)).await {
        tracing::warn!(error = %e, "could not settle a room's name claim");
    }
}

#[ember_macros::command]
pub async fn list_channels(state: crate::host::State<'_, AppState>) -> Result<Vec<ChannelInfo>, String> {
    require_ember(&state).await?;
    let our_pk = hex::encode(state.identity.ed25519_public_key);
    let db = state.db.clone();
    let rows = tokio::task::spawn_blocking(move || {
        let rows = db.list_channels()?;
        // Both flags for every room in one statement. Asking per row made the
        // command `1 + 2N` statements, and while it runs on the blocking pool
        // rather than the reactor, each one still takes the single SQLite
        // connection the network loop needs — and the page calls this on every
        // channel event.
        //
        // Propagated rather than defaulted, as the per-row reads were: showing
        // a banned member an unbanned composer hands them a box whose sends
        // every peer will drop, so a failed read must not read as "not banned".
        let flags = db.channel_member_flags(&our_pk)?;
        // A notice, not a gate, so a failed read shows none rather than
        // failing the list.
        let newer = db.channel_newer_status_all().unwrap_or_default();
        // The same: what fails here is a label, and joining checks for itself.
        let listed_deleted = db.registry_deleted_ids().unwrap_or_default();
        // And a figure: without it the count of those seen lately stands.
        let present = joined_room_counts(&db, &our_pk).unwrap_or_default();
        let mut out = Vec::with_capacity(rows.len());
        for mut row in rows {
            if let Some(count) = present.get(&row.channel_id) {
                row.member_count = *count;
            }
            let deleted_by_owner =
                !row.is_owner && !row.deleted && listed_deleted.contains(&row.channel_id.to_ascii_lowercase());
            // No roster row in a room means neither flag is set there. That is
            // the absent entry, not a failure — the query above already spoke
            // for the whole table.
            let (banned, moderator) = flags
                .get(&row.channel_id)
                .copied()
                .unwrap_or((false, false));
            // Owners are exempt from their own room's bans, for the reasons in
            // `self_banned_from`.
            let you_are_banned = !row.is_owner && banned;
            let you_are_moderator = moderator;
            let moderation_updated_at = row.moderation_updated_at;
            let moderation_checked_at = row.moderation_checked_at;
            let newer_status = newer.get(&row.channel_id).copied().unwrap_or_default();
            let mut info = ChannelInfo::from_stored(row, you_are_banned, you_are_moderator)
                .with_viewer(&our_pk, moderation_updated_at, moderation_checked_at)
                .with_newer(newer_status);
            info.deleted_by_owner = deleted_by_owner;
            out.push(info);
        }
        Ok::<_, anyhow::Error>(out)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_list_failed", "Failed to list channels", e))?;
    Ok(rows)
}

/// The tail of a new room's first snapshot. It names us as owner from the
/// very first record, so a member who joins before any moderation edit already
/// knows who cannot be banned, and the language, or a member would read the
/// room as having none. The room's defaults are written out as the owner
/// loop's republish writes them: the tail stops at its first absent field, so
/// left out they took the room's name with them, and a device restored before
/// that republish got the room back unnamed.
pub(crate) fn new_room_tail(
    owner: [u8; 32],
    language: Option<&'static str>,
    name: &str,
) -> ModerationTail {
    ModerationTail {
        owner_pubkey: Some(owner),
        key_epoch: Some(0),
        successor_nominee: Some([0u8; 32]),
        claim_after_days: Some(0),
        invites_owner_only: Some(false),
        language,
        // What a device restored from the identity names the room by.
        room_name: Some(name.to_string()),
        ..Default::default()
    }
}

#[ember_macros::command]
pub async fn create_channel(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    name: String,
    private: bool,
    language: Option<String>,
) -> Result<ChannelInviteInfo, String> {
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to create a channel",
        ));
    }
    let name = sanitize_channel_name(&name)?;
    let language = parse_channel_language(language.as_deref())?;
    // Counted before the name is claimed, so a refusal costs the namespace
    // nothing and the user is not told a room exists that does not.
    let db_count = state.db.clone();
    let owned_now = tokio::task::spawn_blocking(move || db_count.count_owned_channels())
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_create_failed", "Failed to create channel", e))?;
    if owned_now >= MAX_OWNED_CHANNELS {
        return Err(coded(
            "channels_owned_limit",
            "You already own the most rooms one device can hold. Delete a room to make space.",
        ));
    }
    let username = require_channel_username(&state).await?;
    let username = reassert_channel_username(&state, &username).await?;
    // Derived from our identity, so the room can be found again from it; and
    // an earlier attempt's at this name, when that one never heard whether the
    // name was granted.
    let name_key = crate::network::rendezvous::channel_name_registry_key(&name);
    let (ident, derived, retried) = {
        let db = state.db.clone();
        let identity_seed = state.identity.ed25519_secret_key;
        let name_key = name_key.clone();
        let now = chrono::Utc::now().timestamp();
        tokio::task::spawn_blocking(move || {
            crate::network::channel_membership::owned_room_identity_for_name(&db, &identity_seed, &name_key, now)
        })
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    };
    // A derived room's first key comes from its seed as well, so the owner can
    // rebuild it; a random room's stays random.
    let join_secret = match (private, derived) {
        (true, true) => channel::derive_owned_join_secret(&ident.seed()),
        (true, false) => channel::generate_private_join_secret(),
        (false, _) => channel::public_join_secret(&ident.pubkey),
    };
    let visibility = if private {
        CHANNEL_KIND_PRIVATE
    } else {
        CHANNEL_KIND_PUBLIC
    };
    let channel_id_hex = hex::encode(ident.channel_id);
    let pubkey_hex = hex::encode(ident.pubkey);
    let url = rendezvous_url(&state).await;
    let channel_seed = ident.seed();
    let seed = channel_seed;
    let db = state.db.clone();
    let db_id = channel_id_hex.clone();
    let db_pk = pubkey_hex.clone();
    let db_name = name.clone();
    tokio::task::spawn_blocking(move || {
        db.insert_channel_with_language(
            &db_id,
            &db_pk,
            &db_name,
            visibility,
            true,
            Some(&seed),
            if private { Some(&join_secret) } else { None },
            language.unwrap_or(""),
        )
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_create_failed", "Failed to create channel", e))?;
    // Made here, so there is nothing elsewhere to read before editing it.
    crate::network::channel_membership::note_channel_moderation_read(
        ident.channel_id,
        true,
        chrono::Utc::now().timestamp(),
    );

    // Bounded and fatal, unlike the username re-claim above: this call is what
    // makes the name ours, so proceeding without an answer would publish a room
    // under a name the registry never granted. After a timeout it may have been
    // all the same: the room goes, and the next attempt at this name makes the
    // same one again (`owned_room_identity_for_name`).
    if let Err(e) = registry_call(crate::network::rendezvous::claim_channel_name(
        &url,
        &ident.channel_id,
        &ident.pubkey,
        &channel_seed,
        &name,
        private,
    ))
    .await
    {
        discard_partial_channel(&state, &channel_id_hex).await;
        // Refused outright, so not ours. A repeat of an earlier claim keeps
        // its note: the server refuses one it takes for a replay as well.
        if !retried && !matches!(e, crate::network::rendezvous::ChannelRegistryError::Unavailable) {
            settle_name_claim(&state, name_key).await;
        }
        return Err(registry_fail(e, RegistryOp::Name));
    }

    let nickname = username;
    if let Err(e) =
        record_self_member(&state, &channel_id_hex, &nickname, "channels_create_failed").await
    {
        // The name stays claimed for the next attempt. Deleting the room from
        // the registry would retire its name for good.
        discard_partial_channel(&state, &channel_id_hex).await;
        return Err(e);
    }
    settle_name_claim(&state, name_key).await;

    if !private {
        let record = SignedRecord::channel_index(
            &name,
            ident.channel_id,
            ident.pubkey,
            false,
            language,
            &ident.signing_key,
        );
        // Not fatal — the room exists locally and the owner maintenance loop
        // republishes the listing within the hour. Until it does the room is
        // undiscoverable, and a discarded error made that indistinguishable
        // from a room nobody happened to browse for.
        if let Err(e) = queue_signed_record(&state, record).await {
            tracing::warn!(
                channel_id = %channel_id_hex,
                error = %e,
                "public room created but its index record did not publish"
            );
        }
    }
    for presence in SignedRecord::channel_presence_forms(
        &nickname,
        channel_language_setting(&state).await,
        ident.channel_id,
        ident.pubkey,
        &join_secret,
        private,
        false,
        &state.identity.noise_public_key,
        &crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key),
        chrono::Utc::now().timestamp(),
    ) {
        if let Err(e) = queue_signed_record(&state, presence).await {
            tracing::warn!(
                channel_id = %channel_id_hex,
                error = %e,
                "room created but its presence record did not publish"
            );
        }
    }
    // From the same stamp sequence as every later snapshot, so an edit made in
    // the room's first second still outranks this one.
    let now = chrono::Utc::now().timestamp();
    let opening_at = {
        let db = state.db.clone();
        let id = channel_id_hex.clone();
        tokio::task::spawn_blocking(move || db.stamp_owner_snapshot(&id, now))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .unwrap_or(now)
    };
    let moderation = SignedRecord::channel_moderation_at(
        "",
        "",
        &[],
        &[],
        &new_room_tail(state.identity.ed25519_public_key, language, &name),
        ident.channel_id,
        ident.pubkey,
        private,
        &ident.signing_key,
        opening_at,
    );
    // An empty topic, welcome and lists cannot overrun the record budget, so
    // this only fires if those limits are ever changed out from under it.
    if let Some(moderation) = moderation {
        if let Err(e) = queue_owner_snapshot(&state, moderation) {
            tracing::warn!(
                channel_id = %channel_id_hex,
                error = %e,
                "room created but its moderation record did not publish"
            );
        }
    } else {
        tracing::error!("Ember: the opening channel moderation record does not fit a STORE");
    }
    // Remember it locally too, so this device's roster can hide Ban on us
    // without waiting for our own DHT record to be fetched back.
    let db_owner = state.db.clone();
    let id_owner = channel_id_hex.clone();
    let owner_pk = state.identity.ed25519_public_key;
    match tokio::task::spawn_blocking(move || {
        db_owner.apply_channel_moderation(
            &id_owner,
            "",
            "",
            // Older than any snapshot this device signs, so it never outranks one.
            1,
            &[],
            &[],
            Some(&owner_pk),
            None,
            None,
            Some(0),
            // A new room starts open; the owner can close it afterwards.
            Some(false),
            // And unthrottled, for the same reason.
            None,
        )
    })
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            tracing::error!(
                channel_id = %channel_id_hex,
                error = %e,
                "could not apply the opening moderation snapshot locally"
            );
        }
        Err(e) => {
            tracing::error!(
                channel_id = %channel_id_hex,
                error = %e,
                "opening moderation snapshot task failed"
            );
        }
    }

    // Same kick join uses: an empty room otherwise waits the idle presence
    // cadence (~20s) before this device even looks for anyone else.
    let _ = state
        .network_tx
        .try_send(NetworkCommand::RefreshChannelMembers {
            channel_id: ident.channel_id,
        });
    let _ = state
        .network_tx
        .try_send(NetworkCommand::AnnounceChannelPresence {
            channel_id: ident.channel_id,
            departed: false,
            done: None,
        });

    let invite = ChannelInvite {
        channel_id: ident.channel_id,
        pubkey: ident.pubkey,
        name: name.clone(),
        join_secret,
        private,
        // A room that has just been created has never rotated.
        key_epoch: 0,
    };
    // Now that this identity owns a room, its list is read again on a cadence
    // (see `channel_recovery::SETTLED_REREAD_SECS`), even if the startup read
    // had nothing to settle, and before the list naming this room goes out.
    crate::commands::channel_recovery::keep_reading_list(app);
    Ok(ChannelInviteInfo {
        uri: invite.format(),
        channel_id: channel_id_hex,
        name,
        private,
    })
}

#[ember_macros::command]
pub async fn join_channel(
    state: crate::host::State<'_, AppState>,
    uri: String,
) -> Result<ChannelInfo, String> {
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to join a channel",
        ));
    }
    let username = require_channel_username(&state).await?;
    let invite = ChannelInvite::parse(&uri).ok_or_else(|| {
        coded(
            "channels_invite_invalid",
            "That is not a valid ember-channel invite",
        )
    })?;
    // A room named before this cap existed, or by a peer that never had it,
    // is trimmed to the same length rather than refused — the name is theirs
    // to choose, ours only to draw. One with nothing visible in it is drawn
    // like no name at all.
    let name = sanitize_channel_name(&invite.name)
        .unwrap_or_else(|_| crate::security::sanitize_remote_text(&invite.name, MAX_CHANNEL_NAME_CHARS));
    let name = if name.is_empty() {
        hex::encode(invite.channel_id)[..8].to_string()
    } else {
        name
    };
    let channel_id_hex = hex::encode(invite.channel_id);

    let db = state.db.clone();
    let existing = tokio::task::spawn_blocking({
        let db = db.clone();
        let id = channel_id_hex.clone();
        let (private, secret, epoch) = (invite.private, invite.join_secret, invite.key_epoch);
        move || {
            if let (true, Ok(epoch)) = (private, i64::try_from(epoch)) {
                match db.replace_unreadable_channel_keys(&id, &secret, epoch) {
                    Ok(true) => tracing::info!(channel_id = %id, "took the invite's key for a room whose own is lost"),
                    Ok(false) => {}
                    Err(e) => tracing::warn!(channel_id = %id, error = %e, "could not replace the room's lost key"),
                }
            }
            db.get_channel(&id)
        }
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_join_failed", "Failed to join channel", e))?;
    if let Some(row) = existing {
        if row.deleted {
            return Err(coded(
                "channels_deleted",
                "This channel has been deleted",
            ));
        }
        // Local rows already know `deleted`. A directory round-trip here made
        // re-entry wait on Rendezvous even though membership is local.
        let channel_id = invite.channel_id;
        let taken = tokio::task::spawn_blocking({
            let db = db.clone();
            move || take_committed_invite_key(&db, &row, &invite)
        })
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?;
        let waiting = match taken {
            Ok(outcome) => {
                if outcome.rekeyed {
                    let _ = state
                        .network_tx
                        .try_send(NetworkCommand::ChannelKeysChanged { channel_id });
                }
                outcome.key == OfferedKey::Held
            }
            Err(e) => {
                tracing::warn!(channel_id = %channel_id_hex, error = %e, "could not take the invite's key");
                false
            }
        };
        let entered = enter_stored_channel(&state, &channel_id_hex, &username).await?;
        if waiting {
            let _ = state
                .network_tx
                .try_send(NetworkCommand::RefreshChannelOwnerRecords { channel_id });
        }
        return Ok(entered);
    }

    // Only a first join reaches here — re-entry returned above — so the
    // username costs a bounded round-trip once per room rather than on every
    // walk back in. A deleted room is refused at once, whatever the registry
    // says about the username.
    let ((), username) = tokio::try_join!(
        refuse_deleted_channel(&state, &channel_id_hex),
        async { Ok::<_, String>(reassert_channel_username(&state, &username).await) },
    )?;
    let username = username?;

    let pubkey_hex = hex::encode(invite.pubkey);
    let visibility = if invite.private {
        CHANNEL_KIND_PRIVATE
    } else {
        CHANNEL_KIND_PUBLIC
    };
    let join_secret = invite.join_secret;
    let private = invite.private;
    let db_id = channel_id_hex.clone();
    tokio::task::spawn_blocking({
        let db = db.clone();
        let id = db_id.clone();
        let pk = pubkey_hex.clone();
        let nm = name.clone();
        move || {
            db.insert_channel(
                &id,
                &pk,
                &nm,
                visibility,
                false,
                None,
                if private { Some(&join_secret) } else { None },
            )?;
            // Until the owner's snapshot lands, the language Discover showed.
            if let Err(e) = db.seed_channel_language_from_listing(&id) {
                tracing::debug!(channel_id = %id, error = %e, "could not seed the room's language");
            }
            Ok::<_, anyhow::Error>(())
        }
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_join_failed", "Failed to join channel", e))?;

    if private && invite.key_epoch > 0 {
        let db = db.clone();
        let id = db_id.clone();
        let epoch = invite.key_epoch.min(i64::MAX as u64) as i64;
        if let Err(e) =
            tokio::task::spawn_blocking(move || db.insert_channel_key_epoch(&id, epoch, &join_secret))
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))
                .and_then(|r| r)
        {
            tracing::warn!(channel_id = %db_id, error = %e, "could not record the invite's epoch");
        }
    }

    if let Err(e) = record_self_member(&state, &db_id, &username, "channels_join_failed").await {
        discard_partial_channel(&state, &db_id).await;
        return Err(e);
    }

    publish_join_presence(&state, &invite, &username).await;
    let our_pk = hex::encode(state.identity.ed25519_public_key);
    let db = state.db.clone();
    let ours = our_pk.clone();
    // Read the flags rather than assuming a fresh row cannot carry them.
    // `forget_channel` goes out of its way to keep a ban on us alive across the
    // delete — precisely so a ban survives forget-and-rejoin — so this row can
    // and does arrive already banned. Hardcoding `false` handed the user an
    // enabled composer that refused the first thing they typed, and stayed
    // wrong until the next `list_channels`.
    let (row, you_are_banned, you_are_moderator, newer) = tokio::task::spawn_blocking(move || {
        let row = db.get_channel(&db_id)?;
        let banned = db.channel_member_is_banned(&db_id, &ours)?;
        let moderator = db.channel_member_is_moderator(&db_id, &ours)?;
        let newer = db.channel_newer_status(&db_id).unwrap_or_default();
        Ok::<_, anyhow::Error>((row, banned, moderator, newer))
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_join_failed", "Failed to join channel", e))?;
    let row = row.ok_or_else(|| coded("channels_not_found", "Channel not found"))?;
    let updated_at = row.moderation_updated_at;
    let checked_at = row.moderation_checked_at;
    Ok(
        ChannelInfo::from_stored(row, you_are_banned, you_are_moderator)
            .with_viewer(&our_pk, updated_at, checked_at)
            .with_newer(newer),
    )
}

/// Re-enter a room this device already has a row for, without an invite URI.
#[ember_macros::command]
pub async fn enter_channel(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<ChannelInfo, String> {
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to join a channel",
        ));
    }
    let username = require_channel_username(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    enter_stored_channel(&state, &channel_id, &username).await
}

async fn refuse_deleted_channel(
    state: &AppState,
    channel_id: &str,
) -> Result<(), String> {
    let url = rendezvous_url(state).await;
    let fetch = crate::network::rendezvous::fetch_deleted_channel_ids(&url);
    match tokio::time::timeout(DELETED_DIRECTORY_TIMEOUT, fetch).await {
        Ok(Ok(ids)) if ids.iter().any(|id| id.eq_ignore_ascii_case(channel_id)) => {
            Err(coded(
                "channels_deleted",
                "This channel has been deleted",
            ))
        }
        // Tombstones are a directory hint, not uniqueness. A private invite
        // must still work when Rendezvous is unreachable or slow, unless the
        // list as last read here already named the room; and a list read now
        // may have been cut short, so that is asked either way.
        Ok(Ok(_)) | Ok(Err(_)) | Err(_) => {
            let db = state.db.clone();
            let id = channel_id.to_string();
            let listed = tokio::task::spawn_blocking(move || db.registry_lists_deleted(&id))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(false);
            if listed {
                Err(coded("channels_deleted", "This channel has been deleted"))
            } else {
                Ok(())
            }
        }
    }
}

pub(crate) async fn enter_stored_channel(
    state: &AppState,
    channel_id: &str,
    username: &str,
) -> Result<ChannelInfo, String> {
    let db = state.db.clone();
    let id = channel_id.to_string();
    let row = tokio::task::spawn_blocking({
        let db = db.clone();
        let id = id.clone();
        move || {
            let row = db.get_channel(&id)?;
            if let Some(ref row) = row {
                // Or listed as deleted by the registry, as last read: walking
                // back in would only be walked out again, into a room whose
                // owner has gone. An owner's own row is the owner's call, made
                // through the deleted-elsewhere prompt.
                if row.deleted || (!row.is_owner && db.registry_lists_deleted(&id)?) {
                    return Err(anyhow::anyhow!("deleted"));
                }
                db.set_channel_in_room(&id, true)?;
                // A room left before the owner's snapshot first landed was
                // never given its language, and is not looked up while out.
                if let Err(e) = db.seed_channel_language_from_listing(&id) {
                    tracing::debug!(channel_id = %id, error = %e, "could not seed the room's language");
                }
            }
            Ok::<_, anyhow::Error>(row)
        }
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| {
        if e.to_string().contains("deleted") {
            coded("channels_deleted", "This channel has been deleted")
        } else {
            coded_ctx("channels_join_failed", "Failed to join channel", e)
        }
    })?
    .ok_or_else(|| coded("channels_not_found", "Channel not found"))?;

    if let Err(e) = record_self_member(state, channel_id, username, "channels_join_failed").await {
        let db = state.db.clone();
        let id = channel_id.to_string();
        // A rollback that itself fails leaves `in_room = true` for a join this
        // call is about to report as failed, so the room reappears in
        // `list_channels` as one the user never joined. Nothing here can undo
        // that, but it must not be invisible.
        match tokio::task::spawn_blocking(move || db.set_channel_in_room(&id, false)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::error!(
                channel_id = %channel_id,
                %error,
                "failed join left in_room set: rollback update failed"
            ),
            Err(error) => tracing::error!(
                channel_id = %channel_id,
                %error,
                "failed join left in_room set: rollback task did not run"
            ),
        }
        return Err(e);
    }
    let Ok(id_bytes) = hex::decode(&row.channel_id) else {
        return Err(coded("channels_not_found", "Channel not found"));
    };
    let Ok(channel_id_bytes) = <[u8; 16]>::try_from(id_bytes) else {
        return Err(coded("channels_not_found", "Channel not found"));
    };
    let Ok(pk_bytes) = hex::decode(&row.pubkey) else {
        return Err(coded("channels_invite_invalid", "Stored channel pubkey is invalid"));
    };
    let Ok(pubkey) = <[u8; 32]>::try_from(pk_bytes) else {
        return Err(coded("channels_invite_invalid", "Stored channel pubkey is invalid"));
    };
    let private = row.visibility == CHANNEL_KIND_PRIVATE;
    let join_secret = join_secret_for_channel(state, &row).await.unwrap_or_else(|| {
        if private {
            [0u8; 32]
        } else {
            channel::public_join_secret(&pubkey)
        }
    });
    if private && join_secret == [0u8; 32] {
        return Err(coded(
            "channels_join_failed",
            "This private channel has no join secret on this device",
        ));
    }
    let invite = ChannelInvite {
        channel_id: channel_id_bytes,
        pubkey,
        name: row.name.clone(),
        join_secret,
        private,
        key_epoch: row.key_epoch.max(0) as u64,
    };
    // Inside, but silent, while this device is behind the room's key: presence
    // sealed under an older key only reaches the members a rotation evicted.
    // Being inside is still what sends the key-epoch loop looking, and the
    // presence loop announces us once the key is here.
    if private && private_room_key_behind(state, &row).await {
        let _ = state
            .network_tx
            .try_send(NetworkCommand::RefreshChannelMembers {
                channel_id: invite.channel_id,
            });
    } else {
        publish_join_presence(state, &invite, username).await;
    }
    let db = state.db.clone();
    let id = channel_id.to_string();
    let our_pk = hex::encode(state.identity.ed25519_public_key);
    let refreshed = tokio::task::spawn_blocking(move || {
        let row = db.get_channel(&id)?.ok_or_else(|| anyhow::anyhow!("missing"))?;
        let banned = !row.is_owner && db.channel_member_is_banned(&row.channel_id, &our_pk)?;
        let moderator = db.channel_member_is_moderator(&row.channel_id, &our_pk)?;
        let newer = db.channel_newer_status(&row.channel_id).unwrap_or_default();
        let updated_at = row.moderation_updated_at;
        let checked_at = row.moderation_checked_at;
        Ok::<_, anyhow::Error>(
            ChannelInfo::from_stored(row, banned, moderator)
                .with_viewer(&our_pk, updated_at, checked_at)
                .with_newer(newer),
        )
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_join_failed", "Failed to join channel", e))?;
    Ok(refreshed)
}

/// Take `invite`'s key for `row`, a room this device already holds, when the
/// owner's commitment checks it, or keep it in memory for the owner's records
/// to catch up with
/// ([`crate::network::channel_membership::take_offered_key`]). A public
/// invite, or one at epoch 0, which does not say which epoch its key is, is
/// refused.
fn take_committed_invite_key(
    db: &Database,
    row: &StoredChannel,
    invite: &ChannelInvite,
) -> anyhow::Result<OfferedKeyOutcome> {
    let refused = OfferedKeyOutcome {
        key: OfferedKey::Refused,
        rekeyed: false,
    };
    let Ok(epoch) = i64::try_from(invite.key_epoch) else {
        return Ok(refused);
    };
    if !invite.private || epoch < 1 {
        return Ok(refused);
    }
    crate::network::channel_membership::take_offered_key(db, row, invite.channel_id, epoch, &invite.join_secret)
}

/// A private room whose current key this device does not hold yet: the owner
/// has announced a newer epoch, or this is a recovered room of ours still
/// fetching its key back. A failed read counts as behind.
async fn private_room_key_behind(state: &AppState, row: &StoredChannel) -> bool {
    if row.visibility != CHANNEL_KIND_PRIVATE {
        return false;
    }
    if row.key_epoch_wanted > row.key_epoch {
        return true;
    }
    let db = state.db.clone();
    let id = row.channel_id.clone();
    tokio::task::spawn_blocking(move || db.channel_owner_key_pending(&id))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none_or(|pending| pending.is_some())
}

async fn publish_join_presence(state: &AppState, invite: &ChannelInvite, username: &str) {
    for presence in SignedRecord::channel_presence_forms(
        username,
        channel_language_setting(state).await,
        invite.channel_id,
        invite.pubkey,
        &invite.join_secret,
        invite.private,
        false,
        &state.identity.noise_public_key,
        &crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key),
        chrono::Utc::now().timestamp(),
    ) {
        if let Err(e) = queue_signed_record(state, presence).await {
            tracing::warn!(
                channel_id = %hex::encode(invite.channel_id),
                error = %e,
                "join presence did not publish"
            );
        }
    }
    let _ = state
        .network_tx
        .try_send(NetworkCommand::RefreshChannelMembers {
            channel_id: invite.channel_id,
        });
    // The DHT record above is the durable copy and the slow one: it has to be
    // stored, then found by a walk somebody else runs on their own timer, so on
    // its own it can be minutes before the room knows anyone arrived. This is
    // the same signed fact taking the path chat takes.
    let _ = state
        .network_tx
        .try_send(NetworkCommand::AnnounceChannelPresence {
            channel_id: invite.channel_id,
            departed: false,
            done: None,
        });
}

#[ember_macros::command]
pub async fn leave_channel(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<(), String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    // Before the roster is no longer ours to read. Discover sizes only rooms we
    // are not in, so it has nothing of its own to show for this one yet.
    let db = state.db.clone();
    let (id, our_pk) = (channel_id.clone(), hex::encode(state.identity.ed25519_public_key));
    let left_behind = tokio::task::spawn_blocking(move || size_left_behind(&db, &id, &our_pk).ok().flatten())
        .await
        .ok()
        .flatten();
    if !step_out_of_room(&state, &channel_id).await? {
        return Err(coded("channels_not_found", "Channel not found"));
    }
    if let Some((count, friends_here)) = left_behind {
        note_room_size(&app, channel_id, count, friends_here);
    }
    Ok(())
}

/// Leave a room: what Leave does, and what being walked out of a room its
/// owner deleted does. `Ok(false)` when there is no such room.
pub(crate) async fn step_out_of_room(state: &AppState, channel_id: &str) -> Result<bool, String> {
    let channel_id = channel_id.to_string();
    // A library open to the room closes as we leave, said while we are still
    // in the room to say it.
    super::room_library::close_for_leave(state, &channel_id).await;
    // Straight to the write. The room used to be read first for the key and the
    // visibility the tombstone was built from, and `set_channel_in_room` reports
    // a missing row on its own, so the read is only a second chance to race.
    let db = state.db.clone();
    let leave_id = channel_id.clone();
    let left = tokio::task::spawn_blocking(move || db.set_channel_in_room(&leave_id, false))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_leave_failed", "Failed to leave channel", e))?;
    if !left {
        return Ok(false);
    }
    // Same presence key, newer timestamp, CHANNEL_FLAG_DEPARTED. Ingest on
    // this build drops the member; the store TTL is short. Not a new wire
    // type — flags already lived in file_size — so older peers treat this as
    // a last announce until it expires.
    //
    // Recorded as owed rather than published here. This was one fire-and-forget
    // STORE, so a leave attempted with no route to the storing nodes left us on
    // every other roster until we aged out twenty minutes later — with nothing
    // that could notice or try again. The network loop owns the retry, exactly
    // as it does for a live announcement, and clears the marker once one lands.
    let db = state.db.clone();
    let id = channel_id.clone();
    let now = chrono::Utc::now().timestamp();
    // The leave itself is done by here, so a failure to note it as owed is
    // reported in the log rather than to the user, who could do nothing with
    // it; the room still ages off other rosters when presence lapses.
    match tokio::task::spawn_blocking(move || db.mark_channel_departure_due(&id, now)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => tracing::warn!(channel_id = %channel_id, error = %e, "could not record the departure notice as owed"),
        Err(e) => tracing::warn!(channel_id = %channel_id, error = %e, "departure notice task failed"),
    }
    if let Ok(id) = channel_id_bytes(&channel_id) {
        // Tell the room now, on the mesh, rather than leaving everyone to
        // notice we stopped beating. The DHT tombstone above is the copy that
        // reaches members who are offline at this moment; this is the one that
        // reaches the people currently looking at the roster, and it has the
        // tombstone published within a second rather than at the next minute.
        let _ = state
            .network_tx
            .try_send(NetworkCommand::AnnounceChannelPresence {
                channel_id: id,
                departed: true,
                done: None,
            });
        // After it: this closes the relay tunnels the room's transfers held,
        // which can be the only way out for a goodbye.
        let _ = crate::commands::errors::bounded_send(
            &state.network_tx,
            NetworkCommand::DropChannelTransfers {
                channel_id: id,
                member: None,
            },
        )
        .await;
    }
    Ok(true)
}

/// Drop a room this device has left and does not own.
///
/// Leaving only clears `in_room`, and the list is built from every row, so a
/// room joined once stayed in it forever with nothing that could clear it.
///
/// The row is deleted rather than flagged `deleted`: that flag is what
/// `refuse_deleted_channel` reads, so setting it here would quietly turn "take
/// this off my list" into "never let me back in". Removing the row leaves the
/// room reachable through Discover or a fresh invite, which is what a member
/// who changes their mind expects.
#[ember_macros::command]
pub async fn forget_channel(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<(), String> {
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    let row_id = channel_id.clone();
    let row = tokio::task::spawn_blocking(move || db.get_channel(&row_id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_forget_failed", "Failed to remove the room", e))?;
    let Some(row) = row else {
        return Err(coded("channels_not_found", "Channel not found"));
    };
    if row.in_room {
        return Err(coded(
            "channels_forget_joined",
            "Leave the room before removing it from your list",
        ));
    }
    // An owner's row carries the room's key and, once deleted, the tombstone
    // that stops this device rejoining something it destroyed. Neither is ours
    // to discard behind a list-tidying button.
    if row.is_owner {
        return Err(coded(
            "channels_forget_owned",
            "Delete the room instead of removing it from your list",
        ));
    }
    let db = state.db.clone();
    let forget_id = channel_id.clone();
    // Keep a ban standing against us. Removing a room is a rejoinable act, and
    // the member row is keyed by channel id rather than by the room row, so it
    // is waiting when we walk back in. Dropping it would hand a banned member a
    // working composer until the next moderation fetch, with every peer
    // discarding what they typed. `delete_channel` preserves the row only when
    // it is actually a ban, so passing our key unconditionally is free.
    let our_pubkey = hex::encode(state.identity.ed25519_public_key);
    tokio::task::spawn_blocking(move || db.delete_channel(&forget_id, Some(&our_pubkey)))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_forget_failed", "Failed to remove the room", e))?;
    if let Ok(bytes) = hex::decode(&channel_id) {
        if let Ok(cid) = <[u8; 16]>::try_from(bytes.as_slice()) {
            crate::network::channel_gossip::forget_catch_up_frontiers(&cid);
        }
    }
    Ok(())
}

#[ember_macros::command]
pub async fn claim_channel_username(
    window: crate::host::WebviewWindow,
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    name: String,
) -> Result<String, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let display = claim_username_on_registry(&state, &name).await?;
    persist_channel_username(&state, &display).await?;
    // Taking up Channels this session: the identity's list of rooms is read
    // now, not at the next launch, so a room made today is listed today.
    crate::commands::channel_recovery::ensure_list_read(app);
    Ok(display)
}

/// Owner-only permanent delete: tombstone the name on Rendezvous and walk
/// this device out. Moderators cannot call this.
#[ember_macros::command]
pub async fn delete_owned_channel(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let owned = load_owned_channel_as(&state, &channel_id, true).await?;
    let url = rendezvous_url(&state).await;
    let channel_seed = owned.ident.seed();
    registry_call(crate::network::rendezvous::delete_channel_registry(
        &url,
        &owned.ident.channel_id,
        &owned.ident.pubkey,
        &channel_seed,
    ))
    .await
    .map_err(|e| registry_fail(e, RegistryOp::Delete))?;
    retire_deleted_room(&state, &owned).await
}

/// The local half of deleting a room we own: tell the room we left, purge it
/// here and drop its transfers. Shared by [`delete_owned_channel`], after the
/// registry has tombstoned the name, and by
/// [`confirm_room_deleted_elsewhere`], where it already had.
async fn retire_deleted_room(state: &AppState, owned: &OwnedChannel) -> Result<(), String> {
    let channel_id = owned.row.channel_id.clone();
    // As leaving does: a library open to the room closes, said while we are
    // still in the room to say it. Before the lock below, which this waits on
    // the network loop without needing.
    if owned.row.in_room_now() {
        super::room_library::close_for_leave(state, &channel_id).await;
    }
    // Every moderation command holds this from its load to its commit, so
    // taking it here lets one already past its check finish before the purge,
    // instead of signing a fresh record for the room straight after it. Taken
    // after the registry call, which can wait seconds on the network.
    let _snapshot = moderation_lock().lock().await;
    // Best effort on the mesh, ahead of the purge that takes the key it is
    // sealed with. The DHT notice the tombstone leaves owed is the one that
    // is retried until it lands.
    // Queued with room to wait for, not dropped on a full queue: it is the
    // only word the members online now get. Then waited on, since it is sealed
    // and addressed from the key and roster the purge below takes; the delete
    // goes ahead whether or not it went out in time.
    if owned.row.in_room_now() {
        let (done, sent) = tokio::sync::oneshot::channel();
        let queued = crate::commands::errors::bounded_send(
            &state.network_tx,
            NetworkCommand::AnnounceChannelPresence {
                channel_id: owned.channel_id,
                departed: true,
                done: Some(done),
            },
        )
        .await;
        if queued.is_ok() {
            let _ = crate::commands::errors::await_reply(
                sent,
                "network_busy",
                "The network task is unavailable",
            )
            .await;
        }
    }
    let db = state.db.clone();
    let id = channel_id.clone();
    tokio::task::spawn_blocking(move || db.tombstone_channel(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_delete_failed", "Failed to delete the room", e))?;
    if let Ok(bytes) = hex::decode(&channel_id) {
        if let Ok(id) = <[u8; 16]>::try_from(bytes.as_slice()) {
            let _ = crate::commands::errors::bounded_send(
                &state.network_tx,
                NetworkCommand::DropChannelTransfers {
                    channel_id: id,
                    member: None,
                },
            )
            .await;
        }
    }
    Ok(())
}

/// A room we own that the name registry lists as deleted while this device
/// still runs it: deleted on another device, or after the backup this device
/// was restored from. The registry's list is the server's word, not the
/// room key's, so recovery never acts on it alone (see
/// `channel_recovery::scan_owned_rooms`); the user is asked instead.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RoomDeletedElsewhere {
    pub channel_id: String,
    pub name: String,
}

/// Rooms waiting on the user's answer.
#[ember_macros::command]
pub async fn list_rooms_deleted_elsewhere(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<RoomDeletedElsewhere>, String> {
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.rooms_deleted_elsewhere())
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_list_failed", "Failed to list channels", e))
        .map(|rows| {
            rows.into_iter()
                .map(|(channel_id, name)| RoomDeletedElsewhere { channel_id, name })
                .collect()
        })
}

/// The user's answer for one such room: `delete` purges it here as deleting
/// it would have, `keep` keeps it here and stops asking. Only for a room the
/// prompt lists: this is not a way to delete any room without its own
/// confirmation.
#[ember_macros::command]
pub async fn confirm_room_deleted_elsewhere(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    delete: bool,
) -> Result<(), String> {
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    let id = channel_id.clone();
    let waiting = tokio::task::spawn_blocking(move || db.room_deleted_elsewhere_waiting(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_list_failed", "Failed to list channels", e))?;
    if !waiting {
        return Err(coded("channels_not_found", "Channel not found"));
    }
    if delete {
        require_ember(&state).await?;
        let owned = load_owned_channel_as(&state, &channel_id, true).await?;
        // Its row goes with the room (`tombstone_channel`).
        return retire_deleted_room(&state, &owned).await;
    }
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.settle_room_deleted_elsewhere(&channel_id, delete))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_delete_failed", "Failed to delete the room", e))
}

#[ember_macros::command]
pub async fn get_channel_invite(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<ChannelInviteInfo, String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    let id = channel_id.clone();
    let row = tokio::task::spawn_blocking(move || db.get_channel(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_invite_failed", "Failed to load invite", e))?
        .ok_or_else(|| coded("channels_not_found", "Channel not found"))?;
    // A destroyed room's row only remains to refuse a way back in, and handing
    // out an invite to it is exactly that.
    if row.deleted {
        return Err(coded("channels_not_found", "Channel not found"));
    }
    // Same gate as sending and attaching. A banned member still holds retired
    // epoch secrets, so without this they could keep handing out invites that
    // read nothing and look to the recipient like a broken room.
    if self_banned_from(&state, &row, "channels_invite_failed").await? {
        return Err(coded(
            "channels_banned",
            "You are banned from this channel",
        ));
    }
    // A guardrail, not a control: every member holds the key already, so this
    // stops a careless re-share rather than a determined one. That is the
    // failure it is aimed at.
    if row.invites_owner_only && !row.is_owner {
        return Err(coded(
            "channels_invites_owner_only",
            "Only this room's owner can hand out invites",
        ));
    }
    let mut pubkey = [0u8; 32];
    let pk_bytes = hex::decode(&row.pubkey)
        .map_err(|_| coded("channels_invite_invalid", "Stored channel pubkey is invalid"))?;
    if pk_bytes.len() != 32 {
        return Err(coded(
            "channels_invite_invalid",
            "Stored channel pubkey is invalid",
        ));
    }
    pubkey.copy_from_slice(&pk_bytes);
    let mut cid = [0u8; 16];
    let id_bytes = hex::decode(&row.channel_id)
        .map_err(|_| coded("channels_invite_invalid", "Stored channel id is invalid"))?;
    if id_bytes.len() != 16 {
        return Err(coded(
            "channels_invite_invalid",
            "Stored channel id is invalid",
        ));
    }
    cid.copy_from_slice(&id_bytes);
    let private = row.visibility == CHANNEL_KIND_PRIVATE;
    // Minted from the *current* epoch, so every invite handed out before the
    // last rotation is already dead. That is the point of rotating.
    let join_secret = join_secret_for_channel(&state, &row).await.ok_or_else(|| {
        if private {
            coded(
                "channels_invite_invalid",
                "This private channel has no join secret on this device",
            )
        } else {
            coded("channels_invite_invalid", "Stored channel pubkey is invalid")
        }
    })?;
    let invite = ChannelInvite {
        channel_id: cid,
        pubkey,
        name: row.name.clone(),
        join_secret,
        private,
        // Names the epoch the secret above belongs to, so the joiner records it
        // rather than looking behind and hunting a key never minted for them.
        key_epoch: row.key_epoch.max(0) as u64,
    };
    Ok(ChannelInviteInfo {
        uri: invite.format(),
        channel_id: row.channel_id,
        name: row.name,
        private,
    })
}

#[ember_macros::command]
pub async fn list_channel_members(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<Vec<ChannelMemberInfo>, String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let our_pk = hex::encode(state.identity.ed25519_public_key);
    let id = channel_id_bytes(&channel_id)?;
    let db = state.db.clone();
    let (rows, owners_bans) = tokio::task::spawn_blocking(move || {
        let rows = db.list_channel_members(&channel_id)?;
        let owners_bans = if rows.iter().any(|row| row.banned) {
            db.owner_banned_channel_members(&channel_id)?
        } else {
            Default::default()
        };
        anyhow::Ok((rows, owners_bans))
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_members_failed", "Failed to list members", e))?;
    // After the rows, so what they are judged by is never the older of the two.
    let marks = channel_presence::marks().lock().room(&id);
    Ok(rows
        .into_iter()
        .map(|row| {
            let is_self = row.member_pubkey.eq_ignore_ascii_case(&our_pk);
            let mut info = ChannelMemberInfo::from_stored(row, is_self, &marks);
            info.banned_by_owner = info.banned && owners_bans.contains(&info.member_pubkey);
            info
        })
        .collect())
}

/// Who is in each room we are in, counted by the rule the page draws the open
/// room with, so the figure beside a room does not move when it is opened.
/// Blocking.
fn joined_room_counts(
    db: &Database,
    our_pk: &str,
) -> anyhow::Result<std::collections::HashMap<String, i64>> {
    let mut rosters: std::collections::HashMap<String, Vec<(String, i64)>> = std::collections::HashMap::new();
    for (channel_id, member, last_seen) in db.joined_room_members()? {
        rosters.entry(channel_id).or_default().push((member, last_seen));
    }
    let now = chrono::Utc::now().timestamp();
    Ok(rosters
        .into_iter()
        .filter_map(|(channel_id, rows)| {
            let id = channel_id_bytes(&channel_id).ok()?;
            let marks = channel_presence::marks().lock().room(&id);
            let rows = rows.iter().map(|(member, last_seen)| (member.as_str(), *last_seen));
            let count = channel_presence::present_count(rows, &marks, our_pk, now);
            Some((channel_id, count))
        })
        .collect())
}

/// The presence windows the roster is drawn with.
///
/// Served from the backend rather than mirrored in the UI. These numbers decide
/// which members a device gossips to as well as which ones it draws a dot
/// beside, and a copy in the frontend is a copy that can drift from the one the
/// protocol actually runs on — the roster would then disagree with the mesh
/// about who is in the room, which is the class of bug this whole change is
/// about.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ChannelPresenceConfig {
    /// Seen within this many seconds on the live mesh: online.
    pub mesh_fresh_secs: i64,
    /// Seen within this many seconds by any means: recently here, not online.
    pub dht_fresh_secs: i64,
    /// Heard live, then silent for this many seconds of the stretch
    /// [`ChannelMemberInfo::room_heard_since`] gives: offline.
    pub silent_secs: i64,
    /// How often a member announces itself, so the UI can pick a sane redraw.
    pub beat_secs: i64,
}

#[ember_macros::command]
pub async fn channel_presence_config() -> Result<ChannelPresenceConfig, String> {
    Ok(ChannelPresenceConfig {
        mesh_fresh_secs: channel::PRESENCE_MESH_FRESH_SECS,
        dht_fresh_secs: channel::PRESENCE_FRESH_SECS,
        silent_secs: channel::PRESENCE_SILENT_SECS,
        beat_secs: channel::PRESENCE_BEAT_SECS,
    })
}

/// Tell the network loop which room is on screen, or `None` when none is.
///
/// Presence costs are per room and a user who has joined thirty is reading one.
/// Naming it is what lets that one be walked at the rate somebody watching it
/// would expect without paying the same for the other twenty-nine.
#[ember_macros::command]
pub async fn set_channel_focus(
    state: crate::host::State<'_, AppState>,
    channel_id: Option<String>,
) -> Result<(), String> {
    require_ember(&state).await?;
    let parsed = match channel_id {
        Some(id) => Some(channel_id_bytes(&parse_channel_id(&id)?)?),
        None => None,
    };
    let _ = state
        .network_tx
        .try_send(NetworkCommand::SetChannelFocus {
            channel_id: parsed,
        });
    Ok(())
}

#[ember_macros::command]
pub async fn get_channel_messages(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    limit: Option<i64>,
    before_id: Option<i64>,
) -> Result<Vec<ChannelMessageInfo>, String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    let lim = limit.unwrap_or(50).clamp(1, 200);
    let rows = tokio::task::spawn_blocking(move || {
        db.get_channel_messages(&channel_id, lim, before_id)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_messages_failed", "Failed to load messages", e))?;
    let mine = hex::encode(state.identity.ed25519_public_key);
    Ok(rows
        .into_iter()
        .map(|row| ChannelMessageInfo::from_row(row, &mine))
        .collect())
}

/// Substring search over one room's stored history. Local only — nothing is
/// asked of the network, so this finds what this device has kept.
#[ember_macros::command]
pub async fn search_channel_messages(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    query: String,
    limit: Option<i64>,
) -> Result<Vec<ChannelMessageInfo>, String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    // A query past the line cap cannot match any line, which is held to it.
    let Some(needle) = crate::security::sanitize_outgoing_message_text(&query) else {
        return Ok(Vec::new());
    };
    if needle.trim().is_empty() {
        return Ok(Vec::new());
    }
    let db = state.db.clone();
    let lim = limit.unwrap_or(50).clamp(1, 200);
    let rows = tokio::task::spawn_blocking(move || {
        db.search_channel_messages(&channel_id, &needle, lim)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_messages_failed", "Failed to search messages", e))?;
    let mine = hex::encode(state.identity.ed25519_public_key);
    Ok(rows
        .into_iter()
        .map(|row| ChannelMessageInfo::from_row(row, &mine))
        .collect())
}

/// Revise one of your own lines, within [`channel::CHANNEL_EDIT_WINDOW_SECS`].
///
/// The revision is signed and flooded exactly as the original was, so every
/// member re-checks for themselves that it came from the line's author and
/// arrived in time — this side's checks are there to give the user a clear
/// refusal, not because anyone downstream takes our word for it.
///
/// The room's slow mode deliberately does not apply. It exists to bound how fast
/// *new* lines arrive, and a revision replaces one that has already been counted.
#[ember_macros::command]
pub async fn edit_channel_message(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    message_id: i64,
    message: String,
) -> Result<ChannelMessageInfo, String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let channel_id_bytes = channel_id_bytes(&channel_id)?;
    let sanitized = crate::security::sanitize_outgoing_message_text(&message).ok_or_else(message_too_long)?;
    // The reply reference is re-attached below from the stored line, never taken
    // from what was typed.
    let cleaned = channel::strip_reply_trailers(&sanitized).to_string();
    if cleaned.is_empty() || cleaned.len() > MAX_CHANNEL_MESSAGE {
        return Err(coded(
            "channels_message_size_invalid",
            "Message must be between 1 and 4096 bytes",
        ));
    }
    let row = load_joined_channel(&state, &channel_id).await?;
    // A banned member's revision is dropped by every receiver anyway, so applying
    // it locally would only show them a room state nobody else has.
    if self_banned_from(&state, &row, "channels_edit_failed").await? {
        return Err(coded(
            "channels_banned",
            "You are banned from this channel",
        ));
    }
    if row.visibility == CHANNEL_KIND_PRIVATE && row.key_epoch_wanted > row.key_epoch {
        return Err(coded(
            "channels_key_behind",
            "New messages are locked until this device has the current room key",
        ));
    }
    let sender_pk = state.identity.ed25519_public_key;
    let sender = hex::encode(sender_pk);

    // Read the line first: only its author may revise it, and the window is
    // measured from when it was sent.
    let db = state.db.clone();
    let id_for_read = channel_id.clone();
    let target = tokio::task::spawn_blocking(move || {
        db.channel_message_edit_target(&id_for_read, message_id)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_edit_failed", "Failed to load message", e))?
    .ok_or_else(|| coded("channels_message_not_found", "That message no longer exists"))?;

    if !target.sender_pubkey.eq_ignore_ascii_case(&sender) {
        return Err(coded(
            "channels_edit_not_author",
            "Only the author can edit a message",
        ));
    }
    let edited_at = chrono::Utc::now().timestamp();
    if !channel::edit_within_window(
        target.timestamp,
        edited_at,
        target.first_seen_at,
        edited_at,
    ) {
        return Err(coded(
            "channels_edit_window_closed",
            "This message is too old to edit",
        ));
    }

    let join_secret = join_secret_for_channel(&state, &row)
        .await
        .ok_or_else(|| {
            coded(
                "channels_edit_failed",
                "This device has no key for this channel",
            )
        })?;
    let msg_id_bytes = parse_msg_id(&target.msg_id)?;
    // A revision of a reply is still a reply. The edit frame can stand in for
    // the original on a catch-up, so it has to carry the same signed reference
    // or a member who only ever receives the revision loses the quote — and
    // receivers keep the original's `reply_to` regardless, so dropping it here
    // would only make this device disagree with everyone else.
    let reply_parent = target
        .reply_to
        .as_deref()
        .and_then(|parent| <[u8; 16]>::try_from(hex::decode(parent).ok()?).ok());
    let wire_text = channel::with_reply_trailer(&cleaned, reply_parent.as_ref());
    if wire_text.len() > MAX_CHANNEL_MESSAGE {
        return Err(coded(
            "channels_message_size_invalid",
            "Message must be between 1 and 4096 bytes",
        ));
    }
    let v2_text = channel::chat_v2_outgoing_text(&message, &cleaned, reply_parent.as_ref());
    let revision = channel::outgoing_chat_edit(
        &crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key),
        &channel_id_bytes,
        &msg_id_bytes,
        target.timestamp,
        edited_at,
        &v2_text,
        reply_parent.as_ref(),
    )
    .ok_or_else(|| {
        coded(
            "channels_message_size_invalid",
            "Message must be between 1 and 4096 bytes",
        )
    })?;
    let frame = chat_gossip_frame(
        channel_id_bytes,
        &channel::content_key(&join_secret),
        &sender_pk,
        &revision,
    )?;

    // The queue slot is claimed before the row is written, because the write
    // cannot be undone: `apply_channel_message_edit` overwrites the pre-edit
    // text rather than archiving it, so an enqueue that failed afterwards left
    // the author holding a revision no other member has, with nothing to
    // restore it from and no resend to reconcile it. Deciding the flood first
    // turns a busy network task into a plain refusal, with the text the user
    // typed still in the composer.
    let permit = reserve_network_slot(&state).await?;
    // Local first, now that the flood behind it can no longer be refused: a
    // revision the user can see is worth more than one that only left the host.
    let db = state.db.clone();
    let id_for_edit = channel_id.clone();
    let msg_id_for_edit = target.msg_id.clone();
    let sender_for_edit = sender.clone();
    let text_for_edit = revision.stored_text.clone();
    let v2_frame = revision.v2.clone();
    let original_ts = target.timestamp;
    let outcome = tokio::task::spawn_blocking(move || {
        db.apply_channel_message_edit_with(
            &id_for_edit,
            &msg_id_for_edit,
            &sender_for_edit,
            original_ts,
            edited_at,
            &text_for_edit,
            // No legacy frame (19), so no signature of one.
            "",
            edited_at,
            Some(&v2_frame),
        )
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_edit_failed", "Failed to save edit", e))?;

    // The storage layer refuses on its own terms, and it is the one holding the
    // row. Its checks re-run the two clocks and the authorship against what is
    // actually stored, which is not always what the checks above read: an
    // inbound revision of the same line can land between them, and two edits in
    // one second leave the second with nothing newer to say. Treating a refusal
    // as a save flooded a revision this device never kept, told the room it had
    // happened, and handed the composer back text that reverted on next read.
    match outcome {
        ChannelEditOutcome::Applied(_) | ChannelEditOutcome::Created(_) => {}
        ChannelEditOutcome::OutsideWindow => {
            return Err(coded(
                "channels_edit_window_closed",
                "This message is too old to edit",
            ));
        }
        ChannelEditOutcome::NotAuthor => {
            return Err(coded(
                "channels_edit_not_author",
                "Only the author can edit a message",
            ));
        }
        // A revision of our own at this second is held already, from this or
        // another of our devices; this one is not newer than it.
        ChannelEditOutcome::NotNewer | ChannelEditOutcome::Paired { .. } => {
            return Err(coded(
                "channels_edit_failed",
                "A newer version of this message is already stored",
            ));
        }
        // Only reachable if the line was removed from this device between the
        // lookup above and the write. Storing the revision would bring it back.
        ChannelEditOutcome::Forgotten => {
            return Err(coded(
                "channels_edit_failed",
                "This message is no longer on this device",
            ));
        }
    }

    // Spends the slot claimed before the write. Nothing between the two can
    // refuse it, so the revision on disk and the frame on the mesh are one
    // outcome rather than two.
    permit.send(NetworkCommand::FanoutChannelChat { bodies: vec![frame] });
    let _ = app.emit(
        "ember:channel-message-edited",
        serde_json::json!({
            "channel_id": channel_id,
            "id": message_id,
            "msg_id": target.msg_id,
            "message": v2_text,
            "edited_at": edited_at,
        }),
    );

    let reply = reply_lookup_for(&state, &channel_id, target.reply_to.as_deref()).await;
    Ok(ChannelMessageInfo {
        id: message_id,
        reply_to_me: reply_parent_is_mine(reply.parent.as_ref(), &sender),
        sender_pubkey: sender,
        direction: target.direction,
        message: v2_text,
        timestamp: target.timestamp,
        read: true,
        edited_at,
        // A revision only reaches this point for a line already on the wire,
        // and the bubble it replaces carries that line's own state. Reporting
        // an edit as anything but delivered would re-open a question the
        // original already answered.
        delivery: channel_delivery_label(crate::storage::database::CHAT_DELIVERED),
        msg_id: target.msg_id,
        reply_to: target.reply_to,
        reply_parent: reply.parent,
        reply_parent_deleted: reply.deleted,
    })
}

/// The quote for a line this device has just written, or nothing.
///
/// Best-effort: the line itself is already stored and sent by the time this
/// runs, so a failed read costs the returned bubble its quote until the room
/// is next read from disk, and is not worth failing the command over.
async fn reply_lookup_for(
    state: &AppState,
    channel_id: &str,
    reply_to: Option<&str>,
) -> ChannelReplyLookup {
    let Some(parent) = reply_to else {
        return ChannelReplyLookup::default();
    };
    let db = state.db.clone();
    let channel_id = channel_id.to_string();
    let parent = parent.to_string();
    tokio::task::spawn_blocking(move || db.channel_reply_lookup(&channel_id, &parent))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// Set or clear this device's reaction to one line.
///
/// `reaction` is [`channel::REACTION_NONE`] to take a reaction back, or one of
/// the curated codes up to [`channel::REACTION_CURATED_MAX`]. A member holds one
/// reaction per line and picking another replaces it — the row is keyed that
/// way on every build since reactions shipped, so a second concurrent reaction
/// would silently displace the first on any v1.6.x peer and in what it
/// re-serves. Clearing is stored rather than deleted, because the row carries
/// the timestamp that stops a stale frame reasserting what was withdrawn.
#[ember_macros::command]
pub async fn set_channel_message_reaction(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    message_id: i64,
    reaction: u8,
) -> Result<(), String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let channel_id_bytes = channel_id_bytes(&channel_id)?;
    // Only codes this build draws. Anything past them is stored when a newer
    // build sends it, but minting one here would put a reaction on the wire
    // that nobody running this version can see or take back from the UI.
    if reaction > channel::REACTION_CURATED_MAX {
        return Err(coded(
            "channels_reaction_invalid",
            "Unsupported reaction",
        ));
    }
    let row = load_joined_channel(&state, &channel_id).await?;
    if self_banned_from(&state, &row, "channels_reaction_failed").await? {
        return Err(coded(
            "channels_banned",
            "You are banned from this channel",
        ));
    }
    let db = state.db.clone();
    let id_for_read = channel_id.clone();
    let target = tokio::task::spawn_blocking(move || {
        db.channel_message_edit_target(&id_for_read, message_id)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_reaction_failed", "Failed to load message", e))?
    .ok_or_else(|| coded("channels_message_not_found", "That message no longer exists"))?;

    let join_secret = join_secret_for_channel(&state, &row)
        .await
        .ok_or_else(|| {
            coded(
                "channels_reaction_failed",
                "This device has no key for this channel",
            )
        })?;
    let member_pk = state.identity.ed25519_public_key;
    if reaction != channel::REACTION_NONE
        && target
            .sender_pubkey
            .eq_ignore_ascii_case(&hex::encode(member_pk))
    {
        return Err(coded(
            "channels_reaction_own",
            "You cannot react to your own message",
        ));
    }
    let msg_id_bytes = parse_msg_id(&target.msg_id)?;
    // Strictly after the reaction it replaces. Newest wins and a tie keeps the
    // stored one, so two picks inside one second used to keep the first here
    // while the second was flooded with the same stamp: members who saw that
    // one first kept it, and the room's tallies disagreed for good.
    let db = state.db.clone();
    let (id_for_stamp, msg_for_stamp) = (channel_id.clone(), target.msg_id.clone());
    let member_for_stamp = hex::encode(state.identity.ed25519_public_key);
    let previous = tokio::task::spawn_blocking(move || {
        db.channel_reaction_stamp(&id_for_stamp, &msg_for_stamp, &member_for_stamp)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_reaction_failed", "Failed to load reaction", e))?;
    let now = chrono::Utc::now().timestamp();
    let reacted_at = previous.map_or(now, |prev| now.max(prev.saturating_add(1)));
    // Far enough ahead that the room's future-date check could refuse it.
    if reacted_at > now + REACTION_MAX_LEAD_SECS {
        return Err(coded("channels_reaction_failed", "Reacting too quickly"));
    }
    let sig = channel::reaction_signature(
        &crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key),
        &member_pk,
        &channel_id_bytes,
        &msg_id_bytes,
        reacted_at,
        reaction,
    );

    // Same order as the edit path, for the same reason: the upsert below
    // replaces this member's previous reaction along with its `reacted_at` and
    // signature, and nothing reads that pair back, so a flood that failed after
    // the write left a tally only this device holds and no way to restore the
    // one it overwrote. Claiming the slot first makes a busy network task a
    // refusal the caller can act on instead.
    let permit = reserve_network_slot(&state).await?;
    let db = state.db.clone();
    let id_for_write = channel_id.clone();
    let msg_id_for_write = target.msg_id.clone();
    let member_hex = hex::encode(member_pk);
    let sig_hex = hex::encode(sig);
    let stored = tokio::task::spawn_blocking(move || {
        db.set_channel_message_reaction(
            &id_for_write,
            &msg_id_for_write,
            &member_hex,
            reaction,
            reacted_at,
            &sig_hex,
        )
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_reaction_failed", "Failed to save reaction", e))?;
    // Another of our devices got a later one in between. Flooding this one
    // would tell the room something this device does not hold.
    if !stored {
        return Err(coded("channels_reaction_failed", "A newer reaction is already stored"));
    }

    let plain = channel::encode_channel_reactions(&[channel::ChannelReaction {
        target_msg_id: msg_id_bytes,
        member: member_pk,
        reaction,
        reacted_at,
        signature: sig,
    }]);
    let mut envelope_id = [0u8; 16];
    OsRng.fill_bytes(&mut envelope_id);
    let gossip = channel::ChannelGossip::sealed(
        channel_id_bytes,
        envelope_id,
        &channel::content_key(&join_secret),
        reacted_at.max(0) as u64,
        &plain,
        channel::CHANNEL_MSG_TTL_DEFAULT,
        reacted_at,
    );
    permit.send(NetworkCommand::FanoutChannelGossip {
        body: gossip.encode(),
    });
    Ok(())
}

/// Tell the room we are (or have stopped) composing.
///
/// Best effort from end to end. Every check that matters — joined, not banned,
/// chat unlocked, room small enough — runs on the network task against its
/// cached view, so this costs no database read per keystroke; and a full
/// command queue drops the signal rather than waiting, since the next
/// keystroke sends a fresh one and a late one would be wrong.
#[ember_macros::command]
pub async fn send_channel_typing(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    typing: bool,
) -> Result<(), String> {
    require_ember(&state).await?;
    let channel_id = channel_id_bytes(&parse_channel_id(&channel_id)?)?;
    let _ = state
        .network_tx
        .try_send(NetworkCommand::SendChannelTyping { channel_id, typing });
    Ok(())
}

/// Every live reaction tally in a room, so the UI can draw counts in one read
/// rather than a query per bubble.
#[ember_macros::command]
pub async fn get_channel_reactions(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<Vec<ChannelReactionInfo>, String> {
    let channel_id = parse_channel_id(&channel_id)?;
    let mine = hex::encode(state.identity.ed25519_public_key);
    let db = state.db.clone();
    let rows = tokio::task::spawn_blocking(move || db.channel_message_reactions(&channel_id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_reaction_failed", "Failed to load reactions", e))?;
    Ok(tally_channel_reactions(rows, &mine))
}

/// Fold a room's live reaction rows into one tally per line.
///
/// `rows` are `(msg_id, member, reaction)` in the order members reacted, which
/// is the order names are listed in. A code past the curated set belongs to a
/// newer build: it is counted nowhere rather than lumped in with a mark it is
/// not, and a line holding only such reactions gets no tally at all, so it draws
/// exactly as it would with none.
fn tally_channel_reactions(rows: Vec<(String, String, u8)>, mine: &str) -> Vec<ChannelReactionInfo> {
    use std::collections::BTreeMap;
    // Per line, per code: (count, members). BTreeMaps give code order within a
    // line and a stable line order for callers that compare results.
    let mut lines: BTreeMap<String, (u8, BTreeMap<u8, (u32, Vec<String>)>)> = BTreeMap::new();
    for (msg_id, member, reaction) in rows {
        let line = lines
            .entry(msg_id)
            .or_insert_with(|| (channel::REACTION_NONE, BTreeMap::new()));
        let is_mine = member.eq_ignore_ascii_case(mine);
        if is_mine {
            line.0 = reaction;
        }
        if !channel::reaction_is_curated(reaction) {
            continue;
        }
        let (count, members) = line.1.entry(reaction).or_insert_with(|| (0, Vec::new()));
        *count = count.saturating_add(1);
        if is_mine {
            members.insert(0, member);
            members.truncate(REACTION_MEMBERS_SHOWN);
        } else if members.len() < REACTION_MEMBERS_SHOWN {
            members.push(member);
        }
    }
    lines
        .into_iter()
        .filter(|(_, (_, codes))| !codes.is_empty())
        .map(|(msg_id, (mine, codes))| ChannelReactionInfo {
            msg_id,
            reactions: codes
                .into_iter()
                .map(|(reaction, (count, members))| ChannelReactionTally {
                    reaction,
                    count,
                    members,
                })
                .collect(),
            mine,
        })
        .collect()
}

/// Remove one message from this device. Deliberately does not propagate: the
/// protocol has no redaction, so pretending otherwise would be a lie about
/// what every other member still holds.
#[ember_macros::command]
pub async fn delete_channel_message(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    message_id: i64,
) -> Result<(), String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    let removed = tokio::task::spawn_blocking(move || {
        db.delete_channel_message(&channel_id, message_id)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_remove_message_failed", "Could not remove the message", e))?;
    if !removed {
        return Err(coded("channels_message_not_found", "That message no longer exists"));
    }
    Ok(())
}

/// Send a line to a room, optionally as a reply to one already in it.
///
/// `reply_to` is the parent's wire id. It must name a line this device holds
/// in this room: the reference is signed into the text and every member will
/// show it, so it is checked against something real rather than passed through
/// — and a line the sender cannot see is not one they can meaningfully answer.
/// Receivers are not held to this, since a reply can outrun its parent.
#[ember_macros::command]
pub async fn send_channel_message(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    message: String,
    reply_to: Option<String>,
) -> Result<ChannelMessageInfo, String> {
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to send",
        ));
    }
    // Refused rather than cut: a line past the cap used to be truncated to its
    // first 4096 characters and sent as though that were what was typed.
    let sanitized = crate::security::sanitize_outgoing_message_text(&message).ok_or_else(message_too_long)?;
    // A trailer pasted in with copied text would otherwise make this a reply to
    // whatever the copied line answered.
    let cleaned = channel::strip_reply_trailers(&sanitized).to_string();
    let reply_parent = match reply_to.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(parent) => {
            let mut id = [0u8; 16];
            hex::decode_to_slice(parent, &mut id).map_err(|_| {
                coded(
                    "channels_reply_target_invalid",
                    "The message you are replying to is not in this room",
                )
            })?;
            Some(id)
        }
    };
    let wire_text = channel::with_reply_trailer(&cleaned, reply_parent.as_ref());
    // The cap is on the stored text, which a reply's trailer is part of: every
    // receiver refuses a line over 4096 bytes. The v2 text falls back to this
    // one when its own would be longer, so this is the check that holds it.
    if cleaned.is_empty() || wire_text.len() > MAX_CHANNEL_MESSAGE {
        return Err(coded(
            "channels_message_size_invalid",
            "Message must be between 1 and 4096 bytes",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    // `parse_channel_id` has already established this is 16 hex-decodable
    // bytes; the signature below binds the room, so it needs them as bytes.
    let channel_id_bytes: [u8; 16] = hex::decode(&channel_id)
        .ok()
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
        .ok_or_else(|| coded("channels_invite_invalid", "Invalid channel id"))?;
    let db = state.db.clone();
    let id_check = channel_id.clone();
    let row = tokio::task::spawn_blocking(move || db.get_channel(&id_check))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_send_failed", "Could not send", e))?
        .ok_or_else(|| coded("channels_not_found", "Channel not found"))?;
    if !row.in_room_now() {
        return Err(coded(
            "channels_not_in_room",
            "Join this channel before sending",
        ));
    }
    let sender = hex::encode(state.identity.ed25519_public_key);
    if self_banned_from(&state, &row, "channels_send_failed").await? {
        return Err(coded(
            "channels_banned",
            "You are banned from this channel",
        ));
    }
    if row.visibility == CHANNEL_KIND_PRIVATE && row.key_epoch_wanted > row.key_epoch {
        return Err(coded(
            "channels_key_behind",
            "New messages are locked until this device has the current room key",
        ));
    }
    // Before slow mode: in a room nobody but its staff may post in, a wait is
    // not the reason this line cannot go out.
    let refuses = {
        let db = state.db.clone();
        let row = row.clone();
        let our = sender.clone();
        tokio::task::spawn_blocking(move || announce_only_refuses(&db, &row, &our))
            .await
            .unwrap_or(true)
    };
    if refuses {
        return Err(coded(
            "channels_announce_only",
            "Only the owner and moderators can post in this room",
        ));
    }
    // The room's own rule, set by its owner and carried on the signed
    // moderation record. Whoever runs the room is exempt: they are the ones
    // answering questions and posting the notice that made it necessary.
    let slow_secs = row.slow_mode_secs.clamp(0, u16::MAX as i64);
    if slow_secs > 0 && !row.is_owner && !you_are_moderator(&state, &row.channel_id).await {
        let db_last = state.db.clone();
        let id_last = channel_id.clone();
        let last_sent =
            tokio::task::spawn_blocking(move || db_last.last_sent_channel_message_at(&id_last))
                .await
                .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
                .map_err(|e| coded_ctx("channels_send_failed", "Could not send", e))?;
        // A stamp ahead of the clock is not evidence of a recent send, it is a
        // clock that has moved backwards under us — an NTP correction, or a
        // device that booted with a bad RTC. Clamping it to now reads that as
        // "long enough ago"; the previous floor only fixed the number shown in
        // the error, so the send itself stayed refused for as long as the skew
        // lasted, which could be days.
        let now_ts = chrono::Utc::now().timestamp();
        let last_sent = last_sent.min(now_ts);
        let waited = now_ts.saturating_sub(last_sent).max(0);
        if last_sent > 0 && waited < slow_secs {
            // The remaining wait rather than the room's setting, carried as
            // context so the translated framing can interpolate it: what the
            // sender needs is how long until they can post, and a bare "30
            // seconds" one second after a send reads as a full reset.
            let remaining = slow_secs - waited;
            return Err(coded_ctx(
                "channels_slow_mode",
                format!("Slow mode is on in this room. Try again in {remaining}s."),
                remaining,
            ));
        }
    }
    // Ahead of the rate budget below, like every other refusal. Looked up by
    // this room's id, so a line from another room — even one this device holds
    // — is refused too.
    let reply_to_hex = reply_parent.map(hex::encode);
    let reply = reply_lookup_for(&state, &channel_id, reply_to_hex.as_deref()).await;
    if reply_to_hex.is_some() && reply.parent.is_none() {
        return Err(coded(
            "channels_reply_target_invalid",
            "The message you are replying to is not in this room",
        ));
    }
    // Our own ceiling, which no room turns off. Checked last so a message
    // refused for any reason above does not spend budget.
    if !local_send_allowed(&channel_id) {
        return Err(coded(
            "channels_send_too_fast",
            "You are sending faster than this room accepts. Wait a moment and try again.",
        ));
    }
    let join_secret = join_secret_for_channel(&state, &row).await.ok_or_else(|| {
        refund_local_send(&channel_id);
        coded(
            "channels_send_failed",
            "This device has no key for this channel",
        )
    })?;
    let sender_pk = state.identity.ed25519_public_key;
    let sent_at = chrono::Utc::now().timestamp();
    let msg_id = channel::new_chat_msg_id(&channel_id_bytes, &sender_pk, sent_at);
    // The v2 frame keeps the emoji joiners the legacy text has to strip.
    let v2_text = channel::chat_v2_outgoing_text(&message, &cleaned, reply_parent.as_ref());
    let Some(line) = channel::outgoing_chat_line(
        &crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key),
        &channel_id_bytes,
        &msg_id,
        sent_at,
        &v2_text,
        reply_parent.as_ref(),
    ) else {
        refund_local_send(&channel_id);
        return Err(coded(
            "channels_message_size_invalid",
            "Message must be between 1 and 4096 bytes",
        ));
    };
    let key = channel::content_key(&join_secret);
    let frame = match chat_gossip_frame(channel_id_bytes, &key, &sender_pk, &line) {
        Ok(frame) => frame,
        Err(e) => {
            refund_local_send(&channel_id);
            return Err(e);
        }
    };
    // Stored before it is flooded, which is the order the edit path already
    // uses. The other way round, a failed insert left the line on every peer's
    // disk and on none of ours: the user was told the send failed, and the retry
    // minted a fresh `msg_id` — so the room saw the same sentence twice, with no
    // duplicate filter able to tell. Refusing to send something we could not
    // keep makes "failed" mean what it says, and leaves the retry clean.
    let db = state.db.clone();
    let id = channel_id.clone();
    let sender2 = sender.clone();
    // Stored as signed, trailer and all, so a catch-up re-serves the same
    // bytes: the v2 text, and beside it the frame and its signature. There is
    // no legacy frame (15), so no signature of one.
    let text = line.stored_text.clone();
    let msg_id_hex = hex::encode(msg_id);
    let v2_frame = line.v2.clone();
    let row_id = tokio::task::spawn_blocking(move || {
        let row_id = db.insert_channel_message_with(
            &id,
            &sender2,
            "sent",
            &text,
            &msg_id_hex,
            sent_at,
            "",
            true,
            Some(&v2_frame),
        )?;
        // Queued until the flood finds somebody. The network task flips it to
        // delivered on the same tick in the ordinary case, and to failed when
        // the ten-minute retry gives up — which is the state that used to be
        // invisible, leaving a line nobody received looking sent.
        let _ = db.set_channel_delivery(&id, &msg_id_hex, crate::storage::database::CHAT_QUEUED);
        // We are present: keep our own last_seen in step with the line, so
        // gossip-neighbor freshness and the empty-room poll do not treat a
        // talking member as gone until the next DHT announce.
        let _ = db.touch_channel_member_last_seen(&id, &sender2, sent_at);
        Ok::<_, anyhow::Error>(row_id)
    })
    .await
    .map_err(|e| {
        refund_local_send(&channel_id);
        coded_ctx("channels_task_error", "Task error", e)
    })?
    .map_err(|e| {
        refund_local_send(&channel_id);
        coded_ctx("channels_send_failed", "Could not send", e)
    })?;

    if let Err(e) = state
        .network_tx
        .try_send(NetworkCommand::FanoutChannelChat { bodies: vec![frame] })
    {
        // Take the row back out. A line nobody was sent is not history, and
        // leaving it would show the sender a transcript the room does not have —
        // with no resend, because a channel send never leaves a row to retry.
        let db = state.db.clone();
        let id = channel_id.clone();
        // If the take-back itself fails the sender keeps a line the room never
        // received, and there is no resend to reconcile it — worth a log even
        // though the send is already being reported as failed.
        match tokio::task::spawn_blocking(move || db.delete_channel_message(&id, row_id)).await {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::error!(
                channel_id = %channel_id,
                %error,
                "undelivered channel message left in the local transcript"
            ),
            Err(error) => tracing::error!(
                channel_id = %channel_id,
                %error,
                "undelivered channel message left in the local transcript: task did not run"
            ),
        }
        refund_local_send(&channel_id);
        return Err(coded_ctx("network_busy", "Network busy", e));
    }

    Ok(ChannelMessageInfo {
        id: row_id,
        reply_to_me: reply_parent_is_mine(reply.parent.as_ref(), &sender),
        sender_pubkey: sender,
        direction: "sent".into(),
        message: v2_text,
        timestamp: sent_at,
        read: true,
        edited_at: 0,
        msg_id: hex::encode(msg_id),
        delivery: channel_delivery_label(crate::storage::database::CHAT_QUEUED),
        reply_to: reply_to_hex,
        reply_parent: reply.parent,
        reply_parent_deleted: reply.deleted,
    })
}

#[ember_macros::command]
pub async fn mark_channel_messages_read(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<(), String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    let id = channel_id.clone();
    let up_to = tokio::task::spawn_blocking(move || db.mark_channel_messages_read(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_read_failed", "Could not mark read", e))?;
    // Every window and browser tab counts unread for itself. A line past
    // `up_to` was stored since, and its badge must stand.
    let _ = app.emit(
        "ember:channel-marked-read",
        serde_json::json!({ "channel_id": channel_id, "up_to": up_to }),
    );
    Ok(())
}

/// The line left half-typed in a room, kept across restarts.
#[ember_macros::command]
pub async fn get_channel_draft(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<String, String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || db.load_channel_draft(&channel_id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_messages_failed", "Failed to load draft", e))
}

/// Keep a room's draft, or drop it when `text` is empty.
#[ember_macros::command]
pub async fn set_channel_draft(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    text: String,
) -> Result<(), String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || {
        // A save still on its way when the room was forgotten would otherwise
        // leave a draft behind that nothing ever deletes.
        let present = db.get_channel(&channel_id)?.is_some_and(|row| !row.deleted);
        let text = if present { text } else { String::new() };
        db.save_channel_draft(&channel_id, &text)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_messages_failed", "Failed to save draft", e))
}

struct OwnedChannel {
    row: StoredChannel,
    ident: ChannelIdentity,
    channel_id: [u8; 16],
}

async fn load_owned_channel(
    state: &AppState,
    channel_id: &str,
) -> Result<OwnedChannel, String> {
    load_owned_channel_as(state, channel_id, false).await
}

/// [`load_owned_channel`], and with `even_recovering` also for a recovered room
/// still waiting on its current key. Every owner tool but deleting the room
/// signs something that names the room's key, and until the key is back it
/// would name an older one; deleting is left open so a room whose key never
/// comes back can still be got rid of.
async fn load_owned_channel_as(
    state: &AppState,
    channel_id: &str,
    even_recovering: bool,
) -> Result<OwnedChannel, String> {
    let db = state.db.clone();
    let id = channel_id.to_string();
    let (row, seed, recovering) = tokio::task::spawn_blocking(move || {
        let row = db.get_channel(&id)?;
        let seed = db.load_channel_owner_seed(&id)?;
        let recovering = db.channel_owner_key_pending(&id)?.is_some()
            || crate::network::channel_membership::room_being_restored(&id);
        Ok::<_, anyhow::Error>((row, seed, recovering))
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load channel", e))?;
    let row = row.ok_or_else(|| coded("channels_not_found", "Channel not found"))?;
    // A room the owner destroyed keeps its row only so it cannot be walked
    // back into. Every owner tool would otherwise still sign for it: a fresh
    // moderation record, a new room key, a directory entry putting it back in
    // Discover.
    if row.deleted {
        return Err(coded("channels_not_found", "Channel not found"));
    }
    // Deliberately no ban check: everything below requires ownership, and
    // `self_banned_from` exempts an owner, so a ban here could only ever be a
    // moderator's gossip or a stale row locking the owner out of the very
    // tools needed to undo it.
    if !row.is_owner {
        return Err(coded(
            "channels_not_owner",
            "Only the channel owner can do that",
        ));
    }
    let seed = seed.ok_or_else(|| {
        coded(
            "channels_not_owner",
            "Only the channel owner can do that",
        )
    })?;
    if recovering && !even_recovering {
        return Err(coded(
            "channels_owner_key_pending",
            "This room's key is still being restored to this device. Try again in a moment.",
        ));
    }
    let ident = ChannelIdentity::from_seed(&seed);
    let Ok(id_bytes) = hex::decode(&row.channel_id) else {
        return Err(coded("channels_not_found", "Channel not found"));
    };
    let Ok(channel_id) = <[u8; 16]>::try_from(id_bytes) else {
        return Err(coded("channels_not_found", "Channel not found"));
    };
    if ident.channel_id != channel_id {
        return Err(coded(
            "channels_moderation_failed",
            "Stored channel key does not match this room",
        ));
    }
    Ok(OwnedChannel {
        row,
        ident,
        channel_id,
    })
}

/// Serialises the whole read-modify-write behind every owner moderation
/// command.
///
/// `load_banned_pubkeys` / `load_moderator_pubkeys` read the current lists, the
/// caller mutates them in memory, and `commit_channel_moderation` writes a
/// fresh signed snapshot of the result. Two of those interleaved both build
/// from the same base and the later one silently discards the earlier's change,
/// so the whole sequence has to be exclusive — a lock inside the commit alone
/// would be too late.
///
/// One global gate rather than one per room: these are human-paced actions, and
/// the bookkeeping for per-channel locks buys nothing at this rate. It is held
/// across the DHT publish too, which is bounded by that call's own timeout.
static MODERATION_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();

/// The longest line, in UTF-8 bytes of its text, whose sealed v2 frame fits
/// [`channel::RELAYABLE_GOSSIP_MAX_BYTES`]: past it, [`chat_gossip_frame`]
/// refuses the line. A reply's reference ([`channel::CHAT_V2_REPLY_BYTES`])
/// comes out of the same room.
///
/// The frame adds the same overhead whatever the text says, and it keeps the
/// text's emoji joiners, so this is measured on the text as typed. The send
/// path measures the frame itself; this is the number the frontend holds
/// (`CHANNEL_LINE_MAX_TEXT_BYTES` in `src/lib/api/channels.ts`). It was the
/// legacy frame's, 3728, while 1.7.5 to 1.7.8 sent that frame first.
#[cfg(test)]
const CHANNEL_LINE_MAX_TEXT_BYTES: usize = 3704;
/// [`CHANNEL_LINE_MAX_TEXT_BYTES`] for a revision, whose frame also carries
/// the line's original time. A revised reply keeps its reference, so it too
/// leaves [`channel::CHAT_V2_REPLY_BYTES`] less.
#[cfg(test)]
const CHANNEL_EDIT_MAX_TEXT_BYTES: usize = 3693;

/// The sealed frame of one outgoing line or revision, its v2 frame, under the
/// envelope id and time it was signed with.
///
/// A sealed frame has to fit one datagram inside the overlay relay envelope a
/// firewalled member's copy goes in ([`channel::RELAYABLE_GOSSIP_MAX_BYTES`]),
/// which a text near the 4096-byte cap does not. A line whose frame does not
/// fit is refused, before the callers store anything, rather than kept here
/// and delivered nowhere.
fn chat_gossip_frame(
    channel_id: [u8; 16],
    key: &[u8; 32],
    sender: &[u8; 32],
    chat: &channel::OutgoingChat,
) -> Result<Vec<u8>, String> {
    let at = chat.v2.signed_at;
    let frame = channel::ChannelGossip::sealed(
        channel_id,
        chat.v2.frame_id,
        key,
        at.max(0) as u64,
        &chat.v2.plain(sender),
        channel::CHANNEL_MSG_TTL_DEFAULT,
        at,
    )
    .encode();
    if frame.len() > channel::RELAYABLE_GOSSIP_MAX_BYTES {
        return Err(coded(
            "channels_message_too_long_to_send",
            "This message is too long to send to a room. Shorten it and try again.",
        ));
    }
    Ok(frame)
}

/// Our own outbound chat times, per room, for [`LOCAL_SEND_PER_MINUTE`].
///
/// Session-scoped on purpose. A restart is not a loophole that matters here:
/// the point is to stop a runaway loop or a wall of pasted lines, and both
/// happen inside one session. Slow mode reads its last-send time from the
/// database instead, because that one is a rule the room agreed to and has to
/// survive a relaunch.
type SendTimes = std::collections::HashMap<String, std::collections::VecDeque<Instant>>;
static LOCAL_SEND_TIMES: std::sync::OnceLock<std::sync::Mutex<SendTimes>> =
    std::sync::OnceLock::new();

/// Whether this room has room left in its per-minute budget. Records the send
/// when it does.
fn local_send_allowed(channel_id: &str) -> bool {
    let cell = LOCAL_SEND_TIMES.get_or_init(|| std::sync::Mutex::new(SendTimes::new()));
    // A poisoned lock means an earlier caller panicked mid-update. The window
    // is a throttle, not a ledger, so recovering and carrying on is better than
    // making every later send panic too.
    let mut map = cell.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let window = Duration::from_secs(60);
    // Rooms nobody has spoken in for a minute keep no state, so this holds the
    // few being talked in rather than every room ever opened.
    map.retain(|_, times| {
        times
            .back()
            .is_some_and(|t| now.saturating_duration_since(*t) <= window)
    });
    let times = map.entry(channel_id.to_string()).or_default();
    channel::rate_window_allow(times, now, window, LOCAL_SEND_PER_MINUTE)
}

/// Hand back the slot a send took when the send did not happen.
///
/// The budget exists to bound what we put on the mesh, so a message that never
/// reached it should not count against the next one. Without this a run of
/// failures — a busy network queue, a write error — spends the whole minute's
/// allowance and then locks the user out of a room they have said nothing in.
fn refund_local_send(channel_id: &str) {
    let Some(cell) = LOCAL_SEND_TIMES.get() else {
        return;
    };
    let mut map = cell.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(times) = map.get_mut(channel_id) {
        times.pop_back();
    }
}

fn moderation_lock() -> &'static tokio::sync::Mutex<()> {
    MODERATION_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

async fn commit_channel_moderation(
    state: &AppState,
    owned: &OwnedChannel,
    topic: &str,
    welcome: &str,
    bans: &[[u8; 32]],
    mods: &[[u8; 32]],
) -> Result<(), String> {
    commit_channel_moderation_with(state, owned, topic, welcome, bans, mods, &[], PinFit::Shed).await
}

/// [`commit_channel_moderation`] for an edit that lifts `lifted`'s ban.
#[allow(clippy::too_many_arguments)]
async fn commit_channel_unban(
    state: &AppState,
    owned: &OwnedChannel,
    topic: &str,
    welcome: &str,
    bans: &[[u8; 32]],
    mods: &[[u8; 32]],
    lifted: [u8; 32],
) -> Result<(), String> {
    commit_channel_moderation_with(state, owned, topic, welcome, bans, mods, &[lifted], PinFit::Shed).await
}

/// What a commit does with pins the record has no room for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PinFit {
    /// Drop the oldest. Every edit but a pin: a ban or a welcome must never be
    /// refused because of a pin, which is the least of what the snapshot holds.
    Shed,
    /// Refuse the commit. The owner pinning a message asked for exactly that
    /// pin, and shedding it — or an older one they did not choose — would
    /// report success for something other than what they did.
    Require,
}

/// The tail an owner commit of `owned` publishes, before any pin is shed.
///
/// Everything comes from `owned.row` except what another path may have moved
/// under it, so a caller that commits a change in memory — a rename, a policy
/// flag — publishes exactly that change.
async fn owner_moderation_tail(state: &AppState, owned: &OwnedChannel) -> ModerationTail {
    // We are the owner on this path, so our identity is what every member needs
    // in order to refuse a moderator's ban aimed at us, and our epoch is how
    // they tell they are behind and go looking for the key sealed to them.
    let our_pk = state.identity.ed25519_public_key;
    // Re-read rather than trusting `owned.row`: a ban rotates the key before
    // committing, so the snapshot in hand is one epoch stale and members would
    // never learn to go looking for the new one.
    let (live_epoch, removed_pins, name_unconfirmed) = {
        let db = state.db.clone();
        let id = owned.row.channel_id.clone();
        let pins = owned.row.pinned_msg_ids.clone();
        // Held back if it cannot be read: a stand-in name signed into the
        // snapshot would rename the room for every member.
        let fallback = (owned.row.key_epoch.max(owned.row.key_epoch_wanted), Vec::new(), true);
        tokio::task::spawn_blocking(move || {
            let row = db.get_channel_lite(&id).ok().flatten()?;
            // A pin this device has removed is pruned here, which is the
            // owner's next commit of any kind.
            let removed = db.channel_messages_removed(&id, &pins).unwrap_or_default();
            let unconfirmed = db.channel_name_unconfirmed(&id).unwrap_or(true);
            // The room's newest epoch, as the owner pass announces it: another
            // device of ours may have rotated past the one held here.
            Some((row.key_epoch.max(row.key_epoch_wanted), removed, unconfirmed))
        })
        .await
        .ok()
        .flatten()
        .unwrap_or(fallback)
    };
    let pinned_msg_ids = owned
        .row
        .pinned_msg_id_bytes()
        .into_iter()
        .filter(|id| !removed_pins.contains(&hex::encode(id)))
        .collect::<Vec<_>>();
    ModerationTail {
        owner_pubkey: Some(our_pk),
        key_epoch: Some(live_epoch.max(0) as u64),
        // Always written, zeros when there is no nominee: that is what lets an
        // owner withdraw one. Leaving it absent would truncate the field, which
        // members read as "no opinion" and would go on honouring the old name.
        successor_nominee: Some(
            hex::decode(&owned.row.successor_nominee)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .unwrap_or([0u8; 32]),
        ),
        claim_after_days: Some(owned.row.claim_after_days.clamp(0, u16::MAX as i64) as u16),
        // Always written for the same reason as the nominee: the snapshot is a
        // whole replacement, so an absent field would read as "no opinion" and
        // let members go on inviting after the owner turned it off.
        invites_owner_only: Some(owned.row.invites_owner_only),
        // Absent rather than zero when off, so a room that never uses slow mode
        // publishes a tail byte-identical to the one builds without the field
        // expect. See `ModerationTail::slow_mode_secs`.
        slow_mode_secs: match owned.row.slow_mode_secs.clamp(0, u16::MAX as i64) as u16 {
            0 => None,
            secs => Some(secs),
        },
        // On every snapshot, as the owner loop's republish carries it: it is
        // where a device restored from a backup learns the room's name, and
        // two snapshots that differ in it would fit different pins. Taken from
        // the row in hand, which the rename path fills with the new name before
        // committing. Held back only while the name is a recovery's stand-in;
        // a rename commits the real one before that marker is cleared, so the
        // rename itself carries it.
        room_name: (!name_unconfirmed || owned.row.renamed_at > 0).then(|| owned.row.name.clone()),
        // Absent when off, like slow mode, so a room that never uses either
        // keeps publishing the tail it always has.
        announce_only: owned.row.announce_only.then_some(true),
        pinned_msg_ids,
        language: crate::network::ember::dht::publish::channel_language(&owned.row.language),
    }
}

/// Refuse an owner snapshot of `owned` that does not make one whole record
/// with `tail`, its pins already fitted.
///
/// The `fits` check catches the commoner case, where the record would publish
/// but the encoder would quietly drop entries past the cap, so the room would
/// go on believing it had banned someone it had not.
fn owner_snapshot_fits(
    owned: &OwnedChannel,
    topic: &str,
    welcome: &str,
    bans: &[[u8; 32]],
    mods: &[[u8; 32]],
    tail: &ModerationTail,
) -> Result<(), String> {
    let fits = crate::network::ember::dht::publish::moderation_snapshot_fits(topic, welcome, bans, mods, tail)
        && SignedRecord::channel_moderation(
            topic,
            welcome,
            bans,
            mods,
            tail,
            owned.channel_id,
            owned.ident.pubkey,
            owned.row.visibility == CHANNEL_KIND_PRIVATE,
            &owned.ident.signing_key,
        )
        .is_some();
    if !fits {
        return Err(coded(
            "channels_moderation_too_large",
            "This change does not fit in one published record. Shorten the welcome \
             message, or remove some bans or moderators.",
        ));
    }
    Ok(())
}

/// Whether `tail`'s pins all fit a record for this snapshot.
fn owner_pins_fit(
    topic: &str,
    welcome: &str,
    bans: &[[u8; 32]],
    mods: &[[u8; 32]],
    tail: &ModerationTail,
) -> bool {
    crate::network::ember::dht::publish::moderation_pin_capacity(topic, welcome, bans, mods, tail)
        >= tail.pinned_msg_ids.len()
}

/// Refuse an owner edit while the room waits for a claim lookup
/// ([`crate::network::channel_membership::owner_edit_waits_for_claims`]), or
/// for a recent answered look at its snapshot
/// ([`crate::network::channel_membership::owner_edit_waits_for_first_read`]),
/// which one that `rotates` the key waits for however long it takes
/// ([`crate::network::channel_membership::owner_rotation_waits_for_first_read`]).
/// Every commit of an owner snapshot comes through here, not only the UI's.
async fn refuse_owner_edit_during_return(state: &AppState, channel_id: &str, rotates: bool) -> Result<(), String> {
    let db = state.db.clone();
    let id = channel_id.to_string();
    let waits = tokio::task::spawn_blocking(move || {
        crate::network::channel_membership::owner_edit_waits_for_claims(
            &db,
            &id,
            chrono::Utc::now().timestamp(),
        )
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?;
    if waits {
        return Err(coded(
            "channels_owner_return_pending",
            "Ember is checking whether this room was taken over while you were away. \
             Try again in a few minutes.",
        ));
    }
    crate::network::channel_membership::wait_for_unwritten_read(channel_id).await;
    let now = chrono::Utc::now().timestamp();
    let unread = if rotates {
        crate::network::channel_membership::owner_rotation_waits_for_first_read(channel_id, now)
    } else {
        crate::network::channel_membership::owner_edit_waits_for_first_read(channel_id, now)
    };
    if unread {
        return Err(coded(
            "channels_owner_reading",
            "Ember is still loading this room's latest state from the network. Try again in a moment.",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn commit_channel_moderation_with(
    state: &AppState,
    owned: &OwnedChannel,
    topic: &str,
    welcome: &str,
    bans: &[[u8; 32]],
    mods: &[[u8; 32]],
    lifting: &[[u8; 32]],
    pin_fit: PinFit,
) -> Result<(), String> {
    refuse_owner_edit_during_return(state, &owned.row.channel_id, false).await?;
    // A moderator's ban arrives on the network task, which this lock does not
    // hold back, so one can land after `bans` was read. A snapshot without it
    // would lift it for the whole room; it is taken in and the edit made again.
    let mut bans = bans.to_vec();
    for _ in 0..UNSEEN_BAN_TRIES {
        let unseen =
            try_commit_channel_moderation(state, owned, topic, welcome, &bans, mods, lifting, pin_fit).await?;
        if unseen.is_empty() {
            return Ok(());
        }
        bans.extend(unseen);
        if bans.len() > CHANNEL_BAN_LIST_MAX {
            return Err(coded_ctx(
                "channels_ban_list_full",
                format!("Ban list is full (max {CHANNEL_BAN_LIST_MAX})"),
                CHANNEL_BAN_LIST_MAX,
            ));
        }
    }
    Err(coded(
        "channels_owner_reading",
        "This room's bans are changing right now. Try again in a moment.",
    ))
}

/// How often an owner edit is made again for bans that landed while it was.
const UNSEEN_BAN_TRIES: usize = 4;

/// Make the edit of [`commit_channel_moderation_with`] once. Returns the bans
/// in force that neither `bans` nor `lifting` names, in which case nothing was
/// changed; none when the edit was made.
#[allow(clippy::too_many_arguments)]
async fn try_commit_channel_moderation(
    state: &AppState,
    owned: &OwnedChannel,
    topic: &str,
    welcome: &str,
    bans: &[[u8; 32]],
    mods: &[[u8; 32]],
    lifting: &[[u8; 32]],
    pin_fit: PinFit,
) -> Result<Vec<[u8; 32]>, String> {
    let private = owned.row.visibility == CHANNEL_KIND_PRIVATE;
    let our_pk = state.identity.ed25519_public_key;
    let tail = owner_moderation_tail(state, owned).await;
    if pin_fit == PinFit::Require && !owner_pins_fit(topic, welcome, bans, mods, &tail) {
        return Err(coded(
            "channels_pins_no_room",
            "This room's published settings have no space for another pin. Unpin a \
             message, shorten the welcome message, or remove a ban.",
        ));
    }
    // What the record will carry, and so what this device stores: the owner's
    // pin bar should show what members will see, not a pin that was shed.
    let tail = crate::network::ember::dht::publish::fit_moderation_pins(
        topic, welcome, bans, mods, &tail,
    );
    // Refuse before touching the database. A moderation record is a full
    // snapshot, so one the network will not accept does not leave the previous
    // state standing — the last good copy simply expires, taking the topic,
    // welcome, both lists, the owner key, the key epoch and any successor
    // nomination with it. Reporting the edit as applied while that happens is
    // the worst of both.
    owner_snapshot_fits(owned, topic, welcome, bans, mods, &tail)?;
    let tail_nominee = tail.successor_nominee;
    let tail_days = tail.claim_after_days;
    let tail_epoch = tail.key_epoch;
    let tail_owner_only = tail.invites_owner_only;
    let tail_slow_mode = tail.slow_mode_secs;
    let tail_announce = tail.announce_only == Some(true);
    let tail_pins = tail.pinned_msg_ids.clone();
    let tail_language = tail.language;
    let db = state.db.clone();
    let id = owned.row.channel_id.clone();
    let topic_s = topic.to_string();
    let welcome_s = welcome.to_string();
    let bans_v = bans.to_vec();
    let mods_v = mods.to_vec();
    let lifting_v = lifting.to_vec();
    let committed = tokio::task::spawn_blocking(move || {
        db.commit_owner_channel_edit(
            &id,
            &crate::storage::database::ModerationSnapshot {
                topic: &topic_s,
                welcome: &welcome_s,
                banned_pubkeys: &bans_v,
                moderator_pubkeys: &mods_v,
                owner_pubkey: Some(&our_pk),
                successor_nominee: tail_nominee.as_ref(),
                claim_after_days: tail_days,
                key_epoch: tail_epoch,
                invites_owner_only: tail_owner_only,
                slow_mode_secs: tail_slow_mode,
            },
            // In the same write, and before the record is queued, like the
            // rest of the snapshot: a failed write is an edit that did not
            // happen rather than one that reaches the room while this device
            // forgets it.
            &crate::storage::database::OwnerRoomPolicy {
                announce_only: tail_announce,
                pinned_msg_ids: &tail_pins,
                language: tail_language,
            },
            &lifting_v,
            chrono::Utc::now().timestamp(),
        )
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to save room info", e))?;
    let stamp = match committed {
        OwnerEditCommit::Stamped(stamp) => stamp,
        OwnerEditCommit::UnseenBans(unseen) => return Ok(unseen),
        OwnerEditCommit::NoRoom => return Err(coded("channels_not_found", "Channel not found")),
    };
    // Signed again at the stamp the edit was stored under. Nothing about the
    // size depends on it, so this fits exactly as the check above found.
    let Some(record) = SignedRecord::channel_moderation_at(
        topic,
        welcome,
        bans,
        mods,
        &tail,
        owned.channel_id,
        owned.ident.pubkey,
        private,
        &owned.ident.signing_key,
        stamp,
    ) else {
        return Ok(Vec::new());
    };
    // So a snapshot another device of ours signs in the same second is ordered
    // against this one as members order the two.
    {
        let db = state.db.clone();
        let id = owned.row.channel_id.clone();
        let signature = record.signature;
        let _ = tokio::task::spawn_blocking(move || db.note_owner_snapshot_signed(&id, stamp, &signature)).await;
    }
    // Queued, not awaited. The rows above are already committed and the owner's
    // periodic republish (`maybe_republish_channel_moderation`) rebuilds this
    // record from them, so the STORE result was never acted on — only logged.
    // Waiting for it cost up to DEFAULT_FIND_TIMEOUT_MS while holding
    // MODERATION_LOCK, which stalls owner actions in every other room too.
    if let Err(e) = queue_owner_snapshot(state, record) {
        tracing::warn!(
            channel_id = %owned.row.channel_id,
            error = %e,
            "channel moderation saved locally but not published; other members \
             keep the previous record until the next owner republish"
        );
    }
    Ok(Vec::new())
}

async fn load_banned_pubkeys(
    state: &AppState,
    channel_id: &str,
) -> Result<Vec<[u8; 32]>, String> {
    let db = state.db.clone();
    let id = channel_id.to_string();
    let ours = state.identity.ed25519_public_key;
    let mut bans = tokio::task::spawn_blocking(move || db.list_banned_channel_pubkeys(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load bans", e))?;
    // Every caller is an owner-only path, so a row banning us can only be
    // moderator gossip or a stale snapshot. Signing it into the record we
    // publish would promote that to an owner-signed ban the whole room honours,
    // and would keep re-signing it forever. Dropping it here also clears the
    // stale row, since `commit_channel_moderation` applies this same list
    // locally.
    bans.retain(|pk| pk != &ours);
    Ok(bans)
}

async fn load_moderator_pubkeys(
    state: &AppState,
    channel_id: &str,
) -> Result<Vec<[u8; 32]>, String> {
    let db = state.db.clone();
    let id = channel_id.to_string();
    tokio::task::spawn_blocking(move || db.list_moderator_channel_pubkeys(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load moderators", e))
}

async fn channel_info_from_id(state: &AppState, channel_id: &str) -> Result<ChannelInfo, String> {
    let our_pk = hex::encode(state.identity.ed25519_public_key);
    let db = state.db.clone();
    let id = channel_id.to_string();
    let our = our_pk.clone();
    let (row, you_are_banned, you_are_moderator, newer) = tokio::task::spawn_blocking(move || {
        let row = db.get_channel(&id)?;
        let owned = row.as_ref().is_some_and(|r| r.is_owner);
        let banned = !owned && db.channel_member_is_banned(&id, &our)?;
        let moderator = db.channel_member_is_moderator(&id, &our)?;
        let newer = db.channel_newer_status(&id).unwrap_or_default();
        Ok::<_, anyhow::Error>((row, banned, moderator, newer))
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load channel", e))?;
    let row = row.ok_or_else(|| coded("channels_not_found", "Channel not found"))?;
    let moderation_updated_at = row.moderation_updated_at;
    let moderation_checked_at = row.moderation_checked_at;
    Ok(
        ChannelInfo::from_stored(row, you_are_banned, you_are_moderator)
            .with_viewer(&our_pk, moderation_updated_at, moderation_checked_at)
            .with_newer(newer),
    )
}

/// The user has seen that some of a room's lines need a newer Ember. Returns
/// the room as it reads now.
#[ember_macros::command]
pub async fn dismiss_channel_newer_lines(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<ChannelInfo, String> {
    let channel_id = channel_id.trim().to_ascii_lowercase();
    if channel_id.len() != 32 || hex::decode(&channel_id).is_err() {
        return Err(coded("channels_not_found", "Channel not found"));
    }
    let db = state.db.clone();
    let id = channel_id.clone();
    tokio::task::spawn_blocking(move || db.dismiss_channel_newer_lines(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load channel", e))?;
    channel_info_from_id(&state, &channel_id).await
}

pub(crate) async fn load_joined_channel(
    state: &AppState,
    channel_id: &str,
) -> Result<StoredChannel, String> {
    let db = state.db.clone();
    let id = channel_id.to_string();
    let row = tokio::task::spawn_blocking(move || db.get_channel(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load channel", e))?
        .ok_or_else(|| coded("channels_not_found", "Channel not found"))?;
    if !row.in_room_now() {
        return Err(coded(
            "channels_not_in_room",
            "Join this channel first",
        ));
    }
    Ok(row)
}

/// Whether an announcement-only room stops this device starting a new line.
///
/// The owner and the moderators the owner's snapshot names may post; nobody
/// else. Enforced here, by the sender, and nowhere on receipt — see
/// `ModerationTail::announce_only` for why a receiver cannot judge it without
/// splitting the room. Edits and reactions are not new lines and stay open.
/// A moderator lookup that fails reads as "not one", like slow mode's.
fn announce_only_refuses(db: &Database, row: &StoredChannel, our_pubkey_hex: &str) -> bool {
    if !row.announce_only || row.is_owner {
        return false;
    }
    !db.channel_member_is_moderator(&row.channel_id, our_pubkey_hex)
        .unwrap_or(false)
}

/// Whether this device holds moderator rights in a room. Used to exempt the
/// people running it from slow mode; a lookup failure reads as "not one", so
/// the limit applies rather than being skipped on an error.
async fn you_are_moderator(state: &AppState, channel_id: &str) -> bool {
    let db = state.db.clone();
    let id = channel_id.to_string();
    let our_pk = hex::encode(state.identity.ed25519_public_key);
    tokio::task::spawn_blocking(move || db.channel_member_is_moderator(&id, &our_pk))
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or(false)
}

/// Whether *we* are barred from taking part in this room.
///
/// Ownership wins over the ban list, always. A ban is only legitimate because
/// the owner's signed moderation record says so, and moderator ban gossip
/// cannot exclude the owner because nothing on the wire identifies which pubkey
/// owns a room — only our own `is_owner` flag does. Honouring a ban against
/// ourselves in a room we own therefore let a moderator we appointed silence us
/// and strip the moderation tools needed to undo it.
///
/// `fail_code` lets the caller keep its own translated framing.
pub(crate) async fn self_banned_from(
    state: &AppState,
    row: &StoredChannel,
    fail_code: &'static str,
) -> Result<bool, String> {
    if row.is_owner {
        return Ok(false);
    }
    let db = state.db.clone();
    let id = row.channel_id.clone();
    let our_pk = hex::encode(state.identity.ed25519_public_key);
    tokio::task::spawn_blocking(move || db.channel_member_is_banned(&id, &our_pk))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx(fail_code, "Could not check your membership", e))
}

/// Whether this room's owner looks reachable right now.
///
/// Presence is the only owner-liveness signal a member holds that moves on a
/// useful timescale: `moderation_updated_at` only advances every
/// `MODERATION_REPUBLISH_SECS`, which is six hours, so it answers "has an owner
/// at all" rather than "is the owner here". Anyone seen within two republish
/// intervals counts, unless they signed off since
/// ([`channel_presence::may_be_there`]). The roster also draws a member it was
/// hearing as offline after a few minutes' silence, which is fit for a dot and
/// not for this: a ban refused while the owner is there leaves the room with
/// nothing the moderator can do about it.
///
/// A proxy, not proof: a present owner can still miss a gossip frame if no path
/// of Noise sessions carries it to them. That direction is the safe one — the
/// ban is recorded, and `mark_channel_rotate_pending` is on disk, so the work
/// is late rather than lost. The unsafe direction is the one this rules out.
///
/// False when no owner-signed moderation record has ever been applied here
/// (`owner_pubkey` empty) or the owner has no roster row at all: both mean this
/// device has no evidence the owner is present, and absence of evidence has to
/// read as absent for the caller's refusal to be worth anything.
///
/// Second, whether the roster shows them as here: sooner to call them gone,
/// which suits a warning and not a refusal.
async fn owner_standing(state: &AppState, row: &StoredChannel) -> (bool, bool) {
    const ABSENT: (bool, bool) = (false, false);
    if row.owner_pubkey.is_empty() {
        return ABSENT;
    }
    let db = state.db.clone();
    let id = row.channel_id.clone();
    let Ok(Ok(members)) = tokio::task::spawn_blocking(move || db.list_channel_members(&id)).await
    else {
        return ABSENT;
    };
    let Ok(channel_id) = channel_id_bytes(&row.channel_id) else {
        return ABSENT;
    };
    let marks = channel_presence::marks().lock().room(&channel_id);
    let now = chrono::Utc::now().timestamp();
    members
        .iter()
        .find(|member| member.member_pubkey.eq_ignore_ascii_case(&row.owner_pubkey))
        .map_or(ABSENT, |owner| {
            let may_be_there = channel_presence::may_be_there(owner.last_seen, marks.mark_hex(&owner.member_pubkey), now);
            let shown = marks.presence_hex(&owner.member_pubkey, owner.last_seen, now);
            (may_be_there, shown != channel_presence::MemberPresence::Offline)
        })
}

async fn moderation_power(
    state: &AppState,
    channel_id: &str,
) -> Result<(StoredChannel, bool, bool), String> {
    let row = load_joined_channel(state, channel_id).await?;
    if self_banned_from(state, &row, "channels_moderation_failed").await? {
        return Err(coded(
            "channels_banned",
            "You are banned from this channel",
        ));
    }
    let our_pk = hex::encode(state.identity.ed25519_public_key);
    let db = state.db.clone();
    let id = channel_id.to_string();
    let moderator = tokio::task::spawn_blocking(move || {
        db.channel_member_is_moderator(&id, &our_pk)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load channel", e))?;
    let is_owner = row.is_owner;
    Ok((row, is_owner, moderator))
}

/// Claim one slot on the network task's command queue, to be spent later.
///
/// For the paths that have to write to disk *and* flood, and whose write cannot
/// be undone. `try_send` after the write can fail with the row already
/// committed, and both callers here have nothing to restore: an edit overwrites
/// the pre-edit text rather than archiving it, and a reaction overwrites the
/// previous `reacted_at` and signature with no read-back. A failed flood there
/// left the author reading a transcript no other member holds, with no resend
/// and no way back — so the decision has to be made before anything is written,
/// and [`tokio::sync::mpsc::Permit::send`] is infallible.
///
/// Waited on rather than polled, to the same [`CMD_SEND_TIMEOUT`] ceiling
/// [`crate::commands::errors::bounded_send`] uses: the queue fills when the
/// event loop is momentarily busy, and refusing a keystroke's worth of work for
/// that is a worse answer than a pause. Bounded because these are IPC calls — a
/// wedged network task has to surface as an error, not a permanent spinner.
async fn reserve_network_slot<'a>(
    state: &'a AppState,
) -> Result<tokio::sync::mpsc::Permit<'a, NetworkCommand>, String> {
    match tokio::time::timeout(CMD_SEND_TIMEOUT, state.network_tx.reserve()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(e)) => Err(coded_ctx("network_busy", "Network busy", e)),
        Err(_) => Err(coded("network_timeout", "The network is not responding")),
    }
}

fn enqueue_channel_gossip(
    state: &AppState,
    channel_id: &str,
    join_secret: [u8; 32],
    plain: Vec<u8>,
) -> Result<(), String> {
    let mut channel_id_bytes = [0u8; 16];
    let Ok(id_bytes) = hex::decode(channel_id) else {
        return Err(coded("channels_not_found", "Channel not found"));
    };
    if id_bytes.len() != 16 {
        return Err(coded("channels_not_found", "Channel not found"));
    }
    channel_id_bytes.copy_from_slice(&id_bytes);
    let mut msg_id = [0u8; 16];
    OsRng.fill_bytes(&mut msg_id);
    let key = channel::content_key(&join_secret);
    let ts = chrono::Utc::now().timestamp();
    let gossip = channel::ChannelGossip::sealed(
        channel_id_bytes,
        msg_id,
        &key,
        ts.max(0) as u64,
        &plain,
        channel::CHANNEL_MSG_TTL_DEFAULT,
        ts,
    );
    state
        .network_tx
        .try_send(NetworkCommand::FanoutChannelGossip {
            body: gossip.encode(),
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    Ok(())
}

/// Secrets this room can be read with, newest epoch first.
///
/// A private room rotates on a ban, so anything sealed before the rotation — an
/// attachment already on disk, a message being replayed by history sync — is
/// under an older epoch. Public rooms have exactly one, derived from a pubkey
/// anyone can compute.
async fn join_secrets_for_channel(state: &AppState, row: &StoredChannel) -> Vec<[u8; 32]> {
    if row.visibility != CHANNEL_KIND_PRIVATE {
        return hex::decode(&row.pubkey)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .map(|pk| vec![channel::public_join_secret(&pk)])
            .unwrap_or_default();
    }
    let db = state.db.clone();
    let id = row.channel_id.clone();
    tokio::task::spawn_blocking(move || {
        let mut out: Vec<[u8; 32]> = db
            .load_channel_key_epochs(&id)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, secret)| secret)
            .collect();
        // Epoch 0 is the secret the invite was minted with, still in
        // `join_secret` for a room that has never rotated.
        if let Ok(Some(secret)) = db.load_channel_join_secret(&id) {
            if !out.contains(&secret) {
                out.push(secret);
            }
        }
        out
    })
    .await
    .unwrap_or_default()
}

/// The secret this room seals *new* traffic with, and mints invites from.
async fn join_secret_for_channel(
    state: &AppState,
    row: &StoredChannel,
) -> Option<[u8; 32]> {
    join_secrets_for_channel(state, row).await.into_iter().next()
}

/// Mint the next content key for a private room and hand it to every member
/// who is still in it.
///
/// This is what makes a ban an eviction. Until it runs, a removed member still
/// holds a key that reads everything, and so does anyone they ever passed the
/// invite to. Each remaining member gets the key sealed under a secret only
/// they and the owner can derive, so the banned member can fetch the records
/// and still learn nothing.
///
/// Public rooms are skipped: their key comes from the channel pubkey, which
/// anyone can compute, so there is nothing to rotate away from.
/// `excluded` is the ban list about to be committed, not what the database says.
/// The `banned` flag is written by `commit_channel_moderation`, which runs
/// *after* this — reading it from `channel_members` here would still show the
/// member as present and seal the new key straight to the person being evicted.
///
/// The key is stored here; its sealed records are returned for the caller to
/// queue once the snapshot naming the epoch has committed ([`rotate_and_commit`]).
async fn rotate_channel_key(
    state: &AppState,
    owned: &OwnedChannel,
    excluded: &[[u8; 32]],
) -> Result<Option<RotatedKey>, String> {
    if owned.row.visibility != CHANNEL_KIND_PRIVATE {
        return Ok(None);
    }
    let next_epoch = next_rotation_epoch(&owned.row);
    // The seed's key for this epoch, as the owner pass mints, so another device
    // owning the room that rotates from the same epoch mints the same one.
    let secret = zeroize::Zeroizing::new(channel::derive_owned_epoch_secret(&owned.ident.seed(), next_epoch));

    // Members before the key: a failure after the key is stored would leave an
    // epoch no snapshot announces and no caller rolls back.
    let db = state.db.clone();
    let id = owned.row.channel_id.clone();
    let mut members = tokio::task::spawn_blocking(move || db.list_channel_members(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_moderation_failed", "Could not load members", e))?;
    // Sealed in an order drawn afresh, as the owner pass seals, so a storer
    // cannot pair the members' ids across epochs by their place in line.
    rand::seq::SliceRandom::shuffle(members.as_mut_slice(), &mut rand::thread_rng());

    let db = state.db.clone();
    let id = owned.row.channel_id.clone();
    let stored_secret = secret.clone();
    let minted = tokio::task::spawn_blocking(move || {
        db.mint_channel_key_epoch(&id, next_epoch, &stored_secret)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_moderation_failed", "Could not rotate the room key", e))?;
    // Another rotation took this epoch meanwhile: the owner pass's, or one of
    // this identity's other device that this one has since fetched or been
    // told of. This ban never committed, so that key went to the member being
    // banned too; refused, the ban can be made again on the room as it now is.
    if !minted {
        return Err(coded(
            "channels_owner_reading",
            "Ember is still loading this room's latest state from the network. Try again in a moment.",
        ));
    }

    let our_seed = state.identity.ed25519_secret_key;
    let our_hex = hex::encode(state.identity.ed25519_public_key);
    let mut records = Vec::new();
    // Sealed to ourselves as well, in a member's slot: a device restored from
    // a backup (`catch_up_own_epochs`, which derives only the first key) and
    // this identity's other owning device (`channel_epoch_lookup`) get the key
    // back from this copy.
    if let (Some(wrap), Some(blind)) = (
        channel::derive_channel_epoch_secret(
            &our_seed,
            &state.identity.ed25519_public_key,
            &owned.channel_id,
            next_epoch,
        ),
        channel::epoch_blind(&our_seed, &state.identity.ed25519_public_key, &owned.channel_id),
    ) {
        let sealed = channel::seal_channel_key_epoch(&wrap, &owned.channel_id, next_epoch, &secret);
        let forms = SignedRecord::channel_key_epoch_forms(
            owned.channel_id,
            owned.ident.pubkey,
            &state.identity.ed25519_public_key,
            true,
            next_epoch,
            &blind,
            &sealed,
            &owned.ident.signing_key,
        );
        records.extend(forms.into_iter().map(|record| (state.identity.ed25519_public_key, record)));
    }
    for member in members {
        // Banned members are the point of rotating, and we already hold the key
        // we just minted.
        if member.banned || member.member_pubkey.eq_ignore_ascii_case(&our_hex) {
            continue;
        }
        let Some(member_pk) = hex::decode(&member.member_pubkey)
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        else {
            continue;
        };
        if excluded.contains(&member_pk) {
            continue;
        }
        let (Some(wrap), Some(blind)) = (
            channel::derive_channel_epoch_secret(&our_seed, &member_pk, &owned.channel_id, next_epoch),
            channel::epoch_blind(&our_seed, &member_pk, &owned.channel_id),
        ) else {
            continue;
        };
        let sealed =
            channel::seal_channel_key_epoch(&wrap, &owned.channel_id, next_epoch, &secret);
        let forms = SignedRecord::channel_key_epoch_forms(
            owned.channel_id,
            owned.ident.pubkey,
            &member_pk,
            false,
            next_epoch,
            &blind,
            &sealed,
            &owned.ident.signing_key,
        );
        records.extend(forms.into_iter().map(|record| (member_pk, record)));
    }
    Ok(Some(RotatedKey {
        epoch: next_epoch,
        records,
    }))
}

/// The epoch a rotation of `row` mints: past the newest the room has announced,
/// not just the one held here. Another device of this identity may have rotated
/// past this one, and its key for that epoch, which this device would derive
/// again, already went to everyone it was sealed to.
fn next_rotation_epoch(row: &crate::storage::database::StoredChannel) -> i64 {
    row.key_epoch.max(row.key_epoch_wanted).saturating_add(1)
}

/// A content key [`rotate_channel_key`] stored, and the records sealing it to
/// us and to each member still entitled to it.
struct RotatedKey {
    epoch: i64,
    /// Each with the member it is sealed to.
    records: Vec<([u8; 32], SignedRecord)>,
}

/// Mint a new content key and publish the snapshot that announces it.
///
/// The two halves cannot be separated. The snapshot is the only thing that
/// tells members a new epoch exists, so a rotation whose commit fails has to
/// come back off — otherwise everything sent afterwards is sealed under a key
/// nobody will ever go looking for.
///
/// The sealed key goes out only once the snapshot has committed. A key taken
/// back must not reach anyone: the next rotation from the same epoch mints the
/// very same key ([`channel::derive_owned_epoch_secret`]), and that rotation
/// may be one that leaves out a member this one sealed it to. Nor its
/// commitment: the settings pass signs nothing for the room until the commit
/// or the undo is done ([`RotatingRoom`]).
async fn rotate_and_commit(
    state: &AppState,
    owned: &OwnedChannel,
    bans: &[[u8; 32]],
    mods: &[[u8; 32]],
) -> Result<(), String> {
    let private = owned.row.visibility == CHANNEL_KIND_PRIVATE;
    // Before a key is minted, which the commit refusing would take back.
    refuse_owner_edit_during_return(state, &owned.row.channel_id, private).await?;
    if private {
        // The snapshot the commit will sign, naming the epoch about to be
        // minted, refused for size before the key is stored rather than after.
        let mut tail = owner_moderation_tail(state, owned).await;
        tail.key_epoch = Some(next_rotation_epoch(&owned.row).max(0) as u64);
        let tail = crate::network::ember::dht::publish::fit_moderation_pins(
            &owned.row.topic,
            &owned.row.welcome,
            bans,
            mods,
            &tail,
        );
        owner_snapshot_fits(owned, &owned.row.topic, &owned.row.welcome, bans, mods, &tail)?;
    }
    let rotating = private.then(|| RotatingRoom::begin(&owned.row.channel_id));
    let rotated = rotate_channel_key(state, owned, bans).await?;
    if let Err(error) = commit_channel_moderation(
        state,
        owned,
        &owned.row.topic,
        &owned.row.welcome,
        bans,
        mods,
    )
    .await
    {
        undo_rotation(state, owned, rotated.as_ref().map(|rotated| rotated.epoch)).await;
        drop(rotating);
        return Err(error);
    }
    drop(rotating);
    if let Some(rotated) = rotated {
        hand_out_rotated_key(state, owned, rotated).await;
    }
    Ok(())
}

/// Send a committed rotation's sealed key out, and its commitment with it.
async fn hand_out_rotated_key(state: &AppState, owned: &OwnedChannel, rotated: RotatedKey) {
    // Queued rather than awaited. The STORE result was only ever logged, so
    // waiting on it bought nothing and cost up to DEFAULT_FIND_TIMEOUT_MS per
    // member — serially, while holding MODERATION_LOCK. On a sparse DHT where
    // those lookups time out, one ban in a room of a dozen froze moderation
    // everywhere for minutes. The walk still starts; a member who cannot find
    // their record re-asks every minute, and the owner republishes moderation
    // on a timer.
    //
    // All in one command: a large room's records outnumber the network's
    // publish slots, and sent one by one those past them were dropped with
    // nobody told. The network task keeps what does not fit and sends it as
    // slots free.
    hand_out_key_records(state, owned, rotated.epoch, rotated.records).await;
    let _ = state
        .network_tx
        .try_send(NetworkCommand::PublishOwnedChannelSettings);
}

/// Give the network task key records of `epoch` to send, each with the member
/// it is sealed to. Should it not take them, the owner's next pass seals the
/// epoch again.
async fn hand_out_key_records(
    state: &AppState,
    owned: &OwnedChannel,
    epoch: i64,
    records: Vec<([u8; 32], SignedRecord)>,
) {
    let command = NetworkCommand::HandOutChannelKeyRecords { channel_id: owned.channel_id, epoch, records };
    if let Err(e) = crate::commands::errors::bounded_send(&state.network_tx, command).await {
        tracing::warn!(
            channel_id = %owned.row.channel_id,
            error = %e,
            "could not hand out the key records of epoch {epoch}"
        );
    }
}

/// Take a rotation back off after the snapshot that would have announced it
/// failed to publish. No-op when nothing was rotated.
async fn undo_rotation(state: &AppState, owned: &OwnedChannel, rotated: Option<i64>) {
    let Some(epoch) = rotated else {
        return;
    };
    let db = state.db.clone();
    let id = owned.row.channel_id.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || db.rollback_channel_key_epoch(&id, epoch))
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))
        .and_then(|r| r)
    {
        tracing::error!(
            channel_id = %owned.row.channel_id,
            error = %e,
            "could not roll back epoch {epoch} after a failed moderation commit"
        );
    }
}

/// Hand one member the private room's current content key, sealed to them alone.
///
/// Both places that mint an epoch record skip banned members, which is the skip
/// that makes a ban in a private room an eviction rather than a label: rotation
/// omits them, and so does the owner's periodic re-seal. Lifting the ban is
/// therefore social only until one of those runs again — the snapshot published
/// here carries the epoch *number*, not the key. That left the member in a room
/// that looked joined and refused every send behind `key_behind` for up to
/// `MODERATION_REPUBLISH_SECS`, which is six hours.
async fn reseal_current_epoch_to_member(
    state: &AppState,
    owned: &OwnedChannel,
    member_pk: [u8; 32],
) -> Result<(), String> {
    // Epoch 0 is the secret the invite carried, which this member already has.
    if owned.row.visibility != CHANNEL_KIND_PRIVATE || owned.row.key_epoch <= 0 {
        return Ok(());
    }
    if member_pk == state.identity.ed25519_public_key {
        return Ok(());
    }
    let epoch = owned.row.key_epoch;
    let db = state.db.clone();
    let id = owned.row.channel_id.clone();
    let secret = tokio::task::spawn_blocking(move || db.load_channel_key_epochs(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_moderation_failed", "Could not load the room key", e))?
        .into_iter()
        .find(|(held, _)| *held == epoch)
        .map(|(_, secret)| secret);
    // Retention drops the oldest epochs, so the one the snapshot advertises can
    // be gone on a device that has rotated many times. Saying nothing is right:
    // the next rotation reseals to everyone unbanned, this member included.
    let Some(secret) = secret else {
        tracing::warn!(
            channel_id = %owned.row.channel_id,
            "no stored secret for epoch {epoch}; the unbanned member waits for the next rotation"
        );
        return Ok(());
    };
    let our_seed = state.identity.ed25519_secret_key;
    let (Some(wrap), Some(blind)) = (
        channel::derive_channel_epoch_secret(&our_seed, &member_pk, &owned.channel_id, epoch),
        channel::epoch_blind(&our_seed, &member_pk, &owned.channel_id),
    ) else {
        return Ok(());
    };
    let sealed = channel::seal_channel_key_epoch(&wrap, &owned.channel_id, epoch, &secret);
    // Queued rather than awaited, exactly as rotation does: the member re-asks
    // every minute until they find it, so a slow walk costs nothing but time.
    let forms = SignedRecord::channel_key_epoch_forms(
        owned.channel_id,
        owned.ident.pubkey,
        &member_pk,
        false,
        epoch,
        &blind,
        &sealed,
        &owned.ident.signing_key,
    );
    hand_out_key_records(state, owned, epoch, forms.into_iter().map(|record| (member_pk, record)).collect()).await;
    Ok(())
}

/// Mint a fresh content key for a private room without evicting anyone.
///
/// Rotation otherwise only happens on a ban, so an owner whose invite link had
/// leaked had no remedy but to ban somebody who had done nothing wrong. Every
/// invite handed out before this stops working, which is the point.
#[ember_macros::command]
pub async fn rotate_channel_room_key(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<ChannelInfo, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to rotate this room's key",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    if owned.row.visibility != CHANNEL_KIND_PRIVATE {
        return Err(coded(
            "channels_rotate_public",
            "A public room's key comes from its address, so there is nothing to rotate",
        ));
    }
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    rotate_and_commit(&state, &owned, &bans, &mods).await?;
    channel_info_from_id(&state, &channel_id).await
}

/// Give a recovered private room a fresh key when its current one cannot be
/// fetched back — sealed by a build that kept no copy for the owner, or a copy
/// that lapsed. Minted above `pending` and any epoch the room was told of
/// since, so it cannot reuse a number the room has used; sealed to every
/// member and to us; announced at once. Members lose nothing: they still hold
/// every key they had. Returns the new epoch.
pub(crate) async fn rekey_recovered_room(
    state: &AppState,
    channel_id: &str,
    pending: i64,
) -> Result<i64, String> {
    // Read the room first, as every owner commit must, and before the lock
    // every owner edit shares: nobody is there to try this again in a moment.
    crate::network::channel_membership::wait_for_owner_read(channel_id).await;
    let _snapshot = moderation_lock().lock().await;
    let mut owned = load_owned_channel_as(state, channel_id, true).await?;
    if owned.row.visibility != CHANNEL_KIND_PRIVATE {
        return Err(coded(
            "channels_rotate_public",
            "A public room's key comes from its address, so there is nothing to rotate",
        ));
    }
    owned.row.key_epoch = owned.row.key_epoch.max(owned.row.key_epoch_wanted).max(pending);
    let next = owned.row.key_epoch.saturating_add(1);
    let bans = load_banned_pubkeys(state, channel_id).await?;
    let mods = load_moderator_pubkeys(state, channel_id).await?;
    if let Err(e) = rotate_and_commit(state, &owned, &bans, &mods).await {
        // Storing the new key lifted the wait; rolled back, it has to stand.
        let db = state.db.clone();
        let id = channel_id.to_string();
        let _ = tokio::task::spawn_blocking(move || db.mark_channel_owner_key_pending(&id, pending)).await;
        return Err(e);
    }
    Ok(next)
}

/// Choose whether members other than the owner may hand out invites.
///
/// Rides the owner-signed moderation snapshot, so members learn it the same
/// way they learn bans. Enforcement is each client refusing to mint, which
/// makes this a guard against carelessness rather than against a member who
/// patches their build — they already hold the key either way.
#[ember_macros::command]
pub async fn set_channel_invite_policy(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    owner_only: bool,
) -> Result<ChannelInfo, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to edit this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    // Carried in memory rather than written first. `commit_channel_moderation`
    // builds the published tail from this row *and* applies the same snapshot
    // locally, so passing the requested value makes the edit atomic: either it
    // publishes and is stored, or neither happens. Writing the column up front
    // meant a failed commit returned an error for a change that had in fact
    // applied — throttling nobody, but queued to reach the whole room hours
    // later on the next republish, long after the owner concluded it had not
    // taken and possibly set something else.
    let owned = OwnedChannel {
        row: StoredChannel {
            invites_owner_only: owner_only,
            ..owned.row.clone()
        },
        ..owned
    };
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    commit_channel_moderation(
        &state,
        &owned,
        &owned.row.topic,
        &owned.row.welcome,
        &bans,
        &mods,
    )
    .await?;
    channel_info_from_id(&state, &channel_id).await
}

/// Owner-set: how long a member must wait between messages in this room.
///
/// Opt-in and visible to everyone, which is the point. An automatic throttle
/// has to guess, and it guesses worst about the person who just joined and is
/// answering a question; a human turning this on has already decided the room
/// needs it. Rides the owner-signed moderation snapshot, so members learn it
/// the same way they learn bans, and like the invite policy it is enforced by
/// each client declining to send — a guard against a flood of ordinary clients
/// rather than against a patched one.
#[ember_macros::command]
pub async fn set_channel_slow_mode(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    secs: u16,
) -> Result<ChannelInfo, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to edit this channel",
        ));
    }
    if !SLOW_MODE_CHOICES.contains(&secs) {
        return Err(coded(
            "channels_slow_mode_invalid",
            "That is not one of the slow-mode delays this room can publish",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    // In memory, not written first — see `set_channel_invite_policy`. The local
    // apply inside the commit writes `slow_mode_secs` unconditionally (an absent
    // tail field means off, not "no opinion"), so turning slow mode back off
    // travels the same atomic path as turning it on.
    let owned = OwnedChannel {
        row: StoredChannel {
            slow_mode_secs: i64::from(secs),
            ..owned.row.clone()
        },
        ..owned
    };
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    commit_channel_moderation(
        &state,
        &owned,
        &owned.row.topic,
        &owned.row.welcome,
        &bans,
        &mods,
    )
    .await?;
    channel_info_from_id(&state, &channel_id).await
}

/// Owner-set: only the owner and moderators may post in this room.
///
/// For a room that exists to carry notices — releases, a club's schedule —
/// where replies belong somewhere else. Rides the owner-signed moderation
/// snapshot like slow mode, and like slow mode it is each member's client that
/// declines to send; nothing is dropped on receipt (see
/// `ModerationTail::announce_only`). Reactions stay open.
#[ember_macros::command]
pub async fn set_channel_announce_only(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    announce_only: bool,
) -> Result<ChannelInfo, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to edit this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    // In memory, not written first — see `set_channel_invite_policy`.
    let owned = OwnedChannel {
        row: StoredChannel {
            announce_only,
            ..owned.row.clone()
        },
        ..owned
    };
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    commit_channel_moderation(
        &state,
        &owned,
        &owned.row.topic,
        &owned.row.welcome,
        &bans,
        &mods,
    )
    .await?;
    channel_info_from_id(&state, &channel_id).await
}

/// A room language from the UI: absent or empty is "none", anything else has
/// to be a code a moderation record can carry.
fn parse_channel_language(code: Option<&str>) -> Result<Option<&'static str>, String> {
    match code.map(str::trim).filter(|c| !c.is_empty()) {
        None => Ok(None),
        Some(code) => crate::network::ember::dht::publish::channel_language(code)
            .map(Some)
            .ok_or_else(|| {
                coded(
                    "channels_language_invalid",
                    "That is not one of the languages a room can be marked with",
                )
            }),
    }
}

/// Owner-set: the language the room is meant to be held in, or none.
///
/// Shown to members as a flag beside the room's name, and nothing more — it
/// filters nothing and stops no one writing in another language. Rides the
/// owner-signed moderation snapshot like the posting rule.
#[ember_macros::command]
pub async fn set_channel_language(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    language: Option<String>,
) -> Result<ChannelInfo, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to edit this channel",
        ));
    }
    let language = parse_channel_language(language.as_deref())?;
    let channel_id = parse_channel_id(&channel_id)?;
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    // In memory, not written first — see `set_channel_invite_policy`.
    let owned = OwnedChannel {
        row: StoredChannel {
            language: language.unwrap_or("").to_string(),
            ..owned.row.clone()
        },
        ..owned
    };
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    commit_channel_moderation(
        &state,
        &owned,
        &owned.row.topic,
        &owned.row.welcome,
        &bans,
        &mods,
    )
    .await?;
    // The listing is what Discover shows before anyone joins, so it has to
    // change with the snapshot rather than wait for the owner loop's renewal.
    // Not under a recovery's stand-in name, which Discover would then list.
    let name_unconfirmed = {
        let db = state.db.clone();
        let id = channel_id.clone();
        tokio::task::spawn_blocking(move || db.channel_name_unconfirmed(&id).unwrap_or(true))
            .await
            .unwrap_or(true)
    };
    if owned.row.visibility != CHANNEL_KIND_PRIVATE && !name_unconfirmed {
        let record = SignedRecord::channel_index(
            &owned.row.name,
            owned.ident.channel_id,
            owned.ident.pubkey,
            false,
            language,
            &owned.ident.signing_key,
        );
        if let Err(e) = queue_signed_record(&state, record).await {
            tracing::warn!(
                channel_id = %channel_id,
                error = %e,
                "room's index record did not publish its new language"
            );
        }
    }
    channel_info_from_id(&state, &channel_id).await
}

/// The pin list after pinning or unpinning `msg_id`, oldest pin first.
///
/// `Ok(None)` is "nothing to change" — pinning what is already pinned, or
/// unpinning what is not — so a double click is not an error. Pinning past
/// [`CHANNEL_PIN_MAX`] is refused rather than silently replacing the oldest:
/// the owner chose those pins, and which one to give up is theirs to say.
fn next_pins(current: &[String], msg_id: &str, pinned: bool) -> Result<Option<Vec<String>>, String> {
    let held = current.iter().any(|id| id == msg_id);
    if pinned == held {
        return Ok(None);
    }
    if !pinned {
        return Ok(Some(current.iter().filter(|id| *id != msg_id).cloned().collect()));
    }
    if current.len() >= CHANNEL_PIN_MAX {
        return Err(coded(
            "channels_pins_full",
            format!("A room can have {CHANNEL_PIN_MAX} pinned messages. Unpin one first."),
        ));
    }
    let mut next = current.to_vec();
    next.push(msg_id.to_string());
    Ok(Some(next))
}

/// Owner-only: pin a message to the top of the room, or take a pin down.
///
/// Pins ride the owner-signed moderation snapshot, so members see them within
/// a refresh and a patched client cannot forge one. The pin commit refuses
/// rather than sheds when the record is full ([`PinFit::Require`]); every other
/// commit sheds the oldest pin first.
#[ember_macros::command]
pub async fn set_channel_message_pinned(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    msg_id: String,
    pinned: bool,
) -> Result<ChannelInfo, String> {
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to edit this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let msg_id = msg_id.trim().to_ascii_lowercase();
    if msg_id.len() != 32 || !msg_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(coded(
            "channels_pin_target_invalid",
            "That message is not in this room",
        ));
    }
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    if pinned {
        // Looked up by this room's id, so a line from another room is refused
        // too, exactly as a reply's parent is.
        let lookup = reply_lookup_for(&state, &channel_id, Some(&msg_id)).await;
        if lookup.parent.is_none() {
            return Err(coded(
                "channels_pin_target_invalid",
                "That message is not in this room",
            ));
        }
    }
    let Some(pins) = next_pins(&owned.row.pinned_msg_ids, &msg_id, pinned)? else {
        return channel_info_from_id(&state, &channel_id).await;
    };
    let owned = OwnedChannel {
        row: StoredChannel {
            pinned_msg_ids: pins,
            ..owned.row.clone()
        },
        ..owned
    };
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    commit_channel_moderation_with(
        &state,
        &owned,
        &owned.row.topic,
        &owned.row.welcome,
        &bans,
        &mods,
        &[],
        if pinned { PinFit::Require } else { PinFit::Shed },
    )
    .await?;
    channel_info_from_id(&state, &channel_id).await
}

/// One pinned message as the room's pin bar draws it.
#[derive(serde::Serialize)]
pub struct ChannelPinInfo {
    pub msg_id: String,
    /// The line as this device holds it now, or `None` when it is not here —
    /// not yet synced, or trimmed from history.
    pub message: Option<ChannelReplyParent>,
    /// Absent because it was removed here, which the bar hides rather than
    /// calling "not available yet".
    pub deleted: bool,
}

/// The room's pins, oldest first, each resolved against local history the way
/// a reply's quote is.
#[ember_macros::command]
pub async fn get_channel_pins(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<Vec<ChannelPinInfo>, String> {
    require_ember(&state).await?;
    let channel_id = parse_channel_id(&channel_id)?;
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || {
        let row = db
            .get_channel_lite(&channel_id)?
            .ok_or_else(|| anyhow::anyhow!("channel not found"))?;
        row.pinned_msg_ids
            .into_iter()
            .map(|msg_id| {
                let lookup = db.channel_reply_lookup(&channel_id, &msg_id)?;
                Ok(ChannelPinInfo {
                    msg_id,
                    message: lookup.parent,
                    deleted: lookup.deleted,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_pins_failed", "Failed to load pinned messages", e))
}

async fn apply_local_mod_ban(
    state: &AppState,
    row: &StoredChannel,
    target: [u8; 32],
    banned: bool,
) -> Result<(), String> {
    // Everything the announcement needs comes first, its place in the queue
    // included. Undoing a saved ban meant writing its opposite, which within the
    // same second lost to it and left the ban on this device alone.
    let cannot_announce = || coded("channels_ban_failed", "Could not announce the ban");
    let join_secret = join_secret_for_channel(state, row).await.ok_or_else(cannot_announce)?;
    let channel_id_bytes: [u8; 16] = hex::decode(&row.channel_id)
        .ok()
        .and_then(|id| id.try_into().ok())
        .ok_or_else(cannot_announce)?;
    let announcement = state
        .network_tx
        .try_reserve()
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    let ts = chrono::Utc::now().timestamp();
    let db = state.db.clone();
    let id = row.channel_id.clone();
    let target_hex = hex::encode(target);
    let applied = tokio::task::spawn_blocking(move || {
        db.apply_channel_ban_action(&id, &target_hex, banned, ts)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_ban_failed", "Failed to update the ban list", e))?;
    if !applied {
        return Err(coded(
            "channels_ban_failed",
            "The ban list was not updated",
        ));
    }
    let mut msg_id = [0u8; 16];
    OsRng.fill_bytes(&mut msg_id);
    let plain = channel::encode_channel_mod_action(
        &crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key),
        &state.identity.ed25519_public_key,
        &target,
        banned,
        &channel_id_bytes,
        &msg_id,
        ts,
    );
    let key = channel::content_key(&join_secret);
    let gossip = channel::ChannelGossip::sealed(
        channel_id_bytes,
        msg_id,
        &key,
        ts.max(0) as u64,
        &plain,
        channel::CHANNEL_MSG_TTL_DEFAULT,
        ts,
    );
    announcement.send(NetworkCommand::FanoutChannelGossip { body: gossip.encode() });
    // Kept for an owner who is away or missed it, and sent to them when they
    // are next heard (`resend_mod_actions_to_owner`).
    let db = state.db.clone();
    let id = row.channel_id.clone();
    let target_hex = hex::encode(target);
    let kept = tokio::task::spawn_blocking(move || {
        db.keep_channel_mod_action(&id, &target_hex, banned, &msg_id, ts, &plain)
    })
    .await;
    if !matches!(kept, Ok(Ok(()))) {
        tracing::warn!(channel_id = %row.channel_id, "could not keep a moderator action for the room's owner");
    }
    // Only once the ban is both saved and announced. The gossip path tears these
    // down on the receiving side, but the device that issued the ban never sees
    // its own frame — so without this the moderator who evicted somebody was the
    // one member still uploading to them.
    if banned {
        let _ = crate::commands::errors::bounded_send(
            &state.network_tx,
            NetworkCommand::DropChannelTransfers {
                channel_id: channel_id_bytes,
                member: Some(target),
            },
        )
        .await;
    }
    Ok(())
}

#[ember_macros::command]
pub async fn update_channel_moderation(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    topic: String,
    welcome: String,
) -> Result<ChannelInfo, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to edit this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let topic = sanitize_topic(&topic)?;
    let welcome = sanitize_welcome(&welcome)?;
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    commit_channel_moderation(&state, &owned, &topic, &welcome, &bans, &mods).await?;
    channel_info_from_id(&state, &channel_id).await
}

/// Least time between two renames of one room. The registry holds the same
/// line (`RENAME_INTERVAL_SECS` in the rendezvous server) and is what enforces
/// it; this copy only lets the owner hear so without a round trip.
const RENAME_INTERVAL_SECS: i64 = 24 * 60 * 60;

/// Rename a room this device owns.
///
/// The registry decides whether the name is free, so nothing changes here
/// until it has granted it; the name it gives up stays reserved to this room
/// for a while, so nobody can take it and be mistaken for the room. Members
/// learn the new name from the owner's moderation snapshot, the record that
/// already carries the topic, which they fetch every few minutes while in the
/// room — so one who is offline picks it up when they are back.
#[ember_macros::command]
pub async fn rename_channel(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    name: String,
) -> Result<ChannelInfo, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to edit this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let name = sanitize_channel_name(&name)?;
    let snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    if !owned.row.successor_id.is_empty() {
        return Err(coded(
            "channels_handoff_failed",
            "This room has already been transferred",
        ));
    }
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    let topic = owned.row.topic.clone();
    let welcome = owned.row.welcome.clone();
    let renamed_at = owned.row.renamed_at;
    if owned.row.name == name {
        // Already this device's name. If a rename recorded it, the snapshot
        // carrying it may be what failed last time — the registry and this
        // database had already moved — so commit it again rather than leave
        // members on the old name with nothing left to retry. Idempotent: the
        // same snapshot again, under a newer timestamp.
        if renamed_at > 0 {
            commit_channel_moderation(&state, &owned, &topic, &welcome, &bans, &mods).await?;
        }
        return channel_info_from_id(&state, &channel_id).await;
    }
    // Two names with one registry key are one name there, so a change between
    // them is a re-casing — a refresh, not rationed — rather than a rename.
    let renames_key = crate::network::rendezvous::channel_name_registry_key(&owned.row.name)
        != crate::network::rendezvous::channel_name_registry_key(&name);
    let now = chrono::Utc::now().timestamp();
    if renames_key && renamed_at > 0 && now.saturating_sub(renamed_at) < RENAME_INTERVAL_SECS {
        return Err(coded(
            "channels_rename_too_soon",
            "A room can be renamed once a day",
        ));
    }
    // A re-casing marks the room renamed without starting the once-a-day
    // clock, which the registry does not start either: the name still has to
    // ride the snapshot or members would never see the new casing.
    let stamp = if renames_key { now } else { renamed_at.max(1) };
    // The room as it will be, in memory, so the snapshot committed below
    // carries exactly the name granted, whatever the database reads by then.
    let owned = OwnedChannel {
        row: StoredChannel {
            name: name.clone(),
            renamed_at: stamp,
            ..owned.row.clone()
        },
        ..owned
    };
    // Checked before the registry is asked. The name rides the snapshot with
    // the pins, and past this point the commit would have to shed pins to fit
    // it — or, the registry having granted the name, leave members on the old
    // one. Neither is what the owner asked for.
    if !owner_pins_fit(
        &topic,
        &welcome,
        &bans,
        &mods,
        &owner_moderation_tail(&state, &owned).await,
    ) {
        return Err(coded(
            "channels_rename_pins_no_room",
            "The new name doesn't fit alongside this room's pins. Choose a shorter name \
             or unpin a message.",
        ));
    }
    // Before the registry grants the name: past it the snapshot's refusal
    // would leave members on the old one.
    refuse_owner_edit_during_return(&state, &channel_id, false).await?;

    let private = owned.row.visibility == CHANNEL_KIND_PRIVATE;
    let url = rendezvous_url(&state).await;
    let seed = owned.ident.signing_key.to_bytes();
    // Released across the registry round trip, as the ownership claim does:
    // the lock serialises owner edits in every room, and this call can take
    // seconds. Everything decided so far is re-read once it is retaken.
    drop(snapshot);
    // A claim for a different name is refused by the registry, so only an
    // actual rename goes through the rename operation. A re-casing is still
    // a claim, which also keeps it working against a server without renames.
    let granted = if renames_key {
        registry_call(crate::network::rendezvous::rename_channel_name(
            &url,
            &owned.ident.channel_id,
            &owned.ident.pubkey,
            &seed,
            &name,
            private,
        ))
        .await
    } else {
        registry_call(crate::network::rendezvous::claim_channel_name(
            &url,
            &owned.ident.channel_id,
            &owned.ident.pubkey,
            &seed,
            &name,
            private,
        ))
        .await
    };
    granted.map_err(|e| registry_fail(e, RegistryOp::Name))?;
    // The name is ours now, so its snapshot must not be refused for a read
    // that lapsed or landed during the round trip: waited for, not refused.
    crate::network::channel_membership::wait_for_owner_read(&channel_id).await;

    // Retaken for the write and the commit, read afresh: other owner edits may
    // have landed while the registry was being asked, and the snapshot below
    // must carry them along with the new name.
    let _snapshot = moderation_lock().lock().await;
    let fresh = load_owned_channel(&state, &channel_id).await?;
    let owned = OwnedChannel {
        row: StoredChannel {
            name: name.clone(),
            renamed_at: stamp,
            ..fresh.row.clone()
        },
        ..fresh
    };
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    let topic = owned.row.topic.clone();
    let welcome = owned.row.welcome.clone();
    {
        let db = state.db.clone();
        let id = channel_id.clone();
        let new_name = name.clone();
        tokio::task::spawn_blocking(move || db.rename_owned_channel(&id, &new_name, stamp))
            .await
            .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to save room info", e))?;
    }

    if !private {
        let record = SignedRecord::channel_index(
            &name,
            owned.ident.channel_id,
            owned.ident.pubkey,
            false,
            Some(owned.row.language.as_str()).filter(|l| !l.is_empty()),
            &owned.ident.signing_key,
        );
        // Not fatal: the owner loop republishes the listing, and Discover also
        // reads the registry, which already has the new name.
        if let Err(e) = queue_signed_record(&state, record).await {
            tracing::warn!(
                channel_id = %channel_id,
                error = %e,
                "renamed room's index record did not publish"
            );
        }
    }

    // Past the registry and the local save the room is renamed, whatever this
    // says: sizes were checked before the registry was asked, and the owner's
    // periodic republish reads the new name back from the database. Failing
    // here would tell the owner the rename did not happen and spend their one
    // rename a day on it.
    if let Err(e) = commit_channel_moderation(&state, &owned, &topic, &welcome, &bans, &mods).await {
        tracing::warn!(
            channel_id = %channel_id,
            error = %e,
            "renamed room's snapshot did not commit; the next republish carries the name"
        );
    }
    channel_info_from_id(&state, &channel_id).await
}

/// Ban a member. Returns whether the ban waits on an owner who looks away: a
/// moderator's, that the owner's next snapshot could lift if it is signed
/// before the ban reaches them.
#[ember_macros::command]
pub async fn ban_channel_member(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    member_pubkey: String,
) -> Result<bool, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to moderate this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let pk = parse_member_pubkey(&member_pubkey)?;
    if pk == state.identity.ed25519_public_key {
        return Err(coded(
            "channels_ban_self",
            "You cannot ban yourself",
        ));
    }
    let snapshot = moderation_lock().lock().await;
    let (row, is_owner, is_mod) = moderation_power(&state, &channel_id).await?;
    if !is_owner && !is_mod {
        return Err(coded(
            "channels_not_moderator",
            "Only the owner or a moderator can do that",
        ));
    }
    if !is_owner
        && !row.owner_pubkey.is_empty()
        && row.owner_pubkey.eq_ignore_ascii_case(&hex::encode(pk))
    {
        return Err(coded(
            "channels_ban_owner",
            "You cannot ban the channel owner",
        ));
    }
    if is_owner {
        // From the first publish of a handoff record naming them it may be
        // stored, whether or not anyone said so, and once it is the members
        // follow it to the room they now own; nothing this device signs can
        // call it back, and our own fetch adopts it when it turns up. Banning
        // them here would only ban them from a room nobody is left in.
        //
        // Except a claim of theirs we are following that is not known to be
        // stored yet: the ban stops it being published, and it is given up
        // once our fetch shows it never landed.
        let db = state.db.clone();
        let id = channel_id.clone();
        let commit = tokio::task::spawn_blocking(move || db.channel_handoff_commit(&id))
            .await
            .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load channel", e))?;
        if commit.is_some_and(|commit| {
            commit.nominee.eq_ignore_ascii_case(&hex::encode(pk)) && (commit.confirmed || !commit.claimed)
        }) {
            return Err(coded(
                "channels_ban_transfer_nominee",
                "This member is already taking over the room and can no longer be banned from it",
            ));
        }
        let owned = load_owned_channel(&state, &channel_id).await?;
        let mut bans = load_banned_pubkeys(&state, &channel_id).await?;
        let mut mods = load_moderator_pubkeys(&state, &channel_id).await?;
        mods.retain(|existing| existing != &pk);
        if !bans.contains(&pk) {
            if bans.len() >= CHANNEL_BAN_LIST_MAX {
                return Err(coded_ctx(
                    "channels_ban_list_full",
                    format!("Ban list is full (max {CHANNEL_BAN_LIST_MAX})"),
                    CHANNEL_BAN_LIST_MAX,
                ));
            }
            bans.push(pk);
        }
        // Banning the nominee withdraws the nomination. Leaving it standing
        // would let the person we just evicted inherit the room once we went
        // quiet, which is the opposite of what a ban means.
        //
        // Cleared in memory, not written first. `commit_channel_moderation`
        // builds the published tail from this row and applies the same snapshot
        // locally, so the withdrawal travels with the ban: either both land or
        // neither does. Writing the column up front and re-reading it meant a
        // `rotate_and_commit` that then failed — a record that no longer fits, a
        // rotation the key store refused — left the nomination already gone, with
        // the ban not applied and nothing to put it back. The owner saw a failed
        // ban and had no way to know their successor had been wiped too.
        let withdraws_nominee = owned
            .row
            .successor_nominee
            .eq_ignore_ascii_case(&hex::encode(pk));
        let owned = if withdraws_nominee {
            OwnedChannel {
                row: StoredChannel {
                    successor_nominee: String::new(),
                    claim_after_days: 0,
                    ..owned.row.clone()
                },
                ..owned
            }
        } else {
            owned
        };
        // Rotate before committing: a ban that leaves the old key in place is
        // not an eviction, since the removed member — and anyone they gave the
        // invite to — can still read everything sent afterwards. Ordering
        // matters twice over, because the snapshot carries the new epoch number
        // and that is how the remaining members learn to fetch it.
        rotate_and_commit(&state, &owned, &bans, &mods).await?;
        // An offer still waiting on them would otherwise complete the moment
        // their ready reply arrived, handing the room to the person just
        // evicted from it.
        let db = state.db.clone();
        let id = channel_id.clone();
        let pending = tokio::task::spawn_blocking(move || db.channel_pending_handoff(&id))
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten();
        if pending.is_some_and(|(waiting_on, _)| waiting_on.eq_ignore_ascii_case(&hex::encode(pk)))
        {
            if let Err(e) = clear_channel_pending_handoff(&state, &channel_id).await {
                tracing::warn!(
                    channel_id = %channel_id,
                    error = %e,
                    "banned the pending successor but could not withdraw the transfer offer"
                );
            }
        }
        // The rotation locks them out of what the room sends next, but a
        // transfer already under way runs on a key pair of its own and would
        // have carried on delivering.
        if let Ok(id) = hex::decode(&channel_id)
            .map_err(|_| ())
            .and_then(|b| <[u8; 16]>::try_from(b).map_err(|_| ()))
        {
            let _ = crate::commands::errors::bounded_send(
                &state.network_tx,
                NetworkCommand::DropChannelTransfers {
                    channel_id: id,
                    member: Some(pk),
                },
            )
            .await;
        }
        // Outside the moderation lock, which every room shares: the withdrawal
        // is already signed into the snapshot, and the owner loop re-sends
        // the registry's copy if this round trip is lost.
        if withdraws_nominee {
            drop(snapshot);
            register_nominee_with_registry(&state, &owned, None, 0).await;
        }
    } else {
        // The same ceiling the owner path enforces, reported the same way. A
        // moderator's ban travels as gossip and lands in the owner's next
        // snapshot, so one that does not fit would be lifted room-wide at the
        // next republish — and without this the storage layer would simply
        // decline the write and the moderator would be told only that "the ban
        // list was not updated".
        let bans = load_banned_pubkeys(&state, &channel_id).await?;
        if !bans.contains(&pk) && bans.len() >= CHANNEL_BAN_LIST_MAX {
            return Err(coded_ctx(
                "channels_ban_list_full",
                format!("Ban list is full (max {CHANNEL_BAN_LIST_MAX})"),
                CHANNEL_BAN_LIST_MAX,
            ));
        }
        // In a private room a ban is only an eviction once the content key
        // rotates, and an epoch record is signed by the room identity whose
        // seed the owner alone holds — `load_owned_channel` is the only way to
        // reach it, and it refuses anyone else. So a moderator's ban becomes an
        // eviction by exactly one route: the owner ingests the gossip, sets
        // `rotate_pending`, and their next moderation pass mints the epoch and
        // reseals it to everyone still in the room. With the owner away that
        // route does not exist, and the ban went through as an eviction anyway:
        // the roster drew the member as removed while they went on decrypting
        // every message the room sent afterwards, holding a key that is still
        // current. Refusing is the honest answer, because nothing this device
        // can sign would make the eviction real, and the moderator can see for
        // themselves that the owner is the person to wait for: whoever this
        // takes for absent the roster shows as offline too.
        //
        // Public rooms are exempt: their key is derived from a pubkey anyone
        // who found the room already has, so a ban there never claimed to take
        // reading rights away in the first place.
        refuse_protected_ban_target(&state, &channel_id, &pk).await?;
        let (owner_present, owner_shown) = owner_standing(&state, &row).await;
        if row.visibility == CHANNEL_KIND_PRIVATE && !owner_present {
            return Err(coded(
                "channels_ban_owner_offline",
                "Removing someone from a private room needs the room's owner online: \
                 only they can change the room key, and without that the person \
                 would keep reading everything sent afterwards.",
            ));
        }
        apply_local_mod_ban(&state, &row, pk, true).await?;
        return Ok(!owner_shown);
    }
    Ok(false)
}

#[ember_macros::command]
pub async fn unban_channel_member(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    member_pubkey: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to moderate this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let pk = parse_member_pubkey(&member_pubkey)?;
    let _snapshot = moderation_lock().lock().await;
    let (row, is_owner, is_mod) = moderation_power(&state, &channel_id).await?;
    if !is_owner && !is_mod {
        return Err(coded(
            "channels_not_moderator",
            "Only the owner or a moderator can do that",
        ));
    }
    if is_owner {
        let owned = load_owned_channel(&state, &channel_id).await?;
        let mut bans = load_banned_pubkeys(&state, &channel_id).await?;
        let mods = load_moderator_pubkeys(&state, &channel_id).await?;
        bans.retain(|existing| existing != &pk);
        commit_channel_unban(
            &state,
            &owned,
            &owned.row.topic,
            &owned.row.welcome,
            &bans,
            &mods,
            pk,
        )
        .await?;
        // Only after the snapshot that drops them from the ban list. The other
        // order would put the room's key on the wire for somebody every other
        // member still holds a signed record saying is banned.
        reseal_current_epoch_to_member(&state, &owned, pk).await?;
    } else {
        refuse_protected_ban_target(&state, &channel_id, &pk).await?;
        apply_local_mod_ban(&state, &row, pk, false).await?;
    }
    Ok(())
}

/// Refuse a moderator's ban or unban that only the owner may make: one naming
/// the owner or another moderator, or one lifting a ban the owner signed. See
/// [`Database::channel_ban_target_protected`]. A failed read refuses.
async fn refuse_protected_ban_target(
    state: &AppState,
    channel_id: &str,
    target: &[u8; 32],
) -> Result<(), String> {
    let db = state.db.clone();
    let id = channel_id.to_string();
    let target_hex = hex::encode(target);
    let protected = tokio::task::spawn_blocking(move || db.channel_ban_target_protected(&id, &target_hex))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_moderation_failed", "Failed to load channel", e))?;
    if protected {
        return Err(coded(
            "channels_ban_protected",
            "Only the room's owner can change the ban on the owner, a moderator, or someone the owner banned",
        ));
    }
    Ok(())
}

#[ember_macros::command]
pub async fn add_channel_moderator(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    member_pubkey: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to moderate this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let pk = parse_member_pubkey(&member_pubkey)?;
    if pk == state.identity.ed25519_public_key {
        return Err(coded(
            "channels_mod_self",
            "You cannot appoint yourself as a moderator",
        ));
    }
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    let mut bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mut mods = load_moderator_pubkeys(&state, &channel_id).await?;
    let was_banned = bans.contains(&pk);
    bans.retain(|existing| existing != &pk);
    if !mods.contains(&pk) {
        if mods.len() >= CHANNEL_MOD_LIST_MAX {
            return Err(coded_ctx(
                "channels_mod_list_full",
                format!("Moderator list is full (max {CHANNEL_MOD_LIST_MAX})"),
                CHANNEL_MOD_LIST_MAX,
            ));
        }
        mods.push(pk);
    }
    commit_channel_unban(
        &state,
        &owned,
        &owned.row.topic,
        &owned.row.welcome,
        &bans,
        &mods,
        pk,
    )
    .await?;
    // Appointing lifts a ban, so it owes what lifting one does: the ban may
    // have rotated the key past them, and without it the new moderator sits
    // "key behind", unable to post, until the next routine reseal.
    if was_banned {
        reseal_current_epoch_to_member(&state, &owned, pk).await?;
    }
    Ok(())
}

#[ember_macros::command]
pub async fn remove_channel_moderator(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    member_pubkey: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to moderate this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let pk = parse_member_pubkey(&member_pubkey)?;
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mut mods = load_moderator_pubkeys(&state, &channel_id).await?;
    mods.retain(|existing| existing != &pk);
    commit_channel_moderation(
        &state,
        &owned,
        &owned.row.topic,
        &owned.row.welcome,
        &bans,
        &mods,
    )
    .await?;
    Ok(())
}

/// Nominate who may take the room over if the owner stops republishing, and
/// after how long. Both facts ride the owner-signed moderation record, so every
/// member can check a later claim against them.
#[ember_macros::command]
pub async fn set_channel_successor_nominee(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    member_pubkey: Option<String>,
    claim_after_days: Option<u16>,
) -> Result<ChannelInfo, String> {
    // A hand-off, only deferred: guarded as `transfer_channel_ownership` is.
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to edit this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let nominee = match member_pubkey.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => {
            let pk = parse_member_pubkey(raw)?;
            if pk == state.identity.ed25519_public_key {
                return Err(coded(
                    "channels_mod_self",
                    "You cannot nominate yourself as successor",
                ));
            }
            Some(pk)
        }
    };
    // No nominee means no succession, whatever window was asked for.
    let days = if nominee.is_none() {
        0
    } else {
        claim_after_days
            .unwrap_or(channel::CLAIM_AFTER_DAYS_DEFAULT)
            .clamp(channel::CLAIM_AFTER_DAYS_MIN, channel::CLAIM_AFTER_DAYS_MAX)
    };
    let snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    if nominee.is_some() {
        // Nominating somebody who is not in the room, or is banned from it,
        // would hand it to nobody.
        let member_hex = nominee.map(hex::encode).unwrap_or_default();
        let db = state.db.clone();
        let id = channel_id.clone();
        let ok = tokio::task::spawn_blocking(move || {
            let members = db.list_channel_members(&id)?;
            Ok::<_, anyhow::Error>(members.into_iter().any(|m| {
                m.member_pubkey.eq_ignore_ascii_case(&member_hex) && !m.banned
            }))
        })
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_moderation_failed", "Could not load members", e))?;
        if !ok {
            return Err(coded(
                "channels_member_not_in_channel",
                "That person is no longer a member of this channel",
            ));
        }
    }
    // Carried in memory rather than written first, exactly as
    // `set_channel_invite_policy` does it. `commit_channel_moderation` builds the
    // published tail from this row *and* applies the same snapshot locally, so
    // passing the requested value makes the change atomic: either it publishes
    // and is stored, or neither happens. Writing the column up front meant a
    // commit that refused — a record that no longer fits, a stale timestamp —
    // returned an error for a nomination the database had in fact accepted, so
    // this device honoured a successor the room had never been told about.
    let nominee_hex = nominee.map(hex::encode).unwrap_or_default();
    let owned = OwnedChannel {
        row: StoredChannel {
            successor_nominee: nominee_hex,
            claim_after_days: i64::from(days),
            ..owned.row.clone()
        },
        ..owned
    };

    // Publishes the nomination and stores it, in that order and as one step.
    let bans = load_banned_pubkeys(&state, &channel_id).await?;
    let mods = load_moderator_pubkeys(&state, &channel_id).await?;
    commit_channel_moderation(
        &state,
        &owned,
        &owned.row.topic,
        &owned.row.welcome,
        &bans,
        &mods,
    )
    .await?;
    // Only once the commit has landed: a registry told first would hold a
    // nominee the room never had whenever the commit then refused. Outside the
    // moderation lock, which serialises every room and has nothing left to
    // guard here; the owner loop re-sends the nominee if this one is lost.
    drop(snapshot);
    register_nominee_with_registry(&state, &owned, nominee.as_ref(), u32::from(days)).await;
    channel_info_from_id(&state, &channel_id).await
}

/// Tell the name registry who may inherit the room's name.
///
/// Members learn the nomination from the moderation record, but the registry
/// cannot read that. Without this a nominee could take the room and still not
/// move its name — or, once withdrawn, still move it after being banned.
/// Not fatal on failure: the owner's periodic republish re-sends the current
/// nominee, so an unreachable registry only delays it catching up.
async fn register_nominee_with_registry(
    state: &AppState,
    owned: &OwnedChannel,
    nominee: Option<&[u8; 32]>,
    claim_after_days: u32,
) {
    let url = rendezvous_url(state).await;
    if url.is_empty() {
        return;
    }
    if let Err(e) = registry_call(crate::network::rendezvous::register_channel_nominee(
        &url,
        &owned.ident.channel_id,
        &owned.ident.pubkey,
        &owned.ident.seed(),
        nominee,
        claim_after_days,
    ))
    .await
    {
        tracing::warn!(
            channel_id = %owned.row.channel_id,
            error = ?e,
            "saved the nominee but could not update the name registry"
        );
    }
}

/// Take over a room whose owner has gone silent, as the member they nominated.
///
/// Mints a fresh room key — the old owner's seed is never copied — and publishes
/// a claim every member checks against the nomination in the owner's last signed
/// record before following it.
#[ember_macros::command]
pub async fn claim_channel_ownership(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
) -> Result<ChannelInfo, String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to claim this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let snapshot = moderation_lock().lock().await;
    let row = load_joined_channel(&state, &channel_id).await?;
    if row.is_owner || !row.successor_id.is_empty() {
        return Err(coded(
            "channels_handoff_failed",
            "This room does not need claiming",
        ));
    }
    let our_hex = hex::encode(state.identity.ed25519_public_key);
    if !row.successor_nominee.eq_ignore_ascii_case(&our_hex) {
        return Err(coded(
            "channels_not_nominee",
            "The owner nominated somebody else",
        ));
    }
    // No point minting a room every other member will refuse to follow.
    if self_banned_from(&state, &row, "channels_handoff_failed").await? {
        return Err(coded(
            "channels_banned",
            "You are banned from this channel",
        ));
    }
    if row.claim_after_days <= 0 || row.moderation_updated_at <= 0 {
        return Err(coded(
            "channels_claim_too_early",
            "This room has no succession window set",
        ));
    }
    // Our snapshot only means the owner is gone if we have actually been asking.
    // Otherwise a nominee who had been offline past the window would, on
    // startup, claim a room whose owner never stopped publishing — and every
    // other member would rightly refuse it, leaving the nominee alone on a
    // successor room while the real one carried on without them.
    if !channel::owner_silence_is_confirmed(row.moderation_checked_at) {
        return Err(coded(
            "channels_claim_unverified",
            "Still checking whether the owner is active; try again shortly",
        ));
    }
    let now = chrono::Utc::now().timestamp();
    if now.saturating_sub(row.moderation_updated_at)
        < row.claim_after_days.saturating_mul(86_400)
    {
        return Err(coded(
            "channels_claim_too_early",
            "The owner has not been silent long enough yet",
        ));
    }

    // The successor is ours, so made the way a room we create is.
    let successor = {
        let db = state.db.clone();
        let identity_seed = state.identity.ed25519_secret_key;
        tokio::task::spawn_blocking(move || {
            crate::network::channel_membership::mint_owned_room_identity(&db, &identity_seed).0
        })
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    };
    let private = row.visibility == CHANNEL_KIND_PRIVATE;
    let seed = successor.seed();
    let old_pubkey = hex::decode(&row.pubkey)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| coded("channels_not_found", "Channel not found"))?;
    let mut old_id = [0u8; 16];
    hex::decode_to_slice(&channel_id, &mut old_id)
        .map_err(|_| coded("channels_not_found", "Channel not found"))?;

    // Install locally first: if the publish fails we are still the owner of a
    // successor room our own members can be pointed at on the next republish,
    // rather than having announced a room we do not hold the key to.
    let db = state.db.clone();
    let old = channel_id.clone();
    let successor_pk_hex = hex::encode(successor.pubkey);
    let successor_id_hex = hex::encode(successor.channel_id);
    let applied = tokio::task::spawn_blocking(move || {
        db.apply_claimed_channel_handoff(&old, &successor_pk_hex, &successor_id_hex, private, Some(&seed))
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_handoff_failed", "Could not claim the room", e))?;
    // Refused: the room moved or was deleted since it was loaded. Publishing
    // the claim anyway would send the members to a successor nobody holds.
    if !applied {
        return Err(coded(
            "channels_handoff_failed",
            "This room does not need claiming",
        ));
    }
    // Made here, as a created room is: its first snapshot is the one below.
    crate::network::channel_membership::note_channel_moderation_read(
        successor.channel_id,
        true,
        chrono::Utc::now().timestamp(),
    );
    // Everything that needed serialising is now in the database, and the room
    // reads as claimed, so a second attempt is refused by the guard above
    // rather than by this lock. Released before the network work because
    // `MODERATION_LOCK` is a single mutex across every room and the two calls
    // below wait on the DHT and then on Rendezvous — holding it across them
    // froze bans, topic edits and key rotation in every *other* room for the
    // best part of a minute. `commit_channel_moderation` was changed to
    // queue-rather-than-await for the same reason; this path was missed.
    drop(snapshot);

    let claim = SignedRecord::channel_succession_claim(
        old_id,
        old_pubkey,
        &successor.pubkey,
        row.moderation_updated_at,
        private,
        &crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key),
    );
    if let Err(e) = publish_signed_record(&state, claim).await {
        tracing::warn!(
            channel_id = %channel_id,
            error = %e,
            "claimed a room locally but could not publish the claim yet"
        );
    }
    // Kept for republishing, which is also what covers a publish that failed
    // just now: a member away for the day the claim lived on older storers, and
    // the silent owner when they come back, have no other way to find it.
    {
        let db = state.db.clone();
        let old = channel_id.clone();
        let old_pubkey_hex = row.pubkey.clone();
        let successor_pk_hex = hex::encode(successor.pubkey);
        let witnessed = row.moderation_updated_at;
        if let Err(e) = tokio::task::spawn_blocking(move || {
            db.retire_channel_claim(
                &old,
                &old_pubkey_hex,
                witnessed,
                &successor_pk_hex,
                private,
                chrono::Utc::now().timestamp(),
            )
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r)
        {
            tracing::warn!(channel_id = %channel_id, error = %e, "could not keep the claim for republishing");
        }
    }

    // Take the name with us. Signed with our *user* key: the owner registered
    // us as their nominee, and the registry checks their claim has been stale
    // for the window they published — the same silence we just proved against
    // their moderation record.
    let url = rendezvous_url(&state).await;
    if !url.is_empty() {
        if let Err(e) = registry_call(crate::network::rendezvous::handover_channel_name(
            &url,
            &old_id,
            &successor.channel_id,
            &successor.pubkey,
            &state.identity.ed25519_public_key,
            &state.identity.ed25519_secret_key,
        ))
        .await
        {
            // The room is ours either way; only its directory name is behind,
            // and the periodic refresh retries the claim.
            tracing::warn!(
                channel_id = %channel_id,
                error = ?e,
                "claimed the room but could not move its registry name yet"
            );
        }
    }

    // Rotate the successor room straight away, and let that be what every
    // member converges on.
    //
    // The room inherits the predecessor's *current* content key, and each member
    // computes that from whichever epoch they had reached — so a member who
    // never caught up would inherit a different secret and be unable to talk to
    // anyone. Rotating fixes it for good, because the new key reaches each
    // member sealed pairwise against our identity: that needs only our pubkey,
    // which we sign into the moderation record below, and their own seed. No
    // shared secret has to have survived the handoff for this to work.
    let successor_id_hex = hex::encode(successor.channel_id);
    // Retaken for the successor room's own moderation write, which is a commit
    // like any other and has to serialise with the rest.
    let _snapshot = moderation_lock().lock().await;
    match load_owned_channel(&state, &successor_id_hex).await {
        Ok(owned) => {
            let bans = load_banned_pubkeys(&state, &successor_id_hex)
                .await
                .unwrap_or_default();
            let mods = load_moderator_pubkeys(&state, &successor_id_hex)
                .await
                .unwrap_or_default();
            // Not `rotate_and_commit`, because the two halves are not equally
            // optional here: the commit is also the first record naming us as
            // owner, which is what lets members derive the pairwise key at all.
            // A room that failed to rotate still works — everyone inherited a
            // key — so the snapshot goes out either way. What must not survive
            // is the reverse: a rotation the snapshot never announced leaves us
            // sealing traffic under an epoch nobody has been told to fetch.
            // Held, as `rotate_and_commit` holds it, until the commit or the
            // undo is done: a settings pass in between would sign a commitment
            // to a key that may yet be taken back.
            let rotating = private.then(|| RotatingRoom::begin(&successor_id_hex));
            let rotated = match rotate_channel_key(&state, &owned, &bans).await {
                Ok(rotated) => rotated,
                Err(e) => {
                    tracing::warn!(channel_id = %successor_id_hex, error = %e, "could not rotate the claimed room");
                    None
                }
            };
            match commit_channel_moderation(
                &state,
                &owned,
                &owned.row.topic,
                &owned.row.welcome,
                &bans,
                &mods,
            )
            .await
            {
                Ok(_) if rotated.is_some() || !private => {
                    drop(rotating);
                    if let Some(rotated) = rotated {
                        hand_out_rotated_key(&state, &owned, rotated).await;
                    }
                }
                // The one rotation this room is owed, and nothing else is going
                // to mint it: the claim left no mark for the owned-room pass,
                // whose rotation would have raced this one for the same epoch.
                // Marked now that ours did not land, and that pass retries it.
                outcome => {
                    if let Err(e) = outcome {
                        tracing::warn!(channel_id = %successor_id_hex, error = %e, "could not publish the claimed room's first record");
                        undo_rotation(&state, &owned, rotated.as_ref().map(|rotated| rotated.epoch)).await;
                    }
                    drop(rotating);
                    let db = state.db.clone();
                    let id = successor_id_hex.clone();
                    let _ = tokio::task::spawn_blocking(move || db.mark_channel_rotate_pending(&id)).await;
                }
            }
        }
        Err(e) => {
            tracing::warn!(channel_id = %successor_id_hex, error = %e, "claimed room is not loadable as owned");
        }
    }
    channel_info_from_id(&state, &successor_id_hex).await
}

/// How many rooms one round of sizing asks the network about. Each costs a
/// FIND_VALUE or two, so this is the ceiling on what an open page adds. The
/// rooms left out are the first of the next round.
const MAX_PRESENCE_PROBE_ROOMS: usize = 24;

/// Walks after room sizes at any one time, however many rounds are under way.
/// Automatic walks share 48 of the search manager's slots, of which Discover's
/// own take 16; the rest have to do for download sources and publishing too.
static SIZE_WALKS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(14);

/// How a pass over some rooms asks: how long for each, and how many at once,
/// each taking one of [`SIZE_WALKS`] or two.
#[derive(Clone, Copy)]
struct SizePass {
    timeout_ms: u64,
    at_once: usize,
}

/// For rooms with no size to show. The nodes that hold a room's presence have
/// mostly answered by then, and who they name is there: it can only be short.
const FIRST_SIZE_PASS: SizePass = SizePass { timeout_ms: 4_000, at_once: 8 };

/// For the rest, and to complete the first: long enough for most walks to end,
/// which is what may lower a size. One that settles does so after 5 seconds
/// without a new record, and lookups have averaged 10 seconds and more
/// (`docs/ember-dht.md`), so within 6 almost none ended, and what they had found
/// was thrown away.
const FULL_SIZE_PASS: SizePass = SizePass { timeout_ms: 15_000, at_once: 6 };

/// How recently a member must have announced themselves to be counted. Two
/// republish intervals, so one missed announcement does not drop somebody, and
/// what the roster's presence dot allows a member known only from the DHT,
/// which is all anyone is in a room we are not in.
const PRESENCE_FRESH_SECS: i64 = channel::PRESENCE_FRESH_SECS;

/// Shortest gap between two lookups of one room's size, under the page's own
/// period so a timer that runs a little early still gets a round.
const ROOM_SIZE_MIN_GAP: Duration = Duration::from_secs(25);

/// How long a size is shown without a newer one. Past it, none of those it
/// counted is known to be there still.
const ROOM_SIZE_KEEP: Duration = Duration::from_secs(PRESENCE_FRESH_SECS as u64);

/// Rooms remembered. Public listings are free to publish.
const MAX_ROOM_SIZES: usize = 2_048;

/// What is known of the size of a public room we are not in.
#[derive(Clone, Copy, Default)]
struct RoomSize {
    /// Members present, how many of them are friends, and when that was read.
    read: Option<(i64, i64, std::time::Instant)>,
    /// When it was last looked up, whether or not that got an answer.
    asked: Option<std::time::Instant>,
    /// When a round took it, until that round is done with it: one of 24 rooms
    /// can outlast the gap between two.
    taken: Option<std::time::Instant>,
}

/// How long a round may keep a room from the next. Past any round's length, so
/// only for one that was given up.
const ROOM_SIZE_TAKEN_MAX: Duration = Duration::from_secs(180);

impl RoomSize {
    fn known(&self, now: std::time::Instant) -> Option<(i64, i64)> {
        self.read
            .filter(|(_, _, at)| now.saturating_duration_since(*at) < ROOM_SIZE_KEEP)
            .map(|(count, friends, _)| (count, friends))
    }
}

/// Room sizes by channel id, for as long as Ember runs. The page used to be
/// the only place that had them, so leaving it lost them all, and they came
/// back only once a whole Discover walk had finished.
fn room_sizes() -> &'static parking_lot::Mutex<std::collections::HashMap<String, RoomSize>> {
    static SIZES: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashMap<String, RoomSize>>> =
        std::sync::OnceLock::new();
    SIZES.get_or_init(Default::default)
}

/// Put the sizes known now on `rows`.
fn add_known_sizes(rows: &mut [GatheredChannelInfo]) {
    let sizes = room_sizes().lock();
    let now = std::time::Instant::now();
    for row in rows {
        if let Some((count, friends)) = sizes.get(&row.channel_id).and_then(|size| size.known(now)) {
            row.member_count = Some(count);
            row.friends_present = Some(friends);
        }
    }
}

/// The rooms of `rooms` to size this round, marked as asked: those never asked
/// about first, then those asked longest ago, so a directory longer than one
/// round is worked through rather than its first rooms asked every time.
fn rooms_to_size(
    sizes: &mut std::collections::HashMap<String, RoomSize>,
    rooms: Vec<([u8; 16], [u8; 32])>,
    now: std::time::Instant,
) -> Vec<([u8; 16], [u8; 32])> {
    if sizes.len() > MAX_ROOM_SIZES {
        sizes.retain(|_, size| {
            size.asked.is_some_and(|at| now.saturating_duration_since(at) < ROOM_SIZE_KEEP)
        });
    }
    let mut due: Vec<_> = rooms
        .into_iter()
        .map(|room| (sizes.get(&hex::encode(room.0)).copied().unwrap_or_default(), room))
        .filter(|(size, _)| {
            size.taken.is_none_or(|at| now.saturating_duration_since(at) >= ROOM_SIZE_TAKEN_MAX)
        })
        .map(|(size, room)| (size.asked, room))
        .filter(|(asked, _)| asked.is_none_or(|at| now.saturating_duration_since(at) >= ROOM_SIZE_MIN_GAP))
        .collect();
    due.sort_by_key(|(asked, _)| *asked);
    due.truncate(MAX_PRESENCE_PROBE_ROOMS);
    for (_, (id, _)) in &due {
        let size = sizes.entry(hex::encode(id)).or_default();
        (size.asked, size.taken) = (Some(now), Some(now));
    }
    due.into_iter().map(|(_, room)| room).collect()
}

/// The presence epochs in which a member who is here may have announced
/// themselves last. The key changes every 15 minutes and a member announces
/// every 10, so for most of an epoch some are still under the one before:
/// looking only under the current one, the count fell to nothing at each change
/// and took minutes to climb back.
fn presence_epochs_to_count(now: i64) -> Vec<i64> {
    let epoch = channel::presence_epoch(now);
    let into = now - epoch * channel::PRESENCE_EPOCH_SECS;
    if into <= channel::PRESENCE_REPUBLISH_SECS + channel::PRESENCE_RETRY_SECS {
        vec![epoch, epoch - 1]
    } else {
        vec![epoch]
    }
}

/// How many members the presence records in `blobs` show in a room now, and how
/// many of them are friends: a public room's presence names each member by the
/// identity key the friends list holds. A member's newest record stands, and
/// between two as new, the one that says they left. Not `us`: we are not in the
/// room, whatever a node that missed our leaving still holds.
fn count_present(
    blobs: &[Vec<u8>],
    channel_id: &[u8; 16],
    us: &[u8; 32],
    friends: &std::collections::HashSet<[u8; 32]>,
    now: i64,
) -> (i64, i64) {
    let mut newest: std::collections::HashMap<[u8; 32], (i64, bool)> = std::collections::HashMap::new();
    for member in blobs
        .iter()
        .filter_map(|blob| SignedRecord::parse_channel_presence_member(blob, channel_id, None))
    {
        let said = (member.timestamp, member.departed);
        newest
            .entry(member.publisher_key)
            .and_modify(|held| *held = (*held).max(said))
            .or_insert(said);
    }
    let present = newest.iter().filter(|(key, (at, departed))| {
        *key != us && !*departed && now.saturating_sub(*at) <= PRESENCE_FRESH_SECS
    });
    let (mut count, mut friends_here) = (0, 0);
    for (key, _) in present {
        count += 1;
        friends_here += i64::from(friends.contains(key));
    }
    (count, friends_here)
}

/// Whether a count stands. One that few nodes answered for, or from a walk cut
/// short, says who is there, not who is missing, so it may not lower what is
/// known, nor call a room empty.
fn size_stands(count: i64, settled: bool, known: Option<i64>) -> bool {
    settled || count >= known.unwrap_or(1)
}

/// Read one room's size, and whether that is all of it: a walk cut short may
/// have missed some. `None` when the network did not answer well enough to
/// tell.
///
/// A public room's presence key folds in `public_join_secret`, which *is* the
/// channel pubkey, and its presence extra is unsealed — so a directory listing
/// alone is enough to read the room's size. Private rooms fold in a real secret
/// and stay uncountable on purpose, which is why they never reach here.
///
/// One walk per key: extra FIND_VALUE keys intersect by `file_hash`, which
/// would drop members who are only under one of them.
async fn read_room_size(
    state: &AppState,
    channel_id: [u8; 16],
    pubkey: [u8; 32],
    friends: &std::collections::HashSet<[u8; 32]>,
    timeout_ms: u64,
) -> Result<Option<(i64, i64, bool)>, String> {
    let now = chrono::Utc::now().timestamp();
    let secret = channel::public_join_secret(&pubkey);
    let walks = futures::future::join_all(presence_epochs_to_count(now).into_iter().map(|epoch| {
        let key = channel::presence_key(&channel_id, &secret, epoch);
        async move {
            // Never closed, so this only waits.
            let _slot = SIZE_WALKS.acquire().await;
            find_raw_key(state, key, None, RawLookup::Settling, timeout_ms).await
        }
    }))
    .await;
    let mut blobs = Vec::new();
    let mut settled = true;
    for walk in walks {
        let walk = walk?;
        settled &= walk.finished
            && walk.responded >= crate::commands::channel_recovery::MIN_RESPONDERS_FOR_ABSENCE;
        blobs.extend(walk.blobs);
    }
    let us = state.identity.ed25519_public_key;
    let (count, friends_here) = count_present(&blobs, &channel_id, &us, friends, now);
    let known = room_sizes()
        .lock()
        .get(&hex::encode(channel_id))
        .and_then(|size| size.known(std::time::Instant::now()))
        .map(|(count, _)| count);
    Ok(size_stands(count, settled, known).then_some((count, friends_here, settled)))
}

/// A public room the page wants the size of.
#[derive(serde::Deserialize)]
pub struct RoomToSize {
    pub channel_id: String,
    pub pubkey: String,
}

/// One room's size, sent on `ember:channel-size` as soon as it is read.
#[derive(Clone, serde::Serialize)]
struct ChannelSizeUpdate {
    channel_id: String,
    member_count: i64,
    friends_present: i64,
}

/// Keep a room's size and tell the page.
fn note_room_size(app: &crate::host::AppHandle, channel_id: String, member_count: i64, friends_present: i64) {
    room_sizes().lock().entry(channel_id.clone()).or_default().read =
        Some((member_count, friends_present, std::time::Instant::now()));
    let _ = app.emit(
        "ember:channel-size",
        ChannelSizeUpdate { channel_id, member_count, friends_present },
    );
}

/// Size `rooms` as `pass` says. Returns those with no size yet, or one that may
/// be short.
async fn size_rooms(
    app: &crate::host::AppHandle,
    state: &AppState,
    rooms: Vec<([u8; 16], [u8; 32])>,
    friends: &std::collections::HashSet<[u8; 32]>,
    pass: SizePass,
) -> Vec<([u8; 16], [u8; 32])> {
    use futures::StreamExt;

    let mut unsettled = Vec::new();
    // Unordered: an ordered buffer keeps a finished walk's slot until every
    // walk ahead of it is done, so one slow key would stall the rest.
    let mut reads = futures::stream::iter(rooms)
        .map(|(id, pubkey)| async move {
            ((id, pubkey), read_room_size(state, id, pubkey, friends, pass.timeout_ms).await)
        })
        .buffer_unordered(pass.at_once);
    while let Some((room, read)) = reads.next().await {
        let channel_id = hex::encode(room.0);
        match read {
            Ok(Some((count, friends_here, settled))) => {
                note_room_size(app, channel_id, count, friends_here);
                if !settled {
                    unsettled.push(room);
                }
            }
            Ok(None) => unsettled.push(room),
            // Refused, not unanswered: the search table was full. First in the
            // next round.
            Err(error) => {
                tracing::debug!(%channel_id, %error, "room size lookup refused");
                if let Some(size) = room_sizes().lock().get_mut(&channel_id) {
                    size.asked = None;
                }
            }
        }
    }
    unsettled
}

/// The size of a public room we are about to leave, by its roster: who is there
/// besides us, and how many of them are friends. `None` for a private room, and
/// when nobody else is known to be there, which a lookup has to tell. Blocking.
fn size_left_behind(db: &Database, channel_id: &str, our_pk: &str) -> anyhow::Result<Option<(i64, i64)>> {
    if db.get_channel(channel_id)?.is_none_or(|row| row.visibility == CHANNEL_KIND_PRIVATE) {
        return Ok(None);
    }
    let id = channel_id_bytes(channel_id).map_err(anyhow::Error::msg)?;
    let friends: std::collections::HashSet<String> =
        db.get_friend_public_keys()?.into_iter().map(|(_, key)| hex::encode(key)).collect();
    let others: Vec<(String, i64)> = db
        .joined_room_members()?
        .into_iter()
        .filter(|(room, member, _)| room == channel_id && !member.eq_ignore_ascii_case(our_pk))
        .map(|(_, member, last_seen)| (member, last_seen))
        .collect();
    let marks = channel_presence::marks().lock().room(&id);
    let now = chrono::Utc::now().timestamp();
    let count = |friends_only: bool| {
        let rows = others
            .iter()
            .filter(|(member, _)| !friends_only || friends.contains(&member.to_ascii_lowercase()))
            .map(|(member, last_seen)| (member.as_str(), *last_seen));
        channel_presence::present_count(rows, &marks, our_pk, now)
    };
    let here = count(false);
    Ok((here > 0).then(|| (here, count(true))))
}

/// Look up how many members are present in `rooms`, public rooms we are not
/// in, a round at a time (see [`rooms_to_size`]). Apart from the Discover walk,
/// whose sixteen shards can take most of a minute: a size is worth having
/// sooner and more often than a new listing.
#[ember_macros::command]
pub async fn refresh_channel_sizes(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    rooms: Vec<RoomToSize>,
) -> Result<(), String> {
    require_ember(&state).await?;
    let rooms: Vec<([u8; 16], [u8; 32])> = rooms
        .into_iter()
        .take(MAX_ROOM_SIZES)
        .filter_map(|room| {
            let pubkey = <[u8; 32]>::try_from(hex::decode(&room.pubkey).ok()?).ok()?;
            let id = <[u8; 16]>::try_from(hex::decode(&room.channel_id).ok()?).ok()?;
            (channel::channel_id_from_pubkey(&pubkey) == id).then_some((id, pubkey))
        })
        .collect();
    let due = rooms_to_size(&mut room_sizes().lock(), rooms, std::time::Instant::now());
    if due.is_empty() {
        return Ok(());
    }
    let db = state.db.clone();
    let friends: std::collections::HashSet<[u8; 32]> =
        tokio::task::spawn_blocking(move || db.get_friend_public_keys())
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default()
            .into_iter()
            .map(|(_, key)| key)
            .collect();
    let round: Vec<String> = due.iter().map(|(id, _)| hex::encode(id)).collect();
    let (new, mut rest): (Vec<_>, Vec<_>) = {
        let sizes = room_sizes().lock();
        let now = std::time::Instant::now();
        due.into_iter()
            .partition(|(id, _)| sizes.get(&hex::encode(id)).and_then(|size| size.known(now)).is_none())
    };
    rest.extend(size_rooms(&app, &state, new, &friends, FIRST_SIZE_PASS).await);
    size_rooms(&app, &state, rest, &friends, FULL_SIZE_PASS).await;
    let mut sizes = room_sizes().lock();
    for room in round {
        if let Some(size) = sizes.get_mut(&room) {
            size.taken = None;
        }
    }
    Ok(())
}

/// Turn one shard's raw `FOUND_VALUE` blobs into public room listings, each
/// with the signed timestamp of the record it came from.
///
/// Several storers can hold different generations of one room's record, so
/// the same room can appear more than once; [`merge_signed_listing`] keeps the
/// newest. An index record flagged private is dropped here: this build
/// publishes none, but one from an older build, or from anyone holding a room
/// key, must not put a private room in front of a browse.
fn listings_from_blobs(
    blobs: Vec<Vec<u8>>,
    joined_ids: &std::collections::HashSet<String>,
) -> Vec<(GatheredChannelInfo, i64)> {
    let mut out = Vec::new();
    for blob in blobs {
        let Some(rec) = SignedRecord::from_value_blob(&blob) else {
            continue;
        };
        if rec.record_type != crate::network::ember::dht::publish::RECORD_TYPE_CHANNEL {
            continue;
        }
        if !rec.channel_store_ok() {
            continue;
        }
        // Only an index record is signed by the room's own key. A storer
        // accepts a presence record under any key, from anyone, so one filed
        // in a shard would otherwise pass as the room's listing and put a
        // stranger's name and language on it.
        let Some(meta) = rec
            .channel
            .as_ref()
            .filter(|m| m.kind == crate::network::ember::dht::publish::CHANNEL_KIND_INDEX)
        else {
            continue;
        };
        let private = meta.is_private();
        if private {
            continue;
        }
        let id_hex = hex::encode(rec.file_hash);
        out.push((
            GatheredChannelInfo {
                channel_id: id_hex.clone(),
                pubkey: hex::encode(rec.ember_file_hash),
                name: discovered_room_name(&rec.file_name, &id_hex),
                private,
                joined: joined_ids.contains(&id_hex),
                member_count: None,
                language: crate::network::ember::dht::publish::channel_language_from_file_size(
                    rec.file_size,
                )
                .unwrap_or("")
                .to_string(),
                friends_present: None,
                listed_since: None,
            },
            rec.timestamp,
        ));
    }
    out
}

/// Fold one signed listing into the rows gathered so far. Returns the row to
/// re-emit when it adds a room or changes one.
///
/// Where a gathered row came from: its index in the output, the timestamp of
/// the newest signed listing folded into it, and whether the Rendezvous
/// directory supplied it.
type ListingOrigin = (usize, Option<i64>, bool);

/// `signed_at` tracks each row's [`ListingOrigin`]. The directory is unsigned
/// and knows nothing of the room's language, so signed listings for one of
/// its rooms bring the language in and leave the registry's name standing
/// whatever order storers answer in. Between signed listings the newest wins
/// outright, so a storer still holding a stale generation cannot put back a
/// name or language the owner has since changed.
fn merge_signed_listing(
    out: &mut Vec<GatheredChannelInfo>,
    signed_at: &mut std::collections::HashMap<String, ListingOrigin>,
    listing: GatheredChannelInfo,
    timestamp: i64,
) -> Option<GatheredChannelInfo> {
    match signed_at.get_mut(&listing.channel_id) {
        None => {
            signed_at.insert(listing.channel_id.clone(), (out.len(), Some(timestamp), false));
            out.push(listing.clone());
            Some(listing)
        }
        Some((i, seen, from_directory)) => {
            if seen.is_some_and(|prev| prev >= timestamp) {
                return None;
            }
            let row = &mut out[*i];
            if !*from_directory {
                row.name = listing.name;
            }
            *seen = Some(timestamp);
            row.language = listing.language;
            Some(row.clone())
        }
    }
}

/// Display name for a room nobody here has joined, from a name its publisher
/// chose.
///
/// Discover is the one route into the room list that does not pass through
/// `accept_invite`, so it has to do the same trimming that path does. The
/// record's own cap is a kilobyte and says nothing about characters, which
/// leaves an unfiltered name free to run past every column the page has and
/// to carry zero-width and bidi controls — a listing that reads as a
/// well-known room while pointing somewhere else. The identity underneath is
/// verified (`channel_id == BLAKE3(pubkey)`), so only the label is at stake,
/// but the label is what the user clicks.
///
/// A name that sanitizes away to nothing falls back to the short id, which is
/// what a room that never had a name already shows.
fn discovered_room_name(raw: &str, channel_id_hex: &str) -> String {
    let cleaned = crate::security::sanitize_remote_text(raw, MAX_CHANNEL_NAME_CHARS);
    if !cleaned.is_empty() {
        return cleaned;
    }
    channel_id_hex
        .get(..8)
        .unwrap_or(channel_id_hex)
        .to_string()
}

/// Our own rooms and the Discover cache, for the Discover views. Our rooms
/// fail the read, as in `list_channels`: read as none, every room we are in
/// was offered to join and every one we hid came back. The cache only lends
/// hints, so it may fail quietly. Blocking.
fn discover_room_lists(db: &Database) -> anyhow::Result<(Vec<StoredChannel>, Vec<CachedChannel>)> {
    let local = db.list_channels()?;
    Ok((local, db.list_cached_channels().unwrap_or_default()))
}

/// How long a room a walk heard stays listed through walks that miss it.
///
/// A listing is filed on the nodes its owner saw as closest when it published,
/// so until replication evens them out, nodes hold different listings under
/// one shard. A walk that heard four of them is settled, and a room none of
/// those four held dropped off Discover until a later walk reached one that
/// did: rooms vanished and came back at random, a minute apart.
const DISCOVER_ABSENCE_GRACE_SECS: i64 = 10 * 60;

/// Cached rooms heard within [`DISCOVER_ABSENCE_GRACE_SECS`]. A hint, so a
/// failed read is none.
fn rooms_heard_lately(db: &Database) -> std::collections::HashSet<String> {
    db.channel_listings_heard_since(chrono::Utc::now().timestamp() - DISCOVER_ABSENCE_GRACE_SECS)
        .unwrap_or_default()
}

/// The rooms the last finished walk listed, carried ones included, and when:
/// what Discover was showing.
fn last_walk_rooms() -> &'static parking_lot::Mutex<Option<(std::time::Instant, std::collections::HashSet<String>)>> {
    static LAST: std::sync::OnceLock<
        parking_lot::Mutex<Option<(std::time::Instant, std::collections::HashSet<String>)>>,
    > = std::sync::OnceLock::new();
    LAST.get_or_init(Default::default)
}

/// What a page opened now should start from: the last walk's rooms while that
/// walk is inside [`DISCOVER_ABSENCE_GRACE_SECS`], or `None` to show the cache.
fn rooms_the_last_walk_listed() -> Option<std::collections::HashSet<String>> {
    let grace = std::time::Duration::from_secs(DISCOVER_ABSENCE_GRACE_SECS as u64);
    last_walk_rooms()
        .lock()
        .as_ref()
        .filter(|(at, _)| at.elapsed() < grace)
        .map(|(_, rooms)| rooms.clone())
}

fn inside_ids(rows: &[StoredChannel]) -> std::collections::HashSet<String> {
    rows.iter()
        .filter(|c| c.in_room_now())
        .map(|c| c.channel_id.clone())
        .collect()
}

/// How long a shard walk the network task refused waits before asking again.
/// A refusal means the background search pool was full; walks there finish
/// or time out within seconds, so one more ask usually lands.
const INDEX_SHARD_RETRY_DELAY: Duration = Duration::from_secs(5);

/// What one public-index shard walk turned up.
pub(crate) struct ShardWalk {
    pub(crate) shard: u8,
    pub(crate) blobs: Vec<Vec<u8>>,
    /// Enough of the network answered that a listing missing from `blobs`
    /// can be taken as gone. A refused, timed-out or barely answered walk
    /// says nothing about the listings it did not return, and nor does one
    /// that did not read the whole shard: it may hold the missing ones too,
    /// and junk filling it would otherwise erase every listing it crowded out.
    pub(crate) settled: bool,
}

/// Whether what a shard walk came to settles it (see [`ShardWalk::settled`]).
pub(crate) fn shard_settled(find: &RawFind) -> bool {
    find.finished && find.whole && find.responded >= crate::commands::channel_recovery::MIN_RESPONDERS_FOR_ABSENCE
}

/// Walk one shard of a public index (rooms' or feeds'), asking once more if
/// the network task refused it.
///
/// Discover asks for all sixteen shards at once on a pool other automatic
/// work shares, so a refusal is routine; a timeout has already spent the
/// whole budget and is not repeated, and gives what it found by then.
pub(crate) async fn walk_index_shard(state: &AppState, shard: u8, key: [u8; 16]) -> ShardWalk {
    let mut walk = find_raw_key(state, key, None, RawLookup::Index, DEFAULT_FIND_TIMEOUT_MS).await;
    if walk.is_err() {
        tokio::time::sleep(INDEX_SHARD_RETRY_DELAY).await;
        walk = find_raw_key(state, key, None, RawLookup::Index, DEFAULT_FIND_TIMEOUT_MS).await;
    }
    match walk {
        Ok(find) => {
            if !find.finished {
                tracing::debug!(shard, found = find.blobs.len(), "index shard walk timed out");
            }
            ShardWalk { shard, settled: shard_settled(&find), blobs: find.blobs }
        }
        Err(error) => {
            tracing::debug!(shard, %error, "index shard walk refused twice");
            ShardWalk { shard, blobs: Vec::new(), settled: false }
        }
    }
}

/// Cached rooms this walk cannot rule out: filed under a shard that did not
/// settle, heard by a walk inside [`DISCOVER_ABSENCE_GRACE_SECS`] (`lately`),
/// or any of them when the directory could not be read. `skip` names rooms
/// already listed or not to be shown.
///
/// Without this a refused shard read as an empty one, and every room in it
/// dropped off Discover until a later walk happened to get through.
fn carry_forward_cached(
    cached: Vec<CachedChannel>,
    unsettled: &std::collections::HashSet<u8>,
    directory_read: bool,
    lately: &std::collections::HashSet<String>,
    skip: impl Fn(&str) -> bool,
) -> Vec<CachedChannel> {
    cached
        .into_iter()
        .filter(|c| !skip(&c.channel_id))
        .filter(|c| {
            let Some(id) = hex::decode(&c.channel_id)
                .ok()
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
            else {
                return false;
            };
            !directory_read || unsettled.contains(&channel::index_shard(&id)) || lately.contains(&c.channel_id)
        })
        .collect()
}

/// One shard's worth of listings, tagged with the walk that asked for them.
#[derive(Clone, serde::Serialize)]
struct GatheredChannelBatch<'a> {
    /// Echoed straight back from the caller.
    ///
    /// Shards from a finished walk can still be in the air when the next one
    /// starts, and the page had no way to tell them apart — it merged them into
    /// the new walk's results as though they had just been found. The caller
    /// names its own walk because the events begin arriving before this command
    /// returns, so nothing the return value carries could identify them in time.
    walk: &'a str,
    channels: &'a [GatheredChannelInfo],
}

/// Longest walk token echoed back. Local IPC, so this is hygiene rather than a
/// boundary: a token is a generated id, and a long one is a mistake either way.
const GATHER_WALK_MAX: usize = 64;

/// Walk the 16 public-index shards and return unique channel listings.
///
/// Each shard is emitted on `ember:channels-found` the moment it lands, so a
/// browse fills in as answers arrive instead of showing nothing until the
/// slowest walk gives up, and the merged result is cached for the next open.
/// The return value is still the complete set: a caller that ignores the
/// events behaves exactly as before.
#[ember_macros::command]
pub async fn gather_channels(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    walk: String,
) -> Result<Vec<GatheredChannelInfo>, String> {
    use futures::StreamExt;

    let walk: String = walk.chars().take(GATHER_WALK_MAX).collect();
    let emit = |channels: &[GatheredChannelInfo]| {
        let mut channels = channels.to_vec();
        add_known_sizes(&mut channels);
        let _ = app.emit(
            "ember:channels-found",
            GatheredChannelBatch {
                walk: &walk,
                channels: &channels,
            },
        );
    };

    require_ember(&state).await?;
    let db = state.db.clone();
    let ((local, cached), lately) =
        tokio::task::spawn_blocking(move || discover_room_lists(&db).map(|lists| (lists, rooms_heard_lately(&db))))
            .await
            .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("channels_list_failed", "Failed to list channels", e))?;
    let joined_ids = inside_ids(&local);
    let hidden: std::collections::HashSet<String> = local
        .iter()
        .filter(|c| c.deleted)
        .map(|c| c.channel_id.clone())
        .collect();
    let cached_languages: std::collections::HashMap<String, String> = cached
        .iter()
        .filter(|c| !c.language.is_empty())
        .map(|c| (c.channel_id.clone(), c.language.clone()))
        .collect();

    let url = rendezvous_url(&state).await;
    // The registry's deleted rooms, acted on as well as read: rooms we are in
    // are left, and those proved deleted removed. As last read here when the
    // registry cannot be reached, so a slow server does not put them back.
    let (directory, deleted) = tokio::join!(
        crate::network::rendezvous::fetch_channel_directory(&url, DIRECTORY_FETCH_TIMEOUT),
        super::room_deletion::settle_deleted_rooms(&app, &state),
    );
    // A rendezvous that is down or slow degrades Discover to whatever the DHT
    // walks below turn up, which is the right behaviour — but it used to be
    // indistinguishable from "the network has no rooms". Log it so an empty
    // Discover can be told apart from an unreachable directory.
    let directory_read = directory.is_ok();
    let directory = match directory {
        Ok(list) => list,
        Err(error) => {
            tracing::warn!(?error, "channel directory fetch failed; showing DHT results only");
            Vec::new()
        }
    };
    let mut walks: futures::stream::FuturesUnordered<_> = channel::all_index_keys()
        .into_iter()
        .zip(0u8..)
        .map(|(key, shard)| walk_index_shard(&state, shard, key))
        .collect();

    let mut signed_at: std::collections::HashMap<String, ListingOrigin> =
        std::collections::HashMap::new();
    let mut out: Vec<GatheredChannelInfo> = Vec::new();
    for listing in directory {
        let id = listing.channel_id.to_ascii_lowercase();
        if deleted.contains(&id) {
            continue;
        }
        // Directory rows are the one channel listing that arrives unsigned, so
        // this is the only place the id has to be checked against the key it
        // claims. A room's id *is* BLAKE3 of its pubkey, so a row that
        // disagrees with itself was forged or corrupted in transit.
        // `ChannelInvite::parse` already refuses the pair, but finding out at
        // Join reads as "this app is broken" rather than "that listing was".
        let pubkey_hex = listing.pubkey.to_ascii_lowercase();
        let Some(pubkey) = hex::decode(&pubkey_hex)
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
        else {
            continue;
        };
        if hex::encode(channel::channel_id_from_pubkey(&pubkey)) != id {
            continue;
        }
        if signed_at.contains_key(&id) {
            continue;
        }
        signed_at.insert(id.clone(), (out.len(), None, true));
        let name = discovered_room_name(&listing.name, &id);
        // The directory carries no language, and a walk whose shard lookups are
        // refused or time out hears no signed listing to bring one in. Start
        // from the one the last signed listing gave, or every such walk cleared
        // the language on screen and in the cache; a listing heard below still
        // replaces it.
        let language = cached_languages.get(&id).cloned().unwrap_or_default();
        out.push(GatheredChannelInfo {
            joined: joined_ids.contains(&id),
            channel_id: id,
            pubkey: pubkey_hex,
            name,
            private: false,
            member_count: None,
            language,
            friends_present: None,
            listed_since: None,
        });
    }
    if !out.is_empty() {
        emit(&out);
    }

    let mut unsettled: std::collections::HashSet<u8> = std::collections::HashSet::new();
    while let Some(shard) = walks.next().await {
        if !shard.settled {
            unsettled.insert(shard.shard);
        }
        let mut changed = Vec::new();
        for (listing, timestamp) in listings_from_blobs(shard.blobs, &joined_ids) {
            if deleted.contains(&listing.channel_id) {
                continue;
            }
            if let Some(row) = merge_signed_listing(&mut out, &mut signed_at, listing, timestamp) {
                changed.retain(|c: &GatheredChannelInfo| c.channel_id != row.channel_id);
                changed.push(row);
            }
        }
        if !changed.is_empty() {
            emit(&changed);
        }
    }

    let carried: Vec<GatheredChannelInfo> = carry_forward_cached(
        cached,
        &unsettled,
        directory_read,
        &lately,
        |id| signed_at.contains_key(id) || deleted.contains(id) || hidden.contains(id),
    )
    .into_iter()
    .map(|c| GatheredChannelInfo {
        joined: joined_ids.contains(&c.channel_id),
        channel_id: c.channel_id,
        pubkey: c.pubkey,
        name: c.name,
        private: false,
        member_count: None,
        language: c.language,
        friends_present: None,
        listed_since: (c.first_seen > 0).then_some(c.first_seen),
    })
    .collect();
    if !unsettled.is_empty() || !directory_read {
        tracing::debug!(
            unsettled = unsettled.len(),
            directory_read,
            kept = carried.len(),
            "Discover walk incomplete; keeping cached rooms it could not rule out"
        );
    }
    // Not written back to the cache below: the cache's age limit is what
    // retires a room no walk has heard from in a month.
    let carried_ids: std::collections::HashSet<String> =
        carried.iter().map(|c| c.channel_id.clone()).collect();
    if !carried.is_empty() {
        emit(&carried);
        out.extend(carried);
    }

    let listings: Vec<CachedChannel> = out
        .iter()
        .filter(|c| !carried_ids.contains(&c.channel_id))
        .map(|c| CachedChannel {
            channel_id: c.channel_id.clone(),
            pubkey: c.pubkey.clone(),
            name: c.name.clone(),
            language: c.language.clone(),
            first_seen: 0,
        })
        .collect();
    let ids: Vec<String> = out.iter().map(|c| c.channel_id.clone()).collect();
    let db = state.db.clone();
    let first_seen = tokio::task::spawn_blocking(move || {
        if !listings.is_empty() {
            let _ = db.cache_channel_listings(&listings);
        }
        db.channel_listings_first_seen(&ids).unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    for item in out.iter_mut() {
        item.listed_since = first_seen.get(&item.channel_id).copied();
    }
    *last_walk_rooms().lock() =
        Some((std::time::Instant::now(), out.iter().map(|c| c.channel_id.clone()).collect()));
    // Read apart from this walk, by `refresh_channel_sizes`.
    add_known_sizes(&mut out);

    Ok(out)
}

/// Rooms the last Discover walk found, straight from the local cache.
///
/// Answers without touching the network so the browse has something on screen
/// while [`gather_channels`] is still walking. These are hints and may name a
/// room that has since gone; the walk that follows is what confirms them.
#[ember_macros::command]
pub async fn cached_channels(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<GatheredChannelInfo>, String> {
    let db = state.db.clone();
    let ((joined, cached), listed_deleted) = tokio::task::spawn_blocking(move || {
        // Rooms the registry was last seen to list as deleted stay out of the
        // cache's answer too; it is what a slow walk shows first.
        discover_room_lists(&db).map(|(joined, mut cached)| {
            // A walk ran a moment ago, as when the page is opened again: show
            // what it showed, not every room of the past month, which the
            // next walk would only take back off.
            if let Some(shown) = rooms_the_last_walk_listed() {
                cached.retain(|c| shown.contains(&c.channel_id));
            }
            ((joined, cached), db.registry_deleted_ids().unwrap_or_default())
        })
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_list_failed", "Failed to list channels", e))?;

    let joined_ids = inside_ids(&joined);
    let hidden: std::collections::HashSet<String> = joined
        .iter()
        .filter(|c| c.deleted)
        .map(|c| c.channel_id.clone())
        .chain(listed_deleted)
        .collect();
    let mut rows: Vec<GatheredChannelInfo> = cached
        .into_iter()
        .filter(|c| !hidden.contains(&c.channel_id))
        .map(|c| GatheredChannelInfo {
            joined: joined_ids.contains(&c.channel_id),
            channel_id: c.channel_id,
            pubkey: c.pubkey,
            name: c.name,
            private: false,
            // Not cached on disk: a size from before a restart says nothing.
            member_count: None,
            language: c.language,
            friends_present: None,
            listed_since: (c.first_seen > 0).then_some(c.first_seen),
        })
        .collect();
    add_known_sizes(&mut rows);
    Ok(rows)
}

/// Queue a signed record on the Ember DHT without waiting for STORE (or even
/// for the network task to pick the command up). Presence join/leave must not
/// hold the UI for that lookup (up to [`DEFAULT_FIND_TIMEOUT_MS`]). The
/// oneshot is dropped: `PublishEmberRecord` still starts the walk, and
/// `maybe_finish_ember_publish` ignores a gone waiter.
pub(crate) async fn queue_signed_record(state: &AppState, record: SignedRecord) -> Result<(), String> {
    let (tx, _rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::PublishEmberRecord {
            record: Box::new(record),
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    Ok(())
}

/// [`queue_signed_record`] for an owner's snapshot, which waits for room in a
/// full queue: the room hears of the edit from nothing else. It waits apart
/// from the caller, who holds `MODERATION_LOCK`.
fn queue_owner_snapshot(state: &AppState, record: SignedRecord) -> Result<(), String> {
    use tokio::sync::mpsc::error::TrySendError;
    let (tx, _rx) = tokio::sync::oneshot::channel();
    match state.network_tx.try_send(NetworkCommand::PublishEmberRecord {
        record: Box::new(record),
        tx,
    }) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(command)) => {
            let network_tx = state.network_tx.clone();
            tokio::spawn(async move {
                let _ = network_tx.send(command).await;
            });
            Ok(())
        }
        Err(TrySendError::Closed(_)) => Err(coded("network_busy", "The network task is unavailable")),
    }
}

async fn start_signed_record(
    state: &AppState,
    record: SignedRecord,
) -> Result<EmberPublishPending, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::PublishEmberRecord {
            record: Box::new(record),
            tx,
        })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    await_reply(rx, "channels_publish_failed", "No response from network").await?
}

pub(crate) async fn publish_signed_record(
    state: &AppState,
    record: SignedRecord,
) -> Result<EmberPublishResult, String> {
    let pending = start_signed_record(state, record).await?;
    match tokio::time::timeout(
        std::time::Duration::from_millis(DEFAULT_FIND_TIMEOUT_MS),
        pending.result_rx,
    )
    .await
    {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(_)) => Err(coded(
            "channels_publish_failed",
            "Publish was dropped",
        )),
        Err(_) => Err(coded(
            "channels_publish_failed",
            "Publish timed out",
        )),
    }
}

/// What a lookup of one raw key came to.
#[derive(Debug, Default)]
pub(crate) struct RawFind {
    /// Every record found under the key, in full or by the time it ran out.
    pub(crate) blobs: Vec<Vec<u8>>,
    /// Nodes that answered. An empty result is only evidence of absence when
    /// enough of them did: a walk whose contacts have all left finishes just as
    /// empty.
    pub(crate) responded: usize,
    /// It ran to its end in time. Otherwise a record missing from `blobs` may
    /// only not have arrived yet.
    pub(crate) finished: bool,
    /// It read all the key holds.
    pub(crate) whole: bool,
}

/// How long a lookup out of time waits to be handed what it found. The network
/// answers a cancel as soon as it reads it.
const CANCELLED_FIND_WAIT: Duration = Duration::from_secs(2);

/// [`find_raw_key_as`] for work nobody is waiting on.
pub(crate) async fn find_raw_key(
    state: &AppState,
    key: [u8; 16],
    publisher: Option<[u8; 32]>,
    lookup: RawLookup,
    timeout_ms: u64,
) -> Result<RawFind, String> {
    find_raw_key_as(state, key, publisher, lookup, timeout_ms, false).await
}

/// Look up the records under `key`, only `publisher`'s when one is named, for
/// at most `timeout_ms`: then what was found so far is the answer. `for_user`
/// when the user is waiting on it, so that automatic lookups cannot crowd it
/// out.
pub(crate) async fn find_raw_key_as(
    state: &AppState,
    key: [u8; 16],
    publisher: Option<[u8; 32]>,
    lookup: RawLookup,
    timeout_ms: u64,
    for_user: bool,
) -> Result<RawFind, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::FindEmberKeys { keys: vec![key], publisher, lookup, for_user, tx })
        .map_err(|e| coded_ctx("network_busy", "Network busy", e))?;
    let mut pending = await_reply(rx, "channels_gather_failed", "No response from network").await??;
    let answer = match tokio::time::timeout(Duration::from_millis(timeout_ms), &mut pending.answer_rx).await {
        Ok(answer) => answer.unwrap_or_default(),
        Err(_) => {
            let cancel = NetworkCommand::CancelEmberSearch { search_id: pending.search_id };
            if state.network_tx.try_send(cancel).is_err() {
                return Ok(RawFind::default());
            }
            match tokio::time::timeout(CANCELLED_FIND_WAIT, pending.answer_rx).await {
                Ok(answer) => answer.unwrap_or_default(),
                Err(_) => Default::default(),
            }
        }
    };
    Ok(RawFind {
        blobs: answer.records,
        responded: answer.responded,
        finished: answer.finished,
        whole: answer.whole,
    })
}

/// Owner starts a transfer: the named member mints a new channel key; the
/// old key then signs a DHT handoff. The seed is never copied.
#[ember_macros::command]
pub async fn transfer_channel_ownership(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    member_pubkey: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    require_ember(&state).await?;
    if state.db.chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to transfer this channel",
        ));
    }
    let channel_id = parse_channel_id(&channel_id)?;
    let pk = parse_member_pubkey(&member_pubkey)?;
    if pk == state.identity.ed25519_public_key {
        return Err(coded(
            "channels_mod_self",
            "You cannot transfer the room to yourself",
        ));
    }
    // Held across the check-then-write below, like every other owner mutation.
    // Without it this was a plain read-modify-write: two transfers started
    // close together — a double click, or two windows — both read "nothing
    // pending", both wrote, and both gossiped a validly signed offer to
    // different members, which is exactly the ambiguous ownership the check
    // exists to prevent.
    let _snapshot = moderation_lock().lock().await;
    let owned = load_owned_channel(&state, &channel_id).await?;
    if !owned.row.successor_id.is_empty() {
        return Err(coded(
            "channels_handoff_failed",
            "This room has already been transferred",
        ));
    }
    // Once the nominee has answered and a handoff record has gone out, the room
    // is spoken for: that record may be stored even though no acknowledgement
    // said so, and a second offer would put a rival record beside it and split
    // the members between two successors. Transferring to the same member
    // again re-drives the publish instead. Only once the offer it answered has
    // lapsed — long enough for our own handoff fetch to have found a record
    // that did land — may an unconfirmed commitment be given up.
    let db = state.db.clone();
    let commit_id = channel_id.clone();
    let commit = tokio::task::spawn_blocking(move || db.channel_handoff_commit(&commit_id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_handoff_failed", "Could not start transfer", e))?;
    if let Some(commit) = commit {
        let now = chrono::Utc::now().timestamp();
        let publishing = || {
            coded(
                "channels_handoff_publishing",
                "This room's ownership transfer is still being published",
            )
        };
        // A claim we are following has no offer to lapse: the members who
        // honoured it have already left for its successor.
        if commit.confirmed || commit.claimed {
            return Err(publishing());
        }
        if channel::handoff_offer_live(commit.version, now) {
            if !commit.nominee.eq_ignore_ascii_case(&hex::encode(pk)) {
                return Err(publishing());
            }
            let db = state.db.clone();
            let id = channel_id.clone();
            tokio::task::spawn_blocking(move || db.restart_channel_handoff_commit(&id, now))
                .await
                .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
                .map_err(|e| coded_ctx("channels_handoff_failed", "Could not start transfer", e))?;
            return Ok(());
        }
        clear_channel_pending_handoff(&state, &channel_id).await?;
    }
    // `set_channel_pending_handoff` overwrites, so a second offer to a
    // different member would orphan the first and leave the room in an
    // ambiguous handoff. Re-offering to the same member stays allowed, since a
    // dropped gossip offer otherwise has no retry.
    let db = state.db.clone();
    let pending_id = channel_id.clone();
    let pending = tokio::task::spawn_blocking(move || db.channel_pending_handoff(&pending_id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_handoff_failed", "Could not start transfer", e))?;
    if let Some((waiting_on, offered_at)) = pending {
        let lapsed = !channel::handoff_offer_live(offered_at, chrono::Utc::now().timestamp());
        if !lapsed && !waiting_on.eq_ignore_ascii_case(&hex::encode(pk)) {
            return Err(coded(
                "channels_handoff_pending",
                "A transfer to another member is already waiting to be accepted",
            ));
        }
    }
    let member_hex = hex::encode(pk);
    let db = state.db.clone();
    let id = channel_id.clone();
    let member_ok = tokio::task::spawn_blocking(move || {
        let members = db.list_channel_members(&id)?;
        Ok::<_, anyhow::Error>(members.into_iter().any(|m| {
            m.member_pubkey.eq_ignore_ascii_case(&member_hex) && !m.banned
        }))
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_handoff_failed", "Could not start transfer", e))?;
    if !member_ok {
        return Err(coded(
            "channels_member_not_in_channel",
            "That person is no longer a member of this channel",
        ));
    }
    let version = chrono::Utc::now().timestamp().max(1) as u64;
    let db = state.db.clone();
    let id = channel_id.clone();
    let member_hex = hex::encode(pk);
    tokio::task::spawn_blocking(move || {
        db.set_channel_pending_handoff(&id, &member_hex, version)
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
    .map_err(|e| coded_ctx("channels_handoff_failed", "Could not start transfer", e))?;
    let Some(join_secret) = join_secret_for_channel(&state, &owned.row).await else {
        clear_channel_pending_handoff(&state, &channel_id).await?;
        return Err(coded(
            "channels_handoff_failed",
            "Could not start transfer",
        ));
    };
    let plain = channel::encode_channel_handoff_offer(
        &owned.ident.channel_id,
        &owned.ident.signing_key,
        &state.identity.ed25519_public_key,
        &pk,
        version,
    );
    if let Err(e) = enqueue_channel_gossip(&state, &channel_id, join_secret, plain) {
        clear_channel_pending_handoff(&state, &channel_id).await?;
        return Err(e);
    }
    Ok(())
}

async fn clear_channel_pending_handoff(
    state: &AppState,
    channel_id: &str,
) -> Result<(), String> {
    let db = state.db.clone();
    let id = channel_id.to_string();
    tokio::task::spawn_blocking(move || db.set_channel_pending_handoff(&id, "", 0))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| {
            coded_ctx(
                "channels_handoff_stuck",
                "A transfer is still marked pending on this room",
                e,
            )
        })?;
    Ok(())
}

/// The v2 friend code for a room member, so they can be added as a friend.
///
/// Channel members and friends are the same identity keyed two ways: a
/// friend's Ember hash is BLAKE3 of the Ed25519 key the room already shows us.
/// Deriving it here rather than in the UI keeps one implementation of that
/// binding, and hands `add_friend` a code whose pubkey it can verify instead
/// of a bare hash it would have to learn the key for later.
#[ember_macros::command]
pub async fn channel_member_friend_code(
    _state: crate::host::State<'_, AppState>,
    member_pubkey: String,
) -> Result<String, String> {
    let pk = parse_member_pubkey(&member_pubkey)?;
    member_friend_code(&pk).ok_or_else(|| coded("channels_member_invalid", "Invalid member key"))
}

/// [`channel_member_friend_code`] for a key already parsed.
pub(crate) fn member_friend_code(member: &[u8; 32]) -> Option<String> {
    let hash = crypto::node_id_from_ed25519_bytes(member)?;
    Some(format!("ember2:{}:{}", hex::encode(hash), hex::encode(member)))
}

/// Rooms one friend request is sent across when it goes through rooms.
const ROOM_FRIEND_REQUEST_ROOMS: usize = 2;

/// How long after the first ask through rooms the second waits. Each later one
/// waits twice as long as the one before: the friend retry sweep that repeats
/// them runs every few minutes, and each ask floods every room it goes through.
const ROOM_FRIEND_REQUEST_FIRST_GAP_SECS: i64 = 30 * 60;

/// Asks through rooms before that route is given up, some two and a half days
/// of them. A member who has not answered by then is not going to — and one
/// added from an older code may run a build that never reads the frame.
const ROOM_FRIEND_REQUEST_ATTEMPTS: i64 = 8;

/// Whether a friend asked through rooms `asks` times, the last at `asked_at`,
/// is due another ask at `now`.
fn room_friend_request_due(asks: i64, asked_at: i64, now: i64) -> bool {
    if asks <= 0 {
        return true;
    }
    if asks >= ROOM_FRIEND_REQUEST_ATTEMPTS {
        return false;
    }
    let gap = ROOM_FRIEND_REQUEST_FIRST_GAP_SECS.saturating_mul(1i64 << (asks - 1).min(30));
    now.saturating_sub(asked_at) >= gap
}

/// Ask `member` to be friends through the rooms we share with them. Returns
/// how many rooms the request went out through.
///
/// The friend rendezvous cannot find a member added from a room: a current
/// build publishes its presence only to its friends and to holders of its v3
/// code, and what a room shows is neither. The request travels as a room
/// frame instead (see `channel::encode_room_friend_request`), addressed so
/// that only the member can tell it is theirs and older builds ignore it. Once
/// they accept, both sides are keyed friends and pairwise presence connects
/// them as usual.
///
/// `asked_now` is the user adding them just now, which is never held back by
/// earlier attempts and starts their count again. Otherwise asks back off as
/// [`room_friend_request_due`] says, counted on the friend's row so a restart
/// does not start them over.
pub(crate) async fn send_room_friend_request(
    state: &AppState,
    member: [u8; 32],
    asked_now: bool,
) -> usize {
    let Some(hash) = crypto::node_id_from_ed25519_bytes(&member) else {
        return 0;
    };
    if member == state.identity.ed25519_public_key
        || state.db.chat_locked()
        || require_ember(state).await.is_err()
    {
        return 0;
    }
    let now = chrono::Utc::now().timestamp();
    let hash_hex = hex::encode(hash);
    let db = state.db.clone();
    let lookup_hash = hash_hex.clone();
    let member_hex = hex::encode(member);
    let our_hex = hex::encode(state.identity.ed25519_public_key);
    let due = tokio::task::spawn_blocking(move || {
        let asks = if asked_now {
            0
        } else {
            match db.room_friend_request_asks(&lookup_hash) {
                Ok(Some((asks, asked_at))) if room_friend_request_due(asks, asked_at, now) => asks,
                _ => return None,
            }
        };
        let rooms = db
            .rooms_shared_with(&member_hex, &our_hex, ROOM_FRIEND_REQUEST_ROOMS)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|id| db.get_channel_lite(&id).ok().flatten())
            .collect::<Vec<_>>();
        Some((asks, rooms))
    })
    .await
    .ok()
    .flatten();
    let Some((asks, rooms)) = due else {
        return 0;
    };
    let seed = state.identity.ed25519_secret_key;
    let our_pk = state.identity.ed25519_public_key;
    let signing = crypto::signing_key_from_bytes(&seed);
    let mut sent = 0;
    for row in rooms {
        let Ok(channel_id) = channel_id_bytes(&row.channel_id) else {
            continue;
        };
        let Some(join_secret) = join_secret_for_channel(state, &row).await else {
            continue;
        };
        let mut msg_id = [0u8; 16];
        OsRng.fill_bytes(&mut msg_id);
        let Some(tag) = channel::room_friend_request_tag(&seed, &member, &channel_id, &msg_id)
        else {
            continue;
        };
        let ts = chrono::Utc::now().timestamp();
        let plain =
            channel::encode_room_friend_request(&signing, &our_pk, &tag, &channel_id, &msg_id, ts);
        let gossip = channel::ChannelGossip::sealed(
            channel_id,
            msg_id,
            &channel::content_key(&join_secret),
            ts.max(0) as u64,
            &plain,
            channel::CHANNEL_MSG_TTL_DEFAULT,
            ts,
        );
        if state
            .network_tx
            .try_send(NetworkCommand::FanoutChannelGossip {
                body: gossip.encode(),
            })
            .is_ok()
        {
            sent += 1;
        }
    }
    // Only an ask that went somewhere counts, so a friend we share no room with
    // yet is asked as soon as we do.
    if sent > 0 {
        let db = state.db.clone();
        let recorded = tokio::task::spawn_blocking(move || {
            db.set_room_friend_request_asks(&hash_hex, asks + 1, now)
        })
        .await;
        if let Ok(Err(e)) = recorded {
            tracing::debug!("Could not record a friend request sent through rooms: {e}");
        }
    }
    sent
}

#[cfg(test)]
mod room_friend_request_backoff_tests {
    use super::{
        room_friend_request_due, ROOM_FRIEND_REQUEST_ATTEMPTS, ROOM_FRIEND_REQUEST_FIRST_GAP_SECS,
    };

    /// Each ask through rooms waits twice as long as the last, and after the
    /// last attempt none follows.
    #[test]
    fn asks_through_rooms_back_off_and_then_stop() {
        let at = 1_700_000_000;
        let gap = ROOM_FRIEND_REQUEST_FIRST_GAP_SECS;
        assert!(room_friend_request_due(0, 0, at));
        assert!(!room_friend_request_due(1, at, at + gap - 1));
        assert!(room_friend_request_due(1, at, at + gap));
        assert!(!room_friend_request_due(2, at, at + gap));
        assert!(room_friend_request_due(2, at, at + 2 * gap));
        assert!(room_friend_request_due(3, at, at + 4 * gap));
        assert!(!room_friend_request_due(ROOM_FRIEND_REQUEST_ATTEMPTS, at, i64::MAX));
    }
}

// --- Ember Transfer -------------------------------------------------------

/// Offer a file to one member of a room.
///
/// Nothing leaves this machine until they accept. The file is hashed here
/// rather than in the network task so a 2 GiB read never stalls the loop
/// that is also carrying everyone's chat.
///
/// The file is chosen in a native dialog *here* rather than accepted as a path
/// from the renderer, for the same reason as `pick_and_load_collection` and
/// `pick_and_import_ipfilter_file`: picking a file in the OS dialog is the
/// user's authorization, a path arriving over IPC is not. This command reads
/// whatever it is handed and sends it to another person, and it is not scoped
/// to the shared roots — so a renderer-supplied path meant any readable file
/// (identity material, documents) could be exfiltrated to a room member, and
/// on Windows a UNC path would additionally have been dialled by
/// `canonicalize`.
///
/// `Ok(None)` means the user dismissed the picker.
#[ember_macros::command(desktop)]
pub async fn pick_and_offer_channel_transfer(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    member_pubkey: String,
    title: Option<String>,
) -> Result<Option<String>, String> {
    let dialog_title = super::picker_title(title, "Choose a file to send");
    let (channel_id, peer) = channel_transfer_recipient(&state, &channel_id, &member_pubkey).await?;

    // Only prompt once the offer is known to have somewhere to go, so a
    // dismissed dialog is the only reason this returns `Ok(None)`.
    let picker = app.clone();
    let picked = tokio::task::spawn_blocking(move || {
        picker
            .dialog()
            .file()
            .set_title(dialog_title)
            .blocking_pick_file()
            .map(|file| {
                file.into_path()
                    .map_err(|e| coded_ctx("channels_xfer_failed", "Invalid file path", e))
            })
            .transpose()
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))??;
    let Some(picked) = picked else {
        return Ok(None);
    };
    offer_channel_transfer_from(&state, channel_id, peer, picked).await.map(Some)
}

/// emberd: offer a room member a file sent from the browser's computer. It
/// is kept on the server while the member may still take it.
#[ember_macros::command(server)]
pub async fn offer_channel_transfer_upload(
    state: crate::host::State<'_, AppState>,
    channel_id: String,
    member_pubkey: String,
    upload: String,
) -> Result<String, String> {
    let (channel_id, peer) = match channel_transfer_recipient(&state, &channel_id, &member_pubkey).await {
        Ok(recipient) => recipient,
        Err(e) => {
            crate::server::uploads::discard(&upload);
            return Err(e);
        }
    };
    let path = crate::server::uploads::keep(&upload)?;
    offer_channel_transfer_from(&state, channel_id, peer, path).await
}

/// The room and member a file may be offered to: Ember on, the room joined
/// and not banned from, and the member someone else the room can see.
pub(crate) async fn channel_transfer_recipient(
    state: &AppState,
    channel_id: &str,
    member_pubkey: &str,
) -> Result<(String, [u8; 32]), String> {
    require_ember(state).await?;
    let channel_id = parse_channel_id(channel_id)?;
    let peer = parse_member_pubkey(member_pubkey)?;
    if peer == state.identity.ed25519_public_key {
        return Err(coded(
            "channels_xfer_self",
            "You cannot send a file to yourself",
        ));
    }

    let row = load_joined_channel(state, &channel_id).await?;
    if self_banned_from(state, &row, "channels_xfer_failed").await? {
        return Err(coded(
            "channels_banned",
            "You are banned from this channel",
        ));
    }
    // The recipient has to be someone the room can currently see, or the
    // offer has nowhere to go and would sit "offered" until it lapsed.
    let db = state.db.clone();
    let id = channel_id.clone();
    let peer_hex = hex::encode(peer);
    let known = tokio::task::spawn_blocking(move || db.list_channel_members(&id))
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_xfer_failed", "Could not check the member list", e))?
        .into_iter()
        .any(|m| m.member_pubkey.eq_ignore_ascii_case(&peer_hex) && !m.banned);
    if !known {
        return Err(coded(
            "channels_xfer_no_member",
            "That member is not in this channel",
        ));
    }
    Ok((channel_id, peer))
}

/// Offer `peer` in `channel_id` the file at `picked`, chosen by the user.
async fn offer_channel_transfer_from(
    state: &AppState,
    channel_id: String,
    peer: [u8; 32],
    picked: std::path::PathBuf,
) -> Result<String, String> {
    let prepared = tokio::task::spawn_blocking(move || {
        let canonical = picked
            .canonicalize()
            .map_err(|e| coded_ctx("channels_xfer_failed", "Cannot open that file", e))?;
        if !canonical.is_file() {
            return Err(coded("channels_xfer_failed", "That is not a file"));
        }
        crate::security::filesystem::ensure_not_reparse(&canonical)
            .map_err(|e| coded_ctx("channels_xfer_failed", "Cannot open that file", e))?;
        let meta = std::fs::metadata(&canonical)
            .map_err(|e| coded_ctx("channels_xfer_failed", "Cannot open that file", e))?;
        if meta.len() == 0 || meta.len() > channel::XFER_MAX_BYTES {
            return Err(coded_ctx(
                "channels_xfer_too_large",
                "Files must be between 1 byte and 2 GB",
                channel::XFER_MAX_BYTES,
            ));
        }
        // Clamped here, keeping the extension, rather than cut from the end by
        // the wire encoder, so the recipient saves the same name the sender's
        // UI shows.
        let name = super::chat_attachments::clamp_file_name_keep_extension(
            &crate::security::sanitize_filename(
                canonical
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file"),
            ),
            channel::XFER_NAME_MAX,
        );
        if name.is_empty() {
            return Err(coded(
                "channels_xfer_failed",
                "That file name is not allowed",
            ));
        }
        // Cached for the QUIC stream that will serve it, so a 2 GiB file is
        // read once here rather than again when the recipient connects.
        use crate::network::ember::xfer::{read_stamped, OfferPrepareError};
        let (tree, stamp) = read_stamped(&canonical, || {
            crate::network::ember::attach_stream::hash_for_serving(&canonical)
        })
        .map_err(|e| match e {
            OfferPrepareError::Changed => coded(
                "channels_xfer_source_changed",
                "The file changed or was moved before it could be offered",
            ),
            OfferPrepareError::Unreadable(e) => {
                coded_ctx("channels_xfer_failed", "Could not read that file", e)
            }
        })?;
        if tree.file_size != meta.len() {
            return Err(coded(
                "channels_xfer_failed",
                "That file changed while it was being prepared",
            ));
        }
        Ok((canonical, name, meta.len(), tree, stamp))
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))??;
    let (canonical, name, size, tree, stamp) = prepared;

    let mut channel_id_bytes = [0u8; 16];
    hex::decode_to_slice(&channel_id, &mut channel_id_bytes)
        .map_err(|_| coded("channels_not_found", "Channel not found"))?;
    let xfer_id = crate::network::ember::channel::mint_xfer_id(chrono::Utc::now().timestamp());

    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::OfferChannelTransfer {
            channel_id: channel_id_bytes,
            peer,
            xfer_id,
            path: canonical,
            name,
            size,
            root: tree.root_hash,
            stamp,
            tx,
        })
        .map_err(|_| coded("channels_xfer_failed", "Network is busy"))?;
    await_reply(rx, "channels_xfer_failed", "No response from network").await??;
    Ok(hex::encode(xfer_id))
}

/// Accept or decline an offer someone made you.
#[ember_macros::command]
pub async fn respond_channel_transfer(
    state: crate::host::State<'_, AppState>,
    xfer_id: String,
    accept: bool,
) -> Result<(), String> {
    require_ember(&state).await?;
    let xfer_id = parse_xfer_id(&xfer_id)?;
    let download_folder = {
        let config = state.config.read().await;
        std::path::PathBuf::from(&config.settings.download_folder)
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::RespondChannelTransfer {
            xfer_id,
            accept,
            download_folder,
            tx,
        })
        .map_err(|_| coded("channels_xfer_failed", "Network is busy"))?;
    await_reply(rx, "channels_xfer_failed", "No response from network").await??;
    Ok(())
}

/// Stop a transfer in either direction, and tell the other end.
#[ember_macros::command]
pub async fn cancel_channel_transfer(
    state: crate::host::State<'_, AppState>,
    xfer_id: String,
) -> Result<(), String> {
    require_ember(&state).await?;
    let xfer_id = parse_xfer_id(&xfer_id)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    state
        .network_tx
        .try_send(NetworkCommand::CancelChannelTransfer { xfer_id, tx })
        .map_err(|_| coded("channels_xfer_failed", "Network is busy"))?;
    await_reply(rx, "channels_xfer_failed", "No response from network").await??;
    Ok(())
}

/// Open the Channel Files folder, creating it if nothing has landed there yet.
#[ember_macros::command(desktop)]
pub async fn open_channel_files_folder(state: crate::host::State<'_, AppState>) -> Result<(), String> {
    let dl_folder = state.config.read().await.settings.download_folder.clone();
    tokio::task::spawn_blocking(move || {
        let allowed = vec![dl_folder.clone()];
        let dir = crate::security::filesystem::prepare_approved_subdir(
            std::path::Path::new(&dl_folder),
            crate::network::ember::xfer::CHANNEL_FILES_DIR,
            &allowed,
        )
        .map_err(|e| coded_ctx("transfers_invalid_path", "Invalid or changed download path", e))?;
        crate::security::filesystem::open_with_default_app(&dir).map_err(|e| {
            coded_ctx(
                "transfers_open_explorer_failed",
                "Failed to open the Channel Files folder",
                e,
            )
        })
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
}

/// Everything currently offered, awaiting an answer, or moving, and on emberd
/// every file received this session that was not dismissed.
#[ember_macros::command]
pub async fn list_channel_transfers(
    state: crate::host::State<'_, AppState>,
) -> Result<Vec<crate::network::ChannelTransferSnapshot>, String> {
    if !state.config.read().await.settings.ember_native_enabled {
        return Ok(Vec::new());
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    // An empty list here used to mean two different things: "nothing is in
    // flight" and "the network task did not answer". The second one made live
    // transfers disappear from the room instead of reporting a fault, and the
    // bare `rx.await` could park this command forever. Every other channel
    // command bounds both halves; so does this one now.
    state
        .network_tx
        .try_send(NetworkCommand::ListChannelTransfers { tx })
        .map_err(|_| coded("channels_xfer_failed", "Network is busy"))?;
    await_reply(rx, "channels_xfer_failed", "No response from network").await
}

/// emberd: a file a room member sent here, or one fetched from a room's
/// library, left for the browser to save (`server::saved`). Confined to the
/// Channel Files of a download folder, where every receive lands, and
/// re-resolved now rather than trusted.
#[ember_macros::command(server)]
pub async fn save_channel_transfer(state: crate::host::State<'_, AppState>, xfer_id: String) -> Result<String, String> {
    let xfer_id = parse_xfer_id(&xfer_id)?;
    let landed = crate::network::landed_receive(&xfer_id)
        .ok_or_else(|| coded("channels_xfer_not_found", "That file is no longer here"))?;
    let roots = state.config.read().await.settings.download_folders().roots();
    let canonical = tokio::task::spawn_blocking(move || {
        let dir = crate::network::ember::xfer::CHANNEL_FILES_DIR;
        let canonical = crate::security::filesystem::verify_recorded_file(&landed, &roots, dir)
            .map_err(|e| coded_ctx("transfers_invalid_path", "Invalid or changed download path", e))?;
        if canonical
            .parent()
            .is_some_and(|parent| crate::security::filesystem::is_landing_dir(parent, dir))
        {
            Ok(canonical)
        } else {
            Err(coded("transfers_invalid_path", "Invalid or changed download path"))
        }
    })
    .await
    .map_err(|e| coded_ctx("channels_task_error", "Task error", e))??;
    let name = canonical
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    crate::server::saved::offer_file(canonical, &name).await
}

/// emberd: take a received file off the room's transfers list, in every open
/// page. The file stays in Channel Files.
#[ember_macros::command(server)]
pub fn dismiss_channel_transfer(app: crate::host::AppHandle, xfer_id: String) -> Result<(), String> {
    let id = parse_xfer_id(&xfer_id)?;
    crate::network::dismiss_landed_receive(&id);
    let _ = app.emit("ember:xfer-dismissed", hex::encode(id));
    Ok(())
}

fn parse_xfer_id(hex_str: &str) -> Result<[u8; 16], String> {
    let canonical = hex_str.trim().to_ascii_lowercase();
    let bytes = hex::decode(&canonical)
        .map_err(|_| coded("channels_xfer_not_found", "Invalid transfer id"))?;
    <[u8; 16]>::try_from(bytes.as_slice())
        .map_err(|_| coded("channels_xfer_not_found", "Invalid transfer id"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new room's first snapshot carries its name, so a device restored
    /// before the first republish gets the room back by name.
    #[test]
    fn a_new_rooms_first_snapshot_names_it() {
        let ident = ChannelIdentity::generate();
        let record = SignedRecord::channel_moderation_at(
            "",
            "",
            &[],
            &[],
            &new_room_tail([9; 32], Some("de"), "Stammtisch"),
            ident.channel_id,
            ident.pubkey,
            true,
            &ident.signing_key,
            1_700_000_000,
        )
        .expect("fits");
        let blob = [record.data.clone(), record.signature.to_vec()].concat();
        let parsed = SignedRecord::parse_channel_moderation(&blob, &ident.channel_id).expect("parses");
        assert_eq!(parsed.tail.room_name.as_deref(), Some("Stammtisch"));
        assert_eq!(parsed.tail.owner_pubkey, Some([9; 32]));
        assert_eq!(parsed.tail.key_epoch, Some(0));
    }

    /// Every frame handed to the gossip layer fits a datagram, wrapped for an
    /// overlay relay hop too, which is how a firewalled member gets it. Past
    /// what the frame can carry a line is refused, so it is neither stored nor
    /// lost on the way.
    #[test]
    fn a_line_too_long_for_a_relayed_datagram_is_refused() {
        let key = crypto::signing_key_from_bytes(&[0x31; 32]);
        let sender = key.verifying_key().to_bytes();
        let room = [0x5a; 16];
        let content_key = [0x77; 32];
        let line_id = channel::new_chat_msg_id(&room, &sender, 1_700_000_000);
        let line_of = |len: usize| {
            let text = "a".repeat(len);
            channel::outgoing_chat_line(&key, &room, &line_id, 1_700_000_000, &text, None).expect("under the text cap")
        };
        let frame_for = |len: usize| chat_gossip_frame(room, &content_key, &sender, &line_of(len));
        let max = crate::network::ember::dht::messages::MAX_DELIVERABLE_PAYLOAD;

        assert!(frame_for(200).is_ok());
        assert!(frame_for(MAX_CHANNEL_MESSAGE).is_err());
        let longest = (1..=MAX_CHANNEL_MESSAGE)
            .rev()
            .find(|len| frame_for(*len).is_ok())
            .expect("some line fits");
        assert!(longest > 3_500, "a long line still goes out: {longest}");
        let relayed = |frame: &Vec<u8>| channel::encode_channel_relay_envelope(&room, &[0x42; 16], frame).len();
        for len in longest.saturating_sub(64)..=longest {
            let frame = frame_for(len).expect("every shorter line fits too");
            assert!(relayed(&frame) <= max, "a {len}-byte line's frame fits a relay hop's datagram");
        }
        // The first length refused is one whose frame would still fit a direct
        // datagram, and only a relay hop's would not.
        let line = line_of(longest + 1);
        let first = channel::ChannelGossip::sealed(
            room,
            line_id,
            &content_key,
            1_700_000_000,
            &line.v2.plain(&sender),
            channel::CHANNEL_MSG_TTL_DEFAULT,
            1_700_000_000,
        )
        .encode();
        assert!(first.len() <= max && relayed(&first) > max, "{}", first.len());
        assert!(frame_for(longest + 1).is_err());
    }

    /// The limits the frontend holds are exactly where the send path starts
    /// refusing: for a line and a revision, each with and without a reply,
    /// built as `send_channel_message` and `edit_channel_message` build them.
    /// Multi-byte text meets the same edge, and so does text with emoji
    /// joiners, which the frame keeps.
    #[test]
    fn the_frontends_line_limits_are_where_the_frames_stop_fitting() {
        let key = crypto::signing_key_from_bytes(&[0x31; 32]);
        let sender = key.verifying_key().to_bytes();
        let room = [0x5a; 16];
        let content_key = [0x77; 32];
        let parent = [0xa7; 16];
        let sent = 1_700_000_000;
        let line_id = channel::new_chat_msg_id(&room, &sender, sent);
        let frames_for = |typed: &str, parent: Option<&[u8; 16]>, edit: bool| {
            let sanitized = crate::security::sanitize_outgoing_message_text(typed).expect("under the character cap");
            let cleaned = channel::strip_reply_trailers(&sanitized).to_string();
            let v2_text = channel::chat_v2_outgoing_text(typed, &cleaned, parent);
            let chat = if edit {
                channel::outgoing_chat_edit(&key, &room, &line_id, sent, sent + 60, &v2_text, parent)
            } else {
                channel::outgoing_chat_line(&key, &room, &line_id, sent, &v2_text, parent)
            };
            chat_gossip_frame(room, &content_key, &sender, &chat.expect("under the text cap"))
        };
        let longest = |parent: Option<&[u8; 16]>, edit: bool| {
            let fits = |len: usize| frames_for(&"a".repeat(len), parent, edit).is_ok();
            let longest = (1..=MAX_CHANNEL_MESSAGE).rev().find(|len| fits(*len)).expect("some line fits");
            assert!((1..=longest).step_by(97).all(fits), "every shorter line fits too");
            longest
        };
        let reply = channel::CHAT_V2_REPLY_BYTES;
        let cases = [
            (None, false, CHANNEL_LINE_MAX_TEXT_BYTES),
            (Some(&parent), false, CHANNEL_LINE_MAX_TEXT_BYTES - reply),
            (None, true, CHANNEL_EDIT_MAX_TEXT_BYTES),
            (Some(&parent), true, CHANNEL_EDIT_MAX_TEXT_BYTES - reply),
        ];
        for (parent, edit, limit) in cases {
            let what = format!("edit {edit}, reply {}", parent.is_some());
            assert_eq!(longest(parent, edit), limit, "{what}");

            // Two-, three- and four-byte characters, padded to the edge.
            let mixed = "é中😀".repeat(limit / 9);
            let at_edge = format!("{mixed}{}", "a".repeat(limit - mixed.len()));
            assert_eq!(at_edge.len(), limit);
            assert!(frames_for(&at_edge, parent, edit).is_ok(), "{what}: multi-byte text at the edge");
            assert!(frames_for(&format!("{at_edge}a"), parent, edit).is_err(), "{what}: one byte past it");

            // The v2 frame carries a line's emoji joiners, so they count: the
            // edge is on the text as typed, which is what the frontend measures.
            let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}".repeat(10);
            let joined = format!("{family}{}", "a".repeat(limit - family.len()));
            assert_eq!(joined.len(), limit);
            assert!(frames_for(&joined, parent, edit).is_ok(), "{what}: joiners and all at the edge");
            assert!(frames_for(&format!("{joined}a"), parent, edit).is_err(), "{what}: one byte past it");
        }
    }

    /// The figure beside a room is counted by the rule the open room is drawn
    /// with: somebody who has closed Ember is off it at once, and we are on it
    /// however old our own row is, but not in a room we have left.
    ///
    /// The marks are process-wide, so the rooms are random.
    #[test]
    fn the_room_list_counts_who_is_there_by_the_rosters_own_rule() {
        let path = std::env::temp_dir().join(format!(
            "ember-joined-room-counts-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        let db = Database::open_at(&path).expect("open db");
        let now = chrono::Utc::now().timestamp();
        let (us, ann, ben, old) = ("01".repeat(32), [2u8; 32], [3u8; 32], "04".repeat(32));
        let add = || {
            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            let id_hex = hex::encode(id);
            db.insert_channel(&id_hex, &"05".repeat(32), "Den", "public", false, None, None)
                .unwrap();
            db.set_channel_in_room(&id_hex, true).unwrap();
            for (member, last_seen) in [
                (&us, now - 90_000),
                (&hex::encode(ann), now - 5),
                (&hex::encode(ben), now - 5),
                (&old, now - 90_000),
            ] {
                db.upsert_channel_member(&id_hex, member, "", last_seen, None).unwrap();
            }
            (id, id_hex)
        };
        let (room, room_hex) = add();
        let (_, left_hex) = add();
        db.set_channel_in_room(&left_hex, false).unwrap();

        let counts = joined_room_counts(&db, &us).unwrap();
        assert_eq!(counts.get(&room_hex), Some(&3), "us and the two seen just now");
        assert_eq!(size_left_behind(&db, &room_hex, &us).unwrap(), Some((2, 0)), "without us");
        assert_eq!(size_left_behind(&db, &left_hex, &us).unwrap(), None, "no longer known");
        assert_eq!(counts.get(&left_hex), None, "a room we left keeps the plain count");

        assert_eq!(
            channel_presence::marks().lock().sign_off(room, &ann, now, now - 5, now),
            channel_presence::SignOff::Applied
        );
        let counts = joined_room_counts(&db, &us).unwrap();
        assert_eq!(counts.get(&room_hex), Some(&2));

        let marks = channel_presence::marks().lock().room(&room);
        let row = db
            .list_channel_members(&room_hex)
            .unwrap()
            .into_iter()
            .find(|row| row.member_pubkey == hex::encode(ann))
            .expect("closing Ember is not leaving the room");
        assert_eq!(ChannelMemberInfo::from_stored(row, false, &marks).signed_off_at, now);

        channel_presence::marks().lock().forget_room(&room);
        drop(db);
        let _ = std::fs::remove_file(&path);
    }

    /// A member behind a private room's key takes an invite's key only for an
    /// epoch the owner's newest settings record commits to, and only when the
    /// commitment matches. Everything else leaves the stored keys as they
    /// were; a key naming an epoch past the newest held only waits in memory.
    ///
    /// Waiting keys go to the process-wide store, so the rooms are random
    /// rather than ids another test could also use.
    #[test]
    fn an_invite_key_is_taken_for_a_held_room_only_against_the_owners_commitment() {
        let fresh_id = || {
            let mut id = [0u8; 16];
            OsRng.fill_bytes(&mut id);
            id
        };
        let path = std::env::temp_dir().join(format!(
            "ember-invite-commitment-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        let db = Database::open_at(&path).expect("open db");
        let room = fresh_id();
        let room_hex = hex::encode(room);
        let uncommitted = fresh_id();
        let uncommitted_hex = hex::encode(uncommitted);
        let secret = |epoch: u8| [0x40 + epoch; 32];
        for id in [&room_hex, &uncommitted_hex] {
            db.insert_channel(id, &"01".repeat(32), "Den", "private", false, None, Some(&secret(0)))
                .unwrap();
            db.insert_channel_key_epoch(id, 1, &secret(1)).unwrap();
            // The owner has since rotated twice while this device was away.
            assert!(db
                .apply_channel_moderation(id, "", "", 10, &[], &[], None, None, None, Some(3), None, None)
                .unwrap());
        }
        let commit = |epoch: i64| {
            (epoch, channel::key_commitment(&room, epoch, &channel::content_key(&secret(epoch as u8))))
        };
        assert!(db
            .ingest_channel_settings(
                &room_hex,
                &crate::storage::database::HeldChannelSettings {
                    signed_at: 20,
                    signature: [1; 64],
                    key_commitments: vec![commit(3), commit(2), commit(1)],
                    admission: 1,
                },
            )
            .unwrap());
        let invite = |channel_id: [u8; 16], join_secret: [u8; 32], key_epoch: u64| ChannelInvite {
            channel_id,
            pubkey: [0x01; 32],
            name: "Den".into(),
            join_secret,
            private: true,
            key_epoch,
        };
        let row = |id: &str| db.get_channel(id).unwrap().unwrap();
        let epochs = |id: &str| db.load_channel_key_epochs(id).unwrap();

        for (what, offered, outcome) in [
            ("a key the owner never committed to", invite(room, [0x99; 32], 3), OfferedKey::Held),
            ("the right key under the wrong epoch", invite(room, secret(3), 2), OfferedKey::Held),
            ("an invite that does not say its epoch", invite(room, secret(3), 0), OfferedKey::Refused),
            ("an epoch the record does not name", invite(room, secret(4), 4), OfferedKey::Held),
        ] {
            assert_eq!(take_committed_invite_key(&db, &row(&room_hex), &offered).unwrap().key, outcome, "{what}");
        }
        assert_eq!(
            take_committed_invite_key(&db, &row(&uncommitted_hex), &invite(uncommitted, secret(3), 3)).unwrap().key,
            OfferedKey::Held,
            "nothing to check it against without a settings record"
        );
        assert_eq!(epochs(&room_hex).len(), 1, "nothing unchecked reached the store");
        assert_eq!(epochs(&uncommitted_hex).len(), 1);
        assert_eq!(row(&room_hex).key_epoch, 1);

        assert_eq!(
            take_committed_invite_key(&db, &row(&room_hex), &invite(room, secret(3), 3)).unwrap(),
            OfferedKeyOutcome {
                key: OfferedKey::Taken,
                rekeyed: true,
            }
        );
        let held = row(&room_hex);
        assert_eq!((held.key_epoch, held.key_epoch_wanted), (3, 3), "caught up");
        assert_eq!(epochs(&room_hex)[0], (3, secret(3)));

        // No longer behind, so even a committed key is not taken.
        assert_eq!(
            take_committed_invite_key(&db, &held, &invite(room, secret(2), 2)).unwrap().key,
            OfferedKey::Refused
        );
        assert_eq!(epochs(&room_hex).len(), 2);

        // A device whose snapshot is stale is still behind by the epoch the
        // owner's commitment names, and takes it.
        let stale = fresh_id();
        let stale_hex = hex::encode(stale);
        db.insert_channel(&stale_hex, &"01".repeat(32), "Den", "private", false, None, Some(&secret(0)))
            .unwrap();
        db.insert_channel_key_epoch(&stale_hex, 1, &secret(1)).unwrap();
        let stale_commit = |epoch: i64| {
            (epoch, channel::key_commitment(&stale, epoch, &channel::content_key(&secret(epoch as u8))))
        };
        assert!(db
            .ingest_channel_settings(
                &stale_hex,
                &crate::storage::database::HeldChannelSettings {
                    signed_at: 20,
                    signature: [1; 64],
                    key_commitments: vec![stale_commit(3), stale_commit(2), stale_commit(1)],
                    admission: 1,
                },
            )
            .unwrap());
        assert!(row(&stale_hex).key_epoch_wanted <= row(&stale_hex).key_epoch, "no snapshot says it is behind");
        assert_eq!(
            take_committed_invite_key(&db, &row(&stale_hex), &invite(stale, secret(3), 3)).unwrap().key,
            OfferedKey::Taken
        );
        assert_eq!(row(&stale_hex).key_epoch, 3);

        // And a public room never takes one.
        let public = fresh_id();
        db.insert_channel(&hex::encode(public), &"02".repeat(32), "Hall", "public", false, None, None)
            .unwrap();
        let mut open = invite(public, secret(3), 3);
        open.private = false;
        assert_eq!(
            take_committed_invite_key(&db, &row(&hex::encode(public)), &open).unwrap().key,
            OfferedKey::Refused
        );

        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    /// Discover's read of our own rooms fails rather than reading as none,
    /// which offered every room we are in to join and brought back every one
    /// we hid. A broken cache costs only its hints.
    #[test]
    fn a_failed_read_of_our_rooms_is_not_read_as_none() {
        let path = std::env::temp_dir().join(format!("ember-discover-rooms-{}.db", uuid::Uuid::new_v4()));
        let db = Database::open_at(&path).expect("open db");
        db.insert_channel(&"ab".repeat(16), &"01".repeat(32), "News", "public", false, None, None)
            .expect("insert room");
        let (local, _) = discover_room_lists(&db).expect("both read");
        assert_eq!(local.len(), 1);

        let other = rusqlite::Connection::open(&path).expect("second connection");
        other
            .execute_batch("ALTER TABLE channel_index_cache RENAME TO channel_index_cache_gone")
            .expect("break the cache");
        let (local, cached) = discover_room_lists(&db).expect("a broken cache is only hints");
        assert_eq!((local.len(), cached.len()), (1, 0));

        other
            .execute_batch("ALTER TABLE channels RENAME TO channels_gone")
            .expect("break our rooms");
        assert!(discover_room_lists(&db).is_err());

        drop(other);
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    /// In an announcement-only room the owner and the snapshot's moderators
    /// send; everyone else is refused before anything goes on the wire. A room
    /// without the flag refuses nobody.
    #[test]
    fn announce_only_rooms_refuse_everyone_but_the_owner_and_moderators() {
        let path = std::env::temp_dir().join(format!(
            "ember-announce-send-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&path);
        let db = Database::open_at(&path).expect("open db");
        let member_room = "ab".repeat(16);
        let owned_room = "cd".repeat(16);
        db.insert_channel(&member_room, &"01".repeat(32), "News", "public", false, None, None)
            .expect("insert member room");
        db.insert_channel(&owned_room, &"02".repeat(32), "Mine", "public", true, None, None)
            .expect("insert owned room");
        let moderator = [0x5Au8; 32];
        let member = hex::encode([0x6Bu8; 32]);
        assert!(db
            .apply_channel_moderation(
                &member_room, "", "", 1, &[], &[moderator], None, None, None, None, None, None,
            )
            .unwrap());

        let row = db.get_channel(&member_room).unwrap().unwrap();
        assert!(!announce_only_refuses(&db, &row, &member), "open room");

        db.apply_owner_room_policy(&member_room, true, &[], None).unwrap();
        let row = db.get_channel(&member_room).unwrap().unwrap();
        assert!(announce_only_refuses(&db, &row, &member), "a member is refused");
        assert!(
            !announce_only_refuses(&db, &row, &hex::encode(moderator)),
            "a moderator posts"
        );

        db.apply_owner_room_policy(&owned_room, true, &[], None).unwrap();
        let owned = db.get_channel(&owned_room).unwrap().unwrap();
        assert!(!announce_only_refuses(&db, &owned, &member), "the owner posts");

        // A moderator the next snapshot drops is refused from then on.
        assert!(db
            .apply_channel_moderation(
                &member_room, "", "", 2, &[], &[], None, None, None, None, None, None,
            )
            .unwrap());
        let row = db.get_channel(&member_room).unwrap().unwrap();
        assert!(announce_only_refuses(&db, &row, &hex::encode(moderator)));

        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn pinning_adds_unpinning_removes_and_the_cap_refuses() {
        let a = "aa".repeat(16);
        let b = "bb".repeat(16);
        let c = "cc".repeat(16);
        let d = "dd".repeat(16);
        assert_eq!(next_pins(&[], &a, true).unwrap(), Some(vec![a.clone()]));
        assert_eq!(next_pins(std::slice::from_ref(&a), &a, true).unwrap(), None, "already pinned");
        assert_eq!(next_pins(std::slice::from_ref(&a), &b, false).unwrap(), None, "not pinned");
        assert_eq!(
            next_pins(&[a.clone(), b.clone()], &a, false).unwrap(),
            Some(vec![b.clone()])
        );
        let full = vec![a.clone(), b.clone(), c.clone()];
        assert_eq!(full.len(), CHANNEL_PIN_MAX);
        let err = next_pins(&full, &d, true).unwrap_err();
        assert!(err.contains("channels_pins_full"), "{err}");
        // Unpinning from a full list is always allowed.
        assert_eq!(next_pins(&full, &b, false).unwrap(), Some(vec![a, c]));
    }

    #[test]
    fn channel_username_rejects_anonymous_and_out_of_range() {
        assert!(sanitize_channel_username("A").is_err());
        assert!(sanitize_channel_username("Anonymous").is_err());
        assert!(sanitize_channel_username("Ada Lovelace").is_err());
        assert!(sanitize_channel_username("Ada_1").is_err());
        assert!(sanitize_channel_username(&"x".repeat(13)).is_err());
        assert_eq!(sanitize_channel_username("Ada").unwrap(), "Ada");
        assert_eq!(sanitize_channel_username("Ada1").unwrap(), "Ada1");
        assert_eq!(username_claim_key("Ada"), "ada");
    }

    #[test]
    fn a_room_name_may_run_to_32_characters_within_64_bytes() {
        assert!(sanitize_channel_name(&"a".repeat(32)).is_ok());
        assert!(sanitize_channel_name(&"a".repeat(33)).is_err());
        // Two bytes a character: the character cap is the one that binds.
        assert!(sanitize_channel_name(&"ж".repeat(32)).is_ok());
        // Three bytes a character: the record's byte ceiling binds first.
        assert!(sanitize_channel_name(&"房".repeat(21)).is_ok());
        assert!(sanitize_channel_name(&"房".repeat(22)).is_err());
    }

    /// Nothing visible is no name, rather than the "Anonymous" sanitising
    /// stands in for it.
    #[test]
    fn a_room_name_of_invisible_characters_is_refused() {
        for name in ["", "   ", "\u{200B}", "\u{202E}\u{200D}", " \u{2066} "] {
            assert!(sanitize_channel_name(name).is_err(), "{name:?}");
        }
        assert_eq!(sanitize_channel_name(" \u{200B}Lobby ").unwrap(), "Lobby");
        assert_eq!(sanitize_channel_name("Anonymous").unwrap(), "Anonymous");
    }

    /// Discover names come from whoever published the record, which is the one
    /// route into the room list that does not go through `accept_invite`.
    #[test]
    fn discovered_room_names_are_trimmed_like_invited_ones() {
        let id = "ab".repeat(16);

        assert_eq!(discovered_room_name("Lobby", &id), "Lobby");

        // Capped at the same length the compose form and invites enforce.
        let long = "x".repeat(200);
        assert_eq!(
            discovered_room_name(&long, &id).chars().count(),
            MAX_CHANNEL_NAME_CHARS
        );

        // Zero-width and bidi controls are what make one room's label
        // indistinguishable from another's.
        let spoof = "Lo\u{200B}bby\u{202E}";
        assert_eq!(discovered_room_name(spoof, &id), "Lobby");

        // Nothing left to draw falls back to the short id, which is what a
        // room that never had a name already shows.
        assert_eq!(discovered_room_name("\u{200B}\u{FEFF}", &id), &id[..8]);
        assert_eq!(discovered_room_name("", &id), &id[..8]);
    }

    use ed25519_dalek::SigningKey;

    fn presence_blob(room: &SigningKey, member: &SigningKey, departed: bool, at: i64) -> Vec<u8> {
        let pubkey = room.verifying_key().to_bytes();
        let record = SignedRecord::channel_presence_v1_at(
            "Ann",
            Default::default(),
            channel::channel_id_from_pubkey(&pubkey),
            pubkey,
            &channel::public_join_secret(&pubkey),
            false,
            channel::presence_epoch(at),
            departed,
            &[7u8; 32],
            member,
            at,
        );
        [record.data.clone(), record.signature.to_vec()].concat()
    }

    /// A member can be under both epochs' keys, and counts once, by the newest
    /// thing they said.
    #[test]
    fn a_rooms_size_counts_each_member_once_by_their_newest_record() {
        let key = |seed: u8| SigningKey::from_bytes(&[seed; 32]);
        let room = key(1);
        let id = channel::channel_id_from_pubkey(&room.verifying_key().to_bytes());
        let (ann, bob, cho, dee) = (key(2), key(3), key(4), key(5));
        let now = chrono::Utc::now().timestamp();
        let blobs = [
            presence_blob(&room, &ann, false, now - 700),
            presence_blob(&room, &ann, false, now - 60),
            presence_blob(&room, &bob, false, now - 700),
            presence_blob(&room, &bob, true, now - 60),
            presence_blob(&room, &cho, false, now - PRESENCE_FRESH_SECS - 5),
            presence_blob(&room, &dee, false, now - 30),
            b"not a record".to_vec(),
        ];
        let friends = std::collections::HashSet::from([
            dee.verifying_key().to_bytes(),
            bob.verifying_key().to_bytes(),
        ]);
        let us = [7u8; 32];
        assert_eq!(count_present(&blobs, &id, &us, &friends, now), (2, 1), "Ann and Dee; Bob left, Cho is stale");
        assert_eq!(count_present(&blobs, &[9u8; 16], &us, &friends, now), (0, 0), "another room's");
        // A node that missed our leaving still says we are there.
        let ann = ann.verifying_key().to_bytes();
        assert_eq!(count_present(&blobs, &id, &ann, &friends, now), (1, 1), "Dee, were we Ann");
    }

    /// The count dropped to nothing every 15 minutes, when the key changed and
    /// nobody had announced under the new one yet.
    #[test]
    fn both_presence_epochs_count_until_everyone_has_announced_in_the_new_one() {
        let start = 1_000 * channel::PRESENCE_EPOCH_SECS;
        assert_eq!(presence_epochs_to_count(start), [1_000, 999]);
        assert_eq!(presence_epochs_to_count(start + channel::PRESENCE_REPUBLISH_SECS), [1_000, 999]);
        assert_eq!(presence_epochs_to_count(start + channel::PRESENCE_EPOCH_SECS - 1), [1_000]);
        // Whoever is present announced in one of the epochs looked under.
        for into in 0..channel::PRESENCE_EPOCH_SECS {
            let announced = channel::presence_epoch(start + into - channel::PRESENCE_REPUBLISH_SECS);
            assert!(presence_epochs_to_count(start + into).contains(&announced), "{into}s in");
        }
    }

    #[test]
    fn a_thin_answer_neither_empties_a_room_nor_lowers_its_size() {
        assert!(size_stands(0, true, Some(4)), "enough nodes answered: they have gone");
        assert!(!size_stands(0, false, None));
        assert!(!size_stands(3, false, Some(4)));
        assert!(size_stands(5, false, Some(4)));
        assert!(size_stands(2, false, None));
    }

    /// Only the first 24 rooms of a directory were ever sized.
    #[test]
    fn a_long_directory_is_sized_a_round_at_a_time() {
        let rooms: Vec<([u8; 16], [u8; 32])> = (0..40u8).map(|i| ([i; 16], [i; 32])).collect();
        let mut sizes = std::collections::HashMap::new();
        let start = std::time::Instant::now();
        let first = rooms_to_size(&mut sizes, rooms.clone(), start);
        assert_eq!(first, rooms[..MAX_PRESENCE_PROBE_ROOMS]);
        let second = rooms_to_size(&mut sizes, rooms.clone(), start);
        assert_eq!(second, rooms[MAX_PRESENCE_PROBE_ROOMS..], "the rest, and none twice so soon");
        assert!(rooms_to_size(&mut sizes, rooms.clone(), start).is_empty());

        let later = start + ROOM_SIZE_MIN_GAP;
        assert!(rooms_to_size(&mut sizes, rooms.clone(), later).is_empty(), "those rounds are still at it");
        sizes.values_mut().for_each(|size| size.taken = None);
        assert_eq!(rooms_to_size(&mut sizes, rooms, later).len(), MAX_PRESENCE_PROBE_ROOMS);
    }

    #[test]
    fn a_room_size_is_kept_until_it_says_nothing_any_more() {
        let read_at = std::time::Instant::now();
        let size = RoomSize { read: Some((4, 1, read_at)), asked: Some(read_at), taken: None };
        assert_eq!(size.known(read_at + ROOM_SIZE_KEEP / 2), Some((4, 1)));
        assert_eq!(size.known(read_at + ROOM_SIZE_KEEP), None);
        assert_eq!(RoomSize::default().known(read_at), None);
    }

    fn listing(id: &str, name: &str, language: &str) -> GatheredChannelInfo {
        GatheredChannelInfo {
            channel_id: id.to_string(),
            pubkey: "00".repeat(32),
            name: name.to_string(),
            private: false,
            joined: false,
            member_count: None,
            language: language.to_string(),
            friends_present: None,
            listed_since: None,
        }
    }

    /// The directory row comes first and carries no language; the room's own
    /// signed listing fills it in, the newest generation wins, and a stale one
    /// a slow storer still holds changes nothing.
    #[test]
    fn signed_listings_bring_the_language_and_the_newest_one_wins() {
        let id = "ab".repeat(16);
        let mut out = vec![listing(&id, "Registry Name", "")];
        let mut signed_at =
            std::collections::HashMap::from([(id.clone(), (0usize, None, true))]);

        let row = merge_signed_listing(&mut out, &mut signed_at, listing(&id, "Signed", "de"), 100)
            .expect("the language is news");
        assert_eq!(row.language, "de");
        assert_eq!(row.name, "Registry Name", "the registry keeps the name");

        assert!(
            merge_signed_listing(&mut out, &mut signed_at, listing(&id, "Old", ""), 50).is_none(),
            "an older generation is ignored"
        );
        assert_eq!(out[0].language, "de");

        let row = merge_signed_listing(&mut out, &mut signed_at, listing(&id, "Renamed", "fr"), 200)
            .expect("a newer generation replaces the language");
        assert_eq!(
            (row.name.as_str(), row.language.as_str()),
            ("Registry Name", "fr"),
            "whatever order storers answer in, the registry keeps the name"
        );

        // A room only the DHT knows: the newest signed listing names it.
        let other = "cd".repeat(16);
        let row = merge_signed_listing(&mut out, &mut signed_at, listing(&other, "New", "ja"), 10)
            .expect("a room only the DHT knows is added");
        assert_eq!(row.language, "ja");
        assert_eq!(out.len(), 2);
        let row = merge_signed_listing(&mut out, &mut signed_at, listing(&other, "Newer", ""), 20)
            .expect("its newer listing replaces it");
        assert_eq!((row.name.as_str(), row.language.as_str()), ("Newer", ""));
    }

    /// Only an index record — signed by the room's own key — is a listing. A
    /// presence record anyone can sign, filed in the room's shard, must not
    /// pass as one and put its name and language on the room.
    #[test]
    fn a_planted_presence_record_is_not_a_listing() {
        let room = ChannelIdentity::generate();
        let index = SignedRecord::channel_index(
            "Lobby", room.channel_id, room.pubkey, false, Some("de"), &room.signing_key,
        );
        let stranger = crypto::signing_key_from_bytes(&[0x77u8; 32]);
        let planted = SignedRecord::channel_presence(
            "Fake", room.channel_id, room.pubkey, &[0u8; 32], false, 0, &[0u8; 32], &stranger,
        );
        assert!(planted.channel_store_ok(), "storers accept it, which is the problem");
        let blob = |r: &SignedRecord| [r.data.clone(), r.signature.to_vec()].concat();

        let found = listings_from_blobs(
            vec![blob(&planted), blob(&index)],
            &std::collections::HashSet::new(),
        );
        assert_eq!(found.len(), 1, "only the room's own listing is read");
        assert_eq!(found[0].0.name, "Lobby");
        assert_eq!(found[0].0.language, "de");
    }

    /// A shard that did not settle says nothing about the rooms under it, so
    /// those stay listed from the cache; a settled shard's absences stand, and
    /// with the directory unread nothing can be ruled out.
    #[test]
    fn cached_rooms_stay_only_where_the_walk_could_not_rule_them_out() {
        let cached = |first_byte: u8| CachedChannel {
            channel_id: hex::encode([first_byte; 16]),
            pubkey: "00".repeat(32),
            name: format!("Room {first_byte}"),
            language: "de".to_string(),
            first_seen: 0,
        };
        let rows = || vec![cached(0x03), cached(0x13), cached(0x04), cached(0x05)];
        let ids = |kept: Vec<CachedChannel>| {
            kept.into_iter().map(|c| c.channel_id).collect::<Vec<_>>()
        };
        let unsettled = std::collections::HashSet::from([3u8]);
        let none = std::collections::HashSet::new();

        assert_eq!(
            ids(carry_forward_cached(rows(), &unsettled, true, &none, |_| false)),
            vec![hex::encode([0x03u8; 16]), hex::encode([0x13u8; 16])],
            "both rooms in shard 3 stay, the settled shards' absences stand"
        );

        let listed = hex::encode([0x13u8; 16]);
        assert_eq!(
            ids(carry_forward_cached(rows(), &unsettled, true, &none, |id| id == listed)),
            vec![hex::encode([0x03u8; 16])],
            "a room already listed is not added twice"
        );

        assert_eq!(
            carry_forward_cached(rows(), &std::collections::HashSet::new(), false, &none, |_| false).len(),
            4,
            "with the directory unread, no absence is evidence"
        );

        let mut bad = rows();
        bad.push(CachedChannel { channel_id: "zz".to_string(), ..cached(0x03) });
        assert_eq!(
            carry_forward_cached(bad, &unsettled, false, &none, |_| false).len(),
            4,
            "a malformed id is dropped"
        );
    }

    /// One settled walk that missed a room is not enough to take it off
    /// Discover: a room a walk heard within the grace stays, so walks that
    /// reach different storers do not drop and restore it in turn.
    #[test]
    fn a_room_heard_lately_survives_a_walk_that_missed_it() {
        let room = |first_byte: u8| CachedChannel {
            channel_id: hex::encode([first_byte; 16]),
            pubkey: "00".repeat(32),
            name: format!("Room {first_byte}"),
            language: String::new(),
            first_seen: 0,
        };
        let heard = std::collections::HashSet::from([hex::encode([0x04u8; 16])]);
        let kept: Vec<String> = carry_forward_cached(
            vec![room(0x04), room(0x05)],
            &std::collections::HashSet::new(),
            true,
            &heard,
            |_| false,
        )
        .into_iter()
        .map(|c| c.channel_id)
        .collect();
        assert_eq!(kept, vec![hex::encode([0x04u8; 16])], "heard lately stays; the other's absence stands");
    }

    fn reaction_row(msg: &str, member: &str, reaction: u8) -> (String, String, u8) {
        (msg.to_string(), member.to_string(), reaction)
    }

    #[test]
    fn reaction_tallies_count_mixed_codes_in_code_order_with_me_named_first() {
        let me = "cd".repeat(32);
        let rows = vec![
            reaction_row("m1", "ada", 8),
            reaction_row("m1", "bo", channel::REACTION_UP),
            reaction_row("m1", "cy", 8),
            reaction_row("m1", &me.to_ascii_uppercase(), 8),
            reaction_row("m1", "di", channel::REACTION_CURATED_MAX),
            reaction_row("m2", "ada", channel::REACTION_HEART),
        ];
        let tallies = tally_channel_reactions(rows, &me);
        assert_eq!(
            tallies,
            vec![
                ChannelReactionInfo {
                    msg_id: "m1".into(),
                    reactions: vec![
                        ChannelReactionTally {
                            reaction: channel::REACTION_UP,
                            count: 1,
                            members: vec!["bo".into()],
                        },
                        ChannelReactionTally {
                            reaction: 8,
                            count: 3,
                            members: vec![me.to_ascii_uppercase(), "ada".into(), "cy".into()],
                        },
                        ChannelReactionTally {
                            reaction: channel::REACTION_CURATED_MAX,
                            count: 1,
                            members: vec!["di".into()],
                        },
                    ],
                    mine: 8,
                },
                ChannelReactionInfo {
                    msg_id: "m2".into(),
                    reactions: vec![ChannelReactionTally {
                        reaction: channel::REACTION_HEART,
                        count: 1,
                        members: vec!["ada".into()],
                    }],
                    mine: channel::REACTION_NONE,
                },
            ]
        );
    }

    #[test]
    fn reaction_tallies_skip_codes_past_the_curated_set() {
        let me = "cd".repeat(32);
        let future = channel::REACTION_CURATED_MAX + 1;
        let rows = vec![
            reaction_row("m1", "ada", future),
            reaction_row("m1", "bo", channel::REACTION_DOWN),
            reaction_row("m2", "ada", u8::MAX),
        ];
        let tallies = tally_channel_reactions(rows, &me);
        // Not folded into any drawn code, and a line holding nothing drawable
        // has no tally, so it renders as a line nobody reacted to.
        assert_eq!(tallies.len(), 1);
        assert_eq!(tallies[0].msg_id, "m1");
        assert_eq!(
            tallies[0].reactions,
            vec![ChannelReactionTally {
                reaction: channel::REACTION_DOWN,
                count: 1,
                members: vec!["bo".into()],
            }]
        );
    }

    #[test]
    fn reaction_members_are_capped_but_the_count_is_not() {
        let me = "cd".repeat(32);
        let mut rows: Vec<_> = (0..REACTION_MEMBERS_SHOWN + 4)
            .map(|i| reaction_row("m1", &format!("member{i}"), channel::REACTION_UP))
            .collect();
        // Reacted last, so without the rule it would fall past the cap.
        rows.push(reaction_row("m1", &me, channel::REACTION_UP));
        let tallies = tally_channel_reactions(rows, &me);
        let tally = &tallies[0].reactions[0];
        assert_eq!(tally.count as usize, REACTION_MEMBERS_SHOWN + 5);
        assert_eq!(tally.members.len(), REACTION_MEMBERS_SHOWN);
        assert_eq!(tally.members[0], me);
        assert_eq!(tally.members[1], "member0");
    }

    /// `get_channel_reactions`' tally exactly as v1.6.7 shipped it
    /// (`git show v1.6.7:src-tauri/src/commands/channels.rs`), so the property
    /// released builds depend on is checked against their logic rather than
    /// against a description of it.
    fn v1_6_7_tally(rows: Vec<(String, String, u8)>, mine: &str) -> Vec<(String, u32, u32, u32, u8)> {
        struct Info {
            msg_id: String,
            up: u32,
            down: u32,
            heart: u32,
            mine: u8,
        }
        let mut tallies: std::collections::HashMap<String, Info> = std::collections::HashMap::new();
        for (msg_id, member, reaction) in rows {
            let entry = tallies.entry(msg_id.clone()).or_insert_with(|| Info {
                msg_id,
                up: 0,
                down: 0,
                heart: 0,
                mine: 0,
            });
            match reaction {
                1 => entry.up = entry.up.saturating_add(1),
                2 => entry.down = entry.down.saturating_add(1),
                3 => entry.heart = entry.heart.saturating_add(1),
                _ => {}
            }
            if member.eq_ignore_ascii_case(mine) {
                entry.mine = reaction;
            }
        }
        let mut out: Vec<_> = tallies
            .into_values()
            .map(|t| (t.msg_id, t.up, t.down, t.heart, t.mine))
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_v1_6_build_ignores_every_new_code_rather_than_misreading_it() {
        use ed25519_dalek::SigningKey;

        // The reaction frame, its signature and its decoder are unchanged since
        // v1.6.7, so running the current decoder is running theirs.
        let channel_id = [7u8; 16];
        let target = [9u8; 16];
        let entries: Vec<channel::ChannelReaction> = (channel::REACTION_UP
            ..=channel::REACTION_CURATED_MAX)
            .map(|code| {
                let sk = SigningKey::from_bytes(&[code; 32]);
                let member = sk.verifying_key().to_bytes();
                let reacted_at = 1_700_000_000 + i64::from(code);
                channel::ChannelReaction {
                    target_msg_id: target,
                    member,
                    reaction: code,
                    reacted_at,
                    signature: channel::reaction_signature(
                        &sk,
                        &member,
                        &channel_id,
                        &target,
                        reacted_at,
                        code,
                    ),
                }
            })
            .collect();
        let frame = channel::encode_channel_reactions(&entries);
        let decoded = channel::decode_channel_reactions(&frame, &channel_id)
            .expect("the frame must not be dropped whole");
        assert_eq!(decoded.len(), entries.len(), "no entry may fail its signature");

        let rows: Vec<_> = decoded
            .iter()
            .map(|e| (hex::encode(e.target_msg_id), hex::encode(e.member), e.reaction))
            .collect();
        let old = v1_6_7_tally(rows.clone(), "");
        // One member each on 👍, 👎 and ❤️; the seventeen new codes add to none.
        assert_eq!(old, vec![(hex::encode(target), 1, 1, 1, 0)]);

        // And only new codes: counts all zero, which v1.6.7's `hasAny` reads as
        // a line with no reactions, drawing nothing rather than a wrong mark.
        let only_new: Vec<_> = rows.into_iter().filter(|(_, _, code)| *code > 3).collect();
        assert_eq!(v1_6_7_tally(only_new.clone(), ""), vec![(hex::encode(target), 0, 0, 0, 0)]);

        // This build counts each of them under its own code.
        let new = tally_channel_reactions(only_new, "");
        let codes: Vec<u8> = new[0].reactions.iter().map(|t| t.reaction).collect();
        assert_eq!(codes, (4..=channel::REACTION_CURATED_MAX).collect::<Vec<_>>());
    }
}

