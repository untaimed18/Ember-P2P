//! Finding the rooms this identity owns again.
//!
//! A room this identity owns has a seed derived from the identity and a random
//! salt ([`channel::derive_owned_room_seed`]), and the identity keeps a signed
//! list of those salts on the network ([`channel::owned_rooms_key`]). A device
//! that has the identity — restored from any backup, however old — reads the
//! list, works out every room in it, and looks each one up. What the network
//! still holds of a room is enough to run it again: the owner's signed
//! governance snapshot (topic, bans, moderators, the key the room seals with
//! now) and, for a private room that has rotated, the owner's own sealed copy
//! of that key.
//!
//! The salts are random so that nothing here ever has to decide a room key is
//! unused: the worst a lost or withheld list can do is leave a room behind,
//! never give a second room the keys of a first. For the same reason every
//! list found is merged rather than the newest taken: a salt whose room is
//! gone costs one lookup and is dropped.

use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;

use crate::host::{Emitter, Manager};

use crate::app_state::AppState;
use crate::commands::errors::{coded, coded_ctx};
use crate::network::channel_membership::{ChannelEpochIngest, RestoringRoom};
use crate::network::ember::channel::{
    self, ChannelIdentity, OwnedRoomSalt, CHANNEL_KIND_PRIVATE, CHANNEL_KIND_PUBLIC,
};
use crate::network::ember::dht::publish::{
    ChannelModeration, SignedRecord, CHANNEL_KIND_INDEX, RECORD_TYPE_CHANNEL,
};
use crate::network::NetworkCommand;
use crate::storage::database::{Database, RecoveredChannel};
use crate::storage::identity::NodeIdentity;

/// How long one lookup may take. What it found by then still counts, though
/// never as proof of what it did not find.
const PROBE_TIMEOUT_MS: u64 = 30_000;
/// Nodes that must have answered a lookup that found nothing before it is
/// taken to mean nothing is there. Counted from the walk itself, not from the
/// routing table, which can be full of contacts that left while this device
/// was off — a walk none of them answer finishes just as empty.
pub(crate) const MIN_RESPONDERS_FOR_ABSENCE: usize = 4;
/// Rooms looked up at once: a few lookups each, inside the background search
/// pool without crowding out everything else that uses it.
const PROBE_BATCH: usize = 3;
/// How long a recovered private room waits for our own sealed copy of its
/// current key, with the network saying it holds none, before it is given a
/// fresh key instead. Long enough that a storer briefly out of reach does not
/// cost the room a rotation.
const OWNER_KEY_GIVE_UP_SECS: i64 = 3 * 86_400;
/// Epochs past the one a snapshot names that are looked for too: a storer
/// that missed the owner's last snapshots still serves an earlier one, and our
/// own copy of each later key says the room moved on.
const OWN_EPOCH_LOOKAHEAD: i64 = 4;
/// How often rooms that could not be settled are looked at again while
/// Ember runs. Before their snapshots lapse, and well before members start
/// counting the owner as gone.
const UNSETTLED_RETRY_SECS: u64 = 6 * 60 * 60;

/// How soon, and how many times in a row, a look that left something open is
/// repeated first. A device just restored is waiting for its rooms, and what it
/// could not reach is often only a busy minute away.
const UNSETTLED_QUICK_RETRY_SECS: u64 = 10 * 60;
const UNSETTLED_QUICK_TRIES: u32 = 6;

/// The wait after `tries` looks in a row that left something open. `confirmed`
/// when the last one read the whole list.
fn unsettled_wait(tries: u32, confirmed: bool) -> u64 {
    if tries <= UNSETTLED_QUICK_TRIES {
        UNSETTLED_QUICK_RETRY_SECS
    } else if confirmed {
        UNSETTLED_RETRY_SECS
    } else {
        UNSETTLED_RETRY_SECS / 6
    }
}

/// The longest the list goes unread once everything in it is settled. The
/// identity may run on another device too, which publishes a list of its own
/// on the same six-hour cadence; reading the network's shortly before this
/// device publishes (see [`settled_reread_wait`]) and carrying what it adds
/// keeps that publish from dropping the rooms made there.
const SETTLED_REREAD_SECS: u64 = 3 * 60 * 60;

/// How long before this device's next list publish the list is read.
const REREAD_LEAD_SECS: i64 = 10 * 60;

/// How long a settled loop waits before reading the list again: to just
/// before this device next publishes its own, or [`SETTLED_REREAD_SECS`] if
/// that is sooner or not known.
fn settled_reread_wait(now: i64, next_publish: Option<i64>) -> u64 {
    let Some(next) = next_publish else {
        return SETTLED_REREAD_SECS;
    };
    let mut target = next - REREAD_LEAD_SECS;
    if target <= now + 60 {
        // Read for this one already, or too late to: the one after.
        target += crate::network::ember::channel::MODERATION_REPUBLISH_SECS;
    }
    (target - now).clamp(60, SETTLED_REREAD_SECS as i64) as u64
}

/// What a look does with a room the network holds and this device does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pass {
    /// Put it back: the first read of a launch, which is what follows a
    /// restore, and the user's own look from Settings.
    Restore,
    /// Carry it, so this device's list keeps naming it, but leave it to the
    /// device that runs it, so two devices do not both start running a room
    /// made on one of them mid-session. A room an earlier look here was
    /// already trying to put back is still put back.
    Reread,
}

/// Rooms a [`Pass::Restore`] look could not put back yet, which later looks
/// keep trying to.
fn rooms_owed_back() -> &'static std::sync::Mutex<HashSet<String>> {
    static ROOMS: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> = std::sync::OnceLock::new();
    ROOMS.get_or_init(Default::default)
}

fn owe_room_back(id_hex: &str, owed: bool) {
    let mut rooms = rooms_owed_back().lock().unwrap_or_else(|e| e.into_inner());
    if owed {
        rooms.insert(id_hex.to_string());
    } else {
        rooms.remove(id_hex);
    }
}

fn room_owed_back(id_hex: &str) -> bool {
    rooms_owed_back().lock().unwrap_or_else(|e| e.into_inner()).contains(id_hex)
}

/// Emitted when a look put rooms back: `{ "count": n }`.
pub const CHANNELS_RECOVERED_EVENT: &str = "ember:channels-recovered";

/// One look at a time: the startup look, Settings, and a second click would
/// otherwise each walk the same rooms and fill the search pool together.
fn scan_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// What a look found.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct OwnedRoomScan {
    /// Rooms put back on this device, or made ours again.
    pub recovered: u32,
    /// The identity's list was read, so this device may publish its own.
    /// False when the network could not be reached well enough to be sure;
    /// the look is worth repeating then.
    pub confirmed: bool,
    /// Rooms in the list that could not be settled this time. They stay
    /// listed and are looked at again.
    pub unsettled: u32,
    /// Rooms this device runs that the registry lists as deleted, waiting on
    /// the user's answer.
    pub deleted_elsewhere: u32,
}

/// Emitted when a look found rooms this device runs that the registry lists
/// as deleted: `{ "count": n }`. The Channels page asks what to do with them.
pub const ROOMS_DELETED_ELSEWHERE_EVENT: &str = "ember:channels-deleted-elsewhere";

pub(crate) enum Probe {
    /// What came back, and whether enough of the network answered for what
    /// is missing from it to count as missing.
    Found(Vec<Vec<u8>>, bool),
    /// What had come back when the lookup ran out of time: proof of what is
    /// there, never of what is not.
    CutShort(Vec<Vec<u8>>),
    Absent,
    Unknown,
}

/// What a look needs from the running app: the database and identity, DHT
/// lookups, the registry's list of deleted rooms, and the steps that follow a
/// restore. Everything else here is decided from what these return, so a test
/// can drive a whole look from the records another device published.
pub(crate) trait RecoveryEnv: Sync {
    fn db(&self) -> Arc<Database>;
    fn identity(&self) -> Arc<NodeIdentity>;
    /// Look `key` up, for `publisher`'s records alone when one is named.
    fn probe(&self, key: [u8; 16], publisher: Option<[u8; 32]>) -> impl Future<Output = Probe> + Send;
    fn ember_enabled(&self) -> impl Future<Output = bool> + Send;
    /// The registry's deleted rooms, lowercase hex; `None` when it could not
    /// say.
    fn deleted_rooms(&self) -> impl Future<Output = Option<HashSet<String>>> + Send;
    /// Back in a restored room under our username.
    fn enter_room(&self, id_hex: &str) -> impl Future<Output = ()> + Send;
    /// Give a restored room whose key never came back a fresh one.
    fn rekey_room(&self, id_hex: &str, epoch: i64) -> impl Future<Output = Result<i64, String>> + Send;
    fn refresh_members(&self, channel_id: [u8; 16]);
}

impl RecoveryEnv for AppState {
    fn db(&self) -> Arc<Database> {
        self.db.clone()
    }

    fn identity(&self) -> Arc<NodeIdentity> {
        self.identity.clone()
    }

    fn probe(&self, key: [u8; 16], publisher: Option<[u8; 32]>) -> impl Future<Output = Probe> + Send {
        probe(self, key, publisher)
    }

    async fn ember_enabled(&self) -> bool {
        self.config.read().await.settings.ember_native_enabled
    }

    async fn deleted_rooms(&self) -> Option<HashSet<String>> {
        let url = crate::commands::channels::rendezvous_url(self).await;
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            crate::network::rendezvous::fetch_complete_deleted_channel_ids(&url),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|ids| ids.into_iter().map(|id| id.to_ascii_lowercase()).collect())
    }

    async fn enter_room(&self, id_hex: &str) {
        if let Ok(username) = crate::commands::channels::require_channel_username(self).await {
            if let Err(e) = crate::commands::channels::enter_stored_channel(self, id_hex, &username).await {
                tracing::debug!(channel_id = %id_hex, error = %e, "restored room not entered yet");
            }
        }
    }

    fn rekey_room(&self, id_hex: &str, epoch: i64) -> impl Future<Output = Result<i64, String>> + Send {
        crate::commands::channels::rekey_recovered_room(self, id_hex, epoch)
    }

    fn refresh_members(&self, channel_id: [u8; 16]) {
        let _ = self.network_tx.try_send(NetworkCommand::RefreshChannelMembers { channel_id });
    }
}

impl Probe {
    fn records(&self) -> &[Vec<u8>] {
        match self {
            Probe::Found(records, _) | Probe::CutShort(records) => records,
            _ => &[],
        }
    }

    /// Whether the lookup ran to its end.
    fn finished(&self) -> bool {
        matches!(self, Probe::Found(..) | Probe::Absent)
    }

    /// Whether enough of the network answered for what this did not return
    /// to count as not there. Anyone can file records under any key, so a few
    /// nodes returning something is no better than a few returning nothing.
    fn settles_absence(&self) -> bool {
        matches!(self, Probe::Absent | Probe::Found(_, true))
    }
}

/// One DHT lookup, told apart into "here", "not here" and "cannot say".
async fn probe(state: &AppState, key: [u8; 16], publisher: Option<[u8; 32]>) -> Probe {
    let lookup = crate::network::ember::dht::search::RawLookup::Exhaustive;
    // As the user's: most looks follow a restore or a click, and the others
    // are few and far between.
    crate::commands::channels::find_raw_key_as(state, key, publisher, lookup, PROBE_TIMEOUT_MS, true)
        .await
        .map_or(Probe::Unknown, probe_of)
}

fn probe_of(find: crate::commands::channels::RawFind) -> Probe {
    let enough = find.finished && find.responded >= MIN_RESPONDERS_FOR_ABSENCE;
    match (find.blobs.is_empty(), find.finished) {
        (true, _) if enough => Probe::Absent,
        (true, _) => Probe::Unknown,
        (false, true) => Probe::Found(find.blobs, enough),
        (false, false) => Probe::CutShort(find.blobs),
    }
}

/// The newest governance snapshot the room's own key signed, if any.
fn newest_moderation(records: &[Vec<u8>], ident: &ChannelIdentity) -> Option<ChannelModeration> {
    records
        .iter()
        .filter_map(|blob| SignedRecord::parse_channel_moderation(blob, &ident.channel_id))
        .filter(|m| m.publisher_key == ident.pubkey)
        .reduce(|best, next| {
            if crate::network::ember::dht::publish::moderation_supersedes(
                next.timestamp,
                &next.signature,
                best.timestamp,
                Some(&best.signature),
            ) {
                next
            } else {
                best
            }
        })
}

/// Whether the room's own key signed a handoff away from it: proof the room
/// to run is another, since only the owner holds that key.
fn handed_off(handoffs: &[Vec<u8>], ident: &ChannelIdentity) -> bool {
    handoffs.iter().any(|blob| {
        SignedRecord::parse_channel_handoff(blob, &ident.channel_id)
            .is_some_and(|handoff| handoff.publisher_key == ident.pubkey)
    })
}

/// Whether the nominee the room's newest snapshot names has claimed it after
/// the owner's silence. Anyone can sign a claim, so one from anybody else is
/// no evidence of anything — and even the nominee's only holds the room back
/// rather than dropping it, since whether the silence was long enough is the
/// members' call.
fn nominee_claimed(claims: &[Vec<u8>], ident: &ChannelIdentity, snapshot: &ChannelModeration) -> bool {
    let Some(nominee) = nominee_of(snapshot) else {
        return false;
    };
    claims.iter().any(|blob| {
        SignedRecord::parse_channel_succession_claim(blob, &ident.channel_id)
            .is_some_and(|(claimant, ..)| claimant == nominee)
    })
}

/// Whom the snapshot names to take the room over, if anyone.
fn nominee_of(snapshot: &ChannelModeration) -> Option<[u8; 32]> {
    snapshot.tail.successor_nominee.filter(|nominee| *nominee != [0u8; 32])
}

/// The name a public room is listed under, from its own signed listing.
fn listed_name(records: &[Vec<u8>], ident: &ChannelIdentity) -> Option<String> {
    records.iter().find_map(|blob| {
        let rec = SignedRecord::from_value_blob(blob)?;
        let meta = rec.channel.as_ref()?;
        (rec.record_type == RECORD_TYPE_CHANNEL
            && rec.file_hash == ident.channel_id
            && rec.publisher_key == ident.pubkey
            && meta.kind == CHANNEL_KIND_INDEX
            && rec.channel_store_ok())
        .then(|| rec.file_name.trim().to_string())
        .filter(|name| !name.is_empty())
    })
}

/// Every salt in every list this identity signed that came back.
fn merged_lists(records: &[Vec<u8>], identity_pubkey: &[u8; 32]) -> Option<Vec<OwnedRoomSalt>> {
    let mut salts: Vec<OwnedRoomSalt> = Vec::new();
    let mut any = false;
    for (listed, _) in records
        .iter()
        .filter_map(|blob| SignedRecord::parse_owned_rooms(blob, identity_pubkey))
    {
        any = true;
        for salt in listed {
            if !salts.contains(&salt) {
                salts.push(salt);
            }
        }
    }
    any.then_some(salts)
}

/// What one listed room turned out to be.
enum Slot {
    /// Held here with its seed already; waiting on its current key since the
    /// given time, if it is.
    Held(Option<(i64, i64)>),
    /// Gone for good: deleted here, or handed on by the room's own key.
    Gone,
    /// Listed as deleted by the registry. Not put back, but carried until its
    /// salt lapses rather than dropped: the list is the server's word, not
    /// the room key's.
    Withheld,
    /// Here is its newest governance snapshot.
    Live(Box<ChannelModeration>, Vec<Vec<u8>>),
    /// Could not be settled this time.
    Unsettled,
}

async fn examine<E: RecoveryEnv>(
    env: &E,
    ident: &ChannelIdentity,
    deleted: Option<&HashSet<String>>,
) -> Slot {
    let id_hex = hex::encode(ident.channel_id);
    let held = {
        let id = id_hex.clone();
        let db = env.db();
        tokio::task::spawn_blocking(move || {
            Ok::<_, anyhow::Error>((
                db.get_channel(&id)?,
                db.load_channel_owner_seed(&id)?,
                db.channel_owner_key_pending_since(&id)?,
            ))
        })
        .await
    };
    match held {
        Ok(Ok((Some(row), _, _))) if row.deleted || !row.successor_id.is_empty() => return Slot::Gone,
        // Left alone even if the registry lists it as deleted: that list is
        // the server's word, not the room key's, and is only trusted to keep a
        // room from coming back, never to put out one this device runs.
        Ok(Ok((Some(_), Some(_), pending))) => return Slot::Held(pending),
        Ok(Ok(_)) => {}
        _ => return Slot::Unsettled,
    }
    if deleted.is_some_and(|ids| ids.contains(&id_hex)) {
        return Slot::Withheld;
    }
    // Twice for the snapshot, from two walks, and the newer kept: a node that
    // missed the owner's later stores still serves an earlier one, and the
    // epoch in an older snapshot is one the room has already moved past.
    let (first, second, handoff) = tokio::join!(
        env.probe(channel::moderation_key(&ident.channel_id), None),
        env.probe(channel::moderation_key(&ident.channel_id), None),
        env.probe(channel::handoff_key(&ident.channel_id), None),
    );
    if handed_off(handoff.records(), ident) {
        return Slot::Gone;
    }
    // Without an answer a room handed on could be run again as if it never was.
    if !handoff.settles_absence() {
        return Slot::Unsettled;
    }
    // One walk that reached few nodes can return a snapshot the owner has
    // since replaced, and the owner loop would re-sign that older state.
    if !first.settles_absence() && !second.settles_absence() {
        return Slot::Unsettled;
    }
    let mut records = first.records().to_vec();
    records.extend_from_slice(second.records());
    let Some(snapshot) = newest_moderation(&records, ident) else {
        return Slot::Unsettled;
    };
    // Nor one taken over. Asked last, for only then is it known whose claim
    // would count: anybody can file one, and enough of them hid the nominee's.
    if let Some(nominee) = nominee_of(&snapshot) {
        let claim = env.probe(channel::claim_key(&ident.channel_id), Some(nominee)).await;
        if !claim.settles_absence() || nominee_claimed(claim.records(), ident, &snapshot) {
            return Slot::Unsettled;
        }
    }
    // The registry list is what says a room was deleted once its records
    // lapse; without it a room is not put back, only carried for later.
    if deleted.is_none() {
        return Slot::Unsettled;
    }
    Slot::Live(Box::new(snapshot), records)
}

/// Put one room back from its snapshot. Returns whether anything changed.
#[allow(clippy::too_many_arguments)]
async fn restore_room<E: RecoveryEnv>(
    env: &E,
    app: Option<&crate::host::AppHandle>,
    salt: OwnedRoomSalt,
    seed: [u8; 32],
    ident: &ChannelIdentity,
    snapshot: &ChannelModeration,
    records: &[Vec<u8>],
) -> Result<bool, String> {
    let id_hex = hex::encode(ident.channel_id);
    let private = snapshot.private;
    // Every snapshot this build signs names the room. One from before that
    // may not: a public room's listing names it too, and otherwise only its
    // members and the name registry know — neither of which this device can
    // ask by room. The stand-in is held back from everything the owner signs
    // until the owner renames the room; members keep the name they have.
    let known_name = match snapshot.tail.room_name.clone() {
        Some(name) if !name.trim().is_empty() => Some(name),
        _ if !private => {
            let found = env.probe(channel::index_key_for_channel(&ident.channel_id), None).await;
            let listed = listed_name(found.records(), ident);
            // Asked and not answered is not "unnamed": a stand-in would stop
            // the listing and the name claim being renewed for good.
            if listed.is_none() && !found.finished() {
                return Err(coded(
                    "channels_recover_unavailable",
                    "Could not reach enough of the network to read the room's listing",
                ));
            }
            listed
        }
        _ => None,
    };
    let name_unknown = known_name.is_none();
    let name = known_name.clone().unwrap_or_else(|| placeholder_name(&id_hex));
    // Right for every room this identity created. A room it took over keeps
    // the key it inherited, but rotates away from it straight after, and its
    // current key comes back from our own sealed copy below.
    let join_secret = private.then(|| channel::derive_owned_join_secret(&seed));
    let visibility = if private { CHANNEL_KIND_PRIVATE } else { CHANNEL_KIND_PUBLIC };
    let epoch = snapshot.tail.key_epoch.unwrap_or(0).min(i64::MAX as u64) as i64;
    // The owner loop and every owner tool keep off the room until its
    // snapshot is on it: before, they would sign one with no bans, no topic
    // and an old key, newer than the real one and so outranking it.
    let _restoring = RestoringRoom::begin(&id_hex);
    let outcome = {
        let db = env.db();
        let id = id_hex.clone();
        let pk = hex::encode(ident.pubkey);
        let records = records.to_vec();
        let channel_id = ident.channel_id;
        let snapshot_ts = snapshot.timestamp;
        tokio::task::spawn_blocking(move || {
            let outcome = db.adopt_recovered_owned_channel(
                &id,
                &pk,
                &name,
                visibility,
                &seed,
                join_secret.as_ref(),
                &salt,
            )?;
            if matches!(outcome, RecoveredChannel::Inserted | RecoveredChannel::Adopted) {
                // Not waiting on a key that is already here, as it is for a
                // room we held as a member, which would then wait for ever.
                let held = db
                    .load_channel_key_epochs(&id)?
                    .into_iter()
                    .map(|(e, _)| e)
                    .max()
                    .unwrap_or(0);
                if private && epoch > held {
                    db.mark_channel_owner_key_pending(&id, epoch)?;
                }
                if name_unknown && outcome == RecoveredChannel::Inserted {
                    db.mark_channel_name_unconfirmed(&id)?;
                }
                crate::network::channel_membership::ingest_channel_moderation_records(
                    &db,
                    channel_id,
                    &records,
                );
                // The governance has to be on the room before anything signs
                // for it: otherwise, once the restore guard drops, the owner
                // loop republishes a snapshot with no bans and no topic that
                // outranks the real one. "Not newer" is fine for a room held as
                // a member, which already had it; only a room still behind the
                // snapshot found is a failure. Given back, it is looked at
                // again on the next scan.
                let governed = db
                    .get_channel(&id)?
                    .is_some_and(|row| row.moderation_updated_at >= snapshot_ts);
                if !governed {
                    db.release_recovered_owned_channel(&id, outcome)?;
                    anyhow::bail!("the room's governance snapshot did not apply");
                }
                // Ingest leaves an owner's own name alone, which for a room we
                // held as a member is the name its invite gave it; the owner's
                // snapshot is the one to keep.
                if outcome == RecoveredChannel::Adopted {
                    if let Some(name) = known_name.as_deref() {
                        db.apply_owner_room_name(&id, name)?;
                    }
                }
            }
            Ok::<_, anyhow::Error>(outcome)
        })
        .await
        .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
        .map_err(|e| coded_ctx("channels_recover_failed", "Could not restore a room", e))?
    };
    if !matches!(outcome, RecoveredChannel::Inserted | RecoveredChannel::Adopted) {
        return Ok(false);
    }
    tracing::info!(channel_id = %id_hex, ?outcome, "restored a room this identity owns");
    if private {
        catch_up_own_epochs(env, ident, epoch.max(1)).await;
    }
    drop(_restoring);
    enter_if_ready(env, &id_hex).await;
    env.refresh_members(ident.channel_id);
    if let Some(app) = app {
        let _ = app.emit(
            "ember:channel-moderation",
            serde_json::json!({ "channel_id": id_hex }),
        );
    }
    Ok(true)
}

/// Back in the room under our username — once the room's current key is
/// here. Before it, presence would be published under a key the room has
/// left, which only the members it evicted can read; the room is already
/// marked as ours and inside, and its presence follows the key.
async fn enter_if_ready<E: RecoveryEnv>(env: &E, id_hex: &str) {
    let waiting = {
        let db = env.db();
        let id = id_hex.to_string();
        tokio::task::spawn_blocking(move || db.channel_owner_key_pending(&id))
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten()
            .is_some()
    };
    if waiting {
        return;
    }
    env.enter_room(id_hex).await;
}

/// What looking for our own sealed copy of a key found.
enum OwnCopy {
    Fetched,
    Absent,
    Unknown,
}

/// Fetch our own sealed copies of the room's keys from `from` on, now rather
/// than at the next pass of the key loop, which also keeps trying. Goes on
/// past `from` while later copies turn up, for a snapshot served stale.
/// Reports on `from` itself.
async fn catch_up_own_epochs<E: RecoveryEnv>(env: &E, ident: &ChannelIdentity, from: i64) -> OwnCopy {
    let mut first = OwnCopy::Unknown;
    for epoch in from..from.saturating_add(OWN_EPOCH_LOOKAHEAD + 1) {
        let key = channel::epoch_key(&ident.channel_id, &env.identity().ed25519_public_key, epoch);
        let found = match env.probe(key, None).await {
            Probe::Found(records, _) | Probe::CutShort(records) => {
                let db = env.db();
                let identity = env.identity();
                let channel_id = ident.channel_id;
                let ingested = tokio::task::spawn_blocking(move || {
                    crate::network::channel_membership::ingest_channel_epoch_records(
                        &db, &identity, channel_id, epoch, &records,
                    )
                })
                .await;
                matches!(ingested, Ok(ChannelEpochIngest::Rekeyed))
            }
            Probe::Absent => {
                if epoch == from {
                    first = OwnCopy::Absent;
                }
                false
            }
            Probe::Unknown => false,
        };
        if !found {
            break;
        }
        if epoch == from {
            first = OwnCopy::Fetched;
        }
    }
    first
}

/// A room held here that is still waiting on its current key: fetch it, or
/// once the network has said for long enough that it holds no copy for us,
/// give the room a fresh key. Returns whether it is still waiting.
async fn resume_waiting_room<E: RecoveryEnv>(env: &E, ident: &ChannelIdentity, epoch: i64, since: i64) -> bool {
    let id_hex = hex::encode(ident.channel_id);
    match catch_up_own_epochs(env, ident, epoch).await {
        OwnCopy::Fetched => {}
        OwnCopy::Absent if chrono::Utc::now().timestamp() - since >= OWNER_KEY_GIVE_UP_SECS => {
            match env.rekey_room(&id_hex, epoch).await {
                Ok(next) => tracing::warn!(
                    channel_id = %id_hex,
                    "no copy of the room's key {epoch} came back; gave it a fresh one at {next}"
                ),
                Err(e) => tracing::debug!(channel_id = %id_hex, error = %e, "could not re-key a recovered room yet"),
            }
        }
        _ => {}
    }
    let still = {
        let db = env.db();
        let id = id_hex.clone();
        tokio::task::spawn_blocking(move || db.channel_owner_key_pending(&id))
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten()
            .is_some()
    };
    if !still {
        enter_if_ready(env, &id_hex).await;
    }
    still
}

fn placeholder_name(id_hex: &str) -> String {
    format!("Room {}", &id_hex[..8.min(id_hex.len())])
}

/// The identity's list, from two walks merged: one that reached only nodes
/// holding an older copy would otherwise miss the rooms made since. `None`
/// when the network could not say.
///
/// With it, whether the list counts as read. One from walks that both ran out of
/// time may be an older copy: good for bringing rooms back, but storers keep one
/// list per identity, so publishing ours on the strength of it could replace a
/// newer one.
async fn read_owned_rooms_list<E: RecoveryEnv>(env: &E) -> Option<(Vec<OwnedRoomSalt>, bool)> {
    let our_pk = env.identity().ed25519_public_key;
    let key = channel::owned_rooms_key(&our_pk);
    let (first, second) = tokio::join!(env.probe(key, None), env.probe(key, None));
    let mut records = first.records().to_vec();
    records.extend_from_slice(second.records());
    if let Some(mut salts) = merged_lists(&records, &our_pk) {
        // The padding names no room, and only this identity can tell it apart.
        let seed = env.identity().ed25519_secret_key;
        salts.retain(|salt| !channel::is_owned_rooms_pad(salt, &seed));
        return Some((salts, first.finished() || second.finished()));
    }
    // Nothing that is a list: no list yet, but only on enough of the
    // network's word.
    (first.settles_absence() || second.settles_absence()).then(|| (Vec::new(), true))
}

/// Read the identity's owned-rooms list, put back every room in it that the
/// network still holds and this device does not, and let this device publish
/// its own list once the network's has been read.
pub(crate) async fn scan_owned_rooms(
    state: &AppState,
    app: Option<&crate::host::AppHandle>,
    pass: Pass,
) -> Result<OwnedRoomScan, String> {
    scan_owned_rooms_with(state, app, pass).await
}

/// Tells the owned-rooms publish, however a look ends, that one that began at
/// this time has: a publish waiting on a look goes out after it, even after
/// one that could not read the list.
struct LookEnded(i64);

impl Drop for LookEnded {
    fn drop(&mut self) {
        crate::network::channel_membership::note_owned_rooms_read_ended(self.0);
    }
}

/// [`scan_owned_rooms`] over any [`RecoveryEnv`].
async fn scan_owned_rooms_with<E: RecoveryEnv>(
    env: &E,
    app: Option<&crate::host::AppHandle>,
    pass: Pass,
) -> Result<OwnedRoomScan, String> {
    let _single = scan_lock().lock().await;
    let _ended = LookEnded(chrono::Utc::now().timestamp());
    if env.db().chat_locked() {
        return Err(coded(
            "channels_chat_locked",
            "Chat history is locked; restore the key file to manage channels",
        ));
    }
    if !env.ember_enabled().await {
        return Err(coded("channels_ember_disabled", "Ember-native transport is disabled"));
    }
    // A deleted room's records outlive it by weeks, so only the registry says
    // it is gone. Optional: without it, a room is carried rather than put back.
    // Asked alongside the list, and given up on if the list cannot be read.
    let ((listed, list_read), deleted): (_, Option<HashSet<String>>) = tokio::try_join!(
        async {
            read_owned_rooms_list(env).await.ok_or_else(|| {
                coded(
                    "channels_recover_unavailable",
                    "Could not reach enough of the network to read the list",
                )
            })
        },
        async { Ok::<_, String>(env.deleted_rooms().await) },
    )?;
    // Plus the ones already known here: held, or carried from an earlier
    // look, and worth another.
    let mut salts: Vec<OwnedRoomSalt> = listed;
    {
        let db = env.db();
        let known = tokio::task::spawn_blocking(move || db.owned_room_salts())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        let seed = env.identity().ed25519_secret_key;
        for salt in known {
            if !salts.contains(&salt) && !channel::is_owned_rooms_pad(&salt, &seed) {
                salts.push(salt);
            }
        }
    }

    let identity_seed = env.identity().ed25519_secret_key;
    let mut outcome = OwnedRoomScan::default();
    for batch in salts.chunks(PROBE_BATCH) {
        let examined = futures::future::join_all(batch.iter().map(|salt| {
            let deleted = deleted.as_ref();
            async move {
                let seed = channel::derive_owned_room_seed(&identity_seed, salt);
                let ident = ChannelIdentity::from_seed(&seed);
                let slot = examine(env, &ident, deleted).await;
                (*salt, seed, ident, slot)
            }
        }))
        .await;
        for (salt, seed, ident, slot) in examined {
            let id_hex = hex::encode(ident.channel_id);
            let db = env.db();
            match slot {
                // Its salt is kept even if this database lost it, or the list
                // this device publishes would leave the room out.
                Slot::Held(pending) => {
                    // Run here, yet listed as deleted: deleted on another
                    // device, or after the backup this one came from. The list
                    // is the server's word, so the user decides, once.
                    let listed_deleted = deleted.as_ref().is_some_and(|ids| ids.contains(&id_hex));
                    let id = id_hex.clone();
                    let waiting = tokio::task::spawn_blocking(move || {
                        let _ = db.record_channel_owned_salt(&id, &salt);
                        listed_deleted && db.note_room_deleted_elsewhere(&id).unwrap_or(false)
                    })
                    .await
                    .unwrap_or(false);
                    if waiting {
                        outcome.deleted_elsewhere += 1;
                    }
                    owe_room_back(&id_hex, false);
                    if let Some((epoch, since)) = pending {
                        if resume_waiting_room(env, &ident, epoch, since).await {
                            outcome.unsettled += 1;
                        }
                    }
                }
                Slot::Gone => {
                    owe_room_back(&id_hex, false);
                    let _ = tokio::task::spawn_blocking(move || db.drop_owned_salt(&id_hex)).await;
                }
                Slot::Unsettled => {
                    if pass == Pass::Restore {
                        owe_room_back(&id_hex, true);
                    }
                    outcome.unsettled += 1;
                    let _ = tokio::task::spawn_blocking(move || db.carry_owned_salt(&id_hex, &salt, false))
                        .await;
                }
                Slot::Withheld => {
                    if pass == Pass::Restore {
                        owe_room_back(&id_hex, true);
                    }
                    let _ = tokio::task::spawn_blocking(move || db.carry_owned_salt(&id_hex, &salt, false))
                        .await;
                }
                Slot::Live(..) if pass == Pass::Reread && !room_owed_back(&id_hex) => {
                    let _ = tokio::task::spawn_blocking(move || db.carry_owned_salt(&id_hex, &salt, true))
                        .await;
                }
                Slot::Live(snapshot, records) => {
                    match restore_room(env, app, salt, seed, &ident, &snapshot, &records).await {
                        Ok(true) => {
                            owe_room_back(&id_hex, false);
                            outcome.recovered += 1;
                        }
                        Ok(false) => owe_room_back(&id_hex, false),
                        Err(e) => {
                            tracing::warn!(error = %e, "could not restore an owned room");
                            owe_room_back(&id_hex, true);
                            outcome.unsettled += 1;
                            let _ = tokio::task::spawn_blocking(move || {
                                db.carry_owned_salt(&id_hex, &salt, true)
                            })
                            .await;
                        }
                    }
                }
            }
        }
    }
    // The list was read and everything in it is held, carried or gone: this
    // device's list now says at least what the network's did.
    if list_read {
        let db = env.db();
        tokio::task::spawn_blocking(move || db.set_owned_rooms_list_synced(true))
            .await
            .map_err(|e| coded_ctx("channels_task_error", "Task error", e))?
            .map_err(|e| coded_ctx("channels_recover_failed", "Could not record the list", e))?;
        crate::network::channel_membership::note_owned_rooms_list_read();
    }
    outcome.confirmed = list_read;
    tracing::info!(
        listed = salts.len(),
        recovered = outcome.recovered,
        unsettled = outcome.unsettled,
        "read the rooms this identity owns"
    );
    if outcome.recovered > 0 {
        if let Some(app) = app {
            let _ = app.emit(
                CHANNELS_RECOVERED_EVENT,
                serde_json::json!({ "count": outcome.recovered }),
            );
        }
    }
    if outcome.deleted_elsewhere > 0 {
        if let Some(app) = app {
            let _ = app.emit(
                ROOMS_DELETED_ELSEWHERE_EVENT,
                serde_json::json!({ "count": outcome.deleted_elsewhere }),
            );
        }
    }
    Ok(outcome)
}

/// Look for the rooms this identity owns now, from Settings.
#[ember_macros::command]
pub async fn recover_owned_channels(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
) -> Result<OwnedRoomScan, String> {
    crate::commands::channels::require_ember(&state).await?;
    scan_owned_rooms(&state, Some(&app), Pass::Restore).await
}

/// At startup, once the network has had time to come up: read the identity's
/// list — on every launch of a profile that uses Channels or owns a room, and
/// after a restore — and keep looking at rooms that could not be settled.
/// Until the list is read, this device publishes none of its own.
pub fn spawn_startup_scan(app: crate::host::AppHandle) {
    crate::host::async_runtime::spawn(async move {
        let due = match app.try_state::<AppState>() {
            Some(state) => {
                let db = state.db.clone();
                let (owed, owns) = tokio::task::spawn_blocking(move || {
                    let owed = db.owned_rooms_list_read_owed().unwrap_or(false);
                    let owns = !db.owned_room_salts().unwrap_or_default().is_empty();
                    (owed, owns)
                })
                .await
                .unwrap_or((false, false));
                let uses_channels =
                    !state.config.read().await.settings.channel_username.trim().is_empty();
                owed || owns || uses_channels
            }
            None => false,
        };
        if due {
            // Long enough for bootstrap to fill the routing table.
            spawn_list_read(app, std::time::Duration::from_secs(45));
        }
    });
}

/// After taking up Channels this session: read the list now, so a room made
/// today is listed today rather than after the next launch.
pub fn ensure_list_read(app: crate::host::AppHandle) {
    if !crate::network::channel_membership::owned_rooms_list_read() {
        spawn_list_read(app, std::time::Duration::ZERO);
    }
}

/// After this identity took on a room this session: keep the read loop going,
/// so the list is read again on its cadence, and at once when the list that
/// now names the room is about to go out ([`wait_or_wanted`]). Nothing when
/// it already runs.
pub fn keep_reading_list(app: crate::host::AppHandle) {
    let delay = if crate::network::channel_membership::owned_rooms_list_read() {
        std::time::Duration::from_secs(SETTLED_REREAD_SECS)
    } else {
        std::time::Duration::ZERO
    };
    spawn_list_read(app, delay);
}

/// Lets the read loop start again however it ends.
struct ReadLoopRunning;

static READ_LOOP_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

impl Drop for ReadLoopRunning {
    fn drop(&mut self) {
        READ_LOOP_RUNNING.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Read the list until it has been read — every two minutes for a while if
/// the network cannot be reached well enough yet — and then keep looking at
/// rooms that could not be settled, every few hours, and at the list itself
/// (see [`settled_reread_wait`]), and whenever a publish of this device's list
/// waits on a read. Only the first read of a launch puts rooms
/// back; later ones carry what another device added (see [`Pass`]). It keeps
/// going while this identity owns nothing, every [`SETTLED_REREAD_SECS`], so
/// a room taken over or handed here later is read for without another start.
/// One such loop at a time.
fn spawn_list_read(app: crate::host::AppHandle, delay: std::time::Duration) {
    if READ_LOOP_RUNNING.swap(true, std::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let running = ReadLoopRunning;
    crate::host::async_runtime::spawn(async move {
        let _running = running;
        wait_or_wanted(delay).await;
        let mut failures = 0u32;
        let mut unsettled_tries = 0u32;
        loop {
            let Some(state) = app.try_state::<AppState>() else {
                return;
            };
            let pass = if crate::network::channel_membership::owned_rooms_list_read() {
                Pass::Reread
            } else {
                Pass::Restore
            };
            let wait = match scan_owned_rooms(&state, Some(&app), pass).await {
                Ok(scan) if scan.unsettled == 0 && scan.confirmed => {
                    failures = 0;
                    unsettled_tries = 0;
                    let db = state.db.clone();
                    let owns = tokio::task::spawn_blocking(move || {
                        !db.owned_room_salts().unwrap_or_default().is_empty()
                    })
                    .await
                    .unwrap_or(false);
                    if owns {
                        settled_reread_wait(
                            chrono::Utc::now().timestamp(),
                            crate::network::channel_membership::next_owned_rooms_list_publish_at(),
                        )
                    } else {
                        SETTLED_REREAD_SECS
                    }
                }
                Ok(scan) => {
                    unsettled_tries = unsettled_tries.saturating_add(1);
                    unsettled_wait(unsettled_tries, scan.confirmed)
                }
                Err(e) => {
                    failures += 1;
                    tracing::debug!(failures, error = %e, "owned-room look will retry");
                    if failures >= 24 && crate::network::channel_membership::owned_rooms_list_read() {
                        UNSETTLED_RETRY_SECS
                    } else if failures >= 24 {
                        // Not read at all after this long: keep trying, but
                        // at the slower pace.
                        UNSETTLED_RETRY_SECS / 6
                    } else {
                        120
                    }
                }
            };
            wait_or_wanted(std::time::Duration::from_secs(wait)).await;
        }
    });
}

/// Sleep for `delay`, or until a publish of the owned-rooms list waits on a
/// look ([`crate::network::channel_membership::owned_rooms_read_wanted`])
/// that has not been had since it asked.
async fn wait_or_wanted(delay: std::time::Duration) {
    wait_or_wanted_with(
        delay,
        crate::network::channel_membership::owned_rooms_read_wanted(),
        || crate::network::channel_membership::owned_rooms_read_still_wanted(chrono::Utc::now().timestamp()),
    )
    .await;
}

/// [`wait_or_wanted`] on `wanted`, waking early only when `still_wanted`
/// holds. A publish that asks while a look is under way leaves a wake
/// behind, which that look, once ended, has already served.
async fn wait_or_wanted_with(
    delay: std::time::Duration,
    wanted: &tokio::sync::Notify,
    still_wanted: impl Fn() -> bool,
) {
    let until = tokio::time::Instant::now() + delay;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(until) => return,
            _ = wanted.notified() => {
                if still_wanted() {
                    return;
                }
            }
        }
    }
}

/// Mark that the identity's list has to be read again, for a database that
/// came back from a backup or was rebuilt.
pub fn owe_scan(db: &Database) {
    if let Err(e) = db.set_owned_rooms_list_synced(false) {
        tracing::warn!("could not mark the owned-rooms list for a re-read: {e}");
    }
    if let Err(e) = db.reask_rooms_deleted_elsewhere() {
        tracing::warn!("could not ask again about rooms deleted elsewhere: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::ember::crypto::signing_key_from_bytes;

    /// The network a look reads, as another device left it: every record the
    /// owner published, filed under the key it was stored at. A key nobody
    /// stored at answers as settled absence, as a full walk would.
    struct Published {
        db: Arc<Database>,
        identity: Arc<NodeIdentity>,
        records: std::collections::HashMap<[u8; 16], Vec<Vec<u8>>>,
        deleted: HashSet<String>,
        /// Keys a lookup runs out of time on, with what it has by then.
        slow: HashSet<[u8; 16]>,
        asked: parking_lot::Mutex<Vec<[u8; 16]>>,
        /// Those of them asked for one publisher's records alone.
        asked_for_one: parking_lot::Mutex<Vec<[u8; 16]>>,
        entered: parking_lot::Mutex<Vec<String>>,
    }

    impl Published {
        fn publish(&mut self, record: SignedRecord) {
            let blob = [record.data.clone(), record.signature.to_vec()].concat();
            self.records.entry(record.keyword_hash).or_default().push(blob);
        }
    }

    impl RecoveryEnv for Published {
        fn db(&self) -> Arc<Database> {
            self.db.clone()
        }
        fn identity(&self) -> Arc<NodeIdentity> {
            self.identity.clone()
        }
        async fn probe(&self, key: [u8; 16], publisher: Option<[u8; 32]>) -> Probe {
            self.asked.lock().push(key);
            if publisher.is_some() {
                self.asked_for_one.lock().push(key);
            }
            match self.records.get(&key) {
                Some(records) if self.slow.contains(&key) => Probe::CutShort(records.clone()),
                Some(records) => Probe::Found(records.clone(), true),
                None => Probe::Absent,
            }
        }
        async fn ember_enabled(&self) -> bool {
            true
        }
        async fn deleted_rooms(&self) -> Option<HashSet<String>> {
            Some(self.deleted.clone())
        }
        async fn enter_room(&self, id_hex: &str) {
            self.entered.lock().push(id_hex.to_string());
        }
        async fn rekey_room(&self, _id_hex: &str, _epoch: i64) -> Result<i64, String> {
            Err("not in this test".into())
        }
        fn refresh_members(&self, _channel_id: [u8; 16]) {}
    }

    /// A device restored from nothing but the identity gets back every room
    /// the identity owns, from what the network holds: a public room by its
    /// snapshot, a private one with the key it rotated to, from the owner's
    /// own sealed copy. The list's padding is never looked up, a room the
    /// registry lists as deleted is not put back, and once the device runs a
    /// room the registry later lists as deleted, it asks the owner.
    #[tokio::test]
    async fn a_device_with_only_the_identity_gets_every_owned_room_back() {
        use crate::network::ember::dht::publish::ModerationTail;
        let _serial = crate::network::channel_membership::owned_rooms_read_test_lock().lock().await;
        let seed = [0x6Bu8; 32];
        let signing = signing_key_from_bytes(&seed);
        let pubkey = signing.verifying_key().to_bytes();
        let identity = Arc::new(NodeIdentity {
            kad_id: [1; 16],
            user_hash: [2; 16],
            udp_key_seed: 3,
            ember_hash: crate::network::ember::crypto::node_id_from_ed25519_bytes(&pubkey).unwrap(),
            ed25519_secret_key: seed,
            ed25519_public_key: pubkey,
            noise_private_key: [4; 32],
            noise_public_key: [5; 32],
            intro_secret: Default::default(),
        });
        let path = std::env::temp_dir().join(format!(
            "ember-recovery-e2e-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_file(&path);
        let db = Arc::new(Database::open_at(&path).expect("open db"));
        let mut net = Published {
            db: db.clone(),
            identity: identity.clone(),
            records: Default::default(),
            deleted: HashSet::new(),
            slow: HashSet::new(),
            asked: Default::default(),
            asked_for_one: Default::default(),
            entered: Default::default(),
        };

        // What the identity's other device published: three rooms, a padded list.
        let room = |salt: &OwnedRoomSalt| ChannelIdentity::from_seed(&channel::derive_owned_room_seed(&seed, salt));
        let (lobby_salt, den_salt, gone_salt) = ([0x11u8; 16], [0x22u8; 16], [0x33u8; 16]);
        let (lobby, den, gone) = (room(&lobby_salt), room(&den_salt), room(&gone_salt));
        let listed = channel::pad_owned_rooms_list(&[lobby_salt, den_salt, gone_salt], &seed);
        net.publish(SignedRecord::owned_rooms(&listed, &signing).unwrap());
        let snapshot = |ident: &ChannelIdentity, name: &str, private: bool, epoch: u64| {
            SignedRecord::channel_moderation_at(
                "topic",
                "welcome",
                &[],
                &[],
                // As a new room's first snapshot writes it.
                &ModerationTail {
                    key_epoch: Some(epoch),
                    ..crate::commands::channels::new_room_tail(pubkey, None, name)
                },
                ident.channel_id,
                ident.pubkey,
                private,
                &ident.signing_key,
                chrono::Utc::now().timestamp() - 60,
            )
            .unwrap()
        };
        net.publish(snapshot(&lobby, "Lobby", false, 0));
        net.publish(snapshot(&den, "Den", true, 1));
        net.publish(snapshot(&gone, "Gone", false, 0));
        let den_key = [0x77u8; 32];
        let wrap = channel::derive_channel_epoch_secret(&seed, &pubkey, &den.channel_id, 1).unwrap();
        let blind = channel::epoch_blind(&seed, &pubkey, &den.channel_id).unwrap();
        let sealed = channel::seal_channel_key_epoch(&wrap, &den.channel_id, 1, &den_key);
        for form in
            SignedRecord::channel_key_epoch_forms(den.channel_id, den.pubkey, &pubkey, true, 1, &blind, &sealed, &den.signing_key)
        {
            net.publish(form);
        }
        net.deleted.insert(hex::encode(gone.channel_id));

        // Only part of the network answers for the list in time. What it named
        // comes back, but it is not taken for the whole list.
        db.set_owned_rooms_list_synced(false).unwrap();
        net.slow.insert(channel::owned_rooms_key(&pubkey));
        let scan = scan_owned_rooms_with(&net, None, Pass::Restore).await.expect("some of the list reads");
        assert!(!scan.confirmed);
        assert_eq!(scan.recovered, 2, "{scan:?}");
        assert_eq!(scan.deleted_elsewhere, 0);
        assert!(db.owned_rooms_list_read_owed().unwrap(), "still to be read");
        net.slow.clear();
        let scan = scan_owned_rooms_with(&net, None, Pass::Restore).await.expect("the list reads");
        assert!(scan.confirmed);
        assert_eq!(scan.recovered, 0, "{scan:?}");
        assert!(!db.owned_rooms_list_read_owed().unwrap());

        let (lobby_hex, den_hex, gone_hex) =
            (hex::encode(lobby.channel_id), hex::encode(den.channel_id), hex::encode(gone.channel_id));
        let lobby_row = db.get_channel(&lobby_hex).unwrap().expect("the public room is back");
        assert_eq!((lobby_row.is_owner, lobby_row.name.as_str()), (true, "Lobby"));
        let den_row = db.get_channel(&den_hex).unwrap().expect("the private room is back");
        assert_eq!((den_row.is_owner, den_row.name.as_str()), (true, "Den"));
        assert!(
            db.load_channel_key_epochs(&den_hex).unwrap().iter().any(|(e, k)| *e == 1 && *k == den_key),
            "the private room runs on the key it rotated to"
        );
        assert!(db.channel_owner_key_pending(&den_hex).unwrap().is_none(), "nothing left waiting");
        assert!(db.get_channel(&gone_hex).unwrap().is_none(), "the deleted room stays deleted");
        let entered = net.entered.lock().clone();
        assert!(entered.contains(&lobby_hex) && entered.contains(&den_hex));

        let pads: Vec<[u8; 16]> = listed
            .iter()
            .filter(|salt| ![lobby_salt, den_salt, gone_salt].contains(salt))
            .map(|salt| channel::moderation_key(&room(salt).channel_id))
            .collect();
        assert_eq!(pads.len(), 5, "three rooms read as eight");
        assert!(net.asked.lock().iter().all(|key| !pads.contains(key)), "padding is never looked up");
        assert!(net.asked_for_one.lock().is_empty(), "nobody is named to claim any of them");

        // One its nominee has claimed is not put back, and the claim is looked
        // for by whose it would be.
        let heir = signing_key_from_bytes(&[0x51; 32]);
        let heir_pk = heir.verifying_key().to_bytes();
        let taken = room(&[0x55u8; 16]);
        let mut tail = crate::commands::channels::new_room_tail(pubkey, None, "Taken");
        tail.successor_nominee = Some(heir_pk);
        tail.claim_after_days = Some(30);
        let at = chrono::Utc::now().timestamp() - 60;
        net.publish(
            SignedRecord::channel_moderation_at(
                "", "", &[], &[], &tail, taken.channel_id, taken.pubkey, false, &taken.signing_key, at,
            )
            .unwrap(),
        );
        assert!(matches!(examine(&net, &taken, Some(&HashSet::new())).await, Slot::Live(..)), "named, not claimed");
        assert_eq!(*net.asked_for_one.lock(), [channel::claim_key(&taken.channel_id)]);
        let successor = ChannelIdentity::generate();
        net.publish(SignedRecord::channel_succession_claim(
            taken.channel_id,
            taken.pubkey,
            &successor.pubkey,
            at,
            false,
            &heir,
        ));
        assert!(matches!(examine(&net, &taken, Some(&HashSet::new())).await, Slot::Unsettled));

        // Later the registry lists the public room as deleted while this
        // device runs it: the owner is asked, and the room keeps running.
        net.deleted.insert(lobby_hex.clone());
        let again = scan_owned_rooms_with(&net, None, Pass::Reread).await.expect("the list reads");
        assert_eq!(again.deleted_elsewhere, 1);
        assert_eq!(db.rooms_deleted_elsewhere().unwrap(), vec![(lobby_hex.clone(), "Lobby".to_string())]);
        assert!(!db.get_channel(&lobby_hex).unwrap().unwrap().deleted);

        // The other device makes a room mid-session: a re-read carries it, so
        // this device's list keeps naming it, and leaves it to that device.
        let annex_salt = [0x44u8; 16];
        let annex = room(&annex_salt);
        let annex_hex = hex::encode(annex.channel_id);
        net.publish(SignedRecord::owned_rooms(&[lobby_salt, den_salt, gone_salt, annex_salt], &signing).unwrap());
        net.publish(snapshot(&annex, "Annex", false, 0));
        // This device's list changed meanwhile and waits on a look before it
        // goes out; once the look has ended the list names the annex too.
        crate::network::channel_membership::reset_owned_rooms_read_times();
        let asked = chrono::Utc::now().timestamp();
        assert!(crate::network::channel_membership::owned_rooms_publish_waits(
            crate::network::channel_membership::owned_rooms_read_began_at(),
            asked,
            asked,
        ));
        let reread = scan_owned_rooms_with(&net, None, Pass::Reread).await.expect("the list reads");
        assert_eq!((reread.recovered, reread.unsettled), (0, 0), "{reread:?}");
        assert!(!crate::network::channel_membership::owned_rooms_publish_waits(
            crate::network::channel_membership::owned_rooms_read_began_at(),
            asked,
            chrono::Utc::now().timestamp(),
        ));
        assert!(db.get_channel(&annex_hex).unwrap().is_none(), "not run here as well");
        assert!(db.owned_room_salts().unwrap().contains(&annex_salt), "but still listed from here");
        // Carried long enough to lapse, but the other device still runs it:
        // each look that finds it live dates it again.
        db.backdate_carried_salt(&annex_hex, chrono::Utc::now().timestamp() - 61 * 86_400)
            .unwrap();
        assert!(!db.owned_room_salts().unwrap().contains(&annex_salt));
        scan_owned_rooms_with(&net, None, Pass::Reread).await.expect("the list reads");
        assert!(db.owned_room_salts().unwrap().contains(&annex_salt), "live there, so listed here");
        // The user's own look from Settings puts it back.
        let asked = scan_owned_rooms_with(&net, None, Pass::Restore).await.expect("the list reads");
        assert_eq!(asked.recovered, 1, "{asked:?}");
        assert!(db.get_channel(&annex_hex).unwrap().is_some_and(|row| row.is_owner));

        drop(net);
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    /// A look that cannot read the list ends the wait of a publish that asked
    /// for it as one that read it does, so a list changed here goes out after
    /// one attempt.
    #[tokio::test]
    async fn a_failed_look_lets_a_waiting_publish_go() {
        let _serial = crate::network::channel_membership::owned_rooms_read_test_lock().lock().await;
        crate::network::channel_membership::reset_owned_rooms_read_times();
        struct Unreachable {
            db: Arc<Database>,
            identity: Arc<NodeIdentity>,
        }
        impl RecoveryEnv for Unreachable {
            fn db(&self) -> Arc<Database> {
                self.db.clone()
            }
            fn identity(&self) -> Arc<NodeIdentity> {
                self.identity.clone()
            }
            async fn probe(&self, _key: [u8; 16], _publisher: Option<[u8; 32]>) -> Probe {
                Probe::Unknown
            }
            async fn ember_enabled(&self) -> bool {
                true
            }
            async fn deleted_rooms(&self) -> Option<HashSet<String>> {
                None
            }
            async fn enter_room(&self, _id_hex: &str) {}
            async fn rekey_room(&self, _id_hex: &str, _epoch: i64) -> Result<i64, String> {
                Err("not in this test".into())
            }
            fn refresh_members(&self, _channel_id: [u8; 16]) {}
        }
        let seed = [0x6Cu8; 32];
        let pubkey = signing_key_from_bytes(&seed).verifying_key().to_bytes();
        let path = std::env::temp_dir().join(format!(
            "ember-recovery-unreachable-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_file(&path);
        let env = Unreachable {
            db: Arc::new(Database::open_at(&path).expect("open db")),
            identity: Arc::new(NodeIdentity {
                kad_id: [1; 16],
                user_hash: [2; 16],
                udp_key_seed: 3,
                ember_hash: crate::network::ember::crypto::node_id_from_ed25519_bytes(&pubkey).unwrap(),
                ed25519_secret_key: seed,
                ed25519_public_key: pubkey,
                noise_private_key: [4; 32],
                noise_public_key: [5; 32],
                intro_secret: Default::default(),
            }),
        };

        let asked = chrono::Utc::now().timestamp();
        assert!(scan_owned_rooms_with(&env, None, Pass::Reread).await.is_err());
        let began = crate::network::channel_membership::owned_rooms_read_began_at();
        assert!(began >= asked, "the failed look is noted");
        assert!(!crate::network::channel_membership::owned_rooms_publish_waits(
            began,
            asked,
            chrono::Utc::now().timestamp(),
        ));

        drop(env);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    /// A wake a publish left while a look was under way is slept through
    /// once that look has served it; one it still wants ends the sleep.
    #[tokio::test]
    async fn a_wake_already_served_is_slept_through() {
        let wanted = tokio::sync::Notify::new();
        let delay = std::time::Duration::from_millis(300);
        wanted.notify_one();
        let started = std::time::Instant::now();
        wait_or_wanted_with(delay, &wanted, || false).await;
        assert!(started.elapsed() >= delay, "slept the whole delay");

        wanted.notify_one();
        let woke = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            wait_or_wanted_with(std::time::Duration::from_secs(600), &wanted, || true),
        )
        .await;
        assert!(woke.is_ok(), "woken at once");
    }

    /// A settled loop reads the list shortly before this device publishes its
    /// own, and never goes longer than its cap without reading.
    #[test]
    fn the_list_is_read_just_before_this_device_publishes_its_own() {
        let now = 1_900_000_000;
        assert_eq!(settled_reread_wait(now, None), SETTLED_REREAD_SECS);
        assert_eq!(settled_reread_wait(now, Some(now + 3_600)), 3_000, "ten minutes ahead of it");
        assert_eq!(settled_reread_wait(now, Some(now + 5 * 3_600)), SETTLED_REREAD_SECS, "capped");
        let after = settled_reread_wait(now, Some(now + 300));
        assert_eq!(after, SETTLED_REREAD_SECS, "already read for this one: the next");
    }

    #[test]
    fn every_list_found_is_merged_and_others_ignored() {
        let identity = signing_key_from_bytes(&[0x21; 32]);
        let pubkey = identity.verifying_key().to_bytes();
        let blob = |salts: &[OwnedRoomSalt], key: &ed25519_dalek::SigningKey| {
            let record = SignedRecord::owned_rooms(salts, key).unwrap();
            [record.data.clone(), record.signature.to_vec()].concat()
        };
        let older = blob(&[[1; 16], [2; 16]], &identity);
        let newer = blob(&[[2; 16], [3; 16]], &identity);
        let stranger = blob(&[[9; 16]], &signing_key_from_bytes(&[0x22; 32]));
        let merged = merged_lists(&[older, newer, stranger.clone(), vec![0u8; 40]], &pubkey).unwrap();
        assert_eq!(merged, vec![[1; 16], [2; 16], [3; 16]]);
        assert_eq!(merged_lists(&[stranger], &pubkey), None, "someone else's list is no list");
        assert_eq!(merged_lists(&[blob(&[], &identity)], &pubkey), Some(Vec::new()));
    }

    /// Records from a walk few nodes answered prove nothing is missing no more
    /// than an empty one does: anyone can file junk under a room's claim key.
    #[test]
    fn only_a_walk_enough_nodes_answered_settles_what_it_lacks() {
        assert!(Probe::Absent.settles_absence());
        assert!(Probe::Found(vec![vec![0u8; 8]], true).settles_absence());
        assert!(!Probe::Found(vec![vec![0u8; 8]], false).settles_absence());
        assert!(!Probe::Unknown.settles_absence());
        assert!(!Probe::CutShort(vec![vec![0u8; 8]]).settles_absence());
    }

    /// What a lookup out of time had found is kept, and told from an answer.
    #[test]
    fn a_lookup_cut_short_keeps_what_it_found() {
        let of = |finished, responded, found: bool| {
            probe_of(crate::commands::channels::RawFind {
                blobs: if found { vec![vec![1u8; 8]] } else { Vec::new() },
                responded,
                finished,
                ..Default::default()
            })
        };
        let enough = MIN_RESPONDERS_FOR_ABSENCE;
        assert!(matches!(of(true, enough, true), Probe::Found(_, true)));
        assert!(matches!(of(true, enough - 1, true), Probe::Found(_, false)));
        assert!(matches!(of(false, enough, true), Probe::CutShort(_)));
        assert!(matches!(of(true, enough, false), Probe::Absent));
        assert!(matches!(of(true, enough - 1, false), Probe::Unknown));
        assert!(matches!(of(false, enough, false), Probe::Unknown));
    }

    #[test]
    fn a_look_that_left_something_open_is_soon_repeated_but_not_forever() {
        assert_eq!(unsettled_wait(1, true), 600);
        assert_eq!(unsettled_wait(UNSETTLED_QUICK_TRIES, false), 600);
        assert_eq!(unsettled_wait(UNSETTLED_QUICK_TRIES + 1, true), UNSETTLED_RETRY_SECS);
        assert_eq!(unsettled_wait(UNSETTLED_QUICK_TRIES + 1, false), 3_600);
    }

    #[test]
    fn only_the_room_key_hands_a_room_off_and_only_the_nominee_holds_it_back() {
        use crate::network::ember::dht::publish::ModerationTail;
        let room = ChannelIdentity::generate();
        let nominee = signing_key_from_bytes(&[0x31; 32]);
        let nominee_pk = nominee.verifying_key().to_bytes();
        let stranger = signing_key_from_bytes(&[0x32; 32]);
        let successor = ChannelIdentity::generate();
        let as_blob = |r: SignedRecord| [r.data.clone(), r.signature.to_vec()].concat();

        let claim_by = |key: &ed25519_dalek::SigningKey| {
            as_blob(SignedRecord::channel_succession_claim(
                room.channel_id,
                room.pubkey,
                &successor.pubkey,
                1_900_000_000,
                false,
                key,
            ))
        };
        let snapshot_naming = |nominee: Option<[u8; 32]>| {
            let record = SignedRecord::channel_moderation_at(
                "",
                "",
                &[],
                &[],
                &ModerationTail {
                    owner_pubkey: Some([0x40; 32]),
                    key_epoch: Some(0),
                    successor_nominee: nominee,
                    ..Default::default()
                },
                room.channel_id,
                room.pubkey,
                true,
                &room.signing_key,
                1_900_000_000,
            )
            .unwrap();
            SignedRecord::parse_channel_moderation(&as_blob(record), &room.channel_id).unwrap()
        };
        let named = snapshot_naming(Some(nominee_pk));
        assert!(nominee_claimed(&[claim_by(&nominee)], &room, &named));
        assert!(!nominee_claimed(&[claim_by(&stranger)], &room, &named), "anyone can sign a claim");
        assert!(!nominee_claimed(&[claim_by(&nominee)], &room, &snapshot_naming(None)));
        assert!(!nominee_claimed(&[claim_by(&nominee)], &room, &snapshot_naming(Some([0; 32]))));

        let handoff = SignedRecord::channel_handoff(
            1,
            successor.pubkey,
            room.channel_id,
            room.pubkey,
            false,
            &room.signing_key,
        );
        assert!(handed_off(&[as_blob(handoff)], &room));
        assert!(!handed_off(&[claim_by(&nominee)], &room));
    }
}
