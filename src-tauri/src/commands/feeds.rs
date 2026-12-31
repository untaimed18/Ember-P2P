//! Feeds: publishing this identity's, following others', and keeping both
//! current. See `network::ember::feed` for the head and `sharing::feed_files`
//! for how a list is served and fetched without being the user's file.
//!
//! Publishing writes the list into the feeds folder, serves it hidden, and
//! signs and publishes the head; heads are republished hourly. Following looks
//! the head up every half hour, fetches a newer list through the download
//! pipeline (pinned to the head's BLAKE3), checks it against the head, works
//! out what is new, and starts what auto-download allows.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::host::{Emitter, Manager};

use crate::app_state::AppState;
use crate::commands::channels::{find_raw_key, find_raw_key_as};
use crate::commands::errors::{bounded_send, coded, coded_ctx};
use crate::network::ed2k::collection::{Collection, CollectionFile};
use crate::network::ember::dht::publish::SignedRecord;
use crate::network::ember::dht::search::RawLookup;
use crate::network::ember::feed::{
    feed_index_key, feed_index_shard, feed_key, generate_feed_salt, next_sequence, tombstone_head, withdrawal_head,
    FeedHead, FeedLink, FeedSalt, FEEDS_PER_IDENTITY, FEED_DESCRIPTION_MAX, FEED_HEAD_TTL_SECS, FEED_ITEMS_MAX,
    FEED_LISTING_TTL_SECS, FEED_NOTE_MAX, FEED_TITLE_MAX,
};
use crate::network::{EmberPublishResult, NetworkCommand};
use crate::sharing::feed_files::{self, FetchOutcome, HiddenShare};
use crate::sharing::manager::TransferControl;
use crate::storage::database::{
    DeletedFeed, DueListing, FeedItem, FollowedFeed, FollowedItem, LeftFile, NewerHead, OwnFeed, OwnPublish, TakenHead,
};
use crate::storage::part_folders::DownloadFolders;
use crate::types::{Transfer, TransferDirection, TransferStatus};

/// Emitted when a feed, published or followed, changed: `{ salt }` for one
/// of ours, `{ publisher, salt }` for one followed, and with `added` (the
/// number of new items a list brought) and `title` when a list was taken
/// up.
pub const FEEDS_CHANGED_EVENT: &str = "ember:feeds-changed";

/// How often a followed feed's head is looked up.
const POLL_SECS: i64 = 30 * 60;
/// Spread over this much more, by feed, so a hundred feeds do not all look
/// at once.
const POLL_JITTER_SECS: i64 = 5 * 60;
/// How long a lookup may take.
const LOOKUP_TIMEOUT_MS: u64 = 20_000;
/// How often the service ticks.
const TICK_SECS: i64 = 60;
/// Lookups per tick, at the least and at the most (see [`lookups_per_tick`]).
/// The most, 24, looks up 720 feeds every half hour.
const LOOKUPS_PER_TICK_MIN: usize = 3;
const LOOKUPS_PER_TICK_MAX: usize = 24;
/// Lookups a tick runs at once, at the most: a share of the network's
/// background searches, which Discover and rooms take too.
const LOOKUPS_AT_ONCE_MAX: usize = 8;

const _: () = assert!(
    LOOKUPS_AT_ONCE_MAX * 3 >= LOOKUPS_PER_TICK_MAX,
    "a tick's most lookups end in three rounds of the slowest, about two minutes"
);
/// How soon a lookup that reached no node is tried again.
const LOOKUP_RETRY_SECS: i64 = 5 * 60;
/// How often a feed whose head has never been found is looked up, for
/// [`WAITING_FAST_FOR_SECS`] after it was followed: the user is waiting on
/// it, and its publisher may be about to republish.
const WAITING_POLL_SECS: i64 = 3 * 60;
const WAITING_FAST_FOR_SECS: i64 = 24 * 3600;
/// How often a deleted feed is looked up: only a head published after its
/// tombstone would take it back up, and it was looked for forever.
const DELETED_POLL_SECS: i64 = 24 * 3600;
/// How long after a feed's own key gave nothing its index shard is read for
/// a listing of it, which carries the same head: a shard is many records.
const LISTING_FALLBACK_SECS: i64 = 15 * 60;
/// How often the publisher republishes a head nothing has changed, and its
/// listing with it. Most storers are builds that keep a head they cannot
/// read for a day and never hand it on when they leave, so a day between
/// republishes let a head vanish as its storers came and went.
const REPUBLISH_SECS: i64 = crate::network::ember::feed::FEED_LISTING_RESIGN_SECS;
/// How often a deleted feed's withdrawal is sent again.
const WITHDRAWAL_RESEND_SECS: i64 = 24 * 3600;
/// How often a deleted feed's tombstone head is signed and sent again, as
/// storers come and go, until every live head of it has lapsed.
const TOMBSTONE_RESEND_SECS: i64 = 6 * 3600;
/// How soon a republish that reached no node is tried again.
const REPUBLISH_RETRY_SECS: i64 = 10 * 60;
/// Pushed heads taken for one feed: one per this long. The newest of those
/// pushed meanwhile waits for the next.
const PUSHED_HEAD_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// How long a list fetch may go with no byte arriving and no source, queued
/// at one included, before it is given up and tried again later.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// The longest a list fetch runs in all, sources or not.
const FETCH_MAX: Duration = Duration::from_secs(6 * 3600);
/// How long after a fetch gave up the next one starts.
const FETCH_RETRY_SECS: i64 = 30 * 60;
/// The largest list followed, in bytes. 2,000 items fit in far less.
const MAX_LIST_BYTES: u64 = 2 * 1024 * 1024;
/// Free space auto-download leaves on the download folder's drive.
const AUTO_DOWNLOAD_HEADROOM: u64 = 64 * 1024 * 1024;
/// How long a Publish waits for the Library's index before saying it is
/// still loading.
const INDEX_WAIT: Duration = Duration::from_secs(5);

fn publish_unreachable() -> String {
    coded("feeds_publish_unreachable", "Could not reach the Ember network to publish the feed. Try again in a minute.")
}

/// A head sent that too few nodes confirmed in time: it may well be stored,
/// and is kept to be sent again by itself (`keep_pending`), so trying again
/// is not the user's to do.
fn publish_unconfirmed() -> String {
    coded(
        "feeds_publish_unconfirmed",
        "The feed was sent, but too few nodes confirmed it in time. Ember sends it again by itself.",
    )
}

fn hex_salt(salt: &str) -> Result<FeedSalt, String> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(salt.trim(), &mut out).map_err(|_| coded("feeds_not_found", "That feed could not be found"))?;
    Ok(out)
}

fn hex_publisher(publisher: &str) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(publisher.trim(), &mut out)
        .map_err(|_| coded("feeds_not_found", "That feed could not be found"))?;
    Ok(out)
}

fn feeds_dir(app: &crate::host::AppHandle) -> PathBuf {
    feed_files::feeds_dir(&crate::storage::paths::resolve_data_dir_with_app(app))
}

/// Under the first of `feed_files::list_dirs`, which are approved roots.
fn own_list_path(dir: &Path, salt: &str, sequence: i64) -> PathBuf {
    dir.join("own").join(format!("{salt}-{sequence}.emulecollection"))
}

/// Under the second of `feed_files::list_dirs`.
fn followed_list_path(dir: &Path, publisher: &str, salt: &str, sequence: i64) -> PathBuf {
    dir.join("followed").join(format!("{publisher}-{salt}-{sequence}.emulecollection"))
}

/// The name a list is served under: the same for every feed, as a list's
/// title is sealed in it.
fn list_share_name() -> String {
    "ember-feed-list".to_string()
}

/// Who holds a hidden share: one of our feeds, or one we follow.
fn own_owner(salt: &str) -> String {
    format!("own:{salt}")
}

fn followed_owner(publisher: &str, salt: &str) -> String {
    feed_files::followed_owner(publisher, salt)
}

/// `owner` no longer serves `hash`. The hash, for [`withdraw_lists`], when
/// nothing serves it now.
fn release_list(hash: &[u8; 16], owner: &str) -> Option<[u8; 16]> {
    feed_files::unshare_hidden(hash, owner).then_some(*hash)
}

/// Withdraw the source records of lists no feed announces any more, rather
/// than leave them to lapse: this side sends no more of them, and copies
/// other nodes hold are gone within six hours. Not for a hash the user shares
/// or downloads as a file of their own, nor one announced again meanwhile.
async fn withdraw_lists(state: &AppState, hashes: impl IntoIterator<Item = [u8; 16]>) {
    let mut gone = Vec::new();
    for hash in hashes {
        let hex = hex::encode(hash);
        if feed_files::is_announced(&hash)
            || state.local_index.read().await.get_by_hash(&hex).is_some()
            || state.transfer_manager.read().await.has_pending_for_hash(&hex)
        {
            continue;
        }
        gone.push(hex);
    }
    if !gone.is_empty() {
        let (tx, _) = tokio::sync::oneshot::channel();
        let _ = state.network_tx.try_send(NetworkCommand::UnpublishEmberFiles { file_hashes: gone, tx });
    }
}

/// Held while a feed of ours is published or deleted, and while a republish
/// reads, settles or records a head, so two can never record their
/// sequences out of order. A Publish holds it across its network wait, so
/// publishes keep their order; a republish does not.
fn publish_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &LOCK
}

/// Held while a feed's details or items are saved, and while a Publish
/// reads them and drops those no longer shared. Never across a network
/// wait, so a Save does not wait for a Publish to reach the network; what
/// is saved while a head is out stays marked changed (see
/// `Database::feed_own_published`).
fn edit_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &LOCK
}

/// Delete a followed feed's list files: all of them, or with `keep` those of
/// earlier sequences and other copies of its own. A newer one, still being
/// taken up, stays.
fn remove_followed_files(dir: &Path, publisher: &str, salt: &str, keep: Option<(i64, &Path)>) {
    let prefix = format!("{publisher}-{salt}-");
    let Ok(entries) = std::fs::read_dir(dir.join("followed")) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|name| name.strip_prefix(&prefix)) else {
            continue;
        };
        let sequence: Option<i64> = rest
            .find(|c: char| !c.is_ascii_digit())
            .map_or(Some(rest), |end| rest.get(..end))
            .and_then(|digits| digits.parse().ok());
        let goes = match keep {
            None => true,
            Some((kept, kept_path)) => match sequence {
                Some(sequence) if sequence > kept => false,
                Some(sequence) if sequence == kept => path != kept_path,
                _ => true,
            },
        };
        if goes {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn link_for(publisher: &[u8; 32], salt: &FeedSalt) -> String {
    FeedLink { publisher: *publisher, salt: *salt }.format()
}

/// `text` cut to at most `max` bytes, at a character boundary.
pub(crate) fn clip(text: &str, max: usize) -> String {
    let text = text.trim();
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
    code: &'static str,
    message: &'static str,
) -> Result<T, String> {
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|e| coded_ctx("feeds_task_error", "Task error", e))?
        .map_err(|e| coded_ctx(code, message, e))
}

// ── Publishing ─────────────────────────────────────────────────────────────

/// A feed of ours, with its link and items, for the editor.
#[derive(Debug, Clone, serde::Serialize)]
pub struct OwnFeedInfo {
    #[serde(flatten)]
    pub feed: OwnFeed,
    /// This identity's key, lowercase hex: what followers know the feed by.
    pub publisher: String,
    pub link: String,
    pub items: Vec<FeedItem>,
    /// Its followers, once counted (see [`count_followers`]).
    pub followers: Option<FollowerCount>,
    /// Followers who downloaded each file from us, by lowercase eD2K hash.
    pub downloads: HashMap<String, u32>,
    /// How followers can fetch it now.
    pub reach: crate::network::feed_reach::Reach,
    /// A newer version on the network the user has yet to answer.
    pub newer: Option<NewerHead>,
    /// Published, but its list is gone from this computer, so nobody can fetch
    /// it from here until it is published again.
    pub offline: bool,
    /// It has been listed in Discover, so its link is known to others for good.
    pub was_listed: bool,
}

/// Whether the lists served before a restart are being served again (see
/// [`reshare_held`]). Before that none is, and it says nothing.
static LISTS_RESHARED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether `feed` is published with neither its list nor a pending one there to
/// serve. Blocking: looks for the file.
fn is_offline(feed: &OwnFeed) -> bool {
    let lists = std::iter::once(&feed.list_ed2k).chain(feed.pending.as_ref().map(|pending| &pending.list_ed2k));
    feed.sequence > 0
        && LISTS_RESHARED.load(std::sync::atomic::Ordering::Acquire)
        && !lists
            .filter_map(|hash| hex_to16(hash).ok())
            .any(|hash| feed_files::hidden_share(&hash).is_some_and(|share| share.path.is_file()))
}

async fn own_feed_info(state: &AppState, feed: OwnFeed) -> Result<OwnFeedInfo, String> {
    let salt = hex_salt(&feed.salt)?;
    let db = state.db.clone();
    let own = feed.clone();
    let (items, downloads, offline) = blocking(
        move || Ok((db.feed_own_items(&own.salt)?, db.feed_own_download_counts(&own.salt)?, is_offline(&own))),
        "feeds_failed",
        "Could not read feeds",
    )
    .await?;
    let followers = follower_counts().lock().get(&feed.salt).and_then(|held| held.count);
    Ok(OwnFeedInfo {
        publisher: hex::encode(state.identity.ed25519_public_key),
        link: link_for(&state.identity.ed25519_public_key, &salt),
        reach: crate::network::feed_reach::reach(&salt),
        newer: feed.newer_waiting(),
        offline,
        was_listed: feed.listing_sent_at > 0,
        feed,
        items,
        followers,
        downloads,
    })
}

/// How often a published feed's followers are counted, and how soon a count
/// no node answered is tried again.
const FOLLOWER_COUNT_SECS: i64 = 30 * 60;
const FOLLOWER_RETRY_SECS: i64 = 2 * 60;
/// Lists of a feed counted across, the newest first: followers still on the
/// one before a publish keep counting until they take the new one.
const FOLLOWER_LISTS: usize = 3;

/// A feed's followers, as last counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct FollowerCount {
    pub count: u32,
    /// There may be more. Always so: a follower is seen only by the source
    /// record of its list, which one that does not share the feed's files
    /// does not publish.
    pub at_least: bool,
    pub checked_at: i64,
}

#[derive(Debug, Default)]
struct HeldCount {
    count: Option<FollowerCount>,
    tried_at: i64,
    /// The lists counted across, newest first.
    lists: Vec<[u8; 16]>,
}

impl HeldCount {
    fn due(&self, now: i64) -> bool {
        elapsed(now, self.tried_at, FOLLOWER_RETRY_SECS)
            && self.count.is_none_or(|count| elapsed(now, count.checked_at, FOLLOWER_COUNT_SECS))
    }
}

/// Whether `interval` seconds have passed since `at`, by the clock at `now`.
/// A time ahead of the clock was taken while it ran fast and counts as long
/// past: otherwise, once it was put right, every schedule would wait out the
/// lead, and a feed's head would lapse unpublished meanwhile.
fn elapsed(now: i64, at: i64, interval: i64) -> bool {
    at > now || now - at >= interval
}

fn follower_counts() -> &'static parking_lot::Mutex<HashMap<String, HeldCount>> {
    static COUNTS: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, HeldCount>>> = std::sync::OnceLock::new();
    COUNTS.get_or_init(Default::default)
}

/// The identities, ours aside, that published a source record for any of
/// `lists`. A follower that shares the feed's files publishes one for the list
/// it holds and keeps it standing while online; earlier builds did for every
/// feed followed. So this is how many such followers were online in the last
/// few hours, those who never downloaded a file included. The rest are not
/// seen.
fn followers_in(
    blobs: &[Vec<u8>],
    list: &[u8; 16],
    own: &[u8; 32],
    into: &mut std::collections::HashSet<[u8; 32]>,
) {
    use crate::network::ember::dht::publish::RECORD_TYPE_SOURCE;
    into.extend(
        blobs
            .iter()
            .filter_map(|blob| SignedRecord::from_value_blob(blob))
            .filter(|record| {
                record.record_type == RECORD_TYPE_SOURCE && record.file_hash == *list && record.publisher_key != *own
            })
            .map(|record| record.publisher_key),
    );
}

/// Count `feed`'s followers across the lists it serves and the last few it
/// served, one lookup each: a lookup's further keys narrow it to records
/// naming all of them, which a list's sources never do. With it, whether every
/// lookup ran to its end. `None` when no node answered any of them.
async fn count_followers(state: &AppState, dir: &Path, feed: &OwnFeed) -> Option<(u32, bool)> {
    let mut lists: Vec<[u8; 16]> = own_lists(dir, feed).iter().map(|list| list.hash).collect();
    let earlier = follower_counts().lock().get(&feed.salt).map(|held| held.lists.clone()).unwrap_or_default();
    for hash in earlier {
        if !lists.contains(&hash) {
            lists.push(hash);
        }
    }
    lists.truncate(FOLLOWER_LISTS);
    if lists.is_empty() {
        return Some((0, true));
    }
    let own = state.identity.ed25519_public_key;
    let mut followers = std::collections::HashSet::new();
    let mut answered = false;
    let mut whole = true;
    let lookups = futures::future::join_all(lists.iter().map(|list| {
        let key = crate::network::ember::dht::publish::source_key(list);
        find_raw_key(state, key, None, RawLookup::Settling, LOOKUP_TIMEOUT_MS)
    }))
    .await;
    for (list, lookup) in lists.iter().zip(lookups) {
        let Ok(found) = lookup else {
            whole = false;
            continue;
        };
        // One out of time still names followers, but not all of them.
        let ended = found.finished && found.responded > 0;
        whole &= ended;
        answered |= ended;
        followers_in(&found.blobs, list, &own, &mut followers);
    }
    if !answered && followers.is_empty() {
        return None;
    }
    if let Some(held) = follower_counts().lock().get_mut(&feed.salt) {
        held.lists = lists;
    }
    Some((u32::try_from(followers.len()).unwrap_or(u32::MAX), whole))
}

/// The count to show: one from lookups cut short never lowers the last.
fn followers_shown(counted: u32, whole: bool, last: Option<u32>) -> u32 {
    if whole {
        counted
    } else {
        counted.max(last.unwrap_or(0))
    }
}

/// Count the followers of the published feed of ours counted longest ago, if
/// one is due, and say so to the page.
async fn count_due_followers(app: &crate::host::AppHandle, state: &AppState, own: &[OwnFeed], now: i64) {
    let due = {
        let mut counts = follower_counts().lock();
        counts.retain(|salt, _| own.iter().any(|feed| feed.salt == *salt));
        own.iter()
            .filter(|feed| feed.sequence > 0)
            .filter(|feed| counts.get(&feed.salt).is_none_or(|held| held.due(now)))
            .min_by_key(|feed| counts.get(&feed.salt).and_then(|held| held.count).map_or(0, |count| count.checked_at))
            .cloned()
    };
    let Some(feed) = due else { return };
    follower_counts().lock().entry(feed.salt.clone()).or_default().tried_at = now;
    let Some((counted, whole)) = count_followers(state, &feeds_dir(app), &feed).await else { return };
    let changed = {
        let mut counts = follower_counts().lock();
        let held = counts.entry(feed.salt.clone()).or_default();
        let count = followers_shown(counted, whole, held.count.map(|old| old.count));
        let changed = held.count.map(|old| old.count) != Some(count);
        held.count = Some(FollowerCount { count, at_least: true, checked_at: now });
        changed
    };
    if changed {
        let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "salt": feed.salt }));
    }
}

fn counting_followers() -> &'static std::sync::Arc<std::sync::atomic::AtomicBool> {
    static COUNTING: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> = std::sync::OnceLock::new();
    COUNTING.get_or_init(Default::default)
}

/// Save the downloads followers made from us since the last tick, and say
/// so to the page for each feed they were of.
async fn record_feed_downloads(app: &crate::host::AppHandle, state: &AppState, now: i64) {
    let downloads = crate::network::feed_direct::take_downloads();
    if downloads.is_empty() {
        return;
    }
    let rows: Vec<(String, String, String)> = downloads
        .iter()
        .map(|(salt, ed2k, follower)| (hex::encode(salt), hex::encode(ed2k), hex::encode(follower)))
        .collect();
    let mut salts: Vec<String> = rows.iter().map(|(salt, _, _)| salt.clone()).collect();
    salts.sort();
    salts.dedup();
    let db = state.db.clone();
    let failed = match tokio::task::spawn_blocking(move || db.feed_own_note_downloads(&rows, now)).await {
        Ok(Ok(())) => {
            for salt in salts {
                let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "salt": salt }));
            }
            return;
        }
        Ok(Err(e)) => format!("{e:#}"),
        Err(e) => e.to_string(),
    };
    // Kept for another go: a follower is counted once, when they finish, and
    // a busy or full disk would otherwise lose them for good.
    tracing::warn!("Could not save feed downloads; trying again shortly: {failed}");
    crate::network::feed_direct::requeue_downloads(downloads);
    // One retry waiting at a time, however many saves fail meanwhile.
    if !DOWNLOADS_RETRY_DUE.swap(true, std::sync::atomic::Ordering::AcqRel) {
        crate::host::async_runtime::spawn(async {
            tokio::time::sleep(DOWNLOADS_RETRY).await;
            DOWNLOADS_RETRY_DUE.store(false, std::sync::atomic::Ordering::Release);
            crate::network::feed_direct::downloads_noted().notify_one();
        });
    }
}

/// How long after a failed save of followers' downloads it is tried again.
const DOWNLOADS_RETRY: Duration = Duration::from_secs(30);
static DOWNLOADS_RETRY_DUE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[ember_macros::command]
pub async fn list_my_feeds(state: crate::host::State<'_, AppState>) -> Result<Vec<OwnFeedInfo>, String> {
    let db = state.db.clone();
    let feeds = blocking(move || db.feeds_own(), "feeds_failed", "Could not read feeds").await?;
    let mut out = Vec::with_capacity(feeds.len());
    for feed in feeds {
        out.push(own_feed_info(&state, feed).await?);
    }
    Ok(out)
}

fn checked_details(title: &str, description: &str) -> Result<(String, String), String> {
    let title = clip(&crate::security::sanitize_remote_text(title, 1024), FEED_TITLE_MAX);
    if title.is_empty() {
        return Err(coded("feeds_title_required", "Give the feed a title"));
    }
    let description = clip(&crate::security::sanitize_remote_text(description, 4096), FEED_DESCRIPTION_MAX);
    Ok((title, description))
}

/// Start a feed, `listed` in the public index or found only by its link.
/// Nothing is published until [`publish_feed`].
#[ember_macros::command]
pub async fn create_feed(
    state: crate::host::State<'_, AppState>,
    title: String,
    description: String,
    listed: bool,
) -> Result<OwnFeedInfo, String> {
    let (title, description) = checked_details(&title, &description)?;
    let salt = hex::encode(generate_feed_salt());
    let db = state.db.clone();
    let now = chrono::Utc::now().timestamp();
    let key = salt.clone();
    let made = blocking(
        move || db.feed_own_create(&key, &title, &description, listed, now, FEEDS_PER_IDENTITY),
        "feeds_failed",
        "Could not create the feed",
    )
    .await?;
    if !made {
        return Err(coded("feeds_too_many", "You already have as many feeds as one identity may"));
    }
    // Nothing of a feed made now can be on the network.
    note_head_checked(&salt);
    let db = state.db.clone();
    let feed = blocking(move || db.feed_own(&salt), "feeds_failed", "Could not read feeds")
        .await?
        .ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    own_feed_info(&state, feed).await
}

/// Make a feed of ours again under a new link, as a draft not listed: one ever
/// listed in Discover can't be made private, as others have its link.
#[ember_macros::command]
pub async fn copy_feed(state: crate::host::State<'_, AppState>, salt: String) -> Result<OwnFeedInfo, String> {
    let salt = hex::encode(hex_salt(&salt)?);
    let copy = hex::encode(generate_feed_salt());
    let _editing = edit_lock().lock().await;
    let (db, key, now) = (state.db.clone(), copy.clone(), chrono::Utc::now().timestamp());
    let made = blocking(
        move || {
            let Some(feed) = db.feed_own(&salt)? else {
                return Ok(None);
            };
            let items = db.feed_own_items(&salt)?;
            if !db.feed_own_create(&key, &feed.title, &feed.description, false, now, FEEDS_PER_IDENTITY)? {
                return Ok(Some(None));
            }
            db.feed_own_set_items(&key, &items)?;
            Ok(Some(db.feed_own(&key)?))
        },
        "feeds_failed",
        "Could not create the feed",
    )
    .await?
    .ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    let feed = made.ok_or_else(|| coded("feeds_too_many", "You already have as many feeds as one identity may"))?;
    note_head_checked(&copy);
    own_feed_info(&state, feed).await
}

/// A feed's title and description as saved: cleaned and cut to length.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FeedDetails {
    pub title: String,
    pub description: String,
}

#[ember_macros::command]
pub async fn set_feed_details(
    state: crate::host::State<'_, AppState>,
    salt: String,
    title: String,
    description: String,
) -> Result<FeedDetails, String> {
    let salt = hex::encode(hex_salt(&salt)?);
    let (title, description) = checked_details(&title, &description)?;
    let _editing = edit_lock().lock().await;
    let (db, task_title, task_description) = (state.db.clone(), title.clone(), description.clone());
    let found = blocking(
        move || db.feed_own_set_details(&salt, &task_title, &task_description),
        "feeds_failed",
        "Could not save the feed",
    )
    .await?;
    if !found {
        return Err(coded("feeds_not_found", "That feed could not be found"));
    }
    Ok(FeedDetails { title, description })
}

/// List a feed of ours in the public index, or take it out. A published
/// feed's listing, or its withdrawal, goes out at once; one not yet
/// published is listed when it is.
#[ember_macros::command]
pub async fn set_feed_listed(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    salt: String,
    listed: bool,
) -> Result<OwnFeedInfo, String> {
    let salt = hex::encode(hex_salt(&salt)?);
    // So the listing carries the head last recorded, not one a Publish
    // replaces between this read and its send.
    let publishing = publish_lock().lock().await;
    let (db, key) = (state.db.clone(), salt.clone());
    let feed = blocking(
        move || {
            if !db.feed_own_set_listed(&key, listed)? {
                return Ok(None);
            }
            db.feed_own(&key)
        },
        "feeds_failed",
        "Could not save the feed",
    )
    .await?
    .ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    send_listing(&state, &feed, chrono::Utc::now().timestamp()).await;
    drop(publishing);
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "salt": salt }));
    own_feed_info(&state, feed).await
}

/// Sign and send `feed`'s listing in the public index, as last published,
/// or, while a listing of it may live on at storers, its withdrawal. Whether
/// it is listed is read again as the listing is stamped, so a listing
/// decided before the user took the feed out cannot outrank the withdrawal.
/// Not waited on: one that does not get out goes again with the next
/// publish or republish.
///
/// No listing of a feed the network has a newer version of: ours, signed now,
/// would displace that one's with an older head.
async fn send_listing(state: &AppState, feed: &OwnFeed, now: i64) {
    if feed.listed && feed.newer_waiting().is_some() {
        return;
    }
    let head = own_head(feed);
    let (db, key, published) = (state.db.clone(), feed.salt.clone(), head.is_some());
    let due = tokio::task::spawn_blocking(move || db.feed_own_take_listing(&key, published, now, FEED_LISTING_TTL_SECS))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    if let Some(due) = due {
        queue_listing(state, &due, &head.unwrap_or_else(withdrawal_head)).await;
    }
}

/// Whether the last listing sent of each feed of ours said followers could
/// fetch its files, and when it went, so a listing goes again when that
/// changes.
fn listing_share_sent() -> &'static parking_lot::Mutex<HashMap<FeedSalt, (bool, Instant)>> {
    type Sent = HashMap<FeedSalt, (bool, Instant)>;
    static SENT: std::sync::OnceLock<parking_lot::Mutex<Sent>> = std::sync::OnceLock::new();
    SENT.get_or_init(Default::default)
}

/// How soon after a listing another may go for a change in whether its
/// files can be fetched: a buddy coming and going must not re-sign it every
/// minute.
const LISTING_SHARE_RESEND: Duration = Duration::from_secs(10 * 60);

/// Send again the listings of our listed feeds whose last one said otherwise
/// about whether followers can fetch their files.
async fn resend_changed_listings(state: &AppState, now: i64) {
    let db = state.db.clone();
    let Ok(Ok(feeds)) = tokio::task::spawn_blocking(move || db.feeds_own()).await else {
        return;
    };
    for feed in feeds.iter().filter(|feed| feed.listed && feed.sequence > 0) {
        let Ok(salt) = hex_to16(&feed.salt) else { continue };
        let sent = listing_share_sent().lock().get(&salt).copied();
        let can_share = crate::network::feed_reach::can_share(&salt);
        // None sent this session: the one at storers said its files could be
        // fetched, unless sent before the restart saying otherwise, which the
        // next hourly republish puts right.
        let changed = match sent {
            Some((said, at)) => said != can_share && at.elapsed() >= LISTING_SHARE_RESEND,
            None => !can_share,
        };
        if changed {
            listing_share_sent().lock().insert(salt, (can_share, Instant::now()));
            send_listing(state, feed, now).await;
        }
    }
}

/// Sign and queue `due`: the feed's listing naming `head`, or its
/// withdrawal, which names nothing of the feed.
async fn queue_listing(state: &AppState, due: &DueListing, head: &FeedHead) {
    let Some((_, record)) = sign_listing(state, due, head) else { return };
    if let Err(error) = crate::commands::channels::queue_signed_record(state, record).await {
        tracing::info!("feed {}: its listing was not sent: {error}", due.salt);
    }
}

fn sign_listing(state: &AppState, due: &DueListing, head: &FeedHead) -> Option<(FeedSalt, SignedRecord)> {
    let salt = hex_to16(&due.salt).ok()?;
    let head = if due.withdrawn { withdrawal_head() } else { head.clone() };
    let signing = crate::network::ember::crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key);
    let flags = if due.withdrawn {
        crate::network::ember::feed::FEED_LISTING_WITHDRAWN
    } else {
        let can_share = crate::network::feed_reach::can_share(&salt);
        listing_share_sent().lock().insert(salt, (can_share, Instant::now()));
        if can_share {
            0
        } else {
            crate::network::ember::feed::FEED_LISTING_CANNOT_SHARE
        }
    };
    Some((salt, SignedRecord::feed_listing_record_flagged(&salt, &head, flags, &signing, due.stamp)?))
}

/// Send the withdrawals of deleted feeds that are due, one after another: at
/// once, every [`REPUBLISH_RETRY_SECS`] until a node has stored it, and daily
/// from then until each listing they displace has lapsed.
async fn send_due_withdrawals(state: &AppState, now: i64) {
    let db = state.db.clone();
    let due = tokio::task::spawn_blocking(move || {
        db.feed_withdrawals_due(now, REPUBLISH_RETRY_SECS, WITHDRAWAL_RESEND_SECS, FEED_LISTING_TTL_SECS)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or_default();
    for withdrawal in due {
        let Some((salt, record)) = sign_listing(state, &withdrawal, &withdrawal_head()) else { continue };
        if send_head(state, &salt, record).await != Placed::Stored {
            tracing::info!("feed {}: its withdrawal from Discover was not stored; trying again later", withdrawal.salt);
            continue;
        }
        let db = state.db.clone();
        let _ = tokio::task::spawn_blocking(move || {
            db.feed_withdrawal_stored(&withdrawal.salt, chrono::Utc::now().timestamp())
        })
        .await;
    }
}

/// One item as the editor sends it: a file from the Library, and a note.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct FeedItemInput {
    pub ed2k: String,
    #[serde(default)]
    pub note: String,
}

/// What saving a feed's items kept and left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SavedFeedItems {
    /// The items saved, in order, as saved.
    pub items: Vec<FeedItem>,
    /// The names of items the user no longer shares with everyone (made
    /// friends-only, or unshared), in the order sent.
    pub dropped: Vec<String>,
    /// The names of items saved though the Library does not have them now.
    pub missing: Vec<String>,
    /// The names of items saved though their type is never shared
    /// (`sharing::never_shared`), so that no publish names them.
    pub never_shared: Vec<String>,
}

/// Set a feed's items, in order, from files the user shares publicly, each
/// with a BLAKE3 a follower can check. An item no longer shared with everyone
/// is left out, not the whole save refused.
///
/// One the feed held already that the Library does not have now is kept as it
/// was: its folder may be waiting to be approved again, its drive unplugged, or
/// the file still being hashed, and dropped here it would be gone from the feed
/// for good. A publish asks about those (see [`check_feed_publish`]).
#[ember_macros::command]
pub async fn set_feed_items(
    state: crate::host::State<'_, AppState>,
    salt: String,
    items: Vec<FeedItemInput>,
) -> Result<SavedFeedItems, String> {
    let salt = hex::encode(hex_salt(&salt)?);
    if items.len() > FEED_ITEMS_MAX {
        return Err(coded("feeds_too_many_items", "A feed holds at most 2,000 files"));
    }
    let (db, key) = (state.db.clone(), salt.clone());
    let held: HashMap<String, FeedItem> = blocking(move || db.feed_own_items(&key), "feeds_failed", "Could not read feeds")
        .await?
        .into_iter()
        .map(|item| (item.ed2k.clone(), item))
        .collect();
    let mut saved = SavedFeedItems::default();
    let out = {
        let choices = Choices::now();
        let index = state.local_index.read().await;
        library_items(&index, &choices, items, &held, &mut saved)
    };
    if !saved.dropped.is_empty() && crate::commands::sharing::startup_library_loading() {
        return Err(library_loading());
    }
    // Not while a Publish reads the items and drops those no longer shared.
    let _editing = edit_lock().lock().await;
    let (db, key) = (state.db.clone(), salt.clone());
    let now = blocking(move || db.feed_own_items(&key), "feeds_failed", "Could not read feeds").await?;
    let out = with_added(out, &held, now);
    if out.len() > FEED_ITEMS_MAX {
        return Err(coded("feeds_too_many_items", "A feed holds at most 2,000 files"));
    }
    let db = state.db.clone();
    let (found, out) = blocking(move || Ok((db.feed_own_set_items(&salt, &out)?, out)), "feeds_failed", "Could not save the feed").await?;
    if !found {
        return Err(coded("feeds_not_found", "That feed could not be found"));
    }
    saved.items = out;
    Ok(saved)
}

/// `out`, as the editor saves it, with the items listed `now` that were not
/// when `held` was read: added from the Library while the save read it,
/// which the editor's list never had and so cannot have left out.
fn with_added(mut out: Vec<FeedItem>, held: &HashMap<String, FeedItem>, now: Vec<FeedItem>) -> Vec<FeedItem> {
    let saving: std::collections::HashSet<String> = out.iter().map(|item| item.ed2k.clone()).collect();
    out.extend(now.into_iter().filter(|item| !held.contains_key(&item.ed2k) && !saving.contains(&item.ed2k)));
    out
}

/// Each of `inputs` as a feed item, from the Library: a file shared with
/// everyone, with the BLAKE3 a follower checks it by. One the user has not
/// chosen to keep back, but which the Library cannot offer now, is the item
/// `held` has, named in `saved.missing`, or in `saved.never_shared` when only
/// its type is in the way. Any other goes in `saved.dropped` by
/// its Library name, else its name in `held`, else its hash. A repeat of an
/// earlier input is skipped.
fn library_items(
    index: &crate::search::index::LocalIndex,
    choices: &Choices,
    inputs: impl IntoIterator<Item = FeedItemInput>,
    held: &HashMap<String, FeedItem>,
    saved: &mut SavedFeedItems,
) -> Vec<FeedItem> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for input in inputs {
        let ed2k = input.ed2k.trim().to_ascii_lowercase();
        if !seen.insert(ed2k.clone()) {
            continue;
        }
        let note = item_note(&input.note);
        match library_item(index, choices, input) {
            Ok(item) => out.push(item),
            Err(name) => match held.get(&ed2k) {
                Some(item) if !choices.kept_back(index, &ed2k) => {
                    let why = if held_by_type(index, &ed2k) { &mut saved.never_shared } else { &mut saved.missing };
                    why.push(item.name.clone());
                    out.push(FeedItem { note, ..item.clone() });
                }
                held => saved.dropped.push(name.or_else(|| held.map(|item| item.name.clone())).unwrap_or(ed2k)),
            },
        }
    }
    out
}

/// What is known of which files the user shares, besides the Library's rows.
struct Choices {
    gate: Option<crate::network::feed_direct::PublishGate>,
    denied: std::sync::Arc<crate::storage::share_intent::DeniedHashes>,
}

impl Choices {
    fn now() -> Self {
        Self {
            gate: crate::network::feed_direct::publish_gate(),
            denied: crate::storage::share_intent::denied_hashes_if_ready(),
        }
    }

    /// Whether an edit of a feed's items leaves the file out, whatever its row
    /// says. An edit stays on this computer, so unlike a publish, which checks
    /// every item again, it does not wait for the network to start or known.met
    /// to be read.
    fn withholds(&self, ed2k: &str) -> bool {
        match &self.gate {
            Some(gate) => gate.withholds(ed2k),
            None => denied_to_edits(&self.denied, ed2k),
        }
    }

    /// Whether the user chose not to share the file with everyone, so it goes
    /// from a feed for good. Not one the Library merely does not have; nor,
    /// while sharing is off for want of an answer or fails closed over a damaged
    /// catalog, one held back along with every other.
    fn kept_back(&self, index: &crate::search::index::LocalIndex, ed2k: &str) -> bool {
        hex_to16(ed2k).is_ok_and(|hash| self.denied.names(&hash))
            || self.gate.as_ref().is_some_and(|gate| gate.friends_only(ed2k))
            || index
                .get_by_hash(ed2k)
                .is_some_and(|file| file.friends_only || (!file.shared && self.denied.is_by_file()))
    }
}

/// The list of file types never shared was `before` until now: a published feed
/// with a file of a type put on it or taken off differs from what its list
/// says, and shows as changed so that it can be published again.
pub fn note_never_shared_changed(app: &crate::host::AppHandle, before: String) {
    let app = app.clone();
    crate::host::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        // After a publish under way, which was made by the list as it was and
        // records the feed as unchanged when it ends.
        let _publishing = publish_lock().lock().await;
        let db = state.db.clone();
        let marked = tokio::task::spawn_blocking(move || {
            let mut marked = Vec::new();
            for feed in db.feeds_own()?.into_iter().filter(|feed| feed.sequence > 0) {
                let items = db.feed_own_items(&feed.salt)?;
                if items.iter().any(|item| crate::sharing::never_shared::changed_for(&item.name, &before)) {
                    db.feed_own_mark_changed(&feed.salt)?;
                    marked.push(feed.salt);
                }
            }
            anyhow::Ok(marked)
        })
        .await;
        match marked {
            Ok(Ok(marked)) => {
                for salt in marked {
                    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "salt": salt }));
                }
            }
            Ok(Err(error)) => tracing::warn!("Could not mark the feeds a changed list of file types touches: {error:#}"),
            Err(error) => tracing::warn!("Could not mark the feeds a changed list of file types touches: {error}"),
        }
    });
}

/// Whether the Library shares the file but for its type
/// (`sharing::never_shared`).
fn held_by_type(index: &crate::search::index::LocalIndex, ed2k: &str) -> bool {
    index.get_by_hash(ed2k).is_some_and(|file| file.shared && !file.is_offered())
}

fn item_note(note: &str) -> String {
    clip(&crate::security::sanitize_remote_text(note, 4096), FEED_NOTE_MAX)
}

/// One input of [`library_items`]: its feed item, or the name the Library has
/// for a file it cannot offer to everyone, if any.
fn library_item(
    index: &crate::search::index::LocalIndex,
    choices: &Choices,
    input: FeedItemInput,
) -> Result<FeedItem, Option<String>> {
    let ed2k = input.ed2k.trim().to_ascii_lowercase();
    let row = index.get_by_hash(&ed2k);
    let shared = row.filter(|file| file.is_public_listable() && file.ember_file_hash.len() == 64 && !choices.withholds(&ed2k));
    let Some(file) = shared else {
        return Err(row.map(|file| file.name.clone()));
    };
    Ok(FeedItem {
        ed2k,
        name: file.name.clone(),
        size: file.size as i64,
        aich: file.aich_hash.clone(),
        blake3: file.ember_file_hash.to_ascii_lowercase(),
        note: item_note(&input.note),
    })
}

/// What adding Library files to a feed did.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct AddedFeedItems {
    /// Files added to the end of the feed.
    pub added: u32,
    /// Files the feed already lists, left where they are.
    pub already: u32,
    /// The names of files left out because they are not shared with everyone
    /// or have no Ember digest yet.
    pub dropped: Vec<String>,
}

/// Add files from the Library to the end of a feed's items, for the Library's
/// "Add to feed". Saved as an edit is: the feed shows as changed until it is
/// published from the Feeds page.
#[ember_macros::command]
pub async fn add_feed_items(
    state: crate::host::State<'_, AppState>,
    salt: String,
    ed2ks: Vec<String>,
) -> Result<AddedFeedItems, String> {
    let salt = hex::encode(hex_salt(&salt)?);
    if ed2ks.len() > FEED_ITEMS_MAX {
        return Err(coded("feeds_too_many_items", "A feed holds at most 2,000 files"));
    }
    // Before the edit lock: a library scan can hold the index a while, and
    // every Save and Publish waits on that lock.
    let (found, loading) = {
        let choices = Choices::now();
        let index = state.local_index.read().await;
        let mut seen = std::collections::HashSet::new();
        let found: Vec<(String, Result<FeedItem, String>)> = ed2ks
            .into_iter()
            .map(|ed2k| ed2k.trim().to_ascii_lowercase())
            .filter(|ed2k| seen.insert(ed2k.clone()))
            .map(|ed2k| {
                let item = library_item(&index, &choices, FeedItemInput { ed2k: ed2k.clone(), note: String::new() })
                    .map_err(|name| name.unwrap_or_else(|| ed2k.clone()));
                (ed2k, item)
            })
            .collect();
        (found, crate::commands::sharing::startup_library_loading())
    };
    // Across the read and the save, so a save from the editor in between is
    // neither undone by this one nor undoes it (see `with_added`).
    let _editing = edit_lock().lock().await;
    let (db, key) = (state.db.clone(), salt.clone());
    let mut items = blocking(move || db.feed_own_items(&key), "feeds_failed", "Could not read feeds").await?;
    let result = append_items(&mut items, found)?;
    if !result.dropped.is_empty() && loading {
        return Err(library_loading());
    }
    if result.added == 0 {
        return Ok(result);
    }
    let db = state.db.clone();
    let found = blocking(move || db.feed_own_set_items(&salt, &items), "feeds_failed", "Could not save the feed").await?;
    if !found {
        return Err(coded("feeds_not_found", "That feed could not be found"));
    }
    Ok(result)
}

/// Add to the end of `items` the files of `found`, by eD2K hash, that it does
/// not list yet, in the order found; those it lists stay where they are.
fn append_items(items: &mut Vec<FeedItem>, found: Vec<(String, Result<FeedItem, String>)>) -> Result<AddedFeedItems, String> {
    let listed: std::collections::HashSet<String> = items.iter().map(|item| item.ed2k.clone()).collect();
    let mut result = AddedFeedItems::default();
    let mut fresh = Vec::new();
    for (ed2k, item) in found {
        if listed.contains(&ed2k) {
            result.already += 1;
            continue;
        }
        match item {
            Ok(item) => fresh.push(item),
            Err(name) => result.dropped.push(name),
        }
    }
    if items.len() + fresh.len() > FEED_ITEMS_MAX {
        return Err(coded("feeds_too_many_items", "A feed holds at most 2,000 files"));
    }
    result.added = fresh.len() as u32;
    items.extend(fresh);
    Ok(result)
}

/// Refusal for a save or publish that would drop items while the startup scan
/// is still putting last session's files back in the Library: missing from
/// the index then is not gone, and a dropped item is gone from the feed for
/// good.
fn library_loading() -> String {
    coded(
        "feeds_library_loading",
        "The Library is still loading its files; try again in a moment",
    )
}

/// [`Choices::withholds`] by the unshared files alone. While those are not
/// known either, every file counts as one, which says nothing about this.
fn denied_to_edits(denied: &crate::storage::share_intent::DeniedHashes, ed2k: &str) -> bool {
    !denied.is_everything() && hex_to16(ed2k).is_ok_and(|hash| denied.contains(&hash))
}

/// What the Library's rows are checked against before a list names them, or a
/// refusal while that is not known yet.
fn publish_gate() -> Result<crate::network::feed_direct::PublishGate, String> {
    crate::network::feed_direct::publish_gate().ok_or_else(library_loading)
}

/// Whether `item` is still a file the user shares with everyone, as it was
/// when added: one since made friends-only, unshared, or gone, must not be
/// published. The Library row can be ahead of what is recorded, so it is not
/// enough by itself.
fn still_public(
    index: &crate::search::index::LocalIndex,
    gate: &crate::network::feed_direct::PublishGate,
    item: &FeedItem,
) -> bool {
    still_public_file(index, &item.ed2k, &item.blake3) && !gate.withholds(&item.ed2k)
}

/// Whether the Library row of eD2K hash `ed2k` and BLAKE3 `blake3` is shared
/// with everyone. Enough for the table of served files, each of which is
/// checked again when it is asked for.
fn still_public_file(index: &crate::search::index::LocalIndex, ed2k: &str, blake3: &str) -> bool {
    index
        .get_by_hash(ed2k)
        .is_some_and(|file| file.is_public_listable() && file.ember_file_hash.eq_ignore_ascii_case(blake3))
}

/// The files a list of ours names, `(ed2k, blake3)` in lowercase hex, by the
/// list's eD2K hash. A list's bytes never change under its hash, so each is
/// read once, from the file it is shared from.
fn own_list_files_cache() -> &'static parking_lot::Mutex<HashMap<[u8; 16], std::sync::Arc<Vec<(String, String)>>>> {
    static CACHE: std::sync::OnceLock<parking_lot::Mutex<HashMap<[u8; 16], std::sync::Arc<Vec<(String, String)>>>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// [`own_list_files_cache`]'s entry for `hash`, a list of our feed `salt`,
/// read now if it has none. `None` for a list not shared, not whole, or not
/// that feed's. Blocking: reads the list.
fn own_list_files(hash: &[u8; 16], publisher: &str, salt: &str) -> Option<std::sync::Arc<Vec<(String, String)>>> {
    if let Some(files) = own_list_files_cache().lock().get(hash) {
        return Some(files.clone());
    }
    let share = feed_files::hidden_share(hash)?;
    let bytes = std::fs::read(&share.path).ok()?;
    if crate::network::ed2k::hash::ed2k_hash_bytes(&bytes) != hex::encode(hash) {
        return None;
    }
    let collection = open_list_collection(publisher, salt, &bytes)?;
    let files = std::sync::Arc::new(
        collection
            .files
            .iter()
            .map(|file| (file.hash.to_ascii_lowercase(), file.ember_file_hash.to_ascii_lowercase()))
            .collect(),
    );
    own_list_files_cache().lock().insert(*hash, std::sync::Arc::clone(&files));
    Some(files)
}

/// Held while the served files are rebuilt, so one that read the database
/// before a publish or delete cannot replace what a later one set.
fn served_rebuild_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(Default::default)
}

/// The feeds of ours the rendezvous heartbeat registers, newest published
/// first (see `network::feed_reach`).
async fn refresh_registered_feeds(state: &AppState) {
    let db = state.db.clone();
    let Ok(Ok(mut feeds)) = tokio::task::spawn_blocking(move || db.feeds_own()).await else {
        return;
    };
    feeds.retain(|feed| feed.sequence > 0);
    feeds.sort_by_key(|feed| std::cmp::Reverse(feed.published_at));
    crate::network::feed_reach::set_own_feeds(feeds.iter().filter_map(|feed| hex_to16(&feed.salt).ok()).collect());
}

/// Let followers stream our feeds' files (see `network::feed_direct`): every
/// file the published or pending list of a feed of ours names, as followers
/// may hold either, that is still shared with everyone, from where the
/// Library has it. Not the items the editor saved since, which no follower
/// has been sent. Left as it was while the Library is still loading or busy
/// re-indexing.
async fn refresh_served_files(state: &AppState) {
    refresh_registered_feeds(state).await;
    if crate::commands::sharing::startup_library_loading() {
        return;
    }
    let _rebuilding = served_rebuild_lock().lock().await;
    let db = state.db.clone();
    let us = hex::encode(state.identity.ed25519_public_key);
    type OwnServed = (String, Vec<[u8; 16]>, Vec<(String, String)>);
    let feeds = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<OwnServed>> {
        let mut out = Vec::new();
        let mut lists_used = std::collections::HashSet::new();
        for feed in db.feeds_own()? {
            let published = (feed.sequence > 0).then_some(feed.list_ed2k.as_str());
            let pending = feed.pending.as_ref().map(|pending| pending.list_ed2k.as_str());
            let mut files = Vec::new();
            let mut lists = published.into_iter().chain(pending).filter_map(|hash| hex_to16(hash).ok()).collect::<Vec<_>>();
            lists.dedup();
            for hash in &lists {
                lists_used.insert(*hash);
                match own_list_files(hash, &us, &feed.salt) {
                    Some(listed) => files.extend(listed.iter().cloned()),
                    None => tracing::debug!("Feed {}: list {} is not served; its files are not either", feed.salt, hex::encode(hash)),
                }
            }
            out.push((feed.salt, lists, files));
        }
        own_list_files_cache().lock().retain(|hash, _| lists_used.contains(hash));
        Ok(out)
    })
    .await;
    let Ok(Ok(feeds)) = feeds else { return };
    let publisher = state.identity.ed25519_public_key;
    let Ok(index) = state.local_index.try_read() else { return };
    let mut served = HashMap::new();
    for (salt, lists, files) in &feeds {
        let Ok(salt) = hex_to16(salt) else { continue };
        // The list itself, for a follower who reached us through the
        // rendezvous server rather than a source record.
        for hash in lists {
            let Some(share) = feed_files::hidden_share(hash) else { continue };
            let (Ok(digest), Some(folder)) = (hex_to32(&share.ember_file_hash), share.path.parent()) else { continue };
            let folder = folder.to_path_buf();
            let (id, entry) = crate::network::feed_direct::served_list_entry(
                &publisher,
                &salt,
                hash,
                digest,
                share.path.clone(),
                share.size,
                folder,
            );
            served.insert(id, entry);
        }
        for (ed2k_hex, blake3) in files {
            let (Some(file), Ok(ed2k), Ok(digest)) = (index.get_by_hash(ed2k_hex), hex_to16(ed2k_hex), hex_to32(blake3)) else {
                continue;
            };
            if still_public_file(&index, ed2k_hex, blake3) {
                let path = PathBuf::from(&file.path);
                let (id, entry) = crate::network::feed_direct::served_entry(&publisher, &salt, &ed2k, digest, path, file.size);
                served.insert(id, entry);
            }
        }
    }
    drop(index);
    crate::network::feed_direct::set_served(served);
}

/// The list a feed's items make: a collection file's bytes, sealed for the
/// feed `salt` of `publisher` (see `ember::feed::seal_list`). The same items,
/// title and author make the same bytes.
fn build_list(publisher: &[u8; 32], salt: &FeedSalt, title: &str, author: &str, items: &[FeedItem]) -> anyhow::Result<Vec<u8>> {
    let collection = Collection {
        name: title.to_string(),
        author: author.to_string(),
        files: items
            .iter()
            .map(|item| CollectionFile {
                name: item.name.clone(),
                size: item.size.max(0) as u64,
                hash: item.ed2k.clone(),
                aich_hash: item.aich.clone(),
                ember_file_hash: item.blake3.clone(),
                note: item.note.clone(),
                folder: String::new(),
            })
            .collect(),
    }
    .to_binary_bytes()?;
    crate::network::ember::feed::seal_list(publisher, salt, &collection).ok_or_else(|| anyhow::anyhow!("the list could not be sealed"))
}

/// The collection file a list file of the feed `salt` of `publisher` (both
/// lowercase hex) seals, parsed. `None` for one of another feed, cut short,
/// tampered with, or that does not parse.
fn open_list_collection(publisher: &str, salt: &str, bytes: &[u8]) -> Option<Collection> {
    let (publisher, salt) = (hex_to32(publisher).ok()?, hex_to16(salt).ok()?);
    let opened = crate::network::ember::feed::open_list(&publisher, &salt, bytes)?;
    Collection::from_binary_bytes(&opened).ok()
}

/// A file of a feed a publish cannot name, for the page to ask about.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LeftOutItem {
    pub ed2k: String,
    pub name: String,
}

/// What publishing a feed now would take out or replace, for the page to ask
/// about first. Nothing in it is done until [`publish_feed`] is told to.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct PublishCheck {
    /// Files the user no longer shares with everyone.
    pub unshared: Vec<LeftOutItem>,
    /// Files the Library does not have now. They may be gone, or only waiting
    /// on their folder, their drive or the hashing.
    pub missing: Vec<LeftOutItem>,
    /// Files of a type that is never shared (`sharing::never_shared`). They
    /// are not published, and stay in the feed for when the type is off the
    /// list again.
    pub never_shared: Vec<LeftOutItem>,
    /// A newer version of the feed is on the network.
    pub newer: Option<NewerHead>,
    /// The network did not answer in time whether there is one.
    pub unverified: bool,
}

/// The files a publish has to leave out now, by why, as [`PublishCheck`] has
/// them.
#[derive(Default)]
struct LeftOut {
    unshared: Vec<LeftOutItem>,
    missing: Vec<LeftOutItem>,
    never_shared: Vec<LeftOutItem>,
}

impl LeftOut {
    fn is_empty(&self) -> bool {
        self.unshared.is_empty() && self.missing.is_empty() && self.never_shared.is_empty()
    }

    /// Those that go from the feed once it is published without them.
    fn going(&self) -> impl Iterator<Item = &LeftOutItem> {
        self.unshared.iter().chain(&self.missing)
    }
}

/// The files of `items` a publish has to leave out now.
fn left_out(
    index: &crate::search::index::LocalIndex,
    gate: &crate::network::feed_direct::PublishGate,
    choices: &Choices,
    items: &[FeedItem],
) -> LeftOut {
    let mut out = LeftOut::default();
    for item in items.iter().filter(|item| !still_public(index, gate, item)) {
        let why = if choices.kept_back(index, &item.ed2k) {
            &mut out.unshared
        } else if held_by_type(index, &item.ed2k) {
            &mut out.never_shared
        } else {
            &mut out.missing
        };
        why.push(LeftOutItem { ed2k: item.ed2k.clone(), name: item.name.clone() });
    }
    out
}

/// [`left_out`] by the Library as it stands, or a refusal while it cannot say:
/// a scan holds the index through a whole re-index, and callers hold locks
/// every Save, Delete and republish waits on.
async fn left_out_now(state: &AppState, items: &[FeedItem]) -> Result<LeftOut, String> {
    let gate = publish_gate()?;
    let Ok(index) = tokio::time::timeout(INDEX_WAIT, state.local_index.read()).await else {
        return Err(library_loading());
    };
    let out = left_out(&index, &gate, &Choices::now(), items);
    if !out.is_empty() && crate::commands::sharing::startup_library_loading() {
        return Err(library_loading());
    }
    Ok(out)
}

/// How long what the network last said of a feed's newest head stands for a
/// publish: another computer with the feed may publish it at any time.
const HEAD_CHECK_STANDS: Duration = Duration::from_secs(5 * 60);

/// When the network last answered what the newest head of each feed of ours is,
/// or this device made or published the feed.
fn heads_checked() -> &'static parking_lot::Mutex<HashMap<String, Instant>> {
    static CHECKED: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, Instant>>> = std::sync::OnceLock::new();
    CHECKED.get_or_init(Default::default)
}

fn note_head_checked(salt: &str) {
    heads_checked().lock().insert(salt.to_string(), Instant::now());
}

fn head_check_stands(salt: &str) -> bool {
    heads_checked().lock().get(salt).is_some_and(|at| at.elapsed() < HEAD_CHECK_STANDS)
}

/// The newest head of our feed `salt` the network holds, and whether it
/// answered: when not, there may be a newer one all the same. A walk that ran
/// out of time has not, whatever it found, as a storer still to be heard may
/// hold a newer; nor has one that found nothing with few nodes answering.
/// `asked` when the user is waiting on it.
async fn find_own_head(state: &AppState, salt: &FeedSalt, asked: bool) -> (Option<FeedHead>, bool) {
    let publisher = state.identity.ed25519_public_key;
    let key = feed_key(&publisher, salt);
    let found = find_raw_key_as(state, key, Some(publisher), RawLookup::Settling, LOOKUP_TIMEOUT_MS, asked)
        .await
        .unwrap_or_default();
    let head = best_head(&found.blobs, &publisher, salt);
    let enough = if head.is_some() { 1 } else { crate::commands::channel_recovery::MIN_RESPONDERS_FOR_ABSENCE };
    let answered = found.finished && found.responded >= enough;
    if answered {
        note_head_checked(&hex::encode(salt));
    }
    (head, answered)
}

/// Record that `found` is a head of our feed `salt` this device did not
/// publish, and tell the page. Called with [`publish_lock`] held.
async fn note_newer(app: &crate::host::AppHandle, state: &AppState, salt: &str, found: &FeedHead) {
    let newer = NewerHead { sequence: i64::try_from(found.sequence).unwrap_or(i64::MAX), deleted: found.deleted };
    let (db, key) = (state.db.clone(), salt.to_string());
    let noted = tokio::task::spawn_blocking(move || db.feed_own_note_newer(&key, newer)).await;
    if matches!(noted, Ok(Ok(true))) {
        tracing::info!("feed {salt}: a newer version is on the network; ours waits for the user to publish it");
        let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "salt": salt }));
    }
}

/// The sequence of the newest head of `feed` known: published here, left
/// pending, or found on the network.
fn last_sequence(feed: &OwnFeed) -> i64 {
    let pending = feed.pending.as_ref().map_or(0, |pending| pending.sequence);
    let newer = feed.newer.map_or(0, |newer| newer.sequence);
    feed.sequence.max(pending).max(newer)
}

/// What publishing the feed as saved would take out or replace.
///
/// The feed's newest head is looked up first, unless the network said lately:
/// after a backup is restored, or with the feed on two computers, the one there
/// can be newer than any this device knows of, and a publish would replace it
/// unseen. For a draft too, which may have been published since its backup.
#[ember_macros::command]
pub async fn check_feed_publish(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    salt: String,
) -> Result<PublishCheck, String> {
    let salt_bytes = hex_salt(&salt)?;
    let salt = hex::encode(salt_bytes);
    crate::commands::channels::require_ember(&state).await?;
    let read = || {
        let (db, key) = (state.db.clone(), salt.clone());
        async move {
            let (feed, items) =
                blocking(move || Ok((db.feed_own(&key)?, db.feed_own_items(&key)?)), "feeds_failed", "Could not read feeds")
                    .await?;
            let feed = feed.ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
            Ok::<_, String>((feed, items))
        }
    };
    let (mut feed, items) = read().await?;
    // Before the lookup, so a Library still loading says so at once.
    let LeftOut { unshared, missing, never_shared } = left_out_now(&state, &items).await?;
    let mut unverified = false;
    if feed.newer_waiting().is_none() && !head_check_stands(&salt) {
        let (found, answered) = find_own_head(&state, &salt_bytes, true).await;
        unverified = !answered;
        if let Some(found) = found {
            let _publishing = publish_lock().lock().await;
            feed = read().await?.0;
            if republish_step(&feed, Some(&found)) == Republish::Yield {
                note_newer(&app, &state, &salt, &found).await;
                feed = read().await?.0;
            }
        }
    }
    let newer = feed.newer_waiting();
    Ok(PublishCheck { unshared, missing, never_shared, newer, unverified: unverified && newer.is_none() })
}

/// Write the feed's list, serve it, and publish a head naming it. Holds
/// [`publish_lock`] throughout, so two publishes never cross.
///
/// Refused, changing nothing, while a file it would have to leave out is not in
/// `leave_out` (eD2K hashes), or a version newer than the one of sequence
/// `replace_newer` is on the network: [`check_feed_publish`] says which, and the
/// user agrees to them. Files left out are taken out of the feed once it is
/// sent, but for those only their type holds back, which stay in it unpublished.
#[ember_macros::command]
pub async fn publish_feed(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    salt: String,
    leave_out: Vec<String>,
    replace_newer: Option<i64>,
) -> Result<OwnFeedInfo, String> {
    let salt_bytes = hex_salt(&salt)?;
    let salt = hex::encode(salt_bytes);
    crate::commands::channels::require_ember(&state).await?;
    let _publishing = publish_lock().lock().await;
    let author = state.config.read().await.settings.channel_username.trim().to_string();
    let dir = feeds_dir(&app);
    let owner = own_owner(&salt);
    // `kept` is what the list names, and `staying` what the feed holds after:
    // those, and the files only their type holds back.
    let (feed, kept, staying, gone) = {
        let _editing = edit_lock().lock().await;
        let db = state.db.clone();
        let key = salt.clone();
        let (feed, items) =
            blocking(move || Ok((db.feed_own(&key)?, db.feed_own_items(&key)?)), "feeds_failed", "Could not read feeds").await?;
        let feed = feed.ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
        if feed.newer_waiting().is_some_and(|newer| replace_newer.is_none_or(|agreed| newer.sequence > agreed)) {
            return Err(coded("feeds_newer_version", "A newer version of this feed is on the network"));
        }
        let out = left_out_now(&state, &items).await?;
        let gone: Vec<String> = out.going().map(|item| item.ed2k.clone()).collect();
        let unpublished: std::collections::HashSet<&str> =
            out.going().chain(&out.never_shared).map(|item| item.ed2k.as_str()).collect();
        if unpublished.iter().any(|ed2k| !leave_out.iter().any(|agreed| agreed.eq_ignore_ascii_case(ed2k))) {
            return Err(coded("feeds_items_unavailable", "Some of this feed's files cannot be published right now"));
        }
        let kept: Vec<FeedItem> =
            items.iter().filter(|item| !unpublished.contains(item.ed2k.as_str())).cloned().collect();
        let staying: Vec<FeedItem> = items.into_iter().filter(|item| !gone.contains(&item.ed2k)).collect();
        (feed, kept, staying, gone)
    };

    // The new list is served beside the feed's others until its head is out.
    let (key, task_feed, task_owner, task_dir, task_kept) = (salt.clone(), feed.clone(), owner.clone(), dir.clone(), kept.clone());
    let publisher = state.identity.ed25519_public_key;
    let built = blocking(
        move || {
            let (feed, kept) = (task_feed, task_kept);
            let bytes = build_list(&publisher, &salt_bytes, &feed.title, &author, &kept)?;
            // Followers refuse a list past this; refused here instead, rather
            // than published to nobody.
            if bytes.len() as u64 > MAX_LIST_BYTES {
                return Ok(None);
            }
            // After a pending head too, which storers may hold, and any other
            // the network does.
            let sequence = next_sequence(last_sequence(&feed).max(0) as u64, now_ms()).min(i64::MAX as u64);
            let head = FeedHead {
                sequence,
                list_ed2k_hash: hex_to16(&crate::network::ed2k::hash::ed2k_hash_bytes(&bytes))?,
                list_size: bytes.len() as u64,
                list_blake3: *blake3::hash(&bytes).as_bytes(),
                item_count: kept.len() as u32,
                total_size: total_size(&kept),
                title: feed.title.clone(),
                description: feed.description.clone(),
                deleted: false,
            };
            anyhow::ensure!(head.valid(), "the head would not be valid");
            let path = own_list_path(&task_dir, &key, sequence as i64);
            write_list(&path, &bytes)?;
            feed_files::share_hidden(
                head.list_ed2k_hash,
                &task_owner,
                HiddenShare {
                    path: path.clone(),
                    size: head.list_size,
                    name: list_share_name(),
                    ember_file_hash: hex::encode(head.list_blake3),
                },
            );
            Ok(Some((head, path, bytes)))
        },
        "feeds_publish_failed",
        "Could not publish the feed",
    )
    .await?;
    let Some((head, path, bytes)) = built else {
        return Err(coded(
            "feeds_list_too_large",
            "This feed's list is too large to publish. Remove some files, or shorten their notes.",
        ));
    };
    let published = OwnPublish {
        sequence: head.sequence as i64,
        list_ed2k: hex::encode(head.list_ed2k_hash),
        list_blake3: hex::encode(head.list_blake3),
        list_size: head.list_size as i64,
        item_count: i64::from(head.item_count),
        total_size: head.total_size.min(i64::MAX as u64) as i64,
        title: head.title.clone(),
        description: head.description.clone(),
    };
    let new_list = OwnList {
        sequence: published.sequence,
        hash: head.list_ed2k_hash,
        share: HiddenShare {
            path,
            size: head.list_size,
            name: list_share_name(),
            ember_file_hash: published.list_blake3.clone(),
        },
    };
    let held = own_lists(&dir, &feed);
    // Unchanged bytes have a held list's hash, whose share now names the new
    // file: a failure puts that one back rather than unserving both.
    let withdraw_new = || swap_own_lists(&owner, std::slice::from_ref(&new_list), &held);
    let Some((record, blob)) = sign_head(&state, &salt_bytes, &head) else {
        withdraw_lists(&state, withdraw_new()).await;
        return Err(coded("feeds_publish_failed", "Could not publish the feed"));
    };
    // Pending before it is sent: closed or crashed in between, this device
    // would otherwise take its own head for another's when it next found it.
    set_pending(&state, &salt, Some(published.clone())).await;
    // Kept for a backup, or a file lost: without its list a head sends
    // followers after nothing.
    let (db, key, sequence) = (state.db.clone(), salt.clone(), published.sequence);
    if !matches!(tokio::task::spawn_blocking(move || db.feed_own_keep_list(&key, sequence, &bytes)).await, Ok(Ok(()))) {
        tracing::warn!("feed {salt}: could not keep a copy of its list");
    }
    match send_head(&state, &salt_bytes, record).await {
        Placed::Stored => {
            let _ = state.network_tx.try_send(NetworkCommand::PushFeedHead { blob });
            take_out_items(&state, &salt, gone).await;
        }
        Placed::Nowhere => {
            set_pending(&state, &salt, feed.pending.clone()).await;
            // The one before is pending again, its copy gone with its turn.
            if let Some(head) = feed.pending.as_ref().and_then(head_of) {
                let (db, key) = (state.db.clone(), salt.clone());
                let path = own_list_path(&dir, &salt, i64::try_from(head.sequence).unwrap_or(i64::MAX));
                let _ = tokio::task::spawn_blocking(move || keep_list_copy(&db, &path, &key, &head)).await;
            }
            withdraw_lists(&state, withdraw_new()).await;
            return Err(publish_unreachable());
        }
        Placed::Unknown => {
            take_out_items(&state, &salt, gone).await;
            keep_pending(&state, &owner, &feed, &held, new_list.clone(), &published).await;
            refresh_served_files(&state).await;
            return Err(publish_unconfirmed());
        }
    }

    let now = chrono::Utc::now().timestamp();
    // The head is out: losing this record would leave a list nobody keeps
    // named by it, so a passing write error is tried again.
    let mut recorded = Err(String::new());
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let (db, key, published, staying) = (state.db.clone(), salt.clone(), published.clone(), staying.clone());
        recorded = blocking(
            move || db.feed_own_published(&key, &published, Some(&staying), now),
            "feeds_publish_failed",
            "Could not publish the feed",
        )
        .await;
        if recorded.is_ok() {
            break;
        }
    }
    note_head_checked(&salt);
    match recorded {
        // The lists before this one are no longer the feed's.
        Ok(true) => withdraw_lists(&state, swap_own_lists(&owner, &held, std::slice::from_ref(&new_list))).await,
        Ok(false) => withdraw_lists(&state, withdraw_new()).await,
        // Followers may be sent after the new list already. As the pending
        // head, the next republish sends it and records it once stored.
        Err(error) => {
            keep_pending(&state, &owner, &feed, &held, new_list, &published).await;
            refresh_served_files(&state).await;
            return Err(error);
        }
    }
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "salt": salt }));
    refresh_served_files(&state).await;
    let db = state.db.clone();
    let recorded = blocking(move || db.feed_own(&salt), "feeds_failed", "Could not read feeds").await?;
    if let Some(feed) = &recorded {
        send_listing(&state, feed, now).await;
    }
    own_feed_info(&state, recorded.unwrap_or(feed)).await
}

/// Record `pending` as `salt`'s pending head, or that it has none. One that
/// cannot be recorded is no reason not to publish.
async fn set_pending(state: &AppState, salt: &str, pending: Option<OwnPublish>) {
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let (db, key, pending) = (state.db.clone(), salt.to_string(), pending.clone());
        let set = tokio::task::spawn_blocking(move || db.feed_own_set_pending(&key, pending.as_ref())).await;
        if matches!(set, Ok(Ok(_))) {
            return;
        }
    }
    tracing::warn!("feed {salt}: could not record its pending head");
}

/// Take the files a publish left out, `ed2ks`, out of the feed: its head is
/// out, so this is what followers have. Any other edit since stays, and so does
/// a file that could be published again by now, for the next publish: the user
/// may have put it back in meanwhile.
async fn take_out_items(state: &AppState, salt: &str, mut ed2ks: Vec<String>) {
    if ed2ks.is_empty() {
        return;
    }
    let _editing = edit_lock().lock().await;
    let (db, key) = (state.db.clone(), salt.to_string());
    let Ok(Ok(items)) = tokio::task::spawn_blocking(move || db.feed_own_items(&key)).await else {
        return;
    };
    // One that cannot be told stays, and is asked about again.
    let Ok(out) = left_out_now(state, &items).await else {
        return;
    };
    ed2ks.retain(|ed2k| out.going().any(|item| item.ed2k == *ed2k));
    let (db, key) = (state.db.clone(), salt.to_string());
    if !matches!(tokio::task::spawn_blocking(move || db.feed_own_remove_items(&key, &ed2ks)).await, Ok(Ok(()))) {
        tracing::warn!("feed {salt}: the files its publish left out are still in it");
    }
}

/// What the files `items` name come to, as a head says.
fn total_size(items: &[FeedItem]) -> u64 {
    items.iter().fold(0u64, |sum, item| sum.saturating_add(item.size.max(0) as u64))
}

fn hex_to16(text: &str) -> anyhow::Result<[u8; 16]> {
    let mut out = [0u8; 16];
    hex::decode_to_slice(text, &mut out)?;
    Ok(out)
}

fn hex_to32(text: &str) -> anyhow::Result<[u8; 32]> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(text, &mut out)?;
    Ok(out)
}

/// Write a list in full or not at all: on disk before its name is, so a
/// power cut cannot leave a short file under it (ext4 and XFS can, for a
/// rename of data not yet flushed).
fn write_list(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let dir = path.parent().ok_or_else(|| anyhow::anyhow!("no folder"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("tmp");
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    // The rename itself, on a file system that orders it apart from the data.
    #[cfg(unix)]
    if let Ok(folder) = std::fs::File::open(dir) {
        let _ = folder.sync_all();
    }
    Ok(())
}

/// Whether the list at `path` is there whole: a file of the size its head
/// names. One cut short by a crash is not served, but written or fetched
/// again.
fn list_file_whole(path: &Path, size: i64) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() as i64 == size)
}

/// A list a feed of ours serves, kept in the file its sequence names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnList {
    sequence: i64,
    hash: [u8; 16],
    share: HiddenShare,
}

/// The lists `feed` serves: the one its last head names, once published,
/// and its pending one.
fn own_lists(dir: &Path, feed: &OwnFeed) -> Vec<OwnList> {
    let published = (feed.sequence > 0).then_some((feed.sequence, &feed.list_ed2k, &feed.list_blake3, feed.list_size));
    let pending = feed
        .pending
        .as_ref()
        .map(|pending| (pending.sequence, &pending.list_ed2k, &pending.list_blake3, pending.list_size));
    published
        .into_iter()
        .chain(pending)
        .filter_map(|(sequence, ed2k, blake3, size)| {
            Some(OwnList {
                sequence,
                hash: hex_to16(ed2k).ok()?,
                share: HiddenShare {
                    path: own_list_path(dir, &feed.salt, sequence),
                    size: size.max(0) as u64,
                    name: list_share_name(),
                    ember_file_hash: blake3.clone(),
                },
            })
        })
        .collect()
}

/// Serve `after`, the lists a feed of ours (`owner`) keeps, in place of
/// `before`: a list of `before` that `after` does not name stops being
/// served by it, and its file is deleted. Lists of one hash are one share,
/// served from the last of them in `after`. Returns the lists nothing
/// serves now, for [`withdraw_lists`].
fn swap_own_lists(owner: &str, before: &[OwnList], after: &[OwnList]) -> Vec<[u8; 16]> {
    for list in after {
        feed_files::share_hidden(list.hash, owner, list.share.clone());
    }
    let mut released = Vec::new();
    for list in before {
        if !after.iter().any(|kept| kept.share.path == list.share.path) {
            let _ = std::fs::remove_file(&list.share.path);
        }
        if !after.iter().any(|kept| kept.hash == list.hash) && !released.contains(&list.hash) {
            released.extend(release_list(&list.hash, owner));
        }
    }
    released
}

/// A publish of `feed` sent its head, `published`, and did not record it as
/// published. Storers may hold it, and followers be sent after its list, so
/// that list, `new`, stays served as the feed's pending one, in place of any
/// pending before it. When the pending head cannot be recorded, the one
/// before it stays recorded and served, and `new` is served beside it for as
/// long as the app runs. Called with [`publish_lock`] held.
async fn keep_pending(state: &AppState, owner: &str, feed: &OwnFeed, held: &[OwnList], new: OwnList, published: &OwnPublish) {
    // The republish that sends a pending head again waits as after a try.
    republish_retry().lock().insert(feed.salt.clone(), chrono::Utc::now().timestamp() + REPUBLISH_RETRY_SECS);
    let (db, pending) = (state.db.clone(), published.clone());
    let (owner, feed, held) = (owner.to_string(), feed.clone(), held.to_vec());
    let released = tokio::task::spawn_blocking(move || {
        serve_pending(&owner, &feed, &held, new, || matches!(db.feed_own_set_pending(&feed.salt, Some(&pending)), Ok(true)))
    })
    .await
    .unwrap_or_default();
    withdraw_lists(state, released).await;
}

/// Record a pending head of `feed` with `record`, and only once it is
/// recorded serve its list, `new`, in place of the pending one before it.
/// Returns the lists nothing serves now, for [`withdraw_lists`].
fn serve_pending(owner: &str, feed: &OwnFeed, held: &[OwnList], new: OwnList, record: impl FnOnce() -> bool) -> Vec<[u8; 16]> {
    if !record() {
        tracing::warn!("feed {}: could not keep the head whose publish was not confirmed", feed.salt);
        return Vec::new();
    }
    let mut after: Vec<OwnList> = held.iter().filter(|list| list.sequence == feed.sequence).cloned().collect();
    after.push(new);
    swap_own_lists(owner, held, &after)
}

/// How a head's publish ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    /// At least one node acked storing it.
    Stored,
    /// Surely nowhere: never handed to the network, or no STORE of it went
    /// out.
    Nowhere,
    /// Not known: STOREs went out and none was acked, or no verdict came in
    /// time. A node may hold it, its ack lost or late.
    Unknown,
}

/// How a publish the network finished ended, by what it got through.
fn placed(result: &EmberPublishResult) -> Placed {
    if result.stored_on > 0 {
        Placed::Stored
    } else if result.sent == 0 {
        Placed::Nowhere
    } else {
        Placed::Unknown
    }
}

/// How long a head's publish may take once the network has taken it up.
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(30);

/// `head` signed now, as a record for the DHT and as the value blob friends
/// are pushed. Signed now, so a republish of an unchanged head is newer than
/// the copy storers hold.
fn sign_head(state: &AppState, salt: &FeedSalt, head: &FeedHead) -> Option<(SignedRecord, Vec<u8>)> {
    let signing = crate::network::ember::crypto::signing_key_from_bytes(&state.identity.ed25519_secret_key);
    let record = SignedRecord::feed_head_record(salt, head, &signing, chrono::Utc::now().timestamp())?;
    let blob = [record.data.clone(), record.signature.to_vec()].concat();
    Some((record, blob))
}

/// Store a signed head in the DHT. Until a node has, no follower can find
/// it: only [`Placed::Stored`] is published, and friends are pushed a head
/// only then.
async fn send_head(state: &AppState, salt: &FeedSalt, record: SignedRecord) -> Placed {
    let (tx, rx) = tokio::sync::oneshot::channel();
    if state.network_tx.try_send(NetworkCommand::PublishEmberRecord { record: Box::new(record), tx }).is_err() {
        return Placed::Nowhere;
    }
    let started = match tokio::time::timeout(crate::commands::errors::CMD_REPLY_TIMEOUT, rx).await {
        Ok(Ok(Ok(started))) => started,
        Ok(Ok(Err(error))) => {
            tracing::info!("feed {} head was not sent: {error}", hex::encode(salt));
            return Placed::Nowhere;
        }
        Ok(Err(_)) => return Placed::Nowhere,
        // Still queued, and the network may yet send it.
        Err(_) => return Placed::Unknown,
    };
    match tokio::time::timeout(PUBLISH_TIMEOUT, started.result_rx).await {
        Ok(Ok(result)) => {
            if result.stored_on == 0 {
                tracing::info!(
                    "feed {} head: no ack from {} nodes, {} STOREs sent",
                    hex::encode(salt),
                    result.targets,
                    result.sent
                );
            }
            placed(&result)
        }
        Ok(Err(_)) | Err(_) => {
            tracing::info!("feed {} head's publish gave no verdict in time", hex::encode(salt));
            Placed::Unknown
        }
    }
}

/// The head of a published feed, as last published: an edit made since is
/// not signed until it is published.
fn own_head(feed: &OwnFeed) -> Option<FeedHead> {
    // Published by a development build that did not record these.
    let (title, description) = if feed.published_title.is_empty() {
        (&feed.title, &feed.description)
    } else {
        (&feed.published_title, &feed.published_description)
    };
    head_of(&OwnPublish {
        sequence: feed.sequence,
        list_ed2k: feed.list_ed2k.clone(),
        list_blake3: feed.list_blake3.clone(),
        list_size: feed.list_size,
        item_count: feed.item_count,
        total_size: feed.total_size,
        title: title.clone(),
        description: description.clone(),
    })
}

/// The head `published` records.
fn head_of(published: &OwnPublish) -> Option<FeedHead> {
    Some(FeedHead {
        sequence: published.sequence.max(0) as u64,
        list_ed2k_hash: hex_to16(&published.list_ed2k).ok()?,
        list_size: published.list_size.max(0) as u64,
        list_blake3: hex_to32(&published.list_blake3).ok()?,
        item_count: published.item_count.max(0) as u32,
        total_size: published.total_size.max(0) as u64,
        title: published.title.clone(),
        description: published.description.clone(),
        deleted: false,
    })
    .filter(FeedHead::valid)
}

/// The tombstone a delete of `feed` at `now` (seconds) and `now_ms` keeps
/// sending, if any head of it may be out: one past every head it published,
/// left pending or was found to have, under the title last published. `None` for a feed never
/// published, which no follower can hold. Sent until every head signed
/// before the delete has lapsed: each is signed under [`publish_lock`],
/// which the delete holds, so none is signed after `now`.
fn tombstone_of(feed: &OwnFeed, now: i64, now_ms: u64) -> Option<DeletedFeed> {
    let last = last_sequence(feed);
    if last <= 0 {
        return None;
    }
    let title = if feed.published_title.is_empty() { &feed.title } else { &feed.published_title };
    let head = tombstone_head(next_sequence(last as u64, now_ms).min(i64::MAX as u64), title);
    Some(DeletedFeed {
        sequence: head.sequence as i64,
        title: head.title,
        until: now.saturating_add(FEED_HEAD_TTL_SECS),
        due_at: now.saturating_add(REPUBLISH_RETRY_SECS),
    })
}

/// Stop publishing a feed. A feed ever published is sent a tombstone head
/// past its last (see [`send_tombstone`]), which followers take as its end;
/// followers keep what they hold. A feed listed in the public index is
/// withdrawn from it by the service's tick, daily until its listing lapses.
#[ember_macros::command]
pub async fn delete_feed(app: crate::host::AppHandle, state: crate::host::State<'_, AppState>, salt: String) -> Result<(), String> {
    let salt_bytes = hex_salt(&salt)?;
    let salt = hex::encode(salt_bytes);
    let _publishing = publish_lock().lock().await;
    let dir = feeds_dir(&app);
    let db = state.db.clone();
    let key = salt.clone();
    let now = chrono::Utc::now().timestamp();
    let (released, tombstone) = blocking(
        move || {
            // Its lists go only once its row has: a delete that fails leaves
            // the feed published, and its list still served.
            let feed = db.feed_own(&key)?;
            let tombstone = feed.as_ref().and_then(|feed| tombstone_of(feed, now, now_ms()));
            db.feed_own_delete(&key, now, FEED_LISTING_TTL_SECS, tombstone.as_ref())?;
            let released =
                feed.map(|feed| swap_own_lists(&own_owner(&key), &own_lists(&dir, &feed), &[])).unwrap_or_default();
            Ok((released, tombstone))
        },
        "feeds_failed",
        "Could not delete the feed",
    )
    .await?;
    republish_retry().lock().remove(&salt);
    follower_counts().lock().remove(&salt);
    listing_share_sent().lock().remove(&salt_bytes);
    withdraw_lists(&state, released).await;
    refresh_served_files(&state).await;
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "salt": salt }));
    // Off the command: the user is not kept waiting on the network for it.
    // One that does not get through is due again within minutes.
    if let Some(tombstone) = tombstone {
        let app = app.clone();
        crate::host::async_runtime::spawn(async move {
            if let Some(state) = app.try_state::<AppState>() {
                send_tombstone(&state, &salt, tombstone.sequence, &tombstone.title).await;
            }
        });
    }
    Ok(())
}

/// Sign and send the tombstone head of the deleted feed `salt`, and push it
/// to friends once a node stored it, as a publish does. Due again after
/// [`TOMBSTONE_RESEND_SECS`] once stored; otherwise it stays due as claimed,
/// [`REPUBLISH_RETRY_SECS`] on.
async fn send_tombstone(state: &AppState, salt: &str, sequence: i64, title: &str) {
    let Ok(salt_bytes) = hex_to16(salt) else {
        return;
    };
    let head = tombstone_head(sequence.max(0) as u64, title);
    let Some((record, blob)) = sign_head(state, &salt_bytes, &head) else {
        return;
    };
    if send_head(state, &salt_bytes, record).await != Placed::Stored {
        tracing::info!("feed {salt}: its tombstone was not stored; trying again later");
        return;
    }
    let _ = state.network_tx.try_send(NetworkCommand::PushFeedHead { blob });
    let (db, key, due_at) = (state.db.clone(), salt.to_string(), chrono::Utc::now().timestamp() + TOMBSTONE_RESEND_SECS);
    let _ = tokio::task::spawn_blocking(move || db.feed_tombstone_due_at(&key, due_at)).await;
}

/// Whether tombstones are being sent: the tick starts one pass at a time.
fn sending_tombstones() -> &'static std::sync::Arc<std::sync::atomic::AtomicBool> {
    static RUNNING: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> = std::sync::OnceLock::new();
    RUNNING.get_or_init(Default::default)
}

/// Send the tombstones of deleted feeds that are due, one after another.
async fn send_due_tombstones(state: &AppState, now: i64) {
    let db = state.db.clone();
    let due = tokio::task::spawn_blocking(move || db.feed_tombstones_due(now, REPUBLISH_RETRY_SECS, TOMBSTONE_RESEND_SECS))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    for tombstone in due {
        send_tombstone(state, &tombstone.salt, tombstone.sequence, &tombstone.title).await;
    }
}

// ── Following ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, serde::Serialize)]
pub struct FollowedFeedInfo {
    #[serde(flatten)]
    pub feed: FollowedFeed,
    pub link: String,
    pub activity: FeedActivity,
    /// Set by a follow of a feed already followed.
    pub already_following: bool,
}

/// What a followed feed's lookups and fetches are doing now, beyond what its
/// row records: what the page shows while it waits.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct FeedActivity {
    /// A lookup of its head is running.
    pub looking: bool,
    /// Its last lookup reached no node.
    pub unreachable: bool,
    /// Its newest head names a list larger than Ember takes.
    pub too_large: bool,
    /// Its publisher's newest head is of a version only a newer Ember reads.
    pub needs_newer: bool,
    /// A fetch of its list is running.
    pub fetching: Option<FetchActivity>,
    /// When the next fetch of its list may start, after one gave up; 0 if
    /// none did.
    pub retry_at: i64,
    /// Its last fetch gave up without finding anyone holding its list, its
    /// publisher included, and none has found anyone since.
    pub unsourced: bool,
    /// Its publisher is being reached through the rendezvous server for its
    /// list, as no source record names one.
    pub reaching: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FetchActivity {
    /// Seconds since it started.
    pub secs: u64,
    pub bytes: u64,
    /// Sources sending or queued at, as of the last tick.
    pub sources: u32,
}

fn activity_of(feed: &FollowedFeed) -> FeedActivity {
    let key = (feed.publisher.clone(), feed.salt.clone());
    let fetching = fetching()
        .lock()
        .values()
        .filter(|f| f.publisher == feed.publisher && f.salt == feed.salt)
        .max_by_key(|f| f.sequence)
        .map(|f| FetchActivity { secs: f.started.elapsed().as_secs(), bytes: f.bytes, sources: f.sources });
    FeedActivity {
        looking: looking().lock().contains(&key),
        unreachable: missed_lookups().lock().contains_key(&key),
        too_large: too_large().lock().contains(&key),
        needs_newer: needs_newer().lock().contains(&key),
        fetching,
        retry_at: gave_up().lock().get(&key).map_or(0, |at| at + FETCH_RETRY_SECS),
        unsourced: unsourced().lock().contains(&key),
        reaching: reaching().lock().0.contains(&key),
    }
}

fn followed_info(feed: FollowedFeed) -> FollowedFeedInfo {
    let link = match (hex_to32(&feed.publisher), hex_to16(&feed.salt)) {
        (Ok(publisher), Ok(salt)) => link_for(&publisher, &salt),
        _ => String::new(),
    };
    let activity = activity_of(&feed);
    FollowedFeedInfo { feed, link, activity, already_following: false }
}

#[ember_macros::command]
pub async fn list_followed_feeds(state: crate::host::State<'_, AppState>) -> Result<Vec<FollowedFeedInfo>, String> {
    let db = state.db.clone();
    let feeds = blocking(move || db.feeds_followed(), "feeds_failed", "Could not read feeds").await?;
    Ok(feeds.into_iter().map(followed_info).collect())
}

/// Follow the feed a link names, and look for its head at once.
#[ember_macros::command]
pub async fn follow_feed(app: crate::host::AppHandle, state: crate::host::State<'_, AppState>, link: String) -> Result<FollowedFeedInfo, String> {
    let link = FeedLink::parse(&link).ok_or_else(|| coded("feeds_bad_link", "That is not a feed link"))?;
    if link.publisher == state.identity.ed25519_public_key {
        return Err(coded("feeds_own", "That is one of your own feeds"));
    }
    let (publisher, salt) = (hex::encode(link.publisher), hex::encode(link.salt));
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    let now = chrono::Utc::now().timestamp();
    let (added, feed) = blocking(
        move || {
            let added = db.feed_follow(&key_pub, &key_salt, now)?;
            crate::sharing::feed_downloads::set_followed(db.feed_folders()?);
            Ok((added, db.feed_followed(&key_pub, &key_salt)?))
        },
        "feeds_failed",
        "Could not follow the feed",
    )
    .await?;
    let feed = feed.ok_or_else(|| coded("feeds_failed", "Could not follow the feed"))?;
    if added {
        let looked = app.clone();
        crate::host::async_runtime::spawn(async move {
            if let Some(state) = looked.try_state::<AppState>() {
                look_up_head(&looked, &state, &publisher, &salt, true).await;
            }
        });
        let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": feed.publisher, "salt": feed.salt }));
    }
    Ok(FollowedFeedInfo { already_following: !added, ..followed_info(feed) })
}

/// The feeds a friend publishes, as far as this device knows them.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FriendFeeds {
    /// The friend's Ed25519 key, which Discover filters a publisher by.
    pub publisher: String,
    /// Their feeds Discover has found and shows.
    pub known: usize,
}

/// Each friend whose key this device holds, by friend hash, with how many
/// feeds of theirs Discover shows, which is where the friend's card leads:
/// not one hidden there, nor one followed by a link and never listed. From
/// the local cache alone: finding feeds no walk has seen is Discover's work.
#[ember_macros::command]
pub async fn friends_feeds(state: crate::host::State<'_, AppState>) -> Result<HashMap<String, FriendFeeds>, String> {
    let db = state.db.clone();
    let now = chrono::Utc::now().timestamp();
    blocking(
        move || {
            let hidden: std::collections::HashSet<(String, String)> = db.feeds_hidden()?.into_iter().collect();
            let mut known: HashMap<String, usize> = HashMap::new();
            // As many of each publisher's as Discover shows.
            let discovered = super::feed_discover::cap_per_publisher(db.feeds_discovered(now, FEED_LISTING_TTL_SECS)?);
            for feed in discovered {
                // A publisher hidden whole is kept with no salt.
                let publisher = (feed.publisher, String::new());
                let hidden_whole = hidden.contains(&publisher);
                if !hidden_whole && !hidden.contains(&(publisher.0.clone(), feed.salt)) {
                    *known.entry(publisher.0).or_default() += 1;
                }
            }
            Ok(db
                .get_friend_public_keys()?
                .into_iter()
                .map(|(hash, key)| {
                    let publisher = hex::encode(key);
                    let count = known.get(&publisher).copied().unwrap_or(0);
                    (hex::encode(hash), FriendFeeds { publisher, known: count })
                })
                .collect())
        },
        "feeds_failed",
        "Could not read feeds",
    )
    .await
}

/// What a feed link in a message can say about its feed from what this
/// device already holds: one of ours, one followed, or one Discover found.
/// Nothing is looked up on the network for it, so a card for a feed never
/// seen costs nothing and tells nobody it was shown.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FeedLinkInfo {
    /// The link as Ember writes it.
    pub link: String,
    pub publisher: String,
    pub salt: String,
    /// Empty when this device has not seen the feed.
    pub title: String,
    pub description: String,
    pub item_count: i64,
    pub following: bool,
    pub own: bool,
}

#[ember_macros::command]
pub async fn describe_feed_link(state: crate::host::State<'_, AppState>, link: String) -> Result<FeedLinkInfo, String> {
    let parsed = FeedLink::parse(&link).ok_or_else(|| coded("feeds_bad_link", "That is not a feed link"))?;
    let (publisher, salt) = (hex::encode(parsed.publisher), hex::encode(parsed.salt));
    let own = parsed.publisher == state.identity.ed25519_public_key;
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    let now = chrono::Utc::now().timestamp();
    let (known, following) = blocking(
        move || {
            if own {
                let feed = db.feeds_own()?.into_iter().find(|f| f.salt == key_salt);
                return Ok((feed.map(|f| (f.title, f.description, f.item_count)), false));
            }
            if let Some(f) = db.feed_followed(&key_pub, &key_salt)? {
                return Ok((Some((f.title, f.description, f.item_count)), true));
            }
            let feed = db
                .feeds_discovered(now, FEED_LISTING_TTL_SECS)?
                .into_iter()
                .find(|f| f.publisher == key_pub && f.salt == key_salt);
            Ok((feed.map(|f| (f.title, f.description, f.item_count)), false))
        },
        "feeds_failed",
        "Could not read feeds",
    )
    .await?;
    let (title, description, item_count) = known.unwrap_or_default();
    Ok(FeedLinkInfo { link: parsed.format(), publisher, salt, title, description, item_count, following, own })
}

/// Look again now, rather than at the next half hour, and fetch its list at
/// once if it is owed one, even while resting after a fetch gave up or after
/// its list did not match: the user asked. What the lookup came to.
#[ember_macros::command]
pub async fn refresh_feed(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
) -> Result<LookupOutcome, String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    if !still_followed(&state, &publisher, &salt).await {
        return Err(coded("feeds_not_found", "That feed could not be found"));
    }
    let outcome = look_up_head(&app, &state, &publisher, &salt, true).await;
    let key = (publisher.clone(), salt.clone());
    // Nobody had its list last time: reach its publisher at once, beside
    // the fetch Retry starts.
    if unsourced().lock().contains(&key) {
        reaching().lock().1.remove(&key);
        crate::host::async_runtime::spawn(reach_publisher(app.clone(), publisher.clone(), salt.clone(), true));
    }
    if outcome != LookupOutcome::Updated {
        gave_up().lock().remove(&(publisher.clone(), salt.clone()));
        // A list that did not match its head is fetched once more, from the
        // network rather than a copy left here, which may be what was bad.
        let (db, key_pub, key_salt, dir) = (state.db.clone(), publisher.clone(), salt.clone(), feeds_dir(&app));
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(Some(sequence)) = db.feed_clear_broken(&key_pub, &key_salt) {
                let _ = std::fs::remove_file(followed_list_path(&dir, &key_pub, &key_salt, sequence));
            }
        })
        .await;
        fetch_owed(&app, &state, &publisher, &salt, chrono::Utc::now().timestamp()).await;
    }
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt }));
    Ok(outcome)
}

#[ember_macros::command]
pub async fn get_feed_items(
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
) -> Result<Vec<FollowedItemInfo>, String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    // The page asks every few seconds while files download; a slow answer is
    // logged with where the time went.
    let started = Instant::now();
    let mut phases: Vec<(&str, u128)> = Vec::new();
    let mut mark = |phase: &'static str, at: &mut Instant| {
        phases.push((phase, at.elapsed().as_millis()));
        *at = Instant::now();
    };
    let mut at = Instant::now();
    let db = state.db.clone();
    let now = chrono::Utc::now().timestamp();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    let (feed, items, spent, today, copies) = blocking(
        move || {
            Ok((
                db.feed_followed(&key_pub, &key_salt)?,
                db.feed_followed_items(&key_pub, &key_salt)?,
                db.feed_auto_bytes(&key_pub, &key_salt, now)?,
                db.feed_auto_files(&key_pub, &key_salt, now)?,
                db.feed_downloaded_elsewhere(&key_pub, &key_salt)?,
            ))
        },
        "feeds_failed",
        "Could not read feeds",
    )
    .await?;
    let feed = feed.ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    mark("database", &mut at);
    let wanted: std::collections::HashSet<String> = items.iter().map(|i| i.item.ed2k.to_ascii_lowercase()).collect();
    // What each file's download is doing: the transfer list's own word for
    // it, newest first, then the file on disk. Only this feed's files: the
    // list may hold thousands of others.
    let transfers: HashMap<String, (ItemStatus, f64, Option<String>, ItemTransfer)> = {
        let manager = state.transfer_manager.read().await;
        mark("transfer list lock", &mut at);
        let mut by_hash = HashMap::new();
        for t in manager.completed.iter().chain(manager.queue.iter()).chain(manager.active.values()) {
            if t.direction != crate::types::TransferDirection::Download {
                continue;
            }
            let hash = t.file_hash.to_ascii_lowercase();
            if wanted.contains(&hash) {
                by_hash.insert(
                    hash,
                    (ItemStatus::of(&t.status), t.progress, t.completed_path.clone(), ItemTransfer::of(t, &feed.folder)),
                );
            }
        }
        by_hash
    };
    mark("transfer list", &mut at);
    // A library scan holds the index through a whole re-index, and the page
    // asks every few seconds, so a busy index answers as it last did. A file
    // it has not answered for, or does not have while it is still being
    // filled at startup, may be in the Library all the same.
    let library_awaited = library_awaited(LIBRARY_WAIT);
    let library: HashMap<String, bool> = {
        let key = (publisher.clone(), salt.clone());
        match state.local_index.try_read() {
            Ok(index) => {
                let answers: HashMap<String, bool> = items
                    .iter()
                    .map(|i| i.item.ed2k.to_ascii_lowercase())
                    .map(|hash| {
                        let held = index.get_by_hash(&hash).is_some();
                        (hash, held)
                    })
                    .collect();
                if !crate::commands::sharing::startup_library_loading() {
                    library_answers().lock().insert(key, answers.clone());
                }
                answers
            }
            Err(_) => library_answers().lock().get(&key).cloned().unwrap_or_default(),
        }
    };
    let folders = state.config.read().await.settings.download_folders();
    let folder = feed.folder.clone();
    let finished: Vec<(String, String)> = transfers
        .iter()
        .filter_map(|(hash, (status, _, path, _))| (*status == ItemStatus::Done).then_some((hash.clone(), path.clone()?)))
        .collect();
    let finished_count = finished.len();
    let ((on_disk, gone), held_elsewhere) = tokio::task::spawn_blocking(move || {
        let held_elsewhere = copies_elsewhere(&folders, copies, |ed2k| wanted.contains(ed2k));
        (feed_folder_files(&folders, &folder, &finished), held_elsewhere)
    })
    .await
    .unwrap_or_default();
    mark("files on disk", &mut at);
    let mut spent = spent;
    let (waiting, waiting_all) = feed_downloads_waiting(&state, &feed.folder).await;
    let mut counts = AutoCounts { today, waiting, waiting_all };
    // As the auto-download pass measures it, so a file it leaves for want of
    // space says so rather than nothing.
    let mut room = if feed.auto_download { auto_download_room(&state).await } else { u64::MAX };
    mark("free space", &mut at);
    let spam = spam_items(&state, items.iter().map(|item| &item.item)).await;
    mark("spam filter", &mut at);
    let elapsed = started.elapsed();
    if elapsed >= Duration::from_secs(1) {
        let phases: Vec<String> = phases.iter().map(|(phase, ms)| format!("{phase} {ms} ms")).collect();
        tracing::warn!(
            "get_feed_items took {} ms for {} item(s), {} finished download(s) checked on disk: {}",
            elapsed.as_millis(),
            items.len(),
            finished_count,
            phases.join(", ")
        );
    }
    let listed = ListedNames::of(items.iter().map(|item| (item.item.name.as_str(), item.item.size)));
    Ok(items
        .into_iter()
        .map(|item| {
            let hash = item.item.ed2k.to_ascii_lowercase();
            let size = u64::try_from(item.item.size).unwrap_or(u64::MAX);
            let file_here = in_feed_folder(&on_disk, &item_file_names(&item.item.name, &item.saved_as), size)
                || (item.saved_as.is_empty() && old_name_in_folder(&on_disk, &listed, &item.item.name, size).is_some());
            // Another followed feed's finished copy, still in its folder.
            let copy_elsewhere = if file_here { None } else { held_elsewhere.get(&hash).cloned() };
            // Not here, by this feed's record of it.
            let absent = || {
                if copy_elsewhere.is_some() {
                    (ItemStatus::Elsewhere, 100.0)
                } else if item.cancelled {
                    (ItemStatus::Cancelled, 0.0)
                } else if item.downloaded {
                    (ItemStatus::Missing, 0.0)
                } else {
                    (ItemStatus::None, 0.0)
                }
            };
            let (status, progress) = match transfers.get(&hash) {
                // Finished for another feed, into its folder: not this one's.
                Some((ItemStatus::Done, _, _, t)) if t.other_feed && !file_here => absent(),
                Some((ItemStatus::Done, _, Some(_), _)) if gone.contains(&hash) && !file_here => {
                    if copy_elsewhere.is_some() {
                        (ItemStatus::Elsewhere, 100.0)
                    } else if item.downloaded {
                        (ItemStatus::Missing, 0.0)
                    } else {
                        (ItemStatus::None, 0.0)
                    }
                }
                Some((status, progress, _, _)) => (*status, *progress),
                None if file_here => (ItemStatus::Done, 100.0),
                None if library.get(&hash) == Some(&true) => (ItemStatus::InLibrary, 100.0),
                None => absent(),
            };
            // The controls are for a download still in the list, done or not.
            let transfer = transfers
                .get(&hash)
                .filter(|_| {
                    !matches!(
                        status,
                        ItemStatus::Missing | ItemStatus::None | ItemStatus::Cancelled | ItemStatus::Elsewhere
                    )
                })
                .map(|(_, _, _, transfer)| transfer.clone());
            let elsewhere = copy_elsewhere.filter(|_| status == ItemStatus::Elsewhere);
            let is_spam = spam.contains(&hash);
            // In the order a pass takes them, each counted off the 24-hour
            // cap as it would be started.
            let held = if status == ItemStatus::None && auto_takes(&feed, &item) {
                match auto_choice(&feed, &item.item, spent, room, false) {
                    AutoChoice::Start if is_spam => Some("spam"),
                    AutoChoice::Start if counts.full().is_some() => counts.full(),
                    AutoChoice::Start => {
                        counts.add();
                        spent = spent.saturating_add(item.item.size);
                        room = room.saturating_sub(size);
                        None
                    }
                    AutoChoice::Held(reason) => Some(reason),
                    AutoChoice::Have => None,
                }
            } else {
                None
            };
            FollowedItemInfo {
                unsure: status == ItemStatus::None && (library_awaited || !library.contains_key(&hash)),
                risky: auto_download_refuses(&item.item.name),
                spam: is_spam,
                status,
                progress,
                held,
                transfer,
                elsewhere,
                item,
            }
        })
        .collect())
}

/// The file of `size` bytes among those of a feed's folder that was saved for
/// `name` when a long name was cut at its end (see
/// [`ListedNames::is_old_name`]), by [`file_name_key`].
fn old_name_in_folder<'a>(
    on_disk: &'a HashMap<String, Vec<u64>>,
    listed: &ListedNames,
    name: &str,
    size: u64,
) -> Option<&'a str> {
    let key = file_name_key(&crate::security::sanitize_filename(name));
    let _ = crate::security::end_cut_form(&key, false)?;
    on_disk
        .iter()
        .find(|(found, sizes)| sizes.contains(&size) && listed.is_old_name(&key, size, found, false))
        .map(|(found, _)| found.as_str())
}

/// How long the page may hold back a file's Download for a Library still
/// loading. It loads until every shared folder has been walked, which one on a
/// drive that no longer answers can hold up for good.
const LIBRARY_WAIT: Duration = Duration::from_secs(2 * 60);
/// How long automatic downloads may: nobody waits on those, and a file the
/// Library turns out to have would be fetched for nothing.
const LIBRARY_WAIT_AUTO: Duration = Duration::from_secs(30 * 60);

/// Whether the Library is still loading, and has been for less than `most`:
/// counted from the first time this is asked, at the start of [`spawn_feeds`].
fn library_awaited(most: Duration) -> bool {
    static SINCE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let since = SINCE.get_or_init(Instant::now);
    crate::commands::sharing::startup_library_loading() && since.elapsed() < most
}

/// For each feed the page has asked about, whether the Library had each of
/// its files when it last could say, by lowercase eD2K hash.
fn library_answers() -> &'static parking_lot::Mutex<HashMap<(String, String), HashMap<String, bool>>> {
    type Answers = HashMap<(String, String), HashMap<String, bool>>;
    static ANSWERS: std::sync::OnceLock<parking_lot::Mutex<Answers>> = std::sync::OnceLock::new();
    ANSWERS.get_or_init(Default::default)
}

/// Whether one of `names`, a feed's file of `size` bytes, is among the files
/// of its folder (see [`feed_folder_files`]).
fn in_feed_folder(on_disk: &HashMap<String, Vec<u64>>, names: &[String], size: u64) -> bool {
    names.iter().any(|name| on_disk.get(&file_name_key(name)).is_some_and(|sizes| sizes.contains(&size)))
}

/// Of the files other followed feeds downloaded, those still where they
/// finished, in their feed's folder under the current download folder or an
/// earlier one: by eD2K hash, the title of the feed that has it. A feed takes
/// such a file as held rather than downloading a second copy of it. Only the
/// files `wanted` takes, by lowercase hash, are looked for; the rest of
/// `copies` tell whose file a name is.
fn copies_elsewhere(
    folders: &DownloadFolders,
    copies: Vec<crate::storage::database::ElsewhereCopy>,
    wanted: impl Fn(&str) -> bool,
) -> HashMap<String, String> {
    let mut by_folder: HashMap<&str, Vec<(&str, i64)>> = HashMap::new();
    for copy in &copies {
        by_folder.entry(copy.folder.as_str()).or_default().push((copy.name.as_str(), copy.size));
    }
    let listed: HashMap<String, ListedNames> =
        by_folder.into_iter().map(|(folder, files)| (folder.to_string(), ListedNames::of(files))).collect();
    let mut found = HashMap::new();
    for copy in copies {
        let ed2k = copy.ed2k.to_ascii_lowercase();
        let Ok(size) = u64::try_from(copy.size) else { continue };
        if found.contains_key(&ed2k) || copy.folder.is_empty() || !wanted(&ed2k) {
            continue;
        }
        let name = crate::security::sanitize_filename(&copy.name);
        let names = item_file_names(&copy.name, &copy.saved_as);
        let held = std::iter::once(&folders.current).chain(&folders.previous).any(|root| {
            let dir = crate::sharing::feed_downloads::folder_dir(root, &copy.folder);
            names
                .iter()
                .any(|name| std::fs::metadata(dir.join(name)).is_ok_and(|meta| meta.is_file() && meta.len() == size))
                || copy.saved_as.is_empty()
                    && listed
                    .get(&copy.folder)
                    .is_some_and(|listed| end_cut_file(&dir, &name, size, listed, false).is_some())
        });
        if held {
            found.insert(ed2k, copy.title);
        }
    }
    found
}

/// The names an item's finished file may have in its feed's folder: the one it
/// was saved under, where that was kept, and otherwise its own, plain and
/// tagged. Never both: with the saved one known, a file of the item's own name
/// is some other file, the user's perhaps, and an unfollow may delete these.
fn item_file_names(name: &str, saved_as: &str) -> Vec<String> {
    if !saved_as.is_empty() {
        return vec![crate::security::sanitize_filename(saved_as)];
    }
    let name = crate::security::sanitize_filename(name);
    let tagged = crate::sharing::name_tag::completed_download_name(&name);
    vec![name, tagged]
}

/// A file name as the download folder's file system compares it: Windows'
/// and macOS's ignore case, Linux's do not.
fn file_name_key(name: &str) -> String {
    if cfg!(any(windows, target_os = "macos")) {
        name.to_lowercase()
    } else {
        name.to_string()
    }
}

/// The names a feed's files are saved under now, by [`file_name_key`], to tell
/// whose a file with an old name is.
#[derive(Default)]
struct ListedNames {
    current: std::collections::HashSet<String>,
    /// Those long enough to have been cut, with their files' sizes.
    long: Vec<(String, u64)>,
}

impl ListedNames {
    /// Of a feed's files, each a name and a size.
    fn of<'a>(files: impl IntoIterator<Item = (&'a str, i64)>) -> Self {
        let mut listed = Self::default();
        for (name, size) in files {
            let key = file_name_key(&crate::security::sanitize_filename(name));
            if crate::security::end_cut_form(&key, false).is_some() {
                listed.long.push((key.clone(), u64::try_from(size).unwrap_or(u64::MAX)));
            }
            listed.current.insert(key);
        }
        listed
    }

    /// Whether `found`, a file of `size` bytes, was saved for `key` when long
    /// names were cut at their end (see [`crate::security::end_cut_form`]),
    /// and for no other file of the feed: not one saved under that name now,
    /// nor one of the same size whose name was cut to the same.
    fn is_old_name(&self, key: &str, size: u64, found: &str, strict: bool) -> bool {
        let cut_from = |name: &str, strict: bool| {
            crate::security::end_cut_form(name, strict).is_some_and(|is_old| is_old(found))
        };
        cut_from(key, strict)
            && !self.current.contains(found)
            && !self.long.iter().any(|(other, other_size)| *other_size == size && other != key && cut_from(other, false))
    }
}

/// The file in `dir` of `size` bytes saved for `name` when a long name was cut
/// at its end, see [`ListedNames::is_old_name`]. Reads the folder only for a
/// name long enough. Blocking.
fn end_cut_file(dir: &Path, name: &str, size: u64, listed: &ListedNames, strict: bool) -> Option<PathBuf> {
    let key = file_name_key(name);
    let _ = crate::security::end_cut_form(&key, strict)?;
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .find(|entry| {
            listed.is_old_name(&key, size, &file_name_key(&entry.file_name().to_string_lossy()), strict)
                && entry.metadata().is_ok_and(|meta| meta.is_file() && meta.len() == size)
        })
        .map(|entry| entry.path())
}

/// The files in a feed's folder, under the current download folder or an
/// earlier one, by [`file_name_key`] with their sizes; and of `finished`
/// downloads, by hash, those whose file is no longer where it finished.
fn feed_folder_files(
    folders: &crate::storage::part_folders::DownloadFolders,
    folder: &str,
    finished: &[(String, String)],
) -> (HashMap<String, Vec<u64>>, std::collections::HashSet<String>) {
    let mut on_disk: HashMap<String, Vec<u64>> = HashMap::new();
    if !folder.is_empty() {
        for root in std::iter::once(&folders.current).chain(&folders.previous) {
            let dir = crate::sharing::feed_downloads::folder_dir(root, folder);
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                match entry.metadata() {
                    Ok(meta) if meta.is_file() => {
                        on_disk.entry(file_name_key(&entry.file_name().to_string_lossy())).or_default().push(meta.len())
                    }
                    _ => {}
                }
            }
        }
    }
    let gone = finished.iter().filter(|(_, path)| !Path::new(path).is_file()).map(|(hash, _)| hash.clone()).collect();
    (on_disk, gone)
}

/// What the download of a feed's file is doing, as the page shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    /// Not downloaded, nor on its way.
    None,
    /// Waiting for sources or a slot.
    Queued,
    Downloading,
    Paused,
    Failed,
    /// In the feed's folder.
    Done,
    /// The user has it in their Library already, from elsewhere.
    InLibrary,
    /// Downloaded or started from the feed before, and gone since: removed
    /// from the transfer list or deleted from the folder.
    Missing,
    /// Its download was cancelled from the feed.
    Cancelled,
    /// Not in this feed's folder, but downloaded for another followed feed
    /// and still in that one's: auto-download takes it as held.
    Elsewhere,
}

impl ItemStatus {
    fn of(status: &crate::types::TransferStatus) -> Self {
        use crate::types::TransferStatus as S;
        match status {
            S::Active | S::Verifying | S::Completing | S::Hashing => Self::Downloading,
            S::Searching | S::Queued | S::Insufficient => Self::Queued,
            S::Paused | S::Stopped => Self::Paused,
            S::Failed => Self::Failed,
            S::Completed | S::NoneNeeded => Self::Done,
        }
    }
}

/// Whether `feed`'s auto-download is to take `item`: on, the file first seen
/// since it was turned on, never asked for, and still listed. Nothing of a
/// deleted feed: its publisher no longer serves it.
fn auto_takes(feed: &FollowedFeed, item: &FollowedItem) -> bool {
    feed.auto_download
        && !feed.deleted
        && feed.auto_since > 0
        && item.first_seen >= feed.auto_since
        && !item.downloaded
        && !item.removed
}

/// The file types a follower may limit auto-download to, as eD2K type terms
/// (`search::index::infer_file_type`). Programs and disc images are not
/// among them: auto-download never takes those (`auto_download_refuses`).
const AUTO_TYPES: [&str; 5] = ["Video", "Audio", "Image", "Doc", "Arc"];

/// `types` as [`FollowedFeed::auto_types`] keeps them: the known ones, once
/// each, in [`AUTO_TYPES`] order. Empty, as for no choice, takes every type.
fn auto_types_saved(types: &[String]) -> String {
    AUTO_TYPES
        .iter()
        .filter(|known| types.iter().any(|t| t == *known))
        .copied()
        .collect::<Vec<_>>()
        .join(",")
}

/// Whether a file named `name` is of a type `feed`'s auto-download takes.
/// Only [`AUTO_TYPES`] count, as on the Feeds page, so a value naming none of
/// them takes every type, as the page says.
fn auto_takes_type(feed: &FollowedFeed, name: &str) -> bool {
    let mut chosen = feed.auto_types.split(',').filter(|t| AUTO_TYPES.contains(t)).peekable();
    if chosen.peek().is_none() {
        return true;
    }
    let extension = Path::new(name.trim_end_matches(['.', ' ']))
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default();
    let kind = crate::search::index::infer_file_type(extension);
    chosen.any(|t| t == kind)
}

/// Why auto-download is holding `item` back, if a cap or its type is why.
fn auto_hold_reason(feed: &FollowedFeed, item: &FeedItem, spent: i64) -> Option<&'static str> {
    const MIB: i64 = 1024 * 1024;
    if auto_download_refuses(&item.name) {
        Some("risky")
    } else if !auto_takes_type(feed, &item.name) {
        Some("type")
    } else if feed.auto_max_item_mib != 0 && item.size > feed.auto_max_item_mib.saturating_mul(MIB) {
        Some("too_large")
    } else if feed.auto_max_day_mib != 0 && spent.saturating_add(item.size) > feed.auto_max_day_mib.saturating_mul(MIB) {
        Some("day_limit")
    } else {
        None
    }
}

/// An item of a followed feed, as the page shows it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FollowedItemInfo {
    #[serde(flatten)]
    pub item: FollowedItem,
    /// A type that can run code or change settings, which automatic
    /// downloads never take: the page asks before downloading it.
    pub risky: bool,
    /// The spam filter takes it for spam (see [`spam_items`]): shown as such,
    /// and never downloaded automatically.
    pub spam: bool,
    /// Not known yet whether the Library has it: it is still loading, or is
    /// being scanned. The page holds back its Download until it is.
    pub unsure: bool,
    pub status: ItemStatus,
    /// Of a download on its way, 0 to 100.
    pub progress: f64,
    /// Why auto-download has not started it: `risky`, `type` (not one of the
    /// types it takes), `too_large`, `day_limit`, `queue` (as many unfinished
    /// as it may have), `disk` (too little free space, or none could be read) or
    /// `spam`.
    pub held: Option<&'static str>,
    /// Its download, while it is in the transfer list.
    pub transfer: Option<ItemTransfer>,
    /// For one held in another followed feed's folder: that feed's title.
    pub elsewhere: Option<String>,
}

/// The download of a feed's file, for the controls the Feeds page gives it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ItemTransfer {
    pub id: String,
    /// Bytes per second.
    pub speed: u64,
    pub sources: u32,
    pub active_sources: u32,
    /// Bytes of the file held so far.
    pub done: u64,
    /// Still asked of the publisher alone (see `network::feed_direct`).
    pub from_publisher: bool,
    /// The user's own download, started outside the feed: on the Transfers
    /// page, and controlled there.
    pub in_transfers: bool,
    /// Another followed feed's download of the same file, finishing in its
    /// folder, and controlled from that feed.
    pub other_feed: bool,
    /// Why it failed, for one that did.
    pub failure_reason: Option<String>,
    pub failure_code: Option<String>,
}

impl ItemTransfer {
    /// `folder`: the feed's own, in `Feeds`.
    fn of(t: &Transfer, folder: &str) -> Self {
        let feed_folder = crate::sharing::feed_downloads::folder_of(&t.id);
        Self {
            id: t.id.clone(),
            speed: t.speed,
            sources: t.sources,
            active_sources: t.active_sources,
            done: t.completed_size,
            // One waiting for room on the disk asks nobody.
            from_publisher: t.status != TransferStatus::Insufficient && crate::network::feed_direct::holds(&t.id),
            in_transfers: feed_folder.is_none(),
            other_feed: feed_folder.is_some_and(|other| other != folder),
            failure_reason: t.failure_reason.clone(),
            failure_code: t.failure_code.clone(),
        }
    }
}

/// Mark a feed's new files read: with `shown`, when the newest file on the
/// page was first seen, only those, so files that came meanwhile stay new.
#[ember_macros::command]
pub async fn mark_feed_read(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    shown: Option<i64>,
) -> Result<(), String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    blocking(move || db.feed_mark_read(&key_pub, &key_salt, shown), "feeds_failed", "Could not update the feed").await?;
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt }));
    Ok(())
}

/// An auto-download cap as saved, in MiB: 0 is no limit.
fn auto_cap(mib: i64) -> i64 {
    mib.clamp(0, 1 << 30)
}

/// Auto-download for one feed: off by default, bounded per item and per 24
/// hours by the caps given, each 0 for no limit, and taking only `types` of
/// [`AUTO_TYPES`], or every type when none is given. Returns the feed as
/// saved.
#[ember_macros::command]
#[allow(clippy::too_many_arguments)]
pub async fn set_feed_auto_download(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    enabled: bool,
    max_item_mib: i64,
    max_day_mib: i64,
    types: Vec<String>,
) -> Result<FollowedFeedInfo, String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    let now = chrono::Utc::now().timestamp();
    let types = auto_types_saved(&types);
    let feed = blocking(
        move || {
            let (item, day) = (auto_cap(max_item_mib), auto_cap(max_day_mib));
            if !db.feed_set_auto_download(&key_pub, &key_salt, enabled, item, day, &types, now)? {
                return Ok(None);
            }
            db.feed_followed(&key_pub, &key_salt)
        },
        "feeds_failed",
        "Could not save the feed",
    )
    .await?
    .ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt }));
    Ok(followed_info(feed))
}

/// "Share files from this feed", off by default: its downloads, partial and
/// finished, are advertised and served as any download is, and its folder is
/// shared (`sharing::feed_shares`). Its list is announced with them, within a
/// publishing pass. Off again, they are private once more, the list's source
/// record is withdrawn, and a folder Ember shared for it is taken back; one
/// the user shared stays. Returns the feed as saved.
#[ember_macros::command]
pub async fn set_feed_share_files(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    share: bool,
) -> Result<FollowedFeedInfo, String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    // As the startup reshare and an unfollow, which set or clear the same.
    let followed = followed_lock().lock().await;
    let (feed, sharing) = blocking(
        move || {
            if !db.feed_set_share_files(&key_pub, &key_salt, share)? {
                return Ok(None);
            }
            // Its folder now, if no download has given it one, so the folder
            // is shared from before its first file.
            if let Some(feed) = db.feed_followed(&key_pub, &key_salt)?.filter(|feed| share && feed.folder.is_empty()) {
                let on_disk = crate::sharing::feed_downloads::folders_on_disk();
                db.feed_followed_folder(&key_pub, &key_salt, &feed.title, &on_disk)?;
            }
            let sharing = db.feed_sharing_folders()?;
            Ok(db.feed_followed(&key_pub, &key_salt)?.map(|feed| (feed, sharing)))
        },
        "feeds_failed",
        "Could not save the feed",
    )
    .await?
    .ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    feed_files::set_followed_announced(&followed_owner(&publisher, &salt), feed.share_files);
    drop(followed);
    if !feed.share_files {
        withdraw_lists(&state, hex_to16(&feed.held_ed2k).ok()).await;
    }
    crate::sharing::feed_downloads::set_sharing(sharing);
    crate::sharing::feed_shares::reconcile(&app, std::slice::from_ref(&feed.folder)).await;
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt }));
    Ok(followed_info(feed))
}

/// Cancel the unfinished feed downloads no followed feed has: Ember closed in
/// the middle of an unfollow, which cancels them last. No page shows them, so
/// they could be neither seen nor stopped.
async fn drop_unfollowed_downloads(state: &AppState) {
    // The transfers before the feeds: a download is only ever started into the
    // folder a feed has already been given.
    let downloads: Vec<(String, String)> = {
        let manager = state.transfer_manager.read().await;
        unfinished_downloads(&manager)
            // One all but done can no longer be cancelled, and stays.
            .filter(|t| t.status != TransferStatus::Completing)
            .filter_map(|t| Some((t.id.clone(), crate::sharing::feed_downloads::folder_of(&t.id)?)))
            .collect()
    };
    if downloads.is_empty() {
        return;
    }
    let db = state.db.clone();
    let Ok(Ok(feeds)) = tokio::task::spawn_blocking(move || db.feeds_followed()).await else {
        return;
    };
    for (id, _) in downloads.into_iter().filter(|(_, folder)| !feeds.iter().any(|feed| feed.folder == *folder)) {
        // Asked again for each: cancelling the one before took a while, and
        // the feed may have been followed again, or this download taken up by
        // another feed, meanwhile.
        let Some(folder) = crate::sharing::feed_downloads::folder_of(&id) else { continue };
        let db = state.db.clone();
        let Ok(Ok(feeds)) = tokio::task::spawn_blocking(move || db.feeds_followed()).await else {
            return;
        };
        if feeds.iter().any(|feed| feed.folder == folder) {
            continue;
        }
        match crate::commands::transfers::discard_transfer(state, id.clone(), false).await {
            Ok(_) => tracing::info!("Cancelled feed download {id}: its feed is no longer followed"),
            Err(e) => tracing::warn!("Could not cancel feed download {id} of an unfollowed feed: {e}"),
        }
    }
}

/// Every transfer that has not finished: running, queued, or failed and
/// still listed with its partial file, which only the feed's page shows.
fn unfinished_downloads(manager: &crate::sharing::manager::TransferManager) -> impl Iterator<Item = &Transfer> {
    manager
        .active
        .values()
        .chain(manager.queue.iter())
        .chain(manager.completed.iter().filter(|t| t.status == TransferStatus::Failed))
}

/// Cancel an item's download from the feed: the download and what has
/// arrived of it go, and the item shows as cancelled. Only this feed's own
/// download is cancelled: one the user started from Transfers is theirs, and
/// another followed feed's is that feed's.
#[ember_macros::command]
pub async fn cancel_feed_download(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    ed2k: String,
) -> Result<(), String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    let ed2k = hex_to16(ed2k.trim())
        .map(hex::encode)
        .map_err(|_| coded("transfers_invalid_file_hash", "Invalid file hash"))?;
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    let folder = blocking(move || db.feed_followed(&key_pub, &key_salt), "feeds_failed", "Could not read feeds")
        .await?
        .ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?
        .folder;
    let transfer_id = {
        let manager = state.transfer_manager.read().await;
        let found = unfinished_downloads(&manager)
            .find(|t| {
                t.direction == TransferDirection::Download
                    && t.file_hash.eq_ignore_ascii_case(&ed2k)
                    && !folder.is_empty()
                    && crate::sharing::feed_downloads::folder_of(&t.id).as_deref() == Some(folder.as_str())
            })
            .map(|t| t.id.clone());
        found
    };
    if let Some(id) = transfer_id {
        crate::commands::transfers::discard_transfer(&state, id, false).await?;
    }
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    blocking(
        move || db.feed_mark_cancelled(&key_pub, &key_salt, &ed2k),
        "feeds_failed",
        "Could not update the feed",
    )
    .await?;
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt }));
    Ok(())
}

/// What starting some of a feed's downloads came to.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct DownloadsStarted {
    pub started: usize,
    pub failed: usize,
    /// They were added paused, as the setting asks.
    pub paused: bool,
    /// Why the first that failed did, as a command's error.
    pub error: Option<String>,
}

/// Start downloads of some of a feed's items, by hand. An error only when none
/// could be.
#[ember_macros::command]
pub async fn download_feed_items(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    ed2ks: Vec<String>,
) -> Result<DownloadsStarted, String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    let (feed, items) = blocking(
        move || Ok((db.feed_followed(&key_pub, &key_salt)?, db.feed_followed_items(&key_pub, &key_salt)?)),
        "feeds_failed",
        "Could not read feeds",
    )
    .await?;
    let feed = feed.ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    let wanted: std::collections::HashSet<String> = ed2ks.iter().map(|h| h.trim().to_ascii_lowercase()).collect();
    let mut result = DownloadsStarted::default();
    for item in items.into_iter().filter(|i| wanted.contains(&i.item.ed2k)) {
        match start_item_download(&app, &feed, &item.item).await {
            Ok(paused) => {
                result.started += 1;
                result.paused |= paused;
            }
            Err(error) => {
                result.failed += 1;
                result.error.get_or_insert(error);
            }
        }
    }
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt }));
    // Nothing started: say why, rather than "0 started".
    match result {
        DownloadsStarted { started: 0, error: Some(error), .. } => Err(error),
        result => Ok(result),
    }
}

/// Start one item's download, and mark it so. It
/// finishes in the feed's folder in `Feeds`, kept private (see
/// `sharing::feed_downloads`), and is streamed from the publisher first,
/// friend or not; a friend's last address is tried at once (see
/// `network::feed_direct`). Answers whether it was added paused.
async fn start_item_download(app: &crate::host::AppHandle, feed: &FollowedFeed, item: &FeedItem) -> Result<bool, String> {
    let state = app.state::<AppState>();
    let db = state.db.clone();
    let (publisher, salt, title) = (feed.publisher.clone(), feed.salt.clone(), feed.title.clone());
    let folder = blocking(
        move || {
            let on_disk = crate::sharing::feed_downloads::folders_on_disk();
            let folder = db.feed_followed_folder(&publisher, &salt, &title, &on_disk)?;
            crate::sharing::feed_downloads::set_followed(db.feed_folders()?);
            Ok(folder)
        },
        "feeds_failed",
        "Could not read feeds",
    )
    .await?
    .ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    let (key, salt) = match (hex_to32(&feed.publisher), hex_to16(&feed.salt)) {
        (Ok(key), Ok(salt)) if crate::network::ember::crypto::node_id_from_ed25519_bytes(&key).is_some() => (key, salt),
        _ => return Err(coded("feeds_not_found", "That feed could not be found")),
    };
    let friend = friend_source(&state, &feed.publisher).await;
    // Not handed over as a peer to dial over eD2K: the stream asks it first,
    // and every network is asked, the friends' path with them, if it fails.
    let friend_tcp = match &friend {
        Some((_, Some((ip, port)))) => crate::network::feed_direct::friend_tcp(ip, *port),
        _ => None,
    };
    let started = crate::commands::transfers::start_download_to(
        app.clone(),
        state.clone(),
        item.ed2k.clone(),
        item.name.clone(),
        item.size.max(0) as u64,
        String::new(),
        0,
        None,
        Some(item.blake3.clone()),
        (!item.aich.is_empty()).then(|| item.aich.clone()),
        friend.as_ref().map(|(hash, _)| hex::encode(hash)),
        None,
        Some(crate::commands::transfers::FeedStart {
            folder,
            publisher: crate::network::feed_direct::Publisher { key, salt, friend_tcp },
        }),
        false,
    )
    .await?;
    if !started.already_queued {
        // Unfollow takes the feed's downloads only after its row is gone, so
        // a download started while it ran either is seen there or sees the
        // row gone here; one left would be shown nowhere and never stopped.
        let db = state.db.clone();
        let (publisher, salt) = (feed.publisher.clone(), feed.salt.clone());
        let still_followed = tokio::task::spawn_blocking(move || db.feed_followed(&publisher, &salt))
            .await
            .ok()
            .and_then(Result::ok)
            .is_none_or(|row| row.is_some());
        if !still_followed {
            let _ = crate::commands::transfers::discard_transfer(&state, started.transfer_id.clone(), false).await;
            return Err(coded("feeds_not_found", "That feed could not be found"));
        }
    }
    let db = state.db.clone();
    let (publisher, salt, ed2k) = (feed.publisher.clone(), feed.salt.clone(), item.ed2k.clone());
    let _ = tokio::task::spawn_blocking(move || db.feed_mark_downloaded(&publisher, &salt, &ed2k)).await;
    Ok(started.paused)
}

/// How often the downloads held for their publishers are looked at.
const HOLD_POLL: Duration = Duration::from_secs(2);
/// How long a download just begun may be missing from the transfer list, or
/// still show the failure it is being revived from, before it is forgotten.
const HOLD_GRACE: Duration = Duration::from_secs(10);

/// Watch every download held for its publisher (see `network::feed_direct`),
/// however it was begun, and the moment one is let go ask every network for
/// its sources, rather than leave it to their next sweeps, the slowest of
/// which is half an hour.
fn spawn_hold_watcher(app: crate::host::AppHandle) {
    crate::host::async_runtime::spawn(async move {
        let mut tick = tokio::time::interval(HOLD_POLL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if let Some(state) = app.try_state::<AppState>() {
                watch_holds(&app, &state).await;
            }
        }
    });
}

/// How long a feed download may find no source before its publisher is
/// reached by a hole punch, past its hold and the lookup that ended it.
const ITEM_REACH_AFTER: Duration = Duration::from_secs(90);
/// How soon one publisher is punched again for its items.
const ITEM_REACH_RETRY: Duration = Duration::from_secs(10 * 60);

/// When each publisher was last punched for its items, by key.
fn item_reaches() -> &'static parking_lot::Mutex<HashMap<[u8; 32], Instant>> {
    static REACHES: std::sync::OnceLock<parking_lot::Mutex<HashMap<[u8; 32], Instant>>> = std::sync::OnceLock::new();
    REACHES.get_or_init(Default::default)
}

/// Publishers waiting for their turn to be punched for their items.
fn item_reach_waiting() -> &'static parking_lot::Mutex<std::collections::HashSet<[u8; 32]>> {
    static WAITING: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<[u8; 32]>>> =
        std::sync::OnceLock::new();
    WAITING.get_or_init(Default::default)
}

/// Whether the publisher with `key` may be punched for its items now, which
/// marks it as waiting for its turn.
fn item_reach_due(key: &[u8; 32]) -> bool {
    let recent = {
        let mut reaches = item_reaches().lock();
        reaches.retain(|_, at| at.elapsed() < ITEM_REACH_RETRY);
        reaches.contains_key(key)
    };
    !recent && item_reach_waiting().lock().insert(*key)
}

/// Reach the publisher with `key` by a hole punch, through the feed `salt`'s
/// presence, and stream every download of its feeds that has no source from
/// it (see `network::feed_direct::punched`).
async fn reach_for_items(app: crate::host::AppHandle, key: [u8; 32], salt: [u8; 16]) {
    let turn = reach_turn(false).acquire().await;
    item_reach_waiting().lock().remove(&key);
    let Ok(_turn) = turn else { return };
    // Found meanwhile, or no download of its feeds is left.
    if !crate::network::feed_direct::awaits_publisher(&key) {
        return;
    }
    item_reaches().lock().insert(key, Instant::now());
    let Some(state) = app.try_state::<AppState>() else {
        item_reaches().lock().remove(&key);
        return;
    };
    let Some(network) = reach_network(&state).await else {
        // Nothing was tried: the next tick may, once we are registered.
        item_reaches().lock().remove(&key);
        tracing::debug!("feed {}: its publisher cannot be punched for its files: we are not on the rendezvous server", hex::encode(salt));
        return;
    };
    let ctx = crate::network::feed_reach::ReachContext::new(
        network,
        state.identity.ember_hash,
        state.identity.ed25519_public_key,
        state.identity.ed25519_secret_key,
    );
    match tokio::time::timeout(REACH_MAX, crate::network::feed_reach::punch_for_items(&ctx, &key, &salt)).await {
        Ok(Ok((addr, endpoint))) => {
            tracing::info!("feed {}: reached its publisher by a hole punch for its files", hex::encode(salt));
            crate::network::feed_direct::punched(&key, addr, endpoint);
        }
        Ok(Err(e)) => tracing::info!("feed {}: could not punch through to its publisher for its files: {e}", hex::encode(salt)),
        Err(_) => tracing::info!("feed {}: punching through to its publisher for its files ran out of time", hex::encode(salt)),
    }
}

async fn watch_holds(app: &crate::host::AppHandle, state: &AppState) {
    use crate::network::feed_direct::{self, Poll};
    use TransferStatus as S;
    let watched = feed_direct::watched();
    if watched.is_empty() {
        return;
    }
    let rows: Vec<_> = {
        let manager = state.transfer_manager.read().await;
        watched
            .into_iter()
            .map(|(id, begun)| {
                let active = manager.active.contains_key(&id);
                let row = manager
                    .get_transfer(&id)
                    .map(|t| (t.transferred, t.status.clone(), t.file_hash.clone(), t.total_size, active, t.active_sources));
                (id, begun, row)
            })
            .collect()
    };
    let now = Instant::now();
    for (transfer_id, begun, row) in rows {
        let ended = row.as_ref().is_none_or(|(_, status, ..)| matches!(status, S::Completed | S::NoneNeeded | S::Failed));
        if ended {
            if now.saturating_duration_since(begun) >= HOLD_GRACE {
                feed_direct::forget(&transfer_id);
            }
            continue;
        }
        let Some((transferred, status, hash, size, active, sending)) = row else { continue };
        // Waiting for a download slot, or for room on the disk, is not the
        // publisher's to answer for.
        let counting = active && !matches!(status, S::Paused | S::Stopped | S::Insufficient);
        // Nobody sending, and its publisher placed no record the stream
        // could reach: reach the publisher by a hole punch instead. Sources
        // known but not sending, as a firewalled record's callback that never
        // comes, do not hold that off.
        if counting && sending == 0 && now.saturating_duration_since(begun) >= ITEM_REACH_AFTER {
            if let Some((key, salt)) = feed_direct::needs_publisher(&transfer_id) {
                if item_reach_due(&key) {
                    crate::host::async_runtime::spawn(reach_for_items(app.clone(), key, salt));
                }
            }
        }
        // Watched on once let go, for as long as the download lasts: its
        // publisher's stream outlives the hold, and is forgotten with it.
        if let Poll::Released(why) = feed_direct::poll(&transfer_id, transferred, counting, now) {
            tracing::info!("Feed download {transfer_id}: asking every network for sources ({why:?})");
            let Ok(file_hash) = hex_to16(&hash) else { continue };
            let (tx, _answer) = tokio::sync::oneshot::channel();
            let _ = bounded_send(
                &state.network_tx,
                NetworkCommand::FindSources { transfer_id: transfer_id.clone(), file_hash, file_size: size, tx },
            )
            .await;
        }
    }
}

/// Open the folder a followed feed's files finish in, or `Feeds` before the
/// first has been downloaded. Under the current download folder, unless its
/// files are only under an earlier one, where they finished before the
/// download folder was changed.
#[ember_macros::command(desktop)]
pub async fn open_feed_folder(state: crate::host::State<'_, AppState>, publisher: String, salt: String) -> Result<(), String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    let db = state.db.clone();
    let feed = blocking(move || db.feed_followed(&publisher, &salt), "feeds_failed", "Could not read feeds")
        .await?
        .ok_or_else(|| coded("feeds_not_found", "That feed could not be found"))?;
    let folders = state.config.read().await.settings.download_folders();
    tokio::task::spawn_blocking(move || {
        let holds_files = |root: &Path| {
            std::fs::read_dir(crate::sharing::feed_downloads::folder_dir(root, &feed.folder))
                .is_ok_and(|mut entries| entries.any(|entry| entry.is_ok_and(|entry| entry.path().is_file())))
        };
        let root = if feed.folder.is_empty() || holds_files(&folders.current) {
            folders.current.as_path()
        } else {
            folders.previous.iter().find(|root| holds_files(root)).unwrap_or(&folders.current).as_path()
        };
        let dir = if feed.folder.is_empty() {
            crate::security::filesystem::prepare_approved_subdir_like_parent(
                root,
                crate::sharing::feed_downloads::FEEDS_DIR,
                &[root.to_string_lossy().into_owned()],
            )
            .inspect(|feeds| crate::sharing::feed_downloads::mark_feeds_dir(feeds))
            .map_err(anyhow::Error::from)
        } else {
            crate::network::ed2k::transfer::prepare_feed_completed_dir(root, &feed.folder)
        }
        .map_err(|e| coded_ctx("transfers_invalid_path", "Invalid or changed download path", e))?;
        crate::security::filesystem::open_with_default_app(&dir)
            .map_err(|e| coded_ctx("transfers_open_explorer_failed", "Failed to open the folder", e))
    })
    .await
    .map_err(|e| coded_ctx("feeds_task_error", "Task error", e))?
}

/// Open the Feeds folder of the current download folder, creating it if
/// nothing has landed there yet.
#[ember_macros::command(desktop)]
pub async fn open_feed_files_folder(state: crate::host::State<'_, AppState>) -> Result<(), String> {
    let root = state.config.read().await.settings.download_folders().current;
    tokio::task::spawn_blocking(move || {
        let dir = crate::security::filesystem::prepare_approved_subdir_like_parent(
            &root,
            crate::sharing::feed_downloads::FEEDS_DIR,
            &[root.to_string_lossy().into_owned()],
        )
        .inspect(|feeds| crate::sharing::feed_downloads::mark_feeds_dir(feeds))
        .map_err(|e| coded_ctx("transfers_invalid_path", "Invalid or changed download path", e))?;
        crate::security::filesystem::open_with_default_app(&dir)
            .map_err(|e| coded_ctx("transfers_open_explorer_failed", "Failed to open the Feed Files folder", e))
    })
    .await
    .map_err(|e| coded_ctx("feeds_task_error", "Task error", e))?
}

/// Open a followed feed's file in its default app, as Transfers' Open does:
/// a type that could run something is shown in its folder instead.
#[ember_macros::command(desktop)]
pub async fn open_feed_item(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    ed2k: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let (path, declared) = feed_item_file(&state, &publisher, &salt, &ed2k).await?;
    tokio::task::spawn_blocking(move || {
        if crate::security::filesystem::passive_type_agrees(&declared, &path) {
            crate::security::filesystem::open_with_default_app(&path)
                .map_err(|e| coded_ctx("transfers_open_file_failed", "Failed to open file", e))
        } else {
            crate::security::filesystem::reveal_in_file_manager(&path).map_err(|e| {
                coded_ctx("transfers_reveal_unsafe_file_failed", "This file type was revealed instead of opened", e)
            })
        }
    })
    .await
    .map_err(|e| coded_ctx("feeds_task_error", "Task error", e))?
}

/// Show a followed feed's file in the file manager.
#[ember_macros::command(desktop)]
pub async fn show_feed_item(
    window: crate::host::WebviewWindow,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    ed2k: String,
) -> Result<(), String> {
    crate::commands::chat_window::require_main_window(&window)?;
    let (path, _) = feed_item_file(&state, &publisher, &salt, &ed2k).await?;
    tokio::task::spawn_blocking(move || {
        crate::security::filesystem::reveal_in_file_manager(&path)
            .map_err(|e| coded_ctx("transfers_open_explorer_failed", "Failed to reveal file", e))
    })
    .await
    .map_err(|e| coded_ctx("feeds_task_error", "Task error", e))?
}

/// emberd: a followed feed's file, left for the browser to save
/// (`server::saved`), found as [`open_feed_item`] finds it.
#[ember_macros::command(server)]
pub async fn save_feed_item(
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    ed2k: String,
) -> Result<String, String> {
    let (path, declared) = feed_item_file(&state, &publisher, &salt, &ed2k).await?;
    crate::server::saved::offer_file(path, &declared).await
}

/// The file a followed feed's item is on disk, where its row shows it done
/// or in the Library (see [`get_feed_items`]), checked as Transfers' and the
/// Library's Open check theirs, and the name it was declared under, for the
/// type check: its finished download's file, this feed's or the user's own;
/// a file of its name and size in the feed's folder under any download
/// folder; or the Library's copy.
async fn feed_item_file(state: &AppState, publisher: &str, salt: &str, ed2k: &str) -> Result<(PathBuf, String), String> {
    let (publisher, salt) = (hex::encode(hex_publisher(publisher)?), hex::encode(hex_salt(salt)?));
    let ed2k = hex_to16(ed2k.trim())
        .map(hex::encode)
        .map_err(|_| coded("transfers_invalid_file_hash", "Invalid file hash"))?;
    let db = state.db.clone();
    let (feed, items) = blocking(
        move || Ok((db.feed_followed(&publisher, &salt)?, db.feed_followed_items(&publisher, &salt)?)),
        "feeds_failed",
        "Could not read feeds",
    )
    .await?;
    let not_found = || coded("feeds_not_found", "That feed could not be found");
    let feed = feed.ok_or_else(not_found)?;
    let listed = ListedNames::of(items.iter().map(|i| (i.item.name.as_str(), i.item.size)));
    let FollowedItem { item, saved_as, .. } =
        items.into_iter().find(|i| i.item.ed2k.eq_ignore_ascii_case(&ed2k)).ok_or_else(not_found)?;
    let finished: Vec<Transfer> = {
        let manager = state.transfer_manager.read().await;
        manager
            .completed
            .iter()
            .filter(|t| {
                t.direction == TransferDirection::Download
                    && matches!(t.status, TransferStatus::Completed | TransferStatus::NoneNeeded)
                    && t.file_hash.eq_ignore_ascii_case(&ed2k)
                    // Another followed feed's copy is that feed's, as the row shows it.
                    && crate::sharing::feed_downloads::folder_of(&t.id).is_none_or(|folder| folder == feed.folder)
            })
            .cloned()
            .collect()
    };
    let library = state.local_index.read().await.get_by_hash(&ed2k).map(|file| (file.path.clone(), file.name.clone()));
    let (folders, shared_dirs) = {
        let config = state.config.read().await;
        (config.settings.download_folders(), crate::commands::sharing::shared_access_dirs(&config))
    };
    tokio::task::spawn_blocking(move || {
        let mut refused = None;
        let mut take = |found: std::io::Result<PathBuf>, declared: &str| match found {
            Ok(path) if path.is_file() => Some((path, declared.to_string())),
            Ok(_) => None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                refused.get_or_insert(error);
                None
            }
        };
        for transfer in &finished {
            // Not there any more, rather than refused: the next place is looked at.
            let recorded = transfer.completed_path.as_deref().filter(|path| !path.is_empty());
            if recorded.is_some_and(|path| !Path::new(path).is_file()) {
                continue;
            }
            let verified = crate::commands::transfers::verified_finished_file(transfer, &folders);
            if let Some(found) = take(verified, &transfer.file_name) {
                return Ok(found);
            }
        }
        if !feed.folder.is_empty() {
            let name = crate::security::sanitize_filename(&item.name);
            let names = item_file_names(&item.name, &saved_as);
            let size = u64::try_from(item.size).unwrap_or(u64::MAX);
            for root in std::iter::once(&folders.current).chain(&folders.previous) {
                let dir = crate::sharing::feed_downloads::folder_dir(root, &feed.folder);
                let old = saved_as.is_empty().then(|| end_cut_file(&dir, &name, size, &listed, false)).flatten();
                for path in names.iter().map(|name| dir.join(name)).chain(old) {
                    if !std::fs::metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() == size) {
                        continue;
                    }
                    let verified = crate::security::filesystem::verify_recorded_file_nested(
                        &path,
                        &folders.roots(),
                        crate::sharing::feed_downloads::FEEDS_DIR,
                        1,
                    );
                    if let Some(found) = take(verified, &item.name) {
                        return Ok(found);
                    }
                }
            }
        }
        if let Some((path, name)) = library.filter(|(path, _)| Path::new(path).is_file()) {
            let verified = crate::security::filesystem::verify_existing_path(Path::new(&path), &shared_dirs);
            if let Some(found) = take(verified, &name) {
                return Ok(found);
            }
        }
        Err(match refused {
            Some(error) => coded_ctx("transfers_invalid_path", "Invalid or changed download path", error),
            None => coded("feeds_item_not_on_disk", "That file is no longer on disk"),
        })
    })
    .await
    .map_err(|e| coded_ctx("feeds_task_error", "Task error", e))?
}

/// What a feed downloaded into its own folder in any download folder: each
/// file of `items`, those Ember downloaded for it, there by its name and
/// size, verified as [`feed_item_file`]
/// verifies one, as spelled and as resolved. The user's own downloads of the
/// same files, and the Library's copies elsewhere, are never among them.
/// Blocking. `recorded` are where the feed's finished downloads say they
/// landed, which finds one saved under another name, as the second of two
/// items of one name is, or one the publisher has since renamed; each is
/// held to the same folder. `listed` is all the feed lists, downloaded or not.
fn feed_files_to_delete(
    folders: &DownloadFolders,
    folder: &str,
    items: &[FeedItem],
    listed: &ListedNames,
    recorded: &[PathBuf],
) -> Vec<(PathBuf, PathBuf)> {
    let mut found: Vec<(PathBuf, PathBuf)> = Vec::new();
    if folder.is_empty() {
        return found;
    }
    let roots = folders.roots();
    // Resolved, the file must still sit directly in `Feeds/<folder>`: one
    // reached through a link out of it is not this feed's.
    let in_folder = |resolved: &Path| {
        use crate::security::filesystem::is_landing_dir;
        let parent = resolved.parent();
        parent.is_some_and(|dir| is_landing_dir(dir, folder))
            && parent.and_then(Path::parent).is_some_and(|dir| is_landing_dir(dir, crate::sharing::feed_downloads::FEEDS_DIR))
    };
    // Each candidate with the size it must have, if one is known.
    let mut candidates: Vec<(PathBuf, Option<u64>)> = Vec::new();
    for root in std::iter::once(&folders.current).chain(&folders.previous) {
        let dir = crate::sharing::feed_downloads::folder_dir(root, folder);
        for item in items {
            let name = crate::security::sanitize_filename(&item.name);
            let tagged = crate::sharing::name_tag::completed_download_name(&name);
            let size = u64::try_from(item.size).unwrap_or(u64::MAX);
            candidates.extend([&name, &tagged].into_iter().map(|name| (dir.join(name), Some(size))));
            candidates.extend(end_cut_file(&dir, &name, size, listed, true).map(|path| (path, Some(size))));
        }
    }
    candidates.extend(recorded.iter().map(|path| (path.clone(), None)));
    for (path, size) in candidates {
        if !std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file() && size.is_none_or(|size| meta.len() == size)) {
            continue;
        }
        let Ok(resolved) = crate::security::filesystem::verify_recorded_file_nested(
            &path,
            &roots,
            crate::sharing::feed_downloads::FEEDS_DIR,
            1,
        ) else {
            continue;
        };
        if in_folder(&resolved) && !found.iter().any(|(_, at)| *at == resolved) {
            found.push((path, resolved));
        }
    }
    found
}

/// Delete what [`feed_files_to_delete`] finds the Library's way: to the Recycle
/// Bin unless the user chose to delete for good, and out of the Library when
/// it is there. Each feed folder left empty goes too. How many were deleted
/// and how many were kept, as when the user declined deleting one for good,
/// which stops the rest. `saved` are the files known by the name each was saved
/// under, with its size; `items`, those that are not.
async fn delete_feed_folder_files(
    app: &crate::host::AppHandle,
    state: &AppState,
    folder: String,
    items: Vec<FeedItem>,
    listed: ListedNames,
    saved: Vec<(String, i64)>,
) -> (usize, usize) {
    let (folders, permanently) = {
        let config = state.config.read().await;
        (config.settings.download_folders(), config.settings.delete_permanently)
    };
    let roots = folders.roots();
    // Where this feed's finished downloads landed, by their own record.
    let recorded: Vec<PathBuf> = {
        let manager = state.transfer_manager.read().await;
        manager
            .completed
            .iter()
            .filter(|t| crate::sharing::feed_downloads::folder_of(&t.id).as_deref() == Some(folder.as_str()))
            .filter_map(|t| t.completed_path.as_deref().filter(|path| !path.is_empty()).map(PathBuf::from))
            .collect()
    };
    let (scan_folders, scan_folder) = (folders.clone(), folder.clone());
    let files = match tokio::task::spawn_blocking(move || {
        let mut recorded = recorded;
        for root in std::iter::once(&scan_folders.current).chain(&scan_folders.previous) {
            let dir = crate::sharing::feed_downloads::folder_dir(root, &scan_folder);
            recorded.extend(saved.iter().filter(|_| !scan_folder.is_empty()).filter_map(|(name, size)| {
                let path = dir.join(crate::security::sanitize_filename(name));
                let there = std::fs::symlink_metadata(&path).is_ok_and(|meta| i64::try_from(meta.len()) == Ok(*size));
                (!name.is_empty() && there).then_some(path)
            }));
        }
        feed_files_to_delete(&scan_folders, &scan_folder, &items, &listed, &recorded)
    })
    .await
    {
        Ok(files) => files,
        Err(e) => {
            tracing::warn!("Unfollow: could not look for the feed's files to delete: {e}");
            Vec::new()
        }
    };
    let total = files.len();
    let mut deleted = 0usize;
    for (spelled, resolved) in files {
        let mut indexed = None;
        for path in [&spelled, &resolved] {
            let path = path.to_string_lossy().into_owned();
            if crate::commands::sharing::indexed_library_entry(state, &path).await.is_some() {
                indexed = Some(path);
                break;
            }
        }
        let result = match indexed {
            Some(path) => crate::commands::sharing::delete_indexed_library_file(app, state, &path).await.map(|_| ()),
            None => {
                let at = resolved.clone();
                match tokio::task::spawn_blocking(move || crate::security::filesystem::object_identity(&at)).await {
                    Ok(Ok(identity)) => {
                        crate::commands::sharing::recycle_library_file(app, &resolved, &roots, &identity, permanently)
                            .await
                    }
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            }
        };
        match result {
            Ok(()) => deleted += 1,
            Err(e) if crate::commands::sharing::delete_was_declined(&e) => break,
            Err(e) => tracing::warn!("Unfollow: could not delete {}: {e}", spelled.display()),
        }
    }
    let _ = tokio::task::spawn_blocking(move || {
        for root in std::iter::once(&folders.current).chain(&folders.previous) {
            // Only an empty folder is removed.
            let _ = std::fs::remove_dir(crate::sharing::feed_downloads::folder_dir(root, &folder));
        }
    })
    .await;
    (deleted, total - deleted)
}

/// What unfollowing a feed did with its downloaded files, when asked to
/// delete them.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct UnfollowResult {
    pub deleted: usize,
    /// Found and not deleted: declined, or refused by the filesystem.
    pub kept: usize,
}

/// The files Ember downloaded for the feed that are in its folder, for it to
/// know them again if it is followed again: those of `rows`, and of `earlier`,
/// remembered from when it was followed before and not listed since. And whether
/// every download folder could be looked in: with one on a drive unplugged, a
/// file not found is taken to be there. Blocking.
fn files_left(folders: &DownloadFolders, folder: &str, rows: &[FollowedItem], earlier: &[LeftFile]) -> (Vec<LeftFile>, bool) {
    if folder.is_empty() {
        return (Vec::new(), true);
    }
    let roots = || std::iter::once(&folders.current).chain(&folders.previous);
    let all_seen = roots().all(|root| crate::storage::part_folders::folder_reachable(root));
    // By the names on disk, which another file system may tell apart by case.
    let mut there: HashMap<String, Vec<(String, i64)>> = HashMap::new();
    for root in roots() {
        let entries = std::fs::read_dir(crate::sharing::feed_downloads::folder_dir(root, folder));
        for entry in entries.into_iter().flatten().flatten() {
            let (Ok(meta), Ok(name)) = (entry.metadata(), entry.file_name().into_string()) else { continue };
            if meta.is_file() {
                let size = i64::try_from(meta.len()).unwrap_or(i64::MAX);
                there.entry(file_name_key(&name)).or_default().push((name, size));
            }
        }
    }
    let find = |name: &str, size: i64| {
        let found = there.get(&file_name_key(name))?.iter().find(|(_, len)| *len == size);
        found.map(|(name, _)| name.clone())
    };
    let listed = ListedNames::of(rows.iter().map(|row| (row.item.name.as_str(), row.item.size)));
    // Saved when long names were cut at their end.
    let find_cut = |row: &FollowedItem| {
        let size = u64::try_from(row.item.size).ok().filter(|_| row.saved_as.is_empty())?;
        let key = file_name_key(&crate::security::sanitize_filename(&row.item.name));
        there
            .iter()
            .filter(|(found, _)| listed.is_old_name(&key, size, found, true))
            .find_map(|(found, _)| find(found, row.item.size))
    };
    let of_rows = rows.iter().filter(|row| row.downloaded && !row.cancelled).filter_map(|row| {
        let size = row.item.size;
        let found = item_file_names(&row.item.name, &row.saved_as)
            .iter()
            .find_map(|name| find(name, size))
            .or_else(|| find_cut(row));
        let saved_as = found.or_else(|| (!all_seen).then(|| row.saved_as.clone()))?;
        Some(LeftFile { ed2k: row.item.ed2k.clone(), saved_as, size })
    });
    let unlisted = earlier.iter().filter(|file| !rows.iter().any(|row| row.item.ed2k == file.ed2k));
    let of_earlier = unlisted.filter_map(|file| {
        let saved_as = find(&file.saved_as, file.size).or_else(|| (!all_seen).then(|| file.saved_as.clone()))?;
        Some(LeftFile { saved_as, ..file.clone() })
    });
    (of_rows.chain(of_earlier).collect(), all_seen)
}

/// Stop following a feed: its list stops being served and is deleted, and
/// its items are forgotten. Downloaded files stay unless `delete_files`,
/// when those in the feed's own folder go too.
#[ember_macros::command]
pub async fn unfollow_feed(
    app: crate::host::AppHandle,
    state: crate::host::State<'_, AppState>,
    publisher: String,
    salt: String,
    delete_files: Option<bool>,
) -> Result<UnfollowResult, String> {
    let (publisher, salt) = (hex::encode(hex_publisher(&publisher)?), hex::encode(hex_salt(&salt)?));
    let followed = followed_lock().lock().await;
    for id in fetches_for(&publisher, &salt) {
        cancel_fetch(&state, &id).await;
    }
    let key = (publisher.clone(), salt.clone());
    push_gates().lock().remove(&key);
    missed_lookups().lock().remove(&key);
    gave_up().lock().remove(&key);
    unsourced().lock().remove(&key);
    too_large().lock().remove(&key);
    needs_newer().lock().remove(&key);
    listing_fallbacks().lock().remove(&key);
    auto_retry_last().lock().remove(&key);
    library_answers().lock().remove(&key);
    // Its last reach of the publisher, which would hold a follow again off
    // reaching it for the rest of the cooldown.
    reaching().lock().1.remove(&key);
    let dir = feeds_dir(&app);
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    let delete_files = delete_files.unwrap_or(false);
    let folders = state.config.read().await.settings.download_folders();
    let (released, folder, shared, sharing, items, listed, saved, all_seen) = blocking(
        move || {
            let mut released = None;
            let mut folder = String::new();
            let mut shared = false;
            if let Some(feed) = db.feed_followed(&key_pub, &key_salt)? {
                if let Ok(hash) = hex_to16(&feed.held_ed2k) {
                    released = release_list(&hash, &followed_owner(&key_pub, &key_salt));
                }
                folder = feed.folder;
                shared = feed.share_files;
            }
            // Read before they are forgotten: what the files Ember downloaded
            // for the feed are named. One never started here is left alone,
            // whatever file of its name and size is in the folder.
            let rows = db.feed_followed_items(&key_pub, &key_salt)?;
            let earlier = db.feed_left_files(&key_pub, &key_salt)?;
            let (left, all_seen) = files_left(&folders, &folder, &rows, &earlier);
            // With the files to go too, until they have.
            db.feed_remember_left(&key_pub, &key_salt, &left, !all_seen)?;
            let (mut items, mut listed, mut saved) = (Vec::new(), ListedNames::default(), Vec::new());
            if delete_files {
                listed = ListedNames::of(rows.iter().map(|row| (row.item.name.as_str(), row.item.size)));
                saved.extend(
                    earlier
                        .into_iter()
                        .filter(|file| !rows.iter().any(|row| row.item.ed2k == file.ed2k))
                        .map(|file| (file.saved_as, file.size)),
                );
                for row in rows.into_iter().filter(|row| row.downloaded) {
                    if row.saved_as.is_empty() {
                        items.push(row.item);
                    } else {
                        saved.push((row.saved_as, row.item.size));
                    }
                }
            }
            remove_followed_files(&dir, &key_pub, &key_salt, None);
            db.feed_unfollow(&key_pub, &key_salt)?;
            feed_files::set_followed_announced(&followed_owner(&key_pub, &key_salt), false);
            crate::sharing::feed_downloads::set_followed(db.feed_folders()?);
            Ok((released, folder, shared, db.feed_sharing_folders()?, items, listed, saved, all_seen))
        },
        "feeds_failed",
        "Could not unfollow the feed",
    )
    .await?;
    drop(followed);
    withdraw_lists(&state, released).await;
    // Its files stop being shared with it, but where the user shares them too.
    if shared {
        crate::sharing::feed_downloads::set_sharing(sharing);
        crate::sharing::feed_shares::reconcile(&app, std::slice::from_ref(&folder)).await;
    }
    // Its unfinished downloads go with it: they are shown nowhere but the
    // feed's page, so left running they could be neither seen nor stopped.
    // What finished stays in its folder.
    if !folder.is_empty() {
        let unfinished: Vec<String> = {
            let manager = state.transfer_manager.read().await;
            unfinished_downloads(&manager)
                .filter(|t| crate::sharing::feed_downloads::folder_of(&t.id).as_deref() == Some(folder.as_str()))
                .map(|t| t.id.clone())
                .collect()
        };
        for id in unfinished {
            if let Err(e) = crate::commands::transfers::discard_transfer(&state, id.clone(), false).await {
                tracing::warn!("Unfollow: could not cancel feed download {id}: {e}");
            }
        }
    }
    let mut result = UnfollowResult::default();
    if delete_files && !folder.is_empty() {
        let (deleted, kept) = delete_feed_folder_files(&app, &state, folder, items, listed, saved).await;
        tracing::info!("Unfollow: deleted {deleted} of the feed's files, kept {kept}");
        // Nothing of it is left to remember, unless a drive not there has some.
        if kept == 0 && all_seen {
            let (db, key_pub, key_salt) = (state.db.clone(), publisher.clone(), salt.clone());
            let _ = tokio::task::spawn_blocking(move || {
                // Followed again already: what it was given back stands.
                if db.feed_followed(&key_pub, &key_salt)?.is_none() {
                    db.feed_remember_left(&key_pub, &key_salt, &[], false)?;
                    crate::sharing::feed_downloads::set_followed(db.feed_folders()?);
                }
                anyhow::Ok(())
            })
            .await;
        }
        result = UnfollowResult { deleted, kept };
    }
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt }));
    Ok(result)
}

// ── Heads and lists ────────────────────────────────────────────────────────

/// What a lookup of a followed feed came to, for "Check now" to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupOutcome {
    /// A newer head was found and taken up; its list is being fetched.
    Updated,
    /// The head found is the one held.
    Unchanged,
    /// Nodes answered, and none holds the feed.
    NotFound,
    /// No node answered, or too few in time to say.
    Unreachable,
    /// The newest head names a list larger than Ember takes.
    TooLarge,
    /// A lookup of it was running already.
    Busy,
    /// The head found, or the one held, is a tombstone: its publisher
    /// deleted it.
    Deleted,
    /// Its publisher's newest head is of a version only a newer Ember reads.
    NeedsNewer,
}

/// Look up a followed feed's head and take up a newer one, starting the
/// fetch of its list. `asked` when the user is waiting on it.
async fn look_up_head(
    app: &crate::host::AppHandle,
    state: &AppState,
    publisher: &str,
    salt: &str,
    asked: bool,
) -> LookupOutcome {
    let (Ok(publisher_key), Ok(salt_bytes)) = (hex_to32(publisher), hex_to16(salt)) else {
        return LookupOutcome::NotFound;
    };
    // One lookup of a feed at a time: a tick's and the user's "Check now".
    let looking_at = (publisher.to_string(), salt.to_string());
    if !looking().lock().insert(looking_at.clone()) {
        return LookupOutcome::Busy;
    }
    let key = feed_key(&publisher_key, &salt_bytes);
    let looked = LookedAt(looking_at.clone());
    let (deleted, held_sequence) = held_head(state, publisher, salt).await;
    let found = find_raw_key_as(state, key, Some(publisher_key), RawLookup::Settling, LOOKUP_TIMEOUT_MS, asked)
        .await
        .unwrap_or_default();
    let mut responded = found.responded;
    let mut best = newest_head(&found.blobs, &publisher_key, &salt_bytes);
    let later = newest_later_version_head(&found.blobs, &publisher_key, &salt_bytes);
    // Whether the feed's own key was read: the nodes nearest it answered, or a
    // newer head than the one held was there. One out of time with nothing
    // newer has not been, as a node still to be heard may hold one, and its
    // listing being read does not say so.
    let news = best.as_ref().is_some_and(|head| head.sequence > held_sequence)
        || later.is_some_and(|sequence| sequence > held_sequence);
    let checked = news || (found.finished && found.responded > 0);
    let cut_short = best.is_some() && !checked;
    // The feed's listing in a version only a later build reads, found by the
    // fallback below when nothing readable is.
    let mut later_listed = false;
    // Whether the listing was read this time. Only it says whether a feed
    // gone from its own key is too large or needs a newer Ember, so a lookup
    // between two reads of it leaves what the last one said.
    let mut listing_read = false;
    let now = chrono::Utc::now().timestamp();
    // A listed feed's listing carries its head, signed alike, and lives
    // under another key: found there when its own key's storers are gone.
    // Not for a deleted feed: no listing carries a head newer than its
    // tombstone, and once that lapses its key gives nothing on every lookup.
    if best.is_none() && !deleted && listing_fallback_due(&looking_at, now) {
        let shard = feed_index_key(feed_index_shard(&publisher_key, &salt_bytes));
        let listed = find_raw_key_as(state, shard, Some(publisher_key), RawLookup::Index, LOOKUP_TIMEOUT_MS, asked).await;
        if let Ok(listed) = listed {
            responded = responded.max(listed.responded);
            best = newest_listed_head(&listed.blobs, &publisher_key, &salt_bytes);
            later_listed = best.is_none() && listed_in_later_version(&listed.blobs, &publisher_key, &salt_bytes);
            listing_read = best.is_some() || later_listed || (listed.finished && listed.responded > 0);
            if best.is_some() {
                tracing::info!("feed {salt}: its head was not at its key; taken from its Discover listing");
            }
        }
    }
    let too_large = best.as_ref().is_some_and(|head| head.list_size > MAX_LIST_BYTES);
    // A later listing says no sequence this build can read, so it counts
    // only where nothing readable was found.
    let newer = later_listed
        || later.is_some_and(|sequence| {
            sequence > held_sequence && best.as_ref().is_none_or(|head| sequence > head.sequence)
        });
    if newer {
        tracing::info!("feed {salt}: its newest head is of a version only a newer Ember reads");
    }
    {
        // Unfollowed while the lookup was out: what it found is noted for
        // nobody, and would be kept until the app closes. Under the lock, so
        // an unfollow cannot clear the feed's state between this check and
        // the notes.
        let _followed = followed_lock().lock().await;
        if !still_followed(state, publisher, salt).await {
            listing_fallbacks().lock().remove(&looking_at);
            return LookupOutcome::NotFound;
        }
        // A lookup that did not read the feed's key says nothing about its
        // head: it is not a check, and is tried again sooner than the next one
        // would be.
        if checked {
            missed_lookups().lock().remove(&looking_at);
        } else {
            missed_lookups().lock().insert(looking_at.clone(), now);
        }
        let settled = best.is_some() || later.is_some() || listing_read || deleted;
        if responded > 0 && settled {
            set_too_large(&looking_at, too_large);
            set_needs_newer(&looking_at, newer);
        }
    }
    let newer = newer || needs_newer().lock().contains(&looking_at);
    if checked {
        let db = state.db.clone();
        let (key_pub, key_salt) = looking_at.clone();
        let _ = tokio::task::spawn_blocking(move || db.feed_checked(&key_pub, &key_salt, now)).await;
    }
    drop(looked);
    if best.is_some() || later.is_some() || later_listed {
        note_seen(state, publisher, salt, now).await;
    }
    let outcome = match best {
        Some(_) if too_large => {
            tracing::info!("feed {salt}: its list is larger than {MAX_LIST_BYTES} bytes; not fetched");
            LookupOutcome::TooLarge
        }
        Some(head) => {
            let tombstone = head.deleted;
            let taken = take_head(app, state, publisher, salt, head).await;
            if taken && !tombstone {
                LookupOutcome::Updated
            } else if tombstone || deleted {
                LookupOutcome::Deleted
            } else if cut_short {
                LookupOutcome::Unreachable
            } else {
                LookupOutcome::Unchanged
            }
        }
        None if !checked && !deleted => LookupOutcome::Unreachable,
        None if responded == 0 => LookupOutcome::Unreachable,
        None if deleted => LookupOutcome::Deleted,
        None => LookupOutcome::NotFound,
    };
    match outcome {
        LookupOutcome::Unchanged | LookupOutcome::NotFound if newer => LookupOutcome::NeedsNewer,
        outcome => outcome,
    }
}

/// Whether the head held for the feed is a tombstone. A read that fails
/// counts as not: the lookup then goes on as for any feed. With the held
/// head's sequence, 0 when there is none or the read fails.
async fn held_head(state: &AppState, publisher: &str, salt: &str) -> (bool, u64) {
    let (db, publisher, salt) = (state.db.clone(), publisher.to_string(), salt.to_string());
    match tokio::task::spawn_blocking(move || db.feed_followed(&publisher, &salt)).await {
        Ok(Ok(Some(feed))) => (feed.deleted, u64::try_from(feed.sequence).unwrap_or(0)),
        _ => (false, 0),
    }
}

/// Whether the feed is still followed. A read that fails counts as
/// followed: it is no reason to refuse "Check now", or to drop what a lookup
/// found.
async fn still_followed(state: &AppState, publisher: &str, salt: &str) -> bool {
    let (db, publisher, salt) = (state.db.clone(), publisher.to_string(), salt.to_string());
    !matches!(tokio::task::spawn_blocking(move || db.feed_followed(&publisher, &salt)).await, Ok(Ok(None)))
}

/// A head of the feed was found, so it is still published (see
/// `FollowedFeed::seen_at`).
async fn note_seen(state: &AppState, publisher: &str, salt: &str, now: i64) {
    let (db, publisher, salt) = (state.db.clone(), publisher.to_string(), salt.to_string());
    let _ = tokio::task::spawn_blocking(move || db.feed_seen(&publisher, &salt, now)).await;
}

/// Feeds whose newest head names a list larger than Ember takes.
fn too_large() -> &'static parking_lot::Mutex<std::collections::HashSet<(String, String)>> {
    static TOO_LARGE: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<(String, String)>>> =
        std::sync::OnceLock::new();
    TOO_LARGE.get_or_init(Default::default)
}

fn set_too_large(key: &(String, String), is: bool) {
    let mut set = too_large().lock();
    if is {
        set.insert(key.clone());
    } else {
        set.remove(key);
    }
}

/// Feeds whose publisher's newest head is of a version only a newer Ember
/// reads.
fn needs_newer() -> &'static parking_lot::Mutex<std::collections::HashSet<(String, String)>> {
    static NEEDS_NEWER: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<(String, String)>>> =
        std::sync::OnceLock::new();
    NEEDS_NEWER.get_or_init(Default::default)
}

fn set_needs_newer(key: &(String, String), is: bool) {
    let mut set = needs_newer().lock();
    if is {
        set.insert(key.clone());
    } else {
        set.remove(key);
    }
}

/// When each feed's own key last gave nothing and its index shard was read.
fn listing_fallbacks() -> &'static parking_lot::Mutex<HashMap<(String, String), i64>> {
    static LAST: std::sync::OnceLock<parking_lot::Mutex<HashMap<(String, String), i64>>> = std::sync::OnceLock::new();
    LAST.get_or_init(Default::default)
}

/// Whether a lookup of the feed `key` whose own key gave nothing may read its
/// index shard now, at most every [`LISTING_FALLBACK_SECS`]; noted as read.
fn listing_fallback_due(key: &(String, String), now: i64) -> bool {
    let mut last = listing_fallbacks().lock();
    if last.get(key).is_some_and(|at| !elapsed(now, *at, LISTING_FALLBACK_SECS)) {
        return false;
    }
    last.insert(key.clone(), now);
    true
}

/// The newest head among `blobs` that a listing of this feed by its
/// publisher carries, unless the newest listing withdraws it. Of any size.
fn newest_listed_head(blobs: &[Vec<u8>], publisher: &[u8; 32], salt: &FeedSalt) -> Option<FeedHead> {
    blobs
        .iter()
        .filter_map(|blob| SignedRecord::from_value_blob(blob))
        .filter(|record| record.publisher_key == *publisher && record.feed_listing_store_ok())
        .filter_map(|record| record.feed_listing().map(|listing| (record.timestamp, listing)))
        .filter(|(_, (found_salt, _, _))| found_salt == salt)
        .max_by_key(|(at, _)| *at)
        .and_then(|(_, (_, head, withdrawn))| (!withdrawn).then_some(head))
}

/// When a followed feed was last looked for, whether or not the lookup read
/// its key.
fn last_looked(feed: &FollowedFeed) -> i64 {
    let missed = missed_lookups().lock().get(&(feed.publisher.clone(), feed.salt.clone())).copied();
    missed.map_or(feed.checked_at, |at| at.max(feed.checked_at))
}

/// When a followed feed's last lookup did not read its key: no node answered,
/// or it ran out of time with nothing found.
fn missed_lookups() -> &'static parking_lot::Mutex<HashMap<(String, String), i64>> {
    static MISSED: std::sync::OnceLock<parking_lot::Mutex<HashMap<(String, String), i64>>> = std::sync::OnceLock::new();
    MISSED.get_or_init(Default::default)
}

/// Feeds whose head is being looked up now.
fn looking() -> &'static parking_lot::Mutex<std::collections::HashSet<(String, String)>> {
    static LOOKING: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<(String, String)>>> =
        std::sync::OnceLock::new();
    LOOKING.get_or_init(Default::default)
}

/// Takes a feed out of [`looking`] however its lookup ends.
struct LookedAt((String, String));

impl Drop for LookedAt {
    fn drop(&mut self) {
        looking().lock().remove(&self.0);
    }
}

/// A head a friend pushed: taken like a looked-up one, if the friend who sent
/// it signed it, the feed is followed and the head is newer than the one
/// held. At most one per feed per [`PUSHED_HEAD_INTERVAL`]: a friend
/// pushing head after head would otherwise start and give up a fetch for
/// each.
async fn on_pushed_head(app: &crate::host::AppHandle, state: &AppState, from: [u8; 32], blob: Vec<u8>) {
    let Some(record) = SignedRecord::from_value_blob(&blob) else {
        return;
    };
    if record.record_type != crate::network::ember::dht::publish::RECORD_TYPE_FEED || record.publisher_key != from {
        return;
    }
    // Which of their feeds it is, of those followed: a head names its feed
    // by the salt's locator, and only a follower has the salt.
    let (db, key_pub) = (state.db.clone(), hex::encode(from));
    let followed = tokio::task::spawn_blocking(move || db.feeds_followed())
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
        .into_iter()
        .filter(|feed| feed.publisher == key_pub)
        .find_map(|feed| {
            let salt = hex_to16(&feed.salt).ok()?;
            (crate::network::ember::feed::feed_locator(&salt) == record.file_hash).then_some((salt, feed.sequence))
        });
    let Some((salt, held)) = followed else {
        return;
    };
    let Some(head) = best_head(&[blob], &from, &salt) else {
        return;
    };
    let (publisher, salt) = (hex::encode(from), hex::encode(salt));
    note_seen(state, &publisher, &salt, chrono::Utc::now().timestamp()).await;
    if head.sequence.min(i64::MAX as u64) as i64 <= held {
        return;
    }
    let key = (publisher, salt);
    let take = gate_pushed_head(&mut push_gates().lock(), key.clone(), head, Instant::now());
    if let Some(head) = take {
        // A head the friend's build wrote in a version this one reads, newer
        // than any held: a newer Ember is not what it needs.
        if take_head(app, state, &key.0, &key.1, head).await {
            set_needs_newer(&key, false);
        }
    }
}

/// Each followed feed's pushed heads: when the next may be taken, and the
/// newest pushed before then.
#[derive(Debug, Default)]
struct PushGate {
    next: Option<Instant>,
    pending: Option<FeedHead>,
}

type PushGates = HashMap<(String, String), PushGate>;

fn push_gates() -> &'static parking_lot::Mutex<PushGates> {
    static GATES: std::sync::OnceLock<parking_lot::Mutex<PushGates>> = std::sync::OnceLock::new();
    GATES.get_or_init(Default::default)
}

/// The head to take now of one pushed at `now` for feed `key`, if its gate
/// is open: the newer of it and any kept. Otherwise it is kept, if newer
/// than the one kept, for [`due_pushed_heads`].
fn gate_pushed_head(gates: &mut PushGates, key: (String, String), head: FeedHead, now: Instant) -> Option<FeedHead> {
    let gate = gates.entry(key).or_default();
    let newest = match gate.pending.take() {
        Some(kept) if kept.sequence > head.sequence => kept,
        _ => head,
    };
    if gate.next.is_none_or(|next| now >= next) {
        gate.next = Some(now + PUSHED_HEAD_INTERVAL);
        return Some(newest);
    }
    gate.pending = Some(newest);
    None
}

/// The kept heads whose gates have opened by `now`, to take up. A gate open
/// with nothing kept is forgotten.
fn due_pushed_heads(gates: &mut PushGates, now: Instant) -> Vec<((String, String), FeedHead)> {
    let mut due = Vec::new();
    gates.retain(|key, gate| {
        if gate.next.is_some_and(|next| now < next) {
            return true;
        }
        let Some(head) = gate.pending.take() else {
            return false;
        };
        gate.next = Some(now + PUSHED_HEAD_INTERVAL);
        due.push((key.clone(), head));
        true
    });
    due
}

/// Held while a followed feed's row, list files, fetches and hidden share
/// change together: by unfollowing, by taking up a head or a list, and by
/// starting a fetch; and while a lookup notes what it found. Unfollowing between a list's being recorded and its
/// being served would otherwise leave it served from a deleted file.
/// Never held across a lookup or auto-download.
fn followed_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &LOCK
}

/// Take up `head` if newer than the one held, and fetch its list. Whether
/// it was newer.
async fn take_head(app: &crate::host::AppHandle, state: &AppState, publisher: &str, salt: &str, head: FeedHead) -> bool {
    let followed = followed_lock().lock().await;
    let now = chrono::Utc::now().timestamp();
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.to_string(), salt.to_string());
    // The publisher's own words, shown in the app and in notifications: no
    // controls, no bidi overrides.
    let taken = TakenHead {
        sequence: head.sequence.min(i64::MAX as u64) as i64,
        title: clip(&crate::security::sanitize_remote_text(&head.title, 1024), FEED_TITLE_MAX),
        description: clip(&crate::security::sanitize_remote_text(&head.description, 4096), FEED_DESCRIPTION_MAX),
        list_ed2k: hex::encode(head.list_ed2k_hash),
        list_blake3: hex::encode(head.list_blake3),
        list_size: head.list_size.min(i64::MAX as u64) as i64,
        item_count: i64::from(head.item_count),
        total_size: head.total_size.min(i64::MAX as u64) as i64,
        deleted: head.deleted,
    };
    let taken = tokio::task::spawn_blocking(move || db.feed_take_head(&key_pub, &key_salt, &taken, now).unwrap_or(false))
        .await
        .unwrap_or(false);
    if !taken {
        return false;
    }
    if head.deleted {
        // Nothing newer will come: a list still on its way is not wanted,
        // and what is held stays as it is.
        for id in fetches_for(publisher, salt) {
            cancel_fetch(state, &id).await;
        }
        drop(followed);
        tracing::info!("feed {salt}: its publisher deleted it");
        let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt, "deleted": true }));
        return true;
    }
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": publisher, "salt": salt }));
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.to_string(), salt.to_string());
    let list = match tokio::task::spawn_blocking(move || db.feed_followed(&key_pub, &key_salt)).await {
        Ok(Ok(Some(feed))) => start_fetch(app, state, &feed).await,
        _ => None,
    };
    drop(followed);
    if let Some(list) = list {
        after_list(app, state, list).await;
    }
    true
}

/// Fetch the list a followed feed's head names, if it is owed one: none
/// held for this head, not broken, and not resting after a fetch gave up.
async fn fetch_owed(app: &crate::host::AppHandle, state: &AppState, publisher: &str, salt: &str, now: i64) {
    let resting = gave_up()
        .lock()
        .get(&(publisher.to_string(), salt.to_string()))
        .is_some_and(|at| !elapsed(now, *at, FETCH_RETRY_SECS));
    if resting {
        return;
    }
    let followed = followed_lock().lock().await;
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.to_string(), salt.to_string());
    let list = match tokio::task::spawn_blocking(move || db.feed_followed(&key_pub, &key_salt)).await {
        Ok(Ok(Some(feed))) if list_owed(&feed) => start_fetch(app, state, &feed).await,
        _ => None,
    };
    drop(followed);
    if let Some(list) = list {
        after_list(app, state, list).await;
    }
}

/// Whether `feed` is owed the list its head names: none held for it, not
/// broken, and not deleted, which names no list.
fn list_owed(feed: &FollowedFeed) -> bool {
    feed.sequence > 0 && feed.list_sequence != feed.sequence && feed.state != "broken" && !feed.deleted
}

/// The newest valid head among `blobs`, by its publisher for this feed.
fn best_head(blobs: &[Vec<u8>], publisher: &[u8; 32], salt: &FeedSalt) -> Option<FeedHead> {
    heads(blobs, publisher, salt).filter(|head| head.list_size <= MAX_LIST_BYTES).max_by_key(|head| head.sequence)
}

/// The newest valid head among `blobs`, by its publisher for this feed, of
/// any size: a lookup says when it is too large rather than taking an older.
fn newest_head(blobs: &[Vec<u8>], publisher: &[u8; 32], salt: &FeedSalt) -> Option<FeedHead> {
    heads(blobs, publisher, salt).max_by_key(|head| head.sequence)
}

/// The sequence of the newest head among `blobs` its publisher signed in a
/// version only a later build reads.
fn newest_later_version_head(blobs: &[Vec<u8>], publisher: &[u8; 32], salt: &FeedSalt) -> Option<u64> {
    blobs
        .iter()
        .filter_map(|blob| SignedRecord::from_value_blob(blob))
        .filter(|record| record.publisher_key == *publisher && record.feed_store_ok())
        .filter_map(|record| record.feed_head_of_later_version(salt))
        .max()
}

/// Whether `blobs`, an index shard's, hold a listing of the feed `salt` its
/// publisher signed in a version only a later build reads.
fn listed_in_later_version(blobs: &[Vec<u8>], publisher: &[u8; 32], salt: &FeedSalt) -> bool {
    blobs
        .iter()
        .filter_map(|blob| SignedRecord::from_value_blob(blob))
        .any(|record| {
            record.publisher_key == *publisher
                && record.file_hash == *salt
                && record.feed_listing_store_ok()
                && record.feed_listing_of_later_version()
        })
}

fn heads<'a>(blobs: &'a [Vec<u8>], publisher: &'a [u8; 32], salt: &'a FeedSalt) -> impl Iterator<Item = FeedHead> + 'a {
    blobs
        .iter()
        .filter_map(|blob| SignedRecord::from_value_blob(blob))
        .filter(move |record| record.publisher_key == *publisher && record.feed_store_ok())
        .filter_map(move |record| record.feed_head(salt))
}

/// A fetch of a list in flight.
#[derive(Debug, Clone)]
struct Fetching {
    publisher: String,
    salt: String,
    sequence: i64,
    started: Instant,
    /// When it last gained bytes or held a source, queued at one included.
    progressed: Instant,
    /// Bytes it held then.
    bytes: u64,
    /// Sources it has now, sending or queued at.
    sources: u32,
    /// Whether it ever had one.
    sourced: bool,
}

impl Fetching {
    fn new(publisher: &str, salt: &str, sequence: i64) -> Self {
        let now = Instant::now();
        Self {
            publisher: publisher.into(),
            salt: salt.into(),
            sequence,
            started: now,
            progressed: now,
            bytes: 0,
            sources: 0,
            sourced: false,
        }
    }

    /// Note what its transfer holds now: `bytes` on disk and `sources`.
    fn note(&mut self, bytes: u64, sources: u32, now: Instant) {
        if bytes > self.bytes || sources > 0 {
            self.progressed = now;
        }
        self.bytes = self.bytes.max(bytes);
        self.sources = sources;
        self.sourced |= sources > 0;
    }

    /// Given up: no byte and no source for [`FETCH_TIMEOUT`], or running
    /// [`FETCH_MAX`] in all. Waiting in a busy publisher's queue is a source.
    fn stalled(&self, now: Instant) -> bool {
        now.duration_since(self.progressed) >= FETCH_TIMEOUT || now.duration_since(self.started) >= FETCH_MAX
    }
}

fn fetching() -> &'static parking_lot::Mutex<HashMap<String, Fetching>> {
    static FETCHING: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, Fetching>>> = std::sync::OnceLock::new();
    FETCHING.get_or_init(Default::default)
}

/// When each feed's last fetch gave up, so the next waits a while.
fn gave_up() -> &'static parking_lot::Mutex<HashMap<(String, String), i64>> {
    static GAVE_UP: std::sync::OnceLock<parking_lot::Mutex<HashMap<(String, String), i64>>> = std::sync::OnceLock::new();
    GAVE_UP.get_or_init(Default::default)
}

/// How long a list fetch may find no source before its publisher is reached
/// through the rendezvous server instead (see `network::feed_reach`).
const REACH_AFTER: Duration = Duration::from_secs(3 * 60);
/// How long after one such attempt the next may start, unless the user asks.
const REACH_RETRY: Duration = Duration::from_secs(20 * 60);
/// How long one may run in all: a lookup, a direct dial, a punch and a relay.
const REACH_MAX: Duration = Duration::from_secs(4 * 60);

/// Feeds whose publisher is being reached now, and when each last was.
fn reaching() -> &'static parking_lot::Mutex<(std::collections::HashSet<(String, String)>, HashMap<(String, String), Instant>)> {
    type Reaching = (std::collections::HashSet<(String, String)>, HashMap<(String, String), Instant>);
    static REACHING: std::sync::OnceLock<parking_lot::Mutex<Reaching>> = std::sync::OnceLock::new();
    REACHING.get_or_init(Default::default)
}

/// Whether the publisher of `(publisher, salt)` may be reached now: none
/// running for it, and the last at least [`REACH_RETRY`] ago.
fn reach_due(publisher: &str, salt: &str) -> bool {
    let key = (publisher.to_string(), salt.to_string());
    let reaching = reaching().lock();
    !reaching.0.contains(&key) && reaching.1.get(&key).is_none_or(|at| at.elapsed() >= REACH_RETRY)
}

/// What the network task holds for reaching a publisher, or `None` while it
/// is not registered on the rendezvous server or does not answer.
async fn reach_network(state: &AppState) -> Option<crate::network::feed_reach::NetworkReach> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    bounded_send(&state.network_tx, NetworkCommand::FeedReachNetwork { tx }).await.ok()?;
    tokio::time::timeout(crate::commands::errors::CMD_REPLY_TIMEOUT, rx).await.ok()?.ok()?
}

/// Whose turn it is to reach a publisher through the rendezvous server: one
/// at a time for what the user waits on, and one for the rest. Each attempt
/// asks the server every couple of seconds, out of the same allowance a
/// minute our own presence and our friends' requests are asked from.
fn reach_turn(asked: bool) -> &'static tokio::sync::Semaphore {
    static ASKED: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    static REST: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    if asked { &ASKED } else { &REST }
}

/// Feeds waiting for their turn to be reached, and whether the user asked: one
/// waiting among the rest can be asked for as well, and then goes first.
fn reach_waiting() -> &'static parking_lot::Mutex<std::collections::HashSet<((String, String), bool)>> {
    type Waiting = std::collections::HashSet<((String, String), bool)>;
    static WAITING: std::sync::OnceLock<parking_lot::Mutex<Waiting>> = std::sync::OnceLock::new();
    WAITING.get_or_init(Default::default)
}

/// Whether the fetch of the feed's list has a source now.
fn fetch_sourced(publisher: &str, salt: &str) -> bool {
    fetching().lock().values().any(|f| f.publisher == publisher && f.salt == salt && f.sources > 0)
}

/// Takes a feed off [`reaching`]'s running set when its attempt ends.
struct ReachRunning((String, String));

impl Drop for ReachRunning {
    fn drop(&mut self) {
        reaching().lock().0.remove(&self.0);
    }
}

/// Reach the publisher of a followed feed through the rendezvous server for
/// the list its head names, and take it up as a fetched one would be, once
/// it is its turn (see [`reach_turn`]). `asked`: the user is waiting on it.
async fn reach_publisher(app: crate::host::AppHandle, publisher: String, salt: String, asked: bool) {
    let key = (publisher.clone(), salt.clone());
    if reaching().lock().0.contains(&key) || !reach_waiting().lock().insert((key.clone(), asked)) {
        return;
    }
    let turn = reach_turn(asked).acquire().await;
    reach_waiting().lock().remove(&(key.clone(), asked));
    let Ok(_turn) = turn else { return };
    // Reached meanwhile by the other queue, or its list has found a source.
    if (!asked && !reach_due(&publisher, &salt)) || fetch_sourced(&publisher, &salt) {
        return;
    }
    if !reaching().lock().0.insert(key.clone()) {
        return;
    }
    let _running = ReachRunning(key.clone());
    let Some(state) = app.try_state::<AppState>() else { return };
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.clone(), salt.clone());
    let Ok(Ok(Some(feed))) = tokio::task::spawn_blocking(move || db.feed_followed(&key_pub, &key_salt)).await else {
        return;
    };
    if !list_owed(&feed) {
        return;
    }
    let (Ok(publisher_key), Ok(salt_bytes), Ok(ed2k), Ok(blake3)) =
        (hex_to32(&feed.publisher), hex_to16(&feed.salt), hex_to16(&feed.list_ed2k), hex_to32(&feed.list_blake3))
    else {
        return;
    };
    let target = crate::network::feed_reach::ListTarget {
        publisher: publisher_key,
        salt: salt_bytes,
        ed2k,
        blake3,
        size: feed.list_size.max(0) as u64,
    };
    let Some(network) = reach_network(&state).await else {
        tracing::debug!("feed {}: its publisher cannot be reached through the rendezvous server: we are not registered there", feed.salt);
        return;
    };
    // Spent only on an attempt that reaches the network.
    reaching().lock().1.insert(key, Instant::now());
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": feed.publisher, "salt": feed.salt }));
    let ctx = crate::network::feed_reach::ReachContext::new(
        network,
        state.identity.ember_hash,
        state.identity.ed25519_public_key,
        state.identity.ed25519_secret_key,
    );
    match tokio::time::timeout(REACH_MAX, crate::network::feed_reach::fetch_list(&ctx, &target)).await {
        Ok(Ok((bytes, by))) => {
            tracing::info!("feed {}: fetched its list from its publisher through the rendezvous server ({by:?})", feed.salt);
            take_reached_list(&app, &state, &feed, bytes).await;
        }
        Ok(Err(e)) => tracing::info!("feed {}: could not reach its publisher through the rendezvous server: {e}", feed.salt),
        Err(_) => tracing::info!("feed {}: reaching its publisher through the rendezvous server ran out of time", feed.salt),
    }
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": feed.publisher, "salt": feed.salt }));
}

/// Take up a list fetched from its publisher by [`reach_publisher`] for
/// `reached`'s head: in place of the fetch still looking for sources, as
/// that fetch's own completion would be.
async fn take_reached_list(app: &crate::host::AppHandle, state: &AppState, reached: &FollowedFeed, bytes: Vec<u8>) {
    let followed = followed_lock().lock().await;
    let db = state.db.clone();
    let (key_pub, key_salt) = (reached.publisher.clone(), reached.salt.clone());
    let Ok(Ok(Some(feed))) = tokio::task::spawn_blocking(move || db.feed_followed(&key_pub, &key_salt)).await else {
        return;
    };
    if feed.sequence != reached.sequence || !list_owed(&feed) {
        return;
    }
    for id in fetches_for(&feed.publisher, &feed.salt) {
        cancel_fetch(state, &id).await;
    }
    let dest = followed_list_path(&feeds_dir(app), &feed.publisher, &feed.salt, feed.sequence);
    let path = dest.clone();
    let written = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, &bytes)
    })
    .await;
    if !matches!(written, Ok(Ok(()))) {
        tracing::warn!("feed {}: could not save the list its publisher sent", feed.salt);
        return;
    }
    gave_up().lock().remove(&(feed.publisher.clone(), feed.salt.clone()));
    let list = take_list_held(app, state, feed, dest).await;
    drop(followed);
    if let Some(list) = list {
        after_list(app, state, list).await;
    }
}

/// Feeds whose last fetch of their list gave up without finding anyone
/// holding it, the publisher included, until a fetch finds someone: what
/// the page says while their lists cannot be had.
fn unsourced() -> &'static parking_lot::Mutex<std::collections::HashSet<(String, String)>> {
    static UNSOURCED: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<(String, String)>>> =
        std::sync::OnceLock::new();
    UNSOURCED.get_or_init(Default::default)
}

fn fetches_for(publisher: &str, salt: &str) -> Vec<String> {
    fetching()
        .lock()
        .iter()
        .filter(|(_, f)| f.publisher == publisher && f.salt == salt)
        .map(|(id, _)| id.clone())
        .collect()
}

/// The publisher of a feed, when they are a friend: their Ember hash and the
/// address last seen for them. Their own list is fetched from them first,
/// over the friends' path, which a firewalled publisher whose list no source
/// record names can still be reached by.
async fn friend_source(state: &AppState, publisher: &str) -> Option<([u8; 16], Option<(String, u16)>)> {
    let publisher = hex_to32(publisher).ok()?;
    let db = state.db.clone();
    tokio::task::spawn_blocking(move || {
        let hash = db
            .get_friend_public_keys()
            .ok()?
            .into_iter()
            .find(|(_, key)| *key == publisher)
            .map(|(hash, _)| hash)?;
        let address = db.get_friend_address(&hex::encode(hash)).ok().flatten();
        Some((hash, address))
    })
    .await
    .ok()
    .flatten()
}

/// Fetch the list `feed`'s head names, unless it is on its way. A fetch of
/// an older list is given up: its sources may well have moved on. Called
/// with [`followed_lock`] held; a list held already is taken up at once,
/// and returned for [`after_list`] once the lock is let go.
async fn start_fetch(app: &crate::host::AppHandle, state: &AppState, feed: &FollowedFeed) -> Option<TakenList> {
    if feed.sequence <= 0 || feed.list_sequence == feed.sequence || feed.deleted {
        return None;
    }
    let list_hash = hex_to16(&feed.list_ed2k).ok()?;
    let transfer_id = uuid::Uuid::new_v4().to_string();
    // Claimed before any await, so a tick and "Check now" cannot both start one.
    let superseded: Vec<String> = {
        let mut fetching = fetching().lock();
        let ours = |f: &Fetching| f.publisher == feed.publisher && f.salt == feed.salt;
        if fetching.values().any(|f| ours(f) && f.sequence >= feed.sequence) {
            return None;
        }
        let older: Vec<String> = fetching.iter().filter(|(_, f)| ours(f)).map(|(id, _)| id.clone()).collect();
        fetching.insert(transfer_id.clone(), Fetching::new(&feed.publisher, &feed.salt, feed.sequence));
        older
    };
    for id in superseded {
        cancel_fetch(state, &id).await;
    }
    let dest = followed_list_path(&feeds_dir(app), &feed.publisher, &feed.salt, feed.sequence);
    let held = feed_files::hidden_share(&list_hash).map(|share| share.path);
    let (to, from, size) = (dest.clone(), held.clone(), feed.list_size.max(0) as u64);
    let copied = tokio::task::spawn_blocking(move || {
        // A whole list left there, by an attempt that could not read it then
        // or a restart before it was taken up: read it again, rather than
        // fetch it again. `take_list_held` checks it against the head.
        if from.is_none() && std::fs::metadata(&to).is_ok_and(|meta| meta.is_file() && meta.len() == size) {
            return Some(());
        }
        // Anything else left there would push this one to "(1)".
        if from.as_ref() != Some(&to) {
            let _ = std::fs::remove_file(&to);
        }
        // Held already, as another feed's list or ours: copy it.
        let from = from?;
        std::fs::create_dir_all(to.parent()?).ok()?;
        if from != to {
            std::fs::copy(&from, &to).ok()?;
        }
        Some(())
    })
    .await
    .ok()
    .flatten()
    .is_some();
    if copied {
        // Still claimed while it is taken up, so nothing fetches it again.
        let list = take_list_held(app, state, feed.clone(), dest).await;
        fetching().lock().remove(&transfer_id);
        return list;
    }
    let control = TransferControl::new();
    let transfer = list_transfer(&transfer_id, feed, &list_hash);
    feed_files::begin_internal_fetch(&transfer_id, dest);
    let added = {
        let mut manager = state.transfer_manager.write().await;
        let added = manager.start_internal(transfer);
        if added {
            manager.register_control(&transfer_id, control.clone());
        }
        added
    };
    if !added {
        feed_files::end_internal_fetch(&transfer_id);
        fetching().lock().remove(&transfer_id);
        return None;
    }
    let (peer_ip, peer_port, friend_ember_hash) = match friend_source(state, &feed.publisher).await {
        Some((hash, Some((ip, port)))) => (ip, port, Some(hash)),
        Some((hash, None)) => (String::new(), 0, Some(hash)),
        None => (String::new(), 0, None),
    };
    let sent = bounded_send(
        &state.network_tx,
        NetworkCommand::StartDownload {
            file_hash: hex::encode(list_hash),
            file_name: list_share_name(),
            file_size: feed.list_size.max(0) as u64,
            peer_ip,
            peer_port,
            extra_sources: Vec::new(),
            ember_file_hash: feed.list_blake3.clone(),
            expected_aich: None,
            transfer_id: transfer_id.clone(),
            control,
            discovery_only: false,
            friend_ember_hash,
        },
    )
    .await;
    if sent.is_err() {
        cancel_fetch(state, &transfer_id).await;
        // Rests as a fetch that stalled does, rather than being started
        // again by every tick while the network is backed up.
        gave_up().lock().insert((feed.publisher.clone(), feed.salt.clone()), chrono::Utc::now().timestamp());
    }
    None
}

fn list_transfer(id: &str, feed: &FollowedFeed, list_hash: &[u8; 16]) -> Transfer {
    Transfer {
        id: id.to_string(),
        file_name: list_share_name(),
        file_hash: hex::encode(list_hash),
        peer_id: String::new(),
        peer_name: String::new(),
        direction: TransferDirection::Download,
        status: TransferStatus::Searching,
        progress: 0.0,
        speed: 0,
        total_size: feed.list_size.max(0) as u64,
        transferred: 0,
        completed_size: 0,
        started_at: chrono::Utc::now().timestamp(),
        failure_reason: None,
        failure_code: None,
        failure_kind: None,
        failure_stage: None,
        priority: "high".to_string(),
        sources: 0,
        active_sources: 0,
        queued_sources: 0,
        queue_rank: None,
        last_seen_complete: None,
        last_received: None,
        health: crate::types::TransferHealth::Healthy,
        health_reason: None,
        health_code: None,
        stalled_since: None,
        category: String::new(),
        wait_time: 0,
        upload_time: 0,
        a4af_sources: 0,
        max_sources: 0,
        preview_priority: false,
        preview_ready: false,
        ember_sources: 0,
        client_software: String::new(),
        country_code: None,
        user_hash: None,
        ember_hash: None,
        expected_aich: None,
        ember_file_hash: Some(feed.list_blake3.clone()),
        completed_path: None,
        up_part_status: None,
        up_part_count: None,
        up_part_fill: None,
        up_peer_part_status: None,
        ember_verified: false,
        friends_only: false,
        browsable: None,
        friend_hash: None,
    }
}

/// How long a fetch given up on stays marked internal, in case its transfer
/// still finishes: far longer than the last write of a list takes.
const CANCELLED_FETCH_GRACE: Duration = Duration::from_secs(10 * 60);

/// Give up on a fetch: stop it and forget it. It stays marked internal
/// until its transfer ends, or the tick's sweep after
/// [`CANCELLED_FETCH_GRACE`], so a completion racing this lands in the feeds
/// folder and is thrown away, never in the user's Library.
async fn cancel_fetch(state: &AppState, transfer_id: &str) {
    fetching().lock().remove(transfer_id);
    feed_files::cancel_internal_fetch(transfer_id);
    let promoted = {
        let mut manager = state.transfer_manager.write().await;
        if let Some(control) = manager.get_control(transfer_id) {
            control.discard();
        }
        manager.remove(transfer_id)
    };
    crate::commands::transfers::start_promoted_downloads(state, &promoted).await;
    // The deleting form, as Cancel uses: the partial goes, not kept for a
    // resume that will never come.
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    let sent = state
        .network_tx
        .try_send(NetworkCommand::CancelDownload { transfer_id: transfer_id.to_string(), cleanup_ack: Some(ack_tx) })
        .is_ok();
    let db = state.db.clone();
    let roots = state.config.read().await.settings.download_roots();
    let id = transfer_id.to_string();
    crate::host::async_runtime::spawn(async move {
        if sent {
            let _ = tokio::time::timeout(crate::commands::errors::CMD_REPLY_TIMEOUT, ack_rx).await;
        }
        crate::commands::transfers::cleanup_partial_files(&db, &roots, &id).await;
    });
}

/// A list arrived (or failed to).
async fn on_fetch_done(app: &crate::host::AppHandle, state: &AppState, transfer_id: String, outcome: FetchOutcome) {
    let followed = followed_lock().lock().await;
    let fetch = fetching().lock().remove(&transfer_id);
    let feed = match &fetch {
        Some(fetch) => {
            let db = state.db.clone();
            let (key_pub, key_salt) = (fetch.publisher.clone(), fetch.salt.clone());
            tokio::task::spawn_blocking(move || db.feed_followed(&key_pub, &key_salt)).await.ok().and_then(Result::ok).flatten()
        }
        None => None,
    };
    let (Some(fetch), Some(feed)) = (fetch, feed) else {
        // Unfollowed meanwhile: nothing will take the file.
        if let FetchOutcome::Done(path) = outcome {
            let _ = std::fs::remove_file(path);
        }
        return;
    };
    let list = match outcome {
        FetchOutcome::Done(path) if feed.sequence == fetch.sequence => take_list_held(app, state, feed, path).await,
        FetchOutcome::Done(path) => {
            // A newer head arrived while this list was on its way.
            let _ = std::fs::remove_file(path);
            None
        }
        FetchOutcome::Mismatch(error) if feed.sequence == fetch.sequence => {
            // Fetching it again would bring the same bytes: the feed waits
            // for a newer head.
            tracing::info!("feed list for {}/{} does not match its head: {error}", fetch.publisher, fetch.salt);
            let db = state.db.clone();
            let (key_pub, key_salt, sequence) = (feed.publisher.clone(), feed.salt.clone(), feed.sequence);
            let _ = tokio::task::spawn_blocking(move || db.feed_mark_broken(&key_pub, &key_salt, sequence)).await;
            let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": feed.publisher, "salt": feed.salt }));
            None
        }
        FetchOutcome::Mismatch(error) | FetchOutcome::Failed(error) => {
            tracing::debug!("feed list fetch for {}/{} failed: {error}", fetch.publisher, fetch.salt);
            gave_up().lock().insert((fetch.publisher, fetch.salt), chrono::Utc::now().timestamp());
            let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": feed.publisher, "salt": feed.salt }));
            None
        }
    };
    drop(followed);
    if let Some(list) = list {
        after_list(app, state, list).await;
    }
}

/// Why a list file was not taken up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListError {
    /// It could not be read (held open by a scanner, say): read it again
    /// later.
    Unreadable,
    /// It does not match its head, does not parse, or holds an entry that
    /// is not a file one could fetch: the feed is broken, not shown in part.
    Broken,
}

/// The items of a list file, checked against `feed`'s head.
fn read_list(path: &Path, feed: &FollowedFeed) -> Result<Vec<FeedItem>, ListError> {
    let bytes = std::fs::read(path).map_err(|_| ListError::Unreadable)?;
    if bytes.len() as i64 != feed.list_size
        || crate::network::ed2k::hash::ed2k_hash_bytes(&bytes) != feed.list_ed2k
        || blake3::hash(&bytes).to_hex().as_str() != feed.list_blake3
    {
        return Err(ListError::Broken);
    }
    let collection = open_list_collection(&feed.publisher, &feed.salt, &bytes).ok_or(ListError::Broken)?;
    if collection.files.len() > FEED_ITEMS_MAX || collection.files.len() as i64 != feed.item_count {
        return Err(ListError::Broken);
    }
    let hex = |text: &str, len: usize| text.len() == len && text.bytes().all(|b| b.is_ascii_hexdigit());
    let mut seen = std::collections::HashSet::new();
    let mut items = Vec::with_capacity(collection.files.len());
    for file in collection.files {
        let name = crate::security::sanitize_filename(&file.name);
        let ed2k = file.hash.to_ascii_lowercase();
        if !hex(&ed2k, 32) || !hex(&file.ember_file_hash, 64) || file.size == 0 || name.is_empty() {
            return Err(ListError::Broken);
        }
        // Ember's own lists hold each file once; another client's may not,
        // and a repeat is no reason to refuse the rest.
        if !seen.insert(ed2k.clone()) {
            continue;
        }
        items.push(FeedItem {
            ed2k,
            name,
            size: file.size.min(i64::MAX as u64) as i64,
            // Optional: a malformed one is dropped, as the download would
            // refuse to start with it.
            aich: crate::security::parse_expected_aich(Some(&file.aich_hash)).ok().flatten().unwrap_or_default(),
            blake3: file.ember_file_hash.to_ascii_lowercase(),
            // As titles and descriptions are: no controls or bidi overrides
            // from a publisher's hand.
            note: clip(&crate::security::sanitize_remote_text(&file.note, 4096), FEED_NOTE_MAX),
        });
    }
    Ok(items)
}

/// A list just taken up, for [`after_list`].
#[derive(Debug)]
struct TakenList {
    publisher: String,
    salt: String,
    added: Vec<FeedItem>,
}

/// What became of a list file handed to [`take_list_held`].
enum Took {
    /// Taken up: the items it added, and the list it replaced if nothing
    /// serves that now.
    Taken(Vec<FeedItem>, Option<[u8; 16]>),
    Unreadable,
    /// Broken, or for a head no longer current.
    Refused,
}

/// Take up a list that arrived for `feed`'s current head: check it, work out
/// what is new, and serve it in place of the one held. Called with
/// [`followed_lock`] held; what it added is returned for [`after_list`].
async fn take_list_held(app: &crate::host::AppHandle, state: &AppState, feed: FollowedFeed, path: PathBuf) -> Option<TakenList> {
    let dir = feeds_dir(app);
    let db = state.db.clone();
    let task_feed = feed.clone();
    let now = chrono::Utc::now().timestamp();
    // The list came from someone, or was held already.
    unsourced().lock().remove(&(feed.publisher.clone(), feed.salt.clone()));
    let took = tokio::task::spawn_blocking(move || {
        let feed = task_feed;
        let owner = followed_owner(&feed.publisher, &feed.salt);
        // Where the list is kept, whatever name the download finished under;
        // a file already there is an earlier copy of the same list.
        let canonical = followed_list_path(&dir, &feed.publisher, &feed.salt, feed.sequence);
        let path = if path != canonical && std::fs::rename(&path, &canonical).is_ok() { canonical } else { path };
        let items = match read_list(&path, &feed) {
            Ok(items) => items,
            // Kept where it is, for the next attempt to read again.
            Err(ListError::Unreadable) => return Took::Unreadable,
            Err(ListError::Broken) => {
                let _ = std::fs::remove_file(&path);
                let _ = db.feed_mark_broken(&feed.publisher, &feed.salt, feed.sequence);
                return Took::Refused;
            }
        };
        let update = match db.feed_take_list(&feed.publisher, &feed.salt, feed.sequence, &items, now) {
            Ok(Some(update)) => update,
            // No longer the current head.
            Ok(None) => {
                let _ = std::fs::remove_file(&path);
                return Took::Refused;
            }
            // Not saved, a full disk say: kept to be read again after the
            // wait, rather than fetched again at once and again after that.
            Err(e) => {
                tracing::warn!("Could not save the list of feed {}/{}: {e:#}", feed.publisher, feed.salt);
                return Took::Unreadable;
            }
        };
        // Serve this list in place of the one held before.
        if let Ok(hash) = hex_to16(&feed.list_ed2k) {
            feed_files::share_hidden(
                hash,
                &owner,
                HiddenShare {
                    path: path.clone(),
                    size: feed.list_size.max(0) as u64,
                    name: list_share_name(),
                    ember_file_hash: feed.list_blake3.clone(),
                },
            );
        }
        let released = (feed.held_ed2k != feed.list_ed2k)
            .then(|| hex_to16(&feed.held_ed2k).ok())
            .flatten()
            .and_then(|old| release_list(&old, &owner));
        remove_followed_files(&dir, &feed.publisher, &feed.salt, Some((feed.sequence, &path)));
        Took::Taken(update.added, released)
    })
    .await
    .unwrap_or(Took::Refused);
    let added = match took {
        Took::Taken(added, released) => {
            withdraw_lists(state, released).await;
            Some(added)
        }
        Took::Unreadable => {
            tracing::info!("feed list for {}/{} could not be read; trying again later", feed.publisher, feed.salt);
            gave_up().lock().insert((feed.publisher.clone(), feed.salt.clone()), now);
            return None;
        }
        Took::Refused => None,
    };
    let _ = app.emit(
        FEEDS_CHANGED_EVENT,
        serde_json::json!({
            "publisher": feed.publisher,
            "salt": feed.salt,
            "added": added.as_ref().map_or(0, Vec::len),
            "title": feed.title,
        }),
    );
    added.map(|added| TakenList { publisher: feed.publisher, salt: feed.salt, added })
}

/// Start what auto-download allows of what a list added, and say so once
/// the items it started are marked. Not under [`followed_lock`]: starting
/// downloads is no part of keeping a feed's files in step.
async fn after_list(app: &crate::host::AppHandle, state: &AppState, list: TakenList) {
    if list.added.is_empty() {
        return;
    }
    if auto_download(app, state, &list.publisher, &list.salt, &list.added).await > 0 {
        let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": list.publisher, "salt": list.salt }));
    }
}

/// Extensions auto-download never starts, whatever the caps: programs,
/// scripts, libraries, installers, shortcuts and launchers on Windows,
/// macOS and Linux; disc and disk images; macro-enabled documents; and the
/// configuration and data files programs load by name (`desktop.ini`, a
/// launch agent's `.plist`, an app's `.config`). Every one can run
/// something, or change what runs, once it lands. A name with no extension
/// is allowed.
const AUTO_DOWNLOAD_REFUSED: &[&str] = &[
    // Windows programs, scripts, libraries, installers and shortcuts.
    "exe", "msi", "msp", "msu", "bat", "cmd", "com", "scr", "pif", "cpl", "ps1", "psm1", "vbs", "vbe", "js",
    "jse", "wsf", "wsh", "hta", "lnk", "url", "reg", "jar", "dll", "sys", "drv", "ocx", "msc", "chm", "appx",
    "appxbundle", "msix", "msixbundle", "appref-ms", "settingcontent-ms", "scf", "xll", "application",
    "gadget", "inf",
    // macOS and Linux programs, scripts, libraries, installers and launchers.
    "sh", "bash", "zsh", "py", "app", "dmg", "pkg", "command", "tool", "scpt", "scptd", "workflow", "so",
    "dylib", "desktop", "appimage", "deb", "rpm", "run", "flatpak", "flatpakref", "flatpakrepo", "snap",
    "pl", "rb",
    // Electron app archives.
    "asar",
    // Disc and disk images.
    "iso", "img", "vhd", "vhdx",
    // Macro-enabled documents.
    "docm", "xlsm", "pptm", "dotm", "xltm", "potm",
    // Configuration and data programs load by name.
    "cfg", "conf", "config", "db", "ini", "json", "pak", "plist", "sqlite", "toml", "xml", "yaml", "yml",
];

/// Whether auto-download refuses `name` by its type: a hidden file (a name
/// starting with a dot, as a shell profile's does), one of
/// [`AUTO_DOWNLOAD_REFUSED`], or what Ember counts as dangerous anywhere
/// (which also looks behind a second extension). Trailing dots and spaces,
/// which Windows drops, do not hide an extension.
fn auto_download_refuses(name: &str) -> bool {
    let name = name.trim_end_matches(['.', ' ']);
    let extension = Path::new(name).extension().and_then(|e| e.to_str()).unwrap_or_default();
    name.trim_start().starts_with('.')
        || AUTO_DOWNLOAD_REFUSED.iter().any(|refused| refused.eq_ignore_ascii_case(extension))
        || crate::security::is_dangerous_extension(name)
}

/// Of `items`, the eD2K hashes (lowercase) the spam filter takes for spam,
/// each scored as a search result is from what a feed says of a file: its
/// name and size, against the user's own verdicts (hashes marked spam, names
/// like those) and the name checks. A feed is one publisher's list, not a
/// result set, so the signals drawn from many results together do not apply,
/// and a file in the Library is never spam. Empty with the filter off.
async fn spam_items<'a>(
    state: &AppState,
    items: impl IntoIterator<Item = &'a FeedItem>,
) -> std::collections::HashSet<String> {
    use crate::search::spam::SpamFilterProfile;
    let (enabled, profile) = {
        let config = state.config.read().await;
        (
            config.settings.spam_filter_enabled,
            SpamFilterProfile::from_setting(&config.settings.spam_filter_profile),
        )
    };
    if !enabled {
        return Default::default();
    }
    let results: Vec<crate::types::SearchResult> = items.into_iter().map(feed_item_result).collect();
    // A scan holds the index through a whole re-index, and the page asks
    // every few seconds: a busy index is not waited for.
    let owned: Option<Vec<String>> = state.local_index.try_read().ok().map(|index| {
        results
            .iter()
            .map(|result| result.file.hash.clone())
            .filter(|hash| index.get_by_hash(hash).is_some())
            .collect()
    });
    let filter = state.spam_filter.read().await;
    feed_spam_verdict(&filter, profile, &results, owned, spam_verdicts())
}

/// [`spam_items`] once the Library is asked: `owned` is which of `results`
/// it holds, or `None` while the index is busy.
///
/// The page asks every few seconds, and scoring compares each name with
/// every name the user marked spam: a feed's verdicts are kept until its
/// items, the Library's copies of them, the filter or the profile change.
/// While the index is busy, the last verdict on the same items that knew
/// the Library stands, or after a filter change the Library's copies last
/// known for them, so the user's own files keep their exemption.
fn feed_spam_verdict(
    filter: &crate::search::spam::SpamFilter,
    profile: crate::search::spam::SpamFilterProfile,
    results: &[crate::types::SearchResult],
    owned: Option<Vec<String>>,
    verdicts: &parking_lot::Mutex<std::collections::VecDeque<SpamVerdict>>,
) -> std::collections::HashSet<String> {
    use crate::search::spam::{BatchSpamContext, CommunityRating, SpamKeywords};
    let items = {
        let mut hasher = blake3::Hasher::new();
        for result in results {
            hasher.update(result.file.hash.as_bytes());
            hasher.update(&result.file.size.to_le_bytes());
            hasher.update(&(result.file.name.len() as u64).to_le_bytes());
            hasher.update(result.file.name.as_bytes());
        }
        *hasher.finalize().as_bytes()
    };
    let scored = {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&filter.generation().to_le_bytes());
        hasher.update(format!("{profile:?}").as_bytes());
        hasher.update(&items);
        *hasher.finalize().as_bytes()
    };
    let mut owned = owned;
    {
        let held = verdicts.lock();
        let same = || held.iter().rev().filter(move |verdict| verdict.scored == scored);
        let hit = match &owned {
            Some(owned) => same().find(|verdict| verdict.owned.as_ref() == Some(owned)),
            None => same().find(|verdict| verdict.owned.is_some()).or_else(|| same().next()),
        };
        if let Some(hit) = hit {
            return hit.spam.clone();
        }
        if owned.is_none() {
            owned = held
                .iter()
                .rev()
                .filter(|verdict| verdict.items == items)
                .find_map(|verdict| verdict.owned.clone());
        }
    }
    let batch = BatchSpamContext::for_owned_hashes(owned.clone().unwrap_or_default());
    let keywords = SpamKeywords::new(&[]);
    let spam: std::collections::HashSet<String> = results
        .iter()
        .filter(|result| {
            filter
                .explain_result_with_keywords(result, &keywords, None, profile, CommunityRating::default(), &batch)
                .is_spam
        })
        .map(|result| result.file.hash.clone())
        .collect();
    let mut cache = verdicts.lock();
    if cache.len() >= SPAM_VERDICTS_KEPT {
        cache.pop_front();
    }
    cache.push_back(SpamVerdict { scored, items, owned, spam: spam.clone() });
    spam
}

/// Verdict sets [`spam_items`] keeps: a few feeds' pages and passes at once.
const SPAM_VERDICTS_KEPT: usize = 8;

/// One scoring by [`feed_spam_verdict`]: what it was taken from (the items
/// alone, and with the filter and profile), the Library copies it exempted
/// (`None` when the index was busy and none were known), and its verdict.
struct SpamVerdict {
    scored: [u8; 32],
    items: [u8; 32],
    owned: Option<Vec<String>>,
    spam: std::collections::HashSet<String>,
}

/// The verdicts of [`spam_items`]' last scorings.
fn spam_verdicts() -> &'static parking_lot::Mutex<std::collections::VecDeque<SpamVerdict>> {
    static VERDICTS: std::sync::OnceLock<parking_lot::Mutex<std::collections::VecDeque<SpamVerdict>>> =
        std::sync::OnceLock::new();
    VERDICTS.get_or_init(Default::default)
}

/// A feed item as the spam filter scores a search result: a file offered over
/// Ember, with nothing known of it beyond its listing.
fn feed_item_result(item: &FeedItem) -> crate::types::SearchResult {
    let extension = Path::new(&item.name)
        .extension()
        .map(|extension| extension.to_string_lossy().into_owned())
        .unwrap_or_default();
    crate::types::SearchResult {
        file: crate::types::FileInfo {
            id: item.ed2k.to_ascii_lowercase(),
            name: item.name.clone(),
            path: String::new(),
            size: u64::try_from(item.size).unwrap_or(0),
            hash: item.ed2k.to_ascii_lowercase(),
            aich_hash: item.aich.clone(),
            ember_file_hash: item.blake3.clone(),
            extension: extension.clone(),
            modified_at: 0,
            priority: "normal".to_string(),
            requests: 0,
            accepted: 0,
            bytes_transferred: 0,
            alltime_requests: 0,
            alltime_accepted: 0,
            alltime_transferred: 0,
            complete_sources: 0,
            folder: String::new(),
            shared: false,
            friends_only: false,
            shared_kad: false,
            shared_ed2k: false,
            shared_ember: false,
        },
        peer_id: String::new(),
        peer_name: String::new(),
        availability: 1,
        file_type: crate::search::index::infer_file_type(&extension),
        source_addresses: Vec::new(),
        rating: None,
        comment: None,
        media: None,
        spam_rating: 0,
        is_spam: false,
        clean_name: String::new(),
        other_names: Vec::new(),
        result_origin: crate::search::merge::ORIGIN_EMBER.to_string(),
        origin_server_ip: None,
        spam_reasons: Vec::new(),
        spam_reason_details: Vec::new(),
    }
}

/// What auto-download does with one item of a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoChoice {
    Start,
    /// Held back, and why: as [`auto_hold_reason`] says, or `disk`.
    Held(&'static str),
    /// Held already, or on its way: nothing to start.
    Have,
}

/// What auto-download does with `item` for `feed`, with `spent` bytes
/// started for it in the last 24 hours, `room` bytes free where it would
/// land, and `have` whether this side holds it or is fetching it already. A
/// type it refuses or a cap comes first, so a file held back says why even
/// when a copy is here; the disk last, as a file held needs no room.
fn auto_choice(feed: &FollowedFeed, item: &FeedItem, spent: i64, room: u64, have: bool) -> AutoChoice {
    if let Some(reason) = auto_hold_reason(feed, item, spent) {
        AutoChoice::Held(reason)
    } else if have {
        AutoChoice::Have
    } else if room < (item.size.max(0) as u64).saturating_add(AUTO_DOWNLOAD_HEADROOM) {
        AutoChoice::Held("disk")
    } else {
        AutoChoice::Start
    }
}

/// Files auto-download may have unfinished for one feed, and for all of them;
/// and the most it starts for one in 24 hours. The size caps alone let a feed of
/// tiny files queue as many as Ember takes, and the user's own were refused.
const AUTO_WAITING_PER_FEED: usize = 100;
const AUTO_WAITING_ALL: usize = 500;
/// Those a feed may have whatever the others do: files nobody serves stay
/// unfinished, and a few feeds of them would stop every other for good.
const AUTO_WAITING_SURE: usize = 10;
const AUTO_FILES_PER_DAY: i64 = 1_000;

/// What auto-download has under way, against those limits.
#[derive(Debug, Clone, Copy, Default)]
struct AutoCounts {
    today: i64,
    waiting: usize,
    waiting_all: usize,
}

impl AutoCounts {
    /// Why a file more is not started now, if one of the limits is reached.
    fn full(&self) -> Option<&'static str> {
        if self.today >= AUTO_FILES_PER_DAY {
            Some("day_limit")
        } else if self.waiting >= AUTO_WAITING_PER_FEED
            || (self.waiting_all >= AUTO_WAITING_ALL && self.waiting >= AUTO_WAITING_SURE)
        {
            Some("queue")
        } else {
            None
        }
    }

    fn add(&mut self) {
        self.today += 1;
        self.waiting += 1;
        self.waiting_all += 1;
    }
}

/// The feed downloads not finished, failed or paused: those finishing in
/// `folder`, and all of them.
async fn feed_downloads_waiting(state: &AppState, folder: &str) -> (usize, usize) {
    let manager = state.transfer_manager.read().await;
    let mut counts = (0, 0);
    let running = |t: &&Transfer| !matches!(t.status, TransferStatus::Paused | TransferStatus::Stopped);
    for transfer in manager.active.values().chain(manager.queue.iter()).filter(running) {
        if let Some(other) = crate::sharing::feed_downloads::folder_of(&transfer.id) {
            counts.1 += 1;
            counts.0 += usize::from(!folder.is_empty() && other == folder);
        }
    }
    counts
}

/// Held for a whole auto-download pass, so two lists arriving together do
/// not both count the same free space and the same cap.
fn auto_download_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &LOCK
}

/// How often auto-download looks again at a feed's files it has not started:
/// held back by the 24-hour cap, the disk, or a start that failed.
const AUTO_RETRY_SECS: i64 = 10 * 60;

/// Give each feed with auto-download on another pass over the files it is
/// to take and has not started, at most every [`AUTO_RETRY_SECS`]. A feed
/// turned on before the window was kept starts it now, rather than taking
/// every file it was ever listed.
fn auto_retry_last() -> &'static parking_lot::Mutex<HashMap<(String, String), i64>> {
    static LAST: std::sync::OnceLock<parking_lot::Mutex<HashMap<(String, String), i64>>> =
        std::sync::OnceLock::new();
    LAST.get_or_init(Default::default)
}

async fn retry_auto_downloads(app: &crate::host::AppHandle, state: &AppState, followed: &[FollowedFeed], now: i64) {
    // A pass now would start nothing (see `auto_download`), and hold the next
    // one off.
    if library_awaited(LIBRARY_WAIT_AUTO) {
        return;
    }
    for feed in followed.iter().filter(|feed| feed.auto_download && !feed.deleted) {
        let key = (feed.publisher.clone(), feed.salt.clone());
        {
            let mut last = auto_retry_last().lock();
            if last.get(&key).is_some_and(|at| !elapsed(now, *at, AUTO_RETRY_SECS)) {
                continue;
            }
            last.insert(key.clone(), now);
        }
        let db = state.db.clone();
        let feed = feed.clone();
        let pending = tokio::task::spawn_blocking(move || {
            if feed.auto_since == 0 {
                let _ = db.feed_start_auto_since(&feed.publisher, &feed.salt, now);
                return Vec::new();
            }
            db.feed_followed_items(&feed.publisher, &feed.salt)
                .unwrap_or_default()
                .into_iter()
                .filter(|item| auto_takes(&feed, item))
                .map(|item| item.item)
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();
        if !pending.is_empty() && auto_download(app, state, &key.0, &key.1, &pending).await > 0 {
            let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": key.0, "salt": key.1 }));
        }
    }
}

/// Whether the feed is still followed with auto-download on, asked before each
/// file of a pass: one of many files takes a while, and the user may have
/// turned it off meanwhile.
async fn auto_download_on(state: &AppState, publisher: &str, salt: &str) -> bool {
    let (db, publisher, salt) = (state.db.clone(), publisher.to_string(), salt.to_string());
    let feed = tokio::task::spawn_blocking(move || db.feed_followed(&publisher, &salt)).await;
    matches!(feed, Ok(Ok(Some(feed))) if feed.auto_download && !feed.deleted)
}

/// The name and size of each file in a feed's folder that a download of one of
/// `rows` put there. Another of the feed's files of that name and size is a new
/// version of it, and not the file that is there.
fn claimed_files(rows: &[FollowedItem]) -> std::collections::HashSet<(String, u64)> {
    rows.iter()
        .filter(|row| row.downloaded)
        .flat_map(|row| {
            let size = u64::try_from(row.item.size).unwrap_or(u64::MAX);
            item_file_names(&row.item.name, &row.saved_as).into_iter().map(move |name| (file_name_key(&name), size))
        })
        .collect()
}

/// Whether `item`, which this feed has no record of downloading, is in its
/// folder all the same, as after a backup from before the download is
/// restored: the file is there, and no other item's (`claimed`).
fn already_in_folder(
    on_disk: &HashMap<String, Vec<u64>>,
    listed: &ListedNames,
    claimed: &std::collections::HashSet<(String, u64)>,
    item: &FeedItem,
) -> bool {
    let size = u64::try_from(item.size).unwrap_or(u64::MAX);
    let names = item_file_names(&item.name, "");
    if names.iter().any(|name| claimed.contains(&(file_name_key(name), size))) {
        return false;
    }
    in_feed_folder(on_disk, &names, size)
        || old_name_in_folder(on_disk, listed, &item.name, size)
            .is_some_and(|found| !claimed.contains(&(found.to_string(), size)))
}

/// Start what auto-download allows of a list's new items, by the feed's
/// settings as they are now rather than when the list was asked for.
/// Returns how many it started: none while the Library is still loading, which
/// may have them; a later pass takes them then.
async fn auto_download(app: &crate::host::AppHandle, state: &AppState, publisher: &str, salt: &str, added: &[FeedItem]) -> usize {
    if library_awaited(LIBRARY_WAIT_AUTO) {
        return 0;
    }
    let _pass = auto_download_lock().lock().await;
    let now = chrono::Utc::now().timestamp();
    let db = state.db.clone();
    let (key_pub, key_salt) = (publisher.to_string(), salt.to_string());
    let read = tokio::task::spawn_blocking(move || {
        let feed = db.feed_followed(&key_pub, &key_salt).ok().flatten()?;
        let spent = db.feed_auto_bytes(&key_pub, &key_salt, now).unwrap_or(0);
        let today = db.feed_auto_files(&key_pub, &key_salt, now).unwrap_or(0);
        let rows = db.feed_followed_items(&key_pub, &key_salt).unwrap_or_default();
        let claimed = claimed_files(&rows);
        let listed = ListedNames::of(rows.iter().map(|row| (row.item.name.as_str(), row.item.size)));
        let downloaded: std::collections::HashSet<String> =
            rows.into_iter().filter(|item| item.downloaded).map(|item| item.item.ed2k).collect();
        let copies = db.feed_downloaded_elsewhere(&key_pub, &key_salt).unwrap_or_default();
        Some((feed, spent, today, downloaded, (listed, claimed), copies))
    })
    .await
    .ok()
    .flatten();
    let Some((feed, mut spent, today, downloaded, (listed, claimed), copies)) = read.filter(|(feed, ..)| feed.auto_download && !feed.deleted) else {
        return 0;
    };
    // A file another followed feed already has, in its folder: held, not
    // fetched a second time.
    let folders = state.config.read().await.settings.download_folders();
    let folder = feed.folder.clone();
    let (elsewhere, on_disk) = tokio::task::spawn_blocking(move || {
        (copies_elsewhere(&folders, copies, |_| true), feed_folder_files(&folders, &folder, &[]).0)
    })
    .await
    .unwrap_or_default();
    // Measured once: what this pass starts is not on disk yet, so it is
    // counted off as it goes.
    let mut room = auto_download_room(state).await;
    let (waiting, waiting_all) = feed_downloads_waiting(state, &feed.folder).await;
    let mut counts = AutoCounts { today, waiting, waiting_all };
    let spam = spam_items(state, added).await;
    let mut started = 0;
    for item in added {
        // The rest wait for a later pass.
        if counts.full().is_some() {
            break;
        }
        // Shown on the page as held for it, and started only by hand.
        if spam.contains(&item.ed2k.to_ascii_lowercase()) {
            continue;
        }
        // Held already, or on its way. A feed's files are in no library, so
        // one this feed started before counts as held. Not looked for, under
        // two locks, when its type or a cap holds it back: `auto_choice`
        // says so first either way.
        let have = auto_hold_reason(&feed, item, spent).is_none()
            && (downloaded.contains(&item.ed2k)
                || elsewhere.contains_key(&item.ed2k.to_ascii_lowercase())
                || already_in_folder(&on_disk, &listed, &claimed, item)
                || state.local_index.read().await.get_by_hash(&item.ed2k).is_some()
                || state.transfer_manager.read().await.has_pending_for_hash(&item.ed2k));
        if auto_choice(&feed, item, spent, room, have) != AutoChoice::Start {
            continue;
        }
        if !auto_download_on(state, &feed.publisher, &feed.salt).await {
            break;
        }
        let size = item.size.max(0) as u64;
        if start_item_download(app, &feed, item).await.is_ok() {
            started += 1;
            counts.add();
            room -= size;
            spent = spent.saturating_add(item.size);
            let db = state.db.clone();
            let (key_pub, key_salt, size) = (feed.publisher.clone(), feed.salt.clone(), item.size);
            let _ = tokio::task::spawn_blocking(move || db.feed_add_auto_bytes(&key_pub, &key_salt, now, size)).await;
        }
    }
    started
}

/// Free space on the drive unfinished files go to, less what the downloads
/// that will write there have still to write. A `.part` grows as it fills, so
/// the drive's free space alone would count every byte they owe as free. No
/// more than is free on the download folder's, where a feed's files end up.
async fn auto_download_room(state: &AppState) -> u64 {
    let folders = state.config.read().await.settings.download_folders();
    let owed: Vec<(String, u64)> = state
        .transfer_manager
        .read()
        .await
        .get_all()
        .into_iter()
        .filter(|t| {
            matches!(t.direction, TransferDirection::Download)
                && !matches!(t.status, TransferStatus::Completed | TransferStatus::Failed)
        })
        .map(|t| {
            let left = t.total_size.saturating_sub(t.completed_size);
            (t.id, left)
        })
        .filter(|(_, left)| *left > 0)
        .collect();
    tokio::task::spawn_blocking(move || {
        let free = fs2::available_space(folders.part_root()).unwrap_or(0);
        let room = free.saturating_sub(owed_on_current(&folders, &owed));
        if same_volume(folders.part_root(), &folders.current) {
            return room;
        }
        room.min(fs2::available_space(&folders.current).unwrap_or(0))
    })
    .await
    .unwrap_or(0)
}

/// What of `owed` (each download's id and bytes still to come) is owed to
/// the volume new `.part` files go to: everything, unless another folder
/// that may hold some of their `.part` files is on another volume.
/// Blocking when it is.
fn owed_on_current(folders: &DownloadFolders, owed: &[(String, u64)]) -> u64 {
    let elsewhere =
        folders.roots().iter().any(|folder| !same_volume(Path::new(folder), folders.part_root()));
    owed.iter()
        .filter(|(id, _)| !elsewhere || same_volume(&folders.part_folder_for(id), folders.part_root()))
        .fold(0u64, |sum, (_, left)| sum.saturating_add(*left))
}

/// Whether `a` and `b` are on one volume, so what fills one fills the
/// other. Unknown counts as one: counting a download that is elsewhere only
/// holds auto-download back.
fn same_volume(a: &Path, b: &Path) -> bool {
    match (volume_of(a), volume_of(b)) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

#[cfg(windows)]
fn volume_of(path: &Path) -> Option<String> {
    use std::path::{Component, Prefix};
    match path.components().next()? {
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Some(char::from(letter).to_ascii_uppercase().to_string()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(unix)]
fn volume_of(path: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    path.ancestors().find_map(|ancestor| std::fs::metadata(ancestor).ok()).map(|meta| meta.dev().to_string())
}

#[cfg(not(any(windows, unix)))]
fn volume_of(_path: &Path) -> Option<String> {
    None
}

// ── The service ────────────────────────────────────────────────────────────

/// Whether `bytes` are the list `head` names.
fn list_matches(bytes: &[u8], head: &FeedHead) -> bool {
    bytes.len() as u64 == head.list_size
        && hex_to16(&crate::network::ed2k::hash::ed2k_hash_bytes(bytes)).is_ok_and(|hash| hash == head.list_ed2k_hash)
        && *blake3::hash(bytes).as_bytes() == head.list_blake3
}

/// Write again the list a published feed's head names, gone from disk, from
/// its items: the same items, title and author make the same bytes. `false`
/// when they no longer do (an edit since, or another name to publish under)
/// or it could not be written.
fn rebuild_own_list(
    path: &Path,
    publisher: &[u8; 32],
    salt: &FeedSalt,
    head: &FeedHead,
    author: &str,
    items: &[FeedItem],
) -> bool {
    build_list(publisher, salt, &head.title, author, items)
        .is_ok_and(|bytes| list_matches(&bytes, head) && write_list(path, &bytes).is_ok())
}

/// Whether the list file at `path` is sealed, as every list since feeds
/// stopped naming their contents to the network is. One that is not was
/// written by an earlier build, in the clear.
fn list_is_sealed(path: &Path) -> bool {
    use std::io::Read;
    let mut magic = [0u8; 8];
    std::fs::File::open(path).and_then(|mut file| file.read_exact(&mut magic)).is_ok()
        && magic == *crate::network::ember::feed::SEALED_LIST_MAGIC
}

/// Write the list `head` names, gone from `path`, from the copy the database
/// keeps. A backup has that copy and not the file.
fn restore_kept_list(db: &crate::storage::database::Database, path: &Path, salt: &str, head: &FeedHead) -> bool {
    let kept = db.feed_own_kept_list(salt, i64::try_from(head.sequence).unwrap_or(i64::MAX)).ok().flatten();
    kept.is_some_and(|bytes| list_matches(&bytes, head) && write_list(path, &bytes).is_ok())
}

/// Keep a copy of a list published before copies were kept.
fn keep_list_copy(db: &crate::storage::database::Database, path: &Path, salt: &str, head: &FeedHead) {
    let sequence = i64::try_from(head.sequence).unwrap_or(i64::MAX);
    if !matches!(db.feed_own_kept_list(salt, sequence), Ok(None)) {
        return;
    }
    if let Ok(bytes) = std::fs::read(path) {
        if list_matches(&bytes, head) {
            let _ = db.feed_own_keep_list(salt, sequence, &bytes);
        }
    }
}

/// Serve again what was served before a restart: each published feed's
/// list and pending one, and each followed feed's held one. A list of ours
/// gone from disk is written again from the copy the database keeps, or a
/// published one from its items when they still make it; otherwise the feed is marked changed, to be published again,
/// and its head is not republished meanwhile (see [`republish`]). A pending
/// list gone from disk is forgotten.
///
/// A list an earlier build wrote in the clear is no longer served, and is
/// deleted: what it names is no longer told to whoever asks for its hash. A
/// feed of ours published with one is published again, sealed.
async fn reshare_held(app: &crate::host::AppHandle, state: &AppState) {
    let dir = feeds_dir(app);
    let db = state.db.clone();
    let author = state.config.read().await.settings.channel_username.trim().to_string();
    let publisher = state.identity.ed25519_public_key;
    let resealed = {
        let _publishing = publish_lock().lock().await;
        let _followed = followed_lock().lock().await;
        tokio::task::spawn_blocking(move || reshare_lists(&db, &dir, &publisher, &author)).await.unwrap_or_default()
    };
    LISTS_RESHARED.store(true, std::sync::atomic::Ordering::Release);
    let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({}));
    for salt in resealed {
        tracing::info!("feed {salt}: publishing it again with its list sealed");
        // Nobody is there to ask, so it takes nothing out and replaces nothing.
        if let Err(error) = publish_feed(app.clone(), app.state::<AppState>(), salt.clone(), Vec::new(), None).await {
            tracing::warn!("feed {salt}: could not publish it again sealed, so it waits for Publish: {error}");
        }
    }
}

/// [`reshare_held`]'s part on the blocking pool. The feeds of ours whose
/// list was in the clear, for publishing again.
fn reshare_lists(db: &crate::storage::database::Database, dir: &Path, publisher: &[u8; 32], author: &str) -> Vec<String> {
    let mut kept = std::collections::HashSet::new();
    let mut resealed = Vec::new();
    for feed in db.feeds_own().unwrap_or_default() {
        let path = own_list_path(dir, &feed.salt, feed.sequence);
        kept.insert(path.clone());
        let mut lists = own_lists(dir, &feed);
        let Ok(salt) = hex_to16(&feed.salt) else { continue };
        match own_head(&feed) {
            Some(head) if !list_file_whole(&path, head.list_size as i64) => {
                let _ = std::fs::remove_file(&path);
                let items = db.feed_own_items(&feed.salt).unwrap_or_default();
                if restore_kept_list(db, &path, &feed.salt, &head) {
                    tracing::info!("feed {}: wrote its missing list again from the copy kept", feed.salt);
                } else if rebuild_own_list(&path, publisher, &salt, &head, author, &items) {
                    tracing::info!("feed {}: wrote its missing list again", feed.salt);
                } else {
                    tracing::warn!("feed {}: its list is missing and its items no longer make it", feed.salt);
                    let _ = db.feed_own_mark_changed(&feed.salt);
                    lists.retain(|list| list.sequence != feed.sequence);
                }
            }
            Some(_) if !list_is_sealed(&path) => {
                let _ = std::fs::remove_file(&path);
                let _ = db.feed_own_mark_changed(&feed.salt);
                lists.retain(|list| list.sequence != feed.sequence);
                resealed.push(feed.salt.clone());
            }
            Some(head) => keep_list_copy(db, &path, &feed.salt, &head),
            None => lists.retain(|list| list.sequence != feed.sequence),
        }
        if let Some(pending) = &feed.pending {
            let path = own_list_path(dir, &feed.salt, pending.sequence);
            if !list_file_whole(&path, pending.list_size) {
                if let Some(head) = head_of(pending) {
                    restore_kept_list(db, &path, &feed.salt, &head);
                }
            }
            if list_file_whole(&path, pending.list_size) && list_is_sealed(&path) {
                if let Some(head) = head_of(pending) {
                    keep_list_copy(db, &path, &feed.salt, &head);
                }
                kept.insert(path);
            } else {
                let _ = db.feed_own_set_pending(&feed.salt, None);
                lists.retain(|list| list.sequence != pending.sequence);
            }
        }
        for list in lists {
            feed_files::share_hidden(list.hash, &own_owner(&feed.salt), list.share);
        }
    }
    for feed in db.feeds_followed().unwrap_or_default() {
        // Before its list is shared, so it is never announced by mistake.
        feed_files::set_followed_announced(&followed_owner(&feed.publisher, &feed.salt), feed.share_files);
        let path = followed_list_path(dir, &feed.publisher, &feed.salt, feed.list_sequence);
        kept.insert(path.clone());
        // A newer head's list, fetched and not yet taken up: `start_fetch`
        // reads it again rather than fetching it again. Kept, not served.
        if feed.sequence > 0 && feed.sequence != feed.list_sequence {
            kept.insert(followed_list_path(dir, &feed.publisher, &feed.salt, feed.sequence));
        }
        if feed.list_sequence > 0 && !(list_file_whole(&path, feed.held_size) && list_is_sealed(&path)) {
            let _ = std::fs::remove_file(&path);
            let _ = db.feed_lost_held(&feed.publisher, &feed.salt);
            continue;
        }
        if let Ok(hash) = hex_to16(&feed.held_ed2k) {
            feed_files::share_hidden(
                hash,
                &followed_owner(&feed.publisher, &feed.salt),
                HiddenShare {
                    path,
                    size: feed.held_size.max(0) as u64,
                    name: list_share_name(),
                    ember_file_hash: feed.held_blake3.clone(),
                },
            );
        }
    }
    sweep_stray_lists(dir, &kept);
    resealed
}

/// Delete list files no feed holds: left by a crash, a failed write, or a
/// fetch that finished after its feed was unfollowed. Recent ones are left,
/// as a fetch or publish may be writing them now.
fn sweep_stray_lists(dir: &Path, kept: &std::collections::HashSet<PathBuf>) {
    const RECENT: Duration = Duration::from_secs(10 * 60);
    for sub in ["own", "followed"] {
        let Ok(entries) = std::fs::read_dir(dir.join(sub)) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let recent = entry
                .metadata()
                .and_then(|meta| meta.modified())
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_none_or(|age| age < RECENT);
            if !recent && path.is_file() && !kept.contains(&path) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// When each feed of ours whose republish did not get through may try again.
fn republish_retry() -> &'static parking_lot::Mutex<HashMap<String, i64>> {
    static RETRY: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, i64>>> = std::sync::OnceLock::new();
    RETRY.get_or_init(Default::default)
}

/// When `feed`'s head was last sent, by a publish or a republish.
fn last_sent(feed: &OwnFeed) -> i64 {
    feed.published_at.max(feed.refreshed_at)
}

/// Whether `feed` is due a republish at `now`: [`REPUBLISH_SECS`] after its
/// last, or at once while it has a pending head, which the user published
/// and no node is known to hold. Either waits for a retry set after a try.
fn republish_due(feed: &OwnFeed, now: i64) -> bool {
    let published = feed.published_at > 0 && elapsed(now, last_sent(feed), REPUBLISH_SECS);
    // A retry is set at most [`REPUBLISH_SECS`] ahead; one further off was
    // set before the clock went back.
    let retry_due = |at: &i64| now >= *at || *at - now > REPUBLISH_SECS;
    (published || feed.pending.is_some()) && republish_retry().lock().get(&feed.salt).is_none_or(retry_due)
}

/// Whether a republish is running: the tick starts at most one at a time.
fn republishing() -> &'static std::sync::Arc<std::sync::atomic::AtomicBool> {
    static RUNNING: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> = std::sync::OnceLock::new();
    RUNNING.get_or_init(Default::default)
}

/// What a republish does with a feed of ours, given the newest head of it
/// the DHT holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Republish {
    /// Sign and send its head again (see [`republish_head`]).
    Send,
    /// Leave a newer head be: another device of this identity published
    /// it, and ours, re-signed now, would displace it.
    Yield,
    /// Record the newer head as published, then send it: it is the feed's
    /// pending one (see `OwnFeed::pending`), which did get out.
    Adopt(OwnPublish),
}

/// What to do with `feed` when `found` is the newest head of it the DHT
/// holds. A newer head is the pending one when its sequence and list are.
/// One naming the pending list or the last published one is ours all the
/// same, its publish not recorded, and so is one naming the list of a pending
/// head a later publish replaced. Only a newer head naming another list is another device's, and once
/// one is known ours waits for the user, found again this time or not, unless
/// the pending one is a publish over it.
fn republish_step(feed: &OwnFeed, found: Option<&FeedHead>) -> Republish {
    let waits = feed.newer_waiting().is_some();
    let Some(found) = found.filter(|found| found.sequence > feed.sequence.max(0) as u64) else {
        return if waits { Republish::Yield } else { Republish::Send };
    };
    let pending_list = feed.pending.as_ref().and_then(|pending| hex_to16(&pending.list_ed2k).ok());
    if let Some(pending) = &feed.pending {
        if pending.sequence.max(0) as u64 == found.sequence && pending_list == Some(found.list_ed2k_hash) {
            return Republish::Adopt(pending.clone());
        }
    }
    // The newer head known, or one older than a publish over it.
    if feed.newer.is_some_and(|newer| found.sequence <= newer.sequence.max(0) as u64) {
        return if waits { Republish::Yield } else { Republish::Send };
    }
    let ours = pending_list
        .into_iter()
        .chain(std::iter::once(&feed.list_ed2k).chain(&feed.replaced_lists).filter_map(|list| hex_to16(list).ok()))
        .any(|hash| hash == found.list_ed2k_hash);
    if ours && !waits {
        Republish::Send
    } else {
        Republish::Yield
    }
}

/// The head a republish of `feed` signs, and whether it is the pending one.
/// The pending one while its list is on disk: that list is served, and the
/// user asked for it to be published, so the published head signed anew
/// would displace it at whichever storers hold it. Otherwise the published
/// one while its list is on disk. `None` when neither list is: followers
/// would be sent after nothing.
fn republish_head(dir: &Path, feed: &OwnFeed) -> Option<(FeedHead, bool)> {
    let on_disk = |head: &FeedHead| own_list_path(dir, &feed.salt, head.sequence as i64).is_file();
    if let Some(head) = feed.pending.as_ref().and_then(head_of).filter(on_disk) {
        return Some((head, true));
    }
    own_head(feed).filter(on_disk).map(|head| (head, false))
}

async fn read_own(state: &AppState, salt: &str) -> Option<OwnFeed> {
    let (db, key) = (state.db.clone(), salt.to_string());
    tokio::task::spawn_blocking(move || db.feed_own(&key)).await.ok().and_then(Result::ok).flatten()
}

/// Record `feed`'s pending head as published at `at`, and stop serving the
/// list it replaces. The feed as recorded; `None` when it could not be.
/// Called with [`publish_lock`] held.
async fn adopt_pending(state: &AppState, dir: &Path, feed: &OwnFeed, pending: &OwnPublish, at: i64) -> Option<OwnFeed> {
    let author = state.config.read().await.settings.channel_username.trim().to_string();
    let (db, key, task_pending) = (state.db.clone(), feed.salt.clone(), pending.clone());
    let publisher = state.identity.ed25519_public_key;
    let adopted = tokio::task::spawn_blocking(move || {
        let items = db.feed_own_items(&key)?;
        let salt = hex_to16(&key)?;
        // Up to date only if the items held still make its list, without those
        // of a type never shared, which no list names.
        let named: Vec<FeedItem> = items
            .iter()
            .filter(|item| !crate::sharing::never_shared::is_never_shared(&item.name))
            .cloned()
            .collect();
        let made = build_list(&publisher, &salt, &task_pending.title, &author, &named)
            .is_ok_and(|bytes| crate::network::ed2k::hash::ed2k_hash_bytes(&bytes).eq_ignore_ascii_case(&task_pending.list_ed2k));
        if !db.feed_own_published(&key, &task_pending, made.then_some(items.as_slice()), at)? {
            return Ok(None);
        }
        db.feed_own(&key)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .flatten()?;
    tracing::info!("feed {}: its pending head {} is stored", feed.salt, pending.sequence);
    let released = swap_own_lists(&own_owner(&feed.salt), &own_lists(dir, feed), &own_lists(dir, &adopted));
    withdraw_lists(state, released).await;
    Some(adopted)
}

/// What a republish records of its send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Republished {
    /// The published head is stored again: due again in [`REPUBLISH_SECS`].
    Refreshed,
    /// The pending head is stored: recorded as published, and the list it
    /// replaces no longer served.
    Adopted,
    /// Not known to be stored: tried again after [`REPUBLISH_RETRY_SECS`].
    /// A pending head stays pending, its list served, whether or not it got
    /// out: the user published it.
    Retry,
}

/// What a republish records when its send ended `placed`, having sent the
/// feed's pending head when `sent_pending`.
fn republished(placed: Placed, sent_pending: bool) -> Republished {
    match (placed, sent_pending) {
        (Placed::Stored, false) => Republished::Refreshed,
        (Placed::Stored, true) => Republished::Adopted,
        (Placed::Nowhere | Placed::Unknown, _) => Republished::Retry,
    }
}

/// Sign and send a head of ours again, so storers keep it: the pending one
/// while there is one (see [`republish_head`]). Waits on the network for the
/// lookup and the send without [`publish_lock`]; reads the feed and signs,
/// and records what came of it, with it held, and a publish or delete in
/// between wins. A feed with no head to send is not looked up, and waits
/// [`REPUBLISH_SECS`] or a publish. One that does not get through is tried
/// again after [`REPUBLISH_RETRY_SECS`].
async fn republish(app: &crate::host::AppHandle, state: &AppState, salt: &str, now: i64) {
    let retry = || republish_retry().lock().insert(salt.to_string(), now + REPUBLISH_RETRY_SECS);
    let Ok(salt_bytes) = hex_to16(salt) else {
        retry();
        return;
    };
    let dir = feeds_dir(app);
    let Some(feed) = read_own(state, salt).await.filter(|feed| republish_due(feed, now)) else {
        return;
    };
    if republish_head(&dir, &feed).is_none() {
        tracing::info!("feed {salt}: no list on disk for a head to name; not republishing until it is published");
        republish_retry().lock().insert(salt.to_string(), now + REPUBLISH_SECS);
        return;
    }
    let (found, _) = find_own_head(state, &salt_bytes, false).await;
    let (record, blob, sent_pending, feed) = {
        let _publishing = publish_lock().lock().await;
        let Some(mut feed) = read_own(state, salt).await.filter(|feed| republish_due(feed, now)) else {
            return;
        };
        match republish_step(&feed, found.as_ref()) {
            Republish::Send => {}
            Republish::Yield => {
                if let Some(found) = &found {
                    note_newer(app, state, salt, found).await;
                }
                republish_retry().lock().insert(salt.to_string(), now + REPUBLISH_SECS);
                if feed.sequence > 0 {
                    let (db, key, sequence) = (state.db.clone(), salt.to_string(), feed.sequence);
                    let _ = tokio::task::spawn_blocking(move || db.feed_own_republished(&key, sequence, now)).await;
                }
                return;
            }
            // Its publish time stays the last one's, so a send that does not
            // get through is retried soon; a feed never published before has
            // none to keep.
            Republish::Adopt(pending) => {
                let at = if feed.published_at > 0 { feed.published_at } else { now };
                match adopt_pending(state, &dir, &feed, &pending, at).await {
                    Some(adopted) => feed = adopted,
                    None => {
                        retry();
                        return;
                    }
                }
            }
        }
        let Some((head, pending)) = republish_head(&dir, &feed) else {
            retry();
            return;
        };
        let Some((record, blob)) = sign_head(state, &salt_bytes, &head) else {
            retry();
            return;
        };
        let sent_pending = if pending { feed.pending.clone() } else { None };
        (record, blob, sent_pending, feed)
    };
    let placed = send_head(state, &salt_bytes, record).await;
    // Friends who follow and hold it already ignore it; one who followed
    // since, and whose lookup found nothing, takes it.
    if placed == Placed::Stored {
        let _ = state.network_tx.try_send(NetworkCommand::PushFeedHead { blob });
    }
    let _publishing = publish_lock().lock().await;
    // Published, settled or deleted meanwhile: that stands.
    let Some(current) = read_own(state, salt).await.filter(|current| {
        current.sequence == feed.sequence && current.published_at == feed.published_at && current.pending == feed.pending
    }) else {
        return;
    };
    let outcome = republished(placed, sent_pending.is_some());
    if outcome == Republished::Refreshed {
        republish_retry().lock().remove(salt);
        let (db, key, sequence) = (state.db.clone(), salt.to_string(), current.sequence);
        let _ = tokio::task::spawn_blocking(move || db.feed_own_republished(&key, sequence, now)).await;
        send_listing(state, &current, now).await;
        return;
    }
    let adopted = match (outcome, sent_pending) {
        (Republished::Adopted, Some(pending)) => adopt_pending(state, &dir, &current, &pending, now).await,
        _ => None,
    };
    if let Some(adopted) = adopted {
        republish_retry().lock().remove(salt);
        send_listing(state, &adopted, now).await;
        let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "salt": salt }));
    } else {
        retry();
    }
}

/// When `feed` is next due a lookup, spread by feed so they do not all come
/// at once. One whose last lookup reached no node is due again
/// [`LOOKUP_RETRY_SECS`] after it, one never found every
/// [`WAITING_POLL_SECS`] for its first day, and a deleted one every
/// [`DELETED_POLL_SECS`].
fn lookup_due(feed: &FollowedFeed, now: i64) -> bool {
    let spread = i64::from(u16::from_str_radix(feed.salt.get(..4).unwrap_or("0"), 16).unwrap_or(0)) % POLL_JITTER_SECS;
    let missed = missed_lookups()
        .lock()
        .get(&(feed.publisher.clone(), feed.salt.clone()))
        .is_some_and(|at| !elapsed(now, *at, LOOKUP_RETRY_SECS));
    let interval = if feed.deleted {
        DELETED_POLL_SECS + spread
    } else if waiting_fast(feed, now) {
        WAITING_POLL_SECS
    } else {
        POLL_SECS + spread
    };
    !missed && elapsed(now, feed.checked_at, interval)
}

/// Whether `feed` is looked for every [`WAITING_POLL_SECS`]: never found,
/// and followed less than [`WAITING_FAST_FOR_SECS`] ago.
fn waiting_fast(feed: &FollowedFeed, now: i64) -> bool {
    feed.sequence == 0 && !elapsed(now, feed.followed_at, WAITING_FAST_FOR_SECS)
}

async fn on_tick(app: &crate::host::AppHandle, state: &AppState) {
    use futures::StreamExt;
    let now = chrono::Utc::now().timestamp();
    // What each fetch holds now, then those that have stalled, given up on
    // whether or not Ember is on now.
    let held: HashMap<String, (u64, u32)> = {
        let ids: Vec<String> = fetching().lock().keys().cloned().collect();
        let manager = state.transfer_manager.read().await;
        ids.into_iter()
            .filter_map(|id| {
                let t = manager.get_transfer(&id)?;
                Some((id, (t.completed_size.max(t.transferred), t.active_sources + t.queued_sources)))
            })
            .collect()
    };
    let (stale, sourced, sourceless): (Vec<(String, Fetching)>, Vec<(String, String)>, Vec<(String, String)>) = {
        let mut fetching = fetching().lock();
        let instant = Instant::now();
        for (id, fetch) in fetching.iter_mut() {
            if let Some((bytes, sources)) = held.get(id) {
                fetch.note(*bytes, *sources, instant);
            }
        }
        (
            fetching.iter().filter(|(_, f)| f.stalled(instant)).map(|(id, f)| (id.clone(), f.clone())).collect(),
            fetching.values().filter(|f| f.sourced).map(|f| (f.publisher.clone(), f.salt.clone())).collect(),
            fetching
                .values()
                .filter(|f| !f.sourced && f.started.elapsed() >= REACH_AFTER)
                .map(|f| (f.publisher.clone(), f.salt.clone()))
                .collect(),
        )
    };
    {
        let mut unsourced = unsourced().lock();
        for key in &sourced {
            unsourced.remove(key);
        }
    }
    for (publisher, salt) in sourceless {
        if reach_due(&publisher, &salt) {
            crate::host::async_runtime::spawn(reach_publisher(app.clone(), publisher, salt, false));
        }
    }
    for (id, fetch) in stale {
        tracing::info!(
            "feed {}: gave up fetching its list after {} min ({} bytes, no source for {} min)",
            fetch.salt,
            fetch.started.elapsed().as_secs() / 60,
            fetch.bytes,
            fetch.progressed.elapsed().as_secs() / 60
        );
        cancel_fetch(state, &id).await;
        let key = (fetch.publisher.clone(), fetch.salt.clone());
        if !fetch.sourced {
            unsourced().lock().insert(key.clone());
        }
        gave_up().lock().insert(key, now);
        let _ = app.emit(FEEDS_CHANGED_EVENT, serde_json::json!({ "publisher": fetch.publisher, "salt": fetch.salt }));
    }
    feed_files::forget_cancelled_fetches(CANCELLED_FETCH_GRACE);
    drop_unfollowed_downloads(state).await;
    record_feed_downloads(app, state, now).await;
    refresh_served_files(state).await;
    // Not held back by a locked chat key: nothing of a feed is sealed with it.
    if crate::commands::channels::require_ember(state).await.is_err() {
        return;
    }
    resend_changed_listings(state, now).await;
    // Deleted feeds' withdrawals and tombstones, off the tick: each waits on
    // the network.
    if !sending_tombstones().swap(true, std::sync::atomic::Ordering::AcqRel) {
        let app = app.clone();
        crate::host::async_runtime::spawn(async move {
            let _done = ClearOnDrop(sending_tombstones().clone());
            if let Some(state) = app.try_state::<AppState>() {
                send_due_withdrawals(&state, now).await;
                send_due_tombstones(&state, now).await;
            }
        });
    }
    // Our own heads, republished before they age: the longest due, off the
    // tick, unless one is being republished now.
    let db = state.db.clone();
    let own = tokio::task::spawn_blocking(move || db.feeds_own().unwrap_or_default()).await.unwrap_or_default();
    let due = own.iter().filter(|feed| republish_due(feed, now)).min_by_key(|feed| last_sent(feed));
    if let Some(feed) = due {
        if !republishing().swap(true, std::sync::atomic::Ordering::AcqRel) {
            let (app, salt) = (app.clone(), feed.salt.clone());
            crate::host::async_runtime::spawn(async move {
                let _done = ClearOnDrop(republishing().clone());
                if let Some(state) = app.try_state::<AppState>() {
                    republish(&app, &state, &salt, now).await;
                }
            });
        }
    }
    // Our feeds' followers, counted off the tick, one feed at a time.
    if !counting_followers().swap(true, std::sync::atomic::Ordering::AcqRel) {
        let app = app.clone();
        let own = own.clone();
        crate::host::async_runtime::spawn(async move {
            let _done = ClearOnDrop(counting_followers().clone());
            if let Some(state) = app.try_state::<AppState>() {
                count_due_followers(&app, &state, &own, now).await;
            }
        });
    }
    // Heads friends pushed while their feeds' gates were shut.
    let due = due_pushed_heads(&mut push_gates().lock(), Instant::now());
    for ((publisher, salt), head) in due {
        if take_head(app, state, &publisher, &salt, head).await {
            set_needs_newer(&(publisher.clone(), salt.clone()), false);
        }
    }
    // Followed feeds: a list owed, or a lookup due, the longest not looked
    // for first: by the last check instead, feeds whose lookups keep failing
    // would take every tick's lookups from the rest.
    let db = state.db.clone();
    let mut followed =
        tokio::task::spawn_blocking(move || db.feeds_followed().unwrap_or_default()).await.unwrap_or_default();
    for feed in followed.iter().filter(|feed| list_owed(feed)) {
        fetch_owed(app, state, &feed.publisher, &feed.salt, now).await;
    }
    retry_auto_downloads(app, state, &followed, now).await;
    followed.sort_by_cached_key(last_looked);
    let waiting = followed.iter().filter(|feed| !feed.deleted && waiting_fast(feed, now)).count();
    let deleted = followed.iter().filter(|feed| feed.deleted).count();
    let budget = lookups_per_tick(followed.len(), waiting, deleted);
    let due: Vec<(String, String)> = followed
        .into_iter()
        .filter(|feed| lookup_due(feed, now))
        .take(budget)
        .map(|feed| (feed.publisher, feed.salt))
        .collect();
    // A few at once, so a tick's lookups end within about two minutes however
    // many are due; each waits on the network, not on the others.
    let at_once = lookups_at_once(due.len());
    futures::stream::iter(due)
        .map(|(publisher, salt)| async move {
            look_up_head(app, state, &publisher, &salt, false).await;
        })
        .buffer_unordered(at_once)
        .for_each(|()| async {})
        .await;
}

/// How many lookups a tick takes, of `followed` feeds of which `waiting` are
/// looked for every [`WAITING_POLL_SECS`] and `deleted` every
/// [`DELETED_POLL_SECS`]: enough for each to be looked up about as often as
/// it is due, and a few more for lookups that reached no node and those
/// fallen behind, between [`LOOKUPS_PER_TICK_MIN`] and
/// [`LOOKUPS_PER_TICK_MAX`]. A fixed three a tick fell behind past about 90
/// feeds, and said nothing.
fn lookups_per_tick(followed: usize, waiting: usize, deleted: usize) -> usize {
    const HEADROOM: usize = 2;
    let polled = followed.saturating_sub(waiting + deleted).div_ceil((POLL_SECS / TICK_SECS) as usize);
    let waited = waiting.div_ceil((WAITING_POLL_SECS / TICK_SECS) as usize);
    let rare = deleted.div_ceil((DELETED_POLL_SECS / TICK_SECS) as usize);
    (polled + waited + rare + HEADROOM).clamp(LOOKUPS_PER_TICK_MIN, LOOKUPS_PER_TICK_MAX)
}

/// How many of a tick's `lookups` run at once: few enough to leave the
/// network's background searches to others, enough that three rounds of
/// [`LOOKUP_TIMEOUT_MS`] cover them all.
fn lookups_at_once(lookups: usize) -> usize {
    lookups.div_ceil(3).clamp(1, LOOKUPS_AT_ONCE_MAX)
}

struct ClearOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Drop for ClearOnDrop {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Run one of the service's handlers in a task of its own and wait for it:
/// a panic in it is logged, and the worker that called it takes the next.
async fn handle_caught(what: &str, handler: impl std::future::Future<Output = ()> + Send + 'static) {
    if let Err(error) = crate::host::async_runtime::spawn(handler).await {
        tracing::error!("feeds: handling {what} failed: {error}");
    }
}

/// Keep feeds current for the life of the app.
pub fn spawn_feeds(app: crate::host::AppHandle) {
    let _ = library_awaited(LIBRARY_WAIT);
    spawn_hold_watcher(app.clone());
    crate::host::async_runtime::spawn(async move {
        let mut reports = feed_files::listen_for_fetches();
        let mut pushed = feed_files::listen_for_pushed_heads();
        // Long enough for the network to come up.
        tokio::time::sleep(Duration::from_secs(30)).await;
        if let Some(state) = app.try_state::<AppState>() {
            reshare_held(&app, &state).await;
        }
        // Lists that arrived and heads friends pushed, each taken in order by
        // a worker of its own: a list can start up to 2,000 downloads, and
        // pushed heads are dropped while their worker is behind.
        let worker = app.clone();
        crate::host::async_runtime::spawn(async move {
            while let Some((id, outcome)) = reports.recv().await {
                let app = worker.clone();
                handle_caught("a list fetch's end", async move {
                    if let Some(state) = app.try_state::<AppState>() {
                        on_fetch_done(&app, &state, id, outcome).await;
                    }
                })
                .await;
            }
        });
        let worker = app.clone();
        crate::host::async_runtime::spawn(async move {
            while let Some((from, blob)) = pushed.recv().await {
                let app = worker.clone();
                handle_caught("a pushed head", async move {
                    if let Some(state) = app.try_state::<AppState>() {
                        on_pushed_head(&app, &state, from, blob).await;
                    }
                })
                .await;
            }
        });
        let mut tick = tokio::time::interval(Duration::from_secs(TICK_SECS as u64));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // A tick's lookups take up to a minute; run off the loop, one at a
        // time, so followers' downloads are not kept waiting meanwhile.
        let ticking = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        loop {
            tokio::select! {
                () = crate::network::feed_direct::downloads_noted().notified() => {
                    if let Some(state) = app.try_state::<AppState>() {
                        record_feed_downloads(&app, &state, chrono::Utc::now().timestamp()).await;
                    }
                }
                _ = tick.tick() => {
                    if ticking.swap(true, std::sync::atomic::Ordering::AcqRel) {
                        continue;
                    }
                    let (app, ticking) = (app.clone(), ticking.clone());
                    crate::host::async_runtime::spawn(async move {
                        // Cleared however the tick ends, a panic included.
                        let _ticked = ClearOnDrop(ticking);
                        if let Some(state) = app.try_state::<AppState>() {
                            on_tick(&app, &state).await;
                        }
                    });
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_cut_short_never_lowers_the_last() {
        assert_eq!(followers_shown(2, false, Some(5)), 5);
        assert_eq!(followers_shown(6, false, Some(5)), 6);
        assert_eq!(followers_shown(2, true, Some(5)), 2);
        assert_eq!(followers_shown(2, false, None), 2);
    }

    /// With the network not started, or known.met unreadable, an edit goes by
    /// the Library and the files known to be unshared.
    #[test]
    fn items_can_be_edited_before_the_publish_gate_is_ready() {
        use crate::storage::share_intent::DeniedHashes;
        let (public, unshared) = ([0xE1u8; 16], [0xE2u8; 16]);
        let mut index = crate::search::index::LocalIndex::new();
        for hash in [public, unshared] {
            let row = serde_json::json!({
                "id": hex::encode(hash), "name": hex::encode(hash), "path": hex::encode(hash), "size": 1,
                "hash": hex::encode(hash), "ember_file_hash": "ab".repeat(32), "extension": "", "modified_at": 0,
            });
            index.add_file(serde_json::from_value(row).unwrap());
        }
        let saved = |denied: std::sync::Arc<DeniedHashes>| {
            let inputs = [public, unshared].map(|hash| FeedItemInput { ed2k: hex::encode(hash), note: String::new() });
            let mut saved = SavedFeedItems::default();
            let items = library_items(&index, &Choices { gate: None, denied }, inputs, &HashMap::new(), &mut saved);
            (items.into_iter().map(|item| item.ed2k).collect::<Vec<_>>(), saved.dropped)
        };
        assert_eq!(
            saved(DeniedHashes::of(&[unshared])),
            (vec![hex::encode(public)], vec![hex::encode(unshared)])
        );
        let (items, dropped) = saved(DeniedHashes::everything());
        assert_eq!((items.len(), dropped.len()), (2, 0), "not known is no reason to drop anything");
    }

    /// A file the feed held that the Library does not have now stays in it as
    /// it was, with the note as edited; one the user keeps back goes; one the
    /// feed never held cannot be kept.
    #[test]
    fn a_save_keeps_files_only_missing_from_the_library() {
        use crate::storage::share_intent::DeniedHashes;
        let mut index = crate::search::index::LocalIndex::new();
        let mut row = |byte: u8, digest: &str, shared: bool, friends_only: bool| {
            let row = serde_json::json!({
                "id": hex::encode([byte; 16]), "name": format!("lib-{byte}"), "path": format!("p{byte}"), "size": 1,
                "hash": hex::encode([byte; 16]), "ember_file_hash": digest, "extension": "", "modified_at": 0,
                "shared": shared, "friends_only": friends_only,
            });
            index.add_file(serde_json::from_value(row).unwrap());
        };
        let digest = "ab".repeat(32);
        row(1, &digest, true, false);
        row(2, &digest, true, true);
        row(3, "", true, false);
        row(4, &digest, false, false);
        let held: HashMap<String, FeedItem> = (1..=6u8)
            .map(|byte| {
                let ed2k = hex::encode([byte; 16]);
                let item = FeedItem {
                    ed2k: ed2k.clone(),
                    name: format!("held-{byte}"),
                    size: 9,
                    aich: String::new(),
                    blake3: "cd".repeat(32),
                    note: "old".into(),
                };
                (ed2k, item)
            })
            .collect();
        let save = |denied: std::sync::Arc<DeniedHashes>| {
            let inputs = (1..=7u8).map(|byte| FeedItemInput { ed2k: hex::encode([byte; 16]), note: "new".into() });
            let mut saved = SavedFeedItems::default();
            let items = library_items(&index, &Choices { gate: None, denied }, inputs, &held, &mut saved);
            assert!(items.iter().all(|item| item.note == "new"));
            (items.into_iter().map(|item| item.name).collect::<Vec<_>>(), saved.dropped, saved.missing)
        };
        let unknown = hex::encode([7u8; 16]);
        let (items, dropped, missing) = save(DeniedHashes::of(&[[6; 16]]));
        assert_eq!(items, ["lib-1", "held-3", "held-5"]);
        assert_eq!(dropped, ["lib-2", "lib-4", "held-6", unknown.as_str()], "kept back, or never in the feed");
        assert_eq!(missing, ["held-3", "held-5"], "not hashed yet, and not in the Library");
        let (_, dropped, missing) = save(DeniedHashes::everything());
        assert_eq!(dropped, ["lib-2", unknown.as_str()]);
        assert_eq!(missing, ["held-3", "held-4", "held-5", "held-6"], "a row says unshared until the choices are read");
        let (_, dropped, missing) = save(DeniedHashes::failing_closed(&[[6; 16]], &[]));
        assert_eq!(dropped, ["lib-2", "held-6", unknown.as_str()]);
        assert_eq!(missing, ["held-1", "held-3", "held-4", "held-5"], "held back with every other, not by the user");
    }

    /// A file whose type is never shared stays in the feed through a save, is
    /// not published, and does not go from the feed for that.
    #[test]
    fn a_feed_keeps_files_of_a_type_never_shared_unpublished() {
        use crate::storage::share_intent::DeniedHashes;
        crate::sharing::never_shared::add_for_test("ember-ns-feed");
        let ed2k = hex::encode([0x91u8; 16]);
        let mut index = crate::search::index::LocalIndex::new();
        let digest = "ab".repeat(32);
        index.add_file(
            serde_json::from_value(serde_json::json!({
                "id": ed2k, "name": "a.ember-ns-feed", "path": "a.ember-ns-feed", "size": 1, "hash": ed2k,
                "ember_file_hash": digest, "extension": "ember-ns-feed", "modified_at": 0,
            }))
            .unwrap(),
        );
        let item = FeedItem {
            ed2k: ed2k.clone(),
            name: "a.ember-ns-feed".into(),
            size: 1,
            aich: String::new(),
            blake3: digest,
            note: String::new(),
        };
        let held = HashMap::from([(ed2k.clone(), item.clone())]);
        let choices = Choices { gate: None, denied: DeniedHashes::of(&[]) };
        let mut saved = SavedFeedItems::default();
        let input = FeedItemInput { ed2k: ed2k.clone(), note: String::new() };
        let items = library_items(&index, &choices, [input], &held, &mut saved);
        assert_eq!(items, std::slice::from_ref(&item));
        assert_eq!((saved.never_shared.len(), saved.missing.len(), saved.dropped.len()), (1, 0, 0));
        assert!(held_by_type(&index, &ed2k));
        assert!(!still_public_file(&index, &ed2k, &item.blake3), "so no publish names it");

        use crate::network::ed2k::upload;
        let snapshot: upload::SharedFriendsOnlyHashes = Default::default();
        upload::set_friends_only_snapshot_ready(&snapshot, true);
        upload::replace_unshared_hashes(&snapshot, DeniedHashes::of(&[]));
        let gate = crate::network::feed_direct::PublishGate::over(&snapshot).expect("everything is known");
        let absent = FeedItem { ed2k: hex::encode([0x92u8; 16]), name: "absent".into(), ..item.clone() };
        let out = left_out(&index, &gate, &choices, &[item.clone(), absent.clone()]);
        let named = |list: &[LeftOutItem]| list.iter().map(|item| item.name.clone()).collect::<Vec<_>>();
        assert_eq!((named(&out.never_shared), named(&out.missing)), (vec![item.name.clone()], vec!["absent".into()]));
        let going: Vec<&str> = out.going().map(|item| item.name.as_str()).collect();
        assert_eq!(going, ["absent"], "asked about, but not taken out");

        // One the user unshared goes from the feed, its type aside.
        let choices = Choices { gate: None, denied: DeniedHashes::of(&[[0x91; 16]]) };
        let out = left_out(&index, &gate, &choices, std::slice::from_ref(&item));
        assert_eq!((named(&out.unshared), out.never_shared.len()), (vec![item.name.clone()], 0));
    }

    fn followed(auto_item: i64, auto_day: i64) -> FollowedFeed {
        FollowedFeed {
            publisher: "p".into(),
            salt: "0010".into(),
            title: "T".into(),
            description: String::new(),
            sequence: 2,
            list_ed2k: String::new(),
            list_blake3: String::new(),
            list_size: 0,
            item_count: 0,
            total_size: 0,
            state: "ok".into(),
            list_sequence: 2,
            held_ed2k: String::new(),
            held_blake3: String::new(),
            held_size: 0,
            unread: 0,
            followed_at: 0,
            checked_at: 0,
            auto_download: true,
            auto_max_item_mib: auto_item,
            auto_max_day_mib: auto_day,
            folder: String::new(),
            auto_since: 0,
            seen_at: 0,
            deleted: false,
            share_files: false,
            auto_types: String::new(),
        }
    }

    fn item(name: &str, mib: i64) -> FeedItem {
        FeedItem { ed2k: "e".into(), name: name.into(), size: mib * 1024 * 1024, aich: String::new(), blake3: String::new(), note: String::new() }
    }

    const ROOM: u64 = u64::MAX;

    /// An item named `{tag}.flac`, its eD2K hash `tag` over and over.
    fn listed(tag: &str) -> FeedItem {
        FeedItem { ed2k: tag.repeat(32), ..item(&format!("{tag}.flac"), 1) }
    }

    fn in_library(tag: &str) -> (String, Result<FeedItem, String>) {
        (listed(tag).ed2k, Ok(listed(tag)))
    }

    fn names(items: &[FeedItem]) -> Vec<&str> {
        items.iter().map(|item| item.name.as_str()).collect()
    }

    /// "Add to feed" appends the files the feed does not list, in the order
    /// given, counts those it does, and names those the Library could not
    /// give; past 2,000 items it adds nothing.
    #[test]
    fn adding_to_a_feed_appends_only_new_files_in_order() {
        let mut items = vec![listed("a")];
        let result = append_items(&mut items, vec![in_library("b"), in_library("a"), ("c".repeat(32), Err("c.mkv".into())), in_library("d")]).unwrap();
        assert_eq!(result, AddedFeedItems { added: 2, already: 1, dropped: vec!["c.mkv".into()] });
        assert_eq!(names(&items), ["a.flac", "b.flac", "d.flac"]);

        let mut full: Vec<FeedItem> =
            (0..FEED_ITEMS_MAX - 1).map(|i| FeedItem { ed2k: format!("{i:032x}"), ..item("x", 1) }).collect();
        assert!(append_items(&mut full, vec![in_library("b"), in_library("d")]).is_err());
        assert_eq!(full.len(), FEED_ITEMS_MAX - 1, "nothing added");
        let result = append_items(&mut full, vec![in_library("b")]).unwrap();
        assert_eq!((result.added, full.len()), (1, FEED_ITEMS_MAX), "up to the cap");
    }

    /// A Save from the editor keeps a file "Add to feed" put in while the
    /// save read the Library, and still leaves out what the editor took out.
    #[test]
    fn a_save_keeps_a_file_added_while_it_ran() {
        let path = std::env::temp_dir().join(format!("ember-feed-add-{}-{}.db", std::process::id(), rand::random::<u64>()));
        let db = crate::storage::database::Database::open_at(&path).expect("open db");
        let salt = "00".repeat(16);
        assert!(db.feed_own_create(&salt, "T", "", false, 0, 10).unwrap());
        db.feed_own_set_items(&salt, &[listed("a"), listed("b")]).unwrap();

        // The save reads what the feed holds, then an Add lands.
        let held: HashMap<String, FeedItem> =
            db.feed_own_items(&salt).unwrap().into_iter().map(|item| (item.ed2k.clone(), item)).collect();
        let mut items = db.feed_own_items(&salt).unwrap();
        append_items(&mut items, vec![in_library("c")]).unwrap();
        db.feed_own_set_items(&salt, &items).unwrap();

        // The editor's list, which took "a" out and never had "c".
        let out = with_added(vec![listed("b")], &held, db.feed_own_items(&salt).unwrap());
        db.feed_own_set_items(&salt, &out).unwrap();
        assert_eq!(names(&db.feed_own_items(&salt).unwrap()), ["b.flac", "c.flac"]);
        assert_eq!(names(&with_added(vec![listed("c"), listed("b")], &held, out)), ["c.flac", "b.flac"], "not twice");

        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    /// A feed item is scored as a search result for the same file is: one
    /// whose hash the user marked spam is spam in a feed too, and an
    /// ordinary file beside it is not.
    #[test]
    fn a_feed_item_the_user_marked_spam_scores_as_spam() {
        use crate::search::spam::{BatchSpamContext, CommunityRating, SpamFilter, SpamFilterProfile, SpamKeywords};
        let dir = std::env::temp_dir().join(format!("ember-feed-spam-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let mut filter = SpamFilter::load(&dir);
        let fake = FeedItem { ed2k: "a".repeat(32), ..item("Album.2026.FLAC.zip", 300) };
        let honest = FeedItem { ed2k: "b".repeat(32), ..item("holiday photos.zip", 40) };
        filter.mark_spam(&feed_item_result(&fake), &[], None);

        let score = |item: &FeedItem| {
            filter
                .explain_result_with_keywords(
                    &feed_item_result(item),
                    &SpamKeywords::new(&[]),
                    None,
                    SpamFilterProfile::Balanced,
                    CommunityRating::default(),
                    &BatchSpamContext::default(),
                )
                .is_spam
        };
        assert!(score(&fake), "the hash the user marked");
        assert!(!score(&honest));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A feed's verdict is asked for again and again: it is kept while what it
    /// was taken from holds, and a Mark spam, which moves the filter on, has
    /// it scored again.
    #[test]
    fn a_feed_spam_verdict_is_kept_until_the_filter_changes() {
        use crate::search::spam::{SpamFilter, SpamFilterProfile};
        let dir = std::env::temp_dir().join(format!("ember-feed-spam-kept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let mut filter = SpamFilter::load(&dir);
        let fake = "a".repeat(32);
        let results = vec![feed_item_result(&FeedItem { ed2k: fake.clone(), ..item("Album.2026.FLAC.zip", 300) })];
        let verdicts = parking_lot::Mutex::new(std::collections::VecDeque::new());
        let verdict = |filter: &SpamFilter| {
            feed_spam_verdict(filter, SpamFilterProfile::Balanced, &results, Some(Vec::new()), &verdicts)
        };
        assert!(verdict(&filter).is_empty());
        assert!(verdict(&filter).is_empty());
        assert_eq!(verdicts.lock().len(), 1, "asked again, the kept verdict answers");
        filter.mark_spam(&results[0], &[], None);
        assert!(verdict(&filter).contains(&fake), "scored again after the mark");
        assert_eq!(verdicts.lock().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// While the Library index is busy, a file the Library holds keeps the
    /// exemption the last look at the Library gave it.
    #[test]
    fn a_busy_library_index_keeps_the_last_exemption() {
        use crate::search::spam::{SpamFilter, SpamFilterProfile};
        let dir = std::env::temp_dir().join(format!("ember-feed-spam-busy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let mut filter = SpamFilter::load(&dir);
        let name = "Holiday Video Collection Uncut.avi";
        filter.mark_spam(&feed_item_result(&FeedItem { ed2k: "a".repeat(32), ..item(name, 300) }), &[], None);
        let held = "b".repeat(32);
        let results = vec![feed_item_result(&FeedItem { ed2k: held.clone(), ..item(name, 300) })];
        let verdicts = parking_lot::Mutex::new(std::collections::VecDeque::new());
        let verdict = |owned: Option<Vec<String>>| {
            feed_spam_verdict(&filter, SpamFilterProfile::Aggressive, &results, owned, &verdicts)
        };
        assert!(verdict(None).contains(&held), "busy, and the Library never seen: no exemption");
        assert!(verdict(Some(vec![held.clone()])).is_empty(), "in the Library");
        assert!(verdict(None).is_empty(), "busy: still exempt");
        assert!(verdict(Some(Vec::new())).contains(&held), "gone from the Library");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Mark spam made while the Library index is busy does not take the
    /// exemption from a file the Library was last seen to hold.
    #[test]
    fn a_filter_change_while_the_index_is_busy_keeps_the_exemption() {
        use crate::search::spam::{SpamFilter, SpamFilterProfile};
        let dir = std::env::temp_dir().join(format!("ember-feed-spam-busy-change-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let mut filter = SpamFilter::load(&dir);
        let name = "Holiday Video Collection Uncut.avi";
        let held = "b".repeat(32);
        let results = vec![feed_item_result(&FeedItem { ed2k: held.clone(), ..item(name, 300) })];
        let verdicts = parking_lot::Mutex::new(std::collections::VecDeque::new());
        let verdict = |filter: &SpamFilter, owned: Option<Vec<String>>| {
            feed_spam_verdict(filter, SpamFilterProfile::Aggressive, &results, owned, &verdicts)
        };
        assert!(verdict(&filter, Some(vec![held.clone()])).is_empty(), "in the Library");
        filter.mark_spam(&feed_item_result(&FeedItem { ed2k: "a".repeat(32), ..item(name, 300) }), &[], None);
        assert!(verdict(&filter, None).is_empty(), "busy after the mark: still exempt");
        assert!(verdict(&filter, None).is_empty(), "and on the next poll");
        assert!(verdict(&filter, Some(Vec::new())).contains(&held), "gone from the Library");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_download_keeps_to_its_caps_and_never_starts_a_program() {
        let feed = followed(100, 150);
        let choice = |feed: &FollowedFeed, item: &FeedItem, spent: i64| auto_choice(feed, item, spent, ROOM, false);
        assert_eq!(choice(&feed, &item("track.flac", 50), 0), AutoChoice::Start);
        assert_eq!(choice(&feed, &item("big.mkv", 101), 0), AutoChoice::Held("too_large"), "over the item cap");
        assert_eq!(choice(&feed, &item("track.flac", 60), 100 * 1024 * 1024), AutoChoice::Held("day_limit"), "over the day's");
        assert_eq!(choice(&feed, &item("setup.exe", 1), 0), AutoChoice::Held("risky"), "a program");
        assert_eq!(choice(&feed, &item("invoice.pdf.bat", 1), 0), AutoChoice::Held("risky"), "a script behind a document's name");
        assert_eq!(choice(&followed(0, 0), &item("huge.mkv", 4000), 0), AutoChoice::Start, "no caps set");
    }

    /// A file held already is not fetched again, and says so only once no
    /// cap or type holds it back; the disk comes last, and leaves room for
    /// more than the file itself.
    #[test]
    fn auto_download_skips_what_it_has_and_keeps_room_on_the_disk() {
        const MIB: u64 = 1024 * 1024;
        let feed = followed(100, 0);
        let track = item("track.flac", 50);
        assert_eq!(auto_choice(&feed, &track, 0, ROOM, true), AutoChoice::Have, "downloaded, elsewhere or in the Library");
        assert_eq!(auto_choice(&feed, &item("setup.exe", 1), 0, ROOM, true), AutoChoice::Held("risky"));
        assert_eq!(auto_choice(&feed, &item("big.mkv", 101), 0, 0, true), AutoChoice::Held("too_large"));
        let needed = 50 * MIB + AUTO_DOWNLOAD_HEADROOM;
        assert_eq!(auto_choice(&feed, &track, 0, needed, false), AutoChoice::Start);
        assert_eq!(auto_choice(&feed, &track, 0, needed - 1, false), AutoChoice::Held("disk"), "the headroom too");
        assert_eq!(auto_choice(&feed, &track, 0, 0, true), AutoChoice::Have, "a file held needs no room");

        // A pass counts each start off the day's cap and the room, in order.
        let feed = followed(0, 200);
        let (mut spent, mut room) = (0i64, 100 * MIB + 2 * AUTO_DOWNLOAD_HEADROOM);
        let mut choices = Vec::new();
        for (name, mib, have) in [("a.flac", 50, false), ("b.flac", 50, true), ("c.flac", 40, false), ("d.flac", 111, false), ("e.flac", 80, false)] {
            let item = item(name, mib);
            let choice = auto_choice(&feed, &item, spent, room, have);
            if choice == AutoChoice::Start {
                spent += item.size;
                room -= item.size as u64;
            }
            choices.push(choice);
        }
        assert_eq!(
            choices,
            vec![
                AutoChoice::Start,
                AutoChoice::Have,
                AutoChoice::Start,
                AutoChoice::Held("day_limit"),
                AutoChoice::Held("disk"),
            ]
        );
    }

    /// Auto-download stops at so many files under way, or a day, however
    /// small they are.
    #[test]
    fn auto_download_starts_only_so_many_files() {
        assert_eq!(AutoCounts::default().full(), None);
        let mut counts = AutoCounts { waiting: AUTO_WAITING_PER_FEED - 1, ..Default::default() };
        assert_eq!(counts.full(), None);
        counts.add();
        assert_eq!(counts.full(), Some("queue"));
        let others = AutoCounts { waiting_all: AUTO_WAITING_ALL, ..Default::default() };
        assert_eq!(others.full(), None, "a feed has a few whatever the others do");
        assert_eq!(AutoCounts { waiting: AUTO_WAITING_SURE, ..others }.full(), Some("queue"));
        assert_eq!(AutoCounts { today: AUTO_FILES_PER_DAY, ..counts }.full(), Some("day_limit"));
    }

    /// Files kept when a feed is unfollowed are those there, by the name each
    /// was saved under: the second of two of one name, or one renamed since.
    #[test]
    fn files_left_by_an_unfollow_are_known_by_the_name_they_have() {
        let base = std::env::temp_dir().join(format!("ember-feed-left-{}-{}", std::process::id(), rand::random::<u64>()));
        let dir = crate::sharing::feed_downloads::folder_dir(&base, "Mixes");
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["song.flac", "song (1).flac"] {
            std::fs::write(dir.join(name), b"abc").unwrap();
        }
        let row = |ed2k: &str, name: &str, saved_as: &str, downloaded: bool| FollowedItem {
            item: FeedItem { ed2k: ed2k.into(), size: 3, ..item(name, 0) },
            first_seen: 0,
            is_new: false,
            removed: false,
            downloaded,
            cancelled: false,
            saved_as: saved_as.into(),
        };
        let rows = [
            row("aa", "song.flac", "", true),
            row("bb", "renamed.flac", "song (1).flac", true),
            row("cc", "gone.flac", "gone.flac", true),
            row("dd", "song.flac", "", false),
            // Saved under another name, since deleted: the file of its own name is not its.
            row("ee", "song.flac", "song (2).flac", true),
        ];
        let file = |ed2k: &str, saved_as: &str, size: i64| LeftFile { ed2k: ed2k.into(), saved_as: saved_as.into(), size };
        let earlier = [file("bb", "no longer", 3), file("ff", "Song (1).flac", 3), file("gg", "song.flac", 4)];
        let folders = DownloadFolders { current: base.clone(), ..Default::default() };
        let mut expected = vec![file("aa", "song.flac", 3), file("bb", "song (1).flac", 3)];
        if cfg!(any(windows, target_os = "macos")) {
            expected.push(file("ff", "song (1).flac", 3));
        }
        assert_eq!(files_left(&folders, "Mixes", &rows, &earlier), (expected, true));
        assert_eq!(files_left(&folders, "", &rows, &earlier), (Vec::new(), true), "no folder yet");

        // With a download folder not there, what is not found may be on it.
        let away = DownloadFolders { current: base.clone(), previous: vec![base.join("unplugged").join("downloads")], ..Default::default() };
        crate::storage::part_folders::simulate_unplugged(&base.join("unplugged"), true);
        let (left, all_seen) = files_left(&away, "Mixes", &rows, &earlier);
        crate::storage::part_folders::simulate_unplugged(&base.join("unplugged"), false);
        assert!(!all_seen);
        assert_eq!(left.iter().map(|f| f.ed2k.as_str()).collect::<Vec<_>>(), ["aa", "bb", "cc", "ee", "ff", "gg"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// After a backup from before some downloads is restored, their files are
    /// in the folder with no record of them; a new version of a file is not.
    #[test]
    fn auto_download_knows_a_file_already_in_the_folder() {
        let talk = item("Talk.mp4", 5);
        let size = talk.size as u64;
        let on_disk = HashMap::from([(file_name_key("Talk.mp4"), vec![size])]);
        let row = |downloaded: bool| FollowedItem {
            item: item("Talk.mp4", 5),
            first_seen: 0,
            is_new: false,
            removed: false,
            downloaded,
            cancelled: false,
            saved_as: String::new(),
        };
        let here = |on_disk: &HashMap<String, Vec<u64>>, rows: &[FollowedItem], item: &FeedItem| {
            let listed = ListedNames::of([(item.name.as_str(), item.size)]);
            already_in_folder(on_disk, &listed, &claimed_files(rows), item)
        };
        assert!(here(&on_disk, &[row(false)], &talk), "no record of it");
        assert!(!here(&on_disk, &[row(true)], &talk), "that one is another item's");
        assert!(!here(&on_disk, &[], &item("Talk.mp4", 6)), "another size");
        assert!(!here(&HashMap::new(), &[], &talk));
        // Saved when a long name was cut at its end, extension and all.
        let long = item(&format!("{}.flac", "a".repeat(300)), 3);
        let cut = HashMap::from([("a".repeat(255), vec![long.size as u64])]);
        assert!(here(&cut, &[], &long), "under the name it was given then");
        let mut had = row(true);
        had.item.size = long.size;
        had.saved_as = "a".repeat(255);
        assert!(!here(&cut, &[had], &long), "recorded as another item's");
    }

    /// Feeds waiting their turn are not the ones being reached, and the user
    /// can ask for one that waits among the rest.
    #[test]
    fn a_publisher_waiting_to_be_punched_is_not_queued_again() {
        let key = [0xE1; 32];
        assert!(item_reach_due(&key));
        assert!(!item_reach_due(&key), "waiting for its turn");
        item_reach_waiting().lock().remove(&key);
        assert!(item_reach_due(&key), "its turn came and nothing was tried");
        item_reach_waiting().lock().remove(&key);
        item_reaches().lock().insert(key, Instant::now());
        assert!(!item_reach_due(&key), "punched just now");
    }

    #[test]
    fn a_deleted_feed_auto_downloads_nothing() {
        let mut feed = followed(0, 0);
        feed.auto_since = 100;
        let listed = FollowedItem {
            item: item("a.flac", 1),
            first_seen: 200,
            is_new: true,
            removed: false,
            downloaded: false,
            cancelled: false,
            saved_as: String::new(),
        };
        assert!(auto_takes(&feed, &listed));
        feed.deleted = true;
        assert!(!auto_takes(&feed, &listed), "its publisher no longer serves it");
    }

    #[test]
    fn lookups_scale_with_the_feeds_followed() {
        assert_eq!(lookups_per_tick(0, 0, 0), LOOKUPS_PER_TICK_MIN);
        assert_eq!(lookups_per_tick(30, 0, 0), LOOKUPS_PER_TICK_MIN, "one a tick and the headroom");
        assert_eq!(lookups_per_tick(90, 0, 0), 5);
        assert_eq!(lookups_per_tick(300, 0, 0), 12, "each about every half hour");
        assert_eq!(lookups_per_tick(300, 30, 0), 9 + 10 + 2, "a feed never found is looked for every 3 minutes");
        assert_eq!(lookups_per_tick(300, 0, 270), 1 + 1 + 2, "a deleted feed is looked up once a day");
        assert_eq!(lookups_per_tick(10_000, 0, 0), LOOKUPS_PER_TICK_MAX);
        assert_eq!(lookups_at_once(0), 1);
        assert_eq!(lookups_at_once(3), 1);
        assert_eq!(lookups_at_once(12), 4);
        assert_eq!(lookups_at_once(LOOKUPS_PER_TICK_MAX), LOOKUPS_AT_ONCE_MAX, "three rounds of the slowest");
    }

    #[test]
    fn auto_download_refuses_what_can_run_and_allows_files() {
        for name in [
            "setup.EXE", "patch.msp", "tool.ps1", "page.hta", "Start.lnk", "game.iso", "disk.vhdx", "budget.xlsm",
            "notes.docm", "app.appref-ms", "x.settingcontent-ms", "install.sh", "run.py", "Thing.dmg", "lib.dll",
            "setup.exe.", "setup.exe  ", "data.application",
            // Unix shells and launchers, libraries, and Electron archives.
            "build.bash", "start.desktop", "libfoo.so", "libbar.dylib", "app.asar",
            // macOS.
            "Run.command", "fix.tool", "do.scpt", "Clean.workflow", "Setup.pkg", "Thing.app",
            // Configuration programs load by name.
            "desktop.ini", "launch.plist", "app.exe.config", "settings.json",
            // Hidden files.
            ".bashrc", ".hidden.zip", ".profile",
        ] {
            assert!(auto_download_refuses(name), "{name}");
        }
        for name in ["track.flac", "Show.S01E01.mkv", "photo.JPG", "book.pdf", "notes.docx", "README", "archive.zip"] {
            assert!(!auto_download_refuses(name), "{name}");
        }
    }

    #[test]
    fn auto_download_refuses_program_files_and_allows_untyped_ones() {
        let feed = followed(0, 0);
        let starts = |name: &str| auto_choice(&feed, &item(name, 1), 0, ROOM, false) == AutoChoice::Start;
        assert!(!starts("setup.exe"));
        assert!(!starts("run.bat"));
        assert!(starts("Show.S01E01.mkv"));
        assert!(starts("readme"), "a name with no extension");
    }

    #[test]
    fn an_auto_download_cap_is_saved_as_given_with_0_for_no_limit() {
        assert_eq!(auto_cap(0), 0);
        assert_eq!(auto_cap(50), 50);
        assert_eq!(auto_cap(-5), 0, "clamped");
        assert_eq!(auto_cap(i64::MAX), 1 << 30, "clamped");
    }

    #[test]
    fn downloads_to_come_count_against_the_room_on_their_drive() {
        let folders = DownloadFolders { current: PathBuf::from("C:\\Downloads"), ..Default::default() };
        let owed = vec![("a".to_string(), 100), ("b".to_string(), u64::MAX)];
        assert_eq!(owed_on_current(&folders, &owed), u64::MAX, "saturates");
        assert_eq!(owed_on_current(&folders, &owed[..1]), 100);
        assert_eq!(owed_on_current(&folders, &[]), 0);
    }

    #[cfg(windows)]
    #[test]
    fn a_download_whose_part_file_is_on_another_drive_leaves_the_room_alone() {
        let previous = std::env::temp_dir().join(format!("ember-feed-room-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(previous.join("Temp")).unwrap();
        let there = format!("feed-room-there-{}", rand::random::<u64>());
        let fresh = format!("feed-room-new-{}", rand::random::<u64>());
        std::fs::write(previous.join("Temp").join(format!("{there}.part")), b"x").unwrap();
        // The current folder on a drive other than the temp folder's.
        let drive = if volume_of(&previous).as_deref() == Some("Q") { "R" } else { "Q" };
        let folders = DownloadFolders { current: PathBuf::from(format!("{drive}:\\Downloads")), previous: vec![previous.clone()], ..Default::default() };
        assert_eq!(folders.part_folder_for(&there), previous, "found by its .part");
        let owed = vec![(there, 1_000), (fresh, 7)];
        assert_eq!(owed_on_current(&folders, &owed), 7, "only the one that will write to the current drive");
        let _ = std::fs::remove_dir_all(&previous);
    }

    #[cfg(windows)]
    #[test]
    fn volumes_are_told_apart_by_drive() {
        assert!(same_volume(Path::new("C:\\a"), Path::new("c:\\b\\c")));
        assert!(same_volume(Path::new("\\\\?\\C:\\a"), Path::new("C:\\b")));
        assert!(!same_volume(Path::new("C:\\a"), Path::new("D:\\a")));
        assert!(same_volume(Path::new("\\\\server\\share\\a"), Path::new("D:\\a")), "unknown counts as the same");
    }

    fn pushed(sequence: u64) -> FeedHead {
        FeedHead {
            sequence,
            list_ed2k_hash: [1; 16],
            list_size: 100,
            list_blake3: [2; 32],
            item_count: 1,
            total_size: 0,
            title: "T".into(),
            description: String::new(),
            deleted: false,
        }
    }

    #[test]
    fn pushed_heads_are_taken_once_per_interval_and_the_newest_waits() {
        let mut gates = PushGates::new();
        let key = ("p".to_string(), "s".to_string());
        let start = Instant::now();
        assert_eq!(gate_pushed_head(&mut gates, key.clone(), pushed(1), start).map(|h| h.sequence), Some(1));
        for sequence in [5, 3, 4] {
            assert!(gate_pushed_head(&mut gates, key.clone(), pushed(sequence), start + Duration::from_secs(1)).is_none());
        }
        assert!(due_pushed_heads(&mut gates, start + Duration::from_secs(60)).is_empty(), "the gate is shut");
        let later = start + PUSHED_HEAD_INTERVAL;
        let due = due_pushed_heads(&mut gates, later);
        assert_eq!(due.iter().map(|(k, h)| (k.clone(), h.sequence)).collect::<Vec<_>>(), vec![(key.clone(), 5)]);
        assert!(gate_pushed_head(&mut gates, key.clone(), pushed(6), later).is_none(), "taking it shut the gate again");
        // Open again: the one pushed now is taken, or the newer one kept.
        let again = later + PUSHED_HEAD_INTERVAL;
        assert_eq!(gate_pushed_head(&mut gates, key.clone(), pushed(2), again).map(|h| h.sequence), Some(6));
        assert!(due_pushed_heads(&mut gates, again + PUSHED_HEAD_INTERVAL).is_empty());
        assert!(gates.is_empty(), "an open gate with nothing kept is forgotten");
    }

    #[test]
    fn a_missing_own_list_is_written_again_only_when_its_items_still_make_it() {
        let items = vec![FeedItem {
            ed2k: "00112233445566778899aabbccddeeff".into(),
            name: "song.flac".into(),
            size: 9,
            aich: String::new(),
            blake3: "cd".repeat(32),
            note: String::new(),
        }];
        let (publisher, salt) = ([0x51; 32], [0x52; 16]);
        let bytes = build_list(&publisher, &salt, "T", "me", &items).unwrap();
        let head = FeedHead {
            sequence: 3,
            list_ed2k_hash: hex_to16(&crate::network::ed2k::hash::ed2k_hash_bytes(&bytes)).unwrap(),
            list_size: bytes.len() as u64,
            list_blake3: *blake3::hash(&bytes).as_bytes(),
            item_count: 1,
            total_size: 9,
            title: "T".into(),
            description: String::new(),
            deleted: false,
        };
        let dir = std::env::temp_dir().join(format!("ember-feed-rebuild-{}-{}", std::process::id(), rand::random::<u64>()));
        let path = dir.join("own").join("list.emulecollection");
        assert!(!rebuild_own_list(&path, &publisher, &salt, &head, "someone else", &items), "another author");
        assert!(!path.exists());
        let edited = vec![FeedItem { note: "new".into(), ..items[0].clone() }];
        assert!(!rebuild_own_list(&path, &publisher, &salt, &head, "me", &edited), "an edit since");
        assert!(!rebuild_own_list(&path, &publisher, &[0x53; 16], &head, "me", &items), "another feed's");
        assert!(rebuild_own_list(&path, &publisher, &salt, &head, "me", &items));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(list_is_sealed(&path));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A list names nothing to whoever fetches it by its hash: its title,
    /// author and files are sealed under its feed's salt, which only the
    /// feed's link holds.
    #[test]
    fn a_list_is_sealed_to_its_feed() {
        let items = vec![FeedItem {
            ed2k: "00112233445566778899aabbccddeeff".into(),
            name: "Secret holiday film.mkv".into(),
            size: 9,
            aich: String::new(),
            blake3: "cd".repeat(32),
            note: String::new(),
        }];
        let (publisher, salt) = ([0x51; 32], [0x52; 16]);
        let bytes = build_list(&publisher, &salt, "Private title", "me", &items).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains("Secret holiday") && !text.contains("Private title") && !text.contains("0011223344"));
        let (key, salt_hex) = (hex::encode(publisher), hex::encode(salt));
        let opened = open_list_collection(&key, &salt_hex, &bytes).expect("opens for its feed");
        assert_eq!(opened.name, "Private title");
        assert_eq!(opened.files[0].name, "Secret holiday film.mkv");
        assert!(open_list_collection(&key, &hex::encode([0x53u8; 16]), &bytes).is_none(), "another feed");
        assert!(open_list_collection(&hex::encode([0x54u8; 32]), &salt_hex, &bytes).is_none(), "another publisher");
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open_list_collection(&key, &salt_hex, &tampered).is_none(), "tampered with");
    }

    #[test]
    fn followers_are_the_distinct_others_serving_a_list_of_the_feed() {
        use crate::network::ember::dht::publish::SourceContact;
        let key = |seed: u8| crate::network::ember::crypto::signing_key_from_bytes(&[seed; 32]);
        let (me, ann, bob, eve) = (key(4), key(5), key(6), key(7));
        let (current, earlier, other) = ([1u8; 16], [2u8; 16], [3u8; 16]);
        let source = |list: [u8; 16], key: &ed25519_dalek::SigningKey| {
            let record = SignedRecord::source(list, [0; 32], 100, "", SourceContact::default(), key);
            [record.data, record.signature.to_vec()].concat()
        };
        let mut tampered = source(current, &eve);
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let blobs = vec![
            source(current, &me),
            source(current, &ann),
            source(earlier, &ann),
            source(earlier, &bob),
            source(other, &eve),
            tampered,
            vec![0u8; 10],
        ];
        let own = me.verifying_key().to_bytes();
        let mut followers = std::collections::HashSet::new();
        followers_in(&blobs, &current, &own, &mut followers);
        assert_eq!(followers.len(), 1, "Ann: not us, nor Eve's tampered record");
        followers_in(&blobs, &earlier, &own, &mut followers);
        assert_eq!(followers.len(), 2, "Ann once across both lists, and Bob");
        followers_in(&blobs, &[9u8; 16], &own, &mut followers);
        assert_eq!(followers.len(), 2, "a list nobody serves adds none");
    }

    #[test]
    fn a_follower_count_is_due_after_its_interval_and_a_failed_one_sooner() {
        let fresh = HeldCount::default();
        assert!(fresh.due(1_000_000), "never counted");
        let counted = HeldCount {
            count: Some(FollowerCount { count: 3, at_least: false, checked_at: 1_000 }),
            tried_at: 1_000,
            lists: Vec::new(),
        };
        assert!(!counted.due(1_000 + FOLLOWER_COUNT_SECS - 1));
        assert!(counted.due(1_000 + FOLLOWER_COUNT_SECS));
        let unanswered = HeldCount { tried_at: 1_000, ..HeldCount::default() };
        assert!(!unanswered.due(1_000 + FOLLOWER_RETRY_SECS - 1));
        assert!(unanswered.due(1_000 + FOLLOWER_RETRY_SECS), "no node answered: tried again soon");
    }

    #[test]
    fn the_newest_head_by_its_publisher_wins_and_others_are_ignored() {
        let me = crate::network::ember::crypto::signing_key_from_bytes(&[4u8; 32]);
        let stranger = crate::network::ember::crypto::signing_key_from_bytes(&[5u8; 32]);
        let salt = [6u8; 16];
        let head = |sequence: u64| FeedHead { sequence, ..pushed(0) };
        let blob = |key: &ed25519_dalek::SigningKey, sequence: u64| {
            let record = SignedRecord::feed_head_record(&salt, &head(sequence), key, 1).unwrap();
            [record.data, record.signature.to_vec()].concat()
        };
        let pk = me.verifying_key().to_bytes();
        let blobs = vec![blob(&me, 5), blob(&me, 9), blob(&stranger, 50), vec![0u8; 10]];
        assert_eq!(best_head(&blobs, &pk, &salt).map(|h| h.sequence), Some(9));
        assert!(best_head(&blobs, &pk, &[7u8; 16]).is_none(), "another feed of theirs");

        let large = {
            let record = SignedRecord::feed_head_record(
                &salt,
                &FeedHead { list_size: MAX_LIST_BYTES + 1, ..head(12) },
                &me,
                1,
            )
            .unwrap();
            [record.data, record.signature.to_vec()].concat()
        };
        let blobs = [blobs, vec![large]].concat();
        assert_eq!(newest_head(&blobs, &pk, &salt).map(|h| h.sequence), Some(12), "a lookup sees it is too large");
        assert_eq!(best_head(&blobs, &pk, &salt).map(|h| h.sequence), Some(9), "a republish keeps to one it can serve");
    }

    #[test]
    fn a_list_fetch_gives_up_only_with_nothing_coming_or_after_its_most() {
        let fetch = Fetching::new("p", "s", 1);
        let start = fetch.started;
        assert!(!fetch.stalled(start + FETCH_TIMEOUT - Duration::from_secs(1)));
        assert!(fetch.stalled(start + FETCH_TIMEOUT), "no byte and no source");

        assert!(!fetch.sourced, "found nobody");

        let mut fetch = Fetching::new("p", "s", 1);
        let start = fetch.started;
        fetch.note(0, 1, start + FETCH_TIMEOUT - Duration::from_secs(1));
        assert!(!fetch.stalled(start + FETCH_TIMEOUT), "queued at a source");
        let later = start + FETCH_TIMEOUT * 2;
        fetch.note(500, 0, later);
        assert!(fetch.sourced, "a source lost since was still found");
        assert!(!fetch.stalled(later + FETCH_TIMEOUT - Duration::from_secs(1)), "bytes came");
        fetch.note(400, 0, later + Duration::from_secs(60));
        assert_eq!(fetch.bytes, 500, "a part file read short is not a loss");
        assert!(fetch.stalled(later + FETCH_TIMEOUT), "fewer bytes are no progress");
        fetch.note(0, 3, start + FETCH_MAX);
        assert!(fetch.stalled(start + FETCH_MAX), "however busy, it has run its most");
        assert_eq!(fetch.sources, 3);
    }

    #[test]
    fn a_transfers_status_is_shown_as_its_items() {
        use crate::types::TransferStatus as S;
        assert_eq!(ItemStatus::of(&S::Active), ItemStatus::Downloading);
        assert_eq!(ItemStatus::of(&S::Hashing), ItemStatus::Downloading);
        assert_eq!(ItemStatus::of(&S::Searching), ItemStatus::Queued);
        assert_eq!(ItemStatus::of(&S::Insufficient), ItemStatus::Queued);
        assert_eq!(ItemStatus::of(&S::Stopped), ItemStatus::Paused);
        assert_eq!(ItemStatus::of(&S::Failed), ItemStatus::Failed);
        assert_eq!(ItemStatus::of(&S::Completed), ItemStatus::Done);
        assert_eq!(serde_json::to_value(ItemStatus::InLibrary).unwrap(), "in_library");
    }

    #[test]
    fn auto_download_takes_only_what_came_since_it_was_turned_on() {
        let mut feed = followed(0, 0);
        feed.auto_since = 100;
        let listed = |first_seen: i64| FollowedItem {
            item: item("a.flac", 1),
            first_seen,
            is_new: true,
            removed: false,
            downloaded: false,
            cancelled: false,
            saved_as: String::new(),
        };
        assert!(auto_takes(&feed, &listed(100)));
        assert!(!auto_takes(&feed, &listed(99)), "there before");
        assert!(!auto_takes(&feed, &FollowedItem { downloaded: true, ..listed(200) }), "asked for already");
        assert!(!auto_takes(&feed, &FollowedItem { removed: true, ..listed(200) }), "no longer listed");
        feed.auto_since = 0;
        assert!(!auto_takes(&feed, &listed(200)), "no window yet");
        feed.auto_since = 100;
        feed.auto_download = false;
        assert!(!auto_takes(&feed, &listed(200)), "off");
    }

    #[test]
    fn auto_download_says_why_it_holds_a_file_back() {
        let feed = followed(100, 150);
        const MIB: i64 = 1024 * 1024;
        assert_eq!(auto_hold_reason(&feed, &item("setup.exe", 1), 0), Some("risky"));
        assert_eq!(auto_hold_reason(&feed, &item("big.mkv", 101), 0), Some("too_large"));
        assert_eq!(auto_hold_reason(&feed, &item("track.flac", 60), 100 * MIB), Some("day_limit"));
        assert_eq!(auto_hold_reason(&feed, &item("track.flac", 50), 100 * MIB), None, "exactly at the day's cap");
        assert_eq!(auto_hold_reason(&followed(0, 0), &item("huge.mkv", 4000), i64::MAX), None, "no caps");
    }

    /// A follower can limit auto-download to some types: a file of another is
    /// held back, saying so, while a program is still held as risky, as it is
    /// whatever was chosen. No choice takes every type.
    #[test]
    fn auto_download_takes_only_the_types_chosen() {
        let chosen = |types: &[&str]| FollowedFeed {
            auto_types: auto_types_saved(&types.iter().map(|t| t.to_string()).collect::<Vec<_>>()),
            ..followed(0, 0)
        };
        let video = chosen(&["Video"]);
        assert_eq!(auto_hold_reason(&video, &item("Show.S01E01.mkv", 1), 0), None);
        assert_eq!(auto_hold_reason(&video, &item("track.flac", 1), 0), Some("type"));
        assert_eq!(auto_hold_reason(&video, &item("README", 1), 0), Some("type"), "no type is not video");
        assert_eq!(auto_hold_reason(&video, &item("setup.exe", 1), 0), Some("risky"));
        assert_eq!(auto_hold_reason(&chosen(&[]), &item("track.flac", 1), 0), None, "no choice takes every type");
        let category = FollowedFeed { auto_types: "Movies".to_string(), ..followed(0, 0) };
        assert_eq!(auto_hold_reason(&category, &item("track.flac", 1), 0), None, "nothing known is no choice");
        assert_eq!(
            chosen(&["Arc", "Pro", "Video", "Video", "nonsense"]).auto_types,
            "Video,Arc",
            "known types only, once each, in a fixed order"
        );
    }

    #[test]
    fn a_feeds_files_are_found_in_its_folder_under_any_download_folder() {
        let base = std::env::temp_dir().join(format!("ember-feed-files-{}-{}", std::process::id(), rand::random::<u64>()));
        let (current, previous) = (base.join("now"), base.join("before"));
        let put = |root: &Path, name: &str, bytes: &[u8]| {
            let dir = crate::sharing::feed_downloads::folder_dir(root, "Mixes");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(name), bytes).unwrap();
            dir.join(name)
        };
        let here = put(&current, "One.flac", b"abc");
        put(&previous, "Two.flac", b"abcdef");
        std::fs::create_dir_all(crate::sharing::feed_downloads::folder_dir(&current, "Mixes").join("sub")).unwrap();
        let folders = DownloadFolders { current: current.clone(), previous: vec![previous.clone()], ..Default::default() };
        let finished = vec![
            ("aa".to_string(), here.to_string_lossy().into_owned()),
            ("bb".to_string(), current.join("gone.flac").to_string_lossy().into_owned()),
        ];
        let (on_disk, gone) = feed_folder_files(&folders, "Mixes", &finished);
        assert_eq!(on_disk.get(&file_name_key("One.flac")), Some(&vec![3]));
        assert_eq!(on_disk.get(&file_name_key("Two.flac")), Some(&vec![6]), "under an earlier download folder");
        assert!(!on_disk.contains_key(&file_name_key("sub")), "a folder is not a file");
        assert_eq!(gone.into_iter().collect::<Vec<_>>(), vec!["bb".to_string()]);
        assert!(feed_folder_files(&folders, "", &[]).0.is_empty(), "no folder yet");
        assert_eq!(file_name_key("A.flac") == file_name_key("a.flac"), cfg!(any(windows, target_os = "macos")));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A head or listing of the feed in a version only a later build reads is
    /// found for its lookup to say a newer Ember is needed: only the feed's
    /// own, signed by its publisher.
    #[test]
    fn a_later_version_of_the_feed_is_found_for_its_lookup() {
        use crate::network::ember::crypto::{sign, signing_key_from_bytes};
        let me = signing_key_from_bytes(&[4u8; 32]);
        let stranger = signing_key_from_bytes(&[5u8; 32]).verifying_key().to_bytes();
        let (pk, salt, other_salt) = (me.verifying_key().to_bytes(), [6u8; 16], [7u8; 16]);
        let blob = |record: &SignedRecord| [record.data.clone(), record.signature.to_vec()].concat();
        // The record with the byte `at` into its trailer one higher, signed again.
        let raised = |record: &SignedRecord, at: usize| {
            let mut data = record.data.clone();
            let name_len = usize::from(u16::from_le_bytes([data[113], data[114]]));
            data[115 + name_len + 3 + at] += 1;
            let signature = sign(&me, &data);
            [data, signature.to_vec()].concat()
        };

        let head = SignedRecord::feed_head_record(&salt, &pushed(9), &me, 1).unwrap();
        assert_eq!(newest_later_version_head(&[blob(&head)], &pk, &salt), None, "one this build reads");
        let later = raised(&head, 0);
        assert_eq!(newest_later_version_head(&[blob(&head), later.clone()], &pk, &salt), Some(pushed(9).sequence));
        assert_eq!(newest_later_version_head(std::slice::from_ref(&later), &stranger, &salt), None, "not its publisher's");
        assert_eq!(newest_later_version_head(&[later], &pk, &other_salt), None, "another feed's");

        let listing = SignedRecord::feed_listing_record(&salt, &pushed(9), false, &me, 1).unwrap();
        assert!(!listed_in_later_version(&[blob(&listing)], &pk, &salt), "one this build reads");
        let later_listing = raised(&listing, 1);
        assert!(listed_in_later_version(std::slice::from_ref(&later_listing), &pk, &salt));
        assert!(!listed_in_later_version(std::slice::from_ref(&later_listing), &stranger, &salt), "not its publisher's");
        assert!(!listed_in_later_version(&[later_listing], &pk, &other_salt), "another feed's");
    }

    /// What unfollowing deletes is only this feed's files in its own folder,
    /// by name and size, under any download folder: not another feed's
    /// folder, not a file of another size, not one the feed does not list.
    #[test]
    fn unfollowing_deletes_only_the_feeds_own_files_in_its_folder() {
        let base = std::env::temp_dir().join(format!("ember-feed-delete-{}-{}", std::process::id(), rand::random::<u64>()));
        let (current, previous) = (base.join("now"), base.join("before"));
        let put = |root: &Path, folder: &str, name: &str, bytes: &[u8]| {
            let dir = crate::sharing::feed_downloads::folder_dir(root, folder);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(name), bytes).unwrap();
        };
        put(&current, "Mixes", "One.flac", b"abc");
        put(&previous, "Mixes", "Two.flac", b"abcdef");
        put(&current, "Mixes", "Mine.txt", b"the user's own");
        put(&current, "Mixes", "Three.flac", b"not the size listed");
        put(&current, "Other", "One.flac", b"abc");
        let folders = DownloadFolders { current: current.clone(), previous: vec![previous.clone()], ..Default::default() };
        let listed = |name: &str, size: i64| FeedItem { size, ..item(name, 0) };
        let items = [listed("One.flac", 3), listed("Two.flac", 6), listed("Three.flac", 3), listed("Gone.flac", 1)];

        // Saved under another name, as the second of two items of one name
        // is; and a record naming another feed's folder.
        put(&current, "Mixes", "One (1).flac", b"another");
        let mixes = crate::sharing::feed_downloads::folder_dir(&current, "Mixes");
        let other = crate::sharing::feed_downloads::folder_dir(&current, "Other");
        let recorded = [mixes.join("One (1).flac"), other.join("One.flac"), mixes.join("Gone.flac")];
        let names = ListedNames::of(items.iter().map(|item| (item.name.as_str(), item.size)));
        let mut found: Vec<String> = feed_files_to_delete(&folders, "Mixes", &items, &names, &recorded)
            .into_iter()
            .map(|(spelled, _)| spelled.strip_prefix(&base).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        found.sort();
        assert_eq!(
            found,
            vec![
                "before/Feeds/Mixes/Two.flac".to_string(),
                "now/Feeds/Mixes/One (1).flac".to_string(),
                "now/Feeds/Mixes/One.flac".to_string(),
            ]
        );
        assert!(feed_files_to_delete(&folders, "", &items, &names, &recorded).is_empty(), "no folder yet");
        assert!(feed_files_to_delete(&folders, "Absent", &items, &names, &[]).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A file downloaded when a long name was cut at its end is still the
    /// feed's, by that name and its size.
    #[test]
    fn a_file_saved_under_a_name_cut_at_its_end_is_still_found() {
        use crate::storage::database::ElsewhereCopy;
        let base = std::env::temp_dir().join(format!("ember-feed-end-cut-{}-{}", std::process::id(), rand::random::<u64>()));
        let current = base.join("now");
        let dir = crate::sharing::feed_downloads::folder_dir(&current, "Mixes");
        std::fs::create_dir_all(&dir).unwrap();
        let saved = dir.join("a".repeat(255));
        std::fs::write(&saved, b"abc").unwrap();
        let folders = DownloadFolders { current, ..Default::default() };
        // As the list gives it now: the stem cut, the extension kept.
        let name = crate::security::sanitize_filename(&format!("{}.flac", "a".repeat(300)));
        let names = ListedNames::of([(name.as_str(), 3)]);
        for strict in [false, true] {
            assert_eq!(end_cut_file(&dir, &name, 3, &names, strict), Some(saved.clone()));
            assert_eq!(end_cut_file(&dir, &name, 4, &names, strict), None, "not the size listed");
            assert_eq!(end_cut_file(&dir, "One.flac", 3, &names, strict), None);
        }

        let listed = |size: i64| [FeedItem { size, ..item(&name, 0) }];
        let found = feed_files_to_delete(&folders, "Mixes", &listed(3), &names, &[]);
        assert_eq!(found.into_iter().map(|(spelled, _)| spelled).collect::<Vec<_>>(), vec![saved]);
        assert!(feed_files_to_delete(&folders, "Mixes", &listed(4), &names, &[]).is_empty());

        let copy = |ed2k: &str, size: i64| ElsewhereCopy {
            ed2k: ed2k.into(),
            folder: "Mixes".into(),
            title: "Mixes".into(),
            name: name.clone(),
            size,
            saved_as: String::new(),
        };
        let held = copies_elsewhere(&folders, vec![copy("aa", 3), copy("bb", 4)], |_| true);
        assert!(held.contains_key("aa") && !held.contains_key("bb"));
        assert!(copies_elsewhere(&folders, vec![copy("aa", 3)], |ed2k| ed2k != "aa").is_empty(), "not asked for");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A volume of a split archive is never taken for another of the same
    /// title and size: not by its own name, nor by an old one both were cut to.
    #[test]
    fn a_volume_with_a_long_title_is_not_taken_for_another() {
        use crate::storage::database::ElsewhereCopy;
        let base = std::env::temp_dir().join(format!("ember-feed-volumes-{}-{}", std::process::id(), rand::random::<u64>()));
        let current = base.join("now");
        let dir = crate::sharing::feed_downloads::folder_dir(&current, "Mixes");
        std::fs::create_dir_all(&dir).unwrap();
        let folders = DownloadFolders { current, ..Default::default() };
        // Under the limit whole, and over it, where both were cut to one name.
        for (title, on_disk) in [("映".repeat(80), format!("{}.002", "映".repeat(80))), ("a".repeat(300), "a".repeat(255))] {
            let saved = dir.join(on_disk);
            std::fs::write(&saved, b"abc").unwrap();
            let [one, two] = [".001", ".002"].map(|part| crate::security::sanitize_filename(&format!("{title}{part}")));
            let names = ListedNames::of([(one.as_str(), 3), (two.as_str(), 3)]);
            for strict in [false, true] {
                assert_eq!(end_cut_file(&dir, &one, 3, &names, strict), None);
            }
            let started = [FeedItem { size: 3, ..item(&one, 0) }];
            assert!(feed_files_to_delete(&folders, "Mixes", &started, &names, &[]).is_empty());
            let copy = |ed2k: &str, name: &str| ElsewhereCopy {
                ed2k: ed2k.into(),
                folder: "Mixes".into(),
                title: "Mixes".into(),
                name: name.into(),
                size: 3,
                saved_as: String::new(),
            };
            let held = copies_elsewhere(&folders, vec![copy("aa", &one), copy("bb", &two)], |ed2k| ed2k == "aa");
            assert!(held.is_empty());
            std::fs::remove_file(saved).unwrap();
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A file saved now under a name another item of the feed has is that
    /// item's, though it would do as an old name.
    #[test]
    fn a_file_named_as_another_item_is_that_items() {
        let key = file_name_key(&crate::security::sanitize_filename(&format!("{}.flac", "a".repeat(300))));
        let other = "a".repeat(255);
        assert!(ListedNames::of([(key.as_str(), 3)]).is_old_name(&key, 3, &other, true));
        let both = ListedNames::of([(key.as_str(), 3), (other.as_str(), 9)]);
        assert!(!both.is_old_name(&key, 3, &other, false));
    }

    #[test]
    fn a_copy_another_feed_has_counts_only_while_it_is_there() {
        use crate::storage::database::ElsewhereCopy;
        let base = std::env::temp_dir().join(format!("ember-feed-elsewhere-{}-{}", std::process::id(), rand::random::<u64>()));
        let (current, previous) = (base.join("now"), base.join("before"));
        let dir = crate::sharing::feed_downloads::folder_dir(&previous, "Other");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("One.flac"), b"abc").unwrap();
        let folders = DownloadFolders { current, previous: vec![previous], ..Default::default() };
        let copy = |ed2k: &str, name: &str, size: i64| ElsewhereCopy {
            ed2k: ed2k.into(),
            folder: "Other".into(),
            title: "Other feed".into(),
            name: name.into(),
            size,
            saved_as: String::new(),
        };
        let found = copies_elsewhere(
            &folders,
            vec![copy("AA", "One.flac", 3), copy("bb", "One.flac", 4), copy("cc", "Two.flac", 3)],
            |_| true,
        );
        assert_eq!(found.get("aa").map(String::as_str), Some("Other feed"), "under an earlier download folder");
        assert!(!found.contains_key("bb"), "not the size it was listed at");
        assert!(!found.contains_key("cc"), "not there");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_list_is_whole_only_at_the_size_its_head_names() {
        let dir = std::env::temp_dir().join(format!("ember-feed-whole-{}-{}", std::process::id(), rand::random::<u64>()));
        let path = dir.join("lists").join("3.emulecollection");
        assert!(!list_file_whole(&path, 0), "not there");
        write_list(&path, b"hello").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"hello");
        assert!(!path.with_extension("tmp").exists(), "renamed into place");
        assert!(list_file_whole(&path, 5));
        assert!(!list_file_whole(&path, 6), "cut short");
        write_list(&path, b"hi").unwrap();
        assert!(list_file_whole(&path, 2), "replaced");
        assert!(!list_file_whole(&dir, 0), "a folder");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_list_that_does_not_match_its_head_is_refused() {
        let items = vec![FeedItem {
            ed2k: "00112233445566778899aabbccddeeff".into(),
            name: "song.flac".into(),
            size: 9,
            aich: String::new(),
            blake3: "cd".repeat(32),
            note: "best one".into(),
        }];
        let path = std::env::temp_dir().join(format!("ember-feed-list-{}-{}.emulecollection", std::process::id(), rand::random::<u64>()));
        let (publisher, salt) = ([0x61; 32], [0x62; 16]);
        let matching = |items: &[FeedItem]| {
            let bytes = build_list(&publisher, &salt, "T", "me", items).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            let mut feed = followed(0, 0);
            (feed.publisher, feed.salt) = (hex::encode(publisher), hex::encode(salt));
            feed.list_size = bytes.len() as i64;
            feed.list_ed2k = crate::network::ed2k::hash::ed2k_hash_bytes(&bytes);
            feed.list_blake3 = blake3::hash(&bytes).to_hex().to_string();
            feed.item_count = items.len() as i64;
            feed
        };
        let mut feed = matching(&items);
        assert_eq!(read_list(&path, &feed), Ok(items.clone()));
        feed.item_count = 2;
        assert_eq!(read_list(&path, &feed), Err(ListError::Broken), "not the head's item count");
        feed.item_count = 1;
        feed.list_blake3 = "00".repeat(32);
        assert_eq!(read_list(&path, &feed), Err(ListError::Broken));

        let malformed = [
            FeedItem { ed2k: "ff".repeat(16), blake3: String::new(), ..items[0].clone() },
            FeedItem { ed2k: "zz".repeat(16), ..items[0].clone() },
            FeedItem { ed2k: "ee".repeat(16), size: 0, ..items[0].clone() },
        ];
        for bad in malformed {
            let both = vec![items[0].clone(), bad];
            let feed = matching(&both);
            assert_eq!(read_list(&path, &feed), Err(ListError::Broken), "one entry no one could fetch");
        }
        let feed = matching(&[items[0].clone(), items[0].clone()]);
        assert_eq!(read_list(&path, &feed), Ok(items.clone()), "an entry twice is taken once");

        let _ = std::fs::remove_file(&path);
        assert_eq!(read_list(&path, &feed), Err(ListError::Unreadable), "a file that cannot be read is not broken");
    }

    #[test]
    fn a_republish_signs_what_was_published_not_an_edit_since() {
        let mut feed = OwnFeed {
            salt: "00".repeat(16),
            title: "Edited".into(),
            description: "new words".into(),
            sequence: 7,
            list_ed2k: "11".repeat(16),
            list_blake3: "22".repeat(32),
            list_size: 50,
            item_count: 1,
            total_size: 5,
            created_at: 0,
            published_at: 1,
            refreshed_at: 0,
            published_title: "Published".into(),
            published_description: "old words".into(),
            changed: true,
            pending: None,
            replaced_lists: Vec::new(),
            listed: false,
            listing_sent_at: 0,
            newer: None,
        };
        let head = own_head(&feed).unwrap();
        assert_eq!((head.title.as_str(), head.description.as_str(), head.sequence), ("Published", "old words", 7));
        feed.published_title.clear();
        assert_eq!(own_head(&feed).unwrap().title, "Edited", "published by a build that kept no copy");
    }

    fn own(sequence: i64, pending: Option<OwnPublish>) -> OwnFeed {
        OwnFeed {
            salt: "00".repeat(16),
            title: "T".into(),
            description: String::new(),
            sequence,
            list_ed2k: "11".repeat(16),
            list_blake3: "22".repeat(32),
            list_size: 50,
            item_count: 1,
            total_size: 5,
            created_at: 0,
            published_at: 1,
            refreshed_at: 0,
            published_title: "T".into(),
            published_description: String::new(),
            changed: false,
            pending,
            replaced_lists: Vec::new(),
            listed: false,
            listing_sent_at: 0,
            newer: None,
        }
    }

    fn pending(sequence: i64, list: u8) -> OwnPublish {
        OwnPublish {
            sequence,
            list_ed2k: hex::encode([list; 16]),
            list_blake3: "33".repeat(32),
            list_size: 60,
            item_count: 2,
            total_size: 6,
            title: "T".into(),
            description: String::new(),
        }
    }

    fn found(sequence: u64, list: u8) -> FeedHead {
        FeedHead { list_ed2k_hash: [list; 16], ..pushed(sequence) }
    }

    #[test]
    fn a_republish_sends_yields_to_another_device_or_adopts_its_pending_head() {
        let plain = own(7, None);
        assert_eq!(republish_step(&plain, None), Republish::Send, "nothing found");
        assert_eq!(republish_step(&plain, Some(&found(7, 0x11))), Republish::Send, "its own head");
        assert_eq!(republish_step(&plain, Some(&found(5, 0x44))), Republish::Send, "an older one");
        assert_eq!(republish_step(&plain, Some(&found(9, 0x44))), Republish::Yield, "another device's");

        let waiting = own(7, Some(pending(9, 0x44)));
        assert_eq!(republish_step(&waiting, Some(&found(9, 0x44))), Republish::Adopt(pending(9, 0x44)));
        assert_eq!(republish_step(&waiting, Some(&found(9, 0x55))), Republish::Yield, "another list at that sequence");
        assert_eq!(republish_step(&waiting, Some(&found(7, 0x11))), Republish::Send, "the pending head did not land there");
    }

    #[test]
    fn a_newer_head_naming_a_list_of_ours_is_not_taken_for_another_devices() {
        let waiting = own(7, Some(pending(9, 0x44)));
        assert_eq!(republish_step(&waiting, Some(&found(12, 0x44))), Republish::Send, "the pending list under a replaced head");
        assert_eq!(republish_step(&waiting, Some(&found(12, 0x11))), Republish::Send, "the published list");
        assert_eq!(republish_step(&waiting, Some(&found(12, 0x55))), Republish::Yield);
        assert_eq!(republish_step(&own(7, None), Some(&found(9, 0x11))), Republish::Send, "the published list, nothing pending");
        let twice = OwnFeed { replaced_lists: vec![hex::encode([0x33; 16])], ..waiting };
        assert_eq!(republish_step(&twice, Some(&found(8, 0x33))), Republish::Send, "a publish of ours before the pending one");
        assert_eq!(republish_step(&twice, Some(&found(8, 0x55))), Republish::Yield, "another device's before it");
    }

    /// Once a newer version is known, ours is not sent again, whether or not
    /// it is found this time, until the user publishes over it.
    #[test]
    fn a_feed_with_a_newer_version_elsewhere_waits_for_the_user() {
        let newer = |sequence| Some(NewerHead { sequence, deleted: false });
        let known = OwnFeed { newer: newer(9), ..own(7, None) };
        assert_eq!(republish_step(&known, None), Republish::Yield, "not found this time");
        assert_eq!(republish_step(&known, Some(&found(7, 0x11))), Republish::Yield, "only ours found");
        assert_eq!(republish_step(&known, Some(&found(9, 0x44))), Republish::Yield);
        assert_eq!(republish_step(&known, Some(&found(12, 0x55))), Republish::Yield, "a newer one still");
        assert_eq!(known.newer_waiting(), newer(9));
        assert_eq!(last_sequence(&known), 9, "a publish goes past it");
        assert_eq!(tombstone_of(&known, 1_900_000_000, 5).unwrap().sequence, 10, "and so does a delete");

        let over = OwnFeed { newer: newer(9), ..own(7, Some(pending(10, 0x66))) };
        assert_eq!(over.newer_waiting(), None, "answered");
        assert_eq!(republish_step(&over, None), Republish::Send, "the user published over it");
        assert_eq!(republish_step(&over, Some(&found(9, 0x44))), Republish::Send);
        assert_eq!(republish_step(&over, Some(&found(10, 0x66))), Republish::Adopt(pending(10, 0x66)));
        assert_eq!(republish_step(&over, Some(&found(12, 0x55))), Republish::Yield, "published elsewhere since");
        assert_eq!(last_sequence(&over), 10);
    }

    /// Feeds whose lookups keep failing take their turn with the rest.
    #[test]
    fn a_feed_whose_lookups_fail_does_not_go_first_every_time() {
        let failing = FollowedFeed { salt: "0011".into(), publisher: "failing".into(), checked_at: 100, ..followed(0, 0) };
        let waiting = FollowedFeed { salt: "0012".into(), publisher: "waiting".into(), checked_at: 500, ..followed(0, 0) };
        assert!(last_looked(&failing) < last_looked(&waiting));
        let key = (failing.publisher.clone(), failing.salt.clone());
        missed_lookups().lock().insert(key.clone(), 900);
        assert!(last_looked(&failing) > last_looked(&waiting));
        missed_lookups().lock().remove(&key);
    }

    /// A delete's tombstone is past every head the feed published or left
    /// pending, names no list of it, and so another device of the identity
    /// that still has the feed leaves it be rather than republish over it.
    #[test]
    fn a_tombstone_outranks_every_head_and_another_device_yields_to_it() {
        let now = 1_900_000_000;
        assert_eq!(tombstone_of(&own(0, None), now, 5), None, "never published");
        let deleted = tombstone_of(&own(7, Some(pending(9, 0x44))), now, 5).unwrap();
        assert_eq!(deleted.sequence, 10, "past the pending head, the clock behind");
        assert_eq!((deleted.title.as_str(), deleted.until), ("T", now + FEED_HEAD_TTL_SECS));
        assert!(deleted.due_at > now, "the delete sends it first");
        let only_pending = tombstone_of(&own(0, Some(pending(9, 0x44))), now, 5).unwrap();
        assert_eq!(only_pending.sequence, 10, "a pending head storers may hold");
        assert_eq!(tombstone_of(&own(7, None), now, 50_000).unwrap().sequence, 50_000, "the clock");

        let tombstone = tombstone_head(deleted.sequence as u64, &deleted.title);
        assert!(tombstone.valid() && tombstone.deleted);
        for elsewhere in [own(7, None), own(7, Some(pending(9, 0x44)))] {
            assert_eq!(republish_step(&elsewhere, Some(&tombstone)), Republish::Yield);
        }
        let identity = crate::network::ember::crypto::signing_key_from_bytes(&[4u8; 32]);
        let salt = [6u8; 16];
        let record = SignedRecord::feed_head_record(&salt, &tombstone, &identity, 1).unwrap();
        let blob = [record.data, record.signature.to_vec()].concat();
        let live = SignedRecord::feed_head_record(&salt, &pushed(9), &identity, 2).unwrap();
        let live = [live.data, live.signature.to_vec()].concat();
        let publisher = identity.verifying_key().to_bytes();
        assert_eq!(best_head(&[live, blob], &publisher, &salt), Some(tombstone), "the newest, which a lookup takes");
    }

    fn sent(stored_on: usize, targets: usize, sent: usize) -> EmberPublishResult {
        EmberPublishResult { stored_on, targets, sent }
    }

    #[test]
    fn a_head_is_surely_nowhere_only_when_no_store_of_it_went_out() {
        assert_eq!(placed(&sent(1, 8, 8)), Placed::Stored);
        assert_eq!(placed(&sent(0, 8, 8)), Placed::Unknown, "acks lost or late");
        assert_eq!(placed(&sent(0, 8, 1)), Placed::Unknown, "one sent, the rest unreachable");
        assert_eq!(placed(&sent(0, 8, 0)), Placed::Nowhere, "none could be sent");
        assert_eq!(placed(&sent(0, 0, 0)), Placed::Nowhere, "no node to send to");
    }

    #[test]
    fn a_republish_sends_the_pending_head_while_its_list_is_on_disk() {
        let dir = std::env::temp_dir().join(format!("ember-feed-republish-{}-{}", std::process::id(), rand::random::<u64>()));
        let mut feed = own(7, Some(pending(9, 0x44)));
        assert_eq!(republish_head(&dir, &feed), None, "no list on disk");

        write_list(&own_list_path(&dir, &feed.salt, 7), b"list").unwrap();
        assert_eq!(republish_head(&dir, &feed).map(|(head, pending)| (head.sequence, pending)), Some((7, false)), "the pending list is gone");

        write_list(&own_list_path(&dir, &feed.salt, 9), b"list").unwrap();
        let (head, is_pending) = republish_head(&dir, &feed).unwrap();
        assert!(is_pending);
        assert_eq!((head.sequence, head.list_ed2k_hash, head.item_count), (9, [0x44; 16], 2));

        feed.pending = None;
        assert_eq!(republish_head(&dir, &feed).map(|(head, pending)| (head.sequence, pending)), Some((7, false)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pending_head_is_adopted_once_stored_and_kept_otherwise() {
        assert_eq!(republished(Placed::Stored, true), Republished::Adopted);
        assert_eq!(republished(Placed::Unknown, true), Republished::Retry);
        assert_eq!(republished(Placed::Nowhere, true), Republished::Retry);
        assert_eq!(republished(Placed::Stored, false), Republished::Refreshed);
        assert_eq!(republished(Placed::Unknown, false), Republished::Retry);
        assert_eq!(republished(Placed::Nowhere, false), Republished::Retry);
    }

    #[test]
    fn a_feed_with_a_pending_head_is_due_without_waiting_a_day() {
        let now = 10 * REPUBLISH_SECS;
        let mut feed = own(7, None);
        feed.salt = format!("{:032x}", rand::random::<u128>());
        feed.published_at = now - 60;
        assert!(!republish_due(&feed, now));
        feed.pending = Some(pending(9, 0x44));
        assert!(republish_due(&feed, now));
        republish_retry().lock().insert(feed.salt.clone(), now + REPUBLISH_RETRY_SECS);
        assert!(!republish_due(&feed, now), "after a try, not before its retry");
        assert!(republish_due(&feed, now + REPUBLISH_RETRY_SECS));
        feed.published_at = 0;
        assert!(republish_due(&feed, now + REPUBLISH_RETRY_SECS), "never published, its first head pending");
        republish_retry().lock().remove(&feed.salt);
    }

    /// A republish is due an interval after the last send, whether that was
    /// the user's publish or a republish, and does not move the publish.
    #[test]
    fn a_republish_is_due_an_interval_after_the_last_send() {
        let now = 10 * REPUBLISH_SECS;
        let mut feed = own(7, None);
        feed.salt = format!("{:032x}", rand::random::<u128>());
        feed.published_at = now - 2 * REPUBLISH_SECS;
        assert!(republish_due(&feed, now));
        feed.refreshed_at = now - 60;
        assert!(!republish_due(&feed, now), "republished a minute ago");
        assert!(republish_due(&feed, now - 60 + REPUBLISH_SECS));
        assert_eq!(last_sent(&feed), now - 60);
    }

    /// A feed never found is looked for every few minutes for a day, then as
    /// any other.
    #[test]
    fn a_feed_never_found_is_looked_for_often_at_first() {
        let now = 100 * POLL_SECS;
        let mut feed = followed(0, 0);
        feed.salt = format!("{:032x}", rand::random::<u128>());
        feed.sequence = 0;
        feed.followed_at = now - 600;
        feed.checked_at = now - WAITING_POLL_SECS;
        assert!(lookup_due(&feed, now));
        feed.checked_at = now - WAITING_POLL_SECS + 1;
        assert!(!lookup_due(&feed, now));
        feed.followed_at = now - WAITING_FAST_FOR_SECS;
        feed.checked_at = now - WAITING_POLL_SECS;
        assert!(!lookup_due(&feed, now), "past its first day");
        feed.followed_at = now - 600;
        feed.sequence = 5;
        assert!(!lookup_due(&feed, now), "found once: every half hour");
    }

    /// A deleted feed is looked up once a day, not every half hour.
    #[test]
    fn a_deleted_feed_is_looked_up_once_a_day() {
        let now = 100 * DELETED_POLL_SECS;
        let mut feed = followed(0, 0);
        feed.salt = format!("{:032x}", rand::random::<u128>());
        feed.sequence = 5;
        feed.deleted = true;
        feed.checked_at = now - POLL_SECS - POLL_JITTER_SECS;
        assert!(!lookup_due(&feed, now), "not at the half hour");
        feed.checked_at = now - DELETED_POLL_SECS - POLL_JITTER_SECS;
        assert!(lookup_due(&feed, now));
    }

    /// A listing of the feed carries its head, unless the newest withdraws it;
    /// another feed's or another publisher's does not count.
    #[test]
    fn a_feeds_listing_stands_in_for_its_head() {
        let identity = crate::network::ember::crypto::signing_key_from_bytes(&[21u8; 32]);
        let publisher = identity.verifying_key().to_bytes();
        let salt = [4u8; 16];
        let head = FeedHead { total_size: 1_234, ..pushed(7) };
        let blob = |salt: &FeedSalt, head: &FeedHead, withdrawn: bool, at: i64| {
            let record = SignedRecord::feed_listing_record(salt, head, withdrawn, &identity, at).unwrap();
            [record.data, record.signature.to_vec()].concat()
        };
        let listed = blob(&salt, &head, false, 100);
        let other = blob(&[5u8; 16], &head, false, 200);
        assert_eq!(newest_listed_head(&[listed.clone(), other.clone()], &publisher, &salt), Some(head.clone()));
        assert_eq!(newest_listed_head(std::slice::from_ref(&other), &publisher, &salt), None, "another feed's");
        assert_eq!(newest_listed_head(std::slice::from_ref(&listed), &[9u8; 32], &salt), None, "another publisher's");
        let withdrawn = blob(&salt, &crate::network::ember::feed::withdrawal_head(), true, 300);
        assert_eq!(newest_listed_head(&[listed.clone(), withdrawn.clone()], &publisher, &salt), None);
        let relisted = blob(&salt, &head, false, 400);
        assert_eq!(newest_listed_head(&[withdrawn, relisted], &publisher, &salt), Some(head));
    }

    #[test]
    fn listing_fallback_is_read_at_most_every_so_often() {
        let key = (format!("{:064x}", rand::random::<u128>()), "s".to_string());
        assert!(listing_fallback_due(&key, 1000));
        assert!(!listing_fallback_due(&key, 1000 + LISTING_FALLBACK_SECS - 1));
        assert!(listing_fallback_due(&key, 1000 + LISTING_FALLBACK_SECS));
    }

    #[test]
    fn a_pending_list_replaces_the_one_before_only_once_it_is_recorded() {
        let dir = std::env::temp_dir().join(format!("ember-feed-pending-{}-{}", std::process::id(), rand::random::<u64>()));
        let owner = format!("own:test-{}", rand::random::<u64>());
        let mut feed = own(7, Some(pending(9, 0x47)));
        feed.salt = format!("{:032x}", rand::random::<u128>());
        feed.list_ed2k = hex::encode([0x17; 16]);
        let held = own_lists(&dir, &feed);
        for list in &held {
            write_list(&list.share.path, b"list").unwrap();
        }
        swap_own_lists(&owner, &[], &held);
        let new = OwnList { sequence: 11, hash: [0x67; 16], share: HiddenShare { path: own_list_path(&dir, &feed.salt, 11), ..held[1].share.clone() } };
        write_list(&new.share.path, b"list").unwrap();
        feed_files::share_hidden(new.hash, &owner, new.share.clone());

        assert!(serve_pending(&owner, &feed, &held, new.clone(), || false).is_empty());
        assert!(feed_files::hidden_share(&[0x47; 16]).is_some() && held[1].share.path.exists(), "the pending one recorded still");
        assert!(feed_files::hidden_share(&[0x67; 16]).is_some(), "the new one, which the head sent names");

        assert_eq!(serve_pending(&owner, &feed, &held, new.clone(), || true), vec![[0x47; 16]]);
        assert!(feed_files::hidden_share(&[0x47; 16]).is_none() && !held[1].share.path.exists());
        assert!(feed_files::hidden_share(&[0x17; 16]).is_some() && feed_files::hidden_share(&[0x67; 16]).is_some());

        swap_own_lists(&owner, &[held[0].clone(), new], &[]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_feeds_lists_are_served_until_none_of_its_heads_names_them() {
        let dir = std::env::temp_dir().join(format!("ember-feed-own-{}-{}", std::process::id(), rand::random::<u64>()));
        let owner = format!("own:test-{}", rand::random::<u64>());
        let mut feed = own(7, Some(pending(9, 0x44)));
        feed.salt = format!("{:032x}", rand::random::<u128>());
        let lists = own_lists(&dir, &feed);
        assert_eq!(lists.iter().map(|list| (list.sequence, list.hash)).collect::<Vec<_>>(), vec![(7, [0x11; 16]), (9, [0x44; 16])]);
        for list in &lists {
            write_list(&list.share.path, b"list").unwrap();
        }
        assert!(swap_own_lists(&owner, &[], &lists).is_empty());
        assert!(feed_files::hidden_share(&[0x44; 16]).is_some());

        // A publish of unknown outcome replaces the pending list, keeping the published one.
        let newer = OwnList { sequence: 11, hash: [0x66; 16], share: HiddenShare { path: own_list_path(&dir, &feed.salt, 11), ..lists[1].share.clone() } };
        write_list(&newer.share.path, b"list").unwrap();
        let after = vec![lists[0].clone(), newer.clone()];
        assert_eq!(swap_own_lists(&owner, &lists, &after), vec![[0x44; 16]]);
        assert!(!lists[1].share.path.exists() && lists[0].share.path.exists());

        // The same bytes as the published list: one share, the newer file's,
        // and the published one served again from its own if that goes.
        let same = OwnList { sequence: 13, hash: [0x11; 16], share: HiddenShare { path: own_list_path(&dir, &feed.salt, 13), ..lists[0].share.clone() } };
        write_list(&same.share.path, b"list").unwrap();
        assert!(swap_own_lists(&owner, &[], std::slice::from_ref(&same)).is_empty());
        assert_eq!(feed_files::hidden_share(&[0x11; 16]).map(|share| share.path), Some(same.share.path.clone()));
        assert!(swap_own_lists(&owner, std::slice::from_ref(&same), &after).is_empty());
        assert_eq!(feed_files::hidden_share(&[0x11; 16]).map(|share| share.path), Some(lists[0].share.path.clone()));
        assert!(!same.share.path.exists());

        // Deleted: nothing of it is served.
        let mut released = swap_own_lists(&owner, &after, &[]);
        released.sort();
        assert_eq!(released, vec![[0x11; 16], [0x66; 16]]);
        assert!(feed_files::hidden_share(&[0x11; 16]).is_none() && feed_files::hidden_share(&[0x66; 16]).is_none());
        assert!(!lists[0].share.path.exists() && !newer.share.path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_followed_feeds_files_go_but_the_one_kept_and_other_feeds_stay() {
        let dir = std::env::temp_dir().join(format!("ember-feed-files-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(dir.join("followed")).unwrap();
        let keep = followed_list_path(&dir, "aa", "bb", 2);
        let old = followed_list_path(&dir, "aa", "bb", 1);
        let duplicate = dir.join("followed").join("aa-bb-2 (1).emulecollection");
        let newer = followed_list_path(&dir, "aa", "bb", 3);
        let other = followed_list_path(&dir, "aa", "cc", 1);
        for path in [&keep, &old, &duplicate, &newer, &other] {
            std::fs::write(path, b"x").unwrap();
        }
        remove_followed_files(&dir, "aa", "bb", Some((2, &keep)));
        assert!(keep.exists() && other.exists());
        assert!(newer.exists(), "a newer list being taken up stays");
        assert!(!old.exists() && !duplicate.exists());
        remove_followed_files(&dir, "aa", "bb", None);
        assert!(!keep.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
