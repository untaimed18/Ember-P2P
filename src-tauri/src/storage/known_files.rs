use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use tracing::{info, warn};

use crate::search::index::normalize_path_key;

const MET_HEADER: u8 = 0x0E;
const MET_HEADER_I64TAGS: u8 = 0x0F;

const FT_FILENAME: u8 = 0x01;
const FT_FILESIZE: u8 = 0x02;
/// High 32 bits of a file size, beside a 32-bit `FT_FILESIZE`. Older eMule
/// builds and some mods write large files this way instead of as one u64.
const FT_FILESIZE_HI: u8 = 0x3A;
const FT_AICH_HASH: u8 = 0x27;
// eMule's ids (`Opcodes.h:363, :381, :388-392`).
const FT_ATTRANSFERRED: u8 = 0x50;
const FT_ATREQUESTED: u8 = 0x51;
const FT_ATACCEPTED: u8 = 0x52;
const FT_ATTRANSFERREDHI: u8 = 0x54;
/// Holds an eMule `PR_*` value, not Ember's byte: see [`priority_to_emule`].
const FT_ULPRIORITY: u8 = 0x19;
const FT_KADLASTPUBLISHSRC: u8 = 0x21;
const FT_LASTSHARED: u8 = 0x34;
// Ids Ember wrote before it matched eMule. It also put transferred-hi,
// requested and accepted at 0x51-0x53, which are eMule's requested, accepted
// and category, so those are read the old way only from Ember's own records
// that carry neither [`FT_EMBER_TAGSET`] nor an id only eMule's layout uses
// (see `read_record`). The two below collide with nothing eMule writes to
// known.met and are always accepted.
/// Held Ember's own priority byte, not a `PR_*` value. Still written beside
/// `FT_ULPRIORITY` so a build from before 1.7 keeps the priority; eMule's
/// `CKnownFile` does not read 0x18 (`FT_DLPRIORITY` is a `.part.met` tag) and
/// carries it through as an unknown tag.
const LEGACY_EMBER_FT_ULPRIORITY: u8 = 0x18;
const LEGACY_EMBER_FT_LASTSHARED: u8 = 0x24;
/// Ember-only tag on every record written with eMule's ids above.
const FT_EMBER_TAGSET: u8 = 0xED;
const EMBER_TAGSET_EMULE_IDS: u32 = 1;
// Older Ember builds accidentally wrote the source-publish timestamp with
// eMule's `FT_DL_ACTIVE_TIME` id. Read it for migration, but write the real
// eMule tag above.
const FT_KADLASTPUBLISHSRC_LEGACY_EMBER: u8 = 0x23;
// Ember-only tag (not part of the eMule known.met format): presence with a
// nonzero value means the user explicitly unshared this file while leaving
// it in place under a shared folder. Chosen well outside every FT_* id used
// above so it can never collide with a real eMule tag. Absent (the common
// case) means shared, which keeps old known.met files backward compatible.
const FT_EMBER_UNSHARED: u8 = 0xE0;
// Ember-only tag: last known KAD/source-manager complete-source ("Peers")
// count, refreshed roughly every 60s while connected. Persisted purely so
// the Library UI shows the last-known figure immediately at startup instead
// of resetting to 0 until the next sync — it's a point-in-time gauge, not a
// cumulative counter, so a fresh sync always simply overwrites it.
const FT_EMBER_SOURCES: u8 = 0xE1;
// Ember-only tag: streaming BLAKE3 of file contents (hex). Empty when unknown
// (legacy known.met / not yet hashed). Discovery still keys off eD2K MD4.
const FT_EMBER_FILE_HASH: u8 = 0xE2;
// Ember-only tag: presence with a nonzero value means the user restricted an
// otherwise-shared file to mutual friends. Absent (the common case, and every
// known.met written before this field existed) means the file is public,
// which keeps older catalogs behaving exactly as they did.
//
// 0xE3 rather than 0xE2: this branch already spends 0xE2 on the content hash
// above. See the note in the friends-only commit about keeping the two
// branches on the same id before either ships.
const FT_EMBER_FRIENDS_ONLY: u8 = 0xE3;
/// Last successful Ember DHT *source* publish, unix seconds. Distinct from
/// KAD's `FT_KADLASTPUBLISHSRC`: that tag answers a different schedule.
const FT_EMBER_SOURCE_PUBLISH: u8 = 0xE4;
/// Last successful Ember DHT *keyword* publish, unix seconds. Distinct from
/// the source stamp above: keywords republish on a longer interval, and a
/// restart that treated them as never-published would republish the whole
/// library on launch.
const FT_EMBER_KEYWORD_PUBLISH: u8 = 0xE5;
/// Ember-only tags: media metadata read off the file once, so the Ember keyword
/// publisher has something to announce without re-reading the disk on every
/// republish cycle.
///
/// `SCANNED` is what makes "this file has no media" a durable answer. Without it
/// every archive and installer in the library would be re-probed on every pass,
/// forever, to learn the same nothing.
const FT_EMBER_MEDIA_SCANNED: u8 = 0xE6;
const FT_EMBER_MEDIA_DURATION: u8 = 0xE7;
const FT_EMBER_MEDIA_BITRATE: u8 = 0xE8;
const FT_EMBER_MEDIA_CODEC: u8 = 0xE9;
const FT_EMBER_MEDIA_ARTIST: u8 = 0xEA;
const FT_EMBER_MEDIA_ALBUM: u8 = 0xEB;
const FT_EMBER_MEDIA_TITLE: u8 = 0xEC;

const TAG_STRING: u8 = 0x02;
const TAG_UINT32: u8 = 0x03;
const AICH_BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
// Settings accepts up to 512 shared folders and discovery accepts up to
// 100,000 files per folder. Keep the companion path-index ceiling aligned
// with that supported scale instead of silently retaining only the first
// folder's worth of mappings.
const MAX_KNOWN_PATH_MAPPINGS: usize = 512 * 100_000;

/// Ceiling on the bytes `known.met` may occupy before the loader refuses it.
///
/// Bounds the worst-case allocation against a corrupt or maliciously swapped
/// file. Note this is a *read* ceiling, not a capacity guarantee: at roughly
/// 220 bytes plus 16 per 9.28 MiB part, a library of 1 GiB-average files
/// crosses it near 140k records, far short of what `MAX_KNOWN_PATH_MAPPINGS`
/// above claims to support. Crossing it is treated as "cannot read", never as
/// "reset" — see the `oversize` handling in [`KnownFileList::load`].
const MAX_KNOWN_MET_BYTES: u64 = 256 * 1024 * 1024;

/// Version byte plus record count: the size of a `known.met` with no records.
const KNOWN_MET_HEADER_LEN: u64 = 5;

/// See [`KnownFileList::time_shift_summary`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeShift {
    /// Unmatched files with a record of the same name and size.
    pub files: usize,
    /// The most common difference, file time minus record time, in seconds.
    pub common_delta_secs: i64,
    /// How many of `files` are off by exactly that much.
    pub common_count: usize,
}

/// A string tag from a `.met` file. eMule writes a name that is not plain
/// ASCII twice: first as UTF-8 behind a byte-order mark, then in the local
/// code page. Readers keep the first `FT_FILENAME`, as eMule does, and the
/// mark is not part of the name.
pub(crate) fn decode_met_string(bytes: &[u8]) -> String {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(bytes).into_owned()
}

/// Beside `known.met`, the unix time an eMule import landed. While present,
/// pathless records are not pruned: imported records have no path until the
/// library scan matches each to its file, and pruning first would throw away
/// exactly the hashes the import exists to keep.
pub const PRUNE_HOLD_FILE: &str = "known_prune_hold";
/// The hold ends once the scan has matched enough, or after this long.
const PRUNE_HOLD_SECS: i64 = 14 * 24 * 3600;

/// Start a prune hold for the catalog in `data_dir`. See [`PRUNE_HOLD_FILE`].
pub fn hold_pruning(data_dir: &Path) -> std::io::Result<()> {
    write_prune_hold(&data_dir.join(PRUNE_HOLD_FILE))
}

fn write_prune_hold(marker: &Path) -> std::io::Result<()> {
    crate::security::atomic_write(marker, chrono::Utc::now().timestamp().to_string().as_bytes(), false)
}

/// Whether a hold still applies, releasing it once pruning would do nothing
/// anyway (the scan has caught up) or it has run its course.
///
/// A marker that is there but cannot be read as a time still holds: pruning
/// is the step that cannot be undone, and reading damage as "no hold" would
/// drop the imported records the marker exists to keep. Its clock restarts
/// instead, so the hold still ends on its own.
fn prune_hold_active(known_met: &Path, pathless: usize, ceiling: usize) -> bool {
    let marker = known_met.with_file_name(PRUNE_HOLD_FILE);
    let since = match std::fs::read_to_string(&marker) {
        Ok(text) => text.trim().parse::<i64>().ok(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => None,
    };
    if pathless <= ceiling {
        let _ = std::fs::remove_file(&marker);
        return false;
    }
    let Some(since) = since else {
        if let Err(e) = write_prune_hold(&marker) {
            warn!("known.met: could not rewrite a damaged prune hold ({e}); still holding");
        }
        return true;
    };
    if chrono::Utc::now().timestamp().saturating_sub(since) > PRUNE_HOLD_SECS {
        let _ = std::fs::remove_file(&marker);
        return false;
    }
    true
}

fn quarantined_paths() -> &'static std::sync::Mutex<HashSet<PathBuf>> {
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    SEEN.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Whether this catalog was already copied aside in this process. See the call
/// site in [`KnownFileList::load`] for why the copy is latched rather than
/// repeated.
///
/// Query only: the mark is set by [`mark_quarantined`] *after* a copy succeeds.
/// Marking on the attempt would make a failed copy indistinguishable from a
/// successful one on the next `load`, and the caller treats "quarantined" as
/// proof a backup exists before it lets `save` overwrite the original.
fn already_quarantined(path: &Path) -> bool {
    quarantined_paths()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .contains(path)
}

/// Record that `path` has a surviving backup copy.
fn mark_quarantined(path: &Path) {
    quarantined_paths()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(path.to_path_buf());
}

/// Copy a damaged known.met aside, once per path per process, and say whether
/// a copy now exists.
///
/// Once, because `load` runs at least four times a launch — the AICH
/// migration, the startup hashing pass, the network task's deferred load, and
/// the sharing command, which also runs on every folder-add and library reload
/// — and the catalog is not repaired until the first periodic save up to two
/// minutes later. Copying on each of them produced a distinct timestamped
/// backup per call, roughly a gigabyte of them on one launch against a 256 MiB
/// catalog, with nothing ever deleting any of it.
fn quarantine_copy(path: &Path) -> bool {
    if already_quarantined(path) {
        return true;
    }
    let backup = path.with_extension(format!(
        "met.{}.corrupt",
        chrono::Utc::now().format("%Y%m%d%H%M%S")
    ));
    match std::fs::copy(path, &backup) {
        Ok(_) => {
            crate::security::restrict_file_permissions(&backup);
            mark_quarantined(path);
            warn!("Damaged known.met preserved as {}", backup.display());
            true
        }
        Err(error) => {
            warn!("Failed to preserve damaged known.met: {error}");
            false
        }
    }
}

/// A `known.met` that is there but could not be read, after retries: held by
/// another program, or refused. Nothing is known about what it contains, so
/// unlike a parse failure this is no sign of damage.
#[derive(Debug)]
pub(crate) struct CatalogUnreadable(std::io::Error);

/// Set when the startup scan could not read `known.met`.
static UNREAD_AT_STARTUP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Told to the user of a change known.met did not take.
pub(crate) const NOT_WRITTEN: &str = "Ember's record of your files (known.met, or its index known_paths.dat) could not be read at startup, so it is not being changed; restart Ember and try again";

/// Told to the user of a change to a file the catalog may hold, while the
/// network task has yet to read it.
const NOT_READ_YET: &str = "Ember is still reading its record of your files (known.met); try again in a minute";

/// How long a load at launch goes on trying a catalog another program holds.
const STARTUP_LOAD_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The startup scan resolved the Library without the catalog. The network task
/// reads the file separately and may well succeed a moment later, but the scan
/// could not carry the unshared and friends-only choices of a file edited
/// since, whose new hash nothing else knows, so its row says public. No copy of
/// the catalog counts as authoritative for the rest of the session: nothing is
/// published from it, uploads go to friends alone, and the file is not written
/// over: with this session's records in it, the next launch would find such a
/// file under its new hash, unrestricted, and never look for the old record.
/// A change only known.met could keep fails with [`NOT_WRITTEN`]. The next
/// launch scans with it.
pub(crate) fn note_unread_at_startup() {
    UNREAD_AT_STARTUP.store(true, std::sync::atomic::Ordering::Release);
}

/// See [`note_unread_at_startup`].
pub(crate) fn unread_at_startup() -> bool {
    UNREAD_AT_STARTUP.load(std::sync::atomic::Ordering::Acquire)
}

impl std::fmt::Display for CatalogUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "known.met could not be read: {}", self.0)
    }
}

impl std::error::Error for CatalogUnreadable {}

/// Set one field of a record's media, creating the struct on first sight.
///
/// The fields arrive as separate tags in whatever order they were written, and
/// most records carry none at all, so the struct is built lazily rather than
/// defaulted into every record that will never use it.
fn media_field(
    media: &mut Option<crate::types::MediaMetadata>,
    set: impl FnOnce(&mut crate::types::MediaMetadata),
) {
    set(media.get_or_insert_with(Default::default));
}

#[derive(Debug, Clone)]
pub struct KnownFileRecord {
    pub file_hash: [u8; 16],
    pub part_hashes: Vec<[u8; 16]>,
    pub file_name: String,
    pub file_size: u64,
    pub file_path: String,
    pub aich_hash: String,
    /// Streaming BLAKE3 of file contents (hex). Empty when unknown.
    pub ember_file_hash: String,
    pub modified_at: i64,
    pub all_time_transferred: u64,
    pub all_time_requested: u32,
    pub all_time_accepted: u32,
    pub upload_priority: u8,
    pub last_publish_src: u32,
    pub last_shared: u32,
    /// Whether the user still wants this file offered to the network. Mirrors
    /// `FileInfo::shared` so an explicit per-file "Unshare" (as opposed to
    /// removing the file from a shared folder entirely) survives a restart.
    /// Defaults to `true` so records from before this field existed keep
    /// behaving exactly as they did (nothing was ever persisted as unshared).
    pub is_shared: bool,
    /// Whether an otherwise-shared file is restricted to mutual friends.
    /// Mirrors `FileInfo::friends_only`. Defaults to `false` so records from
    /// before this field existed keep behaving as public shares.
    pub friends_only: bool,
    /// Last known complete-source ("Peers") count, refreshed roughly every
    /// 60s by the source-count sync while connected. See `FT_EMBER_SOURCES`.
    pub complete_sources: u32,
    /// Last time an Ember DHT source record for this file was acknowledged
    /// by a storer, unix seconds. See `FT_EMBER_SOURCE_PUBLISH`. Zero means
    /// never published (or a known.met written before this field existed).
    pub last_ember_source_publish: u32,
    /// Last time Ember DHT *keyword* records for this file were acknowledged
    /// by a storer, unix seconds. See `FT_EMBER_KEYWORD_PUBLISH`. Zero means
    /// never published (or a known.met written before this field existed).
    pub last_ember_keyword_publish: u32,
    /// Media metadata read off the file, for the Ember keyword publisher to
    /// announce. `None` here does not mean "no media" — see
    /// [`Self::media_scanned`] for that.
    pub media: Option<crate::types::MediaMetadata>,
    /// Whether this file has been probed for media at all.
    ///
    /// Separate from `media` being `Some` because "probed, found nothing" is the
    /// answer for most of a library and has to be as durable as a positive one.
    /// Collapsing the two would re-read every archive on every publish pass.
    pub media_scanned: bool,
}

/// Per-physical-path metadata for a content-level known.met record. known.met
/// has one entry per ED2K hash, but a Library can contain several copies of
/// that content with different names and mtimes. Keeping this separately
/// avoids making every non-canonical copy rehash on the next startup.
#[derive(Debug, Clone)]
struct KnownPathEntry {
    hash: [u8; 16],
    path: String,
    size: u64,
    modified_at: i64,
}

/// Where a file with a restriction was, by a path index that is not of this
/// known.met; see [`KnownFileList::carried_paths`].
#[derive(Debug, Clone)]
struct CarriedPath {
    hash: [u8; 16],
    path: String,
    /// What the share intent says of `hash`, where known.met has no record of
    /// it any more.
    stand_in: Option<KnownFileRecord>,
}

/// Whether the share intent keeps `hash` from the open network. Waits for the
/// store to be ready.
fn intent_restricts(hash: &[u8; 16]) -> bool {
    use crate::storage::share_intent;
    share_intent::is_friends_only(hash) || !share_intent::effective_shared(hash, true)
}

/// Copy-on-write map behind [`KnownFileList`], so the periodic save can take
/// its snapshot on the network event loop in O(1) and do the serialization
/// and write on the blocking pool.
///
/// Values sit behind their own `Arc` as well as the table. A mutation while a
/// snapshot is alive copies the table of pointers once (no record, path or
/// hashset is duplicated), then copies only the one value it changes. With a
/// single-`Arc` table the first counter bump during an in-flight save would
/// deep-copy the whole catalogue on the loop, which is the cost this avoids.
struct CowMap<K, V>(Arc<HashMap<K, Arc<V>>>);

impl<K, V> Clone for CowMap<K, V> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

fn unshare<V: Clone>(value: Arc<V>) -> V {
    Arc::try_unwrap(value).unwrap_or_else(|shared| (*shared).clone())
}

impl<K: Eq + Hash + Clone, V: Clone> CowMap<K, V> {
    fn new() -> Self {
        Self(Arc::new(HashMap::new()))
    }

    fn table_mut(&mut self) -> &mut HashMap<K, Arc<V>> {
        Arc::make_mut(&mut self.0)
    }

    fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.get(key).map(|value| &**value)
    }

    fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.0.contains_key(key)
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn values(&self) -> impl Iterator<Item = &V> {
        self.0.values().map(|value| &**value)
    }

    fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.0.iter().map(|(key, value)| (key, &**value))
    }

    /// Unshares the table only when `key` is present.
    fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if !self.0.contains_key(key) {
            return None;
        }
        self.table_mut().get_mut(key).map(Arc::make_mut)
    }

    fn insert(&mut self, key: K, value: V) -> Option<Arc<V>> {
        self.table_mut().insert(key, Arc::new(value))
    }

    fn remove<Q>(&mut self, key: &Q) -> Option<Arc<V>>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        if !self.0.contains_key(key) {
            return None;
        }
        self.table_mut().remove(key)
    }

    fn into_owned(self) -> impl Iterator<Item = (K, V)> {
        unshare(self.0)
            .into_iter()
            .map(|(key, value)| (key, unshare(value)))
    }

    #[cfg(test)]
    fn shares_table_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// The records of a [`KnownFileList`] without its path tables, for a reader on
/// another task. Taken in O(1) like [`KnownFileList::snapshot`], and likewise a
/// later edit of the list copies what it touches instead of writing through.
#[derive(Clone)]
pub struct KnownRecords(CowMap<[u8; 16], KnownFileRecord>);

impl Default for KnownRecords {
    fn default() -> Self {
        Self(CowMap::new())
    }
}

impl KnownRecords {
    pub fn find_by_hash(&self, hash: &[u8; 16]) -> Option<&KnownFileRecord> {
        self.0.get(hash)
    }
}

/// Hashes the user has shared, or returned to the open network, where that is
/// not saved yet or could not be. The Library row already says public, so
/// everything that publishes or uploads to strangers has to ask here too
/// ([`KnownFileList::is_withheld`]). Kept up by the network's `CatalogCommits`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnsettledLifts {
    /// Shares waiting for a save.
    pub shared: HashSet<[u8; 16]>,
    /// Lifts of friends-only waiting for a save.
    pub friends_only: HashSet<[u8; 16]>,
    /// Lifts of either kind that failed, until the Library row says so.
    pub failed: HashSet<[u8; 16]>,
}

impl UnsettledLifts {
    pub fn hashes(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.shared.iter().chain(&self.friends_only).chain(&self.failed)
    }
}

#[derive(Clone)]
pub struct KnownFileList {
    files: CowMap<[u8; 16], KnownFileRecord>,
    /// Keyed by `Arc<str>` so unsharing the table after a snapshot copies
    /// pointers, not every path string.
    path_index: CowMap<Arc<str>, KnownPathEntry>,
    /// How many `path_index` entries point at each hash.
    ///
    /// Only ever consulted to answer "does another path still reference this
    /// content?", which [`Self::add_or_update`] asks every time a path's hash
    /// changes. Answering it by scanning `path_index` made a library rescan
    /// O(changed x total) — with 100k shared files and 5k modified, half a
    /// billion comparisons. A count rather than the paths themselves keeps
    /// the table flat, so unsharing it after a snapshot is one allocation.
    path_refs: Arc<HashMap<[u8; 16], u32>>,
    /// Paths of restricted files from a known_paths.dat that is not of this
    /// known.met, as a crash between writing the two leaves it. Never matched
    /// to a file, which may have changed since: only [`Self::record_at_path`]
    /// answers from here, so that an edited file keeps its restriction. Each
    /// is kept, across saves too, until its path is indexed or forgotten.
    carried_paths: CowMap<Arc<str>, CarriedPath>,
    dirty: bool,
    dirty_generation: u64,
    authoritative: bool,
    /// See [`Self::lost_records`].
    lost_records: bool,
    /// Forgets asked of the placeholder before the catalog on disk was
    /// absorbed, replayed over it then: it would otherwise bring every one of
    /// those paths back. Empty once absorbed.
    forgets_before_absorb: Vec<PendingForget>,
    /// Of this session only; never saved.
    unsettled_lifts: Arc<UnsettledLifts>,
    /// The share intent's denials, which every offer of a complete file asks
    /// after, and the epoch they are of. See [`Self::refresh_denied`].
    denied: Arc<crate::storage::share_intent::DeniedHashes>,
    denied_epoch: u64,
}

#[derive(Clone)]
enum PendingForget {
    Paths(Vec<String>),
    Under { root: String, keep_roots: Vec<String> },
}

/// A catalog's records by file name and size; see
/// [`KnownFileList::name_size_lookup`].
pub struct NameSizeLookup<'a> {
    by_name_size: HashMap<(&'a str, u64), Vec<&'a KnownFileRecord>>,
}

/// Whether a file's time on disk is still the one its record was hashed at,
/// by the rules of [`pick_by_mtime`].
pub fn recorded_mtime_matches(recorded: i64, on_disk: i64) -> bool {
    const FAT_SLACK_SECS: i64 = 2;
    const DST_SHIFT_SECS: i64 = 3600;
    let delta = (recorded - on_disk).abs();
    delta <= FAT_SLACK_SECS || delta == DST_SHIFT_SECS
}

/// Of `candidates`, all named `name` with `size` bytes, the one record that
/// is the file modified at `mtime`, or `None` when none or several are.
///
/// An exact time wins. Failing that, a time off by FAT's 2-second rounding, or
/// by exactly an hour, is still the same file when only one record is that
/// close: the hour is the daylight-saving shift FAT and older NTFS tooling
/// apply to stored times (eMule corrects the same with
/// `AdjustNTFSDaylightFileTime`). Without it an archive carried over from eMule
/// on such a drive was re-hashed in full, which on a multi-terabyte library is
/// days of disk time.
///
/// The hour gets no slack of its own. A shift moves a stored time by the whole
/// hour and nothing else, so a time a few seconds either side of it is a file
/// rewritten about an hour after it was hashed, and keeping its record would
/// share the old hashes for new bytes.
fn pick_by_mtime<'a>(
    candidates: impl Iterator<Item = &'a KnownFileRecord>,
    name: &str,
    size: u64,
    mtime: i64,
) -> Option<&'a KnownFileRecord> {
    let (mut exact, mut exact_count) = (None, 0usize);
    let (mut near, mut near_count) = (None, 0usize);
    for record in candidates {
        if record.modified_at == mtime {
            exact = Some(record);
            exact_count += 1;
        } else if recorded_mtime_matches(record.modified_at, mtime) {
            near = Some(record);
            near_count += 1;
        }
    }
    let (found, count) = if exact_count > 0 {
        (exact, exact_count)
    } else {
        (near, near_count)
    };
    if count > 1 {
        warn!("known.met: ambiguous match for {name} ({size} bytes, mtime {mtime}); rehashing");
        return None;
    }
    found
}

impl KnownFileList {
    /// An empty placeholder — explicitly *not* an authoritative empty catalog.
    ///
    /// The network task starts with one of these and absorbs the real file from
    /// a deferred background load, so between launch and that load the list
    /// knows nothing about what is on disk. See [`Self::save`] for why that
    /// distinction has to survive into the writer.
    pub fn new() -> Self {
        Self {
            files: CowMap::new(),
            path_index: CowMap::new(),
            path_refs: Arc::new(HashMap::new()),
            carried_paths: CowMap::new(),
            dirty: false,
            dirty_generation: 0,
            authoritative: false,
            lost_records: false,
            forgets_before_absorb: Vec::new(),
            unsettled_lifts: Arc::default(),
            denied: Arc::default(),
            denied_epoch: 0,
        }
    }

    /// Take up the share intent's current denials. Never waits.
    pub fn refresh_denied(&mut self) {
        self.denied_epoch = crate::storage::share_intent::intent_epoch();
        self.denied = crate::storage::share_intent::denied_hashes_if_ready();
    }

    pub fn denied_is_stale(&self) -> bool {
        self.denied_epoch != crate::storage::share_intent::intent_epoch()
    }

    pub fn denied(&self) -> &Arc<crate::storage::share_intent::DeniedHashes> {
        &self.denied
    }

    #[cfg(test)]
    pub(crate) fn set_denied_for_tests(&mut self, denied: Arc<crate::storage::share_intent::DeniedHashes>) {
        self.denied = denied;
    }

    /// Whether the user has `hash` unshared, by the share intent. A complete
    /// file is then offered to nobody, whatever its Library row says; the row
    /// can be ahead of a change, or have been put back after one that landed.
    /// Not asked for a download's partial, which is shared as it comes in.
    pub fn is_denied(&self, hash: &[u8; 16]) -> bool {
        self.denied.contains(hash)
    }

    /// [`Self::is_denied`] for a Library row's hash.
    pub fn is_denied_hex(&self, hash_hex: &str) -> bool {
        let mut hash = [0u8; 16];
        hex::decode_to_slice(hash_hex, &mut hash).is_ok() && self.is_denied(&hash)
    }

    pub fn unsettled_lifts(&self) -> &UnsettledLifts {
        &self.unsettled_lifts
    }

    pub fn set_unsettled_lifts(&mut self, lifts: UnsettledLifts) {
        self.unsettled_lifts = Arc::new(lifts);
    }

    /// Whether `hash` must stay off the open network whatever its Library row
    /// says. See [`UnsettledLifts`].
    pub fn is_withheld(&self, hash: &[u8; 16]) -> bool {
        let lifts = &self.unsettled_lifts;
        lifts.shared.contains(hash) || lifts.friends_only.contains(hash) || lifts.failed.contains(hash)
    }

    /// Forget `paths`, files confirmed gone from them: their path entries,
    /// and a record's own path where it was one of them. Returns how many
    /// were known.
    ///
    /// Nothing else ever removed a path entry, so every file deleted, moved
    /// away or dropped with its folder kept one, and kept its record counted
    /// as in the library, beyond [`Self::prune_unreferenced`]'s reach. The
    /// record itself stays, as for any file that left the library, until
    /// that needs the room: a file that comes back still matches it by name,
    /// size and time.
    pub fn forget_paths(&mut self, paths: &[String]) -> usize {
        if !self.authoritative {
            self.forgets_before_absorb.push(PendingForget::Paths(paths.to_vec()));
        }
        self.forget_known_paths(paths)
    }

    fn forget_known_paths(&mut self, paths: &[String]) -> usize {
        let mut forgotten = 0;
        // Records whose own path went while another path still holds their
        // content. Found in one pass afterwards: searching the index per path
        // made forgetting a mirrored folder quadratic, on the network task.
        let mut repoint = HashSet::new();
        for path in paths {
            let key = normalize_path_key(path);
            let carried = self.carried_paths.remove(key.as_str()).is_some();
            let Some(entry) = self.path_index.remove(key.as_str()) else {
                forgotten += usize::from(carried);
                continue;
            };
            self.release_path_ref(&entry.hash);
            if let Some(record) = self.files.get_mut(&entry.hash) {
                if normalize_path_key(&record.file_path) == key {
                    record.file_path.clear();
                    if self.path_refs.contains_key(&entry.hash) {
                        repoint.insert(entry.hash);
                    }
                }
            }
            forgotten += 1;
        }
        if !repoint.is_empty() {
            let mut still_at: HashMap<[u8; 16], KnownPathEntry> = HashMap::new();
            for entry in self.path_index.values() {
                if repoint.contains(&entry.hash) {
                    still_at.entry(entry.hash).or_insert_with(|| entry.clone());
                    if still_at.len() == repoint.len() {
                        break;
                    }
                }
            }
            // The copy's own name and time, which startup matches it by.
            for (hash, entry) in still_at {
                if let Some(record) = self.files.get_mut(&hash) {
                    if let Some(name) = Path::new(&entry.path).file_name() {
                        record.file_name = name.to_string_lossy().into_owned();
                    }
                    record.modified_at = entry.modified_at;
                    record.file_path = entry.path;
                }
            }
        }
        if forgotten > 0 {
            self.touch_dirty();
        }
        forgotten
    }

    /// [`Self::forget_paths`] for every known path under `root` that none of
    /// `keep_roots` still covers: a folder taken out of the library, where a
    /// subfolder or parent of it can still be shared.
    pub fn forget_paths_under(&mut self, root: &str, keep_roots: &[String]) -> usize {
        if !self.authoritative {
            self.forgets_before_absorb.push(PendingForget::Under {
                root: root.to_string(),
                keep_roots: keep_roots.to_vec(),
            });
        }
        self.forget_known_paths_under(root, keep_roots)
    }

    fn forget_known_paths_under(&mut self, root: &str, keep_roots: &[String]) -> usize {
        let under = self.known_paths_under(root, keep_roots);
        self.forget_known_paths(&under)
    }

    fn known_paths_under(&self, root: &str, keep_roots: &[String]) -> Vec<String> {
        self.path_index
            .values()
            .map(|entry| &entry.path)
            .chain(self.carried_paths.values().map(|carried| &carried.path))
            .filter(|path| {
                crate::security::path_within_dir(path, root)
                    && !keep_roots
                        .iter()
                        .any(|keep| crate::security::path_within_dir(path, keep))
            })
            .cloned()
            .collect()
    }

    /// The only way a `path_index` entry is added or replaced, so `path_refs`
    /// cannot drift out of step with it.
    fn index_path(&mut self, key: impl Into<Arc<str>>, entry: KnownPathEntry) {
        let hash = entry.hash;
        let key: Arc<str> = key.into();
        self.carried_paths.remove(&*key);
        if let Some(previous) = self.path_index.insert(key, entry) {
            if previous.hash != hash {
                self.release_path_ref(&previous.hash);
            } else {
                // Same content at the same key: the reference already exists.
                return;
            }
        }
        *Arc::make_mut(&mut self.path_refs).entry(hash).or_insert(0) += 1;
    }

    /// Drop one reference to `hash`, forgetting the counter once it reaches
    /// zero so the map stays the size of the content actually indexed.
    fn release_path_ref(&mut self, hash: &[u8; 16]) {
        if !self.path_refs.contains_key(hash) {
            return;
        }
        let refs = Arc::make_mut(&mut self.path_refs);
        if let Some(count) = refs.get_mut(hash) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                refs.remove(hash);
            }
        }
    }

    /// An O(1) copy for a background save: every later mutation of `self`
    /// copies what it touches instead of writing through to the snapshot.
    pub fn snapshot(&self) -> Self {
        self.clone()
    }

    /// See [`KnownRecords`].
    pub fn records(&self) -> KnownRecords {
        KnownRecords(self.files.clone())
    }

    /// Merge records from a freshly loaded catalog.
    ///
    /// On a hash collision the in-memory row wins for everything that
    /// describes the file *now* — path, name, mtime, share intent, priority —
    /// because a share-scan that ran before this load is the fresher observer
    /// of those. But it must not win for accumulated history, because the
    /// colliding in-memory row is usually not a real observation at all: the
    /// `SharedFilesChangedAck` reconcile fires against the empty placeholder
    /// on a warm start, `record_needs_refresh` reports "needs refresh" for
    /// every hash (nothing is known yet), and the record it then builds takes
    /// the `existing = None` branch — seeding the all-time counters from this
    /// session's (near-zero) values, `last_publish_src` from 0, and
    /// `part_hashes` from nothing. Letting that win discarded the real upload
    /// totals and the per-part MD4 hashsets, and because absorbing makes the
    /// list authoritative, the next save wrote the zeroed rows to disk. The
    /// hashsets were the worse loss: nothing recomputes them until the file is
    /// fully re-hashed, so the client silently stopped being able to serve
    /// AICH recovery for its own library.
    ///
    /// So: cumulative fields take the larger value, and fields that are either
    /// known or absent take whichever side actually has one.
    pub fn absorb_missing_from(&mut self, other: Self) {
        // The placeholder's paths are this session's own observations, made
        // after any forget it was asked for: a folder removed and added back,
        // a file deleted and written anew. The replay below leaves them be.
        let observed: HashSet<String> = if self.forgets_before_absorb.is_empty() {
            HashSet::new()
        } else {
            self.path_index.iter().map(|(key, _)| key.to_string()).collect()
        };
        for (hash, record) in other.files.into_owned() {
            if let Some(live) = self.files.get_mut(&hash) {
                // A share-scan that ran before disk load can insert a
                // rediscovered row with `friends_only = false`. In-memory
                // winning this would drop a persisted restriction.
                if record.friends_only {
                    live.friends_only = true;
                }
                // Monotonic history: never let a placeholder-seeded zero (or a
                // session-only count) walk these backwards.
                live.all_time_transferred =
                    live.all_time_transferred.max(record.all_time_transferred);
                live.all_time_requested = live.all_time_requested.max(record.all_time_requested);
                live.all_time_accepted = live.all_time_accepted.max(record.all_time_accepted);
                live.last_publish_src = live.last_publish_src.max(record.last_publish_src);
                live.last_shared = live.last_shared.max(record.last_shared);
                live.last_ember_source_publish = live
                    .last_ember_source_publish
                    .max(record.last_ember_source_publish);
                // Not that of a file renamed while Ember was closed: it is the
                // old name's. Another copy under another name still has its
                // path in the index.
                let renamed = live.file_name != record.file_name
                    && !record.file_path.is_empty()
                    && self.path_index.get(normalize_path_key(&record.file_path).as_str()).is_none();
                if !renamed {
                    live.last_ember_keyword_publish = live
                        .last_ember_keyword_publish
                        .max(record.last_ember_keyword_publish);
                }
                // Known-or-absent: an empty in-memory value is "not computed
                // this pass", not "known to be empty".
                if live.part_hashes.is_empty() && !record.part_hashes.is_empty() {
                    live.part_hashes = record.part_hashes;
                }
                if live.aich_hash.is_empty() && !record.aich_hash.is_empty() {
                    live.aich_hash = record.aich_hash;
                }
                if live.ember_file_hash.is_empty() && !record.ember_file_hash.is_empty() {
                    live.ember_file_hash = record.ember_file_hash;
                }
                // Point-in-time gauge: keep the last known figure rather than
                // showing 0 until the next source-count sync.
                if live.complete_sources == 0 {
                    live.complete_sources = record.complete_sources;
                }
                // Keyed on `media_scanned` rather than on `media` being `Some`,
                // for the reason the field exists: "probed, found nothing" is a
                // real answer and most of a library's answer. A placeholder row
                // is unprobed, so it has neither — and letting it win discarded
                // the probe *and* its marker, which is worse than the counters
                // above, because the next publish tick then re-reads every media
                // file in the library to learn what disk already knew.
                if !live.media_scanned && record.media_scanned {
                    live.media = record.media;
                    live.media_scanned = true;
                }
                continue;
            }
            if !record.file_path.is_empty() {
                self.index_path(
                    normalize_path_key(&record.file_path),
                    KnownPathEntry {
                        hash,
                        path: record.file_path.clone(),
                        size: record.file_size,
                        modified_at: record.modified_at,
                    },
                );
            }
            self.files.insert(hash, record);
        }
        // Path index entries for hashes we already had stay as-is; disk-only
        // path mappings for absorbed hashes are already inserted above.
        for (path_key, entry) in other.path_index.into_owned() {
            if self.files.contains_key(&entry.hash) && !self.path_index.contains_key(&*path_key) {
                self.index_path(path_key, entry);
            }
        }
        for (path_key, carried) in other.carried_paths.into_owned() {
            if !self.path_index.contains_key(&*path_key) && !self.carried_paths.contains_key(&*path_key) {
                self.carried_paths.insert(path_key, carried);
            }
        }
        // Absorbing a catalog that was actually read off disk is what makes
        // this list safe to write back.
        self.authoritative |= other.authoritative;
        // A partly read catalog is repaired by the next save; a clean absorb
        // with nothing new would otherwise never make one.
        if other.dirty {
            self.mark_dirty();
        }
        if self.authoritative {
            for forget in std::mem::take(&mut self.forgets_before_absorb) {
                let paths = match forget {
                    PendingForget::Paths(paths) => paths,
                    PendingForget::Under { root, keep_roots } => {
                        self.known_paths_under(&root, &keep_roots)
                    }
                };
                let paths = paths
                    .into_iter()
                    .filter(|path| !observed.contains(&normalize_path_key(path)))
                    .collect::<Vec<_>>();
                self.forget_known_paths(&paths);
            }
        }
    }

    /// Parse a `known.met` already read into memory, touching no file.
    ///
    /// For another client's catalog (an eMule import): the interrupted-replace
    /// recovery and the corrupt-file quarantine in [`Self::load_checked`] would
    /// otherwise write into that client's folder.
    pub fn from_bytes(data: &[u8]) -> anyhow::Result<Self> {
        let mut list = Self::new();
        list.parse_known_met(data, false)?;
        list.authoritative = true;
        Ok(list)
    }

    /// Strict loader used by security-policy and share-intent startup. Missing
    /// is a valid empty first-run catalog; read/size/parse failures are
    /// returned so callers can fail closed instead of treating corruption as
    /// an authoritative empty share policy.
    ///
    /// So is a path index that is there but cannot be read just now: without
    /// it a file edited since is not known for the one that was unshared or
    /// kept to friends, and comes up public, and the next save would replace
    /// the index for good. One that is absent or damaged is no more to be had
    /// by trying later, and one that is not this catalog's still says which
    /// paths were restricted ([`Self::carried_paths`]).
    pub fn load_checked(path: &Path) -> anyhow::Result<Self> {
        let mut list = Self::load_records(path)?;
        if list.files.is_empty() {
            return Ok(list);
        }
        let index = path.with_file_name("known_paths.dat");
        let data = crate::storage::config::retry_read(|| {
            crate::security::recover_interrupted_replace(&index);
            match std::fs::read(&index) {
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && crate::security::interrupted_replace_backup_exists(&index) =>
                {
                    Err(std::io::Error::other("an interrupted save of it could not be restored"))
                }
                read => read,
            }
        });
        match data {
            Ok(data) => list.load_path_index(&index, &data),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(CatalogUnreadable(std::io::Error::new(
                    error.kind(),
                    format!("its path index known_paths.dat could not be read: {error}"),
                ))
                .into())
            }
        }
        Ok(list)
    }

    /// [`Self::load_checked`] without the paths of the files, for a caller
    /// that goes by hash alone.
    pub(crate) fn load_records(path: &Path) -> anyhow::Result<Self> {
        let mut list = Self::new();
        let meta = match crate::storage::config::retry_read(|| {
            // Missing is only a real answer when nothing is parked beside it.
            // The restore merely *attempts* the rename and logs a failure, so
            // an interrupted atomic replace whose restore then failed — an AV
            // scanner or indexer holding the name, the same condition that
            // pushed the write onto the replace fallback in the first place —
            // looks exactly like a first run.
            //
            // Calling it one is the silent reset every other arm refuses: the
            // next save would restore the real catalog and at once overwrite
            // it with this empty one. Nor is it damage, which turns sharing
            // off for good: the catalog is whole, and only held just now.
            crate::security::recover_interrupted_replace(path);
            match std::fs::metadata(path) {
                Err(error)
                    if error.kind() == std::io::ErrorKind::NotFound
                        && crate::security::interrupted_replace_backup_exists(path) =>
                {
                    Err(std::io::Error::other(
                        "an interrupted save left it as known.met.ember-replace-bak, which could \
                         not be renamed back. If that keeps happening, rename it to known.met",
                    ))
                }
                meta => meta,
            }
        }) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // No file and nothing parked: a genuine first run, and the
                // empty catalog it produces is authoritative.
                list.authoritative = true;
                return Ok(list);
            }
            Err(error) => return Err(CatalogUnreadable(error).into()),
        };
        if meta.len() > MAX_KNOWN_MET_BYTES {
            anyhow::bail!(
                "known.met too large ({} bytes, max {MAX_KNOWN_MET_BYTES})",
                meta.len()
            );
        }
        let data = crate::storage::config::read_with_retry(path).map_err(CatalogUnreadable)?;
        // Set before parsing, not after: a partial parse clears it, and that
        // verdict has to survive rather than being overwritten here.
        list.authoritative = true;
        list.parse_known_met(&data, true)?;
        Ok(list)
    }

    /// Compatibility loader for non-policy callers. Errors still quarantine
    /// the damaged catalog, but the independent share-intent store is notified
    /// before an empty in-memory list is returned.
    pub fn load(path: &Path) -> Self {
        Self::settle_load(path, Self::load_checked(path))
    }

    /// [`Self::load`] for a load at launch, which costs the session its
    /// publishing if it fails: a program holding known.met or its path index
    /// gets a few seconds to let go. Blocking.
    pub fn load_at_startup(path: &Path) -> Self {
        Self::load_waiting(path, STARTUP_LOAD_WAIT)
    }

    fn load_waiting(path: &Path, wait: std::time::Duration) -> Self {
        let started = std::time::Instant::now();
        loop {
            let loaded = Self::load_checked(path);
            let held = loaded.as_ref().is_err_and(|error| error.is::<CatalogUnreadable>());
            if !held || started.elapsed() >= wait {
                return Self::settle_load(path, loaded);
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
    }

    /// What [`Self::load`] makes of the outcome of [`Self::load_checked`].
    fn settle_load(path: &Path, loaded: anyhow::Result<Self>) -> Self {
        match loaded {
            Ok(mut list) => {
                if !path.exists() {
                    if let Err(error) = crate::storage::share_intent::note_catalog_missing() {
                        tracing::debug!("Could not record missing known.met state: {error}");
                        crate::storage::share_intent::force_unshared_all();
                    }
                } else if !list.authoritative {
                    list.repair_partial_load(path);
                }
                list
            }
            // Not damaged as far as anyone knows, so neither copied aside nor
            // written over: the empty list stays unauthoritative, which `save`
            // refuses and which keeps the session from publishing anything or
            // uploading to anyone but friends.
            //
            // The share-intent store is left alone on purpose. It already
            // holds every unshare and friends-only choice of earlier launches,
            // and both ways of failing closed there outlast this session:
            // `enter_fail_closed` is saved, and `force_unshared_all` makes the
            // Library's rows read unshared, which the reconcile then records
            // as a denial of each (`SharedFilesChangedAck`).
            Err(e) if e.is::<CatalogUnreadable>() => {
                warn!("{e}; leaving it alone and publishing nothing from it this session");
                Self::new()
            }
            Err(e) => {
                // Only a preserved copy makes the fresh list safe to write
                // back: `save` refuses to overwrite a catalog it never read,
                // and after a failed quarantine the damaged file on disk is
                // the only copy of those hashes left.
                let quarantined = path.exists() && quarantine_copy(path);
                warn!("Failed to load known.met: {e}; fail-closed share intent enabled");
                if let Err(intent_error) = crate::storage::share_intent::enter_fail_closed() {
                    warn!("Failed to persist fail-closed share intent: {intent_error}");
                    crate::storage::share_intent::force_unshared_all();
                }
                let mut list = Self::new();
                // A preserved copy is what makes an empty list safe to write
                // back — `save` refuses to overwrite a catalog it never read,
                // and after a failed quarantine the damaged file is the only
                // copy of those hashes left.
                //
                // `!path.exists()` is deliberately *not* enough on its own: with
                // a `.ember-replace-bak` parked beside it, the catalog is still
                // there, and the next save would restore and overwrite it.
                let parked = crate::security::interrupted_replace_backup_exists(path);
                // A catalog that is merely too large to read is not corrupt —
                // every record in it is valid, it just exceeded the read
                // ceiling. Quarantining preserves the bytes, but writing an
                // empty catalog over the original still costs the user a full
                // re-hash to recover from a file that was never damaged. Leave
                // it alone and run with an empty in-memory index instead.
                let oversize = std::fs::metadata(path)
                    .map(|meta| meta.len() > MAX_KNOWN_MET_BYTES)
                    .unwrap_or(false);
                list.authoritative = (quarantined || !path.exists()) && !parked && !oversize;
                list
            }
        }
    }

    /// Make a catalog that parsed only in part safe to write back, so the file
    /// is repaired instead of being left damaged, and never rewritten, for
    /// every session after.
    ///
    /// The damaged file is copied aside first; without that copy the bytes
    /// past the readable part would be lost by the rewrite, so the list stays
    /// unwritable. A tail lost mid-record took any friends-only flags it held
    /// with it, so sharing then fails closed, as for a catalog that could not
    /// be read at all. Stray bytes after complete records lost nothing.
    fn repair_partial_load(&mut self, path: &Path) {
        if !quarantine_copy(path) {
            warn!("known.met read only in part and could not be copied aside; leaving it as it is");
            return;
        }
        if self.lost_records {
            warn!(
                "known.met read only in part: keeping its {} readable records, rewriting it, and \
                 failing closed for the files whose records were lost",
                self.files.len()
            );
            if let Err(error) = crate::storage::share_intent::enter_fail_closed() {
                warn!("Failed to persist fail-closed share intent: {error}");
                crate::storage::share_intent::force_unshared_all();
            }
        } else {
            warn!("known.met had stray bytes after its records; rewriting it without them");
        }
        self.authoritative = true;
        self.mark_dirty();
    }

    /// Whether a parse stopped partway through a record, losing every record
    /// after it.
    pub fn lost_records(&self) -> bool {
        self.lost_records
    }

    /// `own_catalog` is true for Ember's own known.met, whose older records
    /// carry Ember's pre-1.7 tag ids (see [`FT_EMBER_TAGSET`]).
    fn parse_known_met(&mut self, data: &[u8], own_catalog: bool) -> anyhow::Result<()> {
        if data.len() < 5 {
            anyhow::bail!("known.met is truncated");
        }
        let mut cursor = Cursor::new(data);
        let version = cursor.read_u8()?;
        if version != MET_HEADER && version != MET_HEADER_I64TAGS {
            anyhow::bail!("Unknown known.met version: 0x{version:02X}");
        }
        let count = cursor.read_u32::<LittleEndian>()? as usize;

        // Every record has at least mtime + hash + part-count + tag-count.
        // Reject an impossible declared count up front so a truncated file (or
        // corrupt count) reaches `load()`'s quarantine/reset path rather than
        // becoming a valid-looking, permanently shrunken catalog on next save.
        const MIN_RECORD_BYTES: usize = 4 + 16 + 2 + 4;
        let remaining = data.len().saturating_sub(cursor.position() as usize);
        if count > remaining / MIN_RECORD_BYTES {
            anyhow::bail!(
                "known.met declares {count} records but at most {} minimum-size records fit",
                remaining / MIN_RECORD_BYTES
            );
        }

        // No artificial record cap here: `save()` writes the full `files.len()`
        // header, so a hard parse cap would silently drop the tail on restart.
        //
        // A mid-record failure has no framing marker to resync from, so the
        // tail is unreadable either way. What changed is what happens to the
        // *prefix*: it used to be discarded along with it, on the reasoning
        // that keeping it would let the next dirty save truncate the file
        // permanently. That reasoning was sound only because the caller then
        // marked the resulting empty list authoritative — so the choice was
        // between losing the tail and losing everything, and it picked
        // everything. Keeping the prefix and refusing to write it back is
        // strictly better: the app runs with what could be read, and the file
        // on disk is untouched until the user repairs it.
        for record_index in 0..count {
            let record = match Self::read_record(&mut cursor, version, own_catalog) {
                Ok(record) => record,
                Err(e) => {
                    warn!(
                        "failed to parse known.met record {} of {count}: {e} (keeping the {} \
                         records read before it; known.met will not be rewritten until it is \
                         repaired)",
                        record_index + 1,
                        self.files.len()
                    );
                    self.authoritative = false;
                    self.lost_records = true;
                    return Ok(());
                }
            };
            let hash = record.file_hash;
            let path = record.file_path.clone();
            self.files.insert(hash, record);
            if !path.is_empty() {
                // Normalize the key so Windows path-casing differences
                // between sessions still hit on lookup (the record keeps
                // the original-case `file_path`).
                let size = self
                    .files
                    .get(&hash)
                    .map(|record| record.file_size)
                    .unwrap_or_default();
                let modified_at = self
                    .files
                    .get(&hash)
                    .map(|record| record.modified_at)
                    .unwrap_or_default();
                self.index_path(
                    normalize_path_key(&path),
                    KnownPathEntry {
                        hash,
                        path,
                        size,
                        modified_at,
                    },
                );
            }
        }

        // Trailing bytes mean the file is malformed beyond a clean prefix
        // truncate — but every declared record read cleanly, so the catalog in
        // memory is complete and usable. Keep it and decline to write back,
        // rather than throwing away a whole good catalog over a stray byte.
        let consumed = cursor.position() as usize;
        if consumed != data.len() {
            warn!(
                "known.met has {} trailing bytes after its declared {count} records; keeping the \
                 records that parsed and leaving the file alone until it is repaired",
                data.len() - consumed
            );
            self.authoritative = false;
            return Ok(());
        }

        info!("Loaded {} known files from known.met", self.files.len());
        Ok(())
    }

    fn read_record(
        cursor: &mut Cursor<&[u8]>,
        _version: u8,
        own_catalog: bool,
    ) -> anyhow::Result<KnownFileRecord> {
        let modified_at = cursor.read_u32::<LittleEndian>()? as i64;

        let mut file_hash = [0u8; 16];
        cursor.read_exact(&mut file_hash)?;

        // Part-hash count is a u16 on disk (max 65535 ≈ 608 GiB at PARTSIZE),
        // matching eMule's known.met layout and our own writer, which persists
        // up to u16::MAX hashes. Read the full set: an earlier 1000-hash clamp
        // silently dropped trailing part hashes for files larger than ~9.06 GiB
        // on reload, desyncing the in-memory hashset from what was saved.
        let part_count = cursor.read_u16::<LittleEndian>()? as usize;
        let pos = cursor.position() as usize;
        let remaining = cursor.get_ref().len().saturating_sub(pos);
        let max_parts_from_remaining = remaining / 16;
        if part_count > max_parts_from_remaining {
            anyhow::bail!(
                "known.met record claims {part_count} part hashes but only {max_parts_from_remaining} fit in remaining input"
            );
        }
        let mut part_hashes = Vec::with_capacity(part_count);
        for _ in 0..part_count {
            let mut ph = [0u8; 16];
            cursor.read_exact(&mut ph)?;
            part_hashes.push(ph);
        }

        let tag_count = cursor.read_u32::<LittleEndian>()? as usize;
        if tag_count > 5000 {
            anyhow::bail!("implausible tag count {tag_count} in known.met record");
        }

        let mut record = KnownFileRecord {
            file_hash,
            part_hashes,
            file_name: String::new(),
            file_size: 0,
            file_path: String::new(),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            modified_at,
            all_time_transferred: 0,
            all_time_requested: 0,
            all_time_accepted: 0,
            upload_priority: 0,
            last_publish_src: 0,
            last_shared: 0,
            is_shared: true,
            friends_only: false,
            complete_sources: 0,
            last_ember_source_publish: 0,
            last_ember_keyword_publish: 0,
            media: None,
            media_scanned: false,
        };
        // 0x51-0x53 mean different things in eMule's records and in Ember's
        // pre-1.7 ones, so they are resolved once the whole record (and
        // whether it carries `FT_EMBER_TAGSET`) has been read.
        let mut tag_51 = None;
        let mut tag_52 = None;
        let mut tag_53 = None;
        let mut transferred_hi = None;
        let mut emule_priority = None;
        let mut legacy_priority = None;
        let mut emule_last_shared = false;
        let mut emule_ids = !own_catalog;

        for _ in 0..tag_count {
            let tag_type = cursor.read_u8()?;
            let name_id = if tag_type & 0x80 != 0 {
                cursor.read_u8()?
            } else {
                let name_len = cursor.read_u16::<LittleEndian>()? as usize;
                let mut name_buf = vec![0u8; name_len];
                cursor.read_exact(&mut name_buf)?;
                if name_len == 1 {
                    name_buf[0]
                } else {
                    0
                }
            };

            let real_type = if tag_type & 0x80 != 0 {
                tag_type & 0x7F
            } else {
                tag_type
            };
            match real_type {
                TAG_STRING => {
                    let slen = cursor.read_u16::<LittleEndian>()? as usize;
                    let clamped = slen.min(4096);
                    let mut sbuf = vec![0u8; clamped];
                    cursor.read_exact(&mut sbuf)?;
                    if slen > clamped {
                        let skip = (slen - clamped) as u64;
                        let new_pos = cursor.position() + skip;
                        if new_pos > cursor.get_ref().len() as u64 {
                            anyhow::bail!("string tag length {slen} exceeds data boundary");
                        }
                        cursor.set_position(new_pos);
                    }
                    let s = decode_met_string(&sbuf);
                    match name_id {
                        FT_FILENAME if record.file_name.is_empty() => record.file_name = s,
                        FT_AICH_HASH => record.aich_hash = normalize_aich_hash(&s),
                        FT_EMBER_FILE_HASH => record.ember_file_hash = s,
                        FT_EMBER_MEDIA_CODEC => {
                            media_field(&mut record.media, |m| m.codec = Some(s))
                        }
                        FT_EMBER_MEDIA_ARTIST => {
                            media_field(&mut record.media, |m| m.artist = Some(s))
                        }
                        FT_EMBER_MEDIA_ALBUM => {
                            media_field(&mut record.media, |m| m.album = Some(s))
                        }
                        FT_EMBER_MEDIA_TITLE => {
                            media_field(&mut record.media, |m| m.title = Some(s))
                        }
                        _ => {}
                    }
                }
                TAG_UINT32 => {
                    let v = cursor.read_u32::<LittleEndian>()?;
                    match name_id {
                        // Either half may come first, so neither clears the other.
                        FT_FILESIZE => {
                            record.file_size = (record.file_size & 0xFFFF_FFFF_0000_0000) | v as u64;
                        }
                        FT_FILESIZE_HI => {
                            record.file_size =
                                (record.file_size & 0x0000_0000_FFFF_FFFF) | ((v as u64) << 32);
                        }
                        FT_ATTRANSFERRED => {
                            record.all_time_transferred =
                                (record.all_time_transferred & 0xFFFF_FFFF_0000_0000) | v as u64;
                        }
                        FT_ATTRANSFERREDHI => transferred_hi = Some(v),
                        0x51 => tag_51 = Some(v),
                        0x52 => tag_52 = Some(v),
                        0x53 => tag_53 = Some(v),
                        FT_ULPRIORITY => emule_priority = Some(v),
                        LEGACY_EMBER_FT_ULPRIORITY => legacy_priority = Some(v),
                        FT_EMBER_TAGSET => emule_ids |= v >= EMBER_TAGSET_EMULE_IDS,
                        FT_KADLASTPUBLISHSRC | FT_KADLASTPUBLISHSRC_LEGACY_EMBER => {
                            record.last_publish_src = v;
                        }
                        FT_LASTSHARED => {
                            record.last_shared = v;
                            emule_last_shared = true;
                        }
                        LEGACY_EMBER_FT_LASTSHARED => record.last_shared = v,
                        FT_EMBER_UNSHARED => record.is_shared = v == 0,
                        FT_EMBER_FRIENDS_ONLY => record.friends_only = v != 0,
                        FT_EMBER_SOURCES => record.complete_sources = v,
                        FT_EMBER_SOURCE_PUBLISH => record.last_ember_source_publish = v,
                        FT_EMBER_KEYWORD_PUBLISH => record.last_ember_keyword_publish = v,
                        FT_EMBER_MEDIA_SCANNED => record.media_scanned = v != 0,
                        FT_EMBER_MEDIA_DURATION => {
                            media_field(&mut record.media, |m| m.duration = Some(v))
                        }
                        FT_EMBER_MEDIA_BITRATE => {
                            media_field(&mut record.media, |m| m.bitrate = Some(v))
                        }
                        _ => {}
                    }
                }
                // Writers that pick the smallest integer type (aMule, mods)
                // store a small file's size in these.
                0x08 => {
                    let v = cursor.read_u16::<LittleEndian>()?;
                    if name_id == FT_FILESIZE {
                        record.file_size = v as u64;
                    }
                }
                0x09 => {
                    let v = cursor.read_u8()?;
                    if name_id == FT_FILESIZE {
                        record.file_size = v as u64;
                    }
                }
                0x0B => {
                    let v = cursor.read_u64::<LittleEndian>()?;
                    if name_id == FT_FILESIZE {
                        record.file_size = v;
                    }
                }
                0x01 => {
                    let mut skip = [0u8; 16];
                    cursor.read_exact(&mut skip)?;
                }
                0x04 => {
                    cursor.read_f32::<LittleEndian>()?;
                }
                0x05 => {
                    cursor.read_u8()?;
                }
                // eMule's `TAGTYPE_BOOLARRAY`. Skipped rather than read,
                // exactly as the sibling `.part.met` reader does — without it
                // any catalog carrying one (from eMule, aMule, a mod, or a
                // future Ember build that is later downgraded) failed to parse,
                // and a parse failure used to cost the user the whole index.
                0x06 => {
                    let count = cursor.read_u16::<LittleEndian>()? as u64;
                    let byte_count = count.div_ceil(8);
                    let new_pos = cursor
                        .position()
                        .checked_add(byte_count)
                        .filter(|&p| p <= cursor.get_ref().len() as u64)
                        .ok_or_else(|| {
                            anyhow::anyhow!("bool-array tag of {count} bits exceeds data")
                        })?;
                    cursor.set_position(new_pos);
                }
                0x07 => {
                    let blen = cursor.read_u32::<LittleEndian>()? as u64;
                    let new_pos = cursor
                        .position()
                        .checked_add(blen)
                        .filter(|&p| p <= cursor.get_ref().len() as u64)
                        .ok_or_else(|| anyhow::anyhow!("blob tag length {blen} exceeds data"))?;
                    cursor.set_position(new_pos);
                }
                0x0A => {
                    let blen = cursor.read_u8()? as usize;
                    let mut skip = vec![0u8; blen];
                    cursor.read_exact(&mut skip)?;
                }
                t if (0x11..=0x20).contains(&t) => {
                    let len = (t - 0x11 + 1) as usize;
                    let mut sbuf = vec![0u8; len];
                    cursor.read_exact(&mut sbuf)?;
                    let s = decode_met_string(&sbuf);
                    match name_id {
                        FT_FILENAME if record.file_name.is_empty() => record.file_name = s,
                        FT_AICH_HASH => record.aich_hash = normalize_aich_hash(&s),
                        FT_EMBER_FILE_HASH => record.ember_file_hash = s,
                        _ => {}
                    }
                }
                _ => {
                    anyhow::bail!(
                        "Unknown known.met tag type 0x{:02X} at position {}, cannot skip value",
                        real_type,
                        cursor.position(),
                    );
                }
            }
        }

        // Ember before 1.7 never wrote these ids, and eMule always writes
        // `FT_LASTSHARED`, so a catalog copied over from eMule by hand reads
        // as eMule's even without our marker.
        emule_ids |= emule_priority.is_some() || transferred_hi.is_some() || emule_last_shared;
        let (requested, accepted, hi) = if emule_ids {
            (tag_51, tag_52, transferred_hi)
        } else {
            // Ember's pre-1.7 layout: 0x51 transferred-hi, 0x52 requested,
            // 0x53 accepted.
            (tag_52, tag_53, tag_51.or(transferred_hi))
        };
        record.all_time_requested = requested.unwrap_or(0);
        record.all_time_accepted = accepted.unwrap_or(0);
        if let Some(hi) = hi {
            record.all_time_transferred =
                (record.all_time_transferred & 0x0000_0000_FFFF_FFFF) | (u64::from(hi) << 32);
        }
        if let Some(pr) = emule_priority {
            record.upload_priority = priority_from_emule(pr);
        } else if let Some(p) = legacy_priority {
            record.upload_priority = p as u8;
        }

        Ok(record)
    }

    /// Look up a known file by path, size, and mtime to skip re-hashing. One
    /// lookup at a time; a pass over many files uses
    /// [`Self::find_by_path_and_meta_in`].
    #[cfg(test)]
    pub fn find_by_path_and_meta(
        &self,
        path: &str,
        size: u64,
        mtime: i64,
    ) -> Option<&KnownFileRecord> {
        if let Some(entry) = self.path_index.get(normalize_path_key(path).as_str()) {
            if let Some(record) = self.files.get(&entry.hash) {
                if entry.size == size && entry.modified_at == mtime {
                    return Some(record);
                }
            }
        }
        // Fallback: match by name + size + mtime (eMule's FindKnownFile approach).
        // The known.met format doesn't persist file paths, so after a restart
        // the path_index is empty and we must match by metadata instead.
        self.find_by_name_and_meta(
            std::path::Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default()
                .as_ref(),
            size,
            mtime,
        )
    }

    /// eMule-compatible lookup: match by filename, size, and modified time.
    /// Used when file paths aren't available (e.g. after loading from known.met).
    ///
    /// Safety: when multiple stored records share the same (name, size, mtime)
    /// tuple we intentionally return `None` rather than pick an arbitrary one.
    /// Returning the wrong record here would attribute a file's hash/AICH to
    /// the wrong path on disk, causing uploads/downloads to serve corrupted
    /// data. The next indexer pass will rehash the file and re-establish a
    /// unique association via `path_index`.
    ///
    /// TODO: persist an inode/NtfsFileID discriminator alongside the record
    /// so ambiguous matches can be resolved without a rehash. Requires a
    /// known.met format-version bump (add a new tag).
    #[cfg(test)]
    pub fn find_by_name_and_meta(
        &self,
        name: &str,
        size: u64,
        mtime: i64,
    ) -> Option<&KnownFileRecord> {
        pick_by_mtime(
            self.files
                .values()
                .filter(|r| r.file_name == name && r.file_size == size),
            name,
            size,
            mtime,
        )
    }

    /// The records by file name and size, for a pass that matches many files
    /// against this catalog. [`Self::find_by_name_and_meta`] walks every
    /// record, so a scan of N new or changed files against N records cost N²:
    /// minutes of a blocked worker on the first scan after an eMule import.
    pub fn name_size_lookup(&self) -> NameSizeLookup<'_> {
        let mut by_name_size: HashMap<(&str, u64), Vec<&KnownFileRecord>> = HashMap::new();
        for record in self.files.values() {
            by_name_size
                .entry((record.file_name.as_str(), record.file_size))
                .or_default()
                .push(record);
        }
        NameSizeLookup { by_name_size }
    }

    /// [`Self::find_by_path_and_meta`] with its fallback answered by `lookup`,
    /// which must have been built from this catalog.
    pub fn find_by_path_and_meta_in<'a>(
        &'a self,
        lookup: &NameSizeLookup<'a>,
        path: &str,
        size: u64,
        mtime: i64,
    ) -> Option<&'a KnownFileRecord> {
        if let Some(entry) = self.path_index.get(normalize_path_key(path).as_str()) {
            if let Some(record) = self.files.get(&entry.hash) {
                if entry.size == size && entry.modified_at == mtime {
                    return Some(record);
                }
            }
        }
        let name = std::path::Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        let candidates = lookup
            .by_name_size
            .get(&(name.as_ref(), size))
            .map(Vec::as_slice)
            .unwrap_or_default();
        pick_by_mtime(candidates.iter().copied(), &name, size, mtime)
    }

    /// The record last stored for `path`, whatever its size and modified time
    /// now are. Not an identity (the bytes may have changed since); for what
    /// the user decided about the file at that path.
    ///
    /// Of a path known only from an index that is not of this catalog
    /// ([`Self::carried_paths`]) it may be the wrong record, and only ever a
    /// restricted one: use it to narrow what is shared, never to widen it.
    pub fn record_at_path(&self, path: &str) -> Option<&KnownFileRecord> {
        let key = normalize_path_key(path);
        if let Some(entry) = self.path_index.get(key.as_str()) {
            return self.files.get(&entry.hash);
        }
        let carried = self.carried_paths.get(key.as_str())?;
        self.files.get(&carried.hash).or(carried.stand_in.as_ref())
    }

    /// Keep where `entry` says a file was in [`Self::carried_paths`], if that
    /// file is restricted.
    fn carry_path(&mut self, entry: KnownPathEntry) {
        let key = normalize_path_key(&entry.path);
        let record = self.files.get(&entry.hash);
        let restricted = record.is_some_and(|record| !record.is_shared || record.friends_only)
            || intent_restricts(&entry.hash);
        if !restricted || self.path_index.contains_key(key.as_str()) {
            return;
        }
        let stand_in = record.is_none().then(|| KnownFileRecord {
            file_hash: entry.hash,
            part_hashes: Vec::new(),
            file_name: String::new(),
            file_size: 0,
            file_path: String::new(),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            modified_at: 0,
            all_time_transferred: 0,
            all_time_requested: 0,
            all_time_accepted: 0,
            // Not known; 0 would say "very low".
            upload_priority: priority_str_to_u8("normal"),
            last_publish_src: 0,
            last_shared: 0,
            is_shared: crate::storage::share_intent::effective_shared(&entry.hash, true),
            friends_only: crate::storage::share_intent::is_friends_only(&entry.hash),
            complete_sources: 0,
            last_ember_source_publish: 0,
            last_ember_keyword_publish: 0,
            media: None,
            media_scanned: false,
        });
        self.carried_paths
            .insert(key.into(), CarriedPath { hash: entry.hash, path: entry.path, stand_in });
    }

    /// Of files this catalog did not match, how many it holds a record for
    /// under the same name and size but another modification time, and the
    /// difference most of them share. A library off by one amount throughout
    /// is a clock or time-zone shift on the drive, not new files. For the
    /// startup log, which is all a user can send.
    pub fn time_shift_summary<'a>(
        &self,
        unmatched: impl IntoIterator<Item = (&'a str, u64, i64)>,
    ) -> Option<TimeShift> {
        use std::collections::HashMap;
        // Nearest difference found so far for each unmatched (size, name).
        let mut wanted: HashMap<u64, HashMap<&'a str, (i64, Option<i64>)>> = HashMap::new();
        for (name, size, mtime) in unmatched {
            wanted.entry(size).or_default().insert(name, (mtime, None));
        }
        for record in self.files.values() {
            let Some(slot) = wanted
                .get_mut(&record.file_size)
                .and_then(|by_name| by_name.get_mut(record.file_name.as_str()))
            else {
                continue;
            };
            let delta = slot.0 - record.modified_at;
            if slot.1.is_none_or(|best| delta.abs() < best.abs()) {
                slot.1 = Some(delta);
            }
        }
        let mut tally: HashMap<i64, usize> = HashMap::new();
        for (_, delta) in wanted.values().flat_map(HashMap::values) {
            if let Some(delta) = delta {
                *tally.entry(*delta).or_default() += 1;
            }
        }
        let files = tally.values().sum();
        let (common_delta_secs, common_count) = tally.into_iter().max_by_key(|(_, count)| *count)?;
        Some(TimeShift {
            files,
            common_delta_secs,
            common_count,
        })
    }

    pub fn find_by_hash(&self, hash: &[u8; 16]) -> Option<&KnownFileRecord> {
        self.files.get(hash)
    }

    /// Companion to `find_by_hash` for callers that need to mutate a
    /// known-file record in-place (e.g. bumping cumulative counters).
    pub fn find_by_hash_mut(&mut self, hash: &[u8; 16]) -> Option<&mut KnownFileRecord> {
        self.files.get_mut(hash)
    }

    /// Every known-file record, for hydrating session state from disk.
    pub fn iter_records(&self) -> impl Iterator<Item = &KnownFileRecord> {
        self.files.values()
    }

    /// Persist an Ember source-publish timestamp without replacing the rest
    /// of the record. No-op when the hash is unknown or the value is unchanged.
    pub fn set_last_ember_source_publish(&mut self, hash: &[u8; 16], unix: u32) {
        if let Some(record) = self.files.get_mut(hash) {
            if record.last_ember_source_publish != unix {
                record.last_ember_source_publish = unix;
                self.touch_dirty();
            }
        }
    }

    /// Record the result of probing a file for media, including the negative
    /// result. No-op when the hash is unknown or nothing changed.
    ///
    /// `media` is what the probe found; `None` means the file has none. Either way
    /// the file is marked scanned, so it is never probed again — the point of
    /// persisting this is that a disk read per file per republish cycle is a cost
    /// the publisher should pay once.
    pub fn set_media(&mut self, hash: &[u8; 16], media: Option<crate::types::MediaMetadata>) {
        if let Some(record) = self.files.get_mut(hash) {
            if record.media_scanned && record.media == media {
                return;
            }
            record.media = media;
            record.media_scanned = true;
            self.touch_dirty();
        }
    }

    /// What a file's media probe found, and whether it has happened at all.
    /// `None` for a hash known.met has never heard of.
    pub fn media_for(
        &self,
        hash: &[u8; 16],
    ) -> Option<(bool, Option<crate::types::MediaMetadata>)> {
        self.files
            .get(hash)
            .map(|r| (r.media_scanned, r.media.clone()))
    }

    /// Persist an Ember keyword-publish timestamp without replacing the rest
    /// of the record. No-op when the hash is unknown or the value is unchanged.
    pub fn set_last_ember_keyword_publish(&mut self, hash: &[u8; 16], unix: u32) {
        if let Some(record) = self.files.get_mut(hash) {
            if record.last_ember_keyword_publish != unix {
                record.last_ember_keyword_publish = unix;
                self.touch_dirty();
            }
        }
    }

    /// Manually flag the in-memory list as dirty so the next save will
    /// flush even when no `add_or_update` happened (used by callers
    /// that mutate a record via `find_by_hash_mut`).
    pub fn mark_dirty(&mut self) {
        self.touch_dirty();
    }

    fn touch_dirty(&mut self) {
        self.dirty = true;
        self.dirty_generation = self.dirty_generation.saturating_add(1);
    }

    /// Decide whether the on-disk known-file record matches what we just
    /// discovered for this file, or whether we need to refresh the
    /// record. Returns `true` if any of `file_path`, `modified_at`,
    /// `file_size`, `aich_hash`, or `ember_file_hash` (the last two only
    /// when the discovery supplies one) has drifted from the stored value.
    ///
    /// The discovered name is deliberately *not* compared, which the parameter
    /// name records. On a case-insensitive filesystem a rename that changes
    /// only capitalisation leaves the path key, size and mtime identical, so
    /// `known.met` keeps the old spelling until something else forces a
    /// refresh. Adding the comparison would mean re-persisting every record
    /// whose stored name merely differs in case from the one the scan
    /// produced, which is not obviously the better trade.
    ///
    /// Used by the `SharedFilesChanged` handler to break the
    /// "permanent rehash loop" that fires whenever any external
    /// process (Defender, indexing, cloud sync, copy-with-mtime-
    /// preserved) touches a shared file's metadata: the next
    /// discovery's `find_by_path_and_meta` rejects the stale `mtime`,
    /// the rehash produces an identical hash, and without a refresh
    /// here the record's `modified_at` would stay stale forever and
    /// every subsequent reload would rehash the same files again.
    pub fn record_needs_refresh(
        &self,
        hash: &[u8; 16],
        discovered_path: &str,
        discovered_size: u64,
        discovered_mtime: i64,
        _discovered_name: &str,
        discovered_aich: &str,
        discovered_ember: &str,
    ) -> bool {
        if let Some(entry) = self
            .path_index
            .get(normalize_path_key(discovered_path).as_str())
        {
            return entry.hash != *hash
                || entry.size != discovered_size
                || entry.modified_at != discovered_mtime
                || (!discovered_aich.is_empty()
                    && self
                        .files
                        .get(hash)
                        .is_none_or(|record| record.aich_hash != discovered_aich))
                // Same rule for the Ember digest. Omitting it meant the
                // startup migration recomputed BLAKE3 for the whole library,
                // found every other field unchanged, skipped the write, and
                // rehashed the identical files again on the next launch —
                // forever.
                || (!discovered_ember.is_empty()
                    && self
                        .files
                        .get(hash)
                        .is_none_or(|record| record.ember_file_hash != discovered_ember));
        }
        match self.files.get(hash) {
            None => true,
            // A new physical path for existing content must be persisted
            // independently. Do not compare it to the content record's
            // canonical name/mtime: those belong to another copy.
            Some(_) => true,
        }
    }

    pub fn add_or_update(&mut self, record: KnownFileRecord) {
        let hash = record.file_hash;
        let new_path = record.file_path.clone();
        if !new_path.is_empty() {
            // `path_index` keys are normalized (case-folded on Windows); compare
            // and mutate via the normalized form throughout so a re-share with
            // different path casing updates the same entry instead of
            // accumulating a stale duplicate.
            let new_key = normalize_path_key(&new_path);
            if let Some(old_entry) = self.path_index.get(new_key.as_str()) {
                let old_hash = old_entry.hash;
                if old_hash != hash {
                    // `new_key` is itself one of `old_hash`'s references, so
                    // "some other path still points at it" is exactly a count
                    // above one. This used to be a full scan of `path_index`
                    // per changed file.
                    let other_refs =
                        self.path_refs.get(&old_hash).copied().unwrap_or(0) > 1;
                    if !other_refs {
                        self.files.remove(&old_hash);
                    }
                }
            }
            self.index_path(
                new_key,
                KnownPathEntry {
                    hash,
                    path: new_path,
                    size: record.file_size,
                    modified_at: record.modified_at,
                },
            );
        }
        if let Some(existing) = self.files.get_mut(&hash) {
            // Counters are content-wide, but path/name/mtime belong to one
            // canonical copy. Keep that canonical metadata when another
            // duplicate is reconciled and update fields that are genuinely
            // content-wide or newly available.
            //
            // Part hashes follow the same "newly available" rule as the AICH
            // root and the Ember digest below, and for the same reason: an
            // empty incoming value means "not computed this pass", not "this
            // file has none". The reconcile says so itself — it hands back the
            // stored list when it is intact, a freshly computed one when the
            // hash pass left one behind, and an empty vector only when it has
            // nothing to offer, logging that the read is "deferred ... until
            // the next hash pass". Taking that vector unconditionally turned
            // "nothing to offer" into an erasure, which is the one outcome
            // none of the three callers wanted.
            //
            // The exception is a stored list that does not describe the file
            // sitting beside it. `known.met` is what answers
            // `OP_HASHSETREQUEST`, so a wrong-length hashset is worse than no
            // hashset: it cannot verify, and a peer that trusts it re-fetches
            // on every part. Judged against `existing.file_size` rather than
            // the incoming record's, because those two are the pair that has
            // to be self-consistent — the incoming size belongs to whichever
            // copy is being reconciled, which for a duplicate is not the copy
            // these hashes were computed from.
            if !record.part_hashes.is_empty() {
                existing.part_hashes = record.part_hashes;
            } else if existing.part_hashes.len()
                != crate::network::ed2k::hash::ed2k_known_met_part_hash_count(existing.file_size)
            {
                existing.part_hashes.clear();
            }
            if !record.aich_hash.is_empty() {
                existing.aich_hash = record.aich_hash;
            }
            // Same "newly available" rule as the AICH root above. Without this
            // the startup BLAKE3 migration recomputed the digest, handed it to
            // the reconcile, and had it dropped here — so the digest only ever
            // reached disk via the shutdown checkpoint, and any crash or
            // force-quit re-hashed the whole library on the next launch.
            if !record.ember_file_hash.is_empty() {
                existing.ember_file_hash = record.ember_file_hash;
            }
            existing.upload_priority = record.upload_priority;
            existing.is_shared = record.is_shared;
            existing.friends_only = record.friends_only;
            existing.complete_sources = record.complete_sources;
            if record.last_ember_source_publish > 0 {
                existing.last_ember_source_publish = record.last_ember_source_publish;
            }
            if record.last_ember_keyword_publish > 0 {
                existing.last_ember_keyword_publish = record.last_ember_keyword_publish;
            }
            existing.last_publish_src = record.last_publish_src;
            existing.last_shared = record.last_shared;
            if existing.file_path.is_empty()
                || normalize_path_key(&existing.file_path) == normalize_path_key(&record.file_path)
            {
                existing.file_name = record.file_name;
                existing.file_size = record.file_size;
                existing.file_path = record.file_path;
                existing.modified_at = record.modified_at;
            }
        } else {
            self.files.insert(hash, record);
        }
        self.touch_dirty();
    }

    /// Increment all-time request/accept counters (eMule-style per-file upload interest).
    pub fn bump_share_interest(&mut self, hash: &[u8; 16], requested: u32, accepted: u32) -> bool {
        if requested == 0 && accepted == 0 {
            return true;
        }
        if let Some(record) = self.files.get_mut(hash) {
            record.all_time_requested = record.all_time_requested.saturating_add(requested);
            record.all_time_accepted = record.all_time_accepted.saturating_add(accepted);
            self.touch_dirty();
            true
        } else {
            false
        }
    }

    /// Add payload bytes to all-time uploaded for this file.
    pub fn add_all_time_transferred(&mut self, hash: &[u8; 16], bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        if let Some(record) = self.files.get_mut(hash) {
            record.all_time_transferred = record.all_time_transferred.saturating_add(bytes);
            self.touch_dirty();
            true
        } else {
            false
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Whether this catalog came from disk (or is a genuine first run) and may
    /// therefore be written back.
    ///
    /// Lets a caller skip a save it knows [`KnownFiles::save`] would refuse.
    /// The refusal inside `save` stays as the real guard — this is only so the
    /// periodic writer does not spend a blocking task and the save lock on a
    /// write that cannot land, and does not then report the no-op as a failed
    /// one.
    ///
    /// Never, in a session whose startup scan could not read the file: see
    /// [`note_unread_at_startup`].
    pub fn is_authoritative(&self) -> bool {
        self.authoritative && !unread_at_startup()
    }

    /// Whether this copy itself was read from disk in full (or is a genuine
    /// first run), whatever the startup scan found.
    pub fn was_read_in_full(&self) -> bool {
        self.authoritative
    }

    /// Why a change to a file this copy has no record of cannot be promised:
    /// the catalog at `path` was not read and may hold one, which the next
    /// launch goes by. `None` where no record means there is none.
    pub fn refuses_unrecorded(&self, path: &Path) -> Option<&'static str> {
        if unread_at_startup() {
            return Some(NOT_WRITTEN);
        }
        let there = path.exists() || crate::security::interrupted_replace_backup_exists(path);
        (!self.authoritative && there).then_some(NOT_READ_YET)
    }

    #[cfg(test)]
    pub fn mark_authoritative_for_tests(&mut self) {
        self.authoritative = true;
    }

    pub fn dirty_generation(&self) -> u64 {
        self.dirty_generation
    }

    /// Mark a background snapshot save as durable if no newer mutation happened.
    pub fn mark_saved_if_generation(&mut self, generation: u64) {
        if self.dirty_generation == generation {
            self.dirty = false;
        }
    }

    /// Keep the next timer save eligible after a failed background write.
    pub fn mark_save_failed(&mut self) {
        self.dirty = true;
    }

    /// Ceiling on records whose content is no longer at any indexed path.
    ///
    /// These are the only records that can accumulate without bound. A record
    /// with a live path is bounded by the library itself (512 folders × 100,000
    /// files), but nothing removed a record when its file was deleted, unshared
    /// or dropped from a folder — the sole removal in the whole type is a hash
    /// change with no other referencing path. At roughly 220 bytes plus 16 per
    /// 9.28 MiB part, that reaches the loader's read ceiling near 140k records
    /// on a 1 GiB-average library, and crossing it used to cost the user the
    /// whole catalog.
    ///
    /// Kept generous because each record is a re-hash avoided if the file
    /// comes back: 50,000 pathless records is tens of MB, far under the
    /// ceiling, and outlives any ordinary reorganisation of a library.
    const MAX_UNREFERENCED_RECORDS: usize = 50_000;

    /// [`Self::MAX_UNREFERENCED_RECORDS`] for friends-only records, counted
    /// apart so cached hashes never push one out.
    const MAX_UNREFERENCED_FRIENDS_ONLY_RECORDS: usize = 50_000;

    /// Drop the oldest records whose content is no longer at any indexed path,
    /// down to [`Self::MAX_UNREFERENCED_RECORDS`], and the oldest friends-only
    /// ones down to [`Self::MAX_UNREFERENCED_FRIENDS_ONLY_RECORDS`].
    ///
    /// Records with a live path are never touched, so this can only discard
    /// cached hashes for files the library no longer contains — at worst a
    /// re-hash if one reappears, against an index that otherwise grows until it
    /// can no longer be read. Friends-only ones have a ceiling of their own:
    /// the restriction is kept nowhere else, and the file coming back would be
    /// public, but without one they would only ever accumulate.
    fn prune_unreferenced(&mut self, known_met: &Path) {
        let mut plain: Vec<([u8; 16], i64)> = Vec::new();
        let mut restricted: Vec<([u8; 16], i64)> = Vec::new();
        // Restricted, and still where a file is looked up by its path.
        let carried: HashSet<[u8; 16]> =
            self.carried_paths.values().map(|carried| carried.hash).collect();
        for (hash, record) in self
            .files
            .iter()
            .filter(|(hash, _)| !self.path_refs.contains_key(*hash) && !carried.contains(*hash))
        {
            let entry = (*hash, record.modified_at);
            if record.friends_only {
                restricted.push(entry);
            } else {
                plain.push(entry);
            }
        }
        if prune_hold_active(known_met, plain.len(), Self::MAX_UNREFERENCED_RECORDS) {
            return;
        }
        let excess = self.remove_oldest(plain, Self::MAX_UNREFERENCED_RECORDS);
        if excess > 0 {
            warn!(
                "Pruned {excess} known.met record(s) whose files are no longer in the library, \
                 keeping the {} most recent",
                Self::MAX_UNREFERENCED_RECORDS
            );
        }
        let excess = self.remove_oldest(restricted, Self::MAX_UNREFERENCED_FRIENDS_ONLY_RECORDS);
        if excess > 0 {
            warn!(
                "Pruned {excess} friends-only known.met record(s) whose files are no longer in the \
                 library, keeping the {} most recent",
                Self::MAX_UNREFERENCED_FRIENDS_ONLY_RECORDS
            );
        }
    }

    /// Remove the oldest of `records` beyond `keep`; returns how many went.
    fn remove_oldest(&mut self, mut records: Vec<([u8; 16], i64)>, keep: usize) -> usize {
        if records.len() <= keep {
            return 0;
        }
        records.sort_unstable_by_key(|(_, modified_at)| *modified_at);
        let excess = records.len() - keep;
        for (hash, _) in records.into_iter().take(excess) {
            self.files.remove(&hash);
        }
        excess
    }

    pub fn save(&mut self, path: &Path) -> anyhow::Result<()> {
        self.save_reporting(path).map(drop)
    }

    /// [`Self::save`], answering whether known.met was written: `Ok(false)` is
    /// a save it declined, after which disk still holds the old catalog. A
    /// caller that reports a change as durable must check it.
    pub fn save_reporting(&mut self, path: &Path) -> anyhow::Result<bool> {
        self.save_within(path, MAX_KNOWN_MET_BYTES)
    }

    /// [`Self::save_reporting`] for a catalog that has to stay within
    /// `max_bytes` to be read back.
    fn save_within(&mut self, path: &Path, max_bytes: u64) -> anyhow::Result<bool> {
        // The share-intent migration reads known.met off-thread at startup. A
        // replace-fallback save leaves no known.met for a moment, and a probe
        // landing then records a previously seen catalog as lost, persisting
        // fail-closed sharing across every future launch.
        crate::storage::share_intent::wait_until_initialized();
        // Refuse to write a catalog that was never read off disk over one that
        // exists. The network task starts from `new()` and absorbs known.met
        // from a deferred background load, so quitting (or completing a
        // download, which dirties the list and arms the periodic writer) before
        // that load lands would otherwise replace every hash, AICH root, Ember
        // digest, share flag and all-time counter with the handful this process
        // happens to know — or with nothing at all. A corrupt load lands here
        // the same way, having deliberately returned an empty list.
        //
        // `save_nodes_dat` has guarded the same mistake for the routing table
        // since long before this; known.met is the far more expensive file to
        // rebuild, because every byte of it has to be re-hashed.
        // Not `exists()`, which also says no to a file it could not look at.
        // One parked by an interrupted replace is on disk too: the write below
        // would restore it and then overwrite it.
        if !self.is_authoritative()
            && (!matches!(path.try_exists(), Ok(false))
                || crate::security::interrupted_replace_backup_exists(path))
        {
            warn!(
                "Skipping known.met save: the on-disk catalog was never loaded, so writing {} \
                 record(s) now would discard it",
                self.files.len()
            );
            return Ok(false);
        }
        // Nothing in this type removes every record — pathless ones are kept
        // for exactly the re-hash they save — so an empty list here is a
        // catalog that failed to arrive, not one the user emptied. Writing it
        // is how a shutdown mid-reindex once left "Saved 0 known files" over a
        // library's worth of hashes.
        if self.files.is_empty()
            && std::fs::metadata(path).is_ok_and(|meta| meta.len() > KNOWN_MET_HEADER_LEN)
        {
            warn!("Skipping known.met save: refusing to replace a populated catalog with an empty one");
            return Ok(false);
        }
        // Bounded here rather than on every mutation: this is the one place the
        // whole catalog is already being walked, and the only place its size
        // has a consequence.
        self.prune_unreferenced(path);

        // Partitioned before the header is written, because the header commits
        // a record count and there is no way to skip a record after it.
        //
        // A record with more than `u16::MAX` part hashes — a shared file above
        // roughly 594 GiB — used to abort the save from inside the loop below.
        // The periodic writer re-arms on failure, so it retried every two
        // minutes and failed identically forever: `known.met` frozen at its
        // last good state for the life of the install, every later completed
        // download, counter and AICH root lost on restart, visible only as a
        // repeating error line. Skipping the one record it cannot encode
        // leaves the catalog writable, and the record stays in memory so it is
        // still served this session.
        let encodable: Vec<&KnownFileRecord> = self
            .files
            .values()
            .filter(|record| {
                if record.part_hashes.len() <= u16::MAX as usize {
                    return true;
                }
                warn!(
                    "known.met cannot encode {} part hashes for {} (max {}); skipping this record \
                     so the rest of the catalog stays writable",
                    record.part_hashes.len(),
                    record.file_path,
                    u16::MAX
                );
                false
            })
            .collect();

        let needs_i64 = encodable.iter().any(|r| r.file_size > u32::MAX as u64);
        let mut buf = Vec::new();
        buf.write_u8(if needs_i64 {
            MET_HEADER_I64TAGS
        } else {
            MET_HEADER
        })?;
        buf.write_u32::<LittleEndian>(encodable.len() as u32)?;

        // Encoded size of each record no library path refers to, the ones
        // that can go if the catalog outgrows what `load_checked` reads back.
        let mut pathless_sizes: Vec<([u8; 16], i64, u64)> = Vec::new();
        let mut restricted_sizes: Vec<([u8; 16], i64, u64)> = Vec::new();
        for record in encodable {
            let record_start = buf.len();
            buf.write_u32::<LittleEndian>(
                (record.modified_at.max(0) as u64).min(u32::MAX as u64) as u32
            )?;

            buf.write_all(&record.file_hash)?;
            // Bounded by the partition above, so this cast cannot truncate.
            buf.write_u16::<LittleEndian>(record.part_hashes.len() as u16)?;
            for ph in &record.part_hashes {
                buf.write_all(ph)?;
            }

            let mut tags = Vec::new();
            let mut tag_count: u32 = 0;

            if !record.file_name.is_empty() {
                // eMule reads a name without the mark in the local code page,
                // garbling any that is not plain ASCII, and then hashes the
                // file again for want of a record under its name.
                if record.file_name.is_ascii() {
                    write_string_tag(&mut tags, FT_FILENAME, &record.file_name)?;
                } else {
                    let marked = format!("\u{FEFF}{}", record.file_name);
                    write_string_tag(&mut tags, FT_FILENAME, &marked)?;
                }
                tag_count += 1;
            }
            write_u32_tag(&mut tags, FT_EMBER_TAGSET, EMBER_TAGSET_EMULE_IDS)?;
            tag_count += 1;
            if record.file_size > u32::MAX as u64 {
                write_u64_tag(&mut tags, FT_FILESIZE, record.file_size)?;
            } else {
                write_u32_tag(&mut tags, FT_FILESIZE, record.file_size as u32)?;
            }
            tag_count += 1;

            if !record.aich_hash.is_empty() {
                let wire_aich = aich_hex_to_base32(&record.aich_hash)
                    .unwrap_or_else(|| record.aich_hash.clone());
                write_string_tag(&mut tags, FT_AICH_HASH, &wire_aich)?;
                tag_count += 1;
            }
            if !record.ember_file_hash.is_empty() {
                write_string_tag(&mut tags, FT_EMBER_FILE_HASH, &record.ember_file_hash)?;
                tag_count += 1;
            }
            if record.all_time_transferred > 0 {
                write_u32_tag(
                    &mut tags,
                    FT_ATTRANSFERRED,
                    record.all_time_transferred as u32,
                )?;
                tag_count += 1;
                let hi = (record.all_time_transferred >> 32) as u32;
                if hi > 0 {
                    write_u32_tag(&mut tags, FT_ATTRANSFERREDHI, hi)?;
                    tag_count += 1;
                }
            }
            if record.all_time_requested > 0 {
                write_u32_tag(&mut tags, FT_ATREQUESTED, record.all_time_requested)?;
                tag_count += 1;
            }
            if record.all_time_accepted > 0 {
                write_u32_tag(&mut tags, FT_ATACCEPTED, record.all_time_accepted)?;
                tag_count += 1;
            }
            // Always written, as eMule does, so a record without it can only
            // be an older one.
            write_u32_tag(&mut tags, FT_ULPRIORITY, priority_to_emule(record.upload_priority))?;
            tag_count += 1;
            write_u32_tag(&mut tags, LEGACY_EMBER_FT_ULPRIORITY, u32::from(record.upload_priority))?;
            tag_count += 1;
            if record.last_publish_src > 0 {
                write_u32_tag(&mut tags, FT_KADLASTPUBLISHSRC, record.last_publish_src)?;
                tag_count += 1;
            }
            if record.last_shared > 0 {
                write_u32_tag(&mut tags, FT_LASTSHARED, record.last_shared)?;
                tag_count += 1;
            }
            if !record.is_shared {
                write_u32_tag(&mut tags, FT_EMBER_UNSHARED, 1)?;
                tag_count += 1;
            }
            if record.friends_only {
                write_u32_tag(&mut tags, FT_EMBER_FRIENDS_ONLY, 1)?;
                tag_count += 1;
            }
            if record.complete_sources > 0 {
                write_u32_tag(&mut tags, FT_EMBER_SOURCES, record.complete_sources)?;
                tag_count += 1;
            }
            if record.last_ember_source_publish > 0 {
                write_u32_tag(
                    &mut tags,
                    FT_EMBER_SOURCE_PUBLISH,
                    record.last_ember_source_publish,
                )?;
                tag_count += 1;
            }
            if record.last_ember_keyword_publish > 0 {
                write_u32_tag(
                    &mut tags,
                    FT_EMBER_KEYWORD_PUBLISH,
                    record.last_ember_keyword_publish,
                )?;
                tag_count += 1;
            }
            // Written even when nothing was found: the marker is what stops the
            // publisher re-probing a file that has no media to begin with.
            if record.media_scanned {
                write_u32_tag(&mut tags, FT_EMBER_MEDIA_SCANNED, 1)?;
                tag_count += 1;
            }
            if let Some(media) = &record.media {
                if let Some(duration) = media.duration {
                    write_u32_tag(&mut tags, FT_EMBER_MEDIA_DURATION, duration)?;
                    tag_count += 1;
                }
                if let Some(bitrate) = media.bitrate {
                    write_u32_tag(&mut tags, FT_EMBER_MEDIA_BITRATE, bitrate)?;
                    tag_count += 1;
                }
                for (id, text) in [
                    (FT_EMBER_MEDIA_CODEC, &media.codec),
                    (FT_EMBER_MEDIA_ARTIST, &media.artist),
                    (FT_EMBER_MEDIA_ALBUM, &media.album),
                    (FT_EMBER_MEDIA_TITLE, &media.title),
                ] {
                    if let Some(text) = text.as_deref().filter(|t| !t.is_empty()) {
                        write_string_tag(&mut tags, id, text)?;
                        tag_count += 1;
                    }
                }
            }

            buf.write_u32::<LittleEndian>(tag_count)?;
            buf.write_all(&tags)?;
            if !self.path_refs.contains_key(&record.file_hash) {
                let entry = (
                    record.file_hash,
                    record.modified_at,
                    (buf.len() - record_start) as u64,
                );
                if record.friends_only {
                    restricted_sizes.push(entry);
                } else {
                    pathless_sizes.push(entry);
                }
            }
        }

        // A catalog over the read ceiling would load as "cannot read" at the
        // next launch, which turns sharing off. That is how a prune hold after
        // a large import would end, so the ceiling wins over the hold: the
        // oldest pathless records go until it fits, friends-only ones only
        // once every other pathless record has, and if records with live
        // paths alone are too many, the readable catalog on disk is kept.
        if buf.len() as u64 > max_bytes {
            let mut excess = buf.len() as u64 - max_bytes;
            pathless_sizes.sort_unstable_by_key(|(_, modified_at, _)| *modified_at);
            restricted_sizes.sort_unstable_by_key(|(_, modified_at, _)| *modified_at);
            let plain = pathless_sizes.len();
            let mut shed = Vec::new();
            for (hash, _, size) in pathless_sizes.into_iter().chain(restricted_sizes) {
                if excess == 0 {
                    break;
                }
                shed.push(hash);
                excess = excess.saturating_sub(size);
            }
            if excess > 0 {
                anyhow::bail!(
                    "known.met would be {} bytes, over the {max_bytes} it can be read back at; \
                     keeping the catalog already on disk",
                    buf.len()
                );
            }
            for hash in &shed {
                self.files.remove(hash);
            }
            warn!(
                "Dropped the {} oldest known.met record(s) whose files are not in the library \
                 ({} of them friends-only), to keep the catalog readable",
                shed.len(),
                shed.len().saturating_sub(plain)
            );
            return self.save_within(path, max_bytes);
        }

        crate::security::atomic_write(path, &buf, true)?;
        // Pair the companion path index to this specific known.met revision
        // by embedding known.met's current mtime. On load we only use the
        // cached path index when the mtime still matches — otherwise the
        // two files got out of sync (partial write, crash between writes)
        // and the stale index is silently discarded instead of producing
        // confusing name+size+mtime mismatches.
        //
        // Only clear `dirty` once BOTH known.met and its companion path
        // index are durable. Previously `dirty` was cleared right after
        // known.met, so a failed known_paths.dat write was never retried
        // until the next mutating change — leaving a stale/empty path index
        // after restart (files then matched by name only).
        let known_mtime_ns = mtime_ns(path).unwrap_or(0);
        match self.save_path_index(&path.with_file_name("known_paths.dat"), known_mtime_ns) {
            Ok(()) => {
                self.dirty = false;
            }
            Err(e) => {
                warn!("Failed to save known_paths.dat: {e}; keeping dirty flag set to retry next cycle");
                self.dirty = true;
            }
        }
        if let Ok(store) = crate::storage::share_intent::global() {
            // `known.met` is already durable. A missing share-intent file
            // (common when tests replace the process-global store and then
            // delete its directory) must not turn a successful catalog write
            // into a hard failure.
            if let Err(error) = store.mark_catalog_seen() {
                warn!("Failed to mark share-intent catalog seen: {error}");
            }
        }
        info!("Saved {} known files to known.met", self.files.len());
        Ok(true)
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn all_records(&self) -> impl Iterator<Item = &KnownFileRecord> {
        self.files.values()
    }

    /// Clear cached AICH root hashes for multi-part files (size > PARTSIZE).
    ///
    /// Multi-part AICH roots computed before the SHAHashSet part-boundary fix
    /// (`hash.rs` / `aich.rs`) are wrong: AICH blocks straddled ed2k PART
    /// boundaries, so the stored root doesn't match what eMule computes for the
    /// same file. Recovery data served on demand (`OP_AICHANSWER`) is already
    /// recomputed correctly, but the *stored* root is what we advertise
    /// (`OP_AICHFILEHASHANS`, KAD/search results, ed2k `h=` links), so a peer
    /// that recorded our stale root then rejects our (correct) recovery data.
    /// Clearing forces a one-time recompute via the normal hash path; the ed2k
    /// hash is unchanged, only the AICH root is restored. Single-part files
    /// never cross a part boundary, so their roots were always correct and are
    /// left untouched.
    ///
    /// Returns the number of records whose AICH root was cleared.
    pub fn clear_stale_multipart_aich(&mut self) -> usize {
        let stale: Vec<[u8; 16]> = self
            .files
            .iter()
            .filter(|(_, record)| {
                record.file_size > crate::network::ed2k::hash::PARTSIZE
                    && !record.aich_hash.is_empty()
            })
            .map(|(hash, _)| *hash)
            .collect();
        let cleared = stale.len();
        for hash in &stale {
            if let Some(record) = self.files.get_mut(hash) {
                record.aich_hash.clear();
            }
        }
        if cleared > 0 {
            self.touch_dirty();
        }
        cleared
    }

    /// Load a companion path index so files can be matched by exact path
    /// after restart (the eMule known.met format only stores filenames).
    /// `data` is what the file at `path` holds.
    fn load_path_index(&mut self, path: &Path, data: &[u8]) {
        if data.len() < 9 {
            return;
        }
        let mut cur = Cursor::new(data);
        let mut magic = [0u8; 4];
        if cur.read_exact(&mut magic).is_err() || &magic != b"NXPI" {
            return;
        }
        let version = match cur.read_u8() {
            Ok(v) => v,
            Err(_) => return,
        };
        // Version 2 adds a known.met mtime tag so we can detect pairs that
        // drifted apart (partial write / crash). Version 3 additionally
        // stores path-local size/mtime, allowing multiple physical copies of
        // one hash to skip rehashing independently. Version 1 (no mtime) is
        // still accepted for backward compatibility with older installs.
        let mut paired = true;
        if version == 2 || version == 3 {
            let expected_mtime = match cur.read_u64::<LittleEndian>() {
                Ok(m) => m,
                Err(_) => return,
            };
            let actual_mtime = mtime_ns(&path.with_file_name("known.met")).unwrap_or(0);
            if expected_mtime != actual_mtime {
                warn!(
                    "known_paths.dat mtime tag does not match known.met (expected {expected_mtime}, got {actual_mtime}); using it only to keep unshared and friends-only files so"
                );
                paired = false;
            }
        } else if version != 1 {
            return;
        }
        let count = match cur.read_u32::<LittleEndian>() {
            Ok(c) => c as usize,
            Err(_) => return,
        };
        if count > MAX_KNOWN_PATH_MAPPINGS {
            warn!(
                "known_paths.dat declares {count} mappings (max supported {MAX_KNOWN_PATH_MAPPINGS}); discarding path index"
            );
            return;
        }
        // A v1/v2 mapping needs at least a u16 length plus a 16-byte hash;
        // v3 appends path-local size and mtime.
        // This also rejects a corrupt huge count without iterating it.
        let remaining = data.len().saturating_sub(cur.position() as usize);
        let min_mapping_bytes = if version == 3 { 34 } else { 18 };
        if count > remaining / min_mapping_bytes {
            warn!(
                "known_paths.dat is truncated: declares {count} mappings but at most {} fit",
                remaining / min_mapping_bytes
            );
            return;
        }

        // Parse into a temporary collection first. A truncated/corrupt tail
        // must discard this rebuildable cache wholesale, not leave a silently
        // shortened path index that looks successfully loaded.
        //
        // Of an index that is not this catalog's, and of a path saved from
        // one (`save_path_index`, with no size or time), only the restriction
        // counts, whether or not the content still has a record.
        let carry_only = |size: u64, modified_at: i64| !paired || (size == 0 && modified_at == 0);
        let mut mappings = Vec::with_capacity(count.min(self.files.len()));
        for mapping_index in 0..count {
            let path_len = match cur.read_u16::<LittleEndian>() {
                Ok(l) => l as usize,
                Err(e) => {
                    warn!(
                        "known_paths.dat mapping {} of {count} has no path length: {e}; discarding path index",
                        mapping_index + 1
                    );
                    return;
                }
            };
            if path_len > 32768 {
                warn!(
                    "known_paths.dat mapping {} of {count} has implausible path length {path_len}; discarding path index",
                    mapping_index + 1
                );
                return;
            }
            let mut pbuf = vec![0u8; path_len];
            if let Err(e) = cur.read_exact(&mut pbuf) {
                warn!(
                    "known_paths.dat mapping {} of {count} has a truncated path: {e}; discarding path index",
                    mapping_index + 1
                );
                return;
            }
            let mut hash = [0u8; 16];
            if let Err(e) = cur.read_exact(&mut hash) {
                warn!(
                    "known_paths.dat mapping {} of {count} has a truncated hash: {e}; discarding path index",
                    mapping_index + 1
                );
                return;
            }
            let (size, modified_at) = if version == 3 {
                let size = match cur.read_u64::<LittleEndian>() {
                    Ok(value) => value,
                    Err(e) => {
                        warn!(
                            "known_paths.dat mapping {} of {count} has no size: {e}; discarding path index",
                            mapping_index + 1
                        );
                        return;
                    }
                };
                let modified_at = match cur.read_i64::<LittleEndian>() {
                    Ok(value) => value,
                    Err(e) => {
                        warn!(
                            "known_paths.dat mapping {} of {count} has no mtime: {e}; discarding path index",
                            mapping_index + 1
                        );
                        return;
                    }
                };
                (size, modified_at)
            } else {
                self.files
                    .get(&hash)
                    .map(|record| (record.file_size, record.modified_at))
                    .unwrap_or((0, 0))
            };
            let fp = match String::from_utf8(pbuf) {
                Ok(path) => path,
                Err(e) => {
                    warn!(
                        "known_paths.dat mapping {} of {count} is not UTF-8: {e}; discarding path index",
                        mapping_index + 1
                    );
                    return;
                }
            };
            if !fp.is_empty() && (self.files.contains_key(&hash) || carry_only(size, modified_at)) {
                mappings.push(KnownPathEntry {
                    hash,
                    path: fp,
                    size,
                    modified_at,
                });
            }
        }
        if cur.position() as usize != data.len() {
            warn!(
                "known_paths.dat has {} trailing bytes after its declared {count} mappings; discarding path index",
                data.len() - cur.position() as usize
            );
            return;
        }

        let mut loaded = 0usize;
        for entry in mappings {
            if carry_only(entry.size, entry.modified_at) {
                self.carry_path(entry);
                continue;
            }
            if let Some(record) = self.files.get_mut(&entry.hash) {
                if record.file_path.is_empty() {
                    record.file_path = entry.path.clone();
                }
                self.index_path(normalize_path_key(&entry.path), entry);
                loaded += 1;
            }
        }
        if loaded > 0 {
            info!("Loaded {loaded} path mappings from known_paths.dat");
        }
    }

    fn save_path_index(&self, path: &Path, known_mtime_ns: u64) -> anyhow::Result<()> {
        if self.path_index.is_empty() && self.carried_paths.is_empty() {
            match std::fs::remove_file(path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            return Ok(());
        }
        // Never so many that the whole index would be refused when read back.
        let carried = self
            .carried_paths
            .len()
            .min(MAX_KNOWN_PATH_MAPPINGS.saturating_sub(self.path_index.len()));
        let mut buf = Vec::with_capacity(17 + (self.path_index.len() + carried) * 56);
        buf.write_all(b"NXPI")?;
        buf.write_u8(3)?;
        buf.write_u64::<LittleEndian>(known_mtime_ns)?;
        buf.write_u32::<LittleEndian>((self.path_index.len() + carried) as u32)?;
        // With no size or time, which no shared file has, so that none is ever
        // matched to one (`load_path_index`).
        for entry in self.carried_paths.values().take(carried) {
            let pb = entry.path.as_bytes();
            let len = pb.len().min(u16::MAX as usize);
            buf.write_u16::<LittleEndian>(len as u16)?;
            buf.write_all(&pb[..len])?;
            buf.write_all(&entry.hash)?;
            buf.write_u64::<LittleEndian>(0)?;
            buf.write_i64::<LittleEndian>(0)?;
        }
        for (norm_key, entry) in self.path_index.iter() {
            // Persist the original-case physical path and its own metadata,
            // not the content record's canonical path/mtime.
            let file_path = if entry.path.is_empty() {
                &**norm_key
            } else {
                entry.path.as_str()
            };
            let pb = file_path.as_bytes();
            let len = pb.len().min(u16::MAX as usize);
            buf.write_u16::<LittleEndian>(len as u16)?;
            buf.write_all(&pb[..len])?;
            buf.write_all(&entry.hash)?;
            buf.write_u64::<LittleEndian>(entry.size)?;
            buf.write_i64::<LittleEndian>(entry.modified_at)?;
        }
        crate::security::atomic_write(path, &buf, true)?;
        Ok(())
    }
}

/// One-time migration (guarded by a marker file) that invalidates AICH root
/// hashes computed before the multi-part SHAHashSet part-boundary fix. See
/// [`KnownFileList::clear_stale_multipart_aich`] for why only multi-part roots
/// are affected.
///
/// MUST run before any `known.met` consumer loads the file (the shared-file
/// index, the indexer/hashing task, and the network task) so they all pick up
/// the cleared roots.
///
/// The invalidated files are then recomputed by the background top-up pass,
/// which is what a row missing only its AICH root now qualifies for: it
/// recovers the root and hands it to the `SharedFilesChanged` reconcile, which
/// rewrites the record with its existing counters intact. That pass recomputes
/// the ed2k in passing and refuses the file if it disagrees with the stored
/// one — which is exactly right here, because what this migration invalidates
/// is the root, never the id, so a mismatch would mean the file itself changed
/// rather than that the old root was computed wrong.
///
/// Interrupting it is safe and needs no marker of its own: a row whose root is
/// still empty is offered again by the next scan, so the work resumes even
/// though this migration has already retired itself.
pub fn migrate_aich_v2(data_dir: &Path) {
    let marker = data_dir.join(".aich_root_v2_migrated");
    if marker.exists() {
        return;
    }

    let known_met = data_dir.join("known.met");
    // No catalog yet means there is nothing to migrate *and* nothing to record:
    // writing the marker here retired the migration for a `known.met` that
    // arrives later, which is exactly what happens when someone launches this
    // build once and then copies an older profile in. Returning without the
    // marker costs two `exists()` calls per startup until a catalog appears.
    if !known_met.exists() {
        return;
    }
    {
        let mut list = KnownFileList::load(&known_met);
        // Not read, so not migrated, and `save` would decline: next startup.
        if !list.is_authoritative() {
            return;
        }
        let cleared = list.clear_stale_multipart_aich();
        if cleared > 0 {
            if let Err(e) = list.save(&known_met) {
                // Don't write the marker: a failed save means the stale roots
                // are still on disk, so we must retry on the next startup.
                warn!(
                    "AICH v2 migration: failed to rewrite known.met ({e}); will retry next startup"
                );
                return;
            }
            info!(
                "AICH v2 migration: invalidated {cleared} stale multi-part AICH root(s); \
                 they will be recomputed on this startup's hashing pass"
            );
        }
    }

    // Drop the download-completion AICH cache wholesale: it's keyed by ed2k
    // hash with no size field, so we can't single out multi-part entries, and
    // it's a rebuildable cache (repopulated on download completion and from the
    // corrected known.met via the shared index), so clearing it can't lose
    // authoritative data — it only prevents a stale root being served from it.
    let aich_cache = data_dir.join("aich_cache.dat");
    if aich_cache.exists() {
        if let Err(e) = std::fs::remove_file(&aich_cache) {
            warn!("AICH v2 migration: failed to remove aich_cache.dat ({e})");
        }
    }

    if let Err(e) = crate::security::atomic_write(&marker, b"1", true) {
        warn!("AICH v2 migration: failed to write marker ({e}); migration may repeat next startup");
    }
}

/// Return the file's last-modification time in nanoseconds since the Unix
/// epoch, or None if the file doesn't exist or the filesystem doesn't
/// expose a modified timestamp.
pub(crate) fn mtime_ns(path: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    mtime
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_nanos() as u64)
}

/// The time of the known.met that `index`, the start of a known_paths.dat, was
/// saved beside; see [`KnownFileList::load_path_index`].
pub(crate) fn path_index_pair_ns(index: &[u8]) -> Option<u64> {
    let version = *index.get(4)?;
    if !index.starts_with(b"NXPI") || !(2..=3).contains(&version) {
        return None;
    }
    Some(u64::from_le_bytes(index.get(5..13)?.try_into().ok()?))
}

/// Give the known.met in `dir` the time its path index was saved beside. For a
/// pair that was copied together: the copy has a time of its own, and the index
/// would be taken for another catalog's and every renamed file hashed again.
pub(crate) fn pair_path_index(dir: &Path) -> std::io::Result<()> {
    use std::io::{Read, Seek, Write};
    let (catalog, index) = (dir.join("known.met"), dir.join("known_paths.dat"));
    let mut head = [0u8; 13];
    std::fs::File::open(&index)?.read_exact(&mut head)?;
    let Some(ns) = path_index_pair_ns(&head).filter(|ns| *ns > 0) else {
        return Ok(());
    };
    std::fs::OpenOptions::new()
        .write(true)
        .open(&catalog)?
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(ns))?;
    // A file system with coarser times has rounded it. The index then takes
    // the time the catalog did get.
    let got = mtime_ns(&catalog).ok_or_else(|| std::io::Error::other("known.met has no time"))?;
    if got != ns {
        let mut index = std::fs::OpenOptions::new().write(true).open(&index)?;
        index.seek(std::io::SeekFrom::Start(5))?;
        index.write_all(&got.to_le_bytes())?;
        index.sync_all()?;
    }
    Ok(())
}

fn write_string_tag(buf: &mut Vec<u8>, name_id: u8, value: &str) -> anyhow::Result<()> {
    let max_len = 65535;
    let clamped = if value.len() <= max_len {
        value
    } else {
        let mut end = max_len;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        &value[..end]
    };
    buf.write_u8(TAG_STRING)?;
    buf.write_u16::<LittleEndian>(1)?;
    buf.push(name_id);
    buf.write_u16::<LittleEndian>(clamped.len() as u16)?;
    buf.write_all(clamped.as_bytes())?;
    Ok(())
}

fn normalize_aich_hash(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() == 40 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return trimmed.to_ascii_lowercase();
    }
    aich_base32_to_hex(trimmed).unwrap_or_else(|| trimmed.to_string())
}

fn aich_hex_to_base32(hex_value: &str) -> Option<String> {
    let bytes = hex::decode(hex_value).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    let mut out = String::with_capacity(32);
    let mut buffer: u32 = 0;
    let mut bits = 0u8;
    for byte in bytes {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            let idx = ((buffer >> (bits - 5)) & 0x1F) as usize;
            out.push(AICH_BASE32_ALPHABET[idx] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(AICH_BASE32_ALPHABET[idx] as char);
    }
    Some(out)
}

fn aich_base32_to_hex(value: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(20);
    let mut buffer: u32 = 0;
    let mut bits = 0u8;
    for ch in value.bytes().filter(|b| *b != b'=') {
        let up = ch.to_ascii_uppercase();
        let val = match up {
            b'A'..=b'Z' => up - b'A',
            b'2'..=b'7' => up - b'2' + 26,
            _ => return None,
        } as u32;
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bytes.push(((buffer >> (bits - 8)) & 0xFF) as u8);
            bits -= 8;
        }
    }
    if bytes.len() == 20 {
        Some(hex::encode(bytes))
    } else {
        None
    }
}

/// Ember's stored priority byte to eMule's `PR_*` value for `FT_ULPRIORITY`
/// (`PartFile.h:36-41`: low 0, normal 1, high 2, very high 3, very low 4,
/// auto 5). "release" is eMule's very high.
fn priority_to_emule(priority: u8) -> u32 {
    match priority {
        0 => 4,
        1 => 0,
        3 => 2,
        4 => 3,
        5 => 5,
        _ => 1,
    }
}

/// Inverse of [`priority_to_emule`]; anything eMule would itself coerce to
/// normal reads as normal.
fn priority_from_emule(pr: u32) -> u8 {
    match pr {
        4 => 0,
        0 => 1,
        2 => 3,
        3 => 4,
        5 => 5,
        _ => 2,
    }
}

/// Encode a UI priority label into the byte stored as
/// `KnownFileRecord::upload_priority`: 0=verylow, 1=low, 2=normal, 3=high,
/// 4=release, 5=auto. This is Ember's own order, not eMule's; the known.met
/// tag carries the eMule value (see [`priority_to_emule`]). Unknown labels
/// fall back to `normal` so a malformed UI value never silently promotes a
/// file to the highest tier.
pub fn priority_str_to_u8(priority: &str) -> u8 {
    match priority {
        "verylow" => 0,
        "low" => 1,
        "normal" => 2,
        "high" => 3,
        "release" => 4,
        "auto" => 5,
        _ => 2,
    }
}

/// Inverse of [`priority_str_to_u8`], used to restore a file's priority
/// label from its persisted `known.met` record when the file is
/// rediscovered (app restart, folder reload). Out-of-range bytes (never
/// written by this app, but a foreign/corrupt file could contain anything)
/// fall back to `normal` for the same reason the encoder does.
pub fn priority_u8_to_str(priority: u8) -> &'static str {
    match priority {
        0 => "verylow",
        1 => "low",
        3 => "high",
        4 => "release",
        5 => "auto",
        _ => "normal",
    }
}

fn write_u32_tag(buf: &mut Vec<u8>, name_id: u8, value: u32) -> anyhow::Result<()> {
    buf.write_u8(TAG_UINT32)?;
    buf.write_u16::<LittleEndian>(1)?;
    buf.push(name_id);
    buf.write_u32::<LittleEndian>(value)?;
    Ok(())
}

fn write_u64_tag(buf: &mut Vec<u8>, name_id: u8, value: u64) -> anyhow::Result<()> {
    buf.write_u8(0x0B)?; // TAGTYPE_UINT64
    buf.write_u16::<LittleEndian>(1)?;
    buf.push(name_id);
    buf.write_u64::<LittleEndian>(value)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> KnownFileRecord {
        KnownFileRecord {
            file_hash: [0x42; 16],
            part_hashes: Vec::new(),
            file_name: "movie.mkv".to_string(),
            file_size: 1024 * 1024,
            file_path: "C:/Library/movie.mkv".to_string(),
            aich_hash: "aichaichaichaichaichaichaichaichaichaich".to_string(),
            ember_file_hash: "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
                .to_string(),
            modified_at: 1_700_000_000,
            all_time_transferred: 0,
            all_time_requested: 0,
            all_time_accepted: 0,
            upload_priority: 0,
            last_publish_src: 0,
            last_shared: 0,
            is_shared: true,
            friends_only: false,
            complete_sources: 0,
            last_ember_source_publish: 0,
            last_ember_keyword_publish: 0,
            media: None,
            media_scanned: false,
        }
    }

    fn pathless(hash: u8, modified_at: i64) -> KnownFileRecord {
        let mut record = sample_record();
        record.file_hash = [hash; 16];
        record.file_path = String::new();
        record.modified_at = modified_at;
        record
    }

    /// What the startup log says when a launch re-hashes: files the catalog
    /// knows by name and size, and the time difference most of them share.
    #[test]
    fn a_library_shifted_in_time_is_reported_as_such() {
        let mut kf = KnownFileList::new();
        for (n, name) in ["a.mkv", "b.mkv", "c.mkv"].iter().enumerate() {
            let mut record = pathless(n as u8 + 1, 1_700_000_000);
            record.file_name = name.to_string();
            kf.files.insert(record.file_hash, record);
        }
        let size = 1024 * 1024;
        let unmatched = [
            ("a.mkv", size, 1_700_007_200),
            ("b.mkv", size, 1_700_007_200),
            ("c.mkv", size, 1_700_000_005),
            ("new.mkv", size, 1_700_000_000),
            ("a.mkv", size + 1, 1_700_000_000),
        ];
        let shift = kf.time_shift_summary(unmatched.iter().map(|&(n, s, t)| (n, s, t))).unwrap();
        assert_eq!(shift.files, 3, "a new name or another size is not the same file");
        assert_eq!((shift.common_delta_secs, shift.common_count), (7200, 2));
        assert_eq!(kf.time_shift_summary(std::iter::empty()), None);
    }

    /// A file carried over from eMule on a FAT drive, or across a DST change,
    /// reports a time 2 s or an hour off what eMule stored. That is still the
    /// file, unless two records are equally close.
    #[test]
    fn a_near_modified_time_still_finds_the_record() {
        // Both lookups, the one-at-a-time one and the one a scan builds once,
        // have to give the same answer for every case below.
        fn find(kf: &KnownFileList, mtime: i64) -> Option<[u8; 16]> {
            let one = kf
                .find_by_name_and_meta("movie.mkv", 1024 * 1024, mtime)
                .map(|r| r.file_hash);
            let lookup = kf.name_size_lookup();
            let batched = kf
                .find_by_path_and_meta_in(&lookup, "C:/Elsewhere/movie.mkv", 1024 * 1024, mtime)
                .map(|r| r.file_hash);
            assert_eq!(one, batched, "mtime {mtime}");
            one
        }
        let mut kf = KnownFileList::new();
        kf.files.insert([1; 16], pathless(1, 1_700_000_000));
        for delta in [0, 1, -2, 3600, -3600] {
            assert!(find(&kf, 1_700_000_000 + delta).is_some(), "delta {delta}");
        }
        for delta in [3, 60, 3601, 7200] {
            assert!(find(&kf, 1_700_000_000 + delta).is_none(), "delta {delta}");
        }

        // An exact match wins over a near one.
        kf.files.insert([2; 16], pathless(2, 1_700_000_002));
        assert_eq!(find(&kf, 1_700_000_002), Some([2; 16]));
        // Two near matches and no exact one: ambiguous, so re-hash.
        assert!(find(&kf, 1_700_000_001).is_none());
    }

    /// Only a whole-hour difference is a daylight-saving shift. A file at the
    /// same path and size whose time is an hour and a second or two off was
    /// rewritten after it was hashed, and has to be hashed again.
    #[test]
    fn a_file_rewritten_about_an_hour_after_hashing_is_not_matched() {
        let record = sample_record();
        let hashed_at = record.modified_at;
        let mut kf = KnownFileList::new();
        kf.add_or_update(record);
        let lookup = kf.name_size_lookup();
        let find = |mtime| {
            kf.find_by_path_and_meta_in(&lookup, "C:/Library/movie.mkv", 1024 * 1024, mtime)
                .is_some()
        };
        assert!(find(hashed_at + 3600), "a DST shift is still the same file");
        assert!(find(hashed_at - 3600), "in either direction");
        for delta in [3598, 3599, 3601, 3602, -3598, -3599, -3601, -3602] {
            assert!(!find(hashed_at + delta), "delta {delta} is a rewrite");
        }
    }

    #[test]
    fn a_split_file_size_reads_whole_in_either_tag_order() {
        let mut buf = vec![MET_HEADER];
        buf.extend_from_slice(&2u32.to_le_bytes());
        for hi_first in [true, false] {
            buf.extend_from_slice(&1_700_000_000u32.to_le_bytes());
            buf.extend_from_slice(&[if hi_first { 0x31 } else { 0x32 }; 16]);
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&2u32.to_le_bytes());
            let lo = |buf: &mut Vec<u8>| {
                buf.extend_from_slice(&[TAG_UINT32 | 0x80, FT_FILESIZE]);
                buf.extend_from_slice(&0x0000_1000u32.to_le_bytes());
            };
            let hi = |buf: &mut Vec<u8>| {
                buf.extend_from_slice(&[TAG_UINT32 | 0x80, FT_FILESIZE_HI]);
                buf.extend_from_slice(&3u32.to_le_bytes());
            };
            if hi_first {
                hi(&mut buf);
                lo(&mut buf);
            } else {
                lo(&mut buf);
                hi(&mut buf);
            }
        }
        let mut kf = KnownFileList::new();
        kf.parse_known_met(&buf, false).unwrap();
        for hash in [[0x31; 16], [0x32; 16]] {
            assert_eq!(kf.files.get(&hash).unwrap().file_size, (3u64 << 32) | 0x1000);
        }
    }

    /// One record with the given `(id, value)` uint32 tags.
    fn met_with_u32_tags(tags: &[(u8, u32)]) -> Vec<u8> {
        let mut buf = vec![MET_HEADER];
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        buf.extend_from_slice(&[0x44; 16]);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(tags.len() as u32 + 1).to_le_bytes());
        buf.extend_from_slice(&[TAG_UINT32 | 0x80, FT_FILESIZE]);
        buf.extend_from_slice(&1000u32.to_le_bytes());
        for (id, value) in tags {
            buf.extend_from_slice(&[TAG_UINT32 | 0x80, *id]);
            buf.extend_from_slice(&value.to_le_bytes());
        }
        buf
    }

    /// eMule's statistics and upload priority, as its `WriteToFile` lays
    /// them out (`Opcodes.h:363, :381, :388-392`; `PR_HIGH` = 2).
    #[test]
    fn an_emule_catalog_reads_with_emule_tag_ids() {
        let buf = met_with_u32_tags(&[
            (0x50, 7),
            (0x51, 57),
            (0x52, 12),
            (0x53, 3),
            (0x54, 2),
            (0x19, 2),
            (0x34, 1_690_000_000),
        ]);
        let kf = KnownFileList::from_bytes(&buf).unwrap();
        let r = kf.files.get(&[0x44; 16]).unwrap();
        assert_eq!(r.all_time_requested, 57);
        assert_eq!(r.all_time_accepted, 12, "0x53 is eMule's category, not accepted");
        assert_eq!(r.all_time_transferred, (2u64 << 32) | 7);
        assert_eq!(priority_u8_to_str(r.upload_priority), "high");
        assert_eq!(r.last_shared, 1_690_000_000);
    }

    /// Ember's own records from before the ids were corrected keep their
    /// meaning, and are rewritten in eMule's layout.
    #[test]
    fn an_older_ember_record_keeps_its_statistics_and_is_rewritten_as_emule() {
        let buf = met_with_u32_tags(&[
            (0x50, 7),
            (0x51, 2),
            (0x52, 57),
            (0x53, 12),
            (0x18, 3),
            (0x24, 1_690_000_000),
        ]);
        let mut own = KnownFileList::new();
        own.parse_known_met(&buf, true).unwrap();
        let r = own.files.get(&[0x44; 16]).unwrap().clone();
        assert_eq!(r.all_time_transferred, (2u64 << 32) | 7);
        assert_eq!(r.all_time_requested, 57);
        assert_eq!(r.all_time_accepted, 12);
        assert_eq!(priority_u8_to_str(r.upload_priority), "high");
        assert_eq!(r.last_shared, 1_690_000_000);

        let dir = std::env::temp_dir().join(format!(
            "ember-known-tagset-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        own.save(&path).unwrap();
        let written = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        for list in [
            KnownFileList::from_bytes(&written).unwrap(),
            {
                let mut again = KnownFileList::new();
                again.parse_known_met(&written, true).unwrap();
                again
            },
        ] {
            let back = list.files.get(&[0x44; 16]).unwrap();
            assert_eq!(back.all_time_transferred, r.all_time_transferred);
            assert_eq!(back.all_time_requested, 57);
            assert_eq!(back.all_time_accepted, 12);
            assert_eq!(back.upload_priority, r.upload_priority);
            assert_eq!(back.last_shared, r.last_shared);
        }
    }

    /// eMule's own known.met copied into Ember's data folder has no
    /// `FT_EMBER_TAGSET`, but its eMule-only ids give its layout away.
    #[test]
    fn a_hand_copied_emule_catalog_reads_with_emule_tag_ids() {
        let buf = met_with_u32_tags(&[
            (0x50, 7),
            (0x51, 57),
            (0x52, 12),
            (0x19, 2),
            (0x34, 1_690_000_000),
        ]);
        let mut own = KnownFileList::new();
        own.parse_known_met(&buf, true).unwrap();
        let r = own.files.get(&[0x44; 16]).unwrap();
        assert_eq!(r.all_time_transferred, 7, "0x51 is not transferred-hi here");
        assert_eq!(r.all_time_requested, 57);
        assert_eq!(r.all_time_accepted, 12);
        assert_eq!(priority_u8_to_str(r.upload_priority), "high");
    }

    /// Ember's own priority byte rides along under its pre-1.7 id, so a
    /// downgraded build still finds it; the eMule value stays authoritative.
    #[test]
    fn the_legacy_priority_tag_is_written_beside_emules() {
        let mut own = KnownFileList::new();
        own.parse_known_met(&met_with_u32_tags(&[(0x18, 4)]), true).unwrap();
        assert_eq!(
            priority_u8_to_str(own.files.get(&[0x44; 16]).unwrap().upload_priority),
            "release"
        );

        let dir = std::env::temp_dir().join(format!(
            "ember-known-legacy-prio-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        own.save(&path).unwrap();
        let written = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let tag = |id: u8, value: u32| {
            let mut t = vec![TAG_UINT32, 1, 0, id];
            t.extend_from_slice(&value.to_le_bytes());
            t
        };
        assert!(written.windows(8).any(|w| w == tag(0x18, 4).as_slice()), "legacy byte");
        assert!(written.windows(8).any(|w| w == tag(0x19, 3).as_slice()), "PR_VERYHIGH");
        let back = KnownFileList::from_bytes(&written).unwrap();
        assert_eq!(
            priority_u8_to_str(back.files.get(&[0x44; 16]).unwrap().upload_priority),
            "release"
        );
    }

    #[test]
    fn every_priority_label_survives_the_emule_encoding() {
        for label in ["verylow", "low", "normal", "high", "release", "auto"] {
            let byte = priority_str_to_u8(label);
            assert_eq!(priority_u8_to_str(priority_from_emule(priority_to_emule(byte))), label);
        }
    }

    #[test]
    fn an_empty_catalog_never_replaces_a_populated_one() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-empty-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let mut full = KnownFileList::new();
        full.mark_authoritative_for_tests();
        full.add_or_update(sample_record());
        full.save(&path).unwrap();
        let before = std::fs::read(&path).unwrap();

        let mut empty = KnownFileList::new();
        empty.mark_authoritative_for_tests();
        empty.save(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A caller that reports a change as saved has to be able to tell a
    /// declined save from a written one: both used to return `Ok(())`.
    #[test]
    fn a_declined_save_says_it_did_not_write() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-declined-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let mut on_disk = KnownFileList::new();
        on_disk.mark_authoritative_for_tests();
        on_disk.add_or_update(sample_record());
        assert!(on_disk.save_reporting(&path).unwrap());

        let mut placeholder = KnownFileList::new();
        let mut restricted = sample_record();
        restricted.friends_only = true;
        placeholder.add_or_update(restricted);
        assert!(!placeholder.save_reporting(&path).unwrap(), "not loaded yet");

        let mut bytes = std::fs::read(&path).unwrap();
        bytes.push(0);
        std::fs::write(&path, &bytes).unwrap();
        let mut trailing = KnownFileList::load_checked(&path).unwrap();
        trailing.find_by_hash_mut(&[0x42; 16]).unwrap().friends_only = true;
        assert!(!trailing.save_reporting(&path).unwrap(), "unreadable past its records");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A catalog read only in part used to stay unwritable for every session
    /// after, holding back every new file from hashing until the user repaired
    /// it by hand. Copied aside, it is now rewritten from what could be read.
    #[test]
    fn a_catalog_with_stray_bytes_is_copied_aside_and_rewritten() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-repair-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let mut on_disk = KnownFileList::new();
        on_disk.mark_authoritative_for_tests();
        on_disk.add_or_update(sample_record());
        assert!(on_disk.save_reporting(&path).unwrap());
        let clean = std::fs::read(&path).unwrap();
        let mut damaged = clean.clone();
        damaged.push(0);
        std::fs::write(&path, &damaged).unwrap();

        let mut repaired = KnownFileList::load(&path);
        assert!(repaired.is_authoritative(), "safe to write back once copied aside");
        assert!(!repaired.lost_records(), "every declared record read cleanly");
        assert!(repaired.is_dirty(), "the next save repairs the file");
        assert!(repaired.find_by_hash(&[0x42; 16]).is_some());
        let backups: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".corrupt"))
            .collect();
        assert_eq!(backups.len(), 1, "the damaged file is preserved");
        assert_eq!(std::fs::read(backups[0].path()).unwrap(), damaged);

        assert!(repaired.save_reporting(&path).unwrap());
        assert!(KnownFileList::load_checked(&path).unwrap().is_authoritative());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A catalog that could not be read is not a damaged one: it is neither
    /// copied aside nor written over. A folder in its place stands in for a
    /// file another program holds.
    #[test]
    fn a_catalog_that_cannot_be_read_is_left_alone() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-unreadable-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let path = dir.join("known.met");
        std::fs::create_dir_all(&path).unwrap();

        let error = KnownFileList::load_checked(&path).err().unwrap();
        assert!(error.is::<CatalogUnreadable>(), "{error}");
        let mut list = KnownFileList::load(&path);
        assert!(!list.is_authoritative());
        list.add_or_update(sample_record());
        assert!(!list.save_reporting(&path).unwrap(), "nothing is saved over it");
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no copy is set aside");

        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, b"\xFFnot a catalog").unwrap();
        let error = KnownFileList::load_checked(&path).err().unwrap();
        assert!(!error.is::<CatalogUnreadable>(), "damage is still damage: {error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What decides whether a partly read catalog also fails closed: only a
    /// parse that stopped inside a record lost anything.
    #[test]
    fn only_a_record_cut_short_counts_as_lost_records() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-lost-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let mut on_disk = KnownFileList::new();
        on_disk.mark_authoritative_for_tests();
        on_disk.add_or_update(sample_record());
        let mut second = sample_record();
        second.file_hash = [0x43; 16];
        on_disk.add_or_update(second);
        assert!(on_disk.save_reporting(&path).unwrap());
        let clean = std::fs::read(&path).unwrap();

        std::fs::write(&path, &clean[..clean.len() - 3]).unwrap();
        let cut = KnownFileList::load_checked(&path).unwrap();
        assert!(!cut.is_authoritative());
        assert!(cut.lost_records());

        let mut trailing = clean.clone();
        trailing.push(0);
        std::fs::write(&path, &trailing).unwrap();
        let stray = KnownFileList::load_checked(&path).unwrap();
        assert!(!stray.is_authoritative());
        assert!(!stray.lost_records());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The restriction is kept nowhere but known.met, so a pathless
    /// friends-only record, as removing a large folder leaves, is not pruned.
    #[test]
    fn pruning_keeps_pathless_friends_only_records() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-prune-fo-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut kf = KnownFileList::new();
        let mut oldest = pathless(0, 1);
        oldest.file_hash = [0xFF; 16];
        oldest.friends_only = true;
        kf.files.insert(oldest.file_hash, oldest);
        for n in 0..=KnownFileList::MAX_UNREFERENCED_RECORDS as u32 {
            let mut record = pathless(0, 1_000 + i64::from(n));
            record.file_hash[..4].copy_from_slice(&n.to_le_bytes());
            kf.files.insert(record.file_hash, record);
        }
        kf.prune_unreferenced(&dir.join("known.met"));
        assert!(kf.find_by_hash(&[0xFF; 16]).is_some_and(|record| record.friends_only));
        assert_eq!(kf.file_count(), KnownFileList::MAX_UNREFERENCED_RECORDS + 1);
        assert!(kf.find_by_hash(&pathless(0, 0).file_hash).is_none(), "the oldest plain one went");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pathless friends-only records are kept apart from the cached hashes,
    /// but not without bound: past their own ceiling the oldest go.
    #[test]
    fn pathless_friends_only_records_have_a_ceiling_of_their_own() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-prune-fo-cap-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut kf = KnownFileList::new();
        kf.files.insert([0xEE; 16], pathless(0xEE, 1));
        for n in 0..=KnownFileList::MAX_UNREFERENCED_FRIENDS_ONLY_RECORDS as u32 {
            let mut record = pathless(0, 1_000 + i64::from(n));
            record.file_hash[..4].copy_from_slice(&n.to_le_bytes());
            record.friends_only = true;
            kf.files.insert(record.file_hash, record);
        }
        kf.prune_unreferenced(&dir.join("known.met"));
        assert_eq!(kf.file_count(), KnownFileList::MAX_UNREFERENCED_FRIENDS_ONLY_RECORDS + 1);
        assert!(kf.find_by_hash(&pathless(0, 0).file_hash).is_none(), "the oldest friends-only one went");
        assert!(kf.find_by_hash(&[0xEE; 16]).is_some(), "a cached hash under its own ceiling stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A catalog over the read ceiling sheds every other pathless record
    /// first, then the oldest friends-only ones, rather than refusing every
    /// later save. Only records with live paths are never shed.
    #[test]
    fn the_size_shed_reaches_friends_only_records_before_giving_up() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-shed-fo-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let restricted = |hash: u8, modified_at: i64| {
            let mut record = pathless(hash, modified_at);
            record.friends_only = true;
            record
        };
        let catalog = |pathless_records: Vec<KnownFileRecord>| {
            let mut kf = KnownFileList::new();
            kf.mark_authoritative_for_tests();
            kf.add_or_update(sample_record());
            for record in pathless_records {
                kf.files.insert(record.file_hash, record);
            }
            kf
        };
        let saved_len = |mut kf: KnownFileList, name: &str| {
            let path = dir.join(name);
            assert!(kf.save_reporting(&path).unwrap());
            std::fs::metadata(&path).unwrap().len()
        };
        let live_only = saved_len(catalog(Vec::new()), "live.met");
        let one_restricted = saved_len(catalog(vec![restricted(1, 1)]), "one.met") - live_only;

        let path = dir.join("known.met");
        let mut kf = catalog(vec![
            pathless(0xEE, 50),
            restricted(1, 1),
            restricted(2, 2),
            restricted(3, 3),
        ]);
        assert!(kf.save_within(&path, live_only + one_restricted).unwrap());
        let read = KnownFileList::load_checked(&path).unwrap();
        assert_eq!(read.file_count(), 2);
        assert!(read.find_by_hash(&[0x42; 16]).is_some(), "a record with a live path stays");
        assert!(read.find_by_hash(&[3; 16]).is_some_and(|record| record.friends_only));

        let before = std::fs::read(&path).unwrap();
        let mut too_big = catalog(vec![restricted(4, 4)]);
        assert!(too_big.save_within(&path, live_only - 1).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before, "live paths alone too many");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_import_prune_hold_keeps_pathless_records_until_released() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-hold-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        hold_pruning(&dir).unwrap();
        assert!(prune_hold_active(&path, 10, 5), "held while the scan has not caught up");
        assert!(!prune_hold_active(&path, 5, 5), "released once pruning would do nothing");
        assert!(!dir.join(PRUNE_HOLD_FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A marker torn by a crash mid-write is empty or garbage. Reading that as
    /// "no hold" would prune exactly the imported records it was holding.
    #[test]
    fn a_damaged_prune_hold_keeps_holding_and_restarts_its_clock() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-hold-torn-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let marker = dir.join(PRUNE_HOLD_FILE);
        for torn in ["", "17000x", "\0\0\0"] {
            std::fs::write(&marker, torn).unwrap();
            assert!(prune_hold_active(&path, 10, 5), "{torn:?} still holds");
            let since: i64 = std::fs::read_to_string(&marker).unwrap().parse().unwrap();
            assert!(
                chrono::Utc::now().timestamp() - since < 60,
                "{torn:?} restarts the hold from now"
            );
        }

        std::fs::write(&marker, "").unwrap();
        assert!(!prune_hold_active(&path, 5, 5), "a caught-up scan still releases it");
        assert!(!marker.exists());

        let expired = chrono::Utc::now().timestamp() - PRUNE_HOLD_SECS - 1;
        std::fs::write(&marker, expired.to_string()).unwrap();
        assert!(!prune_hold_active(&path, 10, 5), "a readable expired hold ends");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `path_refs` is only ever read to answer "does another path still point
    /// at this content?", which used to be a full scan of `path_index`. Pins
    /// the count against the shape of `path_index` itself across the mutations
    /// that can move an entry between hashes.
    #[test]
    fn path_refs_tracks_how_many_paths_hold_each_hash() {
        fn scan(kf: &KnownFileList, hash: &[u8; 16]) -> u32 {
            kf.path_index
                .values()
                .filter(|entry| entry.hash == *hash)
                .count() as u32
        }
        fn agrees(kf: &KnownFileList) {
            for entry in kf.path_index.values() {
                assert_eq!(
                    kf.path_refs.get(&entry.hash).copied().unwrap_or(0),
                    scan(kf, &entry.hash),
                    "path_refs disagrees with path_index for {:?}",
                    entry.hash
                );
            }
            // No counter outlives the last path that justified it.
            for (hash, count) in kf.path_refs.iter() {
                assert_ne!(*count, 0, "a zeroed counter was left behind");
                assert_eq!(*count, scan(kf, hash));
            }
        }

        let mut kf = KnownFileList::new();

        // Two paths, same content: one hash with two references.
        let mut first = sample_record();
        first.file_path = "C:/Library/a.mkv".to_string();
        kf.add_or_update(first);
        let mut second = sample_record();
        second.file_path = "C:/Library/b.mkv".to_string();
        kf.add_or_update(second);
        assert_eq!(kf.path_refs.get(&[0x42; 16]).copied(), Some(2));
        agrees(&kf);

        // Re-adding the same path with the same content must not double-count.
        let mut again = sample_record();
        again.file_path = "C:/Library/b.mkv".to_string();
        kf.add_or_update(again);
        assert_eq!(kf.path_refs.get(&[0x42; 16]).copied(), Some(2));
        agrees(&kf);

        // One path's content changes. The old hash keeps the other path, so it
        // survives in `files` — this is the branch the scan used to answer.
        let mut changed = sample_record();
        changed.file_hash = [0x43; 16];
        changed.file_path = "C:/Library/b.mkv".to_string();
        kf.add_or_update(changed);
        assert_eq!(kf.path_refs.get(&[0x42; 16]).copied(), Some(1));
        assert_eq!(kf.path_refs.get(&[0x43; 16]).copied(), Some(1));
        assert!(kf.files.contains_key(&[0x42; 16]));
        agrees(&kf);

        // Now the last path holding the old hash changes too, so nothing
        // references it and the record goes.
        let mut last = sample_record();
        last.file_hash = [0x44; 16];
        last.file_path = "C:/Library/a.mkv".to_string();
        kf.add_or_update(last);
        assert_eq!(kf.path_refs.get(&[0x42; 16]).copied(), None);
        assert!(!kf.files.contains_key(&[0x42; 16]));
        agrees(&kf);
    }

    /// The upload listener holds the records between publishes, so taking them
    /// must be O(1) and the live list's later edits must not reach them.
    #[test]
    fn published_records_share_the_table_and_ignore_later_edits() {
        let mut kf = KnownFileList::new();
        let mut record = sample_record();
        record.part_hashes = vec![[0x01; 16], [0x02; 16]];
        let hash = record.file_hash;
        kf.add_or_update(record);
        let records = kf.records();
        assert!(records.0.shares_table_with(&kf.files));

        kf.find_by_hash_mut(&hash).unwrap().part_hashes.clear();
        let mut added = sample_record();
        added.file_hash = [0x99; 16];
        added.file_path = "C:/Library/added.bin".to_string();
        kf.add_or_update(added);

        assert_eq!(
            records.find_by_hash(&hash).unwrap().part_hashes,
            vec![[0x01; 16], [0x02; 16]]
        );
        assert!(records.find_by_hash(&[0x99; 16]).is_none());
        assert!(kf.records().find_by_hash(&[0x99; 16]).is_some());
    }

    /// The periodic known.met save snapshots the catalogue on the network
    /// event loop and writes it on the blocking pool, so the snapshot has to
    /// be O(1) and later mutations must never write through to it.
    #[test]
    fn known_files_snapshot_is_unaffected_by_later_mutation() {
        fn record(byte: u8, path: &str) -> KnownFileRecord {
            let mut record = sample_record();
            record.file_hash = [byte; 16];
            record.file_path = path.to_string();
            record.all_time_transferred = 10;
            record
        }
        let (bumped, renamed, untouched, added) = ([1u8; 16], [2u8; 16], [3u8; 16], [4u8; 16]);
        let mut kf = KnownFileList::new();
        kf.add_or_update(record(1, "C:/Library/bumped.bin"));
        kf.add_or_update(record(2, "C:/Library/renamed.bin"));
        kf.add_or_update(record(3, "C:/Library/untouched.bin"));
        kf.mark_authoritative_for_tests();

        let mut snapshot = kf.snapshot();
        assert!(snapshot.files.shares_table_with(&kf.files));
        assert!(snapshot.path_index.shares_table_with(&kf.path_index));
        assert!(Arc::ptr_eq(&snapshot.path_refs, &kf.path_refs));
        let generation = snapshot.dirty_generation();

        assert!(kf.add_all_time_transferred(&bumped, 5));
        kf.find_by_hash_mut(&renamed).unwrap().file_name = "changed.bin".into();
        kf.add_or_update(record(4, "C:/Library/added.bin"));
        // Moving a path to other content releases the old hash's reference
        // and drops its record.
        kf.add_or_update(record(5, "C:/Library/untouched.bin"));

        assert_eq!(snapshot.find_by_hash(&bumped).unwrap().all_time_transferred, 10);
        assert_eq!(snapshot.find_by_hash(&renamed).unwrap().file_name, "movie.mkv");
        assert!(snapshot.find_by_hash(&untouched).is_some());
        assert!(snapshot.find_by_hash(&added).is_none());
        assert_eq!(snapshot.file_count(), 3);
        assert_eq!(snapshot.path_refs.get(&untouched).copied(), Some(1));
        assert_eq!(snapshot.dirty_generation(), generation);
        let (size, mtime) = (1024 * 1024, 1_700_000_000);
        assert!(snapshot
            .find_by_path_and_meta("C:/Library/added.bin", size, mtime)
            .is_none());
        assert!(kf
            .find_by_path_and_meta("C:/Library/added.bin", size, mtime)
            .is_some());

        assert_eq!(kf.find_by_hash(&bumped).unwrap().all_time_transferred, 15);
        assert!(kf.find_by_hash(&untouched).is_none());
        // Unsharing copied the table of pointers, not the records: one the
        // live list never touched is still the snapshot's allocation.
        let mut kept = KnownFileList::new();
        kept.add_or_update(record(6, "C:/Library/kept.bin"));
        kept.add_or_update(record(7, "C:/Library/other.bin"));
        let before = kept.snapshot();
        assert!(kept.add_all_time_transferred(&[7; 16], 1));
        assert!(!before.files.shares_table_with(&kept.files));
        assert!(Arc::ptr_eq(
            before.files.0.get(&[6; 16]).unwrap(),
            kept.files.0.get(&[6; 16]).unwrap()
        ));

        // Mutation flows neither way: the snapshot's own save-time edits
        // (pruning, the dirty flag) stay off the live list.
        snapshot.find_by_hash_mut(&bumped).unwrap().all_time_transferred = 99;
        assert_eq!(kf.find_by_hash(&bumped).unwrap().all_time_transferred, 15);

        let dir = std::env::temp_dir().join(format!(
            "ember-known-snapshot-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let snapshot = kf.snapshot();
        kf.add_or_update(record(8, "C:/Library/late.bin"));
        let mut writer = snapshot;
        writer.save(&path).unwrap();
        let reloaded = KnownFileList::load_checked(&path).unwrap();
        assert!(reloaded.find_by_hash(&added).is_some());
        assert!(
            reloaded.find_by_hash(&[8; 16]).is_none(),
            "a record added after the snapshot must not reach its save"
        );
        assert_eq!(reloaded.find_by_hash(&bumped).unwrap().all_time_transferred, 15);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn record_needs_refresh_returns_true_when_hash_unknown() {
        let kf = KnownFileList::new();
        assert!(kf.record_needs_refresh(
            &[0; 16],
            "C:/Library/movie.mkv",
            1024 * 1024,
            1_700_000_000,
            "movie.mkv",
            "",
            "",
        ));
    }

    #[test]
    fn record_needs_refresh_returns_false_when_everything_matches() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        let path = r.file_path.clone();
        let aich = r.aich_hash.clone();
        let ember = r.ember_file_hash.clone();
        kf.add_or_update(r);
        assert!(!kf.record_needs_refresh(
            &hash,
            &path,
            1024 * 1024,
            1_700_000_000,
            "movie.mkv",
            &aich,
            &ember,
        ));
    }

    /// Regression for the "permanent rehash loop" described above:
    /// when `mtime` drifts (the typical case — Defender / indexing /
    /// cloud sync touches the file), the helper must report a refresh
    /// is needed so the SharedFilesChanged handler updates the record.
    /// Before the helper existed, the handler skipped the update on
    /// hash-match and the file would re-hash on every reload forever.
    #[test]
    fn record_needs_refresh_on_mtime_drift() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        let path = r.file_path.clone();
        let aich = r.aich_hash.clone();
        let ember = r.ember_file_hash.clone();
        kf.add_or_update(r);
        assert!(
            kf.record_needs_refresh(
                &hash,
                &path,
                1024 * 1024,
                1_700_000_500, // <-- drifted
                "movie.mkv",
                &aich,
                &ember,
            ),
            "mtime drift must trigger a refresh — otherwise the next \
             discovery's find_by_path_and_meta will reject the stale \
             mtime, the rehash will produce an identical hash, and the \
             record will stay stale indefinitely (permanent rehash loop)",
        );
    }

    #[test]
    fn record_needs_refresh_on_path_change() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        let aich = r.aich_hash.clone();
        let ember = r.ember_file_hash.clone();
        kf.add_or_update(r);
        // Same hash, different path — file was moved/renamed.
        assert!(kf.record_needs_refresh(
            &hash,
            "C:/Library/Subfolder/movie.mkv",
            1024 * 1024,
            1_700_000_000,
            "movie.mkv",
            &aich,
            &ember,
        ));
    }

    #[test]
    fn duplicate_paths_keep_independent_metadata() {
        let mut kf = KnownFileList::new();
        let first = sample_record();
        let hash = first.file_hash;
        kf.add_or_update(first);

        let mut second = sample_record();
        second.file_path = "C:/Library/renamed-copy.mkv".to_string();
        second.file_name = "renamed-copy.mkv".to_string();
        second.modified_at = 1_700_000_123;
        kf.add_or_update(second);

        assert!(kf
            .find_by_path_and_meta("C:/Library/movie.mkv", 1024 * 1024, 1_700_000_000)
            .is_some());
        assert!(kf
            .find_by_path_and_meta("C:/Library/renamed-copy.mkv", 1024 * 1024, 1_700_000_123)
            .is_some());
        assert!(!kf.record_needs_refresh(
            &hash,
            "C:/Library/renamed-copy.mkv",
            1024 * 1024,
            1_700_000_123,
            "renamed-copy.mkv",
            "",
            "",
        ));
    }

    #[test]
    fn clear_stale_multipart_aich_only_clears_multipart_files() {
        use crate::network::ed2k::hash::PARTSIZE;
        let mut kf = KnownFileList::new();

        // Single-part file (size == PARTSIZE ⇒ exactly one part, no part
        // boundary): its AICH root was always correct and must be kept.
        let mut single = sample_record();
        single.file_hash = [0x01; 16];
        single.file_path = "C:/Library/single.bin".to_string();
        single.file_name = "single.bin".to_string();
        single.file_size = PARTSIZE;
        single.aich_hash = "a".repeat(40);
        kf.add_or_update(single);

        // Multi-part file (size > PARTSIZE): stale root must be cleared.
        let mut multi = sample_record();
        multi.file_hash = [0x02; 16];
        multi.file_path = "C:/Library/multi.bin".to_string();
        multi.file_name = "multi.bin".to_string();
        multi.file_size = PARTSIZE + 1;
        multi.aich_hash = "b".repeat(40);
        kf.add_or_update(multi);

        let cleared = kf.clear_stale_multipart_aich();
        assert_eq!(cleared, 1, "only the multi-part file should be cleared");
        assert!(
            !kf.find_by_hash(&[0x01; 16]).unwrap().aich_hash.is_empty(),
            "single-part AICH root must be preserved"
        );
        assert!(
            kf.find_by_hash(&[0x02; 16]).unwrap().aich_hash.is_empty(),
            "multi-part AICH root must be cleared for recompute"
        );

        // Idempotent: a second pass finds nothing left to clear.
        assert_eq!(kf.clear_stale_multipart_aich(), 0);
    }

    /// A path a file is gone from stops counting its record as in the
    /// library. Another path holding the content still does, and becomes the
    /// record's own; with none left the record stays, pathless.
    #[test]
    fn a_forgotten_path_stops_counting_its_record_as_in_the_library() {
        let mut kf = KnownFileList::new();
        kf.mark_authoritative_for_tests();
        let first = sample_record();
        let hash = first.file_hash;
        kf.add_or_update(first);
        let mut second = sample_record();
        second.file_path = "C:/Library/copy.mkv".to_string();
        kf.add_or_update(second);

        assert_eq!(kf.forget_paths(&["C:/Library/movie.mkv".to_string()]), 1);
        assert!(kf.record_at_path("C:/Library/movie.mkv").is_none());
        assert!(kf.record_at_path("C:/Library/copy.mkv").is_some());
        assert_eq!(kf.find_by_hash(&hash).unwrap().file_path, "C:/Library/copy.mkv");
        assert!(kf.path_refs.contains_key(&hash));

        let forgotten = kf.forget_paths(&[
            "C:/Library/copy.mkv".to_string(),
            "C:/Library/never-known.mkv".to_string(),
        ]);
        assert_eq!(forgotten, 1);
        assert!(kf.find_by_hash(&hash).unwrap().file_path.is_empty());
        assert!(!kf.path_refs.contains_key(&hash), "now within the pruning's reach");
    }

    #[test]
    fn a_removed_folder_forgets_what_no_other_root_still_shares() {
        let mut kf = KnownFileList::new();
        kf.mark_authoritative_for_tests();
        for (byte, path) in [(1u8, "C:/Music/a.mp3"), (2, "C:/Music/Live/b.mp3"), (3, "C:/Films/c.mkv")] {
            let mut record = sample_record();
            record.file_hash = [byte; 16];
            record.file_path = path.to_string();
            kf.add_or_update(record);
        }
        assert_eq!(kf.forget_paths_under("C:/Music", &["C:/Music/Live".to_string()]), 1);
        assert!(kf.record_at_path("C:/Music/a.mp3").is_none());
        assert!(kf.record_at_path("C:/Music/Live/b.mp3").is_some(), "still shared by its own root");
        assert!(kf.record_at_path("C:/Films/c.mkv").is_some());
    }

    /// The network task's list is a placeholder until the catalog on disk is
    /// absorbed, and absorbing it brought back every path forgotten before.
    #[test]
    fn a_forget_before_the_catalog_loads_still_applies_to_it() {
        let mut disk = KnownFileList::new();
        disk.add_or_update(sample_record());
        let mut in_folder = sample_record();
        in_folder.file_hash = [7; 16];
        in_folder.file_path = "C:/Music/x.mp3".to_string();
        disk.add_or_update(in_folder);
        let mut back = sample_record();
        back.file_hash = [8; 16];
        back.file_path = "C:/Music/back.mp3".to_string();
        disk.add_or_update(back.clone());
        disk.mark_authoritative_for_tests();

        let mut live = KnownFileList::new();
        live.forget_paths(&["C:/Library/movie.mkv".to_string()]);
        live.forget_paths_under("C:/Music", &[]);
        // The folder is added back and this file seen again before the load.
        live.add_or_update(back);
        live.absorb_missing_from(disk);
        assert!(live.record_at_path("C:/Library/movie.mkv").is_none());
        assert!(live.record_at_path("C:/Music/x.mp3").is_none());
        assert!(live.record_at_path("C:/Music/back.mp3").is_some(), "seen since; not forgotten");
        assert!(live.find_by_hash(&[0x42; 16]).is_some(), "the records come in, without the paths");
        assert!(live.forgets_before_absorb.is_empty());
    }

    #[test]
    fn record_needs_refresh_ignores_empty_aich_in_discovery() {
        // If discovery doesn't supply an AICH (e.g. the file hasn't
        // been AICH-hashed yet on this pass), don't flag a refresh
        // just because the stored record has one. Otherwise we'd
        // wipe a known AICH every time the watcher fires before AICH
        // has caught up.
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        let path = r.file_path.clone();
        let ember = r.ember_file_hash.clone();
        kf.add_or_update(r);
        assert!(!kf.record_needs_refresh(
            &hash,
            &path,
            1024 * 1024,
            1_700_000_000,
            "movie.mkv",
            "", // <-- discovery hasn't computed AICH yet
            &ember,
        ));
    }

    /// Regression for the Ember rehash loop: a record written before the
    /// BLAKE3 digest existed has an empty `ember_file_hash`, so startup
    /// queues the file for a migration re-hash. When that pass supplies the
    /// digest, this must report a refresh — otherwise the reconcile skips
    /// the write (every other field is unchanged), the digest never reaches
    /// known.met, and the whole library re-hashes on every single launch.
    #[test]
    fn record_needs_refresh_when_ember_digest_is_new() {
        let mut kf = KnownFileList::new();
        let mut r = sample_record();
        r.ember_file_hash = String::new();
        let hash = r.file_hash;
        let path = r.file_path.clone();
        let aich = r.aich_hash.clone();
        kf.add_or_update(r);
        assert!(
            kf.record_needs_refresh(
                &hash,
                &path,
                1024 * 1024,
                1_700_000_000,
                "movie.mkv",
                &aich,
                &"ab".repeat(32), // <-- migration pass just computed it
            ),
            "a freshly computed Ember digest must be persisted, or the \
             migration re-hashes the same files on every launch forever",
        );
    }

    /// Detecting the drift is only half of it — `add_or_update` has to
    /// actually store the digest on the existing record. It previously did
    /// not, so `record_needs_refresh` reported the same drift forever, the
    /// reconcile rewrote the record on every pass without ever resolving it,
    /// and the digest reached disk only via the shutdown checkpoint.
    #[test]
    fn add_or_update_applies_a_newly_computed_ember_digest() {
        let mut kf = KnownFileList::new();
        let mut original = sample_record();
        original.ember_file_hash = String::new();
        let hash = original.file_hash;
        kf.add_or_update(original);

        let mut refreshed = sample_record();
        refreshed.ember_file_hash = "ab".repeat(32);
        kf.add_or_update(refreshed);

        assert_eq!(
            kf.find_by_hash(&hash).unwrap().ember_file_hash,
            "ab".repeat(32),
            "the digest the migration just computed must land on the record",
        );
        assert!(
            !kf.record_needs_refresh(
                &hash,
                "C:/Library/movie.mkv",
                1024 * 1024,
                1_700_000_000,
                "movie.mkv",
                &"aich".repeat(10),
                &"ab".repeat(32),
            ),
            "once applied, the same discovery must stop reporting drift",
        );
    }

    /// Part hashes answer `OP_HASHSETREQUEST`, and the reconcile hands over an
    /// empty vector whenever it has nothing fresh to offer — it says so in its
    /// own log line. Taking that unconditionally erased a perfectly good
    /// hashset, and the only thing that refilled it was a full re-read of the
    /// file on some later pass.
    #[test]
    fn add_or_update_keeps_part_hashes_when_the_reconcile_has_none() {
        use crate::network::ed2k::hash::PARTSIZE;
        let mut kf = KnownFileList::new();
        let mut original = sample_record();
        original.file_size = PARTSIZE * 2;
        original.part_hashes = vec![[0x11; 16], [0x22; 16], [0x33; 16]];
        let hash = original.file_hash;
        let kept = original.part_hashes.clone();
        assert_eq!(
            kept.len(),
            crate::network::ed2k::hash::ed2k_known_met_part_hash_count(PARTSIZE * 2),
            "the fixture has to be a well-formed hashset or the test proves nothing"
        );
        kf.add_or_update(original);

        let mut bare = sample_record();
        bare.file_size = PARTSIZE * 2;
        bare.part_hashes = Vec::new();
        kf.add_or_update(bare);

        assert_eq!(
            kf.find_by_hash(&hash).unwrap().part_hashes,
            kept,
            "an empty reconcile means 'not computed this pass', never 'this file has none'"
        );
    }

    /// The other half of that rule, and the reason it is not a bare non-empty
    /// guard: a stored list that does not describe the file beside it cannot
    /// verify anything, so serving it is worse than serving nothing. That one
    /// is still cleared.
    #[test]
    fn add_or_update_clears_part_hashes_that_do_not_describe_the_file() {
        use crate::network::ed2k::hash::PARTSIZE;
        let mut kf = KnownFileList::new();
        let mut original = sample_record();
        original.file_size = PARTSIZE * 2;
        // One hash for a file that needs three.
        original.part_hashes = vec![[0x11; 16]];
        let hash = original.file_hash;
        kf.add_or_update(original);

        let mut bare = sample_record();
        bare.file_size = PARTSIZE * 2;
        bare.part_hashes = Vec::new();
        kf.add_or_update(bare);

        assert!(
            kf.find_by_hash(&hash).unwrap().part_hashes.is_empty(),
            "a hashset that cannot verify the file must not survive to be served"
        );
    }

    /// And a freshly computed set still wins, which is what the hash pass
    /// relies on to resolve either of the two cases above.
    #[test]
    fn add_or_update_takes_freshly_computed_part_hashes() {
        use crate::network::ed2k::hash::PARTSIZE;
        let mut kf = KnownFileList::new();
        let mut original = sample_record();
        original.file_size = PARTSIZE * 2;
        original.part_hashes = vec![[0x11; 16]];
        let hash = original.file_hash;
        kf.add_or_update(original);

        let fresh = vec![[0xaa; 16], [0xbb; 16], [0xcc; 16]];
        let mut refreshed = sample_record();
        refreshed.file_size = PARTSIZE * 2;
        refreshed.part_hashes = fresh.clone();
        kf.add_or_update(refreshed);

        assert_eq!(kf.find_by_hash(&hash).unwrap().part_hashes, fresh);
    }

    /// An existing digest must not be cleared by a later reconcile whose
    /// discovery had not computed one, mirroring the AICH rule.
    #[test]
    fn add_or_update_keeps_an_existing_ember_digest_when_the_update_has_none() {
        let mut kf = KnownFileList::new();
        let original = sample_record();
        let hash = original.file_hash;
        let ember = original.ember_file_hash.clone();
        kf.add_or_update(original);

        let mut bare = sample_record();
        bare.ember_file_hash = String::new();
        kf.add_or_update(bare);

        assert_eq!(kf.find_by_hash(&hash).unwrap().ember_file_hash, ember);
    }

    /// Mirror of the AICH rule: discovery that hasn't computed the Ember
    /// digest yet must not flag a refresh, which would wipe a known digest
    /// every time the watcher fires ahead of the hash pass.
    #[test]
    fn record_needs_refresh_ignores_empty_ember_in_discovery() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        let path = r.file_path.clone();
        let aich = r.aich_hash.clone();
        kf.add_or_update(r);
        assert!(!kf.record_needs_refresh(
            &hash,
            &path,
            1024 * 1024,
            1_700_000_000,
            "movie.mkv",
            &aich,
            "", // <-- discovery hasn't computed BLAKE3 yet
        ));
    }

    /// A record with no unshare tag ever written (the common case, and every
    /// known.met written before this field existed) must load as shared.
    #[test]
    fn is_shared_defaults_true_when_tag_absent() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        kf.add_or_update(r);
        assert!(kf.find_by_hash(&hash).unwrap().is_shared);
    }

    /// Regression for the "Unshare survives a restart" fix: an explicitly
    /// unshared file's `is_shared = false` must round-trip through an actual
    /// save + load of known.met, not just stay correct in memory.
    #[test]
    fn is_shared_false_roundtrips_through_save_and_load() {
        let mut kf = KnownFileList::new();
        let mut r = sample_record();
        r.is_shared = false;
        let hash = r.file_hash;
        kf.add_or_update(r);

        let path = std::env::temp_dir().join(format!(
            "ember_known_met_shared_roundtrip_{}_{}.met",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        kf.save(&path).expect("save known.met");

        let loaded = KnownFileList::load(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_file_name("known_paths.dat"));

        assert!(
            !loaded.find_by_hash(&hash).unwrap().is_shared,
            "is_shared=false must survive a save/load round trip"
        );
    }

    /// Catalogs written before friends-only shares existed carry no tag, and
    /// must keep loading as public rather than silently restricting files.
    #[test]
    fn friends_only_defaults_false_when_tag_absent() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        kf.add_or_update(r);
        assert!(!kf.find_by_hash(&hash).unwrap().friends_only);
    }

    /// A friends-only restriction is a privacy decision, so losing it on
    /// restart would silently republish the file to the open network.
    #[test]
    fn friends_only_roundtrips_through_save_and_load() {
        let mut kf = KnownFileList::new();
        let mut r = sample_record();
        r.friends_only = true;
        let hash = r.file_hash;
        kf.add_or_update(r);

        let path = std::env::temp_dir().join(format!(
            "ember_known_met_friends_only_roundtrip_{}_{}.met",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        kf.save(&path).expect("save known.met");

        let loaded = KnownFileList::load(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_file_name("known_paths.dat"));

        assert!(
            loaded.find_by_hash(&hash).unwrap().friends_only,
            "friends_only=true must survive a save/load round trip"
        );
    }

    #[test]
    fn absorb_ors_disk_friends_only_onto_an_in_memory_public_row() {
        let mut live = KnownFileList::new();
        live.add_or_update(sample_record());
        let hash = [0x42; 16];
        assert!(!live.find_by_hash(&hash).unwrap().friends_only);

        let mut disk = KnownFileList::new();
        let mut restricted = sample_record();
        restricted.friends_only = true;
        disk.add_or_update(restricted);
        disk.authoritative = true;

        live.absorb_missing_from(disk);
        assert!(
            live.find_by_hash(&hash).unwrap().friends_only,
            "deferred known.met load must restore a restriction the scan dropped"
        );
    }

    /// The reconcile that runs before the deferred load manufactures a row
    /// against the empty placeholder, so its counters are this session's
    /// (near-zero) values and its `part_hashes` are empty. Absorbing the real
    /// catalog must not let that placeholder row win the history, because the
    /// absorb is also what makes the list safe to save — so whatever survives
    /// here is what gets written back over the real known.met.
    #[test]
    fn absorb_drops_the_keyword_stamp_of_a_file_renamed_meanwhile() {
        let hash = sample_record().file_hash;
        let mut on_disk = sample_record();
        on_disk.last_ember_keyword_publish = 1_700_000_900;
        let mut renamed = sample_record();
        renamed.file_name = "renamed.mkv".into();
        renamed.file_path = format!("{}-renamed", on_disk.file_path);
        renamed.last_ember_keyword_publish = 0;

        // Only the new path is there: it was renamed. With the old one beside
        // it, it is another copy.
        for (both, stamp) in [(false, 0), (true, 1_700_000_900)] {
            let mut live = KnownFileList::new();
            live.add_or_update(renamed.clone());
            if both {
                let mut first = sample_record();
                first.last_ember_keyword_publish = 0;
                live.add_or_update(first);
            }
            let mut disk = KnownFileList::new();
            disk.add_or_update(on_disk.clone());
            disk.authoritative = true;
            live.absorb_missing_from(disk);
            assert_eq!(live.find_by_hash(&hash).unwrap().last_ember_keyword_publish, stamp, "{both}");
        }
    }

    #[test]
    fn absorb_keeps_disk_history_over_a_placeholder_seeded_row() {
        let hash = [0x42; 16];

        // What the pre-absorb reconcile inserts: current path/name, but the
        // `existing = None` branch's zeroed history.
        let mut live = KnownFileList::new();
        let mut manufactured = sample_record();
        manufactured.part_hashes = Vec::new();
        manufactured.all_time_transferred = 0;
        manufactured.all_time_requested = 0;
        manufactured.all_time_accepted = 0;
        manufactured.last_publish_src = 0;
        manufactured.complete_sources = 0;
        manufactured.aich_hash = String::new();
        manufactured.ember_file_hash = String::new();
        live.add_or_update(manufactured);

        let mut disk = KnownFileList::new();
        let mut real = sample_record();
        real.part_hashes = vec![[0x11; 16], [0x22; 16]];
        real.all_time_transferred = 9_000_000_000;
        real.all_time_requested = 4_321;
        real.all_time_accepted = 1_234;
        real.last_publish_src = 1_700_000_900;
        real.complete_sources = 17;
        real.media = Some(crate::types::MediaMetadata {
            duration: Some(212),
            bitrate: Some(320),
            codec: Some("mp3".to_string()),
            ..Default::default()
        });
        real.media_scanned = true;
        disk.add_or_update(real);
        disk.authoritative = true;

        live.absorb_missing_from(disk);
        let merged = live.find_by_hash(&hash).expect("row survives the absorb");
        assert_eq!(
            merged.all_time_transferred, 9_000_000_000,
            "all-time upload total must not reset to this session's bytes"
        );
        assert_eq!(merged.all_time_requested, 4_321);
        assert_eq!(merged.all_time_accepted, 1_234);
        assert_eq!(
            merged.last_publish_src, 1_700_000_900,
            "a zeroed publish stamp would republish the whole library"
        );
        assert_eq!(
            merged.part_hashes.len(),
            2,
            "per-part MD4 hashsets must survive — nothing recomputes them \
             without a full re-hash, so losing them silently breaks AICH recovery"
        );
        assert!(
            merged.media_scanned,
            "losing the probe marker re-reads every media file in the library"
        );
        assert_eq!(
            merged.media.as_ref().and_then(|m| m.bitrate),
            Some(320),
            "media the publisher announces must survive, like the counters above"
        );
        assert!(!merged.aich_hash.is_empty(), "AICH root must be restored");
        assert!(
            !merged.ember_file_hash.is_empty(),
            "Ember digest must be restored rather than re-hashed"
        );
        assert_eq!(
            merged.complete_sources, 17,
            "last-known Peers count should be restored, not shown as 0"
        );
    }

    /// The merge is a max, not a blind overwrite: a genuinely newer in-memory
    /// count (bytes served this session before the load landed) must not be
    /// walked backwards to the on-disk figure either.
    #[test]
    fn absorb_keeps_the_larger_counter_when_memory_is_ahead() {
        let hash = [0x42; 16];
        let mut live = KnownFileList::new();
        let mut ahead = sample_record();
        ahead.all_time_transferred = 5_000;
        ahead.all_time_requested = 50;
        live.add_or_update(ahead);

        let mut disk = KnownFileList::new();
        let mut behind = sample_record();
        behind.all_time_transferred = 1_000;
        behind.all_time_requested = 10;
        disk.add_or_update(behind);
        disk.authoritative = true;

        live.absorb_missing_from(disk);
        let merged = live.find_by_hash(&hash).unwrap();
        assert_eq!(merged.all_time_transferred, 5_000);
        assert_eq!(merged.all_time_requested, 50);
    }

    /// A record with no source-count tag ever written (the common case, and
    /// every known.met written before this field existed) must load as 0,
    /// matching the pre-existing "unknown until synced" behavior.
    #[test]
    fn complete_sources_defaults_zero_when_tag_absent() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        kf.add_or_update(r);
        assert_eq!(kf.find_by_hash(&hash).unwrap().complete_sources, 0);
    }

    /// Regression for "persist the Peers count": the last-known
    /// complete-source count must round-trip through an actual save + load
    /// of known.met so the Library UI doesn't show 0 immediately at startup.
    #[test]
    fn complete_sources_roundtrips_through_save_and_load() {
        let mut kf = KnownFileList::new();
        let mut r = sample_record();
        r.complete_sources = 7;
        let hash = r.file_hash;
        kf.add_or_update(r);

        let path = std::env::temp_dir().join(format!(
            "ember_known_met_sources_roundtrip_{}_{}.met",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        kf.save(&path).expect("save known.met");

        let loaded = KnownFileList::load(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_file_name("known_paths.dat"));

        assert_eq!(
            loaded.find_by_hash(&hash).unwrap().complete_sources,
            7,
            "complete_sources must survive a save/load round trip"
        );
    }

    /// Ember's source-publish schedule must not borrow KAD's last-publish
    /// tag: a restart that treated every file as never-published would slam
    /// the backlog-drain term to its ceiling.
    #[test]
    fn last_ember_source_publish_roundtrips_through_save_and_load() {
        let mut kf = KnownFileList::new();
        let mut r = sample_record();
        r.last_ember_source_publish = 1_700_000_123;
        let hash = r.file_hash;
        kf.add_or_update(r);

        let path = std::env::temp_dir().join(format!(
            "ember_known_met_source_publish_roundtrip_{}_{}.met",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        kf.save(&path).expect("save known.met");

        let loaded = KnownFileList::load(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_file_name("known_paths.dat"));

        assert_eq!(
            loaded
                .find_by_hash(&hash)
                .unwrap()
                .last_ember_source_publish,
            1_700_000_123,
            "last_ember_source_publish must survive a save/load round trip"
        );
        assert_eq!(
            loaded.find_by_hash(&hash).unwrap().last_publish_src,
            0,
            "the Ember tag must not be read as KAD's last_publish_src"
        );
    }

    /// Media is persisted so the Ember keyword publisher can announce it without
    /// re-reading the file on every republish cycle, which means both halves have
    /// to survive a round trip: what the probe found, and the fact that it ran.
    ///
    /// The second is the one that is easy to lose and expensive to lose. Most of a
    /// library has no media, and without a durable "already looked" every archive
    /// and installer is re-read on every pass to learn the same nothing.
    #[test]
    fn media_and_the_fact_it_was_probed_both_survive_a_round_trip() {
        let media = crate::types::MediaMetadata {
            duration: Some(214),
            bitrate: Some(320),
            codec: Some("mp3".into()),
            artist: Some("Anne Müller".into()),
            album: Some("Heliopause".into()),
            title: Some("Drifting Circles".into()),
        };

        let mut kf = KnownFileList::new();
        let with = sample_record();
        let with_hash = with.file_hash;
        kf.add_or_update(with);
        let mut without = sample_record();
        without.file_hash = [0x5A; 16];
        // A distinct path as well as a distinct hash: `add_or_update` keys the
        // companion path index too, so reusing the fixture's path replaces the
        // record instead of adding a second one.
        without.file_path = format!("{}.2", without.file_path);
        let without_hash = without.file_hash;
        kf.add_or_update(without);

        kf.set_media(&with_hash, Some(media.clone()));
        // The negative result, which has to be as durable as the positive one.
        kf.set_media(&without_hash, None);
        assert!(kf.is_dirty(), "a probe result must schedule a save");
        assert_eq!(kf.media_for(&with_hash), Some((true, Some(media.clone()))));
        assert_eq!(kf.media_for(&without_hash), Some((true, None)));
        assert_eq!(
            kf.media_for(&[0xEE; 16]),
            None,
            "a hash known.met never heard of is not 'scanned'"
        );

        let path = std::env::temp_dir().join(format!(
            "ember_known_met_media_{}_{}.met",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        kf.save(&path).expect("save");
        let loaded = KnownFileList::load(&path);
        let _ = std::fs::remove_file(&path);

        assert_eq!(
            loaded.media_for(&with_hash),
            Some((true, Some(media))),
            "every media field has to come back, accents included"
        );
        assert_eq!(
            loaded.media_for(&without_hash),
            Some((true, None)),
            "'probed, found nothing' has to survive or the file is re-read forever"
        );
    }

    /// A record written before the media tags existed must read back as
    /// *unprobed* rather than as "no media", or the publisher would announce
    /// nothing for a whole library and never look.
    #[test]
    fn a_record_without_the_media_tags_reads_as_unprobed() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        assert!(r.media.is_none() && !r.media_scanned);
        kf.add_or_update(r);

        let path = std::env::temp_dir().join(format!(
            "ember_known_met_no_media_{}_{}.met",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        kf.save(&path).expect("save");
        let loaded = KnownFileList::load(&path);
        let _ = std::fs::remove_file(&path);

        assert_eq!(loaded.media_for(&hash), Some((false, None)));
    }

    /// Retracting a publication has to reach disk, not just the live maps.
    /// `sync_ember_publish_to_known` only writes the hashes still on the
    /// republish schedule, so a stamp merely dropped from those maps stayed in
    /// known.met and hydrated back on the next launch.
    #[test]
    fn zeroing_the_ember_publish_stamps_clears_them_on_disk() {
        let mut kf = KnownFileList::new();
        let mut r = sample_record();
        r.last_ember_source_publish = 1_700_000_123;
        r.last_ember_keyword_publish = 1_700_000_456;
        let hash = r.file_hash;
        kf.add_or_update(r);

        kf.set_last_ember_source_publish(&hash, 0);
        kf.set_last_ember_keyword_publish(&hash, 0);
        assert!(kf.is_dirty(), "clearing a stamp must schedule a save");

        let path = std::env::temp_dir().join(format!(
            "ember_known_met_publish_retract_{}_{}.met",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        kf.save(&path).expect("save known.met");

        let loaded = KnownFileList::load(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_file_name("known_paths.dat"));

        let record = loaded.find_by_hash(&hash).unwrap();
        assert_eq!(
            record.last_ember_source_publish, 0,
            "a retracted source publish must not survive a restart"
        );
        assert_eq!(
            record.last_ember_keyword_publish, 0,
            "a retracted keyword publish must not survive a restart"
        );
    }

    #[test]
    fn last_ember_keyword_publish_roundtrips_through_save_and_load() {
        let mut kf = KnownFileList::new();
        let mut r = sample_record();
        r.last_ember_keyword_publish = 1_700_000_456;
        let hash = r.file_hash;
        kf.add_or_update(r);

        let path = std::env::temp_dir().join(format!(
            "ember_known_met_keyword_publish_roundtrip_{}_{}.met",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ));
        kf.save(&path).expect("save known.met");

        let loaded = KnownFileList::load(&path);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_file_name("known_paths.dat"));

        assert_eq!(
            loaded
                .find_by_hash(&hash)
                .unwrap()
                .last_ember_keyword_publish,
            1_700_000_456,
            "last_ember_keyword_publish must survive a save/load round trip"
        );
        assert_eq!(
            loaded
                .find_by_hash(&hash)
                .unwrap()
                .last_ember_source_publish,
            0,
            "the keyword tag must not be read as the source-publish stamp"
        );
    }

    #[test]
    fn last_ember_source_publish_defaults_zero_when_tag_absent() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        kf.add_or_update(r);
        assert_eq!(kf.find_by_hash(&hash).unwrap().last_ember_source_publish, 0);
    }

    #[test]
    fn last_ember_keyword_publish_defaults_zero_when_tag_absent() {
        let mut kf = KnownFileList::new();
        let r = sample_record();
        let hash = r.file_hash;
        kf.add_or_update(r);
        assert_eq!(
            kf.find_by_hash(&hash).unwrap().last_ember_keyword_publish,
            0
        );
    }

    #[test]
    fn priority_str_u8_roundtrip_covers_every_label() {
        for label in ["verylow", "low", "normal", "high", "release", "auto"] {
            let byte = priority_str_to_u8(label);
            assert_eq!(
                priority_u8_to_str(byte),
                label,
                "priority label {label} must survive an str->u8->str round trip"
            );
        }
    }

    /// The network task starts from `new()` and absorbs known.met from a
    /// deferred background load. Quitting — or completing one download, which
    /// dirties the list and arms the periodic writer — before that load lands
    /// used to write the placeholder straight over the real catalog, costing
    /// every hash, AICH root and all-time counter in it.
    #[test]
    fn an_unloaded_catalog_never_overwrites_the_one_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-met-placeholder-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");

        // `load_checked` throughout: `load` reports a missing catalog to the
        // process-wide share-intent store, which would leak into other tests.
        let mut on_disk = KnownFileList::load_checked(&path).unwrap();
        on_disk.add_or_update(sample_record());
        on_disk.save(&path).unwrap();
        assert_eq!(KnownFileList::load_checked(&path).unwrap().file_count(), 1);

        // The pre-load placeholder, with one record picked up this session.
        let mut placeholder = KnownFileList::new();
        let mut second = sample_record();
        second.file_hash = [9u8; 16];
        placeholder.add_or_update(second);
        placeholder.save(&path).unwrap();
        assert_eq!(
            KnownFileList::load_checked(&path).unwrap().file_count(),
            1,
            "the placeholder must not replace the catalog it never read"
        );

        // Once the deferred load is absorbed, saving is allowed again and
        // keeps both the disk records and the ones learned this session.
        placeholder.absorb_missing_from(KnownFileList::load_checked(&path).unwrap());
        placeholder.save(&path).unwrap();
        assert_eq!(
            KnownFileList::load_checked(&path).unwrap().file_count(),
            2,
            "an absorbed catalog is authoritative and must write through"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn scratch_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-{label}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// known.met without its paths does not say which file was unshared once
    /// that file has changed, so an index that is there but cannot be read
    /// makes the catalog unreadable, and neither is written over. A folder in
    /// its place stands in for a file another program holds.
    #[test]
    fn an_index_that_cannot_be_read_makes_the_catalog_unreadable() {
        let dir = scratch_dir("index-unreadable");
        let path = dir.join("known.met");
        let index = dir.join("known_paths.dat");
        let mut on_disk = KnownFileList::new();
        on_disk.add_or_update(sample_record());
        assert!(on_disk.save_reporting(&path).unwrap());
        let (catalog, paths) = (std::fs::read(&path).unwrap(), std::fs::read(&index).unwrap());

        std::fs::remove_file(&index).unwrap();
        std::fs::create_dir(&index).unwrap();
        let error = KnownFileList::load_checked(&path).err().unwrap();
        assert!(error.is::<CatalogUnreadable>(), "{error}");
        assert!(error.to_string().contains("known_paths.dat"), "{error}");
        assert_eq!(KnownFileList::load_records(&path).unwrap().file_count(), 1);
        let mut session = KnownFileList::load(&path);
        assert!(!session.was_read_in_full());
        session.add_or_update(sample_record());
        assert!(!session.save_reporting(&path).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), catalog);
        assert!(index.is_dir());

        // Readable again, it still names the file.
        std::fs::remove_dir(&index).unwrap();
        std::fs::write(&index, &paths).unwrap();
        let read = KnownFileList::load_checked(&path).unwrap();
        assert!(read.record_at_path(&sample_record().file_path).is_some());

        // One that is not there, or not this catalog's, is done without.
        std::fs::write(&index, b"not an index").unwrap();
        assert!(KnownFileList::load_checked(&path).unwrap().was_read_in_full());
        std::fs::remove_file(&index).unwrap();
        assert!(KnownFileList::load_checked(&path).unwrap().was_read_in_full());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Make the index beside `path` one of another known.met, as a crash
    /// between the two writes leaves it.
    fn unpair_index(path: &Path) {
        let index = path.with_file_name("known_paths.dat");
        let mut bytes = std::fs::read(&index).unwrap();
        bytes[5] ^= 0xFF;
        std::fs::write(&index, bytes).unwrap();
    }

    /// An index left behind by a crash says which path was unshared, and
    /// nothing else: it matches no file, outlives the next save for a file
    /// that save did not see, and gives way to what the user does since.
    #[test]
    fn an_index_of_another_catalog_only_carries_restrictions() {
        let _lock = crate::storage::share_intent::test_store_lock();
        let dir = scratch_dir("unpaired");
        let path = dir.join("known.met");
        let mut unshared = sample_record();
        unshared.is_shared = false;
        let at = unshared.file_path.clone();
        let mut on_disk = KnownFileList::new();
        on_disk.add_or_update(unshared);
        assert!(on_disk.save_reporting(&path).unwrap());
        unpair_index(&path);

        let mut read = KnownFileList::load_checked(&path).unwrap();
        assert!(read.path_index.is_empty() && read.path_refs.is_empty(), "nothing to match by");
        assert!(read.find_by_hash(&[0x42; 16]).unwrap().file_path.is_empty());
        assert!(!read.record_at_path(&at).unwrap().is_shared);

        // Saved without the file being seen: a drive not plugged in, say.
        let mut other = sample_record();
        other.file_hash = [0x43; 16];
        other.file_path = "C:/Library/other.mkv".into();
        read.add_or_update(other);
        assert!(read.save_reporting(&path).unwrap());
        let mut read = KnownFileList::load_checked(&path).unwrap();
        assert_eq!(read.path_index.len(), 1, "only the file that was seen");
        assert!(!read.record_at_path(&at).unwrap().is_shared);
        let mut network = KnownFileList::new();
        network.absorb_missing_from(read.snapshot());
        assert!(network.record_at_path(&at).is_some(), "absorbed with the rest");
        assert_eq!(network.forget_paths_under("C:/Library", &[]), 2);
        assert!(network.record_at_path(&at).is_none(), "forgotten with its folder");

        // Another file there since, which the user shares: that stands.
        let mut shared = sample_record();
        shared.file_hash = [0x44; 16];
        read.add_or_update(shared);
        assert!(read.record_at_path(&at).unwrap().is_shared);
        assert!(read.save_reporting(&path).unwrap());
        let read = KnownFileList::load_checked(&path).unwrap();
        assert!(read.record_at_path(&at).unwrap().is_shared);
        assert!(read.carried_paths.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The catalog written before the crash may have replaced the record the
    /// old index names; the share intent still knows what it was.
    #[test]
    fn a_carried_path_without_a_record_goes_by_the_share_intent() {
        let _lock = crate::storage::share_intent::test_store_lock();
        let dir = scratch_dir("unpaired-intent");
        let path = dir.join("known.met");
        let index = dir.join("known_paths.dat");
        let intent = crate::storage::share_intent::initialize(&dir).unwrap();
        let (unshared, public) = (sample_record(), {
            let mut record = sample_record();
            record.file_hash = [0x45; 16];
            record.file_path = "C:/Library/public.mkv".into();
            record
        });
        intent.set_explicit_batch(&[(unshared.file_hash, false)]).unwrap();
        let mut before = KnownFileList::new();
        before.add_or_update(unshared.clone());
        before.add_or_update(public.clone());
        assert!(before.save_reporting(&path).unwrap());
        let old_index = std::fs::read(&index).unwrap();

        let mut after = KnownFileList::new();
        after.mark_authoritative_for_tests();
        let mut only = sample_record();
        only.file_hash = [0x46; 16];
        only.file_path = "C:/Library/new.mkv".into();
        after.add_or_update(only);
        assert!(after.save_reporting(&path).unwrap());
        std::fs::write(&index, old_index).unwrap();
        unpair_index(&path);

        let mut read = KnownFileList::load_checked(&path).unwrap();
        assert!(read.find_by_hash(&unshared.file_hash).is_none());
        assert!(!read.record_at_path(&unshared.file_path).unwrap().is_shared);
        assert!(read.record_at_path(&public.file_path).is_none(), "nothing to keep of it");
        assert!(read.save_reporting(&path).unwrap());
        let read = KnownFileList::load_checked(&path).unwrap();
        assert!(!read.record_at_path(&unshared.file_path).unwrap().is_shared, "nor lost by a save");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A program holding either file at launch is waited for, and only then.
    #[test]
    fn a_load_at_startup_waits_for_a_held_index() {
        let dir = scratch_dir("startup-wait");
        let path = dir.join("known.met");
        let index = dir.join("known_paths.dat");
        let mut on_disk = KnownFileList::new();
        on_disk.add_or_update(sample_record());
        assert!(on_disk.save_reporting(&path).unwrap());
        let paths = std::fs::read(&index).unwrap();
        // A folder in its place stands in for a file another program holds.
        std::fs::remove_file(&index).unwrap();
        std::fs::create_dir(&index).unwrap();
        assert!(!KnownFileList::load_waiting(&path, std::time::Duration::ZERO).was_read_in_full());

        let released = index.clone();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(900));
            std::fs::remove_dir(&released).unwrap();
        });
        let read = KnownFileList::load_waiting(&path, std::time::Duration::from_secs(30));
        holder.join().unwrap();
        assert!(read.was_read_in_full());
        assert_eq!(read.file_count(), 1);

        std::fs::write(&index, paths).unwrap();
        let started = std::time::Instant::now();
        assert!(KnownFileList::load_at_startup(&path).was_read_in_full());
        assert!(started.elapsed() < STARTUP_LOAD_WAIT, "no wait when nothing holds them");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No record means nothing until the file that may hold one was read.
    #[test]
    fn a_change_to_an_unknown_file_waits_for_the_catalog() {
        let dir = std::env::temp_dir().join(format!("ember-known-unread-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let mut list = KnownFileList::new();
        assert!(list.refuses_unrecorded(&path).is_none(), "a first run has no record to miss");
        std::fs::write(&path, b"unread").unwrap();
        assert!(list.refuses_unrecorded(&path).is_some());
        std::fs::rename(&path, dir.join("known.met.ember-replace-bak")).unwrap();
        assert!(list.refuses_unrecorded(&path).is_some(), "parked is still there");
        list.mark_authoritative_for_tests();
        assert!(list.refuses_unrecorded(&path).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The parked backup is the catalog: a list that never read it must not
    /// take the missing file for leave to write.
    #[test]
    fn a_parked_catalog_is_not_saved_over() {
        let dir = scratch_dir("parked-save");
        let path = dir.join("known.met");
        let mut on_disk = KnownFileList::new();
        on_disk.add_or_update(sample_record());
        assert!(on_disk.save_reporting(&path).unwrap());
        let bak = path.with_file_name("known.met.ember-replace-bak");
        std::fs::rename(&path, &bak).unwrap();

        let mut placeholder = KnownFileList::new();
        let mut other = sample_record();
        other.file_hash = [0x44; 16];
        placeholder.add_or_update(other);
        assert!(!placeholder.save_reporting(&path).unwrap());
        assert!(KnownFileList::load_checked(&path).unwrap().find_by_hash(&[0x42; 16]).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Held by a scanner, the parked backup cannot be renamed back. That is a
    /// catalog out of reach for now, not a damaged one.
    #[cfg(windows)]
    #[test]
    fn a_parked_catalog_that_is_held_is_unreadable_rather_than_lost() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch_dir("parked-held");
        let path = dir.join("known.met");
        let mut on_disk = KnownFileList::new();
        on_disk.add_or_update(sample_record());
        assert!(on_disk.save_reporting(&path).unwrap());
        let bak = path.with_file_name("known.met.ember-replace-bak");
        std::fs::rename(&path, &bak).unwrap();

        // Shared for reading only, so not for a rename.
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&bak).unwrap();
        let error = KnownFileList::load_checked(&path).err().unwrap();
        assert!(error.is::<CatalogUnreadable>(), "{error}");
        drop(held);
        assert_eq!(KnownFileList::load_checked(&path).unwrap().file_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// eMule takes a name without the mark to be in the local code page.
    #[test]
    fn a_name_that_is_not_ascii_is_marked_for_emule() {
        let dir = std::env::temp_dir().join(format!("ember-known-met-name-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        for (name, marked) in [("plain.bin", false), ("caf\u{e9} \u{444}.bin", true)] {
            let _ = std::fs::remove_file(&path);
            let mut list = KnownFileList::new();
            let mut record = sample_record();
            record.file_name = name.to_string();
            let hash = record.file_hash;
            list.add_or_update(record);
            list.save(&path).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let with_mark = [&[0xEF, 0xBB, 0xBF], name.as_bytes()].concat();
            assert_eq!(bytes.windows(with_mark.len()).any(|at| at == with_mark), marked, "{name}");
            let loaded = KnownFileList::load_checked(&path).unwrap();
            assert_eq!(loaded.find_by_hash(&hash).unwrap().file_name, name, "and read back without it");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Copied together, the two files are still each other's once the catalog
    /// has its old time back.
    #[test]
    fn a_copied_pair_is_matched_again() {
        let dir = std::env::temp_dir().join(format!("ember-known-met-pair-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let mut list = KnownFileList::new();
        list.add_or_update(sample_record());
        list.save(&path).unwrap();
        let index = std::fs::read(dir.join("known_paths.dat")).unwrap();
        assert_eq!(path_index_pair_ns(&index), mtime_ns(&path));

        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000))
            .unwrap();
        assert!(KnownFileList::load_checked(&path).unwrap().path_index.is_empty(), "taken for another's");
        pair_path_index(&dir).unwrap();
        assert!(!KnownFileList::load_checked(&path).unwrap().path_index.is_empty());
        assert_eq!(path_index_pair_ns(b"NXPI\x01aaaaaaaa"), None, "version 1 has no time");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_checked_restores_interrupted_replace() {
        let dir = std::env::temp_dir().join(format!(
            "ember-known-met-recover-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.met");
        let mut list = KnownFileList::new();
        list.add_or_update(sample_record());
        list.save(&path).unwrap();
        let bak = path.with_file_name("known.met.ember-replace-bak");
        std::fs::rename(&path, &bak).unwrap();
        let loaded = KnownFileList::load_checked(&path).unwrap();
        assert_eq!(loaded.file_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
