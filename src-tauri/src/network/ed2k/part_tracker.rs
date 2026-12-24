use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, OnceLock,
};
use std::time::{Duration, Instant};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};

use super::messages::PARTSIZE;

/// Bumped whenever any tracker clears a `part_verified` bit.
///
/// The upload path caches a `PartTracker` parsed from `.part.met` for up to
/// `PART_TRACKER_REFRESH` so a partial-file seed does not re-read that file on
/// every `OP_REQUESTPARTS`. Staleness is harmless in the "newly verified"
/// direction — advertising a part slightly late costs nothing — but not in the
/// other one: a failed whole-file hash re-opens verified parts
/// (`multi_source`), and a rejected hashset clears every bit
/// (`clear_part_hashes_and_verified`). Until the cache expired, the upload
/// session kept reporting those parts verified and kept serving their bytes,
/// which is exactly the corrupt-block propagation `is_range_safe_to_serve`
/// exists to prevent.
///
/// Global rather than per-file because an upload session holds no handle to
/// the download worker's tracker. The cost of the over-broad signal is one
/// [`UNVERIFIED_SINCE_CLEAR`] lookup on unrelated partial seeds, which is far
/// cheaper than shipping bytes we can no longer vouch for.
static VERIFICATION_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Current value of [`VERIFICATION_EPOCH`]. A cached tracker built at a
/// different epoch may hold verified bits that have since been cleared.
pub fn verification_epoch() -> u64 {
    VERIFICATION_EPOCH.load(Ordering::Acquire)
}

fn bump_verification_epoch() {
    VERIFICATION_EPOCH.fetch_add(1, Ordering::AcqRel);
}

/// Parts some tracker un-verified in memory and no tracker has verified since,
/// keyed by sidecar path and by file hash.
///
/// The epoch alone only tells an upload session to re-read `.part.met`, and
/// the download worker persists the cleared bit later (or never, if the save
/// fails), so the re-read could pick up the pre-invalidation sidecar and cache
/// it as current. Every `.part.met` load therefore applies this set on top of
/// whatever the file says. Entries are recorded before the epoch bump and
/// dropped only when a part is verified again (or the sidecar is deleted), so
/// there is no window in which neither the file nor this set carries the
/// clear.
///
/// Keyed twice because the upload side reaches the file through a resolved,
/// possibly canonicalised path that need not match the worker's `met_path`
/// byte for byte, while the hash it reads back out of the sidecar always does.
static UNVERIFIED_SINCE_CLEAR: OnceLock<parking_lot::Mutex<UnverifiedSinceClear>> =
    OnceLock::new();

#[derive(Default)]
struct UnverifiedSinceClear {
    by_path: HashMap<PathBuf, HashSet<usize>>,
    by_hash: HashMap<[u8; 16], HashSet<usize>>,
}

impl UnverifiedSinceClear {
    fn record(&mut self, path: &Path, hash: &[u8; 16], parts: &[usize]) {
        if parts.is_empty() {
            return;
        }
        self.by_path
            .entry(path.to_path_buf())
            .or_default()
            .extend(parts.iter().copied());
        if *hash != [0u8; 16] {
            self.by_hash.entry(*hash).or_default().extend(parts.iter().copied());
        }
    }

    fn clear_part(&mut self, path: &Path, hash: &[u8; 16], part: usize) {
        if let Some(set) = self.by_path.get_mut(path) {
            set.remove(&part);
            if set.is_empty() {
                self.by_path.remove(path);
            }
        }
        if let Some(set) = self.by_hash.get_mut(hash) {
            set.remove(&part);
            if set.is_empty() {
                self.by_hash.remove(hash);
            }
        }
    }

    fn clear_all(&mut self, path: &Path, hash: &[u8; 16]) {
        self.by_path.remove(path);
        self.by_hash.remove(hash);
    }

    fn parts_for(&self, path: &Path, hash: &[u8; 16]) -> Vec<usize> {
        let mut out: Vec<usize> = Vec::new();
        if let Some(set) = self.by_path.get(path) {
            out.extend(set.iter().copied());
        }
        if *hash != [0u8; 16] {
            if let Some(set) = self.by_hash.get(hash) {
                out.extend(set.iter().copied());
            }
        }
        out
    }
}

fn unverified_since_clear() -> &'static parking_lot::Mutex<UnverifiedSinceClear> {
    UNVERIFIED_SINCE_CLEAR.get_or_init(|| parking_lot::Mutex::new(UnverifiedSinceClear::default()))
}

/// Cheap change detector for the `.part.met` beside `part_file`: modification
/// time and length. `None` when the sidecar cannot be stat'ed, which callers
/// must treat as "changed".
pub fn part_met_fingerprint(part_file: &Path) -> Option<(std::time::SystemTime, u64)> {
    let meta = std::fs::metadata(part_file.with_extension("part.met")).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

const OLD_PART_MET_MAGIC: u32 = 0x504D4554; // "PMET" - legacy format

/// eMule version bytes for .part.met files
const PARTFILE_VERSION: u8 = 0xE0;
/// eMule's `PARTFILE_SPLITTEDVERSION`: eDonkey's split format, which eMule
/// only ever reads, and only to convert it.
const PARTFILE_SPLITTED_VERSION: u8 = 0xE1;
const PARTFILE_VERSION_LARGEFILE: u8 = 0xE2;

/// Offset of the file hash in an eMule-family `.part.met` (the date is the four
/// bytes before it), and whether the hashset follows the hash.
///
/// Mirrors `CPartFile::LoadPartFile`. eDonkey's "new old" style (`PMT_NEWOLD`,
/// recognised by `00 00 02 01` at byte 24 and a non-zero word at byte 1) puts
/// the date at byte 2 and has no hashset, and read the standard way its date
/// bytes became half the file hash. The split format keeps its data in
/// numbered files rather than one `.part`, so there is nothing to resume, and
/// it is refused rather than parsed as though it were the standard layout.
fn part_met_hash_layout(data: &[u8], version: u8) -> anyhow::Result<(u64, bool)> {
    if version == PARTFILE_SPLITTED_VERSION {
        anyhow::bail!(
            "eDonkey split-format part.met (version 0xE1) keeps its data outside the .part file"
        );
    }
    let edonkey_new_old = version == PARTFILE_VERSION
        && data.get(24..28) == Some(&[0, 0, 2, 1][..])
        && data.get(1..5).is_some_and(|word| word != [0; 4]);
    Ok(if edonkey_new_old { (6, false) } else { (5, true) })
}

/// eMule tag IDs for .part.met
const FT_FILENAME: u8 = 0x01;
const FT_FILESIZE: u8 = 0x02;
const FT_GAPSTART: u8 = 0x09;
const FT_GAPEND: u8 = 0x0A;
const FT_TRANSFERRED: u8 = 0x08;
const FT_STATUS: u8 = 0x14;
/// Ember-private tag: per-part MD4 verified bitmap.
/// eMule ignores unknown tag IDs, so this is safe as a forward-compatible
/// extension. Encoded as a BLOB: first byte = byte count, then the raw
/// bitmap bytes (LSB-first per byte).
const FT_EMBER_VERIFIED_BITMAP: u8 = 0xEB;

/// Ember-private tag: which convention [`FT_GAPEND`] follows in this file.
///
/// Needed because Ember used to write the *inclusive* last missing byte where
/// eMule writes the *exclusive* one (`PartFile.cpp:1384` writes `gap.end + 1`;
/// its loader undoes that at `:972`). Files written by those builds are still on
/// disk, and their gap ends have to keep their old meaning or every gap loses a
/// byte on resume — which fails the covering part's MD4 and re-downloads it.
///
/// Absent is therefore the legacy reading (inclusive). That is also what an
/// eMule-written file looks like, and there the mistake is harmless in the safe
/// direction: its exclusive end read as inclusive extends the gap by one byte we
/// already hold, so we re-fetch a byte instead of skipping one.
const FT_EMBER_GAP_FORMAT: u8 = 0xEC;

/// Value of [`FT_EMBER_GAP_FORMAT`] meaning "`FT_GAPEND` is eMule's exclusive
/// end". Versioned rather than a bare flag so a later convention change can be
/// told apart from this one.
const GAP_FORMAT_EXCLUSIVE_END: u32 = 1;

/// eMule tag types
const TAGTYPE_UINT32: u8 = 0x03;
const TAGTYPE_UINT64: u8 = 0x0B;
const TAGTYPE_STRING: u8 = 0x02;
const TAGTYPE_BLOB: u8 = 0x07;

/// Hard cap on byte-gap list fragmentation. A hostile peer (or a long
/// adversarial session) can split the gap list into O(n) tiny intervals
/// by sending 1-byte chunks; every extra gap costs two tags in .part.met,
/// so unbounded fragmentation blows up the metadata file. When we exceed
/// this limit, small filled-between-two-gaps runs are re-invalidated to
/// merge neighbouring gaps (they'll be re-requested, cheap on the wire,
/// compared with an unusable .part.met).
const MAX_GAP_ENTRIES: usize = 8192;

static SAVE_PATH_GUARDS: OnceLock<
    parking_lot::Mutex<std::collections::HashMap<PathBuf, Arc<parking_lot::Mutex<()>>>>,
> = OnceLock::new();

/// Paths whose `.part.met` must not be rewritten. Cancel/remove delete the
/// sidecar, but a `save_snapshot_async` already in `spawn_blocking` cannot be
/// aborted and would otherwise recreate the file after cleanup.
///
/// A tombstone only has to outlive the queued saves for its own path, which
/// resolve in seconds, so the set is a bounded FIFO rather than a map that
/// grows by one entry per cancelled or completed download for the process
/// lifetime (the same reason [`evict_save_path_guard`] exists). Temp sidecars
/// are named after a per-transfer UUID and never reused, so an evicted
/// tombstone can never suppress a later, unrelated save.
static SUPPRESSED_MET_SAVES: OnceLock<parking_lot::Mutex<SuppressedMetSaves>> = OnceLock::new();

/// Retained tombstones. Two orders of magnitude more than the in-flight saves
/// a single batch cancel (`MAX_BATCH_TRANSFER_IDS`) can leave behind.
const MAX_SUPPRESSED_MET_SAVES: usize = 4096;

#[derive(Default)]
struct SuppressedMetSaves {
    paths: HashSet<PathBuf>,
    order: std::collections::VecDeque<PathBuf>,
}

impl SuppressedMetSaves {
    fn insert(&mut self, path: &Path) {
        if !self.paths.insert(path.to_path_buf()) {
            return;
        }
        self.order.push_back(path.to_path_buf());
        while self.order.len() > MAX_SUPPRESSED_MET_SAVES {
            if let Some(evicted) = self.order.pop_front() {
                self.paths.remove(&evicted);
            }
        }
    }

    fn contains(&self, path: &Path) -> bool {
        self.paths.contains(path)
    }
}

fn save_path_guard(path: &Path) -> Arc<parking_lot::Mutex<()>> {
    let mut guards = SAVE_PATH_GUARDS
        .get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
        .lock();
    guards
        .entry(path.to_path_buf())
        .or_insert_with(|| Arc::new(parking_lot::Mutex::new(())))
        .clone()
}

fn suppressed_met_saves() -> &'static parking_lot::Mutex<SuppressedMetSaves> {
    SUPPRESSED_MET_SAVES.get_or_init(|| parking_lot::Mutex::new(SuppressedMetSaves::default()))
}

fn is_met_save_suppressed(path: &Path) -> bool {
    suppressed_met_saves().lock().contains(path)
}

/// Mark this sidecar so in-flight `save_snapshot_async` tasks bail instead of
/// recreating it after cancel. Cheap enough for the network loop: it does not
/// wait on a writer that already passed its check. [`suppress_met_saves`]
/// additionally takes the per-path save lock so cleanup can delete afterward.
pub fn mark_met_saves_suppressed(met_path: &Path) {
    suppressed_met_saves().lock().insert(met_path);
}

/// Block any in-flight or future `.part.met` writer for this path.
///
/// Call this *before* deleting the sidecar on cancel. Taking the per-path
/// save lock afterward waits out a writer that already passed its
/// suppression check, so cleanup can then remove the file it just wrote.
pub fn suppress_met_saves(met_path: &Path) {
    mark_met_saves_suppressed(met_path);
    let path_guard = save_path_guard(met_path);
    drop(path_guard.lock());
    // Taking the guard above *inserts* it, and this is a pre-deletion call by
    // contract, so without evicting it here the map kept an entry for every
    // download that ended without `delete_met` running — pause, stop, failed,
    // and cleanup after cancel. `delete_met` is the only other eviction site,
    // and it only runs on completion or cancel-with-delete.
    //
    // Safe for the same reason it is safe there: the suppression tombstone is
    // already set, so a writer that later takes a fresh guard for this path
    // bails on `is_met_save_suppressed` before it writes anything.
    evict_save_path_guard(met_path);
}

/// Drop the per-path guard once its `.part.met` is deleted, or the map grows
/// by one entry per download for the process lifetime. Safe even with a
/// stale queued snapshot still holding the old Arc: the `save_generation`
/// bump in `delete_met` makes it bail before writing.
fn evict_save_path_guard(path: &Path) {
    if let Some(guards) = SAVE_PATH_GUARDS.get() {
        guards.lock().remove(path);
    }
}

/// Byte-level gap list matching eMule's CPartFile::m_gaplist.
/// Each gap is a (start, end_exclusive) byte range that has NOT been received.
/// A file with no gaps is complete.
#[derive(Debug, Clone)]
pub struct PartTracker {
    pub file_size: u64,
    pub part_count: usize,
    /// Byte-level gap list: missing ranges (start, end_exclusive).
    /// An empty list means the file is fully downloaded.
    gaps: Vec<(u64, u64)>,
    /// Per-part count of source workers currently pulling that part.
    ///
    /// A count, not a flag: the endgame fallback in `multi_source`
    /// deliberately re-selects with every part treated as free so a second
    /// source can pile onto a part already in flight. With a plain bool,
    /// whichever of the two tore down first cleared the *other* source's
    /// claim, `select_part` then handed the part to a third source, and the
    /// same bytes were pulled twice while a connection slot was wasted.
    /// Claims are registered exactly once per source via `InProgressGuard`,
    /// which also releases them on every task exit path, so the count
    /// returns to zero when nothing is transferring.
    in_progress_claims: Vec<u16>,
    /// Gap sub-ranges a source worker has taken out of circulation while it
    /// writes them to disk. Purely an exclusion set for the write path — the
    /// gap list itself is untouched until the write is committed. See
    /// `multi_source::WriteReservation` for why the tracker guard can no
    /// longer be held across `PartFileWriter::write`.
    write_reservations: Vec<(u64, u64)>,
    /// Byte ranges each source worker has asked its peer for and not yet
    /// received, keyed by worker index.
    ///
    /// eMule's `CPartFile::requestedblocks_list` (appended at
    /// `PartFile.cpp:4654`, dropped by `RemoveBlockFromList` at `:2656`), which
    /// `IsAlreadyRequested` (`:1672`) consults so no two clients are asked for
    /// the same bytes. Ember de-duplicated only at part granularity via
    /// `in_progress_claims`, which is enough while sources sit on different
    /// parts but not once two share one: the endgame fallback deliberately lets
    /// a second worker pile onto a part already in flight, and both then cut
    /// their block list from the same gap list and requested the same leading
    /// blocks.
    ///
    /// Advisory, not authoritative — see [`Self::requested_by_others`].
    in_flight_requests: HashMap<usize, (Vec<(u64, u64)>, Instant)>,
    met_path: PathBuf,
    file_hash: [u8; 16],
    file_name: String,
    /// MD4 hashes for each part (stored in .part.met for eMule compatibility)
    part_hashes: Vec<[u8; 16]>,
    /// Per-part MD4-verified flag. True only after the part's bytes fully
    /// arrived AND `part_hashes[i]` matched (or for a single-part file,
    /// after the file-level ed2k hash matched). Reset to false by
    /// `mark_incomplete`, `invalidate_range`, or any gap change that
    /// re-opens part bytes. Persisted via `FT_EMBER_VERIFIED_BITMAP` so a
    /// resume after restart does not re-mark bytes as safe-to-upload until
    /// the download verifies them again. `len() == part_count`.
    part_verified: Vec<bool>,
    /// Cumulative bytes peers have sent us for this file, across every session.
    ///
    /// eMule's `CPartFile::m_uTransferred`, and the number behind its
    /// Transferred column (`DownloadListCtrl.cpp:1984`). It counts what came off
    /// the wire — `WriteToBuffer` adds the packet's `transize` before it looks at
    /// which of those bytes are still missing (`PartFile.cpp:3951-3957`), and the
    /// comment above it notes the figure "includes compressed packets" — so
    /// duplicates and re-fetches after a failed part hash are all counted. It
    /// therefore can and does exceed the file size, and is deliberately not
    /// capped.
    ///
    /// Distinct from [`Self::completed_bytes`], which is what actually landed on
    /// disk and is eMule's Completed column (`:1987`). Progress and the remaining
    /// byte count derive from *that* one, never from this
    /// (`DownloadListCtrl.cpp:1698`, `:1731`).
    ///
    /// Persisted through `FT_TRANSFERRED` and restored on load, exactly as eMule
    /// does (`PartFile.cpp:798`, `:1223`), so it survives a restart.
    ///
    /// Shared and atomic so the receive paths can count bytes without taking the
    /// tracker's write lock. Every packet arrival bumps this, and that lock is the
    /// one the write-reservation comments warn about — it serialises every tracker
    /// reader including the main network event loop, so a per-packet acquisition
    /// just to add an integer is contention the download path should not pay.
    /// Hand the counter out once with [`Self::transferred_counter`] and increment
    /// it off-lock.
    transferred: Arc<AtomicU64>,
    /// Set when the final full-file ed2k hash passed; implies every part is
    /// verified even when `part_hashes` is empty (single-part files).
    /// Saved in `.part.met` only transiently — completion normally deletes
    /// the `.met` via `delete_met()` before the next process start.
    file_hash_verified: bool,
    /// Invalidates queued snapshots when completion deletes `.part.met`.
    save_generation: Arc<AtomicU64>,
    /// Bumped whenever a part's bytes may have changed: a gap opened in it or
    /// new bytes filled into it. A source that hashed a part with no lock
    /// held compares this before acting on the result, so a verdict about
    /// bytes another source has since replaced is dropped rather than applied.
    part_content_generation: Vec<u64>,
    /// When a snapshot of this file was last taken for `.part.met`. Shared by
    /// every source worker so the periodic save runs once per file per
    /// interval, not once per source.
    last_met_snapshot: Arc<parking_lot::Mutex<Option<Instant>>>,
}

/// Parts the tracker will model for `file_size`, or `None` when the size is
/// outside anything an ed2k client can represent.
///
/// Two ways the naive `((file_size + PARTSIZE - 1) / PARTSIZE)` kills the
/// process, both reachable from a `.part.met` a crash truncated or a hostile
/// peer's metadata shaped:
///   * `file_size + PARTSIZE - 1` overflows `u64` for any size within one part
///     of `u64::MAX`, and the release profile sets `overflow-checks = true`
///     (see `Cargo.toml`), so the addition *panics* rather than wrapping.
///     `div_ceil` cannot overflow and removes that.
///   * a merely absurd size — `1 << 60`, say — survives `div_ceil` and then
///     aborts one line later instead, because every per-part vector in the
///     tracker is sized from this count and a hundred billion parts is a
///     hundred billion elements to allocate.
///
/// Live download workers filter implausible sizes first, against
/// `AppSettings::ed2k_download_limits` (whose ceiling is 593 GiB, comfortably
/// under `ED2K_MAX_FILE_SIZE_BYTES`). The tracker constructors, the
/// restore-from-disk path and `commands::transfers::verify_recovery_ranges`
/// are all reachable without ever passing that gate.
/// Pack a per-part bitmap for the UI, in the encoding `PartsBar.svelte` reads:
/// byte index = `part / 8`, bit index = `part % 8`, LSB-first within each byte,
/// rendered as lowercase hex pairs.
///
/// The same encoding the upload direction already ships (`build_up_part_status`
/// in `upload.rs`), so the download chunk map can reuse the component that
/// draws the upload one.
pub fn pack_part_bitmap(bits: &[bool]) -> String {
    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (i, &set) in bits.iter().enumerate() {
        if set {
            bytes[i / 8] |= 1u8 << (i % 8);
        }
    }
    let mut hex = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn tracked_part_count(file_size: u64, part_file: &Path) -> Option<usize> {
    if file_size == 0 {
        return Some(0);
    }
    if file_size > super::messages::ED2K_MAX_FILE_SIZE_BYTES {
        tracing::warn!(
            "part.met: file size {file_size} exceeds the ed2k ceiling of {} bytes — \
             tracking zero parts for {}, so no part is selectable for download and \
             no byte range is serveable",
            super::messages::ED2K_MAX_FILE_SIZE_BYTES,
            part_file.display()
        );
        return None;
    }
    Some(file_size.div_ceil(PARTSIZE) as usize)
}

impl PartTracker {
    pub fn new(file_size: u64, part_file: &Path) -> Self {
        Self::new_with_identity(file_size, part_file, [0u8; 16])
    }

    /// Load a `.part.met` that is bound to an expected ed2k file hash.
    ///
    /// `.part.met` sidecars are named after the transfer, not the content, so
    /// a stale or hand-moved sidecar can describe a completely different file.
    /// Callers that know the hash they are downloading pass it here so
    /// `load_emule_format` can reject a mismatched sidecar; passing `[0u8; 16]`
    /// (via [`PartTracker::new`]) keeps the historical behaviour of adopting
    /// whatever hash the file carries, for callers that only want the gap list.
    /// The expected hash must be supplied at construction time because a later
    /// `set_file_hash` overwrites the stored value and hides the mismatch.
    pub fn new_with_identity(
        file_size: u64,
        part_file: &Path,
        expected_file_hash: [u8; 16],
    ) -> Self {
        let tracked = tracked_part_count(file_size, part_file);
        let part_count = tracked.unwrap_or(0);

        let met_path = part_file.with_extension("part.met");

        let mut tracker = PartTracker {
            file_size,
            part_count,
            gaps: if file_size > 0 {
                vec![(0, file_size)]
            } else {
                Vec::new()
            },
            in_progress_claims: vec![0; part_count],
            write_reservations: Vec::new(),
            in_flight_requests: HashMap::new(),
            met_path,
            file_hash: expected_file_hash,
            file_name: String::new(),
            part_hashes: Vec::new(),
            part_verified: vec![false; part_count],
            transferred: Arc::new(AtomicU64::new(0)),
            file_hash_verified: false,
            save_generation: Arc::new(AtomicU64::new(0)),
            part_content_generation: vec![0; part_count],
            last_met_snapshot: Arc::new(parking_lot::Mutex::new(None)),
        };

        // A size the tracker refused to model must not adopt resume state
        // either. `load_emule_format` accepts a tag set with no gap entries as
        // a complete-but-unverified candidate, so a sidecar naming an absurd
        // size would come back claiming that whole size is already on disk, and
        // every verified bit it restores is a bit the upload serve gate would
        // otherwise have to trust. Leaving the untouched `(0, file_size)` gap in
        // place is the only honest answer for a size we cannot index: the file
        // stays permanently incomplete and permanently unserveable.
        if tracked.is_some() {
            tracker.load();
        }
        tracker
    }

    /// Create a fresh tracker that ignores any existing `.part.met` on disk.
    /// Used when the `.part` data file is missing but a stale `.part.met` exists.
    pub fn new_empty(file_size: u64, part_file: &Path) -> Self {
        let part_count = tracked_part_count(file_size, part_file).unwrap_or(0);
        let met_path = part_file.with_extension("part.met");
        PartTracker {
            file_size,
            part_count,
            gaps: if file_size > 0 {
                vec![(0, file_size)]
            } else {
                Vec::new()
            },
            in_progress_claims: vec![0; part_count],
            write_reservations: Vec::new(),
            in_flight_requests: HashMap::new(),
            met_path,
            file_hash: [0u8; 16],
            file_name: String::new(),
            part_hashes: Vec::new(),
            part_verified: vec![false; part_count],
            transferred: Arc::new(AtomicU64::new(0)),
            file_hash_verified: false,
            save_generation: Arc::new(AtomicU64::new(0)),
            part_content_generation: vec![0; part_count],
            last_met_snapshot: Arc::new(parking_lot::Mutex::new(None)),
        }
    }

    pub fn set_file_hash(&mut self, hash: [u8; 16]) {
        self.file_hash = hash;
    }

    pub fn set_file_name(&mut self, name: &str) {
        self.file_name = name.to_string();
    }

    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// Held one MD4 per part: a verified set in eMule's form for an exact
    /// multiple of PARTSIZE loses its trailing `MD4("")` here.
    pub fn set_part_hashes(&mut self, hashes: Vec<[u8; 16]>) {
        self.part_hashes = super::transfer::per_part_hashes(hashes, self.file_size);
    }

    pub fn part_hashes(&self) -> &[[u8; 16]] {
        &self.part_hashes
    }

    /// Drop the stored hashset together with every per-part verified flag,
    /// leaving the gap list (and therefore the bytes already on disk) alone.
    ///
    /// Used when a hashset loaded from `.part.met` fails `verify_hashset`:
    /// nothing may stay "verified" on the strength of hashes we just rejected,
    /// and `part_hashes` has to be empty again for the normal
    /// `OP_HASHSETREQUEST` path to fetch a trustworthy set from a peer.
    pub fn clear_part_hashes_and_verified(&mut self) {
        self.part_hashes.clear();
        self.file_hash_verified = false;
        let cleared: Vec<usize> = self
            .part_verified
            .iter()
            .enumerate()
            .filter_map(|(i, &v)| v.then_some(i))
            .collect();
        for flag in self.part_verified.iter_mut() {
            *flag = false;
        }
        if !cleared.is_empty() {
            // An upload session may be serving these parts out of a cached
            // tracker right now; see `VERIFICATION_EPOCH`.
            self.record_unverified(&cleared);
            bump_verification_epoch();
        }
    }

    /// Publish parts this tracker just un-verified to
    /// [`UNVERIFIED_SINCE_CLEAR`]. Must run before the epoch bump.
    fn record_unverified(&self, parts: &[usize]) {
        unverified_since_clear()
            .lock()
            .record(&self.met_path, &self.file_hash, parts);
    }

    /// Clear every verified bit that some tracker withdrew in memory and has
    /// not re-established, regardless of what `.part.met` said. Applied by
    /// every load; callers holding a long-lived disk snapshot call it again
    /// when [`verification_epoch`] moves, which is far cheaper than a re-parse.
    pub fn apply_pending_invalidations(&mut self) {
        let parts = unverified_since_clear()
            .lock()
            .parts_for(&self.met_path, &self.file_hash);
        let mut cleared = false;
        for p in parts {
            if let Some(flag) = self.part_verified.get_mut(p) {
                cleared |= *flag;
                *flag = false;
            }
        }
        if cleared {
            self.file_hash_verified = false;
        }
    }

    /// Index of the first gap that can overlap a range starting at `start`.
    ///
    /// The gap list is always kept sorted by start offset and free of overlaps
    /// (see `fill_range` / `add_gap` / the merge in `load_emule_format`), so
    /// gap ends are sorted too and every gap before this index ends at or
    /// before `start`. Callers scanning parts in ascending order can carry the
    /// returned index forward instead of re-searching, which is what keeps
    /// `completed_parts` linear.
    fn first_gap_reaching(&self, start: u64) -> usize {
        self.gaps.partition_point(|&(_, gap_end)| gap_end <= start)
    }

    /// Whether any gap overlaps `[start, end)`, given `from` is the index
    /// returned by [`Self::first_gap_reaching`] for `start`.
    fn gap_overlaps_from(&self, from: usize, end: u64) -> bool {
        self.gaps
            .get(from)
            .is_some_and(|&(gap_start, _)| gap_start < end)
    }

    /// Check if a part (9.28 MB chunk) is fully downloaded.
    ///
    /// An out-of-range index is not complete, it is not a part at all. Without
    /// the bound this answered `true` for any `part_idx >= part_count`:
    /// `part_range` yields `start >= end` (both at or past `file_size`),
    /// `first_gap_reaching` walks off the end of the gap list, and
    /// `gap_overlaps_from` returns `false`, which the negation turns into
    /// "complete". `upload.rs` already passes `part_idx == part_count` for any
    /// file that is an exact multiple of `PARTSIZE`, because it iterates to the
    /// *wire* part count (`floor(size/PARTSIZE) + 1`); that is harmless today
    /// only because its `&& is_part_verified(part_idx)` conjunct is bounds
    /// checked, so an unbounded "yes" here is a live footgun for the next
    /// caller that checks completeness alone.
    pub fn is_part_complete(&self, part_idx: usize) -> bool {
        if part_idx >= self.part_count {
            return false;
        }
        let (start, end) = self.part_range(part_idx);
        !self.gap_overlaps_from(self.first_gap_reaching(start), end)
    }

    /// Mark an entire part as complete (removes any gaps in the part's range).
    pub fn mark_complete(&mut self, part_idx: usize) {
        let (start, end) = self.part_range(part_idx);
        self.fill_range(start, end);
    }

    /// Mark an entire part as incomplete (adds a gap for the part's full range).
    pub fn mark_incomplete(&mut self, part_idx: usize) {
        let (start, end) = self.part_range(part_idx);
        self.add_gap(start, end);
        if part_idx < self.part_verified.len() {
            if self.part_verified[part_idx] {
                // See `VERIFICATION_EPOCH`: a partial-file upload session may
                // still be serving this part from a cached tracker.
                self.record_unverified(&[part_idx]);
                bump_verification_epoch();
            }
            self.part_verified[part_idx] = false;
        }
    }

    /// Part has been fully received AND its MD4 hash was verified against
    /// the authoritative hashset (or for a single-part file, the whole-file
    /// ed2k hash passed — see `mark_file_hash_verified`). Callers that
    /// serve bytes to peers MUST gate on this, not on `is_part_complete`,
    /// to avoid re-uploading unverified (potentially corrupt) chunks.
    pub fn is_part_verified(&self, part_idx: usize) -> bool {
        part_idx < self.part_verified.len() && self.part_verified[part_idx]
    }

    /// Flip `part_verified[idx]` to `true`. Call this ONLY after the part's
    /// MD4 matched `part_hashes[idx]` (or after the whole-file hash passed,
    /// in which case `mark_file_hash_verified` is preferred for clarity).
    pub fn set_part_verified(&mut self, part_idx: usize) {
        if part_idx < self.part_verified.len() {
            self.part_verified[part_idx] = true;
            unverified_since_clear()
                .lock()
                .clear_part(&self.met_path, &self.file_hash, part_idx);
        }
    }

    /// Return true iff every part overlapping `[start, end)` is both
    /// complete and verified — the gate the upload path uses before
    /// serving bytes back to peers.
    pub fn is_range_safe_to_serve(&self, start: u64, end: u64) -> bool {
        if start >= end || end > self.file_size || self.part_count == 0 {
            return false;
        }
        let first = (start / PARTSIZE) as usize;
        let last = ((end - 1) / PARTSIZE) as usize;
        for p in first..=last.min(self.part_count - 1) {
            if !self.is_part_complete(p) || !self.is_part_verified(p) {
                return false;
            }
        }
        true
    }

    /// Per-part verified bitmap (diagnostics / tests).
    pub fn verified_parts(&self) -> Vec<bool> {
        self.part_verified.clone()
    }

    /// Cheap, in-memory mirror of [`super::preview::can_preview`] computed
    /// from live tracker state (no `.part.met` re-read). Lets the download
    /// worker publish preview-readiness onto the transfer control so the UI can
    /// grey out the Preview action until a preview would actually succeed.
    pub fn is_preview_ready(&self, file_name: &str, file_size: u64) -> bool {
        super::preview::can_preview(
            file_name,
            file_size,
            self.completed_bytes(),
            !self.part_hashes.is_empty(),
            &self.part_verified,
            PARTSIZE,
        )
    }

    /// Mark every part as verified because the whole-file ed2k hash matched.
    /// Used for < PARTSIZE single-part files (no hashset) and as a
    /// belt-and-braces check after final file verification on any file.
    pub fn mark_file_hash_verified(&mut self) {
        self.file_hash_verified = true;
        for flag in self.part_verified.iter_mut() {
            *flag = true;
        }
        unverified_since_clear()
            .lock()
            .clear_all(&self.met_path, &self.file_hash);
    }

    /// Mark a byte range as not received (e.g. AICH-identified bad 180 KiB blocks inside a part).
    pub fn invalidate_range(&mut self, start: u64, end: u64) {
        let end = end.min(self.file_size);
        self.add_gap(start, end);
        if start < end && !self.part_verified.is_empty() {
            let first = (start / PARTSIZE) as usize;
            let last = ((end - 1) / PARTSIZE) as usize;
            let mut cleared = Vec::new();
            for p in first..=last.min(self.part_count.saturating_sub(1)) {
                if self.part_verified[p] {
                    cleared.push(p);
                }
                self.part_verified[p] = false;
            }
            if !cleared.is_empty() {
                // See `VERIFICATION_EPOCH`. AICH-identified bad blocks land
                // here, so this is the path that most needs an upload session
                // to stop serving the range immediately.
                self.record_unverified(&cleared);
                bump_verification_epoch();
            }
        }
    }

    /// Drop verified/complete state for every part that extends past
    /// `readable_len` on disk. A truncated `.part` must not keep its
    /// `.part.met` verified bits — `set_len` would zero-fill the tail and
    /// `is_range_safe_to_serve` would then hand those zeros to peers.
    pub fn invalidate_unreadable(&mut self, readable_len: u64) {
        if readable_len < self.file_size {
            self.invalidate_range(readable_len, self.file_size);
            self.file_hash_verified = false;
        }
    }

    /// How many bytes of `[start, end)` are still missing (overlap the gap
    /// list). Read-only mirror of the overlap math in `fill_range`. A return
    /// of 0 means every byte in the range is already on disk — writing it
    /// again would risk clobbering data in a part that another source may have
    /// already MD4-verified, so callers should skip the disk write.
    /// Return the sub-ranges of `[start, end)` that currently overlap gaps
    /// (i.e. bytes we do NOT yet have). Callers write only these sub-ranges
    /// from a received block so that bytes already present on disk —
    /// including bytes belonging to an adjacent part that is already
    /// complete and MD4-verified — are never clobbered by a later
    /// (possibly malicious) block that overlaps both a gap and good data.
    /// The trailing `fill_range(start, end)` is still idempotent over the
    /// non-gap portions, so gap accounting is unchanged.
    pub fn fillable_subranges(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        if start >= end {
            return Vec::new();
        }
        let mut out = Vec::new();
        for &(gs, ge) in &self.gaps {
            if ge <= start || gs >= end {
                continue;
            }
            let s = gs.max(start);
            let e = ge.min(end);
            if s < e {
                out.push((s, e));
            }
        }
        out
    }

    /// Record that bytes in [start, end) have been received.
    /// Returns the number of bytes that were actually newly filled (excluding
    /// overlap with already-filled regions).
    pub fn fill_range(&mut self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let mut newly_filled: u64 = 0;
        let mut new_gaps = Vec::with_capacity(self.gaps.len());
        for &(gs, ge) in &self.gaps {
            if ge <= start || gs >= end {
                new_gaps.push((gs, ge));
            } else {
                let overlap_start = gs.max(start);
                let overlap_end = ge.min(end);
                newly_filled += overlap_end - overlap_start;
                if gs < start {
                    new_gaps.push((gs, start));
                }
                if ge > end {
                    new_gaps.push((end, ge));
                }
            }
        }
        self.gaps = new_gaps;
        if newly_filled > 0 {
            self.bump_content_generation(start, end);
        }
        // Bound gap-list fragmentation (defense-in-depth against hostile
        // peers that split the gap list with tiny fills). If we exceed
        // MAX_GAP_ENTRIES, find the smallest filled-between-two-gaps run
        // and re-invalidate it to merge its neighbours. Repeat until back
        // under the cap. The coalesced bytes will be re-requested and any
        // affected parts lose their `verified` flag, which is correct.
        let mut reopened: u64 = 0;
        while self.gaps.len() > MAX_GAP_ENTRIES {
            let Some(merge_idx) = self.find_smallest_coalesce_candidate() else {
                break;
            };
            let filled_start = self.gaps[merge_idx].1;
            let filled_end = self.gaps[merge_idx + 1].0;
            if filled_start >= filled_end {
                break;
            }
            self.invalidate_range(filled_start, filled_end);
            reopened += filled_end - filled_start;
        }
        // Net of what coalescing just took back, so callers that credit this
        // to progress do not count bytes that are missing again.
        newly_filled.saturating_sub(reopened)
    }

    /// Find the index `i` such that the filled span between `gaps[i]` and
    /// `gaps[i + 1]` is the smallest — re-invalidating that span merges
    /// two gaps into one with the smallest possible re-download cost.
    /// Returns `None` if there are fewer than two gaps (nothing to merge).
    fn find_smallest_coalesce_candidate(&self) -> Option<usize> {
        if self.gaps.len() < 2 {
            return None;
        }
        let mut best: Option<(usize, u64)> = None;
        for i in 0..self.gaps.len() - 1 {
            let gap_between = self.gaps[i + 1].0.saturating_sub(self.gaps[i].1);
            match best {
                None => best = Some((i, gap_between)),
                Some((_, cur)) if gap_between < cur => best = Some((i, gap_between)),
                _ => {}
            }
        }
        best.map(|(i, _)| i)
    }

    /// Add a gap (mark bytes in [start, end) as missing). Merges with adjacent gaps.
    ///
    /// Clamped to the file: bytes past EOF can never be received, so a gap
    /// there would keep the file incomplete forever.
    fn add_gap(&mut self, start: u64, end: u64) {
        let end = end.min(self.file_size);
        if start >= end {
            return;
        }
        let mut merged_start = start;
        let mut merged_end = end;
        let mut new_gaps = Vec::with_capacity(self.gaps.len() + 1);
        for &(gs, ge) in &self.gaps {
            if ge < merged_start || gs > merged_end {
                new_gaps.push((gs, ge));
            } else {
                merged_start = merged_start.min(gs);
                merged_end = merged_end.max(ge);
            }
        }
        new_gaps.push((merged_start, merged_end));
        new_gaps.sort_by_key(|&(s, _)| s);
        self.gaps = new_gaps;
        self.bump_content_generation(start, end);
    }

    fn bump_content_generation(&mut self, start: u64, end: u64) {
        if start >= end || self.part_content_generation.is_empty() {
            return;
        }
        let first = (start / PARTSIZE) as usize;
        let last = ((end - 1) / PARTSIZE) as usize;
        let last = last.min(self.part_content_generation.len() - 1);
        for generation in self.part_content_generation.iter_mut().take(last + 1).skip(first) {
            *generation = generation.wrapping_add(1);
        }
    }

    /// Current content generation of `part_idx`; out-of-range parts report 0.
    pub fn part_content_generation(&self, part_idx: usize) -> u64 {
        self.part_content_generation
            .get(part_idx)
            .copied()
            .unwrap_or(0)
    }

    /// Whether a hash verdict on `part_idx`, taken when its content generation
    /// was `hashed_generation`, is stale: the part's bytes changed since, or
    /// another source has already verified it.
    pub fn part_verdict_superseded(&self, part_idx: usize, hashed_generation: u64) -> bool {
        self.part_content_generation(part_idx) != hashed_generation
            || self.is_part_verified(part_idx)
    }

    pub fn all_complete(&self) -> bool {
        self.gaps.is_empty()
    }

    /// Every byte is present *and* no source still holds a claim on a part.
    ///
    /// [`Self::all_complete`] is a byte-level question, and the bytes of a
    /// part whose MD4 has just failed are all present — they are simply
    /// wrong. The gap only reappears once the mismatch handler runs, and
    /// between those two moments sits an AICH round-trip over the network. A
    /// parent that decides the file is finished on `all_complete` alone
    /// therefore aborts the very task that was about to repair the part, and
    /// the corruption surfaces later as a failed whole-file verification and
    /// a full re-download instead of a ~180 KiB re-fetch.
    ///
    /// The claim is the honest signal: the source holds it across the hash
    /// and the recovery, and it is released by `InProgressGuard` however the
    /// task exits. Deliberately a second predicate rather than a change to
    /// `all_complete`, whose other callers — per-source exit, preview gating,
    /// finalize-after-join — genuinely want the byte-level answer.
    pub fn all_complete_and_settled(&self) -> bool {
        self.all_complete() && self.in_progress_part_count() == 0
    }

    /// Whether a peer holding `parts` has none we still miss, for eMule's
    /// `DS_NONEEDEDPARTS`. `false` when that cannot be told: an empty map is a
    /// complete source, one shorter than the file is not about it, and a file
    /// with nothing missing may yet fail verification.
    pub fn needs_none_of(&self, parts: &[bool]) -> bool {
        !parts.is_empty()
            && parts.len() >= self.part_count
            && !self.all_complete()
            && !(0..self.part_count).any(|i| parts[i] && !self.is_part_complete(i))
    }

    pub fn completed_count(&self) -> usize {
        (0..self.part_count)
            .filter(|&i| self.is_part_complete(i))
            .count()
    }

    pub fn part_range(&self, part_idx: usize) -> (u64, u64) {
        let start = part_idx as u64 * PARTSIZE;
        let end = ((part_idx as u64 + 1) * PARTSIZE).min(self.file_size);
        (start, end)
    }

    /// The wire-byte counter, for counting bytes a peer just sent us without
    /// the tracker lock, whether or not they were needed.
    ///
    /// Mirrors eMule's `m_uTransferred += transize` (`PartFile.cpp:3957`), which
    /// runs before the gap check and so includes duplicate ranges and the
    /// compressed payload. Uncapped: eMule's figure routinely passes the file
    /// size on a download that re-fetched a corrupt part.
    pub fn transferred_counter(&self) -> Arc<AtomicU64> {
        self.transferred.clone()
    }

    /// Cumulative wire bytes received for this file — eMule's Transferred column.
    pub fn transferred(&self) -> u64 {
        self.transferred.load(Ordering::Relaxed)
    }

    /// Total completed bytes.
    pub fn completed_bytes(&self) -> u64 {
        let gap_bytes: u64 = self.gaps.iter().map(|(s, e)| e - s).sum();
        self.file_size.saturating_sub(gap_bytes)
    }

    /// Bytes belonging to MD4-verified parts only.
    pub fn verified_bytes(&self) -> u64 {
        (0..self.part_count)
            .filter(|&i| self.is_part_verified(i))
            .map(|i| {
                let (ps, pe) = self.part_range(i);
                pe.saturating_sub(ps)
            })
            .sum()
    }

    /// Progress figure for UI / Progress events.
    ///
    /// Gap-fill alone can reach `file_size` before any part MD4 runs (no
    /// hashset yet). Cap just below 100% in that case so the bar does not
    /// claim completion until parts verify or the final whole-file hash runs.
    pub fn progress_bytes(&self) -> u64 {
        let filled = self.completed_bytes();
        if self.file_size == 0 {
            return 0;
        }
        if self.gaps.is_empty() && !self.part_verified.iter().all(|&v| v) {
            // Every byte is on disk here, so the figure must not fall back to
            // `verified_bytes()`: if the last part's bytes all land but the
            // source that would MD4 it disconnects first, that reported a drop
            // of about one part (~9.28 MB) and the bar visibly ran backwards.
            // Hold just short of complete instead — the final whole-file hash
            // (`mark_file_hash_verified`) releases it.
            return self.verified_bytes().max(self.file_size.saturating_sub(1));
        }
        filled.min(self.file_size)
    }

    /// Return a boolean bitmap of completed parts (for OP_FILESTATUS compatibility).
    pub fn completed_parts(&self) -> Vec<bool> {
        // One forward walk of the gap list rather than a per-part rescan from
        // the front: this is recomputed on every part completion, source
        // (re)start and pipeline extension while the shared tracker lock is
        // held, and a fragmented gap list (up to MAX_GAP_ENTRIES) against the
        // ~10,300 parts of a 100 GB file made that tens of millions of
        // comparisons per call. Part starts only increase, so a gap that ends
        // at or before the current part's start is irrelevant to every later
        // part as well and can be skipped permanently.
        let mut out = Vec::with_capacity(self.part_count);
        let mut gap_idx = 0usize;
        for part_idx in 0..self.part_count {
            let (start, end) = self.part_range(part_idx);
            while self
                .gaps
                .get(gap_idx)
                .is_some_and(|&(_, gap_end)| gap_end <= start)
            {
                gap_idx += 1;
            }
            out.push(!self.gap_overlaps_from(gap_idx, end));
        }
        out
    }

    /// Parts that are BOTH gap-complete AND MD4-verified — i.e. the parts we
    /// are actually willing to serve. Any availability bitmap advertised to a
    /// peer must use this (not `completed_parts`), otherwise we advertise parts
    /// the serve gate (`is_range_safe_to_serve`) will then refuse, freezing the
    /// peer's download on a "dead" part it keeps re-requesting.
    pub fn serveable_parts(&self) -> Vec<bool> {
        let mut parts = self.completed_parts();
        for (part_idx, serveable) in parts.iter_mut().enumerate() {
            *serveable &= self.is_part_verified(part_idx);
        }
        parts
    }

    /// Return the raw gap list.
    pub fn gap_list(&self) -> &[(u64, u64)] {
        &self.gaps
    }

    /// Return a vector of remaining (gap) bytes per part, for use in
    /// nearest-to-completion part selection.
    pub fn part_gap_bytes_vec(&self) -> Vec<u64> {
        let mut result = vec![0u64; self.part_count];
        for &(gs, ge) in &self.gaps {
            let first_part = (gs / PARTSIZE) as usize;
            let last_part = (ge.saturating_sub(1) / PARTSIZE) as usize;
            let last = last_part.min(self.part_count.saturating_sub(1));
            for (p, bytes) in result
                .iter_mut()
                .enumerate()
                .take(last + 1)
                .skip(first_part)
            {
                let (ps, pe) = self.part_range(p);
                let overlap_start = gs.max(ps);
                let overlap_end = ge.min(pe);
                if overlap_start < overlap_end {
                    *bytes += overlap_end - overlap_start;
                }
            }
        }
        result
    }

    pub fn save(&self) {
        tracing::trace!("Saving part tracker: {} gaps", self.gap_list().len());
        if is_met_save_suppressed(&self.met_path) {
            return;
        }
        if let Err(e) = self.save_emule_format() {
            tracing::warn!("Failed to save part.met: {e}");
        }
    }

    /// Snapshot the small persistent state needed to write `.part.met`.
    /// Cheap clone of three short vectors; the produced `SaveSnapshot` is
    /// `Send` and can be passed to `tokio::task::spawn_blocking` so the
    /// caller can drop any `RwLock` guard *before* fsync — fixing the
    /// stall where reader/writer tasks blocked on the tracker lock during
    /// the periodic `.part.met` save.
    ///
    /// File-format byte-for-byte identical to `save_emule_format` so eMule
    /// resume metadata interop is preserved.
    pub fn snapshot_for_save(&self) -> SaveSnapshot {
        *self.last_met_snapshot.lock() = Some(Instant::now());
        self.build_save_snapshot()
    }

    /// Snapshot for the periodic `.part.met` save, or `None` when any source
    /// has snapshotted this file within `interval`. Every source worker of a
    /// file runs the periodic timer, so without the shared stamp a
    /// fifty-source download rewrote and fsynced the same file fifty times a
    /// minute.
    pub fn periodic_snapshot_for_save(&self, interval: Duration) -> Option<SaveSnapshot> {
        {
            let mut last = self.last_met_snapshot.lock();
            if last.is_some_and(|at| at.elapsed() < interval) {
                return None;
            }
            *last = Some(Instant::now());
        }
        Some(self.build_save_snapshot())
    }

    fn build_save_snapshot(&self) -> SaveSnapshot {
        // Allocate a monotonically increasing sequence while the tracker is
        // locked. A delayed older writer checks this value before replacing
        // the file, so it cannot overwrite a newer snapshot that was taken
        // concurrently by another source worker.
        let generation = self
            .save_generation
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        SaveSnapshot {
            met_path: self.met_path.clone(),
            file_size: self.file_size,
            file_hash: self.file_hash,
            file_name: self.file_name.clone(),
            part_hashes: self.part_hashes.clone(),
            gaps: self.gaps.clone(),
            part_verified: self.part_verified.clone(),
            transferred: self.transferred(),
            save_generation: self.save_generation.clone(),
            generation,
        }
    }

    /// Save in eMule-compatible .part.met format.
    fn save_emule_format(&self) -> anyhow::Result<()> {
        if is_met_save_suppressed(&self.met_path) {
            return Ok(());
        }
        let mut buf: Vec<u8> = Vec::with_capacity(512);
        {
            let mut cur = std::io::Cursor::new(&mut buf);

            let use_large = self.file_size > 0xFFFF_FFFF;
            let version = if use_large {
                PARTFILE_VERSION_LARGEFILE
            } else {
                PARTFILE_VERSION
            };
            cur.write_u8(version)?;

            let date = chrono::Utc::now().timestamp().min(u32::MAX as i64) as u32;
            cur.write_u32::<LittleEndian>(date)?;

            cur.write_all(&self.file_hash)?;
            // eMule's count, not the in-memory one: for an exact multiple of
            // PARTSIZE eMule expects the trailing `MD4("")` and discards a set
            // without it. The loader accepts both and drops it again.
            let part_hashes =
                super::hash::ed2k_known_met_hashset(&self.part_hashes, self.file_size);
            let part_hash_count = part_hashes.len();
            if part_hash_count > u16::MAX as usize {
                anyhow::bail!(
                    "part.met: {} part hashes exceeds u16::MAX — refusing to write a mismatched count (file too large for classic part.met)",
                    part_hash_count
                );
            }
            cur.write_u16::<LittleEndian>(part_hash_count as u16)?;
            for ph in &part_hashes {
                cur.write_all(ph)?;
            }

            let tag_count_pos = 5 + 16 + 2 + part_hashes.len() * 16;
            cur.write_u32::<LittleEndian>(0)?;

            let mut tag_count: u32 = 0;

            if !self.file_name.is_empty() {
                write_string_tag(&mut cur, FT_FILENAME, &self.file_name)?;
                tag_count += 1;
            }

            if use_large {
                write_uint64_tag(&mut cur, FT_FILESIZE, self.file_size)?;
            } else {
                write_uint32_tag(&mut cur, FT_FILESIZE, self.file_size as u32)?;
            }
            tag_count += 1;

            // Cumulative wire bytes, which is what this eMule tag means
            // (`PartFile.cpp:1223` writes `m_uTransferred`). Ember used to put
            // `completed_bytes()` here, so an eMule opening one of our `.part.met`
            // files read our Completed figure as its Transferred column — and
            // Ember itself discarded the tag on load, restarting the counter at
            // zero every launch. `u32` truncation on the small-file path matches
            // eMule, which only widens the tag for large files.
            let transferred = self.transferred();
            if use_large {
                write_uint64_tag(&mut cur, FT_TRANSFERRED, transferred)?;
            } else {
                write_uint32_tag(&mut cur, FT_TRANSFERRED, transferred as u32)?;
            }
            tag_count += 1;

            // `FT_GAPEND` is the *exclusive* end on disk — eMule's "first
            // non-missing byte", which it produces as `gap.end + 1` from its own
            // inclusive representation (`PartFile.cpp:1381-1384`) and converts
            // back with `- 1` on load (`:972`). Our gaps already hold an
            // exclusive end, so the value goes out unmodified.
            //
            // This used to subtract 1, publishing eMule's *inclusive* end. An
            // eMule resuming one of our part files then subtracted a second byte
            // and concluded the last byte of every gap was already present: it
            // never requested those bytes, so the covering part's MD4 could never
            // match and the part was re-fetched in full, or at the file tail the
            // whole-file hash failed. It round-tripped inside Ember only because
            // the loader added the same byte straight back, which is exactly what
            // a round-trip test cannot see.
            for (i, &(gap_start, gap_end)) in self.gaps.iter().enumerate() {
                write_gap_tag(&mut cur, FT_GAPSTART, i, gap_start, use_large)?;
                write_gap_tag(&mut cur, FT_GAPEND, i, gap_end, use_large)?;
                tag_count += 2;
            }
            // Declares the convention above, so a file written by an older build
            // (inclusive ends) is still read the way it was written.
            write_uint32_tag(&mut cur, FT_EMBER_GAP_FORMAT, GAP_FORMAT_EXCLUSIVE_END)?;
            tag_count += 1;

            // Ember-private: per-part verified bitmap. eMule-family clients
            // skip unknown tag IDs, so this extends the format without
            // breaking interop. Omitted when nothing is verified yet — saves
            // a tag on fresh downloads.
            if self.part_verified.iter().any(|&v| v) {
                let byte_count = (self.part_verified.len() + 7) / 8;
                let mut bitmap = vec![0u8; byte_count];
                for (i, &v) in self.part_verified.iter().enumerate() {
                    if v {
                        bitmap[i / 8] |= 1u8 << (i % 8);
                    }
                }
                write_blob_tag(&mut cur, FT_EMBER_VERIFIED_BITMAP, &bitmap)?;
                tag_count += 1;
            }

            cur.seek(SeekFrom::Start(tag_count_pos as u64))?;
            cur.write_u32::<LittleEndian>(tag_count)?;
        }

        crate::security::atomic_write(&self.met_path, &buf, false)?;
        Ok(())
    }

    /// Fall back to "nothing downloaded yet". Used when a `.part.met` is
    /// rejected outright, because none of its resume data can be trusted once
    /// the file identity or hashset it describes fails to match the download.
    fn reset_to_incomplete(&mut self) {
        self.gaps = if self.file_size > 0 {
            vec![(0, self.file_size)]
        } else {
            Vec::new()
        };
    }

    fn load(&mut self) {
        if let Err(e) = self.load_inner() {
            if self.met_path.exists() {
                tracing::warn!(
                    "Failed to load part.met ({}), resetting progress: {e}",
                    self.met_path.display()
                );
            }
            self.reset_to_incomplete();
        }
        self.in_progress_claims = vec![0; self.part_count];
        self.write_reservations.clear();
        self.in_flight_requests.clear();
        self.sync_to_on_disk_part_length();
        self.apply_pending_invalidations();
    }

    /// If the `.part` file exists but is shorter than `file_size`, drop
    /// verified bits and re-open gaps for every part that extends past the
    /// readable byte count. Missing files are left to the resume reset
    /// path (tests also load `.part.met` without a data file).
    fn sync_to_on_disk_part_length(&mut self) {
        let part_path = match self.met_path.file_stem() {
            Some(stem) => self.met_path.with_file_name(stem),
            None => return,
        };
        let Ok(meta) = std::fs::metadata(&part_path) else {
            return;
        };
        self.invalidate_unreadable(meta.len());
    }

    fn load_inner(&mut self) -> anyhow::Result<()> {
        // A crash inside `atomic_write`'s Windows replace-fallback parks the only
        // copy under a fixed backup name and leaves nothing at `met_path`. `load`
        // reads that absence as "nothing downloaded yet" and `reset_to_incomplete`
        // restarts the download at 0%, after which the next save overwrites the
        // parked copy — so the loss is silent and permanent. Every other state
        // loader recovers first (`config.rs`, `identity.rs`, `known_files.rs`,
        // `share_intent.rs`, `database.rs`, `credits.rs`, `filesystem.rs`); this
        // one did not.
        crate::security::recover_interrupted_replace(&self.met_path);
        let data = std::fs::read(&self.met_path)?;
        if data.len() < 4 {
            anyhow::bail!("part.met too small");
        }

        let version = data[0];
        if version == PARTFILE_VERSION
            || version == PARTFILE_VERSION_LARGEFILE
            || version == PARTFILE_SPLITTED_VERSION
        {
            return self.load_emule_format(&data, version);
        }

        let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if magic == OLD_PART_MET_MAGIC {
            return self.load_legacy(&data);
        }

        anyhow::bail!("unknown part.met format: 0x{:02X}", data[0]);
    }

    /// Load old "PMET" bitmap format and migrate.
    fn load_legacy(&mut self, data: &[u8]) -> anyhow::Result<()> {
        let mut cursor = Cursor::new(data);
        cursor.set_position(4); // skip magic

        let stored_size = cursor.read_u64::<LittleEndian>()?;
        if stored_size != self.file_size {
            anyhow::bail!("file size mismatch in legacy part.met");
        }

        let stored_count = cursor.read_u32::<LittleEndian>()? as usize;
        if stored_count != self.part_count {
            anyhow::bail!("part count mismatch in legacy part.met");
        }

        let bitmap_bytes = (self.part_count + 7) / 8;
        let pos = cursor.position() as usize;
        if pos + bitmap_bytes > data.len() {
            anyhow::bail!("truncated bitmap in legacy part.met");
        }

        // Start with all gaps, then fill completed parts
        self.gaps = vec![(0, self.file_size)];
        for i in 0..self.part_count {
            if (data[pos + i / 8] >> (i % 8)) & 1 != 0 {
                let (start, end) = self.part_range(i);
                self.fill_range(start, end);
            }
        }

        tracing::info!(
            "Migrated legacy part.met ({} parts, {} completed), will save in eMule format",
            self.part_count,
            self.completed_count()
        );

        if let Err(e) = self.save_emule_format() {
            tracing::warn!("Failed to migrate part.met to eMule format: {e}");
        }

        Ok(())
    }

    /// Load eMule-format .part.met: version + date + hash + tags (with gap list).
    fn load_emule_format(&mut self, data: &[u8], version: u8) -> anyhow::Result<()> {
        let (hash_at, has_hashset) = part_met_hash_layout(data, version)?;
        let mut cursor = Cursor::new(data);
        cursor.set_position(hash_at - 4);

        let _date = cursor.read_u32::<LittleEndian>()?;

        let mut hash = [0u8; 16];
        cursor.read_exact(&mut hash)?;
        if self.file_hash == [0u8; 16] {
            self.file_hash = hash;
        } else if hash != [0u8; 16] && hash != self.file_hash {
            // Never adopt another file's resume state. The caller's
            // `set_file_hash` would overwrite the stored hash, so without this
            // check a sidecar left behind by a different download is taken
            // wholesale — including its part hashes, which would then verify
            // every part of this file as corrupt.
            tracing::warn!(
                "File hash mismatch: part.met says {} but expected {} — ignoring stored gaps",
                hex::encode(hash),
                hex::encode(self.file_hash),
            );
            self.reset_to_incomplete();
            return Ok(());
        }

        let part_hash_count = if has_hashset {
            cursor.read_u16::<LittleEndian>()? as usize
        } else {
            0
        };
        // A hashset that disagrees with the part count implied by the file size
        // cannot be indexed by part, so every part beyond the stored range
        // would silently stay unverifiable. Both counts are legitimate on
        // disk: the on-wire hashset (one MD4 per part) and the `known.met`
        // form, which appends the trailing `MD4("")` for sizes that are an
        // exact multiple of PARTSIZE. Zero means "hashset not fetched yet".
        if part_hash_count != 0
            && part_hash_count != super::messages::ed2k_part_count_for_size(self.file_size)
            && part_hash_count != super::hash::ed2k_known_met_part_hash_count(self.file_size)
        {
            tracing::warn!(
                "Part hash count mismatch: part.met says {} but expected {} for {} bytes — ignoring stored gaps",
                part_hash_count,
                super::messages::ed2k_part_count_for_size(self.file_size),
                self.file_size,
            );
            self.reset_to_incomplete();
            return Ok(());
        }
        if cursor.position() as usize + part_hash_count * 16 > data.len() {
            anyhow::bail!("truncated part hashes in part.met");
        }
        self.part_hashes = Vec::with_capacity(part_hash_count);
        for _ in 0..part_hash_count {
            let mut ph = [0u8; 16];
            cursor.read_exact(&mut ph)?;
            self.part_hashes.push(ph);
        }
        // Normalise the `known.met` form to the one held in memory, one MD4 per
        // part, by dropping the trailing `MD4("")`. Only that exact entry is
        // dropped: any other extra stays, and `verify_hashset` refuses the set
        // as eMule does, rather than the truncation hiding it.
        self.part_hashes =
            super::transfer::per_part_hashes(std::mem::take(&mut self.part_hashes), self.file_size);

        let raw_tag_count = cursor.read_u32::<LittleEndian>()?;
        const MAX_TAG_COUNT: u32 = 100_000;
        if raw_tag_count > MAX_TAG_COUNT {
            tracing::warn!(
                "part.met tag_count {} exceeds safety limit {}, clamping",
                raw_tag_count,
                MAX_TAG_COUNT
            );
        }
        let tag_count = raw_tag_count.min(MAX_TAG_COUNT);

        let use_large = version == PARTFILE_VERSION_LARGEFILE;
        let mut gap_starts: std::collections::HashMap<usize, u64> =
            std::collections::HashMap::new();
        let mut gap_ends: std::collections::HashMap<usize, u64> = std::collections::HashMap::new();
        // Absent marker means the legacy Ember convention (inclusive end), which
        // is also how an eMule-written file is read — see `FT_EMBER_GAP_FORMAT`.
        let mut gap_end_is_exclusive = false;
        let mut file_size_from_tags: Option<u64> = None;
        let mut verified_bitmap_bytes: Option<Vec<u8>> = None;
        let mut tags_parsed: u32 = 0;
        // The first name wins; see `decode_met_string`.
        let mut name_read = false;

        for _ in 0..tag_count {
            if cursor.position() as usize >= data.len() {
                break;
            }
            match read_emule_tag(&mut cursor, use_large) {
                Ok(tag) => {
                    tags_parsed += 1;
                    match tag {
                        MetTag::FileSize(s) => {
                            file_size_from_tags = Some(s);
                        }
                        MetTag::FileName(n) => {
                            if !name_read {
                                self.file_name = n;
                                name_read = true;
                            }
                        }
                        MetTag::GapStart(idx, val) => {
                            if let Some(prev) = gap_starts.insert(idx, val) {
                                tracing::warn!("part.met: duplicate gap start index {idx} (was {prev}, now {val})");
                            }
                        }
                        MetTag::GapEnd(idx, val) => {
                            if let Some(prev) = gap_ends.insert(idx, val) {
                                tracing::warn!("part.met: duplicate gap end index {idx} (was {prev}, now {val})");
                            }
                        }
                        MetTag::VerifiedBitmap(bytes) => {
                            verified_bitmap_bytes = Some(bytes);
                        }
                        MetTag::GapFormat(v) => {
                            gap_end_is_exclusive = v >= GAP_FORMAT_EXCLUSIVE_END as u64;
                        }
                        MetTag::Transferred(v) => {
                            self.transferred.store(v, Ordering::Relaxed);
                        }
                        MetTag::Status(_) | MetTag::Unknown => {}
                    }
                }
                Err(e) => {
                    tracing::warn!("Error reading tag in part.met: {e}");
                    break;
                }
            }
        }

        if let Some(s) = file_size_from_tags {
            if s != self.file_size && self.file_size > 0 {
                tracing::warn!(
                    "File size mismatch: part.met says {} but expected {} — ignoring stored gaps",
                    s,
                    self.file_size
                );
                self.gaps = vec![(0, self.file_size)];
                // Drop the hashset and filename this sidecar donated too. They
                // were read before this check, so a sidecar we have just
                // declared untrustworthy still handed us its part hashes — the
                // two sibling rejection paths (hash mismatch, hash-count
                // mismatch) both bail before reading any. Downstream
                // `verify_hashset` would catch a wrong set, but there is no
                // reason to carry it that far.
                self.clear_part_hashes_and_verified();
                return Ok(());
            }
        }

        // If the tag loop broke early (parse error / unknown type), the gap
        // picture may be incomplete.  With zero gap tags we'd falsely show a
        // fully-complete file; with a partial set we'd show *more* complete
        // than reality.  In either case, reset to "all incomplete".
        // Compare against the RAW count, not the clamped one. Clamping first
        // defeated this guard exactly when it was needed: with a declared count
        // above `MAX_TAG_COUNT` the loop parses `tag_count` tags, so
        // `tags_parsed < tag_count` is false and the reset never ran — while
        // every gap tag past the cut is simply missing from the rebuilt list.
        // Gap tags are written in ascending offset order, so that silently
        // reported the whole tail of the file as present.
        if (tags_parsed < tag_count || raw_tag_count > MAX_TAG_COUNT) && self.file_size > 0 {
            tracing::warn!(
                "part.met parse truncated ({tags_parsed}/{raw_tag_count} tags, {} gap starts found), \
                 assuming file is incomplete",
                gap_starts.len(),
            );
            self.gaps = vec![(0, self.file_size)];
            return Ok(());
        }

        // An end tag with no matching start describes a gap we cannot place.
        // The orphaned-*start* case below fails closed (extends to
        // `file_size`); this direction silently dropped the gap, so bytes that
        // were never received counted as present and could be served to peers
        // once the covering part's verified bit was restored. Fail closed the
        // same way rather than trusting a half-paired sidecar.
        if self.file_size > 0 && gap_ends.keys().any(|idx| !gap_starts.contains_key(idx)) {
            tracing::warn!(
                "part.met has {} gap end tag(s) with no matching start; assuming file is incomplete",
                gap_ends
                    .keys()
                    .filter(|idx| !gap_starts.contains_key(idx))
                    .count(),
            );
            self.gaps = vec![(0, self.file_size)];
            return Ok(());
        }

        // If all tags parsed but zero gap tags were found, preserve it as a
        // complete-but-unverified candidate. This is the crash window after
        // the final bytes and metadata were written but before the completed
        // file was moved. The normal final whole-file verification runs before
        // completion, while the all-false verified bitmap keeps it unsafe to
        // advertise to uploads.
        if gap_starts.is_empty() && self.file_size > 0 {
            tracing::warn!(
                "part.met has {} tags but no gap entries — retaining complete candidate for final verification",
                tag_count,
            );
            self.gaps = Vec::new();
            return Ok(());
        }

        // Build byte-level gap list from paired start/end tags
        self.gaps = Vec::new();
        for (&idx, &start) in &gap_starts {
            let end = match gap_ends.get(&idx).copied() {
                // Written by this build, or any client that follows eMule: the
                // tag already is the exclusive end we keep internally.
                Some(raw) if gap_end_is_exclusive => raw,
                // No marker. Either an older Ember build, whose inclusive end
                // needs the byte added back, or an eMule file, where treating its
                // exclusive end as inclusive only stretches the gap over one byte
                // we already hold — a redundant re-fetch rather than a skipped
                // byte, which is the direction to err in.
                Some(raw) => raw.saturating_add(1),
                None => {
                    tracing::warn!(
                        "Orphaned gap start at index {idx} (offset {start}), extending to file_size"
                    );
                    self.file_size
                }
            }
            .min(self.file_size);
            if start < end && end <= self.file_size {
                self.gaps.push((start, end));
            }
        }
        self.gaps.sort_by_key(|&(s, _)| s);

        // Merge overlapping gaps
        let mut merged = Vec::new();
        for &(s, e) in &self.gaps {
            if let Some(last) = merged.last_mut() {
                let (_, ref mut le): &mut (u64, u64) = last;
                if s <= *le {
                    *le = (*le).max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        // Down to the cap in one pass, before the verified bits are read: left
        // to the first write, `fill_range` merged one gap per pass over the
        // whole list, under the tracker lock every source waits on.
        self.gaps = coalesce_gaps(merged, MAX_GAP_ENTRIES);

        // Restore Ember-private per-part verified bitmap. Any bit that
        // refers to a part that is currently incomplete is dropped — a part
        // can only be "verified" if it's also fully present. This prevents a
        // stale bitmap (e.g. .part hand-edited, .part.met survived a partial
        // rewrite) from letting us serve unverified bytes to uploads.
        //
        // We intentionally trust the verified bit for complete parts without
        // an immediate MD4 re-hash on load (same as eMule's part.met resume):
        // re-hashing every complete part at startup would stall large
        // resumes. Corruption is still caught when the download worker next
        // verifies a part, and `set_part_verified` only flips after a live
        // MD4 match. Upload serving further requires `is_part_complete` via
        // `is_range_safe_to_serve`. After restore, `load` also drops
        // verified/complete state for parts that extend past the on-disk
        // `.part` length so a truncated file cannot be served as verified.
        //
        // The bits say each part matched its hash, so they mean nothing
        // without a hashset that comes to this file's hash: Ember only ever
        // sets one against such a set. Dropped, the parts are hashed again
        // once a hashset is there.
        let vouched_for = verified_bitmap_bytes.is_some()
            && super::transfer::verify_hashset(&self.file_hash, &self.part_hashes, self.file_size);
        if verified_bitmap_bytes.is_some() && !vouched_for {
            tracing::debug!(
                "part.met marks parts verified without a hashset for {}; dropping the marks",
                hex::encode(self.file_hash)
            );
        }
        if let Some(bytes) = verified_bitmap_bytes.filter(|_| vouched_for) {
            self.part_verified = vec![false; self.part_count];
            for i in 0..self.part_count {
                let byte = bytes.get(i / 8).copied().unwrap_or(0);
                if byte & (1u8 << (i % 8)) != 0 && self.is_part_complete(i) {
                    self.part_verified[i] = true;
                }
            }
        }

        tracing::info!(
            "Loaded eMule part.met: {} parts, {} completed, {} verified, {} gaps ({} bytes remaining)",
            self.part_count,
            self.completed_count(),
            self.part_verified.iter().filter(|v| **v).count(),
            self.gaps.len(),
            self.file_size.saturating_sub(self.completed_bytes()),
        );

        Ok(())
    }

    pub fn remaining_count(&self) -> usize {
        self.part_count.saturating_sub(self.completed_count())
    }

    /// Sum of gap lengths: bytes still missing (same as `file_size - completed_bytes()` when consistent).
    pub fn remaining_gap_bytes(&self) -> u64 {
        self.gaps.iter().map(|&(s, e)| e.saturating_sub(s)).sum()
    }

    /// Whether any source worker currently claims `part_idx`. Production code
    /// wants the whole bitmap ([`Self::in_progress_flags`]) for the chunk
    /// selector; this is the single-part form used by tests.
    #[cfg(test)]
    pub fn is_in_progress(&self, part_idx: usize) -> bool {
        self.in_progress_claims
            .get(part_idx)
            .is_some_and(|&count| count > 0)
    }

    /// Per-part "somebody is pulling this" bitmap, for `ChunkSelector`.
    pub fn in_progress_flags(&self) -> Vec<bool> {
        self.in_progress_claims.iter().map(|&c| c > 0).collect()
    }

    /// How many sources hold a claim on `part_idx`.
    pub fn claims_on(&self, part_idx: usize) -> u16 {
        self.in_progress_claims.get(part_idx).copied().unwrap_or(0)
    }

    /// How many parts have at least one outstanding claim (diagnostics).
    pub fn in_progress_part_count(&self) -> usize {
        self.in_progress_claims.iter().filter(|&&c| c > 0).count()
    }

    /// Register one source's claim on `part_idx`. Must be paired 1:1 with
    /// [`Self::release_in_progress`]; go through `multi_source`'s
    /// `InProgressGuard` so a task that exits via `?`/`bail!` or is dropped
    /// mid-await cannot leak a claim.
    pub fn claim_in_progress(&mut self, part_idx: usize) {
        if let Some(count) = self.in_progress_claims.get_mut(part_idx) {
            *count = count.saturating_add(1);
        }
    }

    /// Drop one source's claim on `part_idx`. Saturating: `overflow-checks`
    /// is on in release, so an unpaired release must not panic the worker.
    pub fn release_in_progress(&mut self, part_idx: usize) {
        if let Some(count) = self.in_progress_claims.get_mut(part_idx) {
            *count = count.saturating_sub(1);
        }
    }

    /// Take the gap sub-ranges of `[start, end)` out of circulation so the
    /// caller can write them to disk without holding the tracker guard.
    /// Sub-ranges another worker has already reserved are excluded, which is
    /// what preserves the "never write bytes another worker is writing"
    /// invariant that the long exclusive hold used to provide.
    ///
    /// Every returned sub-range MUST later be passed to
    /// [`Self::commit_write_reservation`] or
    /// [`Self::release_write_reservation`]: a reservation nobody hands back
    /// is a gap no worker is ever allowed to fill again.
    pub fn reserve_write_subranges(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let candidates = self.fillable_subranges(start, end);
        if candidates.is_empty() {
            return Vec::new();
        }
        let mut blocked: Vec<(u64, u64)> = self
            .write_reservations
            .iter()
            .copied()
            .filter(|&(rs, re)| rs < end && re > start)
            .collect();
        blocked.sort_unstable();

        let mut granted: Vec<(u64, u64)> = Vec::with_capacity(candidates.len());
        for (cs, ce) in candidates {
            let mut cursor = cs;
            for &(rs, re) in &blocked {
                if re <= cursor || rs >= ce {
                    continue;
                }
                if rs > cursor {
                    granted.push((cursor, rs));
                }
                cursor = re;
                if cursor >= ce {
                    break;
                }
            }
            if cursor < ce {
                granted.push((cursor, ce));
            }
        }

        // Reservations live only for the duration of one `PartFileWriter`
        // round-trip and one worker only ever holds the sub-ranges of a
        // single received block, so this list stays tiny. The cap is
        // defence-in-depth: refusing to reserve past it just leaves those
        // bytes as gaps to be re-requested, which is always safe.
        const MAX_WRITE_RESERVATIONS: usize = 1024;
        let room = MAX_WRITE_RESERVATIONS.saturating_sub(self.write_reservations.len());
        granted.truncate(room);
        self.write_reservations.extend(granted.iter().copied());
        granted
    }

    /// Fold a written sub-range into the gap list and drop its reservation.
    /// Returns the bytes this actually transitioned from missing to present.
    pub fn commit_write_reservation(&mut self, start: u64, end: u64) -> u64 {
        self.release_write_reservation(start, end);
        self.fill_range(start, end)
    }

    /// Hand a reserved sub-range back unwritten, so it becomes selectable
    /// again. The range stays a gap, so the bytes are simply re-requested.
    pub fn release_write_reservation(&mut self, start: u64, end: u64) {
        if let Some(pos) = self
            .write_reservations
            .iter()
            .position(|&(s, e)| s == start && e == end)
        {
            self.write_reservations.swap_remove(pos);
        }
    }

    /// Currently reserved write sub-ranges.
    pub fn write_reservation_count(&self) -> usize {
        self.write_reservations.len()
    }

    /// Record the ranges `worker` currently has requested and unreceived,
    /// replacing whatever it published before.
    ///
    /// Whole-set replacement rather than incremental add/remove: a worker's
    /// outstanding list is already maintained exactly for its own timeout
    /// accounting, so publishing a snapshot of it cannot drift out of step the
    /// way a pair of add and remove hooks could.
    pub fn publish_in_flight_requests(&mut self, worker: usize, ranges: Vec<(u64, u64)>) {
        if ranges.is_empty() {
            self.in_flight_requests.remove(&worker);
            return;
        }
        // Bounded by the largest speed tier's block budget in practice. The cap
        // is defence-in-depth against a worker that somehow accumulates ranges:
        // dropping the excess only costs de-duplication quality, never
        // correctness, because this map never gates what may be requested.
        const MAX_IN_FLIGHT_PER_WORKER: usize = 64;
        let mut ranges = ranges;
        ranges.truncate(MAX_IN_FLIGHT_PER_WORKER);
        self.in_flight_requests
            .insert(worker, (ranges, Instant::now()));
    }

    /// Drop `worker`'s published ranges, on the way out of a part or the task.
    pub fn clear_in_flight_requests(&mut self, worker: usize) {
        self.in_flight_requests.remove(&worker);
    }

    /// Ranges *other* workers currently have in flight, for ordering a fresh
    /// block list away from them.
    ///
    /// Deliberately advisory. The caller uses this to sort duplicate work to the
    /// back of its own block list, never to remove anything from it, and this is
    /// the property that makes the whole mechanism safe: a stale or leaked entry
    /// can only cost a worker some ordering quality, where an authoritative
    /// exclusion set would leave bytes that no worker is willing to ask for and
    /// strand the download short of complete. It also keeps the endgame
    /// pile-on that `in_progress_claims` documents — when duplicate work is all
    /// that is left, it still gets requested, just last.
    ///
    /// A `TTL` bounds the damage from a worker that dies between publishing and
    /// its guard running.
    pub fn requested_by_others(&self, worker: usize) -> Vec<(u64, u64)> {
        const TTL: Duration = Duration::from_secs(180);
        let now = Instant::now();
        let mut out: Vec<(u64, u64)> = self
            .in_flight_requests
            .iter()
            .filter(|(&w, (_, at))| {
                w != worker && now.saturating_duration_since(*at) < TTL
            })
            .flat_map(|(_, (ranges, _))| ranges.iter().copied())
            .collect();
        out.sort_unstable();
        out
    }

    pub fn delete_met(&self, allowed_roots: &[String]) {
        self.save_generation.fetch_add(1, Ordering::AcqRel);
        suppressed_met_saves().lock().insert(&self.met_path);
        unverified_since_clear()
            .lock()
            .clear_all(&self.met_path, &self.file_hash);
        let path_guard = save_path_guard(&self.met_path);
        {
            let _guard = path_guard.lock();
            let _ =
                crate::security::filesystem::remove_approved_file(&self.met_path, allowed_roots);
        }
        evict_save_path_guard(&self.met_path);
    }
}

/// Lock-free, owned snapshot of everything needed to rewrite `.part.met`.
/// Produced by `PartTracker::snapshot_for_save()` while holding the
/// tracker's lock; the actual disk write happens on a blocking thread
/// AFTER the lock is dropped.
pub struct SaveSnapshot {
    met_path: PathBuf,
    file_size: u64,
    file_hash: [u8; 16],
    file_name: String,
    part_hashes: Vec<[u8; 16]>,
    gaps: Vec<(u64, u64)>,
    part_verified: Vec<bool>,
    /// Cumulative wire bytes, carried so the snapshot writes the same
    /// `FT_TRANSFERRED` value `save_emule_format` does — it cannot be recomputed
    /// from `gaps`, which is what the previous code tried to do.
    transferred: u64,
    save_generation: Arc<AtomicU64>,
    generation: u64,
}

impl SaveSnapshot {
    /// Synchronous fsync-anchored write. Call from `spawn_blocking`.
    /// Output bytes are byte-identical to `PartTracker::save_emule_format`
    /// so eMule clients can read our `.part.met` on resume.
    pub fn write_to_disk(&self) -> anyhow::Result<()> {
        if is_met_save_suppressed(&self.met_path) {
            return Ok(());
        }
        let mut buf: Vec<u8> = Vec::with_capacity(512);
        {
            let mut cur = std::io::Cursor::new(&mut buf);

            let use_large = self.file_size > 0xFFFF_FFFF;
            let version = if use_large {
                PARTFILE_VERSION_LARGEFILE
            } else {
                PARTFILE_VERSION
            };
            cur.write_u8(version)?;

            let date = chrono::Utc::now().timestamp().min(u32::MAX as i64) as u32;
            cur.write_u32::<LittleEndian>(date)?;

            cur.write_all(&self.file_hash)?;
            // eMule's count; see `save_emule_format`.
            let part_hashes =
                super::hash::ed2k_known_met_hashset(&self.part_hashes, self.file_size);
            let part_hash_count = part_hashes.len();
            if part_hash_count > u16::MAX as usize {
                anyhow::bail!(
                    "part.met: {} part hashes exceeds u16::MAX — refusing to write a mismatched count (file too large for classic part.met)",
                    part_hash_count
                );
            }
            cur.write_u16::<LittleEndian>(part_hash_count as u16)?;
            for ph in &part_hashes {
                cur.write_all(ph)?;
            }

            let tag_count_pos = 5 + 16 + 2 + part_hashes.len() * 16;
            cur.write_u32::<LittleEndian>(0)?;

            let mut tag_count: u32 = 0;

            if !self.file_name.is_empty() {
                write_string_tag(&mut cur, FT_FILENAME, &self.file_name)?;
                tag_count += 1;
            }

            if use_large {
                write_uint64_tag(&mut cur, FT_FILESIZE, self.file_size)?;
            } else {
                write_uint32_tag(&mut cur, FT_FILESIZE, self.file_size as u32)?;
            }
            tag_count += 1;

            if use_large {
                write_uint64_tag(&mut cur, FT_TRANSFERRED, self.transferred)?;
            } else {
                write_uint32_tag(&mut cur, FT_TRANSFERRED, self.transferred as u32)?;
            }
            tag_count += 1;

            // Exclusive end plus the format marker, exactly as in
            // `save_emule_format` above — see the comment there.
            for (i, &(gap_start, gap_end)) in self.gaps.iter().enumerate() {
                write_gap_tag(&mut cur, FT_GAPSTART, i, gap_start, use_large)?;
                write_gap_tag(&mut cur, FT_GAPEND, i, gap_end, use_large)?;
                tag_count += 2;
            }
            write_uint32_tag(&mut cur, FT_EMBER_GAP_FORMAT, GAP_FORMAT_EXCLUSIVE_END)?;
            tag_count += 1;

            if self.part_verified.iter().any(|&v| v) {
                let byte_count = (self.part_verified.len() + 7) / 8;
                let mut bitmap = vec![0u8; byte_count];
                for (i, &v) in self.part_verified.iter().enumerate() {
                    if v {
                        bitmap[i / 8] |= 1u8 << (i % 8);
                    }
                }
                write_blob_tag(&mut cur, FT_EMBER_VERIFIED_BITMAP, &bitmap)?;
                tag_count += 1;
            }

            cur.seek(SeekFrom::Start(tag_count_pos as u64))?;
            cur.write_u32::<LittleEndian>(tag_count)?;
        }

        crate::security::atomic_write(&self.met_path, &buf, false)?;
        Ok(())
    }
}

/// Convenience: take a snapshot and persist it on a blocking task. The
/// caller MUST drop any tracker lock guard before awaiting this.
pub async fn save_snapshot_async(snap: SaveSnapshot) {
    if let Err(join_err) = tokio::task::spawn_blocking(move || {
        let path_guard = save_path_guard(&snap.met_path);
        let _write_guard = path_guard.lock();
        if is_met_save_suppressed(&snap.met_path) {
            return;
        }
        if snap.save_generation.load(Ordering::Acquire) != snap.generation {
            return;
        }
        if let Err(e) = snap.write_to_disk() {
            tracing::warn!("Failed to save part.met (async): {e}");
        }
    })
    .await
    {
        tracing::warn!("part.met save task panicked: {join_err}");
    }
}

// --- eMule tag reading/writing helpers ---

enum MetTag {
    FileSize(u64),
    FileName(String),
    GapStart(usize, u64),
    GapEnd(usize, u64),
    /// Ember-private per-part verified bitmap (LSB-first per byte).
    VerifiedBitmap(Vec<u8>),
    /// Ember-private [`FT_EMBER_GAP_FORMAT`] version.
    GapFormat(u64),
    /// Cumulative wire bytes — eMule's `m_uTransferred`.
    Transferred(u64),
    /// eMule's `FT_STATUS`: non-zero when the download was paused.
    Status(u64),
    Unknown,
}

/// What an eMule or aMule `.part.met` says about its download, read without
/// modelling the gaps: enough to list it in an import preview and to create
/// the transfer that adopts it.
#[derive(Debug, Clone)]
pub struct PartMetSummary {
    pub file_hash: [u8; 16],
    pub file_name: String,
    pub file_size: u64,
    pub paused: bool,
}

/// Reduce sorted, disjoint `gaps` to at most `max` by re-opening the shortest
/// filled runs between them, all in one pass: the cheapest bytes to fetch
/// again, as [`PartTracker::fill_range`] picks them one at a time.
fn coalesce_gaps(gaps: Vec<(u64, u64)>, max: usize) -> Vec<(u64, u64)> {
    let max = max.max(1);
    if gaps.len() <= max {
        return gaps;
    }
    let to_merge = gaps.len() - max;
    let run_before = |i: usize| gaps[i].0.saturating_sub(gaps[i - 1].1);
    let mut runs: Vec<u64> = (1..gaps.len()).map(run_before).collect();
    // `to_merge` is from 1 to `gaps.len() - 1`, the number of runs.
    let longest_merged = *runs.select_nth_unstable(to_merge - 1).1;
    let shorter = runs.iter().filter(|&&run| run < longest_merged).count();
    let mut ties = to_merge.saturating_sub(shorter);
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(max);
    for (i, &(start, end)) in gaps.iter().enumerate() {
        let run = if i == 0 { u64::MAX } else { run_before(i) };
        let merge = run < longest_merged || (run == longest_merged && ties > 0);
        if merge && run == longest_merged {
            ties -= 1;
        }
        if !merge {
            out.push((start, end));
        } else if let Some(last) = out.last_mut() {
            last.1 = last.1.max(end);
        }
    }
    out
}

/// `data`, an eMule-format `.part.met` from outside Ember, without the marks
/// only Ember may set: which parts it has checked. `None` when it has none.
/// Everything else is kept as it is, the tag that says how gap ends are to be
/// read included.
pub fn without_verified_marks(data: &[u8]) -> anyhow::Result<Option<Vec<u8>>> {
    let version = *data.first().ok_or_else(|| anyhow::anyhow!("empty part.met"))?;
    if !(version == PARTFILE_VERSION || version == PARTFILE_VERSION_LARGEFILE) {
        return Ok(None);
    }
    let (hash_at, has_hashset) = part_met_hash_layout(data, version)?;
    let mut cursor = Cursor::new(data);
    cursor.set_position(hash_at + 16);
    let part_hash_count = if has_hashset {
        cursor.read_u16::<LittleEndian>()? as u64
    } else {
        0
    };
    let count_at = cursor.position() + part_hash_count * 16;
    if count_at > data.len() as u64 {
        anyhow::bail!("truncated part hashes in part.met");
    }
    cursor.set_position(count_at);
    let tag_count = cursor.read_u32::<LittleEndian>()?;
    let mut marks: Vec<std::ops::Range<usize>> = Vec::new();
    for _ in 0..tag_count {
        let start = cursor.position() as usize;
        if start >= data.len() {
            break;
        }
        // The loader reads no further than a tag it cannot, either.
        let Ok(tag) = read_emule_tag(&mut cursor, version == PARTFILE_VERSION_LARGEFILE) else {
            break;
        };
        if matches!(tag, MetTag::VerifiedBitmap(_)) {
            marks.push(start..cursor.position() as usize);
        }
    }
    if marks.is_empty() {
        return Ok(None);
    }
    let mut out = data.to_vec();
    let left = tag_count.saturating_sub(marks.len() as u32);
    let count_at = count_at as usize;
    out[count_at..count_at + 4].copy_from_slice(&left.to_le_bytes());
    for mark in marks.into_iter().rev() {
        out.drain(mark);
    }
    Ok(Some(out))
}

/// Read the header and identity tags of an eMule-format `.part.met`.
pub fn summarize_part_met(data: &[u8]) -> anyhow::Result<PartMetSummary> {
    let version = *data.first().ok_or_else(|| anyhow::anyhow!("empty part.met"))?;
    if !(version == PARTFILE_VERSION || version == PARTFILE_VERSION_LARGEFILE) {
        anyhow::bail!("not an eMule part.met (version 0x{version:02X})");
    }
    let (hash_at, has_hashset) = part_met_hash_layout(data, version)?;
    let mut cursor = Cursor::new(data);
    cursor.set_position(hash_at);
    let mut file_hash = [0u8; 16];
    cursor.read_exact(&mut file_hash)?;
    let part_hash_count = if has_hashset {
        cursor.read_u16::<LittleEndian>()? as u64
    } else {
        0
    };
    let skip = cursor.position() + part_hash_count * 16;
    if skip > data.len() as u64 {
        anyhow::bail!("truncated part hashes in part.met");
    }
    cursor.set_position(skip);
    let tag_count = cursor.read_u32::<LittleEndian>()?.min(100_000);
    let use_large = version == PARTFILE_VERSION_LARGEFILE;
    let (mut file_name, mut file_size, mut paused) = (String::new(), None, false);
    for _ in 0..tag_count {
        if cursor.position() as usize >= data.len() {
            break;
        }
        match read_emule_tag(&mut cursor, use_large)? {
            MetTag::FileName(name) if file_name.is_empty() => file_name = name,
            MetTag::FileSize(size) => file_size = Some(size),
            MetTag::Status(status) => paused = status != 0,
            _ => {}
        }
    }
    let file_size = file_size.ok_or_else(|| anyhow::anyhow!("part.met names no file size"))?;
    if file_hash == [0u8; 16] || file_name.is_empty() {
        anyhow::bail!("part.met names no file");
    }
    Ok(PartMetSummary {
        file_hash,
        file_name,
        file_size,
        paused,
    })
}

fn read_emule_tag(cursor: &mut Cursor<&[u8]>, _use_large: bool) -> anyhow::Result<MetTag> {
    let raw_type = cursor.read_u8()?;

    // eMule new-style tags: bit 7 set means compact format (single-byte name, no length prefix)
    let (tag_type, name_buf) = if raw_type & 0x80 != 0 {
        let actual_type = raw_type & 0x7F;
        let name_id = cursor.read_u8()?;
        (actual_type, vec![name_id])
    } else {
        let name_len = cursor.read_u16::<LittleEndian>()? as usize;
        if name_len > 4096 {
            anyhow::bail!("part.met tag name too long: {name_len}");
        }
        let mut buf = vec![0u8; name_len];
        cursor.read_exact(&mut buf)?;
        (raw_type, buf)
    };
    let name_len = name_buf.len();

    let value: u64 = match tag_type {
        TAGTYPE_UINT32 => cursor.read_u32::<LittleEndian>()? as u64,
        TAGTYPE_UINT64 => cursor.read_u64::<LittleEndian>()?,
        0x09 => cursor.read_u8()? as u64,
        TAGTYPE_STRING => {
            let slen = cursor.read_u16::<LittleEndian>()? as usize;
            // Verify the declared length fits in the remaining buffer before
            // allocating, so a truncated/corrupt `.part.met` can't make us
            // allocate for bytes that never arrive (mirrors the blob-tag
            // boundary check below).
            let pos = cursor.position() as usize;
            if pos
                .checked_add(slen)
                .is_none_or(|end| end > cursor.get_ref().len())
            {
                anyhow::bail!("part.met string tag length exceeds data boundary");
            }
            let mut sbuf = vec![0u8; slen];
            cursor.read_exact(&mut sbuf)?;
            let s = crate::storage::known_files::decode_met_string(&sbuf);

            if name_len == 1 {
                match name_buf[0] {
                    FT_FILENAME => return Ok(MetTag::FileName(s)),
                    _ => return Ok(MetTag::Unknown),
                }
            }
            return Ok(MetTag::Unknown);
        }
        0x01 => {
            let mut hash = [0u8; 16];
            cursor.read_exact(&mut hash)?;
            return Ok(MetTag::Unknown);
        }
        0x07 => {
            let blen = cursor.read_u32::<LittleEndian>()? as u64;
            let start_pos = cursor.position();
            let new_pos = start_pos
                .checked_add(blen)
                .filter(|&p| p <= cursor.get_ref().len() as u64)
                .ok_or_else(|| anyhow::anyhow!("blob tag length exceeds data boundary"))?;
            // Recognize the Ember-private verified-bitmap blob tag here so
            // we can restore the verified set on resume. Cap the read size
            // to 1 MiB (enough for 8 million parts — far beyond any real file).
            if name_len == 1 && name_buf[0] == FT_EMBER_VERIFIED_BITMAP && blen <= 1_000_000 {
                let mut buf = vec![0u8; blen as usize];
                cursor.read_exact(&mut buf)?;
                return Ok(MetTag::VerifiedBitmap(buf));
            }
            cursor.set_position(new_pos);
            return Ok(MetTag::Unknown);
        }
        0x04 => {
            let _ = cursor.read_u32::<LittleEndian>()?;
            return Ok(MetTag::Unknown);
        }
        0x05 => cursor.read_u8()? as u64,
        0x06 => {
            let count = cursor.read_u16::<LittleEndian>()? as usize;
            let byte_count = (count + 7) / 8;
            let new_pos = cursor.position() + byte_count as u64;
            if new_pos > cursor.get_ref().len() as u64 {
                anyhow::bail!("BitSet tag overflows buffer");
            }
            cursor.set_position(new_pos);
            return Ok(MetTag::Unknown);
        }
        0x08 => cursor.read_u16::<LittleEndian>()? as u64,
        0x0A => {
            let blen = cursor.read_u8()? as u64;
            let new_pos = cursor.position() + blen;
            if new_pos > cursor.get_ref().len() as u64 {
                anyhow::bail!("BSOB tag overflows buffer");
            }
            cursor.set_position(new_pos);
            return Ok(MetTag::Unknown);
        }
        _ => {
            anyhow::bail!(
                "Unknown part.met tag type 0x{tag_type:02X}, cannot determine value size"
            );
        }
    };

    if name_len == 1 {
        match name_buf[0] {
            FT_FILESIZE => return Ok(MetTag::FileSize(value)),
            FT_EMBER_GAP_FORMAT => return Ok(MetTag::GapFormat(value)),
            FT_TRANSFERRED => return Ok(MetTag::Transferred(value)),
            FT_STATUS => return Ok(MetTag::Status(value)),
            _ => {}
        }
    }

    if name_len >= 2 {
        let tag_id = name_buf[0];
        if tag_id == FT_GAPSTART || tag_id == FT_GAPEND {
            let idx_str = String::from_utf8_lossy(&name_buf[1..]);
            if let Ok(idx) = idx_str.parse::<usize>() {
                if tag_id == FT_GAPSTART {
                    return Ok(MetTag::GapStart(idx, value));
                } else {
                    return Ok(MetTag::GapEnd(idx, value));
                }
            }
        }
    }

    Ok(MetTag::Unknown)
}

fn write_uint32_tag(w: &mut impl Write, tag_id: u8, value: u32) -> anyhow::Result<()> {
    w.write_u8(TAGTYPE_UINT32)?;
    w.write_u16::<LittleEndian>(1)?;
    w.write_u8(tag_id)?;
    w.write_u32::<LittleEndian>(value)?;
    Ok(())
}

fn write_uint64_tag(w: &mut impl Write, tag_id: u8, value: u64) -> anyhow::Result<()> {
    w.write_u8(TAGTYPE_UINT64)?;
    w.write_u16::<LittleEndian>(1)?;
    w.write_u8(tag_id)?;
    w.write_u64::<LittleEndian>(value)?;
    Ok(())
}

fn write_string_tag(w: &mut impl Write, tag_id: u8, value: &str) -> anyhow::Result<()> {
    w.write_u8(TAGTYPE_STRING)?;
    w.write_u16::<LittleEndian>(1)?;
    w.write_u8(tag_id)?;
    // Truncate at a UTF-8 char boundary, not an arbitrary byte offset —
    // see the sibling `write_string_tag` in `collection.rs` for why a raw
    // byte-slice cut can corrupt the tail of the value on reload.
    let max_len = u16::MAX as usize;
    let clamped = if value.len() <= max_len {
        value
    } else {
        let mut end = max_len;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        &value[..end]
    };
    let clamped = clamped.as_bytes();
    w.write_u16::<LittleEndian>(clamped.len() as u16)?;
    w.write_all(clamped)?;
    Ok(())
}

/// eMule TAGTYPE_BLOB: u32 length + bytes (for the Ember-private verified bitmap tag).
fn write_blob_tag(w: &mut impl Write, tag_id: u8, data: &[u8]) -> anyhow::Result<()> {
    w.write_u8(TAGTYPE_BLOB)?;
    w.write_u16::<LittleEndian>(1)?;
    w.write_u8(tag_id)?;
    let len = u32::try_from(data.len())
        .map_err(|_| anyhow::anyhow!("blob tag payload too large ({} bytes)", data.len()))?;
    w.write_u32::<LittleEndian>(len)?;
    w.write_all(data)?;
    Ok(())
}

fn write_gap_tag(
    w: &mut impl Write,
    gap_type: u8,
    index: usize,
    value: u64,
    use_large: bool,
) -> anyhow::Result<()> {
    let idx_str = index.to_string();
    let name_len = 1 + idx_str.len();

    if use_large {
        w.write_u8(TAGTYPE_UINT64)?;
    } else {
        w.write_u8(TAGTYPE_UINT32)?;
    }
    w.write_u16::<LittleEndian>(name_len as u16)?;
    w.write_u8(gap_type)?;
    w.write_all(idx_str.as_bytes())?;

    if use_large {
        w.write_u64::<LittleEndian>(value)?;
    } else {
        // Don't silently truncate the gap offset. If the caller asked for the
        // 32-bit format but the value doesn't fit, that indicates a caller
        // bug (the file-size threshold for `use_large` was wrong) and
        // writing a truncated value would corrupt the resume metadata.
        let narrow = u32::try_from(value).map_err(|_| {
            anyhow::anyhow!(
                "gap offset {value} exceeds u32 range but use_large=false \
                 — refusing to truncate resume data (gap_type={gap_type}, index={index})"
            )
        })?;
        w.write_u32::<LittleEndian>(narrow)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a UDP answer's part map says about a peer we wait for.
    #[test]
    fn a_peer_is_not_needed_only_when_it_lacks_every_missing_part() {
        let mut tracker = PartTracker::new(PARTSIZE * 3, Path::new("needed.part"));
        tracker.mark_complete(0);
        assert!(tracker.needs_none_of(&[true, false, false]));
        assert!(tracker.needs_none_of(&[true, false, false, true]), "the phantom last part");
        assert!(tracker.needs_none_of(&[false, false, false]));
        assert!(!tracker.needs_none_of(&[true, true, false]));
        assert!(!tracker.needs_none_of(&[]), "a complete source");
        assert!(!tracker.needs_none_of(&[true, false]), "not this file's map");
        tracker.mark_complete(1);
        tracker.mark_complete(2);
        assert!(!tracker.needs_none_of(&[true, true, true]), "a part may still fail its hash");
    }

    /// Every path that withdraws a verified bit has to advance the global
    /// epoch, because a partial-file upload session may be serving that part
    /// right now out of a `PartTracker` it parsed up to 500 ms ago. Without
    /// the bump it keeps serving bytes whose hash check has been retracted.
    ///
    /// Asserted as "advanced", never as "unchanged": the epoch is process-wide
    /// and other tests run in parallel, so only a positive claim is sound.
    #[test]
    fn withdrawing_a_verified_part_advances_the_verification_epoch() {
        let file_size = PARTSIZE * 3;

        // mark_incomplete: the whole-file-hash-failure path in multi_source.
        let mut tracker = PartTracker::new(file_size, Path::new("reopen.part"));
        tracker.mark_complete(0);
        tracker.set_part_verified(0);
        let before = verification_epoch();
        tracker.mark_incomplete(0);
        assert!(
            verification_epoch() > before,
            "re-opening a verified part must invalidate cached upload trackers"
        );
        assert!(!tracker.is_part_verified(0));

        // invalidate_range: the AICH bad-block path.
        let mut tracker = PartTracker::new(file_size, Path::new("aich.part"));
        tracker.mark_complete(1);
        tracker.set_part_verified(1);
        let before = verification_epoch();
        tracker.invalidate_range(PARTSIZE, PARTSIZE * 2);
        assert!(
            verification_epoch() > before,
            "an AICH-identified bad range must invalidate cached upload trackers"
        );

        // clear_part_hashes_and_verified: a rejected `.part.met` hashset.
        let mut tracker = PartTracker::new(file_size, Path::new("hashset.part"));
        tracker.mark_complete(2);
        tracker.set_part_verified(2);
        let before = verification_epoch();
        tracker.clear_part_hashes_and_verified();
        assert!(
            verification_epoch() > before,
            "rejecting a hashset must invalidate cached upload trackers"
        );
        assert!(!tracker.is_part_verified(2));
    }

    /// The chunk map in the File Details window is drawn by the same component
    /// that draws the upload parts bar, so this has to pack bits the way that
    /// component unpacks them: byte = `part / 8`, bit = `part % 8`, LSB-first.
    /// Getting the bit order backwards would draw a plausible-looking map of
    /// the wrong parts.
    #[test]
    fn part_bitmaps_pack_lsb_first_within_each_byte() {
        assert_eq!(pack_part_bitmap(&[]), "");
        assert_eq!(pack_part_bitmap(&[true]), "01");
        assert_eq!(pack_part_bitmap(&[false]), "00");
        // Part 7 is the high bit of the first byte; part 8 opens the second.
        assert_eq!(
            pack_part_bitmap(&[false, false, false, false, false, false, false, true]),
            "80"
        );
        assert_eq!(pack_part_bitmap(&[true, false, true]), "05");

        // Round-trip against the reader's own bit test, so the two cannot drift
        // apart without this failing.
        let bits: Vec<bool> = (0..20).map(|i| i % 3 == 0).collect();
        let hex = pack_part_bitmap(&bits);
        for (i, &want) in bits.iter().enumerate() {
            let byte = u8::from_str_radix(&hex[(i / 8) * 2..(i / 8) * 2 + 2], 16).unwrap();
            assert_eq!(byte & (1 << (i % 8)) != 0, want, "part {i}");
        }
    }

    #[test]
    fn content_generation_moves_only_when_a_parts_bytes_can_change() {
        let file_size = PARTSIZE * 3;
        let mut tracker = PartTracker::new_empty(file_size, &temp_part_path("generation"));
        let g0 = tracker.part_content_generation(0);
        let g1 = tracker.part_content_generation(1);

        tracker.mark_complete(0);
        let filled = tracker.part_content_generation(0);
        assert_ne!(filled, g0, "filling bytes changes the part");
        assert_eq!(tracker.part_content_generation(1), g1, "neighbours are untouched");

        tracker.mark_complete(0);
        tracker.set_part_verified(0);
        assert_eq!(
            tracker.part_content_generation(0),
            filled,
            "re-filling a complete part or flagging it verified changes no bytes"
        );
        assert!(tracker.part_verdict_superseded(0, filled), "verified by someone else");

        tracker.mark_incomplete(0);
        assert_ne!(tracker.part_content_generation(0), filled);

        tracker.mark_complete(1);
        let hashed = tracker.part_content_generation(1);
        assert!(!tracker.part_verdict_superseded(1, hashed));
        tracker.invalidate_range(PARTSIZE + 10, PARTSIZE + 20);
        tracker.fill_range(PARTSIZE + 10, PARTSIZE + 20);
        assert!(
            tracker.part_verdict_superseded(1, hashed),
            "a repair since hashing makes the old verdict stale even with no gap left"
        );
        assert_eq!(tracker.part_content_generation(99), 0);
    }

    #[test]
    fn periodic_snapshot_runs_once_per_interval_across_sources() {
        let tracker = PartTracker::new_empty(PARTSIZE, &temp_part_path("periodic"));
        let interval = Duration::from_secs(60);
        assert!(tracker.periodic_snapshot_for_save(interval).is_some());
        assert!(
            tracker.periodic_snapshot_for_save(interval).is_none(),
            "a second source inside the interval must not rewrite the file"
        );
        let clone = tracker.clone();
        assert!(clone.periodic_snapshot_for_save(interval).is_none());
        assert!(tracker.periodic_snapshot_for_save(Duration::ZERO).is_some());

        let fresh = PartTracker::new_empty(PARTSIZE, &temp_part_path("periodic-event"));
        let _ = fresh.snapshot_for_save();
        assert!(
            fresh.periodic_snapshot_for_save(interval).is_none(),
            "an event-driven save already covers this interval"
        );
    }

    fn temp_part_path(name: &str) -> PathBuf {
        let unique = format!(
            "ember-{}-{}-{name}.part",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        std::env::temp_dir().join(unique)
    }

    /// eMule's two byte counters are genuinely different numbers, and the
    /// distinction only shows up on a file that had to re-fetch something: what
    /// came off the wire versus what is on disk. Transferred also has to survive
    /// a restart, because eMule persists it and reads it back
    /// (`PartFile.cpp:798`, `:1223`).
    #[test]
    fn transferred_counts_wire_bytes_and_survives_a_reload() {
        let part_path = temp_part_path("transferred");
        let met_path = part_path.with_extension("part.met");
        let _ = std::fs::remove_file(&met_path);

        let mut tracker = PartTracker::new(100, &part_path);
        assert_eq!(tracker.transferred(), 0);

        // 40 bytes land, then the same 40 arrive again from a second source.
        let counter = tracker.transferred_counter();
        counter.fetch_add(40, Ordering::Relaxed);
        tracker.fill_range(0, 40);
        counter.fetch_add(40, Ordering::Relaxed);

        assert_eq!(
            tracker.transferred(),
            80,
            "duplicate bytes still crossed the wire, so they still count"
        );
        assert_eq!(
            tracker.completed_bytes(),
            40,
            "only the bytes on disk count as completed"
        );

        // Re-fetching the whole file pushes Transferred past the file size, which
        // eMule allows and the UI must not cap.
        counter.fetch_add(100, Ordering::Relaxed);
        assert!(tracker.transferred() > tracker.file_size);

        let expected = tracker.transferred();
        tracker.save();

        let reloaded = PartTracker::new(100, &part_path);
        assert_eq!(
            reloaded.transferred(),
            expected,
            "FT_TRANSFERRED must round-trip, or the counter resets every launch"
        );
        assert_eq!(reloaded.completed_bytes(), 40);

        let _ = std::fs::remove_file(&met_path);
    }

    #[test]
    fn fill_range_tracks_completed_bytes() {
        let part_path = temp_part_path("fill");
        let mut tracker = PartTracker::new(100, &part_path);
        tracker.fill_range(0, 40);
        tracker.fill_range(60, 100);

        assert_eq!(tracker.completed_bytes(), 80);
        assert_eq!(tracker.gap_list(), &[(40, 60)]);

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// M5: the per-part claim is refcounted, not a flag. The endgame fallback
    /// in `multi_source` deliberately lets a second source pile onto a part
    /// already in flight, and with a bool whichever source tore down first
    /// cleared the other's claim — `select_part` then handed the part to a
    /// third source and the same bytes were pulled twice. Releases saturate
    /// because `overflow-checks` is on in release builds, so an unpaired
    /// release must not panic a source worker.
    #[test]
    fn in_progress_claims_are_refcounted_and_saturate() {
        let part_path = temp_part_path("claims");
        let mut tracker = PartTracker::new(PARTSIZE * 3, &part_path);
        assert!(!tracker.is_in_progress(1));

        tracker.claim_in_progress(1);
        tracker.claim_in_progress(1);
        assert!(tracker.is_in_progress(1));
        assert_eq!(tracker.in_progress_part_count(), 1);
        assert_eq!(tracker.in_progress_flags(), vec![false, true, false]);

        tracker.release_in_progress(1);
        assert!(
            tracker.is_in_progress(1),
            "one source is still pulling this part"
        );
        tracker.release_in_progress(1);
        assert!(!tracker.is_in_progress(1));

        tracker.release_in_progress(1);
        assert!(!tracker.is_in_progress(1));
        assert_eq!(tracker.in_progress_part_count(), 0);

        // Out-of-range indices are ignored rather than panicking.
        tracker.claim_in_progress(99);
        tracker.release_in_progress(99);
        assert!(!tracker.is_in_progress(99));

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// H1b: the write path reserves gap sub-ranges instead of holding the
    /// tracker guard across the disk write. A reserved range stays a gap
    /// (nothing is on disk yet) but must be invisible to every other worker's
    /// reservation, which is what still prevents two sources writing the same
    /// bytes.
    #[test]
    fn reserved_subranges_are_excluded_from_other_reservations() {
        let part_path = temp_part_path("reservations");
        let mut tracker = PartTracker::new(1000, &part_path);

        assert_eq!(tracker.reserve_write_subranges(100, 300), vec![(100, 300)]);
        assert_eq!(
            tracker.gap_list(),
            &[(0, 1000)],
            "reserving must not touch the gap list"
        );

        // An overlapping block may only take the un-reserved fringes...
        assert_eq!(
            tracker.reserve_write_subranges(0, 500),
            vec![(0, 100), (300, 500)]
        );
        // ...and one fully inside a reservation gets nothing at all.
        assert!(tracker.reserve_write_subranges(150, 250).is_empty());

        assert_eq!(tracker.commit_write_reservation(100, 300), 200);
        assert_eq!(tracker.gap_list(), &[(0, 100), (300, 1000)]);

        tracker.release_write_reservation(0, 100);
        tracker.release_write_reservation(300, 500);
        assert_eq!(tracker.write_reservation_count(), 0);
        // Released bytes never reached disk, so they stay reservable.
        assert_eq!(tracker.reserve_write_subranges(0, 100), vec![(0, 100)]);

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    #[test]
    fn save_and_reload_preserves_gap_state() {
        let part_path = temp_part_path("reload");
        let mut tracker = PartTracker::new(100, &part_path);
        tracker.set_file_hash([0x44; 16]);
        tracker.set_file_name("example.bin");
        tracker.set_part_hashes(vec![[0x55; 16]]);
        tracker.fill_range(0, 25);
        tracker.fill_range(75, 100);
        tracker.save();

        let reloaded = PartTracker::new(100, &part_path);
        assert_eq!(reloaded.file_hash, [0x44; 16]);
        assert_eq!(reloaded.file_name, "example.bin");
        assert_eq!(reloaded.part_hashes(), &[[0x55; 16]]);
        assert_eq!(reloaded.gap_list(), &[(25, 75)]);

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// Byte offset of a uint32 tag's value, located by its raw name bytes.
    ///
    /// Deliberately works on the file rather than on a reloaded tracker: the
    /// whole point is that our writer and reader shared a compensating error, so
    /// only the bytes on disk can show it.
    fn met_uint32_value_at(met_bytes: &[u8], name: &[u8]) -> Option<usize> {
        let mut pattern = vec![TAGTYPE_UINT32];
        pattern.extend_from_slice(&(name.len() as u16).to_le_bytes());
        pattern.extend_from_slice(name);
        met_bytes
            .windows(pattern.len() + 4)
            .position(|w| w[..pattern.len()] == pattern[..])
            .map(|at| at + pattern.len())
    }

    fn met_uint32_tag(met_bytes: &[u8], name: &[u8]) -> Option<u32> {
        met_uint32_value_at(met_bytes, name).map(|at| {
            u32::from_le_bytes([
                met_bytes[at],
                met_bytes[at + 1],
                met_bytes[at + 2],
                met_bytes[at + 3],
            ])
        })
    }

    /// `FT_GAPEND` on disk is eMule's *exclusive* end — the first non-missing
    /// byte. eMule writes `gap.end + 1` from its inclusive representation
    /// (`PartFile.cpp:1384`) and subtracts it again on load (`:972`), so a value
    /// one too low makes eMule believe the last byte of every gap is already
    /// present. It never asks for those bytes, the covering part's MD4 can never
    /// match, and the part is re-fetched in full on every attempt.
    ///
    /// `save_and_reload_preserves_gap_state` cannot catch that, because our
    /// reader used to add the same byte back.
    #[test]
    fn gap_end_on_disk_is_emules_exclusive_end() {
        let part_path = temp_part_path("gap-end-wire");
        let met_path = part_path.with_extension("part.met");

        let mut tracker = PartTracker::new(100, &part_path);
        tracker.set_file_hash([0x44; 16]);
        tracker.set_part_hashes(vec![[0x55; 16]]);
        // Missing bytes are 25..=74, so eMule's inclusive end is 74 and the
        // value that belongs on the wire is 75.
        tracker.fill_range(0, 25);
        tracker.fill_range(75, 100);
        tracker.save();
        assert_eq!(tracker.gap_list(), &[(25, 75)]);

        let bytes = std::fs::read(&met_path).unwrap();
        assert_eq!(
            met_uint32_tag(&bytes, &[FT_GAPSTART, b'0']),
            Some(25),
            "gap start is the first missing byte"
        );
        assert_eq!(
            met_uint32_tag(&bytes, &[FT_GAPEND, b'0']),
            Some(75),
            "gap end must be the first non-missing byte, not the last missing one"
        );
        // And the marker has to be there, or our own loader will read these as
        // legacy inclusive ends and stretch every gap by a byte.
        assert_eq!(
            met_uint32_tag(&bytes, &[FT_EMBER_GAP_FORMAT]),
            Some(GAP_FORMAT_EXCLUSIVE_END)
        );

        let _ = std::fs::remove_file(&met_path);
    }

    /// A `.part.met` from a build that wrote inclusive gap ends carries no format
    /// marker, so its gaps must keep their original meaning. Reading them as
    /// exclusive would drop the last byte of each gap, and every affected part
    /// would then fail its hash and be downloaded again — on a part file that may
    /// already be many GB in.
    #[test]
    fn a_legacy_part_met_without_the_marker_keeps_its_inclusive_gap_ends() {
        let part_path = temp_part_path("gap-end-legacy");
        let met_path = part_path.with_extension("part.met");

        let mut tracker = PartTracker::new(100, &part_path);
        tracker.set_file_hash([0x44; 16]);
        tracker.set_part_hashes(vec![[0x55; 16]]);
        tracker.fill_range(0, 25);
        tracker.fill_range(75, 100);
        tracker.save();

        // Rewrite the file the way an older build would have: inclusive end, and
        // no format marker. Retagging in place keeps every other field intact.
        let mut bytes = std::fs::read(&met_path).unwrap();
        let end_at = met_uint32_value_at(&bytes, &[FT_GAPEND, b'0']).expect("gap end tag present");
        bytes[end_at..end_at + 4].copy_from_slice(&74u32.to_le_bytes());
        let marker_at =
            met_uint32_value_at(&bytes, &[FT_EMBER_GAP_FORMAT]).expect("marker present");
        // Neutralise the marker by renaming its tag rather than removing it, so
        // the declared tag count still matches and the truncation guard, which
        // would otherwise discard all resume data, stays quiet.
        bytes[marker_at - 1] = 0xEE;
        std::fs::write(&met_path, &bytes).unwrap();

        let reloaded = PartTracker::new(100, &part_path);
        assert_eq!(
            reloaded.gap_list(),
            &[(25, 75)],
            "an inclusive end of 74 still means bytes 25..75 are missing"
        );

        let _ = std::fs::remove_file(&met_path);
    }

    /// A crash inside `atomic_write`'s Windows replace-fallback leaves nothing
    /// at `.part.met` and the only copy parked under the fixed
    /// `.ember-replace-bak` name. Without a `recover_interrupted_replace` on the
    /// load path that absence reads as "first run": the tracker resets to 0%,
    /// and the next save overwrites the parked copy — silently discarding the
    /// progress and verified bitmap of a download that may be many GB in.
    #[test]
    fn load_recovers_a_part_met_parked_by_an_interrupted_replace() {
        let part_path = temp_part_path("interrupted-replace");
        let met_path = part_path.with_extension("part.met");

        let mut tracker = PartTracker::new(100, &part_path);
        tracker.set_file_hash([0x11; 16]);
        tracker.set_part_hashes(vec![[0x22; 16]]);
        tracker.fill_range(0, 70);
        tracker.save();
        assert_eq!(tracker.completed_bytes(), 70);

        // Reproduce the crash window: the destination has been moved aside and
        // the replacement never landed.
        let mut backup_name = met_path.file_name().unwrap().to_os_string();
        backup_name.push(".ember-replace-bak");
        let backup = met_path.with_file_name(backup_name);
        std::fs::rename(&met_path, &backup).unwrap();
        assert!(!met_path.exists());

        let recovered = PartTracker::new(100, &part_path);
        assert_eq!(
            recovered.completed_bytes(),
            70,
            "progress must be recovered from the parked .part.met, not reset to 0%"
        );
        assert_eq!(recovered.gap_list(), &[(70, 100)]);
        assert_eq!(recovered.file_hash, [0x11; 16]);
        assert!(met_path.exists(), "the parked copy should be restored in place");

        let _ = std::fs::remove_file(&met_path);
        let _ = std::fs::remove_file(&backup);
    }

    /// `OP_FILESTATUS` advertising must match the serve gate: every
    /// advertised part must pass `is_range_safe_to_serve` for the whole
    /// part. Previously the bitmap used `is_part_complete` alone, so a
    /// part that was fully received but not yet MD4-verified would be
    /// advertised as available, then every peer block request for it
    /// was silently rejected at the serve gate — producing the "upload
    /// appears frozen" UX. This test pins the invariant
    ///   advertise = (is_part_complete && is_part_verified)  => safe to serve
    /// for all the states a part tracker can be in mid-download.
    #[test]
    fn advertised_parts_are_always_safe_to_serve() {
        let part_path = temp_part_path("advertise-gate");
        // Three parts: part 0 = complete+verified, part 1 =
        // complete-but-unverified, part 2 = still has a gap.
        let file_size = PARTSIZE * 3;
        let mut tracker = PartTracker::new(file_size, &part_path);

        // Part 0: fill + mark verified.
        tracker.fill_range(0, PARTSIZE);
        tracker.set_part_verified(0);
        // Part 1: fill but do NOT verify.
        tracker.fill_range(PARTSIZE, 2 * PARTSIZE);
        // Part 2: only partially fill.
        tracker.fill_range(2 * PARTSIZE, 2 * PARTSIZE + 100);

        // Advertise predicate (what OP_FILESTATUS uses post-fix).
        let advertised = |p: usize| tracker.is_part_complete(p) && tracker.is_part_verified(p);
        assert!(advertised(0), "verified+complete part must advertise");
        assert!(
            !advertised(1),
            "complete-but-unverified part must NOT advertise"
        );
        assert!(!advertised(2), "incomplete part must NOT advertise");

        // Serve gate: every advertised part must be safe for its
        // entire byte range. This is what the invariant hinges on.
        for p in 0..3 {
            let (start, end) = tracker.part_range(p);
            if advertised(p) {
                assert!(
                    tracker.is_range_safe_to_serve(start, end),
                    "advertised part {p} must be safe to serve [{start}, {end})"
                );
            }
        }

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// The verified-part bitmap MUST survive the worker -> `.part.met` ->
    /// upload-handler round-trip. The download worker flips `set_part_verified`
    /// in memory and saves; the upload handler reads a *fresh* `PartTracker`
    /// from disk to decide what to advertise/serve. If the persisted bitmap
    /// didn't reload, every in-progress download would advertise zero
    /// serveable parts and partial-file seeding would silently never happen.
    #[test]
    fn verified_bitmap_survives_save_reload() {
        let part_path = temp_part_path("verified-roundtrip");
        let file_size = PARTSIZE * 3 + 123; // 4 parts: 3 full + a short tail
        let mut tracker = PartTracker::new(file_size, &part_path);
        let (file_hash, part_hashes) = unique_test_hashset(file_size);
        tracker.set_file_hash(file_hash);
        tracker.set_part_hashes(part_hashes);
        tracker.set_file_name("seed.bin");

        // Part 0: complete + verified. Part 1: complete but NOT verified.
        // Part 2: complete + verified. Part 3: left incomplete.
        tracker.fill_range(0, PARTSIZE);
        tracker.set_part_verified(0);
        tracker.fill_range(PARTSIZE, 2 * PARTSIZE);
        tracker.fill_range(2 * PARTSIZE, 3 * PARTSIZE);
        tracker.set_part_verified(2);
        tracker.save();

        let reloaded = PartTracker::new(file_size, &part_path);
        let serveable = reloaded.serveable_parts();
        assert_eq!(serveable.len(), 4);
        assert!(
            serveable[0],
            "verified+complete part 0 must reload as serveable"
        );
        assert!(
            !serveable[1],
            "complete-but-unverified part 1 must NOT be serveable after reload"
        );
        assert!(
            serveable[2],
            "verified+complete part 2 must reload as serveable"
        );
        assert!(!serveable[3], "incomplete part 3 must NOT be serveable");

        // Advertised (serveable) parts must stay within the serve gate.
        for (p, &is_serveable) in serveable.iter().enumerate().take(4) {
            let (s, e) = reloaded.part_range(p);
            if is_serveable {
                assert!(
                    reloaded.is_range_safe_to_serve(s, e),
                    "serveable part {p} must be safe to serve after reload"
                );
            }
        }

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    fn unique_test_hash() -> [u8; 16] {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut hash = [0u8; 16];
        hash[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        hash[8..12].copy_from_slice(&std::process::id().to_le_bytes());
        hash[12..].copy_from_slice(&[0xE5, 0x7A, 0x1E, 0xD0]);
        hash
    }

    /// A file hash no other test uses, and one MD4 per part that comes to it,
    /// for a `file_size` of two parts or more.
    fn unique_test_hashset(file_size: u64) -> ([u8; 16], Vec<[u8; 16]>) {
        use digest::Digest;
        let parts: Vec<[u8; 16]> =
            (0..file_size.div_ceil(PARTSIZE)).map(|_| unique_test_hash()).collect();
        let stored = super::super::hash::ed2k_known_met_hashset(&parts, file_size);
        let file_hash = md4::Md4::digest(stored.concat()).into();
        (file_hash, parts)
    }

    /// Verified bits are Ember's word that a part matched its hash. A sidecar
    /// with no hashset, or one that does not come to the file's hash, has
    /// nothing to give that word on.
    #[test]
    fn verified_bits_need_a_hashset_that_comes_to_the_file_hash() {
        let file_size = PARTSIZE * 3;
        let (file_hash, part_hashes) = unique_test_hashset(file_size);
        let mut forged = part_hashes.clone();
        forged[2] = [0x66; 16];
        for (label, hashes, kept) in [
            ("bits-genuine", part_hashes, true),
            ("bits-forged", forged, false),
            ("bits-none", Vec::new(), false),
        ] {
            let part_path = temp_part_path(label);
            let mut tracker = PartTracker::new(file_size, &part_path);
            tracker.set_file_hash(file_hash);
            tracker.set_part_hashes(hashes);
            tracker.fill_range(0, PARTSIZE);
            tracker.set_part_verified(0);
            tracker.save();

            let reloaded = PartTracker::new_with_identity(file_size, &part_path, file_hash);
            assert!(reloaded.is_part_complete(0), "{label}: the bytes stay");
            assert_eq!(reloaded.is_part_verified(0), kept, "{label}");
            let _ = std::fs::remove_file(part_path.with_extension("part.met"));
        }
    }

    #[test]
    fn an_imported_part_met_loses_its_verified_marks_and_nothing_else() {
        let (part_path, tracker) = saved_two_verified_parts("strip-marks");
        let met_path = part_path.with_extension("part.met");
        let marked = std::fs::read(&met_path).unwrap();
        let stripped = without_verified_marks(&marked).unwrap().expect("it has marks");
        assert!(stripped.len() < marked.len());
        assert!(without_verified_marks(&stripped).unwrap().is_none());

        std::fs::write(&met_path, &stripped).unwrap();
        let reloaded = PartTracker::new(tracker.file_size, &part_path);
        assert_eq!(reloaded.verified_parts(), vec![false; 3]);
        assert_eq!(reloaded.gap_list(), tracker.gap_list());
        assert_eq!(reloaded.part_hashes(), tracker.part_hashes());
        assert!(without_verified_marks(&[]).is_err());
        let _ = std::fs::remove_file(&met_path);
    }

    #[test]
    fn coalescing_reopens_the_shortest_runs_at_once() {
        // Runs between the gaps: 5, 1, 9, 1.
        let gaps = vec![(0, 10), (15, 20), (21, 30), (39, 40), (41, 50)];
        assert_eq!(coalesce_gaps(gaps.clone(), 5), gaps);
        assert_eq!(coalesce_gaps(gaps.clone(), 4), vec![(0, 10), (15, 30), (39, 40), (41, 50)]);
        assert_eq!(coalesce_gaps(gaps.clone(), 3), vec![(0, 10), (15, 30), (39, 50)]);
        assert_eq!(coalesce_gaps(gaps.clone(), 2), vec![(0, 30), (39, 50)]);
        assert_eq!(coalesce_gaps(gaps, 1), vec![(0, 50)]);
    }

    /// A sidecar from elsewhere may hold more gaps than Ember keeps. They are
    /// brought under the cap as it loads, never by claiming a missing byte.
    #[test]
    fn a_part_met_with_too_many_gaps_loads_under_the_cap() {
        let part_path = temp_part_path("many-gaps");
        let count = 3 * MAX_GAP_ENTRIES as u64;
        let file_size = 4 * count;
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.gaps = (0..count).map(|i| (4 * i, 4 * i + 2)).collect();
        let missing = tracker.gaps.clone();
        tracker.save();

        let reloaded = PartTracker::new(file_size, &part_path);
        assert_eq!(reloaded.gap_list().len(), MAX_GAP_ENTRIES);
        assert!(reloaded.gap_list().windows(2).all(|pair| pair[0].1 < pair[1].0));
        let mut held = reloaded.gap_list().iter();
        let mut current = held.next().unwrap();
        for (start, end) in missing {
            while current.1 < end {
                current = held.next().expect("every missing range is still a gap");
            }
            assert!(current.0 <= start, "{start}..{end} was lost");
        }
        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// Two verified, complete parts (plus a missing third, since a sidecar
    /// with no gaps reloads as an unverified completion candidate) saved to
    /// disk, returned with the live tracker still holding that state.
    fn saved_two_verified_parts(name: &str) -> (PathBuf, PartTracker) {
        let part_path = temp_part_path(name);
        let file_size = PARTSIZE * 3;
        let mut tracker = PartTracker::new(file_size, &part_path);
        let (file_hash, part_hashes) = unique_test_hashset(file_size);
        tracker.set_file_hash(file_hash);
        tracker.set_part_hashes(part_hashes);
        tracker.fill_range(0, 2 * PARTSIZE);
        tracker.set_part_verified(0);
        tracker.set_part_verified(1);
        tracker.save();
        (part_path, tracker)
    }

    /// The download worker clears a verified bit under its lock and persists
    /// it later (or not at all). A reader that re-parses the sidecar in
    /// between must not get the withdrawn part back as serveable.
    #[test]
    fn stale_part_met_does_not_resurrect_an_invalidated_part() {
        let (part_path, mut live) = saved_two_verified_parts("stale-invalidate");
        live.invalidate_range(100, 200);

        let reread = PartTracker::new(live.file_size, &part_path);
        assert!(!reread.is_part_verified(0), "withdrawn part must stay unverified");
        assert!(!reread.is_range_safe_to_serve(0, PARTSIZE));
        assert!(reread.is_part_verified(1), "untouched part keeps its bit");

        // Re-verifying the part in memory lifts the override even though the
        // sidecar has not been rewritten since.
        live.fill_range(100, 200);
        live.set_part_verified(0);
        let reread = PartTracker::new(live.file_size, &part_path);
        assert!(reread.is_part_verified(0));

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// Upload sessions reach the sidecar through a resolved path that need not
    /// match the worker's spelling; the hash stored inside still identifies it.
    #[test]
    fn invalidation_is_found_by_file_hash_under_another_path() {
        let (part_path, mut live) = saved_two_verified_parts("stale-by-hash");
        let other_part = temp_part_path("stale-by-hash-alias");
        std::fs::copy(
            part_path.with_extension("part.met"),
            other_part.with_extension("part.met"),
        )
        .unwrap();
        live.mark_incomplete(1);

        let reread = PartTracker::new(live.file_size, &other_part);
        assert!(reread.is_part_verified(0));
        assert!(!reread.is_part_verified(1));

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
        let _ = std::fs::remove_file(other_part.with_extension("part.met"));
    }

    /// A long-lived snapshot parsed before the clear catches up without a
    /// re-read once it applies the pending set.
    #[test]
    fn cached_snapshot_picks_up_pending_invalidations_without_reparse() {
        let (part_path, mut live) = saved_two_verified_parts("stale-cached");
        let mut cached = PartTracker::new(live.file_size, &part_path);
        assert!(cached.is_part_verified(0) && cached.is_part_verified(1));

        let epoch = verification_epoch();
        live.clear_part_hashes_and_verified();
        assert_ne!(verification_epoch(), epoch);
        assert!(cached.is_part_verified(0), "snapshot is stale until applied");
        cached.apply_pending_invalidations();
        assert!(!cached.is_part_verified(0));
        assert!(!cached.is_part_verified(1));

        // Completion clears the record so a later download of the same file
        // does not inherit it.
        live.mark_file_hash_verified();
        let reread = PartTracker::new(live.file_size, &part_path);
        assert!(reread.is_part_verified(0) && reread.is_part_verified(1));

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// A part whose MD4 has just failed still has every byte on disk, so the
    /// file looks byte-complete for the whole of the source's AICH recovery
    /// round-trip. The parent must not read that as "finished" and abort the
    /// source that is mid-repair, so the abort decision asks whether the
    /// tracker is *settled* rather than merely gap-free.
    #[test]
    fn a_part_still_claimed_by_a_source_is_not_settled() {
        let part_path = temp_part_path("settled");
        let file_size = PARTSIZE * 2;
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.fill_range(0, file_size);

        // The source that filled the last part is still holding it while it
        // hashes and then waits on AICH.
        tracker.claim_in_progress(1);
        assert!(
            tracker.all_complete(),
            "every byte is present — that is what makes this the trap"
        );
        assert!(
            !tracker.all_complete_and_settled(),
            "a part under an outstanding claim must not count as finished"
        );

        tracker.release_in_progress(1);
        assert!(
            tracker.all_complete_and_settled(),
            "once the claim is released the file really is done"
        );

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    #[test]
    fn progress_bytes_caps_below_100_when_gaps_empty_but_unverified() {
        let part_path = temp_part_path("progress_cap");
        let file_size = PARTSIZE * 2;
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.fill_range(0, file_size);
        assert!(tracker.all_complete());
        assert_eq!(tracker.completed_bytes(), file_size);
        assert_eq!(
            tracker.progress_bytes(),
            file_size.saturating_sub(1),
            "UI must not show 100% before any part MD4"
        );
        tracker.set_part_verified(0);
        tracker.set_part_verified(1);
        assert_eq!(tracker.progress_bytes(), file_size);
        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// All bytes on disk but only some parts MD4-verified (the source that
    /// would verify the last part disconnected first) must not rewind the
    /// bar to `verified_bytes()` — that dropped the reported figure by a
    /// whole part right at the end of the download.
    #[test]
    fn progress_bytes_does_not_regress_when_only_some_parts_verified() {
        let part_path = temp_part_path("progress_no_regress");
        let file_size = PARTSIZE * 3;
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.fill_range(0, file_size);
        let all_filled = tracker.progress_bytes();
        tracker.set_part_verified(0);
        tracker.set_part_verified(1);
        assert_eq!(
            tracker.progress_bytes(),
            file_size.saturating_sub(1),
            "progress must hold just short of complete while part 2 awaits MD4"
        );
        assert!(
            tracker.progress_bytes() >= all_filled,
            "progress must never move backwards"
        );
        tracker.mark_file_hash_verified();
        assert_eq!(tracker.progress_bytes(), file_size);
        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// `completed_parts` / `serveable_parts` walk the sorted gap list with a
    /// single forward cursor instead of rescanning it per part. Pin the result
    /// against the naive per-part overlap scan across the shapes a cursor can
    /// get wrong: no gaps, one gap spanning every part, gaps landing exactly on
    /// part boundaries, single-byte gaps either side of a boundary, many small
    /// gaps inside one part, and a short final part.
    #[test]
    fn completed_parts_matches_naive_scan() {
        fn naive(tracker: &PartTracker) -> Vec<bool> {
            (0..tracker.part_count)
                .map(|i| {
                    let (start, end) = tracker.part_range(i);
                    !tracker
                        .gap_list()
                        .iter()
                        .any(|&(gs, ge)| gs < end && ge > start)
                })
                .collect()
        }

        let part_path = temp_part_path("completed-parts-scan");
        // Four full parts plus a 123-byte tail.
        let file_size = PARTSIZE * 4 + 123;
        let mut tracker = PartTracker::new(file_size, &part_path);
        assert_eq!(tracker.part_count, 5);

        assert_eq!(tracker.completed_parts(), naive(&tracker));
        assert!(tracker.completed_parts().iter().all(|&done| !done));

        tracker.fill_range(0, file_size);
        assert_eq!(tracker.completed_parts(), naive(&tracker));
        assert!(tracker.completed_parts().iter().all(|&done| done));

        tracker.mark_incomplete(1);
        tracker.mark_incomplete(3);
        assert_eq!(tracker.completed_parts(), naive(&tracker));
        assert_eq!(
            tracker.completed_parts(),
            vec![true, false, true, false, true]
        );

        // The one-byte gaps merge into their neighbour, so parts 0 and 2 lose
        // exactly one byte each — the cursor must not skip a gap that begins
        // where the previous part ended.
        tracker.invalidate_range(4 * PARTSIZE, file_size);
        tracker.invalidate_range(PARTSIZE - 1, PARTSIZE);
        tracker.invalidate_range(2 * PARTSIZE, 2 * PARTSIZE + 1);
        assert_eq!(tracker.completed_parts(), naive(&tracker));
        assert!(tracker.completed_parts().iter().all(|&done| !done));

        tracker.fill_range(0, file_size);
        for i in 0..64u64 {
            let at = 2 * PARTSIZE + i * 1024;
            tracker.invalidate_range(at, at + 16);
        }
        assert_eq!(tracker.gap_list().len(), 64);
        assert_eq!(tracker.completed_parts(), naive(&tracker));
        assert_eq!(
            tracker.completed_parts(),
            vec![true, true, false, true, true]
        );

        tracker.set_part_verified(0);
        tracker.set_part_verified(2);
        tracker.set_part_verified(4);
        let expected: Vec<bool> = naive(&tracker)
            .into_iter()
            .enumerate()
            .map(|(i, complete)| complete && tracker.is_part_verified(i))
            .collect();
        assert_eq!(tracker.serveable_parts(), expected);
        assert_eq!(
            tracker.serveable_parts(),
            vec![true, false, false, false, true]
        );

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// A `.part.met` belonging to a different file must not be adopted: its gap
    /// list would claim bytes this download never received and its part hashes
    /// would fail every part. The caller's `set_file_hash` overwrites the
    /// stored hash, so the expected hash has to be bound at load time.
    #[test]
    fn part_met_from_another_file_is_rejected() {
        let part_path = temp_part_path("identity");
        let file_size = PARTSIZE * 2 + 5;
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.set_file_hash([0xAA; 16]);
        tracker.set_part_hashes(vec![[0x11; 16], [0x22; 16], [0x33; 16]]);
        tracker.fill_range(0, PARTSIZE);
        tracker.save();

        let same = PartTracker::new_with_identity(file_size, &part_path, [0xAA; 16]);
        assert_eq!(same.gap_list(), &[(PARTSIZE, file_size)]);
        assert_eq!(same.part_hashes().len(), 3);

        let other = PartTracker::new_with_identity(file_size, &part_path, [0xBB; 16]);
        assert_eq!(other.file_hash, [0xBB; 16]);
        assert_eq!(other.gap_list(), &[(0, file_size)]);
        assert!(other.part_hashes().is_empty());

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// A stored hashset whose length disagrees with the part count implied by
    /// the file size cannot be indexed by part, so the sidecar is rejected
    /// instead of leaving the parts past its end permanently unverifiable.
    #[test]
    fn part_met_with_wrong_hash_count_is_rejected() {
        let part_path = temp_part_path("hash-count");
        let file_size = PARTSIZE * 3;
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.set_file_hash([0xCD; 16]);
        tracker.set_part_hashes(vec![[0x11; 16], [0x22; 16]]);
        tracker.fill_range(0, PARTSIZE);
        tracker.save();

        let reloaded = PartTracker::new_with_identity(file_size, &part_path, [0xCD; 16]);
        assert_eq!(reloaded.gap_list(), &[(0, file_size)]);
        assert!(reloaded.part_hashes().is_empty());

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// eMule stores one extra `MD4("")` for a file that is an exact multiple of
    /// PARTSIZE. That `known.met` form has to survive a load as the on-wire
    /// hashset, because `verify_hashset` accepts only one MD4 per part and the
    /// resume path clears every verified flag when it rejects a set.
    #[test]
    fn part_met_known_met_hash_count_is_normalised_to_the_wire_form() {
        let part_path = temp_part_path("known-met-sentinel");
        let file_size = PARTSIZE * 2;
        let wire_count = super::super::messages::ed2k_part_count_for_size(file_size);
        let known_met_count = super::super::hash::ed2k_known_met_part_hash_count(file_size);
        assert_eq!(
            known_met_count,
            wire_count + 1,
            "fixture must exercise the sentinel"
        );

        use digest::Digest;
        let empty: [u8; 16] = md4::Md4::digest([]).into();
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.set_file_hash([0xEE; 16]);
        tracker.set_part_hashes(vec![[0x11; 16], [0x22; 16], empty]);
        assert_eq!(tracker.part_hashes(), &[[0x11; 16], [0x22; 16]], "held one per part");
        tracker.fill_range(0, PARTSIZE);
        tracker.save();

        let reloaded = PartTracker::new_with_identity(file_size, &part_path, [0xEE; 16]);
        // Accepted, not reset: the gaps survive and the sentinel is gone.
        assert_eq!(reloaded.gap_list(), &[(PARTSIZE, file_size)]);
        assert_eq!(reloaded.part_hashes().len(), wire_count);
        assert_eq!(reloaded.part_hashes(), &[[0x11; 16], [0x22; 16]]);

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// An extra entry that is not `MD4("")` is not eMule's form: it is kept,
    /// so `verify_hashset` refuses the set instead of the load hiding it.
    #[test]
    fn part_met_extra_hash_that_is_not_the_sentinel_is_kept_for_verification() {
        let part_path = temp_part_path("bogus-sentinel");
        let file_size = PARTSIZE * 2;
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.set_file_hash([0xEF; 16]);
        tracker.set_part_hashes(vec![[0x11; 16], [0x22; 16], [0x00; 16]]);
        tracker.fill_range(0, PARTSIZE);
        tracker.save();

        let reloaded = PartTracker::new_with_identity(file_size, &part_path, [0xEF; 16]);
        assert_eq!(reloaded.part_hashes(), &[[0x11; 16], [0x22; 16], [0x00; 16]]);
        assert!(!super::super::transfer::verify_hashset(
            &[0xEF; 16],
            reloaded.part_hashes(),
            file_size
        ));

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }

    /// The hashset count and hashes as written, from the standard header.
    fn stored_hashset(met: &[u8]) -> Vec<[u8; 16]> {
        let count = u16::from_le_bytes([met[21], met[22]]) as usize;
        (0..count)
            .map(|i| met[23 + i * 16..39 + i * 16].try_into().unwrap())
            .collect()
    }

    /// eMule stores `GetED2KPartHashCount` hashes — for an exact multiple of
    /// PARTSIZE, one per part plus `MD4("")` — and discards a `.part.met` set
    /// of any other length. Ember wrote one per part, so eMule resuming one of
    /// its files threw the hashset away. Both writers emit eMule's count, and
    /// the in-memory set Ember reloads stays one per part.
    #[test]
    fn part_met_hashset_round_trips_in_emule_count() {
        use digest::Digest;
        let empty: [u8; 16] = md4::Md4::digest([]).into();
        for (label, file_size, parts, written) in [
            ("one-exact", PARTSIZE, 1usize, 2usize),
            ("two-exact", PARTSIZE * 2, 2, 3),
            ("not-multiple", PARTSIZE * 2 + 5, 3, 3),
        ] {
            let hashes: Vec<[u8; 16]> = (0..parts).map(|i| [i as u8 + 1; 16]).collect();
            let mut expected_on_disk = hashes.clone();
            if written > parts {
                expected_on_disk.push(empty);
            }
            let part_path = temp_part_path(label);
            let met_path = part_path.with_extension("part.met");
            let mut tracker = PartTracker::new(file_size, &part_path);
            tracker.set_file_hash([0x5A; 16]);
            tracker.set_part_hashes(hashes.clone());
            tracker.fill_range(0, 100);

            let on_disk = || stored_hashset(&std::fs::read(&met_path).unwrap());
            tracker.save();
            assert_eq!(on_disk(), expected_on_disk, "{label}");
            tracker.snapshot_for_save().write_to_disk().unwrap();
            assert_eq!(on_disk(), expected_on_disk, "{label}");

            let reloaded = PartTracker::new_with_identity(file_size, &part_path, [0x5A; 16]);
            assert_eq!(reloaded.part_hashes(), hashes.as_slice(), "{label}");
            assert_eq!(reloaded.gap_list(), &[(100, file_size)], "{label}");
            let _ = std::fs::remove_file(&met_path);
        }
    }

    /// Files older builds wrote carry one hash per part even for an exact
    /// multiple of PARTSIZE, and must keep loading.
    #[test]
    fn part_met_written_with_one_hash_per_part_still_loads() {
        let part_path = temp_part_path("legacy-count");
        let met_path = part_path.with_extension("part.met");
        let file_size = PARTSIZE * 2;
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.set_file_hash([0x6B; 16]);
        tracker.set_part_hashes(vec![[0x11; 16], [0x22; 16]]);
        tracker.fill_range(0, PARTSIZE);
        tracker.save();

        let current = std::fs::read(&met_path).unwrap();
        assert_eq!(u16::from_le_bytes([current[21], current[22]]), 3);
        let mut legacy = current[..21].to_vec();
        legacy.extend_from_slice(&2u16.to_le_bytes());
        legacy.extend_from_slice(&current[23..23 + 32]);
        legacy.extend_from_slice(&current[23 + 48..]);
        std::fs::write(&met_path, &legacy).unwrap();

        let reloaded = PartTracker::new_with_identity(file_size, &part_path, [0x6B; 16]);
        assert_eq!(reloaded.part_hashes(), &[[0x11; 16], [0x22; 16]]);
        assert_eq!(reloaded.gap_list(), &[(PARTSIZE, file_size)]);
        let _ = std::fs::remove_file(&met_path);
    }

    /// eDonkey's "new old" `.part.met`, which eMule recognises by `00 00 02 01`
    /// at byte 24: the date sits at byte 2, the hash at 6, and no hashset
    /// follows. Read with the standard layout, its date became half the hash.
    #[test]
    fn edonkey_new_old_part_met_is_read_with_its_own_layout() {
        let file_size = PARTSIZE + 1000;
        let hash = [0x7C; 16];
        let mut met = vec![PARTFILE_VERSION, 0x00];
        met.extend_from_slice(&0x6512_3456u32.to_le_bytes()); // date
        met.extend_from_slice(&hash);
        met.extend_from_slice(&4u32.to_le_bytes());
        write_string_tag(&mut met, FT_FILENAME, "old.avi").unwrap();
        write_uint32_tag(&mut met, FT_FILESIZE, file_size as u32).unwrap();
        write_gap_tag(&mut met, FT_GAPSTART, 0, 500, false).unwrap();
        write_gap_tag(&mut met, FT_GAPEND, 0, file_size as u32 as u64, false).unwrap();
        assert_eq!(&met[24..28], &[0, 0, 2, 1], "fixture must carry eMule's marker");

        let summary = summarize_part_met(&met).unwrap();
        assert_eq!(summary.file_hash, hash);
        assert_eq!(summary.file_name, "old.avi");

        let part_path = temp_part_path("edonkey-new-old");
        let met_path = part_path.with_extension("part.met");
        std::fs::write(&met_path, &met).unwrap();
        let tracker = PartTracker::new_with_identity(file_size, &part_path, hash);
        assert_eq!(tracker.gap_list(), &[(500, file_size)]);
        assert!(tracker.part_hashes().is_empty());
        let _ = std::fs::remove_file(&met_path);
    }

    /// The eDonkey split format keeps its data in numbered files, so the single
    /// `.part` holds nothing it describes. Its header used to be parsed as the
    /// standard layout; it is refused instead.
    #[test]
    fn split_format_part_met_is_refused() {
        let file_size = PARTSIZE * 2;
        let part_path = temp_part_path("split-format");
        let met_path = part_path.with_extension("part.met");
        let mut tracker = PartTracker::new(file_size, &part_path);
        tracker.set_file_hash([0x8D; 16]);
        tracker.set_file_name("split.avi");
        tracker.fill_range(0, PARTSIZE);
        tracker.save();
        let mut met = std::fs::read(&met_path).unwrap();
        met[0] = PARTFILE_SPLITTED_VERSION;
        std::fs::write(&met_path, &met).unwrap();

        assert!(summarize_part_met(&met).is_err());
        let reloaded = PartTracker::new_with_identity(file_size, &part_path, [0x8D; 16]);
        assert_eq!(reloaded.gap_list(), &[(0, file_size)]);
        let _ = std::fs::remove_file(&met_path);
    }

    /// Bytes past EOF can never arrive, so a gap there would hold the file
    /// incomplete forever; and the range check that clears verified flags used
    /// to skip a range ending past EOF entirely.
    #[test]
    fn invalidating_past_eof_is_clamped_to_the_file() {
        let file_size = PARTSIZE + 100;
        let mut tracker = PartTracker::new_empty(file_size, &temp_part_path("clamp"));
        tracker.fill_range(0, file_size);
        tracker.mark_file_hash_verified();

        tracker.invalidate_range(PARTSIZE - 10, file_size + 1000);
        assert_eq!(tracker.gap_list(), &[(PARTSIZE - 10, file_size)]);
        assert_eq!(tracker.verified_parts(), vec![false, false]);

        tracker.fill_range(PARTSIZE - 10, file_size);
        assert!(tracker.all_complete());
        tracker.mark_incomplete(5);
        assert!(tracker.all_complete(), "a part past EOF opens no gap");
    }

    /// Past `MAX_GAP_ENTRIES`, `fill_range` re-opens filled runs to merge gaps.
    /// Its return value is credited to progress, so it has to be net of that.
    #[test]
    fn fill_range_credit_is_net_of_gap_coalescing() {
        let file_size = 4 * MAX_GAP_ENTRIES as u64;
        let mut tracker = PartTracker::new_empty(file_size, &temp_part_path("coalesce"));
        let tail = 2 * MAX_GAP_ENTRIES as u64;
        tracker.gaps = (0..MAX_GAP_ENTRIES as u64 - 1)
            .map(|i| (2 * i, 2 * i + 1))
            .chain(std::iter::once((tail, file_size)))
            .collect();
        let before = tracker.remaining_gap_bytes();

        let credited = tracker.fill_range(tail + 10, tail + 11);
        assert!(tracker.gaps.len() <= MAX_GAP_ENTRIES);
        assert_eq!(credited, before - tracker.remaining_gap_bytes());
        assert_eq!(credited, 0, "the one byte filled was paid for by one reopened");
    }

    /// Cancel deletes `.part.met` while a `spawn_blocking` save may still be
    /// running. Without a path-level tombstone that save recreates the sidecar
    /// after cleanup, which is the lingering `.part.met` after cancel.
    #[test]
    fn suppress_met_saves_drops_a_queued_snapshot() {
        let part_path = temp_part_path("cancel-tombstone");
        let met_path = part_path.with_extension("part.met");
        let mut tracker = PartTracker::new(100, &part_path);
        tracker.set_file_hash([0xAB; 16]);
        tracker.fill_range(0, 40);
        let snap = tracker.snapshot_for_save();
        assert!(!met_path.exists());

        suppress_met_saves(&met_path);
        snap.write_to_disk().unwrap();
        tracker.save();
        assert!(
            !met_path.exists(),
            "a cancelled download must not recreate .part.met after suppress"
        );

        let _ = std::fs::remove_file(&met_path);
    }

    /// The part count used to be `((file_size + PARTSIZE - 1) / PARTSIZE)`,
    /// which panics under the release profile's `overflow-checks` for any size
    /// within one part of `u64::MAX`, and for a merely absurd size produced a
    /// count whose per-part vectors cannot be allocated. Neither input is
    /// theoretical: `.part.met` restore and the archive-recovery verification
    /// path both build a tracker straight from a stored size without passing
    /// `ed2k_download_limits`, so one truncated or hostile sidecar record is
    /// enough. Such a size has to fail closed — nothing selectable to download,
    /// nothing serveable, and no claim of progress — rather than crash.
    #[test]
    fn an_unrepresentable_file_size_is_refused_instead_of_panicking() {
        let part_path = temp_part_path("oversize");
        for file_size in [
            u64::MAX,
            u64::MAX - PARTSIZE / 2,
            1u64 << 60,
            super::super::messages::ED2K_MAX_FILE_SIZE_BYTES + 1,
        ] {
            let tracker = PartTracker::new(file_size, &part_path);
            assert_eq!(tracker.part_count, 0, "size {file_size}");
            assert_eq!(tracker.gap_list(), &[(0, file_size)], "size {file_size}");
            assert!(!tracker.all_complete(), "size {file_size}");
            assert_eq!(tracker.completed_bytes(), 0, "size {file_size}");
            assert!(tracker.completed_parts().is_empty(), "size {file_size}");
            assert!(tracker.serveable_parts().is_empty(), "size {file_size}");
            assert!(
                !tracker.is_range_safe_to_serve(0, PARTSIZE),
                "size {file_size}"
            );
            assert_eq!(
                PartTracker::new_empty(file_size, &part_path).part_count,
                0,
                "size {file_size}"
            );
        }

        // The largest size that IS representable keeps every one of its parts —
        // the rejection must not creep down into files the app will really take.
        let max = super::super::messages::ED2K_MAX_FILE_SIZE_BYTES;
        assert_eq!(
            PartTracker::new_empty(max, &part_path).part_count,
            super::super::messages::ed2k_part_count_for_size(max)
        );

        let _ = std::fs::remove_file(part_path.with_extension("part.met"));
    }
}
