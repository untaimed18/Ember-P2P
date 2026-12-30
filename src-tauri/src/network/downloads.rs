//! Download bookkeeping: pending-download retries, status writes, disk
//! checks, and starting a download from already-known sources.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;

/// How often the retry sweep revisits a download still waiting for its first
/// source. What it sends has its own floor — each server's UDP ask, each LowID
/// callback, each known source's reask, and the KAD search
/// ([`kad_source_search_interval`]) — so this only bounds how soon a newly
/// due one is noticed.
pub(super) fn pending_download_retry_interval(search_count: u32) -> i64 {
    match search_count {
        0 => 0,
        1 => 5,
        2 => 10,
        3..=5 => 20,
        6..=10 => 60,
        11..=20 => 180,
        _ => 300,
    }
}

/// Install a fresh [`TransferControl`] for `transfer_id`, cancelling whatever
/// control was registered before it.
///
/// The cancel is load-bearing, not hygiene. A worker's per-source tasks are
/// detached `tokio::spawn`s that stop only when their control is cancelled, so
/// aborting the worker's own `JoinHandle` never reaches them. Overwriting the
/// registration without cancelling left the previous generation's children
/// running against an orphaned control that no later Stop, Pause or disconnect
/// could reach, still holding their sockets and part-writer reservations. The
/// IPC path has done this since `start_promoted_downloads`; these network-loop
/// respawn sites had not, and a following `StartDownload` cannot compensate —
/// its guard compares `get_control` against the control it was handed with
/// `Arc::ptr_eq`, which now matches, so it skips the cancel itself.
pub(super) async fn reregister_transfer_control(
    transfer_manager: &Arc<RwLock<TransferManager>>,
    transfer_id: &str,
) -> Arc<TransferControl> {
    let control = TransferControl::new();
    let mut mgr = transfer_manager.write().await;
    if let Some(old) = mgr.get_control(transfer_id) {
        old.cancel();
    }
    mgr.register_control(transfer_id, control.clone());
    control
}

pub(super) fn insert_pending_download_bounded(
    pending: &mut HashMap<String, PendingDownload>,
    transfer_id: String,
    download: PendingDownload,
) -> bool {
    // A start or discovery sent before the row got a new control arrives late:
    // its cancelled entry must not replace the one that is running the search.
    if download.control.is_cancelled()
        && pending.get(&transfer_id).is_some_and(|current| !current.control.is_cancelled())
    {
        return false;
    }
    if pending.contains_key(&transfer_id)
        || pending.len() < crate::commands::transfers::MAX_PENDING_DOWNLOADS
    {
        pending.insert(transfer_id, download);
        true
    } else {
        warn!(
            "Refusing pending-download map insertion at cap {}",
            crate::commands::transfers::MAX_PENDING_DOWNLOADS
        );
        false
    }
}

pub(super) fn shutdown_phase_deadline(
    global: tokio::time::Instant,
    phase_max: std::time::Duration,
) -> tokio::time::Instant {
    std::cmp::min(global, tokio::time::Instant::now() + phase_max)
}

/// eMule `KADEMLIAREASKTIME` (`Opcodes.h`, `HR2MS(1)`).
const KADEMLIAREASKTIME_SECS: u64 = 3600;
/// eMule stops counting `m_TotalSearchesKad` at 7, which caps the wait.
const KAD_SOURCE_SEARCH_MAX_COUNT: u32 = 7;

/// Wait after a file's `search_count`th KAD source search before the next.
///
/// eMule's `CPartFile::Process` searches a file whose `m_LastSearchTimeKad`
/// has passed — at once for a new file, whose stamp is zero — then sets it to
/// `now + KADEMLIAREASKTIME * m_TotalSearchesKad`: one hour after the first
/// search, two after the second, up to seven. It keeps that clock whether or
/// not the file has sources yet, so a download that starts or stalls does not
/// restart it.
pub(super) fn kad_source_search_interval(search_count: u32) -> std::time::Duration {
    std::time::Duration::from_secs(
        KADEMLIAREASKTIME_SECS * u64::from(search_count.min(KAD_SOURCE_SEARCH_MAX_COUNT)),
    )
}

/// eMule `KADEMLIATOTALFILE` (`Opcodes.h`): file source searches Kad runs at
/// once.
pub(super) const KADEMLIATOTALFILE: usize = 5;

/// Download source searches still walking.
fn running_kad_file_source_searches(state: &NetworkState) -> usize {
    state
        .download_source_searches
        .keys()
        .filter(|sid| state.search_manager.get(sid).is_some_and(|s| !s.completed))
        .count()
}

/// Whether a file's KAD source search may start: none of its own is still
/// running (eMule's `GetKadFileSearchID()` check), fewer than
/// [`KADEMLIATOTALFILE`] are running for any file, and its clock in
/// `active_kad_search_state` has run out. Every path that starts one asks
/// this, so a resume, a promotion or the Find Sources button cannot restart
/// the backoff or follow a search a minute after the last. A file turned away
/// by the concurrency limit keeps its clock and is asked again next sweep.
pub(super) fn kad_source_search_may_start(
    state: &NetworkState,
    tid: &str,
    now: std::time::Instant,
) -> bool {
    // A tick of slack, so a check landing just short of the interval on the
    // periodic sweep does not wait a whole extra sweep.
    const SLACK: std::time::Duration = std::time::Duration::from_secs(1);
    !super::feed_direct::holds(tid)
        && !state.download_source_searches.values().any(|(t, _)| t == tid)
        && state.active_kad_search_state.get(tid).is_none_or(|&(at, count)| {
            now.saturating_duration_since(at) + SLACK >= kad_source_search_interval(count)
        })
        && running_kad_file_source_searches(state) < KADEMLIATOTALFILE
}

/// Take back the stamp [`note_kad_source_search`] made for a search that was
/// evicted before it finished, so the file is due again at once rather than
/// waiting out an interval for a search it never got.
pub(super) fn undo_kad_source_search(
    clocks: &mut HashMap<String, (std::time::Instant, u32)>,
    tid: &str,
    now: std::time::Instant,
) {
    let Some(&(_, count)) = clocks.get(tid) else {
        return;
    };
    let prior = count.saturating_sub(1);
    match now.checked_sub(kad_source_search_interval(prior)) {
        Some(at) if prior > 0 => {
            clocks.insert(tid.to_string(), (at, prior));
        }
        _ => {
            clocks.remove(tid);
        }
    }
}

/// Stamp the start of a KAD source search on the file's clock and return how
/// many it has had.
pub(super) fn note_kad_source_search(
    state: &mut NetworkState,
    tid: &str,
    now: std::time::Instant,
) -> u32 {
    state
        .active_kad_search_state
        .entry(tid.to_string())
        .and_modify(|e| *e = (now, e.1.saturating_add(1)))
        .or_insert((now, 1))
        .1
}

pub(super) fn expected_aich_bytes(value: Option<&str>) -> Option<[u8; 20]> {
    let bytes = hex::decode(value?).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&bytes);
    Some(hash)
}

/// Availability bitmap for the OP_REASKFILEPING we send while downloading.
///
/// Advertises only parts we will actually serve (complete AND MD4-verified),
/// like every other outgoing bitmap: `is_range_safe_to_serve` also requires
/// `is_part_verified`, so a bitmap built from bare `completed_parts()` told the
/// peer we hold parts whose block requests we then silently refuse, freezing
/// its download on a part it keeps re-requesting.
///
/// The read is bounded because this runs inline in the `select!` UDP branch,
/// which drains up to 20 datagrams per turn. A source worker holds the tracker
/// *write* guard across `PartFileWriter::write`, whose ack is an mpsc round trip
/// to one per-file writer thread whose FIFO also carries other workers'
/// `sync_data` and `hash_part_md4` — so an unbounded wait here lets a peer's
/// routine OP_REASKFILEPING head-of-line block UDP recv, IPC and every timer for
/// the length of an unrelated fsync or 9.28 MB MD4.
///
/// Timing out yields `None`, which every caller already handles: the UDP path
/// rebuilds from the `.part.met` sidecar on the blocking pool, off the event
/// loop. That sidecar lags the live tracker, so it can only under-report what we
/// hold — never advertise a part we would then refuse to serve.
///
/// `None` for a feed's download, which is private: a reask of ours says we
/// hold nothing, so no uploader passes us on as a source of it.
pub(super) async fn udp_reask_serveable_parts(state: &NetworkState, transfer_id: &str) -> Option<Vec<bool>> {
    /// Short enough that 20 contended datagrams cost well under a second, long
    /// enough that the uncontended case (the overwhelming majority, where the
    /// lock is free and the read returns immediately) never falls back.
    const TRACKER_READ_BUDGET: std::time::Duration = std::time::Duration::from_millis(20);

    if crate::sharing::feed_downloads::is_private(transfer_id) {
        return None;
    }

    let tracker = state.tracker_registry.lock().get(transfer_id).cloned()?;
    // Bound to a `let` rather than returned directly: as a tail expression the
    // read guard's temporary would outlive `tracker` itself.
    let parts = match tokio::time::timeout(TRACKER_READ_BUDGET, tracker.read()).await {
        Ok(guard) => Some(guard.serveable_parts()),
        Err(_) => {
            debug!(
                "Tracker busy for {transfer_id}; falling back to the .part.met sidecar for the reask bitmap"
            );
            None
        }
    };
    parts
}

/// How many queued OP_CALLBACKREQUESTs the event loop sends per
/// [`LOWID_CALLBACK_INTERVAL`]: 20 per five seconds, eMule's default
/// `MaxConPerFive`, the budget its callbacks are paced by
/// (`TooManySockets`, DownloadClient.cpp:183-187). The loop turns many times a
/// second, so a per-turn cap alone let a 255-source OP_FOUNDSOURCES or the
/// post-login flush reach the server — and bring the connect-backs — within
/// about a second.
pub(super) const MAX_LOWID_CALLBACKS_PER_TURN: usize = 4;
pub(super) const LOWID_CALLBACK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Ceiling on `pending_lowid_callback_queue`. Its drain only runs while we are
/// logged in with a HighID, so a LowID (or disconnected) session drains nothing
/// while the producers keep offering the same sources every source-retry tick —
/// unbounded growth without this.
pub(super) const MAX_PENDING_LOWID_CALLBACKS: usize = 1024;

/// Queue OP_CALLBACKREQUEST work for the rate-limited drain in the event loop.
///
/// Sending inline is what this exists to avoid: a `request_callback` write is
/// bounded only by `SERVER_WRITE_TIMEOUT_SECS`, and the event loop is a single
/// task, so one stalled server would otherwise freeze KAD UDP, every timer,
/// transfer events and IPC for that long per source in the batch.
///
/// Pairs already queued are skipped — every producer re-offers the same
/// `(file_hash, client_id)` until the source manager sees the callback go out,
/// so without this the retry tick alone grows the queue without bound. The scan
/// is linear, which is why the cap is kept small enough for that to stay cheap.
pub(super) fn queue_lowid_callbacks(
    queue: &mut std::collections::VecDeque<([u8; 16], u32)>,
    entries: impl IntoIterator<Item = ([u8; 16], u32)>,
) -> usize {
    let mut queued = 0usize;
    for entry in entries {
        if queue.len() >= MAX_PENDING_LOWID_CALLBACKS {
            debug!(
                "LowID callback queue at capacity ({MAX_PENDING_LOWID_CALLBACKS}); dropping the rest of this batch"
            );
            break;
        }
        if queue.contains(&entry) {
            continue;
        }
        queue.push_back(entry);
        queued += 1;
    }
    queued
}

pub(super) fn priority_str_to_u32(s: &str) -> u32 {
    match s {
        "release" => 3,
        "high" => 2,
        "low" | "verylow" => 0,
        _ => 1, // "normal", "auto", or unknown default to normal
    }
}

pub(crate) const DISK_SPACE_BUFFER: u64 = 50 * 1024 * 1024; // 50 MB safety margin

/// Bytes still needed on disk for a download (full size minus already written).
pub(super) fn remaining_download_bytes(file_size: u64, completed: u64) -> u64 {
    file_size.saturating_sub(completed)
}

/// One reading of the download volume's free space. Every download that
/// shares the folder is compared against the same reading, so a tick pays for
/// one filesystem query rather than one per pending download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiskSpaceProbe {
    Available(u64),
    /// The query failed on a folder that is presumed usable, or there is no
    /// fresh reading yet. Admitted: ENOSPC on write still fails the transfer
    /// safely.
    Unknown,
    /// The download folder does not exist.
    Missing,
}

/// A reading older than this is not trusted. The refresh behind it has been
/// stuck on the volume for several ticks, so the space it reported says
/// nothing about now.
pub(super) const DISK_SPACE_READING_MAX_AGE: std::time::Duration =
    std::time::Duration::from_secs(30);

/// Blocking: `fs2::available_space`, plus `Path::exists` when that fails.
fn probe_disk_space(download_dir: &std::path::Path) -> DiskSpaceProbe {
    match fs2::available_space(download_dir) {
        Ok(available) => DiskSpaceProbe::Available(available),
        Err(e) => {
            // Fail closed only when the download folder is missing/unusable.
            // Some cloud/mapped volumes reject available_space while still
            // accepting writes — treating those as Insufficient blocked all
            // downloads (R1). Admit with a warning when the path exists;
            // ENOSPC on write still fails the transfer safely.
            if download_dir.exists() {
                warn!(
                    "Could not check disk space on {}: {e}; allowing start (volume exists)",
                    download_dir.display()
                );
                DiskSpaceProbe::Unknown
            } else {
                warn!(
                    "Could not check disk space on {}: {e}; treating as insufficient (path missing)",
                    download_dir.display()
                );
                DiskSpaceProbe::Missing
            }
        }
    }
}

/// How long a tick waits for the volumes of download folders it has not
/// looked at before. One that takes longer is keyed by folder until its
/// answer lands.
const VOLUME_RESOLVE_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

#[derive(Default)]
struct DiskSpaceCache {
    /// Each folder's last reading, with when its query began: space a `.part`
    /// took after that may still read as free.
    readings: HashMap<std::path::PathBuf, (DiskSpaceProbe, std::time::Instant)>,
    /// The volume each folder was found on, `None` where that could not be
    /// told.
    volumes: HashMap<std::path::PathBuf, Option<u64>>,
    refreshing: HashSet<std::path::PathBuf>,
    /// Folders whose volume is being looked up.
    resolving: HashSet<std::path::PathBuf>,
}

impl DiskSpaceCache {
    #[cfg(test)]
    fn reading(&self, download_dir: &std::path::Path, now: std::time::Instant) -> DiskSpaceProbe {
        self.dated_reading(download_dir, now).0
    }

    /// [`Self::reading`], and when its query began when it is fresh.
    fn dated_reading(
        &self,
        download_dir: &std::path::Path,
        now: std::time::Instant,
    ) -> (DiskSpaceProbe, Option<std::time::Instant>) {
        match self.readings.get(download_dir) {
            Some((probe, at))
                if now.saturating_duration_since(*at) <= DISK_SPACE_READING_MAX_AGE =>
            {
                (*probe, Some(*at))
            }
            _ => (DiskSpaceProbe::Unknown, None),
        }
    }
}

/// Free space of each download folder, queried on the blocking pool and
/// cached, so the event loop never waits on `GetDiskFreeSpaceExW` — which
/// takes seconds on a slow or dropped SMB share.
///
/// At most one query per folder is outstanding: while one is stuck on a hung
/// volume, later ticks reuse the cached reading instead of parking another
/// blocking-pool thread behind it.
#[derive(Clone, Default)]
pub(super) struct DiskSpaceMonitor {
    cache: Arc<parking_lot::Mutex<DiskSpaceCache>>,
}

impl DiskSpaceMonitor {
    pub(super) fn global() -> &'static DiskSpaceMonitor {
        static MONITOR: std::sync::OnceLock<DiskSpaceMonitor> = std::sync::OnceLock::new();
        MONITOR.get_or_init(DiskSpaceMonitor::default)
    }

    /// The last reading for `download_dir` and when its query began, or
    /// `Unknown` when there is none yet or it is older than
    /// [`DISK_SPACE_READING_MAX_AGE`]. Starts a background refresh unless one
    /// is already running for the folder, so the answer trails the volume by
    /// up to one call. Never blocks on the filesystem.
    pub(super) fn reading_and_refresh(
        &self,
        download_dir: &std::path::Path,
    ) -> (DiskSpaceProbe, Option<std::time::Instant>) {
        let mut cache = self.cache.lock();
        let reading = cache.dated_reading(download_dir, std::time::Instant::now());
        if cache.refreshing.insert(download_dir.to_path_buf()) {
            drop(cache);
            self.spawn_refresh(download_dir.to_path_buf());
        }
        reading
    }

    /// Look up the volume of each of `folders` not looked at before, on the
    /// blocking pool, waiting at most [`VOLUME_RESOLVE_WAIT`] for the answers,
    /// so promises are keyed by volume from a folder's first use.
    pub(super) async fn resolve_volumes(&self, folders: impl IntoIterator<Item = std::path::PathBuf>) {
        let mut lookups = Vec::new();
        {
            let mut cache = self.cache.lock();
            for folder in folders {
                if cache.volumes.contains_key(&folder) || !cache.resolving.insert(folder.clone()) {
                    continue;
                }
                let shared = self.cache.clone();
                lookups.push(tokio::task::spawn_blocking(move || {
                    let volume = crate::security::filesystem::volume_serial(&folder).ok();
                    let mut cache = shared.lock();
                    cache.resolving.remove(&folder);
                    cache.volumes.entry(folder).or_insert(volume);
                }));
            }
        }
        if !lookups.is_empty() {
            let _ = tokio::time::timeout(VOLUME_RESOLVE_WAIT, futures::future::join_all(lookups)).await;
        }
    }

    fn spawn_refresh(&self, download_dir: std::path::PathBuf) {
        // Moved into the task so `refreshing` is cleared even if the probe
        // panics or the task is dropped unrun at runtime shutdown.
        struct RefreshGuard(Arc<parking_lot::Mutex<DiskSpaceCache>>, std::path::PathBuf);
        impl Drop for RefreshGuard {
            fn drop(&mut self) {
                self.0.lock().refreshing.remove(&self.1);
            }
        }
        let guard = RefreshGuard(self.cache.clone(), download_dir.clone());
        tokio::task::spawn_blocking(move || {
            let began = std::time::Instant::now();
            let probe = probe_disk_space(&download_dir);
            let volume = crate::security::filesystem::volume_serial(&download_dir).ok();
            let mut cache = guard.0.lock();
            let known = cache.volumes.entry(download_dir.clone()).or_insert(volume);
            if volume.is_some() {
                *known = volume;
            }
            cache.readings.insert(download_dir, (probe, began));
            drop(cache);
            drop(guard);
        });
    }

    fn volume(&self, download_dir: &std::path::Path) -> Option<u64> {
        self.cache.lock().volumes.get(download_dir).copied().flatten()
    }
}

/// What [`PartVolumes`] holds promises against: the volume a folder was last
/// found on, or the folder itself until a refresh has named its volume.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum PromiseKey {
    Volume(u64),
    Folder(std::path::PathBuf),
}

/// A folder's reading for one tick: the free space, when its query began,
/// and what promises on it are held against.
#[derive(Clone)]
struct FolderReading {
    probe: DiskSpaceProbe,
    taken: Option<std::time::Instant>,
    key: PromiseKey,
}

/// Whether a download's volume has room for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DiskRoom {
    Fits,
    /// Only the space running downloads still need stands in its way. It waits,
    /// and starts by itself once they are done with it or removed.
    Promised,
    /// It would not fit with nothing else running.
    Full,
}

/// The free space a pending download needs, judged on the volume that holds
/// its `.part`: an unfinished download stays in the download folder it
/// started in, which need not share a volume with the current one. One
/// reading per folder serves a whole tick.
pub(super) struct PartVolumes<'a> {
    monitor: &'a DiskSpaceMonitor,
    current: std::path::PathBuf,
    /// Whether `current` being away holds a download rather than counting as
    /// full; see [`Self::waiting_for_current`].
    waits_for_current: bool,
    readings: HashMap<std::path::PathBuf, FolderReading>,
    /// Bytes downloads already running, or started this tick, still need on
    /// each volume. A sparse part file takes its space only as data arrives:
    /// free space alone would admit every queued download against the same
    /// room. Two download folders on one volume share its free space.
    promised: HashMap<PromiseKey, u64>,
}

impl<'a> PartVolumes<'a> {
    pub(super) fn new(monitor: &'a DiskSpaceMonitor, current: std::path::PathBuf) -> Self {
        Self {
            monitor,
            current,
            waits_for_current: false,
            readings: HashMap::new(),
            promised: HashMap::new(),
        }
    }

    /// With `waits`, a folder new downloads start in that is not there holds
    /// them, as an earlier one does: one the user chose for unfinished files
    /// is often on a drive that comes and goes.
    pub(super) fn waiting_for_current(mut self, waits: bool) -> Self {
        self.waits_for_current = waits;
        self
    }

    fn folder_of(&self, transfer_id: &str) -> std::path::PathBuf {
        crate::storage::part_folders::located_folder(transfer_id).unwrap_or_else(|| self.current.clone())
    }

    /// The folders the downloads `transfer_ids` have their `.part` in, with
    /// the current one: those whose volume [`DiskSpaceMonitor::resolve_volumes`]
    /// should know before a tick.
    pub(super) fn folders_of<'t>(
        current: &std::path::Path,
        transfer_ids: impl IntoIterator<Item = &'t str>,
    ) -> HashSet<std::path::PathBuf> {
        transfer_ids
            .into_iter()
            .filter_map(crate::storage::part_folders::located_folder)
            .chain(std::iter::once(current.to_path_buf()))
            .collect()
    }

    /// The reading of `folder` and its volume, taken once per tick.
    fn reading(&mut self, folder: &std::path::Path) -> FolderReading {
        let monitor = self.monitor;
        self.readings
            .entry(folder.to_path_buf())
            .or_insert_with(|| {
                let (probe, taken) = monitor.reading_and_refresh(folder);
                let key = monitor
                    .volume(folder)
                    .map_or_else(|| PromiseKey::Folder(folder.to_path_buf()), PromiseKey::Volume);
                FolderReading { probe, taken, key }
            })
            .clone()
    }

    /// What `transfer_id` still takes from its volume as this tick's reading
    /// sees it: the bytes not completed, less what its `.part` holds
    /// allocated beyond them. A part file that is not sparse took its whole
    /// length when it was made; space it took after the reading's query
    /// began still reads as free, so that is counted until a later reading.
    pub(super) fn needed(&mut self, transfer_id: &str, file_size: u64, completed: u64) -> u64 {
        let folder = self.folder_of(transfer_id);
        let taken = self.reading(&folder).taken;
        let allocated = crate::storage::part_folders::part_allocation(transfer_id)
            .filter(|allocation| match allocation.since {
                None => true,
                Some(since) => taken.is_some_and(|taken| taken >= since),
            })
            .map_or(0, |allocation| allocation.bytes);
        remaining_download_bytes(file_size, completed.max(allocated))
    }

    /// Hold `bytes` on the volume of `transfer_id`'s `.part` against every
    /// later check: a download that is running, or is being started.
    pub(super) fn promise(&mut self, transfer_id: &str, bytes: u64) {
        let folder = self.folder_of(transfer_id);
        let key = self.reading(&folder).key;
        let promised = self.promised.entry(key).or_default();
        *promised = promised.saturating_add(bytes);
    }

    /// [`Self::promise`] what each download with a running worker still
    /// needs. A pending one has no worker; its own check counts it. One that
    /// gave up its slot is receiving nothing, and any number may be waiting so:
    /// held at their full size they left no room for the rest of the queue.
    pub(super) fn promise_running(
        &mut self,
        mgr: &TransferManager,
        pending: &HashMap<String, PendingDownload>,
    ) {
        for t in mgr.active.values() {
            if t.direction == TransferDirection::Download
                && t.status == TransferStatus::Active
                && !pending.contains_key(&t.id)
                && !mgr.gave_up_slot(&t.id)
            {
                let needed = self.needed(&t.id, t.total_size, t.completed_size);
                self.promise(&t.id, needed);
            }
        }
    }

    /// Whether the volume holding `transfer_id`'s `.part` has room for
    /// `needed_bytes` beside what is promised there. An earlier folder that
    /// is not there does not count as full: the worker holds such a download
    /// until its drive is back, which marking it Insufficient would turn into
    /// a manual resume.
    pub(super) fn room(&mut self, transfer_id: &str, needed_bytes: u64) -> DiskRoom {
        let folder = self.folder_of(transfer_id);
        let FolderReading { probe, key, .. } = self.reading(&folder);
        if probe == DiskSpaceProbe::Missing && (folder != self.current || self.waits_for_current) {
            return DiskRoom::Fits;
        }
        // Its part file already holds every byte it will write, so the free
        // space, buffer included, has nothing left to cover for it.
        if needed_bytes == 0 && probe != DiskSpaceProbe::Missing {
            return DiskRoom::Fits;
        }
        if !disk_space_suffices(probe, &folder, needed_bytes) {
            return DiskRoom::Full;
        }
        let promised = self.promised.get(&key).copied().unwrap_or(0);
        let wanted = needed_bytes.saturating_add(promised).saturating_add(DISK_SPACE_BUFFER);
        match probe {
            DiskSpaceProbe::Available(available) if available < wanted => DiskRoom::Promised,
            _ => DiskRoom::Fits,
        }
    }

    /// Whether [`Self::room`] lets `transfer_id` start now.
    pub(super) fn suffices(&mut self, transfer_id: &str, needed_bytes: u64) -> bool {
        self.room(transfer_id, needed_bytes) == DiskRoom::Fits
    }
}

/// Whether `probe` leaves room for `needed_bytes` plus [`DISK_SPACE_BUFFER`].
pub(super) fn disk_space_suffices(
    probe: DiskSpaceProbe,
    download_dir: &std::path::Path,
    needed_bytes: u64,
) -> bool {
    match probe {
        DiskSpaceProbe::Available(available) => {
            if available < needed_bytes.saturating_add(DISK_SPACE_BUFFER) {
                warn!(
                    "Insufficient disk space: need {} bytes (+ {} buffer), only {} available in {}",
                    needed_bytes,
                    DISK_SPACE_BUFFER,
                    available,
                    download_dir.display()
                );
                false
            } else {
                true
            }
        }
        DiskSpaceProbe::Unknown => true,
        DiskSpaceProbe::Missing => false,
    }
}

pub(super) async fn save_part_tracker_snapshot(
    tracker: Arc<RwLock<ed2k::part_tracker::PartTracker>>,
    transfer_id: &str,
    reason: &str,
) {
    let read_result = tokio::time::timeout(std::time::Duration::from_secs(2), tracker.read()).await;
    let snapshot = match read_result {
        Ok(guard) => guard.clone(),
        Err(_) => {
            warn!("Timed out acquiring tracker lock for {transfer_id}; .part.met not saved during {reason}");
            return;
        }
    };

    let save_result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::task::spawn_blocking(move || snapshot.save()),
    )
    .await;

    match save_result {
        Ok(Ok(())) => {
            debug!("Saved .part.met for {transfer_id} during {reason}");
        }
        Ok(Err(e)) => {
            warn!("Failed to join .part.met save for {transfer_id} during {reason}: {e}");
        }
        Err(_) => {
            warn!("Timed out writing .part.met for {transfer_id} during {reason}");
        }
    }
}

/// Serializes fire-and-forget transfer status writes so a later live state
/// cannot be overwritten by an earlier `spawn_blocking` that lost the race.
pub(crate) struct TransferStatusWriteClock {
    pub(super) seq: std::sync::atomic::AtomicU64,
    pub(super) last: std::sync::Mutex<HashMap<String, u64>>,
}

impl TransferStatusWriteClock {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            seq: std::sync::atomic::AtomicU64::new(1),
            last: std::sync::Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn next_seq(&self) -> u64 {
        self.seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Drop a transfer's entry once its row is gone.
    ///
    /// The map is otherwise insert-only, so it retained one `String` + `u64` per
    /// transfer id that ever received a status write for the life of the
    /// process. Stale entries were inert — a re-added transfer gets a fresh
    /// UUID and sequence numbers are monotonic — but this is the same per-id
    /// map leak the teardown paths clean up for every other map.
    pub(crate) fn forget(&self, transfer_id: &str) {
        let mut last = match self.last.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        last.remove(transfer_id);
    }
}

/// The one clock every transfer-status writer must order against.
///
/// Process-wide because there is exactly one `transfers` table and two
/// independent writers — the network task's fire-and-forget
/// `spawn_transfer_status_write` and the IPC handlers in
/// `commands::transfers` — and a clock only orders writes that go *through*
/// it. Threading one instance through both `NetworkDeps` and `AppState` would
/// give the same guarantee, but it would also make "two clocks" a reachable
/// mistake, and two clocks is precisely the bug this exists to prevent: an
/// unsequenced command write could land after a newer one and leave the
/// persisted status disagreeing with live state, which restore then acts on.
pub(crate) fn transfer_status_write_clock() -> &'static Arc<TransferStatusWriteClock> {
    static CLOCK: std::sync::OnceLock<Arc<TransferStatusWriteClock>> = std::sync::OnceLock::new();
    CLOCK.get_or_init(TransferStatusWriteClock::new)
}

pub(super) fn transfer_status_write_is_stale(applied: Option<u64>, seq: u64) -> bool {
    applied.is_some_and(|a| seq <= a)
}

pub(crate) fn apply_transfer_status_write(
    clock: &TransferStatusWriteClock,
    db: &Database,
    transfer_id: &str,
    status: &str,
    seq: u64,
) {
    let mut last = match clock.last.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if transfer_status_write_is_stale(last.get(transfer_id).copied(), seq) {
        return;
    }
    // Record seq even when SQLite fails so a slower older write cannot
    // land after a newer attempt. The next user-visible transition gets a
    // fresh seq.
    last.insert(transfer_id.to_string(), seq);
    if let Err(e) = db.update_transfer_status(transfer_id, status) {
        warn!("DB update_transfer_status('{status}') failed for {transfer_id}: {e}");
    }
}

impl TransferStatusWriteClock {
    /// [`apply_transfer_status_write`] for many `(id, status, seq)` rows: the
    /// same per-id stale check, but every fresh row lands in one transaction.
    /// Holds the clock for the whole write, as the single-row path does, so no
    /// other sequenced write can interleave with the batch.
    pub(crate) fn apply_status_writes(&self, db: &Database, writes: &[(String, String, u64)]) {
        let mut last = match self.last.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let mut fresh: Vec<(&str, &str)> = Vec::with_capacity(writes.len());
        for (transfer_id, status, seq) in writes {
            if transfer_status_write_is_stale(last.get(transfer_id.as_str()).copied(), *seq) {
                continue;
            }
            last.insert(transfer_id.clone(), *seq);
            fresh.push((transfer_id.as_str(), status.as_str()));
        }
        if let Err(e) = db.update_transfer_statuses(&fresh) {
            warn!("DB update_transfer_statuses failed for {} transfer(s): {e}", fresh.len());
        }
    }
}

/// The completion counterpart of [`apply_transfer_status_write`].
///
/// Ordered against the same clock — a completion that lost a race to a newer
/// status must not resurrect the row — but commits the final progress, the
/// status, the history row and the optional delete in one transaction instead
/// of four independent statements.
pub(crate) fn apply_transfer_completion_write(
    clock: &TransferStatusWriteClock,
    db: &Database,
    transfer_id: &str,
    final_total: Option<u64>,
    history: Option<(String, String, u64)>,
    remove_row: bool,
    seq: u64,
) {
    let mut last = match clock.last.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if transfer_status_write_is_stale(last.get(transfer_id).copied(), seq) {
        return;
    }
    last.insert(transfer_id.to_string(), seq);
    const MAX_STATUS_CLOCK_ENTRIES: usize = 2_048;
    if last.len() > MAX_STATUS_CLOCK_ENTRIES {
        let mut seqs: Vec<u64> = last.values().copied().collect();
        seqs.sort_unstable();
        let cutoff = seqs[seqs.len() / 4];
        last.retain(|_, &mut s| s > cutoff);
    }
    let history = history
        .as_ref()
        .map(|(hash, name, size)| (hash.as_str(), name.as_str(), *size));
    if let Err(e) = db.complete_transfer(transfer_id, final_total, history, remove_row) {
        warn!("DB complete_transfer failed for {transfer_id}: {e}");
    }
}

pub(super) fn spawn_transfer_status_write(
    clock: &Arc<TransferStatusWriteClock>,
    db: Arc<Database>,
    transfer_id: String,
    status: &'static str,
) {
    let seq = clock.next_seq();
    let clock = Arc::clone(clock);
    tokio::task::spawn_blocking(move || {
        apply_transfer_status_write(&clock, &db, &transfer_id, status, seq);
    });
}

pub(super) async fn mark_download_insufficient(
    transfer_manager: &Arc<RwLock<TransferManager>>,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    transfer_id: &str,
    file_name: &str,
    status_writes: &Arc<TransferStatusWriteClock>,
) -> Vec<Transfer> {
    let promoted = {
        let mut mgr = transfer_manager.write().await;
        // Stop any still-running workers so they do not keep retrying
        // writes against a full volume.
        if let Some(control) = mgr.get_control(transfer_id) {
            control.cancel();
        }
        mgr.update_status(transfer_id, TransferStatus::Insufficient);
        mgr.set_failure_context(
            transfer_id,
            Some(ed2k::transfer::TransferFailureCode::InsufficientDisk),
            Some("insufficient_disk".to_string()),
            Some("disk_space".to_string()),
        );
        // Free the concurrent slot and promote the next queued download (T2).
        mgr.promote_available()
    };
    spawn_transfer_status_write(
        status_writes,
        db.clone(),
        transfer_id.to_string(),
        "insufficient",
    );
    let _ = app_handle.emit(
        "transfer-status",
        serde_json::json!({
            "id": transfer_id,
            "status": "insufficient",
            "error": ed2k::transfer::TransferFailureCode::InsufficientDisk.message(),
            "failure_code": ed2k::transfer::TransferFailureCode::InsufficientDisk.as_code(),
            "failure_kind": "insufficient_disk",
            "failure_stage": "disk_space",
            "file_name": file_name,
        }),
    );
    promoted
}

pub(super) fn emit_transfer_health(app_handle: &crate::host::AppHandle, update: &TransferHealthUpdate) {
    let _ = app_handle.emit(
        "transfer-health",
        serde_json::json!({
            "id": update.id,
            "health": update.health,
            "health_reason": update.health_reason,
            "health_code": update.health_code,
            "stalled_since": update.stalled_since,
            "failure_reason": update.failure_reason,
            "failure_code": update.failure_code,
            "failure_kind": update.failure_kind,
            "failure_stage": update.failure_stage,
        }),
    );
}

/// Whether a pending download may get a dial worker now.
///
/// Only rows actively waiting for sources or slots: in the active map
/// (promoted). Queued-in-queue rows sit in `pending_downloads` for discovery
/// and wait for `promote_next`; starting one runs it past Max concurrent
/// downloads while the UI still reads Queued. Paused / Stopped / Insufficient /
/// terminal must never dial from a stale pending. Queued-in-active is a
/// promoted row that still needs a worker (T2 promote-after-insufficient).
pub(super) fn may_start_download_worker(mgr: &TransferManager, transfer_id: &str) -> bool {
    mgr.active.get(transfer_id).is_some_and(|t| {
        matches!(
            t.status,
            TransferStatus::Searching
                | TransferStatus::Active
                | TransferStatus::Hashing
                | TransferStatus::Queued
        )
    })
}

/// Whether a download has all its bytes, so that nothing is left to do but
/// verify it and move it where finished files go.
pub(super) fn every_byte_is_here(mgr: &TransferManager, transfer_id: &str) -> bool {
    mgr.get_transfer(transfer_id)
        .is_some_and(|t| t.total_size > 0 && t.completed_size >= t.total_size)
}

/// Whether `pending` is a download that is running but for want of sources,
/// rather than one held back by a pause or by Max concurrent downloads.
/// Those keep a pending entry too, for the sources found meanwhile.
pub(super) fn pending_download_may_run(mgr: &TransferManager, pending: &PendingDownload) -> bool {
    !pending.control.is_paused()
        && !pending.control.is_cancelled()
        && may_start_download_worker(mgr, &pending.transfer_id)
}

pub(super) async fn try_start_pending_download_from_known_sources(
    state: &mut NetworkState,
    transfer_id: &str,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    app_handle: &crate::host::AppHandle,
    settings: &AppSettings,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    shared_banned_ips: &ed2k::upload::SharedBannedIps,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    sx_overhead: &crate::storage::statistics::SharedSxOverheadCounters,
    epx_overhead: &crate::storage::statistics::SharedSxOverheadCounters,
) -> bool {
    start_pending_download_worker(
        state,
        transfer_id,
        transfer_manager,
        source_manager,
        credit_manager,
        bandwidth_limiter,
        dl_event_tx,
        app_handle,
        settings,
        shared_ember_payload,
        ember_payload_generation,
        shared_banned_ips,
        geoip,
        friend_hashes,
        ember_hash,
        ed25519_pubkey,
        ed25519_secret_key,
        sx_overhead,
        epx_overhead,
        false,
    )
    .await
}

/// [`try_start_pending_download_from_known_sources`] for a firewalled peer's
/// connect-back that is already in hand: the worker starts even with no other
/// source, and the caller hands it the stream through
/// `active_established_senders`.
pub(super) async fn start_pending_download_for_callback(
    state: &mut NetworkState,
    transfer_id: &str,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    app_handle: &crate::host::AppHandle,
    settings: &AppSettings,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    shared_banned_ips: &ed2k::upload::SharedBannedIps,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    sx_overhead: &crate::storage::statistics::SharedSxOverheadCounters,
    epx_overhead: &crate::storage::statistics::SharedSxOverheadCounters,
) -> bool {
    start_pending_download_worker(
        state,
        transfer_id,
        transfer_manager,
        source_manager,
        credit_manager,
        bandwidth_limiter,
        dl_event_tx,
        app_handle,
        settings,
        shared_ember_payload,
        ember_payload_generation,
        shared_banned_ips,
        geoip,
        friend_hashes,
        ember_hash,
        ed25519_pubkey,
        ed25519_secret_key,
        sx_overhead,
        epx_overhead,
        true,
    )
    .await
}

async fn start_pending_download_worker(
    state: &mut NetworkState,
    transfer_id: &str,
    transfer_manager: &Arc<RwLock<TransferManager>>,
    source_manager: &Arc<RwLock<SourceManager>>,
    credit_manager: &Arc<RwLock<CreditManager>>,
    bandwidth_limiter: &Arc<BandwidthLimiter>,
    dl_event_tx: &mpsc::Sender<DownloadEvent>,
    app_handle: &crate::host::AppHandle,
    settings: &AppSettings,
    shared_ember_payload: &ember::SharedEmberPayload,
    ember_payload_generation: &ember::EmberPayloadGeneration,
    shared_banned_ips: &ed2k::upload::SharedBannedIps,
    geoip: &crate::geoip::GeoIpReader,
    friend_hashes: &crate::app_state::SharedFriendHashes,
    ember_hash: [u8; 16],
    ed25519_pubkey: [u8; 32],
    ed25519_secret_key: [u8; 32],
    sx_overhead: &crate::storage::statistics::SharedSxOverheadCounters,
    epx_overhead: &crate::storage::statistics::SharedSxOverheadCounters,
    callback_stream_in_hand: bool,
) -> bool {
    if let Some(pd) = state.pending_downloads.get(transfer_id) {
        if pd.control.is_paused() || pd.control.is_cancelled() {
            return false;
        }
    }

    if state.waits_for_disk_room.contains(transfer_id)
        || !may_start_download_worker(&*transfer_manager.read().await, transfer_id)
    {
        return false;
    }

    let Some(pending) = state.pending_downloads.remove(transfer_id) else {
        return false;
    };

    let hash_bytes = match hex::decode(&pending.file_hash) {
        Ok(b) if b.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            // Do not re-queue a permanently invalid hash — it would sit in
            // Searching forever. Fail the transfer so the UI can clear it.
            warn!(
                "Pending download {transfer_id} has invalid file hash {:?}; failing transfer",
                pending.file_hash
            );
            // The event loop that drains this queue is usually our caller, so an
            // awaited send on a full queue would never complete.
            let failed = DownloadEvent::Failed {
                transfer_id: pending.transfer_id,
                error: "Invalid file hash in pending download".to_string(),
                failure_kind: SourceFailureKind::Permanent,
                generation: None,
            };
            if let Err(mpsc::error::TrySendError::Full(failed)) = dl_event_tx.try_send(failed) {
                let tx = dl_event_tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(failed).await;
                });
            }
            return false;
        }
    };

    let sm_sources = {
        let sm = source_manager.read().await;
        sm.get_sources(&hash_bytes)
    };
    let live_sources: Vec<(String, u16)> = sm_sources
        .into_iter()
        .filter(|(ip, port)| {
            !state
                .dead_sources
                .is_dead_source_for_file(&hash_bytes, u32::from(*ip), *port)
                && is_source_admissible(state, *ip, *port, None)
        })
        .map(|(ip, port)| (ip.to_string(), port))
        .collect();

    if live_sources.is_empty() && !callback_stream_in_hand {
        // A mirror from the link is a source too, and needs no peer to start;
        // so is a feed's publisher, streamed from. One with every byte here
        // needs none at all: it only has to be checked and moved, which the
        // folder for finished files being away held up.
        if !every_byte_is_here(&*transfer_manager.read().await, transfer_id)
            && !pending_download_has_parked_ember_sources(state, transfer_id)
            && !ed2k::web_sources::has_ready(&hash_bytes)
            && !super::feed_direct::stream_ready(transfer_id)
        {
            state
                .pending_downloads
                .insert(transfer_id.to_string(), pending);
            return false;
        }
    }

    let source_count = live_sources
        .len()
        .max(
            state
                .per_file_sources
                .get(transfer_id)
                .map(|pfs| pfs.sources.len())
                .unwrap_or(0),
        ) as u32;
    {
        let mut mgr = transfer_manager.write().await;
        // Re-check under the same write lock that flips the row to Active.
        // Every step since the gate at the top of this function awaited, and
        // Pause/Stop lands from another task: `pause_transfers_batch` pauses and
        // cancels the control and writes Paused *before* the network task even
        // sees `PauseDownload`. A pause that arrived during those awaits used to
        // be overwritten right here, and the worker below then started on an
        // already-cancelled control, exited immediately, and left the row Active
        // with nothing behind it — while `PauseDownload` only aborted a handle
        // and never restored Paused. Checking the control and the status
        // together, holding the lock, is what makes the two arrival orders
        // equivalent.
        if pending.control.is_paused() || pending.control.is_cancelled() {
            debug!("Not starting {transfer_id}: paused or cancelled while collecting sources");
            drop(mgr);
            state
                .pending_downloads
                .insert(transfer_id.to_string(), pending);
            return false;
        }
        let still_startable = mgr.active.get(transfer_id).is_some_and(|t| {
            matches!(
                t.status,
                TransferStatus::Searching
                    | TransferStatus::Active
                    | TransferStatus::Hashing
                    | TransferStatus::Queued
            )
        });
        if !still_startable {
            debug!("Not starting {transfer_id}: no longer in a startable state");
            drop(mgr);
            state
                .pending_downloads
                .insert(transfer_id.to_string(), pending);
            return false;
        }
        mgr.update_status(transfer_id, TransferStatus::Active);
        mgr.update_sources(transfer_id, source_count, 0, 0);
    }
    let _ = app_handle.emit(
        "transfer-status",
        serde_json::json!({
            "id": transfer_id,
            "status": "active",
            "sources": source_count,
            "active_sources": 0,
            "queued_sources": 0,
        }),
    );

    {
        let pfs = state
            .per_file_sources
            .entry(transfer_id.to_string())
            .or_insert_with(|| {
                ed2k::sources::PerFileSourceList::new(hash_bytes, state.max_sources_per_file)
            });
        let udp_sources = {
            let sm = source_manager.read().await;
            sm.get_udp_sources(&hash_bytes)
        };
        for (ip_s, port) in &live_sources {
            if let Ok(v4) = ip_s.parse::<Ipv4Addr>() {
                let udp_port = udp_sources
                    .iter()
                    .find(|(ip, tcp_port, _)| ip == &v4 && tcp_port == port)
                    .map(|(_, _, udp)| *udp)
                    .unwrap_or(0);
                if pfs.add_source_full(v4, *port, udp_port) {
                    state.ember_payload_dirty = true;
                }
            }
        }
    }

    {
        let mut sm = source_manager.write().await;
        for (ip, port) in &live_sources {
            if let Ok(v4) = ip.parse::<Ipv4Addr>() {
                sm.register_source_if_absent(hash_bytes, v4, *port);
            }
        }
    }
    // D9: dedup by (ip, port) before handing sources to the downloader so
    // we don't spawn two concurrent handshakes to the same peer (common
    // when a source is discovered via both the server list and SX/KAD).
    let download_sources: Vec<DownloadSource> = {
        let sm = source_manager.read().await;
        let mut seen: HashSet<(String, u16)> = HashSet::new();
        let mut out: Vec<DownloadSource> = Vec::with_capacity(live_sources.len());
        for (ip, port) in &live_sources {
            if !seen.insert((ip.clone(), *port)) {
                continue;
            }
            let uh = ip
                .parse::<Ipv4Addr>()
                .ok()
                .and_then(|v4| sm.get_user_hash(&hash_bytes, v4, *port));
            let co = ip
                .parse::<Ipv4Addr>()
                .ok()
                .and_then(|v4| sm.get_connect_options(&hash_bytes, v4, *port));
            out.push(DownloadSource {
                peer_ip: ip.clone(),
                peer_port: *port,
                available_parts: Vec::new(),
                peer_user_hash: uh,
                peer_connect_options: co,
            });
        }
        out
    };
    let (src_inject_tx, src_inject_rx) = mpsc::channel::<DownloadSource>(32);
    // Parallel channel for pre-handshaked peer streams. Sized small —
    // it only sees inbound LowID callbacks for files we're actively
    // downloading, which is naturally rate-limited by NAT-traversal
    // round-trips.
    let (est_inject_tx, est_inject_rx) =
        mpsc::channel::<ed2k::multi_source::EstablishedSource>(ESTABLISHED_SOURCE_CHANNEL_CAP);
    let expected_aich_master = expected_aich_bytes(pending.expected_aich.as_deref());
    let ms_download = MultiSourceDownload {
        transfer_id: pending.transfer_id,
        file_hash: hash_bytes,
        file_name: pending.file_name,
        file_size: pending.file_size,
        sources: download_sources,
        download_folders: state.download_folders.clone(),
        user_hash: state.user_hash,
        nickname: state.shared_nickname.clone(),
        tcp_port: advertised_tcp_port(state),
        udp_port: advertised_udp_port(state),
        bandwidth_limiter: bandwidth_limiter.clone(),
        control: pending.control,
        source_manager: Some(source_manager.clone()),
        comment_manager: Some(state.comment_manager.clone()),
        credit_manager: Some(credit_manager.clone()),
        shared_buddy_info: Some(state.shared_buddy_info.clone()),
        obfuscation_enabled: state.obfuscation_enabled,
        server_addr: state.server_addr,
        new_source_rx: Some(src_inject_rx),
        new_established_rx: Some(est_inject_rx),
        ed2k_limits: settings.ed2k_download_limits(),
        ember_hash,
        ed25519_public_key: ed25519_pubkey,
        ed25519_secret_key,
        friend_hashes: Some(friend_hashes.clone()),
        ember_payload: shared_ember_payload.clone(),
        ember_payload_generation: ember_payload_generation.clone(),
        ip_filter: Some(state.shared_ip_filter.clone()),
        banned_ips: Some(shared_banned_ips.clone()),
        external_ip: state.external_ip,
        aich_pending: Some(state.aich_recovery_pending.clone()),
        trusted_aich_master: expected_aich_master
            .or_else(|| state.aich_root_map.get(&hash_bytes).copied()),
        expected_aich_master,
        ember_file_hash: state
            .ember_content_hashes
            .get(&hash_bytes)
            .map(|pin| pin.digest)
            .unwrap_or([0u8; 32]),
        geoip: geoip.clone(),
        tracker_registry: Some(state.tracker_registry.clone()),
        sx_overhead: sx_overhead.clone(),
        epx_overhead: epx_overhead.clone(),
    };
    let dl_tid = ms_download.transfer_id.clone();
    let dl_tid2 = dl_tid.clone();
    info!(
        "Starting download {} ({}) with {} live source(s){} [try_start_from_known]",
        dl_tid,
        hex::encode(hash_bytes),
        live_sources.len(),
        if callback_stream_in_hand {
            " — adopting a firewalled peer's connect-back"
        } else if live_sources.is_empty() {
            " — parked peers only, worker waits for a firewalled connect-back"
        } else {
            ""
        }
    );
    state
        .active_source_senders
        .insert(dl_tid.clone(), src_inject_tx);
    state
        .active_established_senders
        .insert(dl_tid.clone(), est_inject_tx);
    let tx = dl_event_tx.clone();
    let tx2 = tx.clone();
    let old_tracker = state.tracker_registry.lock().get(&dl_tid2).cloned();
    if let Some(old_handle) = state.download_handles.remove(&dl_tid2) {
        debug!(
            "Aborting existing download task for {dl_tid2} before starting multi-source download"
        );
        // Same teardown the `StartDownload` path does. It used to be
        // defensible to skip it here because a worker reaching this point had
        // almost certainly already exited — but a transfer whose only peers are
        // parked now starts a worker that deliberately stays alive waiting for
        // a connect-back, so this can genuinely abort a live one.
        //
        // The waits run off the network task, matching `CancelDownload` and
        // `PauseDownload`: `abort()` cannot pre-empt a worker parked in
        // `spawn_blocking` (final verify, MD4, fsync), so joining it inline held
        // UDP receive, every timer and every IPC snapshot for up to 7 s. The
        // `.part` hand-off does not rely on this wait — `PART_WRITER_GATES` in
        // the write coordinator holds the new `PartFileWriter` until the old
        // writer thread has closed its handle, whichever start path spawned it.
        old_handle.abort();
        let teardown_tid = dl_tid2.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), old_handle).await;
            if let Some(tracker) = old_tracker {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    loop {
                        let idle = {
                            let t = tracker.read().await;
                            t.in_progress_part_count() == 0 && t.write_reservation_count() == 0
                        };
                        if idle {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                })
                .await;
            }
            debug!("Previous download worker for {teardown_tid} finished teardown");
        });
    }
    let generation = Some(ms_download.control.generation());
    let handle = tokio::spawn(async move {
        if let Err(e) = ms_download.run(tx).await {
            error!("Multi-source download failed: {e}");
            let kind = classify_error(&e.to_string());
            let _ = tx2
                .send(DownloadEvent::Failed {
                    transfer_id: dl_tid,
                    error: e.to_string(),
                    failure_kind: kind,
                    generation,
                })
                .await;
        }
    });
    state.download_handles.insert(dl_tid2, handle);

    true
}

#[cfg(test)]
mod disk_space_probe_tests {
    use super::*;

    #[test]
    fn available_space_is_compared_with_the_buffer_included() {
        let dir = std::path::Path::new("downloads");
        let needed = 10 * 1024 * 1024;
        let exact = needed + DISK_SPACE_BUFFER;
        assert!(disk_space_suffices(DiskSpaceProbe::Available(exact), dir, needed));
        assert!(!disk_space_suffices(DiskSpaceProbe::Available(exact - 1), dir, needed));
        assert!(!disk_space_suffices(DiskSpaceProbe::Available(0), dir, u64::MAX));
    }

    #[test]
    fn unknown_admits_and_missing_refuses() {
        let dir = std::path::Path::new("downloads");
        assert!(disk_space_suffices(DiskSpaceProbe::Unknown, dir, u64::MAX));
        assert!(!disk_space_suffices(DiskSpaceProbe::Missing, dir, 0));
    }

    #[test]
    fn cached_reading_is_ignored_when_stale_or_for_another_folder() {
        let dir = std::path::PathBuf::from("downloads");
        let taken = std::time::Instant::now();
        let mut cache = DiskSpaceCache::default();
        assert_eq!(cache.reading(&dir, taken), DiskSpaceProbe::Unknown);

        cache
            .readings
            .insert(dir.clone(), (DiskSpaceProbe::Available(123), taken));
        assert_eq!(cache.reading(&dir, taken), DiskSpaceProbe::Available(123));
        assert_eq!(
            cache.reading(&dir, taken + DISK_SPACE_READING_MAX_AGE),
            DiskSpaceProbe::Available(123)
        );
        assert_eq!(
            cache.reading(&dir, taken + DISK_SPACE_READING_MAX_AGE + std::time::Duration::from_secs(1)),
            DiskSpaceProbe::Unknown
        );
        assert_eq!(
            cache.reading(std::path::Path::new("elsewhere"), taken),
            DiskSpaceProbe::Unknown
        );

        cache
            .readings
            .insert(dir.clone(), (DiskSpaceProbe::Missing, taken));
        assert_eq!(cache.reading(&dir, taken), DiskSpaceProbe::Missing);
    }

    #[test]
    fn each_download_is_judged_on_the_volume_holding_its_part() {
        let current = std::path::PathBuf::from("current-folder");
        let earlier = std::path::PathBuf::from("earlier-folder");
        let offline = std::path::PathBuf::from("offline-folder");
        let now = std::time::Instant::now();
        let monitor = DiskSpaceMonitor::default();
        {
            let mut cache = monitor.cache.lock();
            cache
                .readings
                .insert(current.clone(), (DiskSpaceProbe::Available(u64::MAX / 2), now));
            cache
                .readings
                .insert(earlier.clone(), (DiskSpaceProbe::Available(0), now));
            cache
                .readings
                .insert(offline.clone(), (DiskSpaceProbe::Missing, now));
            cache.refreshing.extend([current.clone(), earlier.clone(), offline.clone()]);
        }
        let in_earlier = uuid::Uuid::new_v4().to_string();
        crate::storage::part_folders::note_located(&in_earlier, &earlier);
        let in_offline = uuid::Uuid::new_v4().to_string();
        crate::storage::part_folders::note_located(&in_offline, &offline);
        let unplaced = uuid::Uuid::new_v4().to_string();

        let mut volumes = PartVolumes::new(&monitor, current.clone());
        assert!(volumes.suffices(&unplaced, 1 << 30), "judged on the current folder");
        assert!(
            !volumes.suffices(&in_earlier, 1),
            "the full volume is the earlier folder's, where this `.part` grows"
        );
        assert!(
            volumes.suffices(&in_offline, 1),
            "an earlier folder that is offline holds the download, it does not fill it"
        );

        monitor
            .cache
            .lock()
            .readings
            .insert(current.clone(), (DiskSpaceProbe::Missing, now));
        let mut volumes = PartVolumes::new(&monitor, current.clone());
        assert!(!volumes.suffices(&unplaced, 0), "a missing current folder still refuses");
        let mut volumes = PartVolumes::new(&monitor, current).waiting_for_current(true);
        assert!(volumes.suffices(&unplaced, 1), "one the user chose for unfinished files is waited for");
    }

    fn download_row(id: &str, status: TransferStatus, total_size: u64, completed_size: u64) -> Transfer {
        Transfer {
            id: id.to_string(),
            file_name: format!("{id}.bin"),
            file_hash: "0".repeat(32),
            peer_id: String::new(),
            peer_name: String::new(),
            direction: TransferDirection::Download,
            status,
            progress: 0.0,
            speed: 0,
            total_size,
            transferred: 0,
            completed_size,
            started_at: 1_700_000_000,
            failure_reason: None,
            failure_code: None,
            failure_kind: None,
            failure_stage: None,
            priority: "normal".to_string(),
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
            ember_file_hash: None,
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

    #[test]
    fn a_late_cancelled_entry_does_not_replace_a_live_one() {
        let entry = |control: &Arc<TransferControl>| PendingDownload {
            transfer_id: "t".to_string(),
            file_hash: "0".repeat(32),
            file_name: "t.bin".to_string(),
            file_size: 1,
            expected_aich: None,
            control: control.clone(),
            search_count: 0,
            last_search_at: None,
            priority: 1,
        };
        let (old, live) = (TransferControl::new(), TransferControl::new());
        old.cancel();
        let mut pending = HashMap::new();
        assert!(insert_pending_download_bounded(&mut pending, "t".into(), entry(&old)));
        assert!(insert_pending_download_bounded(&mut pending, "t".into(), entry(&live)));
        assert!(!insert_pending_download_bounded(&mut pending, "t".into(), entry(&old)));
        assert!(Arc::ptr_eq(&pending["t"].control, &live));
    }

    /// A KAD search that found a source started the download whatever it was
    /// waiting for: queued ones ran past the cap, and one added paused read
    /// Active with nothing behind it.
    #[test]
    fn a_queued_or_paused_download_may_not_run_on_the_sources_it_finds() {
        let mut mgr = TransferManager::new(1);
        let pending = |id: &str, control: Arc<TransferControl>| PendingDownload {
            transfer_id: id.to_string(),
            file_hash: "0".repeat(32),
            file_name: format!("{id}.bin"),
            file_size: 1,
            expected_aich: None,
            control,
            search_count: 0,
            last_search_at: None,
            priority: 1,
        };
        assert!(mgr.enqueue(download_row("runs", TransferStatus::Searching, 1, 0)));
        assert!(!mgr.enqueue(download_row("queued", TransferStatus::Searching, 1, 0)));
        assert!(!mgr.enqueue(download_row("paused", TransferStatus::Paused, 1, 0)));

        assert!(pending_download_may_run(&mgr, &pending("runs", TransferControl::new())));
        assert!(
            !pending_download_may_run(&mgr, &pending("queued", TransferControl::new())),
            "over Max concurrent downloads"
        );
        // Added paused: the control is paused but was never cancelled.
        let paused = TransferControl::new();
        paused.pause();
        assert!(!pending_download_may_run(&mgr, &pending("paused", paused)));
        // Paused in the moment between its row and its control.
        let stopping = TransferControl::new();
        stopping.pause();
        assert!(!pending_download_may_run(&mgr, &pending("runs", stopping)));
        let cancelled = TransferControl::new();
        cancelled.cancel();
        assert!(!pending_download_may_run(&mgr, &pending("runs", cancelled)));
    }

    /// Part files are sparse, so a running download has not taken the space
    /// it still needs: that, and what a download started this tick needs, is
    /// held against the free space every later check sees.
    #[test]
    fn space_promised_to_running_downloads_is_not_offered_again() {
        const GIB: u64 = 1 << 30;
        let current = std::path::PathBuf::from("promised-folder");
        let monitor = DiskSpaceMonitor::default();
        {
            let mut cache = monitor.cache.lock();
            let reading = DiskSpaceProbe::Available(50 * GIB + DISK_SPACE_BUFFER);
            cache.readings.insert(current.clone(), (reading, std::time::Instant::now()));
            cache.refreshing.insert(current.clone());
        }
        let id = || uuid::Uuid::new_v4().to_string();
        let (running, paused, waiting) = (id(), id(), id());
        let mut mgr = TransferManager::new(10);
        mgr.active.insert(running.clone(), download_row(&running, TransferStatus::Active, 25 * GIB, 5 * GIB));
        mgr.active.insert(paused.clone(), download_row(&paused, TransferStatus::Paused, 40 * GIB, 0));
        mgr.active.insert(waiting.clone(), download_row(&waiting, TransferStatus::Active, 40 * GIB, 0));
        let mut pending = HashMap::new();
        pending.insert(
            waiting.clone(),
            PendingDownload {
                transfer_id: waiting.clone(),
                file_hash: "0".repeat(32),
                file_name: "waiting.bin".to_string(),
                file_size: 40 * GIB,
                expected_aich: None,
                control: crate::sharing::manager::TransferControl::new(),
                search_count: 0,
                last_search_at: None,
                priority: 1,
            },
        );

        let mut volumes = PartVolumes::new(&monitor, current);
        volumes.promise_running(&mgr, &pending);
        let (first, second) = (id(), id());
        assert!(volumes.suffices(&first, 30 * GIB), "50 GiB free, 20 GiB promised to the running one");
        assert!(!volumes.suffices(&first, 30 * GIB + 1));
        volumes.promise(&first, 30 * GIB);
        assert!(
            !volumes.suffices(&second, 1),
            "the room is taken by the one running and the one just started"
        );
    }

    /// Room promised to running downloads is not a full disk. Marked
    /// Insufficient, a download stayed stopped until somebody resumed it,
    /// though the space came free by itself.
    #[test]
    fn a_download_only_promises_stand_in_the_way_of_waits_for_them() {
        const GIB: u64 = 1 << 30;
        let current = std::path::PathBuf::from("waits-folder");
        let monitor = DiskSpaceMonitor::default();
        {
            let mut cache = monitor.cache.lock();
            let reading = DiskSpaceProbe::Available(50 * GIB + DISK_SPACE_BUFFER);
            cache.readings.insert(current.clone(), (reading, std::time::Instant::now()));
            cache.refreshing.insert(current.clone());
        }
        let id = || uuid::Uuid::new_v4().to_string();
        let (running, queued) = (id(), id());
        let mut mgr = TransferManager::new(50);
        mgr.active.insert(running.clone(), download_row(&running, TransferStatus::Active, 30 * GIB, 0));

        let mut volumes = PartVolumes::new(&monitor, current.clone());
        volumes.promise_running(&mgr, &HashMap::new());
        assert_eq!(volumes.room(&queued, 20 * GIB), DiskRoom::Fits);
        assert_eq!(volumes.room(&queued, 20 * GIB + 1), DiskRoom::Promised);
        assert_eq!(volumes.room(&queued, 50 * GIB), DiskRoom::Promised, "it fits an otherwise idle disk");
        assert_eq!(volumes.room(&queued, 50 * GIB + 1), DiskRoom::Full);

        mgr.active.clear();
        let mut volumes = PartVolumes::new(&monitor, current);
        volumes.promise_running(&mgr, &HashMap::new());
        assert_eq!(volumes.room(&queued, 50 * GIB), DiskRoom::Fits, "the running one was removed");
    }

    /// A part file that is not sparse (FAT32, exFAT, one made by 1.7.5) took
    /// its whole length when it was opened, so free space already excludes
    /// it: counting it again would hold every queued download as Insufficient.
    #[test]
    fn a_part_file_already_allocated_is_not_counted_again() {
        const GIB: u64 = 1 << 30;
        let current = std::path::PathBuf::from("allocated-folder");
        let monitor = DiskSpaceMonitor::default();
        {
            let mut cache = monitor.cache.lock();
            let reading = DiskSpaceProbe::Available(10 * GIB + DISK_SPACE_BUFFER);
            cache.readings.insert(current.clone(), (reading, std::time::Instant::now()));
            cache.refreshing.insert(current.clone());
        }
        let id = || uuid::Uuid::new_v4().to_string();
        let (allocated, sparse, queued) = (id(), id(), id());
        crate::storage::part_folders::note_part_allocation(&allocated, 40 * GIB, None);
        crate::storage::part_folders::note_part_allocation(&sparse, GIB, None);
        let mut mgr = TransferManager::new(10);
        mgr.active.insert(allocated.clone(), download_row(&allocated, TransferStatus::Active, 40 * GIB, 0));
        mgr.active.insert(sparse.clone(), download_row(&sparse, TransferStatus::Active, 5 * GIB, 2 * GIB));

        let mut volumes = PartVolumes::new(&monitor, current);
        assert_eq!(volumes.needed(&allocated, 40 * GIB, 0), 0);
        assert_eq!(volumes.needed(&sparse, 5 * GIB, 2 * GIB), 3 * GIB);
        assert_eq!(volumes.needed(&sparse, 5 * GIB, 0), 4 * GIB);
        assert_eq!(volumes.needed(&queued, 5 * GIB, 0), 5 * GIB);

        volumes.promise_running(&mgr, &HashMap::new());
        assert!(volumes.suffices(&queued, 7 * GIB), "only the sparse one's 3 GiB is promised");
        assert!(!volumes.suffices(&queued, 7 * GIB + 1));
    }

    /// A download whose part file already holds all it will write needs no
    /// free space at all, so a drive left short of the buffer by that very
    /// file does not park it as Insufficient.
    #[test]
    fn a_download_needing_no_more_space_is_not_held_to_the_buffer() {
        let current = std::path::PathBuf::from("full-drive-folder");
        let monitor = DiskSpaceMonitor::default();
        {
            let mut cache = monitor.cache.lock();
            let reading = DiskSpaceProbe::Available(DISK_SPACE_BUFFER / 5);
            cache.readings.insert(current.clone(), (reading, std::time::Instant::now()));
            cache.refreshing.insert(current.clone());
        }
        let id = uuid::Uuid::new_v4().to_string();
        let mut volumes = PartVolumes::new(&monitor, current);
        assert!(volumes.suffices(&id, 0));
        assert!(!volumes.suffices(&id, 1), "anything it still has to write is held to the buffer");
    }

    /// Two download folders on one volume read the same free space, so what
    /// is promised in one is not offered again in the other.
    #[test]
    fn folders_on_one_volume_share_its_promises() {
        const GIB: u64 = 1 << 30;
        let current = std::path::PathBuf::from("volume-current-folder");
        let earlier = std::path::PathBuf::from("volume-earlier-folder");
        let elsewhere = std::path::PathBuf::from("volume-elsewhere-folder");
        let monitor = DiskSpaceMonitor::default();
        {
            let mut cache = monitor.cache.lock();
            let now = std::time::Instant::now();
            for (folder, volume) in [(&current, 7), (&earlier, 7), (&elsewhere, 8)] {
                let reading = DiskSpaceProbe::Available(10 * GIB + DISK_SPACE_BUFFER);
                cache.readings.insert(folder.clone(), (reading, now));
                cache.volumes.insert(folder.clone(), Some(volume));
                cache.refreshing.insert(folder.clone());
            }
        }
        let id = || uuid::Uuid::new_v4().to_string();
        let (in_earlier, in_current, in_elsewhere) = (id(), id(), id());
        crate::storage::part_folders::note_located(&in_earlier, &earlier);
        crate::storage::part_folders::note_located(&in_elsewhere, &elsewhere);

        let mut volumes = PartVolumes::new(&monitor, current);
        volumes.promise(&in_earlier, 8 * GIB);
        assert!(volumes.suffices(&in_current, 2 * GIB));
        assert!(
            !volumes.suffices(&in_current, 2 * GIB + 1),
            "the earlier folder's promise is on the current folder's volume"
        );
        assert!(volumes.suffices(&in_elsewhere, 10 * GIB), "another volume keeps its own room");
    }

    async fn wait_for_refresh(monitor: &DiskSpaceMonitor) {
        for _ in 0..500 {
            if monitor.cache.lock().refreshing.is_empty() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("background disk-space refresh never finished");
    }

    #[tokio::test]
    async fn monitor_answers_from_the_last_background_reading() {
        let monitor = DiskSpaceMonitor::default();
        let dir = std::env::temp_dir();

        let asked = std::time::Instant::now();
        assert_eq!(monitor.reading_and_refresh(&dir), (DiskSpaceProbe::Unknown, None));
        assert!(monitor.cache.lock().refreshing.contains(&dir));
        wait_for_refresh(&monitor).await;

        let (probe, taken) = monitor.reading_and_refresh(&dir);
        assert!(matches!(probe, DiskSpaceProbe::Available(_)));
        assert!(taken.is_some_and(|taken| taken >= asked), "dated from when its query began");
        assert!(monitor.volume(&dir).is_some(), "the refresh names the folder's volume");
        wait_for_refresh(&monitor).await;
    }

    /// A folder's volume is looked up on its first use, before any reading,
    /// so two folders on one volume share promises from the start.
    #[tokio::test]
    async fn a_folders_volume_is_known_from_its_first_use() {
        const GIB: u64 = 1 << 30;
        let base = std::env::temp_dir().join(format!("ember-volume-first-use-{}", uuid::Uuid::new_v4()));
        let (current, earlier) = (base.join("current"), base.join("earlier"));
        std::fs::create_dir_all(&current).unwrap();
        std::fs::create_dir_all(&earlier).unwrap();
        let monitor = DiskSpaceMonitor::default();
        let in_earlier = uuid::Uuid::new_v4().to_string();
        crate::storage::part_folders::note_located(&in_earlier, &earlier);

        let folders = PartVolumes::folders_of(&current, [in_earlier.as_str()]);
        assert_eq!(folders, HashSet::from([current.clone(), earlier.clone()]));
        monitor.resolve_volumes(folders).await;
        assert!(monitor.volume(&current).is_some());
        assert_eq!(monitor.volume(&current), monitor.volume(&earlier));
        {
            let mut cache = monitor.cache.lock();
            let reading = DiskSpaceProbe::Available(10 * GIB + DISK_SPACE_BUFFER);
            cache.readings.insert(current.clone(), (reading, std::time::Instant::now()));
            cache.refreshing.extend([current.clone(), earlier.clone()]);
        }
        let mut volumes = PartVolumes::new(&monitor, current);
        volumes.promise(&in_earlier, 8 * GIB);
        assert!(
            !volumes.suffices(&uuid::Uuid::new_v4().to_string(), 2 * GIB + 1),
            "the earlier folder has no reading yet, and its promise still counts"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// On a drive without sparse files a started download takes its whole
    /// length at once. A reading whose query began before that still counts
    /// the space free, so the download's need is held against it until a
    /// later reading; a `.part` restored from before this run never is.
    #[test]
    fn an_allocation_newer_than_the_reading_is_still_counted() {
        const GIB: u64 = 1 << 30;
        let current = std::path::PathBuf::from("allocation-dating-folder");
        let monitor = DiskSpaceMonitor::default();
        let read_at = std::time::Instant::now();
        {
            let mut cache = monitor.cache.lock();
            cache.readings.insert(current.clone(), (DiskSpaceProbe::Available(10 * GIB), read_at));
            cache.refreshing.insert(current.clone());
        }
        let id = || uuid::Uuid::new_v4().to_string();
        let (started, restored, reopened) = (id(), id(), id());
        let after = read_at + std::time::Duration::from_millis(5);
        crate::storage::part_folders::note_part_allocation(&started, 4 * GIB, Some(after));
        crate::storage::part_folders::note_part_allocation(&restored, 4 * GIB, None);
        crate::storage::part_folders::note_part_allocation(&reopened, 4 * GIB, None);
        crate::storage::part_folders::note_part_allocation(&reopened, 4 * GIB, Some(after));

        let mut volumes = PartVolumes::new(&monitor, current.clone());
        assert_eq!(volumes.needed(&started, 4 * GIB, 0), 4 * GIB, "the reading predates it");
        assert_eq!(volumes.needed(&restored, 4 * GIB, 0), 0);
        assert_eq!(volumes.needed(&reopened, 4 * GIB, 0), 0, "reopened, it was allocated all along");

        monitor
            .cache
            .lock()
            .readings
            .insert(current.clone(), (DiskSpaceProbe::Available(6 * GIB), after));
        let mut volumes = PartVolumes::new(&monitor, current);
        assert_eq!(volumes.needed(&started, 4 * GIB, 0), 0, "a later reading has it taken");
    }

    #[tokio::test]
    async fn monitor_never_starts_a_second_refresh_while_one_is_running() {
        let monitor = DiskSpaceMonitor::default();
        let dir = std::env::temp_dir();
        monitor.cache.lock().refreshing.insert(dir.clone());

        assert_eq!(monitor.reading_and_refresh(&dir).0, DiskSpaceProbe::Unknown);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let cache = monitor.cache.lock();
        assert!(cache.refreshing.contains(&dir));
        assert!(cache.readings.is_empty());
    }
}

#[cfg(test)]
mod kad_source_search_interval_tests {
    use super::*;

    #[test]
    fn first_search_is_immediate_then_hours_apart_up_to_seven() {
        let hours = |n: u64| std::time::Duration::from_secs(n * 3600);
        assert_eq!(kad_source_search_interval(0), std::time::Duration::ZERO);
        assert_eq!(kad_source_search_interval(1), hours(1));
        assert_eq!(kad_source_search_interval(2), hours(2));
        assert_eq!(kad_source_search_interval(7), hours(7));
        assert_eq!(kad_source_search_interval(u32::MAX), hours(7));
    }

    /// An evicted search gives its file back the wait it started.
    #[test]
    fn undoing_an_evicted_search_makes_the_file_due_again() {
        let now = std::time::Instant::now();
        let mut clocks: HashMap<String, (std::time::Instant, u32)> = HashMap::new();
        clocks.insert("first".into(), (now, 1));
        undo_kad_source_search(&mut clocks, "first", now);
        assert!(!clocks.contains_key("first"), "a first search leaves no clock behind");

        undo_kad_source_search(&mut clocks, "unknown", now);
        assert!(clocks.is_empty());

        clocks.insert("third".into(), (now, 3));
        undo_kad_source_search(&mut clocks, "third", now);
        // Absent only when an `Instant` this close to boot cannot be moved
        // back two hours.
        if let Some(&(at, count)) = clocks.get("third") {
            assert_eq!(count, 2);
            assert!(now.saturating_duration_since(at) >= kad_source_search_interval(2));
        }
    }
}
