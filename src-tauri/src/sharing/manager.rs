use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::network::ed2k::transfer::TransferFailureCode;
use crate::types::*;

/// eMule-style rolling window speed measurement.
/// Stores (cumulative_bytes, timestamp) pairs over a sliding window.
///
/// Sized to where the status-bar total sits. `BandwidthLimiter::update_speeds`
/// smooths one-second samples keeping `SPEED_SMOOTHING_NEW` of the new one, so
/// its step response settles over roughly `1 / (1 - 0.7)` = 3.3 seconds. A row
/// and the total are the same traffic measured twice, and a user adds the rows
/// up and compares them against the total — so the two have to answer on the
/// same timescale. At the old ten seconds they did not: a slot handover dipped
/// the total at once while every row still showed its pre-handover rate, which
/// is what made the slot sum read as more than both the total and the
/// configured limit.
///
/// Rounded down rather than up, deliberately. Slightly quicker than the total
/// means rows lead it through a change instead of trailing above it, so what
/// divergence is left puts the sum under the total rather than over — the
/// direction that does not look like the limit being breached.
///
/// This is also the *floor* the displayed rate is divided by, not only the
/// ceiling the history is pruned to, and the two being one number is the whole
/// point. They were separate — a three-second window against a one-second
/// floor — and a row therefore answered on the window's timescale only once it
/// had three seconds of history. For its first three seconds it was three
/// times more responsive than the total, which is exactly the moment a slot
/// handover creates a fresh row: the departing slot's bytes left the total to
/// dip while the arriving slot divided a token-bucket burst by one second and
/// printed several times the configured limit.
const SPEED_WINDOW_MS: u128 = 3_000;
/// How long a row keeps its last rate with no progress event before decaying to
/// zero, and how long an active download may be quiet and still read healthy.
///
/// Deliberately longer than [`SPEED_WINDOW_MS`]: that window is a display
/// choice about smoothing, while this answers "has this transfer stopped", and
/// one that has gone quiet for three seconds has not stopped. The two were a
/// single constant until the window was shortened to track the status bar.
const SPEED_IDLE_MS: u128 = 10_000;
// Both relations are between constants, so state them where they are decided
// and let a bad edit fail the build rather than a test run.
const _: () = assert!(
    SPEED_IDLE_MS > SPEED_WINDOW_MS,
    "a transfer quiet for less than one averaging window has not stopped",
);
const MAX_SPEED_SAMPLES: usize = 500;
const ACTIVE_DEGRADED_SECS: i64 = 20;
const ACTIVE_STALLED_SECS: i64 = 60;
const SEARCHING_DEGRADED_SECS: i64 = 45;
/// How long a download may hold a slot of Max downloads while it searches for
/// a source to start on; see [`TransferManager::note_idle_downloads`].
const SLOT_SEARCH_GRACE: std::time::Duration = std::time::Duration::from_secs(60);
/// The same for one whose sources send it nothing: unreachable, or with us
/// still in their queues.
const SLOT_WAIT_GRACE: std::time::Duration = std::time::Duration::from_secs(5 * 60);
const QUEUED_DEGRADED_SECS: i64 = 300;
/// How many finished rows `completed` keeps; see
/// [`TransferManager::push_finished`].
pub const MAX_FINISHED_ROWS: usize = 1000;
/// How many failed downloads `completed` keeps besides those: as many as
/// there can be pending downloads (`MAX_PENDING_DOWNLOADS`).
pub const MAX_FAILED_ROWS: usize = 10_000;

/// Global "preview priority for all downloads" preference (eMule's global
/// preview option). When set, [`TransferControl::is_preview_priority`] reports
/// `true` for every transfer regardless of its per-file toggle, so the
/// chunk selector front-loads each download's first and last part. Mutated
/// from the network task when settings load / change; read on the hot
/// chunk-selection path, hence a lock-free atomic.
static GLOBAL_PREVIEW_PRIORITY: AtomicBool = AtomicBool::new(false);

/// Set the global preview-priority preference. Takes effect immediately for
/// all in-flight and future downloads (next chunk selection).
pub fn set_global_preview_priority(enabled: bool) {
    GLOBAL_PREVIEW_PRIORITY.store(enabled, Ordering::Release);
}

static NEXT_CONTROL_GENERATION: AtomicU64 = AtomicU64::new(1);

pub struct TransferControl {
    /// Unique per control for the life of the process, never reused. A
    /// worker's terminal events carry it, so one sent by a worker whose
    /// control has since been replaced can be told from the current worker's.
    generation: u64,
    cancelled: AtomicBool,
    /// Set only when this transfer's `.part` is about to be deleted (Cancel /
    /// Remove from List), never on Pause or Stop. Handed to the part-file
    /// writer so it can drop its handle without the trailing fsync — see
    /// [`TransferControl::discard`].
    discarding: Arc<AtomicBool>,
    paused: AtomicBool,
    cancel_notify: tokio::sync::Notify,
    pause_notify: tokio::sync::Notify,
    preview_priority: AtomicBool,
    /// Set by the download worker once `preview_file` would succeed for this
    /// transfer (first part verified + previewable media type). Read by
    /// [`TransferManager::get_all`] to drive the UI's Preview-button state.
    preview_ready: AtomicBool,
    /// Download priority ordinal (verylow=0 .. release=5; default normal=2),
    /// mirrored from [`Transfer::priority`] so the multi-source download worker
    /// can bias global connection-slot acquisition without a manager round-trip.
    download_priority: AtomicU8,
    /// Mirrored from [`Transfer::friends_only`] for the download worker, which
    /// must not ask a friend for this file over plain eD2K (see
    /// `friend_refuses_plain_ed2k`). Only ever set, like the flag it mirrors.
    friends_only: AtomicBool,
    /// Display name applied by Rename while a download is running. Completion
    /// and the `.part.met` sidecar both read this so a rename sticks even on
    /// the callback path, whose tracker is not in the shared registry.
    pending_rename: std::sync::Mutex<PendingRename>,
    /// Held while the finish of a verified download begins and while the
    /// user's pause, stop, cancel or removal of it is decided, so neither can
    /// slip between the other's check and its act.
    finish_gate: std::sync::Mutex<()>,
    /// The worker has begun moving the verified file into place, on a task no
    /// stop reaches: one now would leave the moved file with no row, or delete
    /// the `.part` mid-copy. Set only with `finish_gate` held.
    finishing: AtomicBool,
}

/// A rename waiting for completion, and whether completion has already read
/// the name it moves the file under. One lock for both, so a rename either
/// lands before that read or is refused — never accepted after it.
#[derive(Default)]
struct PendingRename {
    name: Option<String>,
    sealed: bool,
}

impl std::fmt::Debug for TransferControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransferControl")
            .field("cancelled", &self.is_cancelled())
            .field("paused", &self.is_paused())
            .finish()
    }
}

impl TransferControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            generation: NEXT_CONTROL_GENERATION.fetch_add(1, Ordering::Relaxed),
            cancelled: AtomicBool::new(false),
            discarding: Arc::new(AtomicBool::new(false)),
            paused: AtomicBool::new(false),
            cancel_notify: tokio::sync::Notify::new(),
            pause_notify: tokio::sync::Notify::new(),
            preview_priority: AtomicBool::new(false),
            preview_ready: AtomicBool::new(false),
            download_priority: AtomicU8::new(2),
            friends_only: AtomicBool::new(false),
            pending_rename: std::sync::Mutex::new(PendingRename::default()),
            finish_gate: std::sync::Mutex::new(()),
            finishing: AtomicBool::new(false),
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Begin the finish of a verified download: the move into place. `false`
    /// when a stop came first, which the worker then honours instead.
    pub fn begin_finishing(&self) -> bool {
        let _gate = self.finish_gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_cancelled() {
            return false;
        }
        self.finishing.store(true, Ordering::Release);
        true
    }

    /// The move [`Self::begin_finishing`] began has failed and is over, with
    /// the `.part` where it was: the user's stops act on the row again. Only
    /// for the worker that began it, once nothing is moving any more.
    pub fn finishing_failed(&self) {
        let _gate = self.finish_gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.finishing.store(false, Ordering::Release);
    }

    /// Whether the finish has begun (see [`Self::begin_finishing`]).
    pub fn is_finishing(&self) -> bool {
        self.finishing.load(Ordering::Acquire)
    }

    /// Run `stop`, a user's pause, stop, cancel or removal of this transfer,
    /// unless its finish has begun, in which case nothing is done and the
    /// row is left to complete. Whether it ran.
    pub fn stop_unless_finishing(&self, stop: impl FnOnce(&Self)) -> bool {
        let _gate = self.finish_gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if self.is_finishing() {
            return false;
        }
        stop(self);
        true
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_notify.notify_waiters();
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::Release);
        // Wake any per-source data loop parked on `wait_cancel_or_pause` so it
        // can send a graceful OP_CANCELTRANSFER to its peer (eMule's
        // CPartFile::PauseFile notifies every DS_DOWNLOADING source) before the
        // worker is torn down by the `PauseDownload` network command.
        self.pause_notify.notify_waiters();
    }

    /// Undo everything a pause set — both flags.
    ///
    /// Pause sets `paused` *and* `cancelled` (the latter is how the worker and
    /// its detached per-source children are torn down; see [`Self::cancel`],
    /// which Pause and Stop share with Cancel). Clearing only `paused` left the
    /// registered control — the same `Arc` the row's `PendingDownload` holds —
    /// permanently cancelled. For an active row that is masked, because
    /// `start_promoted_downloads` installs a fresh control. For a row that
    /// resume leaves in the queue (the concurrency cap is still full) nothing
    /// ever replaces it, and the source-retry timer skips on either flag — so
    /// the row read `Queued`/`Searching` while doing zero source discovery, and
    /// only started, from a cold source list, if a slot happened to free up.
    ///
    /// Safe to clear here: this is reachable only from
    /// [`TransferManager::resume`], which finds the row in `active` or `queue`.
    /// A cancelled or removed transfer is in neither, and a paused worker has
    /// already been aborted rather than merely signalled, so un-cancelling
    /// cannot revive one.
    pub fn resume(&self) {
        self.paused.store(false, Ordering::Release);
        self.cancelled.store(false, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Cancel *and* mark this transfer's `.part` as about to be deleted.
    ///
    /// Only for Cancel and Remove-from-List. Pause and Stop must use
    /// [`TransferControl::cancel`]: they keep the `.part` and its `.part.met`
    /// for resume, so the writer still has to drain its queue and fsync.
    /// Discarding skips both, which is what lets Windows delete the file
    /// instead of failing on a handle held open by a multi-GB fsync.
    pub fn discard(&self) {
        self.discarding.store(true, Ordering::Release);
        self.cancel();
    }

    /// Clone of the discard flag for the part-file writer, which runs on a
    /// std thread and cannot await `wait_cancelled`.
    pub fn discarding_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.discarding)
    }

    /// Resolves as soon as the control is cancelled. Used by network tasks
    /// that may be parked in socket I/O: checking `is_cancelled()` between
    /// reads is not enough for an immediate Stop/Disconnect because a pending
    /// read can wait until its timeout. Racing the transfer future against this
    /// notification lets the task drop the socket future immediately.
    pub async fn wait_cancelled(&self) {
        loop {
            // Register the waiter BEFORE checking the flag. `Notify` only
            // wakes already-registered waiters and stores no permit, so a
            // `notify_waiters()` that races the flag check would otherwise be
            // lost — leaving a task parked on a long socket read until it
            // times out. `enable()` arms the future so any cancel after this
            // point is observed by the `.await` below.
            let notified = self.cancel_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
            if self.is_cancelled() {
                return;
            }
        }
    }

    /// Resolves as soon as the control is cancelled **or** paused. The
    /// per-source data-receive loop races its socket read against this so that,
    /// on either a user Stop/Cancel or a user Pause, it can send
    /// OP_CANCELTRANSFER to the peer it is actively downloading from before the
    /// task unwinds — mirroring eMule's `CPartFile::PauseFile`, which walks its
    /// source list and notifies every `DS_DOWNLOADING` peer so the uploader
    /// frees our slot immediately instead of waiting to notice a dropped
    /// socket. Pause keeps the transfer's source knowledge (so resume is fast);
    /// only the active wire transfer is told to stop.
    pub async fn wait_cancel_or_pause(&self) {
        loop {
            // Arm both waiters BEFORE re-checking the flags so a
            // `notify_waiters()` racing the check is not lost (see
            // `wait_cancelled` for the full rationale).
            let cancelled = self.cancel_notify.notified();
            let paused = self.pause_notify.notified();
            tokio::pin!(cancelled, paused);
            cancelled.as_mut().enable();
            paused.as_mut().enable();
            if self.is_cancelled() || self.is_paused() {
                return;
            }
            tokio::select! {
                _ = cancelled => {}
                _ = paused => {}
            }
            if self.is_cancelled() || self.is_paused() {
                return;
            }
        }
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn set_preview_priority(&self, enabled: bool) {
        self.preview_priority.store(enabled, Ordering::Release);
    }

    /// True when first/last-part prioritization should apply to this transfer:
    /// either its own per-file toggle is on, or the global "preview priority
    /// for all downloads" preference is enabled.
    pub fn is_preview_priority(&self) -> bool {
        self.preview_priority.load(Ordering::Acquire)
            || GLOBAL_PREVIEW_PRIORITY.load(Ordering::Acquire)
    }

    /// Mark whether a live preview would currently succeed (set by the worker
    /// as parts verify). Drives the UI Preview-button enablement.
    pub fn set_preview_ready(&self, ready: bool) {
        self.preview_ready.store(ready, Ordering::Release);
    }

    pub fn is_preview_ready(&self) -> bool {
        self.preview_ready.load(Ordering::Acquire)
    }

    pub fn set_download_priority_ordinal(&self, ord: u8) {
        self.download_priority.store(ord, Ordering::Release);
    }

    pub fn download_priority_ordinal(&self) -> u8 {
        self.download_priority.load(Ordering::Acquire)
    }

    pub fn mark_friends_only(&self) {
        self.friends_only.store(true, Ordering::Release);
    }

    pub fn is_friends_only(&self) -> bool {
        self.friends_only.load(Ordering::Acquire)
    }

    /// False once completion has read the name: the file is about to be (or
    /// has been) moved under it, so a rename now would only relabel the row.
    #[must_use]
    pub fn set_pending_rename(&self, name: &str) -> bool {
        let mut slot = self.pending_rename.lock().unwrap_or_else(|e| e.into_inner());
        if slot.sealed {
            return false;
        }
        slot.name = Some(name.to_string());
        true
    }

    pub fn pending_rename(&self) -> Option<String> {
        self.pending_rename
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .name
            .clone()
    }

    /// The rename completion must apply, read for the last time: later
    /// renames are refused by [`Self::set_pending_rename`].
    pub fn seal_pending_rename(&self) -> Option<String> {
        let mut slot = self.pending_rename.lock().unwrap_or_else(|e| e.into_inner());
        slot.sealed = true;
        slot.name.clone()
    }
}

pub struct TransferManager {
    pub active: HashMap<String, Transfer>,
    pub queue: VecDeque<Transfer>,
    pub completed: Vec<Transfer>,
    pub max_concurrent: u32,
    /// Running downloads receiving nothing, with when that was first seen.
    idle_since: HashMap<String, Instant>,
    /// Those idle for long enough to hold no slot any more.
    slot_yielded: HashSet<String>,
    /// Rolling speed history per transfer: VecDeque of (cumulative_bytes, Instant)
    speed_history: HashMap<String, VecDeque<(u64, Instant)>>,
    controls: HashMap<String, Arc<TransferControl>>,
    /// Restored downloads whose re-verification has not reported back yet.
    /// That check runs on the blocking pool, where Pause and Stop cannot stop
    /// it, and its result is sent whatever happened to the row meanwhile.
    /// Keyed to the generation of the control the check reports under.
    restore_verifications: HashMap<String, u64>,
    /// Restored downloads that went straight into `active` for their
    /// re-verification. Should it not finish them, they take a download slot
    /// only if one is free.
    restore_rejoins: HashSet<String>,
    /// Failed downloads whose `.part` was there when last looked at: the ones
    /// Resume can pick up where they stopped.
    failed_partials: HashSet<String>,
    /// Per-transfer source details (eMule-style per-source tracking)
    source_details: HashMap<String, Vec<crate::types::SourceInfo>>,
    /// Bumped by every structural change to `queue` made here. Nothing
    /// outside this file reorders the queue; code that starts to must call
    /// [`Self::queue_changed`] too.
    completed_generation: u64,
    queue_generation: u64,
    queue_index: std::sync::Mutex<QueueIndex>,
    revisions: std::sync::Mutex<TransferRevisions>,
    /// Whether the downloads the last session left unfinished are back in
    /// the lists. They arrive only once `known.met` and their `.part` files
    /// have been read, well after the first poll can be answered.
    pub restored: bool,
}

/// Declares the closed set of health explanations a download row can show,
/// each bound to a stable code.
///
/// Same split, and the same reasons, as `TransferFailureCode` in
/// `network::ed2k::transfer`: the English is for logs and for a UI older than
/// the backend, the code is what the UI translates.
/// `scripts/backend-codes.test.mjs` parses this table to require a translation
/// in all ten locales before a new variant can ship.
macro_rules! transfer_health_codes {
    ($($variant:ident => $code:literal, $message:literal;)+) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum TransferHealthCode {
            $($variant,)+
        }

        impl TransferHealthCode {
            /// Every variant, in declaration order. Test-only: production code
            /// always has a variant in hand.
            #[cfg(test)]
            pub const ALL: &'static [TransferHealthCode] = &[$(TransferHealthCode::$variant,)+];

            /// Stable identifier carried to the UI as `Transfer::health_code`.
            pub fn as_code(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)+
                }
            }

            /// English rendering, stored in `Transfer::health_reason`.
            /// `{reason}` is filled from the row's failure code.
            pub fn message(self) -> &'static str {
                match self {
                    $(Self::$variant => $message,)+
                }
            }
        }
    };
}

transfer_health_codes! {
    QueuedSources => "queued_sources", "Waiting on queued sources";
    WaitingSources => "waiting_sources", "Waiting for sources";
    NoData => "no_data", "Connected but not receiving data";
    Idle => "idle", "Transfer is active but idle";
    RetryingSources => "retrying_sources", "Retrying known sources";
    StillSearching => "still_searching", "Still searching for sources";
    NoSources => "no_sources", "No sources available";
    WaitingSlot => "waiting_slot", "Waiting for an upload slot";
    RetryingAfter => "retrying_after", "Retrying after {reason}";
}

impl TransferHealthCode {
    /// The composed English for [`Self::RetryingAfter`]. The tail is the
    /// case-flattened failure the retry is reacting to, which the row also
    /// carries as `failure_code` — so the UI recomposes it from two translated
    /// halves rather than needing a message per failure.
    pub fn retrying_after(failure: TransferFailureCode) -> String {
        Self::RetryingAfter
            .message()
            .replace("{reason}", &failure.message().to_lowercase())
    }
}

#[derive(Debug, Clone)]
pub struct TransferHealthUpdate {
    pub id: String,
    pub health: TransferHealth,
    pub health_reason: Option<String>,
    pub health_code: Option<String>,
    pub stalled_since: Option<i64>,
    pub failure_reason: Option<String>,
    pub failure_code: Option<String>,
    pub failure_kind: Option<String>,
    pub failure_stage: Option<String>,
}

pub struct SpeedReset {
    pub id: String,
}

/// What [`TransferManager::resume_many`] changed.
#[derive(Debug, Default)]
pub struct BatchResume {
    /// Queued rows moved into `active`, in queue order; the caller starts them.
    pub promoted: Vec<Transfer>,
    /// `active` rows resumed in place from `Paused`/`Insufficient`. They have
    /// no worker behind them, so the caller restarts them.
    pub restart_ids: Vec<String>,
    /// Status after the resume of every requested row found in `active` or
    /// the queue, in request order.
    pub statuses: Vec<(String, TransferStatus)>,
}

/// Removals remembered for [`TransferManager::get_transfers_since`]. A caller
/// further behind than this gets a full snapshot instead of a delta.
const MAX_REVISION_TOMBSTONES: usize = 4096;

const FINGERPRINT_SEED: u64 = 0x243F_6A88_85A3_08D3;

#[inline]
fn mix_word(h: u64, w: u64) -> u64 {
    (h ^ w).wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29)
}

/// Each step is a bijection in the running state and in the input word, so
/// two equal-length inputs that differ in a single 8-byte word always hash
/// differently.
fn mix_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    h = mix_word(h, bytes.len() as u64);
    let (words, rest) = bytes.as_chunks::<8>();
    for &word in words {
        h = mix_word(h, u64::from_le_bytes(word));
    }
    if !rest.is_empty() {
        let mut word = [0u8; 8];
        word[..rest.len()].copy_from_slice(rest);
        h = mix_word(h, u64::from_le_bytes(word));
    }
    h
}

/// Fingerprint of `value`'s JSON form — the bytes the UI would receive — so a
/// row reads as changed exactly when its payload would. `buf` is scratch
/// space reused across calls.
pub fn serde_fingerprint<T: serde::Serialize + ?Sized>(buf: &mut Vec<u8>, value: &T) -> u64 {
    buf.clear();
    let _ = serde_json::to_writer(&mut *buf, value);
    mix_bytes(FINGERPRINT_SEED, buf)
}

/// Rows changed since a caller's last [`TransferManager::get_transfers_since`].
#[derive(Debug, Clone, serde::Serialize)]
pub struct TransferDelta {
    /// Identifies this tracker; a caller holding another epoch's revision
    /// (the backend restarted under it) is answered with a full snapshot.
    pub epoch: u64,
    pub revision: u64,
    /// `transfers` is every row and `removed` is empty; the caller replaces
    /// its copy instead of merging.
    pub full: bool,
    pub transfers: Vec<Transfer>,
    pub removed: Vec<String>,
    /// [`TransferManager::restored`]: until it is set, a row the caller has
    /// not seen yet may still be on its way.
    pub restored: bool,
    /// Every Failed download Resume can continue, in full on each answer: a
    /// partial checked after the row failed changes no row.
    pub resumable_failed: Vec<String>,
}

struct RowRevision {
    fingerprint: u64,
    revision: u64,
    pass: u64,
    /// True while this row lives in `TransferManager::completed`, so a delta
    /// poll that skips the unchanged `completed` ring preserves its entry
    /// instead of emitting a bogus removal tombstone.
    in_completed: bool,
}

/// Change detection by fingerprint rather than by instrumenting writers: the
/// row collections are public and mutated in place from the network task, so
/// no set of setters could see every change.
struct TransferRevisions {
    epoch: u64,
    revision: u64,
    pass: u64,
    /// `(completed_generation, completed.len())` at the last full pass that
    /// fingerprinted `completed`. When unchanged and the caller already has
    /// `completed_synced_rev`, `sync` skips `completed` completely instead of
    /// JSON-serializing up to 11,000 finished/failed rows on every 3s poll.
    last_completed_stamp: Option<(u64, usize)>,
    completed_synced_rev: u64,
    rows: HashMap<String, RowRevision>,
    tombstones: VecDeque<(u64, String)>,
    /// Revision of the newest tombstone dropped for space; a delta from any
    /// earlier revision would miss that removal.
    floor: u64,
    buf: Vec<u8>,
}

impl TransferRevisions {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        // Kept under 2^53 so the UI can hold it in a JS number exactly.
        let epoch = (nanos ^ (u64::from(std::process::id()) << 32)) & ((1u64 << 53) - 1);
        Self {
            epoch: epoch.max(1),
            revision: 0,
            pass: 0,
            last_completed_stamp: None,
            completed_synced_rev: 0,
            rows: HashMap::new(),
            tombstones: VecDeque::new(),
            floor: 0,
            buf: Vec::new(),
        }
    }

    /// Fingerprint every live row (and `completed` whenever `completed` has
    /// changed since the last pass, or the caller needs rows from before
    /// `completed_synced_rev`), stamp the changed ones with a new revision,
    /// and return rows newer than `since` (all of them when `since` is `None`).
    fn sync<'a>(
        &mut self,
        live_rows: impl Iterator<Item = (&'a Transfer, bool)>,
        completed_rows: impl Iterator<Item = (&'a Transfer, bool)>,
        completed_stamp: (u64, usize),
        since: Option<u64>,
    ) -> Vec<(&'a Transfer, bool)> {
        let scan_completed = since.is_none()
            || self.last_completed_stamp != Some(completed_stamp)
            || since.is_some_and(|s| s < self.completed_synced_rev);
        self.pass = self.pass.wrapping_add(1);
        let pass = self.pass;
        let next = self.revision + 1;
        let mut bumped = false;
        let mut out = Vec::new();
        let mut visit = |transfer: &'a Transfer, preview_ready: bool, in_completed: bool| {
            let fingerprint = mix_word(
                serde_fingerprint(&mut self.buf, transfer),
                u64::from(preview_ready),
            );
            let revision = match self.rows.get_mut(transfer.id.as_str()) {
                Some(entry) if entry.pass == pass => {
                    // A duplicate id: `get_all` reports both copies, so the
                    // snapshot does too, but only the first is tracked.
                    if since.is_none() {
                        out.push((transfer, preview_ready));
                    }
                    return;
                }
                Some(entry) => {
                    entry.pass = pass;
                    entry.in_completed = in_completed;
                    if entry.fingerprint != fingerprint {
                        entry.fingerprint = fingerprint;
                        entry.revision = next;
                        bumped = true;
                    }
                    entry.revision
                }
                None => {
                    self.rows.insert(
                        transfer.id.clone(),
                        RowRevision {
                            fingerprint,
                            revision: next,
                            pass,
                            in_completed,
                        },
                    );
                    bumped = true;
                    next
                }
            };
            if since.is_none_or(|since| revision > since) {
                out.push((transfer, preview_ready));
            }
        };
        for (transfer, preview_ready) in live_rows {
            visit(transfer, preview_ready, false);
        }
        if scan_completed {
            for (transfer, preview_ready) in completed_rows {
                visit(transfer, preview_ready, true);
            }
        }
        let mut removed = Vec::new();
        self.rows.retain(|id, entry| {
            if entry.pass == pass || (!scan_completed && entry.in_completed) {
                true
            } else {
                removed.push(id.clone());
                false
            }
        });
        if !removed.is_empty() {
            bumped = true;
            for id in removed {
                self.tombstones.push_back((next, id));
            }
            while self.tombstones.len() > MAX_REVISION_TOMBSTONES {
                if let Some((revision, _)) = self.tombstones.pop_front() {
                    self.floor = self.floor.max(revision);
                }
            }
        }
        if bumped {
            self.revision = next;
        }
        if scan_completed {
            self.last_completed_stamp = Some(completed_stamp);
            self.completed_synced_rev = self.revision;
        }
        out
    }

    fn removed_since(&self, since: u64) -> Vec<String> {
        let start = self.tombstones.partition_point(|(revision, _)| *revision <= since);
        self.tombstones
            .iter()
            .skip(start)
            .map(|(_, id)| id.clone())
            .collect()
    }
}

/// `id -> position` for the queue, rebuilt whenever the queue's structure
/// changed and double-checked on every hit.
#[derive(Default)]
struct QueueIndex {
    generation: u64,
    len: usize,
    positions: HashMap<String, usize>,
}

impl QueueIndex {
    fn rebuild(&mut self, queue: &VecDeque<Transfer>, generation: u64) {
        self.positions.clear();
        for (pos, transfer) in queue.iter().enumerate() {
            // First occurrence wins, as `iter().find` would.
            self.positions.entry(transfer.id.clone()).or_insert(pos);
        }
        self.generation = generation;
        self.len = queue.len();
    }
}

impl TransferManager {
    pub fn new(max_concurrent: u32) -> Self {
        Self {
            active: HashMap::new(),
            queue: VecDeque::new(),
            completed: Vec::new(),
            max_concurrent,
            idle_since: HashMap::new(),
            slot_yielded: HashSet::new(),
            speed_history: HashMap::new(),
            controls: HashMap::new(),
            restore_verifications: HashMap::new(),
            restore_rejoins: HashSet::new(),
            failed_partials: HashSet::new(),
            source_details: HashMap::new(),
            completed_generation: 0,
            queue_generation: 0,
            queue_index: std::sync::Mutex::new(QueueIndex::default()),
            revisions: std::sync::Mutex::new(TransferRevisions::new()),
            restored: false,
        }
    }

    pub fn completed_changed(&mut self) {
        self.completed_generation = self.completed_generation.wrapping_add(1);
    }

    pub fn queue_changed(&mut self) {
        self.queue_generation = self.queue_generation.wrapping_add(1);
    }

    /// Position of `id` in the queue without scanning it, except to rebuild
    /// the index after the queue changed shape.
    fn queue_position(&self, id: &str) -> Option<usize> {
        let mut index = self.queue_index.lock().unwrap_or_else(|e| e.into_inner());
        if index.generation != self.queue_generation || index.len != self.queue.len() {
            index.rebuild(&self.queue, self.queue_generation);
        }
        let pos = *index.positions.get(id)?;
        if self.queue.get(pos).is_some_and(|t| t.id == id) {
            return Some(pos);
        }
        index.rebuild(&self.queue, self.queue_generation);
        index.positions.get(id).copied()
    }

    fn queued(&self, id: &str) -> Option<&Transfer> {
        self.queue_position(id).and_then(|pos| self.queue.get(pos))
    }

    fn queued_mut(&mut self, id: &str) -> Option<&mut Transfer> {
        let pos = self.queue_position(id)?;
        self.queue.get_mut(pos)
    }

    pub fn register_control(&mut self, id: &str, control: Arc<TransferControl>) {
        // Seed download priority from the transfer (if already known) so a
        // non-default priority chosen before the download started (e.g. restored
        // from DB) is respected by slot allocation from the first connection.
        let seed = self
            .active
            .get(id)
            .or_else(|| self.queued(id))
            .map(Self::control_seed);
        self.install_control(id, control, seed);
    }

    /// The per-row settings a fresh control must carry: priority ordinal, the
    /// per-file preview flag, and the friends-only flag.
    fn control_seed(transfer: &Transfer) -> (u8, bool, bool) {
        (
            Self::priority_ordinal(&transfer.priority),
            transfer.preview_priority,
            transfer.friends_only,
        )
    }

    fn install_control(
        &mut self,
        id: &str,
        control: Arc<TransferControl>,
        seed: Option<(u8, bool, bool)>,
    ) {
        if let Some((ord, preview_priority, friends_only)) = seed {
            control.set_download_priority_ordinal(ord);
            control.set_preview_priority(preview_priority);
            if friends_only {
                control.mark_friends_only();
            }
        }
        let download = self
            .active
            .get(id)
            .or_else(|| self.queued(id))
            .is_some_and(|t| t.direction == TransferDirection::Download);
        // A cancelled control comes from a command that was overtaken, e.g. a
        // start sent before a Pause: put over the live control a later Resume
        // made, it would cancel that one's worker.
        if control.is_cancelled()
            && self
                .controls
                .get(id)
                .is_some_and(|live| !live.is_cancelled() && !Arc::ptr_eq(live, &control))
        {
            return;
        }
        if let Some(replaced) = self.controls.insert(id.to_string(), control.clone()) {
            // Commands reach a download's worker only through the control
            // registered here, so one replaced is beyond their reach: a
            // worker, or the per-source tasks it spawned, still on it would
            // go on writing the `.part` beside the next worker.
            if download && !Arc::ptr_eq(&replaced, &control) {
                replaced.cancel();
            }
        }
    }

    pub fn is_control_cancelled(&self, id: &str) -> bool {
        self.controls.get(id).is_some_and(|c| c.is_cancelled())
    }

    /// Record that a restored download's re-verification is running, until
    /// [`Self::finish_restore_verification`] sees its result. Resume is refused
    /// meanwhile: a worker started beside the check would be torn down by the
    /// check's own late result.
    pub fn begin_restore_verification(&mut self, id: &str, control: &TransferControl) {
        self.restore_verifications
            .insert(id.to_string(), control.generation());
    }

    /// `true` when one was running and the result being handled is its own:
    /// it came from the check's control, or from no worker at all. `rejoin`
    /// is false for a check that finished the download: its row is about to
    /// complete, and parked in the queue it could be promoted and started.
    pub fn finish_restore_verification(
        &mut self,
        id: &str,
        generation: Option<u64>,
        rejoin: bool,
    ) -> bool {
        let own = self
            .restore_verifications
            .get(id)
            .is_some_and(|&check| generation.is_none_or(|g| g == check));
        if own {
            self.restore_verifications.remove(id);
            if self.restore_rejoins.remove(id) && rejoin {
                self.rejoin_after_restore_check(id);
            }
        }
        own
    }

    /// Have [`Self::finish_restore_verification`] give `id` back its download
    /// slot only if one is free. For a check whose failure resumes the
    /// download, not one that puts it back paused or stopped: that is done to
    /// the row while it is still in `active`.
    pub fn rejoin_queue_after_restore_check(&mut self, id: &str) {
        self.restore_rejoins.insert(id.to_string());
    }

    /// A restored row is put into `active` for its check without asking for a
    /// slot. While it is still the check's, and the others already fill every
    /// slot, it waits at the head of the queue instead: a failed check
    /// otherwise left it searching in `active`, where it started a worker
    /// beyond the cap.
    fn rejoin_after_restore_check(&mut self, id: &str) {
        let checking = self
            .active
            .get(id)
            .is_some_and(|t| t.status == TransferStatus::Verifying);
        if checking && self.active_download_count() > self.max_concurrent as usize {
            self.park_resumed_in_queue(id);
        }
    }

    pub fn is_restore_verification_running(&self, id: &str) -> bool {
        self.restore_verifications.contains_key(id)
    }

    /// Remove a row's control, cancelling it for a download. A worker still
    /// running on it — a later generation than the one whose result ended the
    /// row — would otherwise keep writing the `.part` beyond the reach of every
    /// command. An upload session ends itself before it reports.
    fn retire_download_control(&mut self, id: &str, direction: &TransferDirection) {
        if let Some(control) = self.controls.remove(id) {
            if *direction == TransferDirection::Download {
                control.cancel();
            }
        }
    }

    fn get_transfer_mut(&mut self, id: &str) -> Option<&mut Transfer> {
        if self.active.contains_key(id) {
            return self.active.get_mut(id);
        }
        if let Some(pos) = self.queue_position(id) {
            return self.queue.get_mut(pos);
        }
        if let Some(pos) = self.completed.iter().position(|t| t.id == id) {
            self.completed_changed();
            return self.completed.get_mut(pos);
        }
        None
    }

    fn clear_runtime_health(transfer: &mut Transfer) {
        transfer.health = TransferHealth::Healthy;
        transfer.health_reason = None;
        transfer.health_code = None;
        transfer.stalled_since = None;
    }

    fn clear_failure_context(transfer: &mut Transfer) {
        transfer.failure_reason = None;
        transfer.failure_code = None;
        transfer.failure_kind = None;
        transfer.failure_stage = None;
    }

    /// A row restored Stopped because its part files were removed says so
    /// until it is resumed, which starts it over.
    fn clear_part_files_removed(transfer: &mut Transfer) {
        if transfer.failure_code.as_deref() == Some(TransferFailureCode::PartFilesRemoved.as_code()) {
            Self::clear_failure_context(transfer);
        }
    }

    /// Write a health verdict onto a row, keeping `health_reason` and
    /// `health_code` derived from the same variant.
    fn apply_health_code(transfer: &mut Transfer, code: Option<TransferHealthCode>) {
        transfer.health_reason = code.map(|c| c.message().to_string());
        transfer.health_code = code.map(|c| c.as_code().to_string());
    }

    fn compute_health_state(
        transfer: &Transfer,
        now: i64,
    ) -> (TransferHealth, Option<TransferHealthCode>) {
        if transfer.direction != TransferDirection::Download {
            return (TransferHealth::Healthy, None);
        }

        match transfer.status {
            TransferStatus::Active => {
                let last_activity = transfer.last_received.unwrap_or(transfer.started_at);
                let idle_secs = now.saturating_sub(last_activity);
                if transfer.speed > 0 && idle_secs < (SPEED_IDLE_MS / 1000) as i64 {
                    return (TransferHealth::Healthy, None);
                }
                // A granted download slot is still a live transfer. eMule keeps
                // the file on Downloading and parks Stalled on the source row;
                // flipping the file red here made the bar flash every few
                // seconds while blocks were still arriving (progress events
                // cleared the overlay, then the next health tick put it back).
                if transfer.active_sources > 0 {
                    if idle_secs >= ACTIVE_DEGRADED_SECS {
                        return (TransferHealth::Degraded, Some(TransferHealthCode::Idle));
                    }
                    return (TransferHealth::Healthy, None);
                }
                if idle_secs >= ACTIVE_STALLED_SECS {
                    let code = if transfer.queued_sources > 0 {
                        TransferHealthCode::QueuedSources
                    } else if transfer.sources == 0 {
                        TransferHealthCode::WaitingSources
                    } else {
                        TransferHealthCode::NoData
                    };
                    return (TransferHealth::Stalled, Some(code));
                }
                if idle_secs >= ACTIVE_DEGRADED_SECS {
                    return (TransferHealth::Degraded, Some(TransferHealthCode::Idle));
                }
            }
            TransferStatus::Searching => {
                let age_secs = now.saturating_sub(transfer.started_at);
                if age_secs >= SEARCHING_DEGRADED_SECS {
                    let code = if transfer.sources > 0 {
                        TransferHealthCode::RetryingSources
                    } else {
                        TransferHealthCode::StillSearching
                    };
                    return (TransferHealth::Degraded, Some(code));
                }
            }
            TransferStatus::Queued => {
                if transfer.sources == 0 {
                    return (
                        TransferHealth::Degraded,
                        Some(TransferHealthCode::NoSources),
                    );
                }
                let age_secs = now.saturating_sub(transfer.started_at);
                if age_secs >= QUEUED_DEGRADED_SECS {
                    return (
                        TransferHealth::Degraded,
                        Some(TransferHealthCode::WaitingSlot),
                    );
                }
            }
            _ => {}
        }

        (TransferHealth::Healthy, None)
    }

    pub fn get_control(&self, id: &str) -> Option<Arc<TransferControl>> {
        self.controls.get(id).cloned()
    }

    pub(crate) fn active_download_count(&self) -> usize {
        self.active
            .values()
            .filter(|transfer| {
                Self::occupies_download_slot(transfer) && !self.slot_yielded.contains(&transfer.id)
            })
            .count()
    }

    /// Take the slot from downloads that have received nothing for a while and
    /// give it to queued ones, which are returned for the caller to start.
    ///
    /// A download that loses its slot is not stopped: it goes on searching and
    /// waiting in its sources' queues, and counts again once data arrives, over
    /// the cap if need be. eMule has no cap at all, and a file can wait days for
    /// its turn at a source. Held to a slot meanwhile, as many such files as the
    /// cap allows kept every other download from ever starting.
    ///
    /// Only for while there is a network to find sources on; without one, call
    /// [`Self::forget_idle_downloads`].
    pub fn note_idle_downloads(&mut self, now: Instant) -> Vec<Transfer> {
        let mut idle_since = HashMap::new();
        let mut yielded = HashSet::new();
        for transfer in self.active.values() {
            let grace = match transfer.status {
                TransferStatus::Searching => SLOT_SEARCH_GRACE,
                TransferStatus::Active | TransferStatus::Queued => SLOT_WAIT_GRACE,
                _ => continue,
            };
            // Mirrors and streams send data without being a source that counts.
            if transfer.direction != TransferDirection::Download
                || transfer.active_sources > 0
                || transfer.speed > 0
            {
                continue;
            }
            let since = self.idle_since.get(&transfer.id).copied().unwrap_or(now);
            if now.saturating_duration_since(since) >= grace {
                yielded.insert(transfer.id.clone());
            }
            idle_since.insert(transfer.id.clone(), since);
        }
        // Only the slots given up just now: one can also be free because a cancel
        // that can still be undone holds it open.
        let freed = yielded.difference(&self.slot_yielded).count();
        self.idle_since = idle_since;
        self.slot_yielded = yielded;
        self.promote_up_to(freed, true)
    }

    /// Whether `id` gave up its slot for want of data; see
    /// [`Self::note_idle_downloads`].
    pub fn gave_up_slot(&self, id: &str) -> bool {
        self.slot_yielded.contains(id)
    }

    /// Queued downloads no source is counted for yet, with their file hash.
    pub fn queued_without_sources(&self) -> Vec<(String, String)> {
        self.queue
            .iter()
            .filter(|t| {
                t.direction == TransferDirection::Download
                    && t.sources == 0
                    && matches!(t.status, TransferStatus::Searching | TransferStatus::Queued)
            })
            .map(|t| (t.id.clone(), t.file_hash.clone()))
            .collect()
    }

    /// Start the clocks of [`Self::note_idle_downloads`] over: with no network,
    /// finding nothing says nothing about a download.
    pub fn forget_idle_downloads(&mut self) {
        self.idle_since.clear();
        self.slot_yielded.clear();
    }

    fn occupies_download_slot(transfer: &Transfer) -> bool {
        // A feed's list is a few KB the user never sees: it must not hold
        // their downloads back.
        transfer.direction == TransferDirection::Download
            && !crate::sharing::feed_files::is_internal_fetch(&transfer.id)
            && !matches!(
                transfer.status,
                TransferStatus::Paused
                    | TransferStatus::Stopped
                    // Disk-full rows stay visible but must not block the
                    // concurrent slot budget (T2).
                    | TransferStatus::Insufficient
            )
    }

    /// Promote queued downloads into free concurrent slots.
    pub fn promote_available(&mut self) -> Vec<Transfer> {
        self.promote_next()
    }

    fn can_auto_run(transfer: &Transfer) -> bool {
        transfer.direction == TransferDirection::Download
            && !matches!(
                transfer.status,
                TransferStatus::Paused
                    | TransferStatus::Stopped
                    | TransferStatus::Completed
                    | TransferStatus::Failed
                    | TransferStatus::Hashing
                    | TransferStatus::Insufficient
                    | TransferStatus::NoneNeeded
            )
    }

    fn priority_ordinal(priority: &str) -> u8 {
        match priority {
            "release" => 5,
            "high" => 4,
            "auto" => 3,
            "normal" => 2,
            "low" => 1,
            "verylow" => 0,
            _ => 2,
        }
    }

    fn queued_wait_status(transfer: &Transfer) -> TransferStatus {
        if transfer.direction == TransferDirection::Upload {
            TransferStatus::Active
        // Nothing found at all, or nothing found and nobody to ask.
        } else if (transfer.sources == 0 && transfer.queued_sources == 0)
            || (transfer.peer_id.is_empty() && transfer.sources == 0)
        {
            TransferStatus::Searching
        } else {
            TransferStatus::Queued
        }
    }

    /// After a process restart, incomplete downloads are not on the wire yet. The DB may still
    /// hold the last session's `active` status and non-zero `speed`; normalize so the UI does not
    /// show throughput until bytes actually move again.
    pub fn normalize_restored_incomplete_download(transfer: &mut Transfer) {
        if transfer.direction != TransferDirection::Download {
            return;
        }
        transfer.speed = 0;
        if matches!(
            transfer.status,
            TransferStatus::Paused | TransferStatus::Stopped | TransferStatus::Insufficient
        ) {
            return;
        }
        if matches!(
            transfer.status,
            TransferStatus::Verifying | TransferStatus::Completing | TransferStatus::Hashing
        ) {
            return;
        }
        if transfer.status == TransferStatus::Active {
            transfer.status = TransferStatus::Searching;
            return;
        }
        if transfer.status == TransferStatus::Queued {
            transfer.status = TransferStatus::Searching;
        }
    }

    pub fn enqueue(&mut self, mut transfer: Transfer) -> bool {
        let id = transfer.id.clone();
        if self.active.contains_key(&id) || self.queue_position(&id).is_some() {
            return false;
        }
        let before = self.completed.len();
        self.completed.retain(|t| t.id != id);
        if self.completed.len() != before {
            self.completed_changed();
        }
        self.failed_partials.remove(&id);
        if transfer.direction == TransferDirection::Upload {
            self.active.insert(id, transfer);
            return true;
        }
        crate::storage::category_folders::note_category(&id, &transfer.category);
        // Keep Insufficient in `active` (eMule ResumeFileInsufficient) so
        // Resume finds the row, the orphan `.part` sweep knows the UUID,
        // and we never rewrite the status to Searching/Queued.
        if transfer.status == TransferStatus::Insufficient {
            self.active.insert(id, transfer);
            return false;
        }
        if Self::can_auto_run(&transfer)
            && self.active_download_count() < self.max_concurrent as usize
        {
            self.active.insert(id, transfer);
            true
        } else {
            if !matches!(
                transfer.status,
                TransferStatus::Paused | TransferStatus::Stopped
            ) {
                transfer.status = Self::queued_wait_status(&transfer);
            }
            self.queue.push_back(transfer);
            self.queue_changed();
            false
        }
    }

    /// Start a fetch for the feeds code at once, beside the user's downloads
    /// rather than queued behind them: it is one small file, and nothing the
    /// user sees waits on it. `false` if one of that id is already here.
    pub fn start_internal(&mut self, transfer: Transfer) -> bool {
        if self.active.contains_key(&transfer.id) || self.queue_position(&transfer.id).is_some() {
            return false;
        }
        self.active.insert(transfer.id.clone(), transfer);
        true
    }

    pub fn has_pending_for_hash(&self, file_hash: &str) -> bool {
        self.active
            .values()
            .any(|transfer| transfer.file_hash == file_hash)
            || self
                .queue
                .iter()
                .any(|transfer| transfer.file_hash == file_hash)
    }

    pub fn pending_transfer_id_for_hash(&self, file_hash: &str) -> Option<String> {
        self.active
            .values()
            .find(|transfer| transfer.file_hash == file_hash)
            .map(|transfer| transfer.id.clone())
            .or_else(|| {
                self.queue
                    .iter()
                    .find(|transfer| transfer.file_hash == file_hash)
                    .map(|transfer| transfer.id.clone())
            })
    }

    /// eMule-style rolling window speed calculation.
    /// Maintains a history of (cumulative_bytes, timestamp) samples and computes
    /// speed as bytes_delta * 1000 / time_delta_ms over the window.
    ///
    /// `transferred` is cumulative wire bytes and `unique_completed` the coverage
    /// figure, for both directions — eMule's `GetTransferred()` and
    /// `GetCompletedSize()`, the two numbers behind its Transferred and Completed
    /// columns (`DownloadListCtrl.cpp:1984`, `:1987`). Uploads pass per-part
    /// uniqueness; downloads pass the gap-derived bytes on disk.
    ///
    /// Only `unique_completed` may drive `progress`. eMule computes percentage and
    /// remaining bytes from Completed alone (`:1698`, `:1731`), and it has to:
    /// `transferred` counts duplicates and re-fetches, so a download that
    /// recovered a corrupt part would otherwise report over 100%.
    pub fn update_progress(&mut self, id: &str, transferred: u64, unique_completed: Option<u64>) {
        if let Some(transfer) = self.active.get_mut(id) {
            let now = Instant::now();

            let history = self.speed_history.entry(id.to_string()).or_default();

            // Whether bytes arrived since the event before: on the wire, or on
            // disk. A worker's first event says where the file stands, not that
            // anything came — a resumed download's carries the `.part.met` wire
            // total and the on-disk figure the restore already showed — and
            // stamping it put every download Ember started at "just now" in
            // Last Reception.
            let received = history.back().is_some_and(|&(before, _)| transferred > before)
                || unique_completed.is_some_and(|unique| {
                    let unique = if transfer.total_size > 0 {
                        unique.min(transfer.total_size)
                    } else {
                        unique
                    };
                    unique > transfer.completed_size
                });

            history.push_back((transferred, now));

            // Prune samples older than the rolling window
            while history.len() > MAX_SPEED_SAMPLES {
                history.pop_front();
            }
            // Down to two, not one. The window bounds how much history a rate
            // is averaged over; it must not be able to leave nothing to
            // measure against. Progress events only arrive when bytes move, so
            // a slow transfer can emit them further apart than the window —
            // pruning to a single sample would make it report 0 B/s while it
            // is visibly still going. Keeping the previous sample means the
            // span simply grows to whatever it really was, which is the honest
            // rate for a transfer that sparse. `refresh_health` is what
            // decides when silence means stopped, at `SPEED_IDLE_MS`.
            while history.len() > 2 {
                let elapsed = now
                    .saturating_duration_since(history.front().unwrap().1)
                    .as_millis();
                if elapsed > SPEED_WINDOW_MS {
                    history.pop_front();
                } else {
                    break;
                }
            }

            // Calculate speed from the rolling window
            let speed = if history.len() >= 2 {
                let (oldest_bytes, oldest_time) = history.front().unwrap();
                let elapsed_ms = now.saturating_duration_since(*oldest_time).as_millis();
                let bytes_delta = transferred.saturating_sub(*oldest_bytes);
                // Divide by the whole window even when the row has not lived
                // that long, treating the time before it existed as time it
                // moved nothing. A window is short whenever it has just been
                // created — a new transfer, a new upload slot after a rotation,
                // or a history dropped by the idle decay in `refresh_health` —
                // and the bytes that arrive in it are not a short window's
                // worth: the upload token bucket holds up to twice the cap, so
                // a slot starting against a full bucket really does move that
                // many bytes. It just did not earn them in the 200 ms between
                // its first two progress events.
                //
                // Flooring at one second was not enough, and the reason is the
                // number it was compared against. The status-bar total is
                // *sampled* every second but *smoothed*, so it answers on a
                // ~3.3 s timescale; a row flooring at one second is three times
                // quicker than that, and three times quicker is precisely what
                // a burst needs to print above the cap. A row that always
                // divides by the window is never more responsive than the
                // total it is being added up against — which is the property
                // the Uploads tab actually needs, since a user reads the rows
                // as a breakdown of it.
                //
                // Flooring rather than reporting nothing until the window fills
                // lets a starting slot ramp up instead of sitting at zero, and
                // it means the divisor is never 0 — what the old `checked_div`
                // guarded, whose fallback carried the previous speed forward.
                let divisor = elapsed_ms.max(SPEED_WINDOW_MS);
                ((bytes_delta as u128 * 1000) / divisor) as u64
            } else {
                0
            };

            // `transferred` is cumulative wire bytes for both directions now, so
            // both follow eMule's rule: never capped, because a peer re-requesting
            // overlapping blocks or a part we re-fetched after a failed hash
            // legitimately pushes it past the file size. Capping it made the UI
            // claim the whole file had moved while coverage was still halfway.
            //
            // `unique_completed` is the coverage figure — per-part uniqueness for
            // uploads, gap-derived bytes on disk for downloads — and it alone
            // drives `completed_size` and `progress`, as in eMule
            // (`DownloadListCtrl.cpp:1698`).
            transfer.transferred = transferred;
            if let Some(unique) = unique_completed {
                let unique_capped = if transfer.total_size > 0 {
                    unique.min(transfer.total_size)
                } else {
                    unique
                };
                transfer.completed_size = unique_capped;
                if transfer.total_size > 0 {
                    transfer.progress =
                        ((unique_capped as f64 / transfer.total_size as f64) * 100.0).min(100.0);
                }
            }
            transfer.speed = speed;
            if received {
                transfer.last_received = Some(chrono::Utc::now().timestamp());
            }
            Self::clear_failure_context(transfer);
            Self::clear_runtime_health(transfer);
        }
    }

    /// Clamp one active row's displayed rate to `cap` (0 = unlimited).
    ///
    /// Issue 115: a fresh slot can still print a windowed rate above the
    /// configured limit — the token bucket holds twice the cap, and the
    /// frontend used to keep the higher of that burst and the later settled
    /// snapshot. The upload progress path caps here so the figure the row,
    /// the poll, and the status-bar comparison all see cannot exceed what
    /// the limiter is allowed to spend.
    pub fn cap_active_speed(&mut self, id: &str, cap: u64) {
        if cap == 0 {
            return;
        }
        if let Some(transfer) = self.active.get_mut(id) {
            if transfer.speed > cap {
                transfer.speed = cap;
            }
        }
    }

    /// Record the actual on-disk destination of a finished download so the
    /// Open/Reveal commands can target it directly. At completion, call this
    /// while the row is still in `active`/`queue` (before
    /// [`complete`](Self::complete) moves it); a finished row takes it too, when
    /// a category change has moved its file.
    pub fn set_completed_path(&mut self, id: &str, path: String) {
        if let Some(t) = self.get_transfer_mut(id) {
            t.completed_path = Some(path);
        }
    }

    /// A finished download's file was renamed in the Library: the row takes the
    /// new name and place, so the Transfers page keeps pointing at the file.
    /// ([`set_file_name`](Self::set_file_name) refuses finished rows, whose file
    /// a rename of the *row* would desync; this is the rename of the file.)
    pub fn follow_renamed_file(&mut self, id: &str, name: &str, path: String) {
        if let Some(t) = self.get_transfer_mut(id) {
            t.file_name = name.to_string();
            t.completed_path = Some(path);
        }
    }

    /// Records whether `DownloadEvent::Completed` actually re-checked this
    /// download's Ember content BLAKE3 hash and matched it, so the Transfers
    /// UI can show a badge for a check that ran rather than inferring one
    /// from `expected_aich`-style presence (which the crash-recovery
    /// re-verify paths would get wrong, since they skip the Ember check).
    pub fn set_ember_verified(&mut self, id: &str, verified: bool) {
        if let Some(t) = self.get_transfer_mut(id) {
            t.ember_verified = verified;
        }
    }

    pub fn complete(&mut self, id: &str) -> Option<Vec<Transfer>> {
        let mut transfer = self.active.remove(id);
        if transfer.is_none() {
            transfer = self
                .queue_position(id)
                .and_then(|idx| self.queue.remove(idx));
            if transfer.is_some() {
                self.queue_changed();
            }
        }
        if let Some(mut transfer) = transfer {
            transfer.status = TransferStatus::Completed;
            transfer.progress = 100.0;
            // Snap the byte counter to the full size ONLY for downloads. A
            // download reaches Completed after every part is hash-verified, so
            // the terminal row is by definition the whole file; without this a
            // coalesced/late final progress tick could leave the count (and the
            // UI's "x / total") short even though progress is 100%.
            //
            // Uploads also flow through `complete()` (a session ending is
            // reported as Completed, matching eMule UX), but an upload session
            // almost never sends the entire file — the peer pulls a handful of
            // parts. Snapping to `total_size` there would falsely claim we
            // uploaded the whole file this session, so we keep the real
            // per-session byte count for uploads.
            if transfer.direction == TransferDirection::Download {
                transfer.completed_size = transfer.total_size;
                // A floor, not an assignment: a download that re-fetched a
                // corrupt part legitimately finishes with more bytes off the wire
                // than the file holds, and that overage is the whole reason this
                // column is separate from Completed. eMule likewise never trims
                // `m_uTransferred` on completion.
                transfer.transferred = transfer.transferred.max(transfer.total_size);
            }
            transfer.speed = 0;
            Self::clear_failure_context(&mut transfer);
            Self::clear_runtime_health(&mut transfer);
            self.retire_download_control(id, &transfer.direction);
            self.failed_partials.remove(id);
            self.push_finished(transfer);
            self.speed_history.remove(id);
            self.source_details.remove(id);
            // Its file is already where it finished; a later category change
            // must not reach a completion that is over. Its collection folder
            // stays, for a category changed afterwards to keep.
            crate::storage::category_folders::forget_category(id);
            return Some(self.promote_next());
        }
        None
    }

    /// Move a row to Failed. Takes the code rather than a sentence so a
    /// failure cannot reach the UI without a discriminator to translate.
    pub fn fail(
        &mut self,
        id: &str,
        failure: TransferFailureCode,
        failure_kind: Option<String>,
        failure_stage: Option<String>,
    ) -> Option<Vec<Transfer>> {
        let mut transfer = match self.active.remove(id) {
            Some(t) => t,
            None => {
                // Stopped/queued rows live in `queue`; still move them into
                // completed so Stop/cancel races don't leave a Failed queue
                // entry without the normal Failed lifecycle.
                let pos = self.queue_position(id)?;
                let transfer = self.queue.remove(pos).unwrap();
                self.queue_changed();
                transfer
            }
        };
        transfer.status = TransferStatus::Failed;
        transfer.speed = 0;
        transfer.failure_reason = Some(failure.message().to_string());
        transfer.failure_code = Some(failure.as_code().to_string());
        transfer.failure_kind = failure_kind;
        transfer.failure_stage = failure_stage;
        Self::clear_runtime_health(&mut transfer);
        self.retire_download_control(id, &transfer.direction);
        self.failed_partials.remove(id);
        self.push_finished(transfer);
        self.speed_history.remove(id);
        self.source_details.remove(id);
        Some(self.promote_next())
    }

    /// Add a row to `completed`, which keeps the newest
    /// [`MAX_FINISHED_ROWS`] rows besides failed downloads, and the newest
    /// [`MAX_FAILED_ROWS`] failed downloads. Those are kept apart because each
    /// still owns a `.part` that only its row can resume or remove, and the
    /// list was the only place it could be seen. Over their own cap, the
    /// oldest whose `.part` is gone go first.
    pub fn push_finished(&mut self, transfer: Transfer) {
        self.completed_changed();
        self.completed.push(transfer);
        let failed = self
            .completed
            .iter()
            .filter(|t| Self::is_failed_download(t))
            .count();
        let mut excess_failed = failed.saturating_sub(MAX_FAILED_ROWS);
        let mut dropped_failed = Vec::new();
        for keep_resumable in [true, false] {
            if excess_failed == 0 {
                break;
            }
            let partials = &self.failed_partials;
            self.completed.retain(|t| {
                if excess_failed == 0
                    || !Self::is_failed_download(t)
                    || (keep_resumable && partials.contains(&t.id))
                {
                    return true;
                }
                excess_failed -= 1;
                dropped_failed.push(t.id.clone());
                false
            });
        }
        for id in &dropped_failed {
            self.failed_partials.remove(id);
            crate::storage::category_folders::forget(id);
        }
        let failed = failed.min(MAX_FAILED_ROWS);
        let mut excess = (self.completed.len() - failed).saturating_sub(MAX_FINISHED_ROWS);
        if excess > 0 {
            let mut dropped = Vec::new();
            self.completed.retain(|t| {
                if excess == 0 || Self::is_failed_download(t) {
                    return true;
                }
                excess -= 1;
                dropped.push(t.id.clone());
                false
            });
            for id in &dropped {
                crate::storage::category_folders::forget(id);
            }
        }
    }

    fn is_failed_download(transfer: &Transfer) -> bool {
        transfer.status == TransferStatus::Failed
            && transfer.direction == TransferDirection::Download
    }

    /// Whether Resume may continue a Failed download from its `.part`. Not
    /// one whose bytes failed a trusted pin, which they would fail again, nor
    /// one whose stored pin was corrupt and dropped, which would finish on
    /// MD4 alone. The one rule for what the UI offers and the commands do.
    fn failure_allows_resume(transfer: &Transfer) -> bool {
        const NOT_RESUMABLE: [TransferFailureCode; 5] = [
            TransferFailureCode::AichHashMismatch,
            TransferFailureCode::EmberContentHashMismatch,
            TransferFailureCode::Cancelled,
            TransferFailureCode::AichPinCorrupt,
            TransferFailureCode::EmberPinCorrupt,
        ];
        // A row from before failure codes were kept says nothing of why it
        // failed. With a pin on it, failing that pin is one possibility, and
        // continuing would only fail it again; without one, it cannot be.
        let unexplained_with_pin = transfer.failure_code.is_none()
            && (transfer.expected_aich.is_some() || transfer.ember_file_hash.is_some());
        Self::is_failed_download(transfer)
            && !unexplained_with_pin
            && !transfer
                .failure_code
                .as_deref()
                .is_some_and(|code| NOT_RESUMABLE.iter().any(|f| f.as_code() == code))
    }

    /// `true` for a Failed download whose failure lets Resume continue it,
    /// whether or not its `.part` is still there.
    pub fn is_failed_resumable(&self, id: &str) -> bool {
        self.completed
            .iter()
            .any(|t| t.id == id && Self::failure_allows_resume(t))
    }

    /// Record whether a Failed download's `.part` is on disk, as last looked
    /// at. Only a row Resume could continue is recorded.
    pub fn note_failed_partial(&mut self, id: &str, present: bool) {
        let resumable = present && self.is_failed_resumable(id);
        if resumable {
            self.failed_partials.insert(id.to_string());
        } else {
            self.failed_partials.remove(id);
        }
    }

    fn resumable_failed_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.failed_partials.iter().cloned().collect();
        ids.sort_unstable();
        ids
    }

    /// The Failed download of `file_hash` Resume can continue, if any.
    pub fn resumable_failed_id_for_hash(&self, file_hash: &str) -> Option<String> {
        self.completed
            .iter()
            .rev()
            .find(|t| t.file_hash == file_hash && self.failed_partials.contains(&t.id))
            .map(|t| t.id.clone())
    }

    /// Take a Failed download out of the finished list and queue it again,
    /// as a fresh start of the same row: no failure or health carried over,
    /// a slot only if one is free, and a new control; `paused`, it waits
    /// Paused in the queue instead. `Some(true)` when it went straight into a
    /// slot. `None` for any row that is not a Failed download Resume may
    /// continue.
    pub fn revive_failed(&mut self, id: &str, paused: bool) -> Option<bool> {
        if self.is_pending(id) {
            return None;
        }
        let pos = self
            .completed
            .iter()
            .position(|t| t.id == id && Self::failure_allows_resume(t))?;
        let mut transfer = self.completed.remove(pos);
        self.completed_changed();
        self.failed_partials.remove(id);
        Self::clear_failure_context(&mut transfer);
        Self::clear_runtime_health(&mut transfer);
        transfer.speed = 0;
        transfer.active_sources = 0;
        transfer.queued_sources = 0;
        transfer.status = if paused {
            TransferStatus::Paused
        } else {
            Self::queued_wait_status(&transfer)
        };
        let seed = Self::control_seed(&transfer);
        let active_now = self.enqueue(transfer);
        let control = TransferControl::new();
        if paused {
            control.pause();
        }
        self.install_control(id, control, Some(seed));
        Some(active_now)
    }

    /// Keep a download to friends, with what is served of it, wherever in the
    /// list it is.
    pub fn mark_friends_only(&mut self, id: &str) {
        if let Some(row) = self.active.get_mut(id) {
            row.friends_only = true;
        } else if let Some(row) = self.queue.iter_mut().find(|row| row.id == id) {
            row.friends_only = true;
        } else if let Some(at) = self.completed.iter().position(|row| row.id == id) {
            self.completed[at].friends_only = true;
            self.completed_changed();
        }
        if let Some(control) = self.get_control(id) {
            control.mark_friends_only();
        }
    }

    pub fn update_status(&mut self, id: &str, status: TransferStatus) {
        if let Some(transfer) = self.active.get_mut(id) {
            transfer.status = status;
            if matches!(
                transfer.status,
                TransferStatus::Active
                    | TransferStatus::Verifying
                    | TransferStatus::Completing
                    | TransferStatus::Completed
            ) {
                Self::clear_failure_context(transfer);
                Self::clear_runtime_health(transfer);
            }
        } else if let Some(transfer) = self.queued_mut(id) {
            transfer.status = status;
            if matches!(
                transfer.status,
                TransferStatus::Active | TransferStatus::Completed
            ) {
                Self::clear_failure_context(transfer);
                Self::clear_runtime_health(transfer);
            }
        }
    }

    pub fn update_sources(&mut self, id: &str, total: u32, active: u32, queued: u32) {
        if let Some(transfer) = self.get_transfer_mut(id) {
            transfer.sources = total;
            transfer.active_sources = active;
            transfer.queued_sources = queued;
        }
    }

    /// `xx` and `zz` of eMule's Sources column, read off the live per-source
    /// rows: `xx` = on-queue + downloading, `zz` = downloading
    /// (`DownloadListCtrl.cpp` case 6). `yy` is the discovered-source total,
    /// which is tracked separately and not derived from these rows.
    fn emule_counts_from_details(rows: &[crate::types::SourceInfo]) -> (u32, u32) {
        let mut transferring = 0u32;
        let mut current = 0u32;
        for s in rows {
            match s.status {
                // Both are eMule's DS_DOWNLOADING: `Stalled` is the granted
                // slot before the first block lands, not a state of its own.
                SourceStatus::Transferring | SourceStatus::Stalled => {
                    transferring += 1;
                    current += 1;
                }
                // OP_QUEUEFULL parks the peer on the remote queue, which is
                // how `set_on_queue` records it in the per-file source list.
                SourceStatus::Queued | SourceStatus::QueueFull => current += 1,
                _ => {}
            }
        }
        (current, transferring)
    }

    /// Publish the eMule Sources-column counts (`xx/yy (zz)`) onto the row.
    ///
    /// The worker atomics only see TCP tasks that got as far as
    /// `StartUploadReq`, so a peer eMule still counts as `DS_ONQUEUE` — one
    /// held on the remote queue after its socket was dropped (Path B detach
    /// or UDP reask) — goes missing from them. The per-source rows do carry
    /// it, so they decide `xx`/`zz`; the worker snapshot only raises them,
    /// covering a source that started before its first row was written.
    pub fn apply_source_column_counts(
        &mut self,
        id: &str,
        total: Option<u32>,
        worker_live: Option<(u32, u32)>,
    ) {
        // An empty row set is "nothing known yet", not "nothing live" — the
        // map holds an entry from the first `update_source_detail` call. An
        // all-failed set is different, and does correctly report zero.
        let detail_counts = self
            .source_details
            .get(id)
            .filter(|rows| !rows.is_empty())
            .map(|rows| Self::emule_counts_from_details(rows));
        let Some(t) = self.get_transfer_mut(id) else {
            return;
        };
        if let Some(total) = total {
            t.sources = total;
        }
        let (worker_xx, worker_zz) = match worker_live {
            Some((active, queued)) => (active.saturating_add(queued), active),
            None => (0, 0),
        };
        if let Some((dx, dz)) = detail_counts {
            t.active_sources = dz.max(worker_zz);
            t.queued_sources = dx.max(worker_xx).saturating_sub(t.active_sources);
        } else if worker_live.is_some() {
            t.active_sources = worker_zz;
            t.queued_sources = worker_xx.saturating_sub(worker_zz);
        }
        // `yy` is discovery bookkeeping while `xx` comes from the live rows.
        // The two are maintained by different paths, and a total that has yet
        // to catch up must not render as "7/2".
        t.sources = t
            .sources
            .max(t.active_sources.saturating_add(t.queued_sources));
    }

    /// Bump the known-source total (`yy`) without supplying a worker
    /// snapshot, so the live `xx`/`zz` the multi-source worker is
    /// maintaining are left to the per-source rows. Used by KAD/server
    /// discovery while a download is already running.
    ///
    /// Replaces rather than ratchets — discovery can shrink when sources
    /// expire or a file loses availability — but never drops below `xx`.
    pub fn update_source_total(&mut self, id: &str, total: u32) {
        self.apply_source_column_counts(id, Some(total), None);
        // A queued row that now has sources waits for a slot, not for a search.
        if let Some(queued) = self.queued_mut(id) {
            if queued.direction == TransferDirection::Download
                && matches!(queued.status, TransferStatus::Searching | TransferStatus::Queued)
            {
                queued.status = Self::queued_wait_status(queued);
            }
        }
    }

    /// True when some active download is currently taking data from `ip`.
    ///
    /// eMule's leech counter adds no strike while `GetDownloadState() ==
    /// DS_DOWNLOADING` (`UploadClient.cpp:605`): a peer that is uploading to us
    /// is helping, and its re-asks about our own files must not earn it a ban.
    pub fn is_downloading_from_ip(&self, ip: std::net::IpAddr) -> bool {
        let needle = ip.to_string();
        self.source_details.iter().any(|(id, rows)| {
            // Only a running transfer can be taking data from this peer. Source
            // rows outlive the connections they describe — they are kept for
            // display after a pause, and a worker killed without writing a final
            // status leaves its row at `Transferring` indefinitely. Trusting the
            // row alone therefore granted a permanent leech-ban exemption to any
            // IP that had once served us, which is exactly the kind of standing
            // immunity the ban exists to deny.
            self.active.get(id).is_some_and(|t| {
                !matches!(
                    t.status,
                    TransferStatus::Paused
                        | TransferStatus::Stopped
                        | TransferStatus::Completed
                        | TransferStatus::Failed
                )
            }) && rows.iter().any(|s| {
                s.ip == needle
                    && matches!(
                        s.status,
                        crate::types::SourceStatus::Transferring
                            | crate::types::SourceStatus::Stalled
                    )
            })
        })
    }

    /// Publish the A4AF candidate count (`+aa` in the Sources column).
    ///
    /// The field existed and was rendered, but every construction site set it to
    /// zero and nothing ever wrote it, so the segment could not appear — a file
    /// looked source-starved while the A4AF manager was holding usable peers for
    /// it.
    pub fn set_a4af_count(&mut self, id: &str, count: u32) {
        if let Some(transfer) = self.get_transfer_mut(id) {
            transfer.a4af_sources = count;
        }
    }

    pub fn source_counts(&self, id: &str) -> Option<(u32, u32, u32)> {
        self.get_transfer(id)
            .map(|t| (t.sources, t.active_sources, t.queued_sources))
    }

    /// Update or insert a per-source detail entry for a transfer.
    ///
    /// Ignores late `SourceDetail` events for transfers that are no longer
    /// active or queued, so unwinding workers after completion/cancel/remove
    /// cannot recreate zombie `source_details` entries that would never be
    /// pruned again.
    pub fn update_source_detail(&mut self, transfer_id: &str, source: crate::types::SourceInfo) {
        if !self.active.contains_key(transfer_id) && self.queue_position(transfer_id).is_none() {
            return;
        }
        let sources = self
            .source_details
            .entry(transfer_id.to_string())
            .or_default();
        if let Some(existing) = sources
            .iter_mut()
            .find(|s| s.ip == source.ip && s.port == source.port)
        {
            existing.status = source.status;
            if source.queue_rank.is_some() {
                existing.queue_rank = source.queue_rank;
            }
            existing.speed = source.speed;
            existing.transferred = source.transferred;
            if !source.client_software.is_empty() {
                existing.client_software = source.client_software;
            }
            if !source.peer_name.is_empty() {
                existing.peer_name = source.peer_name;
            }
            if source.available_parts.is_some() {
                existing.available_parts = source.available_parts;
            }
            if source.total_parts.is_some() {
                existing.total_parts = source.total_parts;
            }
            if source.country_code.is_some() {
                existing.country_code = source.country_code;
            }
            // Backfill the peer identity if we learn it later (e.g. the row
            // was seeded from a hash-less server source list, then the live
            // handshake taught us the user hash). Never downgrade a known
            // identity to `None`.
            if source.user_hash.is_some() {
                existing.user_hash = source.user_hash;
            }
            // Same never-downgrade rule as the identity above: the live worker
            // path can report a source whose origin it could not look up, and
            // that must not erase what discovery recorded.
            if source.origin.is_some() {
                existing.origin = source.origin;
            }
            // Overwritten outright, unlike the fields above. This one is not a
            // fact we accumulate about the peer but a statement about the row's
            // current standing, and the newest writer is the one that knows:
            // a worker event means we are in contact, which is precisely what
            // stops the row being a placeholder.
            existing.placeholder = source.placeholder;
            if source.browsable.is_some() {
                existing.browsable = source.browsable;
            }
            if source.friend_hash.is_some() {
                existing.friend_hash = source.friend_hash;
            }
        } else {
            const MAX_SOURCES_PER_TRANSFER: usize = 500;
            if sources.len() >= MAX_SOURCES_PER_TRANSFER {
                let evict_idx = sources
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, s)| match s.status {
                        crate::types::SourceStatus::Failed => 4,
                        crate::types::SourceStatus::NoNeededParts => 3,
                        crate::types::SourceStatus::QueueFull => 2,
                        crate::types::SourceStatus::Completed => 1,
                        _ => 0,
                    })
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                sources.remove(evict_idx);
            }
            sources.push(source);
        }

        // eMule's "last seen complete": stamp the moment the file is seen
        // complete on the network. eMule derives it from aggregate per-part
        // availability covering every part (PartFile.cpp:3638); our SourceInfo
        // only carries an available-part *count* (no bitmap), so we use the
        // strongest signal it can express — a single source that holds every
        // part. That captures the common seeder case; partial sources that
        // only together cover 100% aren't detectable from counts alone.
        let seen_complete = sources.iter().any(
            |s| matches!((s.available_parts, s.total_parts), (Some(a), Some(t)) if t > 0 && a >= t),
        );
        if seen_complete {
            self.note_seen_complete(transfer_id, chrono::Utc::now().timestamp());
        }
    }

    /// Clear the "B" badge on every download source row and active upload row
    /// belonging to a peer that just refused our browse (`OP_ASKSHAREDDENIEDANS`).
    pub fn mark_peer_not_browsable(
        &mut self,
        user_hash: Option<[u8; 16]>,
        ip: std::net::Ipv4Addr,
        port: u16,
    ) {
        let ip_str = (!ip.is_unspecified()).then(|| ip.to_string());
        let clean_hash = user_hash.filter(|h| *h != [0u8; 16]);
        let hash_hex = clean_hash.map(hex::encode);
        for sources in self.source_details.values_mut() {
            for s in sources.iter_mut() {
                let row_hash = s.user_hash.filter(|h| *h != [0u8; 16]);
                let same_hash = matches!((clean_hash, row_hash), (Some(a), Some(b)) if a == b);
                let conflicting_hash =
                    matches!((clean_hash, row_hash), (Some(a), Some(b)) if a != b);
                let same_addr = !conflicting_hash
                    && ip_str
                        .as_deref()
                        .is_some_and(|addr| s.ip == addr && (port == 0 || s.port == port));
                if same_hash || same_addr {
                    s.browsable = Some(false);
                }
            }
        }
        for transfer in self.active.values_mut() {
            if transfer.direction != TransferDirection::Upload {
                continue;
            }
            let row_hash = transfer.user_hash.as_deref().filter(|h| !h.is_empty());
            let same_hash = matches!(
                (hash_hex.as_deref(), row_hash),
                (Some(a), Some(b)) if a.eq_ignore_ascii_case(b)
            );
            let conflicting_hash = matches!(
                (hash_hex.as_deref(), row_hash),
                (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b)
            );
            let same_ip = !conflicting_hash
                && ip_str.as_deref().is_some_and(|addr| {
                    transfer.peer_id == addr
                        || transfer
                            .peer_id
                            .strip_prefix(addr)
                            .is_some_and(|rest| rest.starts_with(':'))
                });
            if same_hash || same_ip {
                transfer.browsable = Some(false);
            }
        }
    }

    /// The file was seen complete on the network at `at` (eMule's
    /// `lastseencomplete`): one source holds every part, or the sources a
    /// worker knows hold every part between them. False when no running
    /// download is `id`.
    pub fn note_seen_complete(&mut self, id: &str, at: i64) -> bool {
        match self.active.get_mut(id) {
            Some(transfer) if transfer.direction == TransferDirection::Download => {
                transfer.last_seen_complete = Some(at);
                true
            }
            _ => false,
        }
    }

    /// The origin the stored row for `ip:port` carries, which can be more than
    /// the caller's own lookup found: a discovery seed or an earlier event may
    /// have set it, and `update_source_detail` never clears one.
    pub fn source_detail_origin(
        &self,
        transfer_id: &str,
        ip: &str,
        port: u16,
    ) -> Option<crate::types::SourceOrigin> {
        self.source_details
            .get(transfer_id)?
            .iter()
            .find(|s| s.ip == ip && s.port == port)?
            .origin
    }

    /// Get all source details for a transfer.
    pub fn get_source_details(&self, transfer_id: &str) -> Vec<crate::types::SourceInfo> {
        self.source_details
            .get(transfer_id)
            .cloned()
            .unwrap_or_default()
    }

    /// A row we seeded from a discovery answer and have not contacted yet.
    ///
    /// This used to sniff `client_software` for the three labels the discovery
    /// sites wrote into it. That worked but coupled the predicate to a display
    /// string, and it had already drifted: the Ember callback site writes
    /// "Ember Callback", which was never in the list, so Ember placeholders
    /// were not recognised and survived alongside the live row that replaced
    /// them. `SourceInfo::placeholder` is set by every one of those sites,
    /// Ember included, so the two cannot come apart again.
    fn is_callback_placeholder_row(s: &crate::types::SourceInfo) -> bool {
        matches!(
            s.status,
            crate::types::SourceStatus::Connecting | crate::types::SourceStatus::WaitCallback
        ) && s.placeholder
    }

    /// True if `transfer_id` has any source-detail row for `peer_ip`,
    /// regardless of port or status. Used by the KAD-search-completion
    /// path to skip re-adding a "KAD Callback" placeholder when the
    /// peer has *any* representation — placeholder from an earlier
    /// cycle, or the real `(ip, ephemeral_port)` row that the
    /// successful callback installed. Without this guard, every
    /// ~45s search cycle would reinstall the placeholder alongside
    /// the already-connected real row, producing duplicate UI
    /// entries for the same peer.
    pub fn has_source_detail_for_ip(&self, transfer_id: &str, peer_ip: &str) -> bool {
        self.source_details
            .get(transfer_id)
            .map(|rows| rows.iter().any(|s| s.ip == peer_ip))
            .unwrap_or(false)
    }

    /// Remove any KAD-callback / direct-callback / server-relay
    /// placeholder rows for `transfer_id` whose IP matches `peer_ip`.
    /// Called when the real LowID peer connects back to us — the
    /// live connection carries the peer's *ephemeral* outgoing port
    /// (not the listed listening port we stored in the placeholder),
    /// so the real source-detail row appears under a different
    /// `(ip, port)` key than the placeholder. Removing the stale
    /// placeholder prevents the UI from showing two rows for the
    /// same peer — one permanently "Connecting" next to another
    /// that's "Transferring" or "Queued".
    ///
    /// We only remove rows still in the `Connecting` state so we
    /// never discard a row that has already transitioned to a
    /// real transfer state (defensive: shouldn't happen for
    /// placeholders, but cheap to check).
    ///
    /// Returns the `(ip, port)` pairs that were removed so the
    /// caller can emit matching frontend events signalling the
    /// row has gone away.
    pub fn remove_callback_placeholders_for_ip(
        &mut self,
        transfer_id: &str,
        peer_ip: &str,
    ) -> Vec<(String, u16)> {
        self.remove_callback_placeholders_for_ip_except(transfer_id, peer_ip, None)
    }

    /// Same as [`remove_callback_placeholders_for_ip`], but skips the row
    /// whose port equals `except_port`. Called from the central
    /// `SourceDetail` handler when a live peer row arrives — we want
    /// to drop stale placeholders that share the IP but we must NOT
    /// drop the very row the caller is about to insert/update at
    /// `(peer_ip, except_port)` when it happens to match a placeholder
    /// port (e.g. the peer's ephemeral outbound port randomly coincided
    /// with its advertised listening port). Passing `None` means
    /// "remove all placeholder rows for this IP", matching the
    /// behaviour of the `kad_callback_rx` callers that know for a
    /// fact the live row landed on a different port.
    /// Remove one specific placeholder row at `(transfer_id, peer_ip, peer_port)`
    /// if it is still in the placeholder shape (status=Connecting AND
    /// one of the three placeholder client labels). Returns `true` if
    /// the row was removed, `false` if no matching row exists or the
    /// row has already transitioned out of placeholder shape (e.g. a
    /// late callback just turned it into a real Queued row — we must
    /// NOT drop that). Called by the periodic stale-placeholder
    /// sweep in `source_retry_timer`.
    pub fn remove_placeholder_row(
        &mut self,
        transfer_id: &str,
        peer_ip: &str,
        peer_port: u16,
    ) -> bool {
        let mut removed = false;
        if let Some(rows) = self.source_details.get_mut(transfer_id) {
            rows.retain(|s| {
                let is_expired_placeholder =
                    s.ip == peer_ip && s.port == peer_port && Self::is_callback_placeholder_row(s);
                if is_expired_placeholder {
                    removed = true;
                    false
                } else {
                    true
                }
            });
        }
        removed
    }

    pub fn remove_callback_placeholders_for_ip_except(
        &mut self,
        transfer_id: &str,
        peer_ip: &str,
        except_port: Option<u16>,
    ) -> Vec<(String, u16)> {
        let mut removed = Vec::new();
        if let Some(rows) = self.source_details.get_mut(transfer_id) {
            rows.retain(|s| {
                let is_placeholder = s.ip == peer_ip
                    && Self::is_callback_placeholder_row(s)
                    && Some(s.port) != except_port;
                if is_placeholder {
                    removed.push((s.ip.clone(), s.port));
                    false
                } else {
                    true
                }
            });
        }
        removed
    }

    /// Origin recorded on a row that represents the same peer as `ip` /
    /// `live_user_hash`, for the live `SourceDetail` path to inherit before
    /// [`Self::supersede_duplicate_peer_rows`] drops that row.
    ///
    /// A callback placeholder is seeded with the network that named the peer
    /// (KAD / server / Ember). The live connection then lands on the peer's
    /// ephemeral port — a different `(ip, port)` key — and the worker event
    /// often cannot look the origin up (the ephemeral row never carried one,
    /// and a source restored from `sources.met` may not yet). Without copying
    /// the placeholder's origin onto the live row, the Origin column goes
    /// blank for exactly the sources that are actually working (issue 121).
    ///
    /// Only rows that can be this peer: the same user hash, or a placeholder
    /// at this IP whose hash is unknown or matches. Any other row at this IP
    /// may be a different peer behind the same NAT, and the live row's origin
    /// is kept from then on, so a neighbour's label would stick.
    pub fn inherited_source_origin(
        &self,
        transfer_id: &str,
        ip: &str,
        live_user_hash: Option<[u8; 16]>,
    ) -> Option<crate::types::SourceOrigin> {
        let rows = self.source_details.get(transfer_id)?;
        let uh = live_user_hash.filter(|h| *h != [0u8; 16]);
        rows.iter()
            .find_map(|s| {
                let same_hash = matches!((uh, s.user_hash), (Some(a), Some(b)) if a == b);
                same_hash.then_some(s.origin).flatten()
            })
            .or_else(|| {
                rows.iter().find_map(|s| {
                    let hash_agrees = match s.user_hash.filter(|h| *h != [0u8; 16]) {
                        None => true,
                        Some(h) => uh == Some(h),
                    };
                    (s.ip == ip && s.placeholder && hash_agrees)
                        .then_some(s.origin)
                        .flatten()
                })
            })
    }

    /// Collapse duplicate rows for the peer whose *live* connection is
    /// reported at `(live_ip, live_port)` into that single row, mirroring
    /// eMule's one-`CUpDownClient`-per-peer model (`CUpDownClient::Compare`,
    /// which matches by user hash first).
    ///
    /// A peer discovered via the server/KAD/source-exchange is seeded at its
    /// *advertised listening* port (or, for a KAD callback, under a synthetic
    /// display key), but when it is a LowID/KAD/server callback or a Path-B
    /// push-grant reconnect, the live connection lands on the peer's
    /// *ephemeral* outbound port — a different `(ip, port)`/key — so the UI
    /// would otherwise show two rows for the same peer (one stuck
    /// "Connecting"/"Queued", one actually transferring). This removes the
    /// other rows that represent the same peer:
    ///   * any row carrying the same user hash (the peer's stable identity),
    ///     regardless of its port or IP-key — this is the primary, precise
    ///     match and is what coalesces the ephemeral live row with the
    ///     discovery/placeholder row even when they were keyed differently;
    ///   * any callback *placeholder* row (KAD/direct/server-relay) at the
    ///     same IP, matching the pre-existing callback-cleanup behaviour.
    ///
    /// We deliberately do NOT drop a hash-less non-callback row just because it
    /// shares the IP: that would remove a *distinct* peer behind the same NAT.
    ///
    /// The live row itself (`live_ip:live_port`) is always kept. Returns the
    /// `(ip, port)` pairs removed so the caller can emit matching
    /// `transfer-source-detail` `status:"failed"` events (the frontend keys
    /// rows by `(ip, port)` and drops them on that terminal status).
    pub fn supersede_duplicate_peer_rows(
        &mut self,
        transfer_id: &str,
        live_ip: &str,
        live_port: u16,
        live_user_hash: Option<[u8; 16]>,
    ) -> Vec<(String, u16)> {
        let uh = live_user_hash.filter(|h| *h != [0u8; 16]);
        let mut removed = Vec::new();
        if let Some(rows) = self.source_details.get_mut(transfer_id) {
            rows.retain(|s| {
                // Never drop the live row we're keeping.
                if s.ip == live_ip && s.port == live_port {
                    return true;
                }
                let same_peer_by_hash = matches!((uh, s.user_hash), (Some(a), Some(b)) if a == b);
                let labeled_callback_placeholder =
                    s.ip == live_ip && Self::is_callback_placeholder_row(s);
                if same_peer_by_hash || labeled_callback_placeholder {
                    removed.push((s.ip.clone(), s.port));
                    false
                } else {
                    true
                }
            });
        }
        removed
    }

    pub fn pause(&mut self, id: &str) {
        if let Some(transfer) = self.active.get_mut(id) {
            Self::mark_paused(transfer);
        } else if let Some(transfer) = self.queued_mut(id) {
            Self::mark_paused(transfer);
        }
        self.pause_control_and_sources(id);
    }

    /// [`Self::pause`] for many ids with one pass over the queue. The queue can
    /// hold `MAX_PENDING_DOWNLOADS` rows, and pausing them one at a time
    /// scanned it once per id under the manager's write lock.
    ///
    /// Returns the ids of the rows it paused, in request order, deduplicated.
    pub fn pause_many(&mut self, ids: &[String]) -> Vec<String> {
        let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut paused: HashSet<&str> = HashSet::with_capacity(wanted.len());
        for &id in &wanted {
            if let Some(transfer) = self.active.get_mut(id) {
                Self::mark_paused(transfer);
                paused.insert(id);
            }
        }
        for transfer in self.queue.iter_mut() {
            if let Some(&id) = wanted.get(transfer.id.as_str()) {
                if paused.insert(id) {
                    Self::mark_paused(transfer);
                }
            }
        }
        for &id in &wanted {
            self.pause_control_and_sources(id);
        }
        let mut reported: HashSet<&str> = HashSet::with_capacity(paused.len());
        ids.iter()
            .filter(|id| paused.contains(id.as_str()) && reported.insert(id.as_str()))
            .cloned()
            .collect()
    }

    /// [`Self::pause_and_promote`] for many ids: everything is paused first and
    /// queued downloads are promoted once, into every slot the batch freed.
    /// Returns the paused ids (as [`Self::pause_many`]) and the promotions.
    pub fn pause_and_promote_many(&mut self, ids: &[String]) -> (Vec<String>, Vec<Transfer>) {
        let freed_active_download_slot = ids.iter().any(|id| {
            self.active
                .get(id)
                .is_some_and(Self::occupies_download_slot)
        });
        let paused = self.pause_many(ids);
        let promoted = if freed_active_download_slot {
            self.promote_next()
        } else {
            Vec::new()
        };
        (paused, promoted)
    }

    fn mark_paused(transfer: &mut Transfer) {
        transfer.status = TransferStatus::Paused;
        transfer.speed = 0;
        transfer.active_sources = 0;
        transfer.queued_sources = 0;
        Self::clear_runtime_health(transfer);
    }

    fn pause_control_and_sources(&mut self, id: &str) {
        if let Some(control) = self.controls.get(id) {
            control.pause();
        }
        // Pause tears down peer connections, but keep last-known source rows
        // so the UI still shows who was known — mark them offline (Failed)
        // with zero speed rather than wiping the list (network still holds
        // per_file_sources for redial on resume).
        if let Some(rows) = self.source_details.get_mut(id) {
            for s in rows.iter_mut() {
                s.status = crate::types::SourceStatus::Failed;
                s.speed = 0;
                s.queue_rank = None;
            }
        }
    }

    /// Pause a transfer and, if this frees an active download slot, promote
    /// the next queued download immediately.
    pub fn pause_and_promote(&mut self, id: &str) -> Vec<Transfer> {
        let mut freed_active_download_slot = false;
        if let Some(transfer) = self.active.get_mut(id) {
            freed_active_download_slot = transfer.direction == TransferDirection::Download
                && !matches!(
                    transfer.status,
                    TransferStatus::Paused | TransferStatus::Stopped | TransferStatus::Insufficient
                );
        }
        self.pause(id);
        if freed_active_download_slot {
            self.promote_next()
        } else {
            Vec::new()
        }
    }

    /// Whether `id` is a download still running or waiting to: one that
    /// [`Self::stop`] would act on. A row that completed or failed is not.
    pub fn is_pending(&self, id: &str) -> bool {
        self.active.contains_key(id) || self.queue_position(id).is_some()
    }

    /// eMule "Stop": remove from active scheduling without deleting partial data.
    pub fn stop(&mut self, id: &str) -> Vec<Transfer> {
        if let Some(control) = self.controls.get(id) {
            control.cancel();
        }
        self.controls.remove(id);
        // eMule's `StopFile` removes every source (`RemoveAllSources`), so a
        // stopped file lists none; the counts are rebuilt by the next start.
        if let Some(mut transfer) = self.active.remove(id) {
            transfer.status = TransferStatus::Stopped;
            transfer.speed = 0;
            transfer.sources = 0;
            transfer.active_sources = 0;
            transfer.queued_sources = 0;
            transfer.a4af_sources = 0;
            Self::clear_runtime_health(&mut transfer);
            self.speed_history.remove(id);
            self.source_details.remove(id);
            self.queue.push_front(transfer);
            self.queue_changed();
            return self.promote_next();
        }
        if let Some(transfer) = self.queued_mut(id) {
            transfer.status = TransferStatus::Stopped;
            transfer.speed = 0;
            transfer.sources = 0;
            transfer.active_sources = 0;
            transfer.queued_sources = 0;
            transfer.a4af_sources = 0;
            Self::clear_runtime_health(transfer);
            self.source_details.remove(id);
        }
        Vec::new()
    }

    /// An active row that stopped holding a download slot (Paused,
    /// Insufficient) and would run past the cap if resumed in place: pausing
    /// it already promoted another row into its slot. It waits at the head of
    /// the queue, where Stop leaves a row, for the next free slot.
    fn requires_slot_to_resume(transfer: &Transfer) -> bool {
        transfer.direction == TransferDirection::Download
            && matches!(
                transfer.status,
                TransferStatus::Paused | TransferStatus::Insufficient
            )
    }

    fn park_resumed_in_queue(&mut self, id: &str) {
        let Some(mut transfer) = self.active.remove(id) else {
            return;
        };
        transfer.status = Self::queued_wait_status(&transfer);
        transfer.speed = 0;
        Self::clear_failure_context(&mut transfer);
        Self::clear_runtime_health(&mut transfer);
        self.queue.push_front(transfer);
        self.queue_changed();
        if let Some(control) = self.controls.get(id) {
            control.resume();
        }
    }

    pub fn resume(&mut self, id: &str) -> Vec<Transfer> {
        if self.is_restore_verification_running(id) {
            tracing::info!("Not resuming {id}: its restored copy is still being verified");
            return Vec::new();
        }
        let park = self.active.get(id).is_some_and(Self::requires_slot_to_resume)
            && self.active_download_count() >= self.max_concurrent as usize;
        if park {
            self.park_resumed_in_queue(id);
            return Vec::new();
        }
        if let Some(transfer) = self.active.get_mut(id) {
            if transfer.status == TransferStatus::Paused {
                // Match Insufficient: do not jump straight to Active before a
                // worker is up — Searching/Queued until SourcesUpdate promotes.
                transfer.status = Self::queued_wait_status(transfer);
                Self::clear_failure_context(transfer);
                Self::clear_runtime_health(transfer);
            } else if transfer.status == TransferStatus::Insufficient {
                // eMule ResumeFileInsufficient: clear the insufficient-disk
                // state and let the download re-drive from discovery. Unlike a
                // prior Paused→Active bug, fall back to the normal waiting
                // status and let the caller restart it. Without this, Resume
                // on an "Insufficient disk space" row was a silent no-op: the
                // row had already been dropped from pending_downloads when it
                // went Insufficient, so nothing ever restarted it.
                let next = Self::queued_wait_status(transfer);
                transfer.status = next;
                Self::clear_failure_context(transfer);
                Self::clear_runtime_health(transfer);
            }
            if let Some(control) = self.controls.get(id) {
                control.resume();
            }
            return Vec::new();
        }
        if let Some(idx) = self.queue_position(id) {
            let Some(mut transfer) = self.queue.remove(idx) else {
                tracing::error!("Queue index {idx} invalid after position() - skipping");
                return Vec::new();
            };
            self.queue_changed();
            transfer.status = Self::queued_wait_status(&transfer);
            Self::clear_runtime_health(&mut transfer);
            Self::clear_part_files_removed(&mut transfer);
            if let Some(control) = self.controls.get(id) {
                control.resume();
            }
            if transfer.direction == TransferDirection::Upload {
                transfer.status = TransferStatus::Active;
                let promoted = transfer.clone();
                self.active.insert(transfer.id.clone(), transfer);
                return vec![promoted];
            }
            if self.active_download_count() < self.max_concurrent as usize {
                let promoted = transfer.clone();
                self.active.insert(transfer.id.clone(), transfer);
                return vec![promoted];
            }
            // Back where it was, not onto the end. `promote_next` breaks
            // priority ties by lowest index, so queue order is load-bearing
            // FIFO within a band — and `push_back` here demoted a resumed
            // download behind every same-priority entry it had been waiting
            // ahead of. Only reachable with the concurrency cap full, and
            // invisible in the UI, so it read as the resume being ignored.
            self.queue.insert(idx, transfer);
            self.queue_changed();
        }
        if let Some(control) = self.controls.get(id) {
            control.resume();
        }
        Vec::new()
    }

    /// [`Self::resume`] for many ids, in request order, with one pass over the
    /// queue to find them and at most one more to lift promoted rows out —
    /// resuming one at a time cost two queue scans per id under the write lock.
    ///
    /// With `register_missing_controls`, a row with no control gets a fresh one
    /// first, as `register_control` would give it.
    pub fn resume_many(&mut self, ids: &[String], register_missing_controls: bool) -> BatchResume {
        let mut outcome = BatchResume::default();
        let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut queue_index: HashMap<&str, usize> = HashMap::with_capacity(wanted.len());
        for (idx, transfer) in self.queue.iter().enumerate() {
            if let Some(&id) = wanted.get(transfer.id.as_str()) {
                queue_index.entry(id).or_insert(idx);
            }
        }
        let max_downloads = self.max_concurrent as usize;
        let mut active_downloads = self.active_download_count();
        let mut promote_idx: HashSet<usize> = HashSet::new();
        // Parked after the loop: moving a row into the queue now would shift
        // the indices in `queue_index`.
        let mut park: Vec<String> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::with_capacity(wanted.len());
        for id in ids.iter().map(String::as_str) {
            if !seen.insert(id) {
                continue;
            }
            if self.is_restore_verification_running(id) {
                tracing::info!("Not resuming {id}: its restored copy is still being verified");
                continue;
            }
            if register_missing_controls && !self.controls.contains_key(id) {
                // Only for a row this can resume; see `resume_transfer`.
                if let Some(seed) = self
                    .active
                    .get(id)
                    .or_else(|| queue_index.get(id).map(|&idx| &self.queue[idx]))
                    .map(Self::control_seed)
                {
                    self.install_control(id, TransferControl::new(), Some(seed));
                }
            }
            if let Some(transfer) = self.active.get(id) {
                if Self::requires_slot_to_resume(transfer) && active_downloads >= max_downloads {
                    // The status `park_resumed_in_queue` will give it,
                    // recorded here to keep request order.
                    outcome
                        .statuses
                        .push((id.to_string(), Self::queued_wait_status(transfer)));
                    park.push(id.to_string());
                    continue;
                }
                let resumable = matches!(
                    transfer.status,
                    TransferStatus::Paused | TransferStatus::Insufficient
                );
                let occupied_before = Self::occupies_download_slot(transfer);
                // In-place for an `active` row: no queue scan, no promotion.
                self.resume(id);
                let transfer = &self.active[id];
                if !occupied_before && Self::occupies_download_slot(transfer) {
                    active_downloads += 1;
                }
                if resumable {
                    outcome.restart_ids.push(id.to_string());
                }
                outcome.statuses.push((id.to_string(), transfer.status.clone()));
                continue;
            }
            if let Some(&idx) = queue_index.get(id) {
                let transfer = &mut self.queue[idx];
                transfer.status = Self::queued_wait_status(transfer);
                Self::clear_runtime_health(transfer);
                Self::clear_part_files_removed(transfer);
                let promote = if transfer.direction == TransferDirection::Upload {
                    transfer.status = TransferStatus::Active;
                    true
                } else if active_downloads < max_downloads {
                    active_downloads += 1;
                    true
                } else {
                    false
                };
                if promote {
                    promote_idx.insert(idx);
                }
                outcome.statuses.push((id.to_string(), transfer.status.clone()));
            }
            if let Some(control) = self.controls.get(id) {
                control.resume();
            }
        }
        if !promote_idx.is_empty() {
            let remaining = self.queue.len() - promote_idx.len();
            let queue = std::mem::replace(&mut self.queue, VecDeque::with_capacity(remaining));
            for (idx, transfer) in queue.into_iter().enumerate() {
                if promote_idx.contains(&idx) {
                    outcome.promoted.push(transfer.clone());
                    self.active.insert(transfer.id.clone(), transfer);
                } else {
                    // Unpromoted rows keep their place: queue order is the
                    // FIFO tie-break `promote_next` relies on.
                    self.queue.push_back(transfer);
                }
            }
            self.queue_changed();
        }
        for id in park.iter().rev() {
            self.park_resumed_in_queue(id);
        }
        outcome
    }

    pub fn cancel(&mut self, id: &str) -> Vec<Transfer> {
        if let Some(control) = self.controls.get(id) {
            control.cancel();
        }
        self.active.remove(id);
        self.queue.retain(|t| t.id != id);
        self.queue_changed();
        // Also drop any completed/failed copy so a Failed event that raced
        // ahead of cancel can't leave a sticky red "failed" row in memory
        // (and therefore in get_transfers) after the user cancelled.
        let before = self.completed.len();
        self.completed.retain(|t| t.id != id);
        if self.completed.len() != before {
            self.completed_changed();
        }
        self.failed_partials.remove(id);
        self.restore_rejoins.remove(id);
        self.restore_verifications.remove(id);
        self.controls.remove(id);
        self.speed_history.remove(id);
        self.source_details.remove(id);
        self.promote_next()
    }

    pub fn remove(&mut self, id: &str) -> Vec<Transfer> {
        if let Some(control) = self.controls.get(id) {
            control.cancel();
        }
        let was_active = self.active.remove(id).is_some();
        self.queue.retain(|t| t.id != id);
        self.queue_changed();
        let before = self.completed.len();
        self.completed.retain(|t| t.id != id);
        if self.completed.len() != before {
            self.completed_changed();
        }
        self.failed_partials.remove(id);
        self.restore_rejoins.remove(id);
        self.restore_verifications.remove(id);
        self.controls.remove(id);
        self.speed_history.remove(id);
        self.source_details.remove(id);
        crate::storage::category_folders::forget(id);
        crate::sharing::feed_downloads::forget(id);
        if was_active {
            self.promote_next()
        } else {
            Vec::new()
        }
    }

    pub fn set_priority(&mut self, id: &str, priority: &str) {
        if let Some(transfer) = self.active.get_mut(id) {
            transfer.priority = priority.to_string();
        } else if let Some(transfer) = self.queued_mut(id) {
            transfer.priority = priority.to_string();
        }
        // Mirror onto the live control so an active download's connection-slot
        // allocation priority takes effect immediately (no restart needed).
        if let Some(control) = self.controls.get(id) {
            control.set_download_priority_ordinal(Self::priority_ordinal(priority));
        }
    }

    pub fn set_category(&mut self, id: &str, category: &str) {
        // A download still to finish lands in the category's folder when it
        // does; a finished one's file is moved by the command that called this.
        if let Some(transfer) = self.active.get_mut(id) {
            transfer.category = category.to_string();
            crate::storage::category_folders::note_category(id, category);
        } else if let Some(transfer) = self.queued_mut(id) {
            transfer.category = category.to_string();
            crate::storage::category_folders::note_category(id, category);
        } else if let Some(transfer) = self.completed.iter_mut().find(|t| t.id == id) {
            transfer.category = category.to_string();
            self.completed_changed();
        }
    }

    /// Change the display name of a download. The `.part` file is named by
    /// transfer id, so this is metadata only — completion reads the same
    /// name when it moves the file into Downloads. Finished files stay put:
    /// renaming those would desync the completed list from the file on disk.
    /// Failed rows live in `completed` too, but they still have a `.part`
    /// and can be resumed, so they take the new name.
    pub fn set_file_name(&mut self, id: &str, name: &str) -> bool {
        let Some(transfer) = self.get_transfer_mut(id) else {
            return false;
        };
        if transfer.status == TransferStatus::Completed {
            return false;
        }
        transfer.file_name = name.to_string();
        true
    }

    pub fn set_preview_priority(&mut self, id: &str, enabled: bool) {
        if let Some(transfer) = self.active.get_mut(id) {
            transfer.preview_priority = enabled;
        } else if let Some(transfer) = self.queued_mut(id) {
            transfer.preview_priority = enabled;
        }
        if let Some(control) = self.controls.get(id) {
            control.set_preview_priority(enabled);
        }
    }

    /// Record why a row failed without moving it out of the active set (the
    /// re-queue and disk-full paths both keep the row alive).
    pub fn set_failure_context(
        &mut self,
        id: &str,
        failure: Option<TransferFailureCode>,
        failure_kind: Option<String>,
        failure_stage: Option<String>,
    ) {
        if let Some(transfer) = self.get_transfer_mut(id) {
            transfer.failure_reason = failure.map(|f| f.message().to_string());
            transfer.failure_code = failure.map(|f| f.as_code().to_string());
            transfer.failure_kind = failure_kind;
            transfer.failure_stage = failure_stage;
        }
    }

    /// Mark a row as degraded because it is retrying after `failure`.
    ///
    /// Kept apart from [`Self::refresh_health`] because only the network loop
    /// knows which failure is being retried, and apart from a generic setter
    /// because this is the one health reason whose English is composed — the
    /// pairing of `retrying_after` with the failure naming its tail has to be
    /// made in one place or the two halves can disagree.
    pub fn set_retrying_after(
        &mut self,
        id: &str,
        failure: TransferFailureCode,
    ) -> Option<TransferHealthUpdate> {
        let transfer = self.get_transfer_mut(id)?;
        let previous = (
            transfer.health.clone(),
            transfer.health_reason.clone(),
            transfer.stalled_since,
        );
        transfer.health = TransferHealth::Degraded;
        transfer.health_reason = Some(TransferHealthCode::retrying_after(failure));
        transfer.health_code = Some(TransferHealthCode::RetryingAfter.as_code().to_string());
        transfer.stalled_since = None;
        if previous
            == (
                transfer.health.clone(),
                transfer.health_reason.clone(),
                transfer.stalled_since,
            )
        {
            return None;
        }
        Some(Self::health_update(transfer))
    }

    /// Clear a row's failure and health, for a retry after nothing that went
    /// wrong with the download itself. `None` when there was neither.
    pub fn clear_retry_context(&mut self, id: &str) -> Option<TransferHealthUpdate> {
        let transfer = self.get_transfer_mut(id)?;
        let clean = transfer.health == TransferHealth::Healthy
            && transfer.health_reason.is_none()
            && transfer.health_code.is_none()
            && transfer.stalled_since.is_none()
            && transfer.failure_code.is_none()
            && transfer.failure_reason.is_none();
        Self::clear_failure_context(transfer);
        Self::clear_runtime_health(transfer);
        (!clean).then(|| Self::health_update(transfer))
    }

    fn health_update(transfer: &Transfer) -> TransferHealthUpdate {
        TransferHealthUpdate {
            id: transfer.id.clone(),
            health: transfer.health.clone(),
            health_reason: transfer.health_reason.clone(),
            health_code: transfer.health_code.clone(),
            stalled_since: transfer.stalled_since,
            failure_reason: transfer.failure_reason.clone(),
            failure_code: transfer.failure_code.clone(),
            failure_kind: transfer.failure_kind.clone(),
            failure_stage: transfer.failure_stage.clone(),
        }
    }

    pub fn refresh_health(&mut self, now: i64) -> (Vec<TransferHealthUpdate>, Vec<SpeedReset>) {
        let mut updates = Vec::new();
        let mut speed_resets = Vec::new();
        let stale_threshold = (SPEED_IDLE_MS / 1000) as i64;

        for transfer in self.active.values_mut() {
            // Decay `speed` to 0 on both directions once no progress event
            // has landed within the idle window. Without this,
            // upload rows froze their displayed speed forever after a peer
            // stopped requesting blocks: `update_progress` is only called
            // when bytes actually move, so the row retained its last-known
            // rate with no natural path back to 0. Previously this branch
            // was gated on `direction == Download`, which silently skipped
            // uploads — a contributor to the "uploads appear frozen" UX.
            if transfer.speed > 0 {
                let last_activity = transfer.last_received.unwrap_or(transfer.started_at);
                if now.saturating_sub(last_activity) > stale_threshold {
                    speed_resets.push(SpeedReset {
                        id: transfer.id.clone(),
                    });
                    transfer.speed = 0;
                }
            }

            let previous = (
                transfer.health.clone(),
                transfer.health_reason.clone(),
                transfer.stalled_since,
            );
            let (health, code) = Self::compute_health_state(transfer, now);
            transfer.health = health;
            Self::apply_health_code(transfer, code);
            transfer.stalled_since = if transfer.health == TransferHealth::Stalled {
                Some(previous.2.unwrap_or(now))
            } else {
                None
            };
            let current = (
                transfer.health.clone(),
                transfer.health_reason.clone(),
                transfer.stalled_since,
            );
            if previous != current {
                updates.push(Self::health_update(transfer));
            }
        }

        for transfer in self.queue.iter_mut() {
            let previous = (
                transfer.health.clone(),
                transfer.health_reason.clone(),
                transfer.stalled_since,
            );
            let (health, code) = Self::compute_health_state(transfer, now);
            transfer.health = health;
            Self::apply_health_code(transfer, code);
            transfer.stalled_since = if transfer.health == TransferHealth::Stalled {
                Some(previous.2.unwrap_or(now))
            } else {
                None
            };
            let current = (
                transfer.health.clone(),
                transfer.health_reason.clone(),
                transfer.stalled_since,
            );
            if previous != current {
                updates.push(Self::health_update(transfer));
            }
        }

        for sr in &speed_resets {
            self.speed_history.remove(&sr.id);
        }

        (updates, speed_resets)
    }

    pub fn get_all(&self) -> Vec<Transfer> {
        let mut all: Vec<Transfer> = self.active.values().cloned().collect();
        all.extend(self.queue.iter().cloned());
        all.extend(self.completed.iter().cloned());
        // Overlay live preview-readiness from each transfer's control. The
        // stored `Transfer` snapshot doesn't track verification; the worker
        // publishes it onto the control as parts verify, so we read it here at
        // snapshot time to keep the UI's Preview button in sync.
        for t in &mut all {
            if let Some(control) = self.controls.get(&t.id) {
                t.preview_ready = control.is_preview_ready();
            }
        }
        all
    }

    fn live_snapshot_rows(&self) -> impl Iterator<Item = (&Transfer, bool)> {
        self.active
            .values()
            .chain(self.queue.iter())
            .filter(|t| {
                !crate::sharing::feed_files::is_internal_fetch(&t.id)
                    && !crate::sharing::feed_downloads::is_feed_download(&t.id)
            })
            .map(|t| {
                let preview_ready = self
                    .controls
                    .get(&t.id)
                    .map_or(t.preview_ready, |c| c.is_preview_ready());
                (t, preview_ready)
            })
    }

    fn completed_snapshot_rows(&self) -> impl Iterator<Item = (&Transfer, bool)> {
        self.completed
            .iter()
            .filter(|t| {
                !crate::sharing::feed_files::is_internal_fetch(&t.id)
                    && !crate::sharing::feed_downloads::is_feed_download(&t.id)
            })
            .map(|t| (t, t.preview_ready))
    }

    pub fn clear_friend_hash_on_sources(&mut self, ember_hash: [u8; 16]) {
        let friend_hex = hex::encode(ember_hash);
        for sources in self.source_details.values_mut() {
            for source in sources {
                if source
                    .friend_hash
                    .as_deref()
                    .is_some_and(|fh| fh.eq_ignore_ascii_case(&friend_hex))
                {
                    source.friend_hash = None;
                }
            }
        }
    }

    pub fn get_transfer(&self, id: &str) -> Option<&Transfer> {
        self.active
            .get(id)
            .or_else(|| self.queued(id))
            .or_else(|| self.completed.iter().find(|t| t.id == id))
    }

    /// Rows changed since `since` of `epoch`, for a poller that keeps its own
    /// copy. The first call, a stale epoch, or a caller further behind than
    /// the removal history reaches all get the full snapshot.
    pub fn get_transfers_since(&self, epoch: Option<u64>, since: u64) -> TransferDelta {
        let mut revisions = self.revisions.lock().unwrap_or_else(|e| e.into_inner());
        let delta_possible = epoch == Some(revisions.epoch)
            && since > 0
            && since <= revisions.revision
            && since >= revisions.floor;
        let completed_stamp = (self.completed_generation, self.completed.len());
        let changed = revisions.sync(
            self.live_snapshot_rows(),
            self.completed_snapshot_rows(),
            completed_stamp,
            delta_possible.then_some(since),
        );
        // Tombstones evicted during this very sync can raise the floor.
        let full = !delta_possible || since < revisions.floor;
        let changed = if full && delta_possible {
            // Rare: walk again to collect every row. Nothing changed since the
            // first walk, so the revision does not move.
            revisions.sync(
                self.live_snapshot_rows(),
                self.completed_snapshot_rows(),
                completed_stamp,
                None,
            )
        } else {
            changed
        };
        let transfers = changed
            .into_iter()
            .map(|(t, preview_ready)| {
                let mut row = t.clone();
                row.preview_ready = preview_ready;
                row
            })
            .collect();
        TransferDelta {
            epoch: revisions.epoch,
            revision: revisions.revision,
            full,
            removed: if full {
                Vec::new()
            } else {
                revisions.removed_since(since)
            },
            transfers,
            restored: self.restored,
            resumable_failed: self.resumable_failed_ids(),
        }
    }

    /// Move the queued downloads among `ids` to the front of the queue, or to
    /// the back, keeping their order among themselves. Priority still decides
    /// first; this orders rows within one. Returns how many moved: a row that
    /// is already running is not in the queue.
    pub fn move_queued(&mut self, ids: &[String], to_front: bool) -> usize {
        let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let (moved, rest): (VecDeque<Transfer>, VecDeque<Transfer>) = std::mem::take(&mut self.queue)
            .into_iter()
            .partition(|t| wanted.contains(t.id.as_str()));
        let count = moved.len();
        self.queue = if to_front {
            moved.into_iter().chain(rest).collect()
        } else {
            rest.into_iter().chain(moved).collect()
        };
        if count > 0 {
            self.queue_changed();
        }
        count
    }

    /// Update the concurrent-download cap and promote any queued downloads
    /// that the new cap now permits. Returns the newly promoted transfers so
    /// the caller can start them (empty when the cap was lowered or no queued
    /// download is eligible).
    pub fn set_max_concurrent(&mut self, max: u32) -> Vec<Transfer> {
        self.max_concurrent = max;
        self.promote_next()
    }

    fn promote_next(&mut self) -> Vec<Transfer> {
        self.promote_up_to(usize::MAX, false)
    }

    /// Start at most `limit` queued downloads in the slots that are free, by
    /// priority and then queue order. With `sourced_first`, those with a source
    /// go before the others of their priority.
    fn promote_up_to(&mut self, limit: usize, sourced_first: bool) -> Vec<Transfer> {
        let mut promoted = Vec::new();
        while promoted.len() < limit {
            if self.active_download_count() >= self.max_concurrent as usize {
                break;
            }
            let next_idx = self
                .queue
                .iter()
                .enumerate()
                .filter(|(_, t)| Self::can_auto_run(t))
                .max_by(|(i_a, a), (i_b, b)| {
                    Self::priority_ordinal(&a.priority)
                        .cmp(&Self::priority_ordinal(&b.priority))
                        .then_with(|| {
                            if sourced_first {
                                (a.sources > 0).cmp(&(b.sources > 0))
                            } else {
                                std::cmp::Ordering::Equal
                            }
                        })
                        .then(i_b.cmp(i_a))
                })
                .map(|(i, _)| i);
            let Some(idx) = next_idx else { break };
            let Some(mut transfer) = self.queue.remove(idx) else {
                tracing::error!("Queue index {idx} invalid during promotion - skipping");
                break;
            };
            self.queue_changed();
            transfer.status = Self::queued_wait_status(&transfer);
            let t = transfer.clone();
            self.active.insert(transfer.id.clone(), transfer);
            promoted.push(t);
        }
        promoted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A user's stop and the finish of a verified download never both
    /// happen: whichever is decided first stands, and the other does nothing.
    #[test]
    fn a_stop_and_the_finish_of_a_verified_download_never_both_happen() {
        let stopped_first = TransferControl::new();
        assert!(stopped_first.stop_unless_finishing(|control| control.discard()));
        assert!(!stopped_first.begin_finishing(), "the worker honours a stop that came first");
        assert!(!stopped_first.is_finishing());

        let finishing = TransferControl::new();
        assert!(finishing.begin_finishing());
        assert!(
            !finishing.stop_unless_finishing(|control| {
                control.pause();
                control.cancel();
            }),
            "a stop after the move began is refused"
        );
        assert!(!finishing.is_cancelled() && !finishing.is_paused(), "and changed nothing");

        finishing.finishing_failed();
        assert!(!finishing.is_finishing());
        assert!(
            finishing.stop_unless_finishing(|control| control.discard()),
            "a stop after the move failed goes through"
        );
        assert!(finishing.is_cancelled());
        assert!(!finishing.begin_finishing(), "and no move begins after it");
    }

    /// A rename lands before completion reads the name or is refused — never
    /// accepted after it, where it would relabel a row whose file on disk
    /// already carries the old name.
    #[test]
    fn a_rename_after_completion_read_the_name_is_refused() {
        let control = TransferControl::new();
        assert!(control.set_pending_rename("first.mkv"));
        assert!(control.set_pending_rename("second.mkv"));
        assert_eq!(control.seal_pending_rename().as_deref(), Some("second.mkv"));
        assert!(!control.set_pending_rename("too-late.mkv"));
        assert_eq!(control.pending_rename().as_deref(), Some("second.mkv"));

        let untouched = TransferControl::new();
        assert_eq!(untouched.seal_pending_rename(), None);
        assert!(!untouched.set_pending_rename("late.mkv"));
    }

    /// Same contract as the failure codes: the frontend keys a table on these
    /// exact strings, so a duplicate or a stray character costs a translation.
    #[test]
    fn every_health_code_is_a_distinct_identifier() {
        let mut seen = std::collections::HashSet::new();
        for health in TransferHealthCode::ALL {
            let code = health.as_code();
            assert!(
                !code.is_empty()
                    && code
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{code} is not a snake_case identifier"
            );
            assert!(seen.insert(code), "{code} is used by two variants");
            assert!(!health.message().is_empty(), "{code} has no English");
        }
        assert_eq!(seen.len(), TransferHealthCode::ALL.len());
    }

    /// `retrying_after` is the one health reason whose English is composed, so
    /// its placeholder has to survive into the rendered sentence — the UI fills
    /// the same slot with the translated failure.
    #[test]
    fn the_retry_notice_names_the_failure_it_is_retrying() {
        let composed = TransferHealthCode::retrying_after(TransferFailureCode::ConnectionFailed);
        assert_eq!(composed, "Retrying after connection failed");
        assert!(
            !composed.contains('{'),
            "the {{reason}} placeholder was left unfilled"
        );
        assert!(
            TransferHealthCode::RetryingAfter
                .message()
                .contains("{reason}"),
            "the template must keep a slot for the failure, or the UI has nothing to fill"
        );
    }

    /// Walks every branch of `compute_health_state`. Health text is the other
    /// half of the transfer surface the frontend translates, so a branch that
    /// returns a reason without a code would silently fall back to English.
    #[test]
    fn every_health_verdict_carries_a_code() {
        let stalled = |mutate: fn(&mut Transfer)| {
            let mut t = download("h");
            t.status = TransferStatus::Active;
            t.last_received = Some(t.started_at);
            mutate(&mut t);
            TransferManager::compute_health_state(&t, t.started_at + ACTIVE_STALLED_SECS).1
        };
        assert_eq!(
            stalled(|t| {
                t.active_sources = 0;
                t.queued_sources = 2;
                t.sources = 2;
            }),
            Some(TransferHealthCode::QueuedSources)
        );
        assert_eq!(stalled(|_| {}), Some(TransferHealthCode::WaitingSources));
        assert_eq!(
            stalled(|t| {
                t.sources = 3;
                t.active_sources = 0;
                t.queued_sources = 0;
            }),
            Some(TransferHealthCode::NoData)
        );
        // A live slot is idle, not stalled — the file row must not go red
        // while a source is still in DS_DOWNLOADING.
        assert_eq!(
            stalled(|t| {
                t.sources = 3;
                t.active_sources = 1;
            }),
            Some(TransferHealthCode::Idle)
        );

        let mut active = download("i");
        active.status = TransferStatus::Active;
        active.last_received = Some(active.started_at);
        assert_eq!(
            TransferManager::compute_health_state(
                &active,
                active.started_at + ACTIVE_DEGRADED_SECS
            )
            .1,
            Some(TransferHealthCode::Idle)
        );

        let mut live_slot = download("live-slot");
        live_slot.status = TransferStatus::Active;
        live_slot.last_received = Some(live_slot.started_at);
        live_slot.sources = 2;
        live_slot.active_sources = 1;
        assert_eq!(
            TransferManager::compute_health_state(
                &live_slot,
                live_slot.started_at + ACTIVE_STALLED_SECS,
            ),
            (TransferHealth::Degraded, Some(TransferHealthCode::Idle))
        );
        assert_eq!(
            TransferManager::compute_health_state(
                &live_slot,
                live_slot.started_at + ACTIVE_DEGRADED_SECS - 1,
            ),
            (TransferHealth::Healthy, None)
        );

        let mut searching = download("j");
        searching.status = TransferStatus::Searching;
        let searched_at = searching.started_at + SEARCHING_DEGRADED_SECS;
        assert_eq!(
            TransferManager::compute_health_state(&searching, searched_at).1,
            Some(TransferHealthCode::StillSearching)
        );
        searching.sources = 1;
        assert_eq!(
            TransferManager::compute_health_state(&searching, searched_at).1,
            Some(TransferHealthCode::RetryingSources)
        );

        let mut queued = download("k");
        queued.status = TransferStatus::Queued;
        assert_eq!(
            TransferManager::compute_health_state(&queued, queued.started_at).1,
            Some(TransferHealthCode::NoSources)
        );
        queued.sources = 4;
        assert_eq!(
            TransferManager::compute_health_state(
                &queued,
                queued.started_at + QUEUED_DEGRADED_SECS
            )
            .1,
            Some(TransferHealthCode::WaitingSlot)
        );

        // `retrying_after` is the only variant `compute_health_state` cannot
        // reach: only the network loop knows a retry is in progress.
        assert!(TransferHealthCode::ALL.contains(&TransferHealthCode::RetryingAfter));
    }

    /// The row the UI renders must never carry one half of the pair: English
    /// with no code degrades the nine non-English locales silently.
    #[test]
    fn a_health_verdict_writes_reason_and_code_together() {
        let mut manager = TransferManager::new(1);
        let mut row = download("a");
        row.status = TransferStatus::Searching;
        manager.enqueue(row);

        let updates = manager
            .refresh_health(1_700_000_000 + SEARCHING_DEGRADED_SECS)
            .0;
        let update = updates.first().expect("a stale search must degrade");
        assert_eq!(
            update.health_reason.as_deref(),
            Some("Still searching for sources")
        );
        assert_eq!(update.health_code.as_deref(), Some("still_searching"));

        let retry = manager
            .set_retrying_after("a", TransferFailureCode::HashsetRequestFailed)
            .expect("the retry notice replaces the search verdict");
        assert_eq!(
            retry.health_reason.as_deref(),
            Some("Retrying after hashset request failed")
        );
        assert_eq!(retry.health_code.as_deref(), Some("retrying_after"));

        manager.set_failure_context(
            "a",
            Some(TransferFailureCode::HashsetRequestFailed),
            None,
            None,
        );
        let row = manager.get_transfer("a").expect("the row is still tracked");
        assert_eq!(
            row.failure_code.as_deref(),
            Some("hashset_request_failed"),
            "the retry tail is recomposed from this code on the frontend"
        );
    }

    /// A download row shaped like the one `start_download` builds: no sources
    /// discovered yet, normal priority, nothing on the wire.
    fn download(id: &str) -> Transfer {
        Transfer {
            id: id.to_string(),
            file_name: format!("{id}.bin"),
            file_hash: format!("{id:_>32}"),
            peer_id: String::new(),
            peer_name: String::new(),
            direction: TransferDirection::Download,
            status: TransferStatus::Searching,
            progress: 0.0,
            speed: 0,
            total_size: 4096,
            transferred: 0,
            completed_size: 0,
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
            health: TransferHealth::Healthy,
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

    /// A download that has already found sources, so the waiting status it is
    /// given on the way into the queue is `Queued` rather than `Searching`.
    fn sourced(id: &str, sources: u32) -> Transfer {
        let mut transfer = download(id);
        transfer.sources = sources;
        transfer.peer_id = "10.0.0.1:4662".to_string();
        transfer
    }

    fn ids(transfers: &[Transfer]) -> Vec<&str> {
        transfers.iter().map(|t| t.id.as_str()).collect()
    }

    fn src(ip: &str, status: SourceStatus) -> crate::types::SourceInfo {
        crate::types::SourceInfo {
            ip: ip.to_string(),
            port: 4662,
            status,
            queue_rank: None,
            speed: 0,
            transferred: 0,
            client_software: String::new(),
            peer_name: String::new(),
            available_parts: None,
            total_parts: None,
            country_code: None,
            user_hash: None,
            origin: None,
            placeholder: false,
            browsable: None,
            friend_hash: None,
        }
    }

    #[test]
    fn source_detail_merge_keeps_a_known_origin_and_clears_placeholder_on_contact() {
        use crate::types::SourceOrigin;
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));

        // Discovery seeds the row: we know which network named the peer, and
        // we have not spoken to it, so it carries no client software.
        let mut seeded = src("198.51.100.7", SourceStatus::WaitCallback);
        seeded.origin = Some(SourceOrigin::Kad);
        seeded.placeholder = true;
        manager.update_source_detail("a", seeded);

        // The worker reaches the peer. It reports what the peer runs but may
        // not have resolved an origin — that must not blank the one we have.
        let mut live = src("198.51.100.7", SourceStatus::Transferring);
        live.client_software = "eMule 0.60a".to_string();
        live.origin = None;
        live.placeholder = false;
        manager.update_source_detail("a", live);

        let row = &manager.get_source_details("a")[0];
        assert_eq!(
            row.origin,
            Some(SourceOrigin::Kad),
            "a worker event with no origin must not erase what discovery recorded"
        );
        assert!(
            !row.placeholder,
            "being in contact with the peer is what stops the row being a placeholder"
        );
        assert_eq!(row.client_software, "eMule 0.60a");
    }

    #[test]
    fn live_source_detail_inherits_origin_from_the_placeholder_it_replaces() {
        use crate::types::SourceOrigin;
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));

        let mut placeholder = src("198.51.100.9", SourceStatus::WaitCallback);
        placeholder.origin = Some(SourceOrigin::Server);
        placeholder.placeholder = true;
        placeholder.port = 4662;
        manager.update_source_detail("a", placeholder);

        // The live connection lands on the ephemeral port. Harvest origin
        // *before* supersede drops the placeholder — the same order the
        // SourceDetail handler uses.
        let inherited = manager.inherited_source_origin("a", "198.51.100.9", None);
        assert_eq!(inherited, Some(SourceOrigin::Server));
        let _ = manager.supersede_duplicate_peer_rows("a", "198.51.100.9", 51000, None);

        let mut live = src("198.51.100.9", SourceStatus::Transferring);
        live.port = 51000;
        live.origin = inherited;
        manager.update_source_detail("a", live);

        let row = manager
            .get_source_details("a")
            .into_iter()
            .find(|s| s.port == 51000)
            .expect("live row");
        assert_eq!(
            row.origin,
            Some(SourceOrigin::Server),
            "replacing a placeholder must not blank the Origin column"
        );
    }

    #[test]
    fn inherited_origin_prefers_the_same_user_hash_over_another_peer_at_this_ip() {
        use crate::types::SourceOrigin;
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));

        let mut neighbour = src("198.51.100.10", SourceStatus::Queued);
        neighbour.origin = Some(SourceOrigin::Kad);
        neighbour.port = 4662;
        neighbour.user_hash = Some([0x11; 16]);
        manager.update_source_detail("a", neighbour);

        let mut ours = src("203.0.113.5", SourceStatus::WaitCallback);
        ours.origin = Some(SourceOrigin::Ember);
        ours.port = 4662;
        ours.user_hash = Some([0x22; 16]);
        ours.placeholder = true;
        manager.update_source_detail("a", ours);

        let inherited = manager.inherited_source_origin("a", "198.51.100.10", Some([0x22; 16]));
        assert_eq!(
            inherited,
            Some(SourceOrigin::Ember),
            "a live session must keep its own provenance, not a neighbour's at another IP"
        );
    }

    #[test]
    fn inherited_origin_never_comes_from_a_neighbour_behind_the_same_nat() {
        use crate::types::SourceOrigin;
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));

        // A contacted neighbour at our peer's IP, and a placeholder that was
        // seeded for someone else's hash.
        let mut neighbour = src("198.51.100.11", SourceStatus::Queued);
        neighbour.origin = Some(SourceOrigin::Kad);
        neighbour.port = 4662;
        neighbour.user_hash = Some([0x11; 16]);
        manager.update_source_detail("a", neighbour);

        let mut other_placeholder = src("198.51.100.11", SourceStatus::WaitCallback);
        other_placeholder.origin = Some(SourceOrigin::Server);
        other_placeholder.port = 4663;
        other_placeholder.user_hash = Some([0x33; 16]);
        other_placeholder.placeholder = true;
        manager.update_source_detail("a", other_placeholder);

        assert_eq!(
            manager.inherited_source_origin("a", "198.51.100.11", Some([0x22; 16])),
            None
        );
        assert_eq!(
            manager.inherited_source_origin("a", "198.51.100.11", None),
            None,
            "with no hash of our own, only a hash-less placeholder can be us"
        );

        let mut ours = src("198.51.100.11", SourceStatus::WaitCallback);
        ours.origin = Some(SourceOrigin::Ember);
        ours.port = 4664;
        ours.placeholder = true;
        manager.update_source_detail("a", ours);
        assert_eq!(
            manager.inherited_source_origin("a", "198.51.100.11", Some([0x22; 16])),
            Some(SourceOrigin::Ember)
        );
    }

    #[test]
    fn ember_callback_placeholders_are_superseded_like_the_others() {
        use crate::types::SourceOrigin;
        // Regression: the predicate used to match three hard-coded strings in
        // `client_software`, and the Ember callback site wrote a fourth that
        // was never in the list — so an Ember placeholder outlived the live
        // row that replaced it and the peer showed up twice.
        //
        // Both rows deliberately carry *no* user hash. `supersede_duplicate_
        // peer_rows` removes on `same_peer_by_hash || labeled_callback_
        // placeholder`, so giving them a matching identity would let the hash
        // branch do the work and the test would pass whether or not the
        // placeholder predicate recognises Ember at all.
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));

        let mut placeholder = src("198.51.100.8", SourceStatus::WaitCallback);
        placeholder.origin = Some(SourceOrigin::Ember);
        placeholder.placeholder = true;
        manager.update_source_detail("a", placeholder);

        // A contacted peer at the same IP, which must survive: it is a real
        // row, not a placeholder standing in for one.
        let mut neighbour = src("198.51.100.8", SourceStatus::Transferring);
        neighbour.port = 4663;
        manager.update_source_detail("a", neighbour);

        // The callback lands on the peer's ephemeral port: a different key.
        let removed = manager.supersede_duplicate_peer_rows("a", "198.51.100.8", 51000, None);
        assert_eq!(
            removed,
            vec![("198.51.100.8".to_string(), 4662)],
            "the Ember placeholder should be superseded, and only it"
        );
        assert_eq!(
            manager.get_source_details("a").len(),
            1,
            "the contacted peer at the same IP must survive"
        );
    }

    #[test]
    fn source_column_counts_include_onqueue_peers_the_worker_no_longer_holds() {
        let mut manager = TransferManager::new(1);
        assert!(manager.enqueue(download("a")));
        for i in 0..5 {
            manager.update_source_detail("a", src(&format!("10.0.0.{i}"), SourceStatus::Queued));
        }
        manager.update_source_detail("a", src("10.0.0.5", SourceStatus::Transferring));
        manager.update_source_detail("a", src("10.0.0.6", SourceStatus::Transferring));
        for i in 7..14 {
            manager.update_source_detail("a", src(&format!("10.0.0.{i}"), SourceStatus::Failed));
        }
        // Worker snapshot under-counts (2 transferring, 0 queued) the way
        // TCP-held StartUploadReq atomics do. The column must still report
        // eMule's 7/14 (2): five Path-B OnQueue rows plus two downloading.
        manager.apply_source_column_counts("a", Some(14), Some((2, 0)));
        let t = manager.get_transfer("a").expect("row stays tracked");
        assert_eq!(t.active_sources, 2, "zz is transferring");
        assert_eq!(t.queued_sources, 5, "xx-zz is still on-queue");
        assert_eq!(t.sources, 14, "yy is the discovered total");

        // A discovery refresh that reports fewer sources than the rows show
        // would otherwise render as "7/3".
        manager.apply_source_column_counts("a", Some(3), None);
        let t = manager.get_transfer("a").expect("row stays tracked");
        assert_eq!(t.sources, 7, "yy is floored at xx");

        // Peers leaving must bring the count back down, not latch it.
        manager.update_source_detail("a", src("10.0.0.0", SourceStatus::Failed));
        manager.update_source_detail("a", src("10.0.0.1", SourceStatus::Failed));
        manager.apply_source_column_counts("a", None, None);
        let t = manager.get_transfer("a").expect("row stays tracked");
        assert_eq!(t.active_sources, 2);
        assert_eq!(t.queued_sources, 3);
    }

    #[test]
    fn completing_a_download_frees_its_slot_for_the_next_queued_one() {
        let mut manager = TransferManager::new(1);
        assert!(
            manager.enqueue(sourced("a", 3)),
            "the first row fits the cap"
        );
        assert!(
            !manager.enqueue(sourced("b", 3)),
            "the second row must wait for the slot"
        );

        let promoted = manager.complete("a").expect("a known row must complete");

        assert_eq!(ids(&promoted), ["b"], "the freed slot must be handed on");
        assert!(!manager.active.contains_key("a"));
        assert!(manager.active.contains_key("b"));
        assert!(
            manager.queue.is_empty(),
            "a promoted row must leave the queue, not be duplicated into active"
        );
        let done = manager
            .completed
            .iter()
            .find(|t| t.id == "a")
            .expect("the completed row must be retained for the UI");
        assert_eq!(done.status, TransferStatus::Completed);
        assert_eq!(done.progress, 100.0);
        assert_eq!(
            done.transferred, done.total_size,
            "a verified download is the whole file even if the last tick coalesced"
        );
        assert!(
            manager.complete("a").is_none(),
            "completing twice must not promote a second time"
        );
    }

    /// `fail` promotes unconditionally, so the slot arithmetic has to come from
    /// `active_download_count`: a queued row failing frees nothing, and must not
    /// hand a second row the slot the running download still holds.
    #[test]
    fn failing_a_queued_row_does_not_displace_the_running_download() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("a", 1));
        manager.enqueue(sourced("b", 1));
        manager.enqueue(sourced("c", 1));

        let promoted = manager
            .fail("b", TransferFailureCode::RemoteMissingFile, None, None)
            .expect("a queued row still gets the Failed lifecycle");
        assert!(
            promoted.is_empty(),
            "the running download's slot was never freed"
        );
        assert!(
            manager.active.contains_key("a"),
            "the running row is untouched"
        );
        assert_eq!(manager.active.len(), 1);

        let promoted = manager
            .fail(
                "a",
                TransferFailureCode::InsufficientDisk,
                Some("io".into()),
                Some("write".into()),
            )
            .expect("an active row fails and frees its slot");
        assert_eq!(ids(&promoted), ["c"]);
        let failed = manager
            .completed
            .iter()
            .find(|t| t.id == "a")
            .expect("the failed row must be retained");
        assert_eq!(failed.status, TransferStatus::Failed);
        assert_eq!(
            failed.failure_reason.as_deref(),
            Some("Insufficient disk space")
        );
        assert_eq!(
            failed.failure_code.as_deref(),
            Some("insufficient_disk_space"),
            "the row must carry the discriminator the UI translates, not just the English"
        );
        assert_eq!(failed.failure_kind.as_deref(), Some("io"));
        assert_eq!(failed.speed, 0);
        assert!(
            manager
                .fail("nope", TransferFailureCode::TransientFailure, None, None)
                .is_none(),
            "an unknown id must not promote anything"
        );
    }

    /// The ring drains with `len() - 1000`, which underflows — and, with
    /// `overflow-checks` on in release, panics — if it is ever reached below the
    /// cap. Walk past the boundary and pin which rows survive.
    #[test]
    fn the_completed_ring_drops_its_oldest_rows_at_the_cap() {
        let mut manager = TransferManager::new(1);
        for i in 0..1005 {
            let id = format!("t{i:04}");
            manager.enqueue(download(&id));
            manager.complete(&id).expect("each row completes in turn");
        }

        assert_eq!(manager.completed.len(), 1000, "the ring must cap at 1000");
        assert_eq!(
            manager.completed.first().unwrap().id,
            "t0005",
            "the five oldest rows are the ones that go"
        );
        assert_eq!(manager.completed.last().unwrap().id, "t1004");
    }

    /// `fail` goes through the same cap, so it needs its own case: a failed
    /// upload session is let go like a finished row. (A failed download is
    /// not; see `failed_downloads_are_not_dropped_from_the_finished_list`.)
    #[test]
    fn the_completed_ring_caps_failed_rows_the_same_way() {
        let mut manager = TransferManager::new(1);
        for i in 0..1002 {
            let id = format!("f{i:04}");
            let mut upload = download(&id);
            upload.direction = TransferDirection::Upload;
            manager.enqueue(upload);
            manager
                .fail(&id, TransferFailureCode::TransientFailure, None, None)
                .expect("each row fails in turn");
        }

        assert_eq!(manager.completed.len(), 1000);
        assert_eq!(manager.completed.first().unwrap().id, "f0002");
        assert_eq!(manager.completed.last().unwrap().id, "f1001");
    }

    /// One freed slot must produce exactly one promotion. Promoting twice
    /// oversubscribes the concurrency cap; promoting zero times leaks the slot
    /// until some unrelated event happens to call `promote_next` again.
    #[test]
    fn cancelling_a_running_download_refills_its_slot_exactly_once() {
        let mut manager = TransferManager::new(2);
        for id in ["a", "b", "c", "d"] {
            manager.enqueue(sourced(id, 2));
        }
        assert_eq!(manager.active.len(), 2, "the cap admits two");

        let promoted = manager.cancel("a");

        assert_eq!(
            ids(&promoted),
            ["c"],
            "the longest-queued row of equal priority goes first"
        );
        assert_eq!(
            manager.active.len(),
            2,
            "no slot leaked, none oversubscribed"
        );
        assert!(!manager.active.contains_key("a"));
        assert!(
            !manager.queue.iter().any(|t| t.id == "c"),
            "a promoted row must not remain queued as well"
        );

        assert!(
            manager.cancel("d").is_empty(),
            "cancelling a queued row frees no slot, so nothing may be promoted"
        );
        assert_eq!(manager.active.len(), 2);
        assert!(manager.queue.is_empty());
    }

    /// What `stop_transfer` checks before writing "stopped": a row that
    /// completed first is not Stop's to end, and recording it stopped brought
    /// the finished download back at the next launch.
    #[test]
    fn a_completed_download_is_no_longer_pending() {
        let mut manager = TransferManager::new(2);
        manager.enqueue(sourced("done", 2));
        manager.enqueue(sourced("waiting", 2));
        manager.enqueue(sourced("queued", 2));
        assert!(manager.is_pending("done"));
        assert!(manager.is_pending("queued"));

        manager.complete("done");
        assert!(!manager.is_pending("done"));
        manager.stop("done");
        assert_eq!(
            manager.get_transfer("done").map(|t| &t.status),
            Some(&TransferStatus::Completed),
            "a Stop that arrives late changes nothing"
        );
        assert!(!manager.is_pending("unknown"));
    }

    fn failed_with_partial(manager: &mut TransferManager, id: &str) {
        manager.enqueue(sourced(id, 2));
        manager.register_control(id, TransferControl::new());
        manager.fail(
            id,
            TransferFailureCode::LocalReadFailed,
            Some("permanent".into()),
            None,
        );
        manager.note_failed_partial(id, true);
    }

    /// Resume of a Failed download: the same row, out of the finished list and
    /// back in line for a slot, with nothing of the failure left on it.
    #[test]
    fn a_failed_download_is_revived_into_a_free_slot_or_the_queue() {
        let mut manager = TransferManager::new(2);
        manager.enqueue(sourced("running", 2));
        failed_with_partial(&mut manager, "broken");
        manager.enqueue(sourced("other", 2));
        assert_eq!(manager.get_transfers_since(None, 0).resumable_failed, ["broken"]);
        assert_eq!(
            manager
                .resumable_failed_id_for_hash(&download("broken").file_hash)
                .as_deref(),
            Some("broken")
        );

        assert_eq!(manager.revive_failed("broken", false), Some(false), "both slots are taken");
        assert!(manager.completed.is_empty());
        let row = manager.queued("broken").expect("waits in the queue");
        assert_eq!(row.status, TransferStatus::Queued);
        assert!(row.failure_code.is_none() && row.failure_reason.is_none());
        assert_eq!(row.health, TransferHealth::Healthy);
        assert!(manager.get_control("broken").is_some_and(|c| !c.is_cancelled()));
        assert!(manager.get_transfers_since(None, 0).resumable_failed.is_empty());
        assert_eq!(manager.revive_failed("broken", false), None, "only a Failed row is revived");

        failed_with_partial(&mut manager, "again");
        manager.cancel("other");
        manager.cancel("broken");
        assert_eq!(manager.revive_failed("again", false), Some(true), "a slot is free");
        assert!(manager.active.contains_key("again"));
        assert_eq!(manager.revive_failed("unknown", false), None);

        failed_with_partial(&mut manager, "held");
        assert_eq!(manager.revive_failed("held", true), Some(false));
        assert_eq!(manager.queued("held").map(|t| &t.status), Some(&TransferStatus::Paused));
        assert!(manager.get_control("held").is_some_and(|c| c.is_paused()));
    }

    /// A Failed download whose bytes failed a trusted pin, or whose stored
    /// pin was corrupt and dropped, is never offered Resume nor revived: it
    /// would fail the pin again, or finish verified by MD4 alone.
    #[test]
    fn a_failure_that_distrusts_the_bytes_or_lost_the_pin_is_not_resumable() {
        let mut manager = TransferManager::new(4);
        for (id, code) in [
            ("aich", TransferFailureCode::AichHashMismatch),
            ("ember", TransferFailureCode::EmberContentHashMismatch),
            ("aich-pin", TransferFailureCode::AichPinCorrupt),
            ("ember-pin", TransferFailureCode::EmberPinCorrupt),
        ] {
            manager.enqueue(sourced(id, 2));
            manager.fail(id, code, None, None);
            manager.note_failed_partial(id, true);
            assert!(!manager.is_failed_resumable(id), "{id}");
            assert_eq!(manager.revive_failed(id, false), None, "{id}");
            assert!(manager.get_transfer(id).is_some_and(|t| t.status == TransferStatus::Failed));
        }
        // Loaded at startup as Failed, as the database restores a row whose pin
        // was corrupt.
        let mut restored = sourced("restored", 2);
        restored.status = TransferStatus::Failed;
        restored.failure_code = Some(TransferFailureCode::AichPinCorrupt.as_code().into());
        manager.push_finished(restored);
        manager.note_failed_partial("restored", true);
        assert!(manager.get_transfers_since(None, 0).resumable_failed.is_empty());
        assert_eq!(manager.resumable_failed_id_for_hash(&download("restored").file_hash), None);
        assert_eq!(manager.revive_failed("restored", false), None);

        failed_with_partial(&mut manager, "fine");
        assert!(manager.is_failed_resumable("fine"));
        manager.enqueue(sourced("fine", 2));
        assert!(
            manager.get_transfers_since(None, 0).resumable_failed.is_empty(),
            "a row queued again is not offered as Failed"
        );
    }

    /// A download restored Stopped because its part files were removed stops
    /// saying so once it is resumed, alone or with others.
    #[test]
    fn resuming_a_download_whose_part_files_were_removed_clears_the_notice() {
        let mut manager = TransferManager::new(4);
        for id in ["one", "batch"] {
            let mut stopped = sourced(id, 2);
            stopped.status = TransferStatus::Stopped;
            stopped.failure_code = Some(TransferFailureCode::PartFilesRemoved.as_code().into());
            stopped.failure_reason = Some(TransferFailureCode::PartFilesRemoved.message().into());
            manager.enqueue(stopped);
            manager.register_control(id, TransferControl::new());
        }
        manager.resume("one");
        manager.resume_many(&["batch".to_string()], false);
        for id in ["one", "batch"] {
            let row = manager.get_transfer(id).expect("still listed");
            assert_ne!(row.status, TransferStatus::Stopped, "{id}");
            assert!(row.failure_code.is_none() && row.failure_reason.is_none(), "{id}");
        }
    }

    /// A Failed row saved before failure codes were kept: a pinned one may
    /// have failed its pin, so it is not offered Resume; an unpinned one
    /// cannot have, and is.
    #[test]
    fn a_failed_row_from_before_failure_codes_is_resumable_only_without_a_pin() {
        let mut manager = TransferManager::new(4);
        for (id, pinned) in [("legacy-pinned", true), ("legacy", false)] {
            let mut legacy = sourced(id, 2);
            legacy.status = TransferStatus::Failed;
            legacy.failure_code = None;
            legacy.expected_aich = pinned.then(|| "A".repeat(32));
            manager.push_finished(legacy);
            manager.note_failed_partial(id, true);
            assert_eq!(manager.is_failed_resumable(id), !pinned, "{id}");
        }
    }

    /// Resume is offered only where there is progress to continue from, and
    /// not where continuing would fail the same trusted pin again.
    #[test]
    fn only_a_failed_download_with_its_partial_is_resumable() {
        let mut manager = TransferManager::new(4);
        failed_with_partial(&mut manager, "kept");
        manager.note_failed_partial("kept", false);
        assert!(manager.get_transfers_since(None, 0).resumable_failed.is_empty());

        manager.enqueue(sourced("pinned", 2));
        manager.fail("pinned", TransferFailureCode::AichHashMismatch, None, None);
        manager.note_failed_partial("pinned", true);
        manager.enqueue(sourced("done", 2));
        manager.complete("done");
        manager.note_failed_partial("done", true);
        manager.enqueue(sourced("live", 2));
        manager.note_failed_partial("live", true);
        assert!(manager.get_transfers_since(None, 0).resumable_failed.is_empty());

        failed_with_partial(&mut manager, "removed");
        manager.remove("removed");
        assert!(manager.get_transfers_since(None, 0).resumable_failed.is_empty());
    }

    /// The finished list is capped, but not at the cost of a failed download:
    /// dropped, it could neither be resumed nor removed while its `.part` stayed.
    #[test]
    fn failed_downloads_are_not_dropped_from_the_finished_list() {
        let mut manager = TransferManager::new(1);
        let mut failed = download("failed");
        failed.status = TransferStatus::Failed;
        manager.push_finished(failed);
        for i in 0..=MAX_FINISHED_ROWS {
            let mut done = download(&format!("done-{i}"));
            done.status = TransferStatus::Completed;
            manager.push_finished(done);
        }
        assert_eq!(manager.completed.len(), MAX_FINISHED_ROWS + 1);
        assert_eq!(manager.completed[0].id, "failed");
        assert_eq!(manager.completed[1].id, "done-1", "the oldest finished row went");
    }

    /// Failed downloads have a cap of their own, so however many there are
    /// a finished row just added stays, and the list stays bounded: the
    /// oldest failed rows whose `.part` is gone go before any with one.
    #[test]
    fn failed_downloads_have_their_own_bound_on_the_finished_list() {
        let mut manager = TransferManager::new(1);
        for i in 0..MAX_FAILED_ROWS {
            let mut failed = download(&format!("failed-{i}"));
            failed.status = TransferStatus::Failed;
            manager.push_finished(failed);
            if i < 2 {
                manager.note_failed_partial(&format!("failed-{i}"), true);
            }
        }
        let mut done = download("done");
        done.status = TransferStatus::Completed;
        manager.push_finished(done);
        assert!(manager.get_transfer("done").is_some(), "the row just given is kept");

        let mut newest = download("failed-new");
        newest.status = TransferStatus::Failed;
        manager.push_finished(newest);
        assert_eq!(manager.completed.len(), MAX_FAILED_ROWS + 1);
        assert!(manager.get_transfer("failed-0").is_some(), "its `.part` keeps it");
        assert!(manager.get_transfer("failed-1").is_some());
        assert!(manager.get_transfer("failed-2").is_none(), "the oldest without one went");
        assert!(manager.get_transfer("failed-new").is_some());
    }

    /// A restored row is verified in `active` whatever the cap. A check that
    /// does not finish it must not leave it there searching past the cap.
    #[test]
    fn a_restored_row_whose_check_did_not_finish_it_waits_for_a_slot() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("running", 2));
        for id in ["checked", "kept-paused"] {
            let mut row = sourced(id, 2);
            row.status = TransferStatus::Verifying;
            manager.active.insert(id.to_string(), row);
            let control = TransferControl::new();
            manager.begin_restore_verification(id, &control);
            manager.register_control(id, control);
        }
        manager.rejoin_queue_after_restore_check("checked");

        assert!(manager.finish_restore_verification("checked", None, true));
        let parked = manager.queued("checked").expect("waits for a slot");
        assert_eq!(parked.status, TransferStatus::Queued);
        assert!(manager.finish_restore_verification("kept-paused", None, true));
        assert_eq!(
            manager.active.get("kept-paused").map(|t| &t.status),
            Some(&TransferStatus::Verifying),
            "left in `active` for its paused state to be given back"
        );

        let mut free = TransferManager::new(2);
        let mut row = sourced("alone", 2);
        row.status = TransferStatus::Verifying;
        free.active.insert("alone".to_string(), row);
        free.begin_restore_verification("alone", &TransferControl::new());
        free.rejoin_queue_after_restore_check("alone");
        assert!(free.finish_restore_verification("alone", None, true));
        assert!(free.active.contains_key("alone"), "a free slot keeps it");
    }

    /// A check that finished the download leaves its row where it is for
    /// `complete`: parked in the queue meanwhile, it read Queued and a Pause
    /// or Cancel elsewhere could promote it and start the finished file.
    #[test]
    fn a_restore_check_that_finished_the_download_does_not_park_it() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("running", 2));
        let mut row = sourced("finished", 2);
        row.status = TransferStatus::Verifying;
        manager.active.insert("finished".to_string(), row);
        let control = TransferControl::new();
        manager.begin_restore_verification("finished", &control);
        manager.register_control("finished", control);
        manager.rejoin_queue_after_restore_check("finished");

        assert!(manager.finish_restore_verification("finished", None, false));
        assert_eq!(
            manager.active.get("finished").map(|t| &t.status),
            Some(&TransferStatus::Verifying)
        );
        assert!(manager.queued("finished").is_none());
        let promoted = manager.cancel("running");
        assert!(promoted.is_empty(), "nothing waits in the queue to be promoted");
        assert!(manager.complete("finished").is_some());
        assert_eq!(status_of(&manager, "finished"), TransferStatus::Completed);
    }

    /// A start overtaken by a Pause carries a cancelled control. Registered
    /// after a Resume installed a live one, it must not replace and cancel it.
    #[test]
    fn a_cancelled_control_does_not_displace_a_live_one() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("a", 2));
        let stale = TransferControl::new();
        manager.register_control("a", stale.clone());
        stale.cancel();
        let live = TransferControl::new();
        manager.register_control("a", live.clone());
        assert!(stale.is_cancelled());

        manager.register_control("a", stale.clone());
        assert!(!live.is_cancelled(), "the live control keeps running");
        assert!(manager
            .get_control("a")
            .is_some_and(|c| Arc::ptr_eq(&c, &live)));

        live.cancel();
        let other = TransferControl::new();
        other.cancel();
        manager.register_control("a", other.clone());
        assert!(
            manager.get_control("a").is_some_and(|c| Arc::ptr_eq(&c, &other)),
            "over a control that is cancelled too, it is installed as before"
        );
    }

    /// A control replaced is out of every command's reach, so whatever still
    /// runs on it is stopped.
    #[test]
    fn replacing_a_download_control_cancels_the_old_one() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("a", 2));
        let old = TransferControl::new();
        manager.register_control("a", old.clone());
        manager.register_control("a", old.clone());
        assert!(!old.is_cancelled(), "re-registering the same control keeps it");
        let new = TransferControl::new();
        manager.register_control("a", new.clone());
        assert!(old.is_cancelled());
        assert!(!new.is_cancelled());
    }

    /// Stop parks the row at the front of the queue as `Stopped`, which
    /// `can_auto_run` rejects. A Cancel arriving afterwards — the ordinary
    /// stop-then-delete sequence — must therefore find nothing to promote,
    /// rather than handing the already-running row's slot out a second time.
    #[test]
    fn a_cancel_after_a_stop_does_not_promote_the_running_row_again() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("a", 2));
        manager.enqueue(sourced("b", 2));

        assert!(manager.is_pending("a"));
        let promoted = manager.stop("a");
        assert_eq!(
            ids(&promoted),
            ["b"],
            "stopping the running download hands its slot to the queue"
        );
        let stopped = manager
            .queue
            .iter()
            .find(|t| t.id == "a")
            .expect("Stop keeps the partial data queued, it does not delete it");
        assert_eq!(stopped.status, TransferStatus::Stopped);
        assert_eq!(stopped.speed, 0);

        assert!(
            manager.cancel("a").is_empty(),
            "the stopped row held no slot, so its cancel promotes nothing"
        );
        assert!(!manager.queue.iter().any(|t| t.id == "a"));
        assert_eq!(manager.active.len(), 1);
        assert!(manager.active.contains_key("b"));
    }

    /// A `Failed` event that raced ahead of the user's Cancel used to leave a
    /// red row in `completed` that nothing could clear, since Cancel only
    /// looked at `active` and `queue`.
    #[test]
    fn cancelling_after_a_failure_event_clears_the_sticky_failed_row() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("a", 1));
        manager.fail("a", TransferFailureCode::TransientFailure, None, None);
        assert!(manager.completed.iter().any(|t| t.id == "a"));

        manager.cancel("a");

        assert!(
            !manager.completed.iter().any(|t| t.id == "a"),
            "a cancelled transfer must not survive as a failed row"
        );
    }

    /// The leech-ban exemption for a peer that is uploading to us must expire
    /// with the download, not persist for as long as its row is displayed.
    /// Source rows outlive their connections, so a row is only evidence of a
    /// live download while its transfer is actually running.
    #[test]
    fn leech_ban_exemption_needs_a_running_transfer_not_just_a_row() {
        let ip: std::net::IpAddr = "198.51.100.20".parse().unwrap();
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));

        manager.update_source_detail(
            "a",
            crate::types::SourceInfo {
                ip: ip.to_string(),
                port: 4662,
                status: crate::types::SourceStatus::Transferring,
                queue_rank: None,
                speed: 40_000,
                transferred: 1_000_000,
                client_software: String::new(),
                peer_name: String::new(),
                available_parts: None,
                total_parts: None,
                country_code: None,
                user_hash: None,
                origin: None,
                placeholder: false,
                browsable: None,
                friend_hash: None,
            },
        );
        assert!(
            manager.is_downloading_from_ip(ip),
            "a peer serving a running download is exempt"
        );

        // Pausing tears the connection down. The row survives for display, and
        // a worker that dies without a final update leaves it mid-transfer.
        manager.pause("a");
        if let Some(rows) = manager.source_details.get_mut("a") {
            for s in rows.iter_mut() {
                s.status = crate::types::SourceStatus::Transferring;
            }
        }
        assert!(
            !manager.is_downloading_from_ip(ip),
            "a stale row must not grant a standing exemption from leech banning"
        );
    }

    /// What the UI shows while a download waits. "Searching" and "Queued" mean
    /// different things to the user — nothing found yet versus found and
    /// waiting behind other people — so the distinction is the source count,
    /// not whether we happen to hold a slot.
    #[test]
    fn queued_wait_status_separates_searching_from_waiting_in_a_queue() {
        let mut upload = download("u");
        upload.direction = TransferDirection::Upload;
        assert_eq!(
            TransferManager::queued_wait_status(&upload),
            TransferStatus::Active,
            "uploads are not subject to the download queue"
        );

        assert_eq!(
            TransferManager::queued_wait_status(&download("a")),
            TransferStatus::Searching,
            "no sources at all is a search, not a queue wait"
        );

        let mut queued_only = download("b");
        queued_only.queued_sources = 2;
        assert_eq!(
            TransferManager::queued_wait_status(&queued_only),
            TransferStatus::Searching,
            "queue slots on peers we can no longer name are not a source yet"
        );

        let mut known_peer = download("c");
        known_peer.peer_id = "10.0.0.1:4662".to_string();
        known_peer.queued_sources = 2;
        assert_eq!(
            TransferManager::queued_wait_status(&known_peer),
            TransferStatus::Queued,
            "a named peer that has us in its queue is a queue wait"
        );

        let mut with_sources = download("d");
        with_sources.sources = 4;
        assert_eq!(
            TransferManager::queued_wait_status(&with_sources),
            TransferStatus::Queued
        );
    }

    #[test]
    fn enqueue_over_the_cap_shows_the_waiting_status_the_ui_expects() {
        let mut manager = TransferManager::new(1);
        assert!(manager.enqueue(download("a")));
        assert!(!manager.enqueue(download("b")));
        assert_eq!(
            manager.queue.front().unwrap().status,
            TransferStatus::Searching,
            "a sourceless row must not claim to be queued behind anyone"
        );

        let mut paused = download("c");
        paused.status = TransferStatus::Paused;
        assert!(!manager.enqueue(paused));
        assert_eq!(
            manager.queue.iter().find(|t| t.id == "c").unwrap().status,
            TransferStatus::Paused,
            "a paused row keeps its status through the queue, or Resume loses it"
        );

        assert_eq!(
            ids(&manager.set_max_concurrent(4)),
            ["b"],
            "raising the cap may only promote rows the user did not pause"
        );
        assert_eq!(
            manager.queue.iter().find(|t| t.id == "c").unwrap().status,
            TransferStatus::Paused
        );
    }

    fn after(start: Instant, secs: u64) -> Instant {
        start + std::time::Duration::from_secs(secs)
    }

    /// Files nobody has held every slot for good, so one with 158 sources
    /// behind them never started and read "Searching (delayed)".
    #[test]
    fn a_download_nobody_has_gives_its_slot_to_one_with_sources() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("dead"));
        manager.enqueue(download("unknown"));
        manager.enqueue(download("popular"));
        manager.update_source_total("popular", 158);
        assert_eq!(manager.queued("popular").unwrap().status, TransferStatus::Queued);
        assert_eq!(manager.queued("unknown").unwrap().status, TransferStatus::Searching);

        let start = Instant::now();
        assert!(manager.note_idle_downloads(start).is_empty());
        assert!(manager.note_idle_downloads(after(start, 59)).is_empty(), "it gets its chance first");
        assert_eq!(ids(&manager.note_idle_downloads(after(start, 60))), ["popular"]);
        assert!(manager.active.contains_key("dead"), "still searching");
        assert_eq!(manager.active_download_count(), 1);

        // The slot is held while data arrives, however long that takes.
        manager.update_status("popular", TransferStatus::Active);
        manager.update_sources("popular", 158, 1, 0);
        assert!(manager.note_idle_downloads(after(start, 9_000)).is_empty());
    }

    /// Waiting in other people's queues can take days.
    #[test]
    fn a_download_waiting_in_remote_queues_holds_no_slot_until_data_arrives() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("waiting", 3));
        manager.update_status("waiting", TransferStatus::Active);
        manager.update_sources("waiting", 3, 0, 3);
        manager.enqueue(sourced("next", 5));
        manager.enqueue(sourced("last", 5));

        let start = Instant::now();
        manager.note_idle_downloads(start);
        assert!(manager.note_idle_downloads(after(start, 299)).is_empty());
        assert_eq!(ids(&manager.note_idle_downloads(after(start, 300))), ["next"]);

        // Its turn has come: it counts again, and nothing more is started.
        manager.update_sources("waiting", 3, 1, 2);
        assert!(manager.note_idle_downloads(after(start, 900)).is_empty());
        assert!(manager.active.contains_key("waiting") && manager.active.contains_key("next"));
    }

    #[test]
    fn time_without_a_network_or_paused_does_not_cost_a_slot() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));
        manager.enqueue(sourced("b", 5));
        let start = Instant::now();
        manager.note_idle_downloads(start);
        manager.forget_idle_downloads();
        assert!(manager.note_idle_downloads(after(start, 600)).is_empty(), "the clock starts over");
        assert_eq!(ids(&manager.note_idle_downloads(after(start, 660))), ["b"]);

        // Verifying is work, not waiting.
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("checking", 1));
        manager.update_status("checking", TransferStatus::Verifying);
        manager.enqueue(sourced("b", 5));
        manager.note_idle_downloads(start);
        assert!(manager.note_idle_downloads(after(start, 9_000)).is_empty());
    }

    /// Cancel pauses the row and holds its slot, for Undo to put it back in.
    #[test]
    fn a_slot_held_for_an_undo_is_not_given_away() {
        let mut manager = TransferManager::new(2);
        manager.enqueue(sourced("cancelled", 2));
        manager.enqueue(sourced("waiting", 2));
        manager.enqueue(sourced("next", 5));
        manager.enqueue(sourced("last", 5));
        let start = Instant::now();
        manager.note_idle_downloads(start);
        manager.pause_many(&owned(&["cancelled"]));
        assert!(manager.note_idle_downloads(after(start, 5)).is_empty(), "nothing gave a slot up");

        // One that does give its slot up passes on that one, not the held one.
        assert_eq!(ids(&manager.note_idle_downloads(after(start, 300))), ["next"]);
        assert!(manager.gave_up_slot("waiting") && !manager.gave_up_slot("next"));
        assert!(manager.note_idle_downloads(after(start, 305)).is_empty());
        manager.resume_many(&owned(&["cancelled"]), true);
        assert!(manager.active.contains_key("cancelled"), "the undo gets its slot back");
    }

    #[test]
    fn a_freed_slot_goes_by_priority_then_queue_order() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("running", 1));
        manager.enqueue(download("first"));
        manager.enqueue(sourced("ready", 2));
        let mut urgent = download("urgent");
        urgent.priority = "high".to_string();
        manager.enqueue(urgent);
        assert_eq!(ids(&manager.cancel("running")), ["urgent"]);
        assert_eq!(ids(&manager.cancel("urgent")), ["first"], "the order the user gave them");

        // Taking over an idle slot, one that can use it now goes first.
        let start = Instant::now();
        manager.note_idle_downloads(start);
        manager.enqueue(download("later"));
        assert_eq!(ids(&manager.note_idle_downloads(after(start, 60))), ["ready"]);
    }

    fn owned(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|id| id.to_string()).collect()
    }

    #[test]
    fn resuming_an_unknown_id_registers_no_control() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));
        manager.resume_many(&owned(&["missing", "a"]), true);
        assert!(manager.get_control("missing").is_none());
        assert!(manager.get_control("a").is_some());
    }

    #[test]
    fn a_replaced_control_keeps_the_rows_preview_priority() {
        let mut manager = TransferManager::new(2);
        for id in ["registered", "resumed"] {
            let mut row = download(id);
            row.preview_priority = true;
            row.status = TransferStatus::Paused;
            manager.enqueue(row);
        }

        manager.register_control("registered", TransferControl::new());
        manager.resume_many(&owned(&["resumed"]), true);

        for id in ["registered", "resumed"] {
            assert!(
                manager.get_control(id).is_some_and(|c| c.is_preview_priority()),
                "{id}'s new control carries the per-file toggle"
            );
        }
    }

    #[test]
    fn resuming_a_download_whose_slot_was_given_away_waits_in_the_queue() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));
        manager.enqueue(download("b"));
        // Pausing `a` frees its slot, so `b` is promoted into it.
        assert_eq!(ids(&manager.pause_and_promote("a")), ["b"]);

        assert!(manager.resume("a").is_empty());
        assert_eq!(manager.active_download_count(), 1, "the cap still holds");
        assert!(!manager.active.contains_key("a"));
        assert_eq!(manager.queue.front().map(|t| t.id.as_str()), Some("a"));
        assert_eq!(status_of(&manager, "a"), TransferStatus::Searching);

        // The batch form parks the same way, and reports the new status.
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));
        manager.enqueue(download("b"));
        manager.enqueue(download("c"));
        manager.pause_and_promote("a");
        let outcome = manager.resume_many(&owned(&["a"]), false);
        assert!(outcome.restart_ids.is_empty() && outcome.promoted.is_empty());
        assert_eq!(manager.active_download_count(), 1);
        assert_eq!(ids(&Vec::from(manager.queue.clone())), ["a", "c"]);
        assert!(outcome.statuses.iter().any(|(id, _)| id == "a"));

        // With a slot free it resumes in place, as before.
        let mut manager = TransferManager::new(2);
        manager.enqueue(download("a"));
        manager.pause_and_promote("a");
        manager.resume("a");
        assert!(manager.active.contains_key("a"));
    }

    fn status_of(manager: &TransferManager, id: &str) -> TransferStatus {
        manager.get_transfer(id).expect("row present").status.clone()
    }

    #[test]
    fn pause_many_pauses_active_and_queued_rows_and_reports_them_once() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(download("a"));
        manager.enqueue(download("b"));
        manager.enqueue(download("c"));

        let paused = manager.pause_many(&owned(&["c", "a", "missing", "c"]));

        assert_eq!(paused, ["c", "a"], "request order, found rows only, no repeats");
        assert_eq!(status_of(&manager, "a"), TransferStatus::Paused);
        assert_eq!(status_of(&manager, "c"), TransferStatus::Paused);
        assert_eq!(status_of(&manager, "b"), TransferStatus::Searching, "unrequested rows are untouched");
        assert_eq!(ids(&Vec::from(manager.queue.clone())), ["b", "c"], "queue order is preserved");
    }

    /// Promotion runs once after every row is paused, so it fills each freed
    /// slot and never picks a row the same batch is pausing.
    #[test]
    fn pause_and_promote_many_fills_freed_slots_with_unpaused_rows() {
        let mut manager = TransferManager::new(2);
        for id in ["a", "b", "c", "d", "e"] {
            manager.enqueue(download(id));
        }

        let (paused, promoted) = manager.pause_and_promote_many(&owned(&["a", "b", "c"]));

        assert_eq!(paused, ["a", "b", "c"]);
        let mut promoted = ids(&promoted);
        promoted.sort();
        assert_eq!(promoted, ["d", "e"]);
        assert_eq!(status_of(&manager, "c"), TransferStatus::Paused);
        assert!(manager.queue.iter().any(|t| t.id == "c"), "a paused row is not promoted");
        assert_eq!(manager.active_download_count(), 2);
    }

    /// Same end state as resuming each id in turn: request order decides who
    /// gets the free slot, an in-place `active` resume needs one too and
    /// otherwise waits at the head of the queue, and rows left waiting keep
    /// their queue position.
    #[test]
    fn resume_many_matches_resuming_each_id_in_turn() {
        let build = || {
            let mut manager = TransferManager::new(1);
            for id in ["a", "b", "c", "d"] {
                manager.enqueue(download(id));
            }
            manager.pause_many(&owned(&["a", "b", "c", "d"]));
            manager
        };
        let request = owned(&["c", "a", "b", "d"]);

        let mut sequential = build();
        let mut sequential_promoted = Vec::new();
        for id in &request {
            sequential_promoted.extend(sequential.resume(id));
        }

        let mut batched = build();
        let outcome = batched.resume_many(&request, true);

        assert_eq!(ids(&outcome.promoted), ids(&sequential_promoted));
        assert_eq!(ids(&outcome.promoted), ["c"]);
        assert!(
            outcome.restart_ids.is_empty(),
            "`c` took the only slot, so the paused active row `a` waits instead"
        );
        assert_eq!(batched.queue.front().map(|t| t.id.as_str()), Some("a"));
        for id in ["a", "b", "c", "d"] {
            assert_eq!(status_of(&batched, id), status_of(&sequential, id), "{id}");
        }
        assert_eq!(
            ids(&Vec::from(batched.queue.clone())),
            ids(&Vec::from(sequential.queue.clone()))
        );
        assert_eq!(
            outcome.statuses.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            ["c", "a", "b", "d"]
        );
        assert!(batched.get_control("b").is_some(), "a missing control is registered");
    }

    #[test]
    fn completing_or_failing_a_download_cancels_the_control_it_removes() {
        let mut manager = TransferManager::new(2);
        manager.enqueue(download("done"));
        manager.enqueue(download("broken"));
        let done = TransferControl::new();
        let broken = TransferControl::new();
        manager.register_control("done", done.clone());
        manager.register_control("broken", broken.clone());

        assert!(manager.complete("done").is_some());
        assert!(manager.fail("broken", TransferFailureCode::ConnectionFailed, None, None).is_some());

        assert!(done.is_cancelled(), "a worker still on the completed row must stop");
        assert!(broken.is_cancelled(), "a worker still on the failed row must stop");
        assert!(manager.get_control("done").is_none());
        assert!(manager.get_control("broken").is_none());
    }

    #[test]
    fn resume_waits_for_a_running_restore_verification() {
        let mut manager = TransferManager::new(2);
        for id in ["single", "batched"] {
            manager.enqueue(download(id));
            let control = TransferControl::new();
            manager.begin_restore_verification(id, &control);
            manager.register_control(id, control);
        }
        manager.pause_many(&owned(&["single", "batched"]));

        assert!(manager.resume("single").is_empty());
        let outcome = manager.resume_many(&owned(&["batched"]), true);
        assert!(outcome.restart_ids.is_empty() && outcome.statuses.is_empty());
        for id in ["single", "batched"] {
            assert_eq!(status_of(&manager, id), TransferStatus::Paused, "{id}");
            assert!(
                manager.get_control(id).is_some_and(|c| c.is_paused()),
                "{id}'s control stays paused"
            );
        }

        assert!(manager.finish_restore_verification("single", None, true));
        assert!(!manager.finish_restore_verification("single", None, true));
        manager.resume("single");
        assert_ne!(status_of(&manager, "single"), TransferStatus::Paused);
    }

    #[test]
    fn a_restore_verification_ends_only_on_its_own_controls_result() {
        let mut manager = TransferManager::new(2);
        manager.enqueue(download("restored"));
        let check = TransferControl::new();
        let other = TransferControl::new();
        manager.begin_restore_verification("restored", &check);

        assert!(!manager.finish_restore_verification("restored", Some(other.generation()), true));
        assert!(manager.is_restore_verification_running("restored"));
        assert!(manager.finish_restore_verification("restored", Some(check.generation()), true));
        assert!(!manager.is_restore_verification_running("restored"));
    }

    #[test]
    fn every_control_gets_its_own_generation() {
        let first = TransferControl::new();
        let second = TransferControl::new();
        assert_ne!(first.generation(), second.generation());
    }

    /// A rate measured over a window that has only just opened used to be
    /// divided by the 200 ms between the first two progress events, reporting
    /// several times what actually moved. That is how a single upload slot
    /// could show more than the whole configured upload limit, and why it
    /// showed up around slot changes — a rotated slot is a new row with an
    /// empty window.
    ///
    /// The sleep is what makes this meaningful: it puts a real, non-zero span
    /// between the two samples that is still well under the window floor, which
    /// is exactly the case that used to inflate. Its sibling above covers the
    /// degenerate end, where the two samples land in the same instant. A slow
    /// machine that overshoots the floor only makes the reported rate smaller,
    /// so the assertion holds either way.
    #[test]
    fn a_fresh_speed_window_cannot_report_more_than_the_bytes_that_moved() {
        let mut manager = TransferManager::new(1);
        assert!(manager.enqueue(download("a")));

        let moved: u64 = 400_000;
        manager.update_progress("a", 0, Some(0));
        std::thread::sleep(std::time::Duration::from_millis(250));
        manager.update_progress("a", moved, Some(moved));

        let speed = manager.active.get("a").expect("row is active").speed;
        let window_rate = (moved as u128 * 1000 / SPEED_WINDOW_MS) as u64;
        assert!(
            speed <= window_rate,
            "400 kB moved inside the window reported as {speed} B/s, above the \
             {window_rate} B/s the window justifies"
        );
        assert!(
            speed > 0,
            "a slot that has started moving bytes must still ramp, not read zero"
        );
    }

    /// Progress events only fire when bytes move, so a slow transfer can emit
    /// them further apart than the averaging window. Pruning the window down
    /// to a single sample would leave nothing to measure against and report
    /// 0 B/s for a transfer that is visibly still running — reachable as soon
    /// as the window was shortened to track the status bar, and invisible
    /// before that only because the idle decay used the same ten seconds.
    ///
    /// Slow by design: the sleep has to outlast a real `SPEED_WINDOW_MS` for
    /// the aged-out path to be the one under test.
    #[test]
    fn a_transfer_slower_than_the_window_still_reports_a_rate() {
        let mut manager = TransferManager::new(1);
        assert!(manager.enqueue(download("a")));

        manager.update_progress("a", 0, Some(0));
        std::thread::sleep(std::time::Duration::from_millis(
            (SPEED_WINDOW_MS as u64) + 200,
        ));
        manager.update_progress("a", 8_000, Some(8_000));

        let speed = manager.active.get("a").expect("row is active").speed;
        assert!(
            speed > 0,
            "a transfer whose samples straddle the window read as stopped"
        );
        assert_eq!(
            manager.speed_history["a"].len(),
            2,
            "the prune must leave a prior sample to measure against"
        );
    }

    /// Issue 115, which 1.6.6 narrowed without closing. A slot handover makes a
    /// fresh row, and the token bucket hands it up to twice the cap the moment
    /// it starts; dividing that by anything shorter than the window prints a
    /// rate the limiter never allowed. With the reporter's figures — a 200 kB/s
    /// cap and a slot appearing with a full bucket — the row read 350 kB/s
    /// against a total that was dipping at the same instant.
    ///
    /// Asserted as a relation to the window rather than a fixed number, so it
    /// keeps holding if the window is retuned.
    #[test]
    fn a_burst_into_a_fresh_window_cannot_outrun_the_window() {
        let mut manager = TransferManager::new(1);
        assert!(manager.enqueue(download("a")));

        // Two events back to back, which is what the first 200 ms of a new slot
        // looks like: the window is empty and a bucket's worth of bytes lands.
        let burst: u64 = 600_000;
        manager.update_progress("a", 0, Some(0));
        manager.update_progress("a", burst, Some(burst));

        let speed = manager.active.get("a").expect("row is active").speed;
        let window_rate = (burst as u128 * 1000 / SPEED_WINDOW_MS) as u64;
        assert!(
            speed <= window_rate,
            "a fresh row reported {speed} B/s for a {burst}-byte burst — the \
             window only justifies {window_rate} B/s, and the difference is \
             what printed above the configured upload limit"
        );
    }

    /// Last Reception moves when bytes arrive, not when a worker starts: a
    /// resumed download's first event restates where the `.part` stands.
    #[test]
    fn last_reception_moves_only_when_bytes_arrive() {
        const BEFORE: i64 = 1_700_000_100;
        let mut manager = TransferManager::new(2);
        let mut resumed = download("resumed");
        resumed.status = TransferStatus::Active;
        resumed.completed_size = 1_000;
        resumed.transferred = 1_000;
        resumed.last_received = Some(BEFORE);
        assert!(manager.enqueue(resumed));
        assert!(manager.enqueue(download("fresh")));
        let received = |manager: &TransferManager, id: &str| manager.active[id].last_received;

        // The wire total from `.part.met` is above the on-disk floor the
        // restore showed, and the on-disk figure is what it was.
        manager.update_progress("resumed", 1_200, Some(1_000));
        assert_eq!(received(&manager, "resumed"), Some(BEFORE), "a worker starting is not a reception");
        manager.update_progress("resumed", 1_200, Some(1_000));
        assert_eq!(received(&manager, "resumed"), Some(BEFORE));
        manager.update_progress("resumed", 1_300, Some(1_000));
        assert!(
            received(&manager, "resumed") > Some(BEFORE),
            "duplicate blocks are still bytes arriving"
        );

        manager.update_progress("fresh", 512, Some(512));
        assert!(received(&manager, "fresh").is_some(), "a new download's first bytes count");
    }

    #[test]
    fn only_a_running_download_is_seen_complete() {
        let mut manager = TransferManager::new(1);
        assert!(manager.enqueue(download("running")));
        assert!(!manager.enqueue(download("waiting")), "one slot, so this one queues");
        let mut upload = download("upload");
        upload.direction = TransferDirection::Upload;
        assert!(manager.enqueue(upload));

        assert!(manager.note_seen_complete("running", 1_700_000_200));
        assert_eq!(manager.active["running"].last_seen_complete, Some(1_700_000_200));
        assert!(!manager.note_seen_complete("waiting", 1_700_000_200), "a queued row has no worker to see it");
        assert!(!manager.note_seen_complete("upload", 1_700_000_200));
        assert!(!manager.note_seen_complete("gone", 1_700_000_200));
    }

    /// Issue 115: even after the window floor, a slot can still print above
    /// the configured cap (token bucket burst / compression / poll merge).
    /// The upload path then clamps the displayed rate so one row cannot read
    /// higher than the limiter is allowed to spend.
    #[test]
    fn an_upload_row_cannot_print_above_the_configured_cap() {
        let mut manager = TransferManager::new(1);
        let mut upload = download("a");
        upload.direction = TransferDirection::Upload;
        assert!(manager.enqueue(upload));

        let cap: u64 = 200_000;
        manager.update_progress("a", 0, Some(0));
        manager.update_progress("a", cap.saturating_mul(4), Some(cap));
        manager.cap_active_speed("a", cap);

        let speed = manager.active.get("a").expect("row is active").speed;
        assert!(
            speed <= cap,
            "displayed {speed} B/s above the {cap} B/s cap"
        );
    }

    #[test]
    fn set_file_name_updates_active_and_queued_not_completed() {
        let mut manager = TransferManager::new(1);
        let mut active = download("a");
        active.status = TransferStatus::Active;
        assert!(manager.enqueue(active));
        let queued = download("b");
        assert!(!manager.enqueue(queued));
        let mut finished = download("c");
        finished.status = TransferStatus::Completed;
        manager.completed.push(finished);
        let mut failed = download("d");
        failed.status = TransferStatus::Failed;
        manager.completed.push(failed);

        assert!(manager.set_file_name("a", "renamed-a.bin"));
        assert_eq!(
            manager.get_transfer("a").unwrap().file_name,
            "renamed-a.bin"
        );
        assert!(manager.set_file_name("b", "renamed-b.bin"));
        assert_eq!(
            manager.get_transfer("b").unwrap().file_name,
            "renamed-b.bin"
        );
        assert!(
            !manager.set_file_name("c", "renamed-c.bin"),
            "a finished download keeps the name it completed under"
        );
        assert_eq!(manager.get_transfer("c").unwrap().file_name, "c.bin");
        assert!(manager.set_file_name("d", "renamed-d.bin"));
        assert_eq!(
            manager.get_transfer("d").unwrap().file_name,
            "renamed-d.bin"
        );
        assert!(!manager.set_file_name("missing", "x.bin"));
    }

    /// A transfer row and the status-bar total are the same bytes measured
    /// twice, and the Uploads tab invites adding the rows up and comparing
    /// them to the total. That only holds if both answer on the same
    /// timescale, so the row window is pinned to the settling time of the
    /// limiter's smoothing rather than chosen independently. Retuning either
    /// side without the other is what made a slot handover look like the
    /// upload limit had been breached, so fail here rather than let it drift
    /// back apart.
    #[test]
    fn speed_window_matches_the_status_bar_smoothing() {
        use crate::bandwidth::limiter::{SPEED_SMOOTHING_DENOMINATOR, SPEED_SMOOTHING_NEW};

        // Retaining `1 - new` of the previous value each second settles over
        // about `1 / (1 - retained)` seconds.
        let retained = (SPEED_SMOOTHING_DENOMINATOR - SPEED_SMOOTHING_NEW) as f64
            / SPEED_SMOOTHING_DENOMINATOR as f64;
        let settle_ms = 1_000.0 / (1.0 - retained);
        assert!(
            (SPEED_WINDOW_MS as f64) <= settle_ms,
            "the row window ({SPEED_WINDOW_MS} ms) must not lag the total's \
             ~{settle_ms:.0} ms settling time — trailing above a dipping total \
             is the reported bug"
        );
        assert!(
            settle_ms - SPEED_WINDOW_MS as f64 <= 1_000.0,
            "the row window ({SPEED_WINDOW_MS} ms) has drifted well ahead of \
             the total's ~{settle_ms:.0} ms settling time"
        );
    }

    fn delta_ids(delta: &TransferDelta) -> Vec<&str> {
        let mut ids: Vec<&str> = delta.transfers.iter().map(|t| t.id.as_str()).collect();
        ids.sort_unstable();
        ids
    }

    #[test]
    fn the_first_poll_is_a_full_snapshot_and_an_idle_one_is_empty() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("a", 1));
        manager.enqueue(sourced("b", 1));

        let first = manager.get_transfers_since(None, 0);
        assert!(first.full);
        assert_eq!(delta_ids(&first), ["a", "b"]);
        assert!(first.revision > 0);

        let idle = manager.get_transfers_since(Some(first.epoch), first.revision);
        assert!(!idle.full);
        assert!(idle.transfers.is_empty() && idle.removed.is_empty());
        assert_eq!(idle.revision, first.revision, "nothing changed, so no bump");
    }

    #[test]
    fn a_delta_carries_only_changed_rows_and_removals() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("a", 1));
        manager.enqueue(sourced("b", 1));
        manager.enqueue(sourced("c", 1));
        let base = manager.get_transfers_since(None, 0);

        // Written straight through the public field, the way the network task
        // does — the tracker has to see it without a setter.
        manager.queue.iter_mut().find(|t| t.id == "b").unwrap().sources = 9;
        manager.cancel("c");

        let delta = manager.get_transfers_since(Some(base.epoch), base.revision);
        assert!(!delta.full);
        assert_eq!(delta_ids(&delta), ["b"]);
        assert_eq!(delta.removed, ["c"]);
        assert_eq!(delta.revision, base.revision + 1);

        // A caller that already has that revision is up to date; one still at
        // the base gets the same answer again.
        let caught_up = manager.get_transfers_since(Some(delta.epoch), delta.revision);
        assert!(caught_up.transfers.is_empty() && caught_up.removed.is_empty());
        let behind = manager.get_transfers_since(Some(base.epoch), base.revision);
        assert_eq!(delta_ids(&behind), ["b"]);
        assert_eq!(behind.removed, ["c"]);
    }

    #[test]
    fn a_delta_says_whether_the_last_sessions_downloads_are_back() {
        let mut manager = TransferManager::new(1);
        let early = manager.get_transfers_since(None, 0);
        assert!(!early.restored);

        manager.enqueue(sourced("a", 1));
        manager.restored = true;
        let restored = manager.get_transfers_since(Some(early.epoch), early.revision);
        assert!(restored.restored);
        assert_eq!(delta_ids(&restored), ["a"]);
    }

    #[test]
    fn a_live_preview_flag_counts_as_a_change() {
        let mut manager = TransferManager::new(1);
        let mut row = sourced("a", 1);
        row.status = TransferStatus::Active;
        manager.enqueue(row);
        let control = TransferControl::new();
        manager.register_control("a", control.clone());
        let base = manager.get_transfers_since(None, 0);
        assert!(!base.transfers[0].preview_ready);

        control.set_preview_ready(true);
        let delta = manager.get_transfers_since(Some(base.epoch), base.revision);
        assert_eq!(delta_ids(&delta), ["a"]);
        assert!(delta.transfers[0].preview_ready);
    }

    #[test]
    fn an_unknown_epoch_or_revision_gets_a_full_snapshot() {
        let mut manager = TransferManager::new(1);
        manager.enqueue(sourced("a", 1));
        let base = manager.get_transfers_since(None, 0);

        let other_epoch = manager.get_transfers_since(Some(base.epoch ^ 1), base.revision);
        assert!(other_epoch.full);
        assert_eq!(delta_ids(&other_epoch), ["a"]);

        let ahead = manager.get_transfers_since(Some(base.epoch), base.revision + 5);
        assert!(ahead.full, "a revision this tracker never issued");
    }

    #[test]
    fn a_caller_behind_the_removal_history_gets_a_full_snapshot() {
        let mut manager = TransferManager::new(MAX_REVISION_TOMBSTONES as u32 + 8);
        manager.enqueue(sourced("keep", 1));
        let base = manager.get_transfers_since(None, 0);
        for i in 0..=MAX_REVISION_TOMBSTONES {
            let id = format!("gone-{i}");
            manager.enqueue(sourced(&id, 1));
            let _ = manager.get_transfers_since(Some(base.epoch), base.revision);
            manager.cancel(&id);
            let _ = manager.get_transfers_since(Some(base.epoch), base.revision);
        }

        let stale = manager.get_transfers_since(Some(base.epoch), base.revision);
        assert!(stale.full, "removals it would need have been forgotten");
        assert_eq!(delta_ids(&stale), ["keep"]);
        assert!(stale.removed.is_empty());
    }

    #[test]
    fn a_single_word_edit_always_changes_the_fingerprint() {
        let mut buf = Vec::new();
        let mut row = download("a");
        let before = serde_fingerprint(&mut buf, &row);
        row.speed = 1;
        assert_ne!(serde_fingerprint(&mut buf, &row), before);
        row.speed = 0;
        assert_eq!(serde_fingerprint(&mut buf, &row), before);
    }

    #[test]
    fn queue_lookups_follow_reordering() {
        let mut manager = TransferManager::new(1);
        let mut running = sourced("run", 1);
        running.status = TransferStatus::Active;
        manager.enqueue(running);
        for id in ["q1", "q2", "q3"] {
            manager.enqueue(sourced(id, 1));
        }
        assert_eq!(manager.get_transfer("q2").unwrap().id, "q2");

        manager.cancel("q1");
        assert_eq!(manager.get_transfer("q3").unwrap().id, "q3");
        manager.stop("run");
        assert_eq!(manager.get_transfer("run").unwrap().status, TransferStatus::Stopped);
        manager.set_priority("q3", "high");
        assert_eq!(manager.get_transfer("q3").unwrap().priority, "high");
        assert!(manager.get_transfer("q1").is_none());
        let queued = manager.queue.len();
        manager.enqueue(sourced("q3", 1));
        assert_eq!(manager.queue.len(), queued, "still queued, so not enqueued twice");
    }

    #[test]
    fn moving_in_the_queue_keeps_the_moved_rows_in_their_order() {
        let mut manager = TransferManager::new(1);
        let mut running = sourced("run", 1);
        running.status = TransferStatus::Active;
        manager.enqueue(running);
        for id in ["a", "b", "c", "d"] {
            manager.enqueue(sourced(id, 1));
        }
        let order = |m: &TransferManager| m.queue.iter().map(|t| t.id.clone()).collect::<Vec<_>>();
        let ids = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        assert_eq!(manager.move_queued(&ids(&["d", "run", "b"]), true), 2, "the running row is not queued");
        assert_eq!(order(&manager), ["b", "d", "a", "c"]);
        assert_eq!(manager.get_transfer("a").unwrap().id, "a", "the lookup index follows");

        assert_eq!(manager.move_queued(&ids(&["b"]), false), 1);
        assert_eq!(order(&manager), ["d", "a", "c", "b"]);
        assert_eq!(manager.move_queued(&ids(&["gone"]), true), 0);

        let promoted = manager.stop("run");
        assert_eq!(promoted.iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ["d"], "the front starts next");
    }

    #[test]
    fn a_download_parked_after_the_finish_action_was_armed_holds_it_back() {
        let mut manager = TransferManager::new(5);
        for id in ["forgotten", "running", "other"] {
            manager.enqueue(download(id));
        }
        manager.pause_many(&["forgotten".to_string()]);
        let mut ran = HashSet::new();
        let count = |m: &TransferManager, r: &mut HashSet<String>| {
            crate::finish_action::count_outstanding(m, r)
        };
        assert_eq!(count(&manager, &mut ran), 2, "paused before arming does not count");

        manager.pause_many(&["running".to_string(), "other".to_string()]);
        assert_eq!(count(&manager, &mut ran), 2, "Pause all is not the list finishing");

        let mut added_paused = download("added");
        added_paused.status = TransferStatus::Paused;
        manager.enqueue(added_paused);
        assert_eq!(count(&manager, &mut ran), 2, "added paused, it never ran: does not count");

        manager.resume_many(&["forgotten".to_string()], true);
        assert_eq!(count(&manager, &mut ran), 3);
        manager.pause_many(&["forgotten".to_string()]);
        assert_eq!(count(&manager, &mut ran), 3, "run again, then parked, it holds too");
    }

    #[test]
    fn a_download_that_has_received_nothing_for_an_hour_stops_holding_the_finish_action() {
        use crate::finish_action::{count_outstanding_at, OutstandingTrack, IDLE_AFTER_SECS};
        const ARMED: i64 = 1_000_000;
        let mut manager = TransferManager::new(5);
        let mut stuck = download("stuck");
        stuck.last_received = Some(ARMED - 10 * IDLE_AFTER_SECS);
        manager.enqueue(stuck);
        let mut flowing = download("flowing");
        flowing.last_received = Some(ARMED + 60);
        manager.enqueue(flowing);
        let mut track = OutstandingTrack { armed_at: ARMED, ..Default::default() };
        fn row<'a>(m: &'a mut TransferManager, id: &str) -> &'a mut Transfer {
            m.active
                .values_mut()
                .chain(m.queue.iter_mut())
                .find(|t| t.id == id)
                .unwrap()
        }

        assert_eq!(
            count_outstanding_at(&manager, &mut track, ARMED),
            2,
            "old timestamps from the last session: idleness counts from arming"
        );
        let later = ARMED + IDLE_AFTER_SECS;
        assert_eq!(count_outstanding_at(&manager, &mut track, later), 1, "only the one with data recently");

        row(&mut manager, "flowing").last_received = Some(later);
        assert_eq!(
            count_outstanding_at(&manager, &mut track, later + IDLE_AFTER_SECS - 1),
            1,
            "still receiving: still waited on"
        );

        row(&mut manager, "stuck").speed = 1024;
        assert_eq!(count_outstanding_at(&manager, &mut track, later + 10), 2, "data again: it counts again");

        row(&mut manager, "stuck").speed = 0;
        manager.pause_many(&["stuck".to_string()]);
        assert_eq!(count_outstanding_at(&manager, &mut track, later + 20), 2, "paused after running: holds");
    }

    #[test]
    fn a_queued_download_holds_the_finish_action_and_goes_idle_only_after_its_slot() {
        use crate::finish_action::{count_outstanding_at, OutstandingTrack, IDLE_AFTER_SECS};
        const ARMED: i64 = 1_000_000;
        let mut manager = TransferManager::new(1);
        for id in ["running", "waiting"] {
            let mut row = sourced(id, 1);
            row.started_at = ARMED - 100;
            if id == "running" {
                row.status = TransferStatus::Active;
            }
            manager.enqueue(row);
        }
        assert_eq!(manager.queue.len(), 1, "the cap keeps the second one queued");
        let mut track = OutstandingTrack { armed_at: ARMED, ..Default::default() };
        fn row_status(m: &mut TransferManager, id: &str, status: TransferStatus) {
            m.active.get_mut(id).unwrap().status = status;
        }

        assert_eq!(count_outstanding_at(&manager, &mut track, ARMED), 2);
        let much_later = ARMED + 5 * IDLE_AFTER_SECS;
        assert_eq!(
            count_outstanding_at(&manager, &mut track, much_later),
            0,
            "the only slot is held by an idle download, so the queue behind it cannot move"
        );

        row_status(&mut manager, "running", TransferStatus::Verifying);
        assert_eq!(
            count_outstanding_at(&manager, &mut track, much_later),
            2,
            "verifying is disk work, never idle, and frees the slot when done"
        );
        row_status(&mut manager, "running", TransferStatus::Active);
        assert_eq!(count_outstanding_at(&manager, &mut track, much_later), 0, "back to idle");

        manager.stop("running");
        assert!(manager.active.contains_key("waiting"), "the queued one takes the slot");
        assert_eq!(
            count_outstanding_at(&manager, &mut track, much_later + 1),
            1,
            "just promoted: its hour starts now, and the idle one stopped is not waited on"
        );
        assert_eq!(count_outstanding_at(&manager, &mut track, much_later + 1 + IDLE_AFTER_SECS), 0);
    }
}
