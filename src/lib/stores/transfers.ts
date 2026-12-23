import { get, writable } from 'svelte/store';
import { listen } from '@tauri-apps/api/event';
import type { UnlistenFn } from '@tauri-apps/api/event';
import type { RuntimeStatus, Transfer } from '$lib/types';
import { getTransfersSince } from '$lib/api/transfers';
import { getRuntimeStatus } from '$lib/api/system';
import {
  IDLE_STATUSES,
  LIVE_SOURCE_EVENT_GRACE_MS,
  PendingRowOps,
  applyRowPatches,
  applySnapshotDelta,
  applyStatusEvent,
  isTerminal,
  narrowStatus,
  reconcileRows,
  type RowEventContext,
  type SnapshotState,
  type SourcesEventPayload,
  type StatusEventPayload,
} from './transferRows';
import { formatBytes, withTimeout } from '$lib/utils';
import { notify, shouldNotify } from '$lib/notifications';
import { noteDelivery, noteUiActivity, timedUiActivity } from '$lib/uiStall';
import { transferFailureReasonText } from '$lib/i18n';
import * as m from '$lib/paraglide/messages';

interface ProgressPayload {
  id: string;
  /** Download-direction cumulative wire bytes; may exceed `total` after a
   *  re-fetch. Symmetric with `uploaded`. */
  downloaded: number;
  uploaded?: number;
  /** The coverage figure for either direction: unique per-part coverage this
   *  session for uploads, bytes on disk for downloads. Bounded by the file size,
   *  which is why the progress bar and remaining bytes come from this and not
   *  from the wire counters. */
  completed_size?: number;
  total: number;
  progress: number;
  speed: number;
  upload_time?: number;
  up_part_status?: string;
  up_part_count?: number;
  up_part_fill?: string;
  up_peer_part_status?: string;
  /** `'upload'` on upload-direction events; omitted entirely for downloads
   *  (`TransferProgressPayload::direction` is `Option<&'static str>` and is
   *  skipped when `None`). The flush below identifies uploads from the
   *  in-store row instead, but the field is on the wire and typing it keeps
   *  the interface honest about what the backend actually sends. */
  direction?: 'upload';
}

const STATUS_PRIORITY: Record<string, number> = {
  searching: 0,
  queued: 1,
  active: 2,
  paused: 3,
  stopped: 3,
  hashing: 4,
  insufficient: 4,
  noneneeded: 4,
  failed: 5,
  verifying: 6,
  completing: 7,
  completed: 8,
};

function isMoreAdvancedStatus(eventStatus: string, apiStatus: string): boolean {
  // `paused` / `stopped` / `insufficient` are reversible, backend-authoritative
  // side states — not points on the monotonic searching→…→completed pipeline
  // this priority table models. The API snapshot is read straight from the
  // transfer manager, so it always reflects the live pause/stop/resume state; a
  // *stored* row in one of these states must therefore never out-rank a fresh
  // API status. Without this guard a resumed download stayed visually stuck on
  // "Paused"/"Stopped"/"Insufficient" forever: all three sit ABOVE
  // active/searching/queued in STATUS_PRIORITY, so the poll merge kept
  // preferring the stale stored value over the live status the backend now
  // reports after the user resumed.
  // `noneneeded` and `hashing` have the same shape as the three above — both
  // out-rank `active`/`queued`/`searching` in the table while being reversible
  // side-states, so a stored row in either would pin itself against a fresher
  // API status. Not reachable today (nothing emits them on a live transition,
  // only on DB restore), which is exactly why they belong here now rather than
  // after someone makes them reachable.
  if (
    eventStatus === 'paused' ||
    eventStatus === 'stopped' ||
    eventStatus === 'insufficient' ||
    eventStatus === 'noneneeded' ||
    eventStatus === 'hashing'
  ) {
    return false;
  }
  return (STATUS_PRIORITY[eventStatus] ?? 0) > (STATUS_PRIORITY[apiStatus] ?? 0);
}

export { IDLE_STATUSES };

/**
 * Reconcile the three health-detail fields, letting an explicit backend clear
 * win over a stale event value.
 *
 * These are `#[serde(default)]` with no `skip_serializing_if` on the Rust side,
 * so the snapshot carries them as `null` — not as absent keys. A plain
 * `apiItem.health_reason ?? eventItem.health_reason` therefore fell through to
 * the stored event value in exactly the case the backend had *cleared* it,
 * which is the opposite of what "prefer API health" intends. A download that
 * went degraded and then recovered while already `active` (so no
 * `transfer-status` event fires and `HEALTH_RESET_STATUSES` never applies) had
 * its `health` corrected to `healthy` while the tooltip went on reading
 * "connected but not receiving data" at full speed.
 */
function mergeHealthDetail(
  apiItem: Transfer,
  eventItem: Transfer,
): Pick<Transfer, 'health_reason' | 'health_code' | 'stalled_since'> {
  const pick = <K extends 'health_reason' | 'health_code' | 'stalled_since'>(
    key: K,
  ): Transfer[K] =>
    key in apiItem && apiItem[key] === null
      ? undefined
      : ((apiItem[key] ?? eventItem[key]) as Transfer[K]);
  return {
    health_reason: pick('health_reason'),
    health_code: pick('health_code'),
    stalled_since: pick('stalled_since'),
  };
}

/**
 * Prefer the API health snapshot, except when a live progress tick has already
 * moved bytes past that snapshot while marking the row healthy. The 3 s poll
 * otherwise paints Stalled or Idle over a transfer that is still receiving data.
 */
function mergeHealth(
  apiItem: Transfer,
  eventItem: Transfer,
): Pick<Transfer, 'health' | 'health_reason' | 'health_code' | 'stalled_since'> {
  const apiHealth = apiItem.health ?? eventItem.health;
  // Wire bytes only. `completed_size` is the on-disk figure, and it *rewinds*
  // when a failed part is re-opened — the same comparison `mergeProgressCounters`
  // reads as a rewind below. Testing it here made a genuinely degraded download
  // flash healthy for one poll on the tick that discarded a corrupt part, with
  // the two halves of this merge disagreeing about the same number. `transferred`
  // is cumulative and never goes backwards, and the backend updates it before it
  // emits, so this stays a real "the snapshot was already in flight" check.
  const eventAhead = (eventItem.transferred || 0) > (apiItem.transferred || 0);
  // Same race as Stalled: a 3 s poll can still carry Idle/Degraded after a
  // progress tick already moved bytes and painted the row healthy.
  if (
    (apiHealth === 'stalled' || apiHealth === 'degraded') &&
    eventItem.health === 'healthy' &&
    eventAhead
  ) {
    return {
      health: 'healthy',
      health_reason: undefined,
      health_code: undefined,
      stalled_since: undefined,
    };
  }
  return {
    health: apiHealth,
    ...mergeHealthDetail(apiItem, eventItem),
  };
}

function mergeSpeed(status: string, apiSpeed: number): number {
  if (IDLE_STATUSES.has(status as Transfer['status'])) {
    return 0;
  }
  // Snapshot and events write the same rolling-window field, so the snapshot
  // wins outright. Taking the max kept a slot's burst reading long after the
  // window had settled, which is how issue 115 survived a poll: the high event
  // value outranked the cap-clamped snapshot, and nothing could ever lower it.
  // A 0 here is a reading, not a gap — the backend zeroes the field on idle
  // decay, and `liveSpeed` is what decides whether to smooth over it.
  //
  // There is deliberately no fall-back to the stored event row's speed. This
  // read `apiSpeed ?? eventSpeed ?? 0` and took an event parameter to feed it,
  // but `Transfer['speed']` is a required `number` and the Rust snapshot always
  // serializes it, so neither `??` could ever fire — the parameter was dead, and
  // reading the signature suggested a fall-back that does not exist.
  return apiSpeed;
}

function countServedPartBits(hex: string | undefined, partCount: number): number {
  if (!hex || partCount <= 0) return 0;
  let n = 0;
  for (let i = 0; i < partCount; i++) {
    const off = (i >> 3) * 2;
    const byte = parseInt(hex.slice(off, off + 2), 16);
    if (!Number.isNaN(byte) && (byte & (1 << (i & 7))) !== 0) n++;
  }
  return n;
}

/**
 * Merge byte counters from a `list_transfers` snapshot with the live event
 * row. Downloads keep `Math.max` so a stale poll cannot rewind the bar,
 * except after a real rewind (hash fail / searching / …): take API counters
 * and hold live progress events until a later poll moves forward.
 * Uploads use unique coverage for `progress` / `completed_size`; `Math.max`
 * is still right (monotonic on a row) unless the event still holds the old
 * wire-capped 100% while the parts bitmap is incomplete — then prefer API.
 */
const lastApiCompleted = new Map<string, number>();
/** After a poll rewind, ignore live `transfer-progress` until a later poll
 *  shows the API moving forward again. Stale coalesced events would otherwise
 *  `Math.max` the bar back to the pre-hash-fail value. */
const progressRewindHold = new Set<string>();

function mergeProgressCounters(
  apiItem: Transfer,
  eventItem: Transfer,
): { progress: number; transferred: number; completed_size: number } {
  const transferred = Math.max(apiItem.transferred || 0, eventItem.transferred || 0);
  const apiCompleted = apiItem.completed_size || 0;
  const eventCompleted = eventItem.completed_size || 0;
  const isUpload = apiItem.direction === 'upload' || eventItem.direction === 'upload';
  if (!isUpload) {
    const prevApi = lastApiCompleted.get(apiItem.id);
    lastApiCompleted.set(apiItem.id, apiCompleted);
    const apiRewound = prevApi != null && apiCompleted < prevApi;
    const apiStatus = apiItem.status;
    if (
      apiRewound ||
      apiStatus === 'hashing' ||
      apiStatus === 'verifying' ||
      apiStatus === 'searching' ||
      apiStatus === 'failed'
    ) {
      progressRewindHold.add(apiItem.id);
      pendingProgress.delete(apiItem.id);
      return {
        progress: apiItem.progress,
        transferred: apiItem.transferred || 0,
        completed_size: apiCompleted,
      };
    }
    progressRewindHold.delete(apiItem.id);
    return {
      progress: Math.max(apiItem.progress, eventItem.progress),
      transferred,
      completed_size: Math.max(apiCompleted, eventCompleted),
    };
  }
  const apiProgress = apiItem.progress || 0;
  const eventProgress = eventItem.progress || 0;
  const parts = eventItem.up_part_count ?? apiItem.up_part_count ?? 0;
  const served = countServedPartBits(eventItem.up_part_status ?? apiItem.up_part_status, parts);
  const eventLooksWireCapped =
    eventProgress >= 100 &&
    apiProgress < 100 &&
    (parts > 0 ? served < parts : (apiItem.total_size > 0 && eventCompleted >= apiItem.total_size && apiCompleted < apiItem.total_size));
  if (eventLooksWireCapped) {
    return { progress: apiProgress, transferred, completed_size: apiCompleted };
  }
  return {
    progress: Math.max(apiProgress, eventProgress),
    transferred,
    completed_size: Math.max(apiCompleted, eventCompleted),
  };
}

/** Statuses that should NOT accept `transfer-progress` payloads. Module
 *  scope and a Set, so the per-row check in the flush is O(1). */
const PROGRESS_SKIP_STATUSES: ReadonlySet<Transfer['status']> = new Set<Transfer['status']>([
  'paused',
  'stopped',
  'completed',
  'failed',
  'verifying',
  'completing',
  'hashing',
  'searching',
  'insufficient',
  'noneneeded',
]);

interface TransferEventPayload extends StatusEventPayload {
  /** Backend tags upload-direction terminal events so the store can
   *  vanish the row on completion (matches eMule UX where finished
   *  upload sessions disappear from the active list). Falls back to
   *  the in-store row's `direction` when the payload doesn't carry it. */
  direction?: string;
  /** The download's file, for a notification about one this store does not
   *  list (a feed's). */
  file_name?: string;
  total_size?: number;
}

export const transfers = writable<Transfer[]>([]);

/** Whether `transfers` holds the backend's whole list: not only rows events
 *  delivered ahead of the first sync, and not a list the backend answered
 *  before it had restored the last session's unfinished downloads. */
export const transfersLoaded = writable(false);

/** The upload cap in force (`RuntimeStatus.effective_upload_speed`, bytes/s,
 *  0 = unlimited), or `null` until the backend has published one. Differs from
 *  `AppSettings.max_upload_speed` while a schedule rule or USS is in charge. */
export const effectiveUploadSpeed = writable<number | null>(null);

/** Failed downloads whose progress the backend still holds: the ones Resume
 *  can continue (`TransferDelta.resumable_failed`). */
export const resumableFailedDownloads = writable<ReadonlySet<string>>(new Set());

/** When a Failed download was taken back into the list by `transfer-started`.
 *  A snapshot already in flight then still says `failed`, and must not put
 *  the row back; one fetched afterwards is believed either way. */
const revivedAt = new Map<string, number>();

function publishedUploadSpeed(status: Partial<RuntimeStatus> | null | undefined): number | null {
  const speed = status?.effective_upload_speed;
  return typeof speed === 'number' && Number.isFinite(speed) ? speed : null;
}

let initialized = false;
let unlisteners: UnlistenFn[] = [];
let pollInterval: ReturnType<typeof setInterval> | null = null;
let pollConsumers = 0;
// Bumped by `cleanupTransferStore`; see the matching comment in
// `stores/network.ts` for why `initTransferStore` re-checks this after its
// async listener registration and the trailing snapshot fetch.
let storeEpoch = 0;

// Pending progress payloads per transfer id. We keep the newest payload
// and the first-seen timestamp so that a `transfer-progress` that arrives
// ahead of its `transfer-started` (or for a row the API poll hasn't
// caught up on yet) is not silently dropped — it's retried on the next
// flush up to ORPHAN_PROGRESS_TTL_MS, then discarded.
interface PendingProgress {
  payload: ProgressPayload;
  firstSeen: number;
}
const pendingProgress = new Map<string, PendingProgress>();
const ORPHAN_PROGRESS_TTL_MS = 5000;
/** How soon progress with no row yet is looked at again. Not every frame: a
 *  feed's download never gets a row here, and retrying its progress each frame
 *  for as long as it downloaded kept the window rendering flat out. A row
 *  arriving meanwhile picks it up at the flush that adds it. */
const ORPHAN_RETRY_MS = 500;
let orphanRetry: ReturnType<typeof setTimeout> | null = null;

function scheduleOrphanRetry() {
  if (orphanRetry !== null) return;
  orphanRetry = setTimeout(() => {
    orphanRetry = null;
    if (pendingProgress.size > 0) scheduleProgressFlush();
  }, ORPHAN_RETRY_MS);
}

function cancelOrphanRetry() {
  if (orphanRetry !== null) {
    clearTimeout(orphanRetry);
    orphanRetry = null;
  }
}
let progressFlushScheduled = false;
// Handles for the pending flush so `cleanupTransferStore` can cancel a frame
// that would otherwise fire after teardown.
let flushRaf: number | null = null;
let flushTimeout: ReturnType<typeof setTimeout> | null = null;

/** Upload IDs we've explicitly removed via terminal events (complete/fail).
 *  Tracked with an expiry timestamp so the polling refresh below can
 *  ignore stale `getTransfers()` snapshots that captured the row a few
 *  ms before the backend dropped it from `mgr.completed`. Without this,
 *  a poll started just before a `transfer-complete` could resurrect the
 *  just-vanished upload row in the UI for a single poll cycle. The
 *  TTL is ~3× the poll interval (3 s) so even a slow pollback can't
 *  win the race. */
const recentlyRemovedUploads = new Map<string, number>();
const REMOVED_UPLOAD_TTL_MS = 10_000;

/** Download IDs the UI optimistically removed on cancel. Same TTL race as
 *  `recentlyRemovedUploads`: a poll whose snapshot predated the cancel must
 *  not resurrect the row for a cycle. */
const recentlyRemovedDownloads = new Map<string, number>();
const REMOVED_DOWNLOAD_TTL_MS = 10_000;

/**
 * Wall-clock time each row most recently entered a reversible side state
 * (paused/stopped/insufficient) via a `transfer-status` event. `isMoreAdvancedStatus`
 * always lets a poll's API status override one of these, on the assumption that
 * a snapshot is at least as fresh as the stored status — true for a snapshot
 * taken after the pause, but NOT for one already in flight (the poll races a
 * 4s timeout) when the user paused. The poll merge below compares this against
 * when THAT poll started (not when it resolved) to tell the two cases apart,
 * so a `getTransfers()` response captured before the pause can't resurrect
 * the row as `active` for the ~3s until the next poll/event corrects it.
 */
const reversibleStateEnteredAt = new Map<string, number>();
/**
 * Symmetric to `reversibleStateEnteredAt`: when a `transfer-status` event
 * leaves paused/stopped/insufficient for a non-reversible status (resume),
 * record when that happened so a poll already in flight can't flip the row
 * back to the stale reversible API status.
 */
const reversibleStateLeftAt = new Map<string, number>();
const sourceCountsUpdatedAt = new Map<string, number>();
/** When the page last set each download's category. The backend sends no
 *  event for it, so a poll already in flight then still carries the old one. */
const categorySetAt = new Map<string, number>();

/** Show the category the backend has just accepted for these downloads. */
export function setLocalCategory(ids: ReadonlySet<string>, category: string) {
  const now = Date.now();
  for (const id of ids) categorySetAt.set(id, now);
  transfers.update((list) => list.map((t) => (ids.has(t.id) ? { ...t, category } : t)));
}

/**
 * Which of the downloads a cancel was confirmed for are still to be cancelled.
 * One that completed while its prompt was up is taken off the list instead:
 * the backend would record it in the history as cancelled. One that failed
 * meanwhile is still cancelled, since Remove would keep its partial file and
 * the prompt said that would be deleted.
 */
export function splitConfirmedCancel(
  ids: readonly string[],
  rows: readonly Transfer[],
): { cancel: string[]; remove: string[] } {
  const completed = new Set(rows.filter((t) => t.status === 'completed').map((t) => t.id));
  return {
    cancel: ids.filter((id) => !completed.has(id)),
    remove: ids.filter((id) => completed.has(id)),
  };
}

/**
 * The hidden columns to save, in `keys` order. `beforeCompact` is the layout a
 * narrow window is compacting for now: that is the user's own, and what is
 * saved, so the automatic compacting never outlives the narrow window.
 */
export function hiddenColumnsToSave(
  keys: readonly string[],
  shown: Readonly<Record<string, boolean>>,
  beforeCompact: Readonly<Record<string, boolean>> | null,
): string[] {
  const hidden = beforeCompact ?? shown;
  return keys.filter((key) => hidden[key]);
}

/** When the page last renamed each download; see `categorySetAt`. */
const renamedAt = new Map<string, number>();

/** Show the name the backend has just accepted for this download. */
export function setLocalFileName(id: string, fileName: string) {
  renamedAt.set(id, Date.now());
  transfers.update((list) => list.map((t) => (t.id === id ? { ...t, file_name: fileName } : t)));
}

function eventContext(now: number): RowEventContext {
  return { now, reversibleStateEnteredAt, reversibleStateLeftAt, sourceCountsUpdatedAt };
}
function markUploadRemoved(id: string) {
  recentlyRemovedUploads.set(id, Date.now() + REMOVED_UPLOAD_TTL_MS);
}
function pruneRemovedUploads(now: number) {
  for (const [id, expiry] of recentlyRemovedUploads) {
    if (expiry <= now) recentlyRemovedUploads.delete(id);
  }
}
function wasRecentlyRemoved(id: string, now: number): boolean {
  const expiry = recentlyRemovedUploads.get(id);
  if (expiry === undefined) return false;
  if (expiry <= now) {
    recentlyRemovedUploads.delete(id);
    return false;
  }
  return true;
}

/** Tombstone a download id so the next poll can't resurrect it after an
 *  optimistic cancel. Exported for the transfers page cancel handlers. */
export function markDownloadRemoved(id: string) {
  recentlyRemovedDownloads.set(id, Date.now() + REMOVED_DOWNLOAD_TTL_MS);
}

/** Tombstone a download id with no expiry, for a cancel or remove that waits
 *  behind an Undo. The row is still in the backend the whole time, so a timed
 *  tombstone would let a poll put it back while the toast is still up. End it
 *  with `markDownloadRemoved` once the command is sent, or
 *  `clearDownloadRemoved` on Undo. */
export function holdDownloadRemoved(id: string) {
  recentlyRemovedDownloads.set(id, Number.POSITIVE_INFINITY);
}

/** Drop a download tombstone (e.g. cancel IPC failed) so a later poll can
 *  restore the row from the API snapshot. */
export function clearDownloadRemoved(id: string) {
  recentlyRemovedDownloads.delete(id);
}

function pruneRemovedDownloads(now: number) {
  for (const [id, expiry] of recentlyRemovedDownloads) {
    if (expiry <= now) recentlyRemovedDownloads.delete(id);
  }
}

export function wasRecentlyRemovedDownload(id: string, now: number = Date.now()): boolean {
  const expiry = recentlyRemovedDownloads.get(id);
  if (expiry === undefined) return false;
  if (expiry <= now) {
    recentlyRemovedDownloads.delete(id);
    return false;
  }
  return true;
}

/** The list last published, tracked so a flush can tell whether it produced a
 *  different one. A writable notifies on every `set` of an object — the same
 *  reference included — so an unchanged list must not be set at all. */
let publishedTransfers: Transfer[] = [];
transfers.subscribe((list) => {
  publishedTransfers = list;
});

function commitTransfers(next: Transfer[]) {
  if (next !== publishedTransfers) transfers.set(next);
}

/** Row events waiting for the next flush. Status, health, speed-decay and
 *  source events all land here rather than each rewriting the list, so a
 *  burst costs one publish per frame. */
const pendingRowOps = new PendingRowOps();
/** Status events are not folded, so a long enough run of them is flushed
 *  early rather than left to grow. */
const MAX_PENDING_ROW_OPS = 5_000;

function afterRowOpQueued() {
  if (pendingRowOps.size > MAX_PENDING_ROW_OPS) flushPendingTransfers();
  else scheduleProgressFlush();
}

/** Flush delay while the window is hidden: nothing is painted, so there is no
 *  frame to wait for and no reason to wake every 32 ms. */
const HIDDEN_FLUSH_MS = 500;
/** Backstop behind a frame request. A frame requested just as the window hid
 *  is paused by the browser, and until it runs nothing else schedules a flush
 *  — events would queue for as long as the window stayed hidden. */
const FRAME_FALLBACK_MS = 1_000;

function scheduleProgressFlush() {
  if (progressFlushScheduled) return;
  progressFlushScheduled = true;
  const run = () => {
    flushRaf = null;
    flushTimeout = null;
    flushPendingTransfers();
  };
  if (
    typeof requestAnimationFrame === 'function' &&
    typeof document !== 'undefined' &&
    document.visibilityState === 'visible'
  ) {
    flushRaf = requestAnimationFrame(run);
    flushTimeout = setTimeout(run, FRAME_FALLBACK_MS);
  } else {
    flushTimeout = setTimeout(run, HIDDEN_FLUSH_MS);
  }
}

/** On hiding, a pending frame will not run: flush now instead. */
function onStoreVisibilityChange() {
  if (typeof document === 'undefined' || document.visibilityState === 'visible') return;
  if (flushRaf !== null) flushPendingTransfers();
}

function cancelScheduledFlush() {
  if (flushRaf !== null) {
    cancelAnimationFrame(flushRaf);
    flushRaf = null;
  }
  if (flushTimeout !== null) {
    clearTimeout(flushTimeout);
    flushTimeout = null;
  }
  progressFlushScheduled = false;
}

/**
 * Apply every queued row event, then the coalesced progress payloads, and
 * publish once. Also run synchronously ahead of anything that reads or
 * rewrites the list outside the batch — membership events and the poll merge —
 * so those still see events in the order they arrived.
 */
function flushPendingTransfers() {
  cancelScheduledFlush();
  if (pendingRowOps.size === 0 && pendingProgress.size === 0) return;
  let list = applyRowPatches(publishedTransfers, pendingRowOps.drain(eventContext));
  if (pendingProgress.size > 0) {
    const now = Date.now();
    const batch = Array.from(pendingProgress.entries());
    pendingProgress.clear();
    const matched = new Set<string>();
    list = applyRowPatches(
      list,
      batch.map(([id, entry]) => [id, (row: Transfer) => {
        matched.add(id);
        return applyProgress(row, entry.payload);
      }] as const),
    );
    let retained = false;
    for (const [id, entry] of batch) {
      // No matching row yet. Keep the latest payload and re-try on the next
      // frame unless the race window has clearly expired.
      if (!matched.has(id) && now - entry.firstSeen < ORPHAN_PROGRESS_TTL_MS) {
        pendingProgress.set(id, entry);
        retained = true;
      }
    }
    if (retained) scheduleOrphanRetry();
  }
  commitTransfers(list);
}

function applyProgress(existing: Transfer, p: ProgressPayload): Transfer {
  const id = existing.id;
  if (PROGRESS_SKIP_STATUSES.has(existing.status)) return existing;
  if (existing.direction !== 'upload' && progressRewindHold.has(id)) return existing;
  const isUpload = existing.direction === 'upload';
  const rawTransferred = isUpload ? (p.uploaded ?? p.downloaded ?? 0) : (p.downloaded ?? 0);
  const transferred = Math.max(rawTransferred, existing.transferred || 0);
  // Uploads: `completed_size` is unique coverage, not session wire bytes.
  // Merging it with `transferred` pinned the bar at 100% whenever
  // re-requests reached file size while the parts bitmap was still sparse.
  // Never derived from `transferred` for either direction. `transferred` is
  // cumulative wire bytes and counts anything downloaded or sent twice, so on
  // a download that re-fetched a corrupt part it exceeds the file size —
  // seeding Completed from it drove the bar and the remaining byte count past
  // 100%. Uploads had the same bug and were fixed the same way; downloads only
  // became exposed once they started reporting real wire bytes.
  const completedSize = isUpload
    ? (p.completed_size != null ? p.completed_size : existing.completed_size || 0)
    : Math.max(p.completed_size ?? 0, existing.completed_size || 0);
  const bytesMoved = transferred > (existing.transferred || 0);
  const completedMoved = !isUpload && completedSize > (existing.completed_size || 0);
  // Only recover from a stale stall when this payload actually moved
  // bytes. Clearing on `health === 'stalled'` alone fought the 3 s poll:
  // a progress tick painted the row healthy, the next snapshot painted
  // it red again, and the bar flashed Stalled every few seconds.
  const clearStaleHealth = bytesMoved || completedMoved;
  return {
    ...existing,
    transferred,
    completed_size: completedSize,
    progress: isUpload ? p.progress : Math.max(p.progress, existing.progress || 0),
    speed: p.speed,
    status: existing.status === 'searching' || existing.status === 'queued' ? existing.status : 'active',
    health: clearStaleHealth ? 'healthy' : existing.health,
    health_reason: clearStaleHealth ? undefined : existing.health_reason,
    health_code: clearStaleHealth ? undefined : existing.health_code,
    stalled_since: clearStaleHealth ? undefined : existing.stalled_since,
    ...(p.upload_time != null ? { upload_time: p.upload_time } : {}),
    ...(p.up_part_status != null ? { up_part_status: p.up_part_status } : {}),
    ...(p.up_part_count != null ? { up_part_count: p.up_part_count } : {}),
    ...(p.up_part_fill != null ? { up_part_fill: p.up_part_fill } : {}),
    // Mirrored, absent included: the backend sets the row's bitmap from each
    // upload progress event and clears it when the peer's file no longer
    // matches, and a cleared value is left out of the payload.
    ...(isUpload
      ? { up_peer_part_status: p.up_peer_part_status ?? undefined }
      : p.up_peer_part_status != null
        ? { up_peer_part_status: p.up_peer_part_status }
        : {}),
  };
}

/**
 * Transfer ids whose terminal outcome has already been announced.
 *
 * The backend can re-emit a terminal event for a row it has already finished,
 * and the store's own D30 guard only stops that from *changing* the row — it
 * does not stop a second notification. Keying on the id rather than on the
 * row's status handles the reverse race too: if the reconciling poll marks the
 * row `completed` a few milliseconds before the event is delivered, a
 * status-based check would swallow the one notification the user wanted.
 *
 * Cleared per id by {@link forgetTransfer}, so a row that is removed and
 * re-added (a re-download of the same file) can announce again.
 */
const announcedTerminal = new Set<string>();

/**
 * The download row a terminal event refers to, or `null` when the event is not
 * about a download worth telling the user about.
 *
 * Uploads are excluded on purpose: an upload session ends every time a peer
 * disconnects, dozens of times an hour on a well-seeded library, and none of
 * those endings is news. The direction comes from the event when the backend
 * sent one and from the stored row otherwise, exactly as the listeners do.
 */
function finishedDownloadRow(
  id: string,
  direction: string | undefined,
  named: NamedDownload,
): NamedDownload | null {
  if (announcedTerminal.has(id)) return null;
  const existing = get(transfers).find((t) => t.id === id);
  const isUpload = direction === 'upload' || existing?.direction === 'upload';
  // A feed's download is not listed here; the event names it instead.
  const row = existing ?? (named.file_name ? named : null);
  if (isUpload || !row) return null;
  // Claimed only once the row is one we would actually announce, so an event
  // that arrives before the row exists does not burn the id.
  announcedTerminal.add(id);
  while (announcedTerminal.size > 500) {
    const oldest = announcedTerminal.values().next().value;
    if (oldest === undefined) break;
    announcedTerminal.delete(oldest);
  }
  return row;
}

/** What a download's terminal event says of its file. */
interface NamedDownload {
  file_name?: string;
  total_size?: number;
}

/** Announce a finished download. */
function notifyDownloadFinished(id: string, direction: string | undefined, named: NamedDownload): void {
  if (!shouldNotify('download_complete')) return;
  const row = finishedDownloadRow(id, direction, named);
  if (!row) return;
  void notify(
    'download_complete',
    m.notify_download_complete_title(),
    m.notify_download_complete_body({
      name: row.file_name ?? '',
      size: formatBytes(row.total_size ?? 0),
    }),
  );
}

/** Announce a failed download, unless the user is the one who stopped it. */
function notifyDownloadFailed(
  id: string,
  direction: string | undefined,
  error: string | undefined,
  failureCode: string | undefined,
  named: NamedDownload,
): void {
  // A cancel is a user action with its own visible outcome — the row leaves the
  // list — so reporting it back as a failure would be telling someone what they
  // just did.
  if (failureCode === 'cancelled') return;
  if (!shouldNotify('download_failed')) return;
  const row = finishedDownloadRow(id, direction, named);
  if (!row) return;
  const reason = transferFailureReasonText(error, failureCode);
  void notify(
    'download_failed',
    m.notify_download_failed_title({ name: row.file_name ?? '' }),
    reason,
  );
}

export async function initTransferStore() {
  if (initialized) return;
  initialized = true;
  const myEpoch = storeEpoch;

  // Sequential `await listen(...)` with explicit rollback instead of
  // `Promise.all`. With Promise.all, a single rejected `listen` after
  // earlier ones resolved leaves those resolved subscriptions registered
  // in Tauri's WebView (their UnlistenFn is unreachable inside the
  // rejected aggregate promise). On retry — or just for the rest of the
  // session — events would fire on orphaned handlers we can never
  // unlisten. The per-step rollback below guarantees that on any failure
  // we drop every listener we already registered and surface the error.
  const registered: UnlistenFn[] = [];
  const safeListen = async <T>(
    event: string,
    handler: Parameters<typeof listen<T>>[1],
  ): Promise<void> => {
    try {
      const unlisten = await listen<T>(event, (delivered) => {
        noteDelivery(event);
        return handler(delivered);
      });
      registered.push(unlisten);
    } catch (e) {
      for (const u of registered) {
        try { u(); } catch { /* ignore */ }
      }
      registered.length = 0;
      throw e;
    }
  };
  try {
    await safeListen<Transfer>('transfer-started', (event) => {
      markEventUpdate();
      const narrowed = narrowStatus(event.payload?.status);
      if (!narrowed) return;
      const t = { ...event.payload, status: narrowed };
      flushPendingTransfers();
      const list = publishedTransfers;
      if (!list.some((x) => x.id === t.id)) {
        // A download waiting behind an Undo, or just cancelled, stays gone.
        if (t.direction !== 'upload' && wasRecentlyRemovedDownload(t.id)) return;
        commitTransfers([...list, t]);
        return;
      }
      // A Failed download resumed: the one way a row leaves Failed, so the
      // backend's row replaces it outright rather than being merged into it.
      if (t.direction !== 'upload' && !isTerminal(t.status)) {
        const existing = list.find((x) => x.id === t.id);
        if (existing?.status === 'failed') {
          revivedAt.set(t.id, Date.now());
          // Failing again is news again.
          announcedTerminal.delete(t.id);
          commitTransfers(applyRowPatches(list, [[t.id, () => ({ ...t })]]));
          return;
        }
      }
      commitTransfers(
        applyRowPatches(list, [[t.id, (existing: Transfer) => ({
          ...existing,
          ember_hash: t.ember_hash ?? existing.ember_hash,
          user_hash: t.user_hash ?? existing.user_hash,
          client_software: t.client_software || existing.client_software,
          peer_name: t.peer_name || existing.peer_name,
        })]]),
      );
    });
    await safeListen<ProgressPayload>('transfer-progress', (event) => {
      // NB: deliberately does NOT markEventUpdate() — see note there. Progress
      // is a per-byte sub-row update and must not suppress the reconciling poll.
      const p = event.payload;
      const existing = pendingProgress.get(p.id);
      pendingProgress.set(p.id, {
        payload: p,
        firstSeen: existing?.firstSeen ?? Date.now(),
      });
      scheduleProgressFlush();
    });
    await safeListen<TransferEventPayload>('transfer-complete', (event) => timedUiActivity(`transfer-complete ${event.payload.direction ?? ''}`, () => {
      markEventUpdate();
      flushPendingTransfers();
      const { id, direction } = event.payload;
      // Read the row before the update rather than inside it: a store updater
      // must stay a pure function of its input, and the download branch below
      // is unreachable for uploads (they return early), so there is nowhere
      // inside to hang this without duplicating the direction check.
      notifyDownloadFinished(id, direction, event.payload);
      // Row is terminal from here on — reversible-state tracking no longer
      // applies (a stale entry wouldn't cause wrong merges, since a terminal
      // event status already wins on its own, but there's no reason to keep it).
      reversibleStateEnteredAt.delete(id);
      reversibleStateLeftAt.delete(id);
      {
        const list = publishedTransfers;
        // Find the row (if any) so we can decide whether to drop it
        // outright (uploads) or simply mark it completed (downloads).
        const existing = list.find((t) => t.id === id);
        const isUpload = direction === 'upload' || existing?.direction === 'upload';
        if (isUpload) {
          // Match eMule: an upload session ending — successfully or not —
          // immediately removes the row from the active uploads pane.
          // Cumulative upload totals live in the statistics view.
          markUploadRemoved(id);
          // Full cleanup, not just the queued progress: this row is gone for
          // good, so every per-id map has to lose it. `lastApiCompleted` and
          // `progressRewindHold` in particular would otherwise keep an entry
          // for an id that can never come back.
          forgetTransfer(id);
          commitTransfers(applyRowPatches(list, [[id, () => null]]));
          return;
        }
        commitTransfers(applyRowPatches(list, [[id, (t: Transfer) => {
          // D30: never flip a row already in a terminal state (e.g. late
          // `transfer-complete` after a `transfer-failed`).
          if (isTerminal(t.status) && t.status !== 'completed') return t;
          // This branch is downloads only — uploads returned above. A
          // download emits `transfer-complete` only once the whole file is
          // present and hash-verified, so the row is by definition 100%.
          // Snap the bar/counters to full: the rate-limited `transfer-progress`
          // ticks can leave the last reported value a few percent short, which
          // showed up as e.g. "98% Complete" rows. (Uploads are deliberately
          // NOT snapped — an upload session routinely ends well short of
          // `total_size`, but that path never reaches here.)
          return {
            ...t,
            status: 'completed' as const,
            speed: 0,
            progress: 100,
            // A floor for Transferred rather than an assignment, matching
            // `TransferManager::complete`: a download that re-fetched a corrupt
            // part legitimately ends with more bytes off the wire than the file
            // holds, and that overage is the only thing distinguishing the two
            // columns on a finished row.
            transferred: Math.max(t.transferred || 0, t.total_size),
            completed_size: t.total_size,
          };
        }]]));
      }
    }));
    await safeListen<TransferEventPayload>('transfer-failed', (event) => timedUiActivity(`transfer-failed ${event.payload.direction ?? ''}`, () => {
      markEventUpdate();
      flushPendingTransfers();
      const { id, error, failure_code, failure_kind, failure_stage, direction } = event.payload;
      notifyDownloadFailed(id, direction, error, failure_code, event.payload);
      reversibleStateEnteredAt.delete(id);
      reversibleStateLeftAt.delete(id);
      {
        const list = publishedTransfers;
        const existing = list.find((t) => t.id === id);
        const isUpload = direction === 'upload' || existing?.direction === 'upload';
        if (isUpload) {
          // Mirror the `transfer-complete` upload path: failed upload
          // sessions also disappear from the active list. The failure
          // reason is preserved in statistics and event logs, just not
          // as a sticky row in the upload pane.
          markUploadRemoved(id);
          // See the `transfer-complete` upload path: removal means every
          // per-id map drops the row, not just the queued progress.
          forgetTransfer(id);
          commitTransfers(applyRowPatches(list, [[id, () => null]]));
          return;
        }
        // User cancel must not paint the row red in Completed/Failed —
        // cancel already removes the download; treat the event as removal.
        if (failure_code === 'cancelled') {
          forgetTransfer(id);
          commitTransfers(applyRowPatches(list, [[id, () => null]]));
          return;
        }
        commitTransfers(applyRowPatches(list, [[id, (t: Transfer) => {
          // D30: don't downgrade a completed row to failed if a stray
          // late-arriving failure event shows up. Treat `failed` -> `failed`
          // as idempotent so kind/stage metadata can still refresh.
          if (isTerminal(t.status) && t.status !== 'failed') return t;
          return {
            ...t,
            status: 'failed' as const,
            speed: 0,
            failure_reason: error,
            failure_code,
            failure_kind,
            failure_stage,
          };
        }]]));
      }
    }));
    const onStatus = (payload: StatusEventPayload, receivedAt: number) => {
      const { id, failure_code } = payload;
      // A cancel that did not originate on this page arrives here rather than
      // on `transfer-failed`, whose handler has the matching branch. Without
      // it the row landed in Completed/Failed as a red "Cancelled" entry — the
      // exact outcome that handler's comment says user cancels must avoid.
      if (failure_code === 'cancelled') {
        forgetTransfer(id);
        pendingRowOps.status(id, () => null);
      } else {
        pendingRowOps.status(id, (t) => applyStatusEvent(t, payload, eventContext(receivedAt)));
      }
      afterRowOpQueued();
    };
    await safeListen<StatusEventPayload>('transfer-status', (event) => {
      markEventUpdate();
      onStatus(event.payload, Date.now());
    });
    // Batch commands (Pause/Resume All, selection pause/resume) send one of
    // these instead of a `transfer-status` per row.
    await safeListen<{ items: StatusEventPayload[] }>('transfer-status-batch', (event) => {
      const items = event.payload?.items;
      if (!Array.isArray(items) || items.length === 0) return;
      markEventUpdate();
      const receivedAt = Date.now();
      for (const item of items) onStatus(item, receivedAt);
    });
    await safeListen<StatusEventPayload>('transfer-health', (event) => {
      // Sub-row update (health/stall colour) — not a status transition, so it
      // must not defer the reconciling poll.
      pendingRowOps.health(event.payload);
      afterRowOpQueued();
    });
    await safeListen<{ id: string; speed: number }>('transfer-speed-decay', (event) => {
      // Sub-row update (speed → 0 on idle) — must not defer the reconciling poll.
      pendingRowOps.speed(event.payload.id, event.payload.speed);
      afterRowOpQueued();
    });
    await safeListen<SourcesEventPayload>('transfer-sources', (event) => {
      // Sub-row update (source counts) — must not defer the reconciling poll.
      pendingRowOps.sources(event.payload, Date.now());
      afterRowOpQueued();
    });
    await safeListen<RuntimeStatus>('ember:runtime-status', (event) => {
      const speed = publishedUploadSpeed(event.payload);
      if (speed !== null) effectiveUploadSpeed.set(speed);
    });
  } catch (e) {
    if (myEpoch === storeEpoch) initialized = false;
    // Registration is sequential, so a failure part-way through leaves the
    // earlier subscriptions live. Dropping the handles here leaked them: the
    // handlers stayed attached to a store the caller is about to treat as
    // uninitialized, and a later retry stacked a second set on top,
    // double-applying every progress event.
    for (const u of registered) {
      try { u(); } catch { /* ignore */ }
    }
    throw e;
  }
  if (myEpoch !== storeEpoch) {
    // `cleanupTransferStore` ran while we were still registering (dev HMR
    // remount / rapid re-init). Unlisten what we just added rather than
    // adopting orphaned listeners into an already-torn-down store.
    for (const u of registered) {
      try { u(); } catch { /* ignore */ }
    }
    return;
  }
  unlisteners.push(...registered);
  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onStoreVisibilityChange);
    unlisteners.push(() => document.removeEventListener('visibilitychange', onStoreVisibilityChange));
  }

  try {
    await syncFromBackend(Date.now());
  } catch {
    // Backend not ready yet
  }

  try {
    const seeded = publishedUploadSpeed(await getRuntimeStatus());
    if (myEpoch !== storeEpoch) return;
    // The event only fires on change, so it can have landed while this was in
    // flight; it is the newer figure.
    effectiveUploadSpeed.update((current) => current ?? seeded);
  } catch {
    // Backend not ready yet; the manual setting stands in until an event.
  }
}

/**
 * Defense-in-depth for the "completed but <100%" bar: a completed download is
 * by definition the whole file, so snap its progress/byte counters to full.
 * The `transfer-complete` event path already does this, but the poll/initial
 * merges take `Math.max(api, event)` of the raw values, so a backend row that
 * predates the server-side fix (or any rounding gap) could still surface a
 * completed row at e.g. 98%. Uploads are never snapped (a session legitimately
 * ends short of total_size).
 */
function snapCompletedDownload(t: Transfer): Transfer {
  if (
    t.status === 'completed' &&
    t.direction !== 'upload' &&
    t.total_size > 0 &&
    ((t.progress ?? 0) < 100 || (t.transferred ?? 0) < t.total_size)
  ) {
    return {
      ...t,
      progress: 100,
      // Floored, not assigned — see the `transfer-complete` handler above.
      transferred: Math.max(t.transferred || 0, t.total_size),
      completed_size: t.total_size,
      speed: 0,
    };
  }
  return t;
}

/**
 * Per-row timestamp of when an event-only transfer first went missing from the
 * backend's `list_transfers()` snapshot. Used by the poll merge to drop
 * non-terminal "zombie" rows the backend has consistently stopped reporting,
 * while still riding out a single poll/event race.
 */
const missingFromApiSince = new Map<string, number>();
const ZOMBIE_GRACE_MS = 12_000;

/** The poll's copy of the backend's rows, kept current from
 *  `get_transfers_since` deltas so a tick ships only what changed. */
let backendSnapshot: SnapshotState<Transfer> = { epoch: null, revision: 0, rows: new Map() };
/**
 * Row objects the last reconcile produced or confirmed. A listed row missing
 * from here was rewritten since — by an event or by the page — and is merged
 * against the backend's copy even when the backend reports no change for it,
 * which is what a full snapshot used to do for every row on every tick.
 */
let reconciledRows = new WeakSet<Transfer>();
/** Ids a reconcile skipped while the UI had them removed; see
 *  `ReconcileOptions.resurfaced`. */
const resurfacedIds = new Set<string>();
let syncInFlight: Promise<void> | null = null;

/** Fetch what changed and merge it into the store. Concurrent callers share
 *  the request in flight. */
function syncFromBackend(pollStartedAt: number): Promise<void> {
  if (!syncInFlight) {
    syncInFlight = runSync(pollStartedAt).finally(() => {
      syncInFlight = null;
    });
  }
  return syncInFlight;
}

async function runSync(pollStartedAt: number): Promise<void> {
  const epoch = storeEpoch;
  // The deadline lives here rather than in the API wrapper: at a 3 s cadence
  // an answer older than one tick has nothing left to reconcile, which is far
  // tighter than would be right for a one-off caller. A lost answer costs
  // nothing — the next request asks from the same revision.
  const delta = await withTimeout(
    getTransfersSince(backendSnapshot.epoch, backendSnapshot.revision),
    'get_transfers_since',
    4000,
  );
  if (epoch !== storeEpoch) return;
  const changed = applySnapshotDelta(backendSnapshot, delta);
  if (changed === undefined) return;
  publishResumableFailed(delta.resumable_failed ?? []);
  flushPendingTransfers();
  const now = Date.now();
  pruneRemovedUploads(now);
  pruneRemovedDownloads(now);
  const sticky = new Set<string>();
  const next = reconcileRows(publishedTransfers, backendSnapshot.rows, {
    changed,
    needsMerge: (row) => !reconciledRows.has(row),
    merge: (apiItem, eventItem) => {
      const merged = mergePolledRow(apiItem, eventItem, now, pollStartedAt);
      if (merged.sticky) sticky.add(apiItem.id);
      return merged.row;
    },
    fresh: snapCompletedDownload,
    // Upload/download rows removed within the last ~10 s. Without this, a
    // snapshot fetched just before a `transfer-complete` / optimistic cancel
    // would resurrect the just-vanished row for a poll cycle.
    suppressed: (id) => wasRecentlyRemoved(id, now) || wasRecentlyRemovedDownload(id, now),
    keepMissing: (row) => keepRowMissingFromBackend(row, now),
    resurfaced: resurfacedIds,
  });
  for (const id of missingFromApiSince.keys()) {
    if (backendSnapshot.rows.has(id)) missingFromApiSince.delete(id);
  }
  for (const row of next) {
    if (!sticky.has(row.id)) reconciledRows.add(row);
  }
  commitTransfers(next);
  if (delta.restored) transfersLoaded.set(true);
}

function publishResumableFailed(ids: string[]): void {
  const current = get(resumableFailedDownloads);
  if (ids.length === current.size && ids.every((id) => current.has(id))) return;
  resumableFailedDownloads.set(new Set(ids));
}

/**
 * Merge one backend row with the listed one. `sticky` marks a merge that
 * leaned on a time-limited preference for the event side, so the row is
 * merged again next tick even if the backend has nothing new for it.
 */
function mergePolledRow(
  apiItem: Transfer,
  eventItem: Transfer,
  now: number,
  pollStartedAt: number,
): { row: Transfer; sticky: boolean } {
  // This specific snapshot was already in flight when the row most recently
  // entered paused/stopped/insufficient — it necessarily predates that
  // transition, so it must not be allowed to downgrade the row back to
  // whatever it showed before. `isMoreAdvancedStatus` otherwise always defers
  // to the API for these reversible states, on the (usually correct, but not
  // here) assumption that the snapshot is at least as fresh as the event.
  const enteredReversibleAt = reversibleStateEnteredAt.get(apiItem.id);
  const snapshotPredatesReversibleEntry =
    enteredReversibleAt != null && enteredReversibleAt > pollStartedAt;
  // Symmetric leave protection: a resume event that landed after this poll
  // started must win over an API snapshot still showing
  // paused/stopped/insufficient.
  const leftReversibleAt = reversibleStateLeftAt.get(apiItem.id);
  const apiStillReversible =
    apiItem.status === 'paused' ||
    apiItem.status === 'stopped' ||
    apiItem.status === 'insufficient';
  const snapshotPredatesReversibleLeave =
    leftReversibleAt != null && leftReversibleAt > pollStartedAt && apiStillReversible;
  // A resumed Failed download: a snapshot fetched before the resume still
  // says `failed`, and would otherwise win over the listed `searching` row.
  const revived = revivedAt.get(apiItem.id);
  const snapshotPredatesRevive =
    revived != null && revived > pollStartedAt && apiItem.status === 'failed';
  if (revived != null && !snapshotPredatesRevive) revivedAt.delete(apiItem.id);
  const preferEvent =
    snapshotPredatesReversibleEntry ||
    snapshotPredatesReversibleLeave ||
    snapshotPredatesRevive ||
    isMoreAdvancedStatus(eventItem.status, apiItem.status);
  const status = preferEvent ? eventItem.status : apiItem.status;
  const apiActive = apiItem.active_sources ?? 0;
  const apiQueued = apiItem.queued_sources ?? 0;
  const eventActive = eventItem.active_sources ?? 0;
  const eventQueued = eventItem.queued_sources ?? 0;
  const preserveFreshEventCounts =
    apiActive + apiQueued === 0 &&
    eventActive + eventQueued > 0 &&
    now - (sourceCountsUpdatedAt.get(apiItem.id) ?? 0) < LIVE_SOURCE_EVENT_GRACE_MS;
  if (apiActive + apiQueued > 0) {
    sourceCountsUpdatedAt.set(apiItem.id, now);
  } else if (!preserveFreshEventCounts) {
    sourceCountsUpdatedAt.delete(apiItem.id);
  }
  const categorySet = categorySetAt.get(apiItem.id);
  const snapshotPredatesCategory = categorySet != null && categorySet > pollStartedAt;
  if (categorySet != null && !snapshotPredatesCategory) categorySetAt.delete(apiItem.id);
  const renamed = renamedAt.get(apiItem.id);
  const snapshotPredatesRename = renamed != null && renamed > pollStartedAt;
  if (renamed != null && !snapshotPredatesRename) renamedAt.delete(apiItem.id);
  const row = snapCompletedDownload({
    ...apiItem,
    file_name: snapshotPredatesRename ? eventItem.file_name : apiItem.file_name,
    category: snapshotPredatesCategory ? eventItem.category : apiItem.category,
    status,
    ...mergeProgressCounters(apiItem, eventItem),
    speed: mergeSpeed(status, apiItem.speed),
    ...mergeHealth(apiItem, eventItem),
    failure_reason: eventItem.failure_reason ?? apiItem.failure_reason,
    failure_code: eventItem.failure_code ?? apiItem.failure_code,
    failure_kind: eventItem.failure_kind ?? apiItem.failure_kind,
    failure_stage: eventItem.failure_stage ?? apiItem.failure_stage,
    sources: apiItem.sources ?? eventItem.sources ?? 0,
    active_sources:
      status === 'paused' || status === 'stopped'
        ? 0
        : preserveFreshEventCounts
          ? eventActive
          : apiActive,
    queued_sources:
      status === 'paused' || status === 'stopped'
        ? 0
        : preserveFreshEventCounts
          ? eventQueued
          : apiQueued,
  });
  return {
    row,
    sticky:
      snapshotPredatesReversibleEntry ||
      snapshotPredatesReversibleLeave ||
      preserveFreshEventCounts ||
      snapshotPredatesCategory ||
      snapshotPredatesRename,
  };
}

const MISSING_TERMINAL_STATUSES: ReadonlySet<Transfer['status']> = new Set<Transfer['status']>([
  'completed',
  'failed',
  'stopped',
]);

/** A listed row the backend does not report: keep it or let it go. */
function keepRowMissingFromBackend(t: Transfer, now: number): boolean {
  if (MISSING_TERMINAL_STATUSES.has(t.status)) {
    // A permanent drop, and the busiest one — every completed or failed
    // download eventually stops being reported. Clear the whole per-id
    // side-map set, not just the missing-timer, or the maps `forgetTransfer`
    // exists to bound leak on the common path.
    forgetTransfer(t.id);
    return false;
  }
  // Non-terminal row the backend doesn't include. Keep it briefly to absorb a
  // poll/event race, but drop it once the backend has consistently omitted it
  // for the grace window — otherwise an event-only row whose transfer the
  // backend dropped would linger forever as a stuck "active" zombie.
  const firstMissing = missingFromApiSince.get(t.id) ?? now;
  if (now - firstMissing <= ZOMBIE_GRACE_MS) {
    missingFromApiSince.set(t.id, firstMissing);
    return true;
  }
  // Dropping the row for good: this is the last pass that can see the id, so
  // the timer has to go here or it survives until `cleanupTransferStore`.
  forgetTransfer(t.id);
  return false;
}

/**
 * Drop every per-id bookkeeping entry for a transfer that has left the store.
 * Several of these maps are only ever pruned from inside a loop over the rows
 * still present, so a row removed by the UI (cancel, remove-from-list, clear
 * completed) left its entries stranded until shutdown.
 *
 * The `recentlyRemoved*` tombstones are deliberately NOT cleared here: they
 * exist precisely to outlive the row, so an already-in-flight poll can't
 * resurrect it. They expire on their own TTL.
 */
export function forgetTransfer(id: string) {
  pendingProgress.delete(id);
  reversibleStateEnteredAt.delete(id);
  reversibleStateLeftAt.delete(id);
  sourceCountsUpdatedAt.delete(id);
  categorySetAt.delete(id);
  renamedAt.delete(id);
  missingFromApiSince.delete(id);
  lastApiCompleted.delete(id);
  progressRewindHold.delete(id);
  announcedTerminal.delete(id);
  revivedAt.delete(id);
}

export function cleanupTransferStore() {
  storeEpoch++;
  for (const unlisten of unlisteners) unlisten();
  unlisteners = [];
  // Without this, a reinit's first poll tick (up to 3s later) would still
  // see the previous session's `lastEventUpdate` and could defer under the
  // `< 2000`ms freshness gate in `startTransferPoll`, delaying the first
  // reconcile after a fresh init for no reason.
  lastEventUpdate = 0;
  if (pollInterval !== null) {
    clearInterval(pollInterval);
    pollInterval = null;
    detachPollVisibilityListener();
  }
  pollConsumers = 0;
  pendingProgress.clear();
  recentlyRemovedUploads.clear();
  recentlyRemovedDownloads.clear();
  missingFromApiSince.clear();
  reversibleStateEnteredAt.clear();
  reversibleStateLeftAt.clear();
  sourceCountsUpdatedAt.clear();
  categorySetAt.clear();
  renamedAt.clear();
  lastApiCompleted.clear();
  progressRewindHold.clear();
  announcedTerminal.clear();
  revivedAt.clear();
  resumableFailedDownloads.set(new Set());
  effectiveUploadSpeed.set(null);
  // Cancel any flush queued for the next frame/tick so it can't run against a
  // store we've just reset (or a subsequently re-initialised one).
  cancelScheduledFlush();
  cancelOrphanRetry();
  pendingRowOps.clear();
  backendSnapshot = { epoch: null, revision: 0, rows: new Map() };
  reconciledRows = new WeakSet();
  resurfacedIds.clear();
  syncInFlight = null;
  initialized = false;
  transfers.set([]);
  transfersLoaded.set(false);
}

let pollPumpOnNextVisible = false;
let pollVisibilityListenerAttached = false;
function onPollVisibilityChange() {
  if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
    pollPumpOnNextVisible = true;
  }
}
function attachPollVisibilityListener() {
  if (pollVisibilityListenerAttached || typeof document === 'undefined') return;
  document.addEventListener('visibilitychange', onPollVisibilityChange);
  pollVisibilityListenerAttached = true;
}
function detachPollVisibilityListener() {
  if (!pollVisibilityListenerAttached || typeof document === 'undefined') return;
  document.removeEventListener('visibilitychange', onPollVisibilityChange);
  pollVisibilityListenerAttached = false;
  pollPumpOnNextVisible = false;
}

let lastEventUpdate = 0;

// Only *status / membership* events (started, complete, failed, status) bump
// this. The reconciling poll defers for a short window after one of these so
// it doesn't immediately re-fetch state the event just delivered.
//
// Crucially, high-frequency *sub-row* events (progress, speed-decay, sources,
// source-detail, health) must NOT bump it: `transfer-progress` alone fires
// many times per second per active download, so if it counted here a single
// busy transfer would keep `lastEventUpdate` perpetually fresh and starve the
// poll for *every* row — meaning any status change that lacks its own event
// (or whose event was missed) would stay stuck on screen until all transfers
// went quiet. Letting only true status transitions defer the poll keeps the
// 3 s reconcile alive during active downloading.
function markEventUpdate() {
  lastEventUpdate = Date.now();
}

export function startTransferPoll() {
  pollConsumers += 1;
  if (pollInterval !== null) {
    return () => {
      pollConsumers = Math.max(0, pollConsumers - 1);
      if (pollConsumers === 0 && pollInterval !== null) {
        clearInterval(pollInterval);
        pollInterval = null;
        detachPollVisibilityListener();
      }
    };
  }

  attachPollVisibilityListener();

  const poll = async () => {
    if (syncInFlight) return;
    // Skip the IPC entirely when the window is hidden. Every tick here
    // costs a Rust-side `list_transfers()` + the full merge-and-broadcast
    // below; while the tab is in the background there's no subscriber
    // worth the wake-up, and the event-driven path keeps the store warm
    // enough that the first poll after we regain visibility catches up.
    // `pollPumpOnNextVisible` is flipped by the visibilitychange handler
    // so the first tick after we regain focus always reconciles, even if
    // the event-freshness gate below would normally skip.
    if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
      return;
    }
    // Defer only briefly after a real status/membership event (which already
    // delivered the change) to avoid a redundant immediate re-fetch. Progress
    // and other sub-row events no longer bump `lastEventUpdate` (see
    // markEventUpdate), so an actively transferring download can't keep this
    // gate shut — the poll still reconciles status every ~3 s.
    if (!pollPumpOnNextVisible && Date.now() - lastEventUpdate < 2000) return;
    pollPumpOnNextVisible = false;
    try {
      // Captured before the IPC call so the merge can tell whether THIS
      // poll's snapshot was already in flight when a pause/stop/insufficient
      // transition landed (see `reversibleStateEnteredAt`), not just whether
      // the poll resolved before or after — it always resolves after.
      const started = performance.now();
      noteUiActivity('transfers refresh');
      await syncFromBackend(Date.now());
      const took = performance.now() - started;
      if (took >= 500) noteUiActivity(`transfers refresh took ${Math.round(took)} ms`);
    } catch {
      // Ignore timeouts and errors
    }
  };

  poll();
  pollInterval = setInterval(poll, 3000);

  return () => {
    pollConsumers = Math.max(0, pollConsumers - 1);
    if (pollConsumers === 0 && pollInterval !== null) {
      clearInterval(pollInterval);
      pollInterval = null;
      detachPollVisibilityListener();
    }
  };
}
