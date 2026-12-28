import { invoke } from '@tauri-apps/api/core';
import { withTimeout } from '$lib/utils';
import { takeBackPendingCancels } from '$lib/stores/pendingCancels';
import * as m from '$lib/paraglide/messages';
import type {
  Transfer,
  SourceInfo,
  StartDownloadResponse,
  UploadQueueClient,
  KnownClientCounts,
  KnownClientsSnapshot,
  DownloadFileDetails,
} from '$lib/types';

/** Normalize a trusted AICH pin while rejecting malformed non-empty values. */
export function validatedExpectedAich(
  value: string | null | undefined,
): string | null {
  const trimmed = value?.trim().toLowerCase() ?? '';
  if (!trimmed) return null;
  if (trimmed.length !== 40 || !/^[0-9a-f]+$/.test(trimmed)) {
    // Never silently downgrade a caller-supplied integrity pin to an
    // unpinned download. Rust performs the same validation at the IPC
    // boundary; failing here gives the renderer an immediate localized error.
    throw new Error(m.error_transfers_invalid_expected_aich());
  }
  return trimmed;
}

export async function startDownload(
  fileHash: string,
  fileName: string,
  fileSize: number,
  peerIp: string,
  peerPort: number,
  /**
   * Optional list of additional candidate sources known up-front
   * (e.g. the rest of `result.source_addresses` from a search hit
   * beyond the primary peer). Each entry must be an "ip:port"
   * string; placeholders like "0.0.0.0:0" or "local" are dropped
   * server-side. The network task runs IP-filter / ban / dedup
   * validation before seeding, and falls back to its normal KAD +
   * server source discovery whether or not extras are provided.
   */
  extraSources?: string[],
  /** Optional Ember content BLAKE3 hex for download completion verify. */
  emberFileHash?: string,
  expectedAich?: string,
  /**
   * Set when this download was started from a friend's browse listing
   * (their Ember hash, 32-char hex). Lets the backend register the
   * primary seed into its source manager with identity up front, so a
   * friend download that never completes a single handshake before both
   * peers restart can still be relocated once rendezvous finds the
   * friend again.
   */
  friendEmberHash?: string,
  /** The `s=` HTTP/HTTPS mirrors of the ed2k link this came from. */
  webSources?: string[],
  /** Started from a search result, so public whatever a friend marks it. */
  foundPublicly?: boolean,
): Promise<StartDownloadResponse> {
  // A source address identifies a peer, not the file. Never let a source-bearing
  // result bypass the mandatory content hash used to identify and verify it.
  if (!fileHash?.trim()) {
    throw new Error(m.error_transfers_invalid_file_hash());
  }
  await takeBackPendingCancels([fileHash]);
  return invoke('start_download', {
    fileHash,
    fileName,
    fileSize,
    peerIp,
    peerPort,
    extraSources: extraSources ?? null,
    emberFileHash: emberFileHash?.trim() ? emberFileHash.trim() : null,
    expectedAich: validatedExpectedAich(expectedAich),
    friendEmberHash: friendEmberHash ?? null,
    webSources: webSources?.length ? webSources : null,
    foundPublicly: foundPublicly ?? false,
  });
}

export async function takePendingDownloadOverflowNotice(): Promise<number> {
  return invoke('take_pending_download_overflow_notice');
}

// The three row actions the transfers footer latches `selectedActionBusy` on
// while they run: without a deadline a wedged command leaves Pause / Resume /
// Stop disabled for the rest of the session. Each takes the transfer-manager
// write lock, persists a status, then hands the network task a command through
// `bounded_send` — which is itself capped at 10 s, so the deadline here has to
// clear that for the backend's own coded error to win when the channel is the
// thing that's blocked. `withTimeout`'s 20 s default does. The command is not
// cancelled by the rejection, so a late success still shows up in the next
// 3 s transfer poll.
export async function pauseTransfer(transferId: string): Promise<void> {
  return withTimeout(invoke<void>('pause_transfer', { transferId }), 'pause_transfer');
}

export async function stopTransfer(transferId: string): Promise<void> {
  return withTimeout(invoke<void>('stop_transfer', { transferId }), 'stop_transfer');
}

export async function resumeTransfer(transferId: string): Promise<void> {
  return withTimeout(invoke<void>('resume_transfer', { transferId }), 'resume_transfer');
}

export async function removeTransfer(transferId: string): Promise<void> {
  return invoke('remove_transfer', { transferId });
}

/** What `deleteFinishedDownloads` did: the rows taken off the list (file
 *  deleted, or already gone) and a coded error for each file that was kept. */
export interface FinishedDeleteReport {
  removed: string[];
  failed: string[];
}

/** Cancel finished downloads: delete each one's file (to the Recycle Bin, or
 *  permanently when Settings says so) and take it off the list. */
export async function deleteFinishedDownloads(transferIds: string[]): Promise<FinishedDeleteReport> {
  const report: FinishedDeleteReport = { removed: [], failed: [] };
  for (let i = 0; i < transferIds.length; i += MAX_BATCH_TRANSFER_IDS) {
    const chunk = transferIds.slice(i, i + MAX_BATCH_TRANSFER_IDS);
    let part: FinishedDeleteReport;
    try {
      part = await invoke<FinishedDeleteReport>('delete_finished_downloads', { transferIds: chunk });
    } catch (e: unknown) {
      if (i === 0) throw e;
      // What earlier chunks deleted is gone and has to be shown as such.
      report.failed.push(typeof e === 'string' ? e : String(e));
      break;
    }
    report.removed.push(...part.removed);
    report.failed.push(...part.failed);
    // It stopped part way: the user chose to keep a file the Recycle Bin
    // would not take, which answers for the rest too.
    if (part.removed.length + part.failed.length < chunk.length) break;
  }
  return report;
}

export async function getTransfers(): Promise<Transfer[]> {
  return invoke('get_transfers');
}

/** `TransferDelta` in `sharing/manager.rs`. */
export interface TransferDelta {
  epoch: number;
  revision: number;
  /** `transfers` is every row; replace rather than merge. */
  full: boolean;
  transfers: Transfer[];
  removed: string[];
  /** The downloads the last session left unfinished are back in the list. */
  restored: boolean;
  /** Every Failed download whose progress is kept, so Resume can continue it.
   *  Complete on every answer, delta or not. */
  resumable_failed?: string[];
}

/** Rows changed since `since` of `epoch`. Pass `null`/`0` for a full snapshot. */
export async function getTransfersSince(
  epoch: number | null,
  since: number,
): Promise<TransferDelta> {
  return invoke('get_transfers_since', { epoch, since });
}

/** Snapshot of peers waiting in our upload queue (transfers/uploads pane,
 *  "Queued" tab). Polled on demand while the tab is visible. */
export async function getUploadQueue(): Promise<UploadQueueClient[]> {
  // Polled every 3 s while the tab is open, so it needs a deadline or a wedged
  // backend leaves the caller's in-flight guard latched forever. Reads an
  // in-memory queue snapshot; 8 s is generous.
  return withTimeout(invoke<UploadQueueClient[]>('get_upload_queue'), 'get_upload_queue', 8_000);
}

/** Chunk map and part counters for one download, for the File Details window.
 *  Read when the window opens and while it stays open, never on the transfers
 *  poll — a per-part bitmap on every tick would be paid for by every user who
 *  never opens it. */
export async function getDownloadFileDetails(
  transferId: string,
): Promise<DownloadFileDetails> {
  // Bounded for the same reason the queue snapshot is: the window refreshes on
  // a timer, so a wedged backend must not latch the caller's in-flight guard.
  return withTimeout(
    invoke<DownloadFileDetails>('get_download_file_details', { transferId }),
    'get_download_file_details',
    8_000,
  );
}

/** Snapshot of every persistent SecIdent credit record (transfers bottom
 *  pane, Known ED2K Peers / Known Ember Peers tabs). Lifetime view
 *  independent of which peers are connected right now. Each tab is trimmed
 *  to its most recently seen peers; `counts` says how many the ledger holds. */
export async function getKnownClients(): Promise<KnownClientsSnapshot> {
  // Also polled (8 s). Reads the persistent credit store, so allow more room
  // than the queue snapshot above.
  return withTimeout(invoke<KnownClientsSnapshot>('get_known_clients'), 'get_known_clients', 15_000);
}

/** Just the row counts the tab labels carry.
 *
 *  Polled on whichever bottom tab is showing, so that the counts keep moving
 *  without the user visiting the tab. `getKnownClients` cannot be used for
 *  that: it joins a database read and resolves an ident state, credit ratio
 *  and country per record, none of which the labels need. */
export async function getKnownClientCounts(): Promise<KnownClientCounts> {
  return withTimeout(
    invoke<KnownClientCounts>('get_known_client_counts'),
    'get_known_client_counts',
    8_000,
  );
}

/** Clear finished downloads from the list: all of them, or only `transferIds`.
 *  Returns how many went. */
export async function clearCompleted(transferIds?: string[]): Promise<number> {
  if (!transferIds) return invoke('clear_completed');
  let cleared = 0;
  for (let i = 0; i < transferIds.length; i += MAX_BATCH_TRANSFER_IDS) {
    cleared += await invoke<number>('clear_completed', {
      transferIds: transferIds.slice(i, i + MAX_BATCH_TRANSFER_IDS),
    });
  }
  return cleared;
}

/** Ids of the downloads waiting in the download queue, front first. */
export async function getDownloadQueueIds(): Promise<string[]> {
  return invoke('get_download_queue_ids');
}

/** Move queued downloads to the front or back of the download queue.
 *  Returns how many were waiting there; a running one is not. */
export async function moveTransfersInQueue(transferIds: string[], toFront: boolean): Promise<number> {
  let moved = 0;
  // To the front last chunk first, so earlier chunks end up ahead of later ones.
  const chunks: string[][] = [];
  for (let i = 0; i < transferIds.length; i += MAX_BATCH_TRANSFER_IDS) {
    chunks.push(transferIds.slice(i, i + MAX_BATCH_TRANSFER_IDS));
  }
  for (const chunk of toFront ? chunks.reverse() : chunks) {
    moved += await invoke<number>('move_transfers_in_queue', { transferIds: chunk, toFront });
  }
  return moved;
}

export async function setTransferPriority(transferId: string, priority: 'verylow' | 'low' | 'normal' | 'high' | 'release' | 'auto'): Promise<void> {
  return invoke('set_transfer_priority', { transferId, priority });
}

/** What changing downloads' category did: a finished download's file moves to
 *  the new category's folder; one still downloading lands there when it
 *  finishes. */
export interface CategoryChanges {
  /** The downloads whose category was changed. */
  changed: string[];
  /** Why the rest were not (a coded error), when saving stopped part way. */
  error: string | null;
  /** Finished downloads whose file was moved. */
  moved: number;
  /** The folder below Downloads they all went to, `/`-separated, when it is
   *  one: below the category's own when they came from a collection. */
  moved_into: string | null;
  /** A coded error for each finished download whose file stayed where it
   *  was; its category is changed regardless. */
  move_failed: string[];
  /** Coded errors about the moves as a whole rather than any one download:
   *  the partly shared folders' lists could not follow the files that moved. */
  move_warnings: string[];
}

/** One call for a whole selection. `moveFinished: false` relabels finished
 *  downloads and leaves their files where they are, as removing a category
 *  does. */
export async function setTransfersCategory(
  transferIds: string[],
  category: string,
  moveFinished = true,
): Promise<CategoryChanges> {
  const all: CategoryChanges = {
    changed: [], error: null, moved: 0, moved_into: null, move_failed: [], move_warnings: [],
  };
  let oneFolder = true;
  for (let i = 0; i < transferIds.length; i += MAX_BATCH_TRANSFER_IDS) {
    let part: CategoryChanges;
    try {
      part = await invoke<CategoryChanges>('set_transfers_category', {
        transferIds: transferIds.slice(i, i + MAX_BATCH_TRANSFER_IDS),
        category,
        moveFinished,
      });
    } catch (e: unknown) {
      if (i === 0) throw e;
      all.error = typeof e === 'string' ? e : String(e);
      break;
    }
    all.changed.push(...part.changed);
    all.move_failed.push(...part.move_failed);
    all.move_warnings.push(...part.move_warnings);
    if (part.moved > 0) {
      if (all.moved > 0 && all.moved_into !== part.moved_into) oneFolder = false;
      all.moved_into = oneFolder ? part.moved_into : null;
      all.moved += part.moved;
    }
    if (part.error) {
      all.error = part.error;
      break;
    }
  }
  return all;
}

/** Rename a download while it is still in progress. Returns the sanitized name. */
export async function renameTransfer(transferId: string, fileName: string): Promise<string> {
  return invoke('rename_transfer', { transferId, fileName });
}

/** What adding web mirrors by hand did. */
export interface AddedWebSources {
  /** Mirrors the download did not have, now in use. */
  added: number;
  /** Mirrors it already had. */
  already: number;
  /** Valid mirrors left out because the download keeps no more. */
  over_limit: number;
  /** Lines that can never be a mirror, shortened. */
  refused: string[];
}

/** Add web mirrors (one per entry) to a download still in progress. */
export async function addTransferWebSources(transferId: string, urls: string[]): Promise<AddedWebSources> {
  return invoke('add_transfer_web_sources', { transferId, urls });
}

export async function setPreviewPriority(transferId: string, enabled: boolean): Promise<void> {
  return invoke('set_preview_priority', { transferId, enabled });
}

/** `MAX_BATCH_TRANSFER_IDS` in `commands/transfers.rs`: a larger request is
 *  refused outright with `transfers_batch_too_large`. */
const MAX_BATCH_TRANSFER_IDS = 500;

/** Send `transferIds` through a batch command in backend-sized chunks, in
 *  order, stopping at the first chunk that fails. */
async function invokeChunked(command: string, transferIds: string[], extra: Record<string, unknown> = {}): Promise<void> {
  for (let i = 0; i < transferIds.length; i += MAX_BATCH_TRANSFER_IDS) {
    await invoke<void>(command, { ...extra, transferIds: transferIds.slice(i, i + MAX_BATCH_TRANSFER_IDS) });
  }
}

/** `hold` keeps the freed download slots empty instead of starting queued
 *  rows in them: the pause before a cancel the user can still undo. */
export async function pauseTransfersBatch(transferIds: string[], options: { hold?: boolean } = {}): Promise<void> {
  return invokeChunked('pause_transfers_batch', transferIds, options.hold ? { hold: true } : {});
}

export async function resumeTransfersBatch(transferIds: string[]): Promise<void> {
  return invokeChunked('resume_transfers_batch', transferIds);
}

export async function stopTransfersBatch(transferIds: string[]): Promise<void> {
  return invokeChunked('stop_transfers_batch', transferIds);
}

export async function cancelTransfersBatch(transferIds: string[]): Promise<void> {
  return invokeChunked('cancel_transfers_batch', transferIds);
}

export async function getTransferSources(transferId: string): Promise<SourceInfo[]> {
  // Gates the source drawer's spinner, so a hang here is a spinner that never
  // clears. Clones an in-memory row list behind the transfer-manager read
  // lock; 8 s as for `get_upload_queue`.
  return withTimeout(
    invoke<SourceInfo[]>('get_transfer_sources', { transferId }),
    'get_transfer_sources',
    8_000,
  );
}

/** An eD2K peer to browse, from a download's sources drawer or from Uploads,
 *  Upload Queue, or Known Clients. */
export interface BrowseSourceTarget {
  /** The download row this source came from, when opened from the sources drawer. */
  transferId?: string;
  ip: string;
  port: number;
  /** 32-char hex eD2K user hash, when the row knows it. */
  userHash?: string;
  /** The row waits for the peer to call back, so it must not be dialed. */
  awaitingCallback: boolean;
  /** What the dialog calls the peer. */
  name: string;
}

/** Ask an eD2K peer for its shared files (eMule's "View Files"). The
 *  list arrives as `source-browse:result` or `source-browse:error`. */
export async function browseSource(target: BrowseSourceTarget, requestId: string): Promise<void> {
  return invoke('browse_source', {
    transferId: target.transferId ?? null,
    ip: target.ip,
    port: target.port,
    userHash: target.userHash ?? null,
    awaitingCallback: target.awaitingCallback,
    requestId,
  });
}

export async function cancelBrowseSource(requestId: string): Promise<void> {
  return invoke('cancel_browse_source', { requestId });
}

export async function openFile(transferId: string): Promise<void> {
  return invoke('open_file', { transferId });
}

export async function openTransferFileLocation(transferId: string): Promise<void> {
  return invoke('open_transfer_file_location', { transferId });
}

/** Open the Downloads directory itself, for the downloads-pane background menu.
 *  Unlike `openTransferFileLocation` this needs no transfer, so it still works
 *  when the list is empty. */
export async function openDownloadsFolder(): Promise<void> {
  return invoke('open_downloads_folder');
}

export async function recoverArchive(transferId: string): Promise<string> {
  return invoke('recover_archive', { transferId });
}
