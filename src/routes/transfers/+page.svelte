<script lang="ts">
  import ProgressBar from '$lib/components/ProgressBar.svelte';
  import PartsBar from '$lib/components/PartsBar.svelte';
  import FileTypeIcon from '$lib/components/FileTypeIcon.svelte';
  import { extensionFromPath, fileTypeKey } from '$lib/fileTypes';
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import AddLinksDialog from '$lib/components/AddLinksDialog.svelte';
  import { addLinksRequested, MAX_LINKS_TEXT_BYTES } from '$lib/clipboardWatch';
  import CategoriesDialog from '$lib/components/CategoriesDialog.svelte';
  import BrowseFriendDialog from '$lib/components/BrowseFriendDialog.svelte';
  import { categoryDestinationLabel, categorySubdir, finishedFolders } from '$lib/categoryFolders';
  import {
    addUserCategory, countDownloadCategories, countUncategorizedDownloads, isCategoryTaken, removeUserCategory, setCategoryFolder, setCategorySharing,
  } from '$lib/categorySettings';
  import { transfers, transfersLoaded, forgetTransfer, markDownloadRemoved, clearDownloadRemoved, holdDownloadRemoved, setLocalCategory, setLocalFileName, IDLE_STATUSES, effectiveUploadSpeed, resumableFailedDownloads, splitConfirmedCancel, hiddenColumnsToSave } from '$lib/stores/transfers';
  import { removeToast, setToastMessage, toastsFor } from '$lib/stores/toast';
  const { addActionToast, toastError, toastSuccess, toastWarning } = toastsFor('downloads');
  import { holdPendingCancel, releasePendingCancel } from '$lib/stores/pendingCancels';
  import { completedFirst as completedFirstPref, revealDownloadRequested } from '$lib/stores/transfersView';
  import { finishAction, setFinishAction, type FinishAction } from '$lib/stores/finishAction';
  import { networkStats, relatedSearchSupported, serverStatus } from '$lib/stores/network';
  import {
    pauseTransfer, stopTransfer, resumeTransfer, removeTransfer, deleteFinishedDownloads,
    clearCompleted, moveTransfersInQueue, getDownloadQueueIds, setTransferPriority, setTransfersCategory, renameTransfer, setPreviewPriority, addTransferWebSources,
    pauseTransfersBatch, resumeTransfersBatch, stopTransfersBatch, cancelTransfersBatch, getTransfers,
    getTransferSources, openFile, openTransferFileLocation, openDownloadsFolder, recoverArchive, startDownload,
    getUploadQueue, getKnownClients, getKnownClientCounts, getDownloadFileDetails,
    type BrowseSourceTarget,
  } from '$lib/api/transfers';
  import { applyCategorySharing, batchUnshare, libraryHasHashes, libraryShareStates, shareLibraryFiles } from '$lib/api/sharing';
  import { distinctLinks, findSources, parseEd2kLinks, formatEd2kLink, formatEd2kLinks } from '$lib/api/search';
  import { startRelatedSearch } from '$lib/relatedSearch';
  import { previewFile } from '$lib/api/preview';
  import { isServer } from '$lib/runtime';
  import { binIsRecycleBin } from '$lib/platform';
  import { saveToThisComputer } from '$lib/runtime/web/files';
  import { addFriend, getFriends, type FriendInfo } from '$lib/api/friends';
  import { beginFriendsListFetch, commitFriendsList, friendsList } from '$lib/stores/friends';
  import { banPeer, getBannedPeers, unbanPeer } from '$lib/api/kad';
  import { getPeerReputationBatch, labelForReputation, type PeerReputationInfo } from '$lib/api/reputation';
  import {
    formatSize, formatLiveSpeed, formatDate, formatDateWithYear, formatDurationSecs,
    formatRemaining, formatRelativeTime, formatNumber, formatDecimal, compareFileNames,
    copyToClipboard, readFromClipboard,
  } from '$lib/utils';
  import { onMount, onDestroy, tick, untrack } from 'svelte';
  import { listen } from '@tauri-apps/api/event';
  import { fade } from 'svelte/transition';
  import type { UnlistenFn } from '@tauri-apps/api/event';
  import type {
    Transfer, SourceInfo, UploadQueueClient, KnownClient, KnownClientCounts, DownloadFileDetails,
  } from '$lib/types';
  import { inertBackground, inertDuringOutro, menuKeydown, swallowKeyboardContextMenu, trapTabKey } from '$lib/a11y';
  import { menuKeyDownloadId } from '$lib/transfersMenuKey';
  import { scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { ctxMenuPosition, ctxSubmenuPlacement, resolveSubmenuPlacement } from '$lib/actions/ctxMenu';
  import { hoverSubmenus } from '$lib/hoverSubmenus';
  import { appSettings } from '$lib/stores/settings';
  import { openWebService } from '$lib/api/settings';
  import { serviceAvailableFor } from '$lib/webServices';
  import { mapSettledWithLimit } from '$lib/concurrency';
  import * as m from '$lib/paraglide/messages';
  import { plural } from '$lib/plural';
  import { BUILTIN_DOWNLOAD_CATEGORIES, UNCATEGORIZED_FILTER, downloadCategoryLabel, inCategoryFilter } from '$lib/downloadCategories';
  import {
    codedErrorOf,
    translateError,
    transferFailureKindText,
    transferFailureReasonText,
    transferFailureStageText,
    transferHealthReasonText,
  } from '$lib/i18n';
  import { isEmberBlake3Mismatch } from '$lib/emberIntegrity';
  import { uploadCapInForce, uploadScaleFactor, uploadSumBound } from '$lib/uploadSpeed';
  import { computeSegmentWindow, segmentRowOffset } from '$lib/segmentWindow';
  import { createSortMemo, sortWithMemo } from '$lib/sortMemo';
  import { downloadCoverageComplete, downloadStatusRank } from '$lib/downloadStatus';
  import { countPartBits, partsPercent } from '$lib/partBits';
  import { adoptRowHeight } from '$lib/rowWindow';
  import { passiveScroll } from '$lib/actions/passiveScroll';
  import { MQ_MAX_LG } from '$lib/layoutBreakpoints';
  import IconX from '$lib/components/IconX.svelte';
  import DialogIcon from '$lib/components/DialogIcon.svelte';
  import DialogCardTitle from '$lib/components/DialogCardTitle.svelte';
  import { TableWindow } from '$lib/tableWindow.svelte';
  import { isShortcutLetter } from '$lib/shortcutKey';

  function countryFlagSrc(code: string | undefined): string | null {
    if (!code || code.length !== 2) return null;
    // L9: only a-z codes map to /flags/*.svg; anything else is bogus
    // (e.g. backend sending "??" or a numeric code). Guard upfront so we
    // don't emit a broken <img> that causes an on-screen alt-text flash.
    const lower = code.toLowerCase();
    if (!/^[a-z]{2}$/.test(lower)) return null;
    return `/flags/${lower}.svg`;
  }

  /** Order two ISO country codes, unknown last on an ascending sort.
   *
   *  Shared by all four tables that carry the column, because the same header
   *  under the same click has to mean the same thing on each of them. A blank
   *  is not an edge case here — LAN and private ranges never resolve — and
   *  plain `localeCompare` would open an ascending sort with a block of empty
   *  flag cells on some tabs and bury them on others. Returns +1 for a blank
   *  so the caller's `* dir` flip lands it at the end ascending, matching
   *  `cmpStr` in the Known Peers and queue comparators. */
  function cmpCountry(a: string | null | undefined, b: string | null | undefined): number {
    const ax = (a ?? '').toLowerCase();
    const bx = (b ?? '').toLowerCase();
    if (ax === bx) return 0;
    if (!ax) return 1;
    if (!bx) return -1;
    return ax < bx ? -1 : 1;
  }

  /** Order two source origins, unknown last on an ascending sort.
   *
   *  Compares the rendered labels, not the wire values, so the rows group the
   *  way the column reads in whatever locale is active. Same blank-last rule as
   *  `cmpCountry`. An absent origin is rare after a recorded discovery, so
   *  it belongs at the end rather than heading the list. */
  function cmpOrigin(a: SourceInfo['origin'], b: SourceInfo['origin']): number {
    if (a === b) return 0;
    if (!a) return 1;
    if (!b) return -1;
    return sortCollator.compare(sourceOriginLabel(a), sourceOriginLabel(b));
  }

  let sourceUnlisten: UnlistenFn | null = null;
  let browseDeniedUnlisten: UnlistenFn | null = null;
  let searchUnlisten: UnlistenFn | null = null;
  let showAdvancedDlCols = $state(true);

  type TableKey = 'downloads' | 'uploads' | 'queue' | 'known' | 'clients';
  // Columns expose `label` as a getter so the value is re-evaluated on each
  // locale switch without forcing every consumer to call a function.
  type TransferColumn<TSort extends string = string> = {
    key: string;
    readonly label: string;
    width: number;
    minWidth: number;
    className: string;
    sortField?: TSort;
    /** Off until the user enables it from the column menu. For columns that
     *  are useful to have but misleading in the default layout. */
    defaultHidden?: boolean;
    /** Header tooltip, for a column whose meaning is not self-evident. */
    readonly title?: string;
  };
  /** A column in a table where *every* column sorts, so the compiler holds the
   *  invariant instead of a comment.
   *
   *  `sortField` has to stay optional on `TransferColumn` — Uploading, Known
   *  Peers and Download Clients each carry columns that genuinely cannot sort
   *  (a progress bar, a name that is identical on every row). But a header only
   *  becomes clickable, focusable and arrow-bearing when it is set, and the
   *  click handler early-returns without it, so on a table where all of them
   *  should sort, a missing one is silently inert and nothing in the type system
   *  says so. Demanding it here is what makes that a build error. */
  type SortableColumn<TSort extends string> = TransferColumn<TSort> & {
    sortField: TSort;
  };

  const DOWNLOAD_COLUMNS: TransferColumn<DlSortField>[] = [
    { key: 'file_name', get label() { return m.transfers_col_file_name(); }, width: 260, minWidth: 140, className: 'col-dl-name', sortField: 'file_name' },
    { key: 'total_size', get label() { return m.transfers_col_size(); }, width: 65, minWidth: 56, className: 'col-dl-size', sortField: 'total_size' },
    // Two different numbers, as in eMule: Transferred is cumulative wire bytes
    // (GetTransferred) and Completed is what is on disk (GetCompletedSize), so
    // re-fetching a corrupt part moves the first and not the second. Both carry
    // a hint, because a Transferred above the file size looks like a bug
    // otherwise.
    { key: 'transferred', get label() { return m.transfers_col_transferred(); }, get title() { return m.transfers_col_transferred_download_hint(); }, width: 65, minWidth: 56, className: 'col-dl-size', sortField: 'transferred' },
    { key: 'completed_size', get label() { return m.transfers_col_completed(); }, get title() { return m.transfers_col_completed_hint(); }, width: 65, minWidth: 56, className: 'col-dl-size', sortField: 'completed_size' },
    { key: 'speed', get label() { return m.transfers_col_speed(); }, width: 65, minWidth: 56, className: 'col-dl-speed', sortField: 'speed' },
    { key: 'progress', get label() { return m.transfers_col_progress(); }, width: 170, minWidth: 96, className: 'col-dl-progress', sortField: 'progress' },
    { key: 'sources', get label() { return m.transfers_col_sources(); }, width: 60, minWidth: 56, className: 'col-dl-sources', sortField: 'sources' },
    { key: 'priority', get label() { return m.transfers_col_priority(); }, width: 60, minWidth: 60, className: 'col-dl-prio', sortField: 'priority' },
    { key: 'status', get label() { return m.transfers_col_status(); }, width: 100, minWidth: 80, className: 'col-dl-status', sortField: 'status' },
    { key: 'remaining', get label() { return m.transfers_col_remaining(); }, width: 110, minWidth: 88, className: 'col-dl-remain', sortField: 'remaining' },
    { key: 'last_seen_complete', get label() { return m.transfers_col_last_seen_complete(); }, width: 150, minWidth: 110, className: 'col-dl-lastseen', sortField: 'last_seen_complete' },
    { key: 'last_received', get label() { return m.transfers_col_last_reception(); }, width: 120, minWidth: 100, className: 'col-dl-lastrx', sortField: 'last_received' },
    { key: 'category', get label() { return m.transfers_col_category(); }, width: 100, minWidth: 88, className: 'col-dl-cat', sortField: 'category' },
    { key: 'started_at', get label() { return m.transfers_col_added_on(); }, width: 120, minWidth: 96, className: 'col-dl-date', sortField: 'started_at' },
  ];
  const DOWNLOAD_COMPACT_COLUMN_KEYS = new Set([
    'file_name',
    'total_size',
    'transferred',
    'completed_size',
    'speed',
    'progress',
    'sources',
    'priority',
    'status',
    'remaining',
  ]);
  const DOWNLOAD_ADVANCED_COLUMN_KEYS = DOWNLOAD_COLUMNS
    .filter((column) => !DOWNLOAD_COMPACT_COLUMN_KEYS.has(column.key))
    .map((column) => column.key);
  const UPLOAD_COLUMNS: TransferColumn<UlSortField>[] = [
    { key: 'country', get label() { return m.transfers_col_country(); }, width: 88, minWidth: 72, className: 'col-ul-flag', sortField: 'country' },
    { key: 'peer_name', get label() { return m.transfers_col_user_name(); }, width: 150, minWidth: 120, className: 'col-ul-client', sortField: 'peer_name' },
    { key: 'file_name', get label() { return m.transfers_col_file(); }, width: 220, minWidth: 140, className: 'col-ul-name', sortField: 'file_name' },
    { key: 'client_software', get label() { return m.transfers_col_software(); }, width: 100, minWidth: 80, className: 'col-ul-sw', sortField: 'client_software' },
    { key: 'speed', get label() { return m.transfers_col_speed(); }, width: 70, minWidth: 56, className: 'col-ul-speed', sortField: 'speed' },
    { key: 'transferred', get label() { return m.transfers_col_sent_session(); }, get title() { return m.transfers_col_transferred_upload_hint(); }, width: 80, minWidth: 56, className: 'col-ul-size', sortField: 'transferred' },
    // Hidden by default. This is session wire bytes measured against the file
    // size, and re-requests make the former legitimately exceed the latter, so
    // side by side the pair reads like a bug. eMule's upload list has no size
    // column at all for the same reason; still available from the column menu.
    { key: 'total_size', get label() { return m.transfers_col_size(); }, width: 70, minWidth: 56, className: 'col-ul-total', defaultHidden: true },
    { key: 'waited', get label() { return m.transfers_col_wait_time(); }, width: 80, minWidth: 72, className: 'col-ul-wait', sortField: 'waited' },
    { key: 'upload_time', get label() { return m.transfers_col_upload_time(); }, width: 80, minWidth: 72, className: 'col-ul-uptime', sortField: 'upload_time' },
    { key: 'status', get label() { return m.transfers_col_status(); }, width: 100, minWidth: 84, className: 'col-ul-status', sortField: 'status', defaultHidden: true },
    { key: 'up_status', get label() { return m.transfers_col_up_status(); }, width: 170, minWidth: 120, className: 'col-ul-bar' },
  ];
  // QUEUE_COLUMNS schema is for `UploadQueueClient` rows (the real
  // upload-server queue snapshot), NOT the legacy `Transfer` rows it
  // used to render. Storage keys were bumped to `QueueListCtrlV2` so any
  // user with persisted column widths from the old "On Queue" placeholder
  // tab gets defaults instead of a stale layout that doesn't match the
  // new column set.
  // `SortableColumn`, not `TransferColumn`: every queue column sorts, and that
  // type is what makes a forgotten `sortField` fail the build rather than ship
  // an inert header.
  const QUEUE_COLUMNS: SortableColumn<QuSortField>[] = [
    { key: 'country', get label() { return m.transfers_col_country(); }, width: 88, minWidth: 72, className: 'col-q-flag', sortField: 'country' },
    // Nickname and Software sit beside the User ID here for the same reason
    // they do on the Uploading tab: the hash identifies the row, the name is
    // what the person reading it recognises. The queue snapshot carries both
    // now — before, this tab could only offer the truncated hash.
    { key: 'peer_name', get label() { return m.transfers_col_user_name(); }, width: 150, minWidth: 120, className: 'col-q-nick', sortField: 'peer_name' },
    { key: 'user_name', get label() { return m.transfers_col_user_id(); }, width: 150, minWidth: 120, className: 'col-q-client', sortField: 'user_name' },
    { key: 'client_software', get label() { return m.transfers_col_software(); }, width: 110, minWidth: 80, className: 'col-q-sw', sortField: 'client_software' },
    { key: 'file_name', get label() { return m.transfers_col_file(); }, width: 260, minWidth: 160, className: 'col-q-file', sortField: 'file_name' },
    { key: 'wait_time', get label() { return m.transfers_col_wait_time(); }, width: 90, minWidth: 72, className: 'col-q-wait', sortField: 'wait_time' },
    { key: 'queue_rank', get label() { return m.transfers_col_rank(); }, width: 60, minWidth: 50, className: 'col-q-rank', sortField: 'queue_rank' },
    { key: 'credit_ratio', get label() { return m.transfers_col_score(); }, width: 64, minWidth: 56, className: 'col-q-score', sortField: 'credit_ratio' },
    { key: 'transfer_history', get label() { return m.transfers_col_up_down(); }, width: 130, minWidth: 110, className: 'col-q-hist', sortField: 'transfer_history' },
    { key: 'ident_state', get label() { return m.transfers_col_identification(); }, width: 110, minWidth: 96, className: 'col-q-ident', sortField: 'ident_state' },
  ];
  // KNOWN_COLUMNS schema mirrors `KnownClient`: lifetime SecIdent records
  // sourced from clients.met. The same columns back both the eD2K-only
  // and Ember-only tabs; the first data column's header switches to
  // "User Name" on the Ember tab. Independent of which peers are
  // connected, so this view is the "credit ledger" view of the network.
  // Every column is sortable, the flag included — it orders by the ISO code,
  // which is all the GeoIP lookup returns. The user's last-used sort is
  // persisted via `transfers-kn-sort-field` / `transfers-kn-sort-asc` (see the
  // `KnSortField` type and `toggleKnSort` below).
  const KNOWN_COLUMNS: TransferColumn<KnSortField>[] = [
    { key: 'country', get label() { return m.transfers_col_country(); }, width: 88, minWidth: 72, className: 'col-k-flag', sortField: 'country' },
    { key: 'user_hash', get label() { return showingEmberKnown ? m.transfers_col_user_name() : m.transfers_col_user_hash(); }, width: 248, minWidth: 168, className: 'col-k-hash', sortField: 'user_hash' },
    // The ledger stores what each peer called itself and what it runs, so the
    // eD2K tab no longer has only 32 hex characters to identify a row by.
    //
    // The header has to change on the Ember tab: there the first column is
    // itself labelled "User Name" (it shows the friend nickname), so calling
    // this one that too would put two identical headers side by side. The
    // eD2K Hello name is still worth showing for an Ember peer — it is just a
    // different name from the friend one — so it is relabelled rather than
    // dropped.
    { key: 'peer_name', get label() { return showingEmberKnown ? m.transfers_col_ed2k_name() : m.transfers_col_user_name(); }, width: 150, minWidth: 110, className: 'col-k-nick', sortField: 'peer_name' },
    { key: 'client_software', get label() { return m.transfers_col_client_software(); }, width: 120, minWidth: 96, className: 'col-k-soft', sortField: 'client_software' },
    { key: 'last_known_ip', get label() { return m.transfers_col_last_ip(); }, width: 130, minWidth: 110, className: 'col-k-ip', sortField: 'last_known_ip', defaultHidden: true },
    { key: 'uploaded', get label() { return m.transfers_col_uploaded_to(); }, width: 100, minWidth: 80, className: 'col-k-up', sortField: 'uploaded' },
    { key: 'downloaded', get label() { return m.transfers_col_downloaded_from(); }, width: 110, minWidth: 88, className: 'col-k-down', sortField: 'downloaded' },
    { key: 'credit_ratio', get label() { return m.transfers_col_score(); }, width: 64, minWidth: 56, className: 'col-k-score', sortField: 'credit_ratio' },
    { key: 'reputation', get label() { return m.transfers_col_trust(); }, width: 100, minWidth: 80, className: 'col-k-rep' },
    { key: 'ident_state', get label() { return m.transfers_col_identification(); }, width: 110, minWidth: 96, className: 'col-k-ident', sortField: 'ident_state' },
    { key: 'last_seen', get label() { return m.transfers_col_last_seen(); }, width: 140, minWidth: 110, className: 'col-k-seen', sortField: 'last_seen' },
  ];
  // CLIENT_COLUMNS backs the per-download source list (the expanded row and the
  // "Download Clients" tab). Sortable everywhere the column says something
  // per-row; the user's choice is persisted via `transfers-cl-sort-field` /
  // `transfers-cl-sort-asc` (see `ClSortField` and `toggleClSort`), and with no
  // choice made the rows keep their activity-priority default.
  const CLIENT_COLUMNS: TransferColumn<ClSortField>[] = [
    { key: 'peer_name', get label() { return m.transfers_col_user_name(); }, width: 150, minWidth: 120, className: 'col-c-client', sortField: 'peer_name' },
    { key: 'country', get label() { return m.transfers_col_country(); }, width: 88, minWidth: 72, className: 'col-c-flag', sortField: 'country' },
    { key: 'client_software', get label() { return m.transfers_col_client_software(); }, width: 100, minWidth: 96, className: 'col-c-soft', sortField: 'client_software' },
    { key: 'origin', get label() { return m.transfers_col_origin(); }, get title() { return m.transfers_col_origin_hint(); }, width: 84, minWidth: 64, className: 'col-c-origin', sortField: 'origin' },
    { key: 'file_name', get label() { return m.transfers_col_file(); }, width: 260, minWidth: 160, className: 'col-c-file' },
    { key: 'speed', get label() { return m.transfers_col_download_speed(); }, width: 65, minWidth: 65, className: 'col-c-speed', sortField: 'speed' },
    { key: 'downloaded', get label() { return m.transfers_col_downloaded(); }, width: 65, minWidth: 65, className: 'col-c-down', sortField: 'downloaded' },
    { key: 'parts', get label() { return m.transfers_col_parts(); }, width: 60, minWidth: 50, className: 'col-c-parts', sortField: 'parts' },
    { key: 'status', get label() { return m.transfers_col_status(); }, width: 100, minWidth: 88, className: 'col-c-status', sortField: 'status' },
  ];
  const TABLE_COLUMNS: Record<TableKey, TransferColumn[]> = {
    downloads: DOWNLOAD_COLUMNS,
    uploads: UPLOAD_COLUMNS,
    queue: QUEUE_COLUMNS,
    known: KNOWN_COLUMNS,
    clients: CLIENT_COLUMNS,
  };
  const COLUMN_STORAGE_KEYS: Record<TableKey, string> = {
    downloads: 'transfers-columns-DownloadListCtrl',
    uploads: 'transfers-columns-UploadListCtrl',
    queue: 'transfers-columns-QueueListCtrlV2',
    known: 'transfers-columns-KnownClientsCtrl',
    clients: 'transfers-columns-DownloadClientsCtrl',
  };
  const COLUMN_HIDDEN_STORAGE_KEYS: Record<TableKey, string> = {
    downloads: 'transfers-column-hidden-DownloadListCtrl',
    // V2: bumped when Size became hidden by default, so existing users pick
    // the new layout up once instead of keeping a stale all-visible set.
    uploads: 'transfers-column-hidden-UploadListCtrlV3',
    queue: 'transfers-column-hidden-QueueListCtrlV2',
    // V2: bumped when Last IP became hidden by default, so existing users
    // pick the new layout up once instead of keeping a stale all-visible set.
    known: 'transfers-column-hidden-KnownClientsCtrlV2',
    clients: 'transfers-column-hidden-DownloadClientsCtrl',
  };
  const COLUMN_ORDER_STORAGE_KEYS: Record<TableKey, string> = {
    downloads: 'transfers-column-order-DownloadListCtrl',
    uploads: 'transfers-column-order-UploadListCtrl',
    // V3: bumped when Nickname and Software were added, so the two land where
    // the schema puts them instead of being appended after Identification.
    queue: 'transfers-column-order-QueueListCtrlV3',
    // V2: bumped when Nickname and Client Software were added, so the two
    // land beside the hash they identify instead of after Last Seen.
    known: 'transfers-column-order-KnownClientsCtrlV2',
    clients: 'transfers-column-order-DownloadClientsCtrl',
  };

  function createDefaultWidths(columns: TransferColumn[]): Record<string, number> {
    return Object.fromEntries(columns.map((column) => [column.key, column.width]));
  }

  function createDefaultHidden(columns: TransferColumn[]): Record<string, boolean> {
    return Object.fromEntries(
      columns.map((column) => [column.key, column.defaultHidden ?? false]),
    );
  }

  function createDefaultOrder(columns: TransferColumn[]): string[] {
    return columns.map((column) => column.key);
  }

  let columnWidths = $state<Record<TableKey, Record<string, number>>>({
    downloads: createDefaultWidths(DOWNLOAD_COLUMNS),
    uploads: createDefaultWidths(UPLOAD_COLUMNS),
    queue: createDefaultWidths(QUEUE_COLUMNS),
    known: createDefaultWidths(KNOWN_COLUMNS),
    clients: createDefaultWidths(CLIENT_COLUMNS),
  });
  let hiddenColumns = $state<Record<TableKey, Record<string, boolean>>>({
    downloads: createDefaultHidden(DOWNLOAD_COLUMNS),
    uploads: createDefaultHidden(UPLOAD_COLUMNS),
    queue: createDefaultHidden(QUEUE_COLUMNS),
    known: createDefaultHidden(KNOWN_COLUMNS),
    clients: createDefaultHidden(CLIENT_COLUMNS),
  });
  let columnOrder = $state<Record<TableKey, string[]>>({
    downloads: createDefaultOrder(DOWNLOAD_COLUMNS),
    uploads: createDefaultOrder(UPLOAD_COLUMNS),
    queue: createDefaultOrder(QUEUE_COLUMNS),
    known: createDefaultOrder(KNOWN_COLUMNS),
    clients: createDefaultOrder(CLIENT_COLUMNS),
  });
  let downloadTableEl: HTMLTableElement | undefined = $state(undefined);
  let uploadTableEl: HTMLTableElement | undefined = $state(undefined);
  let queueTableEl: HTMLTableElement | undefined = $state(undefined);
  let knownTableEl: HTMLTableElement | undefined = $state(undefined);
  let clientsTableEl: HTMLTableElement | undefined = $state(undefined);
  let columnDragCleanup: (() => void) | null = $state(null);
  let activeColumnResize: { table: TableKey; columnKey: string } | null = $state(null);
  let activeColumnDrag: { table: TableKey; columnKey: string } | null = $state(null);
  let columnDropTarget: { table: TableKey; columnKey: string; position: 'before' | 'after' } | null = $state(null);
  let columnMenu: { x: number; y: number; table: TableKey } | null = $state(null);
  let suppressHeaderClickUntil = 0;

  let mounted = false;
  let viewportCompactCleanup: (() => void) | null = null;
  onMount(() => {
    mounted = true;
    // Wrap `localStorage` reads at mount in try/catch. Browser storage
    // can throw `SecurityError` in private/incognito mode, when the
    // user has disabled third-party cookies, or when the storage
    // quota is exhausted. An unhandled throw here used to abort the
    // whole `onMount` body before listeners attached, leaving the
    // transfers page non-functional.
    try {
      const saved = localStorage.getItem('transfers-split');
      if (saved) { const v = parseFloat(saved); if (Number.isFinite(v)) splitPercent = Math.max(20, Math.min(80, v)); }
      uploadsCollapsed = localStorage.getItem('transfers-uploads-collapsed') === '1';
    } catch (e) {
      console.warn('transfers: localStorage unavailable for split prefs', e);
    }
    let savedAdvancedCols: string | null = null;
    try {
      savedAdvancedCols = localStorage.getItem('transfers-advanced-cols');
    } catch (e) {
      console.warn('transfers: localStorage unavailable for advanced col prefs', e);
    }
    loadStoredColumnWidths();
    loadStoredColumnSetup(savedAdvancedCols === '0');
    syncAdvancedDlState();
    applyViewportDownloadCompact();
    const compactMq = window.matchMedia(MQ_MAX_LG);
    const onCompactMq = () => applyViewportDownloadCompact();
    compactMq.addEventListener('change', onCompactMq);
    viewportCompactCleanup = () => compactMq.removeEventListener('change', onCompactMq);

    // Prime the known-peer tab labels so they carry a count on first paint
    // rather than after the first poll interval. The `$effect` below now keeps
    // them current on any tab — via the counts-only command when its own tab is
    // hidden — so this is purely about the gap before its first tick, and it
    // uses the same cheap command rather than pulling the whole ledger.
    //
    // The upload queue needs no equivalent: its poll runs on whichever tab
    // is showing, so it primes its own count.
    void refreshKnownCounts();
    void refreshFriendHashes();
    void refreshBanned();
    listen<{
      transfer_id: string; ip: string; port: number; status: string;
      queue_rank?: number; speed: number; transferred: number; client_software: string; peer_name: string;
      available_parts?: number; total_parts?: number; country_code?: string;
      origin?: SourceInfo['origin']; browsable?: boolean | null; friend_hash?: string | null;
    }>('transfer-source-detail', (event) => {
      if (!mounted) return;
      const d = event.payload;
      if (d.transfer_id !== expandedTransferId) return;
      const idx = expandedSources.findIndex((s) => s.ip === d.ip && s.port === d.port);
      // Permanent rejects / duplicates are dropped. Pause-offline `failed`
      // rows are kept so the drawer still shows who was known.
      const isDuplicate = d.status === 'duplicate';
      const rawStatus = d.status === 'wait_callback_kad' ? 'wait_callback' : d.status;
      const status = rawStatus as SourceInfo['status'];
      const transferPaused =
        activeDownloads.find((t) => t.id === d.transfer_id)?.status === 'paused';
      const isDead =
        isDuplicate || (d.status === 'failed' && !transferPaused);
      if (idx >= 0) {
        if (isDead) {
          expandedSources = expandedSources.filter((_, i) => i !== idx);
        } else {
          const s = expandedSources[idx];
          // Keep a known queue rank when the incoming event omits it and the
          // peer is still queued. Every neighbouring field already falls back
          // to the stored value, and the backend's own merge preserves a known
          // rank the same way — but `queue_rank: d.queue_rank` did not, so any
          // rank-less `queued` emit (a re-ask, a reconnect) blanked "QR: 23"
          // and, because the comparator treats a missing rank as
          // `MAX_SAFE_INTEGER`, dropped the row to the bottom of the queued
          // tier until the next ranked event put it back.
          const queue_rank =
            d.queue_rank ?? (status === 'queued' ? s.queue_rank : undefined);
          const updated: SourceInfo = { ...s, status, queue_rank, speed: d.speed, transferred: d.transferred, client_software: d.client_software || s.client_software, peer_name: d.peer_name || s.peer_name, available_parts: d.available_parts ?? s.available_parts, total_parts: d.total_parts ?? s.total_parts, country_code: d.country_code ?? s.country_code, origin: d.origin ?? s.origin, browsable: d.browsable ?? s.browsable, friend_hash: d.friend_hash ?? s.friend_hash, placeholder: false };
          expandedSources[idx] = updated;
          expandedSources = [...expandedSources];
        }
      } else if (!isDead) {
        // L16: cap the expanded list so a transfer with hundreds of
        // sources doesn't grow the DOM indefinitely. Evict the row furthest
        // from sending us bytes, oldest first among equals, so a full drawer
        // sheds Failed / Unreachable before it touches a peer that is
        // transferring, connecting or holding a queue slot. The previous
        // `speed === 0 && status !== 'transferring'` probe matched connecting
        // / queued / wait_callback as well, and took the first such row, so a
        // full drawer dropped the oldest peer waiting on a queue slot and
        // kept every dead row that arrived after it.
        const MAX_EXPANDED = 200;
        if (expandedSources.length >= MAX_EXPANDED) {
          let victim = 0;
          let worstRank = -1;
          for (let i = 0; i < expandedSources.length; i++) {
            const rank = SOURCE_STATUS_ORDER[expandedSources[i].status] ?? UNKNOWN_STATUS_ORDER;
            if (rank > worstRank) { worstRank = rank; victim = i; }
          }
          const next = [...expandedSources];
          next.splice(victim, 1);
          expandedSources = next;
        }
        expandedSources = [...expandedSources, { ip: d.ip, port: d.port, status, queue_rank: d.queue_rank, speed: d.speed, transferred: d.transferred, client_software: d.client_software, peer_name: d.peer_name || '', available_parts: d.available_parts, total_parts: d.total_parts, country_code: d.country_code, origin: d.origin, browsable: d.browsable ?? undefined, friend_hash: d.friend_hash ?? undefined } as SourceInfo];
      }
    }).then((u) => { if (mounted) sourceUnlisten = u; else u(); }).catch(() => { /* backend may not be up yet; the store also listens for the same event */ });

    listen<{ user_hash?: string | null; ip: string; port: number }>('source-browse:denied', (event) => {
      if (!mounted) return;
      const hash = event.payload.user_hash?.toLowerCase() ?? null;
      const ip = event.payload.ip;
      const port = event.payload.port;
      if (hash) {
        const next = new Set(deniedBrowseHashes).add(hash);
        if (next.size > 500) {
          const oldest = next.values().next().value;
          if (oldest !== undefined) next.delete(oldest);
        }
        deniedBrowseHashes = next;
      }
      if (ip && ip !== '0.0.0.0') {
        const key = port > 0 ? `${ip}:${port}` : ip;
        const next = new Set(deniedBrowseAddrs).add(key);
        if (next.size > 500) {
          const oldest = next.values().next().value;
          if (oldest !== undefined) next.delete(oldest);
        }
        deniedBrowseAddrs = next;
      }
      expandedSources = expandedSources.map((s) => {
        const sHash = userHashHex(s.user_hash);
        const match = (hash && sHash === hash) || (ip && s.ip === ip && (port === 0 || s.port === port));
        return match ? { ...s, browsable: false } : s;
      });
      uploadQueueClients = uploadQueueClients.map((q) => {
        const match = (hash && q.user_hash.toLowerCase() === hash) || (ip && q.peer_ip === ip && (port === 0 || q.peer_port === port));
        return match ? { ...q, browsable: false } : q;
      });
      knownClients = knownClients.map((kc) => {
        const match = (hash && kc.user_hash.toLowerCase() === hash) || (ip && kc.last_known_ip === ip);
        return match ? { ...kc, browsable: false } : kc;
      });
    }).then((u) => { if (mounted) browseDeniedUnlisten = u; else u(); }).catch(() => {});

    const searchUnsubs: (() => void)[] = [];
    listen<{ transfer_id: string; kind: string; count?: number }>('transfer:source-search', (event) => {
      const d = event.payload;
      const count = d.count ?? 0;
      let msg: string;
      switch (d.kind) {
        case 'server_query': msg = m.transfers_src_server_query(); break;
        case 'server_found': msg = plural(count, { one: () => m.transfers_src_server_found_one({ count }), oneShowsCount: true, other: () => m.transfers_src_server_found_other({ count }) }); break;
        case 'server_empty': msg = m.transfers_src_server_empty(); break;
        case 'udp_found': msg = plural(count, { one: () => m.transfers_src_udp_found_one({ count }), oneShowsCount: true, other: () => m.transfers_src_udp_found_other({ count }) }); break;
        case 'udp_empty': msg = m.transfers_src_udp_empty(); break;
        case 'kad_search': msg = m.transfers_src_kad_search(); break;
        case 'kad_found': msg = plural(count, { one: () => m.transfers_src_kad_found_one({ count }), oneShowsCount: true, other: () => m.transfers_src_kad_found_other({ count }) }); break;
        case 'kad_indirect': msg = plural(count, { one: () => m.transfers_src_kad_indirect_one({ count }), oneShowsCount: true, other: () => m.transfers_src_kad_indirect_other({ count }) }); break;
        case 'kad_empty': msg = m.transfers_src_kad_empty(); break;
        default: msg = m.transfers_src_unknown(); break;
      }
      // Source-search events arrive per server / per KAD search and interleave
      // across channels, so the status must not be clobbered by a less-useful
      // later event. Rule: once a transfer has reported a "found" result, only
      // another "found" may update its visible status — routine "empty" results
      // (eMule servers stay silent for hashes they don't index, so most return
      // nothing even when others have sources) AND in-progress "querying /
      // searching" messages are both suppressed. Without this, a genuine find
      // got overwritten — e.g. UDP returns sources, then a later `server_query`
      // resets the status to "Searching…" and the trailing empties are
      // suppressed, leaving the row stuck on "Searching…" despite having
      // sources. Before any find, every kind updates the status normally (so a
      // channel that finishes empty replaces "Searching…" rather than looking
      // stuck).
      const isFoundKind =
        d.kind === 'server_found' || d.kind === 'udp_found' ||
        d.kind === 'kad_found' || d.kind === 'kad_indirect';
      if (isFoundKind) {
        searchFoundIds.add(d.transfer_id);
      }
      if (isFoundKind || !searchFoundIds.has(d.transfer_id)) {
        searchStatus.set(d.transfer_id, msg);
        searchStatus = new Map(searchStatus);
      }
      // Do not refresh the drawer on early found events — TCP/UDP paths
      // emit `transfer:sources-updated` after rows are written; refreshing
      // here races and can wipe the list with an empty snapshot.
    }).then((u) => { if (mounted) searchUnsubs.push(u); else u(); }).catch((e) => { console.error('Failed to subscribe to transfer:source-search:', e); });

    // Reliable post-write refresh: the backend emits this AFTER it has
    // finished writing all KAD/server placeholder rows for a completed
    // source search. (The `transfer:source-search` event above fires
    // too early — before the callback sends and row writes — so a
    // refresh keyed off it races and reads stale state.)
    listen<{ transfer_id: string }>('transfer:sources-updated', (event) => {
      const d = event.payload;
      if (d.transfer_id === expandedTransferId) {
        // Post-write refresh: an empty snapshot is authoritative once the
        // backend finished writing placeholder rows for this search.
        refreshExpandedSourceDetails(d.transfer_id, true);
      }
    }).then((u) => { if (mounted) searchUnsubs.push(u); else u(); }).catch((e) => { console.error('Failed to subscribe to transfer:sources-updated:', e); });

    listen<{ transfer_id: string; source: string; kind: string }>('transfer:source-failed', (event) => {
      const d = event.payload;
      // Don't overwrite a prior KAD/server "found" summary with a single
      // peer timeout — failures still appear in the expanded source list.
      if (searchFoundIds.has(d.transfer_id)) return;
      const source = d.source;
      const status = d.kind === 'permanent'
        ? m.transfers_src_note_rejected({ source })
        : d.kind === 'timeout'
          ? m.transfers_src_note_timed_out({ source })
          : m.transfers_src_note_failed({ source });
      searchStatus.set(d.transfer_id, status);
      searchStatus = new Map(searchStatus);
    }).then((u) => { if (mounted) searchUnsubs.push(u); else u(); }).catch((e) => { console.error('Failed to subscribe to transfer:source-failed:', e); });

    searchUnlisten = () => { for (const u of searchUnsubs) u(); searchUnsubs.length = 0; };
  });

  onDestroy(() => {
    mounted = false;
    viewportCompactCleanup?.();
    viewportCompactCleanup = null;
    sourceUnlisten?.();
    browseDeniedUnlisten?.();
    searchUnlisten?.();
    infoTimers.forEach(clearTimeout);
    columnDragCleanup?.();
    speedHistory.clear();
    if (openingTimer) {
      clearTimeout(openingTimer);
      openingTimer = null;
    }
    if (knownCopyTimer !== undefined) {
      clearTimeout(knownCopyTimer);
      knownCopyTimer = undefined;
    }
    if (moreMenuReflow) window.removeEventListener('resize', moreMenuReflow);
  });

  let searchStatus: Map<string, string> = $state(new Map());
  // Transfers that have reported at least one "found" source result. Used so a
  // routine per-server/per-search "empty" event can't downgrade a genuine
  // "found" status back to "no sources". Plain Set (not reactive) — it only
  // gates handler logic and isn't rendered directly. Pruned alongside
  // `searchStatus` when a transfer leaves the list.
  const searchFoundIds = new Set<string>();
  let transferError: string | null = $state(null);
  let transferInfo: string | null = $state(null);
  let infoTimers: ReturnType<typeof setTimeout>[] = [];

  function showInfo(msg: string) {
    infoTimers.forEach(clearTimeout);
    infoTimers = [];
    transferInfo = msg;
    infoTimers.push(setTimeout(() => (transferInfo = null), 5000));
  }
  let confirmCancel: { open: boolean; id: string; name: string } = $state({ open: false, id: '', name: '' });
  let confirmBan: { open: boolean; userHash: string; name: string } = $state({
    open: false,
    userHash: '',
    name: '',
  });
  // D27: confirmation + in-flight tracker for archive recovery, which
  // can take noticeable time for large partials and isn't reversible.
  let confirmRecover: { open: boolean; id: string; name: string } = $state({ open: false, id: '', name: '' });
  let renameDialog: {
    open: boolean;
    id: string;
    /** The name it had when the dialog opened, so Save waits for a change. */
    oldName: string;
    value: string;
    error: string | null;
    busy: boolean;
  } = $state({ open: false, id: '', oldName: '', value: '', error: null, busy: false });
  let renameInputEl: HTMLInputElement | undefined = $state();
  let renameModalEl: HTMLDivElement | undefined = $state();
  let renameOverlayEl: HTMLDivElement | undefined = $state();
  let renameReturnFocusEl: HTMLElement | null = null;
  let mirrorDialog: {
    open: boolean;
    id: string;
    name: string;
    value: string;
    error: string | null;
    busy: boolean;
  } = $state({ open: false, id: '', name: '', value: '', error: null, busy: false });
  let mirrorInputEl: HTMLTextAreaElement | undefined = $state();
  let mirrorModalEl: HTMLDivElement | undefined = $state();
  let mirrorOverlayEl: HTMLDivElement | undefined = $state();
  let mirrorReturnFocusEl: HTMLElement | null = null;
  let webSourcesOn = $derived($appSettings?.web_sources_enabled ?? true);
  let recoveringIds: Set<string> = $state(new Set());
  // L14: persist the Completed-section collapsed state so it survives
  // navigation. Falls back to expanded on first load or invalid storage.
  const COMPLETED_COLLAPSED_KEY = 'transfers-completed-collapsed';
  function loadCompletedCollapsed(): boolean {
    try {
      return localStorage.getItem(COMPLETED_COLLAPSED_KEY) === '1';
    } catch { return false; }
  }
  let completedCollapsed = $state(loadCompletedCollapsed());
  $effect(() => {
    try { localStorage.setItem(COMPLETED_COLLAPSED_KEY, completedCollapsed ? '1' : '0'); } catch { /* ignore */ }
  });
  // Each section keeps its own sort either way.
  let completedFirst = $derived($completedFirstPref);

  // --- Source detail panel (eMule-style) ---
  let expandedTransferId: string | null = $state(null);
  let expandedSources: SourceInfo[] = $state([]);
  let loadingSources = $state(false);
  let sourceLoadError: string | null = $state(null);
  let sourceDetailRequestId = $state(0);
  // Separate counter for opportunistic refreshes so they never invalidate
  // toggleSourceDetail's requestId (which would leave loadingSources stuck).
  let sourceRefreshRequestId = 0;
  // Consecutive empty API snapshots while the drawer still shows rows.
  // One empty read can race discovery writes; two in a row (or a
  // post-write `sources-updated` empty) is treated as authoritative.
  let emptySourceSnapshotStreak = 0;
  // The download whose drawer is playing its close animation. The rows stay
  // mounted for that long, then the drawer is cleared for real.
  let closingTransferId: string | null = $state(null);
  const SOURCE_DRAWER_CLOSE_MS = 110;
  // The download whose drawer just opened. Only then do its rows play the
  // drop-in; a source arriving later just appears, so a busy drawer stays still.
  let openingTransferId: string | null = $state(null);
  const SOURCE_DRAWER_OPEN_MS = 140;
  let openingTimer: ReturnType<typeof setTimeout> | null = null;
  function markDrawerOpening(id: string) {
    if (openingTimer) clearTimeout(openingTimer);
    openingTransferId = id;
    openingTimer = setTimeout(() => {
      openingTimer = null;
      if (openingTransferId === id) openingTransferId = null;
    }, SOURCE_DRAWER_OPEN_MS * 3);
  }

  async function toggleSourceDetail(t: Transfer) {
    if (expandedTransferId === t.id) {
      if (closingTransferId === t.id) return;
      if (!prefersReducedMotion.current) {
        closingTransferId = t.id;
        await new Promise((r) => setTimeout(r, SOURCE_DRAWER_CLOSE_MS));
        if (closingTransferId !== t.id) return;
        closingTransferId = null;
        if (expandedTransferId !== t.id) return;
      }
      expandedTransferId = null;
      expandedSources = [];
      emptySourceSnapshotStreak = 0;
      sourceLoadError = null;
      sourceDetailRequestId += 1;
      return;
    }
    closingTransferId = null;
    const requestId = ++sourceDetailRequestId;
    expandedTransferId = t.id;
    markDrawerOpening(t.id);
    loadingSources = true;
    sourceLoadError = null;
    emptySourceSnapshotStreak = 0;
    // Switching to a different download: clear the previous file's rows up
    // front so the table shows the loading spinner instead of rendering the
    // old peers under the NEW file's name (the file_name column reads from
    // `expandedTransferId`, which already points at the new download) for the
    // duration of the fetch.
    expandedSources = [];
    // Snapshot any push-arrived rows present at fetch start. Keep the
    // reference so we can tell, after the await resolves, whether
    // push events mutated `expandedSources` during the fetch. Svelte
    // 5 reassigns the bound `$state` array on every mutating update
    // from the `transfer-source-detail` handler, so identity
    // inequality is a reliable "pushed during await" signal.
    const preFetchSources = expandedSources;
    try {
      const sources = await getTransferSources(t.id);
      if (expandedTransferId !== t.id || requestId !== sourceDetailRequestId) return;
      if (expandedSources === preFetchSources) {
        // No push events hit during the fetch — safe to replace.
        expandedSources = sources;
      } else {
        // Push events landed while the snapshot was in flight.
        // Merging prevents the snapshot from clobbering live row
        // updates (e.g. a peer that transitioned to `transferring`
        // during the 50-200ms round-trip would otherwise snap back
        // to the snapshot's "connecting" status). Push events are
        // more current than the snapshot, so push rows win on
        // collision and any snapshot row the push hasn't touched
        // is appended.
        const liveByKey = new Map<string, SourceInfo>();
        for (const s of expandedSources) {
          liveByKey.set(`${s.ip}:${s.port}`, s);
        }
        const snapshotByKey = new Map(sources.map((s) => [`${s.ip}:${s.port}`, s] as const));
        const merged: SourceInfo[] = expandedSources.map((s) => {
          const snapshot = snapshotByKey.get(`${s.ip}:${s.port}`);
          return snapshot ? mergeLiveSource(s, snapshot) : s;
        });
        for (const s of sources) {
          const key = `${s.ip}:${s.port}`;
          if (!liveByKey.has(key)) merged.push(s);
        }
        expandedSources = merged;
      }
    } catch (e) {
      if (expandedTransferId === t.id && requestId === sourceDetailRequestId) {
        // Only wipe on error if no push events have populated the
        // list in the meantime; otherwise keep what we have.
        if (expandedSources === preFetchSources) {
          expandedSources = [];
        }
        sourceLoadError = m.transfers_failed_load_sources();
      }
    }
    if (expandedTransferId === t.id && requestId === sourceDetailRequestId) {
      loadingSources = false;
    }
  }

  /// Retry for a failed source load. `toggleSourceDetail` on the open row
  /// would collapse it, so reopen it from scratch instead.
  function reloadSourceDetail(t: Transfer) {
    if (expandedTransferId === t.id) expandedTransferId = null;
    void toggleSourceDetail(t);
  }

  // Consecutive empty API snapshots are tracked via emptySourceSnapshotStreak
  // (declared with the source-drawer state above).

  /// A row built from push events is fresher than the snapshot, but it only
  /// knows what those events carried. Let it win on state and fill its gaps from
  /// the snapshot: the origin in particular is recorded once, often before the
  /// peer's first event, and letting the live row win outright kept any row
  /// that missed it on a dash through every later refresh.
  function mergeLiveSource(live: SourceInfo, snapshot: SourceInfo): SourceInfo {
    return {
      ...live,
      origin: live.origin ?? snapshot.origin,
      country_code: live.country_code ?? snapshot.country_code,
      peer_name: live.peer_name || snapshot.peer_name,
      client_software: live.client_software || snapshot.client_software,
    };
  }

  async function refreshExpandedSourceDetails(transferId: string, authoritativeEmpty = false) {
    // Do NOT bump sourceDetailRequestId — that would invalidate the open
    // toggle's loading clear and leave the source drawer stuck spinning.
    const refreshGen = ++sourceRefreshRequestId;
    const preFetchSources = expandedSources;
    try {
      const sources = await getTransferSources(transferId);
      if (expandedTransferId !== transferId || refreshGen !== sourceRefreshRequestId) return;
      sourceLoadError = null;
      if (expandedSources === preFetchSources) {
        if (sources.length > 0) {
          emptySourceSnapshotStreak = 0;
          expandedSources = sources;
        } else if (preFetchSources.length === 0) {
          emptySourceSnapshotStreak = 0;
          expandedSources = sources;
        } else {
          // Soft-drop a single empty race, but apply empty after a second
          // consecutive empty (or when the backend says writes finished).
          emptySourceSnapshotStreak += 1;
          if (authoritativeEmpty || emptySourceSnapshotStreak >= 2) {
            emptySourceSnapshotStreak = 0;
            expandedSources = [];
          }
        }
      } else {
        const liveByKey = new Map<string, SourceInfo>();
        for (const s of expandedSources) liveByKey.set(`${s.ip}:${s.port}`, s);
        if (sources.length === 0) {
          emptySourceSnapshotStreak += 1;
          if (authoritativeEmpty || emptySourceSnapshotStreak >= 2) {
            emptySourceSnapshotStreak = 0;
            expandedSources = [];
          }
          if (expandedTransferId === transferId) loadingSources = false;
          return;
        }
        emptySourceSnapshotStreak = 0;
        expandedSources = sources.map((s) => {
          const live = liveByKey.get(`${s.ip}:${s.port}`);
          return live ? mergeLiveSource(live, s) : s;
        });
      }
      if (expandedTransferId === transferId) {
        loadingSources = false;
      }
    } catch {
      // Keep the live event-fed rows if this opportunistic refresh fails.
    }
  }

  /** `paused`: the download is paused, which marks every known source failed. */
  function sourceStatusLabel(s: SourceInfo, paused = false): string {
    if (paused && s.status === 'failed') return m.transfer_status_paused();
    switch (s.status) {
      case 'connecting': return m.transfers_src_connecting();
      case 'wait_callback': return m.transfers_src_wait_callback();
      case 'friend_connect': return m.transfers_src_friend_connect();
      case 'unreachable': return m.transfers_src_unreachable();
      case 'queued': return s.queue_rank != null && s.queue_rank > 0 ? m.transfers_src_queue_rank({ rank: s.queue_rank }) : m.transfers_src_queued();
      case 'stalled': return m.transfers_src_stalled();
      case 'queue_full': return m.transfers_src_queue_full();
      case 'no_needed_parts': return m.transfers_src_no_needed_parts();
      case 'parts_busy': return m.transfers_src_parts_busy();
      case 'waiting_for_slot': return m.transfers_src_waiting_for_slot();
      case 'transferring': return m.transfers_src_transferring();
      case 'completed': return m.transfers_src_done();
      case 'failed': return m.transfers_src_status_failed();
      default: return m.common_unknown();
    }
  }

  /// Short label for the Origin column — which network told us about a source.
  ///
  /// `undefined` is a genuine answer, not a hole to fill — only when no
  /// network has named the peer and nothing was restored from `sources.met`.
  function sourceOriginLabel(origin: SourceInfo['origin']): string {
    switch (origin) {
      case 'server': return m.transfers_origin_server();
      case 'kad': return m.transfers_origin_kad();
      case 'ember': return m.transfers_origin_ember();
      case 'exchange': return m.transfers_origin_exchange();
      default: return '\u2014';
    }
  }

  function sourceOriginTitle(origin: SourceInfo['origin']): string {
    return origin ? m.transfers_origin_title({ origin: sourceOriginLabel(origin) }) : m.transfers_origin_unknown();
  }

  /// What the peer says it runs. Empty until its Hello handshake lands, which
  /// is why a not-yet-contacted source shows a dash here rather than the name
  /// of the network that found it — the two used to share this field.
  function sourceClientLabel(s: SourceInfo): string {
    return s.client_software || '\u2014';
  }

  // Source-list ordering: transferring rises to the top (most useful
  // info: who's actively sending us bytes), queued comes next (the
  // ones we're waiting on, ordered by closest-to-top-of-queue), then
  // everything else (connecting / queue_full / no_needed_parts /
  // completed).
  //
  // Ordering inside a tier has to be a function of data that survives a
  // refresh, or rows move out from under the pointer. `speed` is rewritten
  // by every progress event, so ordering the transferring tier by it
  // reshuffled the top of the drawer roughly once a second; the peer address
  // decides instead, and the Speed column is there for users who do want
  // fastest-first. `queue_rank` only moves when the remote queue position
  // does, which is slow enough to be worth ordering by.
  //
  // Returns a new sorted array; the caller's input is not mutated.
  function sortSourcesByPriority(sources: SourceInfo[]): SourceInfo[] {
    const tier = (s: SourceInfo): number => {
      if (s.status === 'transferring') return 0;
      if (s.status === 'queued') return 1;
      return 2;
    };
    return [...sources].sort((a, b) => {
      const ta = tier(a);
      const tb = tier(b);
      if (ta !== tb) return ta - tb;
      if (ta === 1) {
        // Queued: smaller queue_rank on top. Treat null/0 (queue
        // position unknown) as worst so known ranks float up.
        const ar = a.queue_rank != null && a.queue_rank > 0
          ? a.queue_rank : Number.MAX_SAFE_INTEGER;
        const br = b.queue_rank != null && b.queue_rank > 0
          ? b.queue_rank : Number.MAX_SAFE_INTEGER;
        if (ar !== br) return ar - br;
      }
      return sortCollator.compare(`${a.ip}:${a.port}`, `${b.ip}:${b.port}`);
    });
  }

  // Display order for the source Status column, roughly "how close is this
  // source to sending us bytes".
  const SOURCE_STATUS_ORDER: Record<SourceInfo['status'], number> = {
    transferring: 0,
    queued: 1,
    connecting: 2,
    // Not yet dialled, but only because of our own connection cap, so it is
    // about as close to sending bytes as one that is dialling.
    waiting_for_slot: 3,
    wait_callback: 4,
    friend_connect: 5,
    stalled: 6,
    queue_full: 7,
    // Reachable and willing, just with nothing to give this minute. Ranked
    // ahead of `no_needed_parts`, which means the peer has nothing at all, so
    // the drawer sheds the genuinely useless rows first.
    parts_busy: 8,
    no_needed_parts: 9,
    unreachable: 10,
    completed: 11,
    failed: 12,
  };

  /** Sort order for a status this build does not know about: last, with the
   *  other unhelpful ones. */
  const UNKNOWN_STATUS_ORDER = 99;

  /** The statuses the source-drawer summary gives their own chip. Everything
   *  else is counted by the "other" chip, so the chips stay a partition of the
   *  drawer's rows however the status vocabulary grows. */
  const SOURCE_CHIP_STATUSES: ReadonlySet<SourceInfo['status']> = new Set([
    'transferring', 'queued', 'wait_callback', 'friend_connect',
    'unreachable', 'connecting', 'waiting_for_slot', 'parts_busy', 'failed',
  ]);

  /**
   * Order the source rows of one download for display.
   *
   * With no column picked this is the activity-priority ordering. A picked
   * column wins outright — a list the user had asked to sort by name still
   * reshuffled every time a speed ticked, because nothing anywhere applied
   * their choice — and every comparison falls back to the peer's address so
   * equal keys resolve the same way on every re-render rather than letting the
   * arrival order show through as movement.
   *
   * Returns a new array; the input is not mutated.
   */
  function sortSources(sources: SourceInfo[]): SourceInfo[] {
    const field = clSortField;
    if (!field) return sortSourcesByPriority(sources);
    const dir = clSortAsc ? 1 : -1;
    const parts = (s: SourceInfo): number => s.available_parts ?? -1;
    return [...sources].sort((a, b) => {
      let cmp = 0;
      switch (field) {
        // Unknown country last on ascending, as the Known Peers and queue
        // tables do it. A blank is common (LAN and private ranges never
        // resolve), and the same column label under the same click has to mean
        // the same thing on every tab.
        case 'country':
          cmp = cmpCountry(a.country_code, b.country_code);
          break;
        case 'peer_name':
          cmp = sortCollator.compare(a.peer_name || a.ip, b.peer_name || b.ip);
          break;
        case 'client_software':
          cmp = sortCollator.compare(a.client_software || '', b.client_software || '');
          break;
        // Sorted by the label the user can see rather than the wire value, so
        // the grouping matches the column in every locale. Unknown sorts last
        // on ascending, like Country above.
        case 'origin':
          cmp = cmpOrigin(a.origin, b.origin);
          break;
        case 'speed':
          cmp = a.speed - b.speed;
          break;
        case 'downloaded':
          cmp = a.transferred - b.transferred;
          break;
        case 'parts':
          cmp = parts(a) - parts(b);
          break;
        case 'status':
          // `?? UNKNOWN_STATUS_ORDER`: the map is keyed by the declared union,
          // but the values arrive from the backend at runtime. A status added
          // there and not here would otherwise make both sides `undefined` and
          // the comparator return NaN, which is not a valid ordering and would
          // leave the rows in whatever arrangement the sort happened to stop at.
          cmp = (SOURCE_STATUS_ORDER[a.status] ?? UNKNOWN_STATUS_ORDER)
            - (SOURCE_STATUS_ORDER[b.status] ?? UNKNOWN_STATUS_ORDER);
          break;
      }
      if (cmp !== 0) return cmp * dir;
      // Tie-break on the row's own identity, in a fixed direction: it exists to
      // make the order deterministic, not to be part of what the user chose.
      return sortCollator.compare(`${a.ip}:${a.port}`, `${b.ip}:${b.port}`);
    });
  }

  function toErrorMsg(e: unknown): string {
    return translateError(e, m.transfers_operation_failed());
  }

  // --- Downloads ---
  // Single-pass partition: every progress flush replaces `$transfers` with a
  // new array (`transfers.ts` spreads on update for reactivity), so each
  // `$derived` filter above ran a full scan over the whole list. With N
  // transfers that was 4 scans per flush just for the download buckets (plus
  // 6 more for uploads); do one scan and drop them all into the right bins.
  let downloadPartition = $derived.by(() => {
    const all: Transfer[] = [];
    const active: Transfer[] = [];
    const completed: Transfer[] = [];
    let anyCompleted = false;
    for (const t of $transfers) {
      if (t.direction !== 'download') continue;
      all.push(t);
      if (t.status === 'completed' || t.status === 'failed') {
        completed.push(t);
        if (t.status === 'completed') anyCompleted = true;
      } else {
        active.push(t);
      }
    }
    return { all, active, completed, anyCompleted };
  });
  let allDownloads = $derived(downloadPartition.all);
  let activeDownloads = $derived(downloadPartition.active);
  /** `transfersLoaded` waits on the network task restoring the last session;
   *  one that never answers must not leave the list loading for good. */
  const RESTORE_WAIT_MS = 15_000;
  let restoreWaitExpired = $state(false);
  $effect(() => {
    if ($transfersLoaded) return;
    restoreWaitExpired = false;
    const timer = setTimeout(() => (restoreWaitExpired = true), RESTORE_WAIT_MS);
    return () => clearTimeout(timer);
  });
  let downloadsLoading = $derived(!$transfersLoaded && !restoreWaitExpired);
  /// The live download whose sources the Download Clients tab is showing.
  let expandedClientsParent = $derived(
    expandedTransferId ? (activeDownloads.find((d) => d.id === expandedTransferId) ?? null) : null,
  );
  let completedDownloads = $derived(downloadPartition.completed);
  // Lower-cased hashes of files we're still downloading (have a `.part` for).
  // An upload whose hash is in this set is the eMule-style partial-file share:
  // we're serving the already-finished, verified parts of a file we haven't
  // finished downloading yet. Surfacing it lets the user actually *see*
  // swarming happen instead of wondering whether partial sharing works.
  let activeDownloadHashes = $derived.by(() => {
    const s = new Set<string>();
    for (const t of activeDownloads) {
      if (t.file_hash) s.add(t.file_hash.toLowerCase());
    }
    return s;
  });
  function isPartialSeed(t: Transfer): boolean {
    return Boolean(t.file_hash) && activeDownloadHashes.has(t.file_hash.toLowerCase());
  }
  // L14: persist the filter so switching tabs and returning doesn't
  // wipe a user's narrow-down.
  const FILTER_KEY = 'transfers-filter';
  function loadFilter(): string {
    try { return localStorage.getItem(FILTER_KEY) ?? ''; } catch { return ''; }
  }
  let transferFilter = $state(loadFilter());
  $effect(() => {
    try { localStorage.setItem(FILTER_KEY, transferFilter); } catch { /* ignore */ }
  });
  /** Rows whose box is ticked. Only the boxes change this (each row's, the
   *  header's, Ctrl+A, Clear): clicking, double-clicking or right-clicking a
   *  row never ticks it. */
  let checkedDownloadIds = $state<string[]>([]);
  let checkedDlIdSet = $derived(new Set(checkedDownloadIds));
  /** The row clicked or arrowed to: highlighted, shown in the footer and the
   *  clients pane, and what the keys act on while no box is ticked. */
  let focusedDlId = $state<string | null>(null);
  /** What actions apply to: the ticked rows, or the focused row when none are. */
  let selectedDownloadIds = $derived<string[]>(
    checkedDownloadIds.length > 0 ? checkedDownloadIds : focusedDlId ? [focusedDlId] : [],
  );
  let selectedDlIdSet = $derived(new Set(selectedDownloadIds));
  let lastClickedDlId = $state<string | null>(null);
  /**
   * eMule's `CanSearchRelatedFiles()`: a connected server that advertises
   * `SRV_TCPFLG_RELATEDSEARCH`. It greys "Search Related Files" out otherwise,
   * because the co-share request has nowhere to go, and so do we — the search
   * only ever asks that one connection (see `RELATED_SEARCH_METHOD`).
   *
   * A capability we haven't been able to read yet counts as allowed — see
   * `relatedSearchSupported`.
   */
  let relatedSearchReady = $derived($serverStatus === 'connected' && $relatedSearchSupported !== false);

  // --- Uploads ---
  function isUploadFinished(t: Transfer): boolean {
    // Only a terminal status finishes an upload. An *active* upload that has
    // sent total_size bytes is still seeding (the peer may keep requesting, and
    // the byte counter can be cumulative), so it must stay visible until the
    // backend emits the terminal transfer-complete/-failed event (which removes
    // the row outright). The old byte-count clause hid such rows prematurely.
    return t.status === 'completed' || t.status === 'failed';
  }
  // Single-pass partition (same rationale as `downloadPartition` above).
  let uploadPartition = $derived.by(() => {
    const all: Transfer[] = [];
    const active: Transfer[] = [];
    const completed: Transfer[] = [];
    const failed: Transfer[] = [];
    const queued: Transfer[] = [];
    for (const t of $transfers) {
      if (t.direction !== 'upload') continue;
      all.push(t);
      if (t.status === 'queued') {
        queued.push(t);
      } else if (t.status === 'failed') {
        failed.push(t);
      } else if (isUploadFinished(t)) {
        // completed && failed already handled above
        completed.push(t);
      } else {
        active.push(t);
      }
    }
    return { all, active, completed, failed, queued };
  });
  let activeUploads = $derived(uploadPartition.active);
  // The cap in force, which a schedule rule or USS can hold away from the
  // manual setting — see `uploadCapInForce`.
  let uploadCap = $derived(uploadCapInForce($effectiveUploadSpeed, $appSettings?.max_upload_speed));
  // Scale displayed upload-slot speeds so their sum cannot exceed the
  // cap in force (issue 115). A slot handover otherwise left the remaining
  // rows at their pre-handover window rates while a fresh slot added a burst,
  // so the column sum read above the limit the user had set. Deliberately not
  // bounded by `$networkStats.upload_speed` as well: that figure is sampled
  // every 3 s (and not at all while the window is hidden) and is itself a ~3 s
  // EWMA, so dividing 200 ms-fresh row rates by it understated every slot for
  // the whole ramp-up — see `uploadSumBound`. The arithmetic lives in
  // `$lib/uploadSpeed` so it can be tested; the rows excluded here are the ones
  // rendered idle.
  let uploadSpeedScale = $derived.by(() =>
    uploadScaleFactor(
      uploadSumBound(uploadCap),
      activeUploads.filter((t) => !IDLE_STATUSES.has(t.status)).map((t) => t.speed),
    ),
  );
  // `completedUploads`, `failedUploads`, `queuedUploads` were derivations
  // for the old upload-pane "Completed"/"Failed"/"On Queue" placeholder
  // sections. With the auto-remove change (terminal upload-direction
  // events drop the row from the store immediately) `completed`/`failed`
  // are always empty, and the real upload queue is now sourced from
  // `uploadQueueClients` via `getUploadQueue()` rather than from
  // `Transfer.status === 'queued'` rows. Kept the partition itself
  // because `uploadPartition.all` and `.active` are still used.

  // --- Bottom pane view tabs (eMule style) ---
  // Migrated from `'on_queue'` (which was always-empty placeholder data
  // derived from `Transfer.status === 'queued'`) to `'queued'` (real
  // upload-server queue snapshot via `getUploadQueue()`). `'known_clients'`
  // is the eD2K-only credit ledger; `'known_ember'` is the same ledger
  // filtered to peers that bound an Ember identity. A peer with both
  // identities appears only on the Ember tab.
  type BottomView = 'uploading' | 'queued' | 'known_clients' | 'known_ember' | 'download_clients';
  const BOTTOM_VIEW_KEY = 'transfers-bottom-view';
  function isKnownLedgerView(v: BottomView): boolean {
    return v === 'known_clients' || v === 'known_ember';
  }
  function loadBottomView(): BottomView {
    try {
      const v = localStorage.getItem(BOTTOM_VIEW_KEY);
      if (v === 'uploading' || v === 'queued' || v === 'known_clients' || v === 'known_ember' || v === 'download_clients') return v;
      // Migrate the legacy 'on_queue' key (replaced by 'queued') so users
      // with a stored preference don't get bumped back to the default tab.
      if (v === 'on_queue') return 'queued';
    } catch { /* ignore */ }
    return 'uploading';
  }
  let bottomView: BottomView = $state(loadBottomView());
  $effect(() => {
    try { localStorage.setItem(BOTTOM_VIEW_KEY, bottomView); } catch { /* ignore */ }
  });

  // --- Upload queue + known clients data (polled while the matching
  //     tab is visible). The backend snapshot commands are cheap (single
  //     read lock + already-resolved data) but we still gate on tab
  //     visibility so background tabs don't keep the network task busy.
  let uploadQueueClients: UploadQueueClient[] = $state([]);
  let knownClients: KnownClient[] = $state([]);
  /** Counts behind the two known-peer tab labels.
   *
   *  Deliberately separate from `knownClients`, and the only thing the labels
   *  read. The full ledger is fetched only while one of those tabs is showing,
   *  so deriving the labels from it left them frozen at whatever the last visit
   *  saw — a peer count that never moved until clicked. This is fed by the
   *  cheap counts command off-tab and by the full snapshot on it, so there is
   *  one source of truth and it is always the freshest answer received. */
  let knownCounts = $state<KnownClientCounts | null>(null);
  let uploadQueueLoaded = $state(false);
  let knownClientsLoaded = $state(false);

  /** Friends are keyed by Ember identity, not the eD2K `user_hash`. */
  function emberHashForUpload(t: Transfer): string | undefined {
    if (t.ember_hash) return t.ember_hash;
    const uh = t.user_hash?.toLowerCase();
    if (!uh) return undefined;
    return knownClients.find((kc) => kc.user_hash.toLowerCase() === uh)?.ember_hash ?? undefined;
  }
  let queuePollHandle: ReturnType<typeof setInterval> | null = null;
  let queueVisibilityHandler: (() => void) | null = null;
  let knownPollHandle: ReturnType<typeof setInterval> | null = null;
  let knownVisibilityHandler: (() => void) | null = null;
  const QUEUE_POLL_INTERVAL_MS = 3000;
  // Cadence while some other bottom tab is showing. The Queued tab's label
  // carries the queue count, so the poll cannot stop when the tab is hidden —
  // it just slows down to what a count badge is worth.
  const QUEUE_BADGE_POLL_INTERVAL_MS = 15000;
  /** The bottom pane folded down to its tab bar, Downloads taking the rest;
   *  the split is kept for when it opens again. */
  let uploadsCollapsed = $state(false);
  // A folded bottom pane shows no tab's rows, only the tabs' counts.
  let queueTabActive = $derived(bottomView === 'queued' && !uploadsCollapsed);
  const KNOWN_POLL_INTERVAL_MS = 8000;
  // Cadence for the counts-only poll that runs on every other bottom tab.
  // Slower than the queue's badge poll because credit records accrue far more
  // slowly than queue rank changes, and this is a number in a label.
  const KNOWN_BADGE_POLL_INTERVAL_MS = 30000;
  let knownLedgerActive = $derived(isKnownLedgerView(bottomView) && !uploadsCollapsed);
  // Monotonic sequence guards: an overlapping/slow poll response must not apply
  // out of order on top of a newer one (last-started wins, regardless of which
  // request's promise resolves first).
  let uploadQueueGen = 0;
  let knownClientsGen = 0;
  // Guards `knownCounts` alone, and is claimed by both writers — the cheap
  // counts poll and the full snapshot — so whichever *started* last wins
  // regardless of which resolves first. Without a shared counter a slow
  // counts request begun before a tab switch could land on top of the fresher
  // figures the snapshot had already published.
  let knownCountsGen = 0;
  // Consecutive-failure counters for the *first* load only (reset on any
  // success). If the very first snapshot keeps failing — e.g. the tab is
  // opened right after launch, before the network task's command loop is
  // serving requests yet — `*Loaded` would otherwise stay `false` forever
  // and the empty-state cell shows a permanent spinner instead of ever
  // settling. Polling keeps retrying regardless of this counter, so once
  // the backend catches up the real data still replaces the empty state
  // with no user action needed; this only bounds how long we keep
  // insisting on "loading" before showing it as (probably temporarily)
  // empty.
  let uploadQueueFailCount = 0;
  let knownClientsFailCount = 0;
  const LOAD_GIVE_UP_AFTER = 3;
  /**
   * Whether the settle above was a give-up rather than a real answer.
   *
   * Settling stops the permanent spinner, but on its own it made the table
   * assert something it does not know: the empty state says "nobody is waiting
   * in your queue" when what happened is that nothing could be read. Polling
   * continues either way, so this only changes the copy shown in the meantime —
   * and clears the moment a request succeeds.
   */
  let uploadQueueLoadFailed = $state(false);
  let knownClientsLoadFailed = $state(false);
  // Requests still outstanding per poll. A tick is skipped while one is: the
  // backend answers each from the network task with up to a 10 s reply
  // timeout, so a 3 s tick would otherwise stack copies of the same request
  // behind a busy task. The generation counters above still decide which
  // answer lands when a user action refreshes on top of a poll.
  let uploadQueueInFlight = 0;
  let knownClientsInFlight = 0;
  let knownCountsInFlight = 0;
  let friendHashesInFlight = 0;

  async function refreshUploadQueue() {
    const gen = ++uploadQueueGen;
    uploadQueueInFlight++;
    try {
      const data = await getUploadQueue();
      if (!mounted || gen !== uploadQueueGen) return;
      uploadQueueClients = data;
      uploadQueueLoaded = true;
      uploadQueueFailCount = 0;
      uploadQueueLoadFailed = false;
    } catch (e) {
      // Network task may be momentarily busy (try_send full). Leave the
      // last good snapshot in place rather than flashing the table empty.
      console.warn('Failed to refresh upload queue:', e);
      if (!mounted || gen !== uploadQueueGen) return;
      if (!uploadQueueLoaded && ++uploadQueueFailCount >= LOAD_GIVE_UP_AFTER) {
        uploadQueueLoaded = true;
        uploadQueueLoadFailed = true;
      }
    } finally {
      uploadQueueInFlight--;
    }
  }
  /** Refresh just the tab-label counts. Cheap enough to run on any tab. */
  async function refreshKnownCounts() {
    const gen = ++knownCountsGen;
    knownCountsInFlight++;
    try {
      const counts = await getKnownClientCounts();
      if (!mounted || gen !== knownCountsGen) return;
      knownCounts = counts;
    } catch (e) {
      // Leave the last good figures up rather than blanking the labels; the
      // next tick retries.
      console.warn('Failed to refresh known client counts:', e);
    } finally {
      knownCountsInFlight--;
    }
  }

  async function refreshKnownClients(refreshBadges = true) {
    const gen = ++knownClientsGen;
    const countGen = ++knownCountsGen;
    knownClientsInFlight++;
    try {
      const snap = await getKnownClients();
      if (!mounted || gen !== knownClientsGen) return;
      knownClients = snap.clients;
      // The snapshot's counts were taken with the rows they describe, so they
      // are a stricter answer than the counts poll can give.
      if (countGen === knownCountsGen) knownCounts = snap.counts;
      knownClientsLoaded = true;
      knownClientsFailCount = 0;
      knownClientsLoadFailed = false;
      // Force-refresh Trust badges so manual bans / score changes appear
      // without leaving the tab.
      //
      // Every mounted row, every poll, in one `getPeerReputationBatch` command.
      // Rows scrolled into view between polls are fetched as they appear.
      if (refreshBadges) {
        const hashes = displayedKnownClients.map((k) => k.user_hash);
        if (hashes.length > 0) {
          void refreshReputations(hashes, true);
        }
      }
    } catch (e) {
      console.warn('Failed to refresh known clients:', e);
      if (!mounted || gen !== knownClientsGen) return;
      if (!knownClientsLoaded && ++knownClientsFailCount >= LOAD_GIVE_UP_AFTER) {
        knownClientsLoaded = true;
        knownClientsLoadFailed = true;
      }
    } finally {
      knownClientsInFlight--;
    }
  }

  /** The poll ticks' entry points: each skips while its previous request is
   *  still unanswered. */
  function pollUploadQueue() {
    if (uploadQueueInFlight === 0) void refreshUploadQueue();
  }
  function pollKnownClients() {
    if (knownClientsInFlight === 0) void refreshKnownClients();
    if (friendHashesInFlight === 0) void refreshFriendHashes();
  }
  function pollKnownCounts() {
    if (knownCountsInFlight === 0) void refreshKnownCounts();
  }

  /** Per-hash reputation cache. Populated lazily when the Known
   *  Clients tab refreshes. Missing entries render as the "unknown"
   *  badge until the fetch resolves; null entries mean the backend
   *  tracker had no record at the time of the fetch — we still allow
   *  null entries to be re-fetched on subsequent polls so a peer that
   *  the tracker only later observes can graduate to a real
   *  reputation badge without the user having to leave and revisit
   *  the tab.
   *
   *  Using a plain object because Svelte 5 `$state` needs reference
   *  churn for reactivity on nested mutations; `= { ...map, key: v }`
   *  at update time is cheap at the sizes we expect (<1000 known
   *  clients) and keeps the dependent computations reactive. */
  let reputationMap = $state<Record<string, PeerReputationInfo | null>>({});
  let reputationInFlight = new Set<string>();
  /** Hashes a fetch has answered, a `null` "no record" included. */
  const reputationAnswered = new Set<string>();

  async function refreshReputations(hashes: string[], force = false) {
    // Skip hashes currently in flight. Answered hashes are re-fetched only
    // when `force` is set (Known Clients poll), so score / ban changes and a
    // peer the tracker only later records surface on the poll's cadence;
    // otherwise only hashes never answered are eligible (rows scrolled in).
    const targets = hashes.filter(
      (h) => (force || !reputationAnswered.has(h)) && !reputationInFlight.has(h),
    );
    if (targets.length === 0) return;
    for (const h of targets) reputationInFlight.add(h);
    // One command for the whole set. Every answer comes from the same
    // in-memory tracker, so the per-hash fan-out this replaces bought nothing
    // and cost a slot in the backend's bounded command channel per row — which
    // is what surfaced as unrelated actions failing with "Network busy" while
    // this tab was open.
    let fetched: Record<string, PeerReputationInfo | null> = {};
    try {
      fetched = await getPeerReputationBatch(targets);
      for (const h of targets) reputationAnswered.add(h);
    } catch (e) {
      // Leave the cache as it was; the poll retries. Clearing entries here
      // would flash every badge back to "unknown" on one transient failure.
      console.warn('Failed to refresh peer reputations:', e);
    }
    // Always clear in-flight markers — an early unmount return used to
    // leak hashes permanently blocked from future fetches.
    for (const h of targets) reputationInFlight.delete(h);
    if (!mounted) return;
    // A hash the backend could not parse is absent from the response rather
    // than null, so only assign what came back.
    const next = { ...reputationMap };
    for (const h of targets) {
      if (h in fetched) next[h] = fetched[h];
    }
    reputationMap = next;
  }

  // Split the SecIdent ledger: Ember-bound peers live on the Ember tab
  // and must not also appear on the eD2K tab. `ember_hash` is set only
  // after a verified hello binding (or a live queue fallback).
  let knownSplit = $derived.by(() => {
    const ed2k: KnownClient[] = [];
    const ember: KnownClient[] = [];
    for (const kc of knownClients) {
      if (kc.ember_hash) ember.push(kc);
      else ed2k.push(kc);
    }
    return { ed2k, ember };
  });
  let showingEmberKnown = $derived(bottomView === 'known_ember');
  let knownLedger = $derived(showingEmberKnown ? knownSplit.ember : knownSplit.ed2k);
  // Records the ledger holds for the showing tab. Larger than `knownLedger`
  // once the backend trims the tab to its most recently seen peers.
  let knownLedgerTotal = $derived(Math.max(
    knownLedger.length,
    (showingEmberKnown ? knownCounts?.ember_total : knownCounts?.ed2k_total) ?? 0,
  ));

  // --- Known-peers sub-toolbar state ---
  // Filter string applied case-insensitively across user_hash, last_known_ip,
  // country_code, and (when the peer is a friend) the friend nickname so a
  // user can find a peer they know about by any cue available to them.
  let knownFilter = $state('');
  // Set of friend user-hashes (lowercased hex). Refreshed when the Known
  // Clients tab is opened — friend status doesn't churn at sub-second
  // granularity so we don't need a separate poll.
  let friendSummary = $derived.by(() => {
    const hashes = new Set<string>();
    const nicks: Record<string, string> = {};
    const mutuals: Record<string, FriendInfo> = {};
    for (const f of $friendsList) {
      const lower = f.user_hash.toLowerCase();
      hashes.add(lower);
      if (f.nickname) nicks[lower] = f.nickname;
      if (f.mutual && !f.removed_you) mutuals[lower] = f;
    }
    return { hashes, nicks, mutuals };
  });
  let friendHashSet = $derived(friendSummary.hashes);
  let friendNickById = $derived(friendSummary.nicks);
  /** Mutual friends keyed by lowercase Ember hash; clicking Browse on a peer
   *  in this map opens Ember's friend-browse protocol instead of eD2K View Files. */
  let mutualFriendById = $derived(friendSummary.mutuals);
  /** Peers that refused our eD2K browse this session, so active upload rows
   *  lose their "B" badge on the spot before the next transfer delta lands. */
  let deniedBrowseHashes = $state<Set<string>>(new Set());
  let deniedBrowseAddrs = $state<Set<string>>(new Set());

  function mutualFriendFor(hash: string | null | undefined): FriendInfo | null {
    if (!hash) return null;
    return mutualFriendById[hash.toLowerCase()] ?? null;
  }
  // By `friend_hash`, never `ember_hash`: that can be a friend's public key
  // replayed by someone else (see `KnownClient.friend_hash`).
  function isKnownFriend(kc: KnownClient): boolean {
    const id = kc.friend_hash?.toLowerCase();
    return kc.is_friend || (id != null && friendHashSet.has(id));
  }
  function friendNickOf(kc: KnownClient): string | undefined {
    const id = kc.friend_hash?.toLowerCase();
    return id ? friendNickById[id] : undefined;
  }
  // Click-to-copy feedback. Cleared after a short delay so the badge
  // doesn't linger after the user moves on.
  let knownCopiedHash = $state<string | null>(null);
  let knownCopyTimer: ReturnType<typeof setTimeout> | undefined;
  async function copyKnownHash(hash: string) {
    if (!(await copyToClipboard(hash))) {
      transferError = m.search_copy_failed();
      return;
    }
    knownCopiedHash = hash;
    if (knownCopyTimer !== undefined) clearTimeout(knownCopyTimer);
    knownCopyTimer = setTimeout(() => {
      knownCopiedHash = null;
      knownCopyTimer = undefined;
    }, 1400);
  }

  // Manual bans, keyed by lowercase user hash to the id the ban was stored
  // under, which is what an unban has to name. The Trust badge cannot stand in
  // for this: its reputation mirror of a manual ban expires, the ban does not.
  let bannedIds = $state<Map<string, string>>(new Map());
  async function refreshBanned() {
    try {
      const peers = await getBannedPeers();
      if (!mounted) return;
      bannedIds = new Map(peers.map((p) => [p.user_hash.toLowerCase(), p.user_hash]));
    } catch (e) {
      // Non-fatal: without the list every peer just offers Ban.
      console.warn('Failed to load banned peers:', e);
    }
  }
  function bannedIdOf(userHash: string | null | undefined): string | undefined {
    return userHash ? bannedIds.get(userHash.toLowerCase()) : undefined;
  }
  async function unbanUser(userHash: string, name: string) {
    const id = bannedIdOf(userHash);
    if (!id) return;
    await unbanPeer(id);
    const next = new Map(bannedIds);
    next.delete(userHash.toLowerCase());
    bannedIds = next;
    // Same invalidation as a ban, so the Trust badge drops "banned" now.
    const reps = { ...reputationMap };
    delete reps[userHash];
    reputationMap = reps;
    void refreshReputations([userHash], true);
    showInfo(m.transfers_unbanned_user({ name }));
  }

  async function refreshFriendHashes() {
    friendHashesInFlight++;
    try {
      const ticket = beginFriendsListFetch();
      const list = await getFriends();
      if (!mounted) return;
      // Share the rows rather than keeping them to this page; the ticket stops
      // a slow load here from landing on top of a newer one elsewhere.
      commitFriendsList(ticket, list);
    } catch (e) {
      // Non-fatal: an unavailable friends list just means we won't
      // mark friend rows. The rest of the table still renders.
      console.warn('Failed to load friend hashes for known peers:', e);
    } finally {
      friendHashesInFlight--;
    }
  }

  // Filtered + sorted view that the table actually iterates over. Search
  // matches any of: user_hash (full or truncated form the user might have
  // copied), last IP, country code, the peer's Hello name, its client
  // software, or — when the row is a friend — the friend nickname. Empty
  // filter passes through everything.
  let filteredKnownClients = $derived.by(() => {
    const q = knownFilter.trim().toLowerCase();
    if (!q) return sortedKnownClients;
    return sortedKnownClients.filter((kc) => {
      const hash = kc.user_hash.toLowerCase();
      if (hash.includes(q)) return true;
      const ember = kc.ember_hash?.toLowerCase();
      if (ember && ember.includes(q)) return true;
      if (kc.last_known_ip && kc.last_known_ip.toLowerCase().includes(q)) return true;
      if (kc.country_code && kc.country_code.toLowerCase().includes(q)) return true;
      const nick = friendNickOf(kc) || kc.nickname;
      if (nick && nick.toLowerCase().includes(q)) return true;
      if (kc.peer_name && kc.peer_name.toLowerCase().includes(q)) return true;
      if (kc.client_software && kc.client_software.toLowerCase().includes(q)) return true;
      return false;
    });
  });
  // The upload queue and the known-peers ledger run to thousands of rows, so
  // only those near the viewport are mounted. The whole ledger is reachable;
  // it used to stop at its first 1,000 rows.
  let bottomPaneEl: HTMLDivElement | undefined = $state(undefined);

  // A tab's content eases in like the underline beneath the tab, rather than
  // the table swapping in a single frame. Not on the first draw.
  let bottomViewShown: string | null = null;
  $effect(() => {
    const view = bottomView;
    const el = untrack(() => bottomPaneEl);
    const first = bottomViewShown === null;
    bottomViewShown = view;
    if (first || !el || untrack(() => prefersReducedMotion.current) || typeof el.animate !== 'function') return;
    el.animate([{ opacity: 0.3 }, { opacity: 1 }], { duration: 160, easing: 'ease-out' });
  });
  const queueWindow = new TableWindow(() => filteredUploadQueueClients.length, {
    minRows: 150,
    rowHeight: 28,
    rowSelector: 'tr.queue-row',
  });
  const knownWindow = new TableWindow(() => filteredKnownClients.length, {
    minRows: 150,
    rowHeight: 30,
    rowSelector: 'tr.client-row',
  });
  $effect(() => {
    queueWindow.scroller = bottomPaneEl;
    knownWindow.scroller = bottomPaneEl;
  });
  let displayedKnownClients = $derived(knownWindow.slice(filteredKnownClients));
  // Trust badges for rows scrolled into view; the poll refreshes the rest.
  // Once scrolling settles: every step of the window would otherwise take a
  // slot in the backend's shared command channel.
  $effect(() => {
    if (!knownLedgerActive) return;
    const hashes = displayedKnownClients.map((k) => k.user_hash);
    if (hashes.length === 0) return;
    const timer = setTimeout(() => void refreshReputations(hashes), 250);
    return () => clearTimeout(timer);
  });

  // Top-line stats for the active known-peers tab. Computed off the
  // unfiltered split (eD2K or Ember) so totals match that tab's ledger
  // regardless of the current search. Friend count uses backend
  // is_friend with a live friendHashSet fallback after add/remove.
  let knownStats = $derived.by(() => {
    let totalUp = 0;
    let totalDown = 0;
    let friendCount = 0;
    for (const kc of knownLedger) {
      totalUp += kc.uploaded;
      totalDown += kc.downloaded;
      if (isKnownFriend(kc)) friendCount++;
    }
    return {
      total: knownLedger.length,
      friends: friendCount,
      totalUp,
      totalDown,
    };
  });

  $effect(() => {
    // Poll the upload queue for as long as this page is mounted, fast while
    // its own tab is showing and slowly otherwise.
    //
    // This used to stop entirely unless `bottomView === 'queued'`. The Queued
    // tab is not the default one, so on arriving at Transfers the queue was
    // read exactly once — by the mount-time fetch — and then left alone: the
    // count in the tab label went stale, and peers who joined the queue after
    // that never showed up. Reported as the queue not populating, with a
    // right-click "Reload" as the only thing that helped. That Reload is the
    // webview's own, and what it does is remount the page, which re-runs that
    // single fetch; hence also having to repeat it.
    //
    // Read through a `$derived` so that moving between two tabs that are both
    // "not the queue" doesn't tear down and rebuild the interval.
    const fast = queueTabActive;
    refreshUploadQueue();
    // Rebuilt rather than reused when the cadence changes, so switching to the
    // tab starts polling at the tab's rate instead of keeping the badge's.
    queuePollHandle = setInterval(
      () => {
        // Same gate as the known-clients poll below and every poll in the
        // stores: a minimized client has nobody to show a queue rank to.
        if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
          return;
        }
        pollUploadQueue();
      },
      fast ? QUEUE_POLL_INTERVAL_MS : QUEUE_BADGE_POLL_INTERVAL_MS,
    );
    // Skipping ticks while hidden means the first thing the user sees on
    // restoring the window is up to a full interval out of date, so pump
    // once on the way back.
    if (typeof document !== 'undefined' && queueVisibilityHandler === null) {
      queueVisibilityHandler = () => {
        if (document.visibilityState !== 'visible') return;
        pollUploadQueue();
      };
      document.addEventListener('visibilitychange', queueVisibilityHandler);
    }
    return () => {
      if (queuePollHandle !== null) {
        clearInterval(queuePollHandle);
        queuePollHandle = null;
      }
      if (typeof document !== 'undefined' && queueVisibilityHandler !== null) {
        document.removeEventListener('visibilitychange', queueVisibilityHandler);
        queueVisibilityHandler = null;
      }
    };
  });

  $effect(() => {
    // Same pattern as the queue poll, and for the same reason: both known-peer
    // tab labels carry a count, so the poll cannot stop when the tab is hidden.
    // It used to, which left "Known ED2K Peers (1678)" frozen at whatever the
    // last visit happened to see — or at the mount-time prime — for the rest of
    // the session.
    //
    // What changes off-tab is *what* is fetched, not just how often. The full
    // ledger joins a `spawn_blocking` database read and resolves an ident
    // state, credit ratio and GeoIP country for every one of up to
    // `MAX_CREDIT_RECORDS` rows; running that to keep two integers current
    // would cost more than the tabs are worth. `get_known_client_counts`
    // answers the same question without the database, the lookups or the
    // per-row allocation, so that is what runs on every other tab.
    //
    // Read through a `$derived` so moving between two tabs that are both "not
    // a known-peer tab" doesn't tear down and rebuild the interval.
    const onTab = knownLedgerActive;
    const pump = () => {
      if (onTab) {
        refreshKnownClients();
        // Friend hashes ride the ledger poll so add/remove from the Friends
        // page updates the markers while the tab stays open. The labels carry
        // no friend state, so the counts-only path does not need them.
        void refreshFriendHashes();
      } else {
        void refreshKnownCounts();
      }
    };
    pump();
    // Rebuilt rather than reused when the cadence changes, so arriving on the
    // tab starts polling at the ledger's rate instead of keeping the label's.
    knownPollHandle = setInterval(
      () => {
        // Every other poll in the app skips work while the window is
        // hidden; this one did not, so a minimized client kept sweeping
        // reputations forever.
        if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
          return;
        }
        if (onTab) pollKnownClients();
        else pollKnownCounts();
      },
      onTab ? KNOWN_POLL_INTERVAL_MS : KNOWN_BADGE_POLL_INTERVAL_MS,
    );
    // Skipping ticks while hidden means the first thing the user sees on
    // restoring the window is up to a full interval out of date, so pump
    // once on the way back — the same catch-up the network and transfer
    // stores do around their own visibility gates. Reads `bottomView` live
    // rather than closing over `onTab`, because this handler outlives the
    // effect run that registered it.
    if (typeof document !== 'undefined' && knownVisibilityHandler === null) {
      knownVisibilityHandler = () => {
        if (document.visibilityState !== 'visible') return;
        if (isKnownLedgerView(bottomView) && !uploadsCollapsed) pollKnownClients();
        else pollKnownCounts();
      };
      document.addEventListener('visibilitychange', knownVisibilityHandler);
    }
    return () => {
      if (knownPollHandle !== null) {
        clearInterval(knownPollHandle);
        knownPollHandle = null;
      }
      if (typeof document !== 'undefined' && knownVisibilityHandler !== null) {
        document.removeEventListener('visibilitychange', knownVisibilityHandler);
        knownVisibilityHandler = null;
      }
    };
  });

  // Sorted view of `knownClients` driven by the column-header click
  // state. Comparators are picked per-field so numeric columns sort
  // numerically (not lexicographically), date columns sort by the raw
  // unix epoch the backend supplies, and string columns are compared
  // case-insensitively. `null`/empty values are pushed to the end on
  // ascending sort and to the start on descending sort so the UI never
  // shows a block of "—" cells in the middle of the list.
  const KNOWN_IDENT_ORDER: Record<string, number> = {
    Verified: 0, Needed: 1, Unknown: 2, Failed: 3, BadGuy: 4,
  };
  let sortedKnownClients = $derived.by(() => {
    if (knownLedger.length === 0) return knownLedger;
    const sorted = [...knownLedger];
    const dir = knSortAsc ? 1 : -1;
    const cmpStr = (a: string | null | undefined, b: string | null | undefined) => {
      const ax = (a ?? '').toLowerCase();
      const bx = (b ?? '').toLowerCase();
      if (ax === bx) return 0;
      // Empty values return +1 here so that after the outer `raw * dir`
      // multiplication they land at the end on ascending sort and at
      // the start on descending sort — matching the derivation-level
      // comment above. Don't change to "last regardless of direction"
      // without also dropping the outer * dir flip on empties.
      if (!ax) return 1;
      if (!bx) return -1;
      return ax < bx ? -1 : 1;
    };
    const cmpNum = (a: number, b: number) => a === b ? 0 : (a < b ? -1 : 1);
    // Numeric IPv4 comparator for the Last IP column. `cmpStr` would
    // treat dotted-quad addresses as plain strings, which makes
    // "10.0.0.1" sort before "2.3.4.5" because '1' < '2' lexicographically.
    // Backend-produced IPs are always IPv4 (built from a u32 via
    // `Ipv4Addr::from(octets).to_string()`), so octet-wise compare is
    // both correct and sufficient — no IPv6 path to worry about. Falls
    // back to `cmpStr` on malformed input so a rogue value can't make
    // the whole column unorderable.
    const cmpIp = (a: string | null | undefined, b: string | null | undefined) => {
      const ax = a ?? '';
      const bx = b ?? '';
      if (ax === bx) return 0;
      if (!ax) return 1;
      if (!bx) return -1;
      const pa = ax.split('.');
      const pb = bx.split('.');
      if (pa.length !== 4 || pb.length !== 4) return cmpStr(ax, bx);
      for (let i = 0; i < 4; i++) {
        const na = Number(pa[i]);
        const nb = Number(pb[i]);
        if (!Number.isFinite(na) || !Number.isFinite(nb)) return cmpStr(ax, bx);
        if (na !== nb) return na < nb ? -1 : 1;
      }
      return 0;
    };
    sorted.sort((a, b) => {
      let raw: number;
      switch (knSortField) {
        case 'user_hash': {
          const nameOf = (kc: KnownClient) => {
            const nick = friendNickOf(kc) || kc.nickname;
            if (nick && nick.trim()) return nick;
            return showingEmberKnown ? (kc.ember_hash || kc.user_hash) : kc.user_hash;
          };
          raw = cmpStr(nameOf(a), nameOf(b));
          break;
        }
        case 'peer_name':
          raw = cmpStr(a.peer_name, b.peer_name);
          break;
        case 'country':
          raw = cmpStr(a.country_code, b.country_code);
          break;
        case 'client_software':
          raw = cmpStr(a.client_software, b.client_software);
          break;
        case 'last_known_ip':
          raw = cmpIp(a.last_known_ip, b.last_known_ip);
          break;
        case 'uploaded':
          raw = cmpNum(a.uploaded, b.uploaded);
          break;
        case 'downloaded':
          raw = cmpNum(a.downloaded, b.downloaded);
          break;
        case 'credit_ratio':
          raw = cmpNum(a.credit_ratio, b.credit_ratio);
          break;
        case 'ident_state':
          raw = cmpNum(
            KNOWN_IDENT_ORDER[a.ident_state] ?? 99,
            KNOWN_IDENT_ORDER[b.ident_state] ?? 99,
          );
          break;
        case 'last_seen':
          raw = cmpNum(a.last_seen, b.last_seen);
          break;
      }
      // Stable secondary sort by user_hash so equal primary keys produce
      // a deterministic order across re-renders / re-polls.
      if (raw === 0) return cmpStr(a.user_hash, b.user_hash);
      return raw * dir;
    });
    return sorted;
  });

  /** Sorted view of the upload queue snapshot, driven by the column-header
   *  click state. Empty country / name / software values go to the end on an
   *  ascending sort, as they do on the Known Peers table, and every comparison
   *  falls back to the row's own key so equal values resolve the same way on
   *  every re-poll instead of showing the backend's arrival order as movement. */
  let sortedUploadQueueClients = $derived.by(() => {
    if (uploadQueueClients.length === 0) return uploadQueueClients;
    const sorted = [...uploadQueueClients];
    const dir = quSortAsc ? 1 : -1;
    const cmpStr = (a: string | null | undefined, b: string | null | undefined) => {
      const ax = (a ?? '').toLowerCase();
      const bx = (b ?? '').toLowerCase();
      if (ax === bx) return 0;
      // +1 for empty so the outer `raw * dir` puts it last ascending; see the
      // matching note on `sortedKnownClients`.
      if (!ax) return 1;
      if (!bx) return -1;
      return ax < bx ? -1 : 1;
    };
    const cmpNum = (a: number, b: number) => (a === b ? 0 : a < b ? -1 : 1);
    sorted.sort((a, b) => {
      let raw = 0;
      switch (quSortField) {
        case 'country': raw = cmpStr(a.country_code, b.country_code); break;
        case 'peer_name': raw = cmpStr(a.peer_name, b.peer_name); break;
        case 'user_name': raw = cmpStr(a.user_hash || a.peer_ip, b.user_hash || b.peer_ip); break;
        case 'client_software': raw = cmpStr(a.client_software, b.client_software); break;
        case 'file_name':
          raw = a.file_name && b.file_name ? compareFileNames(a.file_name, b.file_name) : cmpStr(a.file_name, b.file_name);
          break;
        case 'wait_time': raw = cmpNum(a.wait_seconds, b.wait_seconds); break;
        case 'queue_rank': raw = cmpNum(a.queue_rank, b.queue_rank); break;
        case 'credit_ratio': raw = cmpNum(a.credit_ratio, b.credit_ratio); break;
        case 'transfer_history': raw = cmpNum(a.uploaded, b.uploaded); break;
        // Same trust ordering the Known Peers table sorts by, not the raw
        // code: the cell shows a translated label, so an alphabetical sort on
        // the wire string would match the displayed order in no locale.
        case 'ident_state':
          raw = cmpNum(
            KNOWN_IDENT_ORDER[a.ident_state] ?? 99,
            KNOWN_IDENT_ORDER[b.ident_state] ?? 99,
          );
          break;
      }
      if (raw === 0) return cmpNum(a.queue_rank, b.queue_rank);
      return raw * dir;
    });
    return sorted;
  });
  /** The backend sends an empty name when it cannot resolve the file. */
  function queueFileName(c: UploadQueueClient): string {
    return c.file_name || m.transfers_queue_unknown_file();
  }
  /** Matches the peer's name, user hash or IP, its client software, the file
   *  it waits for, or its country code. */
  let queueFilter = $state('');
  let filteredUploadQueueClients = $derived.by(() => {
    const q = queueFilter.trim().toLowerCase();
    if (!q) return sortedUploadQueueClients;
    return sortedUploadQueueClients.filter((c) =>
      queueFileName(c).toLowerCase().includes(q)
      || (c.peer_name || '').toLowerCase().includes(q)
      || (c.user_hash || '').toLowerCase().includes(q)
      || (c.peer_ip || '').toLowerCase().includes(q)
      || (c.client_software || '').toLowerCase().includes(q)
      || (c.country_code || '').toLowerCase().includes(q)
    );
  });
  let windowedQueueClients = $derived(queueWindow.slice(filteredUploadQueueClients));

  // --- Sorting ---
  type DlSortField = 'file_name' | 'total_size' | 'transferred' | 'completed_size' | 'speed' | 'progress' | 'sources' | 'priority' | 'status' | 'remaining' | 'last_seen_complete' | 'last_received' | 'category' | 'started_at';
  type UlSortField = 'country' | 'peer_name' | 'file_name' | 'speed' | 'transferred' | 'waited' | 'upload_time' | 'status' | 'client_software';
  // Every queue column says something per-row, so all of them sort. `user_name`
  // orders by the user hash the column actually shows (falling back to the
  // address, as the cell does), and `transfer_history` by what we sent them —
  // the first of the two figures in the cell.
  type QuSortField = 'country' | 'peer_name' | 'user_name' | 'client_software' | 'file_name' | 'wait_time' | 'queue_rank' | 'credit_ratio' | 'transfer_history' | 'ident_state';
  type KnSortField = 'country' | 'user_hash' | 'peer_name' | 'client_software' | 'last_known_ip' | 'uploaded' | 'downloaded' | 'credit_ratio' | 'ident_state' | 'last_seen';
  // No `file_name`: that column shows the parent download's name, which is the
  // same string on every row here, so sorting by it would do nothing.
  type ClSortField = 'country' | 'peer_name' | 'client_software' | 'origin' | 'speed' | 'downloaded' | 'parts' | 'status';
  const DL_SORT_FIELDS: DlSortField[] = ['file_name', 'total_size', 'transferred', 'completed_size', 'speed', 'progress', 'sources', 'priority', 'status', 'remaining', 'last_seen_complete', 'last_received', 'category', 'started_at'];
  const UL_SORT_FIELDS: UlSortField[] = ['country', 'peer_name', 'file_name', 'speed', 'transferred', 'waited', 'upload_time', 'status', 'client_software'];
  const QU_SORT_FIELDS: QuSortField[] = ['country', 'peer_name', 'user_name', 'client_software', 'file_name', 'wait_time', 'queue_rank', 'credit_ratio', 'transfer_history', 'ident_state'];
  const KN_SORT_FIELDS: KnSortField[] = ['country', 'user_hash', 'peer_name', 'client_software', 'last_known_ip', 'uploaded', 'downloaded', 'credit_ratio', 'ident_state', 'last_seen'];
  const CL_SORT_FIELDS: ClSortField[] = ['country', 'peer_name', 'client_software', 'origin', 'speed', 'downloaded', 'parts', 'status'];
  // localStorage can throw in private mode / on quota-exceeded, and
  // `loadStoredColumnWidths` runs during mount — an escaped throw there
  // aborted page initialization. The sort and column-setup persistence below
  // all goes through these; the handful of other accesses in this file carry
  // their own try/catch because they want to log or supply a default.
  function safeGetItem(key: string): string | null { try { return localStorage.getItem(key); } catch { return null; } }
  function safeSetItem(key: string, value: string) { try { localStorage.setItem(key, value); } catch { /* ignore */ } }
  function safeRemoveItem(key: string) { try { localStorage.removeItem(key); } catch { /* ignore */ } }
  let dlSortField: DlSortField = $state(DL_SORT_FIELDS.includes(safeGetItem('transfers-dl-sort-field') as DlSortField) ? safeGetItem('transfers-dl-sort-field') as DlSortField : 'file_name');
  let dlSortAsc = $state(safeGetItem('transfers-dl-sort-asc') !== 'false');
  let ulSortField: UlSortField = $state(UL_SORT_FIELDS.includes(safeGetItem('transfers-ul-sort-field') as UlSortField) ? safeGetItem('transfers-ul-sort-field') as UlSortField : 'file_name');
  let ulSortAsc = $state(safeGetItem('transfers-ul-sort-asc') !== 'false');
  // Default queue sort: rank ascending, which is the order the backend
  // snapshot already arrives in and the order eMule shows a queue in, so the
  // first paint is unchanged for anyone who never clicks a header.
  let quSortField: QuSortField = $state(QU_SORT_FIELDS.includes(safeGetItem('transfers-qu-sort-field') as QuSortField) ? safeGetItem('transfers-qu-sort-field') as QuSortField : 'queue_rank');
  let quSortAsc = $state(safeGetItem('transfers-qu-sort-asc') !== 'false');
  // Default Known Clients sort: most-recently-seen first. Matches the
  // backend snapshot's default ordering so the first paint is stable
  // even before the user picks a column. `dlSortAsc` semantics: true =
  // ascending in display order; for `last_seen` ascending means
  // oldest-first, so we invert the default to false (descending = newest
  // first) to match the backend.
  let knSortField: KnSortField = $state(KN_SORT_FIELDS.includes(safeGetItem('transfers-kn-sort-field') as KnSortField) ? safeGetItem('transfers-kn-sort-field') as KnSortField : 'last_seen');
  let knSortAsc = $state(safeGetItem('transfers-kn-sort-asc') === 'true');
  // Source/client list sort. `null` means "no column picked", which keeps the
  // activity-priority default (`sortSourcesByPriority`) these rows have always
  // used. A picked column wins outright — the whole point of the fix is that a
  // source's speed changing must not move its row.
  let clSortField: ClSortField | null = $state(CL_SORT_FIELDS.includes(safeGetItem('transfers-cl-sort-field') as ClSortField) ? safeGetItem('transfers-cl-sort-field') as ClSortField : null);
  let clSortAsc = $state(safeGetItem('transfers-cl-sort-asc') !== 'false');

  function toggleDlSort(field: DlSortField) {
    if (dlSortField === field) dlSortAsc = !dlSortAsc;
    else { dlSortField = field; dlSortAsc = true; }
    safeSetItem('transfers-dl-sort-field', dlSortField);
    safeSetItem('transfers-dl-sort-asc', String(dlSortAsc));
  }
  function toggleUlSort(field: UlSortField) {
    if (ulSortField === field) ulSortAsc = !ulSortAsc;
    else { ulSortField = field; ulSortAsc = true; }
    safeSetItem('transfers-ul-sort-field', ulSortField);
    safeSetItem('transfers-ul-sort-asc', String(ulSortAsc));
  }
  function toggleQuSort(field: QuSortField) {
    if (quSortField === field) {
      quSortAsc = !quSortAsc;
    } else {
      // Same "natural direction" rule as the Known Peers table: text reads
      // best A-Z, numbers largest-first. Rank is the exception among the
      // numbers — rank 1 is the front of the queue, so ascending is what
      // someone clicking it wants to see.
      quSortField = field;
      quSortAsc =
        field === 'country' ||
        field === 'peer_name' ||
        field === 'user_name' ||
        field === 'client_software' ||
        field === 'file_name' ||
        field === 'ident_state' ||
        field === 'queue_rank';
    }
    safeSetItem('transfers-qu-sort-field', quSortField);
    safeSetItem('transfers-qu-sort-asc', String(quSortAsc));
  }
  function toggleKnSort(field: KnSortField) {
    if (knSortField === field) {
      knSortAsc = !knSortAsc;
    } else {
      // First click on a new column picks the "natural" direction:
      // numeric/date columns default to descending (largest first),
      // string columns default to ascending (A-Z first). Matches the
      // sorting UX in eMule and most file managers.
      knSortField = field;
      knSortAsc =
        field === 'country' ||
        field === 'user_hash' ||
        field === 'peer_name' ||
        field === 'client_software' ||
        field === 'last_known_ip' ||
        field === 'ident_state';
    }
    safeSetItem('transfers-kn-sort-field', knSortField);
    safeSetItem('transfers-kn-sort-asc', String(knSortAsc));
  }
  /** Cycle a source-list column: ascending, descending, then back to the
   *  activity-priority default. The third step matters because that default is
   *  otherwise unreachable once a column has been picked, and it is the more
   *  useful ordering while a download is running. */
  function toggleClSort(field: ClSortField) {
    if (clSortField !== field) {
      clSortField = field;
      // Text columns read best A-Z; numbers and status read best largest- /
      // most-active-first, matching the Known Clients table.
      clSortAsc = field === 'country' || field === 'peer_name' || field === 'client_software' || field === 'origin';
    } else if (clSortAsc) {
      clSortAsc = false;
    } else {
      clSortField = null;
      clSortAsc = true;
    }
    if (clSortField) {
      safeSetItem('transfers-cl-sort-field', clSortField);
      safeSetItem('transfers-cl-sort-asc', String(clSortAsc));
    } else {
      safeRemoveItem('transfers-cl-sort-field');
      safeRemoveItem('transfers-cl-sort-asc');
    }
  }
  function sortArrow(current: string, field: string, asc: boolean): string {
    if (current !== field) return ' \u00A0';
    return asc ? ' \u25B2' : ' \u25BC';
  }

  // The backend's scheduling order (`TransferManager::priority_ordinal`):
  // Auto ranks below High.
  const priorityOrder: Record<string, number> = { release: 0, high: 1, auto: 2, normal: 3, low: 4, verylow: 5 };
  const statusOrder: Record<string, number> = { active: 0, verifying: 1, completing: 2, searching: 3, queued: 4, paused: 5, stopped: 6, hashing: 7, noneneeded: 8, insufficient: 9, failed: 10, completed: 11 };

  // Client-side EWMA speed tracker: computes speed from transferred-byte
  // deltas so the display works even when the backend reports speed=0.
  const speedHistory: Map<string, { ewma: number; lastTransferred: number; lastTime: number; row: Transfer }> = new Map();

  // Prune `speedHistory` entries for transfers that no longer exist in the
  // store. Without this the map grows unbounded for the life of the page
  // whenever the backend removes a transfer via an event path the UI's
  // local `speedHistory.delete(...)` callers don't cover (e.g. backend
  // finalise / retention policies, or peers dropping).
  $effect(() => {
    const list = $transfers;
    // Sweep only once a map outgrows the list; until then its stale entries
    // are bounded by the list size, and this runs on every store update.
    if (speedHistory.size <= list.length && uploadTooltipCache.size <= list.length) return;
    const liveIds = new Set(list.map((t) => t.id));
    if (speedHistory.size > liveIds.size) {
      for (const id of Array.from(speedHistory.keys())) {
        if (!liveIds.has(id)) speedHistory.delete(id);
      }
    }
    if (uploadTooltipCache.size > liveIds.size) {
      for (const id of Array.from(uploadTooltipCache.keys())) {
        if (!liveIds.has(id)) uploadTooltipCache.delete(id);
      }
    }
  });
  const EWMA_ALPHA = 0.3;
  const SPEED_STALE_MS = 12_000;

  // D8: EWMA updates run in a single $effect keyed on `$transfers`, not
  // inside sort comparators / templates. Previously every call site
  // mutated speedHistory as a side effect of reading, which made sort
  // order sensitive to call order and complicated reasoning.
  $effect(() => {
    const list = $transfers;
    const now = Date.now();
    for (const t of list) {
      const entry = speedHistory.get(t.id);
      if (!entry) {
        speedHistory.set(t.id, { ewma: 0, lastTransferred: t.transferred, lastTime: now, row: t });
        continue;
      }
      // The store keeps a row's object when nothing in it changed, so the
      // same object means no new bytes; only a live average can still decay.
      if (entry.row === t && entry.ewma === 0) continue;
      entry.row = t;
      const dt = (now - entry.lastTime) / 1000;
      if (dt < 0.5) continue;
      const bytesThisPeriod = t.transferred - entry.lastTransferred;
      if (bytesThisPeriod > 0) {
        const measuredSpeed = bytesThisPeriod / dt;
        entry.ewma = EWMA_ALPHA * measuredSpeed + (1 - EWMA_ALPHA) * entry.ewma;
        entry.lastTransferred = t.transferred;
        entry.lastTime = now;
      } else if (bytesThisPeriod < 0) {
        entry.ewma = 0;
        entry.lastTransferred = t.transferred;
        entry.lastTime = now;
      } else if (now - entry.lastTime > SPEED_STALE_MS) {
        entry.ewma = 0;
      }
    }
  });

  /** Resolve the rate to display for a transfer. Pure — does not mutate
   *  speedHistory; the EWMA is maintained by the $effect above. Prefers the
   *  backend's live rate and falls back to the local EWMA only when the
   *  backend momentarily reports 0. */
  function liveSpeed(t: Transfer): number {
    // Non-transferring states never have a live rate. Return 0 directly so the
    // local EWMA — which lingers for up to SPEED_STALE_MS (12 s) after bytes
    // stop moving — can't keep painting a stale speed on a row the user just
    // paused or stopped (or one that finished/failed).
    //
    // Searching / verifying / hashing are deliberately not here: they are in
    // `SPEED_DECAY_APPLIES`, so the backend decays their rate towards zero
    // rather than dropping it, and the row is meant to show that fade.
    if (IDLE_STATUSES.has(t.status)) {
      return 0;
    }
    if (t.direction === 'upload') {
      // Do not fall back to the transferred-byte EWMA for uploads: that
      // counter used to be payload (compression-inflated) and is sampled
      // against the time since the row appeared, which is how a fresh slot
      // printed 350 kB/s against a 200 kB/s cap (issue 115). Scale the
      // backend rates so the visible slot sum cannot exceed the limit in
      // force.
      if (t.speed <= 0) return 0;
      const scaled = t.speed * uploadSpeedScale;
      return uploadCap > 0 ? Math.min(scaled, uploadCap) : scaled;
    }
    if (t.speed > 0) return t.speed;
    // Under a byte a second is no rate: a stalled download that got a few
    // bytes after hours of none averages out to that, which gave it millions
    // of days left.
    const entry = speedHistory.get(t.id);
    if (entry && entry.ewma >= 1) return entry.ewma;
    return 0;
  }

  // The Speed columns' text. The live rate is recomputed on every progress
  // event, several times a second, and a block leaving the backend's window
  // moves it in a visible step, so printing it directly flickered too fast to
  // read. The text instead follows it once a second, easing towards it the way
  // eMule's list refreshes, and so does the time left, which would otherwise
  // stay as it was once a row with no more events stops. Sorting keeps reading
  // `liveSpeed`.
  const SHOWN_SPEED_REFRESH_MS = 1000;
  const SHOWN_SPEED_EASING = 0.5;
  let shownSpeeds = $state<Record<string, number>>({});
  function refreshShownSpeeds() {
    if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
    const next: Record<string, number> = {};
    for (const t of $transfers) {
      const live = liveSpeed(t);
      if (live <= 0) continue;
      const prev = shownSpeeds[t.id];
      next[t.id] = prev && prev > 0 ? prev + SHOWN_SPEED_EASING * (live - prev) : live;
    }
    // Even when empty: only cells still showing a rate read it, and one whose
    // rate came and went while Ember was hidden is cleared by nothing else.
    shownSpeeds = next;
  }
  $effect(() => {
    // Untracked: the refresh reads the rows and writes `shownSpeeds`, so a
    // tracked call would re-run this effect on every update instead of once.
    untrack(refreshShownSpeeds);
    const timer = setInterval(refreshShownSpeeds, SHOWN_SPEED_REFRESH_MS);
    return () => clearInterval(timer);
  });
  /** What a Speed cell prints. A row that stopped drops to 0 at once rather
   *  than waiting out the refresh; one that just started shows its live rate
   *  until the next refresh picks it up. */
  function shownSpeed(t: Transfer): number {
    const live = liveSpeed(t);
    if (live <= 0) return 0;
    return shownSpeeds[t.id] ?? live;
  }

  /** D23: pick the progress-bar fill colour for a download row. Respects
   *  both status (paused/stopped/verifying/completing/failed) and health
   *  (stalled / degraded) so an active row with bad health doesn't still
   *  render the healthy accent colour. */
  function downloadProgressColor(t: Transfer): string {
    if (t.status === 'failed') return 'var(--danger)';
    if (t.status === 'paused' || t.status === 'stopped') return 'var(--warning)';
    if (t.status === 'verifying' || t.status === 'completing' || t.status === 'completed') {
      return 'var(--success)';
    }
    if (t.status === 'active') {
      if (downloadCoverageComplete(t)) return 'var(--accent)';
      if (t.health === 'stalled') return 'var(--danger)';
      if (t.health === 'degraded') return 'var(--warning)';
    }
    return 'var(--accent)';
  }

  function etaSeconds(t: Transfer): number {
    const completed = t.completed_size ?? t.transferred;
    if (completed >= t.total_size) return Infinity;
    const speed = liveSpeed(t);
    if (speed <= 0) return Infinity;
    return (t.total_size - completed) / speed;
  }

  // One reused collator instead of the implicit per-comparison one
  // `String.prototype.localeCompare` allocates. `sortedActiveDownloads`
  // can re-sort on every `$transfers` update, so the name/category branches
  // below were paying for a collator per comparison at flush rate. Default
  // options, so ordering is unchanged. Mirrors the search page's
  // `sortCollator`.
  const sortCollator = new Intl.Collator();

  /** Shared download-sort comparator. D25 applies the same order to the
   *  Completed section so the user's sort preference isn't silently
   *  ignored for finished rows. */
  function compareDownloads(a: Transfer, b: Transfer): number {
    let cmp = 0;
    switch (dlSortField) {
      case 'file_name': cmp = compareFileNames(a.file_name, b.file_name); break;
      case 'total_size': cmp = a.total_size - b.total_size; break;
      case 'transferred': cmp = a.transferred - b.transferred; break;
      case 'completed_size': cmp = (a.completed_size || 0) - (b.completed_size || 0); break;
      // The rate the cell prints; see `displaySpeed`.
      case 'speed': cmp = displaySpeed(a) - displaySpeed(b); break;
      case 'progress': cmp = a.progress - b.progress; break;
      case 'sources': cmp = a.sources - b.sources; break;
      case 'priority': cmp = (priorityOrder[a.priority] ?? priorityOrder.normal) - (priorityOrder[b.priority] ?? priorityOrder.normal); break;
      case 'status': cmp = downloadStatusRank(a) - downloadStatusRank(b); break;
      case 'remaining': {
        const ea = etaSeconds(a), eb = etaSeconds(b);
        cmp = (isFinite(ea) ? ea : Number.MAX_SAFE_INTEGER) - (isFinite(eb) ? eb : Number.MAX_SAFE_INTEGER);
        break;
      }
      case 'last_seen_complete': cmp = (a.last_seen_complete ?? 0) - (b.last_seen_complete ?? 0); break;
      case 'last_received': cmp = (a.last_received ?? 0) - (b.last_received ?? 0); break;
      case 'category': cmp = sortCollator.compare(a.category || '', b.category || ''); break;
      case 'started_at': cmp = a.started_at - b.started_at; break;
    }
    if (cmp !== 0) return dlSortAsc ? cmp : -cmp;
    // Fixed-direction tie-break, as the upload sort has: the list is re-sorted
    // on every store update, and equal keys otherwise kept whatever order the
    // backend last emitted, so rows sharing a priority or status reshuffled.
    return compareFileNames(a.file_name, b.file_name) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  }

  /** What `compareDownloads` reads of a row for the current sort, or `null`
   *  when that moves with progress, so the order is only reused while it
   *  cannot have changed. Plain memos, not `$state`: they only spare work. */
  function downloadOrderKey(field: DlSortField): ((t: Transfer) => string) | null {
    const primary: ((t: Transfer) => string | number) | null =
      field === 'file_name' ? () => ''
      : field === 'total_size' ? (t) => t.total_size
      : field === 'priority' ? (t) => t.priority
      : field === 'status' ? (t) => downloadStatusRank(t)
      : field === 'category' ? (t) => t.category || ''
      : field === 'started_at' ? (t) => t.started_at
      : null;
    return primary && ((t) => `${primary(t)}\u0000${t.file_name}`);
  }
  const activeSortMemo = createSortMemo();
  const completedSortMemo = createSortMemo();

  let sortedActiveDownloads = $derived.by(() => {
    const token = `${dlSortField}:${dlSortAsc}`;
    return sortWithMemo(activeDownloads, compareDownloads, activeSortMemo, token, (t) => t.id, downloadOrderKey(dlSortField));
  });
  let sortedCompletedDownloads = $derived.by(() => {
    const token = `${dlSortField}:${dlSortAsc}`;
    return sortWithMemo(completedDownloads, compareDownloads, completedSortMemo, token, (t) => t.id, downloadOrderKey(dlSortField));
  });

  // --- Categories ---
  const BUILTIN_CATEGORIES = BUILTIN_DOWNLOAD_CATEGORIES;
  let userCategories = $derived($appSettings?.download_categories ?? []);
  let categoryCounts = $derived(countDownloadCategories(allDownloads));
  /** The filter chips: the built-in categories and the user's own, even while
   *  empty, then any other a download still carries (one the user has since
   *  deleted, say). */
  let categoryChips = $derived.by(() => {
    const out: string[] = [];
    const seen = new Set<string>();
    const add = (cat: string) => {
      if (!seen.has(cat)) { seen.add(cat); out.push(cat); }
    };
    for (const cat of BUILTIN_CATEGORIES) add(cat);
    for (const cat of userCategories) add(cat);
    for (const cat of Object.keys(categoryCounts).sort(sortCollator.compare)) add(cat);
    return out;
  });
  const CATEGORY_FILTER_KEY = 'transfers-category-filter';
  let categoryFilter = $state((() => {
    try { return localStorage.getItem(CATEGORY_FILTER_KEY) ?? ''; } catch { return ''; }
  })());
  $effect(() => {
    try { localStorage.setItem(CATEGORY_FILTER_KEY, categoryFilter); } catch { /* ignore */ }
  });
  let uncategorizedCount = $derived(countUncategorizedDownloads(allDownloads));
  /** "Uncategorized", for sorting a long list into categories: shown once any
   *  download has one, since before that it would list what All does. */
  let showUncategorizedChip = $derived(Object.keys(categoryCounts).length > 0);
  /** The saved filter only applies while its chip exists, so a category that
   *  emptied out cannot leave the list blank with nothing to click. */
  let activeCategory = $derived(
    categoryFilter === UNCATEGORIZED_FILTER
      ? (showUncategorizedChip ? categoryFilter : '')
      : (categoryChips.includes(categoryFilter) ? categoryFilter : ''),
  );
  // And is forgotten once the chips are known, or a download filed under it
  // days later would narrow the list, and the bulk actions, by itself.
  // Not before: until the settings load and the backend has restored the last
  // session's unfinished downloads, a chip that is coming may be missing.
  $effect(() => {
    if (!$transfersLoaded || $appSettings === null) return;
    if (categoryFilter && !activeCategory) categoryFilter = '';
  });
  let downloadsNarrowed = $derived(Boolean(transferFilter.trim() || activeCategory));
  /** How the bulk actions and their prompts name the narrowed view. */
  let narrowLabel = $derived(
    [
      activeCategory === UNCATEGORIZED_FILTER
        ? m.transfers_category_filter_uncategorized()
        : activeCategory ? categoryLabel(activeCategory) : '',
      transferFilter.trim(),
    ].filter(Boolean).join(' · '),
  );
  function clearDownloadFilters() {
    transferFilter = '';
    categoryFilter = '';
  }

  let filteredActiveDownloads = $derived.by(() => {
    const query = transferFilter.trim().toLowerCase();
    const pool = activeCategory ? sortedActiveDownloads.filter((t) => inCategoryFilter(t.category, activeCategory)) : sortedActiveDownloads;
    if (!query) return pool;
    return pool.filter((t) =>
      t.file_name.toLowerCase().includes(query)
      || t.file_hash.toLowerCase().includes(query)
      || (t.category || '').toLowerCase().includes(query)
      || dlStatusLabel(t).toLowerCase().includes(query)
      // D24: also match peer fields so the shared filter actually works
      // against visible peer-name cells.
      || (t.peer_name || '').toLowerCase().includes(query)
      || (t.peer_id || '').toLowerCase().includes(query)
    );
  });
  let filteredCompletedDownloads = $derived.by(() => {
    const query = transferFilter.trim().toLowerCase();
    const pool = activeCategory ? sortedCompletedDownloads.filter((t) => inCategoryFilter(t.category, activeCategory)) : sortedCompletedDownloads;
    if (!query) return pool;
    return pool.filter((t) =>
      t.file_name.toLowerCase().includes(query)
      || t.file_hash.toLowerCase().includes(query)
      || (t.category || '').toLowerCase().includes(query)
      || dlStatusLabel(t).toLowerCase().includes(query)
      || (t.peer_name || '').toLowerCase().includes(query)
      || (t.peer_id || '').toLowerCase().includes(query)
    );
  });
  let filteredActiveUploads = $derived.by(() => {
    const query = transferFilter.trim().toLowerCase();
    if (!query) return sortedActiveUploads;
    return sortedActiveUploads.filter((t) =>
      t.file_name.toLowerCase().includes(query)
      || (t.peer_name || '').toLowerCase().includes(query)
      || (t.peer_id || '').toLowerCase().includes(query)
      || (t.client_software || '').toLowerCase().includes(query)
      || ulStatusLabel(t).toLowerCase().includes(query)
    );
  });

  // Upload, queue, known-peer and source rows each keep one Tab stop per table:
  // the row last focused, else the first one drawn.
  let ulFocusId = $state<string | null>(null);
  let knownFocusHash = $state<string | null>(null);
  let ulTabStopId = $derived(
    ulFocusId && filteredActiveUploads.some((t) => t.id === ulFocusId)
      ? ulFocusId
      : (filteredActiveUploads[0]?.id ?? null),
  );
  let knownTabStopHash = $derived(
    knownFocusHash && displayedKnownClients.some((kc) => kc.user_hash === knownFocusHash)
      ? knownFocusHash
      : (displayedKnownClients[0]?.user_hash ?? null),
  );
  let queueFocusKey = $state<string | null>(null);
  let queueTabStopKey = $derived.by(() => {
    const keys = windowedQueueClients.map(queueRowKey);
    return queueFocusKey && keys.includes(queueFocusKey) ? queueFocusKey : (keys[0] ?? null);
  });
  /** Shared by the sources drawer and the Download Clients tab, which list the
   *  same sources; each has its own Tab stop (`tabStopSource`). */
  let sourceFocusKey = $state<string | null>(null);
  function tabStopSource(rows: SourceInfo[]): string | null {
    if (sourceFocusKey && rows.some((s) => sourceRowKey(s) === sourceFocusKey)) return sourceFocusKey;
    return rows[0] ? sourceRowKey(rows[0]) : null;
  }
  let knownCtxMenuEl: HTMLDivElement | undefined = $state(undefined);
  /** Where focus was when the Menu key opened the known-peer menu, handed
   *  back when Escape closes it or one of its items is picked. */
  let knownCtxReturnFocus: HTMLElement | null = null;

  /** Arrow keys between the rows of the upload, queue, known-peer and source
   *  tables, and the Menu key or Shift+F10 for the focused row's menu: Browse,
   *  Ban, Unban and Add Friend live only there. */
  function onBottomRowKeydown(
    e: KeyboardEvent & { currentTarget: HTMLElement },
    index: number,
    count: number,
    focusRow: (index: number) => void,
    openMenu: (e: MouseEvent) => void,
  ) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    let next: number | null = null;
    if (e.key === 'ArrowDown') next = Math.min(count - 1, index + 1);
    else if (e.key === 'ArrowUp') next = Math.max(0, index - 1);
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = count - 1;
    if (next !== null) {
      e.preventDefault();
      focusRow(next);
      return;
    }
    if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
      e.preventDefault();
      swallowKeyboardContextMenu();
      const rect = e.currentTarget.getBoundingClientRect();
      openMenu(new MouseEvent('contextmenu', {
        cancelable: true,
        clientX: rect.left + Math.min(24, rect.width / 2),
        clientY: rect.top + Math.min(16, rect.height / 2),
      }));
    }
  }

  function focusUploadRow(index: number) {
    const t = filteredActiveUploads[index];
    if (!t) return;
    ulFocusId = t.id;
    void tick().then(() => {
      uploadTableEl?.querySelector<HTMLElement>(`tr[data-upload-id="${CSS.escape(t.id)}"]`)?.focus();
    });
  }

  function openUploadMenuFromKey(e: MouseEvent, t: Transfer, row: HTMLElement) {
    onCtx(e, t, 'upload');
    ctxReturnFocus = row;
    void tick().then(() => ctxMenuEl?.querySelector<HTMLElement>('.ctx-item:not([disabled])')?.focus());
  }

  function focusKnownRow(index: number) {
    const kc = filteredKnownClients[index];
    if (!kc) return;
    knownFocusHash = kc.user_hash;
    knownWindow.reveal(index, knownTableEl?.tHead?.getBoundingClientRect().height ?? 0);
    void tick().then(() => {
      knownTableEl?.querySelector<HTMLElement>(`tr[data-user-hash="${CSS.escape(kc.user_hash)}"]`)?.focus();
    });
  }

  function openKnownMenuFromKey(e: MouseEvent, kc: KnownClient, row: HTMLElement) {
    onKnownCtx(e, kc);
    knownCtxReturnFocus = row;
    void tick().then(() => knownCtxMenuEl?.querySelector<HTMLElement>('.ctx-item:not([disabled])')?.focus());
  }

  function focusQueueRow(index: number) {
    const q = filteredUploadQueueClients[index];
    if (!q) return;
    const key = queueRowKey(q);
    queueFocusKey = key;
    queueWindow.reveal(index, queueTableEl?.tHead?.getBoundingClientRect().height ?? 0);
    void tick().then(() => {
      queueTableEl?.querySelector<HTMLElement>(`tr[data-queue-key="${CSS.escape(key)}"]`)?.focus();
    });
  }

  function openQueueMenuFromKey(e: MouseEvent, q: UploadQueueClient, row: HTMLElement) {
    onQueueCtx(e, q);
    queueCtxReturnFocus = row;
  }

  /** Focus one of the source rows `rows` drawn in `table`. */
  function focusSourceRow(rows: SourceInfo[], table: HTMLTableElement | undefined, index: number) {
    const src = rows[index];
    if (!src) return;
    const key = sourceRowKey(src);
    sourceFocusKey = key;
    void tick().then(() => {
      table?.querySelector<HTMLElement>(`tr[data-source-key="${CSS.escape(key)}"]`)?.focus();
    });
  }

  function openSourceMenuFromKey(e: MouseEvent, t: Transfer, src: SourceInfo, row: HTMLElement) {
    onSourceCtx(e, t, src);
    sourceCtxReturnFocus = row;
  }

  // Removed `filteredCompletedUploads`, `filteredFailedUploads`,
  // `filteredQueuedUploads` derivations — they fed UI sections that no
  // longer exist (terminal upload rows are dropped from the store, and
  // the queued tab now uses `uploadQueueClients` from a backend snapshot
  // rather than a `Transfer`-status filter).

  let visibleActiveDownloadIds = $derived.by(() => new Set(filteredActiveDownloads.map((t) => t.id)));

  // Every row the user can currently click or tick, in render order: the
  // active rows and the completed/failed ones (which only exist on screen
  // while that section is expanded), in whichever order `completedFirst`
  // draws them. Selection, shift-ranges and arrow-key navigation all walk
  // this list so finished rows can be picked in bulk and removed, instead of
  // one right-click at a time.
  let filteredSelectableDownloads = $derived.by(() => {
    if (completedCollapsed) return filteredActiveDownloads;
    return completedFirst
      ? [...filteredCompletedDownloads, ...filteredActiveDownloads]
      : [...filteredActiveDownloads, ...filteredCompletedDownloads];
  });
  // Rows drawn above each section's first, so the stripes run on unbroken
  // from one section into the next.
  let dlActiveStripeOffset = $derived(completedFirst && !completedCollapsed ? filteredCompletedDownloads.length : 0);
  let dlCompletedStripeOffset = $derived(completedFirst ? 0 : filteredActiveDownloads.length);
  let visibleSelectableDownloadIds = $derived.by(() => new Set(filteredSelectableDownloads.map((t) => t.id)));

  // --- Downloads table windowing ---
  // Both sections render only the rows near the viewport, with spacer rows
  // standing in for the rest. Selection, sorting and the context menu all work
  // on the lists above, not on DOM rows, so none of them notice.
  const DL_WINDOW_MIN_ROWS = 80;
  const DL_WINDOW_OVERSCAN = 12;
  let downloadsScrollEl: HTMLDivElement | undefined = $state(undefined);
  let dlActiveTopPadEl: HTMLTableRowElement | undefined = $state(undefined);
  let dlCompletedTopPadEl: HTMLTableRowElement | undefined = $state(undefined);
  let dlRowHeight = $state(22);
  let dlExpandedExtra = $state(0);
  let dlActiveBodyTop = $state(0);
  let dlCompletedBodyTop = $state(0);
  let dlViewportHeight = $state(600);
  let dlExpandedIndex = $derived(
    expandedTransferId ? filteredActiveDownloads.findIndex((t) => t.id === expandedTransferId) : -1,
  );
  let dlActiveWindow = $derived(
    computeSegmentWindow({
      total: filteredActiveDownloads.length,
      bodyTop: dlActiveBodyTop,
      viewportHeight: dlViewportHeight,
      rowHeight: dlRowHeight,
      expandedIndex: dlExpandedIndex,
      expandedExtra: dlExpandedExtra,
      overscan: DL_WINDOW_OVERSCAN,
      minRows: DL_WINDOW_MIN_ROWS,
    }),
  );
  let dlCompletedWindow = $derived(
    computeSegmentWindow({
      total: completedCollapsed ? 0 : filteredCompletedDownloads.length,
      bodyTop: dlCompletedBodyTop,
      viewportHeight: dlViewportHeight,
      rowHeight: dlRowHeight,
      overscan: DL_WINDOW_OVERSCAN,
      minRows: DL_WINDOW_MIN_ROWS,
    }),
  );
  let dlActiveSlice = $derived(filteredActiveDownloads.slice(dlActiveWindow.start, dlActiveWindow.end));
  let dlCompletedSlice = $derived(
    completedCollapsed ? [] : filteredCompletedDownloads.slice(dlCompletedWindow.start, dlCompletedWindow.end),
  );

  /** Read the geometry the window depends on. Only the DOM knows where each
   *  section starts (banners and the header sit above it) and how tall a row
   *  and the open source block really are.
   *
   *  The row height is taken only when `takeRowHeight`, which a re-measure
   *  caused by the window itself moving does not ask for. Rows differ in
   *  height a little (a flag in one, a badge in another), so each window
   *  measures a slightly different height; adopting it then picked another
   *  window, which re-measured, which picked the first again, until Svelte
   *  stopped the loop with `effect_update_depth_exceeded` mid-scroll. The same
   *  feedback the search results and `TableWindow` refuse with
   *  `adoptRowHeight`. */
  function measureDownloadWindow(takeRowHeight = true) {
    const scroller = downloadsScrollEl;
    if (!scroller) return;
    const top = scroller.getBoundingClientRect().top;
    dlViewportHeight = scroller.clientHeight;
    if (dlActiveTopPadEl) dlActiveBodyTop = dlActiveTopPadEl.getBoundingClientRect().top - top;
    if (dlCompletedTopPadEl) dlCompletedBodyTop = dlCompletedTopPadEl.getBoundingClientRect().top - top;
    const table = downloadTableEl;
    if (!table) return;
    if (takeRowHeight) {
      // Sample up to 8 rendered rows instead of querying every row in the table.
      const rows = table.querySelectorAll<HTMLTableRowElement>('tr.dl-row:not(.expanded)');
      const sample = Math.min(rows.length, 8);
      let sum = 0;
      for (let i = 0; i < sample; i++) sum += rows[i].getBoundingClientRect().height;
      if (sample > 0) dlRowHeight = adoptRowHeight(dlRowHeight, sum / sample);
    }
    if (!expandedTransferId) {
      dlExpandedExtra = 0;
      return;
    }
    // Measured only while the block is rendered; off screen it keeps the
    // last height, which is what its spacer already accounts for.
    const expanded = table.querySelector<HTMLTableRowElement>('tr.dl-row.expanded');
    if (!expanded) return;
    let firstChild: HTMLTableRowElement | null = null;
    let lastChild: HTMLTableRowElement | null = null;
    for (
      let el = expanded.nextElementSibling;
      el instanceof HTMLTableRowElement && el.classList.contains('source-child-row');
      el = el.nextElementSibling
    ) {
      if (!firstChild) firstChild = el;
      lastChild = el;
    }
    dlExpandedExtra =
      firstChild && lastChild
        ? Math.max(0, lastChild.getBoundingClientRect().bottom - firstChild.getBoundingClientRect().top)
        : 0;
  }

  let dlScrollRaf = 0;
  function onDownloadsScroll() {
    if (dlScrollRaf) return;
    dlScrollRaf = requestAnimationFrame(() => {
      dlScrollRaf = 0;
      measureDownloadWindow(false);
    });
  }

  // Re-measure after anything that moves rows or changes what is rendered.
  // Track `expandedSources.length` rather than the array reference so per-source
  // speed/status ticks do not re-measure layout on every event.
  $effect(() => {
    void filteredActiveDownloads.length;
    void filteredCompletedDownloads.length;
    void completedCollapsed;
    void completedFirst;
    void expandedTransferId;
    void expandedSources.length;
    void loadingSources;
    void (sourceParts !== null);
    untrack(() => measureDownloadWindow());
  });
  // And after the window itself moves, for where the sections and the open
  // source block now sit — but not the row height, which the window is
  // computed from: see `measureDownloadWindow`.
  $effect(() => {
    void dlActiveWindow.start;
    void dlActiveWindow.end;
    void dlCompletedWindow.start;
    void dlCompletedWindow.end;
    untrack(() => measureDownloadWindow(false));
  });

  $effect(() => {
    const el = downloadsScrollEl;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => measureDownloadWindow());
    ro.observe(el);
    return () => {
      ro.disconnect();
      if (dlScrollRaf) cancelAnimationFrame(dlScrollRaf);
      dlScrollRaf = 0;
    };
  });

  /** Scroll a download row into view: arrow-key navigation can move the
   *  selection onto a row the window has not rendered. */
  function revealDownloadRow(id: string) {
    const scroller = downloadsScrollEl;
    if (!scroller) return;
    measureDownloadWindow();
    const headerHeight = downloadTableEl?.tHead?.getBoundingClientRect().height ?? 0;
    let rowTop: number;
    const activeIdx = filteredActiveDownloads.findIndex((t) => t.id === id);
    if (activeIdx >= 0) {
      rowTop = dlActiveBodyTop + segmentRowOffset(activeIdx, dlRowHeight, dlExpandedIndex, dlExpandedExtra);
    } else {
      const completedIdx = completedCollapsed ? -1 : filteredCompletedDownloads.findIndex((t) => t.id === id);
      if (completedIdx < 0) return;
      rowTop = dlCompletedBodyTop + segmentRowOffset(completedIdx, dlRowHeight);
    }
    const rowBottom = rowTop + dlRowHeight;
    if (rowTop < headerHeight) {
      scroller.scrollTop += rowTop - headerHeight;
    } else if (rowBottom > scroller.clientHeight) {
      scroller.scrollTop += rowBottom - scroller.clientHeight;
    } else {
      return;
    }
    measureDownloadWindow();
  }

  /** The focused row, for the footer and the clients pane. */
  let selectedTransfer = $derived.by(() => {
    if (!focusedDlId) return null;
    return allDownloads.find((t) => t.id === focusedDlId) ?? null;
  });

  let selectedDownloadCount = $derived(selectedDownloadIds.length);

  function resolveLastClickedDlIndex(): number {
    if (!lastClickedDlId) return -1;
    return filteredSelectableDownloads.findIndex((t) => t.id === lastClickedDlId);
  }

  /** A click on a row focuses it and nothing else: ticking is the box's job,
   *  so Shift- and Ctrl-clicks on a row no longer build a ticked set either
   *  (Shift-click on the boxes still ticks a range). */
  function onDownloadRowClick(e: MouseEvent, t: Transfer) {
    // No text selection from a Shift-click.
    if (e.shiftKey) e.preventDefault();
    focusedDlId = t.id;
    lastClickedDlId = t.id;
  }

  /** Double-click or Enter on a row: a finished download opens its file, a
   *  running one shows its sources. */
  /** A finished download's file: opened on the desktop; on emberd, which runs
   *  on another computer, saved to the one this browser is on. */
  async function openFinished(t: Transfer) {
    if (!isServer) return openFile(t.id);
    if (t.completed_path) return saveToThisComputer(t.completed_path);
  }

  function activateDownloadRow(t: Transfer) {
    if (t.status === 'completed') {
      void openFinished(t).catch((e: unknown) => { transferError = toErrorMsg(e); });
    } else if (!isFinished(t)) {
      void toggleSourceDetail(t);
    }
  }

  function onDownloadRowKeydown(e: KeyboardEvent, t: Transfer) {
    if (e.key !== 'Enter' || e.target !== e.currentTarget || e.repeat) return;
    e.preventDefault();
    activateDownloadRow(t);
  }

  /** The one download row Tab stops on: the highlighted one when it is drawn,
   *  else the first row drawn. */
  let dlTabStopId = $derived.by(() => {
    const drawn = completedFirst ? [...dlCompletedSlice, ...dlActiveSlice] : [...dlActiveSlice, ...dlCompletedSlice];
    if (focusedDlId && drawn.some((t) => t.id === focusedDlId)) return focusedDlId;
    return drawn[0]?.id ?? null;
  });

  /** Arrow keys move the highlight; the row's own focus follows so a screen
   *  reader reads it, unless the keyboard is busy with a control elsewhere. */
  function focusDownloadRowEl(id: string) {
    const active = document.activeElement;
    if (active && active !== document.body && !downloadsScrollEl?.contains(active)) return;
    void tick().then(() => {
      downloadsScrollEl
        ?.querySelector<HTMLElement>(`tr[data-transfer-id="${CSS.escape(id)}"]`)
        ?.focus({ preventScroll: true });
    });
  }

  /** The row shown after `id` that is not leaving with `leaving`, else the
   *  one before it: where the highlight goes when its row is removed. */
  function survivingNeighbour(id: string, leaving: ReadonlySet<string>): string | null {
    const list = filteredSelectableDownloads;
    const idx = list.findIndex((t) => t.id === id);
    if (idx < 0) return null;
    for (let i = idx + 1; i < list.length; i++) if (!leaving.has(list[i].id)) return list[i].id;
    for (let i = idx - 1; i >= 0; i--) if (!leaving.has(list[i].id)) return list[i].id;
    return null;
  }

  /** A confirm dialog keeps the focus through its outro and then hands it back
   *  to its opener, which a removed row no longer is; this runs before that. */
  function focusDownloadRowAfterDialog(id: string | null, fallback: HTMLElement | null = null) {
    requestAnimationFrame(() => {
      const row = id
        ? downloadsScrollEl?.querySelector<HTMLElement>(`tr[data-transfer-id="${CSS.escape(id)}"]`)
        : null;
      (row ?? fallback)?.focus({ preventScroll: true });
    });
  }

  /** Cancel deletes a finished download's file, so on one it says so. */
  function cancelLabel(rows: Transfer[]): string {
    const completed = rows.filter((t) => t.status === 'completed').length;
    if (completed === 0) return m.common_cancel();
    if (rows.some((t) => !isFinished(t))) return m.transfers_cancel_and_delete();
    return completed === 1 ? m.transfers_delete_file() : m.transfers_delete_files();
  }

  function toggleDlCheck(t: Transfer, shiftKey: boolean) {
    const idx = filteredSelectableDownloads.indexOf(t);
    const lastIdx = resolveLastClickedDlIndex();
    if (shiftKey && lastIdx >= 0 && lastIdx !== idx) {
      const lo = Math.min(lastIdx, idx);
      const hi = Math.max(lastIdx, idx);
      const rangeIds = filteredSelectableDownloads.slice(lo, hi + 1).map((x) => x.id);
      const merged = new Set([...checkedDownloadIds, ...rangeIds]);
      checkedDownloadIds = [...merged];
    } else {
      if (checkedDlIdSet.has(t.id)) {
        checkedDownloadIds = checkedDownloadIds.filter((id) => id !== t.id);
      } else {
        checkedDownloadIds = [...checkedDownloadIds, t.id];
      }
    }
    lastClickedDlId = t.id;
  }

  function onDlCheckClick(e: MouseEvent & { currentTarget: HTMLInputElement }, t: Transfer) {
    e.stopPropagation();
    toggleDlCheck(t, e.shiftKey);
    // A Shift range only adds, so a ticked box Shift-clicked stays ticked in
    // state while the browser has already unticked it, and the binding writes
    // nothing when the value has not changed. Put the box back to what state
    // says, or bulk Cancel would act on a row that looks unticked.
    e.currentTarget.checked = checkedDlIdSet.has(t.id);
  }

  let allVisibleDlChecked = $derived(
    filteredSelectableDownloads.length > 0 &&
    filteredSelectableDownloads.every((t) => checkedDlIdSet.has(t.id))
  );
  let someVisibleDlChecked = $derived(
    filteredSelectableDownloads.some((t) => checkedDlIdSet.has(t.id))
  );
  let selectAllDownloadsCheckbox: HTMLInputElement | undefined = $state(undefined);
  $effect(() => {
    if (selectAllDownloadsCheckbox) {
      selectAllDownloadsCheckbox.indeterminate =
        someVisibleDlChecked && !allVisibleDlChecked;
    }
  });

  function toggleDlCheckAll() {
    if (allVisibleDlChecked) {
      const visibleIds = visibleSelectableDownloadIds;
      checkedDownloadIds = checkedDownloadIds.filter((id) => !visibleIds.has(id));
    } else {
      const merged = new Set([...checkedDownloadIds, ...filteredSelectableDownloads.map((t) => t.id)]);
      checkedDownloadIds = [...merged];
    }
  }

  function clearDlSelection() {
    checkedDownloadIds = [];
    lastClickedDlId = null;
  }

  function isFinished(t: Transfer): boolean {
    return t.status === 'completed' || t.status === 'failed';
  }

  // A selection can now mix live and finished rows, so each batch button
  // reports how many rows it would actually touch and disables itself when
  // that count is zero — clicking "Resume" on a selection of finished
  // downloads should look inert, not silently do nothing.
  //
  // This recomputes on every progress flush, so it resolves ids through a map
  // rather than scanning `allDownloads` per selected row: a large selection on
  // a long list would otherwise cost thousands of comparisons a second.
  let selectedBatchTransfers = $derived.by(() => {
    if (selectedDownloadIds.length === 0) return [];
    const byId = new Map(allDownloads.map((t) => [t.id, t] as const));
    return selectedDownloadIds
      .map((id) => byId.get(id))
      .filter((t): t is Transfer => t !== undefined);
  });
  let selectedPausableCount = $derived(selectedBatchTransfers.filter((t) => canPause(t)).length);
  let selectedResumableCount = $derived(selectedBatchTransfers.filter((t) => canResume(t)).length);
  let selectedStoppableCount = $derived(selectedBatchTransfers.filter((t) => canStop(t)).length);
  // Finished downloads count: cancelling one deletes its file.
  let selectedCancellableCount = $derived(
    selectedBatchTransfers.filter((t) => !isFinished(t) || t.status === 'completed').length,
  );
  let selectedFinishedCount = $derived(selectedBatchTransfers.filter((t) => isFinished(t)).length);
  // The rate a row's Speed cell actually prints, for the sorts and counts that
  // have to agree with it. `liveSpeed` already prefers the backend rate and
  // falls back to the EWMA only where that is right, so this is that function
  // and nothing else.
  //
  // It used to add `live > 0 ? live : (t.speed > 0 ? t.speed : 0)`, which looked
  // like a safety net and was the opposite: the only rows for which `liveSpeed`
  // returns 0 while `t.speed` is positive are the `IDLE_STATUSES` ones it
  // deliberately zeroes, so the fall-back reinstated exactly the stale rate that
  // guard exists to suppress. The Uploads table sorted its Speed column through
  // here while rendering it through `liveSpeed`, so a paused or stopped slot
  // sorted by a number the column showed as "—", and the "Active" chip counted
  // downloads that had stopped moving bytes.
  function displaySpeed(t: Transfer): number {
    return liveSpeed(t);
  }
  // Match eMule-style behavior: show rate when transfer data is actually flowing.
  let transferringDownloads = $derived(activeDownloads.filter((t) => displaySpeed(t) > 0).length);
  let totalKnownSources = $derived(activeDownloads.reduce((sum, t) => sum + (t.sources || 0), 0));
  let activeConnectedSources = $derived(activeDownloads.reduce((sum, t) => sum + (t.active_sources || 0) + (t.queued_sources || 0), 0));

  let sortedActiveUploads = $derived.by(() => {
    const sorted = [...activeUploads];
    sorted.sort((a, b) => {
      let cmp = 0;
      switch (ulSortField) {
        case 'country': cmp = cmpCountry(a.country_code, b.country_code); break;
        case 'peer_name': cmp = sortCollator.compare(a.peer_name || a.peer_id, b.peer_name || b.peer_id); break;
        case 'file_name': cmp = compareFileNames(a.file_name, b.file_name); break;
        case 'speed': cmp = displaySpeed(a) - displaySpeed(b); break;
        case 'transferred': cmp = a.transferred - b.transferred; break;
        case 'waited': cmp = (a.wait_time || 0) - (b.wait_time || 0); break;
        case 'upload_time': cmp = (a.upload_time || 0) - (b.upload_time || 0); break;
        case 'status': cmp = (statusOrder[a.status] ?? 9) - (statusOrder[b.status] ?? 9); break;
        case 'client_software': cmp = sortCollator.compare(a.client_software || '', b.client_software || ''); break;
      }
      if (cmp !== 0) return ulSortAsc ? cmp : -cmp;
      // Tie-break on the row's own identity, in a fixed direction, the way the
      // queue / Known Peers / source tables do. `activeUploads` is re-derived
      // from the store on every poll, so without this the order within a group
      // of equal keys is whatever the backend last happened to emit, and the
      // rows visibly reshuffle several times a second. Country made that
      // obvious — a handful of codes means nearly every pair ties — but Status
      // and Software have always had the same shape.
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
    return sorted;
  });

  // --- eMule-style status labels ---
  function isEmberHashMismatch(t: Transfer): boolean {
    return isEmberBlake3Mismatch(t.failure_code);
  }

  function failureBadgeLabel(t: Transfer): string {
    if (isEmberHashMismatch(t)) return m.transfers_ember_mismatch_label();
    if (t.failure_kind === 'download_timeout') return m.transfers_failure_timeout();
    if (t.failure_kind === 'permanent') return m.transfers_failure_permanent_error();
    if (t.failure_stage === 'queue_wait') return m.transfers_failure_queue_wait();
    if (t.failure_stage === 'tcp_connect') return m.transfers_failure_connect_error();
    if (t.failure_reason || t.failure_code) {
      return transferFailureReasonText(t.failure_reason, t.failure_code);
    }
    return m.transfers_failure_generic();
  }

  /** The status tooltip's " — "-joined stage/kind trailer, both localized. */
  function failureContextTooltip(t: Transfer): string {
    return [
      transferFailureReasonText(t.failure_reason, t.failure_code),
      transferFailureStageText(t.failure_stage),
      transferFailureKindText(t.failure_kind),
    ]
      .filter(Boolean)
      .join(' — ');
  }

  function isRemotelyQueued(t: Transfer): boolean {
    return (t.queued_sources || 0) > 0;
  }

  function dlStatusLabel(t: Transfer): string {
    switch (t.status) {
      case 'active':
        if (downloadCoverageComplete(t)) return m.transfers_dl_status_finishing();
        if (t.health === 'stalled') return m.transfers_dl_status_stalled();
        if (t.health === 'degraded') return m.transfers_dl_status_downloading_idle();
        return m.transfers_dl_status_downloading();
      case 'searching': {
        if (t.health === 'degraded' && t.health_reason) return m.transfers_dl_status_searching_delayed();
        if (t.sources > 0) {
          return plural(t.sources, {
            one: () => m.transfers_dl_status_searching_with_sources_one({ count: t.sources }),
            oneShowsCount: true,
            other: () => m.transfers_dl_status_searching_with_sources_other({ count: t.sources }),
          });
        }
        const connected = $networkStats.status === 'connected' || $networkStats.status === 'connecting';
        return connected ? m.transfers_dl_status_searching() : m.transfers_dl_status_no_network();
      }
      case 'queued':
        if (t.sources === 0) return m.transfers_dl_status_searching();
        // The backend reports `queued` for any idle download with a non-empty
        // source list; only claim "Queued" when a peer actually holds us in its
        // upload queue. Otherwise it is eMule's "Waiting".
        if (!isRemotelyQueued(t)) return m.transfers_dl_status_waiting();
        // Transfer-level queue_rank is never populated by the backend; per-source
        // ranks still show in the source drawer via SourceInfo.queue_rank.
        return m.transfer_status_queued();
      case 'paused': return m.transfer_status_paused();
      case 'stopped':
        return t.failure_code === 'part_files_removed'
          ? m.transfers_dl_status_part_files_removed()
          : m.transfer_status_stopped();
      case 'verifying': return m.transfer_status_verifying();
      case 'completing': return m.transfer_status_completing();
      case 'completed': return m.transfers_dl_status_complete();
      case 'failed': return failureBadgeLabel(t);
      case 'hashing': return m.transfer_status_hashing();
      case 'insufficient': return m.transfers_dl_status_insufficient_disk();
      case 'noneneeded': return m.transfers_dl_status_no_needed_parts();
      default: return m.common_unknown();
    }
  }

  function sourcesLabel(t: Transfer): string {
    // eMule DownloadListCtrl: xx/yy+aa (zz) [max]
    // xx = on-queue + downloading, yy = srclist size, zz = transferring.
    const transferring = t.active_sources || 0;
    const queued = t.queued_sources || 0;
    const current = transferring + queued;
    const total = t.sources || 0;
    if (!total && current === 0) {
      return '\u2014';
    }
    const yy = total || current;
    let label: string;
    if (current !== yy) {
      label = `${current}/${yy}`;
    } else {
      label = `${yy}`;
    }
    if (t.a4af_sources > 0) label += `+${t.a4af_sources}`;
    if (transferring > 0) label += ` (${transferring})`;
    if (t.max_sources > 0) label += ` [${t.max_sources}]`;
    return label;
  }

  // Minimum ED2K part count before the upload "Up Status" cell switches
  // from the smooth byte-progress bar to the eMule-style chunked parts
  // bar. Below this, the few wide segments read worse than a linear fill
  // (and small files finish before a single 9.28 MB part even completes).
  const UPLOAD_PARTS_BAR_MIN = 4;

  /** Count parts flagged fully-served in an upload `up_part_status` hex bitmap. */
  function countServedParts(hex: string | undefined): number {
    if (!hex) return 0;
    let n = 0;
    for (let i = 0; i < hex.length; i += 2) {
      let b = parseInt(hex.slice(i, i + 2), 16);
      if (Number.isNaN(b)) continue;
      while (b) {
        n += b & 1;
        b >>= 1;
      }
    }
    return n;
  }

  /** Count parts the peer already had (`peerHex`) that we have NOT sent this
   *  session (`servedHex`) — i.e. the currently-visible dark area on the bar. */
  function countPeerOnlyParts(
    peerHex: string | undefined,
    servedHex: string | undefined,
    total: number
  ): number {
    if (!peerHex) return 0;
    let n = 0;
    for (let i = 0; i < total; i++) {
      const off = (i >> 3) * 2;
      const bit = 1 << (i & 7);
      const pb = parseInt(peerHex.slice(off, off + 2), 16);
      const sb = servedHex ? parseInt(servedHex.slice(off, off + 2), 16) : 0;
      const hasPeer = !Number.isNaN(pb) && (pb & bit) !== 0;
      const hasServed = !Number.isNaN(sb) && (sb & bit) !== 0;
      if (hasPeer && !hasServed) n++;
    }
    return n;
  }

  /** Memo for [`uploadPartsTooltip`], keyed by transfer id and invalidated by
   *  the bitmaps it was built from.
   *
   *  The tooltip is a plain template expression, and `flushProgress` replaces
   *  the row object on every coalesced progress batch, so it recomputed at
   *  flush rate — two `slice` + `parseInt` per part, per visible upload row,
   *  for a string that almost never changes (a 4 GB file is ~441 parts). The
   *  bar beside it already memoizes the identical decode through `$derived` on
   *  the bitmap strings; this gives the tooltip the same treatment. Pruned by
   *  the `speedHistory` sweep below, which walks the same live-id set. */
  const uploadTooltipCache: Map<
    string,
    { served?: string; peer?: string; fill?: string; sentPct: number; total: number; text: string }
  > = new Map();

  /** Whether some part has bytes sent without being whole (`up_part_fill`
   *  bytes strictly between 00 and ff). */
  function hasPartialParts(fill: string | undefined): boolean {
    if (!fill) return false;
    for (let i = 0; i + 1 < fill.length; i += 2) {
      const byte = fill.slice(i, i + 2);
      if (byte !== '00' && byte !== 'ff') return true;
    }
    return false;
  }

  /** Tooltip for the upload parts bar: whole parts we've sent this session, how
   *  much of the file has gone out when parts are only partly sent (a peer
   *  taking the rest of them from other sources, where the whole-part count
   *  alone reads as nothing sent), and the count the downloader already had
   *  (eMule `m_abyUpPartStatus`) when present. */
  function uploadPartsTooltip(t: Transfer): string {
    const total = t.up_part_count ?? 0;
    const sentPct = t.total_size > 0 ? Math.round((Math.min(t.completed_size, t.total_size) / t.total_size) * 100) : 0;
    const cached = uploadTooltipCache.get(t.id);
    if (
      cached
      && cached.total === total
      && cached.served === t.up_part_status
      && cached.peer === t.up_peer_part_status
      && cached.fill === t.up_part_fill
      && cached.sentPct === sentPct
    ) {
      return cached.text;
    }
    const pieces = [m.transfers_parts({ have: countServedParts(t.up_part_status), total })];
    if (hasPartialParts(t.up_part_fill)) pieces.push(m.transfers_parts_sent({ percent: sentPct }));
    const peerOnly = countPeerOnlyParts(t.up_peer_part_status, t.up_part_status, total);
    if (peerOnly > 0) pieces.push(m.transfers_parts_peer({ peer: peerOnly }));
    const text = pieces.join(' · ');
    uploadTooltipCache.set(t.id, {
      served: t.up_part_status,
      peer: t.up_peer_part_status,
      fill: t.up_part_fill,
      sentPct,
      total,
      text,
    });
    return text;
  }

  function ulStatusLabel(t: Transfer): string {
    switch (t.status) {
      case 'active':
        // Deliberately no byte-count "Complete" branch. `transferred` is
        // cumulative wire bytes for an upload, so it reaches `total_size` while
        // the peer may still need data — a re-request after AICH recovery counts
        // twice — and it also reaches it in sessions that can never finish,
        // because a peer that already held some parts elsewhere never asks for
        // full coverage. Calling either state "Complete" told the user the
        // session was over while it was still open and holding a slot, so the
        // row looked stuck until the peer finally went away. The backend drops
        // the row the instant a session genuinely completes (see
        // `isUploadFinished` and the `transfer-complete` handler in
        // `stores/transfers.ts`), so a row that is still here is still running.
        // What the peer actually holds is in the parts bar and its tooltip.
        return m.transfers_ul_status_transferring();
      case 'completed': return m.transfers_dl_status_complete();
      case 'failed':
        // Map the failure onto one of the short, human labels this section
        // uses, so Completed / Failed doesn't just say "Error" for every row.
        switch (t.failure_code) {
          case 'download_timed_out': return m.transfers_failure_timeout();
          case 'connection_failed': return m.transfers_ul_failure_refused();
          case 'connection_lost':
          case 'transient_failure': return m.transfers_ul_failure_disconnected();
          case 'cancelled': return m.transfers_ul_failure_cancelled();
          case 'hash_mismatch':
          case 'aich_hash_mismatch':
          case 'ember_content_hash_mismatch': return m.transfers_ul_failure_bad_data();
          default: return m.transfers_failure_generic();
        }
      default: return m.common_unknown();
    }
  }

  function canPause(t: Transfer): boolean {
    return t.status === 'active' || t.status === 'searching' || t.status === 'queued';
  }

  // Not while the finished file is moved into place: nothing stops that move,
  // and the backend leaves such a row to finish.
  function canStop(t: Transfer): boolean {
    return t.status !== 'completed' && t.status !== 'failed' && t.status !== 'stopped' && t.status !== 'completing';
  }

  function isPausedState(t: Transfer): boolean {
    return t.status === 'paused' || t.status === 'stopped' || t.status === 'insufficient';
  }

  /** Stopped at a start for a reason the row has to give, or it just says
   *  Stopped: its part files are gone, or it may be finished on a drive that
   *  was away. */
  function waitsWithReason(t: Transfer): boolean {
    return t.failure_code === 'part_files_removed' || t.failure_code === 'finished_folder_offline';
  }

  /** Waiting for the drive with its progress. Resume starts it over in the
   *  current download folder, as its status text says. */
  function isHeldForDrive(t: Transfer): boolean {
    return (
      t.direction === 'download'
      && t.failure_code === 'part_folder_offline'
      && (t.status === 'searching' || t.status === 'queued')
    );
  }

  /** A failed download whose progress is still on disk: Resume continues it
   *  as the same row. */
  function isResumableFailed(t: Transfer): boolean {
    return t.direction === 'download' && t.status === 'failed' && $resumableFailedDownloads.has(t.id);
  }

  function canResume(t: Transfer): boolean {
    return isPausedState(t) || isHeldForDrive(t) || isResumableFailed(t);
  }

  /** Rows that may be waiting in the download queue. The backend has the last
   *  word: a searching row can be running instead. */
  function canMoveInQueue(t: Transfer): boolean {
    return t.direction === 'download'
      && (t.status === 'queued' || t.status === 'searching' || t.status === 'paused' || t.status === 'stopped');
  }

  // Not while the file is being hashed or moved: completion has already read
  // the name it will write, so a rename accepted there would leave the row
  // and the file on disk disagreeing. The backend refuses the same window.
  function canRename(t: Transfer): boolean {
    return (
      t.direction === 'download'
      && t.status !== 'completed'
      && t.status !== 'verifying'
      && t.status !== 'completing'
      && t.status !== 'hashing'
    );
  }

  // Preview is only meaningful for downloads whose first part is downloaded +
  // MD4-verified and that are a previewable media type. The backend reports
  // this as `preview_ready`; we mirror it here to grey out the action until a
  // preview would actually succeed (instead of failing after the user clicks).
  function canPreview(t: Transfer): boolean {
    return t.direction === 'download' && t.preview_ready === true;
  }

  function openRename(t: Transfer) {
    if (!canRename(t)) return;
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    renameReturnFocusEl =
      active instanceof HTMLElement && active !== document.body ? active : null;
    renameDialog = {
      open: true,
      id: t.id,
      oldName: t.file_name,
      value: t.file_name,
      error: null,
      busy: false,
    };
  }

  function closeRename() {
    if (renameDialog.busy) return;
    renameDialog = { open: false, id: '', oldName: '', value: '', error: null, busy: false };
  }

  async function submitRename() {
    if (!renameDialog.open || renameDialog.busy) return;
    const id = renameDialog.id;
    const value = renameDialog.value;
    renameDialog.busy = true;
    renameDialog.error = null;
    try {
      setLocalFileName(id, await renameTransfer(id, value));
      renameDialog = { open: false, id: '', oldName: '', value: '', error: null, busy: false };
    } catch (e: unknown) {
      renameDialog.busy = false;
      renameDialog.error = toErrorMsg(e);
      // The field was disabled while saving, which dropped focus.
      void tick().then(() => renameInputEl?.focus());
    }
  }

  // Focus the field on open and hand focus back to whatever opened the dialog
  // — the row, the context menu's anchor, or the File Details name button.
  $effect(() => {
    if (!renameDialog.open) return;
    const raf = requestAnimationFrame(() => {
      renameInputEl?.focus();
      renameInputEl?.select();
    });
    return () => {
      cancelAnimationFrame(raf);
      const el = renameReturnFocusEl;
      renameReturnFocusEl = null;
      if (el && typeof document !== 'undefined' && document.contains(el)) {
        requestAnimationFrame(() => el.focus());
      }
    };
  });

  $effect(() => {
    if (!renameDialog.open || !renameOverlayEl) return;
    return inertBackground(renameOverlayEl);
  });

  const MIRROR_DIALOG_CLOSED = { open: false, id: '', name: '', value: '', error: null, busy: false };

  function openAddMirror(t: Transfer) {
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    mirrorReturnFocusEl =
      active instanceof HTMLElement && active !== document.body ? active : null;
    mirrorDialog = { ...MIRROR_DIALOG_CLOSED, open: true, id: t.id, name: t.file_name };
  }

  function closeAddMirror() {
    if (mirrorDialog.busy) return;
    mirrorDialog = { ...MIRROR_DIALOG_CLOSED };
  }

  async function submitAddMirror() {
    if (!mirrorDialog.open || mirrorDialog.busy) return;
    const lines = mirrorDialog.value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (lines.length === 0) return;
    mirrorDialog.busy = true;
    mirrorDialog.error = null;
    try {
      const result = await addTransferWebSources(mirrorDialog.id, lines);
      mirrorDialog.busy = false;
      // Anything refused stays in the dialog to be corrected; the rest of the
      // outcome is reported either way, in one line (a second `showInfo`
      // replaces the first), so a valid mirror the cap left out is never
      // dropped without a word.
      const outcome = [
        result.added > 0 ? m.transfers_mirror_added({ count: result.added }) : '',
        result.over_limit > 0
          ? m.transfers_mirror_over_limit({ count: result.over_limit })
          : result.added === 0 && result.already > 0
            ? m.transfers_mirror_already()
            : '',
      ].filter(Boolean);
      if (outcome.length > 0) showInfo(outcome.join(' · '));
      if (result.refused.length > 0) {
        mirrorDialog.value = result.refused.join('\n');
        mirrorDialog.error = m.transfers_mirror_refused({ count: result.refused.length });
        return;
      }
      mirrorDialog = { ...MIRROR_DIALOG_CLOSED };
    } catch (e: unknown) {
      mirrorDialog.busy = false;
      mirrorDialog.error = toErrorMsg(e);
    }
  }

  $effect(() => {
    if (!mirrorDialog.open) return;
    const raf = requestAnimationFrame(() => mirrorInputEl?.focus());
    return () => {
      cancelAnimationFrame(raf);
      const el = mirrorReturnFocusEl;
      mirrorReturnFocusEl = null;
      if (el && typeof document !== 'undefined' && document.contains(el)) {
        requestAnimationFrame(() => el.focus());
      }
    };
  });

  $effect(() => {
    if (!mirrorDialog.open || !mirrorOverlayEl) return;
    return inertBackground(mirrorOverlayEl);
  });

  const archiveExts = ['zip', 'cbz', 'jar', 'rar', 'cbr', 'ace'];
  function isArchive(t: Transfer): boolean {
    const ext = t.file_name.split('.').pop()?.toLowerCase() ?? '';
    return archiveExts.includes(ext);
  }

  // --- Context menu ---
  let ctxMenu: { x: number; y: number; transfer: Transfer; section: 'active' | 'completed' | 'upload' } | null = $state(null);
  let knownCtxMenu: { x: number; y: number; client: KnownClient } | null = $state(null);
  let ctxTransfer = $derived.by(() => {
    const menu = ctxMenu;
    if (!menu) return null;
    return $transfers.find(t => t.id === menu.transfer.id) ?? menu.transfer;
  });
  let ctxPrioritySub = $state(false);
  let ctxCategorySub = $state(false);
  let ctxWebSub = $state(false);
  // Submenus open on hover and on click, as the Library's do; see `hoverSubmenus`.
  type CtxSub = 'priority' | 'category' | 'web';
  const ctxSubs = hoverSubmenus<CtxSub>(
    () => (ctxPrioritySub ? 'priority' : ctxCategorySub ? 'category' : ctxWebSub ? 'web' : null),
    (which) => {
      ctxPrioritySub = which === 'priority';
      ctxCategorySub = which === 'category';
      ctxWebSub = which === 'web';
    },
  );
  let categoryOptions = $derived(['None', ...BUILTIN_CATEGORIES, ...userCategories]);

  let categoriesDialog = $state<{ open: boolean; assignIds: string[] }>({ open: false, assignIds: [] });

  /** A category set from the menu goes to the whole selection when the
   *  clicked row is part of it, as in eMule. */
  function categoryTargets(t: Transfer): Transfer[] {
    return selectedDlIdSet.has(t.id) && selectedBatchTransfers.length > 1 ? selectedBatchTransfers : [t];
  }

  /** A finished download's file moves to the new category's folder, as it
   *  would have had the category been set before it finished, unless
   *  `moveFinished` is off: taking away a category the user deleted is not a
   *  request to move anything. */
  async function assignCategory(targets: Transfer[], category: string, moveFinished = true) {
    if (targets.length === 0) return;
    const changes = await setTransfersCategory(targets.map((t) => t.id), category, moveFinished);
    // The backend sends no event for this; show what it accepted right away.
    if (changes.changed.length > 0) setLocalCategory(new Set(changes.changed), category);
    if (changes.moved > 0) {
      const folder = categoryDestinationLabel(
        changes.moved_into != null
          ? changes.moved_into.split('/').filter((segment) => segment.length > 0)
          : categorySubdir(category, $appSettings?.download_category_folders ?? {}),
        finishedFolders($appSettings)[0],
      );
      toastSuccess(plural(changes.moved, {
        one: () => m.transfers_category_moved_one({ folder }),
        other: () => m.transfers_category_moved_other({ count: formatNumber(changes.moved), folder }),
      }));
    }
    const [firstFailure] = changes.move_failed;
    if (changes.move_failed.length === 1) {
      toastError(translateError(firstFailure, m.transfers_operation_failed()));
    } else if (changes.move_failed.length > 1) {
      toastError(m.library_move_failed_many({
        count: formatNumber(changes.move_failed.length),
        detail: translateError(firstFailure, m.transfers_operation_failed()),
      }));
    }
    const [warning] = changes.move_warnings;
    if (warning) toastWarning(translateError(warning, m.transfers_operation_failed()));
    if (changes.error) throw changes.error;
  }

  async function addCategory(name: string, ownFolder: boolean) {
    const { kept, folderError } = await addUserCategory(name, ownFolder);
    const ids = new Set(categoriesDialog.assignIds);
    if (ids.size > 0) {
      // The category exists from here on, so what fails now must not keep the
      // dialog open: Create there would only say the name is taken.
      try {
        await assignCategory(allDownloads.filter((t) => ids.has(t.id)), kept);
      } catch (e: unknown) {
        toastError(toErrorMsg(e));
      }
      if (folderError) toastError(toErrorMsg(folderError));
      return;
    }
    if (folderError) throw folderError;
  }

  async function removeCategory(name: string) {
    await removeUserCategory(name);
    if (categoryFilter === name) categoryFilter = '';
  }

  function openNewCategory(t: Transfer) {
    const targets = categoryTargets(t);
    closeCtxAndRefocus();
    categoriesDialog = { open: true, assignIds: targets.map((x) => x.id) };
  }

  // Empty until settings load, which is the honest default: the submenu then
  // shows its "configure these in Settings" hint rather than a stale list.
  let webServices = $derived($appSettings?.web_services ?? []);

  function onCtx(e: MouseEvent, t: Transfer, section: 'active' | 'completed' | 'upload') {
    e.preventDefault();
    closeColumnMenu();
    closeKnownCtx();
    closePaneCtx();
    closeUploadsPaneCtx();
    closeSourceCtx();
    closeQueueCtx();
    ctxSubs.open(null);
    // The selection is left alone: here it is also the checkbox set, so making
    // the row the selection ticked its box, dropped the rows checked before,
    // and brought up the bulk bar. The menu acts on the whole selection when
    // the row is part of it and on this row alone otherwise (`ctxTargets`);
    // the row is marked while the menu is open (`ctx-target`).
    // Raw pointer position: `ctxMenuPosition` measures the rendered panel and
    // keeps it on screen.
    ctxMenu = { x: e.clientX, y: e.clientY, transfer: t, section };
    ctxReturnFocus = null;
    ctxQueuedIds = null;
    if (section !== 'upload') {
      const menu = ctxMenu;
      void getDownloadQueueIds()
        .then((ids) => { if (ctxMenu === menu) ctxQueuedIds = new Set(ids); })
        .catch((err: unknown) => console.warn('transfers: could not read the download queue', err));
    }
  }

  let ctxMenuEl: HTMLDivElement | undefined = $state(undefined);
  /** Where focus was when the Menu key opened the row menu, handed back when
   *  Escape closes it or one of its items is picked. Not on other closes: a
   *  click has put focus where it wants. */
  let ctxReturnFocus: HTMLElement | null = null;

  /** The downloads waiting in the queue when the menu opened; `null` until
   *  known. Only those can move in it: a paused row that was running keeps
   *  its place among the running ones. */
  let ctxQueuedIds = $state<Set<string> | null>(null);

  function queueTargetsOf(rows: Transfer[], queued: Set<string> | null): Transfer[] {
    return rows.filter((x) => (queued ? queued.has(x.id) : canMoveInQueue(x)));
  }
  function onKnownCtx(e: MouseEvent, client: KnownClient) {
    e.preventDefault();
    closeCtx();
    closeColumnMenu();
    closePaneCtx();
    closeUploadsPaneCtx();
    closeSourceCtx();
    closeQueueCtx();
    knownCtxMenu = { x: e.clientX, y: e.clientY, client };
    knownCtxReturnFocus = null;
  }
  /// Background menu for the downloads pane, distinct from the per-row one.
  /// It acts on the whole visible list, and it is the only place two of these
  /// actions can live at all — pasting a link and opening the Downloads folder
  /// need no row, and are most wanted when the list is empty.
  let paneCtxMenu: { x: number; y: number } | null = $state(null);

  /// Whether a right-click inside a pane has already been answered, or landed
  /// somewhere that should keep the platform's own menu.
  ///
  /// Anything that owns a right-click — a row menu, a column menu — calls
  /// `preventDefault` before a pane handler sees the event, so asking that is
  /// both simpler and more accurate than guessing at ancestors. The guess this
  /// replaces bowed out for every `tbody tr`, and two kinds of row have no menu
  /// of their own: each table's empty state, and the upload queue's rows. Both
  /// fell through to the webview's Back/Forward/Stop/Reload — the empty state
  /// being exactly where someone with nothing in the list would right-click,
  /// and Reload there throws away the page.
  ///
  /// Text fields keep their own menu, because that is where paste lives.
  function paneCtxHandledElsewhere(e: MouseEvent): boolean {
    if (e.defaultPrevented) return true;
    const target = e.target as HTMLElement | null;
    return !!target?.closest('input, textarea, select, [contenteditable="true"]');
  }

  function onDownloadsPaneCtx(e: MouseEvent) {
    if (paneCtxHandledElsewhere(e)) return;
    e.preventDefault();
    closeCtx();
    closeKnownCtx();
    closeColumnMenu();
    closeUploadsPaneCtx();
    closeSourceCtx();
    closeQueueCtx();
    paneCtxMenu = { x: e.clientX, y: e.clientY };
  }

  /// Menu for one row of a download's sources drawer or Download Clients tab.
  let sourceCtxMenu: { x: number; y: number; transfer: Transfer; source: SourceInfo } | null = $state(null);
  let sourceCtxMenuEl: HTMLDivElement | undefined = $state(undefined);
  /** As `ctxReturnFocus`, for this menu. */
  let sourceCtxReturnFocus: HTMLElement | null = null;
  function closeSourceCtx() { sourceCtxMenu = null; }
  function closeSourceCtxAndRefocus() {
    refocusFromMenu(sourceCtxMenuEl, sourceCtxReturnFocus);
    closeSourceCtx();
  }

  /// Menu for one row of the Upload Queue table.
  let queueCtxMenu: { x: number; y: number; client: UploadQueueClient } | null = $state(null);
  let queueCtxMenuEl: HTMLDivElement | undefined = $state(undefined);
  /** As `ctxReturnFocus`, for this menu. */
  let queueCtxReturnFocus: HTMLElement | null = null;
  function closeQueueCtx() { queueCtxMenu = null; }
  function closeQueueCtxAndRefocus() {
    refocusFromMenu(queueCtxMenuEl, queueCtxReturnFocus);
    closeQueueCtx();
  }

  function sourceRowKey(src: SourceInfo): string {
    return `${src.ip}:${src.port}`;
  }

  function queueRowKey(q: UploadQueueClient): string {
    return `${q.user_hash}:${q.peer_ip}:${q.peer_port}:${q.file_hash}`;
  }

  function onSourceCtx(e: MouseEvent, t: Transfer, src: SourceInfo) {
    e.preventDefault();
    closeCtx();
    closeKnownCtx();
    closeQueueCtx();
    closeColumnMenu();
    closePaneCtx();
    closeUploadsPaneCtx();
    sourceCtxMenu = { x: e.clientX, y: e.clientY, transfer: t, source: src };
    sourceCtxReturnFocus = null;
    void tick().then(() => (sourceCtxMenuEl?.querySelector<HTMLElement>('.ctx-item:not([disabled])') ?? sourceCtxMenuEl)?.focus());
  }

  function onQueueCtx(e: MouseEvent, client: UploadQueueClient) {
    e.preventDefault();
    closeCtx();
    closeKnownCtx();
    closeSourceCtx();
    closeColumnMenu();
    closePaneCtx();
    closeUploadsPaneCtx();
    queueCtxMenu = { x: e.clientX, y: e.clientY, client };
    queueCtxReturnFocus = null;
    void tick().then(() => (queueCtxMenuEl?.querySelector<HTMLElement>('.ctx-item:not([disabled])') ?? queueCtxMenuEl)?.focus());
  }

  function splitHostPort(peerId: string): { ip: string; port: number } {
    const idx = peerId.lastIndexOf(':');
    if (idx <= 0) return { ip: peerId, port: 0 };
    const port = Number(peerId.slice(idx + 1));
    return { ip: peerId.slice(0, idx), port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : 0 };
  }

  function isLocallyDenied(userHashHexStr: string | undefined, ip: string, port: number): boolean {
    if (userHashHexStr && deniedBrowseHashes.has(userHashHexStr.toLowerCase())) return true;
    if (ip && (deniedBrowseAddrs.has(ip) || (port > 0 && deniedBrowseAddrs.has(`${ip}:${port}`)))) return true;
    return false;
  }

  /** Why a peer cannot be browsed, or null when it can. Mutual Ember friends
   *  always route through friend browse; other peers require a Hello with
   *  browsing enabled (the ones showing the blue "B"). */
  function peerBrowseBlocker(
    browsable: boolean | undefined,
    friendHash: string | null | undefined,
    userHashHexStr?: string,
    ip = '',
    port = 0,
  ): string | null {
    if (mutualFriendFor(friendHash)) return null;
    if (isLocallyDenied(userHashHexStr, ip, port) || browsable === false) {
      return m.transfers_source_browse_disabled_title();
    }
    if (browsable === true) return null;
    return m.transfers_source_browse_unknown_title();
  }

  function peerIsBrowsable(
    browsable: boolean | undefined,
    friendHash: string | null | undefined,
    userHashHexStr?: string,
    ip = '',
    port = 0,
  ): boolean {
    return peerBrowseBlocker(browsable, friendHash, userHashHexStr, ip, port) === null;
  }

  function userHashHex(hash: number[] | undefined): string | undefined {
    if (!hash || hash.length !== 16) return undefined;
    return hash.map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  let browseSourceTarget: BrowseSourceTarget | null = $state(null);
  let browseFriendInfo: FriendInfo | null = $state(null);
  let browseSourceOpen = $state(false);

  function openFriendBrowse(friend: FriendInfo) {
    browseSourceTarget = null;
    browseFriendInfo = friend;
    browseSourceOpen = true;
  }

  function openSourceBrowse(target: BrowseSourceTarget) {
    browseFriendInfo = null;
    browseSourceTarget = target;
    browseSourceOpen = true;
  }

  function browseSourceFiles(t: Transfer, src: SourceInfo) {
    closeSourceCtxAndRefocus();
    const friend = mutualFriendFor(src.friend_hash);
    if (friend) { openFriendBrowse(friend); return; }
    const hash = userHashHex(src.user_hash);
    if (peerBrowseBlocker(src.browsable, src.friend_hash, hash, src.ip, src.port)) return;
    openSourceBrowse({
      transferId: t.id,
      ip: src.ip,
      port: src.port,
      userHash: hash,
      awaitingCallback: src.status === 'wait_callback',
      name: src.peer_name || `${src.ip}:${src.port}`,
    });
  }

  function browseUploadPeer(t: Transfer) {
    closeCtxAndRefocus();
    const friend = mutualFriendFor(t.friend_hash);
    if (friend) { openFriendBrowse(friend); return; }
    const { ip, port } = splitHostPort(t.peer_id);
    if (peerBrowseBlocker(t.browsable, t.friend_hash, t.user_hash, ip, port)) return;
    openSourceBrowse({
      ip,
      port,
      userHash: t.user_hash || undefined,
      awaitingCallback: false,
      name: t.peer_name || t.peer_id,
    });
  }

  function browseQueuePeer(q: UploadQueueClient) {
    closeQueueCtxAndRefocus();
    const friend = mutualFriendFor(q.friend_hash);
    if (friend) { openFriendBrowse(friend); return; }
    if (peerBrowseBlocker(q.browsable, q.friend_hash, q.user_hash || undefined, q.peer_ip, q.peer_port)) return;
    openSourceBrowse({
      ip: q.peer_ip,
      port: q.peer_port,
      userHash: q.user_hash || undefined,
      awaitingCallback: false,
      name: q.peer_name || q.peer_ip || q.user_hash.slice(0, 8) + '\u2026',
    });
  }

  function browseKnownPeer(kc: KnownClient) {
    closeKnownCtxAndRefocus();
    const friend = mutualFriendFor(kc.friend_hash);
    if (friend) { openFriendBrowse(friend); return; }
    const ip = kc.last_known_ip ?? '';
    const port = kc.listen_port ?? 0;
    if (peerBrowseBlocker(kc.browsable, kc.friend_hash, kc.user_hash, ip, port)) return;
    openSourceBrowse({
      ip,
      port,
      userHash: kc.user_hash,
      awaitingCallback: false,
      name: kc.peer_name || kc.nickname || ip || kc.user_hash.slice(0, 8) + '\u2026',
    });
  }

  /// Background menu for the uploads pane. Mostly it exists so that the pane
  /// answers its own right-click: with no handler here the webview offered
  /// Back/Forward/Stop/Reload instead, and Reload — a genuine reload of the
  /// whole page — was being used as a refresh button, which also took the
  /// server log with it.
  let uploadsPaneCtxMenu: { x: number; y: number } | null = $state(null);

  function onUploadsPaneCtx(e: MouseEvent) {
    if (paneCtxHandledElsewhere(e)) return;
    e.preventDefault();
    closeCtx();
    closeKnownCtx();
    closeColumnMenu();
    closePaneCtx();
    closeSourceCtx();
    closeQueueCtx();
    uploadsPaneCtxMenu = { x: e.clientX, y: e.clientY };
  }

  /**
   * eMule's File Details, for a download.
   *
   * A modal rather than another pane: it is about one file, it is opened
   * deliberately, and the chunk map wants the width. The map itself reuses
   * `PartsBar` — the component that already draws the upload direction's parts
   * bar — because the backend hands this window bitmaps in the same encoding.
   */
  let fileDetailsId: string | null = $state(null);
  let fileDetails: DownloadFileDetails | null = $state(null);
  let fileDetailsLoading = $state(false);
  let fileDetailsError: string | null = $state(null);
  let fileDetailsOverlayEl: HTMLDivElement | undefined = $state();
  let fileDetailsModalEl: HTMLDivElement | undefined = $state();
  let fileDetailsCloseBtn: HTMLButtonElement | undefined = $state();
  let fileDetailsReturnFocusEl: HTMLElement | null = null;
  let fileDetailsGen = 0;
  /** Transfer ids with a details request outstanding; the poll skips a tick
   *  for an id still waiting on its previous answer. */
  const fileDetailsInFlight = new Map<string, number>();
  /// Slower than the transfers poll: a chunk map that redraws every second is
  /// harder to read than one that settles, and parts complete in minutes.
  const FILE_DETAILS_POLL_MS = 4000;

  /// The live row for the open window, so its stats track the download rather
  /// than freezing at whatever they were when it opened.
  let fileDetailsTransfer = $derived(
    fileDetailsId ? ($transfers.find((t) => t.id === fileDetailsId) ?? null) : null,
  );

  async function refreshFileDetails(transferId: string) {
    const gen = ++fileDetailsGen;
    fileDetailsInFlight.set(transferId, (fileDetailsInFlight.get(transferId) ?? 0) + 1);
    try {
      const data = await getDownloadFileDetails(transferId);
      if (!mounted || gen !== fileDetailsGen || fileDetailsId !== transferId) return;
      fileDetails = data;
      fileDetailsError = null;
    } catch (e) {
      if (!mounted || gen !== fileDetailsGen || fileDetailsId !== transferId) return;
      // Keep the last good map rather than blanking it: a busy network task is
      // a reason to show stale parts, not no parts.
      if (!fileDetails) fileDetailsError = translateError(e, m.transfers_file_details_failed());
    } finally {
      const outstanding = (fileDetailsInFlight.get(transferId) ?? 1) - 1;
      if (outstanding > 0) fileDetailsInFlight.set(transferId, outstanding);
      else fileDetailsInFlight.delete(transferId);
      if (mounted && gen === fileDetailsGen && fileDetailsId === transferId) {
        fileDetailsLoading = false;
      }
    }
  }

  function openFileDetails(t: Transfer) {
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    fileDetailsReturnFocusEl =
      active instanceof HTMLElement && active !== document.body ? active : null;
    fileDetailsId = t.id;
    fileDetails = null;
    fileDetailsError = null;
    fileDetailsLoading = true;
    void refreshFileDetails(t.id);
  }

  function closeFileDetails() {
    fileDetailsId = null;
    fileDetails = null;
    fileDetailsError = null;
    fileDetailsLoading = false;
    fileDetailsGen += 1;
  }

  // Keyed on the dialog being open, not only on the element: the binding stays
  // set through the closing fade, and a background still inert then turned away
  // the focus handed back below.
  $effect(() => {
    if (!fileDetailsId || !fileDetailsOverlayEl) return;
    return inertBackground(fileDetailsOverlayEl);
  });

  // Focus the dialog on open and hand focus back to the row that opened it.
  $effect(() => {
    if (!fileDetailsId) return;
    const raf = requestAnimationFrame(() => fileDetailsCloseBtn?.focus());
    return () => {
      cancelAnimationFrame(raf);
      const el = fileDetailsReturnFocusEl;
      fileDetailsReturnFocusEl = null;
      if (el && typeof document !== 'undefined' && document.contains(el)) {
        requestAnimationFrame(() => el.focus());
      }
    };
  });

  // Close the window if its download goes away — cancelled from another row,
  // cleared, removed. The markup already stops rendering without a row behind
  // it, so without this the dialog would vanish while its poll kept asking
  // about an id nothing answers for.
  $effect(() => {
    if (fileDetailsId && !fileDetailsTransfer) closeFileDetails();
  });

  $effect(() => {
    const id = fileDetailsId;
    if (!id) return;
    const handle = setInterval(() => {
      // Same gate as every other poll here: nothing to redraw for a window
      // nobody can see.
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      if (fileDetailsInFlight.has(id)) return;
      void refreshFileDetails(id);
    }, FILE_DETAILS_POLL_MS);
    return () => clearInterval(handle);
  });

  function handleFileDetailsKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      if (renameDialog.open) {
        closeRename();
        return;
      }
      closeFileDetails();
      return;
    }
    trapTabKey(e, fileDetailsModalEl);
  }

  /// Counted once per snapshot rather than per render: a large file runs to
  /// tens of thousands of parts. The other two counts arrive ready-made,
  /// because their bitmaps are not drawn and so are not sent.
  let fileDetailsHaveParts = $derived.by(() => {
    const d = fileDetails;
    return d ? countPartBits(d.local_part_status, d.part_count) : 0;
  });

  /** The part map above the open source list. The last one read is kept when
   *  there is none to be had: a paused download has no tracker, and a busy one
   *  answers as if it had none. */
  let sourceParts: DownloadFileDetails | null = $state.raw(null);
  $effect(() => {
    const id = expandedTransferId;
    sourceParts = null;
    if (!id) return;
    let open = true;
    let asking = false;
    const ask = async () => {
      if (asking || document.visibilityState !== 'visible') return;
      asking = true;
      try {
        const data = await getDownloadFileDetails(id);
        if (open && data.tracked && data.part_count > 0) sourceParts = data;
      } catch {
        // The list under it reports a backend that does not answer.
      } finally {
        asking = false;
      }
    };
    void ask();
    const handle = setInterval(() => void ask(), FILE_DETAILS_POLL_MS);
    return () => {
      open = false;
      clearInterval(handle);
    };
  });
  let sourcePartsText = $derived.by(() => {
    const d = sourceParts;
    if (!d) return '';
    if (d.sources_with_bitmaps === 0) return m.transfers_source_parts_unknown();
    return m.transfers_source_parts({
      percent: partsPercent(countPartBits(d.swarm_part_status, d.part_count), d.part_count),
    });
  });

  /// Re-read the things this page fetches for itself: the upload queue, the
  /// credit ledger, and the expanded download's source list (which is what the
  /// Download Clients tab shows). The Uploading tab is fed by the transfers
  /// store, which runs its own poll, so there is nothing here to refresh on its
  /// behalf. Polling keeps all of this current regardless; the menu item is for
  /// the user who wants to be sure.
  function refreshBottomPane() {
    refreshUploadQueue();
    if (isKnownLedgerView(bottomView)) {
      refreshKnownClients();
      void refreshFriendHashes();
    } else {
      // Not on a known-peer tab, but their labels are still on screen.
      void refreshKnownCounts();
    }
    if (expandedTransferId) {
      void refreshExpandedSourceDetails(expandedTransferId);
    }
  }

  function closeCtx() { ctxMenu = null; ctxSubs.open(null); }

  /** Before `menuEl` closes on one of its own items: hand focus back to where
   *  the Menu key found it, rather than let it go with the item. A dialog the
   *  item opens then takes that as its opener, and returns focus there. */
  function refocusFromMenu(menuEl: HTMLElement | undefined, returnTo: HTMLElement | null) {
    if (returnTo?.isConnected && menuEl?.contains(document.activeElement)) {
      returnTo.focus({ preventScroll: true });
    }
  }
  function closeCtxAndRefocus() {
    refocusFromMenu(ctxMenuEl, ctxReturnFocus);
    closeCtx();
  }
  function closeKnownCtxAndRefocus() {
    refocusFromMenu(knownCtxMenuEl, knownCtxReturnFocus);
    closeKnownCtx();
  }

  // --- Sharing finished downloads ---
  /** Whether each finished download the menu acts on is shared, by path, as
   *  the Library has it; `null` until asked. A file the Library does not hold
   *  (moved, deleted, or never shared) is absent, and offers neither item. */
  let ctxShareStates = $state<Record<string, boolean> | null>(null);

  /** The finished downloads of `list` whose file the Library can share. */
  function shareablePaths(list: Transfer[]): string[] {
    return list
      .filter((t) => t.direction === 'download' && t.status === 'completed' && !!t.completed_path)
      .map((t) => t.completed_path!);
  }

  // Once per menu opened: the rows behind it are rebuilt on every progress
  // update, and asking again each time blanked the items under the pointer.
  $effect(() => {
    const menu = ctxMenu;
    ctxShareStates = null;
    if (!menu || menu.section === 'upload') return;
    const paths = untrack(() => shareablePaths(ctxTargets.length > 1 ? ctxTargets : [menu.transfer]));
    if (paths.length === 0) return;
    let current = true;
    libraryShareStates(paths)
      .then((states) => { if (current) ctxShareStates = states; })
      .catch((e) => console.warn('transfers: could not read share states', e));
    return () => { current = false; };
  });

  async function setFinishedShared(paths: string[], share: boolean, names: Map<string, string>) {
    closeCtxAndRefocus();
    try {
      const count = share ? await shareLibraryFiles(paths) : await batchUnshare(paths);
      if (count === 0) return;
      const name = paths.length === 1 ? names.get(paths[0]) : undefined;
      toastSuccess(
        name !== undefined
          ? (share ? m.library_shared_named({ name }) : m.library_unshared_named({ name }))
          : share
            ? plural(count, { one: () => m.library_shared_one({ count: formatNumber(count) }), oneShowsCount: true, other: () => m.library_shared_other({ count: formatNumber(count) }) })
            : plural(count, { one: () => m.library_unshared_one({ count: formatNumber(count) }), oneShowsCount: true, other: () => m.library_unshared_other({ count: formatNumber(count) }) }),
      );
    } catch (e: unknown) {
      toastError(translateError(e, m.transfers_operation_failed()));
    }
  }
  function closeKnownCtx() { knownCtxMenu = null; }
  function closeColumnMenu() { columnMenu = null; }
  function closePaneCtx() { paneCtxMenu = null; }
  function closeUploadsPaneCtx() { uploadsPaneCtxMenu = null; }

  /** Let go of the highlighted download: no row is current, and the clients
   *  pane stops showing the one a double-click opened. */
  function clearDownloadFocus() {
    if (!focusedDlId && !expandedTransferId) return;
    focusedDlId = null;
    if (expandedTransferId) {
      const open = allDownloads.find((t) => t.id === expandedTransferId);
      if (open) void toggleSourceDetail(open);
      else expandedTransferId = null;
    }
  }

  function onDocClick(e: MouseEvent) {
    // A click away from the list lets go of the highlighted download, as a
    // file manager does. Not one on what acts on it: a row, the footer that
    // shows it, the clients pane beside it, a menu or dialog, or any control.
    const target = e.target instanceof Element ? e.target : null;
    if (
      target?.isConnected
      && !target.closest(
        '.dl-row, .source-child-row, thead, .selection-footer, .uploads-pane, .ctx-menu, [role="dialog"], [aria-modal="true"], button, input, select, textarea, a, label, summary, [role="menuitem"]',
      )
    ) {
      clearDownloadFocus();
    }
    closeCtx();
    closeKnownCtx();
    closeColumnMenu();
    closePaneCtx();
    closeUploadsPaneCtx();
    closeSourceCtx();
    closeQueueCtx();
    // Match ctx/column menus: native <details> stays open on outside click.
    // A click inside is left to it: on its <summary> the native toggle,
    // which runs after this, would reopen one closed here.
    document
      .querySelectorAll<HTMLDetailsElement>('.toolbar-more[open]')
      .forEach((d) => {
        if (!target || !d.contains(target)) d.open = false;
      });
  }

  async function knownCtxAction(action: string) {
    if (!knownCtxMenu) return;
    const kc = knownCtxMenu.client;
    closeKnownCtxAndRefocus();
    try {
      switch (action) {
        case 'copy_user_hash':
          await copyKnownHash(kc.user_hash);
          break;
        case 'copy_ember_hash':
          if (!kc.ember_hash) {
            transferError = m.transfers_no_ember_hash();
            break;
          }
          await copyKnownHash(kc.ember_hash);
          break;
        case 'add_friend': {
          if (!kc.ember_hash) {
            transferError = m.transfers_no_ember_hash();
            break;
          }
          const nick = kc.peer_name || undefined;
          await addFriend(kc.ember_hash, nick, true);
          await refreshFriendHashes();
          showInfo(m.transfers_added_friend({
            name: nick || kc.ember_hash.slice(0, 8) + '\u2026',
          }));
          break;
        }
        case 'ban_user': {
          confirmBan = {
            open: true,
            userHash: kc.user_hash,
            name: friendNickOf(kc) || kc.user_hash.slice(0, 8) + '\u2026',
          };
          return;
        }
        case 'unban_user':
          await unbanUser(
            kc.user_hash,
            friendNickOf(kc)
              || kc.peer_name
              || kc.user_hash.slice(0, 8) + '\u2026',
          );
          break;
      }
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
    }
  }
  async function ctxAction(action: string, extra?: string) {
    if (!ctxMenu) return;
    // The row the menu was drawn from, which can have gained fields (an Ember
    // hash, say) since the right-click.
    const t = ctxTransfer ?? ctxMenu.transfer;
    const targets = ctxTargets.length > 1 ? ctxTargets : [t];
    const multi = targets.length > 1;
    const queued = ctxQueuedIds;
    closeCtxAndRefocus();
    try {
      switch (action) {
        case 'pause':
          if (multi) await runBatchCommand(targets.filter(canPause).map((x) => x.id), pauseTransfersBatch, m.transfers_batch_label_paused());
          else await pauseTransfer(t.id);
          break;
        case 'stop':
          if (multi) await runBatchCommand(targets.filter(canStop).map((x) => x.id), stopTransfersBatch, m.transfers_batch_label_stopped());
          else await stopTransfer(t.id);
          break;
        case 'resume':
          if (multi) await runBatchCommand(targets.filter(canResume).map((x) => x.id), resumeTransfersBatch, m.transfers_batch_label_resumed());
          else await resumeTransfer(t.id);
          break;
        case 'cancel': {
          openCancelConfirm(targets);
          return;
        }
        case 'remove': discardWithUndo([], targets.filter(isFinished).map((x) => x.id)); break;
        case 'open': await openFinished(t); break;
        case 'open_location': await openTransferFileLocation(t.id); break;
        case 'rename': openRename(t); return;
        case 'add_mirror': openAddMirror(t); return;
        case 'priority': if (extra && PRIORITIES.includes(extra as Priority)) await setPriorityFor(targets, extra as Priority); break;
        case 'queue_front':
        case 'queue_back': {
          const front = action === 'queue_front';
          const moved = await moveTransfersInQueue(queueTargetsOf(targets, queued).map((x) => x.id), front);
          if (moved === 0) showInfo(m.transfers_queue_none_waiting());
          else if (front) showInfo(plural(moved, { one: () => m.transfers_queue_moved_front_one({ count: moved }), oneShowsCount: true, other: () => m.transfers_queue_moved_front_other({ count: moved }) }));
          else showInfo(plural(moved, { one: () => m.transfers_queue_moved_back_one({ count: moved }), oneShowsCount: true, other: () => m.transfers_queue_moved_back_other({ count: moved }) }));
          break;
        }
        case 'find_sources': {
          try {
            await runFindSourcesWithStatus(t);
          } catch (e: unknown) {
            transferError = toErrorMsg(e);
          }
          break;
        }
        // The backend reads the template from settings by index and does the
        // substituting, so a peer-supplied file name never reaches a URL this
        // renderer assembled. It also collects the native confirmation, which
        // is where the user is told which third party is about to learn what
        // they are looking for — so there is deliberately no prompt here.
        case 'web_service': {
          if (!extra) break;
          const index = Number(extra);
          if (!Number.isInteger(index)) break;
          await openWebService(index, t.file_hash, t.file_name, t.total_size);
          break;
        }
        case 'preview': await previewFile(t.id); break;
        case 'toggle_preview_prio': { const live = $transfers.find(x => x.id === t.id); await setPreviewPriority(t.id, !(live ?? t).preview_priority); break; }
        case 'recover_archive': {
          // D27: confirm before a potentially-long rebuild; actual recovery
          // fires from the dialog below. Shows a spinner overlay while the
          // Rust task runs so the UI doesn't look frozen.
          confirmRecover = { open: true, id: t.id, name: t.file_name };
          return;
        }
        case 'clear_completed': clearCompletedWithUndo(); return;
        case 'copy_link': {
          if (multi) { await copyDownloadLinks(targets); break; }
          const link = await formatEd2kLink(t.file_name, t.total_size, t.file_hash, t.ember_file_hash);
          // Via the helper, not `navigator.clipboard` directly: WebView2 can
          // deny the async clipboard API, and the helper falls back to execCommand.
          if (!(await copyToClipboard(link))) transferError = m.search_copy_failed();
          break;
        }
        case 'paste_link': {
          await pasteLinksFromClipboard();
          break;
        }
        case 'find_related':
        case 'find_related_selected': {
          // eMule's menu item acts on the whole selection — `DownloadListCtrl`
          // hands `SearchRelatedFiles` its `selectedList` — and one co-share
          // request can name several hashes. The clicked row leads, because the
          // plan derives its keyword probes from the first seed's filename.
          const alsoSelected =
            action === 'find_related_selected'
              ? selectedBatchTransfers.filter((s) => s.id !== t.id)
              : [];
          // Navigates to Search on success, so nothing after this runs here.
          await startRelatedSearch([
            { hash: t.file_hash, name: t.file_name },
            ...alsoSelected.map((s) => ({ hash: s.file_hash, name: s.file_name })),
          ]);
          break;
        }
        case 'set_category': if (extra !== undefined) await assignCategory(categoryTargets(t), extra === 'None' ? '' : extra); break;
        case 'add_friend': {
          const emberHash = emberHashForUpload(t);
          if (!emberHash) { transferError = m.transfers_no_ember_hash(); break; }
          await addFriend(emberHash, t.peer_name || undefined, true);
          await refreshFriendHashes();
          showInfo(m.transfers_added_friend({ name: t.peer_name || emberHash.slice(0, 8) + '\u2026' }));
          break;
        }
        case 'ban_user': {
          if (!t.user_hash) { transferError = m.transfers_no_user_hash(); break; }
          confirmBan = {
            open: true,
            userHash: t.user_hash,
            name: t.peer_name || t.user_hash.slice(0, 8) + '\u2026',
          };
          return;
        }
        case 'unban_user':
          if (!t.user_hash) { transferError = m.transfers_no_user_hash(); break; }
          await unbanUser(t.user_hash, t.peer_name || t.user_hash.slice(0, 8) + '\u2026');
          break;
      }
    } catch (e: unknown) { transferError = toErrorMsg(e); }
  }

  // --- Bulk actions ---
  //
  // Scoped through `globalDownloadTargets` like Stop All and Cancel All, rather
  // than the whole-manager `pause_all_transfers` / `resume_all_transfers` these
  // used to call. With the filter box narrowed, two commands sitting in the same
  // menu meant different things by "All", and the one that reached rows the user
  // could not see is the dangerous half of that pair. The batch commands do the
  // same per-transfer work as the global ones, including queue promotion and
  // status persistence.
  async function handlePauseAll() {
    const ids = globalDownloadTargets().filter((t) => canPause(t)).map((t) => t.id);
    if (!ids.length) { showInfo(m.transfers_nothing_to_pause()); return; }
    const ok = await runBatchCommand(ids, pauseTransfersBatch, m.transfers_batch_label_paused());
    const filter = narrowLabel;
    if (filter && ok) {
      showInfo(plural(ids.length, {
        one: () => m.transfers_paused_matching_one({ filter, count: ids.length }),
        oneShowsCount: true,
        other: () => m.transfers_paused_matching_other({ count: ids.length, filter }),
      }));
    }
  }
  async function handleResumeAll() {
    const ids = globalDownloadTargets().filter((t) => isPausedState(t)).map((t) => t.id);
    if (!ids.length) { showInfo(m.transfers_nothing_to_resume()); return; }
    const ok = await runBatchCommand(ids, resumeTransfersBatch, m.transfers_batch_label_resumed());
    const filter = narrowLabel;
    if (filter && ok) {
      showInfo(plural(ids.length, {
        one: () => m.transfers_resumed_matching_one({ filter, count: ids.length }),
        oneShowsCount: true,
        other: () => m.transfers_resumed_matching_other({ count: ids.length, filter }),
      }));
    }
  }

  /** Downloads in the visible list that have a hash to build a link from. */
  let linkableVisibleDownloads = $derived.by(() => linkableOf(filteredActiveDownloads));
  /** Same, over the current selection, for the footer buttons' disabled state. */
  let linkableSelectedCount = $derived(linkableOf(selectedBatchTransfers).length);

  let copyingAllDownloadLinks = $state(false);

  /** Downloads from `list` that carry a hash, deduped by it. */
  function linkableOf(list: Transfer[]): Transfer[] {
    const seen = new Set<string>();
    const out: Transfer[] = [];
    for (const t of list) {
      const h = t.file_hash?.trim();
      if (!h || seen.has(h.toLowerCase())) continue;
      seen.add(h.toLowerCase());
      out.push(t);
    }
    return out;
  }

  /// Copy eD2K links for whichever downloads the caller names. Shared by the
  /// pane background menu (the whole visible list) and both selection footers
  /// (one row, or the current multi-selection), so the dedupe, clipboard
  /// fallback and reporting behave identically wherever it is invoked from.
  async function copyDownloadLinks(list: Transfer[]) {
    if (copyingAllDownloadLinks) return;
    const targets = linkableOf(list);
    if (targets.length === 0) { showInfo(m.transfers_copy_all_none()); return; }
    copyingAllDownloadLinks = true;
    try {
      const text = await formatEd2kLinks(
        targets.map((t) => ({
          name: t.file_name,
          size: t.total_size,
          hash: t.file_hash,
          emberFileHash: t.ember_file_hash || undefined,
        })),
      );
      // No chunking here, unlike the Library: the backend refuses a single
      // `format_ed2k_links` call over 50,000 entries, and a download list that
      // large is not reachable.
      if (!(await copyToClipboard(text))) {
        transferError = m.transfers_copy_failed();
        return;
      }
      showInfo(
        plural(targets.length, {
          one: () => m.transfers_copied_links_one({ count: targets.length }),
          oneShowsCount: true,
          other: () => m.transfers_copied_links_other({ count: targets.length }),
        }),
      );
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
    } finally {
      copyingAllDownloadLinks = false;
    }
  }

  async function handleOpenDownloadsFolder() {
    try { await openDownloadsFolder(); } catch (e: unknown) { transferError = toErrorMsg(e); }
  }

  // Header-level "Paste link" — same flow as the row context-menu's
  // `paste_link` action, hoisted to a visible button so users don't
  // have to right-click an existing transfer (which is the only place
  // the action is otherwise discoverable). Reads ed2k:// from the
  // clipboard and queues a download.
  //
  // Mirrors MAX_ED2K_PASTE_BYTES on the Rust side (256 links x 1 KiB), so a
  // paste the backend would accept is never rejected here first. Backend
  // validation is still the real boundary; this is defense-in-depth + UX.
  const MAX_PASTE_LEN = MAX_LINKS_TEXT_BYTES;
  let pasteLinkBusy = $state(false);

  // Shared by the header button and the row context menu. Goes through
  // `parseEd2kLinks` rather than `parseEd2kLink` because the singular parser
  // accepts a multi-line blob and returns only the first link: the later lines
  // survive as `|`-segments its tag loop skips, so pasting ten links used to
  // queue one and report success.
  // Throws when nothing was queued, so the Add Links dialog can stay open with
  // the reason beside the text.
  async function queuePastedLinks(text: string) {
    const trimmed = text.trim();
    if (trimmed.length > MAX_PASTE_LEN) {
      throw new Error(m.transfers_clipboard_too_long({ length: trimmed.length, max: MAX_PASTE_LEN }));
    }
    const batch = await parseEd2kLinks(trimmed);
    if (batch.links.length === 0) {
      throw new Error(m.transfers_clipboard_not_ed2k());
    }

    // A file pasted twice is one download; its copies count as already listed.
    const distinct = distinctLinks(batch.links);
    const have = await libraryHasHashes(distinct.map((link) => link.hash))
      .then((hashes) => new Set(hashes))
      // Only a courtesy: without an answer they are downloaded, as before.
      .catch(() => new Set<string>());
    const owned = distinct.filter((link) => have.has(link.hash.toLowerCase()));
    const links = distinct.filter((link) => !have.has(link.hash.toLowerCase()));
    if (owned.length > 0) offerOwnedLinks(owned);
    // Copies of a file the Library has are not in the download list.
    const already = batch.links.filter((link) => !have.has(link.hash.toLowerCase())).length - links.length;
    if (links.length === 0 && already + batch.invalid + batch.skipped === 0) return;
    await startPastedLinks(links, already, batch.invalid + batch.skipped);
  }

  /** Say which pasted links the Library has the file of already. They are not
   *  downloaded again unless asked for. */
  function offerOwnedLinks(owned: ReturnType<typeof distinctLinks>) {
    const count = owned.length;
    addActionToast(
      'info',
      count === 1
        ? m.transfers_already_in_library({ name: owned[0].name })
        : plural(count, {
            one: () => m.library_already_have_one({ count: formatNumber(count) }),
            oneShowsCount: true,
            other: () => m.library_already_have_other({ count: formatNumber(count) }),
          }),
      {
        label: m.transfers_download_anyway(),
        run: () => {
          startPastedLinks(owned, 0, 0).catch((e: unknown) => {
            transferError = toErrorMsg(e);
          });
        },
      },
      () => {},
    );
  }

  /** Download `links` and say how it went, with the links already counted as
   *  listed and the lines that were not links. */
  async function startPastedLinks(
    links: ReturnType<typeof distinctLinks>,
    alreadyListed: number,
    notLinks: number,
  ) {
    let queued = 0;
    let already = alreadyListed;
    let failed = 0;
    let paused = false;
    let firstError: unknown;
    for (const info of links) {
      try {
        // Do not pass `info.ember` into startDownload. A pasted link is
        // untrusted; pinning that digest would make the first writer we hear
        // from the BLAKE3 we verify against.
        const res = await startDownload(
          info.hash,
          info.name,
          info.size,
          '',
          0,
          info.sources,
          undefined,
          info.aich,
          undefined,
          info.web_sources,
        );
        if (res.already_queued) already += 1;
        else queued += 1;
        paused ||= !!res.paused;
      } catch (e: unknown) {
        // One rejected link must not abandon the rest of the batch; it is
        // counted alongside the unparseable lines in the summary below. The
        // first reason is kept so a lone link can still say why it failed
        // rather than reporting itself as an anonymous "1 ignored".
        if (firstError === undefined) firstError = e;
        failed += 1;
      }
    }

    // One link on its own keeps the by-name messaging it has always had,
    // including the real error, whether or not it succeeded.
    const ignored = notLinks + failed;
    if (links.length === 1 && notLinks === 0) {
      if (firstError !== undefined) throw firstError;
      const only = links[0];
      showInfo(queued > 0
        ? paused
          ? m.search_added_paused_name({ name: only.name })
          : m.transfers_queued_from_clipboard({ name: only.name })
        : m.transfers_already_in_list({ name: only.name }));
      return;
    }
    const counts = { total: queued + already + ignored, queued, already, ignored };
    const summary = paused ? m.transfers_paste_summary_paused(counts) : m.transfers_paste_summary(counts);
    if (failed === 0) {
      showInfo(summary);
      return;
    }
    const withError = m.transfers_paste_summary_with_error({ summary, error: toErrorMsg(firstError) });
    if (queued === 0 && already === 0) throw new Error(withError);
    transferError = withError;
  }

  /** The Add eD2K Links dialog: the header button opens it; Ctrl+V and the
   *  pane and row menus still paste straight from the clipboard. */
  let addLinksOpen = $state(false);
  /** What Add links opens with instead of reading the clipboard. */
  let addLinksText = $state<string | null>(null);
  // The clipboard offer's "Add…", from whichever page the toast was on.
  $effect(() => {
    const offered = $addLinksRequested;
    if (offered === null) return;
    addLinksRequested.set(null);
    addLinksText = offered;
    addLinksOpen = true;
  });
  $effect(() => {
    if (!addLinksOpen) addLinksText = null;
  });

  // "Show in Transfers" from another page: select the download and scroll to
  // it, clearing a filter or category that would hide it. Waits for the list
  // to load; a download gone by then is let go of.
  $effect(() => {
    const id = $revealDownloadRequested;
    if (id === null) return;
    const row = allDownloads.find((t) => t.id === id);
    if (!row) {
      if ($transfersLoaded) revealDownloadRequested.set(null);
      return;
    }
    revealDownloadRequested.set(null);
    untrack(() => {
      const shown = (t: Transfer) => t.id === id;
      if (!filteredActiveDownloads.some(shown) && !filteredCompletedDownloads.some(shown)) {
        transferFilter = '';
        categoryFilter = '';
      }
      if (row.status === 'completed') completedCollapsed = false;
      focusedDlId = id;
      lastClickedDlId = id;
    });
    void tick().then(() => requestAnimationFrame(() => revealDownloadRow(id)));
  });

  async function queueLinksFromDialog(text: string) {
    if (pasteLinkBusy) return;
    pasteLinkBusy = true;
    try {
      await queuePastedLinks(text);
    } finally {
      pasteLinkBusy = false;
    }
  }

  /** When Ctrl+V last went to a paste event rather than a clipboard read. */
  let pasteArmedAt = -Infinity;
  /** How long after that Ctrl+V its paste event is still its own. */
  const PASTE_EVENT_WAIT_MS = 300;

  // The single entry point for every one-step Paste-link affordance (Ctrl+V,
  // pane menu, row context menu). Re-entrancy is guarded here rather than at
  // the call sites so a second paste cannot start a concurrent batch of up to
  // 256 downloads alongside the first and double-count the same links.
  // `pasted` is what a paste event carried, read instead of the clipboard.
  async function pasteLinksFromClipboard(pasted?: string) {
    if (pasteLinkBusy) return;
    pasteLinkBusy = true;
    try {
      const text = pasted ?? (await readFromClipboard());
      if (!text && pasted === undefined && isServer) {
        // The browser would not hand the clipboard over (plain HTTP, or
        // Firefox asking first): the dialog takes a paste instead.
        addLinksOpen = true;
        return;
      }
      if (!text) {
        // Not "clipboard unavailable" any more: the read goes through the OS
        // clipboard now, so the realistic reason to get nothing back is that
        // there is nothing on it — and reporting a working clipboard as broken
        // sent users looking for a permissions problem that wasn't there.
        transferError = m.transfers_clipboard_not_ed2k();
        return;
      }
      await queuePastedLinks(text);
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
    } finally {
      pasteLinkBusy = false;
    }
  }

  /** Ask every connected network for this file's sources.
   *
   *  The reply says which networks the ask reached, not what they found: each
   *  one answers on its own schedule, and its answer arrives as a
   *  `transfer:source-search` event that replaces the status below ("KAD found
   *  3 sources", "Server returned no sources") and as sources on the row. So a
   *  network that is down is reported here, once, and never waited on. */
  async function runFindSourcesWithStatus(t: Transfer): Promise<void> {
    searchFoundIds.delete(t.id);
    searchStatus.set(t.id, m.transfers_src_asking());
    searchStatus = new Map(searchStatus);
    const ask = await findSources(t.id, t.file_hash, t.total_size);
    if (!ask.kad && !ask.ember && !ask.server && !ask.server_udp) {
      searchStatus.set(
        t.id,
        ask.server_recent ? m.transfers_src_asked_recently() : m.transfers_src_asking_none(),
      );
      searchStatus = new Map(searchStatus);
    }
  }

  /** One footer action at a time. Pause and Stop in particular are slow enough
   *  to invite a second click, and the pair racing leaves the row in whichever
   *  state finished last rather than the one asked for. */
  let selectedActionBusy = $state(false);

  async function runSelectedAction(action: 'pause' | 'resume' | 'stop' | 'sources' | 'preview' | 'open') {
    if (!selectedTransfer || selectedActionBusy) return;
    selectedActionBusy = true;
    try {
      if (action === 'open' && selectedTransfer.status === 'completed') await openFinished(selectedTransfer);
      if (action === 'pause' && canPause(selectedTransfer)) await pauseTransfer(selectedTransfer.id);
      if (action === 'resume' && canResume(selectedTransfer)) await resumeTransfer(selectedTransfer.id);
      if (action === 'stop' && canStop(selectedTransfer)) await stopTransfer(selectedTransfer.id);
      if (action === 'sources') await runFindSourcesWithStatus(selectedTransfer);
      if (action === 'preview') await previewFile(selectedTransfer.id);
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
    } finally {
      selectedActionBusy = false;
    }
  }

  async function findSourcesInline(t: Transfer) {
    try {
      await runFindSourcesWithStatus(t);
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
    }
  }

  /** D29: render "Paused 5 of 6 transfers (1 failed: foo.zip)" so the
   *  user knows which rows in a batch didn't get the action applied. */
  function summarizeBatchResult(label: string, total: number, failed: { id: string; name: string; error: string }[]) {
    if (failed.length === 0) {
      showInfo(plural(total, {
        one: () => m.transfers_batch_done_one({ label, count: total }),
        oneShowsCount: true,
        other: () => m.transfers_batch_done_other({ label, count: total }),
      }));
      return;
    }
    const firstName = failed[0].name || failed[0].id.slice(0, 8);
    const rest = failed.length - 1;
    const restSuffix = rest > 0 ? m.transfers_batch_failed_more({ count: rest }) : '';
    transferError = m.transfers_batch_failed({
      label,
      success: total - failed.length,
      total,
      name: firstName,
      rest: restSuffix,
      error: failed[0].error,
    });
  }

  /** Apply a batch command to `ids` in one round trip. The backend answers
   *  for the whole batch rather than per row (it stops at the first network
   *  send that fails), so a failure is reported as that error. Returns whether
   *  the command succeeded. */
  async function runBatchCommand(
    ids: string[],
    fn: (ids: string[]) => Promise<void>,
    label: string,
  ): Promise<boolean> {
    if (!ids.length) return true;
    try {
      await fn(ids);
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
      return false;
    }
    summarizeBatchResult(label, ids.length, []);
    return true;
  }

  async function handleBatchPauseDownloads() {
    const ids = selectedBatchTransfers.filter((t) => canPause(t)).map((t) => t.id);
    await runBatchCommand(ids, pauseTransfersBatch, m.transfers_batch_label_paused());
  }

  async function handleBatchResumeDownloads() {
    const ids = selectedBatchTransfers.filter((t) => canResume(t)).map((t) => t.id);
    await runBatchCommand(ids, resumeTransfersBatch, m.transfers_batch_label_resumed());
  }

  async function handleBatchStopDownloads() {
    const ids = selectedBatchTransfers.filter((t) => canStop(t)).map((t) => t.id);
    await runBatchCommand(ids, stopTransfersBatch, m.transfers_batch_label_stopped());
  }

  /** `remove_transfer` has no batch form and each call can wait up to 10 s on
   *  the network task's cleanup ack, so run a few at a time: one after another
   *  took minutes for a large selection, and all at once flooded the channel
   *  the ack waits on. */
  const REMOVE_CONCURRENCY = 4;

  async function handleBatchRemoveDownloads() {
    discardWithUndo([], selectedBatchTransfers.filter((t) => isFinished(t)).map((t) => t.id));
  }

  /**
   * Cancel `cancelIds` and drop `removeIds` from the list behind an Undo toast.
   *
   * The rows leave the table at once, but nothing is sent until the toast
   * goes: a cancel deletes the `.part`, so it cannot be taken back once it
   * has run. Live downloads are paused for the wait, so none can finish (or
   * keep using bandwidth) after the user has given up on it, and Undo resumes
   * exactly the ones this paused. Ember closing inside the window leaves them
   * paused, which loses nothing.
   *
   * `clear` sends `removeIds`, all completed rows, through Clear completed:
   * one request for the lot rather than one per row.
   *
   * With `offer_download_undo` off there is no toast and no wait: a cancel was
   * confirmed in its dialog, and it goes out now.
   */
  function discardWithUndo(cancelIds: string[], removeIds: string[], clear = false) {
    const all = new Set([...cancelIds, ...removeIds]);
    if (all.size === 0) return;
    const successor = focusedDlId && all.has(focusedDlId) ? survivingNeighbour(focusedDlId, all) : null;
    let snapshots: Transfer[] = [];
    transfers.update((list) => {
      snapshots = list.filter((x) => all.has(x.id));
      return list.filter((x) => !all.has(x.id));
    });
    for (const id of all) holdDownloadRemoved(id);
    const wasChecked = checkedDownloadIds.filter((id) => all.has(id));
    checkedDownloadIds = checkedDownloadIds.filter((id) => !all.has(id));
    if (focusedDlId && all.has(focusedDlId)) focusedDlId = successor;
    if (lastClickedDlId && all.has(lastClickedDlId)) lastClickedDlId = successor;
    if (successor) focusDownloadRowEl(successor);

    const byId = new Map(snapshots.map((s) => [s.id, s] as const));
    const offerUndo = $appSettings?.offer_download_undo !== false;
    const toPause = !offerUndo ? [] : cancelIds.filter((id) => {
      const row = byId.get(id);
      return row !== undefined && canPause(row);
    });
    // Started now, awaited by both answers, so Undo cannot resume a row
    // before its pause has landed. Held: the freed slots stay empty, so Undo
    // finds the download running again rather than queued behind one started
    // in its place. A failed batch may have paused some rows before it
    // stopped, so Undo still tries them all; resuming a row that is not
    // paused leaves it as it is.
    const paused: Promise<string[]> = toPause.length
      ? pauseTransfersBatch(toPause, { hold: true }).then(() => toPause, (e: unknown) => {
          console.warn('transfers: could not pause before a deferred cancel', e);
          return toPause;
        })
      : Promise.resolve([]);

    /** What the toast says, for the rows still waiting on it. */
    const discardMessage = () => {
      const count = cancelIds.length + removeIds.length;
      const only = count === 1 ? byId.get(cancelIds[0] ?? removeIds[0]) : undefined;
      const name = only?.file_name ?? '';
      return cancelIds.length > 0 && removeIds.length > 0
        ? m.transfers_undo_discarded({ count })
        : cancelIds.length > 0
          ? (name ? m.transfers_undo_cancelled_one({ name }) : m.transfers_undo_cancelled_other({ count }))
          : (name ? m.transfers_undo_removed_one({ name }) : m.transfers_undo_removed_other({ count }));
    };

    const restore = (ids: ReadonlySet<string>) => {
      for (const id of ids) clearDownloadRemoved(id);
      transfers.update((list) => {
        const existing = new Set(list.map((x) => x.id));
        // Copies, not the snapshots themselves: the store skips merging a row
        // object it already reconciled, and these missed every poll since.
        const back = snapshots.filter((s) => ids.has(s.id) && !existing.has(s.id)).map((s) => ({ ...s }));
        return back.length ? [...list, ...back] : list;
      });
    };

    if (!offerUndo) {
      void commitDiscard(cancelIds, removeIds, paused, restore, clear);
      return;
    }

    // Starting one of these again takes just that row back (`pendingCancels`).
    const heldHashes = cancelIds.flatMap((id) => {
      const hash = byId.get(id)?.file_hash;
      return hash ? [[id, hash] as const] : [];
    });
    /** Rows taken back that way: no longer this toast's to restore or resume. */
    const takenBack = new Set<string>();
    const takeBacks = new Map<string, () => Promise<void>>();
    const release = () => { for (const [hash, fn] of takeBacks) releasePendingCancel(hash, fn); };
    let toastId = -1;
    for (const [id, hash] of heldHashes) {
      const takeBack = async () => {
        takenBack.add(id);
        cancelIds = cancelIds.filter((x) => x !== id);
        restore(new Set([id]));
        if (cancelIds.length === 0 && removeIds.length === 0) removeToast(toastId);
        else setToastMessage(toastId, discardMessage());
        if ((await paused).includes(id)) await resumeTransfersBatch([id]);
      };
      takeBacks.set(hash, takeBack);
      holdPendingCancel(hash, takeBack);
    }

    toastId = addActionToast(
      'info',
      discardMessage(),
      {
        label: m.common_undo(),
        undo: true,
        run: () => {
          release();
          const back = new Set([...all].filter((id) => !takenBack.has(id)));
          restore(back);
          // The rows that were ticked are ticked again.
          checkedDownloadIds = [...new Set([...checkedDownloadIds, ...wasChecked.filter((id) => back.has(id))])];
          void paused.then((ids) => {
            const resume = ids.filter((id) => !takenBack.has(id));
            if (resume.length) return resumeTransfersBatch(resume);
          }).catch((e: unknown) => toastError(toErrorMsg(e)));
        },
      },
      () => {
        release();
        return commitDiscard(cancelIds, removeIds, paused, restore, clear);
      },
    );
  }

  async function commitDiscard(
    cancelIds: string[],
    removeIds: string[],
    paused: Promise<string[]>,
    restore: (ids: ReadonlySet<string>) => void,
    clear: boolean,
  ) {
    // The pause has to land before the cancel goes out behind it.
    await paused;
    let cancel = cancelIds;
    let remove = removeIds;
    // A row that could not be paused (verifying, moving into Downloads), or
    // that "Resume all" in the tray restarted, may have completed while the
    // toast was up, and cancelling a finished download records it in the
    // history as cancelled. Completed rows are removed from the list instead,
    // as the confirm dialogs already do. One that failed meanwhile is still
    // cancelled: Remove would keep its progress in Downloads as `name.part`,
    // and the user asked for it to be deleted.
    if (cancelIds.length > 0) {
      const pending = new Set(cancelIds);
      try {
        const fresh = await getTransfers();
        const finished = new Set(
          fresh.filter((t) => pending.has(t.id) && t.status === 'completed').map((t) => t.id),
        );
        // Still moving its file into Downloads: nothing can stop that, and the
        // backend leaves the row to finish, so it goes back in the list.
        const moving = new Set(
          fresh.filter((t) => pending.has(t.id) && t.status === 'completing').map((t) => t.id),
        );
        if (finished.size > 0 || moving.size > 0) {
          cancel = cancelIds.filter((id) => !finished.has(id) && !moving.has(id));
          remove = [...removeIds, ...finished];
        }
        if (moving.size > 0) restore(moving);
      } catch (e: unknown) {
        console.warn('transfers: could not re-check rows before a deferred cancel', e);
      }
    }
    for (const id of [...cancel, ...remove]) {
      markDownloadRemoved(id);
      speedHistory.delete(id);
      forgetTransfer(id);
    }
    if (cancel.length > 0) {
      try {
        await cancelTransfersBatch(cancel);
      } catch (e: unknown) {
        restore(new Set(cancel));
        toastError(toErrorMsg(e));
      }
    }
    if (remove.length === 0) return;
    if (!clear) {
      // Reported by toast, not the page's banner: the toast may expire after
      // the user has moved to another page.
      const results = await mapSettledWithLimit(remove, REMOVE_CONCURRENCY, (id) => {
        markDownloadRemoved(id);
        return removeTransfer(id);
      });
      const failed = remove.flatMap((id, i) => {
        const r = results[i];
        return r.status === 'rejected'
          ? [{ id, error: toErrorMsg(r.reason), kept: codedErrorOf(r.reason)?.code === 'transfers_preserve_partial_failed' }]
          : [];
      });
      if (failed.length > 0) {
        restore(new Set(failed.map((f) => f.id)));
        // A failed download is removed only once its progress is safe in
        // Downloads. When that move cannot be made, deleting is the one way
        // left to clear the row, so it is offered rather than a dead end.
        const kept = failed.filter((f) => f.kept).map((f) => f.id);
        if (kept.length > 0) {
          addActionToast(
            'error',
            m.transfers_keep_progress_failed(),
            { label: m.common_delete(), run: () => void deleteInstead(kept, restore) },
            () => {},
          );
        }
        const others = failed.filter((f) => !f.kept);
        if (others.length > 0) {
          const more = others.length > 1 ? m.transfers_batch_failed_more({ count: others.length - 1 }) : '';
          toastError(`${others[0].error}${more}`);
        }
      }
      return;
    }
    try {
      await clearCompleted(remove);
    } catch (e: unknown) {
      restore(new Set(remove));
      toastError(toErrorMsg(e));
    }
  }

  /** Delete failed downloads whose progress could not be kept, with it. */
  async function deleteInstead(ids: string[], restore: (ids: ReadonlySet<string>) => void) {
    for (const id of ids) {
      markDownloadRemoved(id);
      speedHistory.delete(id);
      forgetTransfer(id);
    }
    try {
      await cancelTransfersBatch(ids);
    } catch (e: unknown) {
      restore(new Set(ids));
      toastError(toErrorMsg(e));
    }
  }

  type Priority = 'verylow' | 'low' | 'normal' | 'high' | 'release' | 'auto';
  const PRIORITIES: Priority[] = ['verylow', 'low', 'normal', 'high', 'auto', 'release'];

  /** Set one priority on every live row in `targets`. `set_transfer_priority`
   *  has no batch form, so this runs a few at a time like Remove does. */
  async function setPriorityFor(targets: Transfer[], prio: Priority) {
    const live = targets.filter((t) => !isFinished(t));
    if (live.length === 0) return;
    if (live.length === 1) {
      await setTransferPriority(live[0].id, prio);
      return;
    }
    const results = await mapSettledWithLimit(live, REMOVE_CONCURRENCY, (t) => setTransferPriority(t.id, prio));
    const failed: { id: string; name: string; error: string }[] = [];
    results.forEach((r, i) => {
      if (r.status === 'rejected') failed.push({ id: live[i].id, name: live[i].file_name, error: toErrorMsg(r.reason) });
    });
    summarizeBatchResult(m.transfers_batch_label_priority({ priority: priorityLabel(prio) }), live.length, failed);
  }

  /** The rows a row-menu action applies to: the whole selection when the
   *  clicked row is part of a multi-row selection, as in eMule. */
  let ctxTargets = $derived.by((): Transfer[] => {
    if (!ctxMenu || !ctxTransfer) return [];
    if (ctxMenu.section === 'upload') return [ctxTransfer];
    return categoryTargets(ctxTransfer);
  });
  let ctxMulti = $derived(ctxTargets.length > 1);

  /** The value every target shares, or null when they differ. */
  function sharedValue<T>(rows: Transfer[], pick: (t: Transfer) => T): T | null {
    if (rows.length === 0) return null;
    const first = pick(rows[0]);
    return rows.every((t) => pick(t) === first) ? first : null;
  }

  async function applyBulkPriority(value: string) {
    if (!PRIORITIES.includes(value as Priority)) return;
    try {
      await setPriorityFor(selectedBatchTransfers, value as Priority);
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
    }
  }
  let selectedLiveCount = $derived(selectedBatchTransfers.length - selectedFinishedCount);

  let finishChoice = $derived<FinishAction>($finishAction?.action ?? 'none');

  let confirmBatchCancel = $state({
    open: false,
    ids: [] as string[],
    count: 0,
    // Failed rows caught up in the same gesture: they can't be cancelled,
    // so they're removed from the list once the cancels go through.
    removeIds: [] as string[],
    // Finished downloads whose file this cancel deletes; `deleteName` names
    // the one when there is only one.
    deleteIds: [] as string[],
    deleteName: '',
    // Non-empty when the command was scoped by the filter box, so the prompt
    // can say which subset is about to disappear.
    filter: '',
  });

  function handleBatchCancelDownloads() {
    openCancelConfirm(selectedBatchTransfers);
  }

  /** Cancel `rows`: a download still running is cancelled (its partial file
   *  deleted, with Undo), a finished one has its file deleted — to the Recycle
   *  Bin, or permanently when Settings says so — and a failed one is taken off
   *  the list. One running row gets the single-download prompt. */
  function openCancelConfirm(rows: Transfer[]) {
    const ids = rows.filter((t) => !isFinished(t)).map((t) => t.id);
    const deleteRows = rows.filter((t) => t.status === 'completed');
    const removeIds = rows.filter((t) => t.status === 'failed').map((t) => t.id);
    if (rows.length === 1 && ids.length === 1) {
      confirmCancel = { open: true, id: rows[0].id, name: rows[0].file_name };
      return;
    }
    if (ids.length === 0 && deleteRows.length === 0) return;
    confirmBatchCancel = {
      open: true,
      ids,
      count: ids.length,
      removeIds,
      deleteIds: deleteRows.map((t) => t.id),
      deleteName: deleteRows.length === 1 ? deleteRows[0].file_name : '',
      filter: '',
    };
  }

  /** The prompt's line about finished downloads whose file is deleted. */
  function deleteFinishedMessage(count: number, name: string): string {
    const permanently = deletesPermanently();
    const recycleBin = binIsRecycleBin();
    if (count === 1 && name) {
      if (permanently) return m.transfers_confirm_delete_finished_permanent_named({ name });
      return recycleBin
        ? m.transfers_confirm_delete_finished_bin_named({ name })
        : m.transfers_confirm_delete_finished_trash_named({ name });
    }
    const n = formatNumber(count);
    return permanently
      ? plural(count, {
          one: () => m.transfers_confirm_delete_finished_permanent_one({ count: n }),
          // Not `oneShowsCount`: the singular speaks of one file, so Russian 21, 31, … take `other`.
          other: () => m.transfers_confirm_delete_finished_permanent_other({ count: n }),
        })
      : plural(count, recycleBin
        ? {
            one: () => m.transfers_confirm_delete_finished_bin_one({ count: n }),
            // Not `oneShowsCount`: the singular speaks of one file, so Russian 21, 31, … take `other`.
            other: () => m.transfers_confirm_delete_finished_bin_other({ count: n }),
          }
        : {
            one: () => m.transfers_confirm_delete_finished_trash_one({ count: n }),
            other: () => m.transfers_confirm_delete_finished_trash_other({ count: n }),
          });
  }

  /** Whether deleting a file skips the Recycle Bin: the user's choice, and
   *  always on emberd, where nothing on a server empties its trash. */
  function deletesPermanently(): boolean {
    return isServer || $appSettings?.delete_permanently === true;
  }

  /** Delete the files of finished downloads and take them off the list. Not
   *  behind Undo like a cancel: the file is gone (or in the Recycle Bin, which
   *  is its own undo), so the prompt before this is the confirmation. */
  async function deleteFinished(ids: string[]) {
    if (ids.length === 0) return;
    try {
      const report = await deleteFinishedDownloads(ids);
      const removed = new Set(report.removed);
      if (removed.size > 0) {
        for (const id of removed) {
          markDownloadRemoved(id);
          speedHistory.delete(id);
          forgetTransfer(id);
        }
        transfers.update((list) => list.filter((x) => !removed.has(x.id)));
        if (checkedDownloadIds.some((id) => removed.has(id))) {
          checkedDownloadIds = checkedDownloadIds.filter((id) => !removed.has(id));
        }
        if (focusedDlId && removed.has(focusedDlId)) focusedDlId = null;
        const permanently = deletesPermanently();
        showInfo(permanently
          ? plural(removed.size, {
              one: () => m.transfers_deleted_finished_permanent_one({ count: formatNumber(removed.size) }),
              oneShowsCount: true,
              other: () => m.transfers_deleted_finished_permanent_other({ count: formatNumber(removed.size) }),
            })
          : plural(removed.size, binIsRecycleBin()
            ? {
                one: () => m.transfers_deleted_finished_bin_one({ count: formatNumber(removed.size) }),
                oneShowsCount: true,
                other: () => m.transfers_deleted_finished_bin_other({ count: formatNumber(removed.size) }),
              }
            : {
                one: () => m.transfers_deleted_finished_trash_one({ count: formatNumber(removed.size) }),
                oneShowsCount: true,
                other: () => m.transfers_deleted_finished_trash_other({ count: formatNumber(removed.size) }),
              }));
      }
      if (report.failed.length > 0) {
        const more = report.failed.length > 1 ? m.transfers_batch_failed_more({ count: report.failed.length - 1 }) : '';
        toastError(`${toErrorMsg(report.failed[0])}${more}`);
      }
    } catch (e: unknown) {
      toastError(toErrorMsg(e));
    }
  }

  /** Rows a global "...All" command applies to. A narrowed filter box scopes
   *  them: an "all" that reaches rows the user cannot see is how people lose
   *  downloads they meant to keep. */
  function globalDownloadTargets(): Transfer[] {
    return downloadsNarrowed ? filteredActiveDownloads : activeDownloads;
  }

  /** Rows "Clear completed" applies to, scoped the same way. It was the one
   *  bulk action left that reached the whole manager: with the filter narrowed
   *  it cleared every finished download, including rows the current view never
   *  showed. */
  function clearCompletedTargets(): Transfer[] {
    const pool = downloadsNarrowed ? filteredCompletedDownloads : completedDownloads;
    return pool.filter((t) => t.status === 'completed');
  }

  /** For a picker that acts on `change`. On a closed `<select>`, arrow keys and
   *  type-ahead change the value and fire `change` at each step, so every
   *  option passed on the way would be applied. Alt+↓, F4 and Space still
   *  open the list, where the keys move without applying. */
  /** Where the last pointer press landed, for telling a clicked checkbox from
   *  one reached with Tab. */
  let lastPointerTarget: EventTarget | null = null;

  function holdClosedSelectKeys(e: KeyboardEvent) {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    const moves = ['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End', 'PageUp', 'PageDown'];
    if (moves.includes(e.key) || (e.key.length === 1 && e.key !== ' ')) e.preventDefault();
  }

  function chooseFinishAction(action: FinishAction) {
    if (action === finishChoice) return;
    setFinishAction(action).then(() => {
      // Said once, out loud: otherwise nothing explains why choosing it with
      // nothing downloading does nothing yet.
      if ($finishAction?.waitingForDownloads) showInfo(m.transfers_finish_action_waiting());
    }, (err: unknown) => {
      transferError = toErrorMsg(err);
    });
  }

  /** No confirmation: the rows can be had back from the Undo toast, and
   *  clearing only takes them off the list. */
  function clearCompletedWithUndo() {
    discardWithUndo([], clearCompletedTargets().map((t) => t.id), true);
  }

  async function handleStopAll() {
    const ids = globalDownloadTargets().filter((t) => canStop(t)).map((t) => t.id);
    if (!ids.length) { showInfo(m.transfers_nothing_to_stop()); return; }
    const ok = await runBatchCommand(ids, stopTransfersBatch, m.transfers_batch_label_stopped());
    const filter = narrowLabel;
    if (filter && ok) {
      showInfo(plural(ids.length, {
        one: () => m.transfers_stopped_matching_one({ filter, count: ids.length }),
        oneShowsCount: true,
        other: () => m.transfers_stopped_matching_other({ count: ids.length, filter }),
      }));
    }
  }

  function handleCancelAll() {
    const targets = globalDownloadTargets();
    const ids = targets.filter((t) => !isFinished(t)).map((t) => t.id);
    if (!ids.length) { showInfo(m.transfers_nothing_to_cancel()); return; }
    confirmBatchCancel = {
      open: true,
      ids,
      count: ids.length,
      removeIds: [],
      deleteIds: [],
      deleteName: '',
      filter: narrowLabel,
    };
  }

  function batchCancelMixedMessage(count: number, removed: number): string {
    return plural(count, {
      one: () => plural(removed, {
        one: () => m.transfers_confirm_batch_cancel_mixed_one_one({ removed }),
        oneShowsCount: true,
        few: () => m.transfers_confirm_batch_cancel_mixed_one_few({ removed }),
        other: () => m.transfers_confirm_batch_cancel_mixed_one_other({ removed }),
      }),
      other: () => plural(removed, {
        one: () => m.transfers_confirm_batch_cancel_mixed_other_one({ count, removed }),
        oneShowsCount: true,
        few: () => m.transfers_confirm_batch_cancel_mixed_other_few({ count, removed }),
        other: () => m.transfers_confirm_batch_cancel_mixed_other_other({ count, removed }),
      }),
    });
  }

  /** `filter` is empty when the command was not scoped by the filter box. */
  function batchCancelMessage(count: number, filter: string): string {
    if (filter) {
      return plural(count, {
        one: () => m.transfers_confirm_batch_cancel_filtered_one({ filter, count }),
        // Not `oneShowsCount`: the singular speaks of one download, so Russian 21, 31, … take `other`.
        few: () => m.transfers_confirm_batch_cancel_filtered_few({ count, filter }),
        other: () => m.transfers_confirm_batch_cancel_filtered_other({ count, filter }),
      });
    }
    return plural(count, {
      one: () => m.transfers_confirm_batch_cancel_one({ count }),
      oneShowsCount: true,
      few: () => m.transfers_confirm_batch_cancel_few({ count }),
      other: () => m.transfers_confirm_batch_cancel_other({ count }),
    });
  }

  /** The noun after a bolded peer count ("12 peers"). */
  function peersNoun(count: number): string {
    return plural(count, {
      one: m.transfers_known_peers_one,
      oneShowsCount: true,
      few: m.transfers_known_peers_few,
      other: m.transfers_known_peers_other,
    });
  }

  // --- Splitter ---
  let splitPercent = $state(60);
  /** Dragged below this share of the height, the bottom pane folds away. */
  const COLLAPSE_AT_PERCENT = 92;
  let dragging = $state(false);

  function setUploadsCollapsed(collapsed: boolean) {
    uploadsCollapsed = collapsed;
    safeSetItem('transfers-uploads-collapsed', collapsed ? '1' : '0');
  }

  /** A bottom tab picked while the pane is folded opens it on that tab. */
  function showBottomView(view: typeof bottomView) {
    bottomView = view;
    if (uploadsCollapsed) setUploadsCollapsed(false);
  }
  let containerEl: HTMLDivElement | undefined = $state(undefined);

  let dragCleanup: (() => void) | null = $state(null);

  function onSplitterDown(e: MouseEvent) {
    e.preventDefault();
    dragging = true;
    const onMove = (ev: MouseEvent) => {
      if (!containerEl) return;
      const rect = containerEl.getBoundingClientRect();
      const percent = ((ev.clientY - rect.top) / rect.height) * 100;
      // Pulled to the bottom, the pane folds away; pulled back up, it opens
      // where the pointer is.
      uploadsCollapsed = percent >= COLLAPSE_AT_PERCENT;
      if (!uploadsCollapsed) splitPercent = Math.max(20, Math.min(80, percent));
    };
    const onUp = () => {
      dragging = false;
      // Remove listeners first so a localStorage failure (private mode /
      // quota) can't strand the drag handlers.
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
      dragCleanup = null;
      try {
        localStorage.setItem('transfers-split', String(splitPercent));
        localStorage.setItem('transfers-uploads-collapsed', uploadsCollapsed ? '1' : '0');
      } catch (e) {
        console.warn('transfers: failed to persist split position', e);
      }
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    window.addEventListener('blur', onUp);
    dragCleanup = () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
    };
  }

  onDestroy(() => {
    dragCleanup?.();
    endColumnResize();
  });

  function onSplitterKeydown(e: KeyboardEvent) {
    let newVal = splitPercent;
    switch (e.key) {
      case 'ArrowUp':
        // Folded: the first step up opens it where it was.
        if (uploadsCollapsed) {
          e.preventDefault();
          setUploadsCollapsed(false);
          return;
        }
        newVal = splitPercent - 5;
        break;
      case 'ArrowDown':
        // Past the lowest split, the next step down folds it away.
        if (uploadsCollapsed || splitPercent >= 80) {
          e.preventDefault();
          setUploadsCollapsed(true);
          return;
        }
        newVal = splitPercent + 5;
        break;
      case 'Home': newVal = 20; break;
      case 'End':
        e.preventDefault();
        setUploadsCollapsed(true);
        return;
      default: return;
    }
    e.preventDefault();
    if (uploadsCollapsed) setUploadsCollapsed(false);
    splitPercent = Math.max(20, Math.min(80, newVal));
    safeSetItem('transfers-split', String(splitPercent));
  }

  function toggleAdvancedDlCols() {
    // Manual advanced toggle owns the preference — drop the viewport
    // snapshot so a later widen doesn't undo the user's choice.
    preAutoCompactHidden = null;
    applyDownloadColumnPreset(showAdvancedDlCols);
  }

  /** The More menu is a `<details>`; this gives it a menu's keys. Up and Down
   *  open it from its button and move between the items; Escape is the page
   *  handler's. */
  function onMoreKeydown(e: KeyboardEvent & { currentTarget: HTMLDetailsElement }) {
    const more = e.currentTarget;
    if (!more.open) {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      more.open = true;
    }
    menuKeydown(e, more.querySelector<HTMLElement>('.toolbar-more-menu'));
  }

  /** The More menu is fixed, so a short pane's `overflow: hidden` cannot cut
   *  it off: right-aligned under its button, or above it when that has more room. */
  function placeMoreMenu(more: HTMLDetailsElement) {
    const menu = more.querySelector<HTMLElement>('.toolbar-more-menu');
    const button = more.querySelector('summary');
    if (!more.open || !menu || !button) return;
    menu.style.maxHeight = '';
    menu.style.overflowY = '';
    const rect = button.getBoundingClientRect();
    const gap = 4;
    const margin = 8;
    const width = menu.offsetWidth;
    const height = menu.offsetHeight;
    const placement = resolveSubmenuPlacement(
      { top: rect.bottom + gap, bottom: rect.top - gap, left: rect.left, right: rect.right },
      { width, height },
      { width: window.innerWidth, height: window.innerHeight },
    );
    const shown = placement.maxHeight ?? height;
    if (placement.maxHeight !== null) {
      menu.style.maxHeight = `${placement.maxHeight}px`;
      menu.style.overflowY = 'auto';
    }
    menu.style.top = `${placement.flipUp ? rect.top - gap - shown : rect.bottom + gap}px`;
    menu.style.left = `${Math.max(margin, Math.min(rect.right - width, window.innerWidth - width - margin))}px`;
  }

  let moreMenuReflow: (() => void) | null = null;
  function onMoreToggle(e: Event & { currentTarget: HTMLDetailsElement }) {
    const more = e.currentTarget;
    if (moreMenuReflow) window.removeEventListener('resize', moreMenuReflow);
    moreMenuReflow = null;
    if (!more.open) return;
    const reflow = () => placeMoreMenu(more);
    moreMenuReflow = reflow;
    reflow();
    window.addEventListener('resize', reflow);
  }

  /** Tabbing out of the More menu closes it, as leaving a menu does. */
  function onMoreFocusout(e: FocusEvent & { currentTarget: HTMLDetailsElement }) {
    const more = e.currentTarget;
    if (more.open && e.relatedTarget instanceof Node && !more.contains(e.relatedTarget)) more.open = false;
  }

  function runFromMore(e: MouseEvent & { currentTarget: HTMLElement }, run: () => void) {
    const more = e.currentTarget.closest('details');
    run();
    if (more) {
      more.open = false;
      more.querySelector('summary')?.focus();
    }
  }

  function ariaSortValue(currentField: string, field: string, asc: boolean): 'ascending' | 'descending' | 'none' {
    if (currentField !== field) return 'none';
    return asc ? 'ascending' : 'descending';
  }

  function sortOnKey(e: KeyboardEvent, fn: () => void) {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); }
  }

  function onDownloadHeaderClick(column: TransferColumn<DlSortField>) {
    if (Date.now() < suppressHeaderClickUntil) return;
    if (!column.sortField) return;
    toggleDlSort(column.sortField);
  }

  function onDownloadHeaderKeydown(event: KeyboardEvent, column: TransferColumn<DlSortField>) {
    const sortField = column.sortField;
    if (!sortField) return;
    sortOnKey(event, () => toggleDlSort(sortField));
  }

  function onUploadHeaderClick(column: TransferColumn<UlSortField>) {
    if (Date.now() < suppressHeaderClickUntil) return;
    if (!column.sortField) return;
    toggleUlSort(column.sortField);
  }

  function onUploadHeaderKeydown(event: KeyboardEvent, column: TransferColumn<UlSortField>) {
    const sortField = column.sortField;
    if (!sortField) return;
    sortOnKey(event, () => toggleUlSort(sortField));
  }

  function onQueueHeaderClick(column: TransferColumn<QuSortField>) {
    if (Date.now() < suppressHeaderClickUntil) return;
    if (!column.sortField) return;
    toggleQuSort(column.sortField);
  }

  function onQueueHeaderKeydown(event: KeyboardEvent, column: TransferColumn<QuSortField>) {
    const sortField = column.sortField;
    if (!sortField) return;
    sortOnKey(event, () => toggleQuSort(sortField));
  }

  function onKnownHeaderClick(column: TransferColumn<KnSortField>) {
    if (Date.now() < suppressHeaderClickUntil) return;
    if (!column.sortField) return;
    toggleKnSort(column.sortField);
  }

  function onKnownHeaderKeydown(event: KeyboardEvent, column: TransferColumn<KnSortField>) {
    const sortField = column.sortField;
    if (!sortField) return;
    sortOnKey(event, () => toggleKnSort(sortField));
  }

  function onClientHeaderClick(column: TransferColumn<ClSortField>) {
    if (Date.now() < suppressHeaderClickUntil) return;
    if (!column.sortField) return;
    toggleClSort(column.sortField);
  }

  function onClientHeaderKeydown(event: KeyboardEvent, column: TransferColumn<ClSortField>) {
    const sortField = column.sortField;
    if (!sortField) return;
    sortOnKey(event, () => toggleClSort(sortField));
  }

  function getFixedColumnKey(table: TableKey): string {
    return TABLE_COLUMNS[table][0].key;
  }

  function sanitizeColumnOrder(table: TableKey, rawOrder: unknown): string[] {
    const defaultOrder = createDefaultOrder(TABLE_COLUMNS[table]);
    if (!Array.isArray(rawOrder)) return defaultOrder;

    const seen = new Set<string>();
    const sanitized: string[] = [];
    for (const value of rawOrder) {
      if (typeof value !== 'string' || seen.has(value) || !defaultOrder.includes(value)) continue;
      seen.add(value);
      sanitized.push(value);
    }
    for (const key of defaultOrder) {
      if (!seen.has(key)) sanitized.push(key);
    }
    sanitized.splice(0, sanitized.length, getFixedColumnKey(table), ...sanitized.filter((key) => key !== getFixedColumnKey(table)));
    return sanitized;
  }

  function getOrderedColumnKeys(table: TableKey): string[] {
    return sanitizeColumnOrder(table, columnOrder[table]);
  }

  function getOrderedColumns(table: TableKey): TransferColumn[] {
    const definitions = TABLE_COLUMNS[table];
    return getOrderedColumnKeys(table)
      .map((key) => definitions.find((column) => column.key === key))
      .filter((column): column is TransferColumn => Boolean(column));
  }

  function isColumnHidden(table: TableKey, columnKey: string): boolean {
    if (columnKey === getFixedColumnKey(table)) return false;
    return Boolean(hiddenColumns[table][columnKey]);
  }

  function getVisibleColumns(table: TableKey): TransferColumn[] {
    return getOrderedColumns(table).filter((column) => !isColumnHidden(table, column.key));
  }

  let visibleDownloadColumns = $derived.by(() => getVisibleColumns('downloads') as TransferColumn<DlSortField>[]);
  let visibleUploadColumns = $derived.by(() => getVisibleColumns('uploads') as TransferColumn<UlSortField>[]);
  let visibleQueueColumns = $derived.by(() => getVisibleColumns('queue') as TransferColumn<QuSortField>[]);
  let visibleKnownColumns = $derived.by(() => getVisibleColumns('known') as TransferColumn<KnSortField>[]);
  let visibleClientColumns = $derived.by(() => getVisibleColumns('clients') as TransferColumn<ClSortField>[]);

  function getTableElement(table: TableKey): HTMLTableElement | undefined {
    switch (table) {
      case 'downloads': return downloadTableEl;
      case 'uploads': return uploadTableEl;
      case 'queue': return queueTableEl;
      case 'known': return knownTableEl;
      case 'clients': return clientsTableEl;
    }
  }

  function getColumnDefinition(table: TableKey, columnKey: string): TransferColumn | undefined {
    return TABLE_COLUMNS[table].find((column) => column.key === columnKey);
  }

  function getColumnWidth(table: TableKey, columnKey: string): number {
    return columnWidths[table][columnKey] ?? getColumnDefinition(table, columnKey)?.width ?? 80;
  }

  function getTableMinWidth(table: TableKey, columns: TransferColumn[]): number {
    return columns.reduce((sum, column) => sum + getColumnWidth(table, column.key), 0);
  }

  function clampColumnWidth(table: TableKey, columnKey: string, width: number): number {
    const column = getColumnDefinition(table, columnKey);
    if (!column) return Math.max(40, Math.round(width));
    return Math.max(column.minWidth, Math.round(width));
  }

  function setColumnWidth(table: TableKey, columnKey: string, width: number) {
    columnWidths[table][columnKey] = clampColumnWidth(table, columnKey, width);
  }

  function persistColumnWidths(table: TableKey) {
    safeSetItem(COLUMN_STORAGE_KEYS[table], JSON.stringify(columnWidths[table]));
  }

  /** The hidden columns of `table` as they are saved: see `hiddenColumnsToSave`. */
  function savedHiddenColumns(table: TableKey): string[] {
    return hiddenColumnsToSave(
      getOrderedColumnKeys(table).filter((key) => key !== getFixedColumnKey(table)),
      hiddenColumns[table],
      table === 'downloads' ? preAutoCompactHidden : null,
    );
  }

  function syncAdvancedDlState() {
    showAdvancedDlCols = DOWNLOAD_ADVANCED_COLUMN_KEYS.every((key) => !isColumnHidden('downloads', key));
    const saved = savedHiddenColumns('downloads');
    safeSetItem('transfers-advanced-cols', DOWNLOAD_ADVANCED_COLUMN_KEYS.some((key) => saved.includes(key)) ? '0' : '1');
  }

  function loadStoredColumnWidths() {
    for (const table of Object.keys(TABLE_COLUMNS) as TableKey[]) {
      const saved = safeGetItem(COLUMN_STORAGE_KEYS[table]);
      if (!saved) continue;
      try {
        const parsed = JSON.parse(saved) as Record<string, unknown>;
        for (const column of TABLE_COLUMNS[table]) {
          const width = parsed[column.key];
          if (typeof width === 'number' && Number.isFinite(width)) {
            columnWidths[table][column.key] = clampColumnWidth(table, column.key, width);
          }
        }
      } catch {
        safeRemoveItem(COLUMN_STORAGE_KEYS[table]);
      }
    }
  }

  function persistColumnSetup(table: TableKey) {
    safeSetItem(COLUMN_HIDDEN_STORAGE_KEYS[table], JSON.stringify(savedHiddenColumns(table)));
    safeSetItem(COLUMN_ORDER_STORAGE_KEYS[table], JSON.stringify(getOrderedColumnKeys(table)));
    if (table === 'downloads') syncAdvancedDlState();
  }

  function loadStoredColumnSetup(useLegacyCompactDownloads: boolean) {
    let hasDownloadHiddenState = false;

    for (const table of Object.keys(TABLE_COLUMNS) as TableKey[]) {
      const savedOrder = safeGetItem(COLUMN_ORDER_STORAGE_KEYS[table]);
      if (savedOrder) {
        try {
          columnOrder[table] = sanitizeColumnOrder(table, JSON.parse(savedOrder));
        } catch {
          safeRemoveItem(COLUMN_ORDER_STORAGE_KEYS[table]);
        }
      }

      const savedHidden = safeGetItem(COLUMN_HIDDEN_STORAGE_KEYS[table]);
      if (savedHidden) {
        if (table === 'downloads') hasDownloadHiddenState = true;
        try {
          const parsed = JSON.parse(savedHidden);
          // A saved list is the complete hidden set, so start from all-visible
          // rather than the defaults. Re-deriving defaults here would re-hide
          // any `defaultHidden` column the user had deliberately switched on,
          // every single load — the stored format has no way to say "visible".
          hiddenColumns[table] = Object.fromEntries(
            TABLE_COLUMNS[table].map((column) => [column.key, false]),
          );
          if (Array.isArray(parsed)) {
            for (const value of parsed) {
              if (typeof value === 'string' && value !== getFixedColumnKey(table) && TABLE_COLUMNS[table].some((column) => column.key === value)) {
                hiddenColumns[table][value] = true;
              }
            }
          }
        } catch {
          safeRemoveItem(COLUMN_HIDDEN_STORAGE_KEYS[table]);
        }
      }
    }

    if (useLegacyCompactDownloads && !hasDownloadHiddenState) {
      applyDownloadColumnPreset(true, false);
    }
  }

  function applyDownloadColumnPreset(compact: boolean, persist = true) {
    for (const key of DOWNLOAD_ADVANCED_COLUMN_KEYS) {
      hiddenColumns.downloads[key] = compact;
    }
    if (persist) persistColumnSetup('downloads');
    else showAdvancedDlCols = !compact;
  }

  /** Snapshot of download column visibility before viewport auto-compact.
   *  Restored when the window grows again. Cleared only when the user
   *  overrides auto-compact (Compact / Full, or reset layout) so a later
   *  widen keeps their choice. Single columns shown or hidden while narrow
   *  are merged into the snapshot. */
  let preAutoCompactHidden: Record<string, boolean> | null = null;

  function applyViewportDownloadCompact() {
    const narrow = window.matchMedia(MQ_MAX_LG).matches;
    if (narrow) {
      if (preAutoCompactHidden) return;
      // Already compact — nothing to snapshot/restore.
      if (DOWNLOAD_ADVANCED_COLUMN_KEYS.every((key) => isColumnHidden('downloads', key))) {
        return;
      }
      preAutoCompactHidden = { ...hiddenColumns.downloads };
      applyDownloadColumnPreset(true, false);
    } else if (preAutoCompactHidden) {
      hiddenColumns.downloads = { ...preAutoCompactHidden };
      preAutoCompactHidden = null;
      showAdvancedDlCols = DOWNLOAD_ADVANCED_COLUMN_KEYS.every(
        (key) => !isColumnHidden('downloads', key),
      );
    }
  }

  function canToggleColumn(table: TableKey, columnKey: string): boolean {
    return columnKey !== getFixedColumnKey(table);
  }

  function toggleColumnVisibility(table: TableKey, columnKey: string) {
    if (!canToggleColumn(table, columnKey)) return;
    const nextHidden = !isColumnHidden(table, columnKey);
    hiddenColumns[table][columnKey] = nextHidden;
    // Kept when the pre-narrow layout comes back, which is also what is saved.
    // One advanced column shown while narrow must not hide the rest for good.
    if (table === 'downloads' && preAutoCompactHidden) {
      preAutoCompactHidden = { ...preAutoCompactHidden, [columnKey]: nextHidden };
    }
    persistColumnSetup(table);
  }

  function resetColumnLayout(table: TableKey) {
    if (table === 'downloads') preAutoCompactHidden = null;
    hiddenColumns[table] = createDefaultHidden(TABLE_COLUMNS[table]);
    columnOrder[table] = createDefaultOrder(TABLE_COLUMNS[table]);
    columnWidths[table] = createDefaultWidths(TABLE_COLUMNS[table]);
    persistColumnSetup(table);
    persistColumnWidths(table);
  }

  function getColumnMenuTitle(table: TableKey): string {
    switch (table) {
      case 'downloads': return m.transfers_column_menu_downloads();
      case 'uploads': return m.transfers_column_menu_uploads();
      case 'queue': return m.transfers_column_menu_queue();
      case 'known': return showingEmberKnown ? m.transfers_column_menu_known_ember() : m.transfers_column_menu_known();
      case 'clients': return m.transfers_column_menu_clients();
    }
  }

  function getColumnMenuColumns(table: TableKey): TransferColumn[] {
    return getOrderedColumns(table).filter((column) => column.key !== getFixedColumnKey(table));
  }

  function openColumnMenu(event: MouseEvent, table: TableKey) {
    event.preventDefault();
    event.stopPropagation();
    closeCtx();
    closeKnownCtx();
    closePaneCtx();
    closeUploadsPaneCtx();
    closeSourceCtx();
    closeQueueCtx();
    columnMenu = { table, x: event.clientX, y: event.clientY };
  }

  function canDragColumn(table: TableKey, columnKey: string): boolean {
    return columnKey !== getFixedColumnKey(table) && !isColumnHidden(table, columnKey);
  }

  function moveColumn(table: TableKey, sourceKey: string, targetKey: string, position: 'before' | 'after') {
    if (sourceKey === targetKey) return;
    const nextOrder = [...getOrderedColumnKeys(table)];
    const sourceIndex = nextOrder.indexOf(sourceKey);
    const targetIndex = nextOrder.indexOf(targetKey);
    if (sourceIndex < 0 || targetIndex < 0) return;

    nextOrder.splice(sourceIndex, 1);
    let insertIndex = position === 'after' ? targetIndex + 1 : targetIndex;
    if (sourceIndex < insertIndex) insertIndex -= 1;
    insertIndex = Math.max(1, Math.min(insertIndex, nextOrder.length));
    nextOrder.splice(insertIndex, 0, sourceKey);
    nextOrder.splice(0, nextOrder.length, getFixedColumnKey(table), ...nextOrder.filter((key) => key !== getFixedColumnKey(table)));
    columnOrder[table] = nextOrder;
    persistColumnSetup(table);
  }

  function clearColumnDragState() {
    activeColumnDrag = null;
    columnDropTarget = null;
  }

  function updateColumnDropTarget(event: DragEvent, table: TableKey, columnKey: string) {
    if (!activeColumnDrag || activeColumnDrag.table !== table || activeColumnDrag.columnKey === columnKey) return;
    const headerCell = event.currentTarget;
    if (!(headerCell instanceof HTMLElement)) return;
    const rect = headerCell.getBoundingClientRect();
    const midpoint = rect.left + rect.width / 2;
    let position: 'before' | 'after' = event.clientX < midpoint ? 'before' : 'after';
    if (columnKey === getFixedColumnKey(table)) position = 'after';
    columnDropTarget = { table, columnKey, position };
  }

  function handleColumnDragStart(event: DragEvent, table: TableKey, columnKey: string) {
    if (!canDragColumn(table, columnKey)) {
      event.preventDefault();
      return;
    }
    closeColumnMenu();
    if (event.dataTransfer) {
      event.dataTransfer.effectAllowed = 'move';
      event.dataTransfer.setData('text/plain', columnKey);
    }
    activeColumnDrag = { table, columnKey };
    columnDropTarget = null;
  }

  function handleColumnDragOver(event: DragEvent, table: TableKey, columnKey: string) {
    if (!activeColumnDrag || activeColumnDrag.table !== table || activeColumnDrag.columnKey === columnKey) return;
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'move';
    updateColumnDropTarget(event, table, columnKey);
  }

  function handleColumnDrop(event: DragEvent, table: TableKey, columnKey: string) {
    if (!activeColumnDrag || activeColumnDrag.table !== table) return;
    event.preventDefault();
    updateColumnDropTarget(event, table, columnKey);
    const dropTarget = columnDropTarget;
    if (dropTarget && dropTarget.table === table) {
      moveColumn(table, activeColumnDrag.columnKey, dropTarget.columnKey, dropTarget.position);
      suppressHeaderClickUntil = Date.now() + 250;
    }
    clearColumnDragState();
  }

  function handleColumnDragEnd() {
    if (activeColumnDrag) suppressHeaderClickUntil = Date.now() + 250;
    clearColumnDragState();
  }

  function isDropBefore(table: TableKey, columnKey: string): boolean {
    return columnDropTarget?.table === table && columnDropTarget.columnKey === columnKey && columnDropTarget.position === 'before';
  }

  function isDropAfter(table: TableKey, columnKey: string): boolean {
    return columnDropTarget?.table === table && columnDropTarget.columnKey === columnKey && columnDropTarget.position === 'after';
  }

  function endColumnResize() {
    columnDragCleanup?.();
    columnDragCleanup = null;
    activeColumnResize = null;
  }

  function beginColumnResize(event: MouseEvent, table: TableKey, columnKey: string) {
    event.preventDefault();
    event.stopPropagation();
    endColumnResize();

    const startX = event.clientX;
    const startWidth = getColumnWidth(table, columnKey);
    const previousCursor = document.body.style.cursor;
    const previousUserSelect = document.body.style.userSelect;
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    activeColumnResize = { table, columnKey };

    const onMove = (moveEvent: MouseEvent) => {
      setColumnWidth(table, columnKey, startWidth + (moveEvent.clientX - startX));
    };
    const onUp = () => {
      // End the drag before persisting, matching the splitter's `onUp`: a
      // localStorage failure here would otherwise strand the handlers with the
      // body stuck in `col-resize` and text selection disabled.
      document.body.style.cursor = previousCursor;
      document.body.style.userSelect = previousUserSelect;
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
      columnDragCleanup = null;
      activeColumnResize = null;
      try {
        persistColumnWidths(table);
      } catch (e) {
        console.warn('transfers: failed to persist column widths', e);
      }
    };

    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    window.addEventListener('blur', onUp);
    columnDragCleanup = () => {
      document.body.style.cursor = previousCursor;
      document.body.style.userSelect = previousUserSelect;
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
    };
  }

  function getExtraLeadingColumns(table: TableKey): number {
    return table === 'downloads' ? 1 : 0;
  }

  function autoSizeColumn(event: MouseEvent, table: TableKey, columnKey: string) {
    event.preventDefault();
    event.stopPropagation();

    const tableEl = getTableElement(table);
    const visibleCols = getVisibleColumns(table);
    const columnIndex = visibleCols.findIndex((column) => column.key === columnKey);
    if (!tableEl || columnIndex < 0) return;

    const cellIndex = columnIndex + getExtraLeadingColumns(table);

    let bestWidth = getColumnDefinition(table, columnKey)?.minWidth ?? 40;
    const headerCell = tableEl.tHead?.rows.item(0)?.cells.item(cellIndex);
    if (headerCell instanceof HTMLElement) {
      bestWidth = Math.max(bestWidth, Math.ceil(headerCell.scrollWidth + 12));
    }

    for (const body of Array.from(tableEl.tBodies)) {
      for (const row of Array.from(body.rows)) {
        const cell = row.cells.item(cellIndex);
        if (!(cell instanceof HTMLElement) || cell.colSpan !== 1) continue;
        bestWidth = Math.max(bestWidth, Math.ceil(cell.scrollWidth + 12));
      }
    }

    setColumnWidth(table, columnKey, bestWidth);
    persistColumnWidths(table);
  }

  function swallowResizeClick(event: MouseEvent) {
    event.preventDefault();
    event.stopPropagation();
  }

  function isResizingColumn(table: TableKey, columnKey: string): boolean {
    return activeColumnResize?.table === table && activeColumnResize?.columnKey === columnKey;
  }

  function priorityTooltip(priority: string): string {
    switch (priority) {
      case 'high': return m.transfers_priority_tooltip_high();
      case 'normal': return m.transfers_priority_tooltip_normal();
      case 'low': return m.transfers_priority_tooltip_low();
      case 'verylow': return m.transfers_priority_tooltip_verylow();
      case 'auto': return m.transfers_priority_tooltip_auto();
      case 'release': return m.transfers_priority_tooltip_release();
      default: return priority;
    }
  }

  /** Localized label for a transfer priority value (capitalised form used
   *  in the download row priority badge). */
  function priorityLabel(priority: string): string {
    switch (priority) {
      case 'verylow': return m.library_priority_verylow();
      case 'low': return m.library_priority_low();
      case 'normal': return m.library_priority_normal();
      case 'high': return m.library_priority_high();
      case 'auto': return m.library_priority_auto();
      case 'release': return m.library_priority_release();
      default: return priority.charAt(0).toUpperCase() + priority.slice(1);
    }
  }

  /** Localized label for a category dropdown option. The internal value
   *  (`'None'`, `'Audio'`, …) is preserved as the API contract; only the
   *  user-visible label is translated. */
  function categoryLabel(cat: string): string {
    return downloadCategoryLabel(cat);
  }

  function identStateLabel(state: string): string {
    switch (state) {
      case 'Verified': return m.transfers_ident_verified();
      case 'Failed': return m.transfers_ident_failed();
      case 'BadGuy': return m.transfers_ident_bad_guy();
      case 'Needed': return m.transfers_ident_needed();
      case 'Unknown': return m.transfers_ident_unknown();
      default: return state;
    }
  }

  function reputationLabelText(label: ReturnType<typeof labelForReputation>): string {
    switch (label) {
      case 'trusted': return m.transfers_rep_trusted();
      case 'neutral': return m.transfers_rep_neutral();
      case 'suspect': return m.transfers_rep_suspect();
      case 'banned': return m.transfers_rep_banned();
      default: return '\u2014';
    }
  }

  function dlStatusTooltip(t: Transfer): string {
    switch (t.status) {
      case 'active': {
        // D6: mirror dlStatusLabel's health-sensitive branches so the
        // tooltip never contradicts the label (e.g. label "Stalled" +
        // tooltip "Actively downloading").
        if (downloadCoverageComplete(t)) return m.transfers_dl_tooltip_finishing();
        const health = transferHealthReasonText(t.health_reason, t.health_code, t.failure_code);
        if (t.health === 'stalled') {
          return health
            ? m.transfers_dl_tooltip_stalled_reason({ reason: health })
            : m.transfers_dl_tooltip_stalled_base();
        }
        if (t.health === 'degraded') {
          return health
            ? m.transfers_dl_tooltip_degraded_reason({ reason: health })
            : m.transfers_dl_tooltip_degraded_base();
        }
        return health
          ? m.transfers_dl_tooltip_active_reason({ reason: health })
          : m.transfers_dl_tooltip_active_base();
      }
      case 'searching': {
        const conn = $networkStats.status === 'connected' || $networkStats.status === 'connecting';
        const base = conn
          ? m.transfers_dl_tooltip_searching_base()
          : m.transfers_dl_tooltip_searching_disconnected_base();
        const health = transferHealthReasonText(t.health_reason, t.health_code, t.failure_code);
        return health
          ? m.transfers_dl_tooltip_searching_reason({ base, reason: health })
          : base;
      }
      case 'queued': {
        if (t.sources === 0) return m.transfers_dl_tooltip_queued_no_sources();
        // The backend's age-based "waiting for an upload slot" reason assumes a
        // remote queue, so it is skipped along with the queue wording.
        if (!isRemotelyQueued(t)) return m.transfers_dl_tooltip_queued_idle();
        const health = transferHealthReasonText(t.health_reason, t.health_code, t.failure_code);
        return health
          ? m.transfers_dl_tooltip_queued_reason({ reason: health })
          : m.transfers_dl_tooltip_queued_base();
      }
      case 'paused':
        return waitsWithReason(t)
          ? transferFailureReasonText(t.failure_reason, t.failure_code)
          : m.transfers_dl_tooltip_paused();
      case 'stopped':
        return waitsWithReason(t)
          ? transferFailureReasonText(t.failure_reason, t.failure_code)
          : m.transfers_dl_tooltip_stopped();
      case 'verifying': return m.transfers_dl_tooltip_verifying();
      case 'completing': return m.transfers_dl_tooltip_completing();
      case 'completed': return m.transfers_dl_tooltip_completed();
      case 'failed': {
        if (isEmberHashMismatch(t)) return m.transfers_ember_mismatch_title();
        const reason = transferFailureReasonText(t.failure_reason, t.failure_code);
        return reason
          ? m.transfers_dl_tooltip_failed_reason({ reason })
          : m.transfers_dl_tooltip_failed();
      }
      case 'hashing': return m.transfers_dl_tooltip_hashing();
      case 'insufficient': return m.transfers_dl_tooltip_insufficient();
      case 'noneneeded': return m.transfers_dl_tooltip_noneneeded();
      default: return m.common_unknown();
    }
  }

  function ulStatusTooltip(t: Transfer): string {
    switch (t.status) {
      case 'active':
        // Same reason as `ulStatusLabel`: a cumulative byte counter reaching
        // the file size does not mean the session finished, so this must not
        // claim it did.
        return m.transfers_ul_tooltip_active();
      case 'completed': return m.transfers_ul_tooltip_completed();
      case 'failed': {
        // Prefer the backend-supplied reason over a generic "failed" so the
        // user can understand why an upload dropped out (timeout, refused,
        // peer reset, hash mismatch, etc.).
        const reason = transferFailureReasonText(t.failure_reason?.trim(), t.failure_code);
        return reason
          ? m.transfers_ul_tooltip_failed_reason({ reason })
          : m.transfers_ul_tooltip_failed();
      }
      default: return m.common_unknown();
    }
  }

  function sourcesTooltip(t: Transfer): string {
    const transferring = t.active_sources || 0;
    const queued = t.queued_sources || 0;
    const current = transferring + queued;
    if (!t.sources && current === 0) return m.transfers_sources_tooltip_none();
    const parts: string[] = [];
    parts.push(m.transfers_sources_tooltip_useful({ count: current }));
    parts.push(m.transfers_sources_tooltip_active({ count: transferring }));
    parts.push(m.transfers_sources_tooltip_queued({ count: queued }));
    parts.push(m.transfers_sources_tooltip_total({ count: t.sources || current }));
    if (t.ember_sources > 0) parts.push(m.transfers_sources_tooltip_ember({ count: t.ember_sources }));
    if (t.a4af_sources > 0) parts.push(m.transfers_sources_tooltip_a4af({ count: t.a4af_sources }));
    if (t.max_sources > 0) parts.push(m.transfers_sources_tooltip_max({ count: t.max_sources }));
    return m.transfers_sources_tooltip_full({ parts: parts.join(', ') });
  }

  let dlColCount = $derived(visibleDownloadColumns.length + 1);
  let ulColCount = $derived(visibleUploadColumns.length);
  let queueColCount = $derived(visibleQueueColumns.length);
  let knownColCount = $derived(visibleKnownColumns.length);
  let clientColCount = $derived(visibleClientColumns.length);

  $effect(() => {
    if (expandedTransferId && !visibleActiveDownloadIds.has(expandedTransferId)) {
      // Same `untrack` rationale as the paused/stopped effect below: the
      // `sourceDetailRequestId += 1` read must not subscribe this effect to the
      // counter it bumps. (This one self-terminates because it nulls
      // `expandedTransferId`, but keep the pattern consistent and safe.)
      untrack(() => {
        expandedTransferId = null;
        expandedSources = [];
        loadingSources = false;
        sourceDetailRequestId += 1;
      });
    }
  });

  // When the currently-expanded transfer is stopped, clear the panel
  // (backend removes source_details). On pause, refresh once from the API so
  // offline (Failed) rows kept by the backend remain visible.
  let pauseSourceRefreshKey = '';
  $effect(() => {
    if (!expandedTransferId) {
      pauseSourceRefreshKey = '';
      return;
    }
    const t = activeDownloads.find((x) => x.id === expandedTransferId);
    if (!t) return;
    if (t.status === 'stopped') {
      pauseSourceRefreshKey = '';
      untrack(() => {
        // `activeDownloads` is a fresh array on every progress flush, so this
        // effect re-runs at frame rate while any download is moving. Without
        // this guard the clear re-allocates and re-dirties readers every frame.
        if (expandedSources.length === 0 && !loadingSources) return;
        expandedSources = [];
        sourceDetailRequestId += 1;
        loadingSources = false;
      });
    } else if (t.status === 'paused') {
      const key = `${expandedTransferId}:paused`;
      if (pauseSourceRefreshKey === key) return;
      pauseSourceRefreshKey = key;
      const tid = expandedTransferId;
      untrack(() => {
        void refreshExpandedSourceDetails(tid);
      });
    } else {
      pauseSourceRefreshKey = '';
    }
  });

  // Primitive keys so the cleanup effects below only fire when download
  // membership or source counts actually move — not on every rAF byte tick.
  let downloadIdsSignature = $derived(allDownloads.map((t) => t.id).join('\0'));
  let downloadSourcesSignature = $derived(
    allDownloads.map((t) => `${t.id}:${t.sources ?? 0}`).join('\0'),
  );

  // Memoized source drawer & Clients-tab view so 60 Hz `$transfers` byte
  // flushes don't re-filter and re-sort up to 200 sources on every frame.
  let expandedTransferPaused = $derived(
    expandedTransferId
      ? allDownloads.find((d) => d.id === expandedTransferId)?.status === 'paused'
      : false,
  );
  let expandedSourceSummary = $derived.by(() => {
    let failedCount = 0;
    let xferCount = 0;
    let queuedCount = 0;
    let waitCallbackCount = 0;
    let friendConnectCount = 0;
    let unreachableCount = 0;
    let connectCount = 0;
    let waitingSlotCount = 0;
    let partsBusyCount = 0;
    let otherCount = 0;
    const filtered: SourceInfo[] = [];
    for (const s of expandedSources) {
      switch (s.status) {
        case 'failed': failedCount++; break;
        case 'transferring': xferCount++; break;
        case 'queued': queuedCount++; break;
        case 'wait_callback': waitCallbackCount++; break;
        case 'friend_connect': friendConnectCount++; break;
        case 'unreachable': unreachableCount++; break;
        case 'connecting': connectCount++; break;
        case 'waiting_for_slot': waitingSlotCount++; break;
        case 'parts_busy': partsBusyCount++; break;
        default: break;
      }
      if (!SOURCE_CHIP_STATUSES.has(s.status)) otherCount++;
      if (expandedTransferPaused || s.status !== 'failed') filtered.push(s);
    }
    return {
      failedCount,
      xferCount,
      queuedCount,
      waitCallbackCount,
      friendConnectCount,
      unreachableCount,
      connectCount,
      waitingSlotCount,
      partsBusyCount,
      otherCount,
      visibleSources: sortSourcesByPriority(filtered),
      clientSources: sortSources(filtered),
    };
  });

  // Prune `searchStatus` entries for transfers that have left
  // `allDownloads`. Without this, every transfer the user ever
  // started in this session leaves a row in the map (one
  // `transfer:source-search` event suffices), so a long-lived window
  // accumulates unbounded UI state.
  $effect(() => {
    void downloadIdsSignature;
    untrack(() => {
      const ids = new Set(allDownloads.map((t) => t.id));
      let mutated = false;
      for (const key of searchStatus.keys()) {
        if (!ids.has(key)) {
          searchStatus.delete(key);
          searchFoundIds.delete(key);
          mutated = true;
        }
      }
      if (mutated) {
        searchStatus = new Map(searchStatus);
      }
    });
  });

  // A "found" status outlives the sources it reported once they all drop
  // away, and would otherwise block every later status for that row.
  const lastSourceCounts = new Map<string, number>();
  $effect(() => {
    void downloadSourcesSignature;
    untrack(() => {
      let mutated = false;
      const seen = new Set<string>();
      for (const t of allDownloads) {
        const id = t.id;
        const count = t.sources ?? 0;
        seen.add(id);
        if (count === 0 && (lastSourceCounts.get(id) ?? 0) > 0 && searchFoundIds.delete(id)) {
          mutated = searchStatus.delete(id) || mutated;
        }
        lastSourceCounts.set(id, count);
      }
      for (const id of lastSourceCounts.keys()) {
        if (!seen.has(id)) lastSourceCounts.delete(id);
      }
      if (mutated) searchStatus = new Map(searchStatus);
    });
  });

  // Same idea for `reputationMap` / `reputationInFlight`. The known-
  // clients ledger is the only producer of hashes for these caches;
  // when a peer leaves the ledger (eviction in the credit manager,
  // user wipes credits, etc.) the cached reputation entry is dead
  // weight. Run inside `untrack` so the typical "fetch in-flight,
  // result lands, map gets a new key" cycle doesn't trigger a full
  // sweep on every reactive read.
  $effect(() => {
    const liveHashes = new Set(knownClients.map((c) => c.user_hash));
    untrack(() => {
      let mutated = false;
      for (const hash of Object.keys(reputationMap)) {
        if (!liveHashes.has(hash)) {
          delete reputationMap[hash];
          mutated = true;
        }
      }
      for (const hash of [...reputationInFlight]) {
        if (!liveHashes.has(hash)) {
          reputationInFlight.delete(hash);
        }
      }
      for (const hash of [...reputationAnswered]) {
        if (!liveHashes.has(hash)) reputationAnswered.delete(hash);
      }
      if (mutated) {
        reputationMap = { ...reputationMap };
      }
    });
  });

  // Auto-expand the selected download whenever the Download Clients
  // bottom tab is the active view. Without this, the tab shows its
  // "Select a download" placeholder forever — the source list is
  // bound to `expandedTransferId`, which historically was only set by
  // double-clicking a row in the Downloads pane, a hidden interaction
  // with no visual cue. Now a single-click selection is enough.
  // `activeDownloads` is read inside `untrack` so a download progress
  // tick (which mutates the array) doesn't re-run the effect.
  // Tracks the id we last auto-expanded on this tab so an explicit user
  // collapse isn't instantly undone. Plain (non-reactive) on purpose: the
  // effect only needs to read/write it, and making it reactive would
  // re-trigger the effect. Reset when the auto-expand precondition lapses
  // (tab change / not exactly one selected) so a later re-selection of the
  // same row auto-expands again.
  let lastAutoExpandedClientsId: string | null = null;
  $effect(() => {
    if (bottomView !== 'download_clients') { lastAutoExpandedClientsId = null; return; }
    if (!focusedDlId) { lastAutoExpandedClientsId = null; return; }
    const id = focusedDlId;
    if (expandedTransferId === id) { lastAutoExpandedClientsId = id; return; }
    // User explicitly collapsed this row's panel — don't reopen it.
    if (lastAutoExpandedClientsId === id) return;
    const t = untrack(() => activeDownloads.find((x) => x.id === id));
    if (t) { lastAutoExpandedClientsId = id; toggleSourceDetail(t); }
  });

  $effect.pre(() => {
    const visible = visibleSelectableDownloadIds;
    const next = checkedDownloadIds.filter((id) => visible.has(id));
    if (next.length !== checkedDownloadIds.length) {
      checkedDownloadIds = next;
    }
    if (focusedDlId && !visible.has(focusedDlId)) focusedDlId = null;
    // L12: keep the shift-range anchor in sync with selection pruning so
    // Shift+Click doesn't reach back to a row that's no longer visible.
    if (lastClickedDlId && !visible.has(lastClickedDlId)) {
      lastClickedDlId = null;
    }
  });
</script>

<svelte:document onclick={onDocClick} onpointerdowncapture={(e) => (lastPointerTarget = e.target)} onpaste={(e) => {
  // Only the paste a Ctrl+V above let through: one into a text field is
  // that field's.
  if (performance.now() - pasteArmedAt > PASTE_EVENT_WAIT_MS) return;
  pasteArmedAt = -Infinity;
  e.preventDefault();
  void pasteLinksFromClipboard(e.clipboardData?.getData('text/plain') ?? '');
}} onkeydown={(e) => {
  if (e.key === 'Tab') lastPointerTarget = null;
  if (e.key === 'Escape') {
    // The dialog handles its own Escape and stops it there; this is the
    // fallback for when focus has somehow ended up outside it, and it comes
    // first because the dialog sits above everything else.
    if (renameDialog.open) { closeRename(); e.preventDefault(); e.stopPropagation(); }
    else if (mirrorDialog.open) { closeAddMirror(); e.preventDefault(); e.stopPropagation(); }
    else if (fileDetailsId) { closeFileDetails(); e.preventDefault(); e.stopPropagation(); }
    else if (ctxMenu) {
      const returnTo = ctxReturnFocus;
      closeCtx();
      returnTo?.focus({ preventScroll: true });
      e.preventDefault();
      e.stopPropagation();
    }
    else if (paneCtxMenu) { closePaneCtx(); e.preventDefault(); e.stopPropagation(); }
    else if (sourceCtxMenu) { closeSourceCtxAndRefocus(); e.preventDefault(); e.stopPropagation(); }
    else if (queueCtxMenu) { closeQueueCtxAndRefocus(); e.preventDefault(); e.stopPropagation(); }
    else if (uploadsPaneCtxMenu) { closeUploadsPaneCtx(); e.preventDefault(); e.stopPropagation(); }
    else if (knownCtxMenu) {
      const returnTo = knownCtxReturnFocus;
      closeKnownCtx();
      returnTo?.focus({ preventScroll: true });
      e.preventDefault();
      e.stopPropagation();
    }
    else if (columnMenu) { closeColumnMenu(); e.preventDefault(); e.stopPropagation(); }
    else {
      const openMore = document.querySelector('.toolbar-more[open]') as HTMLDetailsElement | null;
      if (openMore) {
        const hadFocus = openMore.contains(document.activeElement);
        openMore.open = false;
        if (hadFocus) openMore.querySelector('summary')?.focus();
        e.preventDefault();
        e.stopPropagation();
      } else if (e.target instanceof HTMLInputElement && e.target.classList.contains('filter-input') && transferFilter) {
        transferFilter = '';
        e.preventDefault();
        e.stopPropagation();
      } else if (e.target instanceof HTMLInputElement && e.target.closest('.queue-search')) {
        // Ahead of `.known-search`, which the queue filter's label also carries.
        if (queueFilter) {
          queueFilter = '';
          e.preventDefault();
          e.stopPropagation();
        }
      } else if (e.target instanceof HTMLInputElement && e.target.closest('.known-search') && knownFilter) {
        knownFilter = '';
        e.preventDefault();
        e.stopPropagation();
      } else if (
        (focusedDlId || expandedTransferId)
        && !(e.target instanceof HTMLElement && e.target.closest('input, textarea, select, [aria-modal="true"]'))
      ) {
        // Nothing else to close: let go of the highlighted download.
        clearDownloadFocus();
        e.preventDefault();
        e.stopPropagation();
      }
    }
    return;
  }
  // Already handled by the control that has focus (the splitter, the tab
  // strip) — the same arrow key must not also move the row selection.
  if (e.defaultPrevented) return;
  // D33: keyboard nav for download rows. Only hijack when focus is not
  // in a text input and no dialogs are open, so we don't disrupt the
  // filter box or confirm dialogs.
  const target = e.target as HTMLElement | null;
  // A row checkbox is not a text field: after ticking rows the list's keys
  // must still work.
  const inEditable = target && (
    (target instanceof HTMLInputElement && !['checkbox', 'radio', 'button'].includes(target.type))
    || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable
  );
  if (inEditable || ctxMenu || paneCtxMenu || sourceCtxMenu || queueCtxMenu || knownCtxMenu || columnMenu || uploadsPaneCtxMenu || confirmCancel.open || confirmBan.open || confirmBatchCancel.open || confirmRecover.open || renameDialog.open || mirrorDialog.open) return;
  // A dialog owned elsewhere (the shortcut sheet, a settings modal) or the
  // chat dock has the keyboard; File Details is this page's own and keeps F2.
  if (target?.closest('.chat-dock')) return;
  if ([...document.querySelectorAll('[aria-modal="true"]')].some((el) => el !== fileDetailsOverlayEl)) return;
  // The bottom pane (its rows, tabs, headers or empty space) or a row of a
  // sources drawer has the keyboard: the download keys below would act on a
  // list the user is not in. Pasting links acts on no list, so it works from
  // there too.
  const onOtherRow = !!target?.closest('.uploads-pane, tr[data-source-key]');
  if (e.key === 'F2') {
    if (onOtherRow) return;
    const t = fileDetailsId
      ? (fileDetailsTransfer && canRename(fileDetailsTransfer) ? fileDetailsTransfer : null)
      : selectedTransfer
        ? (canRename(selectedTransfer) ? selectedTransfer : null)
        : [...selectedBatchTransfers].reverse().find((row) => canRename(row));
    if (t) {
      e.preventDefault();
      openRename(t);
    }
    return;
  }
  // File Details is modal: the list behind it keeps its selection.
  if (fileDetailsId) return;
  // Paste eD2K links, as in eMule. Only outside a text field (guarded above),
  // where a native paste has nowhere to go anyway, and on an empty list too.
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && isShortcutLetter(e, 'v')) {
    // A browser lets a page read the clipboard only over HTTPS, but hands it
    // what a paste carries over plain HTTP too: let that paste happen.
    // Safari sends no paste outside a text field: then the clipboard is
    // asked, and refusing it opens the dialog.
    if (isServer) {
      const armed = (pasteArmedAt = performance.now());
      setTimeout(() => {
        if (pasteArmedAt !== armed) return;
        pasteArmedAt = -Infinity;
        void pasteLinksFromClipboard();
      }, PASTE_EVENT_WAIT_MS);
      return;
    }
    e.preventDefault();
    void pasteLinksFromClipboard();
    return;
  }
  if (onOtherRow || filteredSelectableDownloads.length === 0) return;
  if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && isShortcutLetter(e, 'a')) {
    e.preventDefault();
    // Select all is the header box's job done from the keyboard: it ticks.
    checkedDownloadIds = filteredSelectableDownloads.map((t) => t.id);
    lastClickedDlId = checkedDownloadIds[0] ?? null;
    return;
  }
  // A control that has focus keeps its own keys: Space and Delete there must
  // not act on a download selection made elsewhere.
  const onControl = !!target?.closest('button, a[href], summary, select, [role="button"], [role="menuitem"], [role="tab"]');
  // Space pauses the selection, or resumes it when nothing in it is running —
  // one key for the toggle, as in most download managers.
  if (e.key === ' ' && !e.ctrlKey && !e.metaKey && !e.altKey && selectedBatchTransfers.length > 0) {
    if (onControl) return;
    // A checkbox reached with the keyboard keeps Space for ticking; one just
    // clicked does not, or Space would untick the row the user meant to
    // pause. Told apart by the last pointer press rather than
    // `:focus-visible`, which Chromium may grant on the key press itself.
    if (target instanceof HTMLInputElement && target !== lastPointerTarget) return;
    e.preventDefault();
    // Held down, it would flip pause and resume as each status lands.
    if (e.repeat) return;
    if (selectedPausableCount > 0) void handleBatchPauseDownloads();
    else if (selectedResumableCount > 0) void handleBatchResumeDownloads();
    return;
  }
  const currentId = focusedDlId ?? checkedDownloadIds[checkedDownloadIds.length - 1];
  const idx = currentId ? filteredSelectableDownloads.findIndex((t) => t.id === currentId) : -1;
  const lastIdx = filteredSelectableDownloads.length - 1;
  let nextIdx: number | null = null;
  if (e.key === 'ArrowDown') nextIdx = Math.min(lastIdx, idx + 1);
  else if (e.key === 'ArrowUp') nextIdx = Math.max(0, idx < 0 ? 0 : idx - 1);
  else if (e.key === 'Home' && !e.ctrlKey && !e.metaKey) nextIdx = 0;
  else if (e.key === 'End' && !e.ctrlKey && !e.metaKey) nextIdx = lastIdx;
  if (nextIdx !== null) {
    const next = filteredSelectableDownloads[nextIdx];
    if (!next) return;
    e.preventDefault();
    // Moves the focus only, Shift or not: the boxes are ticked by hand.
    focusedDlId = next.id;
    lastClickedDlId = next.id;
    revealDownloadRow(next.id);
    focusDownloadRowEl(next.id);
  } else if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
    // The focused row's menu, beside the row, as Library and Search do.
    const focusRowId = target?.closest<HTMLElement>('tr[data-transfer-id]')?.dataset.transferId ?? null;
    const rowId = menuKeyDownloadId({
      focusRowId:
        focusRowId && filteredSelectableDownloads.some((t) => t.id === focusRowId) ? focusRowId : null,
      inDownloadsTable: !!(target && downloadsScrollEl?.contains(target)),
      onPage: !target || target === document.body || target === document.documentElement,
      currentId: idx >= 0 ? filteredSelectableDownloads[idx].id : null,
    });
    const row = rowId ? filteredSelectableDownloads.find((t) => t.id === rowId) : undefined;
    if (!row) return;
    e.preventDefault();
    swallowKeyboardContextMenu();
    revealDownloadRow(row.id);
    const section = filteredActiveDownloads.some((t) => t.id === row.id) ? 'active' : 'completed';
    const returnTo = document.activeElement;
    void tick().then(async () => {
      const el =
        downloadsScrollEl?.querySelector<HTMLElement>(`tr[data-transfer-id="${CSS.escape(row.id)}"]`) ??
        downloadsScrollEl;
      const rect = el?.getBoundingClientRect();
      onCtx(
        new MouseEvent('contextmenu', {
          cancelable: true,
          clientX: rect ? rect.left + Math.min(24, rect.width / 2) : 0,
          clientY: rect ? rect.top + Math.min(16, rect.height / 2) : 0,
        }),
        row,
        section,
      );
      ctxReturnFocus = returnTo instanceof HTMLElement && returnTo !== document.body ? returnTo : null;
      // Drawn at the end of the page, and the row keys stand down while it is
      // open, so the keyboard could not reach it otherwise.
      await tick();
      ctxMenuEl?.querySelector<HTMLElement>('.ctx-item:not([disabled])')?.focus();
    });
  } else if (e.key === 'Delete' && e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey && !onControl && selectedDownloadIds.length > 0) {
    // Shift+Delete is Cancel, as a file manager's is the stronger Delete: it
    // also deletes the files of finished downloads, behind Cancel's prompt.
    e.preventDefault();
    openCancelConfirm(selectedBatchTransfers);
  } else if ((e.key === 'Delete' || e.key === 'Backspace') && !onControl && selectedDownloadIds.length > 0) {
    e.preventDefault();
    const cancelIds = selectedBatchTransfers.filter((t) => !isFinished(t)).map((t) => t.id);
    const removeIds = selectedBatchTransfers.filter((t) => isFinished(t)).map((t) => t.id);
    if (cancelIds.length === 0) {
      // Nothing live in the selection, so this is the Remove action —
      // which the footer button also performs without a prompt.
      discardWithUndo([], removeIds);
      return;
    }
    // Match the explicit UI control: prompt, don't just vaporize rows.
    // Delete takes finished rows off the list, as Remove does, and leaves
    // their files alone; deleting a finished file is Cancel's, behind its own
    // prompt.
    confirmBatchCancel = { open: true, ids: cancelIds, count: cancelIds.length, removeIds, deleteIds: [], deleteName: '', filter: '' };
  }
}} />

<div class="page-header">
  <div>
    <h2>{m.transfers_title()}</h2>
    <p class="page-subtitle">{m.transfers_page_subtitle()}</p>
  </div>
  <div class="header-actions">
    <button
      class="ghost paste-link-btn"
      onclick={() => (addLinksOpen = true)}
      disabled={pasteLinkBusy}
      title={m.transfers_add_links_button_title()}
    >
      <span class="paste-link-icon" aria-hidden="true">
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <rect x="4" y="3" width="8" height="11" rx="1.5"/>
          <path d="M6 3v-.5a1 1 0 011-1h2a1 1 0 011 1V3"/>
          <line x1="6.5" y1="7.5" x2="9.5" y2="7.5"/>
          <line x1="6.5" y1="10" x2="9.5" y2="10"/>
        </svg>
      </span>
      {pasteLinkBusy ? m.transfers_pasting() : m.transfers_add_links_button()}
    </button>
  </div>
</div>

<AddLinksDialog bind:open={addLinksOpen} initialText={addLinksText} busy={pasteLinkBusy} maxLength={MAX_PASTE_LEN} onsubmit={queueLinksFromDialog} />
<CategoriesDialog
  bind:open={categoriesDialog.open}
  categories={userCategories}
  builtins={BUILTIN_CATEGORIES}
  labelFor={categoryLabel}
  folders={$appSettings?.download_category_folders ?? {}}
  finishedIn={finishedFolders($appSettings)[0]}
  counts={categoryCounts}
  assignCount={categoriesDialog.assignIds.length}
  isTaken={(name) => isCategoryTaken(name, userCategories)}
  onadd={addCategory}
  onremove={removeCategory}
  onfolder={setCategoryFolder}
  sharing={$appSettings?.download_category_sharing ?? {}}
  shareCompleted={$appSettings?.share_completed_downloads ?? true}
  onsharing={setCategorySharing}
  onapplysharing={applyCategorySharing}
/>

{#if transferError}
  <div class="error-banner" role="alert">
    <span>{transferError}</span>
    <button class="ghost" onclick={() => transferError = null}>{m.common_dismiss()}</button>
  </div>
{/if}
{#if transferInfo}
  <div class="info-banner" role="status">
    <span>{transferInfo}</span>
    <button class="ghost" onclick={() => (transferInfo = null)}>{m.common_dismiss()}</button>
  </div>
{/if}

<div class="transfers-split" bind:this={containerEl}>
  <!-- TOP PANE: Downloads -->
  <div class="pane downloads-pane" style="flex: {uploadsCollapsed ? '1 1 0' : `0 0 ${splitPercent}%`};">
    <div class="transfer-overview-bar">
      <span class="overview-chip"><span class="overview-label">{m.transfers_overview_label_active()}</span> {transferringDownloads}</span>
      <span class="overview-chip"><span class="overview-label">{m.transfers_overview_label_sources()}</span> {activeConnectedSources}/{totalKnownSources}</span>
      <label class="pill-search dl-filter">
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
          <circle cx="7" cy="7" r="4.5"/>
          <line x1="10.5" y1="10.5" x2="14" y2="14"/>
        </svg>
        <input
          class="filter-input"
          type="text"
          placeholder={m.transfers_filter_placeholder()}
          aria-label={m.transfers_filter_aria()}
          bind:value={transferFilter}
        />
        {#if transferFilter}
          <button
            type="button"
            class="pill-search-clear"
            aria-label={m.transfers_known_clear_filter()}
            onclick={() => (transferFilter = '')}
          ><IconX size={13} /></button>
        {/if}
      </label>
    </div>
    <!-- Shown even before any download has a category: it is where the
         categories and their folders are set up, and hidden it could not be
         found until something else had already made one. -->
    <div class="category-chips" role="group" aria-label={m.transfers_category_filter_aria()}>
      <button
        type="button"
        class="category-chip"
        class:active={!activeCategory}
        aria-pressed={!activeCategory}
        onclick={() => (categoryFilter = '')}
      >{m.transfers_category_filter_all()} <span class="category-chip-count">{formatNumber(allDownloads.length)}</span></button>
      {#if showUncategorizedChip}
        <button
          type="button"
          class="category-chip"
          class:active={activeCategory === UNCATEGORIZED_FILTER}
          aria-pressed={activeCategory === UNCATEGORIZED_FILTER}
          title={m.transfers_category_filter_uncategorized_title()}
          onclick={() => (categoryFilter = activeCategory === UNCATEGORIZED_FILTER ? '' : UNCATEGORIZED_FILTER)}
        >{m.transfers_category_filter_uncategorized()} <span class="category-chip-count">{formatNumber(uncategorizedCount)}</span></button>
      {/if}
      {#each categoryChips as cat (cat)}
        <button
          type="button"
          class="category-chip"
          class:active={activeCategory === cat}
          aria-pressed={activeCategory === cat}
          onclick={() => (categoryFilter = activeCategory === cat ? '' : cat)}
        >{categoryLabel(cat)} <span class="category-chip-count">{formatNumber(categoryCounts[cat] ?? 0)}</span></button>
      {/each}
      <button
        type="button"
        class="category-edit"
        title={m.transfers_category_edit_title()}
        onclick={() => (categoriesDialog = { open: true, assignIds: [] })}
      >
        <svg viewBox="0 0 20 20" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M10.6 2.5H16a1.5 1.5 0 0 1 1.5 1.5v5.4a1.5 1.5 0 0 1-.44 1.06l-6.6 6.6a1.5 1.5 0 0 1-2.12 0l-5.4-5.4a1.5 1.5 0 0 1 0-2.12l6.6-6.6a1.5 1.5 0 0 1 1.06-.44z"/>
          <circle cx="13.6" cy="6.4" r="1.2"/>
        </svg>
        {m.transfers_category_edit()}
      </button>
    </div>
    <div class="pane-toolbar">
      <span class="pane-title">
        {#if filteredActiveDownloads.length !== activeDownloads.length}
          {m.transfers_downloading_count({ shown: formatNumber(filteredActiveDownloads.length), total: formatNumber(activeDownloads.length) })}
        {:else}
          {plural(activeDownloads.length, {
            one: () => m.transfers_categories_count_one({ count: formatNumber(activeDownloads.length) }),
            oneShowsCount: true,
            other: () => m.transfers_categories_count_other({ count: formatNumber(activeDownloads.length) }),
          })}
        {/if}
      </span>
      <div class="toolbar-actions">
        <div class="tb-segmented" role="group" aria-label={m.transfers_toggle_cols_title()} title={m.transfers_toggle_cols_title()}>
          <button type="button" class="tb-btn" aria-pressed={!showAdvancedDlCols} onclick={() => { if (showAdvancedDlCols) toggleAdvancedDlCols(); }}>{m.transfers_toggle_compact()}</button>
          <button type="button" class="tb-btn" aria-pressed={showAdvancedDlCols} onclick={() => { if (!showAdvancedDlCols) toggleAdvancedDlCols(); }}>{m.transfers_toggle_full()}</button>
        </div>
        <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
        <details class="toolbar-more" onkeydown={onMoreKeydown} onfocusout={onMoreFocusout} ontoggle={onMoreToggle}>
          <!-- Tinted with a dot while an exit or sleep is armed: the choice
               lives in this menu now, and must not be out of sight. -->
          <summary
            class="tb-btn"
            class:finish-armed={finishChoice !== 'none'}
            title={finishChoice === 'exit'
              ? m.transfers_finish_action_armed({ action: m.transfers_finish_action_exit() })
              : finishChoice === 'sleep'
                ? m.transfers_finish_action_armed({ action: m.transfers_finish_action_sleep() })
                : m.common_more()}
            aria-haspopup="menu"
          >
            {#if finishChoice !== 'none'}<span class="finish-armed-dot" aria-hidden="true"></span>{/if}
            {m.common_more()}
            <svg class="toolbar-more-chevron" viewBox="0 0 12 12" width="10" height="10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M3 4.5l3 3 3-3"/>
            </svg>
          </summary>
          <div class="toolbar-more-menu" role="menu">
            <button type="button" role="menuitem" onclick={(e) => runFromMore(e, () => void handlePauseAll())}>{m.transfers_pause_all()}</button>
            <button type="button" role="menuitem" onclick={(e) => runFromMore(e, () => void handleResumeAll())}>{m.transfers_resume_all()}</button>
            {#if activeDownloads.length > 0}
              <button type="button" role="menuitem" onclick={(e) => runFromMore(e, () => void handleStopAll())}>{m.transfers_stop_all()}</button>
              <button type="button" role="menuitem" class="menu-danger" onclick={(e) => runFromMore(e, () => void handleCancelAll())}>{m.transfers_cancel_all()}</button>
            {/if}
            {#if clearCompletedTargets().length > 0}
              <button type="button" role="menuitem" onclick={(e) => runFromMore(e, clearCompletedWithUndo)}>{m.transfers_clear_completed()}</button>
            {/if}
            <div class="toolbar-more-sep" role="separator"></div>
            <button type="button" role="menuitemcheckbox" aria-checked={completedFirst} onclick={(e) => runFromMore(e, () => completedFirstPref.update((on) => !on))}>{m.transfers_completed_first()}</button>
            {#if !isServer}
              <div class="toolbar-more-sep" role="separator"></div>
              <div class="toolbar-more-label" role="presentation" title={m.transfers_finish_action_title()}>{m.transfers_finish_action_menu_label()}</div>
              <button type="button" role="menuitemradio" aria-checked={finishChoice === 'none'} onclick={(e) => runFromMore(e, () => chooseFinishAction('none'))}>{m.transfers_finish_action_none()}</button>
              <button type="button" role="menuitemradio" aria-checked={finishChoice === 'exit'} onclick={(e) => runFromMore(e, () => chooseFinishAction('exit'))}>{m.transfers_finish_action_exit()}</button>
              {#if $finishAction?.sleepSupported}
                <button type="button" role="menuitemradio" aria-checked={finishChoice === 'sleep'} onclick={(e) => runFromMore(e, () => chooseFinishAction('sleep'))}>{m.transfers_finish_action_sleep()}</button>
              {/if}
              <p class="toolbar-more-note">{m.transfers_finish_action_idle_note()}</p>
            {/if}
          </div>
        </details>
      </div>
    </div>
    <!-- svelte-ignore a11y_no_static_element_interactions -->
    <div class="pane-content scroll-shadows" bind:this={downloadsScrollEl} use:passiveScroll={onDownloadsScroll} oncontextmenu={onDownloadsPaneCtx}>
      <table
        class="transfer-table dl-table"
        bind:this={downloadTableEl}
        style={`width: max(100%, ${getTableMinWidth('downloads', visibleDownloadColumns) + 32}px);`}
      >
        <colgroup>
          <col style="width: 32px;" />
          {#each visibleDownloadColumns as column (column.key)}
            <col style={`width: ${getColumnWidth('downloads', column.key)}px;`} />
          {/each}
        </colgroup>
        <thead oncontextmenu={(e) => openColumnMenu(e, 'downloads')}>
          <tr>
            <th class="col-dl-check">
              <input
                type="checkbox"
                bind:this={selectAllDownloadsCheckbox}
                checked={allVisibleDlChecked}
                onchange={toggleDlCheckAll}
                aria-label={m.transfers_select_all_aria()}
                title={m.transfers_select_all_aria()}
              />
            </th>
            {#each visibleDownloadColumns as column (column.key)}
              <th
                class={column.className}
                class:sortable={Boolean(column.sortField)}
                class:resizing={isResizingColumn('downloads', column.key)}
                class:drag-enabled={canDragColumn('downloads', column.key)}
                class:drop-before={isDropBefore('downloads', column.key)}
                class:drop-after={isDropAfter('downloads', column.key)}
                tabindex={column.sortField ? 0 : undefined}
                role="columnheader"
                draggable={canDragColumn('downloads', column.key)}
                aria-sort={column.sortField ? ariaSortValue(dlSortField, column.sortField, dlSortAsc) : undefined}
                onclick={() => onDownloadHeaderClick(column)}
                onkeydown={(e) => onDownloadHeaderKeydown(e, column)}
                ondragstart={(e) => handleColumnDragStart(e, 'downloads', column.key)}
                ondragover={(e) => handleColumnDragOver(e, 'downloads', column.key)}
                ondrop={(e) => handleColumnDrop(e, 'downloads', column.key)}
                ondragend={handleColumnDragEnd}
              >
                <span class="header-content" title={column.title ?? column.label}>
                  {column.label}{column.sortField ? sortArrow(dlSortField, column.sortField, dlSortAsc) : ''}
                </span>
                <button
                  type="button"
                  class="col-resize-handle"
                  tabindex="-1"
                  aria-label={m.transfers_resize_column({ name: column.label })}
                  onmousedown={(e) => beginColumnResize(e, 'downloads', column.key)}
                  ondblclick={(e) => autoSizeColumn(e, 'downloads', column.key)}
                  onclick={swallowResizeClick}
                ></button>
              </th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#snippet activeDownloadRows()}
          <tr class="vpad-row" aria-hidden="true" bind:this={dlActiveTopPadEl} style="height: {dlActiveWindow.topPad}px;"><td colspan={dlColCount}></td></tr>
          {#each dlActiveSlice as t, i (t.id)}
            <tr
              class="dl-row {t.status}"
              class:row-alt={((dlActiveStripeOffset + dlActiveWindow.start + i) & 1) === 1}
              class:expanded={expandedTransferId === t.id}
              class:drawer-opening={openingTransferId === t.id}
              class:drawer-closing={closingTransferId === t.id}
              class:selected={checkedDlIdSet.has(t.id)}
              class:focused={focusedDlId === t.id}
              class:ctx-target={ctxMenu?.transfer.id === t.id && focusedDlId !== t.id && !checkedDlIdSet.has(t.id)}
              data-transfer-id={t.id}
              tabindex={dlTabStopId === t.id ? 0 : -1}
              onfocus={(e) => { if (e.currentTarget.matches(':focus-visible')) { focusedDlId = t.id; lastClickedDlId = t.id; } }}
              onkeydown={(e) => onDownloadRowKeydown(e, t)}
              onclick={(e) => onDownloadRowClick(e, t)}
              oncontextmenu={(e) => onCtx(e, t, 'active')}
              ondblclick={() => activateDownloadRow(t)}
            >
              <td class="col-dl-check">
                <input
                  type="checkbox"
                  checked={checkedDlIdSet.has(t.id)}
                  onclick={(e) => onDlCheckClick(e, t)}
                  aria-label={m.transfers_select_row({ name: t.file_name })}
                />
              </td>
              {#each visibleDownloadColumns as column (column.key)}
                {#if column.key === 'file_name'}
                  <td class="name-cell" title={t.file_name}><bdi dir="auto">{t.file_name}</bdi></td>
                {:else if column.key === 'total_size'}
                  <td class="num-cell">{formatSize(t.total_size)}</td>
                {:else if column.key === 'transferred'}
                  <td class="num-cell">{formatSize(t.transferred)}</td>
                {:else if column.key === 'completed_size'}
                  <td class="num-cell">{formatSize(t.completed_size ?? t.transferred)}</td>
                {:else if column.key === 'speed'}
                  {@const spd = shownSpeed(t)}
                  <td class="num-cell">{spd > 0 ? formatLiveSpeed(spd) : '\u2014'}</td>
                {:else if column.key === 'progress'}
                  <td class="progress-cell">
                    {#if t.status === 'searching' && t.sources === 0 && t.progress === 0}
                      <span class="searching-label">
                        {m.transfers_status_ellipsis({ status: dlStatusLabel(t) })}
                        {#if searchStatus.get(t.id)}
                          <span class="search-detail">{searchStatus.get(t.id)}</span>
                        {/if}
                      </span>
                    {:else}
                      <ProgressBar
                        value={t.progress}
                        color={downloadProgressColor(t)}
                        label={t.file_name}
                      />
                    {/if}
                  </td>
                {:else if column.key === 'sources'}
                  <td class="num-cell" title={sourcesTooltip(t)}>{sourcesLabel(t)}</td>
                {:else if column.key === 'priority'}
                  <td class="prio-cell">
                    <span class="prio-badge prio-{t.priority}" title={priorityTooltip(t.priority)}>{priorityLabel(t.priority)}</span>
                  </td>
                {:else if column.key === 'status'}
                  <td class="status-cell">
                    <span class="status-label st-{t.status}" title={dlStatusTooltip(t)} aria-label={m.transfers_status_label_aria({ label: dlStatusLabel(t), tooltip: dlStatusTooltip(t) })}>{dlStatusLabel(t)}</span>
                  </td>
                {:else if column.key === 'remaining'}
                  {@const spd = shownSpeed(t)}
                  <!--
                    D22: `completed_size` is the only correct field here, and the
                    one etaSeconds() sorts on. It is the gap-derived bytes on
                    disk (eMule's GetCompletedSize), whereas `transferred` is
                    cumulative wire bytes (GetTransferred) and counts duplicates
                    and re-fetches after a failed part hash — so it can exceed
                    the file size and would render a negative remaining.
                    eMule computes remaining the same way, from Completed
                    (DownloadListCtrl.cpp:1731).
                  -->
                  <td class="num-cell">{downloadCoverageComplete(t) ? '\u2014' : formatRemaining(t.total_size, t.completed_size ?? t.transferred, spd)}</td>
                {:else if column.key === 'last_seen_complete'}
                  <td class="date-cell">{t.last_seen_complete ? formatDate(t.last_seen_complete) : '\u2014'}</td>
                {:else if column.key === 'last_received'}
                  <td class="date-cell">{t.last_received ? formatDate(t.last_received) : '\u2014'}</td>
                {:else if column.key === 'category'}
                  <td class="cat-cell">{t.category ? categoryLabel(t.category) : '\u2014'}</td>
                {:else if column.key === 'started_at'}
                  <td class="date-cell">{formatDate(t.started_at)}</td>
                {/if}
              {/each}
            </tr>
            {#if expandedTransferId === t.id}
              {#if sourceParts}
                <tr class="source-child-row">
                  <td class="source-child-cell" colspan={dlColCount}>
                    <div class="source-parts">
                      <div class="source-parts-map">
                        <PartsBar
                          partStatus={sourceParts.local_part_status}
                          peerPartStatus={sourceParts.swarm_part_status}
                          peerSense="swarm"
                          partCount={sourceParts.part_count}
                          transferred={sourceParts.completed_bytes}
                          total={t.total_size}
                          title={m.transfers_file_details_chunk_map_title()}
                        />
                      </div>
                      <span>{sourcePartsText}</span>
                    </div>
                  </td>
                </tr>
              {/if}
              {#if loadingSources}
                <tr class="source-child-row">
                  <td class="source-child-cell" colspan={dlColCount}><span class="source-indent">{m.transfers_loading_sources()}</span></td>
                </tr>
              {:else if sourceLoadError && expandedSources.length === 0}
                <tr class="source-child-row">
                  <td class="source-child-cell" colspan={dlColCount}>
                    <span class="source-indent">
                      {sourceLoadError}
                      <button class="source-inline-btn" onclick={() => reloadSourceDetail(t)}>{m.common_retry()}</button>
                    </span>
                  </td>
                </tr>
              {:else if expandedSources.length === 0}
                <tr class="source-child-row">
                  <td class="source-child-cell" colspan={dlColCount}>
                    <span class="source-indent">
                      {t.sources > 0
                        ? plural(t.sources, {
                          one: () => m.transfers_connecting_sources_one({ count: t.sources }),
                          oneShowsCount: true,
                          other: () => m.transfers_connecting_sources_other({ count: t.sources }),
                        })
                        : m.transfers_no_source_details()}
                      <button class="source-inline-btn" onclick={() => findSourcesInline(t)}>{m.transfers_find_sources()}</button>
                    </span>
                  </td>
                </tr>
              {:else}
                {@const transferPaused = expandedTransferPaused}
                {@const {
                  visibleSources,
                  failedCount,
                  xferCount,
                  queuedCount,
                  waitCallbackCount,
                  friendConnectCount,
                  unreachableCount,
                  connectCount,
                  waitingSlotCount,
                  partsBusyCount,
                  otherCount,
                } = expandedSourceSummary}
                <tr class="source-child-row source-summary-row">
                  <td class="source-child-cell" colspan={dlColCount}>
                    <span class="source-summary">
                      <strong>{expandedSources.length}</strong> {peersNoun(expandedSources.length)}
                      {#if xferCount > 0}<span class="ss-chip ss-xfer">{m.transfers_chip_transferring({ count: xferCount })}</span>{/if}
                      {#if queuedCount > 0}<span class="ss-chip ss-queued">{m.transfers_chip_queued({ count: queuedCount })}</span>{/if}
                      {#if waitCallbackCount > 0}<span class="ss-chip ss-wait-callback">{m.transfers_chip_wait_callback({ count: waitCallbackCount })}</span>{/if}
                      {#if friendConnectCount > 0}<span class="ss-chip ss-friend-connect">{m.transfers_chip_friend_connect({ count: friendConnectCount })}</span>{/if}
                      {#if unreachableCount > 0}<span class="ss-chip ss-unreachable">{m.transfers_chip_unreachable({ count: unreachableCount })}</span>{/if}
                      {#if connectCount > 0}<span class="ss-chip ss-connect">{m.transfers_chip_connecting({ count: connectCount })}</span>{/if}
                      {#if waitingSlotCount > 0}<span class="ss-chip ss-connect">{m.transfers_chip_waiting_for_slot({ count: waitingSlotCount })}</span>{/if}
                      {#if partsBusyCount > 0}<span class="ss-chip ss-other">{m.transfers_chip_parts_busy({ count: partsBusyCount })}</span>{/if}
                      {#if otherCount > 0}<span class="ss-chip ss-other">{m.transfers_chip_other({ count: otherCount })}</span>{/if}
                      {#if failedCount > 0 && transferPaused}<span class="ss-chip ss-other">{m.transfers_chip_paused({ count: failedCount })}</span>
                      {:else if failedCount > 0}<span class="ss-chip ss-failed">{m.transfers_chip_failed({ count: failedCount })}</span>{/if}
                    </span>
                  </td>
                </tr>
                {@const drawerTabStop = tabStopSource(visibleSources)}
                {#each visibleSources as src, i (src.ip + ':' + src.port)}
                  <tr
                    class="source-child-row src-{src.status}"
                    data-source-key={sourceRowKey(src)}
                    tabindex={drawerTabStop === sourceRowKey(src) ? 0 : -1}
                    onfocus={() => (sourceFocusKey = sourceRowKey(src))}
                    onkeydown={(e) => onBottomRowKeydown(e, i, visibleSources.length, (at) => focusSourceRow(visibleSources, downloadTableEl, at), (ev) => openSourceMenuFromKey(ev, t, src, e.currentTarget))}
                    class:source-ctx-target={sourceCtxMenu != null && sourceCtxMenu.transfer.id === t.id && sourceRowKey(sourceCtxMenu.source) === sourceRowKey(src)}
                    oncontextmenu={(e) => onSourceCtx(e, t, src)}
                  >
                    <td class="source-child-cell" colspan={dlColCount}>
                      <span class="source-fields">
                        <span class="source-status-dot src-dot-{src.status}" title={sourceStatusLabel(src, transferPaused)}></span>
                        <span class="source-flag" title={src.country_code ?? ''}>{#if countryFlagSrc(src.country_code)}<img src={countryFlagSrc(src.country_code)} alt={src.country_code ?? ''} class="flag-img" />{/if}</span>
                        <span class="source-origin src-origin-{src.origin ?? 'unknown'}" title={sourceOriginTitle(src.origin)}>{sourceOriginLabel(src.origin)}</span>
                        <!-- No longer falls back to `client_software`: that is
                             its own field now, and while a peer was still
                             uncontacted the fallback put the name of the
                             network that found it where its nickname goes. -->
                        <span class="source-client" title={src.peer_name || m.transfers_unknown_client()}><bdi dir="auto">{src.peer_name || m.transfers_unknown_client()}</bdi></span>
                        {#if peerIsBrowsable(src.browsable, src.friend_hash, userHashHex(src.user_hash), src.ip, src.port)}
                          <span class="source-browse-badge" role="img" title={m.transfers_source_browsable_title()} aria-label={m.transfers_source_browsable_title()}>B</span>
                        {/if}
                        <span class="source-software" title={src.client_software}><bdi dir="auto">{sourceClientLabel(src)}</bdi></span>
                        <span class="source-sep"></span>
                        <span class="source-addr" title="{src.ip}:{src.port}">{src.ip}:{src.port}</span>
                        <span class="source-state src-st-{transferPaused && src.status === 'failed' ? 'paused' : src.status}">{sourceStatusLabel(src, transferPaused)}</span>
                        {#if src.available_parts != null && src.total_parts != null && src.total_parts > 0}
                          <span class="source-tag" title={m.transfers_parts_title()}>{m.transfers_parts({ have: src.available_parts, total: src.total_parts })}</span>
                        {/if}
                        {#if src.speed > 0}
                          <span class="source-tag source-tag-accent">{formatLiveSpeed(src.speed)}</span>
                        {/if}
                        {#if src.transferred > 0}
                          <span class="source-tag">{formatSize(src.transferred)}</span>
                        {/if}
                      </span>
                    </td>
                  </tr>
                {/each}
                <!-- A paused download lists them, as Paused; none are hidden. -->
                {#if failedCount > 0 && !transferPaused}
                  <tr class="source-child-row src-failed-summary">
                    <td class="source-child-cell" colspan={dlColCount}>
                      <span class="source-indent source-failed-note">{plural(failedCount, { one: () => m.transfers_failed_sources_hidden_one({ count: failedCount }), oneShowsCount: true, other: () => m.transfers_failed_sources_hidden_other({ count: failedCount }) })}</span>
                    </td>
                  </tr>
                {/if}
              {/if}
            {/if}
          {/each}
          {#if dlActiveWindow.bottomPad > 0}
            <tr class="vpad-row" aria-hidden="true" style="height: {dlActiveWindow.bottomPad}px;"><td colspan={dlColCount}></td></tr>
          {/if}
          {/snippet}
          {#snippet completedDownloadRows()}
          {#if filteredCompletedDownloads.length > 0}
            <tr class="section-divider-row">
              <td colspan={dlColCount}>
                <button type="button" class="divider-toggle" aria-expanded={!completedCollapsed} onclick={() => completedCollapsed = !completedCollapsed}>
                  <span class="divider-chevron" class:collapsed={completedCollapsed} aria-hidden="true">{'\u25B6'}</span>
                  {m.transfers_completed_failed_section({ count: filteredCompletedDownloads.length })}
                </button>
              </td>
            </tr>
            {#if !completedCollapsed}
            <tr class="vpad-row" aria-hidden="true" bind:this={dlCompletedTopPadEl} style="height: {dlCompletedWindow.topPad}px;"><td colspan={dlColCount}></td></tr>
            {#each dlCompletedSlice as t, i (t.id)}
              <tr
                class="dl-row completed-row {t.status}"
                class:row-alt={((dlCompletedStripeOffset + dlCompletedWindow.start + i) & 1) === 1}
                class:selected={checkedDlIdSet.has(t.id)}
                class:focused={focusedDlId === t.id}
                class:ctx-target={ctxMenu?.transfer.id === t.id && focusedDlId !== t.id && !checkedDlIdSet.has(t.id)}
                data-transfer-id={t.id}
                tabindex={dlTabStopId === t.id ? 0 : -1}
                onfocus={(e) => { if (e.currentTarget.matches(':focus-visible')) { focusedDlId = t.id; lastClickedDlId = t.id; } }}
                onkeydown={(e) => onDownloadRowKeydown(e, t)}
                onclick={(e) => onDownloadRowClick(e, t)}
                oncontextmenu={(e) => onCtx(e, t, 'completed')}
                ondblclick={() => activateDownloadRow(t)}
              >
                <td class="col-dl-check">
                  <input
                    type="checkbox"
                    checked={checkedDlIdSet.has(t.id)}
                    onclick={(e) => onDlCheckClick(e, t)}
                    aria-label={m.transfers_select_row({ name: t.file_name })}
                  />
                </td>
                {#each visibleDownloadColumns as column (column.key)}
                  {#if column.key === 'file_name'}
                    <td class="name-cell" title={t.file_name}><bdi dir="auto">{t.file_name}</bdi></td>
                  {:else if column.key === 'total_size'}
                    <td class="num-cell">{formatSize(t.total_size)}</td>
                  {:else if column.key === 'transferred'}
                    <td class="num-cell">{formatSize(t.transferred)}</td>
                  {:else if column.key === 'completed_size'}
                    <td class="num-cell">{formatSize(t.completed_size ?? t.transferred)}</td>
                  {:else if column.key === 'speed'}
                    <td class="num-cell">{'\u2014'}</td>
                  {:else if column.key === 'progress'}
                    <td class="progress-cell">
                      <ProgressBar
                        value={t.progress}
                        color={t.status === 'failed' ? 'var(--danger)' : 'var(--success)'}
                        label={t.file_name}
                      />
                    </td>
                  {:else if column.key === 'sources'}
                    <td class="num-cell">{'\u2014'}</td>
                  {:else if column.key === 'priority'}
                    <td class="prio-cell">{'\u2014'}</td>
                  {:else if column.key === 'status'}
                    <td class="status-cell">
                      <span class="status-label st-{t.status}" title={dlStatusTooltip(t)} aria-label={m.transfers_status_label_aria({ label: dlStatusLabel(t), tooltip: dlStatusTooltip(t) })}>{dlStatusLabel(t)}</span>
                      <!--
                        L10: surface failure_kind / failure_stage in the
                        tooltip so the user can distinguish transient from
                        terminal failures without opening the context menu.
                      -->
                      {#if (t.status === 'failed' || waitsWithReason(t)) && (t.failure_reason || t.failure_code)}
                        <span class="failure-hint" title={failureContextTooltip(t)}>{transferFailureReasonText(t.failure_reason, t.failure_code)}</span>
                      {:else if t.health !== 'healthy' && (t.health_reason || t.health_code)}
                        {@const health = transferHealthReasonText(t.health_reason, t.health_code, t.failure_code)}
                        <span class="failure-hint" title={health}>{health}</span>
                      {/if}
                    </td>
                  {:else if column.key === 'remaining'}
                    <td class="num-cell">{'\u2014'}</td>
                  {:else if column.key === 'last_seen_complete'}
                    <td class="date-cell">{t.last_seen_complete ? formatDate(t.last_seen_complete) : '\u2014'}</td>
                  {:else if column.key === 'last_received'}
                    <td class="date-cell">{t.last_received ? formatDate(t.last_received) : '\u2014'}</td>
                  {:else if column.key === 'category'}
                    <td class="cat-cell">{t.category ? categoryLabel(t.category) : '\u2014'}</td>
                  {:else if column.key === 'started_at'}
                    <td class="date-cell">{formatDate(t.started_at)}</td>
                  {/if}
                {/each}
              </tr>
            {/each}
            {#if dlCompletedWindow.bottomPad > 0}
              <tr class="vpad-row" aria-hidden="true" style="height: {dlCompletedWindow.bottomPad}px;"><td colspan={dlColCount}></td></tr>
            {/if}
            {/if}
          {/if}
          {/snippet}
          <!-- The running downloads are rendered by the same block in either
               order, so switching it moves their rows rather than rebuilding
               them. -->
          {#if completedFirst}
            {@render completedDownloadRows()}
            {#if filteredCompletedDownloads.length > 0 && filteredActiveDownloads.length > 0}
              <tr class="section-divider-row">
                <td colspan={dlColCount}>{m.transfers_downloading_section({ count: filteredActiveDownloads.length })}</td>
              </tr>
            {/if}
          {/if}
          {@render activeDownloadRows()}
          {#if !completedFirst}
            {@render completedDownloadRows()}
          {/if}
          {#if allDownloads.length === 0 && downloadsLoading}
            <tr class="empty-row"><td colspan={dlColCount} class="empty-cell">
              <div class="empty-state compact">
                <div class="spinner"></div>
                <p class="empty-sub">{m.transfers_loading_short()}</p>
              </div>
            </td></tr>
          {:else if allDownloads.length === 0}
            <tr class="empty-row"><td colspan={dlColCount} class="empty-cell">
              <div class="empty-state compact">
                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path>
                  <polyline points="7 10 12 15 17 10"></polyline>
                  <line x1="12" y1="15" x2="12" y2="3"></line>
                </svg>
                <p class="empty-title">{m.transfers_empty_no_downloads()}</p>
                <p class="empty-sub"><a href="/search">{m.transfers_empty_start_search_prefix()}</a>{m.transfers_empty_start_search_suffix()}</p>
              </div>
            </td></tr>
          {:else if filteredActiveDownloads.length === 0 && filteredCompletedDownloads.length === 0}
            <tr class="empty-row"><td colspan={dlColCount} class="empty-cell">
              <div class="empty-state compact">
                <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                  <circle cx="11" cy="11" r="8"></circle>
                  <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
                </svg>
                <p class="empty-title">{m.transfers_empty_no_matches()}</p>
                <button class="secondary empty-action" type="button" onclick={clearDownloadFilters}>{m.transfers_known_clear_filter()}</button>
              </div>
            </td></tr>
          {/if}
        </tbody>
      </table>
    </div>
    {#if checkedDownloadIds.length > 0}
      <div class="selection-footer">
        <div class="selection-meta">
          <strong>{m.transfers_selected_count({ count: formatNumber(selectedDownloadCount) })}</strong>
        </div>
        <div class="selection-actions">
          <button class="tb-btn" disabled={selectedPausableCount === 0} onclick={handleBatchPauseDownloads} title={m.transfers_batch_pause_title()}>{m.common_pause()}</button>
          <button class="tb-btn" disabled={selectedResumableCount === 0} onclick={handleBatchResumeDownloads} title={m.transfers_batch_resume_title()}>{m.common_resume()}</button>
          <button class="tb-btn" disabled={selectedStoppableCount === 0} onclick={handleBatchStopDownloads} title={m.transfers_batch_stop_title()}>{m.common_stop()}</button>
          <select
            class="tb-btn tb-select"
            value=""
            disabled={selectedLiveCount === 0}
            aria-label={m.transfers_batch_priority_title()}
            title={m.transfers_batch_priority_title()}
            onkeydown={holdClosedSelectKeys}
            onchange={(e) => {
              const value = e.currentTarget.value;
              // A prompt, not a state: it always reads "Priority", since a
              // mixed selection has no one value to show.
              e.currentTarget.value = '';
              void applyBulkPriority(value);
            }}
          >
            <option value="" disabled>{m.transfers_ctx_priority()}</option>
            {#each PRIORITIES as prio}
              <option value={prio}>{priorityLabel(prio)}</option>
            {/each}
          </select>
          <button class="tb-btn tb-danger" disabled={selectedCancellableCount === 0} onclick={handleBatchCancelDownloads} title={m.transfers_batch_cancel_title()}>{cancelLabel(selectedBatchTransfers)}</button>
          <button class="tb-btn" disabled={copyingAllDownloadLinks || linkableSelectedCount === 0} onclick={() => void copyDownloadLinks(selectedBatchTransfers)} title={m.transfers_copy_selected_links_title()}>{m.transfers_copy_links_btn()}</button>
          {#if selectedFinishedCount > 0}
            <button class="tb-btn" onclick={handleBatchRemoveDownloads} title={m.transfers_batch_remove_title()}>
              {m.transfers_batch_remove({ count: selectedFinishedCount })}
            </button>
          {/if}
          <button class="tb-btn" onclick={clearDlSelection}>{m.transfers_ctx_clear_selection()}</button>
        </div>
      </div>
    {:else if selectedTransfer}
      {@const selectedSourcesLabel = sourcesLabel(selectedTransfer)}
      {@const selectedSourcesTotal = selectedTransfer.sources || ((selectedTransfer.active_sources || 0) + (selectedTransfer.queued_sources || 0))}
      <div class="selection-footer">
        <div class="selection-meta" title={selectedTransfer.file_name}>
          <strong>{selectedTransfer.file_name}</strong>
          <!--
            `completed_size`, because this reads as a fraction of the file.
            `transferred` is cumulative wire bytes and counts a re-fetched part
            twice, so it would show more than the total.
          -->
          <span>{formatSize(selectedTransfer.completed_size ?? selectedTransfer.transferred)} / {formatSize(selectedTransfer.total_size)}</span>
          <span>{dlStatusLabel(selectedTransfer)}</span>
          <span>{selectedSourcesLabel}{#if selectedSourcesLabel !== '\u2014'} {plural(selectedSourcesTotal, { one: m.transfers_src_suffix_one, oneShowsCount: true, other: m.transfers_src_suffix_other })}{/if}{#if selectedTransfer.ember_sources > 0} {m.transfers_epx_count({ count: selectedTransfer.ember_sources })}{/if}</span>
        </div>
        <div class="selection-actions">
          <span class="tb-btn-wrap" title={!canPause(selectedTransfer) ? m.transfers_action_cannot_pause() : undefined}>
            <button class="tb-btn" disabled={selectedActionBusy || !canPause(selectedTransfer)} onclick={() => runSelectedAction('pause')}>{m.common_pause()}</button>
          </span>
          <span class="tb-btn-wrap" title={!canResume(selectedTransfer) ? m.transfers_action_cannot_resume() : undefined}>
            <button class="tb-btn" disabled={selectedActionBusy || !canResume(selectedTransfer)} onclick={() => runSelectedAction('resume')}>{m.common_resume()}</button>
          </span>
          <span class="tb-btn-wrap" title={!canStop(selectedTransfer) ? m.transfers_action_cannot_stop() : undefined}>
            <button class="tb-btn" disabled={selectedActionBusy || !canStop(selectedTransfer)} onclick={() => runSelectedAction('stop')}>{m.common_stop()}</button>
          </span>
          <span class="tb-btn-wrap" title={isFinished(selectedTransfer) ? m.transfers_action_cannot_find_sources() : undefined}>
            <button class="tb-btn" disabled={selectedActionBusy || isFinished(selectedTransfer)} onclick={() => runSelectedAction('sources')}>{m.transfers_find_sources()}</button>
          </span>
          {#if !isServer}
            <button class="tb-btn" disabled={selectedActionBusy || !canPreview(selectedTransfer)} title={canPreview(selectedTransfer) ? undefined : m.transfers_preview_not_ready()} onclick={() => runSelectedAction('preview')}>{m.transfers_preview()}</button>
          {/if}
          {#if selectedTransfer}
            {@const copyOne = selectedTransfer}
            <button class="tb-btn" disabled={copyingAllDownloadLinks || !copyOne.file_hash?.trim()} onclick={() => void copyDownloadLinks([copyOne])} title={m.transfers_ctx_copy_link()}>{m.transfers_copy_link_btn()}</button>
          {/if}
          {#if isFinished(selectedTransfer)}
            {@const finishedId = selectedTransfer.id}
            {#if selectedTransfer.status === 'completed'}
              <button class="tb-btn" disabled={selectedActionBusy} onclick={() => runSelectedAction('open')}>{isServer ? m.server_save_to_computer() : m.transfers_ctx_open_file()}</button>
            {/if}
            <button class="tb-btn" onclick={() => discardWithUndo([], [finishedId])} title={m.transfers_batch_remove_title()}>
              {m.transfers_ctx_remove_from_list()}
            </button>
          {:else}
            <select
              class="tb-btn tb-select"
              value=""
              aria-label={m.transfers_ctx_priority()}
              title={m.transfers_ctx_priority()}
              onkeydown={holdClosedSelectKeys}
              onchange={(e) => {
                const value = e.currentTarget.value;
                e.currentTarget.value = '';
                void applyBulkPriority(value);
              }}
            >
              <option value="" disabled>{m.transfers_ctx_priority()}</option>
              {#each PRIORITIES as prio}
                <option value={prio}>{priorityLabel(prio)}</option>
              {/each}
            </select>
          {/if}
          {#if selectedTransfer.status !== 'failed'}
            <button
              class="tb-btn tb-danger"
              title={selectedTransfer.status === 'completed' ? m.transfers_cancel_finished_title() : undefined}
              onclick={handleBatchCancelDownloads}
            >{cancelLabel([selectedTransfer])}</button>
          {/if}
        </div>
      </div>
    {:else}
      <div class="selection-footer selection-footer-idle">
        <span class="selection-idle-hint">{m.transfers_selection_hint()}</span>
      </div>
    {/if}
  </div>

  <!-- SPLITTER -->
  <button
    type="button"
    class="splitter-bar"
    class:dragging
    onmousedown={onSplitterDown}
    onkeydown={onSplitterKeydown}
    aria-label={m.transfers_resize_panes_aria()}
  ></button>

  <!-- BOTTOM PANE: Uploading / Queued / Known ED2K Peers / Known Ember Peers /
       Download Clients (eMule-style tabs). Queued + known-peer ledgers are
       backed by on-demand backend snapshots (`get_upload_queue`,
       `get_known_clients`) polled only while the matching tab is visible
       — see the `$effect`s above. -->
  <div class="pane uploads-pane" class:collapsed={uploadsCollapsed} style="flex: {uploadsCollapsed ? '0 0 auto' : '1'};">
    <div class="pane-toolbar tabs-bar">
      <!--
        ARIA tablist semantics: each `<button>` is a `tab` inside a
        `tablist`, the active tab gets `aria-selected="true"` and a
        roving tabindex (only the selected tab is in the tab order;
        the others are reachable with Left/Right arrow). The pane body
        below is implicitly the tabpanel — wired via aria-controls
        pointing at its DOM id. Without these roles, screen readers
        announce four unrelated buttons rather than "tab 1 of 5".
      -->
      <div
        class="bottom-tabs"
        role="tablist"
        aria-label={m.transfers_bottom_pane_aria()}
        tabindex="-1"
        onkeydown={(e) => {
          const order: typeof bottomView[] = ['uploading', 'queued', 'known_clients', 'known_ember', 'download_clients'];
          const idx = order.indexOf(bottomView);
          if (idx < 0) return;
          let next: typeof bottomView;
          if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
            next = order[(idx + 1) % order.length];
          } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
            next = order[(idx - 1 + order.length) % order.length];
          } else if (e.key === 'Home') {
            next = order[0];
          } else if (e.key === 'End') {
            next = order[order.length - 1];
          } else {
            return;
          }
          e.preventDefault();
          showBottomView(next);
          e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]')[order.indexOf(next)]?.focus();
        }}
      >
        <button
          class="tab-btn"
          class:active={bottomView === 'uploading'}
          role="tab"
          aria-selected={bottomView === 'uploading'}
          aria-controls="bottom-pane-content"
          tabindex={bottomView === 'uploading' ? 0 : -1}
          onclick={() => showBottomView('uploading')}
        >{m.transfers_tab_uploading({ count: formatNumber(filteredActiveUploads.length) })}</button>
        <button
          class="tab-btn"
          class:active={bottomView === 'queued'}
          role="tab"
          aria-selected={bottomView === 'queued'}
          aria-controls="bottom-pane-content"
          tabindex={bottomView === 'queued' ? 0 : -1}
          onclick={() => showBottomView('queued')}
          title={m.transfers_tab_queued_title()}
        >{uploadQueueLoaded && !uploadQueueLoadFailed ? m.transfers_tab_queued_count({ count: formatNumber(uploadQueueClients.length) }) : m.transfers_tab_queued()}</button>
        <button
          class="tab-btn"
          class:active={bottomView === 'known_clients'}
          role="tab"
          aria-selected={bottomView === 'known_clients'}
          aria-controls="bottom-pane-content"
          tabindex={bottomView === 'known_clients' ? 0 : -1}
          onclick={() => showBottomView('known_clients')}
          title={m.transfers_tab_known_title()}
        >{knownCounts ? m.transfers_tab_known_count({ count: formatNumber(knownCounts.ed2k_total) }) : m.transfers_tab_known()}</button>
        <button
          class="tab-btn"
          class:active={bottomView === 'known_ember'}
          role="tab"
          aria-selected={bottomView === 'known_ember'}
          aria-controls="bottom-pane-content"
          tabindex={bottomView === 'known_ember' ? 0 : -1}
          onclick={() => showBottomView('known_ember')}
          title={m.transfers_tab_known_ember_title()}
        >{knownCounts ? m.transfers_tab_known_ember_count({ count: formatNumber(knownCounts.ember_total) }) : m.transfers_tab_known_ember()}</button>
        <button
          class="tab-btn"
          class:active={bottomView === 'download_clients'}
          role="tab"
          aria-selected={bottomView === 'download_clients'}
          aria-controls="bottom-pane-content"
          tabindex={bottomView === 'download_clients' ? 0 : -1}
          onclick={() => showBottomView('download_clients')}
        >{m.transfers_tab_download_clients()}</button>
      </div>
      {#if !uploadsCollapsed}
        <button type="button" class="tb-btn tabs-refresh" onclick={refreshBottomPane}>{m.common_refresh()}</button>
      {/if}
      <button
        type="button"
        class="tb-btn tabs-collapse"
        aria-expanded={!uploadsCollapsed}
        aria-controls="bottom-pane-content"
        title={uploadsCollapsed ? m.transfers_bottom_pane_restore() : m.transfers_bottom_pane_minimize()}
        aria-label={uploadsCollapsed ? m.transfers_bottom_pane_restore() : m.transfers_bottom_pane_minimize()}
        onclick={() => setUploadsCollapsed(!uploadsCollapsed)}
      >
        <svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          {#if uploadsCollapsed}
            <path d="M4 10l4-4 4 4"/>
          {:else}
            <path d="M4 6l4 4 4-4"/>
          {/if}
        </svg>
      </button>
    </div>
    <!-- `tabindex`: answering the pane's own right-click makes this element
         interactive as far as the a11y check is concerned, which then wants it
         focusable. -1 keeps it out of the tab order, leaving the tables and
         buttons inside it as what keyboard users actually move through. -->
    <div
      class="pane-content scroll-shadows"
      id="bottom-pane-content"
      bind:this={bottomPaneEl}
      oncontextmenu={onUploadsPaneCtx}
      role="tabpanel"
      tabindex={-1}
      aria-label={
        bottomView === 'uploading' ? m.transfers_tab_uploading_label()
        : bottomView === 'queued' ? m.transfers_tab_queued()
        : bottomView === 'known_clients' ? m.transfers_tab_known()
        : bottomView === 'known_ember' ? m.transfers_tab_known_ember()
        : m.transfers_tab_download_clients()
      }
    >
      {#if bottomView === 'uploading'}
        <!-- UPLOADING VIEW -->
        {#if transferFilter.trim()}
          <!-- The downloads filter box narrows this list too. -->
          <div class="known-toolbar" role="status">
            <span class="known-stat">{m.transfers_uploads_filtered({ query: transferFilter.trim() })}</span>
            <button type="button" class="tb-btn" onclick={() => (transferFilter = '')}>{m.transfers_known_clear_filter()}</button>
          </div>
        {/if}
        <table
          class="transfer-table ul-table"
          bind:this={uploadTableEl}
          style={`width: max(100%, ${getTableMinWidth('uploads', visibleUploadColumns)}px);`}
        >
          <colgroup>
            {#each visibleUploadColumns as column (column.key)}
              <col style={`width: ${getColumnWidth('uploads', column.key)}px;`} />
            {/each}
          </colgroup>
          <thead oncontextmenu={(e) => openColumnMenu(e, 'uploads')}>
            <tr>
              {#each visibleUploadColumns as column (column.key)}
                <th
                  class={column.className}
                  class:sortable={Boolean(column.sortField)}
                  class:resizing={isResizingColumn('uploads', column.key)}
                  class:drag-enabled={canDragColumn('uploads', column.key)}
                  class:drop-before={isDropBefore('uploads', column.key)}
                  class:drop-after={isDropAfter('uploads', column.key)}
                  tabindex={column.sortField ? 0 : undefined}
                  role="columnheader"
                  draggable={canDragColumn('uploads', column.key)}
                  aria-sort={column.sortField ? ariaSortValue(ulSortField, column.sortField, ulSortAsc) : undefined}
                  onclick={() => onUploadHeaderClick(column)}
                  onkeydown={(e) => onUploadHeaderKeydown(e, column)}
                  ondragstart={(e) => handleColumnDragStart(e, 'uploads', column.key)}
                  ondragover={(e) => handleColumnDragOver(e, 'uploads', column.key)}
                  ondrop={(e) => handleColumnDrop(e, 'uploads', column.key)}
                  ondragend={handleColumnDragEnd}
                >
                  <span class="header-content" title={column.title ?? column.label}>
                    {column.label}{column.sortField ? sortArrow(ulSortField, column.sortField, ulSortAsc) : ''}
                  </span>
                  <button
                    type="button"
                    class="col-resize-handle"
                    tabindex="-1"
                    aria-label={m.transfers_resize_column({ name: column.label })}
                    onmousedown={(e) => beginColumnResize(e, 'uploads', column.key)}
                    ondblclick={(e) => autoSizeColumn(e, 'uploads', column.key)}
                    onclick={swallowResizeClick}
                  ></button>
                </th>
              {/each}
            </tr>
          </thead>
          <tbody>
            {#each filteredActiveUploads as t, i (t.id)}
              <tr
                class="ul-row"
                data-upload-id={t.id}
                tabindex={ulTabStopId === t.id ? 0 : -1}
                onfocus={() => (ulFocusId = t.id)}
                onkeydown={(e) => onBottomRowKeydown(e, i, filteredActiveUploads.length, focusUploadRow, (ev) => openUploadMenuFromKey(ev, t, e.currentTarget))}
                oncontextmenu={(e) => onCtx(e, t, 'upload')}
              >
                {#each visibleUploadColumns as column (column.key)}
                  {#if column.key === 'country'}
                    <td class="flag-cell" title={t.country_code ?? ''}>{#if countryFlagSrc(t.country_code)}<img src={countryFlagSrc(t.country_code)} alt={t.country_code ?? ''} class="flag-img" />{/if}</td>
                  {:else if column.key === 'peer_name'}
                    {@const ulAddr = splitHostPort(t.peer_id)}
                    <td class="client-cell" title={t.peer_name || t.peer_id}>
                      <span class="peer-cell-wrap">
                        <bdi dir="auto" class="peer-cell-name">{t.peer_name || t.peer_id || '\u2014'}</bdi>
                        {#if peerIsBrowsable(t.browsable, t.friend_hash, t.user_hash, ulAddr.ip, ulAddr.port)}
                          <span class="source-browse-badge" role="img" title={m.transfers_source_browsable_title()} aria-label={m.transfers_source_browsable_title()}>B</span>
                        {/if}
                      </span>
                    </td>
                  {:else if column.key === 'file_name'}
                    <td class="name-cell" title={isPartialSeed(t) ? m.transfers_upload_partial_seed_title({ name: t.file_name }) : t.file_name}>
                      <span class="ul-name-text"><bdi dir="auto">{t.file_name}</bdi></span>
                      {#if isPartialSeed(t)}<span class="partial-seed-badge" title={m.transfers_upload_partial_seed_title({ name: t.file_name })}>{m.transfers_upload_partial_seed_badge()}</span>{/if}
                    </td>
                  {:else if column.key === 'client_software'}
                    <td class="sw-cell" title={t.client_software || ''}><bdi dir="auto">{t.client_software || '\u2014'}</bdi></td>
                  {:else if column.key === 'speed'}
                    {@const spd = shownSpeed(t)}
                    <td class="num-cell">{spd > 0 ? formatLiveSpeed(spd) : '\u2014'}</td>
                  {:else if column.key === 'transferred'}
                    <td class="num-cell">{formatSize(t.transferred)}</td>
                  {:else if column.key === 'total_size'}
                    <td class="num-cell">{formatSize(t.total_size)}</td>
                  {:else if column.key === 'waited'}
                    <td class="num-cell">{t.wait_time > 0 ? formatDurationSecs(t.wait_time) : '\u2014'}</td>
                  {:else if column.key === 'upload_time'}
                    <td class="num-cell">{t.upload_time > 0 ? formatDurationSecs(Math.floor(t.upload_time / 1000)) : '\u2014'}</td>
                  {:else if column.key === 'status'}
                    <td class="status-cell"><span class="status-label st-{t.status}" title={ulStatusTooltip(t)}>{ulStatusLabel(t)}</span></td>
                  {:else if column.key === 'up_status'}
                    <td class="bar-cell">
                      {#if t.total_size > 0}
                        {#if (t.up_part_count ?? 0) >= UPLOAD_PARTS_BAR_MIN}
                          <PartsBar
                            partStatus={t.up_part_status}
                            partCount={t.up_part_count}
                            partFill={t.up_part_fill}
                            peerPartStatus={t.up_peer_part_status}
                            transferred={t.completed_size}
                            total={t.total_size}
                            color="var(--accent)"
                            title={uploadPartsTooltip(t)}
                          />
                        {:else}
                        <!--
                          Unique coverage (`completed_size`), not session
                          wire bytes. `transferred` is cumulative and
                          routinely reaches `total_size` while the peer
                          still needs parts (re-requests after hash/AICH).
                          Feeding those bytes filled this bar at 100% with
                          the parts bar still half empty. `completed_size`
                          is unique per-part coverage, the same metric that
                          ends the session when it reaches file size.
                          No percent overlay — same as the parts bar: this
                          cell is a coverage map, not a completion %.
                        -->
                        <ProgressBar value={t.completed_size} max={t.total_size} color="var(--accent)" showPercent={false} label={t.file_name} />
                        {/if}
                      {:else}
                        <span class="no-bar">—</span>
                      {/if}
                    </td>
                  {/if}
                {/each}
              </tr>
            {/each}
            <!--
              Completed and failed upload rows are dropped from the
              transfers store as soon as their `transfer-complete` /
              `transfer-failed` event arrives (see lib/stores/transfers.ts —
              upload-direction terminal events `filter` the row out
              instead of stamping it with a sticky status). This matches
              eMule's "session ends → row vanishes" behaviour: the
              cumulative byte counters live in the Statistics view, not
              as forever-pinned rows in the active uploads pane. The
              previous "Completed (N)" and "Failed (N)" section
              dividers were therefore guaranteed to render zero items
              once the auto-remove landed and have been removed.
            -->
            {#if activeUploads.length === 0}
              <tr class="empty-row"><td colspan={ulColCount} class="empty-cell">
                <div class="empty-state compact">
                  <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                    <path d="M3 15v4a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-4"></path>
                    <polyline points="17 8 12 3 7 8"></polyline>
                    <line x1="12" y1="3" x2="12" y2="15"></line>
                  </svg>
                  <p class="empty-title">{m.transfers_empty_no_uploads()}</p>
                  <p class="empty-sub">{m.transfers_empty_no_uploads_sub()}</p>
                </div>
              </td></tr>
            {:else if filteredActiveUploads.length === 0}
              <tr class="empty-row"><td colspan={ulColCount} class="empty-cell">
                <div class="empty-state compact">
                  <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                    <circle cx="11" cy="11" r="8"></circle>
                    <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
                  </svg>
                  <p class="empty-title">{m.transfers_empty_no_upload_matches()}</p>
                  <button class="secondary empty-action" type="button" onclick={() => (transferFilter = '')}>{m.transfers_known_clear_filter()}</button>
                </div>
              </td></tr>
            {/if}
          </tbody>
        </table>
      {:else if bottomView === 'queued'}
        <!-- QUEUED VIEW: peers waiting in our upload queue. Polled from
             the upload-server snapshot via `getUploadQueue()`; rows are
             passive (no per-row context-menu actions yet — eMule's queue
             doesn't really have any either, since promotion happens by
             score). -->
        {#if uploadQueueClients.length > 0}
          <div class="known-toolbar" role="group" aria-label={m.transfers_queue_filter_aria()}>
            <label class="pill-search known-search queue-search">
              <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
                <circle cx="7" cy="7" r="4.5"/>
                <line x1="10.5" y1="10.5" x2="14" y2="14"/>
              </svg>
              <input
                type="text"
                bind:value={queueFilter}
                placeholder={m.transfers_queue_filter_placeholder()}
                aria-label={m.transfers_queue_filter_aria()}
              />
              {#if queueFilter}
                <button
                  type="button"
                  class="pill-search-clear"
                  aria-label={m.transfers_known_clear_filter()}
                  onclick={() => (queueFilter = '')}
                ><IconX size={13} /></button>
              {/if}
            </label>
            {#if queueFilter.trim() && filteredUploadQueueClients.length !== uploadQueueClients.length}
              <div class="known-stats" aria-live="polite">
                <span class="known-stat known-stat-match">
                  {m.transfers_known_showing_label()} <strong>{filteredUploadQueueClients.length}</strong>
                </span>
              </div>
            {/if}
          </div>
        {/if}
        <table
          class="transfer-table queue-table"
          bind:this={queueTableEl}
          style={`width: max(100%, ${getTableMinWidth('queue', visibleQueueColumns)}px);`}
        >
          <colgroup>
            {#each visibleQueueColumns as column (column.key)}
              <col style={`width: ${getColumnWidth('queue', column.key)}px;`} />
            {/each}
          </colgroup>
          <thead oncontextmenu={(e) => openColumnMenu(e, 'queue')}>
            <tr>
              {#each visibleQueueColumns as column (column.key)}
                <th
                  class={column.className}
                  class:sortable={Boolean(column.sortField)}
                  class:resizing={isResizingColumn('queue', column.key)}
                  class:drag-enabled={canDragColumn('queue', column.key)}
                  class:drop-before={isDropBefore('queue', column.key)}
                  class:drop-after={isDropAfter('queue', column.key)}
                  role="columnheader"
                  tabindex={column.sortField ? 0 : undefined}
                  aria-sort={column.sortField ? ariaSortValue(quSortField, column.sortField, quSortAsc) : undefined}
                  draggable={canDragColumn('queue', column.key)}
                  onclick={() => onQueueHeaderClick(column)}
                  onkeydown={(e) => onQueueHeaderKeydown(e, column)}
                  ondragstart={(e) => handleColumnDragStart(e, 'queue', column.key)}
                  ondragover={(e) => handleColumnDragOver(e, 'queue', column.key)}
                  ondrop={(e) => handleColumnDrop(e, 'queue', column.key)}
                  ondragend={handleColumnDragEnd}
                >
                  <span class="header-content" title={column.title ?? column.label}>
                    {column.label}{column.sortField ? sortArrow(quSortField, column.sortField, quSortAsc) : ''}
                  </span>
                  <button
                    type="button"
                    class="col-resize-handle"
                    tabindex="-1"
                    aria-label={m.transfers_resize_column({ name: column.label })}
                    onmousedown={(e) => beginColumnResize(e, 'queue', column.key)}
                    ondblclick={(e) => autoSizeColumn(e, 'queue', column.key)}
                    onclick={swallowResizeClick}
                  ></button>
                </th>
              {/each}
            </tr>
          </thead>
          <tbody bind:this={queueWindow.body}>
            {#if queueWindow.topPad > 0}
              <tr class="vpad-row" aria-hidden="true" style="height: {queueWindow.topPad}px;"><td colspan={queueColCount}></td></tr>
            {/if}
            {#each windowedQueueClients as q, i (q.user_hash + ':' + q.peer_ip + ':' + q.peer_port + ':' + q.file_hash)}
              <tr
                class="ul-row queue-row win-row"
                class:row-alt={((queueWindow.start + i) & 1) === 1}
                class:ctx-target={queueCtxMenu != null && queueRowKey(queueCtxMenu.client) === queueRowKey(q)}
                data-queue-key={queueRowKey(q)}
                tabindex={queueTabStopKey === queueRowKey(q) ? 0 : -1}
                onfocus={() => (queueFocusKey = queueRowKey(q))}
                onkeydown={(e) => onBottomRowKeydown(e, queueWindow.start + i, filteredUploadQueueClients.length, focusQueueRow, (ev) => openQueueMenuFromKey(ev, q, e.currentTarget))}
                oncontextmenu={(e) => onQueueCtx(e, q)}
              >
                {#each visibleQueueColumns as column (column.key)}
                  {#if column.key === 'country'}
                    <td class="flag-cell" title={q.country_code ?? ''}>{#if countryFlagSrc(q.country_code ?? undefined)}<img src={countryFlagSrc(q.country_code ?? undefined)} alt={q.country_code ?? ''} class="flag-img" />{/if}</td>
                  {:else if column.key === 'peer_name'}
                    <td class="client-cell" title={q.peer_name}>
                      <span class="peer-cell-wrap">
                        <bdi dir="auto" class="peer-cell-name">{q.is_friend ? '\u2605 ' : ''}{q.peer_name || '\u2014'}</bdi>
                        {#if peerIsBrowsable(q.browsable, q.friend_hash, q.user_hash || undefined, q.peer_ip, q.peer_port)}
                          <span class="source-browse-badge" role="img" title={m.transfers_source_browsable_title()} aria-label={m.transfers_source_browsable_title()}>B</span>
                        {/if}
                      </span>
                    </td>
                  {:else if column.key === 'user_name'}
                    {@const label = q.user_hash ? q.user_hash.slice(0, 8) + '\u2026' : (q.peer_ip || '\u2014')}
                    <td class="client-cell" title={q.user_hash || q.peer_ip}>{label}</td>
                  {:else if column.key === 'client_software'}
                    <td class="client-cell" title={q.client_software}>{q.client_software || '\u2014'}</td>
                  {:else if column.key === 'file_name'}
                    <td class="name-cell" title={queueFileName(q)}><bdi dir="auto">{queueFileName(q)}</bdi></td>
                  {:else if column.key === 'wait_time'}
                    <td class="num-cell">{q.wait_seconds > 0 ? formatDurationSecs(q.wait_seconds) : '\u2014'}</td>
                  {:else if column.key === 'queue_rank'}
                    <!-- Always a number. The rank is computed from the whole
                         queue, so it is known whether or not the peer happens
                         to be connected right now; "disconnected" is said by
                         dimming the row's position, not by replacing it. -->
                    <td class="num-cell" class:rank-idle={!q.connected} title={q.connected ? '' : m.transfers_queue_disconnected_title()}>{q.queue_rank}</td>
                  {:else if column.key === 'credit_ratio'}
                    <td class="num-cell" title={m.transfers_queue_credit_title()}>{formatDecimal(q.credit_ratio, 2)}</td>
                  {:else if column.key === 'transfer_history'}
                    <td class="num-cell" title={m.transfers_queue_transfer_history_title({ up: formatSize(q.uploaded), down: formatSize(q.downloaded) })}>
                      {formatSize(q.uploaded)} / {formatSize(q.downloaded)}
                    </td>
                  {:else if column.key === 'ident_state'}
                    <td class="status-cell"><span class="status-label ident-{q.ident_state.toLowerCase()}">{identStateLabel(q.ident_state)}</span></td>
                  {/if}
                {/each}
              </tr>
            {/each}
            {#if queueWindow.bottomPad > 0}
              <tr class="vpad-row" aria-hidden="true" style="height: {queueWindow.bottomPad}px;"><td colspan={queueColCount}></td></tr>
            {/if}
            {#if uploadQueueClients.length === 0}
              <tr class="empty-row"><td colspan={queueColCount} class="empty-cell">
                {#if uploadQueueLoadFailed}
                  <div class="empty-state compact">
                    <p class="empty-title">{m.transfers_load_unavailable()}</p>
                    <p class="empty-sub">{m.transfers_load_retrying()}</p>
                  </div>
                {:else if uploadQueueLoaded}
                  <div class="empty-state compact">
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                      <circle cx="12" cy="12" r="10"></circle>
                      <polyline points="12 6 12 12 16 14"></polyline>
                    </svg>
                    <p class="empty-title">{m.transfers_empty_no_queue()}</p>
                    <p class="empty-sub">{m.transfers_empty_no_queue_sub()}</p>
                  </div>
                {:else}
                  <div class="empty-state compact">
                    <div class="spinner"></div>
                    <p class="empty-sub">{m.transfers_loading_short()}</p>
                  </div>
                {/if}
              </td></tr>
            {:else if filteredUploadQueueClients.length === 0}
              <tr class="empty-row"><td colspan={queueColCount} class="empty-cell">
                <div class="empty-state compact">
                  <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                    <circle cx="11" cy="11" r="8"></circle>
                    <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
                  </svg>
                  <p class="empty-title">{m.transfers_queue_no_matches()}</p>
                  <button class="secondary empty-action" type="button" onclick={() => (queueFilter = '')}>{m.transfers_known_clear_filter()}</button>
                </div>
              </td></tr>
            {/if}
          </tbody>
        </table>
      {:else if isKnownLedgerView(bottomView)}
        <!-- KNOWN PEERS VIEW: lifetime SecIdent credit ledger, split by
             whether the peer bound an Ember identity. eD2K-only rows stay
             on Known ED2K Peers; Ember-bound rows only appear here when
             `showingEmberKnown` is true. Polled at a longer cadence than
             the queue tab because credit records change far less often. -->
        <!--
          Sub-toolbar: search box + summary stats. Sits above the
          table inside the same scroll container so the table content
          scrolls but the toolbar stays put — feels closer to a
          purpose-built ledger view than the bare grid we used to
          dump every row into. Search matches user_hash, last IP,
          country code, and friend nickname (when applicable);
          totals reflect the full ledger, not the filtered view.
        -->
        <div class="known-toolbar" role="group" aria-label={showingEmberKnown ? m.transfers_known_ember_filter_aria() : m.transfers_known_filter_aria()}>
          <label class="pill-search known-search">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
              <circle cx="7" cy="7" r="4.5"/>
              <line x1="10.5" y1="10.5" x2="14" y2="14"/>
            </svg>
            <input
              type="text"
              bind:value={knownFilter}
              placeholder={showingEmberKnown ? m.transfers_known_ember_filter_placeholder() : m.transfers_known_filter_placeholder()}
              aria-label={showingEmberKnown ? m.transfers_known_ember_input_aria() : m.transfers_known_input_aria()}
            />
            {#if knownFilter}
              <button
                type="button"
                class="pill-search-clear"
                aria-label={m.transfers_known_clear_filter()}
                onclick={() => (knownFilter = '')}
              ><IconX size={13} /></button>
            {/if}
          </label>
          {#if knownClientsLoaded}
            <div class="known-stats" aria-live="polite">
              {#if knownLedgerTotal > knownStats.total}
                <span class="known-stat" title={m.transfers_known_trimmed_title()}>
                  {m.transfers_known_trimmed({
                    shown: formatNumber(knownStats.total),
                    total: formatNumber(knownLedgerTotal),
                  })}
                </span>
              {:else}
                <span class="known-stat">
                  <strong>{formatNumber(knownStats.total)}</strong>
                  {peersNoun(knownStats.total)}
                </span>
              {/if}
              {#if knownStats.friends > 0}
                <span class="known-stat known-stat-friends" title={m.transfers_known_friends_title()}>
                  <strong>{formatNumber(knownStats.friends)}</strong>
                  {plural(knownStats.friends, {
                    one: m.transfers_known_friends_one,
                    oneShowsCount: true,
                    few: m.transfers_known_friends_few,
                    other: m.transfers_known_friends_other,
                  })}
                </span>
              {/if}
              <span class="known-stat" title={m.transfers_known_total_up_title()}>
                &uarr; <strong>{formatSize(knownStats.totalUp)}</strong>
              </span>
              <span class="known-stat" title={m.transfers_known_total_down_title()}>
                &darr; <strong>{formatSize(knownStats.totalDown)}</strong>
              </span>
              {#if knownFilter && filteredKnownClients.length !== knownStats.total}
                <span class="known-stat known-stat-match" aria-live="polite">
                  {m.transfers_known_showing_label()} <strong>{formatNumber(filteredKnownClients.length)}</strong>
                </span>
              {/if}
            </div>
          {/if}
        </div>
        <table
          class="transfer-table clients-table"
          bind:this={knownTableEl}
          style={`width: max(100%, ${getTableMinWidth('known', visibleKnownColumns)}px);`}
        >
          <colgroup>
            {#each visibleKnownColumns as column (column.key)}
              <col style={`width: ${getColumnWidth('known', column.key)}px;`} />
            {/each}
          </colgroup>
          <thead oncontextmenu={(e) => openColumnMenu(e, 'known')}>
            <tr>
              {#each visibleKnownColumns as column (column.key)}
                <th
                  class={column.className}
                  class:sortable={Boolean(column.sortField)}
                  class:resizing={isResizingColumn('known', column.key)}
                  class:drag-enabled={canDragColumn('known', column.key)}
                  class:drop-before={isDropBefore('known', column.key)}
                  class:drop-after={isDropAfter('known', column.key)}
                  tabindex={column.sortField ? 0 : undefined}
                  role="columnheader"
                  draggable={canDragColumn('known', column.key)}
                  aria-sort={column.sortField ? ariaSortValue(knSortField, column.sortField, knSortAsc) : undefined}
                  onclick={() => onKnownHeaderClick(column)}
                  onkeydown={(e) => onKnownHeaderKeydown(e, column)}
                  ondragstart={(e) => handleColumnDragStart(e, 'known', column.key)}
                  ondragover={(e) => handleColumnDragOver(e, 'known', column.key)}
                  ondrop={(e) => handleColumnDrop(e, 'known', column.key)}
                  ondragend={handleColumnDragEnd}
                >
                  <span class="header-content" title={column.title ?? column.label}>
                    {column.label}{column.sortField ? sortArrow(knSortField, column.sortField, knSortAsc) : ''}
                  </span>
                  <button
                    type="button"
                    class="col-resize-handle"
                    tabindex="-1"
                    aria-label={m.transfers_resize_column({ name: column.label })}
                    onmousedown={(e) => beginColumnResize(e, 'known', column.key)}
                    ondblclick={(e) => autoSizeColumn(e, 'known', column.key)}
                    onclick={swallowResizeClick}
                  ></button>
                </th>
              {/each}
            </tr>
          </thead>
          <tbody bind:this={knownWindow.body}>
            {#if knownWindow.topPad > 0}
              <tr class="vpad-row" aria-hidden="true" style="height: {knownWindow.topPad}px;"><td colspan={knownColCount}></td></tr>
            {/if}
            {#each displayedKnownClients as kc, i (kc.user_hash)}
              {@const isFriend = isKnownFriend(kc)}
              {@const friendNick = friendNickOf(kc) || (kc.nickname || undefined)}
              {@const shownHash = showingEmberKnown ? (kc.ember_hash || kc.user_hash) : kc.user_hash}
              <tr
                class="client-row win-row"
                class:row-alt={((knownWindow.start + i) & 1) === 1}
                class:client-row-friend={isFriend}
                data-user-hash={kc.user_hash}
                tabindex={knownTabStopHash === kc.user_hash ? 0 : -1}
                onfocus={() => (knownFocusHash = kc.user_hash)}
                onkeydown={(e) => onBottomRowKeydown(e, knownWindow.start + i, filteredKnownClients.length, focusKnownRow, (ev) => openKnownMenuFromKey(ev, kc, e.currentTarget))}
                oncontextmenu={(e) => onKnownCtx(e, kc)}
              >
                {#each visibleKnownColumns as column (column.key)}
                  {#if column.key === 'country'}
                    <td class="flag-cell" title={kc.country_code ?? ''}>{#if countryFlagSrc(kc.country_code ?? undefined)}<img src={countryFlagSrc(kc.country_code ?? undefined)} alt={kc.country_code ?? ''} class="flag-img" />{/if}</td>
                  {:else if column.key === 'user_hash'}
                    <!-- Ember tab: nickname + friend marker when known;
                         otherwise the Ember hash. eD2K tab: full 32-char
                         user hash. Click copies the value shown. -->
                    <td class="client-cell known-hash-cell" class:mono={!friendNick} title={knownCopiedHash === shownHash ? m.transfers_known_copied_title() : (friendNick ? m.transfers_known_friend_copy_title({ nick: friendNick, hash: shownHash }) : m.transfers_known_copy_title({ hash: shownHash }))}>
                      <button
                        type="button"
                        class="known-hash-btn"
                        class:copied={knownCopiedHash === shownHash}
                        onclick={() => copyKnownHash(shownHash)}
                      >
                        {#if isFriend}
                          <span class="known-friend-dot" role="img" aria-label={m.transfers_known_friend()} title={friendNick ? m.transfers_known_friend_named({ nick: friendNick }) : m.transfers_known_friend()}></span>
                        {/if}
                        {#if peerIsBrowsable(kc.browsable, kc.friend_hash, kc.user_hash, kc.last_known_ip ?? '', kc.listen_port ?? 0)}
                          <span class="source-browse-badge" role="img" title={m.transfers_source_browsable_title()} aria-label={m.transfers_source_browsable_title()}>B</span>
                        {/if}
                        {#if friendNick}
                          <span class="known-hash-nick"><bdi dir="auto">{friendNick}</bdi></span>
                        {:else}
                          <span class="known-hash-hex">{shownHash}</span>
                        {/if}
                        {#if knownCopiedHash === shownHash}
                          <span class="known-hash-copied" aria-live="polite">{m.transfers_known_copied_inline()}</span>
                        {/if}
                      </button>
                    </td>
                  {:else if column.key === 'peer_name'}
                    <td class="client-cell" title={kc.peer_name}><bdi dir="auto">{kc.peer_name || '\u2014'}</bdi></td>
                  {:else if column.key === 'client_software'}
                    <td class="client-cell" title={kc.client_software}>{kc.client_software || '\u2014'}</td>
                  {:else if column.key === 'last_known_ip'}
                    <td class="client-cell" title={kc.last_known_ip ?? m.transfers_known_never_identified()}>{kc.last_known_ip ?? '\u2014'}</td>
                  {:else if column.key === 'uploaded'}
                    <td class="num-cell" title={m.transfers_known_uploaded_title()}>{kc.uploaded > 0 ? formatSize(kc.uploaded) : '\u2014'}</td>
                  {:else if column.key === 'downloaded'}
                    <td class="num-cell" title={m.transfers_known_downloaded_title()}>{kc.downloaded > 0 ? formatSize(kc.downloaded) : '\u2014'}</td>
                  {:else if column.key === 'credit_ratio'}
                    <td class="num-cell" title={!kc.has_public_key ? m.transfers_known_no_pubkey_title() : m.transfers_known_credit_title()}>{formatDecimal(kc.credit_ratio, 2)}</td>
                  {:else if column.key === 'reputation'}
                    {@const rep = reputationMap[kc.user_hash]}
                    {@const label = labelForReputation(rep)}
                    <td class="status-cell">
                      <span
                        class="rep-badge rep-badge-{label}"
                        title={rep
                          ? (rep.is_banned
                            ? m.transfers_known_rep_title_banned({ score: rep.score, successful: rep.successful_transfers, failed: rep.failed_transfers })
                            : m.transfers_known_rep_title({ score: rep.score, successful: rep.successful_transfers, failed: rep.failed_transfers }))
                          : rep === null
                            ? m.transfers_known_rep_no_record()
                            : m.transfers_known_rep_fetching()}
                      >
                        {reputationLabelText(label)}
                      </span>
                    </td>
                  {:else if column.key === 'ident_state'}
                    <td class="status-cell"><span class="status-label ident-{kc.ident_state.toLowerCase()}" title={!kc.has_public_key ? m.transfers_known_no_pubkey() : m.transfers_known_ident_title({ state: identStateLabel(kc.ident_state) })}>{identStateLabel(kc.ident_state)}</span></td>
                  {:else if column.key === 'last_seen'}
                    <!-- Show relative time ("3d ago") so users can scan
                         freshness at a glance, but keep the absolute date
                         (with year, since rows can be months old) on
                         hover for triage. The earlier `kc.last_seen * 1000`
                         double-multiply landed every row in year ~56,000
                         which the year-less label hid; the absolute
                         tooltip now also serves as a regression check. -->
                    <td class="date-cell" title={kc.last_seen > 0 ? formatDateWithYear(kc.last_seen) : m.transfers_known_never_seen()}>{kc.last_seen > 0 ? formatRelativeTime(kc.last_seen) : '\u2014'}</td>
                  {/if}
                {/each}
              </tr>
            {/each}
            {#if knownWindow.bottomPad > 0}
              <tr class="vpad-row" aria-hidden="true" style="height: {knownWindow.bottomPad}px;"><td colspan={knownColCount}></td></tr>
            {/if}
            {#if filteredKnownClients.length === 0}
              <tr class="empty-row"><td colspan={knownColCount} class="empty-cell">
                {#if !knownClientsLoaded}
                  <div class="empty-state compact">
                    <div class="spinner"></div>
                    <p class="empty-sub">{m.transfers_loading_short()}</p>
                  </div>
                {:else if knownClientsLoadFailed && knownLedger.length === 0}
                  <div class="empty-state compact">
                    <p class="empty-title">{m.transfers_load_unavailable()}</p>
                    <p class="empty-sub">{m.transfers_load_retrying()}</p>
                  </div>
                {:else if knownLedger.length === 0}
                  <div class="empty-state compact">
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                      <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path>
                      <circle cx="12" cy="7" r="4"></circle>
                    </svg>
                    {#if showingEmberKnown}
                      <p class="empty-title">{m.transfers_empty_no_ember()}</p>
                      <p class="empty-sub">{m.transfers_empty_no_ember_sub()}</p>
                    {:else}
                      <p class="empty-title">{m.transfers_empty_no_credit()}</p>
                      <p class="empty-sub">{m.transfers_empty_no_credit_sub()}</p>
                    {/if}
                  </div>
                {:else}
                  <div class="empty-state compact">
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                      <circle cx="11" cy="11" r="7"/>
                      <line x1="16" y1="16" x2="20" y2="20"/>
                    </svg>
                    <p class="empty-title">{m.transfers_known_no_matches()}</p>
                    <p class="empty-sub">{m.transfers_known_no_matches_sub({ query: knownFilter })}</p>
                    <button class="secondary empty-action" type="button" onclick={() => (knownFilter = '')}>{m.transfers_known_clear_filter()}</button>
                  </div>
                {/if}
              </td></tr>
            {/if}
          </tbody>
        </table>
      {:else}
        <!-- DOWNLOAD CLIENTS VIEW (eMule source clients for downloads) -->
        <table
          class="transfer-table clients-table"
          bind:this={clientsTableEl}
          style={`width: max(100%, ${getTableMinWidth('clients', visibleClientColumns)}px);`}
        >
          <colgroup>
            {#each visibleClientColumns as column (column.key)}
              <col style={`width: ${getColumnWidth('clients', column.key)}px;`} />
            {/each}
          </colgroup>
          <thead oncontextmenu={(e) => openColumnMenu(e, 'clients')}>
            <tr>
              {#each visibleClientColumns as column (column.key)}
                <th
                  class={column.className}
                  class:sortable={Boolean(column.sortField)}
                  class:resizing={isResizingColumn('clients', column.key)}
                  class:drag-enabled={canDragColumn('clients', column.key)}
                  class:drop-before={isDropBefore('clients', column.key)}
                  class:drop-after={isDropAfter('clients', column.key)}
                  tabindex={column.sortField ? 0 : undefined}
                  role="columnheader"
                  draggable={canDragColumn('clients', column.key)}
                  aria-sort={column.sortField ? ariaSortValue(clSortField ?? '', column.sortField, clSortAsc) : undefined}
                  onclick={() => onClientHeaderClick(column)}
                  onkeydown={(e) => onClientHeaderKeydown(e, column)}
                  ondragstart={(e) => handleColumnDragStart(e, 'clients', column.key)}
                  ondragover={(e) => handleColumnDragOver(e, 'clients', column.key)}
                  ondrop={(e) => handleColumnDrop(e, 'clients', column.key)}
                  ondragend={handleColumnDragEnd}
                >
                  <span class="header-content" title={column.title ?? column.label}>
                    {column.label}{column.sortField ? sortArrow(clSortField ?? '', column.sortField, clSortAsc) : ''}
                  </span>
                  <button
                    type="button"
                    class="col-resize-handle"
                    tabindex="-1"
                    aria-label={m.transfers_resize_column({ name: column.label })}
                    onmousedown={(e) => beginColumnResize(e, 'clients', column.key)}
                    ondblclick={(e) => autoSizeColumn(e, 'clients', column.key)}
                    onclick={swallowResizeClick}
                  ></button>
                </th>
              {/each}
            </tr>
          </thead>
          <tbody>
            {#if expandedSources.length > 0 && expandedTransferId}
              {@const clientParent = allDownloads.find((d) => d.id === expandedTransferId)}
              {@const clientPaused = expandedTransferPaused}
              {@const clientSources = expandedSourceSummary.clientSources}
              {@const clientTabStop = tabStopSource(clientSources)}
              {#each clientSources as src, i (src.ip + ':' + src.port)}
                <tr
                  class="client-row"
                  data-source-key={sourceRowKey(src)}
                  tabindex={clientTabStop === sourceRowKey(src) ? 0 : -1}
                  onfocus={() => (sourceFocusKey = sourceRowKey(src))}
                  onkeydown={(e) => onBottomRowKeydown(e, i, clientSources.length, (at) => focusSourceRow(clientSources, clientsTableEl, at), (ev) => { if (clientParent) openSourceMenuFromKey(ev, clientParent, src, e.currentTarget); })}
                  class:ctx-target={sourceCtxMenu != null && clientParent != null && sourceCtxMenu.transfer.id === clientParent.id && sourceRowKey(sourceCtxMenu.source) === sourceRowKey(src)}
                  oncontextmenu={(e) => { if (clientParent) onSourceCtx(e, clientParent, src); }}
                >
                  {#each visibleClientColumns as column (column.key)}
                    {#if column.key === 'peer_name'}
                      <td class="client-cell" title={src.peer_name || src.ip}>
                        <span class="peer-cell-wrap">
                          <bdi dir="auto" class="peer-cell-name">{src.peer_name || src.ip}</bdi>
                          {#if peerIsBrowsable(src.browsable, src.friend_hash, userHashHex(src.user_hash), src.ip, src.port)}
                            <span class="source-browse-badge" role="img" title={m.transfers_source_browsable_title()} aria-label={m.transfers_source_browsable_title()}>B</span>
                          {/if}
                        </span>
                      </td>
                    {:else if column.key === 'country'}
                      <td class="flag-cell" title={src.country_code ?? ''}>{#if countryFlagSrc(src.country_code)}<img src={countryFlagSrc(src.country_code)} alt={src.country_code ?? ''} class="flag-img" />{/if}</td>
                    {:else if column.key === 'client_software'}
                      <td title={src.client_software}><bdi dir="auto">{src.client_software || '\u2014'}</bdi></td>
                    {:else if column.key === 'origin'}
                      <td class="origin-cell" title={sourceOriginTitle(src.origin)}>
                        <span class="source-origin src-origin-{src.origin ?? 'unknown'}">{sourceOriginLabel(src.origin)}</span>
                      </td>
                    {:else if column.key === 'file_name'}
                      <td class="name-cell" title={clientParent?.file_name || ''}><bdi dir="auto">{clientParent?.file_name || '\u2014'}</bdi></td>
                    {:else if column.key === 'speed'}
                      <td class="num-cell">{src.status === 'transferring' ? formatLiveSpeed(src.speed) : '\u2014'}</td>
                    {:else if column.key === 'downloaded'}
                      <td class="num-cell">{src.transferred > 0 ? formatSize(src.transferred) : '\u2014'}</td>
                    {:else if column.key === 'parts'}
                      <td class="num-cell">{src.available_parts != null && src.total_parts ? `${src.available_parts}/${src.total_parts}` : '\u2014'}</td>
                    {:else if column.key === 'status'}
                      <td class="src-st-{clientPaused && src.status === 'failed' ? 'paused' : src.status}">{sourceStatusLabel(src, clientPaused)}</td>
                    {/if}
                  {/each}
                </tr>
              {/each}
              {#if clientSources.length === 0}
                <tr class="empty-row"><td colspan={clientColCount} class="empty-cell">
                  <div class="empty-state compact">
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                      <circle cx="12" cy="12" r="10"></circle>
                      <line x1="4.93" y1="4.93" x2="19.07" y2="19.07"></line>
                    </svg>
                    <p class="empty-title">{m.transfers_empty_all_sources_failed()}</p>
                    <p class="empty-sub">{m.transfers_empty_all_sources_failed_sub()}</p>
                  </div>
                </td></tr>
              {/if}
            {:else if loadingSources && expandedTransferId}
              <tr class="empty-row"><td colspan={clientColCount} class="empty-cell">
                <div class="empty-state compact">
                  <div class="spinner"></div>
                  <p class="empty-sub">{m.transfers_loading_sources_dots()}</p>
                </div>
              </td></tr>
            {:else if !focusedDlId && checkedDownloadIds.length > 1}
              <tr class="empty-row"><td colspan={clientColCount} class="empty-cell">
                <div class="empty-state compact">
                  <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                    <circle cx="9" cy="7" r="4"></circle>
                    <path d="M3 21v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2"></path>
                    <path d="M16 3.13a4 4 0 0 1 0 7.75"></path>
                    <path d="M21 21v-2a4 4 0 0 0-3-3.87"></path>
                  </svg>
                  <p class="empty-title">{m.transfers_empty_multiple_selected()}</p>
                  <p class="empty-sub">{m.transfers_empty_multiple_selected_sub()}</p>
                </div>
              </td></tr>
            {:else if focusedDlId && !activeDownloads.some((d) => d.id === focusedDlId)}
              <tr class="empty-row"><td colspan={clientColCount} class="empty-cell">
                <div class="empty-state compact">
                  <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                    <circle cx="9" cy="7" r="4"></circle>
                    <path d="M3 21v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2"></path>
                    <path d="M16 3.13a4 4 0 0 1 0 7.75"></path>
                    <path d="M21 21v-2a4 4 0 0 0-3-3.87"></path>
                  </svg>
                  <p class="empty-title">{m.transfers_empty_finished_dl()}</p>
                  <p class="empty-sub">{m.transfers_empty_finished_dl_sub()}</p>
                </div>
              </td></tr>
            {:else if expandedClientsParent && sourceLoadError}
              {@const parent = expandedClientsParent}
              <tr class="empty-row"><td colspan={clientColCount} class="empty-cell">
                <div class="empty-state compact">
                  <p class="empty-title">{sourceLoadError}</p>
                  <button class="secondary empty-action" type="button" onclick={() => reloadSourceDetail(parent)}>{m.common_retry()}</button>
                </div>
              </td></tr>
            {:else if expandedClientsParent}
              {@const parent = expandedClientsParent}
              <tr class="empty-row"><td colspan={clientColCount} class="empty-cell">
                <div class="empty-state compact">
                  <p class="empty-title">
                    {parent.sources > 0
                      ? plural(parent.sources, {
                        one: () => m.transfers_connecting_sources_one({ count: parent.sources }),
                        oneShowsCount: true,
                        other: () => m.transfers_connecting_sources_other({ count: parent.sources }),
                      })
                      : m.transfers_no_source_details()}
                  </p>
                  <button class="secondary empty-action" type="button" onclick={() => findSourcesInline(parent)}>{m.transfers_find_sources()}</button>
                </div>
              </td></tr>
            {:else if activeDownloads.length === 0}
              <tr class="empty-row"><td colspan={clientColCount} class="empty-cell">
                <div class="empty-state compact">
                  <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                    <circle cx="9" cy="7" r="4"></circle>
                    <path d="M3 21v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2"></path>
                    <path d="M16 3.13a4 4 0 0 1 0 7.75"></path>
                    <path d="M21 21v-2a4 4 0 0 0-3-3.87"></path>
                  </svg>
                  <p class="empty-title">{m.transfers_empty_no_active_dl()}</p>
                  <p class="empty-sub">{m.transfers_empty_no_active_dl_sub()}</p>
                </div>
              </td></tr>
            {:else}
              <tr class="empty-row"><td colspan={clientColCount} class="empty-cell">
                <div class="empty-state compact">
                  <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="44" height="44" aria-hidden="true">
                    <circle cx="9" cy="7" r="4"></circle>
                    <path d="M3 21v-2a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v2"></path>
                    <path d="M16 3.13a4 4 0 0 1 0 7.75"></path>
                    <path d="M21 21v-2a4 4 0 0 0-3-3.87"></path>
                  </svg>
                  <p class="empty-title">{m.transfers_empty_select_dl()}</p>
                  <p class="empty-sub">{m.transfers_empty_select_dl_sub()}</p>
                </div>
              </td></tr>
            {/if}
          </tbody>
        </table>
      {/if}
    </div>
  </div>
</div>

{#if columnMenu}
  {@const menu = columnMenu}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="ctx-menu ctx-scroll" role="menu" tabindex="-1" use:ctxMenuPosition={{ x: menu.x, y: menu.y }} onclick={(e) => e.stopPropagation()}>
    <div class="ctx-label" role="presentation">{getColumnMenuTitle(menu.table)}</div>
    {#each getColumnMenuColumns(menu.table) as column (column.key)}
      <button
        class="ctx-item"
        role="menuitemcheckbox"
        aria-checked={!isColumnHidden(menu.table, column.key)}
        onclick={() => toggleColumnVisibility(menu.table, column.key)}
      >{column.label}</button>
    {/each}
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item" role="menuitem" onclick={() => resetColumnLayout(menu.table)}>{m.transfers_reset_columns()}</button>
  </div>
{/if}

<!-- eMule's right-click → Web services, shared by the active and completed
     download menus. Rendered even with nothing configured, because a submenu
     that only appears once you have already found the setting cannot tell you
     the feature exists. Uploads are left out: the question it answers is about
     a file you are trying to get, and a file you are sharing is the Library's. -->
{#snippet queueMoveItems(rows: Transfer[])}
  {@const none = ctxQueuedIds !== null && queueTargetsOf(rows, ctxQueuedIds).length === 0}
  {@const hint = none ? m.transfers_queue_none_waiting() : m.transfers_ctx_queue_hint()}
  <button class="ctx-item" role="menuitem" disabled={none} title={hint} onclick={() => ctxAction('queue_front')}>{m.transfers_ctx_queue_front()}</button>
  <button class="ctx-item" role="menuitem" disabled={none} title={hint} onclick={() => ctxAction('queue_back')}>{m.transfers_ctx_queue_back()}</button>
{/snippet}

<!-- `current` is the category the rows share ('None' for none), or null when
     they differ. The choice goes to every row `categoryTargets(t)` names. -->
{#snippet shareItems(list: Transfer[])}
  <!-- Sharing is the Library's, by file; offered here for downloads that just
       finished, once the Library has said which of them are shared. -->
  {@const paths = shareablePaths(list)}
  {#if paths.length > 0 && ctxShareStates}
    {@const states = ctxShareStates}
    {@const shared = paths.filter((p) => states[p] === true)}
    {@const unshared = paths.filter((p) => states[p] === false)}
    {@const names = new Map(list.filter((t) => t.completed_path).map((t) => [t.completed_path!, t.file_name]))}
    {#if shared.length > 0}
      <button class="ctx-item" role="menuitem" onclick={() => void setFinishedShared(shared, false, names)}>
        {paths.length > 1 ? m.library_ctx_unshare_count({ count: formatNumber(shared.length) }) : m.library_unshare_file_title()}
      </button>
    {/if}
    {#if unshared.length > 0}
      <button class="ctx-item" role="menuitem" onclick={() => void setFinishedShared(unshared, true, names)}>
        {paths.length > 1 ? m.library_ctx_share_count({ count: formatNumber(unshared.length) }) : m.library_share_file_title()}
      </button>
    {/if}
  {/if}
{/snippet}

{#snippet categorySubmenu(t: Transfer, current: string | null)}
  <div
    class="ctx-submenu-wrap"
    role="presentation"
    onmouseenter={() => ctxSubs.enter('category')}
    onmouseleave={ctxSubs.leave}
  >
    <button
      class="ctx-item ctx-sub"
      class:ctx-sub-open={ctxCategorySub}
      role="menuitem"
      aria-haspopup="menu"
      aria-expanded={ctxCategorySub}
      onclick={(e) => ctxSubs.click(e, 'category')}
    >
      {m.transfers_ctx_category()}
      {#if current}<span class="ctx-hint">{categoryLabel(current)}</span>{/if}
    </button>
    {#if ctxCategorySub}
      <div class="ctx-submenu" role="menu" use:ctxSubmenuPlacement>
        {#each categoryOptions as cat (cat)}
          <button
            class="ctx-item"
            role="menuitemradio"
            aria-checked={current === cat}
            onclick={() => ctxAction('set_category', cat)}
          >{categoryLabel(cat)}</button>
        {/each}
        <div class="ctx-sep" role="separator"></div>
        <button class="ctx-item" role="menuitem" onclick={() => openNewCategory(t)}>{m.transfers_ctx_category_new()}</button>
      </div>
    {/if}
  </div>
{/snippet}

{#snippet webServicesSubmenu()}
  <div
    class="ctx-submenu-wrap"
    role="presentation"
    onmouseenter={() => ctxSubs.enter('web')}
    onmouseleave={ctxSubs.leave}
  >
    <button
      class="ctx-item ctx-sub"
      class:ctx-sub-open={ctxWebSub}
      role="menuitem"
      aria-haspopup="menu"
      aria-expanded={ctxWebSub}
      onclick={(e) => ctxSubs.click(e, 'web')}
    >{m.webservices_ctx_menu()}</button>
    {#if ctxWebSub}
      {@const hash = ctxTransfer?.file_hash ?? ''}
      <div class="ctx-submenu" role="menu" use:ctxSubmenuPlacement>
        {#each webServices as service, index (service.url)}
          {@const usable = serviceAvailableFor(service.url, hash)}
          <button
            class="ctx-item"
            role="menuitem"
            disabled={!usable}
            title={usable ? service.url : m.webservices_ctx_no_hash()}
            onclick={() => ctxAction('web_service', String(index))}
          ><bdi dir="auto">{service.name}</bdi></button>
        {/each}
        {#if webServices.length === 0}
          <span class="ctx-label" role="presentation">{m.webservices_ctx_none()}</span>
        {/if}
      </div>
    {/if}
  </div>
{/snippet}

<!-- Context Menu -->
{#if paneCtxMenu}
  <!-- Downloads pane background menu. Every "All" here is the visible, filtered
       list, matching `globalDownloadTargets` — an "all" that reaches rows the
       user cannot see is how people lose downloads they meant to keep. -->
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="ctx-menu" role="menu" tabindex="-1" use:ctxMenuPosition={{ x: paneCtxMenu.x, y: paneCtxMenu.y }} onclick={(e) => e.stopPropagation()}>
    <button class="ctx-item" role="menuitem" disabled={filteredActiveDownloads.length === 0} onclick={() => { closePaneCtx(); void handlePauseAll(); }}>{m.transfers_pause_all()}</button>
    <button class="ctx-item" role="menuitem" disabled={filteredActiveDownloads.length === 0} onclick={() => { closePaneCtx(); void handleResumeAll(); }}>{m.transfers_resume_all()}</button>
    <button class="ctx-item" role="menuitem" disabled={filteredActiveDownloads.length === 0} onclick={() => { closePaneCtx(); void handleStopAll(); }}>{m.transfers_stop_all()}</button>
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item" role="menuitem" disabled={filteredSelectableDownloads.length === 0} onclick={() => { closePaneCtx(); toggleDlCheckAll(); }}>
      {allVisibleDlChecked ? m.transfers_ctx_clear_selection() : m.transfers_ctx_select_all()}
    </button>
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item" role="menuitem" disabled={copyingAllDownloadLinks || linkableVisibleDownloads.length === 0} onclick={() => { closePaneCtx(); void copyDownloadLinks(filteredActiveDownloads); }}>{m.transfers_copy_all_links()}</button>
    <button class="ctx-item" role="menuitem" disabled={pasteLinkBusy} onclick={() => { closePaneCtx(); void pasteLinksFromClipboard(); }}>{m.transfers_ctx_paste_link()}</button>
    {#if !isServer}
      <button class="ctx-item" role="menuitem" onclick={() => { closePaneCtx(); void handleOpenDownloadsFolder(); }}>{m.transfers_open_downloads_folder()}</button>
    {/if}
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item" role="menuitem" disabled={clearCompletedTargets().length === 0} onclick={() => { closePaneCtx(); clearCompletedWithUndo(); }}>{m.transfers_clear_completed()}</button>
    <button class="ctx-item ctx-danger" role="menuitem" disabled={filteredActiveDownloads.length === 0} onclick={() => { closePaneCtx(); handleCancelAll(); }}>{m.transfers_cancel_all()}</button>
  </div>
{/if}

{#if sourceCtxMenu}
  {@const target = sourceCtxMenu}
  {@const liveTransfer = allDownloads.find((d) => d.id === target.transfer.id) ?? target.transfer}
  {@const liveSource = expandedTransferId === liveTransfer.id ? (expandedSources.find((s) => sourceRowKey(s) === sourceRowKey(target.source)) ?? target.source) : target.source}
  {@const blocker = peerBrowseBlocker(liveSource.browsable, liveSource.friend_hash, userHashHex(liveSource.user_hash), liveSource.ip, liveSource.port)}
  <!-- One row of a download's sources drawer or Download Clients tab. -->
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    bind:this={sourceCtxMenuEl}
    class="ctx-menu"
    role="menu"
    tabindex="-1"
    use:ctxMenuPosition={{ x: target.x, y: target.y }}
    onclick={(e) => e.stopPropagation()}
    onkeydown={(e) => menuKeydown(e, e.currentTarget)}
  >
    <div class="ctx-header" role="presentation">
      <bdi dir="auto">{liveSource.peer_name || `${liveSource.ip}:${liveSource.port}`}</bdi>
    </div>
    <button
      class="ctx-item ctx-item-browse"
      role="menuitem"
      disabled={blocker !== null}
      onclick={() => browseSourceFiles(liveTransfer, liveSource)}
    >
      {#if blocker === null}<span class="source-browse-badge" aria-hidden="true">B</span>{/if}
      {m.transfers_source_browse()}
    </button>
    {#if blocker}
      <span class="ctx-note" role="presentation">{blocker}</span>
    {/if}
  </div>
{/if}

{#if queueCtxMenu}
  {@const target = queueCtxMenu}
  {@const liveQueue = uploadQueueClients.find((q) => queueRowKey(q) === queueRowKey(target.client)) ?? target.client}
  {@const blocker = peerBrowseBlocker(liveQueue.browsable, liveQueue.friend_hash, liveQueue.user_hash || undefined, liveQueue.peer_ip, liveQueue.peer_port)}
  <!-- One row of the Upload Queue table. -->
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    bind:this={queueCtxMenuEl}
    class="ctx-menu"
    role="menu"
    tabindex="-1"
    use:ctxMenuPosition={{ x: target.x, y: target.y }}
    onclick={(e) => e.stopPropagation()}
    onkeydown={(e) => menuKeydown(e, e.currentTarget)}
  >
    <div class="ctx-header" role="presentation">
      <bdi dir="auto">{liveQueue.peer_name || liveQueue.peer_ip || liveQueue.user_hash.slice(0, 12)}</bdi>
    </div>
    <button
      class="ctx-item ctx-item-browse"
      role="menuitem"
      disabled={blocker !== null}
      onclick={() => browseQueuePeer(liveQueue)}
    >
      {#if blocker === null}<span class="source-browse-badge" aria-hidden="true">B</span>{/if}
      {m.transfers_source_browse()}
    </button>
    {#if blocker}
      <span class="ctx-note" role="presentation">{blocker}</span>
    {/if}
  </div>
{/if}

<BrowseFriendDialog
  bind:open={browseSourceOpen}
  friendHash={browseFriendInfo?.user_hash ?? ''}
  friendName={browseFriendInfo?.nickname ?? ''}
  friendLastIp={browseFriendInfo?.last_ip ?? ''}
  friendLastPort={browseFriendInfo?.last_port ?? 0}
  source={browseSourceTarget}
  onclose={() => (browseSourceOpen = false)}
/>

{#if uploadsPaneCtxMenu}
  <!-- Uploads pane background menu. Short on purpose: the pane's tables act on
       rows, and what this needs to do is answer the right-click at all. -->
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="ctx-menu" role="menu" tabindex="-1" use:ctxMenuPosition={{ x: uploadsPaneCtxMenu.x, y: uploadsPaneCtxMenu.y }} onclick={(e) => e.stopPropagation()}>
    <button class="ctx-item" role="menuitem" onclick={() => { closeUploadsPaneCtx(); refreshBottomPane(); }}>{m.common_refresh()}</button>
  </div>
{/if}

{#if ctxMenu && ctxTransfer}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    class="ctx-menu"
    role="menu"
    tabindex="-1"
    bind:this={ctxMenuEl}
    use:ctxMenuPosition={{ x: ctxMenu.x, y: ctxMenu.y }}
    onclick={(e) => e.stopPropagation()}
    onkeydown={(e) => menuKeydown(e, e.currentTarget)}
  >
    <div class="ctx-header" role="presentation">
      {#if ctxMulti}
        {m.transfers_selected_count({ count: formatNumber(ctxTargets.length) })}
      {:else}
        <bdi dir="auto">{ctxTransfer.file_name}</bdi>
      {/if}
    </div>
    <!-- By what the selection holds, not which row was right-clicked: a
         selection with any live download gets the live menu either way. -->
    {#if ctxMenu.section !== 'upload' && ctxMulti && ctxTargets.some((x) => !isFinished(x))}
      {@const sharedPriority = sharedValue(ctxTargets.filter((x) => !isFinished(x)), (x) => x.priority)}
      {@const sharedCategory = sharedValue(ctxTargets, (x) => x.category || 'None')}
      {#if ctxTargets.some(canPause)}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('pause')}>{m.common_pause()}</button>
      {/if}
      {#if ctxTargets.some(canStop)}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('stop')}>{m.common_stop()}</button>
      {/if}
      {#if ctxTargets.some(canResume)}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('resume')}>{m.common_resume()}</button>
      {/if}
      <div class="ctx-sep" role="separator"></div>
      <div
        class="ctx-submenu-wrap"
        role="presentation"
        onmouseenter={() => { if (!ctxTargets.every(isFinished)) ctxSubs.enter('priority'); }}
        onmouseleave={ctxSubs.leave}
      >
        <button
          class="ctx-item ctx-sub"
          class:ctx-sub-open={ctxPrioritySub}
          role="menuitem"
          aria-haspopup="menu"
          aria-expanded={ctxPrioritySub}
          disabled={ctxTargets.every(isFinished)}
          onclick={(e) => ctxSubs.click(e, 'priority')}
        >
          {m.transfers_ctx_priority()}
          {#if sharedPriority}<span class="ctx-hint">{priorityLabel(sharedPriority)}</span>{/if}
        </button>
        {#if ctxPrioritySub}
          <div class="ctx-submenu" role="menu" use:ctxSubmenuPlacement>
            {#each PRIORITIES as prio}
              <button
                class="ctx-item"
                role="menuitemradio"
                aria-checked={sharedPriority === prio}
                onclick={() => ctxAction('priority', prio)}
              >{priorityLabel(prio)}</button>
            {/each}
          </div>
        {/if}
      </div>
      {#if ctxTargets.some(canMoveInQueue)}
        {@render queueMoveItems(ctxTargets)}
      {/if}
      {@render categorySubmenu(ctxTransfer, sharedCategory ?? null)}
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_link')}>{m.transfers_copy_links_btn()}</button>
      <button
        class="ctx-item"
        role="menuitem"
        disabled={!relatedSearchReady}
        title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
        onclick={() => ctxAction('find_related_selected')}
      >{m.search_ctx_find_related_selected({ count: ctxTargets.length })}</button>
      <div class="ctx-sep" role="separator"></div>
      {#if ctxTargets.some(isFinished)}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('remove')}>{m.transfers_batch_remove({ count: ctxTargets.filter(isFinished).length })}</button>
      {/if}
      <button class="ctx-item ctx-danger" role="menuitem" disabled={!ctxTargets.some((x) => !isFinished(x) || x.status === 'completed')} onclick={() => ctxAction('cancel')}>{cancelLabel(ctxTargets)}</button>
    {:else if ctxMenu.section !== 'upload' && ctxMulti}
      {#if ctxTargets.some(canResume)}
        <button class="ctx-item" role="menuitem" title={m.transfers_ctx_resume_failed_title()} onclick={() => ctxAction('resume')}>{m.common_resume()}</button>
        <div class="ctx-sep" role="separator"></div>
      {/if}
      {@render categorySubmenu(ctxTransfer, sharedValue(ctxTargets, (x) => x.category || 'None') ?? null)}
      {@render shareItems(ctxTargets)}
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_link')}>{m.transfers_copy_links_btn()}</button>
      <button
        class="ctx-item"
        role="menuitem"
        disabled={!relatedSearchReady}
        title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
        onclick={() => ctxAction('find_related_selected')}
      >{m.search_ctx_find_related_selected({ count: ctxTargets.length })}</button>
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('remove')}>{m.transfers_batch_remove({ count: ctxTargets.filter(isFinished).length })}</button>
      {#if ctxTargets.some((x) => x.status === 'completed')}
        <button class="ctx-item ctx-danger" role="menuitem" title={m.transfers_cancel_finished_title()} onclick={() => ctxAction('cancel')}>{cancelLabel(ctxTargets)}</button>
      {/if}
    {:else if ctxMenu.section === 'active'}
      {#if canPause(ctxTransfer)}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('pause')}>{m.common_pause()}</button>
      {/if}
      {#if canStop(ctxTransfer)}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('stop')}>{m.common_stop()}</button>
      {/if}
      {#if canResume(ctxTransfer)}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('resume')}>{m.common_resume()}</button>
      {/if}
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" onclick={() => { const t = ctxTransfer!; closeCtxAndRefocus(); openFileDetails(t); }}>{m.transfers_ctx_file_details()}</button>
      {#if canRename(ctxTransfer)}
        <button class="ctx-item" role="menuitem" onclick={() => { const t = ctxTransfer!; closeCtxAndRefocus(); openRename(t); }}>{m.transfers_ctx_rename()}</button>
      {/if}
      <div class="ctx-sep" role="separator"></div>
      {#if !isServer}
        <button class="ctx-item" role="menuitem" disabled={!canPreview(ctxTransfer)} title={canPreview(ctxTransfer) ? undefined : m.transfers_preview_not_ready()} onclick={() => ctxAction('preview')}>{m.transfers_preview()}</button>
      {/if}
      {#if !isServer || ctxTransfer.preview_priority}
        <button
          class="ctx-item"
          role="menuitemcheckbox"
          aria-checked={!!ctxTransfer.preview_priority}
          onclick={() => ctxAction('toggle_preview_prio')}
        >{m.transfers_ctx_preview_priority()}</button>
      {/if}
      {#if isArchive(ctxTransfer)}
        <button class="ctx-item" role="menuitem" disabled={recoveringIds.has(ctxTransfer.id)} onclick={() => ctxAction('recover_archive')}>
          {recoveringIds.has(ctxTransfer.id) ? m.transfers_ctx_recovering() : m.transfers_ctx_recover_archive()}
        </button>
      {/if}
      {#if !isServer}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('open_location')}>{m.transfers_ctx_open_location()}</button>
      {/if}
      <div class="ctx-sep" role="separator"></div>
      <!-- `role="presentation"` on the wrapper, `role="menuitem"` on the button:
           a `role="menu"` may only own menuitems, so a plain div between the two
           drops this entry out of the menu's structure entirely. -->
      <div
        class="ctx-submenu-wrap"
        role="presentation"
        onmouseenter={() => ctxSubs.enter('priority')}
        onmouseleave={ctxSubs.leave}
      >
        <button
          class="ctx-item ctx-sub"
          class:ctx-sub-open={ctxPrioritySub}
          role="menuitem"
          aria-haspopup="menu"
          aria-expanded={ctxPrioritySub}
          onclick={(e) => ctxSubs.click(e, 'priority')}
        >
          {m.transfers_ctx_priority()}
          <span class="ctx-hint">{priorityLabel(ctxTransfer.priority)}</span>
        </button>
        {#if ctxPrioritySub}
          <div class="ctx-submenu" role="menu" use:ctxSubmenuPlacement>
            {#each ['verylow', 'low', 'normal', 'high', 'auto', 'release'] as prio}
              <button
                class="ctx-item"
                role="menuitemradio"
                aria-checked={ctxTransfer.priority === prio}
                onclick={() => ctxAction('priority', prio)}
              >{priorityLabel(prio)}</button>
            {/each}
          </div>
        {/if}
      </div>
      {#if canMoveInQueue(ctxTransfer)}
        {@render queueMoveItems([ctxTransfer])}
      {/if}
      {@render categorySubmenu(ctxTransfer, ctxTransfer.category || 'None')}
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_link')}>{m.transfers_ctx_copy_link()}</button>
      <button class="ctx-item" role="menuitem" disabled={pasteLinkBusy} onclick={() => ctxAction('paste_link')}>{m.transfers_ctx_paste_link()}</button>
      <button
        class="ctx-item"
        role="menuitem"
        disabled={!webSourcesOn}
        title={webSourcesOn ? undefined : m.transfers_mirror_off_title()}
        onclick={() => ctxAction('add_mirror')}
      >{m.transfers_ctx_add_mirror()}</button>
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('find_sources')}>{m.transfers_find_more_sources()}</button>
      <!-- Greyed out exactly where eMule greys it out — see `relatedSearchReady`. -->
      <button
        class="ctx-item"
        role="menuitem"
        disabled={!relatedSearchReady}
        title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
        onclick={() => ctxAction('find_related')}
      >{m.search_ctx_find_related()}</button>
      {@render webServicesSubmenu()}
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" disabled={clearCompletedTargets().length === 0} onclick={() => ctxAction('clear_completed')}>{m.transfers_clear_completed()}</button>
      <button class="ctx-item ctx-danger" role="menuitem" onclick={() => ctxAction('cancel')}>{m.common_cancel()}</button>
    {:else if ctxMenu.section === 'completed'}
      <!--
        D26: also offer Open File for failed downloads that have produced a
        partial file on disk. If the file is truly missing, the backend
        `open_file` command returns an error that surfaces via transferError.
      -->
      {#if canResume(ctxTransfer)}
        <button class="ctx-item" role="menuitem" title={m.transfers_ctx_resume_failed_title()} onclick={() => ctxAction('resume')}>{m.common_resume()}</button>
        <div class="ctx-sep" role="separator"></div>
      {/if}
      {#if isServer}
        {#if ctxTransfer.status === 'completed' && ctxTransfer.completed_path}
          <button class="ctx-item" role="menuitem" onclick={() => ctxAction('open')}>{m.server_save_to_computer()}</button>
        {/if}
      {:else}
        {#if ctxTransfer.status === 'completed' || ctxTransfer.status === 'failed'}
          <button class="ctx-item" role="menuitem" onclick={() => ctxAction('open')}>{m.transfers_ctx_open_file()}</button>
        {/if}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('open_location')}>{m.transfers_ctx_open_location()}</button>
      {/if}
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" onclick={() => { const t = ctxTransfer!; closeCtxAndRefocus(); openFileDetails(t); }}>{m.transfers_ctx_file_details()}</button>
      {#if canRename(ctxTransfer)}
        <button class="ctx-item" role="menuitem" onclick={() => { const t = ctxTransfer!; closeCtxAndRefocus(); openRename(t); }}>{m.transfers_ctx_rename()}</button>
      {/if}
      <!-- A finished download's file moves to the folder of the category
           picked here, so a download that finished before it could be
           categorised can still be filed. -->
      {#if ctxTransfer.status === 'completed'}
        {@render categorySubmenu(ctxTransfer, ctxTransfer.category || 'None')}
      {/if}
      {@render shareItems([ctxTransfer])}
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_link')}>{m.transfers_ctx_copy_link()}</button>
      <button
        class="ctx-item"
        role="menuitem"
        disabled={!relatedSearchReady}
        title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
        onclick={() => ctxAction('find_related')}
      >{m.search_ctx_find_related()}</button>
      {@render webServicesSubmenu()}
      <div class="ctx-sep" role="separator"></div>
      <button class="ctx-item" role="menuitem" disabled={clearCompletedTargets().length === 0} onclick={() => ctxAction('clear_completed')}>{m.transfers_clear_completed()}</button>
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('remove')}>{m.transfers_ctx_remove_from_list()}</button>
      {#if ctxTransfer.status === 'completed'}
        <!-- Cancel on a finished download deletes its file, which Remove
             from List never does. -->
        <button class="ctx-item ctx-danger" role="menuitem" title={m.transfers_cancel_finished_title()} onclick={() => ctxAction('cancel')}>{m.transfers_delete_file()}</button>
      {/if}
    {:else}
      {@const uploadFriendHash = emberHashForUpload(ctxTransfer)}
      {@const uploadAddr = splitHostPort(ctxTransfer.peer_id)}
      {@const uploadBrowseBlocker = peerBrowseBlocker(ctxTransfer.browsable, ctxTransfer.friend_hash, ctxTransfer.user_hash, uploadAddr.ip, uploadAddr.port)}
      <!-- Upload context menu -->
      <button
        class="ctx-item ctx-item-browse"
        role="menuitem"
        disabled={uploadBrowseBlocker !== null}
        onclick={() => browseUploadPeer(ctxTransfer)}
      >
        {#if uploadBrowseBlocker === null}<span class="source-browse-badge" aria-hidden="true">B</span>{/if}
        {m.transfers_source_browse()}
      </button>
      {#if uploadBrowseBlocker}
        <span class="ctx-note" role="presentation">{uploadBrowseBlocker}</span>
      {/if}
      <div class="ctx-sep" role="separator"></div>
      {#if uploadFriendHash && ctxTransfer.client_software?.startsWith('Ember') && !friendHashSet.has(uploadFriendHash.toLowerCase())}
        <button class="ctx-item" role="menuitem" onclick={() => ctxAction('add_friend')}>{m.transfers_ctx_add_friend()}</button>
        <div class="ctx-sep" role="separator"></div>
      {/if}
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_link')}>{m.transfers_ctx_copy_link()}</button>
      <button
        class="ctx-item"
        role="menuitem"
        disabled={!relatedSearchReady}
        title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
        onclick={() => ctxAction('find_related')}
      >{m.search_ctx_find_related()}</button>
      {#if ctxTransfer.user_hash}
        <div class="ctx-sep" role="separator"></div>
        {#if bannedIdOf(ctxTransfer.user_hash)}
          <button class="ctx-item" role="menuitem" onclick={() => ctxAction('unban_user')}>{m.transfers_ctx_unban_user()}</button>
        {:else}
          <button class="ctx-item ctx-danger" role="menuitem" onclick={() => ctxAction('ban_user')}>{m.transfers_ctx_ban_user()}</button>
        {/if}
      {/if}
    {/if}
  </div>
{/if}

{#if knownCtxMenu}
  {@const knownBrowseBlocker = peerBrowseBlocker(knownCtxMenu.client.browsable, knownCtxMenu.client.friend_hash, knownCtxMenu.client.user_hash, knownCtxMenu.client.last_known_ip ?? '', knownCtxMenu.client.listen_port ?? 0)}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    class="ctx-menu"
    role="menu"
    tabindex="-1"
    bind:this={knownCtxMenuEl}
    use:ctxMenuPosition={{ x: knownCtxMenu.x, y: knownCtxMenu.y }}
    onclick={(e) => e.stopPropagation()}
    onkeydown={(e) => menuKeydown(e, e.currentTarget)}
  >
    <div class="ctx-header" role="presentation">
      <bdi dir="auto">
        {knownCtxMenu.client.nickname
          || knownCtxMenu.client.peer_name
          || knownCtxMenu.client.last_known_ip
          || knownCtxMenu.client.user_hash.slice(0, 12)}
      </bdi>
    </div>
    <button
      class="ctx-item ctx-item-browse"
      role="menuitem"
      disabled={knownBrowseBlocker !== null}
      onclick={() => browseKnownPeer(knownCtxMenu!.client)}
    >
      {#if knownBrowseBlocker === null}<span class="source-browse-badge" aria-hidden="true">B</span>{/if}
      {m.transfers_source_browse()}
    </button>
    {#if knownBrowseBlocker}
      <span class="ctx-note" role="presentation">{knownBrowseBlocker}</span>
    {/if}
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item" role="menuitem" onclick={() => knownCtxAction('copy_user_hash')}>
      {m.transfers_ctx_copy_user_hash()}
    </button>
    {#if knownCtxMenu.client.ember_hash}
      <button class="ctx-item" role="menuitem" onclick={() => knownCtxAction('copy_ember_hash')}>
        {m.transfers_ctx_copy_ember_hash()}
      </button>
      {#if !friendHashSet.has(knownCtxMenu.client.ember_hash.toLowerCase())}
        <button class="ctx-item" role="menuitem" onclick={() => knownCtxAction('add_friend')}>
          {m.transfers_ctx_add_friend()}
        </button>
      {/if}
    {/if}
    <div class="ctx-sep" role="separator"></div>
    {#if bannedIdOf(knownCtxMenu.client.user_hash)}
      <button class="ctx-item" role="menuitem" onclick={() => knownCtxAction('unban_user')}>
        {m.transfers_ctx_unban_user()}
      </button>
    {:else}
      <button class="ctx-item ctx-danger" role="menuitem" onclick={() => knownCtxAction('ban_user')}>
        {m.transfers_ctx_ban_user()}
      </button>
    {/if}
  </div>
{/if}

<ConfirmDialog
  bind:open={confirmCancel.open}
  title={m.transfers_confirm_cancel_title()}
  message={m.transfers_confirm_cancel_message({ name: confirmCancel.name })}
  confirmLabel={m.transfers_confirm_cancel_label()}
  danger={true}
  onconfirm={async () => {
    const id = confirmCancel.id;
    // Re-read: a download can complete while the dialog is open. One that
    // failed meanwhile is still cancelled; see `splitConfirmedCancel`.
    const { cancel, remove } = splitConfirmedCancel([id], $transfers);
    discardWithUndo(cancel, remove);
    focusDownloadRowAfterDialog(focusedDlId);
  }}
/>
<ConfirmDialog
  bind:open={confirmBan.open}
  title={m.transfers_confirm_ban_title()}
  message={m.transfers_confirm_ban_message({ name: confirmBan.name })}
  confirmLabel={m.transfers_ctx_ban_user()}
  danger={true}
  onconfirm={async () => {
    try {
      await banPeer(confirmBan.userHash);
      // Invalidate cached Trust badge so the next poll (or immediate
      // re-fetch) shows banned instead of a stale trusted/neutral label.
      const next = { ...reputationMap };
      delete next[confirmBan.userHash];
      reputationMap = next;
      void refreshReputations([confirmBan.userHash], true);
      void refreshBanned();
      showInfo(m.transfers_banned_user({ name: confirmBan.name }));
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
    }
  }}
/>

<!-- D27: recover-archive confirm + async feedback -->
<ConfirmDialog
  bind:open={confirmRecover.open}
  title={m.transfers_confirm_recover_title()}
  message={m.transfers_confirm_recover_message({ name: confirmRecover.name })}
  confirmLabel={m.transfers_confirm_recover_label()}
  onconfirm={async () => {
    const id = confirmRecover.id;
    const next = new Set(recoveringIds); next.add(id); recoveringIds = next;
    try {
      const path = await recoverArchive(id);
      showInfo(m.transfers_archive_recovered({ path }));
    } catch (e: unknown) {
      transferError = toErrorMsg(e);
    } finally {
      const cleared = new Set(recoveringIds); cleared.delete(id); recoveringIds = cleared;
    }
  }}
/>

<ConfirmDialog
  bind:open={confirmBatchCancel.open}
  title={confirmBatchCancel.count === 0 ? m.transfers_confirm_delete_finished_title() : m.transfers_confirm_batch_cancel_title()}
  message={[
    confirmBatchCancel.count === 0
      ? ''
      : confirmBatchCancel.removeIds.length > 0
        ? batchCancelMixedMessage(confirmBatchCancel.count, confirmBatchCancel.removeIds.length)
        : batchCancelMessage(confirmBatchCancel.count, confirmBatchCancel.filter),
    confirmBatchCancel.deleteIds.length > 0
      ? deleteFinishedMessage(confirmBatchCancel.deleteIds.length, confirmBatchCancel.deleteName)
      : '',
  ].filter(Boolean).join('\n\n')}
  confirmLabel={confirmBatchCancel.count === 0
    ? (deletesPermanently()
      ? m.transfers_confirm_delete_finished_permanent_label()
      : binIsRecycleBin()
        ? m.transfers_confirm_delete_finished_bin_label()
        : m.transfers_confirm_delete_finished_trash_label())
    : m.transfers_confirm_batch_cancel_label()}
  danger={true}
  onconfirm={async () => {
    // As for a single cancel: rows that completed while the dialog was open
    // are removed from the list like the finished rows already in it, not
    // cancelled.
    const { cancel: ids, remove } = splitConfirmedCancel(confirmBatchCancel.ids, $transfers);
    const removeIds = [...confirmBatchCancel.removeIds, ...remove];
    if (ids.length > 0 || removeIds.length > 0) discardWithUndo(ids, removeIds);
    void deleteFinished(confirmBatchCancel.deleteIds);
    checkedDownloadIds = [];
    lastClickedDlId = null;
    // To the list, not the filter box: a text field there keeps Ctrl+Z for
    // its own undo, and the Undo toast that just appeared is what the
    // shortcut is for.
    focusDownloadRowAfterDialog(
      focusedDlId,
      selectAllDownloadsCheckbox ?? document.querySelector<HTMLInputElement>('.filter-input'),
    );
  }}
/>

{#if fileDetailsId && fileDetailsTransfer}
  {@const t = fileDetailsTransfer}
  {@const d = fileDetails}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="modal-overlay"
    bind:this={fileDetailsOverlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="dl-file-details-title"
    tabindex="-1"
    onclick={(e) => { if (e.target === e.currentTarget) closeFileDetails(); }}
    onkeydown={handleFileDetailsKeydown}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
  >
    <div
      class="modal-content dl-details-modal"
      bind:this={fileDetailsModalEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="modal-header dlg-header">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="file" size={18} /></span>
        <div class="dlg-heading">
          <span id="dl-file-details-title" class="dlg-title">{m.transfers_file_details_title()}</span>
          <span class="dlg-subtitle">
            <span class="dl-details-status status-{t.status}">{dlStatusLabel(t)}</span>
            <span>{formatSize(t.total_size)}</span>
          </span>
        </div>
        <button
          type="button"
          class="icon-close"
          bind:this={fileDetailsCloseBtn}
          title={m.common_close()}
          aria-label={m.common_close()}
          onclick={closeFileDetails}
        >
          <IconX size={15} />
        </button>
      </div>
      <div class="modal-body dl-details-body">
        <!-- The file leads: its type, its full name (release names need the
             width), and where it stands. -->
        <div class="dl-details-hero">
          <FileTypeIcon kind={fileTypeKey(extensionFromPath(t.file_name))} size={44} />
          <div class="dl-details-hero-text">
            {#if canRename(t)}
              <button
                type="button"
                class="dl-details-name-btn"
                title={m.transfers_file_details_rename()}
                onclick={() => openRename(t)}
              >
                <bdi class="dl-details-name" dir="auto">{t.file_name}</bdi>
              </button>
            {:else}
              <bdi class="dl-details-name" dir="auto">{t.file_name}</bdi>
            {/if}
          </div>
        </div>

        <div class="dl-details-progress">
          <ProgressBar value={t.progress} color={downloadProgressColor(t)} label={t.file_name} />
        </div>

        {#if fileDetailsLoading && !d}
          <p class="dl-details-note">{m.common_loading()}</p>
        {:else if fileDetailsError}
          <p class="dl-details-note error-msg">{fileDetailsError}</p>
        {:else if d}
          {@const hasMap = d.tracked && d.part_count > 0}
          {#if !hasMap}
            <!-- Said plainly rather than drawn as an empty map. A finished
                 download has had its part map released, and the single-source
                 path never registers one; either way the file has parts, we
                 just cannot see them from here. The figures below do not all
                 depend on the map, so the dialog is not a dead end. -->
            <p class="dl-details-note dl-details-callout">{m.transfers_file_details_untracked()}</p>
          {:else}
            <section class="dl-details-card">
              <DialogCardTitle icon="layers" tag="h4">{m.transfers_file_details_chunk_map()}</DialogCardTitle>
              <PartsBar
                partStatus={d.local_part_status}
                peerPartStatus={d.swarm_part_status}
                peerSense="swarm"
                partCount={d.part_count}
                transferred={d.completed_bytes}
                total={t.total_size}
                title={m.transfers_file_details_chunk_map_title()}
              />
              <span class="dl-chunk-legend">
                {m.transfers_file_details_legend({
                  have: fileDetailsHaveParts,
                  parts: d.part_count,
                })}
              </span>
            </section>
          {/if}

          <section class="dl-details-card">
            <DialogCardTitle icon="download" tag="h4">{m.transfers_file_details_section_progress()}</DialogCardTitle>
            <dl class="dl-details-tiles">
              <!-- The tracker's figures where there is one, the transfer row's
                   otherwise: both are gap-derived, and a dialog that shows
                   nothing at all once a download finishes is worse than one
                   that shows the row it already had. -->
              <div class="dl-details-tile">
                <dt>{m.transfers_file_details_on_disk()}</dt>
                <dd>{formatSize(hasMap ? d.completed_bytes : t.completed_size)}</dd>
              </div>
              <div class="dl-details-tile">
                <dt>{m.transfers_file_details_remaining()}</dt>
                <dd>{formatSize(hasMap
                  ? d.remaining_bytes
                  : Math.max(0, t.total_size - t.completed_size))}</dd>
              </div>
              <!-- Wire bytes, which exceed the file once a corrupt part has
                   been re-fetched. Worth showing next to the on-disk figure,
                   because the gap between them is what a bad source costs. -->
              <div class="dl-details-tile">
                <dt>{m.transfers_file_details_transferred()}</dt>
                <dd>{formatSize(hasMap ? d.transferred : t.transferred)}</dd>
              </div>
              {#if hasMap}
                <div class="dl-details-tile">
                  <dt>{m.transfers_file_details_verified()}</dt>
                  <dd>{m.transfers_file_details_parts_of({
                    n: d.verified_parts,
                    parts: d.part_count,
                  })}</dd>
                </div>
                <div class="dl-details-tile">
                  <dt>{m.transfers_file_details_in_progress()}</dt>
                  <dd>{d.in_progress_parts}</dd>
                </div>
              {/if}
            </dl>
          </section>

          <section class="dl-details-card">
            <DialogCardTitle icon="network" tag="h4">{m.transfers_file_details_section_availability()}</DialogCardTitle>
            <dl class="dl-details-tiles">
              <div class="dl-details-tile">
                <dt>{m.transfers_col_sources()}</dt>
                <dd>{sourcesLabel(t)}</dd>
              </div>
              {#if hasMap}
                <div class="dl-details-tile">
                  <dt>{m.transfers_file_details_availability()}</dt>
                  <dd>
                    {#if d.sources_with_bitmaps === 0}
                      {m.common_unknown()}
                    {:else}
                      {m.transfers_file_details_rarest({
                        n: d.rarest_part_sources,
                        sources: d.sources_with_bitmaps,
                      })}
                    {/if}
                  </dd>
                </div>
              {/if}
              <div class="dl-details-tile">
                <dt>{m.transfers_col_last_seen_complete()}</dt>
                <dd>
                  <!-- Relative here, where the question is "is this file
                       still out there"; the column gives the absolute date.
                       Both take unix *seconds* — `formatRelativeTime` compares
                       against `Date.now() / 1000`, so passing milliseconds
                       would read as "now" for every value. -->
                  {t.last_seen_complete
                    ? formatRelativeTime(t.last_seen_complete)
                    : m.common_unknown()}
                </dd>
              </div>
            </dl>
          </section>
        {/if}
      </div>
      <div class="modal-footer dl-details-footer">
        <button
          type="button"
          class="ghost"
          disabled={copyingAllDownloadLinks || !t.file_hash?.trim()}
          onclick={() => void copyDownloadLinks([t])}
        >{m.transfers_ctx_copy_link()}</button>
        {#if !isServer}
          <button
            type="button"
            class="ghost"
            onclick={() => void openTransferFileLocation(t.id).catch((e: unknown) => { transferError = toErrorMsg(e); })}
          >{m.transfers_ctx_open_location()}</button>
        {/if}
        <span class="dl-details-footer-spacer"></span>
        {#if canRename(t)}
          <button type="button" class="ghost" onclick={() => openRename(t)}>{m.transfers_ctx_rename()}</button>
        {/if}
        <button type="button" onclick={closeFileDetails}>{m.common_close()}</button>
      </div>
    </div>
  </div>
{/if}

{#if renameDialog.open}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="modal-overlay rename-overlay"
    bind:this={renameOverlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="dl-rename-title"
    tabindex="-1"
    onclick={(e) => { if (e.target === e.currentTarget) closeRename(); }}
    onkeydown={(e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeRename();
        return;
      }
      trapTabKey(e, renameModalEl);
    }}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
    onoutrostart={inertDuringOutro}
  >
    <div
      class="modal-content rename-modal"
      bind:this={renameModalEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="modal-header dlg-header">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="pencil" size={18} /></span>
        <div class="dlg-heading">
          <span id="dl-rename-title" class="dlg-title">{m.transfers_rename_title()}</span>
          <span class="dlg-subtitle"><bdi class="dlg-subtitle-text" dir="auto" title={renameDialog.oldName}>{renameDialog.oldName}</bdi></span>
        </div>
        <button
          type="button"
          class="icon-close"
          title={m.common_close()}
          aria-label={m.common_close()}
          disabled={renameDialog.busy}
          onclick={closeRename}
        >
          <IconX size={15} />
        </button>
      </div>
      <form
        class="modal-body"
        onsubmit={(e) => { e.preventDefault(); void submitRename(); }}
      >
        <div class="dlg-field-head">
          <label class="rename-label" for="dl-rename-input">{m.transfers_rename_label()}</label>
          <span class="dlg-count" aria-hidden="true">{[...renameDialog.value].length}/255</span>
        </div>
        <input
          id="dl-rename-input"
          class="rename-input"
          bind:this={renameInputEl}
          bind:value={renameDialog.value}
          disabled={renameDialog.busy}
          maxlength="255"
          spellcheck="false"
          aria-invalid={renameDialog.error ? 'true' : undefined}
          aria-describedby={renameDialog.error ? 'dl-rename-error' : undefined}
        />
        {#if renameDialog.error}
          <p id="dl-rename-error" class="dl-details-note error-msg" role="alert">{renameDialog.error}</p>
        {/if}
        <div class="modal-footer rename-actions">
          <button type="button" class="ghost" disabled={renameDialog.busy} onclick={closeRename}>{m.common_cancel()}</button>
          <button type="submit" disabled={renameDialog.busy || !renameDialog.value.trim() || renameDialog.value.trim() === renameDialog.oldName}>{renameDialog.busy ? m.transfers_renaming() : m.transfers_rename_save()}</button>
        </div>
      </form>
    </div>
  </div>
{/if}

{#if mirrorDialog.open}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="modal-overlay rename-overlay"
    bind:this={mirrorOverlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="dl-mirror-title"
    tabindex="-1"
    onclick={(e) => { if (e.target === e.currentTarget) closeAddMirror(); }}
    onkeydown={(e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeAddMirror();
        return;
      }
      trapTabKey(e, mirrorModalEl);
    }}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
    onoutrostart={inertDuringOutro}
  >
    <div
      class="modal-content rename-modal"
      bind:this={mirrorModalEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="modal-header dlg-header">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="link" size={18} /></span>
        <div class="dlg-heading">
          <span id="dl-mirror-title" class="dlg-title">{m.transfers_mirror_title()}</span>
          <span class="dlg-subtitle"><bdi class="dlg-subtitle-text" dir="auto" title={mirrorDialog.name}>{mirrorDialog.name}</bdi></span>
        </div>
        <button
          type="button"
          class="icon-close"
          title={m.common_close()}
          aria-label={m.common_close()}
          disabled={mirrorDialog.busy}
          onclick={closeAddMirror}
        >
          <IconX size={15} />
        </button>
      </div>
      <form
        class="modal-body"
        onsubmit={(e) => { e.preventDefault(); void submitAddMirror(); }}
      >
        <label class="rename-label" for="dl-mirror-input">{m.transfers_mirror_label()}</label>
        <textarea
          id="dl-mirror-input"
          class="rename-input mirror-input"
          rows="4"
          placeholder="https://"
          bind:this={mirrorInputEl}
          bind:value={mirrorDialog.value}
          disabled={mirrorDialog.busy}
          spellcheck="false"
          aria-describedby="dl-mirror-help"
        ></textarea>
        <p id="dl-mirror-help" class="dl-details-note">{m.transfers_mirror_help()}</p>
        {#if mirrorDialog.error}
          <p class="dl-details-note error-msg" role="alert">{mirrorDialog.error}</p>
        {/if}
        <div class="modal-footer rename-actions">
          <button type="button" class="ghost" disabled={mirrorDialog.busy} onclick={closeAddMirror}>{m.common_cancel()}</button>
          <button type="submit" disabled={mirrorDialog.busy || !mirrorDialog.value.trim()}>{m.transfers_mirror_add()}</button>
        </div>
      </form>
    </div>
  </div>
{/if}

<style>
  /* --- File Details dialog ---
     Same shell as the Search page's details modal, so the two read as the same
     kind of window. Scoped styles, so it is repeated rather than shared; the
     alternative is a component extraction that neither page needs yet. */
  .modal-overlay {
    position: fixed;
    inset: 0;
    z-index: 10000;
    background: var(--overlay-bg);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
  }

  .modal-content {
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow:
      inset 0 1px 0 var(--surface-highlight),
      var(--shadow-lg);
    display: flex;
    flex-direction: column;
    min-height: 0;
  }

  .dl-details-modal {
    width: min(560px, 100%);
    max-height: min(640px, calc(100vh - 48px));
  }

  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }

  .modal-title {
    font-weight: 600;
    font-size: var(--font-size-lg);
  }

  .modal-body {
    padding: 16px;
    overflow-y: auto;
    flex: 1;
    min-height: 0;
  }

  .modal-footer {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 12px 16px;
    border-top: 1px solid var(--border);
    flex-shrink: 0;
  }

  /* The filename leads: it is what the reader opened the dialog to check, and
     release names need the full width. */
  .dl-details-hero {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    margin-bottom: 14px;
  }

  .dl-details-hero-text {
    display: flex;
    flex-direction: column;
    gap: 6px;
    min-width: 0;
    flex: 1;
  }

  .dl-details-name {
    font-weight: 600;
    font-size: var(--font-size-md);
    line-height: 1.35;
    overflow-wrap: anywhere;
  }

  .dl-details-status {
    padding: 1px 8px;
    border-radius: var(--radius-pill);
    font-size: var(--font-size-xs);
    font-weight: 600;
    color: var(--badge-accent-text);
    background: color-mix(in srgb, var(--accent) 14%, transparent);
  }
  .dl-details-status.status-completed {
    color: var(--success);
    background: color-mix(in srgb, var(--success) 14%, transparent);
  }
  .dl-details-status.status-paused,
  .dl-details-status.status-stopped {
    color: var(--warning);
    background: color-mix(in srgb, var(--warning) 14%, transparent);
  }
  .dl-details-status.status-failed {
    color: var(--danger);
    background: color-mix(in srgb, var(--danger) 14%, transparent);
  }

  .dl-details-progress {
    margin-bottom: 16px;
  }

  .dl-details-body {
    background: var(--bg-primary);
  }

  /* Each group of figures on its own card, so the eye can find "how much is
     left" and "who has it" without reading a single long list. */
  .dl-details-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 12px 14px;
    margin-bottom: 12px;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-md);
    background: var(--raised-bg);
    box-shadow: var(--raised-shadow);
  }
  .dl-details-card:last-child {
    margin-bottom: 0;
  }

  .dl-details-tiles {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
    gap: 12px 16px;
    margin: 0;
  }

  .dl-details-tile {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .dl-details-tile dt {
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
  }

  .dl-details-tile dd {
    margin: 0;
    font-size: var(--font-size-md);
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
  }

  .dl-details-callout {
    padding: 10px 12px;
    margin-bottom: 12px;
    border-radius: var(--radius-md);
    background: color-mix(in srgb, var(--accent) 8%, var(--bg-primary));
    border: 1px solid color-mix(in srgb, var(--accent) 25%, var(--border));
  }

  .dl-details-footer-spacer {
    flex: 1;
  }

  .dl-details-name-btn {
    display: block;
    width: 100%;
    margin: 0;
    padding: 0;
    border: 0;
    background: none;
    color: inherit;
    font: inherit;
    text-align: inherit;
    cursor: pointer;
  }

  .dl-details-name-btn:hover .dl-details-name,
  .dl-details-name-btn:focus-visible .dl-details-name {
    text-decoration: underline;
    text-underline-offset: 2px;
  }

  .rename-overlay {
    z-index: 10001;
  }

  .rename-modal {
    width: min(420px, 100%);
  }

  .rename-label {
    display: block;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    margin-bottom: 6px;
  }

  .rename-input {
    width: 100%;
    box-sizing: border-box;
    padding: 8px 10px;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-sm);
    background: var(--bg-primary);
    color: var(--text-primary);
    font: inherit;
  }

  .mirror-input {
    resize: vertical;
    min-height: 4.5em;
    font-family: var(--font-mono, monospace);
    font-size: var(--font-size-sm);
  }

  .rename-actions {
    margin-top: 14px;
    padding: 0;
    border: 0;
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }

  .dl-details-sub,
  .dl-chunk-legend {
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
  }

  .dl-details-note {
    margin: 0;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  @media (max-width: 760px) {
    .modal-overlay {
      padding: 0;
      align-items: stretch;
    }

    .dl-details-modal {
      width: 100%;
      max-height: 100vh;
      border: none;
      border-radius: 0;
    }

    .dl-details-footer {
      flex-wrap: wrap;
    }
  }

  /* --- Layout --- */
  .transfers-split {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .pane {
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }
  .transfer-overview-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 3px 8px;
    border-bottom: 1px solid var(--border);
    background: color-mix(in srgb, var(--bg-secondary) 70%, var(--bg-primary));
    flex-wrap: wrap;
  }
  .overview-chip {
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
    font-variant-numeric: tabular-nums;
    border: 1px solid var(--border);
    padding: 1px 6px;
    background: var(--bg-primary);
    border-radius: var(--radius-sm);
  }
  .overview-label {
    font-weight: 600;
    color: var(--text-muted);
    margin-right: 2px;
  }
  /* One row that scrolls sideways, so many categories never push the list down. */
  .category-chips {
    display: flex;
    align-items: center;
    gap: 5px;
    padding: 4px 8px;
    border-bottom: 1px solid var(--border);
    overflow-x: auto;
    scrollbar-width: thin;
  }
  .category-chip {
    flex: none;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 9px;
    border: 1px solid var(--btn-border);
    border-radius: var(--radius-pill);
    background: var(--btn-bg);
    box-shadow: var(--btn-shadow);
    color: var(--text-primary);
    font-size: var(--font-size-xs);
    font-weight: 500;
    white-space: nowrap;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }
  .category-chip:hover:not(.active) {
    color: var(--text-primary);
    background: var(--bg-hover);
  }
  .category-chip.active {
    color: var(--accent);
    border-color: color-mix(in srgb, var(--accent) 55%, var(--border));
    background: color-mix(in srgb, var(--accent) 14%, transparent);
  }
  .category-chip-count {
    font-variant-numeric: tabular-nums;
    color: var(--text-muted);
  }
  .category-chip.active .category-chip-count {
    color: inherit;
  }
  /* The way into categories and their folders, so it reads as an action
     rather than one more filter: accent-tinted, with an icon, and pinned to
     the right edge so a long row of chips cannot scroll it out of view. The
     opaque base under the tint hides the chips that scroll beneath it. */
  .category-edit {
    position: sticky;
    right: 0;
    flex: none;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin-left: auto;
    padding: 3px 11px 3px 9px;
    border: 1px solid color-mix(in srgb, var(--accent) 45%, var(--border));
    border-radius: var(--radius-pill);
    background:
      linear-gradient(color-mix(in srgb, var(--accent) 12%, transparent), color-mix(in srgb, var(--accent) 12%, transparent)),
      var(--bg-primary);
    box-shadow: -10px 0 8px -6px var(--bg-primary);
    color: var(--accent);
    font-size: var(--font-size-xs);
    font-weight: 600;
    white-space: nowrap;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }
  .category-edit:hover:not(:disabled) {
    border-color: var(--accent);
    background:
      linear-gradient(color-mix(in srgb, var(--accent) 22%, transparent), color-mix(in srgb, var(--accent) 22%, transparent)),
      var(--bg-primary);
    color: var(--accent);
  }
  /* The Known Clients search, at the right of the downloads overview bar. */
  .pill-search.dl-filter {
    margin-left: auto;
    flex: 0 1 240px;
    padding-top: 1px;
    padding-bottom: 1px;
  }
  .pane-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 3px 8px;
    background: color-mix(in srgb, var(--bg-secondary) 90%, var(--bg-surface) 10%);
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
    gap: 6px;
  }
  .pane-title {
    font-size: var(--font-size-sm);
    font-weight: 600;
    color: var(--text-secondary);
  }
  /* One height, radius and weight for every control in the row, with spacing
     rather than divider rules between the groups. */
  .toolbar-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    --tb-h: 26px;
  }
  .toolbar-actions .tb-btn {
    height: var(--tb-h);
    min-height: var(--tb-h);
    border-radius: var(--radius-sm);
    font-weight: 500;
    line-height: 1;
  }
  /* Below the shared mid breakpoint the action row wraps under the pane title
     rather than running off the pane; the advanced columns have already gone
     at 1200 (see `applyViewportDownloadCompact`). */
  @media (max-width: 980px) {
    .pane-toolbar:not(.tabs-bar) {
      flex-wrap: wrap;
      row-gap: 4px;
    }
    .toolbar-actions {
      flex-wrap: wrap;
    }
  }
  .tb-btn-wrap {
    display: inline-flex;
  }
  .tb-btn-wrap .tb-btn:disabled {
    pointer-events: none;
  }
  .tb-btn.tb-select {
    display: inline-block;
    width: auto;
    min-width: 0;
    height: auto;
    cursor: pointer;
  }
  /* An exit or sleep armed from the menu: the button itself says so. */
  .toolbar-actions .tb-btn.finish-armed {
    border-color: var(--accent);
    background: color-mix(in srgb, var(--accent) 10%, var(--bg-secondary));
    color: var(--accent);
  }
  .finish-armed-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
  }
  .toolbar-more-label {
    padding: 4px 10px 2px;
    font-size: var(--font-size-xs);
    font-weight: 600;
    color: var(--text-muted);
    cursor: default;
  }
  .toolbar-more-note {
    max-width: 220px;
    margin: 2px 10px 4px 26px;
    font-size: var(--font-size-xs);
    line-height: 1.4;
    color: var(--text-muted);
  }
  /* A view option rather than an action: a track with the column set in use
     raised out of it, like a switch, instead of two outlined buttons. */
  .tb-segmented {
    display: inline-flex;
    align-items: center;
    gap: 2px;
    height: var(--tb-h);
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-tertiary);
  }
  .toolbar-actions .tb-segmented .tb-btn {
    height: calc(var(--tb-h) - 4px);
    min-height: 0;
    padding: 0 12px;
    border: none;
    border-radius: calc(var(--radius-sm) - 2px);
    background: transparent;
    box-shadow: none;
    color: var(--text-muted);
  }
  .toolbar-actions .tb-segmented .tb-btn:hover:not([aria-pressed="true"]) {
    background: transparent;
    color: var(--text-primary);
  }
  .toolbar-actions .tb-segmented .tb-btn[aria-pressed="true"] {
    background: var(--bg-secondary);
    color: var(--text-primary);
    box-shadow: var(--shadow-sm), 0 0 0 1px var(--border);
  }
  /* Dark surfaces get darker as they recede, so the track sinks to the input
     tone and the chosen half lifts to the hover tone. */
  :global([data-theme="dark"]) .tb-segmented {
    background: var(--bg-input);
  }
  :global([data-theme="dark"]) .toolbar-actions .tb-segmented .tb-btn[aria-pressed="true"] {
    background: var(--bg-hover);
  }
  .toolbar-more-chevron {
    margin-inline-start: 1px;
    opacity: 0.7;
    transition: transform var(--transition-fast);
  }
  .toolbar-more[open] .toolbar-more-chevron {
    transform: rotate(180deg);
  }
  .toolbar-more {
    position: relative;
  }
  .toolbar-more > summary {
    list-style: none;
  }
  .toolbar-more > summary::-webkit-details-marker {
    display: none;
  }
  .toolbar-more-menu {
    position: fixed;
    z-index: 9999;
    min-width: 160px;
    padding: 4px;
    background: var(--ctx-surface);
    border: 1px solid var(--ctx-border);
    border-radius: var(--radius-md);
    box-shadow: var(--ctx-shadow);
    display: flex;
    flex-direction: column;
    gap: 2px;
    animation: ctx-menu-in 0.12s ease-out;
  }
  .toolbar-more-menu button {
    text-align: left;
    font-size: var(--font-size-sm);
    padding: 6px 10px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-primary);
    cursor: pointer;
  }
  .toolbar-more-menu button:hover {
    background: var(--bg-hover);
  }
  /* Cancel All deletes partial data — colour it like the other destructive
     controls so it doesn't read as another harmless "all" command. */
  .toolbar-more-menu button.menu-danger {
    color: var(--danger);
  }
  .toolbar-more-menu button.menu-danger:hover {
    background: color-mix(in srgb, var(--danger) 14%, transparent);
  }
  .toolbar-more-sep {
    height: 1px;
    margin: 2px 4px;
    background: var(--ctx-border);
  }
  /* A setting rather than a command: its tick, drawn as the context menus
     draw theirs, from `aria-checked` so it cannot disagree with it. */
  .toolbar-more-menu button[role="menuitemcheckbox"],
  .toolbar-more-menu button[role="menuitemradio"] {
    position: relative;
    padding-left: 26px;
  }
  .toolbar-more-menu button[aria-checked="true"]::before {
    content: "\2713";
    position: absolute;
    left: 9px;
    top: 50%;
    transform: translateY(-50%);
    font-size: var(--font-size-xs);
  }
  /* Both panes window their tables behind spacer rows. Scroll anchoring would
     answer each spacer resize by nudging scrollTop, which moves the window
     again; a scrollbar drag turns that into a loop (see `.results-scroll` on
     the search page). */
  .pane-content {
    flex: 1;
    overflow: auto;
    min-height: 0;
    overflow-anchor: none;
    container-type: inline-size;
  }

  /* --- Bottom pane tabs --- */
  .pane-toolbar.tabs-bar {
    padding: 5px 8px 0;
    background: linear-gradient(
      to bottom,
      color-mix(in srgb, var(--bg-secondary) 96%, var(--bg-primary)),
      color-mix(in srgb, var(--bg-secondary) 82%, var(--bg-primary))
    );
  }
  .bottom-tabs {
    display: flex;
    align-items: stretch;
    gap: 4px;
    min-width: 0;
    overflow-x: auto;
    scrollbar-width: none;
  }
  .bottom-tabs::-webkit-scrollbar {
    display: none;
  }
  .tabs-collapse {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 3px;
    padding: 3px 7px;
  }
  /* Folded to its tab bar: the rows go, the tabs and their counts stay. */
  .uploads-pane.collapsed .pane-content {
    display: none;
  }
  .tabs-refresh {
    flex-shrink: 0;
    margin-inline-start: auto;
    margin-bottom: 3px;
  }
  .tab-btn {
    position: relative;
    display: inline-flex;
    align-items: center;
    font-size: var(--font-size-sm);
    font-family: inherit;
    min-height: 30px;
    padding: 6px 13px 7px;
    border: 1px solid transparent;
    border-bottom: none;
    border-radius: var(--radius-md) var(--radius-md) 0 0;
    background: transparent;
    color: var(--text-secondary);
    cursor: pointer;
    white-space: nowrap;
    transition:
      background-color var(--transition-normal) ease,
      border-color var(--transition-normal) ease,
      color var(--transition-normal) ease,
      box-shadow var(--transition-normal) ease;
  }
  .tab-btn:hover {
    background: color-mix(in srgb, var(--bg-hover) 80%, transparent);
    border-color: color-mix(in srgb, var(--border) 70%, transparent);
    color: var(--text-primary);
  }
  .tab-btn:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .tab-btn.active {
    background: linear-gradient(
      to bottom,
      color-mix(in srgb, var(--bg-secondary) 88%, var(--accent)),
      var(--bg-primary)
    );
    border-color: var(--border);
    border-bottom-color: var(--bg-primary);
    color: var(--text-primary);
    font-weight: 600;
    box-shadow: 0 -1px 0 color-mix(in srgb, var(--accent) 45%, transparent);
  }
  .tab-btn.active::before {
    content: '';
    position: absolute;
    top: 0;
    left: 8px;
    right: 8px;
    height: 2px;
    border-radius: 0 0 999px 999px;
    background: var(--accent);
    animation: tab-bar-in var(--transition-normal) ease-out;
  }
  /* Grows from the middle as the tab becomes active, as the Ember page's tab
     underline does. */
  @keyframes tab-bar-in {
    from { transform: scaleX(0); }
    to { transform: scaleX(1); }
  }
  .tab-btn.active::after {
    content: '';
    position: absolute;
    left: 0;
    right: 0;
    bottom: -1px;
    height: 1px;
    background: var(--bg-primary);
  }

  /* --- Splitter --- */
  .splitter-bar {
    position: relative;
    appearance: none;
    display: block;
    box-sizing: border-box;
    width: 100%;
    flex-shrink: 0;
    height: 6px;
    margin: 0;
    padding: 0;
    border: none;
    border-radius: 0;
    background: var(--border);
    cursor: row-resize;
    color: inherit;
    font: inherit;
    font-weight: inherit;
    transform: none;
    box-shadow: none;
    will-change: auto;
    transition: background var(--transition-fast);
  }
  .splitter-bar::after {
    content: '';
    position: absolute;
    left: 50%;
    top: 50%;
    width: 10px;
    height: 10px;
    transform: translate(-50%, -50%);
    background: var(--bg-secondary);
    border: 1px solid color-mix(in srgb, var(--border) 70%, var(--text-muted));
    border-radius: 2px;
    box-sizing: border-box;
    pointer-events: none;
    transition: border-color var(--transition-fast), background var(--transition-fast);
  }
  .splitter-bar:hover,
  .splitter-bar.dragging {
    background: var(--accent);
    color: inherit;
    transform: none;
  }
  .splitter-bar:hover::after,
  .splitter-bar.dragging::after {
    border-color: var(--accent);
    background: var(--bg-primary);
  }
  .splitter-bar:focus-visible {
    background: var(--accent);
    outline: 2px solid var(--accent);
    outline-offset: -1px;
    transform: none;
  }
  .splitter-bar:focus-visible::after {
    border-color: var(--accent);
  }
  .splitter-bar:active:not(:disabled) {
    transform: none;
  }

  /* --- Tables --- */
  /* `table-layout: fixed` only engages when the table has a definite width.
     This was `width: max-content`, an intrinsic keyword, which leaves the
     browser sizing the table from its contents — so column widths were decided
     by the longest cell in each column instead of by the `<colgroup>`, and the
     tables behaved as if the fixed layout here did nothing. Every upload with a
     long file name widened the name column and squeezed the rest, and the whole
     row of columns slid sideways each time such a transfer started or finished.
     Each table sets its own definite `width` inline from the summed column
     widths (see `getTableMinWidth`); this is the fallback for the shared rule. */
  .transfer-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--font-size-xs);
    table-layout: fixed;
  }
  .transfer-table th {
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--table-head-bg);
    padding: 3px 6px;
    font-size: var(--font-size-xs);
    font-weight: 600;
    text-align: left;
    color: var(--text-secondary);
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    user-select: none;
    overflow: hidden;
    padding-right: 16px;
  }
  .transfer-table th.sortable {
    cursor: pointer;
  }
  .transfer-table th.sortable:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }
  .transfer-table th.sortable:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  /* Pointing hand on hover (same as the fixed, non-draggable columns); the
     closed-hand cursor only appears while the header is actually pressed. */
  .transfer-table th.drag-enabled {
    cursor: pointer;
  }
  .transfer-table th.drag-enabled:active {
    cursor: grabbing;
  }
  .transfer-table th.resizing {
    color: var(--text-primary);
  }
  .transfer-table th.drop-before {
    box-shadow: inset 2px 0 0 var(--accent);
  }
  .transfer-table th.drop-after {
    box-shadow: inset -2px 0 0 var(--accent);
  }
  .header-content {
    display: block;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .col-resize-handle {
    position: absolute;
    top: 0;
    right: 0;
    width: 10px;
    height: 100%;
    border: none;
    padding: 0;
    margin: 0;
    background: transparent;
    cursor: col-resize;
  }
  .col-resize-handle::after {
    content: '';
    position: absolute;
    top: 2px;
    bottom: 2px;
    left: 50%;
    width: 1px;
    transform: translateX(-50%);
    background: transparent;
    transition: background var(--transition-fast) ease;
  }
  .transfer-table th:hover .col-resize-handle::after,
  .transfer-table th.resizing .col-resize-handle::after,
  .col-resize-handle:hover::after,
  .col-resize-handle:active::after {
    background: var(--accent);
  }
  .col-resize-handle:focus {
    outline: none;
  }
  .transfer-table td {
    padding: 2px 6px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    border-bottom: 1px solid var(--table-row-divider);
  }
  .transfer-table tbody tr:nth-child(even of :not(.source-child-row):not(.section-divider-row):not(.src-failed-summary):not(.dl-row):not(.vpad-row):not(.win-row)) {
    background: var(--table-row-alt);
  }
  /* Windowed rows change which child they are as the table scrolls, so they
     carry their stripe from their list index. */
  .transfer-table tbody tr.dl-row.row-alt,
  .transfer-table tbody tr.win-row.row-alt {
    background: var(--table-row-alt);
  }
  .transfer-table tbody tr.vpad-row,
  .transfer-table tbody tr.vpad-row:hover {
    background: transparent;
  }
  .transfer-table tbody tr.vpad-row td {
    padding: 0;
    border: 0;
    height: inherit;
  }
  .transfer-table tbody tr:hover {
    background: var(--bg-hover);
  }
  /* As specific as the stripe and hover rules above, and after them, so a
     selected row stays selected on a striped line and under the pointer. */
  .transfer-table tbody tr.dl-row.selected,
  .transfer-table tbody tr.dl-row.selected:hover {
    background: var(--table-row-selected);
  }
  /* The highlighted row is outlined, not filled: once any box is ticked the
     batch actions skip it, so it must not look ticked. */
  .transfer-table tbody tr.dl-row:focus {
    outline: none;
  }
  .transfer-table tbody tr.dl-row.focused {
    outline: 1px solid var(--accent);
    outline-offset: -1px;
  }
  .transfer-table tbody tr.dl-row.focused:focus-visible,
  .transfer-table tbody tr.ul-row:focus-visible,
  .transfer-table tbody tr.source-child-row:focus-visible,
  .transfer-table tbody tr.client-row:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .transfer-table tbody tr.ul-row:focus:not(:focus-visible),
  .transfer-table tbody tr.source-child-row:focus:not(:focus-visible),
  .transfer-table tbody tr.client-row:focus:not(:focus-visible) {
    outline: none;
  }
  /* The row a context menu is open for, when it is not part of the selection:
     marked as the Library marks it, without selecting (and so checking) it. */
  .transfer-table tbody tr.dl-row.ctx-target,
  .transfer-table tbody tr.dl-row.ctx-target:hover {
    background: color-mix(in srgb, var(--accent) 12%, transparent);
  }

  .col-dl-check {
    width: 32px;
    text-align: center;
    padding-left: 4px !important;
    padding-right: 0 !important;
  }
  .col-dl-check input[type="checkbox"] {
    margin: 0;
    cursor: pointer;
  }

  .name-cell {
    font-weight: 500;
    color: var(--text-primary);
  }
  /* Partial-file seeding indicator: an upload row whose file we're still
     downloading. Keeps the name elliptical while the pill stays pinned. */
  .name-cell .ul-name-text {
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .partial-seed-badge {
    display: inline-block;
    margin-left: 6px;
    padding: 0 6px;
    border-radius: var(--radius-pill);
    font-size: var(--font-size-2xs);
    font-weight: 600;
    line-height: 16px;
    white-space: nowrap;
    color: var(--accent);
    background: color-mix(in srgb, var(--accent) 16%, transparent);
    border: 1px solid color-mix(in srgb, var(--accent) 40%, transparent);
    vertical-align: middle;
  }
  .num-cell {
    text-align: right;
    color: var(--text-secondary);
    font-variant-numeric: tabular-nums;
  }
  /* A queued peer with no live connection still has a position, so the rank
     is shown either way and only dimmed — the tooltip says why. */
  .num-cell.rank-idle {
    opacity: 0.55;
  }
  /* Numeric columns render their values right-aligned (.num-cell), but the
     default header is flush-left, so the label drifted to the opposite edge
     of the column from its values. Right-align every numeric column header
     and drop its right padding to the cells' 6px inset so each label sits
     directly above its values. We align to the cells (rather than padding
     the cells out to the header's 16px) so the narrow size/speed columns
     keep their full content width and never truncate. Listed per table:
     downloads, uploads, queue, known clients, and download clients. */
  .transfer-table th.col-dl-size,
  .transfer-table th.col-dl-speed,
  .transfer-table th.col-dl-sources,
  .transfer-table th.col-dl-remain,
  .transfer-table th.col-ul-speed,
  .transfer-table th.col-ul-size,
  .transfer-table th.col-ul-total,
  .transfer-table th.col-ul-uptime,
  .transfer-table th.col-q-wait,
  .transfer-table th.col-q-rank,
  .transfer-table th.col-q-score,
  .transfer-table th.col-q-hist,
  .transfer-table th.col-k-up,
  .transfer-table th.col-k-down,
  .transfer-table th.col-k-score,
  .transfer-table th.col-c-speed,
  .transfer-table th.col-c-down,
  .transfer-table th.col-c-parts {
    text-align: right;
    padding-right: 6px;
  }
  .client-cell {
    color: var(--text-secondary);
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .sw-cell {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .date-cell {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
  }
  .cat-cell {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
  }
  .progress-cell {
    padding: 2px 6px;
    vertical-align: middle;
  }
  .bar-cell {
    padding: 4px 6px;
  }
  /* Both bar components carry `min-width: 100px` for the standalone contexts
     they're also used in. Inside a fixed-layout column that floor can't widen
     the column any more, so it would just overflow and get clipped at whatever
     width the user dragged the column to. Let them track the column instead. */
  .bar-cell :global(.parts-bar),
  .bar-cell :global(.progress-bar) {
    min-width: 0;
  }
  .no-bar {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
  }
  /* The row only hosts a shared `.empty-state compact`, which carries its own
     padding and type; the cell must not add a second layer of either. */
  .empty-row td.empty-cell {
    padding: 0 !important;
    white-space: normal;
    background: transparent;
  }
  .empty-row:hover td.empty-cell {
    background: transparent;
  }
  /* The cell spans the table's full scroll width, which outgrows the pane on
     a narrow window; pinned to the pane's visible width the message stays
     centred in view instead of running off the right edge. */
  .empty-row .empty-state {
    position: sticky;
    inset-inline-start: 0;
    width: 100cqi;
    box-sizing: border-box;
  }
  .selection-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 3px 8px;
    border-top: 1px solid var(--border);
    background: color-mix(in srgb, var(--bg-secondary) 80%, var(--bg-primary));
  }
  .selection-meta {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
    overflow: hidden;
    white-space: nowrap;
    text-overflow: ellipsis;
  }
  .selection-meta strong {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    color: var(--text-primary);
    font-weight: 600;
  }
  .selection-meta span {
    flex: none;
  }
  .selection-footer-idle {
    justify-content: center;
    padding: 2px 8px;
  }
  .selection-idle-hint {
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
  }
  .selection-actions {
    display: flex;
    gap: 4px;
    flex-wrap: wrap;
  }

  /* --- Status labels ---
   *
   * `.status-cell` keeps its default `table-cell` display so it stays
   * anchored to the column grid defined by `<colgroup>`. The earlier
   * rule used `display: flex` directly on `<td>`, which lifts the
   * cell out of the table layout — the Trust and Identification
   * cells then collapsed to their content width and visually drifted
   * out of their column headers, making the ident_state badge appear
   * under the Trust column. Stack multi-child variants (status +
   * failure-hint) by making text-style children `display: block` so
   * they flow vertically. `.rep-badge` keeps its `inline-block` to
   * preserve the pill shape — it's only ever a single-child cell. */
  .status-cell > .status-label,
  .status-cell > .failure-hint {
    display: block;
    margin-top: 1px;
  }
  .status-cell > .status-label:first-child,
  .status-cell > .failure-hint:first-child {
    margin-top: 0;
  }
  .status-label {
    font-size: var(--font-size-xs);
    font-weight: 500;
  }
  .status-label::before {
    content: '';
    display: inline-block;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    margin-right: 4px;
    background: currentColor;
    vertical-align: middle;
  }
  .st-active { color: var(--accent); }
  .st-verifying { color: var(--success); }
  .st-completing { color: var(--success); }
  .st-searching { color: var(--warning); }
  .st-queued { color: var(--text-muted); }
  .st-paused { color: var(--warning); }
  .st-stopped { color: var(--text-muted); }
  .st-completed { color: var(--success); }
  .st-failed { color: var(--danger); }
  .st-hashing { color: var(--text-secondary); }
  .st-insufficient { color: var(--danger); }
  .st-noneneeded { color: var(--text-muted); }
  /* SecIdent status badge colours used in Queued + Known Clients tabs.
     Verified is the only "good" state; Failed and BadGuy are red flags
     for credit accounting. Unknown is the default/no-handshake state. */
  .ident-verified { color: var(--success); }
  .ident-failed { color: var(--danger); }
  .ident-badguy { color: var(--danger); }
  .ident-needed { color: var(--warning); }
  .ident-unknown { color: var(--text-muted); }

  /* Reputation badge: mirrors the SecIdent label shape but uses the
     `labelForReputation` thresholds from `$lib/api/reputation`. A
     separate visual style (pill rather than dot-prefixed text) keeps
     it distinguishable at a glance from the Identification column so
     users don't conflate "verified SecIdent" with "trusted by the
     reputation tracker" — they measure different things. */
  .rep-badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: var(--radius-pill);
    font-size: var(--font-size-2xs);
    font-weight: 600;
    line-height: 1.3;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .rep-badge-trusted {
    color: var(--success);
    background: color-mix(in srgb, var(--success) 14%, transparent);
    border-color: color-mix(in srgb, var(--success) 34%, transparent);
  }
  .rep-badge-neutral {
    color: var(--text-muted);
    background: color-mix(in srgb, var(--text-muted) 10%, transparent);
    border-color: color-mix(in srgb, var(--text-muted) 22%, transparent);
  }
  .rep-badge-suspect {
    color: var(--warning);
    background: color-mix(in srgb, var(--warning) 14%, transparent);
    border-color: color-mix(in srgb, var(--warning) 34%, transparent);
  }
  .rep-badge-banned {
    color: var(--danger);
    background: color-mix(in srgb, var(--danger) 14%, transparent);
    border-color: color-mix(in srgb, var(--danger) 34%, transparent);
  }
  .rep-badge-unknown {
    color: var(--text-muted);
    background: transparent;
    border-color: var(--border);
  }
  /* Monospace cell — used for raw user-hash columns where alignment
     across rows matters more than narrow rendering. */
  .mono { font-family: var(--font-mono); font-size: var(--font-size-xs); }
  .failure-hint {
    font-size: var(--font-size-2xs);
    color: var(--danger);
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 120px;
  }

  /* --- Priority badges --- */
  .prio-cell { text-align: center; }
  .prio-badge {
    font-size: var(--font-size-xs);
    font-weight: 500;
    padding: 0;
    border-radius: 0;
  }
  /* Same colors as the Library's priority column, so a priority reads the
     same on both pages. */
  .prio-release { color: var(--danger); font-weight: 600; }
  .prio-high { color: var(--warning); }
  .prio-normal { color: var(--text-secondary); }
  .prio-low { color: var(--priority-low); }
  .prio-verylow { color: var(--priority-verylow); }
  .prio-auto { color: var(--priority-auto); }

  /* --- Section divider --- */
  .section-divider-row td {
    background: var(--bg-secondary);
    font-size: var(--font-size-2xs);
    font-weight: 600;
    color: var(--text-muted);
    padding: 2px 6px !important;
    border-top: 1px solid var(--border);
    border-bottom: 1px solid var(--border);
    letter-spacing: 0.03em;
  }
  .divider-toggle {
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 0;
    border: none;
    border-radius: var(--radius-sm);
    background: none;
    font: inherit;
    font-size: var(--font-size-2xs);
    font-weight: 600;
    color: var(--text-muted);
    letter-spacing: 0.03em;
    text-transform: uppercase;
  }
  .divider-toggle:hover {
    background: none;
    color: var(--text-secondary);
  }
  .divider-toggle:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .divider-chevron {
    font-size: 8px;
    display: inline-block;
    /* Rotate a single caret instead of swapping ▶/▼ glyphs so the
       collapse/expand reads as one continuous motion. Expanded = pointing
       down (90deg); collapsed = pointing right (0deg). */
    transform: rotate(90deg);
    transition: transform var(--transition-normal) ease;
  }
  .divider-chevron.collapsed {
    transform: rotate(0deg);
  }

  .completed-row { opacity: 1; }
  .searching-label {
    font-size: var(--font-size-xs);
    color: var(--warning);
    font-style: italic;
    animation: pulse 1.5s ease-in-out infinite;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .search-detail {
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
    font-style: normal;
    animation: none;
  }
  @keyframes pulse {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.5; }
  }
  @media (prefers-reduced-motion: reduce) {
    .searching-label {
      animation: none;
    }
  }

  /* --- Page header actions --- */
  .header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .paste-link-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--font-size-sm);
    padding: 5px 12px;
  }
  .paste-link-icon {
    display: inline-flex;
    align-items: center;
    color: currentColor;
  }
  .paste-link-icon :global(svg) {
    width: 13px;
    height: 13px;
  }

  /* --- Error banner --- */

  /* Context menu styling is shared app-wide — see `.ctx-menu` in app.css. */

  /* --- Expanded source rows (compact, eMule-like) --- */
  .dl-row.expanded {
    background: color-mix(in srgb, var(--accent) 7%, transparent);
  }
  .dl-row {
    cursor: default;
  }
  /* Suppress text selection on interactive transfer rows. Double-click
     toggles the source-detail panel, and single-click toggles selection
     — both gestures kept triggering native text-range highlighting on
     the file-name / peer-name cells, which flashed a jarring blue
     selection and prevented subsequent double-clicks in some browsers
     from registering cleanly. `user-select: none` on the rows (and on
     the source detail rows / upload / client rows that share the
     same double-click-to-expand UX) makes the rows behave like
     first-class controls. If a cell needs to be copyable (a future
     text-copy cell), override this locally with `user-select: text`. */
  .dl-row,
  .ul-row,
  .source-child-row,
  .client-row {
    user-select: none;
    -webkit-user-select: none;
  }

  /* --- Known Clients sub-toolbar (search + stats) --- */
  /*
    Sits between the bottom-pane tabs and the table itself, matching
    the muted background of the main pane toolbar so it reads as part
    of the chrome. Kept outside `.transfer-table` because the table
    already participates in the resizable column / drag / scroll
    machinery — adding rows above it there would interfere with the
    `<colgroup>` widths.
  */
  .known-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    padding: 6px 10px;
    background: color-mix(in srgb, var(--bg-secondary) 90%, var(--bg-primary));
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
    position: sticky;
    top: 0;
    z-index: 1;
  }
  .pill-search {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 8px;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    flex: 1 1 240px;
    max-width: 360px;
    transition: border-color var(--transition-fast);
  }
  .pill-search:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo);
  }
  .pill-search svg {
    width: 14px;
    height: 14px;
    color: var(--text-muted);
    flex-shrink: 0;
  }
  .pill-search input {
    flex: 1;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--font-size-sm);
    padding: 2px 0;
    outline: none;
    box-shadow: none;
    min-width: 0;
  }
  .pill-search input::placeholder {
    color: var(--text-muted);
  }
  .pill-search-clear {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    cursor: pointer;
    padding: 0;
    border-radius: var(--radius-sm);
    line-height: 1;
    transition: color var(--transition-fast), background var(--transition-fast);
  }
  .pill-search-clear:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }
  .known-stats {
    display: inline-flex;
    align-items: center;
    gap: 14px;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    flex-wrap: wrap;
  }
  .known-stat {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    white-space: nowrap;
  }
  .known-stat strong {
    color: var(--text-primary);
    font-weight: 600;
  }
  .known-stat-friends strong {
    color: var(--accent);
  }
  .known-stat-match strong {
    color: var(--warning);
  }

  /* --- Known Clients hash cell (friend marker + click-to-copy) --- */
  .known-hash-cell {
    padding: 0 !important;
  }
  .known-hash-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    height: 100%;
    min-width: 0;
    padding: 3px 6px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    text-align: left;
    cursor: pointer;
    font-family: inherit;
    font-size: inherit;
    transition: background var(--transition-fast), color var(--transition-fast);
  }
  .known-hash-btn:hover,
  .known-hash-btn:focus-visible {
    background: color-mix(in srgb, var(--accent) 10%, transparent);
    color: var(--accent);
    outline: none;
  }
  .known-hash-btn.copied {
    background: color-mix(in srgb, var(--success) 14%, transparent);
    color: var(--success);
  }
  .known-friend-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--accent);
    flex-shrink: 0;
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 25%, transparent);
  }
  .known-hash-nick {
    font-family: var(--font-sans, inherit);
    font-weight: 600;
    color: var(--text-primary);
    margin-right: 2px;
  }
  .known-hash-hex {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    font-variant-numeric: tabular-nums;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .known-hash-btn:hover .known-hash-hex,
  .known-hash-btn:focus-visible .known-hash-hex {
    color: var(--accent);
  }
  .known-hash-copied {
    margin-left: auto;
    font-family: var(--font-sans, inherit);
    font-size: var(--font-size-2xs);
    font-weight: 600;
    color: var(--success);
    text-transform: uppercase;
    letter-spacing: 0.4px;
  }

  /* Subtle row tint for friends so the eye lands on them while
     scanning a long ledger. Avoids a colored background for the
     whole row (which fights with the column hover) by tinting
     only the leading cells. */
  .client-row-friend > .flag-cell,
  .client-row-friend > .known-hash-cell {
    background: color-mix(in srgb, var(--accent) 6%, transparent);
  }
  .source-child-row td {
    padding: 3px 6px 3px 0 !important;
    border-bottom: 1px solid color-mix(in srgb, var(--border) 35%, transparent);
    border-left: 2px solid var(--accent);
    background: color-mix(in srgb, var(--bg-secondary) 65%, var(--bg-primary));
  }
  /* Drawer rows drop in from just under the download row as the drawer opens
     and lift back out on close. Rows that arrive while it is open (a new
     source, a re-render) just appear. Only one drawer is ever open, so the
     row's following drawer rows are exactly that drawer's. */
  .dl-row.drawer-opening ~ .source-child-row {
    animation: source-drawer-in 140ms ease-out;
  }
  .dl-row.drawer-closing ~ .source-child-row {
    animation: source-drawer-out 110ms ease-in forwards;
  }
  @keyframes source-drawer-in {
    from { opacity: 0.2; transform: translateY(-3px); }
    to { opacity: 1; transform: none; }
  }
  @keyframes source-drawer-out {
    from { opacity: 1; transform: none; }
    to { opacity: 0.2; transform: translateY(-3px); }
  }
  @media (prefers-reduced-motion: reduce) {
    .dl-row.drawer-opening ~ .source-child-row,
    .dl-row.drawer-closing ~ .source-child-row {
      animation: none;
    }
  }
  .source-child-row:last-of-type td {
    border-bottom: 1px solid var(--border);
  }
  .source-child-cell {
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .source-indent {
    padding-left: 20px;
  }
  .source-parts {
    display: flex;
    align-items: center;
    gap: 10px;
    padding-left: 20px;
  }
  .source-parts-map {
    flex: 0 1 420px;
    min-width: 100px;
  }
  .source-fields {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding-left: 20px;
  }
  .source-status-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex-shrink: 0;
    background: var(--text-muted);
  }
  .src-dot-connecting { background: var(--warning); box-shadow: 0 0 3px var(--warning); }
  .src-dot-wait_callback { background: var(--warning); box-shadow: 0 0 3px color-mix(in srgb, var(--warning) 45%, transparent); }
  /* Friend connect-back is a healthy wait on a peer we trust, so it reads as
     accent rather than the warning colour the eD2K/KAD callbacks use. */
  .src-dot-friend_connect { background: var(--accent); box-shadow: 0 0 3px color-mix(in srgb, var(--accent) 45%, transparent); }
  /* A dead end the user can act on, so it reads as a warning rather than the
     muted grey of states that simply aren't ready yet. Not danger: nothing
     failed, and the source recovers on its own once reachability changes. */
  .src-dot-unreachable { background: var(--warning); box-shadow: 0 0 3px color-mix(in srgb, var(--warning) 45%, transparent); }
  .src-dot-queued { background: var(--warning); box-shadow: 0 0 3px color-mix(in srgb, var(--warning) 45%, transparent); }
  .src-dot-waiting_for_slot,
  .src-dot-stalled { background: var(--warning); box-shadow: 0 0 3px color-mix(in srgb, var(--warning) 45%, transparent); }
  .src-dot-queue_full { background: var(--text-muted); }
  .src-dot-no_needed_parts,
  .src-dot-parts_busy { background: var(--text-muted); }
  .src-dot-transferring { background: var(--accent); box-shadow: 0 0 4px color-mix(in srgb, var(--accent) 60%, transparent); }
  .src-dot-completed { background: var(--success); box-shadow: 0 0 3px color-mix(in srgb, var(--success) 50%, transparent); }
  .src-dot-failed { background: var(--danger); }
  .source-flag {
    line-height: 1;
    width: 18px;
    text-align: center;
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .flag-img {
    width: 16px;
    height: 16px;
    border-radius: 50%;
    object-fit: cover;
    vertical-align: middle;
  }
  /* Which network found this source. Reuses the network hues the Library's
     published-to badges already use, so "KAD" means the same thing and looks
     the same in both places — but the network is always spelled out too, never
     carried by colour alone (WCAG "use of color"). Fixed width so the labels
     line up into a scannable column down the drawer. */
  .source-origin {
    flex-shrink: 0;
    min-width: 52px;
    text-align: center;
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 0.03em;
    text-transform: uppercase;
    line-height: 1.5;
    padding: 1px 5px;
    border-radius: var(--radius-pill);
    border: 1px solid transparent;
  }
  .src-origin-server {
    color: var(--ed2k-color);
    background: color-mix(in srgb, var(--ed2k-color) 14%, transparent);
    border-color: color-mix(in srgb, var(--ed2k-color) 30%, transparent);
  }
  .src-origin-kad {
    color: var(--kad-color);
    background: color-mix(in srgb, var(--kad-color) 14%, transparent);
    border-color: color-mix(in srgb, var(--kad-color) 30%, transparent);
  }
  .src-origin-ember {
    color: var(--ember-color);
    background: color-mix(in srgb, var(--ember-color) 14%, transparent);
    border-color: color-mix(in srgb, var(--ember-color) 30%, transparent);
  }
  .src-origin-exchange {
    color: var(--text-secondary);
    background: color-mix(in srgb, var(--text-secondary) 12%, transparent);
    border-color: color-mix(in srgb, var(--text-secondary) 26%, transparent);
  }
  /* Deliberately flat: an unknown origin is a fact about our records, not a
     network, so it must not look like one more category. */
  .src-origin-unknown {
    color: var(--text-disabled);
  }
  .source-client {
    color: var(--text-primary);
    font-weight: 600;
    font-size: var(--font-size-xs);
    max-width: 200px;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  /* In the Download Clients table the chip sits in a real cell, so it keeps its
     natural width instead of the drawer's alignment minimum. */
  .origin-cell .source-origin {
    min-width: 0;
  }
  /* The peer's self-reported software, beside but distinct from its nickname:
     lighter weight so the name still leads the row. */
  .source-software {
    color: var(--text-muted);
    font-size: var(--font-size-2xs);
    max-width: 150px;
    overflow: hidden;
    text-overflow: ellipsis;
    flex-shrink: 0;
  }
  .source-sep {
    width: 1px;
    height: 12px;
    background: var(--border);
    flex-shrink: 0;
  }
  /* The peer said in its Hello that others may view its shared files. Blue
     whatever the theme's accent, as eMule-family users know it. */
  .source-browse-badge {
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 13px;
    height: 13px;
    border-radius: 3px;
    background: #2f7fe0;
    color: #fff;
    font-size: 9px;
    font-weight: 800;
    line-height: 1;
    cursor: default;
  }
  .ctx-item-browse {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .peer-cell-wrap {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    max-width: 100%;
    min-width: 0;
  }
  .peer-cell-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .ctx-note {
    display: block;
    max-width: 260px;
    padding: 0 9px 6px;
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
    line-height: 1.35;
  }
  .source-child-row.source-ctx-target td {
    background: color-mix(in srgb, var(--accent) 10%, var(--bg-secondary));
  }
  .source-addr {
    color: var(--text-muted);
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs);
    letter-spacing: -0.2px;
  }
  .source-state {
    font-weight: 600;
    font-size: var(--font-size-2xs);
    padding: 1px 7px;
    border-radius: var(--radius-sm);
    line-height: 1.4;
  }
  .source-tag {
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
    background: color-mix(in srgb, var(--bg-hover) 60%, var(--bg-secondary));
    border: 1px solid color-mix(in srgb, var(--border) 50%, transparent);
    border-radius: var(--radius-sm);
    padding: 1px 6px;
    font-variant-numeric: tabular-nums;
    line-height: 1.4;
  }
  .source-tag-accent {
    color: var(--accent);
    border-color: color-mix(in srgb, var(--accent) 30%, var(--border));
    background: color-mix(in srgb, var(--accent) 8%, transparent);
  }
  .source-inline-btn {
    margin-left: 8px;
    font-size: var(--font-size-xs);
    padding: 2px 8px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-primary);
    color: var(--text-primary);
    cursor: pointer;
  }
  .source-inline-btn:hover {
    background: var(--bg-hover);
  }
  .src-st-connecting {
    color: var(--warning);
    background: color-mix(in srgb, var(--warning) 10%, transparent);
  }
  .src-st-wait_callback {
    color: var(--warning);
    background: color-mix(in srgb, var(--warning) 12%, transparent);
  }
  .src-st-friend_connect {
    color: var(--accent);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
  }
  .src-st-unreachable {
    color: var(--warning);
    background: color-mix(in srgb, var(--warning) 12%, transparent);
  }
  .src-st-queued,
  .src-st-waiting_for_slot,
  .src-st-stalled {
    color: var(--warning);
    background: color-mix(in srgb, var(--warning) 12%, transparent);
  }
  .src-st-queue_full,
  .src-st-no_needed_parts,
  .src-st-parts_busy {
    color: var(--text-muted);
    background: color-mix(in srgb, var(--text-muted) 8%, transparent);
  }
  .src-st-transferring {
    color: var(--accent);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
  }
  .src-st-completed {
    color: var(--success);
    background: color-mix(in srgb, var(--success) 10%, transparent);
  }
  .src-st-failed {
    color: var(--danger);
    background: color-mix(in srgb, var(--danger) 10%, transparent);
  }
  .source-failed-note {
    font-style: italic;
    color: var(--text-muted);
    font-size: var(--font-size-2xs);
  }
  .flag-cell {
    text-align: center;
    font-size: var(--font-size-md);
    line-height: 1;
    padding: 2px 0 !important;
    white-space: nowrap;
  }
  .source-summary-row td {
    background: color-mix(in srgb, var(--bg-secondary) 85%, var(--bg-primary)) !important;
  }
  .source-summary {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding-left: 20px;
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
  }
  .source-summary strong {
    color: var(--text-secondary);
    font-weight: 700;
  }
  .ss-chip {
    font-size: var(--font-size-2xs);
    padding: 0 5px;
    border-radius: var(--radius-sm);
    font-variant-numeric: tabular-nums;
  }
  .ss-xfer { color: var(--accent); background: color-mix(in srgb, var(--accent) 10%, transparent); }
  .ss-queued { color: var(--warning); background: color-mix(in srgb, var(--warning) 10%, transparent); }
  .ss-connect { color: var(--warning); background: color-mix(in srgb, var(--warning) 10%, transparent); }
  .ss-wait-callback { color: var(--warning); background: color-mix(in srgb, var(--warning) 12%, transparent); }
  .ss-friend-connect { color: var(--accent); background: color-mix(in srgb, var(--accent) 12%, transparent); }
  .ss-unreachable { color: var(--warning); background: color-mix(in srgb, var(--warning) 12%, transparent); }
  .ss-other { color: var(--text-muted); background: color-mix(in srgb, var(--text-muted) 8%, transparent); }
  .ss-failed { color: var(--danger); background: color-mix(in srgb, var(--danger) 8%, transparent); }
</style>
