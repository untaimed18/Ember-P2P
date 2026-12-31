<script lang="ts">
  import {
    deleteSharedFile,
    deleteSharedFiles,
    removeSharedFolder,
    getSharedFilesIfChanged,
    getSharedFolders,
    getUnapprovedSharedFolders,
    reapproveSharedFolder,
    reapproveSharedFolders,
    getUnsharedDownloadsFolder,
    shareDownloadsFolder,
    getOnlineOnlyCount,
    getCloudFilesToAskAbout,
    getSharingHeldBack,
    resumeNormalSharing,
    reloadSharedFiles,
    getScanStatus,
    getHashingPaused,
    getLibraryScanTruncated,
    stopHashing,
    previewStopHashing,
    hashTopUpStatus,
    stopHashTopUp,
    resumeHashing,
    setFilePriority,
    unshareFile,
    unshareFolder,
    undoUnshareFolder,
    shareFolderWhole,
    getPartlySharedFolders,
    openSharedFile as openSharedFileCommand,
    openSharedFolder as openSharedFolderCommand,
    batchSetPriority,
    batchUnshare,
    shareLibraryFiles,
    setFilesFriendsOnly,
    republishFile,
    scanMissingFiles,
    removeMissingFiles,
    getFolderPriorities,
    setFolderPriority,
    getFileMediaMetadata,
    moveFilesToCategory,
    getFileCategories,
    applyCategorySharing,
    renameLibraryFile,
    tagLibraryFiles,
    restoreLibraryFileNames,
    hasEmberTag,
    openLibraryFolder,
    type ReapproveReport,
    type SharedFolderPick,
    type TagReport,
  } from '$lib/api/sharing';
  import { BUILTIN_DOWNLOAD_CATEGORIES, UNCATEGORIZED_FILTER, downloadCategoryLabel, inCategoryFilter } from '$lib/downloadCategories';
  import {
    addUserCategory,
    isCategoryTaken,
    removeUserCategory,
    setCategoryFolder,
    setCategorySharing,
  } from '$lib/categorySettings';
  import CategoriesDialog from '$lib/components/CategoriesDialog.svelte';
  import {
    categoriesWithFolder,
    categoryDestinationLabel,
    categorySubdir,
    downloadsSubdirOf,
    finishedFolders,
    sameCategorySubdir,
  } from '$lib/categoryFolders';
  import { getFileComments, setFileComment, type FileCommentInfo } from '$lib/api/comments';
  import { getStatistics, type TransferStats } from '$lib/api/statistics';
  import {
    formatEd2kLink,
    formatEd2kLinks,
    buildEd2kLink,
    getLibraryWebSources,
    setLibraryWebSources,
  } from '$lib/api/search';
  import { startRelatedSearch } from '$lib/relatedSearch';
  import { pickAndLoadCollection, createCollectionWithDialog, downloadCollectionFiles, type Collection, type CollectionFile } from '$lib/api/collections';
  import { collectionFolders } from '$lib/collectionFolders';
  import {
    incomingCollection,
    markIncomingCollectionPresented,
  } from '$lib/stores/collection';
  import { toastsFor } from '$lib/stores/toast';
  const { addActionToast, toast: toastInfo, toastSuccess, toastError, toastWarning } = toastsFor('library');
  import { networkStats, relatedSearchSupported, serverStatus } from '$lib/stores/network';
  import { unpublishedText } from '$lib/publishState';
  import {
    formatSize,
    formatNumber,
    formatDateTime,
    formatClockTime,
    compareFileNames,
    copyToClipboard as writeClipboard,
  } from '$lib/utils';
  import type { FileInfo, MediaMetadata } from '$lib/types';
  import { onMount, tick, untrack } from 'svelte';
  import { fade, fly, scale, slide } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';

  import { listen } from '@tauri-apps/api/event';
  import { invoke } from '@tauri-apps/api/core';
  import LibraryVirtualTable from '$lib/components/LibraryVirtualTable.svelte';
  import LibraryMediaPlayer from '$lib/components/LibraryMediaPlayer.svelte';
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import FileTypeIcon from '$lib/components/FileTypeIcon.svelte';
  import ToggleSwitch from '$lib/components/ToggleSwitch.svelte';
  import ShareFolderBrowser from '$lib/components/ShareFolderBrowser.svelte';
  import IconX from '$lib/components/IconX.svelte';
  import DialogIcon from '$lib/components/DialogIcon.svelte';
  import DialogCardTitle from '$lib/components/DialogCardTitle.svelte';
  import {
    FILE_TYPE_FILTERS,
    extensionFromPath,
    fileTypeFilterLabel,
    fileTypeKey,
    type FileTypeFilter,
  } from '$lib/fileTypes';
  import {
    ancestorFolderPaths,
    buildLibraryFolderTree,
    flattenLibraryFolderTree,
    shownFolderPath,
  } from '$lib/libraryFolderTree';
  import { compareAllTime } from '$lib/libraryStats';
  import * as m from '$lib/paraglide/messages';
  import { addedManyText } from '$lib/alreadyQueued';
  import { codedErrorOf, getLocale, translateError } from '$lib/i18n';
  import { beforeNavigate, goto } from '$app/navigation';
  import { navigatingForDeepLink } from '$lib/deepLinkNavigation';
  import { canShare, isShareChosen } from '$lib/libraryShare';
  import { plural } from '$lib/plural';
  import { ratingName } from '$lib/ratings';
  import { openChatFilesFolder } from '$lib/api/friends';
  import { openChannelFilesFolder } from '$lib/api/channels';
  import { openFeedFilesFolder } from '$lib/api/feeds';
  import { isServer } from '$lib/runtime';
  import { holdReload } from '$lib/runtime/reloading';
  import { saveToThisComputer } from '$lib/runtime/web/files';
  import { binIsRecycleBin } from '$lib/platform';
  import { inertBackground, inertDuringOutro, menuKeydown, trapTabKey } from '$lib/a11y';
  import { ctxMenuPosition, ctxSubmenuPlacement, resolveSubmenuPlacement } from '$lib/actions/ctxMenu';
  import { hoverSubmenus } from '$lib/hoverSubmenus';
  import { appSettings, setAppSettings } from '$lib/stores/settings';
  import { openWebService, patchSettings } from '$lib/api/settings';
  import { serviceAvailableFor } from '$lib/webServices';
  import { BP_SM, MQ_MAX_LG } from '$lib/layoutBreakpoints';
  import { createMaxWaitDebounce } from '$lib/debounce';
  import { createSortMemo, sortWithMemo } from '$lib/sortMemo';
  import { foldForSearch } from '$lib/dockSearch';
  import { isShortcutLetter } from '$lib/shortcutKey';
  import {
    applySharedFileStats,
    isUploadCounterPhase,
    type SharedFileStats,
  } from '$lib/sharedFileStats';

  // All three are replace-only — never mutated in place — so `$state.raw`
  // avoids building a deep proxy with a signal per property. That matters here:
  // the backend scan cap is 100,000 files, and the filter/sort chain reads
  // several fields per row on every pass. If you ever need an in-place edit,
  // switch back to `$state` rather than mutating these.
  let folders: string[] = $state.raw([]);
  /** Shares present on disk that Ember will not upload from until re-approved. */
  let unapprovedFolders: string[] = $state.raw([]);
  /** Shared folders limited to some of their files, which "Share whole folder"
   *  is for. One that never offered the rest lists nothing as not shared. */
  let partlySharedFolders: string[] = $state.raw([]);
  let folderPriorities: Record<string, string> = $state.raw({});
  /** A library row plus the three keys the filter chain would otherwise derive
   *  from it on every pass.
   *
   *  `matchName`, `matchType` and `matchPath` are pure functions of fields that
   *  never change without a whole new `files` array arriving, but the filter
   *  re-ran on every keystroke and every filter toggle — allocating a
   *  lowercased name, a separator-rewritten lowercased path, and re-walking six
   *  extension sets, once per row per pass. Deriving them where the array is
   *  assigned makes those passes read instead of allocate. */
  type LibraryRow = FileInfo & {
    matchName: string;
    matchType: TypeFilter | '';
    matchPath: string;
  };
  let files: LibraryRow[] = $state.raw([]);
  /** `files` as of the last full load. Upload counters patch `files` about
   *  once a second while anything uploads, and what is built from paths,
   *  sizes and hashes alone — the folder tree, duplicate detection — has no
   *  use for them, so it reads this and is not rebuilt on every tick. */
  let treeFiles: LibraryRow[] = $state.raw([]);
  let aggregateStats = $state<TransferStats | null>(null);
  let scanning = $state(false);
  /** Hashing may still be running though nothing on the page says so: one
   *  folder pass reported done while another may still be going, or the
   *  scan-status poll gave up after repeated failures. Rows waiting for a hash
   *  are not called unreadable until a poll says no pass is in flight. */
  let hashingUnconfirmed = $state(false);
  /** `[done, total]` while the background digest pass is running. Not part of
   *  `scanning`: every file it touches is already shared and searchable, so the
   *  Library is complete whether or not this is going. It is shown only so that
   *  busy drives have a visible explanation. */
  let hashTopUp = $state<[number, number] | null>(null);
  let scanTruncated = $state(false);
  /** Where finished downloads go, while that is not shared though it should be. */
  let unsharedDownloads: string | null = $state(null);
  let sharingDownloads = $state(false);
  let onlineOnlyCount = $state(0);
  /** Files synced by OneDrive or its like, waiting for the user's word. */
  let cloudFilesToAsk = $state(0);
  let answeringCloud = $state(false);
  let sharingHeldBack = $state(false);
  let resumingSharing = $state(false);
  let error: string | null = $state(null);
  // Tracks the message last shown by a failed `refresh()` so we can clear
  // the banner on the next successful load without clobbering an unrelated
  // error set by a user-initiated action.
  let lastLoadError: string | null = null;
  let confirmOpen = $state(false);
  let confirmTitle = $state('');
  let confirmMessage = $state('');
  let confirmLabel = $state<string | undefined>(undefined);
  let confirmDanger = $state(true);
  let confirmResolver: ((confirmed: boolean) => void) | null = null;

  function askConfirm(
    message: string,
    title: string,
    opts: { confirmLabel?: string; danger?: boolean } = {},
  ): Promise<boolean> {
    confirmResolver?.(false);
    confirmMessage = message;
    confirmTitle = title;
    confirmLabel = opts.confirmLabel;
    confirmDanger = opts.danger ?? true;
    confirmOpen = true;
    return new Promise<boolean>((resolve) => {
      confirmResolver = resolve;
    });
  }

  function settleConfirm(confirmed: boolean) {
    const resolve = confirmResolver;
    confirmResolver = null;
    confirmOpen = false;
    resolve?.(confirmed);
  }
  let selectedPath: string | null = $state(null);
  // Bound to the virtualized file table; used by arrow-key navigation
  // to scroll the new selection into view (the row may not exist in
  // the DOM yet because the table is virtualized).
  let libraryTableRef: { scrollRowIntoView: (i: number) => void; focusGrid: () => void; scrollToTop: () => void; openColumnMenu: (e: MouseEvent) => void } | undefined = $state(undefined);
  let filterFolder: string | null = $state(null);
  let expandedFolders: Set<string> = $state(new Set());
  /** `upgrading` is how many files in this pass are a one-time index top-up
   *  rather than newly discovered ones — see `HashProgressEmitter` in
   *  `commands/sharing.rs`. Shown differently because it is a different thing:
   *  the files stay shared and servable throughout, and it never runs again. */
  let hashProgress: { current: number; total: number; file_name: string; upgrading: number } | null = $state(null);
  let stoppedByUser = $state(false);
  /** Bumped whenever an action or event decides `stoppedByUser`, so the
   *  mount-time `getHashingPaused` answer cannot undo a Resume made first. */
  let hashingStateEpoch = 0;
  /** Where each path sits in `treeFiles`, and so in `files`: upload counters
   *  replace rows in place without moving any, so this is not rebuilt for them. */
  let rowIndexByPath = $derived.by(() => {
    const map = new Map<string, number>();
    for (let i = 0; i < treeFiles.length; i++) map.set(treeFiles[i].path, i);
    return map;
  });
  let fileByPath = $derived.by(() => {
    const index = rowIndexByPath;
    const rows = files;
    return {
      get(path: string): LibraryRow | undefined {
        const i = index.get(path);
        if (i === undefined) return undefined;
        const row = rows[i];
        return row?.path === path ? row : rows.find((f) => f.path === path);
      },
      has: (path: string) => index.has(path),
    };
  });
  let selectedFile = $derived(selectedPath ? (fileByPath.get(selectedPath) ?? null) : null);
  let selectedHash = $derived.by(() => selectedFile?.hash || null);
  let selectedMedia: MediaMetadata | null = $state(null);
  /** In-app play requests: bump `mediaPlayId` with the target path. */
  let mediaPlayId = $state(0);
  let mediaPlayPath: string | null = $state(null);
  // A play request belongs to the selection it was issued for. The player is
  // wrapped in `{#key selectedPath}`, so every selection change remounts it with
  // no memory of having already consumed this id — leaving the request set would
  // restart the file from 0:00 the next time it is merely selected.
  $effect(() => {
    const path = selectedPath;
    untrack(() => {
      if (mediaPlayPath !== null && mediaPlayPath !== path) mediaPlayPath = null;
    });
  });
  /** Bumped to pause the in-app player (e.g. before Open Externally). */
  let playerStopToken = $state(0);

  // From `treeFiles`: the collection picker needs names, sizes and hashes only.
  let hashedLibraryFiles = $derived.by(() => treeFiles.filter((f) => !!f.hash));
  /** The collection picker selects by hash, so its total counts hashes too. */
  let hashedUniqueCount = $derived(new Set(hashedLibraryFiles.map((f) => f.hash)).size);

  // --- Collections ---
  let collectionsOpen = $state(false);
  let loadedCollection: Collection | null = $state(null);
  let collectionLoading = $state(false);
  let downloadingCollection = $state(false);
  let createCollectionOpen = $state(false);
  let createCollectionOverlay: HTMLDivElement | undefined = $state(undefined);
  let createCollectionModal: HTMLDivElement | undefined = $state(undefined);
  let createCollectionReturnFocus: HTMLElement | null = null;
  $effect(() => {
    if (!createCollectionOpen || !createCollectionOverlay) return;
    return inertBackground(createCollectionOverlay);
  });
  /** Where the last press on a dialog backdrop began. A click that ends on
   *  the backdrop closes the dialog only if it began there too: a selection
   *  dragged out of a text field must not close it and lose what was typed. */
  let overlayPressTarget: EventTarget | null = null;

  // --- Rename file ---
  let renameDialog = $state({
    open: false,
    path: '',
    oldName: '',
    value: '',
    error: null as string | null,
    busy: false,
  });
  let renameOverlayEl: HTMLDivElement | undefined = $state(undefined);
  let renameModalEl: HTMLDivElement | undefined = $state(undefined);
  let renameInputEl: HTMLInputElement | undefined = $state(undefined);
  let renameReturnFocus: HTMLElement | null = null;
  $effect(() => {
    if (!renameDialog.open || !renameOverlayEl) return;
    return inertBackground(renameOverlayEl);
  });

  function openRename(f: FileInfo) {
    // The backend refuses a file that is still being hashed; say so up front.
    if (!f.hash) {
      toastWarning(m.library_rename_not_hashed());
      return;
    }
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    renameReturnFocus = active instanceof HTMLElement && active !== document.body ? active : null;
    renameDialog = { open: true, path: f.path, oldName: f.name, value: f.name, error: null, busy: false };
    requestAnimationFrame(() => {
      const input = renameInputEl;
      if (!input) return;
      input.focus();
      // Select the name but not the extension, so typing keeps `.mkv` intact.
      const dot = f.name.lastIndexOf('.');
      input.setSelectionRange(0, dot > 0 ? dot : f.name.length);
    });
  }

  function closeRename() {
    if (renameDialog.busy) return;
    renameDialog.open = false;
    const target = renameReturnFocus;
    renameReturnFocus = null;
    requestAnimationFrame(() => {
      if (target && document.contains(target)) target.focus();
    });
  }

  async function submitRename() {
    if (!renameDialog.open || renameDialog.busy) return;
    const { path, oldName } = renameDialog;
    const value = renameDialog.value.trim();
    if (!value) return;
    if (value === oldName) {
      closeRename();
      return;
    }
    renameDialog.busy = true;
    renameDialog.error = null;
    try {
      const { path: newPath, warning } = await renameLibraryFile(path, value);
      followRenamedPaths([{ from: path, to: newPath }]);
      renameDialog.busy = false;
      closeRename();
      await refresh();
      toastSuccess(m.library_renamed_named({ oldName, name: value }));
      if (warning) toastWarning(translateError(warning, m.transfers_operation_failed()));
    } catch (e: unknown) {
      renameDialog.busy = false;
      renameDialog.error = toErr(e);
    }
  }

  // --- Web sources of a file, for the links copied from the Library ---
  /** `loaded`: the list as it was read, so Save waits for a change to it.
   *  `loadFailed`: it could not be read. Nothing can be typed or saved until it
   *  has been: Save replaces the list, and would drop what is stored. */
  const WEB_SOURCES_CLOSED = { open: false, hash: '', name: '', value: '', loaded: '', error: null as string | null, busy: false, loading: false, loadFailed: false };
  let webSourcesDialog = $state({ ...WEB_SOURCES_CLOSED });
  let webSourcesOverlayEl: HTMLDivElement | undefined = $state(undefined);
  let webSourcesModalEl: HTMLDivElement | undefined = $state(undefined);
  let webSourcesInputEl: HTMLTextAreaElement | undefined = $state(undefined);
  let webSourcesRetryEl: HTMLButtonElement | undefined = $state(undefined);
  let webSourcesLoadSeq = 0;
  let webSourcesReturnFocus: HTMLElement | null = null;
  /** Copied links leave the list out while this setting is off. */
  let linksCarryMirrors = $derived($appSettings?.copied_links_carry_mirrors ?? true);
  $effect(() => {
    if (!webSourcesDialog.open || !webSourcesOverlayEl) return;
    return inertBackground(webSourcesOverlayEl);
  });

  async function openWebSources(f: FileInfo) {
    if (!f.hash) {
      toastWarning(m.library_web_sources_not_hashed());
      return;
    }
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    webSourcesReturnFocus = active instanceof HTMLElement && active !== document.body ? active : null;
    webSourcesDialog = { ...WEB_SOURCES_CLOSED, open: true, hash: f.hash, name: f.name };
    await loadWebSources();
  }

  /** Read the open dialog's list into it. Only the newest read counts. */
  async function loadWebSources() {
    if (!webSourcesDialog.open || webSourcesDialog.loading) return;
    const hash = webSourcesDialog.hash;
    const seq = ++webSourcesLoadSeq;
    const current = () => seq === webSourcesLoadSeq && webSourcesDialog.open && webSourcesDialog.hash === hash;
    // Retry goes away with the failure it is for; keep focus, and so Escape,
    // in the dialog.
    if (webSourcesDialog.loadFailed) webSourcesOverlayEl?.focus();
    webSourcesDialog.loading = true;
    webSourcesDialog.loadFailed = false;
    webSourcesDialog.error = null;
    try {
      const urls = await getLibraryWebSources(hash);
      if (!current()) return;
      webSourcesDialog.value = urls.join('\n');
      webSourcesDialog.loaded = webSourcesDialog.value;
    } catch (e: unknown) {
      if (!current()) return;
      webSourcesDialog.loadFailed = true;
      webSourcesDialog.error = toErr(e);
    }
    webSourcesDialog.loading = false;
    requestAnimationFrame(() => (webSourcesRetryEl ?? webSourcesInputEl)?.focus());
  }

  function closeWebSources() {
    if (webSourcesDialog.busy) return;
    webSourcesDialog = { ...WEB_SOURCES_CLOSED };
    const target = webSourcesReturnFocus;
    webSourcesReturnFocus = null;
    requestAnimationFrame(() => {
      if (target && document.contains(target)) target.focus();
    });
  }

  async function submitWebSources() {
    if (!webSourcesDialog.open || webSourcesDialog.busy || webSourcesDialog.loading || webSourcesDialog.loadFailed) return;
    const lines = webSourcesDialog.value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    webSourcesDialog.busy = true;
    webSourcesDialog.error = null;
    try {
      const result = await setLibraryWebSources(webSourcesDialog.hash, lines);
      webSourcesDialog.busy = false;
      if (result.refused.length > 0) {
        // Kept as saved, with the lines that could not be used put back to fix,
        // and any past the cap with them, so a second save cannot drop those
        // without a word.
        webSourcesDialog.value = [...result.saved, ...result.refused, ...result.over_limit].join('\n');
        // What is stored now, so Save compares against that rather than the
        // list as it was opened.
        webSourcesDialog.loaded = result.saved.join('\n');
        const refused = m.library_web_sources_refused({ count: formatNumber(result.refused.length) });
        webSourcesDialog.error = result.over_limit.length > 0
          ? `${refused}. ${m.library_web_sources_over_limit({ count: formatNumber(result.over_limit.length) })}`
          : refused;
        return;
      }
      const name = webSourcesDialog.name;
      closeWebSources();
      if (result.over_limit.length > 0) {
        toastWarning(m.library_web_sources_over_limit({ count: formatNumber(result.over_limit.length) }));
      } else {
        toastSuccess(
          result.saved.length > 0
            ? m.library_web_sources_saved({ count: formatNumber(result.saved.length), name })
            : m.library_web_sources_cleared({ name }),
        );
      }
    } catch (e: unknown) {
      webSourcesDialog.busy = false;
      webSourcesDialog.error = toErr(e);
    }
  }

  let addFolderOpen = $state(false);
  let newCollName = $state('');
  let newCollAuthor = $state('');
  let selectedFileHashes: Set<string> = $state(new Set());
  let creatingCollection = $state(false);
  let newCollFormat: 'binary' | 'text' = $state('binary');
  /** A new collection records the folders its files are in, relative to the
   *  folder they all share. */
  let newCollKeepFolders = $state(true);
  /** A loaded collection's files finish in a folder named after it, in their
   *  own folders below that. */
  let keepCollectionFolders = $state(true);
  let copyingCollectionLinks = $state(false);
  /** Total size of the files a new collection would list, each hash once. */
  let selectedCollectionBytes = $derived.by(() => {
    const seen = new Set<string>();
    let bytes = 0;
    for (const f of hashedLibraryFiles) {
      if (!selectedFileHashes.has(f.hash) || seen.has(f.hash)) continue;
      seen.add(f.hash);
      bytes += f.size;
    }
    return bytes;
  });

  async function handleOpenCollection() {
    collectionLoading = true;
    try {
      const collection = await pickAndLoadCollection();
      if (!collection) return;
      collectionsOpen = true;
      loadedCollection = collection;
      const count = loadedCollection.files.length;
      const name = loadedCollection.name;
      toastSuccess(plural(count, {
        one: () => m.library_collection_loaded_one({ name, count: formatNumber(count) }),
        oneShowsCount: true,
        few: () => m.library_collection_loaded_few({ name, count: formatNumber(count) }),
        other: () => m.library_collection_loaded({ name, count: formatNumber(count) }),
      }));
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      collectionLoading = false;
    }
  }

  async function handleDownloadAll() {
    if (!loadedCollection || downloadingCollection) return;
    // Snapshot the entries up front: `loadedCollection` is live `$state` that
    // the Close button can null out, or the deep-link handoff can replace with
    // a different collection, while the batched enqueue is awaiting.
    const entries = loadedCollection.files.slice();
    const intoFolder = keepCollectionFolders ? loadedCollection.name : null;
    downloadingCollection = true;
    try {
      // The backend deliberately bounds each enqueue transaction to 200
      // entries. A collection itself may be much larger, so dispatch bounded
      // chunks rather than presenting a Download All action that always fails.
      const batchSize = 200;
      let queued = 0;
      let skipped = 0;
      let oversize = 0;
      let failed = 0;
      let inLibrary = 0;
      let paused = false;
      let firstError: unknown = null;
      for (let start = 0; start < entries.length; start += batchSize) {
        try {
          const result = await downloadCollectionFiles(
            entries.slice(start, start + batchSize),
            intoFolder,
          );
          queued += result.queuedCount;
          skipped += result.skippedCount;
          oversize += result.oversizeCount;
          failed += result.failedCount;
          inLibrary += result.inLibraryCount;
          paused ||= result.paused;
        } catch (e: unknown) {
          firstError ??= e;
        }
      }
      if (queued > 0) {
        toastSuccess(paused
          ? addedManyText(queued, true, formatNumber(queued))
          : plural(queued, {
              one: () => m.library_queued_files_download_one({ count: formatNumber(queued) }),
              oneShowsCount: true,
              other: () => m.library_queued_files_download({ count: formatNumber(queued) }),
            }));
      }
      if (inLibrary > 0) {
        toastInfo(plural(inLibrary, {
          one: () => m.library_already_have_one({ count: formatNumber(inLibrary) }),
          oneShowsCount: true,
          other: () => m.library_already_have_other({ count: formatNumber(inLibrary) }),
        }));
      }
      if (skipped > 0 || oversize > 0) {
        const totalSkipped = skipped + oversize;
        toastWarning(plural(totalSkipped, {
          one: () => m.library_collection_entries_skipped_one({ count: formatNumber(totalSkipped) }),
          oneShowsCount: true,
          other: () => m.library_collection_entries_skipped({ count: formatNumber(totalSkipped) }),
        }));
      }
      if (failed > 0) {
        toastWarning(plural(failed, {
          one: () => m.library_collection_start_failed_one({ count: formatNumber(failed) }),
          oneShowsCount: true,
          other: () => m.library_collection_start_failed({ count: formatNumber(failed) }),
        }));
      }
      if (firstError) throw firstError;
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      downloadingCollection = false;
    }
  }

  async function handleCopyCollectionLinks() {
    if (!loadedCollection || copyingCollectionLinks) return;
    copyingCollectionLinks = true;
    try {
      // De-dupe by hash: two collection rows can share one ed2k hash.
      const seen = new Set<string>();
      const files: Array<{ name: string; size: number; hash: string; aichHash?: string }> = [];
      for (const f of loadedCollection.files) {
        const h = f.hash?.trim();
        if (!h || seen.has(h)) continue;
        seen.add(h);
        files.push({ name: f.name, size: f.size, hash: h, aichHash: f.aich_hash || undefined });
      }
      if (files.length === 0) {
        toastWarning(m.library_copy_all_none());
        return;
      }
      const text = await formatEd2kLinksChunked(files);
      if (!(await writeClipboard(text))) {
        toastError(m.library_copy_failed());
        return;
      }
      toastSuccess(copiedLinksText(files.length));
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      copyingCollectionLinks = false;
    }
  }

  const COLLECTION_PICKER_DISPLAY_LIMIT = 500;
  const LOADED_COLLECTION_DISPLAY_LIMIT = 1000;

  let collectionSearch = $state('');
  // Debounced like the Library search: on a large library the filter below
  // walks every hashed file, which on each keystroke made typing lag.
  let collectionQuery = $state('');
  $effect(() => {
    const q = collectionSearch;
    if (collectionQuery === '' || q === '') {
      collectionQuery = q;
      return;
    }
    const timer = setTimeout(() => (collectionQuery = q), 150);
    return () => clearTimeout(timer);
  });
  let collectionNamesLower = $derived(
    createCollectionOpen ? hashedLibraryFiles.map((f) => foldForSearch(f.name)) : [],
  );
  let collectionFilteredFiles = $derived.by(() => {
    if (!createCollectionOpen) return [];
    const q = foldForSearch(collectionQuery.trim());
    if (!q) return hashedLibraryFiles;
    return hashedLibraryFiles.filter((_, i) => collectionNamesLower[i].includes(q));
  });
  let displayedCollectionFiles = $derived.by(() =>
    collectionFilteredFiles.slice(0, COLLECTION_PICKER_DISPLAY_LIMIT)
  );
  let displayedLoadedCollectionFiles = $derived.by(() =>
    loadedCollection ? loadedCollection.files.slice(0, LOADED_COLLECTION_DISPLAY_LIMIT) : []
  );
  let loadedCollectionHasFolders = $derived(
    (loadedCollection as Collection | null)?.files.some((file: CollectionFile) => !!file.folder) ?? false
  );

  function openCreateDialog(preselectHashes?: Iterable<string>) {
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    createCollectionReturnFocus =
      active instanceof HTMLElement && active !== document.body ? active : null;
    newCollName = '';
    newCollAuthor = '';
    selectedFileHashes = new Set(preselectHashes ?? []);
    collectionSearch = '';
    newCollFormat = 'binary';
    newCollKeepFolders = true;
    createCollectionOpen = true;
    requestAnimationFrame(() => {
      createCollectionModal?.querySelector<HTMLInputElement>('#coll-name')?.focus();
    });
  }

  function closeCreateDialog() {
    createCollectionOpen = false;
    const target = createCollectionReturnFocus;
    createCollectionReturnFocus = null;
    requestAnimationFrame(() => {
      if (target && document.contains(target)) target.focus();
    });
  }

  function openCreateDialogFromSelection() {
    const hashes = getCheckedFiles()
      .map((f) => f.hash)
      .filter((h): h is string => !!h);
    if (hashes.length === 0) {
      toastWarning(m.library_select_hashed_file());
      return;
    }
    openCreateDialog(hashes);
  }

  function toggleFileSelection(hash: string) {
    const next = new Set(selectedFileHashes);
    if (next.has(hash)) next.delete(hash);
    else next.add(hash);
    selectedFileHashes = next;
  }

  function toggleAllFileSelection() {
    const visibleHashes = new Set(collectionFilteredFiles.map((f) => f.hash));
    const allVisible = visibleHashes.size > 0 && [...visibleHashes].every(h => selectedFileHashes.has(h));
    if (allVisible) {
      const next = new Set(selectedFileHashes);
      for (const h of visibleHashes) next.delete(h);
      selectedFileHashes = next;
    } else {
      selectedFileHashes = new Set([...selectedFileHashes, ...visibleHashes]);
    }
  }

  async function handleCreateCollection() {
    // Guard re-entry (double Enter / double click). `creatingCollection` is
    // set before the first `await` so a second call bails immediately rather
    // than opening a second save dialog and writing the collection twice.
    if (creatingCollection) return;
    if (!newCollName.trim() || selectedFileHashes.size === 0) return;
    creatingCollection = true;
    try {
      const isBinary = newCollFormat === 'binary';
      // De-dupe by hash: two distinct library paths can share one ed2k hash
      // (the same file shared from two locations), and a collection keyed by
      // hash should list each file once. Keep first occurrence.
      const seenHashes = new Set<string>();
      const collFiles: CollectionFile[] = [];
      const paths: string[] = [];
      for (const f of hashedLibraryFiles) {
        if (!selectedFileHashes.has(f.hash) || seenHashes.has(f.hash)) continue;
        seenHashes.add(f.hash);
        paths.push(f.path);
        collFiles.push({
          name: f.name,
          size: f.size,
          hash: f.hash,
          aich_hash: f.aich_hash,
          ember_file_hash: f.ember_file_hash || undefined,
        });
      }
      if (newCollKeepFolders) {
        const entryFolders = collectionFolders(paths, folders, IS_WINDOWS);
        collFiles.forEach((file, i) => {
          if (entryFolders[i]) file.folder = entryFolders[i];
        });
      }
      const msg = await createCollectionWithDialog(
        newCollName.trim(),
        newCollAuthor.trim(),
        collFiles,
        isBinary,
      );
      if (!msg) return;
      const name = newCollName.trim();
      const count = formatNumber(collFiles.length);
      toastSuccess(plural(collFiles.length, {
        one: () => m.library_collection_created_one({ name, count }),
        oneShowsCount: true,
        few: () => m.library_collection_created_few({ name, count }),
        other: () => m.library_collection_created({ name, count }),
      }));
      closeCreateDialog();
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      creatingCollection = false;
    }
  }

  // --- Search / Type filter ---
  let searchQuery = $state('');
  // Debounced mirror of `searchQuery`. The heavy filter+sort pipeline keys
  // off this rather than the raw input so that typing into the search box
  // doesn't re-filter and re-sort the whole library (up to ~50k rows) on
  // every keystroke. Immediate UI affordances (clear button, Escape, the
  // "active filters" chip) still read `searchQuery` directly.
  let debouncedQuery = $state('');
  let searchDebounceTimer: ReturnType<typeof setTimeout> | null = null;
  $effect(() => {
    const q = searchQuery;
    if (searchDebounceTimer) {
      clearTimeout(searchDebounceTimer);
      searchDebounceTimer = null;
    }
    // Apply the first character of a new query (and restored filters on
    // mount, where debouncedQuery is still '') synchronously so results
    // appear instantly; debounce only the rapid follow-up keystrokes.
    // Also apply an empty query immediately: clearing the box (clear button,
    // Escape, clearLibraryFilters, reveal-file) must un-filter the table at
    // once so the table state matches the `hasActiveLibraryFilters` UI that
    // reads `searchQuery` directly — otherwise they disagree for ~150 ms.
    if (debouncedQuery === '' || q === '') {
      debouncedQuery = q;
      return;
    }
    searchDebounceTimer = setTimeout(() => {
      searchDebounceTimer = null;
      debouncedQuery = q;
    }, 150);
    return () => {
      if (searchDebounceTimer) {
        clearTimeout(searchDebounceTimer);
        searchDebounceTimer = null;
      }
    };
  });
  let searchInputEl: HTMLInputElement | undefined = $state(undefined);
  const typeFilterOptions = FILE_TYPE_FILTERS;
  type TypeFilter = FileTypeFilter;
  let typeFilter: TypeFilter = $state('All');
  let showDuplicatesOnly = $state(false);
  let showMissingOnly = $state(false);
  let showNeverRequestedOnly = $state(false);
  const MB = 1024 * 1024;
  const GB = 1024 * MB;
  /** Size bands, as `[min, max)` in bytes. Keys are persisted, so never renamed. */
  const SIZE_FILTERS = {
    any: [0, Infinity],
    lt10m: [0, 10 * MB],
    '10m-100m': [10 * MB, 100 * MB],
    '100m-1g': [100 * MB, GB],
    '1g-4g': [GB, 4 * GB],
    gt4g: [4 * GB, Infinity],
  } as const;
  type SizeFilter = keyof typeof SIZE_FILTERS;
  const SIZE_FILTER_KEYS = Object.keys(SIZE_FILTERS) as SizeFilter[];
  let sizeFilter = $state<SizeFilter>('any');
  function sizeFilterLabel(key: SizeFilter): string {
    switch (key) {
      case 'any': return m.library_size_any();
      case 'lt10m': return m.library_size_lt10m();
      case '10m-100m': return m.library_size_10m_100m();
      case '100m-1g': return m.library_size_100m_1g();
      case '1g-4g': return m.library_size_1g_4g();
      case 'gt4g': return m.library_size_gt4g();
    }
  }
  /** Offered, and nobody has asked for it in all the time it has been. */
  function neverRequested(f: FileInfo): boolean {
    return f.shared && !!f.hash && f.requests === 0 && f.alltime_requests === 0;
  }
  type ShareScopeFilter = 'all' | 'not_shared' | 'friends_only' | 'unpublished' | 'hashing';
  const VALID_SHARE_SCOPES = new Set<ShareScopeFilter>(['all', 'not_shared', 'friends_only', 'unpublished', 'hashing']);
  let shareScopeFilter = $state<ShareScopeFilter>('all');
  /** A saved sharing-state filter waiting for the library to load. */
  let pendingShareScope = $state<Exclude<ShareScopeFilter, 'all'> | null>(null);

  /**
   * The one sharing state a row is in, if any of the filterable ones.
   *
   * A friends-only file is never published by design, so it counts as
   * friends-only rather than as waiting to be published. An unshared file is
   * not shared whether or not it has finished hashing.
   */
  function shareScopeOf(f: FileInfo): Exclude<ShareScopeFilter, 'all'> | null {
    if (!f.shared) return 'not_shared';
    if (!f.hash) return 'hashing';
    if (f.friends_only) return 'friends_only';
    if (!f.shared_kad && !f.shared_ed2k && !f.shared_ember) return 'unpublished';
    return null;
  }
  let missingPathSet: Set<string> = $state(new Set());
  let missingScanTruncated = $state(false);
  let missingTotalCount = $state(0);
  let missingScanInFlight = $state(false);
  let missingScansRunning = 0;
  let missingScanGen = 0;
  // `scanMissingFiles` stats every shared file on disk, so it must not run on
  // every data refresh — and `refresh()` itself fires every 3s while hashing.
  // Throttle background scans to once per interval; user-initiated paths pass
  // `force` to bypass it (e.g. right after removing missing entries).
  let lastMissingScanAt = 0;
  const MISSING_SCAN_MIN_INTERVAL_MS = 30_000;
  // Suppress repeat toasts while missing scans keep failing under hashing refresh.
  let missingScanFailToasted = false;
  // A persisted "missing only" filter is applied lazily: enabling it before
  // the first missing-file scan completes would filter against an empty set
  // and blank the whole library. Set from localStorage, consumed by the
  // first refreshMissingSet().
  let pendingRestoreMissingOnly = false;

  async function refreshMissingSet(force = false) {
    // A forced scan runs even with one in flight, and the newest wins: the
    // in-flight one may predate a removal, and returning early left its list,
    // still naming the paths just removed, to land afterwards and bring the
    // count and the Remove button back.
    if (missingScansRunning > 0 && !force) return;
    if (!force && Date.now() - lastMissingScanAt < MISSING_SCAN_MIN_INTERVAL_MS) return;
    const gen = ++missingScanGen;
    missingScansRunning += 1;
    missingScanInFlight = true;
    lastMissingScanAt = Date.now();
    try {
      const result = await scanMissingFiles();
      if (!mounted || gen !== missingScanGen) return;
      missingPathSet = new Set(result.paths);
      missingScanTruncated = result.truncated;
      missingTotalCount = result.totalMissing;
      missingScanFailToasted = false;
      // Apply a deferred persisted "missing only" filter now that we know
      // whether any files are actually missing — only enable it if so.
      if (pendingRestoreMissingOnly) {
        pendingRestoreMissingOnly = false;
        showMissingOnly = missingPathSet.size > 0;
      }
      if (showMissingOnly && missingPathSet.size === 0) {
        showMissingOnly = false;
      }
    } catch {
      // Non-fatal: leave previous set in place. Toast once until a scan
      // succeeds again so hashing-driven refresh() doesn't spam warnings.
      if (mounted && gen === missingScanGen && !missingScanFailToasted) {
        missingScanFailToasted = true;
        toastWarning(m.library_missing_scan_failed());
      }
    } finally {
      missingScansRunning -= 1;
      if (mounted) missingScanInFlight = missingScansRunning > 0;
    }
  }

  let removingMissing = $state(false);

  async function handleRemoveMissing() {
    if (missingPathSet.size === 0 || removingMissing) return;
    removingMissing = true;
    try {
      // The materialized path set is capped at 10,000, but confirmation
      // authorizes the loop below to remove every missing index row.
      const count = Math.max(missingTotalCount, missingPathSet.size);
      const confirmed = await askConfirm(
        plural(count, {
          one: () => m.library_confirm_remove_missing_one({ count: formatNumber(count) }),
          oneShowsCount: true,
          few: () => m.library_confirm_remove_missing_few({ count: formatNumber(count) }),
          other: () => m.library_confirm_remove_missing_other({ count: formatNumber(count) }),
        }),
        m.library_remove_missing_title(),
        { confirmLabel: m.common_remove() },
      );
      if (!confirmed) return;
      let removed = 0;
      // A scan intentionally returns at most 10,000 paths. Keep rescanning
      // and removing until it is complete so "Remove missing" never clears
      // the UI while unseen missing rows remain in the index.
      while (missingPathSet.size > 0) {
        const removedThisBatch = await removeMissingFiles([...missingPathSet]);
        removed += removedThisBatch;
        await refreshMissingSet(true);
        if (removedThisBatch === 0) break;
      }
      if (removed > 0) toastSuccess(removedMissingText(removed));
      if (missingPathSet.size === 0) showMissingOnly = false;
      await refresh();
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      removingMissing = false;
    }
  }

  async function handleRemoveSelectedMissing() {
    const f = selectedFile;
    if (!f || !missingPathSet.has(f.path)) return;
    try {
      const confirmed = await askConfirm(
        m.library_confirm_remove_missing_one({ count: formatNumber(1) }),
        m.library_remove_missing_title(),
        { confirmLabel: m.common_remove() },
      );
      if (!confirmed) return;
      const removed = await removeMissingFiles([f.path]);
      if (removed === 0) {
        // The backend checks again and keeps a file that has come back (a
        // drive remounted): nothing was removed, so nothing here changes.
        toastInfo(m.library_no_missing());
        await refreshMissingSet(true);
        return;
      }
      toastSuccess(removedMissingText(removed));
      const next = new Set(missingPathSet);
      next.delete(f.path);
      missingPathSet = next;
      missingTotalCount = Math.max(0, missingTotalCount - 1);
      if (selectedPath === f.path) selectedPath = null;
      if (showMissingOnly && missingPathSet.size === 0) showMissingOnly = false;
      await Promise.all([refreshMissingSet(true), refresh()]);
    } catch (e: unknown) {
      toastError(toErr(e));
    }
  }

  let duplicateHashes = $derived.by(() => {
    const counts = new Map<string, number>();
    for (const f of treeFiles) {
      if (!f.hash) continue;
      counts.set(f.hash, (counts.get(f.hash) ?? 0) + 1);
    }
    const dupes = new Set<string>();
    for (const [h, n] of counts) {
      if (n > 1) dupes.add(h);
    }
    return dupes;
  });
  let duplicateFileCount = $derived.by(() => {
    if (duplicateHashes.size === 0) return 0;
    let n = 0;
    for (const f of treeFiles) if (f.hash && duplicateHashes.has(f.hash)) n++;
    return n;
  });

  // Match backend `security::normalize_match_path` / `normalize_path_key`:
  // Windows filesystems are case-insensitive, so folder filters must be too.
  // emberd's paths are its own computer's, whatever the browser runs on.
  const IS_WINDOWS =
    !isServer &&
    typeof navigator !== 'undefined' &&
    (/Win/i.test(navigator.platform) || /Windows/i.test(navigator.userAgent));
  // Linux does not get the in-app player at all: WebKitGTK hands a custom
  // scheme to GStreamer, which has no source element for `ember-media://`, so
  // the element can only ever fail. Rather than mount it and show a playback
  // error, every media file on Linux goes straight to the desktop's own
  // player — see `inAppPlayerKind` and `openSharedFile`. emberd's browser
  // plays over plain HTTP.
  const IS_LINUX_DESKTOP =
    !isServer &&
    typeof navigator !== 'undefined' &&
    /Linux/i.test(navigator.userAgent) &&
    !/Android/i.test(navigator.userAgent);

  function normalizePathForMatch(path: string): string {
    let normalized = path.replace(/\\/g, '/').replace(/\/+$/, '');
    if (IS_WINDOWS) {
      // The extended form a finished download is recorded in names the same
      // file as the plain one its shared folder is stored in; without this
      // it sat outside every folder in the tree until a rescan re-recorded it.
      normalized = normalized.replace(/^\/\/\?\/UNC\//i, '//').replace(/^\/\/\?\//, '');
      normalized = normalized.toLowerCase();
    }
    return normalized;
  }

  function isPathInFolder(filePath: string, folderPath: string): boolean {
    const normalizedFilePath = normalizePathForMatch(filePath);
    const normalizedFolderPath = normalizePathForMatch(folderPath);
    return normalizedFilePath === normalizedFolderPath
      || normalizedFilePath.startsWith(`${normalizedFolderPath}/`);
  }

  /** Attach the filter chain's derived keys to a freshly fetched row. */
  function withMatchKeys(f: FileInfo): LibraryRow {
    return {
      ...f,
      matchName: foldForSearch(f.name),
      matchType: fileTypeKey(f.extension),
      matchPath: normalizePathForMatch(f.path),
    };
  }

  /** `isPathInFolder` against a row whose path is already normalized. */
  function rowInFolder(row: LibraryRow, normalizedFolder: string): boolean {
    return row.matchPath === normalizedFolder
      || row.matchPath.startsWith(`${normalizedFolder}/`);
  }

  function pathsEqualForFolder(a: string, b: string): boolean {
    return normalizePathForMatch(a) === normalizePathForMatch(b);
  }

  /** The shared folders emberd's config file names: only the file takes one
   *  off the list. */
  let configSharedFolders = $state<string[]>([]);
  onMount(() => {
    if (!isServer) return;
    invoke<{ shared_folders: string[] } | null>('server_overview')
      .then((overview) => (configSharedFolders = overview?.shared_folders ?? []))
      .catch((e) => console.error('Failed to read the folders emberd shares by config:', e));
  });
  function sharedByConfig(folder: string): boolean {
    return configSharedFolders.some((named) => pathsEqualForFolder(named, folder));
  }

  function parentFolderName(path: string): string {
    const parts = path.split(/[\\/]/).filter(Boolean);
    parts.pop();
    return parts.pop() || path;
  }

  function folderDisplayName(path: string | null): string {
    if (!path) return m.library_all_files();
    return path.split(/[\\/]/).filter(Boolean).pop() || path;
  }

  // --- Comments panel ---
  let commentInfo: FileCommentInfo | null = $state(null);
  let commentLoading = $state(false);
  /** The stored comment could not be read. The editor stays away until it has
   *  been: saving from an empty one would overwrite it. */
  let commentLoadFailed = $state(false);
  let commentLoadSeq = 0;
  let ourRating = $state(0);
  let ourComment = $state('');
  let commentSaveState = $state<'idle' | 'saving' | 'saved' | 'error'>('idle');
  let commentSaveMessage = $state('');
  let commentLastSavedAt = $state<number | null>(null);
  let commentSaveTimer: ReturnType<typeof setTimeout> | null = null;
  let commentBaselineRating = $state(0);
  let commentBaselineText = $state('');
  let commentDirty = $derived(
    !commentLoading && !!selectedHash &&
    (ourRating !== commentBaselineRating || ourComment !== commentBaselineText),
  );
  $effect(() => holdReload(() => commentDirty));
  let confirmDiscardComment = $state(false);
  let pendingSelectPath: string | null = null;
  let pendingReveal = false;
  let pendingPlay = false;
  /** The navigation the discard prompt stopped, when it was one rather than
   *  another file being selected. */
  let pendingLeave: (() => void) | null = null;
  let leaving = false;

  function requestSelectPath(path: string | null, opts?: { reveal?: boolean; play?: boolean }): boolean {
    if (path === selectedPath) return true;
    if (commentDirty) {
      pendingLeave = null;
      pendingSelectPath = path;
      pendingReveal = !!opts?.reveal;
      pendingPlay = !!opts?.play;
      confirmDiscardComment = true;
      return false;
    }
    selectedPath = path;
    return true;
  }

  function applyPendingSelectPath() {
    const reveal = pendingReveal;
    const play = pendingPlay;
    const path = pendingSelectPath;
    pendingSelectPath = null;
    pendingReveal = false;
    pendingPlay = false;
    selectedPath = path;
    if (reveal && path) void revealSelected(path);
    if (play && path) {
      mediaPlayPath = path;
      mediaPlayId += 1;
    }
  }

  function dropPendingDiscard() {
    pendingLeave = null;
    pendingSelectPath = null;
    pendingReveal = false;
    pendingPlay = false;
  }

  function discardComment() {
    const leave = pendingLeave;
    if (!leave) {
      applyPendingSelectPath();
      return;
    }
    dropPendingDiscard();
    leave();
  }

  beforeNavigate((nav) => {
    if (leaving || !commentDirty || nav.willUnload) return;
    const to = nav.to?.url;
    if (!to || to.pathname === nav.from?.url.pathname) return;
    nav.cancel();
    // A deep link waits for Review instead; Discard would run it a second time.
    if (navigatingForDeepLink()) return;
    dropPendingDiscard();
    const delta = nav.type === 'popstate' ? nav.delta : undefined;
    pendingLeave = delta
      ? () => {
          // Back or Forward: moved through history again, not pushed onto it.
          leaving = true;
          history.go(delta);
          setTimeout(() => (leaving = false), 1000);
        }
      : () => {
          leaving = true;
          void goto(to.href).finally(() => (leaving = false));
        };
    confirmDiscardComment = true;
  });

  let mounted = false;
  let busy = false;
  /** Cleared by the first load that actually succeeds, not the first attempt.
   *  A watchdog timeout or a backend error leaves it set so the table keeps
   *  showing a spinner while the 3s scan poll retries, rather than announcing
   *  an empty library the user may not have. */
  let initialLoadDone = $state(false);
  let firstLoadSlow = $state(false);
  let pendingRefresh = false;
  /** Callers of `refresh` waiting for the load queued behind a running one. */
  let refreshWaiters: Array<() => void> = [];
  /** Callers the load in flight answers. A forced load that replaces it takes
   *  them over: the replaced load's rows are discarded, so releasing them
   *  then sent them on with the rows from before their own change. */
  let answeringNow: Array<() => void> = [];
  /** A load that never settles must not hold its callers (a bulk action's
   *  buttons, the Stop flow) forever; past this they go on with what is shown. */
  const REFRESH_WAIT_CAP_MS = 30_000;
  /** The load in flight is past that cap: later callers are not held either. */
  let loadStalled = false;
  const refreshDebounce = createMaxWaitDebounce(() => { refresh(); });
  let loadGen = 0;
  /** Etag of the backend rows `files` was last built from. A refresh passes it
   *  back, and an unchanged library comes back without its rows. */
  let filesEtag: string | null = null;

  /** Coalescing window for `shared-files-changed` while a scan is running.
   *
   *  A refresh re-fetches the *entire* library over IPC — a changed library
   *  returns every indexed row, and discovery allows up to 100,000 per folder —
   *  then recomputes every derived view over it. Hashing emits
   *  `shared-files-changed` continuously, so the 300 ms window meant a large
   *  library was serialised, transferred and re-derived three times a second
   *  for the whole run. Nothing on screen changes usefully at that rate: the
   *  scan banner has its own progress events, and the scan-completion poll
   *  pulls a final snapshot regardless.
   *
   *  Each window also has a max-wait: a pure trailing debounce never fires
   *  while events keep landing inside it, so a steady stream left the list
   *  stale until the stream stopped. */
  const SCAN_REFRESH_DEBOUNCE_MS = 3000;
  const SCAN_REFRESH_MAX_WAIT_MS = 15_000;
  const IDLE_REFRESH_DEBOUNCE_MS = 300;
  const IDLE_REFRESH_MAX_WAIT_MS = 2000;

  function debouncedRefresh() {
    if (scanning) refreshDebounce.schedule(SCAN_REFRESH_DEBOUNCE_MS, SCAN_REFRESH_MAX_WAIT_MS);
    else refreshDebounce.schedule(IDLE_REFRESH_DEBOUNCE_MS, IDLE_REFRESH_MAX_WAIT_MS);
  }

  /** Bumped only when an upload counter tick transitions a file from
   *  "never requested" to requested, so `neverRequestedCount` does not rescan
   *  every file on ordinary byte-progress ticks. */
  let neverRequestedBump = $state(0);

  /** Upload counters arrive on their own event so they can be patched into the
   *  affected rows without the full re-read `refresh()` does. The header total
   *  is advanced by the same growth until the next refresh re-reads it. */
  function applyUploadStats(stats: SharedFileStats[]) {
    let anyLeftNeverRequested = false;
    if (stats.length > 0 && files.length > 0) {
      const byHash = new Set(
        stats
          .filter((s) => s.requests > 0 || s.alltime_requests > 0)
          .map((s) => s.hash.toLowerCase()),
      );
      if (byHash.size > 0) {
        for (const f of files) {
          if (f.hash && byHash.has(f.hash.toLowerCase()) && neverRequested(f)) {
            anyLeftNeverRequested = true;
            break;
          }
        }
      }
    }
    const applied = applySharedFileStats(files, stats);
    if (!applied.changed) return;
    files = applied.rows;
    if (anyLeftNeverRequested) neverRequestedBump += 1;
    if (applied.uploadedDelta > 0 && aggregateStats) {
      aggregateStats = {
        ...aggregateStats,
        session_uploaded: aggregateStats.session_uploaded + applied.uploadedDelta,
      };
    }
  }

  async function refresh(force = false) {
    if (!mounted) return;
    if (busy && !force) {
      pendingRefresh = true;
      if (loadStalled) return;
      // Settled by the load run for this call, which starts after the one in
      // flight. Returning at once let a caller that awaits — a bulk action
      // re-enabling its buttons, the drawer redrawing a switch it just
      // flipped — carry on with the rows from before its own change.
      return new Promise<void>((resolve) => refreshWaiters.push(resolve));
    }
    const gen = ++loadGen;
    busy = true;
    pendingRefresh = false;
    // This load reads everything a debounced one scheduled before it would.
    refreshDebounce.cancel();
    // Everyone who asked before this load started is answered by it.
    const answering = answeringNow.concat(refreshWaiters);
    answeringNow = answering;
    refreshWaiters = [];
    loadStalled = false;
    const releaseId = setTimeout(() => {
      // Replaced by a forced load, which took these callers over and runs
      // its own cap: releasing them here would send them on early.
      if (gen !== loadGen) return;
      loadStalled = true;
      for (const resolve of answering) resolve();
      for (const resolve of refreshWaiters) resolve();
    }, REFRESH_WAIT_CAP_MS);
    if (!initialLoadDone) firstLoadSlow = false;
    renamedDuringLoad = new Map();
    const work = Promise.all([
      getSharedFolders(),
      getSharedFilesIfChanged(force ? null : filesEtag),
      getScanStatus(),
      getFolderPriorities(),
      getLibraryScanTruncated(),
      // `undefined` on failure, so a transient error keeps what is shown: as
      // null and [] it read as "0 B uploaded" and hid every Re-approve button.
      getStatistics().catch(() => undefined),
      getUnapprovedSharedFolders().catch(() => undefined),
      // Like the two above: a failure keeps the categories shown.
      getFileCategories().catch(() => undefined),
      getOnlineOnlyCount().catch(() => undefined),
      getPartlySharedFolders().catch(() => undefined),
      getCloudFilesToAskAbout().catch(() => undefined),
    ]);
    // On its own: at a start it waits for the whole catalog, and must not hold
    // up the list.
    void getSharingHeldBack()
      .then((held) => { if (mounted) sharingHeldBack = held; })
      .catch(() => {});
    // Nor may this one: it looks at the folder, which can be on a network drive
    // that is down.
    void getUnsharedDownloadsFolder()
      .then((folder) => {
        if (!mounted || gen !== loadGen) return;
        unsharedDownloads = folder === dismissedDownloadsFolder() ? null : folder;
      })
      .catch(() => {});
    // The watchdog must not discard the in-flight result. A large library can
    // take longer than 5s, and racing Promise.race used to drop that payload
    // while leaving initialLoadDone false — a spinner that never ended.
    // Busy stays set so the 3s scan poll queues instead of stealing this
    // generation; Retry passes `force` to abandon a hung load on purpose.
    const timeoutId = setTimeout(() => {
      if (!mounted || gen !== loadGen) return;
      if (!initialLoadDone) {
        firstLoadSlow = true;
        lastLoadError = m.library_load_timeout();
        error = lastLoadError;
      }
    }, 5000);
    try {
      const [newFolders, snapshot, isScanning, newPriorities, newScanTruncated, newAggregateStats, newUnapproved, newFileCategories, newOnlineOnly, newPartlyShared, newCloudFiles] = await work;
      if (!mounted || gen !== loadGen) return;
      folders = newFolders;
      if (newFileCategories && !sameFileCategories(fileCategories, newFileCategories)) {
        fileCategories = newFileCategories;
      }
      if (newFileCategories) fileCategoriesKnown = true;
      if (newUnapproved !== undefined) unapprovedFolders = newUnapproved;
      if (newPartlyShared !== undefined) partlySharedFolders = newPartlyShared;
      if (!stoppedByUser) scanning = isScanning;
      // Unshared files stay listed, as Not shared, so they can be shared again
      // from here.
      const listed = snapshot.files && withRenames(snapshot.files);
      const previousIndex = movedAway ? rowIndexByPath : null;
      if (listed) {
        files = listed.map(withMatchKeys);
        treeFiles = files;
      }
      filesEtag = snapshot.etag;
      folderPriorities = newPriorities;
      scanTruncated = newScanTruncated;
      // Not a count from before an answer that is being saved.
      if (newCloudFiles !== undefined && !answeringCloud) cloudFilesToAsk = newCloudFiles;
      if (newOnlineOnly !== undefined) onlineOnlyCount = newOnlineOnly === dismissedOnlineOnly() ? 0 : newOnlineOnly;
      if (newAggregateStats !== undefined) aggregateStats = newAggregateStats;
      initialLoadDone = true;
      firstLoadSlow = false;
      // Successful load: clear a previously-surfaced load error (but leave
      // any error a user action raised in the meantime untouched).
      if (lastLoadError !== null) {
        if (error === lastLoadError) error = null;
        lastLoadError = null;
      }
      // Drop selection entries whose file left the library (deleted, or
      // removed with its folder). `listed` is the library, not the filtered
      // view, so this only prunes files that left the list.
      // Without this the
      // bulk-bar count and later bulk ops could reference ghost paths.
      if (listed && (checkedPaths.size > 0 || selectedPath)) {
        const present = new Set(listed.map((f) => f.path));
        const moved = movedAway && previousIndex ? movedPathsIn(listed, present, previousIndex, movedAway) : null;
        const follow = (p: string): string | null => (present.has(p) ? p : (moved?.get(p) ?? null));
        if (checkedPaths.size > 0) {
          let changed = false;
          const nextChecked = new Set<string>();
          for (const p of checkedPaths) {
            const now = follow(p);
            if (now !== null) nextChecked.add(now);
            if (now !== p) changed = true;
          }
          if (changed) {
            checkedPaths = nextChecked;
            if (lastClickedPath && !present.has(lastClickedPath)) lastClickedPath = follow(lastClickedPath);
          }
        }
        // `selectedFile`/the details drawer derive from `selectedPath`
        // (`{#if selectedFile}`), so a stale path here doesn't show a
        // broken drawer — but it does leave keyboard nav (arrow keys)
        // computing its current index as -1 and jumping to row 0
        // unexpectedly, and Space/Enter/Delete acting as if nothing is
        // selected until the user clicks a row again.
        if (selectedPath && !present.has(selectedPath)) selectedPath = follow(selectedPath);
      }
    } catch (e) {
      if (!mounted || gen !== loadGen) return;
      console.error('Failed to load shared files:', e);
      // Surface the failure in the UI banner only when there is no data to
      // show (initial load / fully-empty library); a transient failure of a
      // background poll while files are already listed stays silent to avoid
      // flicker. Tracked via `lastLoadError` so the next success can clear it.
      if (files.length === 0) {
        lastLoadError = toErr(e);
        error = lastLoadError;
      }
      // Offer Retry: the spinner is otherwise all that shows, and nothing
      // retries a first load that failed outright.
      if (!initialLoadDone) firstLoadSlow = true;
    } finally {
      clearTimeout(timeoutId);
      clearTimeout(releaseId);
      if (gen === loadGen || !mounted) {
        for (const resolve of answering) resolve();
        if (answeringNow === answering) answeringNow = [];
      }
      if (!mounted) {
        for (const resolve of refreshWaiters) resolve();
        refreshWaiters = [];
      } else if (gen === loadGen) {
        busy = false;
        loadStalled = false;
        if (pendingRefresh) {
          pendingRefresh = false;
          // Someone is waiting on the next load: run it now, not after the
          // scan-time debounce of up to 15 s.
          if (refreshWaiters.length > 0) void refresh();
          else debouncedRefresh();
        }
        void refreshMissingSet();
      }
    }
  }

  function toErr(e: unknown): string {
    return translateError(e, m.error_operation_failed());
  }

  /** Nothing is being hashed, so a file without a hash could not be read. */
  function hashingIdle(): boolean {
    return initialLoadDone && !scanning && !hashProgress && !stoppedByUser && !stoppingHashing && !hashingUnconfirmed;
  }

  let scanAnnounced = false;
  let scanFinished = $state(false);
  let scanAnnouncement = $derived.by(() => {
    if (stoppingHashing) return m.library_stopping_hashing();
    if (hashProgress && hashProgress.total > 0) {
      const tenths = Math.min(10, Math.floor((hashProgress.current / hashProgress.total) * 10));
      return m.library_scan_announce({ percent: formatNumber(tenths * 10) });
    }
    // Between two folders the page does not know yet whether more comes.
    if (scanning || (hashingUnconfirmed && !stoppedByUser)) return m.library_scanning_files();
    return scanFinished ? m.library_scan_announce_done() : '';
  });
  $effect(() => {
    const active = scanning || !!hashProgress || stoppingHashing || (hashingUnconfirmed && !stoppedByUser);
    if (active) scanFinished = false;
    else if (scanAnnounced) scanFinished = !stoppedByUser;
    scanAnnounced = active;
  });

  /** Why the files picked have no hash, as the table's own rows say it. */
  function selectionUnhashedText(): string {
    if (stoppedByUser) return m.library_unhashed_stopped();
    return hashingIdle() ? m.library_selection_unread() : m.library_selection_still_hashing();
  }

  function copiedLinksText(count: number): string {
    return plural(count, {
      one: () => m.library_copied_link_one({ count: formatNumber(count) }),
      oneShowsCount: true,
      other: () => m.library_copied_links_other({ count: formatNumber(count) }),
    });
  }

  /** Report a copy that worked. A link to an unshared file still names it,
   *  but peers cannot fetch it from here, so that is a warning, not a success. */
  function reportCopied(rows: readonly FileInfo[], success: string) {
    let unshared = 0;
    for (const f of rows) if (!f.shared) unshared++;
    if (unshared === 0) {
      toastSuccess(success);
      return;
    }
    toastWarning(plural(unshared, {
      one: () => m.library_copied_unshared_one({ count: formatNumber(unshared) }),
      // Not `oneShowsCount`: the singular speaks of one file, so Russian 21, 31, … take `other`.
      other: () => m.library_copied_unshared_other({ count: formatNumber(unshared) }),
    }));
  }

  function removedMissingText(count: number): string {
    return plural(count, {
      one: () => m.library_removed_missing_one({ count: formatNumber(count) }),
      oneShowsCount: true,
      other: () => m.library_removed_missing_other({ count: formatNumber(count) }),
    });
  }

  function unsharedText(count: number): string {
    return plural(count, {
      one: () => m.library_unshared_one({ count: formatNumber(count) }),
      oneShowsCount: true,
      other: () => m.library_unshared_other({ count: formatNumber(count) }),
    });
  }

  /** "1 star · Fake": the number alone hides that eMule reads 1 as a fake. */
  function starsText(count: number): string {
    const stars = plural(count, {
      one: () => m.library_star_one({ count }),
      oneShowsCount: true,
      few: () => m.library_star_few({ count }),
      other: () => m.library_star_other({ count }),
    });
    const name = ratingName(count);
    return name ? `${stars} · ${name}` : stars;
  }

  function collectionMetaText(collection: Collection): string {
    const author = collection.author || m.common_unknown();
    const count = formatNumber(collection.files.length);
    return plural(collection.files.length, {
      one: () => m.library_collection_meta_one({ author, count }),
      oneShowsCount: true,
      few: () => m.library_collection_meta_few({ author, count }),
      other: () => m.library_collection_meta_other({ author, count }),
    });
  }

  async function openSharedFile(path: string) {
    // No in-app player on Linux, so there is nothing to open "into": media and
    // everything else alike go to the user's default application.
    if (IS_LINUX_DESKTOP) {
      await openSharedFileExternally(path);
      return;
    }
    const file = fileByPath.get(path);
    const ext = file?.extension || extensionFromPath(path);
    if (playableKind(ext)) {
      if (selectedPath !== path) {
        if (!requestSelectPath(path, { play: true })) return;
      }
      mediaPlayPath = path;
      mediaPlayId += 1;
      return;
    }
    try {
      if (isServer) await saveToThisComputer(path);
      else await openSharedFileCommand(path);
    } catch (e: unknown) {
      toastError(toErr(e));
    }
  }

  /** Out of Ember's own player: to the default app on the desktop; on emberd,
   *  saved to the computer the browser is on. */
  async function openSharedFileExternally(path: string) {
    // Stop in-app playback before handing media to the OS player, so the two
    // do not play over each other. Any other file leaves it playing.
    if (!isServer && playableKind(fileByPath.get(path)?.extension || extensionFromPath(path))) {
      playerStopToken += 1;
    }
    try {
      if (isServer) await saveToThisComputer(path);
      else await openSharedFileCommand(path);
    } catch (e: unknown) {
      toastError(toErr(e));
    }
  }

  async function openSharedFolder(path: string) {
    try {
      await openSharedFolderCommand(path);
    } catch (e: unknown) {
      toastError(toErr(e));
    }
  }

  /** A folder of the sidebar tree itself, where `openSharedFolder` opens the
   *  folder a file is in. */
  async function openTreeFolder(path: string) {
    try {
      await openLibraryFolder(path);
    } catch (e: unknown) {
      toastError(toErr(e));
    }
  }

  // --- Download categories ---
  //
  // A finished download is filed in its category's folder inside Downloads,
  // and the transfer list that could change a category forgets finished
  // downloads at the next start. The Library holds the files for good, so it
  // is where a file can be filed again, and where category folders are shown
  // for what they are.
  let categoryFolders = $derived($appSettings?.download_category_folders ?? {});
  let categoryOptions = $derived([
    'None',
    ...BUILTIN_DOWNLOAD_CATEGORIES,
    ...($appSettings?.download_categories ?? []),
  ]);
  /** Where finished downloads go and went, the folder in use first. */
  let finishedIn = $derived(finishedFolders($appSettings));

  /** Where below Downloads a file is, or null when no category can move it:
   *  not in Downloads, deeper than a category folder, or not hashed yet. */
  function categorySubdirOfFile(f: FileInfo): string[] | null {
    return f.hash ? downloadsSubdirOf(f.path, finishedIn, IS_WINDOWS) : null;
  }

  /** The category each finished file was filed under, by lowercase hash, as
   *  the backend keeps it after the transfer list forgets the download. */
  let fileCategories = $state<Record<string, string>>({});

  function sameFileCategories(a: Record<string, string>, b: Record<string, string>): boolean {
    const keys = Object.keys(a);
    if (keys.length !== Object.keys(b).length) return false;
    return keys.every((key) => a[key] === b[key]);
  }

  /** A file's category, cached per hash and path: the rows are re-sent on
   *  every upload tick, and the folder fallback parses the path. Rebuilt
   *  whenever what it is worked out from changes. */
  let categoryCache = $derived.by(() => {
    void fileCategories; void categoryFolders; void finishedIn;
    return new Map<string, string>();
  });

  /** The category a file was filed under; for one finished before categories
   *  were kept, the one whose folder it is in, when only one has that
   *  folder. Empty for none. */
  function fileCategoryOf(f: FileInfo): string {
    const key = `${f.hash}\0${f.path}`;
    const cached = categoryCache.get(key);
    if (cached !== undefined) return cached;
    // '' is a file taken out of every category: no folder files it again.
    const recorded = f.hash ? fileCategories[f.hash.toLowerCase()] : undefined;
    let category = recorded ?? '';
    if (recorded === undefined) {
      const subdir = categorySubdirOfFile(f);
      if (subdir && subdir.length > 0) {
        const owners = categoriesWithFolder(subdir, categoryFolders, IS_WINDOWS);
        if (owners.length === 1) category = owners[0];
      }
    }
    categoryCache.set(key, category);
    return category;
  }

  function fileCategoryLabel(f: FileInfo): string {
    const category = fileCategoryOf(f);
    return category ? downloadCategoryLabel(category) : '';
  }

  /** Why an unshared file is not shared, as far as the settings tell: a
   *  finished download kept back by "Share completed downloads" or by its
   *  category, or else one the user stopped sharing. */
  function notSharedReason(f: FileInfo): string {
    // Before the others: while it holds, no choice for the file counts.
    if (f.never_shared) return m.library_not_shared_type({ type: f.never_shared });
    const inDownloads = categorySubdirOfFile(f) !== null;
    if (inDownloads && $appSettings?.share_completed_downloads === false) {
      return m.library_not_shared_completed_off();
    }
    const category = fileCategoryOf(f);
    if (category && $appSettings?.download_category_sharing?.[category] === 'off') {
      return m.library_not_shared_category_off({ category: downloadCategoryLabel(category) });
    }
    return m.library_not_shared_title();
  }

  /** The Category filter's choices: the built-in categories, the user's own,
   *  then any other a file still carries. */
  let categoryFilterOptions = $derived.by(() => {
    const out: string[] = [...BUILTIN_DOWNLOAD_CATEGORIES, ...($appSettings?.download_categories ?? [])];
    const seen = new Set(out);
    const others = new Set<string>();
    for (const category of Object.values(fileCategories)) {
      if (category && !seen.has(category)) others.add(category);
    }
    return [...out, ...[...others].sort(compareFileNames)];
  });
  /** '' for every file, [`UNCATEGORIZED_FILTER`] for those with none. */
  let categoryFilter = $state('');
  /** The saved filter only applies while it is still a choice, so a category
   *  deleted since cannot leave the list blank with nothing to pick. */
  let activeCategoryFilter = $derived(
    categoryFilter === UNCATEGORIZED_FILTER || categoryFilterOptions.includes(categoryFilter) ? categoryFilter : '',
  );
  /** The files' categories have been read at least once, so a category none
   *  of the lists carries is truly gone rather than not loaded yet. */
  let fileCategoriesKnown = $state(false);
  // Forgotten once that is certain: kept, it left the dropdown on no option
  // with no Clear filters, and came back if a category of that name was made.
  $effect(() => {
    if (!fileCategoriesKnown || !$appSettings || !categoryFilter) return;
    if (activeCategoryFilter === '') categoryFilter = '';
  });

  /** The files a category picked for `f` applies to: the checked selection
   *  when `f` is in it, as for the other bulk actions, less those no
   *  category can move. */
  function categoryMoveTargets(f: FileInfo): FileInfo[] {
    const rows = ctxActsOnChecked(f) ? getCheckedFiles() : [f];
    return rows.filter((row) => categorySubdirOfFile(row) !== null);
  }

  /** The backend's cap on one move request. */
  const MAX_CATEGORY_MOVE_BATCH = 5_000;

  /** Path to hash of each file a category move is running for, so a reload
   *  can keep the open file and the checked rows on them. */
  let movedAway: Map<string, string> | null = null;

  /** Old path to new for the files of `moved` that `listed` no longer has.
   *  The move reports counts, not paths, so each is found by its hash among
   *  the rows that were not there before. */
  function movedPathsIn(
    listed: FileInfo[],
    present: Set<string>,
    previous: Map<string, number>,
    moved: Map<string, string>,
  ): Map<string, string> {
    const arrived = new Map<string, string[]>();
    for (const f of listed) {
      if (!f.hash || previous.has(f.path)) continue;
      const paths = arrived.get(f.hash);
      if (paths) paths.push(f.path);
      else arrived.set(f.hash, [f.path]);
    }
    const out = new Map<string, string>();
    if (arrived.size === 0) return out;
    for (const [from, hash] of moved) {
      if (present.has(from)) continue;
      const to = arrived.get(hash)?.shift();
      if (to !== undefined) out.set(from, to);
    }
    return out;
  }

  async function moveToCategory(targets: FileInfo[], category: string) {
    // Waits on the other bulk actions as they wait on each other: a delete or
    // unshare running over the same files, or this move fired twice, would
    // find paths already gone and report failures for files that moved.
    if (targets.length === 0 || bulkBusy) return;
    bulkBusy = true;
    movedAway = new Map(targets.filter((t) => !!t.hash).map((t) => [t.path, t.hash]));
    const folder = categoryDestinationLabel(categorySubdir(category, categoryFolders), finishedIn[0]);
    const filedAlready = targets.every((t) => fileCategoryOf(t) === (category === 'None' ? '' : category));
    try {
      const report = { moved: 0, unchanged: 0, recategorized: 0, failed: [] as string[], warning: null as string | null };
      for (let i = 0; i < targets.length; i += MAX_CATEGORY_MOVE_BATCH) {
        const batch = targets.slice(i, i + MAX_CATEGORY_MOVE_BATCH);
        let part: Awaited<ReturnType<typeof moveFilesToCategory>>;
        try {
          part = await moveFilesToCategory(batch.map((t) => t.path), category);
        } catch (e: unknown) {
          // Earlier batches did move; keep their count and go on with the rest.
          report.failed.push(typeof e === 'string' ? e : toErr(e));
          continue;
        }
        report.moved += part.moved;
        report.unchanged += part.unchanged;
        report.recategorized += part.recategorized;
        report.failed.push(...part.failed);
        // Each batch saves the same lists, so one shown says it for all.
        report.warning ??= part.warnings[0] ?? null;
      }
      if (report.moved > 0) {
        toastSuccess(
          targets.length === 1
            ? m.library_moved_one({ name: targets[0].name, folder })
            : plural(report.moved, {
                one: () => m.library_moved_count_one({ folder, count: formatNumber(report.moved) }),
                oneShowsCount: true,
                other: () => m.library_moved_count_other({ count: formatNumber(report.moved), folder }),
              }),
        );
      } else if (report.failed.length === 0 && filedAlready) {
        toastInfo(m.library_move_already_there({ folder }));
      } else if (report.failed.length === 0) {
        // The Library files a file that stays put under the category too.
        toastSuccess(m.library_category_set_in_place({ category: downloadCategoryLabel(category), folder }));
      }
      if (report.failed.length === 1) {
        toastError(translateError(report.failed[0], m.transfers_operation_failed()));
      } else if (report.failed.length > 1) {
        toastError(m.library_move_failed_many({
          count: formatNumber(report.failed.length),
          detail: translateError(report.failed[0], m.transfers_operation_failed()),
        }));
      }
      if (report.warning) toastWarning(translateError(report.warning, m.transfers_operation_failed()));
      // Moving files does not change how they are shared; say so when the
      // destination would have shared them differently.
      if (report.moved + report.unchanged > 0 && category !== 'None') {
        const choice = $appSettings?.share_completed_downloads === false
          ? 'off'
          : $appSettings?.download_category_sharing?.[category];
        const label = downloadCategoryLabel(category);
        if (choice === 'off' && targets.some((t) => t.shared)) {
          toastInfo(m.library_move_sharing_kept_off({ category: label }));
        } else if (choice === 'friends' && targets.some((t) => t.shared && !t.friends_only)) {
          toastInfo(m.library_move_sharing_kept_friends({ category: label }));
        }
      }
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      await refresh();
      movedAway = null;
      bulkBusy = false;
    }
  }

  let categoriesOpen = $state(false);
  let userCategories = $derived($appSettings?.download_categories ?? []);
  /** Library files under each category, as the Category column files them:
   *  what Apply in the dialog works on. Only while it is open. */
  let categoryCounts = $derived.by(() => {
    const out: Record<string, number> = {};
    if (!categoriesOpen) return out;
    for (const f of files) {
      const category = fileCategoryOf(f);
      if (category) out[category] = (out[category] ?? 0) + 1;
    }
    return out;
  });

  async function addCategory(name: string, ownFolder: boolean) {
    const { folderError } = await addUserCategory(name, ownFolder);
    if (folderError) throw folderError;
  }

  const categoryListFormat = new Intl.ListFormat(getLocale(), { style: 'short', type: 'conjunction' });

  /** The categories whose folder a sidebar folder is, for its marker. */
  function categoriesOfTreeFolder(path: string): string[] {
    const subdir = downloadsSubdirOf(`${path}/_`, finishedIn, IS_WINDOWS);
    return subdir ? categoriesWithFolder(subdir, categoryFolders, IS_WINDOWS) : [];
  }

  /** Every category folder that is set, as a path, so the tree shows one
   *  before a download has landed in it: set up, it is somewhere to look. */
  let categoryFolderPaths = $derived.by(() => {
    const downloads = finishedIn[0];
    if (!downloads) return [] as string[];
    const sep = downloads.includes('\\') && !downloads.includes('/') ? '\\' : '/';
    const seen = new Set<string>();
    const out: string[] = [];
    for (const category of Object.keys(categoryFolders)) {
      const subdir = categorySubdir(category, categoryFolders);
      if (subdir.length === 0) continue;
      const path = [downloads, ...subdir].join(sep);
      const key = IS_WINDOWS ? path.toLowerCase() : path;
      if (!seen.has(key)) {
        seen.add(key);
        out.push(path);
      }
    }
    return out;
  });

  /** Soft confirm when copying a very large link list to the clipboard. */
  const COPY_ALL_LINKS_CONFIRM_AT = 5_000;

  // The backend rejects any single `format_ed2k_links` call over
  // MAX_ED2K_LINK_BATCH (50,000) while the library scan cap is 100,000, so an
  // unchunked call makes "Copy All Links" fail outright on exactly the
  // libraries the button is most useful for. The backend joins with '\n' and
  // emits no trailing newline, so joining chunks reproduces the same output.
  const ED2K_LINK_IPC_BATCH = 10_000;
  async function formatEd2kLinksChunked(
    entries: Array<{ name: string; size: number; hash: string; emberFileHash?: string | null; aichHash?: string | null }>,
  ): Promise<string> {
    if (entries.length <= ED2K_LINK_IPC_BATCH) return formatEd2kLinks(entries);
    const parts: string[] = [];
    for (let start = 0; start < entries.length; start += ED2K_LINK_IPC_BATCH) {
      parts.push(await formatEd2kLinks(entries.slice(start, start + ED2K_LINK_IPC_BATCH)));
    }
    return parts.join('\n');
  }

  let copyingAllLibraryLinks = $state(false);

  // Read from `sortedFiles`, not `filteredFiles`: the button says it copies the
  // current view, and the table renders the sorted list, so copying the filtered
  // one handed back scan order instead of what the user was looking at. Same set
  // either way, so the count beside the button is unchanged; only the order is.
  // Deduping over the sorted list also keeps the topmost of a duplicate pair,
  // which is the one the user can see.
  let filteredHashedFiles = $derived.by(() => {
    const seen = new Set<string>();
    const out: FileInfo[] = [];
    for (const f of sortedFiles) {
      const h = f.hash?.trim();
      if (!h || seen.has(h)) continue;
      seen.add(h);
      out.push(f);
    }
    return out;
  });

  async function copyAllLibraryLinks() {
    if (copyingAllLibraryLinks) return;
    const targets = filteredHashedFiles;
    if (targets.length === 0) {
      toastWarning(m.library_copy_all_none());
      return;
    }
    if (targets.length >= COPY_ALL_LINKS_CONFIRM_AT) {
      const confirmed = await askConfirm(
        m.library_copy_all_confirm({ count: formatNumber(targets.length) }),
        m.library_copy_all_confirm_title(),
        { confirmLabel: m.common_copy(), danger: false },
      );
      if (!confirmed) return;
    }
    copyingAllLibraryLinks = true;
    try {
      const text = await formatEd2kLinksChunked(
        targets.map((f) => ({ name: f.name, size: f.size, hash: f.hash, emberFileHash: f.ember_file_hash || undefined }))
      );
      if (!(await writeClipboard(text))) {
        toastError(m.library_copy_failed());
        return;
      }
      reportCopied(targets, copiedLinksText(targets.length));
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      copyingAllLibraryLinks = false;
    }
  }

  async function onFoldersPicked(selected: SharedFolderPick) {
    try {
      if (!mounted) return;
      // Part of the selection did not land. The rest is reported below, so
      // this is the only place the user would learn about it.
      const failed = selected.failed ?? [];
      if (failed.length > 0) toastError(toErr(failed[0]));
      // The in-app explorer marks already-shared folders, but the system-dialog
      // fallback cannot, so a selection that changed nothing still needs a toast.
      if (selected.already_shared.length === 1) {
        const path = selected.already_shared[0];
        toastInfo(m.library_folder_already_shared({
          name: path.split(/[\\/]/).filter(Boolean).pop() || path,
        }));
      } else if (selected.already_shared.length > 1) {
        toastInfo(m.library_folders_already_shared({
          count: formatNumber(selected.already_shared.length),
        }));
      }
      const sharedFiles = selected.files_shared ?? [];
      if (sharedFiles.length > 0) {
        const folderNames = new Set(sharedFiles.map(parentFolderName));
        if (folderNames.size === 1) {
          const name = [...folderNames][0];
          toastSuccess(plural(sharedFiles.length, {
            one: () => m.library_shared_from_one({ name, count: formatNumber(sharedFiles.length) }),
            oneShowsCount: true,
            other: () => m.library_shared_from_other({ count: formatNumber(sharedFiles.length), name }),
          }));
        } else {
          toastSuccess(plural(sharedFiles.length, {
            one: () => m.library_shared_one({ count: formatNumber(sharedFiles.length) }),
            oneShowsCount: true,
            other: () => m.library_shared_other({ count: formatNumber(sharedFiles.length) }),
          }));
        }
      }
      if (selected.added.length === 0) {
        if (sharedFiles.length > 0 && mounted) await refresh();
        return;
      }
      stoppedByUser = false;
      hashingStateEpoch += 1;
      scanning = true;
      scanTruncated = false;
      if (mounted) await refresh();
    } catch (e: unknown) {
      if (mounted) {
        scanning = false;
        toastError(toErr(e));
      }
    }
  }

  function handleAddFolder() {
    addFolderOpen = true;
  }

  /** Folders with a priority change running, and the pick made since for
   *  each. Arrowing through the closed select fires a change per step; one
   *  runs at a time per folder and only the latest waiting one follows it. */
  const folderPriorityBusy = new Set<string>();
  const folderPriorityNext = new Map<string, { priority: string; el?: HTMLSelectElement }>();

  async function handleSetFolderPriority(path: string, priority: string, el?: HTMLSelectElement) {
    if (folderPriorityBusy.has(path)) {
      folderPriorityNext.set(path, { priority, el });
      return;
    }
    folderPriorityBusy.add(path);
    try {
      await applyFolderPriority(path, priority, el);
    } finally {
      folderPriorityBusy.delete(path);
      const next = folderPriorityNext.get(path);
      folderPriorityNext.delete(path);
      if (next && mounted && next.priority !== (folderPriorities[path] ?? '')) {
        void handleSetFolderPriority(path, next.priority, next.el);
      }
    }
  }

  async function applyFolderPriority(path: string, priority: string, el?: HTMLSelectElement) {
    const previous = folderPriorities[path] ?? '';
    // One arrow press on the closed list is enough to get here, and what was
    // set on single files does not come back.
    const own = priority
      ? files.filter((f) =>
          isPathInFolder(f.path, path) && f.priority !== (previous || 'normal') && f.priority !== priority,
        ).length
      : 0;
    if (own > 0) {
      const name = shownFolderPath(path);
      const confirmed = await askConfirm(
        plural(own, {
          one: () => m.library_confirm_folder_priority_one({ name, count: formatNumber(own) }),
          oneShowsCount: true,
          other: () => m.library_confirm_folder_priority_other({ name, count: formatNumber(own) }),
        }),
        m.library_confirm_folder_priority_title(),
        { confirmLabel: m.library_confirm_folder_priority_replace(), danger: false },
      );
      if (!mounted) return;
      if (!confirmed) {
        folderPriorityNext.delete(path);
        if (el) el.value = previous;
        return;
      }
    }
    try {
      const count = await setFolderPriority(path, priority);
      if (!mounted) return;
      if (priority) {
        folderPriorities = { ...folderPriorities, [path]: priority };
        toastSuccess(plural(count, {
          one: () => m.library_folder_priority_set_one({ count: formatNumber(count) }),
          oneShowsCount: true,
          other: () => m.library_folder_priority_set({ count: formatNumber(count) }),
        }));
      } else {
        const next = { ...folderPriorities };
        delete next[path];
        folderPriorities = next;
        toastSuccess(m.library_folder_priority_cleared());
      }
      await refresh();
    } catch (e: unknown) {
      if (mounted) {
        toastError(toErr(e));
        // Svelte only rewrites a one-way `value={...}` when the expression
        // itself changes; it never reconciles against the DOM. `folderPriorities`
        // is untouched on failure, so without this the select would keep showing
        // the rejected choice permanently — a later refresh doesn't clear it.
        // A pick still waiting to run is left showing.
        if (el && !folderPriorityNext.has(path)) el.value = previous;
      }
    }
  }

  async function handleRemoveFolder(path: string) {
    const stats = shareFileCounts.get(path) ?? 0;
    try {
      const displayName = path.split(/[\\/]/).filter(Boolean).pop() || path;
      // The whole path: two shared folders can have the same name.
      const name = shownFolderPath(path);
      const body = stats > 0
        ? plural(stats, {
            one: () => m.library_confirm_remove_folder_one({ name, count: formatNumber(stats) }),
            oneShowsCount: true,
            other: () => m.library_confirm_remove_folder_other({ name, count: formatNumber(stats) }),
          })
        : m.library_confirm_remove_folder_empty({ name });
      const confirmed = await askConfirm(body, m.library_remove_folder_title(), { confirmLabel: m.common_remove() });
      if (!confirmed || !mounted) return;
      await removeSharedFolder(path);
      if (!mounted) return;
      if (filterFolder !== null && (pathsEqualForFolder(filterFolder, path) || isPathInFolder(filterFolder, path))) filterFolder = null;
      toastSuccess(m.library_folder_removed({ name: displayName }));
      await refresh();
    } catch (e: unknown) {
      if (mounted) toastError(toErr(e));
    }
  }

  async function handleReload() {
    if (reloading) return;
    reloading = true;
    error = null;
    // An explicit reload is a fresh user-initiated rescan, so clear any
    // prior "stopped by user" state. Otherwise the progress listener and
    // the scan-status poll (both gated on !stoppedByUser) stay suppressed,
    // leaving the reload to run invisibly while the "hashing stopped"
    // banner lingers.
    stoppedByUser = false;
    hashingStateEpoch += 1;
    scanning = true;
    scanTruncated = false;
    try {
      await reloadSharedFiles();
    } catch (e: unknown) {
      // The success path clears `scanning` via the background hash-progress
      // "done" event, but on an invoke failure no such event fires — clear it
      // here so the scanning banner doesn't linger until the 3s status poll.
      if (mounted) {
        scanning = false;
        toastError(toErr(e));
        await syncHashingPaused();
      }
    } finally {
      if (mounted) reloading = false;
    }
  }

  /** Guards the Reload button only. The rescan itself runs on in the backend
   *  and reports through `scanning`; this just stops a second click stacking
   *  another one on top of it. */
  let reloading = $state(false);

  let stopConfirmVisible = $state(false);
  let stoppingHashing = $state(false);
  // A pass that finishes while the Stop confirmation is up leaves nothing to
  // confirm; the banner would only stand there, over the Resume banner.
  $effect(() => {
    if (stopConfirmVisible && !scanning && !hashProgress) stopConfirmVisible = false;
  });
  /** A `preview_stop_hashing` round trip is in flight. Keeps Stop from being
   *  pressed twice while it waits. */
  let stopPreviewPending = $state(false);
  /** Folders that would actually lose files, resolved before the dialog opens.
   *  Empty means stopping is free — which is the usual case, and the case the
   *  dialog used to warn about anyway. */
  let stopAtRiskFolders = $state<string[]>([]);
  /** Set when the preview failed, so the dialog falls back to the cautious
   *  wording instead of promising something it could not check. */
  let stopConfirmUnknown = $state(false);
  /** Folder names the stop dialog spells out before it starts counting. */
  const STOP_FOLDERS_NAMED = 3;

  /** The at-risk folders, by name, for the confirmation banner.
   *
   *  Named rather than counted because "two folders" tells the user nothing
   *  they can act on, and the whole point of this dialog is to let them decide.
   *  The cap only bites from the fifth: replacing a fourth name with "and 1
   *  more" is longer *and* less informative. Full paths are on the title
   *  attribute, since two shares can end in the same folder name. */
  function stopAtRiskLabel(): string {
    const names = stopAtRiskFolders.map((folder) => folderDisplayName(folder));
    if (names.length <= STOP_FOLDERS_NAMED + 1) {
      return names.join(', ');
    }
    const shown = names.slice(0, STOP_FOLDERS_NAMED);
    shown.push(
      m.library_stop_confirm_more_folders({
        count: formatNumber(names.length - STOP_FOLDERS_NAMED),
      }),
    );
    return shown.join(', ');
  }

  async function handleStopRequest() {
    // The preview is an IPC round trip and the button stays mounted for its
    // duration, so without a guard a double-click issues two previews whose
    // replies race and the banner can end up describing the wrong one.
    if (stopPreviewPending) return;
    stopPreviewPending = true;
    // Ask what stopping would cost before saying anything about it. The dialog
    // warned unconditionally, so a user upgrading a large library — where every
    // file is queued for a one-time digest top-up and none of them can be lost —
    // was told they would lose folders, and left a multi-day pass running
    // because of it.
    // Cleared per attempt: the Stop button stays clickable while the banner is
    // open, so a retry after a failed preview would otherwise keep warning on
    // the strength of the attempt before it.
    stopConfirmUnknown = false;
    try {
      stopAtRiskFolders = await previewStopHashing();
    } catch {
      // Couldn't tell: warn rather than reassure.
      stopAtRiskFolders = [];
      stopConfirmUnknown = true;
    } finally {
      stopPreviewPending = false;
    }
    // Only offer the confirmation if there is still something to stop. The
    // round trip above is long enough for the pass to have finished on its
    // own, and confirming then would call `stopHashing()` against nothing.
    if (scanning || hashProgress) {
      stopConfirmVisible = true;
    }
  }

  async function handleStopTopUp() {
    try {
      await stopHashTopUp();
      hashTopUp = null;
      toastInfo(m.library_digest_backfill_stopped());
    } catch (e: unknown) { toastError(toErr(e)); }
  }

  function handleStopCancel() {
    stopConfirmVisible = false;
    stopConfirmUnknown = false;
  }

  async function handleStopConfirm() {
    stopConfirmVisible = false;
    stopConfirmUnknown = false;
    // The pass may have finished while the banner was up. Stopping nothing
    // would still pause hashing, and hold the file watcher's rescans with it.
    if (!scanning && !hashProgress) return;
    stoppingHashing = true;
    try {
      await stopHashing();
      scanning = false;
      hashProgress = null;
      // `stop_hashing` cancels the digest pass too — stopping means stopping
      // the reads, and that pass reads from the same drives. Clear the note
      // with it: `stoppedByUser` (set just below) is what gates `runScanPoll`,
      // the only thing that ever writes this, so a note left standing here
      // would keep claiming background disk work was running, at a frozen
      // count, until Resume / Reload / Add folder or a revisit.
      hashTopUp = null;
      stoppedByUser = true;
      // Only the poll clears it, and that rests while stopped.
      hashingUnconfirmed = false;
      hashingStateEpoch += 1;
      // Keep `stoppedByUser` true: it's exactly what gates the "Resume
      // hashing" banner. Clearing it here (the old behaviour) meant the
      // banner never appeared after a successful stop, so a half-hashed
      // library could only be resumed via a full reload. It's cleared on
      // the next explicit user action (Resume / Reload / Add folder).
      if (mounted) await refresh();
    } catch (e: unknown) {
      if (mounted) toastError(toErr(e));
    } finally {
      stoppingHashing = false;
    }
  }

  async function handleResume() {
    stoppedByUser = false;
    hashingStateEpoch += 1;
    scanning = true;
    scanTruncated = false;
    try {
      await resumeHashing();
      await refresh();
    } catch (e: unknown) {
      if (!mounted) return;
      toastError(toErr(e));
      scanning = false;
      await syncHashingPaused();
    }
  }

  /** After a Resume or Reload that failed, take the backend's word on whether
   *  hashing is still paused: a refusal (another pass still winding down) leaves
   *  it paused, and the Resume banner must come back or nothing can restart it. */
  async function syncHashingPaused() {
    const epoch = hashingStateEpoch;
    try {
      const paused = await getHashingPaused();
      if (mounted && hashingStateEpoch === epoch) stoppedByUser = paused;
    } catch {
      /* unknown: leave the state the action set */
    }
  }

  // Structural filter indices computed over `treeFiles` (not `files`), so
  // `shared-file-stats` upload counter ticks never re-run string/path/scope
  // predicates over tens of thousands of rows when `!showNeverRequestedOnly`.
  let structuralFilteredIndices = $derived.by((): number[] | null => {
    const q = foldForSearch(debouncedQuery.trim());
    const hasFolder = !!filterFolder;
    const folder = filterFolder;
    const hasQuery = q.length > 0;
    const hasType = typeFilter !== 'All';
    const dupOnly = showDuplicatesOnly;
    const missOnly = showMissingOnly;
    const scope = shareScopeFilter;
    const hasScope = scope !== 'all';
    const hasSize = sizeFilter !== 'any';
    const [minSize, maxSize] = SIZE_FILTERS[sizeFilter];
    const category = activeCategoryFilter;
    const hasCategory = category !== '';
    if (!hasFolder && !hasQuery && !hasType && !dupOnly && !missOnly && !hasScope && !hasSize && !hasCategory) {
      return null;
    }
    const normalizedFolder = hasFolder ? normalizePathForMatch(folder!) : '';
    const out: number[] = [];
    for (let i = 0; i < treeFiles.length; i++) {
      const f = treeFiles[i];
      if (hasFolder && !rowInFolder(f, normalizedFolder)) continue;
      if (hasQuery && !f.matchName.includes(q)) continue;
      if (hasType && f.matchType !== typeFilter) continue;
      if (hasSize && (f.size < minSize || f.size >= maxSize)) continue;
      if (dupOnly && (!f.hash || !duplicateHashes.has(f.hash))) continue;
      if (missOnly && !missingPathSet.has(f.path)) continue;
      if (hasScope && shareScopeOf(f) !== scope) continue;
      if (hasCategory && !inCategoryFilter(fileCategoryOf(f), category)) continue;
      out.push(i);
    }
    return out;
  });

  let filteredFiles = $derived.by(() => {
    const indices = structuralFilteredIndices;
    if (!showNeverRequestedOnly) {
      if (indices === null) return files;
      const out: LibraryRow[] = new Array(indices.length);
      for (let i = 0; i < indices.length; i++) out[i] = files[indices[i]];
      return out;
    }
    if (indices === null) return files.filter(neverRequested);
    const out: LibraryRow[] = [];
    for (const idx of indices) {
      const row = files[idx];
      if (row && neverRequested(row)) out.push(row);
    }
    return out;
  });

  let libraryTotalSize = $derived.by(() => {
    let bytes = 0;
    for (const f of treeFiles) bytes += f.size;
    return bytes;
  });

  function filesCountLabel(count: number): string {
    return plural(count, {
      one: () => m.library_stat_files_one({ count: formatNumber(count) }),
      oneShowsCount: true,
      few: () => m.library_stat_files_few({ count: formatNumber(count) }),
      other: () => m.library_stat_files({ count: formatNumber(count) }),
    });
  }

  /** The folder card's "N not shared": the files behind that count. */
  function showNotSharedIn(folder: string | null) {
    filterFolder = folder;
    pendingShareScope = null;
    shareScopeFilter = 'not_shared';
  }

  let neverRequestedCount = $derived.by(() => {
    void treeFiles;
    void neverRequestedBump;
    const rows = untrack(() => files);
    let n = 0;
    for (const f of rows) if (neverRequested(f)) n++;
    return n;
  });

  /** Files per category, '' for none, for the labels in the Category filter. */
  let libraryCategoryCounts = $derived.by(() => {
    const counts = new Map<string, number>();
    for (const f of treeFiles) {
      const category = fileCategoryOf(f);
      counts.set(category, (counts.get(category) ?? 0) + 1);
    }
    return counts;
  });

  /** Counts per sharing state, for the labels in the sharing-state filter. */
  let shareScopeCounts = $derived.by(() => {
    const counts: Record<Exclude<ShareScopeFilter, 'all'>, number> = { not_shared: 0, friends_only: 0, unpublished: 0, hashing: 0 };
    for (const f of treeFiles) {
      const scope = shareScopeOf(f);
      if (scope) counts[scope]++;
    }
    return counts;
  });

  $effect(() => {
    const pending = pendingShareScope;
    if (!pending || !initialLoadDone) return;
    const matches = shareScopeCounts[pending] > 0;
    untrack(() => {
      pendingShareScope = null;
      if (matches) shareScopeFilter = pending;
    });
  });

  let hasActiveLibraryFilters = $derived(!!filterFolder || !!searchQuery.trim() || typeFilter !== 'All' || sizeFilter !== 'any' || showDuplicatesOnly || showMissingOnly || showNeverRequestedOnly || shareScopeFilter !== 'all' || activeCategoryFilter !== '');
  let libraryHashedCount = $derived.by(() => {
    let hashed = 0;
    for (const f of treeFiles) if (f.hash) hashed++;
    return hashed;
  });
  let allHashedFilesSelected = $derived.by(() => {
    const list = collectionFilteredFiles;
    if (list.length === 0) return false;
    return list.every(f => selectedFileHashes.has(f.hash));
  });

  function clearLibraryFilters() {
    filterFolder = null;
    searchQuery = '';
    typeFilter = 'All';
    sizeFilter = 'any';
    categoryFilter = '';
    showDuplicatesOnly = false;
    showMissingOnly = false;
    pendingRestoreMissingOnly = false;
    showNeverRequestedOnly = false;
    shareScopeFilter = 'all';
    pendingShareScope = null;
  }

  // --- Multi-select ---
  let checkedPaths: Set<string> = $state(new Set());
  let lastClickedPath: string | null = $state(null);
  // Serialises bulk operations: each awaits an IPC then a `refresh()`, so a
  // double-click (or a second action before the first settles) could fire
  // overlapping mutations against the same selection. Bulk buttons are
  // disabled while this is true.
  let bulkBusy = $state(false);
  let checkedCount = $derived.by(() => {
    return checkedPaths.size;
  });
  // The selection counts read no upload counter, so they walk `treeFiles` and
  // are not redone on every `shared-file-stats` tick.
  let checkedHashedCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && f.hash) n++;
    return n;
  });
  /** What the selection weighs, for the bulk bar: worth knowing before a
   *  Delete or a collection. */
  let checkedTotalSize = $derived.by(() => {
    let bytes = 0;
    for (const p of checkedPaths) {
      const i = rowIndexByPath.get(p);
      if (i !== undefined) bytes += treeFiles[i].size;
    }
    return bytes;
  });
  /** Checked files of a type that is never shared. */
  let checkedNeverSharedCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && f.never_shared) n++;
    return n;
  });
  let checkedRestrictCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && f.hash && isShareChosen(f) && !f.friends_only) n++;
    return n;
  });
  let checkedUnrestrictCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && f.hash && isShareChosen(f) && f.friends_only) n++;
    return n;
  });
  let checkedUnshareCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && f.hash && isShareChosen(f)) n++;
    return n;
  });
  let checkedShareCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && canShare(f)) n++;
    return n;
  });
  let checkedShareRestrictedCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && canShare(f) && f.friends_only) n++;
    return n;
  });
  /** Checked, hashed files the tag could go on, and ones it could come off. */
  let checkedTaggableCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && f.hash && !hasEmberTag(f.name)) n++;
    return n;
  });
  let checkedUntaggableCount = $derived.by(() => {
    let n = 0;
    for (const f of treeFiles) if (checkedPaths.has(f.path) && f.hash && hasEmberTag(f.name)) n++;
    return n;
  });
  // Selections persist across filter changes and bulk actions operate on the
  // whole selection, not just the visible rows (see getCheckedFiles, which
  // filters `files`, not `sortedFiles`). Count how many checked files are
  // hidden by the active filter so the bulk bar can say so and offer to
  // reveal them — the destructive paths report the true total either way.
  let checkedHiddenCount = $derived.by(() => {
    if (!hasActiveLibraryFilters || checkedPaths.size === 0) return 0;
    const visible = new Set(sortedFiles.map((f) => f.path));
    let n = 0;
    for (const p of checkedPaths) {
      if (!visible.has(p) && rowIndexByPath.has(p)) n++;
    }
    return n;
  });

  function toggleCheck(path: string, shiftKey: boolean) {
    if (shiftKey && lastClickedPath) {
      const list = sortedFiles;
      const startIdx = list.findIndex(f => f.path === lastClickedPath);
      const endIdx = list.findIndex(f => f.path === path);
      if (startIdx !== -1 && endIdx !== -1) {
        const lo = Math.min(startIdx, endIdx);
        const hi = Math.max(startIdx, endIdx);
        const next = new Set(checkedPaths);
        for (let i = lo; i <= hi; i++) next.add(list[i].path);
        checkedPaths = next;
        lastClickedPath = path;
        return;
      }
    }
    const next = new Set(checkedPaths);
    if (next.has(path)) next.delete(path);
    else next.add(path);
    checkedPaths = next;
    lastClickedPath = path;
  }

  function clearChecked() { checkedPaths = new Set(); lastClickedPath = null; }

  let allFilteredChecked = $derived.by(() => {
    if (sortedFiles.length === 0) return false;
    return sortedFiles.every(f => checkedPaths.has(f.path));
  });
  let someFilteredChecked = $derived.by(() => {
    return sortedFiles.some(f => checkedPaths.has(f.path));
  });

  function toggleCheckAll() {
    if (allFilteredChecked) {
      // Deselect only the currently-visible (filtered) rows. Selections hidden
      // by the active filter persist by design (see `checkedHiddenCount`), so
      // a blanket `new Set()` would wrongly drop them.
      const next = new Set(checkedPaths);
      for (const f of sortedFiles) next.delete(f.path);
      checkedPaths = next;
    } else {
      // Merge the visible rows into the existing selection rather than
      // replacing it, so rows checked under a different filter aren't lost.
      checkedPaths = new Set([...checkedPaths, ...sortedFiles.map(f => f.path)]);
    }
    lastClickedPath = null;
  }

  function getCheckedFiles(): FileInfo[] {
    return files.filter(f => checkedPaths.has(f.path));
  }

  /**
   * How far the running bulk action has got, or `null` when none is running.
   *
   * A large selection spends seconds inside the IPC loop below, and disabling
   * the toolbar was the only sign of it — which reads as a hung window rather
   * than as work in progress. Reported from `runBulkBatches` because every bulk
   * action funnels through it, so none of them can forget to.
   */
  let bulkProgress = $state<{ done: number; total: number } | null>(null);

  const BULK_IPC_BATCH_SIZE = 10_000;
  async function runBulkBatches(
    targets: FileInfo[],
    action: (paths: string[]) => Promise<number>,
  ): Promise<number> {
    let changed = 0;
    bulkProgress = { done: 0, total: targets.length };
    try {
      for (let start = 0; start < targets.length; start += BULK_IPC_BATCH_SIZE) {
        const slice = targets.slice(start, start + BULK_IPC_BATCH_SIZE);
        changed += await action(slice.map((file) => file.path));
        bulkProgress = { done: Math.min(start + slice.length, targets.length), total: targets.length };
      }
    } finally {
      bulkProgress = null;
    }
    return changed;
  }

  async function bulkSetPriority(priority: FileInfo['priority']) {
    if (bulkBusy) return;
    const checked = getCheckedFiles();
    const targets = checked.filter(f => !!f.hash);
    if (targets.length === 0) {
      toastWarning(checked.some(f => !f.hash) ? selectionUnhashedText() : m.library_no_hashed_in_selection());
      return;
    }
    bulkBusy = true;
    try {
      const count = await runBulkBatches(
        targets,
        (paths) => batchSetPriority(paths, priority),
      );
      toastSuccess(plural(count, {
        one: () => m.library_set_priority_one({ priority: priorityLabel(priority), count: formatNumber(count) }),
        oneShowsCount: true,
        other: () => m.library_set_priority_other({ priority: priorityLabel(priority), count: formatNumber(count) }),
      }));
    } catch (e: unknown) { toastError(toErr(e)); }
    finally {
      // Earlier batches may have committed before a later IPC batch failed.
      // Always reconcile the table with the backend, not only on full success.
      await refresh();
      bulkBusy = false;
    }
  }

  async function bulkUnshare() {
    if (bulkBusy) return;
    const checked = getCheckedFiles();
    const targets = checked.filter(f => !!f.hash && isShareChosen(f));
    if (targets.length === 0) {
      if (checked.some(f => !f.hash)) toastWarning(selectionUnhashedText());
      else if (checked.length > 0) toastWarning(m.library_selection_none_shared());
      else toastWarning(m.library_no_hashed_in_selection());
      return;
    }
    bulkBusy = true;
    const copies = sharedCopiesOf(targets);
    // Kept per batch: one that fails leaves those before it unshared, and
    // those still need saying, with their Undo.
    let count = 0;
    const donePaths = new Set<string>();
    try {
      await runBulkBatches(targets, async (paths) => {
        const changed = await batchUnshare(paths);
        count += changed;
        for (const path of paths) donePaths.add(path);
        return changed;
      });
    } catch (e: unknown) { toastError(toErr(e)); }
    finally {
      if (donePaths.size > 0) {
        const doneHashes = new Set(targets.filter((f) => donePaths.has(f.path)).map((f) => f.hash));
        offerUnshareUndo(unsharedText(count), copies.filter((f) => doneHashes.has(f.hash)));
      }
      await refresh();
      bulkBusy = false;
    }
  }

  /** The shared rows an unshare of `targets` takes down. Sharing follows the
   *  content, so that is every shared copy of it, not only the rows named. */
  function sharedCopiesOf(targets: FileInfo[]): FileInfo[] {
    const hashes = new Set(targets.map((f) => f.hash).filter(Boolean));
    return files.filter((f) => isShareChosen(f) && hashes.has(f.hash));
  }

  /** Report an unshare, with Undo sharing `copies` again. Unsharing no longer
   *  takes anything out of the Library, so it is undone instead of confirmed. */
  function offerUnshareUndo(message: string, copies: FileInfo[]) {
    if (copies.length === 0) {
      toastSuccess(message);
      return;
    }
    addActionToast(
      'success',
      message,
      {
        label: m.common_undo(),
        undo: true,
        // Waits its turn like the tag's Undo: `runBulkBatches` reports into
        // the one progress slot, which a running bulk action is using.
        run: () => void whenBulkIdle().then(() => reshareCopies(copies)),
      },
      () => {},
    );
  }

  async function reshareCopies(copies: FileInfo[]) {
    if (bulkBusy) return;
    bulkBusy = true;
    try {
      const count = await runBulkBatches(copies, shareLibraryFiles);
      toastSuccess(plural(count, {
        one: () => m.library_shared_one({ count: formatNumber(count) }),
        oneShowsCount: true,
        other: () => m.library_shared_other({ count: formatNumber(count) }),
      }));
    } catch (e: unknown) { toastError(toErr(e)); }
    finally {
      await refresh();
      bulkBusy = false;
    }
  }

  /** Share the checked files that are not shared. `keep` leaves the ones that
   *  are friends-only so; the others set it for all of them, each batch before
   *  it is shared, so none is offered to everyone on the way. */
  async function bulkShare(mode: 'keep' | 'friends' | 'everyone' = 'keep') {
    if (bulkBusy) return;
    const checked = getCheckedFiles();
    const targets = checked.filter(canShare);
    const neverShared = checked.filter((f) => f.never_shared).length;
    if (targets.length === 0) {
      if (neverShared > 0) toastWarning(neverSharedSkippedText(neverShared));
      else if (checked.some(f => !f.hash)) toastWarning(selectionUnhashedText());
      else if (checked.length > 0) toastWarning(m.library_selection_none_unshared());
      else toastWarning(m.library_no_hashed_in_selection());
      return;
    }
    const friendsOnly = mode === 'friends' || (mode === 'keep' && targets.every((f) => f.friends_only));
    bulkBusy = true;
    try {
      const count = await runBulkBatches(targets, async (paths) => {
        if (mode !== 'keep') await setFilesFriendsOnly(paths, mode === 'friends');
        return shareLibraryFiles(paths);
      });
      toastSuccess(friendsOnly
        ? plural(count, {
            one: () => m.library_shared_friends_one({ count: formatNumber(count) }),
            oneShowsCount: true,
            other: () => m.library_shared_friends_other({ count: formatNumber(count) }),
          })
        : plural(count, {
            one: () => m.library_shared_one({ count: formatNumber(count) }),
            oneShowsCount: true,
            other: () => m.library_shared_other({ count: formatNumber(count) }),
          }));
      if (neverShared > 0) toastInfo(neverSharedSkippedText(neverShared));
    } catch (e: unknown) { toastError(toErr(e)); }
    finally {
      await refresh();
      bulkBusy = false;
    }
  }

  function neverSharedSkippedText(count: number): string {
    return plural(count, {
      one: () => m.library_never_shared_skipped_one({ count: formatNumber(count) }),
      oneShowsCount: true,
      other: () => m.library_never_shared_skipped_other({ count: formatNumber(count) }),
    });
  }

  function openSharingSettings() {
    void goto('/settings?section=library').catch((e) => console.warn('Failed to open settings:', e));
  }

  /**
   * Restrict the selection to mutual friends, or lift the restriction.
   * Only shared, hashed files can carry a scope — an unshared file is not
   * offered to anyone, and an unhashed one has no content identity to key on.
   */
  async function bulkFriendsOnly(friendsOnly: boolean) {
    if (bulkBusy) return;
    const checked = getCheckedFiles();
    const targets = checked.filter(f => !!f.hash && isShareChosen(f) && f.friends_only !== friendsOnly);
    if (targets.length === 0) {
      if (checked.some(f => !f.hash)) toastWarning(selectionUnhashedText());
      else if (checked.length > 0) toastWarning(m.library_selection_scope_unchanged());
      else toastWarning(m.library_no_hashed_in_selection());
      return;
    }
    bulkBusy = true;
    try {
      const count = await runBulkBatches(targets, paths => setFilesFriendsOnly(paths, friendsOnly));
      toastSuccess(
        friendsOnly
          ? plural(count, {
              one: () => m.library_friends_only_on_count_one({ count: formatNumber(count) }),
              oneShowsCount: true,
              other: () => m.library_friends_only_on_count({ count: formatNumber(count) }),
            })
          : plural(count, {
              one: () => m.library_friends_only_off_count_one({ count: formatNumber(count) }),
              oneShowsCount: true,
              other: () => m.library_friends_only_off_count({ count: formatNumber(count) }),
            }),
      );
    } catch (e: unknown) { toastError(toErr(e)); }
    finally {
      await refresh();
      bulkBusy = false;
    }
  }

  /** Rows of `targets` the active filters keep off screen. */
  function hiddenByFilters(targets: FileInfo[]): FileInfo[] {
    if (!hasActiveLibraryFilters) return [];
    const visible = new Set(sortedFiles.map((f) => f.path));
    return targets.filter((f) => !visible.has(f.path));
  }

  /** Delete names what it cannot show: a checked row a filter hides is
   *  deleted all the same. */
  function deleteHiddenNote(hidden: FileInfo[]): string {
    const names = hidden.slice(0, STOP_FOLDERS_NAMED).map((f) => f.name);
    if (hidden.length > STOP_FOLDERS_NAMED + 1) {
      names.push(m.library_stop_confirm_more_folders({ count: formatNumber(hidden.length - STOP_FOLDERS_NAMED) }));
    } else if (hidden.length === STOP_FOLDERS_NAMED + 1) {
      names.push(hidden[STOP_FOLDERS_NAMED].name);
    }
    const count = formatNumber(hidden.length);
    return plural(hidden.length, {
      one: () => m.library_confirm_delete_hidden_one({ count, names: names.join(', ') }),
      oneShowsCount: true,
      other: () => m.library_confirm_delete_hidden_other({ count, names: names.join(', ') }),
    });
  }

  /** Files per delete request; the backend takes up to 100. */
  const DELETE_BATCH = 20;
  /** Whether a delete under way can be stopped, or has been asked to. */
  let deleteStop = $state<'offered' | 'asked' | null>(null);

  async function bulkDelete() {
    if (bulkBusy) return;
    const targets = getCheckedFiles();
    if (targets.length === 0) return;
    const totalBytes = targets.reduce((sum, f) => sum + f.size, 0);
    bulkBusy = true;
    try {
      const size = formatSize(totalBytes);
      const count = formatNumber(targets.length);
      const recycleBin = binIsRecycleBin();
      // emberd deletes outright: nothing on a server empties its trash.
      const question = isServer || $appSettings?.delete_permanently
        ? plural(targets.length, recycleBin
          ? {
              one: () => m.library_confirm_delete_one_permanent({ size, count }),
              // Not `oneShowsCount`: the singular speaks of one file, so Russian 21, 31, … take `other`.
              few: () => m.library_confirm_delete_few_permanent({ count, size }),
              other: () => m.library_confirm_delete_other_permanent({ count, size }),
            }
          : {
              one: () => m.library_confirm_delete_one_permanent_trash({ size, count }),
              few: () => m.library_confirm_delete_few_permanent_trash({ count, size }),
              other: () => m.library_confirm_delete_other_permanent_trash({ count, size }),
            })
        : plural(targets.length, recycleBin
          ? {
              one: () => m.library_confirm_delete_one({ size, count }),
              // Not `oneShowsCount`: the singular speaks of one file, so Russian 21, 31, … take `other`.
              few: () => m.library_confirm_delete_few({ count, size }),
              other: () => m.library_confirm_delete_other({ count, size }),
            }
          : {
              one: () => m.library_confirm_delete_one_trash({ size, count }),
              few: () => m.library_confirm_delete_few_trash({ count, size }),
              other: () => m.library_confirm_delete_other_trash({ count, size }),
            });
      const hidden = hiddenByFilters(targets);
      const confirmed = await askConfirm(
        hidden.length > 0 ? `${question}\n\n${deleteHiddenNote(hidden)}` : question,
        m.library_delete_files_title(),
        { confirmLabel: m.common_delete() },
      );
      if (!confirmed) return;
      let deleted = 0;
      const deletedPaths = new Set<string>();
      const failures: string[] = [];
      // In parts, so Stop has somewhere to act and the count moves.
      const nameOf = new Map(targets.map((f) => [f.path, f.name]));
      bulkProgress = { done: 0, total: targets.length };
      deleteStop = 'offered';
      // Files a part was asked for, whatever came of it. A part whose answer
      // got lost may have been deleted all the same, so nothing is said of it.
      let tried = 0;
      for (let start = 0; start < targets.length; start += DELETE_BATCH) {
        // Read afresh: Stop is pressed while a part runs.
        if ((deleteStop as string | null) === 'asked') break;
        const part = targets.slice(start, start + DELETE_BATCH);
        let answered = 0;
        let kept = false;
        try {
          for (const outcome of await deleteSharedFiles(part.map((f) => f.path))) {
            answered++;
            if (outcome.error === null) {
              deleted++;
              deletedPaths.add(outcome.path);
            } else {
              failures.push(`${nameOf.get(outcome.path) ?? outcome.path}: ${toErr(outcome.error)}`);
              const code = codedErrorOf(outcome.error)?.code;
              kept ||= code === 'sharing_delete_declined' || code === 'sharing_delete_declined_trash';
            }
          }
        } catch (e: unknown) {
          failures.push(toErr(e));
          tried = start + part.length;
          break;
        }
        tried = start + answered;
        // "Keep file" in the backend's delete-permanently question (a file
        // the Recycle Bin will not take): the rest are very likely in the
        // same place, so stop rather than ask again for every one of them.
        if (kept || answered < part.length) break;
        bulkProgress = { done: start + answered, total: targets.length };
      }
      deleteStop = null;
      bulkProgress = null;
      const notTried = targets.length - tried;
      if (selectedPath && deletedPaths.has(selectedPath)) {
        selectedPath = neighbourOutside(selectedPath, deletedPaths);
      }
      // Files that failed, or were never tried after a "Keep file", stay
      // checked so a retry does not mean selecting them all again, as do any
      // checked while this ran.
      checkedPaths = new Set([...checkedPaths].filter((p) => !deletedPaths.has(p)));
      if (lastClickedPath && deletedPaths.has(lastClickedPath)) lastClickedPath = null;
      await refresh();
      if (deleted > 0) {
        const base = plural(deleted, {
          one: () => m.library_deleted_one({ count: formatNumber(deleted) }),
          oneShowsCount: true,
          other: () => m.library_deleted_other({ count: formatNumber(deleted) }),
        });
        toastSuccess(failures.length ? m.library_deleted_with_failures({ base, failed: formatNumber(failures.length) }) : base);
      }
      if (failures.length > 0) {
        toastError(failures[0]);
      }
      if (notTried > 0) {
        toastInfo(plural(notTried, {
          one: () => m.library_delete_not_tried_one({ count: formatNumber(notTried) }),
          oneShowsCount: true,
          other: () => m.library_delete_not_tried_other({ count: formatNumber(notTried) }),
        }));
      }
    } catch (e: unknown) { toastError(toErr(e)); }
    finally {
      deleteStop = null;
      bulkProgress = null;
      bulkBusy = false;
    }
  }

  /** The backend's cap on one tag request. */
  const MAX_TAG_BATCH = 5_000;

  /** The files a tag action from `f`'s menu applies to: the checked selection
   *  when `f` is in it, as for the other bulk actions, less those it would
   *  not change. */
  function emberTagTargets(f: FileInfo, add: boolean): FileInfo[] {
    const rows = ctxActsOnChecked(f) ? getCheckedFiles() : [f];
    return rows.filter((row) => !!row.hash && hasEmberTag(row.name) !== add);
  }

  async function bulkEmberTag(add: boolean) {
    if (bulkBusy) return;
    const checked = getCheckedFiles();
    const targets = checked.filter((f) => !!f.hash && hasEmberTag(f.name) !== add);
    if (targets.length === 0) {
      if (checked.some((f) => !f.hash)) toastWarning(selectionUnhashedText());
      else toastInfo(add ? m.library_tag_none_to_add() : m.library_tag_none_to_remove());
      return;
    }
    if (add && !(await confirmFirstEmberTag())) return;
    await applyEmberTag(targets.map((f) => f.path), add);
  }

  // The first time files are tagged, say what that does: it renames them on
  // disk, which nothing else on this page's toolbar does. Once is enough;
  // the tooltips say it after that.
  const TAG_EXPLAINED_KEY = 'library-tag-explained';
  let tagExplainOpen = $state(false);
  let tagExplainResolve: ((confirmed: boolean) => void) | null = null;

  function confirmFirstEmberTag(): Promise<boolean> {
    try {
      if (localStorage.getItem(TAG_EXPLAINED_KEY) === '1') return Promise.resolve(true);
    } catch {
      // No storage: ask every time rather than never.
    }
    tagExplainResolve?.(false);
    tagExplainOpen = true;
    return new Promise((resolve) => {
      tagExplainResolve = resolve;
    });
  }

  function settleTagExplain(confirmed: boolean) {
    const resolve = tagExplainResolve;
    tagExplainResolve = null;
    tagExplainOpen = false;
    if (confirmed) {
      try {
        localStorage.setItem(TAG_EXPLAINED_KEY, '1');
      } catch {
        // Asked again next time; nothing else depends on it.
      }
    }
    resolve?.(confirmed);
  }

  /** Add or remove the tag on `paths`, follow the selection to the new
   *  names, and offer Undo, which puts back exactly the names it changed. */
  async function applyEmberTag(paths: string[], add: boolean) {
    await runEmberTagRenames(paths, (batch) => tagLibraryFiles(batch, add), add);
  }

  /** Undo of {@link applyEmberTag}: each file gets back the exact name it had
   *  before, rather than the tag being worked out again. `add` is whether
   *  this puts the tag back on. */
  async function restoreEmberTagNames(renamed: { from: string; to: string }[], add: boolean) {
    await runEmberTagRenames(renamed, restoreLibraryFileNames, add);
  }

  async function runEmberTagRenames<T extends string | { to: string }>(
    items: T[],
    rename: (batch: T[]) => Promise<TagReport>,
    add: boolean,
  ) {
    // Waits on the other bulk actions as they wait on each other: a delete
    // or move over the same files would find paths already gone.
    if (items.length === 0 || bulkBusy) return;
    bulkBusy = true;
    // The list reloads while the renames run, before their new names are known.
    // An undo's files are at `to` until it gives them their old name back.
    const renaming = new Set(items.map((item) => (typeof item === 'string' ? item : item.to)));
    movedAway = new Map(files.filter((f) => !!f.hash && renaming.has(f.path)).map((f) => [f.path, f.hash]));
    const renamed: { from: string; to: string }[] = [];
    const failed: string[] = [];
    let warning: string | null = null;
    bulkProgress = { done: 0, total: items.length };
    try {
      for (let i = 0; i < items.length; i += MAX_TAG_BATCH) {
        const batch = items.slice(i, i + MAX_TAG_BATCH);
        try {
          const part = await rename(batch);
          renamed.push(...part.renamed);
          failed.push(...part.failed);
          // Each batch saves the same lists, so one shown says it for all.
          warning ??= part.warnings[0] ?? null;
        } catch (e: unknown) {
          // Earlier batches did rename; keep them and go on with the rest.
          failed.push(typeof e === 'string' ? e : toErr(e));
        }
        bulkProgress = { done: Math.min(i + batch.length, items.length), total: items.length };
      }
      followRenamedPaths(renamed);
      if (renamed.length > 0) {
        const count = formatNumber(renamed.length);
        const message = add
          ? plural(renamed.length, {
              one: () => m.library_tag_added_one({ count }),
              oneShowsCount: true,
              other: () => m.library_tag_added_other({ count }),
            })
          : plural(renamed.length, {
              one: () => m.library_tag_removed_one({ count }),
              oneShowsCount: true,
              other: () => m.library_tag_removed_other({ count }),
            });
        addActionToast(
          'success',
          message,
          {
            label: m.common_undo(),
            undo: true,
            // Waits its turn rather than being dropped: an Undo clicked while
            // another bulk action runs would otherwise do nothing at all.
            run: () => void whenBulkIdle().then(() => restoreEmberTagNames(renamed, !add)),
          },
          () => {},
        );
      } else if (failed.length === 0) {
        toastInfo(add ? m.library_tag_none_to_add() : m.library_tag_none_to_remove());
      }
      if (failed.length === 1) {
        toastError(translateError(failed[0], m.transfers_operation_failed()));
      } else if (failed.length > 1) {
        toastError(m.library_tag_failed_many({
          count: formatNumber(failed.length),
          detail: translateError(failed[0], m.transfers_operation_failed()),
        }));
      }
      if (warning) toastWarning(translateError(warning, m.transfers_operation_failed()));
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      bulkProgress = null;
      await refresh();
      movedAway = null;
      bulkBusy = false;
    }
  }

  async function whenBulkIdle(): Promise<void> {
    while (bulkBusy) await new Promise((resolve) => setTimeout(resolve, 200));
  }

  /** Files renamed since the load under way began. Its rows can be from before,
   *  and brought the old name back, closing the drawer on an unsaved comment. */
  let renamedDuringLoad = new Map<string, { to: string; hash: string }>();
  function noteRenames(renamed: { from: string; to: string }[]) {
    if (!busy) return;
    const hashes = new Map(files.map((row) => [row.path, row.hash]));
    // By where each is now. One renamed again keeps all its names, on the same
    // entry: the rows can be from after any of them.
    const now = new Map([...renamedDuringLoad.values()].map((entry) => [entry.to, entry]));
    for (const { from, to } of renamed) {
      const entry = now.get(from) ?? { to, hash: hashes.get(from) ?? '' };
      entry.to = to;
      renamedDuringLoad.set(from, entry);
      now.delete(from);
      now.set(to, entry);
    }
  }
  function withRenames(rows: FileInfo[]): FileInfo[] {
    if (renamedDuringLoad.size === 0) return rows;
    // By content as well: another file may have taken the old name since.
    const newPath = (row: FileInfo): string | null => {
      const renamed = renamedDuringLoad.get(row.path);
      return renamed && renamed.hash === row.hash && renamed.to !== row.path ? renamed.to : null;
    };
    // Rows already under their new names, which an old one would repeat.
    const there = new Set(rows.filter((row) => newPath(row) === null).map((row) => row.path));
    const out: FileInfo[] = [];
    for (const row of rows) {
      const path = newPath(row);
      if (path === null) out.push(row);
      else if (!there.has(path)) {
        const name = path.replace(/^.*[/\\]/, '');
        out.push({ ...row, path, name, extension: extensionFromPath(name) });
      }
    }
    return out;
  }

  /** Keep the open file and the checked rows on files that were renamed.
   *
   *  The rows are renamed here too rather than left to the reload: until it
   *  landed, the open file's new path named no row, so the drawer closed and
   *  the comment being written was reset. */
  function followRenamedPaths(renamed: { from: string; to: string }[]) {
    if (renamed.length === 0) return;
    noteRenames(renamed);
    const to = new Map(renamed.map((r) => [r.from, r.to]));
    const rename = (rows: LibraryRow[]): LibraryRow[] =>
      rows.map((row) => {
        const path = to.get(row.path);
        if (path === undefined) return row;
        const name = path.replace(/^.*[/\\]/, '');
        const ext = extensionFromPath(name);
        const extension = ext.toLowerCase() === row.extension.toLowerCase() ? row.extension : ext;
        return {
          ...row,
          path,
          name,
          extension,
          matchName: foldForSearch(name),
          matchType: fileTypeKey(extension),
          matchPath: normalizePathForMatch(path),
        };
      });
    // Renamed in step so that `rowIndexByPath`, built from `treeFiles`, still
    // finds each row at its index in `files`.
    if (files === treeFiles) {
      files = rename(files);
      treeFiles = files;
    } else {
      files = rename(files);
      treeFiles = rename(treeFiles);
    }
    if (selectedPath && to.has(selectedPath)) selectedPath = to.get(selectedPath) ?? selectedPath;
    if (lastClickedPath && to.has(lastClickedPath)) lastClickedPath = to.get(lastClickedPath) ?? lastClickedPath;
    if (renamed.some((r) => checkedPaths.has(r.from))) {
      checkedPaths = new Set([...checkedPaths].map((p) => to.get(p) ?? p));
    }
  }

  async function bulkCopyLinks() {
    const checked = getCheckedFiles();
    const targets = checked.filter(f => !!f.hash);
    if (targets.length === 0) {
      toastWarning(checked.some(f => !f.hash) ? selectionUnhashedText() : m.library_no_hashed_in_selection());
      return;
    }
    try {
      const seen = new Set<string>();
      const files: Array<{ name: string; size: number; hash: string; emberFileHash?: string }> = [];
      for (const f of targets) {
        if (seen.has(f.hash)) continue;
        seen.add(f.hash);
        files.push({ name: f.name, size: f.size, hash: f.hash, emberFileHash: f.ember_file_hash || undefined });
      }
      const text = await formatEd2kLinksChunked(files);
      if (!(await writeClipboard(text))) {
        toastError(m.library_copy_failed());
        return;
      }
      reportCopied(targets, copiedLinksText(files.length));
    } catch (e: unknown) { toastError(toErr(e)); }
  }

  // --- Sorting ---
  type SortField = 'name' | 'size' | 'extension' | 'category' | 'priority' | 'hash' | 'requests' | 'accepted' | 'bytes_transferred' | 'folder' | 'complete_sources' | 'modified_at' | 'shared';

  /** The Published column's order: not shared, still hashing, friends only,
   *  then by how many networks the file has reached. */
  function sharedRank(f: FileInfo): number {
    if (!f.shared) return 0;
    if (!f.hash) return 1;
    if (f.friends_only) return 2;
    return 3 + (f.shared_kad ? 1 : 0) + (f.shared_ed2k ? 1 : 0) + (f.shared_ember ? 1 : 0);
  }
  let sortField: SortField = $state('name');
  let sortAsc = $state(true);

  function toggleSort(field: SortField) {
    if (sortField === field) sortAsc = !sortAsc;
    else { sortField = field; sortAsc = true; }
  }
  function arrow(field: string): string {
    if (sortField !== field) return ' \u00A0';
    return sortAsc ? ' \u25B2' : ' \u25BC';
  }
  function ariaSort(field: string): 'ascending' | 'descending' | 'none' {
    if (sortField !== field) return 'none';
    return sortAsc ? 'ascending' : 'descending';
  }
  function sortOnKey(e: KeyboardEvent, field: SortField) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      toggleSort(field);
    }
  }

  const priorityOrder: Record<string, number> = { verylow: 0, low: 1, normal: 2, high: 3, release: 4, auto: 5 };

  const sortMemo = createSortMemo();

  /** Everything the comparator below reads besides the path, or `null` for
   *  the upload counters, which `shared-file-stats` moves about once a second. */
  function sortOrderKey(field: SortField): ((f: LibraryRow) => string) | null {
    switch (field) {
      case 'requests':
      case 'accepted':
      case 'bytes_transferred':
        return null;
      case 'name':
        return (f) => f.name;
      case 'extension':
        return (f) => `${f.matchType}\0${f.extension}\0${f.name}`;
      case 'category':
        return (f) => `${fileCategoryOf(f)}\0${f.name}`;
      case 'shared':
        return (f) => `${sharedRank(f)}\0${f.name}`;
      default: {
        const key = field;
        return (f) => `${f[key]}\0${f.name}`;
      }
    }
  }

  // An upload tick hands over a new `files` with only counters changed; unless
  // the sort is on one of those, the last order is kept and only the rows are
  // swapped in, instead of collating every name again.
  let sortedFiles = $derived.by(() => {
    const field = sortField;
    const dir = sortAsc ? 1 : -1;
    // The Type column shows the category label where there is one, so sort by
    // that label rather than the raw extension.
    const typeLabels = new Map<string, string>();
    const typeSortKey = (f: LibraryRow): string => {
      if (!f.matchType) return f.extension;
      let label = typeLabels.get(f.matchType);
      if (label === undefined) {
        label = fileTypeFilterLabel(f.matchType);
        typeLabels.set(f.matchType, label);
      }
      return label;
    };
    // By the name shown, files with none last.
    const categoryLabels = new Map<string, string>();
    const categorySortKey = (f: LibraryRow): string => {
      const category = fileCategoryOf(f);
      if (!category) return '\uFFFF';
      let label = categoryLabels.get(category);
      if (label === undefined) {
        label = downloadCategoryLabel(category);
        categoryLabels.set(category, label);
      }
      return label;
    };
    const compare = (a: LibraryRow, b: LibraryRow): number => {
      let cmp = 0;
      switch (field) {
        case 'name': cmp = compareFileNames(a.name, b.name); break;
        case 'size': cmp = a.size - b.size; break;
        case 'extension': cmp = compareFileNames(typeSortKey(a), typeSortKey(b)) || compareFileNames(a.extension, b.extension); break;
        case 'category': cmp = compareFileNames(categorySortKey(a), categorySortKey(b)); break;
        case 'priority': cmp = (priorityOrder[a.priority] ?? 2) - (priorityOrder[b.priority] ?? 2); break;
        case 'hash': cmp = compareFileNames(a.hash, b.hash); break;
        case 'requests': cmp = compareAllTime(a.requests, a.alltime_requests, b.requests, b.alltime_requests); break;
        case 'accepted': cmp = compareAllTime(a.accepted, a.alltime_accepted, b.accepted, b.alltime_accepted); break;
        case 'bytes_transferred': cmp = compareAllTime(a.bytes_transferred, a.alltime_transferred, b.bytes_transferred, b.alltime_transferred); break;
        case 'folder': cmp = compareFileNames(a.folder, b.folder); break;
        case 'complete_sources': cmp = a.complete_sources - b.complete_sources; break;
        case 'modified_at': cmp = (a.modified_at || 0) - (b.modified_at || 0); break;
        case 'shared': cmp = sharedRank(a) - sharedRank(b); break;
      }
      // Stable, deterministic ordering for ties: fall back to the file name
      // (and then the full path, which is unique) so equal sizes/priorities/
      // dates don't render in arbitrary order. The tiebreakers always read
      // ascending regardless of the primary sort direction so names stay A→Z.
      if (cmp === 0) {
        if (field !== 'name') {
          const byName = compareFileNames(a.name, b.name);
          if (byName !== 0) return byName;
        }
        return compareFileNames(a.path, b.path);
      }
      return dir * cmp;
    };
    return sortWithMemo(filteredFiles, compare, sortMemo, `${field}:${dir}`, (f) => f.path, sortOrderKey(field));
  });

  // One pass over the library builds the whole sidebar: the tree's top level
  // is the shared folders, each carrying the count and size of everything
  // beneath it, with a file attributed to the deepest share that contains it.
  let folderTree = $derived(
    buildLibraryFolderTree(folders, treeFiles, normalizePathForMatch, categoryFolderPaths),
  );
  /** Files under each shared folder, for the remove-folder confirmation. */
  let shareFileCounts = $derived.by(() => {
    const counts = new Map<string, number>();
    for (const node of folderTree) counts.set(node.path, node.count);
    return counts;
  });
  let folderRows = $derived(flattenLibraryFolderTree(folderTree, expandedFolders));
  let activeFolderLabel = $derived(folderDisplayName(filterFolder));

  function toggleFolderExpanded(path: string, e?: Event) {
    e?.stopPropagation();
    const next = new Set(expandedFolders);
    if (next.has(path)) next.delete(path);
    else next.add(path);
    expandedFolders = next;
  }

  // Once per folder picked: the tree is rebuilt on every refresh, and
  // re-expanding then would reopen an ancestor the user has since collapsed.
  let autoExpandedFor: string | null = null;
  $effect(() => {
    if (!filterFolder) {
      autoExpandedFor = null;
      return;
    }
    if (autoExpandedFor === filterFolder) return;
    const ancestors = ancestorFolderPaths(folderTree, filterFolder, normalizePathForMatch);
    if (ancestors.length === 0) return;
    autoExpandedFor = filterFolder;
    const next = new Set(untrack(() => expandedFolders));
    let changed = false;
    for (const path of ancestors) {
      if (!next.has(path)) {
        next.add(path);
        changed = true;
      }
    }
    if (changed) expandedFolders = next;
  });

  // --- Top Uploads (popularity panel) ---
  let topPanelOpen = $state(false);
  let topPanelMetric: 'bytes' | 'requests' = $state('bytes');
  let topPanelScope: 'session' | 'alltime' = $state('alltime');
  const TOP_PANEL_SIZE = 10;
  let aggregateUploaded = $derived(
    (aggregateStats?.cum_uploaded ?? 0) + (aggregateStats?.session_uploaded ?? 0),
  );

  function topValueFor(f: FileInfo): number {
    if (topPanelScope === 'session') {
      return topPanelMetric === 'bytes' ? f.bytes_transferred : f.accepted;
    }
    return topPanelMetric === 'bytes' ? f.alltime_transferred : f.alltime_accepted;
  }

  let topFiles = $derived.by(() => {
    if (!topPanelOpen) return [];
    const bestByHash = new Map<string, FileInfo>();
    for (const file of files) {
      if (topValueFor(file) <= 0) continue;
      const hash = file.hash.trim().toLowerCase();
      if (!hash) continue;
      const existing = bestByHash.get(hash);
      if (!existing || topValueFor(file) > topValueFor(existing)) {
        bestByHash.set(hash, file);
      }
    }
    return [...bestByHash.values()]
      .sort((a, b) => topValueFor(b) - topValueFor(a))
      .slice(0, TOP_PANEL_SIZE);
  });
  let topMaxValue = $derived(topFiles.length === 0 ? 0 : topValueFor(topFiles[0]));
  // Another search, filter or order is another list: shown from its start, not
  // from wherever the last one was scrolled to. Before `revealSelected` goes to
  // its row, which waits for a tick.
  let listShown = '';
  $effect(() => {
    const now = [
      debouncedQuery, filterFolder, typeFilter, sizeFilter, activeCategoryFilter, shareScopeFilter,
      showDuplicatesOnly, showMissingOnly, showNeverRequestedOnly, sortField, sortAsc,
    ].join('\0');
    if (now === listShown) return;
    const first = listShown === '';
    listShown = now;
    if (!first) untrack(() => libraryTableRef?.scrollToTop());
  });

  async function revealSelected(path: string) {
    const visibleIdx = sortedFiles.findIndex((f) => f.path === path);
    if (visibleIdx >= 0) {
      await tick();
      libraryTableRef?.scrollRowIntoView(visibleIdx);
      return;
    }
    if (hasActiveLibraryFilters) {
      clearLibraryFilters();
      toastWarning(m.library_cleared_filters_to_reveal());
      await tick();
      const idx = sortedFiles.findIndex((f) => f.path === path);
      if (idx >= 0) libraryTableRef?.scrollRowIntoView(idx);
    }
  }

  async function selectAndRevealFile(path: string) {
    if (!requestSelectPath(path, { reveal: true })) return;
    await revealSelected(path);
  }

  // --- File type display ---
  /** Formats WebView2 / Media Foundation commonly decode without extra codecs. */
  const playableAudioExts = new Set(['aac', 'flac', 'm4a', 'mp3', 'ogg', 'opus', 'wav']);
  const playableVideoExts = new Set(['m4v', 'mov', 'mp4', 'webm']);
  function playableKind(ext: string): 'audio' | 'video' | null {
    const lower = ext.toLowerCase();
    if (playableAudioExts.has(lower)) return 'audio';
    if (playableVideoExts.has(lower)) return 'video';
    return null;
  }
  let selectedPlayableKind = $derived(
    selectedFile ? playableKind(selectedFile.extension || extensionFromPath(selectedFile.path)) : null,
  );
  /** The kind the *in-app* player may handle, which on Linux is nothing. Gates
   *  both the player itself and the Open button that assumes one exists. */
  let inAppPlayerKind = $derived(IS_LINUX_DESKTOP ? null : selectedPlayableKind);
  function fileType(ext: string): string {
    const key = fileTypeKey(ext);
    if (key) return fileTypeFilterLabel(key);
    return ext ? ext.toUpperCase() : '\u2014';
  }

  function formatTransferred(session: number, alltime: number): string {
    if (session === 0 && alltime === 0) return '\u2014';
    const s = formatSize(session);
    if (alltime > 0 && alltime !== session) return `${s} (${formatSize(alltime)})`;
    return s;
  }

  function priorityLabel(p: string): string {
    switch (p) {
      case 'verylow': return m.library_priority_verylow();
      case 'low': return m.library_priority_low();
      case 'normal': return m.library_priority_normal();
      case 'high': return m.library_priority_high();
      case 'release': return m.library_priority_release();
      case 'auto': return m.library_priority_auto();
      default: return p;
    }
  }

  // --- Comments ---
  // Selecting rows rapidly (e.g. arrow-keying through 50 files) would otherwise
  // fire a getFileComments RPC per row. Debounce so we only hit the backend
  // once the selection has settled for ~200ms.
  let commentFetchTimer: ReturnType<typeof setTimeout> | null = null;

  /** Read `hash`'s comment into the editor. Only the newest read counts: an
   *  older one landing late would replace what has been typed since. */
  function loadComments(hash: string) {
    const seq = ++commentLoadSeq;
    commentLoading = true;
    commentLoadFailed = false;
    getFileComments(hash).then((info) => {
      if (seq !== commentLoadSeq || selectedHash !== hash) return;
      commentInfo = info;
      ourRating = info?.our_rating ?? 0;
      ourComment = info?.our_comment ?? '';
      commentBaselineRating = ourRating;
      commentBaselineText = ourComment;
      commentLoading = false;
    }).catch((e) => {
      if (seq !== commentLoadSeq || selectedHash !== hash) return;
      console.warn('library: could not read the file comment', e);
      commentInfo = null;
      commentLoadFailed = true;
      commentLoading = false;
    });
  }

  $effect(() => {
    const hash = selectedHash;
    // A read still out is for the selection being left.
    commentLoadSeq++;
    commentLoadFailed = false;
    commentSaveState = 'idle';
    commentSaveMessage = '';
    // Reset the bound editor fields IMMEDIATELY on selection change so the
    // textarea never shows — or, on Save/Ctrl+Enter, persists — the PREVIOUS
    // file's comment during the debounced fetch window below. Without this,
    // saving right after switching files wrote file A's text onto file B.
    // `commentLoading` gates handleSaveComment so this reset can't wipe the
    // new file's stored comment with an empty save before the fetch lands.
    ourComment = '';
    ourRating = 0;
    commentLastSavedAt = null;
    commentBaselineRating = 0;
    commentBaselineText = '';
    if (commentSaveTimer) {
      clearTimeout(commentSaveTimer);
      commentSaveTimer = null;
    }
    if (commentFetchTimer) {
      clearTimeout(commentFetchTimer);
      commentFetchTimer = null;
    }
    if (!hash) {
      commentInfo = null;
      commentLoading = false;
      return;
    }
    commentLoading = true;
    commentFetchTimer = setTimeout(() => {
      commentFetchTimer = null;
      if (selectedHash !== hash) return;
      loadComments(hash);
    }, 200);
    return () => {
      if (commentFetchTimer) {
        clearTimeout(commentFetchTimer);
        commentFetchTimer = null;
      }
    };
  });

  // Lazily probe media metadata (duration/bitrate/codec/tags) for the selected
  // file. Keyed on path (not hash) so it works before hashing completes.
  let mediaFetchTimer: ReturnType<typeof setTimeout> | null = null;
  $effect(() => {
    const path = selectedPath;
    if (mediaFetchTimer) {
      clearTimeout(mediaFetchTimer);
      mediaFetchTimer = null;
    }
    selectedMedia = null;
    if (!path) return;
    mediaFetchTimer = setTimeout(() => {
      mediaFetchTimer = null;
      if (selectedPath !== path) return;
      getFileMediaMetadata(path, () => selectedPath === path).then((media) => {
        if (selectedPath !== path) return;
        selectedMedia = media;
      }).catch(() => {
        if (selectedPath !== path) return;
        selectedMedia = null;
      });
    }, 200);
    return () => {
      if (mediaFetchTimer) {
        clearTimeout(mediaFetchTimer);
        mediaFetchTimer = null;
      }
    };
  });

  function formatMediaLength(seconds: number): string {
    const s = Math.max(0, Math.floor(seconds));
    const h = Math.floor(s / 3600);
    const m2 = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    return h > 0
      ? `${h}:${String(m2).padStart(2, '0')}:${String(sec).padStart(2, '0')}`
      : `${m2}:${String(sec).padStart(2, '0')}`;
  }

  /** eMule's `MAXFILECOMMENTLEN`. Its clients cut a received comment to this
   *  many characters (UTF-16 units, as `length` counts), so a longer one is
   *  kept in full here and on other Ember peers but shown short on eMule. */
  const EMULE_COMMENT_LIMIT = 128;
  /** What the backend stores, in UTF-8 bytes: a Russian letter takes two and a
   *  Chinese one three, so `maxlength` alone lets in more than can be saved.
   *  Said rather than cut: cutting took the end off what was already written. */
  const COMMENT_MAX_BYTES = 4096;
  let commentOver = $derived(
    ourComment.length * 3 <= COMMENT_MAX_BYTES
      ? 0
      : Math.max(0, new TextEncoder().encode(ourComment).length - COMMENT_MAX_BYTES),
  );

  async function handleSaveComment() {
    const hash = selectedHash;
    if (!hash) return;
    // The editor fields are reset on selection change and only repopulated
    // once the debounced fetch for THIS hash lands. Refuse to save until then,
    // otherwise we'd persist empty/stale fields over the file's real comment.
    if (commentLoading || commentLoadFailed) return;
    // The button's own gating, for Ctrl+Enter: no second save while one is in
    // flight, and no "Saved" for a write of what is already saved.
    if (commentSaveState === 'saving' || !commentDirty || commentOver > 0) return;
    commentSaveState = 'saving';
    commentSaveMessage = m.library_saving();
    // What is being saved, not what the editor holds when the save returns:
    // text typed meanwhile is unsaved, and taking it as the baseline cleared
    // the unsaved mark, disabled Save and let navigation drop it unasked.
    const savedRating = ourRating;
    const savedText = ourComment;
    try {
      await setFileComment(hash, savedRating, savedText);
      const info = await getFileComments(hash);
      if (selectedHash !== hash) return;
      commentInfo = info;
      commentSaveState = 'saved';
      commentSaveMessage = m.library_saved();
      commentLastSavedAt = Date.now();
      commentBaselineRating = savedRating;
      commentBaselineText = savedText;
      if (commentSaveTimer) clearTimeout(commentSaveTimer);
      commentSaveTimer = setTimeout(() => {
        commentSaveState = 'idle';
        commentSaveMessage = '';
      }, 2500);
    } catch (e: unknown) {
      if (selectedHash !== hash) return;
      toastError(toErr(e));
      commentSaveState = 'error';
      commentSaveMessage = m.library_save_failed();
    }
  }

  // --- Context menu ---
  let ctxMenu: { x: number; y: number; file: FileInfo } | null = $state(null);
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
  let kadConnected = $derived($networkStats.status === 'connected');
  let serverConnected = $derived($serverStatus === 'connected');
  let emberReady = $derived(($networkStats.ember_dht_verified_contacts ?? 0) > 0);
  let publishNetworks = $derived({
    kad: kadConnected,
    server: serverConnected,
    ember: emberReady,
  });
  let ctxPrioritySub = $state(false);
  let ctxCopySub = $state(false);
  let ctxSendSub = $state(false);
  let ctxWebSub = $state(false);
  let ctxCategorySub = $state(false);
  let ctxFeedSub = $state(false);

  // Submenus open on hover, on click and from the keyboard; see `hoverSubmenus`.
  type HoverSub = 'priority' | 'copy' | 'send' | 'web' | 'category' | 'feed';
  const ctxSubs = hoverSubmenus<HoverSub>(
    () => (ctxPrioritySub ? 'priority' : ctxCopySub ? 'copy' : ctxSendSub ? 'send' : ctxWebSub ? 'web' : ctxCategorySub ? 'category' : ctxFeedSub ? 'feed' : null),
    (which) => {
      ctxPrioritySub = which === 'priority';
      ctxCopySub = which === 'copy';
      if (which === 'send' && !ctxSendSub) void loadSendableFriends();
      ctxSendSub = which === 'send';
      ctxWebSub = which === 'web';
      ctxCategorySub = which === 'category';
      if (which === 'feed' && !ctxFeedSub) void loadMyFeeds();
      ctxFeedSub = which === 'feed';
    },
  );

  /** This identity's feeds, for "Add to feed"; `null` while they load. */
  let myFeeds: { salt: string; title: string; item_count: number }[] | null = $state(null);
  let myFeedsFailed = $state(false);

  async function loadMyFeeds() {
    myFeeds = null;
    myFeedsFailed = false;
    try {
      const { listMyFeeds } = await import('$lib/api/feeds');
      myFeeds = (await listMyFeeds()).map((feed) => ({
        salt: feed.salt,
        title: feed.title,
        item_count: feed.items.length,
      }));
    } catch (e) {
      console.warn('library: could not read your feeds', e);
      myFeedsFailed = true;
    }
  }

  /** What "Add to feed" adds: the clicked file, or the selection it is part
   *  of, narrowed to files a feed can list: shared with everyone, with the
   *  Ember digest a follower checks them by. */
  function feedTargets(f: FileInfo): FileInfo[] {
    const rows = ctxActsOnChecked(f) ? getCheckedFiles() : [f];
    return rows.filter((row) => !!row.hash && row.shared && !row.friends_only && row.ember_file_hash.length === 64);
  }

  async function addToFeed(targets: FileInfo[], salt: string) {
    const feed = myFeeds?.find((candidate) => candidate.salt === salt);
    if (!feed || targets.length === 0) return;
    const { addFeedItems } = await import('$lib/api/feeds');
    const result = await addFeedItems(salt, [...new Set(targets.map((t) => t.hash))]);
    const title = feed.title || m.library_feed_untitled();
    if (result.added > 0) {
      toastSuccess(m.library_feed_added({ count: formatNumber(result.added), title }));
    } else if (result.already > 0 && result.dropped.length === 0) {
      toastInfo(m.library_feed_already({ title }));
    }
    if (result.dropped.length > 0) {
      toastWarning(m.library_feed_dropped({ count: formatNumber(result.dropped.length) }));
    }
  }
  const openHoverSub = ctxSubs.open;
  const enterHoverSub = ctxSubs.enter;
  const leaveHoverSub = ctxSubs.leave;
  const clickHoverSub = ctxSubs.click;
  /** Enter, Space or ArrowRight on a submenu's own item opens it; keys from
   *  inside the open submenu bubble here and are left alone. */
  function onSubmenuKey(e: KeyboardEvent, which: HoverSub) {
    if (e.target !== e.currentTarget) return;
    if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowRight') {
      e.preventDefault();
      openHoverSub(which);
    }
  }
  // Empty until settings load, so the submenu shows its "configure in Settings"
  // hint rather than a stale list.
  let webServices = $derived($appSettings?.web_services ?? []);
  /** Friends currently online, so "Send to Friend" only lists reachable ones. */
  let sendableFriends: { user_hash: string; nickname: string }[] = $state([]);

  /**
   * Refresh the send targets when the submenu opens. Only mutual, online
   * friends can receive an offer: the invitation travels over a live friend
   * session, and a one-sided friendship has no session to travel on.
   */
  async function loadSendableFriends() {
    try {
      const { getFriends } = await import('$lib/api/friends');
      const { onlineFriends } = await import('$lib/stores/friends');
      const { get: getStore } = await import('svelte/store');
      const online = getStore(onlineFriends);
      sendableFriends = (await getFriends())
        .filter(f => f.mutual && online.has(f.user_hash))
        .map(f => ({ user_hash: f.user_hash, nickname: f.nickname || f.user_hash.slice(0, 8) + '\u2026' }));
    } catch {
      sendableFriends = [];
    }
  }
  let ctxMenuEl: HTMLDivElement | undefined = $state(undefined);

  /** Whether `f`'s menu acts on the whole checked selection: it does when
   *  `f` is one of several checked rows, as the bulk bar would. */
  function ctxActsOnChecked(f: FileInfo): boolean {
    return checkedCount > 1 && checkedPaths.has(f.path);
  }

  /** What had focus when the menu opened, so it can be handed back rather
   *  than dropped on the body when the menu unmounts. */
  let ctxReturnFocus: HTMLElement | null = null;

  /** Enabled items of one menu level, excluding those of submenus nested in it. */
  function ctxMenuItems(menu: Element | null | undefined): HTMLElement[] {
    if (!menu) return [];
    return [...menu.querySelectorAll<HTMLElement>('[role^="menuitem"]:not(:disabled)')]
      .filter((el) => el.closest('[role="menu"]') === menu);
  }

  /** Focus inside either menu: an item of one about to unmount is no place to
   *  hand focus back to when the other closes. */
  function inOpenMenu(el: HTMLElement): boolean {
    return !!ctxMenuEl?.contains(el) || !!folderCtxEl?.contains(el);
  }

  function onCtx(e: MouseEvent, f: FileInfo) {
    e.preventDefault();
    ctxSubs.open(null);
    folderCtx = null;
    const active = document.activeElement;
    if (active instanceof HTMLElement && active !== document.body && !inOpenMenu(active)) {
      ctxReturnFocus = active;
    }
    // Highlight the target row without opening the properties drawer
    // (drawer stays tied to left-click / Properties menu item).
    // `ctxMenuPosition` measures the panel and keeps it inside the viewport;
    // the submenus pick their own side via `ctxSubmenuPlacement`.
    ctxMenu = { x: e.clientX, y: e.clientY, file: f };
    // Without focus inside the menu, the arrow keys would keep moving the
    // table selection underneath it.
    void tick().then(() => ctxMenuItems(ctxMenuEl)[0]?.focus());
  }
  function closeCtx() {
    ctxSubs.open(null);
    ctxMenu = null;
    folderCtx = null;
    ctxReturnFocus = null;
  }

  // Right-click on a folder in the sidebar tree: the row's inline buttons, plus
  // copying the path, in a menu that does not depend on hovering the row.
  let folderCtx: { x: number; y: number; folder: string; isShare: boolean } | null = $state(null);
  let folderCtxEl: HTMLDivElement | undefined = $state(undefined);

  function onFolderCtx(e: MouseEvent, folder: string, isShare: boolean) {
    e.preventDefault();
    e.stopPropagation();
    ctxSubs.open(null);
    ctxMenu = null;
    const active = document.activeElement;
    if (active instanceof HTMLElement && active !== document.body && !inOpenMenu(active)) {
      ctxReturnFocus = active;
    }
    folderCtx = { x: e.clientX, y: e.clientY, folder, isShare };
    void tick().then(() => ctxMenuItems(folderCtxEl)[0]?.focus());
  }

  async function folderCtxAction(action: 'open' | 'copy_path' | 'reapprove' | 'share_whole' | 'unshare' | 'remove') {
    if (!folderCtx) return;
    const { folder } = folderCtx;
    closeCtxAndRefocus();
    switch (action) {
      case 'open': await openTreeFolder(folder); break;
      case 'copy_path':
        if (await writeClipboard(folder)) toastSuccess(m.library_copied_folder_path());
        else toastError(m.library_copy_failed());
        break;
      case 'reapprove': await handleReapproveFolder(folder); break;
      case 'share_whole': await handleShareFolderWhole(folder); break;
      case 'unshare': await handleUnshareFolder(folder); break;
      case 'remove': await handleRemoveFolder(folder); break;
    }
  }
  function closeCtxAndRefocus() {
    const target = ctxReturnFocus;
    closeCtx();
    if (target?.isConnected) target.focus();
  }

  /** Arrow-key movement inside the open context menu. Returns true when handled. */
  function handleCtxMenuKey(e: KeyboardEvent): boolean {
    const menuEl = ctxMenuEl ?? folderCtxEl;
    const active = document.activeElement instanceof HTMLElement && menuEl?.contains(document.activeElement)
      ? document.activeElement
      : null;
    if (
      e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End'
      || e.key === 'PageUp' || e.key === 'PageDown'
    ) {
      e.preventDefault();
      const items = ctxMenuItems(active?.closest('[role="menu"]') ?? menuEl);
      if (items.length === 0) return true;
      const i = active ? items.indexOf(active) : -1;
      const next =
        e.key === 'Home' || e.key === 'PageUp' ? 0
        : e.key === 'End' || e.key === 'PageDown' ? items.length - 1
        : e.key === 'ArrowDown' ? (i + 1) % items.length
        : i <= 0 ? items.length - 1 : i - 1;
      items[next].focus();
      return true;
    }
    if (e.key === 'ArrowRight' && active?.getAttribute('aria-haspopup') === 'menu') {
      // The item's own handler has just opened its submenu.
      e.preventDefault();
      void tick().then(() => ctxMenuItems(active.querySelector('[role="menu"]'))[0]?.focus());
      return true;
    }
    if (e.key === 'ArrowLeft' && active) {
      const parentItem = active.closest('[role="menu"]')?.closest<HTMLElement>('[aria-haspopup="menu"]');
      if (!parentItem) return false;
      e.preventDefault();
      parentItem.focus();
      ctxSubs.open(null);
      return true;
    }
    return false;
  }
  let headerMenuReflow: (() => void) | null = null;
  let headerMenuReflowOwner: HTMLDetailsElement | null = null;

  function clearHeaderMenuReflow() {
    if (headerMenuReflow) {
      window.removeEventListener('resize', headerMenuReflow);
      headerMenuReflow = null;
      headerMenuReflowOwner = null;
    }
  }

  function closeHeaderMenus(except?: HTMLDetailsElement | null) {
    if (typeof document === 'undefined') return;
    for (const el of document.querySelectorAll<HTMLDetailsElement>('.header-menu[open]')) {
      if (el !== except) el.open = false;
    }
  }

  function placeHeaderMenu(menuDetails: HTMLDetailsElement) {
    const panel = menuDetails.querySelector<HTMLElement>('.header-menu-panel');
    const trigger = menuDetails.querySelector('summary');
    if (!menuDetails.open || !panel || !trigger) return;
    panel.style.maxHeight = '';
    panel.style.overflowY = '';
    const rect = trigger.getBoundingClientRect();
    const gap = 4;
    const margin = 8;
    const width = panel.offsetWidth;
    const height = panel.offsetHeight;
    const placement = resolveSubmenuPlacement(
      { top: rect.bottom + gap, bottom: rect.top - gap, left: rect.left, right: rect.right },
      { width, height },
      { width: window.innerWidth, height: window.innerHeight },
    );
    const shown = placement.maxHeight ?? height;
    if (placement.maxHeight !== null) {
      panel.style.maxHeight = `${placement.maxHeight}px`;
      panel.style.overflowY = 'auto';
    }
    panel.style.top = `${placement.flipUp ? rect.top - gap - shown : rect.bottom + gap}px`;
    panel.style.left = `${Math.max(margin, Math.min(rect.right - width, window.innerWidth - width - margin))}px`;
  }

  function onHeaderMenuToggle(e: Event & { currentTarget: HTMLDetailsElement }) {
    const menuDetails = e.currentTarget;
    if (!menuDetails.open) {
      if (headerMenuReflowOwner === menuDetails) clearHeaderMenuReflow();
      return;
    }
    clearHeaderMenuReflow();
    closeHeaderMenus(menuDetails);
    const reflow = () => placeHeaderMenu(menuDetails);
    headerMenuReflow = reflow;
    headerMenuReflowOwner = menuDetails;
    reflow();
    window.addEventListener('resize', reflow);
  }

  function onHeaderMenuKeydown(e: KeyboardEvent & { currentTarget: HTMLDetailsElement }) {
    const menuDetails = e.currentTarget;
    if (e.key === 'Escape' && menuDetails.open) {
      e.preventDefault();
      e.stopPropagation();
      menuDetails.open = false;
      menuDetails.querySelector('summary')?.focus();
      return;
    }
    if (!menuDetails.open) {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      menuDetails.open = true;
    }
    menuKeydown(e, menuDetails.querySelector<HTMLElement>('.header-menu-panel'));
  }

  function onHeaderMenuFocusout(e: FocusEvent & { currentTarget: HTMLDetailsElement }) {
    const menuDetails = e.currentTarget;
    if (menuDetails.open && e.relatedTarget instanceof Node && !menuDetails.contains(e.relatedTarget)) {
      menuDetails.open = false;
    }
  }

  function runFromHeaderMenu(e: MouseEvent & { currentTarget: HTMLElement }, run: () => void) {
    const menuDetails = e.currentTarget.closest('details');
    if (menuDetails) {
      menuDetails.open = false;
      menuDetails.querySelector('summary')?.focus();
    }
    run();
  }

  function onDocClick(e: MouseEvent) {
    if (!mounted) return;
    closeCtx();
    const target = e.target;
    for (const el of document.querySelectorAll<HTMLDetailsElement>('.header-menu[open]')) {
      if (!(target instanceof Node && el.contains(target))) el.open = false;
    }
  }

  function isTypingTarget(el: EventTarget | null): boolean {
    if (!(el instanceof HTMLElement)) return false;
    if (el.isContentEditable) return true;
    const tag = el.tagName;
    // A checkbox keeps the focus once clicked, and takes no text: counted as
    // typing, it left Delete, Ctrl+A and the arrows dead after every check.
    if (el instanceof HTMLInputElement && ['checkbox', 'button', 'submit'].includes(el.type)) return false;
    // The drawer's player takes Space, arrows and Home/End for its own
    // controls; as row shortcuts they toggled a check or tore the player down.
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || tag === 'VIDEO' || tag === 'AUDIO';
  }

  /**
   * True when the event came from a control with its own Enter/Space
   * activation. Table rows stop propagation before the document handler runs,
   * so this only ever excludes non-row targets — without it, `preventDefault`
   * on the row shortcuts suppresses the browser's synthesized click and no
   * button or link on the page can be activated by keyboard while a row is
   * selected.
   */
  function isActivationTarget(el: EventTarget | null): boolean {
    return (
      el instanceof HTMLElement &&
      !!el.closest(
        'button, a[href], summary, input[type="checkbox"], [role="button"], [role="menuitem"], [role="tab"], [role="option"]',
      )
    );
  }

  async function deleteSelectedFile() {
    const f = selectedFile;
    if (!f) return;
    try {
      await deleteOneFile(f);
    } catch (e: unknown) { toastError(toErr(e)); }
  }

  async function copyLinkForSelection() {
    if (checkedCount > 0) {
      const checked = getCheckedFiles();
      const targets = checked.filter(f => !!f.hash);
      if (targets.length === 0) {
        toastWarning(checked.some(f => !f.hash) ? selectionUnhashedText() : m.library_no_hashed_in_selection());
        return;
      }
      try {
        const seen = new Set<string>();
        const files: Array<{ name: string; size: number; hash: string; emberFileHash?: string }> = [];
        for (const f of targets) {
          if (seen.has(f.hash)) continue;
          seen.add(f.hash);
          files.push({ name: f.name, size: f.size, hash: f.hash, emberFileHash: f.ember_file_hash || undefined });
        }
        const text = await formatEd2kLinksChunked(files);
        if (!(await writeClipboard(text))) {
          toastError(m.library_copy_failed());
          return;
        }
        reportCopied(targets, copiedLinksText(files.length));
      } catch (e: unknown) { toastError(toErr(e)); }
      return;
    }
    // Held on to: the selection can change or clear while the copy runs.
    const f = selectedFile;
    if (f && !f.hash) {
      toastWarning(selectionUnhashedText());
      return;
    }
    if (!f?.hash) return;
    try {
      const link = await formatEd2kLink(f.name, f.size, f.hash, f.ember_file_hash);
      if (!(await writeClipboard(link))) {
        toastError(m.library_copy_failed());
        return;
      }
      reportCopied([f], m.library_copied_link_one({ count: formatNumber(1) }));
    } catch (e: unknown) { toastError(toErr(e)); }
  }

  function onPageKeyDown(e: KeyboardEvent) {
    if (!mounted) return;
    if ((ctxMenu || folderCtx) && e.key === 'Escape') { closeCtxAndRefocus(); e.preventDefault(); e.stopPropagation(); return; }
    if (e.key === 'Escape') {
      const openHeaderMenu = document.querySelector<HTMLDetailsElement>('.header-menu[open]');
      if (openHeaderMenu) {
        openHeaderMenu.open = false;
        openHeaderMenu.querySelector('summary')?.focus();
        e.preventDefault();
        e.stopPropagation();
        return;
      }
    }
    // Tab leaves the menu, so the menu goes with it, as the column menu does.
    if ((ctxMenu || folderCtx) && e.key === 'Tab') { closeCtxAndRefocus(); return; }
    if ((ctxMenu || folderCtx) && handleCtxMenuKey(e)) return;
    // A menu that is open owns the keyboard: Delete or F2 here would act on
    // the selected row, which is often not the one right-clicked.
    if (ctxMenu || folderCtx) return;

    // Ignore shortcuts while a modal is open. Must run before Escape so a
    // discard/delete confirm isn't also treated as "deselect the row".
    // `collectionsOpen` deliberately isn't part of this guard: the collection
    // panel is an inline collapsible (the file table stays visible and
    // interactive below it), not a modal, and it has no keyboard handling of
    // its own that these shortcuts could conflict with.
    if (createCollectionOpen || renameDialog.open || webSourcesDialog.open || addFolderOpen || confirmOpen || tagExplainOpen || confirmDiscardComment || stopConfirmVisible || categoriesOpen) {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        // Share Folders handles its own Escape and refuses it mid-share;
        // closing it from here unmounted it while the selection was still
        // being added, with no report of what had landed.
        if (stopConfirmVisible && !addFolderOpen) handleStopCancel();
      }
      return;
    }
    // A dialog owned elsewhere (the shortcut sheet, Share Folders) or the chat
    // dock has the keyboard; it handles its own Escape.
    if (document.querySelector('[aria-modal="true"]')) return;
    if (e.target instanceof Element && e.target.closest('.chat-dock')) return;

    if (foldersPanelOpen && e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      closeFoldersPanel();
      return;
    }

    const typing = isTypingTarget(e.target);

    // "/" focuses the search input when not already typing; Ctrl/Cmd+F does
    // from anywhere, as on Channels.
    const findKey =
      (e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && isShortcutLetter(e, 'f');
    if (findKey || (!typing && e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey)) {
      e.preventDefault();
      searchInputEl?.focus();
      searchInputEl?.select();
      return;
    }

    // Escape clears the search if it's focused and has content; otherwise
    // clears selection. Always preventDefault when we handle it so ChatDock
    // does not also collapse (its listener honours defaultPrevented).
    if (e.key === 'Escape') {
      if (typing && e.target === searchInputEl && searchQuery) {
        searchQuery = '';
        e.preventDefault();
        e.stopPropagation();
        return;
      }
      if (commentDirty) {
        requestSelectPath(null);
        e.preventDefault();
        e.stopPropagation();
        return;
      }
      if (!typing && selectedPath) {
        if (!requestSelectPath(null)) {
          e.preventDefault();
          e.stopPropagation();
          return;
        }
        e.preventDefault();
        e.stopPropagation();
        return;
      }
    }

    if (typing) return;

    // Ctrl/Cmd+A selects all visible. Merge into the existing selection
    // (matching `toggleCheckAll`) rather than replacing it — selections are
    // designed to persist across filter changes (see `checkedHiddenCount`),
    // so a blanket `new Set()` here would silently drop any checks hidden by
    // the current filter.
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && isShortcutLetter(e, 'a')) {
      if (sortedFiles.length === 0) return;
      e.preventDefault();
      checkedPaths = new Set([...checkedPaths, ...sortedFiles.map(f => f.path)]);
      lastClickedPath = null;
      return;
    }

    // Ctrl/Cmd+D clears the check selection.
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && isShortcutLetter(e, 'd')) {
      if (checkedPaths.size === 0) return;
      e.preventDefault();
      clearChecked();
      return;
    }

    // Ctrl/Cmd+C copies links for the current check selection or selected row.
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && isShortcutLetter(e, 'c')) {
      // Selected text (a path or comment in the drawer) keeps the normal copy.
      if (window.getSelection()?.toString()) return;
      const hasChecked = checkedCount > 0;
      const hasSelected = !!selectedFile;
      if (!hasChecked && !hasSelected) return;
      e.preventDefault();
      void copyLinkForSelection();
      return;
    }

    // F2 renames the selected row, as in a file manager.
    if (e.key === 'F2' && selectedFile && !e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey) {
      e.preventDefault();
      openRename(selectedFile);
      return;
    }

    // Enter on the selected row opens the file.
    if (e.key === 'Enter' && selectedFile && !isActivationTarget(e.target)) {
      e.preventDefault();
      void openSharedFile(selectedFile.path);
      return;
    }

    // Delete prefers the checkbox selection when one exists; otherwise it
    // falls back to the single row that was last clicked. This prevents a
    // surprising "deleted only one of my 200 selected files" scenario.
    if (e.key === 'Delete') {
      if (checkedCount > 0) {
        e.preventDefault();
        void bulkDelete();
        return;
      }
      if (selectedFile) {
        e.preventDefault();
        void deleteSelectedFile();
        return;
      }
    }

    // Space toggles the check on the selected row.
    if (e.key === ' ' && selectedFile && !isActivationTarget(e.target)) {
      e.preventDefault();
      toggleCheck(selectedFile.path, false);
      return;
    }

    // Arrow-key navigation: move `selectedPath` through `sortedFiles`
    // and ask the virtual table to scroll the new row into view (the
    // table is virtualized, so the row may not be in the DOM yet).
    // Home / End jump to the boundaries; Shift+Arrow extends the
    // checkbox selection along the way (useful for keyboard-driven
    // bulk actions). PageUp/PageDown move ten rows for big lists.
    if (sortedFiles.length > 0 && (
      e.key === 'ArrowDown' || e.key === 'ArrowUp' ||
      e.key === 'Home' || e.key === 'End' ||
      e.key === 'PageDown' || e.key === 'PageUp'
    )) {
      // Left on the checkbox of another row, Space would tick that one and not
      // the row selected.
      if (e.target instanceof HTMLInputElement) libraryTableRef?.focusGrid();
      const currentIdx = selectedPath
        ? sortedFiles.findIndex(f => f.path === selectedPath)
        : -1;
      let nextIdx = currentIdx;
      if (e.key === 'ArrowDown') nextIdx = currentIdx < 0 ? 0 : Math.min(sortedFiles.length - 1, currentIdx + 1);
      else if (e.key === 'ArrowUp') nextIdx = currentIdx <= 0 ? 0 : currentIdx - 1;
      else if (e.key === 'Home') nextIdx = 0;
      else if (e.key === 'End') nextIdx = sortedFiles.length - 1;
      else if (e.key === 'PageDown') nextIdx = currentIdx < 0 ? 0 : Math.min(sortedFiles.length - 1, currentIdx + 10);
      else if (e.key === 'PageUp') nextIdx = currentIdx <= 0 ? 0 : Math.max(0, currentIdx - 10);
      if (nextIdx !== currentIdx && nextIdx >= 0) {
        e.preventDefault();
        const next = sortedFiles[nextIdx];
        if (!requestSelectPath(next.path)) return;
        if (e.shiftKey) {
          // Extend the selection to span the row we moved from and the row we
          // moved onto. Use add (not toggle) so sweeping back over an
          // already-checked row doesn't uncheck it — the old `toggleCheck`
          // call flipped each row, turning a reverse pass into a deselect.
          const nextChecked = new Set(checkedPaths);
          if (currentIdx >= 0) {
            const lo = Math.min(currentIdx, nextIdx);
            const hi = Math.max(currentIdx, nextIdx);
            for (let i = lo; i <= hi; i++) {
              nextChecked.add(sortedFiles[i].path);
            }
          } else {
            nextChecked.add(next.path);
          }
          checkedPaths = nextChecked;
          lastClickedPath = next.path;
        }
        libraryTableRef?.scrollRowIntoView(nextIdx);
      }
      return;
    }
  }

  async function ctxAction(action: string, extra?: string) {
    if (!ctxMenu) return;
    // Re-resolve by path rather than using the row as it looked when the menu
    // opened. A `shared-files-changed` or `refresh()` in between can land a new
    // hash on that path — hashing finishing is the common case. Path-keyed
    // actions were unaffected either way, but copy_link, send_to_friend and
    // republish would carry the ed2k identity the file no longer has.
    const f = fileByPath.get(ctxMenu.file.path) ?? ctxMenu.file;
    // The bulk versions below act on the checked rows, which then include `f`.
    const multi = ctxActsOnChecked(f);
    closeCtxAndRefocus();
    try {
      switch (action) {
        case 'properties':
          requestSelectPath(f.path);
          break;
        case 'open_file': await openSharedFileExternally(f.path); break;
        case 'open_folder': await openSharedFolder(f.path); break;
        case 'rename': openRename(f); break;
        case 'web_sources': void openWebSources(f); break;
        case 'tag_add': {
          const targets = emberTagTargets(f, true);
          if (targets.length > 0 && (await confirmFirstEmberTag())) {
            await applyEmberTag(targets.map((t) => t.path), true);
          }
          break;
        }
        case 'tag_remove': await applyEmberTag(emberTagTargets(f, false).map((t) => t.path), false); break;
        case 'move_category':
          if (extra !== undefined) await moveToCategory(categoryMoveTargets(f), extra);
          break;
        case 'add_to_feed':
          if (extra) await addToFeed(feedTargets(f), extra);
          break;
        case 'edit_categories': categoriesOpen = true; break;
        // The backend reads the template from settings by index and does the
        // substituting, and collects the native confirmation — so there is
        // deliberately no prompt here and no URL built in this renderer.
        case 'web_service': {
          if (!extra) break;
          const index = Number(extra);
          if (!Number.isInteger(index)) break;
          await openWebService(index, f.hash, f.name, f.size);
          break;
        }
        case 'find_related':
        case 'find_related_selected': {
          // Tags earn a probe of their own, so it is worth one metadata read
          // here: an album track's filename is often a bare track number, and
          // the artist/album a search result carries in `result.media` is
          // exactly what lets the planner ask for the rest of the album.
          // `selectedMedia` is no use — it belongs to the selection, which a
          // right-click need not have moved, and lands 200ms later anyway.
          const media = await getFileMediaMetadata(f.path).catch(() => null);
          // eMule's menu item acts on the whole selection, and one co-share
          // request can name several hashes. The clicked row leads: the plan
          // derives its keyword probes from the first seed's name and tags, so
          // that is the only file whose metadata is worth reading — the rest
          // ride along as hashes for the server's co-share question.
          const alsoChecked =
            action === 'find_related_selected'
              ? getCheckedFiles().filter((c) => c.path !== f.path)
              : [];
          // Navigates to Search on success, so nothing after this runs here.
          await startRelatedSearch([
            {
              hash: f.hash,
              name: f.name,
              artist: media?.artist ?? null,
              album: media?.album ?? null,
            },
            ...alsoChecked.map((c) => ({ hash: c.hash, name: c.name })),
          ]);
          break;
        }
        case 'delete':
          if (multi) await bulkDelete();
          else await deleteOneFile(f);
          break;
        case 'priority':
          if (!extra) break;
          if (multi) await bulkSetPriority(extra as FileInfo['priority']);
          else await applyFilePriority(f, extra as FileInfo['priority']);
          break;
        case 'copy_link':
          if (multi && !extra) await bulkCopyLinks();
          else await copyFileLink(f, extra === 'aich' || extra === 'sources' ? extra : undefined);
          break;
        case 'unshare':
          if (multi) await bulkUnshare();
          else await unshareOneFile(f);
          break;
        case 'share':
          if (multi) await bulkShare();
          else await shareOneFile(f);
          break;
        case 'share_friends':
          if (multi) await bulkShare('friends');
          else await shareOneFileFriendsOnly(f);
          break;
        case 'share_everyone':
          if (multi) await bulkShare('everyone');
          else await shareOneFileWithEveryone(f);
          break;
        case 'send_to_friend': {
          if (!extra) break;
          const { offerFileToFriend } = await import('$lib/api/friends');
          await offerFileToFriend(extra, f.hash);
          toastSuccess(m.library_sent_offer_named({ name: f.name }));
          break;
        }
        // The choice the item showed, not the opposite of the row as it is by
        // now: a refresh landing while the menu was open would turn "Friends
        // Only" into sharing the file with everyone.
        case 'friends_only': {
          if (extra !== 'on' && extra !== 'off') break;
          const restrict = extra === 'on';
          if (multi) await bulkFriendsOnly(restrict);
          else await applyFriendsOnly(f, restrict);
          break;
        }
        case 'republish': {
          if (!f.hash || !f.shared) break;
          await republishFile(f.hash);
          if ($networkStats.status === 'connected') {
            toastSuccess(m.library_queued_republish_kad());
          } else {
            toastWarning(m.library_kad_not_connected_republish());
          }
          break;
        }
      }
    } catch (e: unknown) { toastError(toErr(e)); }
  }

  // One file's settings and links, for the context menu and the details
  // drawer alike. They throw; each caller reports the error its own way.

  async function unshareOneFile(f: FileInfo) {
    const copies = sharedCopiesOf([f]);
    await unshareFile(f.path, f.hash || undefined);
    await refresh();
    offerUnshareUndo(m.library_unshared_named({ name: f.name }), copies);
  }

  /** Share it as it is marked: one that is friends-only with friends only. */
  async function shareOneFile(f: FileInfo) {
    if (f.friends_only) return shareOneFileFriendsOnly(f);
    await shareLibraryFiles([f.path]);
    await refresh();
    toastSuccess(m.library_shared_named({ name: f.name }));
  }

  async function shareOneFileWithEveryone(f: FileInfo) {
    if (f.friends_only) await setFilesFriendsOnly([f.path], false);
    await shareLibraryFiles([f.path]);
    await refresh();
    toastSuccess(m.library_shared_named({ name: f.name }));
  }

  /** Restricted before it is shared, so the file is never offered to the
   *  server or published to KAD on its way to friends only. */
  async function shareOneFileFriendsOnly(f: FileInfo) {
    await setFilesFriendsOnly([f.path], true);
    await shareLibraryFiles([f.path]);
    await refresh();
    toastSuccess(m.library_shared_friends_named({ name: f.name }));
  }

  /** Files a delete is confirming or running for. A second Delete press while
   *  the first is still on its way would ask again and delete a file now gone. */
  const deletingPaths = new Set<string>();

  async function deleteOneFile(f: FileInfo) {
    if (deletingPaths.has(f.path)) return;
    deletingPaths.add(f.path);
    try {
      const confirmed = await askConfirm(
        isServer || $appSettings?.delete_permanently
          ? (binIsRecycleBin()
            ? m.library_confirm_delete_single_permanent({ name: f.name })
            : m.library_confirm_delete_single_permanent_trash({ name: f.name }))
          : binIsRecycleBin()
            ? m.library_confirm_delete_single({ name: f.name })
            : m.library_confirm_delete_single_trash({ name: f.name }),
        m.library_delete_file_title(),
        { confirmLabel: m.common_delete() },
      );
      if (!confirmed) return;
      await deleteSharedFile(f.path, f.hash || undefined);
      if (selectedPath === f.path) selectedPath = neighbourOutside(f.path, new Set([f.path]));
      toastSuccess(m.library_deleted_named({ name: f.name }));
      await refresh();
    } finally {
      deletingPaths.delete(f.path);
    }
  }

  /** The row to select once `gone` has left the list: the next one below
   *  `from` in the order shown, else the nearest above, so Delete then ↓
   *  carries on from where it was rather than from the top. */
  function neighbourOutside(from: string, gone: Set<string>): string | null {
    const rows = sortedFiles;
    const at = rows.findIndex((row) => row.path === from);
    if (at < 0) return null;
    for (let i = at + 1; i < rows.length; i++) {
      if (!gone.has(rows[i].path)) return rows[i].path;
    }
    for (let i = at - 1; i >= 0; i--) {
      if (!gone.has(rows[i].path)) return rows[i].path;
    }
    return null;
  }

  async function applyFilePriority(f: FileInfo, priority: FileInfo['priority']) {
    await setFilePriority(f.path, priority);
    await refresh();
    toastSuccess(m.library_set_priority_one({ priority: priorityLabel(priority), count: formatNumber(1) }));
  }

  async function applyFriendsOnly(f: FileInfo, restrict: boolean) {
    await setFilesFriendsOnly([f.path], restrict);
    await refresh();
    toastSuccess(
      restrict
        ? m.library_friends_only_on_named({ name: f.name })
        : m.library_friends_only_off_named({ name: f.name }),
    );
  }

  /** Copy the file's eD2K link: plain, with its AICH root, or with sources. */
  async function copyFileLink(f: FileInfo, variant?: 'aich' | 'sources'): Promise<boolean> {
    const emberHash = f.ember_file_hash || undefined;
    let link: string;
    if (variant === 'aich') {
      link = await buildEd2kLink(f.name, f.size, f.hash, {
        aichHash: f.aich_hash || undefined,
        emberFileHash: emberHash,
      });
    } else if (variant === 'sources') {
      link = await buildEd2kLink(f.name, f.size, f.hash, {
        withSources: true,
        emberFileHash: emberHash,
      });
    } else {
      link = await formatEd2kLink(f.name, f.size, f.hash, emberHash);
    }
    if (!(await writeClipboard(link))) {
      toastError(m.library_copy_failed());
      return false;
    }
    reportCopied(
      [f],
      variant === 'aich'
        ? m.library_copied_ed2k_link_aich()
        : variant === 'sources'
          ? m.library_copied_ed2k_link_sources()
          : m.library_copied_ed2k_link(),
    );
    return true;
  }

  // ── Details drawer ──────────────────────────────────────────────────────
  let selectedKind = $derived(
    selectedFile ? fileTypeKey(selectedFile.extension || extensionFromPath(selectedFile.path)) : '',
  );
  /** Everything uploaded, as a multiple of the file: "shared out N times". */
  let selectedUploadRatio = $derived(
    selectedFile && selectedFile.size > 0 ? selectedFile.alltime_transferred / selectedFile.size : 0,
  );
  /** Two decimals under 10×, one above: "0.35×", "3.2×", "48.5×". */
  function roundRatio(ratio: number): number {
    const scale = ratio < 10 ? 100 : 10;
    return Math.round(ratio * scale) / scale;
  }
  /** Which copy button just worked, for a moment's check mark. */
  let drawerCopied = $state<string | null>(null);
  let drawerCopiedTimer: ReturnType<typeof setTimeout> | null = null;
  let drawerBusy = $state(false);
  $effect(() => () => {
    if (drawerCopiedTimer) clearTimeout(drawerCopiedTimer);
  });

  function flashCopied(key: string) {
    drawerCopied = key;
    if (drawerCopiedTimer) clearTimeout(drawerCopiedTimer);
    drawerCopiedTimer = setTimeout(() => (drawerCopied = null), 1500);
  }

  async function drawerCopy(key: string, text: string, label: string) {
    if (!(await writeClipboard(text))) {
      toastError(m.library_copy_failed());
      return;
    }
    toastSuccess(label);
    flashCopied(key);
  }

  async function drawerCopyLink(f: FileInfo) {
    try {
      if (await copyFileLink(f)) flashCopied('link');
    } catch (e: unknown) {
      toastError(toErr(e));
    }
  }

  /** Bumped whenever a drawer change settles or is turned away, so a control
   *  that shows what was asked for (the friends-only switch) is redrawn from
   *  the file's state even when that state did not change. */
  let drawerSettled = $state(0);
  let friendsToggleWrap: HTMLSpanElement | undefined = $state(undefined);

  /** A drawer control that changes the file; one at a time. */
  async function drawerChange(action: () => Promise<void>) {
    if (drawerBusy) {
      drawerSettled += 1;
      return;
    }
    drawerBusy = true;
    try {
      await action();
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      drawerBusy = false;
      drawerSettled += 1;
    }
  }

  const PRIORITY_CHOICES: FileInfo['priority'][] = ['verylow', 'low', 'normal', 'high', 'release', 'auto'];

  const DOWNLOADS_SHARE_DISMISSED_KEY = 'library-downloads-share-dismissed';

  function dismissedDownloadsFolder(): string | null {
    try {
      return localStorage.getItem(DOWNLOADS_SHARE_DISMISSED_KEY);
    } catch {
      return null;
    }
  }

  function dismissUnsharedDownloads() {
    try {
      if (unsharedDownloads) localStorage.setItem(DOWNLOADS_SHARE_DISMISSED_KEY, unsharedDownloads);
    } catch {
      // Asked again next time, then.
    }
    unsharedDownloads = null;
  }

  // Dismissed by number: someone who keeps files online on purpose is told again
  // only when that changes.
  const ONLINE_ONLY_DISMISSED_KEY = 'library-online-only-dismissed';

  function dismissedOnlineOnly(): number {
    try {
      return Number(localStorage.getItem(ONLINE_ONLY_DISMISSED_KEY) ?? 0);
    } catch {
      return 0;
    }
  }

  /** Share the files OneDrive or its like syncs in shared folders, or leave
   *  them out for good, as Settings can change. */
  async function answerCloudFiles(share: boolean) {
    if (answeringCloud) return;
    answeringCloud = true;
    try {
      setAppSettings((await patchSettings({ share_cloud_files: share })).settings);
      cloudFilesToAsk = 0;
      if (share) toastSuccess(m.library_onedrive_shared_toast());
      else toastInfo(m.library_onedrive_left_out_toast());
    } catch (e: unknown) {
      toastError(m.error_sharing_onedrive_choice_failed({ detail: toErr(e) }));
    } finally {
      answeringCloud = false;
    }
  }

  // Folders emberd's config closes, named until dismissed; another one, or one
  // fewer, is said again.
  const UNOPENED_DISMISSED_KEY = 'library-unopened-shares-dismissed';
  let dismissedUnopened = $state(readDismissedUnopened());
  let unopenedShares = $derived(isServer ? ($appSettings?.unopened_shares ?? []).map((share) => share.folder) : []);
  let unopenedShown = $derived(unopenedShares.length > 0 && unopenedShares.join('\n') !== dismissedUnopened);

  function readDismissedUnopened(): string {
    try {
      return localStorage.getItem(UNOPENED_DISMISSED_KEY) ?? '';
    } catch {
      return '';
    }
  }

  function dismissUnopened() {
    dismissedUnopened = unopenedShares.join('\n');
    try {
      localStorage.setItem(UNOPENED_DISMISSED_KEY, dismissedUnopened);
    } catch {
      // Shown again next time, then.
    }
  }

  function dismissOnlineOnly() {
    try {
      localStorage.setItem(ONLINE_ONLY_DISMISSED_KEY, String(onlineOnlyCount));
    } catch {
      // Shown again next time, then.
    }
    onlineOnlyCount = 0;
  }

  async function handleResumeSharing() {
    if (resumingSharing) return;
    resumingSharing = true;
    try {
      if (await resumeNormalSharing()) sharingHeldBack = false;
    } catch (e: unknown) { toastError(toErr(e)); }
    finally { resumingSharing = false; }
  }

  async function handleShareDownloads() {
    if (sharingDownloads) return;
    sharingDownloads = true;
    try {
      if (await shareDownloadsFolder()) unsharedDownloads = null;
      // Not shared can also mean it no longer needed to be.
      await refresh(true);
    } catch (e: unknown) { toastError(toErr(e)); }
    finally { sharingDownloads = false; }
  }

  async function handleUnshareFolder(path: string) {
    try {
      const displayName = path.split(/[\\/]/).filter(Boolean).pop() || path;
      const sharedCount = files.filter((f) => isShareChosen(f) && isPathInFolder(f.path, path)).length;
      if (sharedCount === 0) {
        toastWarning(m.library_no_shared_files_in({ name: displayName }));
        return;
      }
      const name = shownFolderPath(path);
      const confirmed = await askConfirm(
        [
          plural(sharedCount, {
            one: () => m.library_confirm_unshare_folder_one({ name, count: formatNumber(sharedCount) }),
            // Not `oneShowsCount`: the singular speaks of one file, so Russian 21, 31, … take `other`.
            other: () => m.library_confirm_unshare_folder_other({ count: formatNumber(sharedCount), name }),
          }),
          m.library_confirm_unshare_folder_note(),
        ].join('\n\n'),
        m.library_unshare_folder_title(),
        { confirmLabel: m.library_bulk_unshare() },
      );
      if (!confirmed) return;
      const token = await unshareFolder(path);
      addActionToast(
        'success',
        unsharedText(sharedCount),
        {
          label: m.common_undo(),
          undo: true,
          run: () => void whenBulkIdle().then(() => undoFolderUnshare(token)),
        },
        () => {},
      );
      await refresh();
    } catch (e: unknown) { toastError(toErr(e)); }
  }

  /** Not `reshareCopies`: that would share the files there are, and leave the
   *  folder no longer sharing the ones to come. */
  async function undoFolderUnshare(token: number) {
    if (bulkBusy) return;
    bulkBusy = true;
    try {
      const { shared, left } = await undoUnshareFolder(token);
      if (shared > 0 || left === 0) {
        toastSuccess(plural(shared, {
          one: () => m.library_shared_one({ count: formatNumber(shared) }),
          oneShowsCount: true,
          other: () => m.library_shared_other({ count: formatNumber(shared) }),
        }));
      }
      if (left > 0) {
        toastWarning(plural(left, {
          one: () => m.library_undo_left_one({ count: formatNumber(left) }),
          oneShowsCount: true,
          other: () => m.library_undo_left_other({ count: formatNumber(left) }),
        }));
      }
    } catch (e: unknown) { toastError(toErr(e)); }
    finally {
      await refresh();
      bulkBusy = false;
    }
  }

  async function handleShareFolderWhole(path: string) {
    try {
      if (!(await shareFolderWhole(path))) return;
      toastSuccess(m.library_folder_shared_whole({ name: shownFolderPath(path) }));
      await refresh();
    } catch (e: unknown) { toastError(toErr(e)); }
  }

  // The confirmation is a native dialog raised by the backend, not
  // `askConfirm`: re-approving trusts whatever is at the path now, so the
  // answer has to come from somewhere the page cannot answer for the user.
  async function handleReapproveFolder(path: string) {
    try {
      const report = await reapproveSharedFolder(path);
      if (report.approved.length === 0) return;
      afterReapproved(report);
      await refresh();
    } catch (e: unknown) { toastError(toErr(e)); }
  }

  let reapprovingAll = $state(false);
  async function handleReapproveAll() {
    if (reapprovingAll) return;
    reapprovingAll = true;
    try {
      const report = await reapproveSharedFolders();
      if (report.approved.length > 0) afterReapproved(report);
      // Even when none was approved: an empty answer also means the backend
      // found nothing left to approve (a drive gone since the page loaded),
      // and the banner should stop offering what it cannot do.
      await refresh();
    } catch (e: unknown) {
      toastError(toErr(e));
    } finally {
      reapprovingAll = false;
    }
  }

  /** Re-approving starts a rescan in the backend; show it the way Reload is
   *  shown rather than wait for the poll. While hashing is stopped the scan
   *  waits for Resume instead, and the Stop stays as it is. */
  function afterReapproved({ approved, scanOnResume }: ReapproveReport) {
    const name = (path: string) => path.split(/[\\/]/).filter(Boolean).pop() || path;
    if (scanOnResume) {
      toastInfo(plural(approved.length, {
        one: () => m.library_folder_reapproved_scan_on_resume({ name: name(approved[0]) }),
        other: () => m.library_folders_reapproved_scan_on_resume_other({ count: formatNumber(approved.length) }),
      }));
      return;
    }
    toastSuccess(plural(approved.length, {
      one: () => m.library_folder_reapproved({ name: name(approved[0]) }),
      other: () => m.library_folders_reapproved_other({ count: formatNumber(approved.length) }),
    }));
    stoppedByUser = false;
    hashingStateEpoch += 1;
    scanning = true;
  }

  function formatSavedTime(ts: number | null): string {
    if (!ts) return '';
    return formatClockTime(ts / 1000, { hour: '2-digit', minute: '2-digit' });
  }

  // --- Persisted filters / sort ---
  const FILTERS_KEY = 'library-filters-v1';
  const VALID_TYPE_FILTERS = new Set(typeFilterOptions);
  const VALID_SORT_FIELDS: Set<SortField> = new Set([
    'name', 'size', 'extension', 'category', 'priority', 'hash', 'requests', 'accepted',
    'bytes_transferred', 'folder', 'complete_sources', 'modified_at', 'shared',
  ]);
  let filtersRestored = $state(false);

  function loadPersistedFilters() {
    try {
      const raw = localStorage.getItem(FILTERS_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        if (typeof parsed.typeFilter === 'string' && VALID_TYPE_FILTERS.has(parsed.typeFilter as TypeFilter)) {
          typeFilter = parsed.typeFilter as TypeFilter;
        }
        if (typeof parsed.filterFolder === 'string' && parsed.filterFolder.length > 0) {
          filterFolder = parsed.filterFolder;
        } else if (parsed.filterFolder === null) {
          filterFolder = null;
        }
        if (
          typeof parsed.searchQuery === 'string'
          && parsed.searchQuery.length <= 500
          && $appSettings?.save_search_history !== false
        ) {
          searchQuery = parsed.searchQuery;
        }
        if (typeof parsed.sortField === 'string' && VALID_SORT_FIELDS.has(parsed.sortField as SortField)) {
          sortField = parsed.sortField as SortField;
        }
        if (typeof parsed.sortAsc === 'boolean') {
          sortAsc = parsed.sortAsc;
        }
        if (typeof parsed.showDuplicatesOnly === 'boolean') {
          showDuplicatesOnly = parsed.showDuplicatesOnly;
        }
        if (typeof parsed.showNeverRequestedOnly === 'boolean') {
          showNeverRequestedOnly = parsed.showNeverRequestedOnly;
        }
        if (typeof parsed.sizeFilter === 'string' && (SIZE_FILTER_KEYS as string[]).includes(parsed.sizeFilter)) {
          sizeFilter = parsed.sizeFilter as SizeFilter;
        }
        // Checked against the categories as they are once loaded; see
        // `activeCategoryFilter`.
        if (typeof parsed.categoryFilter === 'string' && parsed.categoryFilter.length <= 300) {
          categoryFilter = parsed.categoryFilter;
        }
        // Deferred like "missing only" below: put back once the library is
        // loaded, and only if it still matches something. "Still hashing"
        // restored after the hashing finished would open on an empty list.
        if (
          typeof parsed.shareScopeFilter === 'string'
          && parsed.shareScopeFilter !== 'all'
          && VALID_SHARE_SCOPES.has(parsed.shareScopeFilter as ShareScopeFilter)
        ) {
          pendingShareScope = parsed.shareScopeFilter as Exclude<ShareScopeFilter, 'all'>;
        }
        // Restore "missing only" only if the user actually has missing
        // files; otherwise the toggle would re-enable a filter that
        // immediately matches zero rows. The clearing in the onMount
        // effect (~line 221) handles the case where missing files
        // disappear later in the session.
        if (parsed.showMissingOnly === true) {
          // Defer until the first missing-file scan (see
          // pendingRestoreMissingOnly) so we don't blank the library by
          // filtering against an empty missing set on load.
          pendingRestoreMissingOnly = true;
        }
        if (typeof parsed.topPanelOpen === 'boolean') {
          topPanelOpen = parsed.topPanelOpen;
        }
        if (parsed.topPanelMetric === 'bytes' || parsed.topPanelMetric === 'requests') {
          topPanelMetric = parsed.topPanelMetric;
        }
        if (parsed.topPanelScope === 'session' || parsed.topPanelScope === 'alltime') {
          topPanelScope = parsed.topPanelScope;
        }
        if (Array.isArray(parsed.expandedFolders)) {
          const restored = new Set<string>();
          for (const path of parsed.expandedFolders) {
            if (typeof path === 'string' && path.length > 0 && path.length <= 1024) {
              restored.add(path);
              if (restored.size >= 200) break;
            }
          }
          expandedFolders = restored;
        }
      }
    } catch {
      try { localStorage.removeItem(FILTERS_KEY); } catch {}
    }
  }

  function persistFilters() {
    try {
      localStorage.setItem(FILTERS_KEY, JSON.stringify({
        typeFilter,
        filterFolder,
        // What was looked for, so kept on disk (and in backups) only while
        // search history is, as on the Search page.
        searchQuery: ($appSettings?.save_search_history ?? true) ? searchQuery : '',
        sortField,
        sortAsc,
        showDuplicatesOnly,
        showNeverRequestedOnly,
        sizeFilter,
        categoryFilter,
        // Still waiting on the first missing-file scan: keep what was saved.
        showMissingOnly: showMissingOnly || pendingRestoreMissingOnly,
        shareScopeFilter: pendingShareScope ?? shareScopeFilter,
        topPanelOpen,
        topPanelMetric,
        topPanelScope,
        expandedFolders: [...expandedFolders],
      }));
    } catch {}
  }

  $effect(() => {
    if (!filtersRestored) return;
    // Track dependencies explicitly so this effect re-runs when any filter/sort changes.
    void typeFilter; void filterFolder; void searchQuery; void sortField; void sortAsc; void showDuplicatesOnly; void showMissingOnly; void shareScopeFilter; void pendingShareScope;
    void showNeverRequestedOnly; void sizeFilter; void categoryFilter; void $appSettings?.save_search_history;
    void topPanelOpen; void topPanelMetric; void topPanelScope; void expandedFolders;
    persistFilters();
  });

  // If the persisted folder no longer exists after folders load, clear it silently.
  $effect(() => {
    if (!filtersRestored) return;
    if (
      filterFolder &&
      folders.length > 0 &&
      !folders.some((f) => pathsEqualForFolder(f, filterFolder!) || isPathInFolder(filterFolder!, f))
    ) {
      filterFolder = null;
    }
  });

  /** Heights of the bars under the table. Where the details drawer lies over
   *  the table it stops above them, so Delete and Clear stay in reach. */
  let bulkBarHeight = $state(0);
  let statusBarHeight = $state(0);

  // --- Narrow window: the sidebar becomes a slide-out panel ---
  let narrowLayout = $state(false);
  let foldersPanelOpen = $state(false);
  let foldersToggleEl: HTMLButtonElement | undefined = $state(undefined);
  let foldersPanelEl: HTMLDivElement | undefined = $state(undefined);

  $effect(() => {
    const mq = window.matchMedia(`(max-width: ${BP_SM}px)`);
    const sync = () => {
      narrowLayout = mq.matches;
      if (!mq.matches) foldersPanelOpen = false;
    };
    sync();
    mq.addEventListener('change', sync);
    return () => mq.removeEventListener('change', sync);
  });

  function openFoldersPanel() {
    foldersPanelOpen = true;
    void tick().then(() => {
      const panel = foldersPanelEl;
      (panel?.querySelector<HTMLElement>('.tree-item.active .tree-select') ?? panel?.querySelector<HTMLElement>('.tree-select'))?.focus();
    });
  }

  function closeFoldersPanel() {
    if (!foldersPanelOpen) return;
    foldersPanelOpen = false;
    foldersToggleEl?.focus();
  }

  // What the backdrop covers is out of reach while the panel is open, so Tab
  // and a screen reader cannot wander under it. The header above stays live,
  // as it is not dimmed, and the page's dialogs sit outside this layout.
  $effect(() => {
    const panel = foldersPanelEl;
    if (!narrowLayout || !foldersPanelOpen || !panel?.parentElement) return;
    const covered = Array.from(panel.parentElement.children).filter(
      (el) => el !== panel && !el.classList.contains('sidebar-backdrop') && !el.hasAttribute('inert'),
    );
    for (const el of covered) el.setAttribute('inert', '');
    return () => {
      for (const el of covered) el.removeAttribute('inert');
    };
  });

  function onFoldersPanelKeydown(e: KeyboardEvent) {
    if (narrowLayout && foldersPanelOpen) trapTabKey(e, foldersPanelEl);
  }

  /** Show one folder's files (`null`: all of them). In the slide-out panel the
   *  choice is the reason it was opened, so it closes on it. */
  function selectFolder(folder: string | null) {
    filterFolder = folder;
    if (narrowLayout) closeFoldersPanel();
  }

  // --- Sidebar resize ---
  let sidebarWidth = $state(200);
  let sidebarDragging = $state(false);
  let dragCleanup: (() => void) | null = null;

  function onSidebarDown(e: MouseEvent) {
    e.preventDefault();
    sidebarDragging = true;
    const container = (e.target as HTMLElement).closest('.shared-layout');
    const containerLeft = container ? container.getBoundingClientRect().left : 0;
    const onMove = (ev: MouseEvent) => {
      if (!mounted) return;
      sidebarWidth = Math.max(120, Math.min(400, ev.clientX - containerLeft));
    };
    const onUp = () => {
      if (mounted) sidebarDragging = false;
      // Remove listeners first so a localStorage failure (private mode /
      // quota) can't strand the drag handlers and leave the page stuck.
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
      dragCleanup = null;
      try {
        localStorage.setItem('library-sidebar-w', String(sidebarWidth));
      } catch (e) {
        console.warn('library: failed to persist sidebar width', e);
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

  let dndActive = $state(false);
  let dndHover = $state(false);

  // A collection opened from the OS is handed over in FIFO order. Consume it
  // in an effect so an already-mounted Library page presents later links too.
  // The handoff is marked complete only after the modal state is installed;
  // that resolves the deep-link handler's acknowledgement gate.
  $effect(() => {
    const incoming = $incomingCollection;
    if (incoming) {
      const previous = untrack(() => loadedCollection);
      loadedCollection = incoming;
      collectionsOpen = true;
      markIncomingCollectionPresented();
      if (previous && previous !== incoming) {
        toastInfo(m.library_collection_replaced({ name: incoming.name, previous: previous.name }));
      }
    }
  });

  onMount(() => {
    mounted = true;
    // A Stop outlives this page: the backend keeps hashing held until Resume,
    // Reload or Add folder. Without this the Resume banner was gone on the
    // next visit while nothing hashed, rows said "hashing" for good, and new
    // files in watched folders were deferred with no way shown to restart.
    const epochAtMount = hashingStateEpoch;
    void getHashingPaused()
      .then((paused) => {
        if (mounted && paused && hashingStateEpoch === epochAtMount) {
          stoppedByUser = true;
          scanning = false;
        }
      })
      .catch(() => {});
    // localStorage can throw in private mode / quota-exceeded; wrap
    // the read so a storage failure doesn't abort onMount and leave
    // the library page without its event listeners attached.
    try {
      const saved = localStorage.getItem('library-sidebar-w');
      if (saved) {
        const val = parseInt(saved, 10);
        if (!isNaN(val)) sidebarWidth = Math.max(120, Math.min(400, val));
      } else if (window.matchMedia(MQ_MAX_LG).matches) {
        // First visit on a mid-size window: start the folder rail narrower
        // so the file table keeps usable width (user can still drag wider).
        sidebarWidth = 148;
      }
    } catch (e) {
      console.warn('library: localStorage unavailable for sidebar width', e);
    }

    loadPersistedFilters();
    filtersRestored = true;

    refresh();
    void refreshMissingSet();

    // Poll every 3s: detect scan completion. The poll never INITIATES the
    // scanning UI state -- only progress events do that. This prevents the
    // banner from reappearing after Stop or page re-navigation.
    //
    // While a scan is in progress we deliberately do NOT call full `refresh()`
    // on every tick: incremental library updates are already driven by the
    // `shared-files-changed` event (debounced below), so a per-tick reload
    // just stacks redundant IPC + large derived recomputes during long scans.
    // We only pull a final snapshot once, when the scan transitions to done.
    let scanPollFailures = 0;
    const SCAN_POLL_MAX_FAILURES = 5;
    // Guard against overlapping polls: `getScanStatus()` plus the `refresh()`
    // a finished scan triggers can still be running when the next 3 s tick
    // fires. Without this, two ticks run concurrently and the slower/older one
    // can resolve last and clobber fresher state.
    let scanPollBusy = false;
    // Flipped by the visibilitychange handler below; the next tick consumes it
    // so the first poll after we regain focus always runs, even though the
    // ticks in between were skipped.
    let scanPumpOnNextVisible = false;
    const runScanPoll = async () => {
      if (!mounted || stoppedByUser || scanPollBusy) return;
      // Skip the IPC entirely while the window is hidden — the same gate the
      // network, transfer and known-clients polls use. There is no banner to
      // update off-screen, and the visibilitychange pump below catches us up
      // on the way back.
      if (
        !scanPumpOnNextVisible &&
        typeof document !== 'undefined' &&
        document.visibilityState !== 'visible'
      ) {
        return;
      }
      scanPumpOnNextVisible = false;
      scanPollBusy = true;
      try {
        // Same tick as the scan poll rather than a timer of its own: this
        // moves slowly and nothing depends on it being fresh.
        const [isScanning, topUp] = await Promise.all([
          getScanStatus(),
          hashTopUpStatus().catch(() => null),
        ]);
        if (!mounted) return;
        hashTopUp = topUp;
        scanPollFailures = 0;
        if (!isScanning) hashingUnconfirmed = false;
        if (scanning && !isScanning) {
          scanning = false;
          hashProgress = null;
          await refresh();
        }
      } catch {
        // A transient `getScanStatus` failure must not strand the "hashing"
        // banner forever. After several consecutive failures, clear it.
        if (!mounted) return;
        scanPollFailures += 1;
        if (scanning && scanPollFailures >= SCAN_POLL_MAX_FAILURES) {
          scanning = false;
          hashProgress = null;
          scanPollFailures = 0;
          // The banner comes down so it cannot be stranded, but hashing may
          // well be going on: rows are not called unreadable until a poll
          // answers again.
          hashingUnconfirmed = true;
          console.warn('library: scan-status polling failed repeatedly; clearing scanning state');
        }
      } finally {
        scanPollBusy = false;
      }
    };
    const scanPoll = setInterval(() => { void runScanPoll(); }, 3000);
    const onScanVisibilityChange = () => {
      if (document.visibilityState !== 'visible') return;
      scanPumpOnNextVisible = true;
      void runScanPoll();
    };
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onScanVisibilityChange);
    }

    const unlisteners: Array<() => void> = [];
    let destroyed = false;

    // Sequential listen + rollback on partial failure. Earlier this
    // used `Promise.all([listen, listen])`, but if the second listen
    // rejected the first one's unlisten function was lost — leaving an
    // orphan subscription registered for the rest of the webview's
    // lifetime. Awaiting them one at a time means we always have a
    // handle to anything that successfully registered, and a thrown
    // error just unregisters whatever has already attached.
    (async () => {
      let u1: (() => void) | null = null;
      let u2: (() => void) | null = null;
      let u3: (() => void) | null = null;
      let u4: (() => void) | null = null;
      let u5: (() => void) | null = null;
      let u6: (() => void) | null = null;
      try {
        u1 = await listen<{ phase: string; count: number }>(
          'shared-files-changed', (event) => {
            if (!mounted || isUploadCounterPhase(event.payload)) return;
            debouncedRefresh();
          }
        );
        if (destroyed) { u1(); return; }
        u6 = await listen<SharedFileStats[]>('shared-file-stats', (event) => {
          if (!mounted || !Array.isArray(event.payload)) return;
          applyUploadStats(event.payload);
        });
        if (destroyed) { u1(); u6(); return; }
        u2 = await listen<{ current: number; total: number; file_name: string; done?: boolean; upgrading?: number }>(
          'file-hash-progress', (event) => {
            if (!mounted || stoppedByUser) return;
            if (event.payload.done) {
              hashProgress = null;
              scanning = false;
              // One folder pass finishing is not hashing finishing: another may
              // still be running, and its waiting rows read "Couldn't read"
              // until its next progress event. Asking the backend now does not
              // settle it either, as the pass that sent this still holds its
              // own scan guard. The next poll does.
              hashingUnconfirmed = true;
              refresh();
            } else {
              hashProgress = {
                current: event.payload.current,
                total: event.payload.total,
                file_name: event.payload.file_name,
                upgrading: event.payload.upgrading ?? 0,
              };
              scanning = true;
            }
          }
        );
        if (destroyed) { u1(); u6(); u2(); return; }
        u3 = await listen<{ folder?: string; folders?: string[]; limit: number }>(
          'shared-files-scan-truncated',
          () => { if (mounted) scanTruncated = true; },
        );
        if (destroyed) { u1(); u6(); u2(); u3(); return; }
        // "Sent" only ever meant the invitation reached the network task. The
        // recipient's answer arrives here, and a refusal was going unreported
        // entirely — nothing in the app listened for this event — so a friend
        // who has unsolicited contact turned off looked identical to one who
        // accepted.
        u4 = await listen<{ user_hash: string; file_name?: string; accepted: boolean; throttled?: boolean }>(
          'ember:file-offer-ack', (event) => {
            if (!mounted || event.payload?.accepted !== false) return;
            // A throttled offer is not a refusal: the recipient's client
            // turned it away before anyone saw it, so saying they declined
            // would put words in their mouth.
            toastWarning(
              event.payload?.throttled === true
                ? m.library_offer_throttled()
                : m.library_offer_declined(),
            );
          },
        );
        // Page-local half of a drag-drop share: put the scanning banner up and
        // refresh the list. The toast and the dropped-file question live in the
        // root layout, because the drop is handled window-wide and can land
        // while the user is looking at another page entirely.
        u5 = await listen<{ count?: number }>('shared-folders-added', (event) => {
          if (!mounted) return;
          if ((event.payload?.count ?? 0) <= 0) return;
          stoppedByUser = false;
          hashingStateEpoch += 1;
          scanning = true;
          scanTruncated = false;
          void refresh();
        });
        if (destroyed) { u1(); u6(); u2(); u3(); u4(); u5(); return; }
        unlisteners.push(u1, u6, u2, u3, u4, u5);
      } catch (e) {
        console.warn('library: failed to register file-system event listeners', e);
        if (u1) u1();
        if (u6) u6();
        if (u2) u2();
        if (u3) u3();
        if (u4) u4();
        if (u5) u5();
      }
    })();

    (async () => {
      try {
        const { getCurrentWebview } = await import('@tauri-apps/api/webview');
        const u = await getCurrentWebview().onDragDropEvent((event) => {
          if (!mounted) return;
          const t = event.payload.type;
          // Only surface the overlay when the drag actually carries OS paths.
          // Tauri fires enter/over for in-app drags (e.g. column reorders, text
          // selections) too, which would otherwise flash the overlay.
          const paths = (event.payload as { paths?: string[] }).paths ?? [];
          const hasPaths = paths.length > 0;
          if (t === 'enter' || t === 'over') {
            if (!hasPaths) return;
            dndActive = true;
            dndHover = t === 'over';
          } else if (t === 'leave') {
            dndActive = false;
            dndHover = false;
          } else if (t === 'drop') {
            // Overlay only. The drop itself is handled in Rust, from the OS
            // event on the native window, so the paths the renderer can see
            // here are deliberately ignored.
            dndActive = false;
            dndHover = false;
          }
        });
        if (destroyed) u(); else unlisteners.push(u);
      } catch (e) {
        console.warn('Drag-drop listener unavailable:', e);
      }
    })();

    return () => {
      mounted = false;
      destroyed = true;
      // A navigation while a confirmation is open must settle the awaiting
      // action; otherwise its promise stays pending for the page lifetime.
      confirmResolver?.(false);
      confirmResolver = null;
      clearInterval(scanPoll);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onScanVisibilityChange);
      }
      clearHeaderMenuReflow();
      refreshDebounce.cancel();
      if (searchDebounceTimer) { clearTimeout(searchDebounceTimer); searchDebounceTimer = null; }
      if (commentSaveTimer) {
        clearTimeout(commentSaveTimer);
        commentSaveTimer = null;
      }
      if (commentFetchTimer) {
        clearTimeout(commentFetchTimer);
        commentFetchTimer = null;
      }
      dragCleanup?.();
      for (const u of unlisteners) u();
    };
  });
</script>

{#snippet copyButton(key: string, text: string, copiedLabel: string, label: string)}
  <button
    type="button"
    class="copy-icon-btn"
    class:copied={drawerCopied === key}
    onclick={() => void drawerCopy(key, text, copiedLabel)}
    title={label}
    aria-label={label}
  >
    {#if drawerCopied === key}
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="m3.5 8.5 3 3 6-7"/>
      </svg>
    {:else}
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/>
        <path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5"/>
      </svg>
    {/if}
  </button>
{/snippet}

<svelte:document onclick={onDocClick} onkeydown={onPageKeyDown} />

<CategoriesDialog
  bind:open={categoriesOpen}
  categories={userCategories}
  builtins={BUILTIN_DOWNLOAD_CATEGORIES}
  labelFor={downloadCategoryLabel}
  folders={categoryFolders}
  finishedIn={finishedIn[0]}
  counts={categoryCounts}
  countFiles
  isTaken={(name) => isCategoryTaken(name, userCategories)}
  onadd={addCategory}
  onremove={async (name) => {
    await removeUserCategory(name);
    // The files filed under it lose it too.
    await refresh();
  }}
  onfolder={setCategoryFolder}
  sharing={$appSettings?.download_category_sharing ?? {}}
  shareCompleted={$appSettings?.share_completed_downloads ?? true}
  onsharing={setCategorySharing}
  onapplysharing={async (category) => {
    const count = await applyCategorySharing(category);
    if (count > 0) await refresh();
    return count;
  }}
/>

<ConfirmDialog
  bind:open={confirmOpen}
  title={confirmTitle}
  message={confirmMessage}
  {confirmLabel}
  danger={confirmDanger}
  onconfirm={() => settleConfirm(true)}
  oncancel={() => settleConfirm(false)}
/>

<ConfirmDialog
  bind:open={tagExplainOpen}
  title={m.library_tag_explain_title()}
  message={m.library_tag_explain_message()}
  confirmLabel={m.library_bulk_tag()}
  onconfirm={() => settleTagExplain(true)}
  oncancel={() => settleTagExplain(false)}
/>

<ConfirmDialog
  bind:open={confirmDiscardComment}
  title={m.library_confirm_discard_comment_title()}
  message={m.library_confirm_discard_comment_message()}
  confirmLabel={m.library_discard()}
  danger={true}
  onconfirm={discardComment}
  oncancel={dropPendingDiscard}
/>

<div class="page-header">
  <div>
    <h2>{m.library_title()}</h2>
    <p class="page-subtitle">{m.library_page_subtitle()}</p>
  </div>
  <div class="header-actions">
    <!-- A narrow window has no room for the folder sidebar, so it slides out
         from here instead. -->
    {#if narrowLayout}
      <button
        type="button"
        class="ghost header-btn"
        bind:this={foldersToggleEl}
        aria-expanded={foldersPanelOpen}
        aria-controls="library-folders"
        onclick={() => (foldersPanelOpen ? closeFoldersPanel() : openFoldersPanel())}
      >
        <svg class="header-btn-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M2 4.5a1 1 0 0 1 1-1h3l1.4 1.5H13a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z"/>
        </svg>
        {m.library_shared_folders()}
      </button>
      <button type="button" onclick={handleAddFolder}>{m.library_add_folder()}</button>
      <span class="header-divider" aria-hidden="true"></span>
    {/if}
    {#if !isServer}
      <!-- Files people handed you, kept apart from Downloads and not shared. -->
      <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
      <details class="header-menu" onkeydown={onHeaderMenuKeydown} onfocusout={onHeaderMenuFocusout} ontoggle={onHeaderMenuToggle}>
        <summary class="header-menu-trigger" aria-haspopup="menu">
          <svg class="header-btn-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M2 4.5a1 1 0 0 1 1-1h3l1.4 1.5H13a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z"/>
          </svg>
          {m.library_received_files()}
          <svg class="header-menu-chevron" viewBox="0 0 12 12" width="10" height="10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M3 4.5l3 3 3-3"/>
          </svg>
        </summary>
        <div class="header-menu-panel" role="menu">
          <button
            type="button"
            role="menuitem"
            class="header-menu-item"
            title={m.library_chat_files_title()}
            onclick={(e) => runFromHeaderMenu(e, () => void openChatFilesFolder().catch((err) => toastError(translateError(err))))}
          >
            <svg class="header-menu-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M3 3.5h10a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H6.5L3.5 14v-2.5H3a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1z"/>
            </svg>
            <span class="header-menu-label">{m.library_chat_files()}</span>
            <svg class="header-menu-ext" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M4.5 2.5h5v5"/><path d="M9.5 2.5L3 9"/>
            </svg>
          </button>
          <button
            type="button"
            role="menuitem"
            class="header-menu-item"
            title={m.library_channel_files_title()}
            onclick={(e) => runFromHeaderMenu(e, () => void openChannelFilesFolder().catch((err) => toastError(translateError(err))))}
          >
            <svg class="header-menu-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <line x1="6.2" y1="2.5" x2="4.8" y2="13.5"/><line x1="11.2" y1="2.5" x2="9.8" y2="13.5"/>
              <line x1="2.5" y1="6" x2="13.5" y2="6"/><line x1="2.5" y1="10" x2="13.5" y2="10"/>
            </svg>
            <span class="header-menu-label">{m.library_channel_files()}</span>
            <svg class="header-menu-ext" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M4.5 2.5h5v5"/><path d="M9.5 2.5L3 9"/>
            </svg>
          </button>
          <button
            type="button"
            role="menuitem"
            class="header-menu-item"
            title={m.library_feed_files_title()}
            onclick={(e) => runFromHeaderMenu(e, () => void openFeedFilesFolder().catch((err) => toastError(translateError(err))))}
          >
            <svg class="header-menu-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="4" cy="12" r="1.2" fill="currentColor" stroke="none"/>
              <path d="M3 7.8a5.2 5.2 0 0 1 5.2 5.2"/>
              <path d="M3 3.5a9.5 9.5 0 0 1 9.5 9.5"/>
            </svg>
            <span class="header-menu-label">{m.library_feed_files()}</span>
            <svg class="header-menu-ext" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M4.5 2.5h5v5"/><path d="M9.5 2.5L3 9"/>
            </svg>
          </button>
        </div>
      </details>
    {/if}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <details class="header-menu" onkeydown={onHeaderMenuKeydown} onfocusout={onHeaderMenuFocusout} ontoggle={onHeaderMenuToggle}>
      <summary class="header-menu-trigger" aria-haspopup="menu">
        {#if collectionLoading}
          <span class="spinner xs current" aria-hidden="true"></span>
        {:else}
          <svg class="header-btn-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M8 2.2 2 5.3l6 3.1 6-3.1-6-3.1z"/>
            <path d="M2 8.2l6 3.1 6-3.1"/>
            <path d="M2 11.1l6 3.1 6-3.1"/>
          </svg>
        {/if}
        {m.library_collections_button()}
        <svg class="header-menu-chevron" viewBox="0 0 12 12" width="10" height="10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M3 4.5l3 3 3-3"/>
        </svg>
      </summary>
      <div class="header-menu-panel" role="menu">
        <button
          type="button"
          role="menuitem"
          class="header-menu-item"
          disabled={collectionLoading}
          onclick={(e) => runFromHeaderMenu(e, () => void handleOpenCollection())}
        >
          {#if collectionLoading}
            <span class="spinner xs current" aria-hidden="true"></span>
            <span class="header-menu-label">{m.library_opening()}</span>
          {:else}
            <svg class="header-menu-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M2 5a1 1 0 0 1 1-1h3l1.3 1.4H13a1 1 0 0 1 1 1v1.2H2z"/>
              <path d="M2 7.6h12l-.9 4.6a1 1 0 0 1-1 .8H3.9a1 1 0 0 1-1-.8z"/>
            </svg>
            <span class="header-menu-label">{m.library_open_collection()}</span>
          {/if}
        </button>
        <button
          type="button"
          role="menuitem"
          class="header-menu-item"
          onclick={(e) => runFromHeaderMenu(e, () => openCreateDialog())}
        >
          <svg class="header-menu-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="2.5" y="2.5" width="11" height="11" rx="2"/>
            <line x1="8" y1="5.2" x2="8" y2="10.8"/>
            <line x1="5.2" y1="8" x2="10.8" y2="8"/>
          </svg>
          <span class="header-menu-label">{m.library_create_collection()}</span>
        </button>
      </div>
    </details>
    <button type="button" class="ghost header-btn" onclick={() => (categoriesOpen = true)} title={m.transfers_categories_subtitle()}>
      <svg class="header-btn-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M2.5 8.6V3.5a1 1 0 0 1 1-1h5.1a1 1 0 0 1 .7.3l4.2 4.2a1 1 0 0 1 0 1.4l-4.6 4.6a1 1 0 0 1-1.4 0L2.8 9.3a1 1 0 0 1-.3-.7z"/>
        <circle cx="5.8" cy="5.8" r="0.9" fill="currentColor" stroke="none"/>
      </svg>
      {m.library_categories_button()}
    </button>
    <button type="button" class="ghost header-btn" onclick={handleReload} disabled={reloading}>
      <svg class="header-btn-icon" class:spinning={reloading} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M13.5 8a5.5 5.5 0 1 1-1.6-3.9"/><polyline points="13.5 2.5 13.5 5.5 10.5 5.5"/>
      </svg>
      {m.library_reload()}
    </button>
  </div>
</div>

<div class="filter-bar">
  <div class="library-filter-row">
    <div class="filter-search-wrap">
      <span class="filter-search-icon">
        <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
          <circle cx="8.5" cy="8.5" r="5.5"/><line x1="12.5" y1="12.5" x2="17" y2="17"/>
        </svg>
      </span>
      <input
        type="text"
        class="filter-search"
        placeholder={m.library_search_placeholder()}
        aria-label={m.library_search_placeholder()}
        bind:value={searchQuery}
        bind:this={searchInputEl}
      />
      {#if searchQuery}
        <button type="button" class="filter-clear-btn" onclick={() => (searchQuery = '')} title={m.search_bar_clear()} aria-label={m.search_bar_clear()}>
          <IconX size={11} />
        </button>
      {/if}
    </div>
    <select class="filter-type" bind:value={typeFilter} aria-label={m.library_type_filter_aria()}>
      {#each typeFilterOptions as opt}
        <option value={opt}>{fileTypeFilterLabel(opt)}</option>
      {/each}
    </select>
    <select class="filter-type" bind:value={categoryFilter} aria-label={m.library_category_filter_aria()}>
      <option value="">{m.library_category_filter_all()}</option>
      <option value={UNCATEGORIZED_FILTER}>{m.transfers_category_filter_uncategorized()} ({formatNumber(libraryCategoryCounts.get('') ?? 0)})</option>
      {#each categoryFilterOptions as category (category)}
        <option value={category}>{downloadCategoryLabel(category)} ({formatNumber(libraryCategoryCounts.get(category) ?? 0)})</option>
      {/each}
    </select>
    <select class="filter-type" bind:value={sizeFilter} aria-label={m.library_size_filter_aria()}>
      {#each SIZE_FILTER_KEYS as key (key)}
        <option value={key}>{sizeFilterLabel(key)}</option>
      {/each}
    </select>
    <select class="filter-type" bind:value={shareScopeFilter} onchange={() => (pendingShareScope = null)} aria-label={m.library_scope_filter_aria()}>
      <option value="all">{m.library_scope_all()}</option>
      <option value="not_shared">{m.library_scope_not_shared()} ({formatNumber(shareScopeCounts.not_shared)})</option>
      <option value="friends_only">{m.library_scope_friends_only()} ({formatNumber(shareScopeCounts.friends_only)})</option>
      <option value="unpublished">{m.library_scope_unpublished()} ({formatNumber(shareScopeCounts.unpublished)})</option>
      <option value="hashing">{m.library_scope_hashing()} ({formatNumber(shareScopeCounts.hashing)})</option>
    </select>
    <button
      class="dupes-toggle"
      class:active={showDuplicatesOnly}
      disabled={duplicateHashes.size === 0 && !showDuplicatesOnly}
      aria-pressed={showDuplicatesOnly}
      onclick={() => (showDuplicatesOnly = !showDuplicatesOnly)}
      title={duplicateHashes.size === 0
        ? m.library_no_duplicates()
        : plural(duplicateHashes.size, {
            one: () => m.library_duplicates_tooltip_one({ files: formatNumber(duplicateFileCount), hashes: formatNumber(duplicateHashes.size) }),
            oneShowsCount: true,
            other: () => m.library_duplicates_tooltip({ files: formatNumber(duplicateFileCount), hashes: formatNumber(duplicateHashes.size) }),
          })}
    >
      {m.library_duplicates()}{duplicateHashes.size > 0 ? ` (${formatNumber(duplicateFileCount)})` : ''}
    </button>
    <button
      class="dupes-toggle missing-toggle"
      class:active={showMissingOnly}
      disabled={!showMissingOnly && (missingScanInFlight || (missingTotalCount === 0 && missingPathSet.size === 0))}
      aria-pressed={showMissingOnly}
      onclick={() => (showMissingOnly = !showMissingOnly)}
      title={
        missingScanInFlight
          ? m.library_missing_scanning()
          : missingTotalCount === 0 && missingPathSet.size === 0
            ? m.library_no_missing()
            : missingScanTruncated
              ? m.library_missing_truncated({
                  shown: formatNumber(missingPathSet.size),
                  total: formatNumber(missingTotalCount),
                  limit: formatNumber(10_000),
                })
              : m.library_missing_tooltip({ count: formatNumber(missingTotalCount) })
      }
    >
      {#if missingScanInFlight}
        <span class="spinner xs" aria-hidden="true"></span>
        {m.library_missing()}
      {:else}
        {m.library_missing()}{missingTotalCount > 0 ? ` (${formatNumber(missingTotalCount)})` : ''}
      {/if}
    </button>
    <button
      class="dupes-toggle"
      class:active={showNeverRequestedOnly}
      disabled={neverRequestedCount === 0 && !showNeverRequestedOnly}
      aria-pressed={showNeverRequestedOnly}
      onclick={() => (showNeverRequestedOnly = !showNeverRequestedOnly)}
      title={m.library_never_requested_title()}
    >
      {m.library_never_requested()}{neverRequestedCount > 0 ? ` (${formatNumber(neverRequestedCount)})` : ''}
    </button>
    {#if showMissingOnly && missingPathSet.size > 0}
      <button
        class="dupes-toggle missing-remove-btn"
        disabled={removingMissing}
        onclick={handleRemoveMissing}
        title={m.library_remove_missing_tooltip()}
      >{m.library_remove_missing()}</button>
    {/if}
    {#if hasActiveLibraryFilters}
      <button class="secondary clear-library-filters" onclick={clearLibraryFilters}>{m.common_clear_filters()}</button>
    {/if}
    <button
      class="dupes-toggle"
      disabled={copyingAllLibraryLinks || filteredHashedFiles.length === 0}
      onclick={() => void copyAllLibraryLinks()}
      title={
        filteredHashedFiles.length === 0
          ? m.library_copy_all_none()
          : hasActiveLibraryFilters
            ? plural(filteredHashedFiles.length, {
                one: () => m.library_copy_all_filtered_title_one({ count: formatNumber(filteredHashedFiles.length) }),
                oneShowsCount: true,
                few: () => m.library_copy_all_filtered_title_few({ count: formatNumber(filteredHashedFiles.length) }),
                other: () => m.library_copy_all_filtered_title({ count: formatNumber(filteredHashedFiles.length) }),
              })
            : m.library_copy_all_links_title()
      }
    >
      {#if copyingAllLibraryLinks}
        {m.library_copying()}
      {:else}
        {m.library_copy_all_links()}{filteredHashedFiles.length > 0 ? ` (${formatNumber(filteredHashedFiles.length)})` : ''}
      {/if}
    </button>
    <button
      class="dupes-toggle columns-btn"
      disabled={!libraryTableRef}
      onclick={(e) => libraryTableRef?.openColumnMenu(e)}
      title={m.library_columns_title()}
    >
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" width="12" height="12" aria-hidden="true">
        <rect x="1.5" y="2.5" width="13" height="11" rx="1.5"/>
        <line x1="6" y1="2.5" x2="6" y2="13.5"/>
        <line x1="10" y1="2.5" x2="10" y2="13.5"/>
      </svg>
      {m.library_columns_button()}
    </button>
    <span class="inline-stats">
      <span class="inline-stat">{plural(files.length, {
        one: () => m.library_stat_files_one({ count: formatNumber(files.length) }),
        oneShowsCount: true,
        few: () => m.library_stat_files_few({ count: formatNumber(files.length) }),
        other: () => m.library_stat_files({ count: formatNumber(files.length) }),
      })}</span>
      <span class="inline-sep">&middot;</span>
      <span class="inline-stat">{plural(libraryHashedCount, {
        one: () => m.library_stat_hashed_one({ count: formatNumber(libraryHashedCount) }),
        oneShowsCount: true,
        other: () => m.library_stat_hashed({ count: formatNumber(libraryHashedCount) }),
      })}</span>
      <span class="inline-sep">&middot;</span>
      <span class="inline-stat">{plural(folders.length, {
        one: () => m.library_stat_folders_one({ count: formatNumber(folders.length) }),
        oneShowsCount: true,
        few: () => m.library_stat_folders_few({ count: formatNumber(folders.length) }),
        other: () => m.library_stat_folders({ count: formatNumber(folders.length) }),
      })}</span>
      <span class="inline-sep">&middot;</span>
      <span class="inline-stat">{m.library_stat_total_uploaded({ size: formatSize(aggregateUploaded) })}</span>
    </span>
  </div>
</div>

{#if loadedCollection || collectionLoading}
  <div class="collection-section">
    <div class="collection-toggle-bar">
      <button type="button" class="collection-toggle" aria-expanded={collectionsOpen} onclick={() => collectionsOpen = !collectionsOpen}>
        <span class="toggle-arrow" class:open={collectionsOpen} aria-hidden="true">{'\u25B6'}</span>
        <span class="collection-title">
          {m.library_collection_label({ name: loadedCollection?.name ?? m.library_loading_ellipsis() })}
          {#if loadedCollection}
            <span class="collection-meta">
              {collectionMetaText(loadedCollection)}
            </span>
          {/if}
        </span>
      </button>
      {#if loadedCollection}
        <label class="coll-keep-folders" title={m.library_coll_keep_folders_download_hint()}>
          <input type="checkbox" bind:checked={keepCollectionFolders} disabled={downloadingCollection} />
          <span>{m.library_coll_keep_folders_download()}</span>
        </label>
        <button class="coll-action-btn download-all-btn" onclick={handleDownloadAll} disabled={downloadingCollection}>
          {downloadingCollection ? m.library_queueing() : m.library_download_all()}
        </button>
        <button class="coll-action-btn ghost" onclick={handleCopyCollectionLinks} disabled={copyingCollectionLinks || loadedCollection.files.length === 0} title={m.library_copy_collection_links_title()}>
          {copyingCollectionLinks ? m.library_copying() : m.library_copy_links()}
        </button>
        <button class="coll-action-btn ghost" onclick={() => { loadedCollection = null; collectionsOpen = false; }}>{m.common_close()}</button>
      {/if}
    </div>
    {#if collectionsOpen}
      <div class="collection-files" transition:slide={{ duration: prefersReducedMotion.current ? 0 : 180 }}>
        {#if collectionLoading}
          <div class="coll-loading"><span class="spinner xs"></span> {m.library_loading_collection()}</div>
        {:else if loadedCollection}
          {#if loadedCollection.files.length > displayedLoadedCollectionFiles.length}
            <div class="coll-pick-note">
              {m.library_status_showing({
                shown: formatNumber(displayedLoadedCollectionFiles.length),
                total: formatNumber(loadedCollection.files.length)
              })}
            </div>
          {/if}
          <table class="compact-table coll-table">
            <thead>
              <tr>
                {#if loadedCollectionHasFolders}
                  <th class="coll-col-folder">{m.library_coll_col_folder()}</th>
                {/if}
                <th>{m.library_col_filename()}</th>
                <th class="coll-col-size">{m.library_col_size()}</th>
                <th class="coll-col-hash">{m.library_col_hash()}</th>
              </tr>
            </thead>
            <tbody>
              {#each displayedLoadedCollectionFiles as cf, i (`${cf.hash}:${i}`)}
                <tr>
                  {#if loadedCollectionHasFolders}
                    <td class="coll-col-folder" title={cf.folder ?? ''}><bdi dir="auto">{cf.folder ?? ''}</bdi></td>
                  {/if}
                  <td title={cf.name}><bdi dir="auto">{cf.name}</bdi></td>
                  <td class="coll-col-size">{formatSize(cf.size)}</td>
                  <td class="coll-col-hash" title={cf.hash}>{cf.hash.substring(0, 16)}&hellip;</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      </div>
    {/if}
  </div>
{/if}

<ShareFolderBrowser
  bind:open={addFolderOpen}
  onshared={(selected) => void onFoldersPicked(selected)}
  onerror={(e) => toastError(toErr(e))}
/>

{#if createCollectionOpen}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div class="modal-overlay" bind:this={createCollectionOverlay} role="dialog" aria-modal="true" aria-labelledby="create-coll-title" aria-busy={creatingCollection} tabindex="-1" onmousedown={(e) => (overlayPressTarget = e.target)} onclick={(e) => {
    if (e.target === e.currentTarget && overlayPressTarget === e.currentTarget && !creatingCollection) closeCreateDialog();
  }} onkeydown={(e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      if (!creatingCollection) closeCreateDialog();
      return;
    }
    trapTabKey(e, createCollectionModal);
    if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
      if (!!newCollName.trim() && selectedFileHashes.size > 0 && !creatingCollection) {
        e.preventDefault();
        void handleCreateCollection();
      }
    }
  }} transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }} onoutrostart={inertDuringOutro}>
    <div
      class="modal-content coll-modal"
      bind:this={createCollectionModal}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <!-- The collection leads, as the other settings windows put their
           subject in the header: what it will be called, how much it holds,
           and the format it is written in, updating as the form is filled in. -->
      <div class="modal-header dlg-header">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="layers" size={18} /></span>
        <div class="dlg-heading">
          <span id="create-coll-title" class="dlg-title">{m.library_create_collection()}</span>
          <span class="dlg-subtitle">
            <bdi class="dlg-subtitle-text" class:coll-untitled={!newCollName.trim()} dir="auto">
              {newCollName.trim() || m.library_coll_untitled()}{#if newCollAuthor.trim()} · {m.library_coll_by_author({ author: newCollAuthor.trim() })}{/if}
            </bdi>
            <span class="dlg-chip" class:muted={selectedFileHashes.size === 0}>
              {selectedFileHashes.size === 0
                ? m.library_coll_summary_none()
                : plural(selectedFileHashes.size, {
                    one: () => m.library_coll_summary_one({ size: formatSize(selectedCollectionBytes), count: formatNumber(selectedFileHashes.size) }),
                    oneShowsCount: true,
                    few: () => m.library_coll_summary_few({ count: formatNumber(selectedFileHashes.size), size: formatSize(selectedCollectionBytes) }),
                    other: () => m.library_coll_summary_other({ count: formatNumber(selectedFileHashes.size), size: formatSize(selectedCollectionBytes) }),
                  })}
            </span>
            <code class="coll-ext">{newCollFormat === 'binary' ? '.emulecollection' : '.txt'}</code>
          </span>
        </div>
        <button type="button" class="icon-close" onclick={closeCreateDialog} disabled={creatingCollection} aria-label={m.common_close()}><IconX size={15} /></button>
      </div>
      <!-- Details and format on the left, the files to pick filling the
           right, so the list gets the window's height instead of a box of
           its own scrolling inside a body that scrolls too. -->
      <div class="modal-body coll-body">
        <div class="coll-col">
        <section class="coll-card" aria-labelledby="coll-sec-details">
          <DialogCardTitle icon="note" tag="h4" id="coll-sec-details">{m.library_coll_section_details()}</DialogCardTitle>
          <div class="coll-fields">
            <label class="coll-field">
              <span class="coll-field-label">{m.library_coll_name()}</span>
              <input
                id="coll-name"
                type="text"
                class="form-input"
                bind:value={newCollName}
                placeholder={m.library_coll_name_placeholder()}
                onkeydown={(e) => {
                  if (e.key === 'Enter' && !!newCollName.trim() && selectedFileHashes.size > 0 && !creatingCollection) {
                    e.preventDefault();
                    void handleCreateCollection();
                  }
                }}
              />
            </label>
            <label class="coll-field">
              <span class="coll-field-label">{m.library_coll_author()}</span>
              <input id="coll-author" type="text" class="form-input" bind:value={newCollAuthor} placeholder={m.library_coll_optional()} />
            </label>
          </div>
        </section>

        <section class="coll-card" aria-labelledby="coll-sec-format">
          <DialogCardTitle icon="file" tag="h4" id="coll-sec-format">{m.library_coll_format()}</DialogCardTitle>
          <div class="coll-formats" role="radiogroup" aria-labelledby="coll-sec-format">
            <label class="coll-format">
              <input type="radio" name="coll-format" value="binary" bind:group={newCollFormat} />
              <span class="coll-format-name">{m.library_coll_format_binary_name()}</span>
              <span class="coll-format-desc">{m.library_coll_format_binary_desc()}</span>
            </label>
            <label class="coll-format">
              <input type="radio" name="coll-format" value="text" bind:group={newCollFormat} />
              <span class="coll-format-name">{m.library_coll_format_text_name()}</span>
              <span class="coll-format-desc">{m.library_coll_format_text_desc()}</span>
            </label>
          </div>
          <label class="coll-format coll-keep-folders-option">
            <input type="checkbox" bind:checked={newCollKeepFolders} />
            <span class="coll-format-name">{m.library_coll_keep_folders()}</span>
            <span class="coll-format-desc">{m.library_coll_keep_folders_desc()}</span>
          </label>
        </section>
        </div>

        <section class="coll-card coll-files-card" aria-labelledby="coll-sec-files">
          <div class="coll-card-head">
            <DialogCardTitle icon="list" tag="h4" id="coll-sec-files">{m.library_coll_section_files()}</DialogCardTitle>
            <span class="coll-count">{m.library_coll_selected_count({ selected: formatNumber(selectedFileHashes.size), total: formatNumber(hashedUniqueCount) })}</span>
            <button type="button" class="ghost coll-select-all" onclick={toggleAllFileSelection} disabled={hashedLibraryFiles.length === 0}>
              {allHashedFilesSelected ? m.common_deselect_all() : m.common_select_all()}
            </button>
          </div>
          <div class="coll-search">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true">
              <circle cx="7" cy="7" r="4.5" />
              <path d="m10.5 10.5 3 3" />
            </svg>
            <input
              type="search"
              class="form-input"
              placeholder={m.library_coll_search_placeholder()}
              aria-label={m.library_coll_search_placeholder()}
              bind:value={collectionSearch}
            />
          </div>
          <div class="coll-file-picker">
            {#each displayedCollectionFiles as f (f.path)}
              <label class="coll-pick-row" class:is-checked={selectedFileHashes.has(f.hash)}>
                <input type="checkbox" checked={selectedFileHashes.has(f.hash)} onchange={() => toggleFileSelection(f.hash)} />
                <FileTypeIcon kind={fileTypeKey(extensionFromPath(f.name))} size={18} />
                <span class="coll-pick-name" title={f.name}>{f.name}</span>
                <span class="coll-pick-size">{formatSize(f.size)}</span>
              </label>
            {/each}
            {#if collectionFilteredFiles.length > displayedCollectionFiles.length}
              <div class="coll-pick-empty">
                {m.library_status_showing({ shown: formatNumber(displayedCollectionFiles.length), total: formatNumber(collectionFilteredFiles.length) })}
              </div>
            {/if}
            {#if collectionFilteredFiles.length === 0 && hashedLibraryFiles.length > 0}
              <div class="coll-pick-empty">{m.library_coll_no_matches({ query: collectionQuery })}</div>
            {:else if hashedLibraryFiles.length === 0}
              <div class="coll-pick-empty">{m.library_coll_no_hashed_files()}</div>
            {/if}
          </div>
        </section>
      </div>
      <div class="modal-footer">
        <button class="ghost" onclick={closeCreateDialog} disabled={creatingCollection}>{m.common_cancel()}</button>
        <button
          disabled={!newCollName.trim() || selectedFileHashes.size === 0 || creatingCollection}
          onclick={handleCreateCollection}
        >
          {creatingCollection ? m.library_creating() : m.common_create()}
        </button>
      </div>
    </div>
  </div>
{/if}

{#if renameDialog.open}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="modal-overlay"
    bind:this={renameOverlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="lib-rename-title"
    aria-busy={renameDialog.busy}
    tabindex="-1"
    onmousedown={(e) => (overlayPressTarget = e.target)}
    onclick={(e) => { if (e.target === e.currentTarget && overlayPressTarget === e.currentTarget) closeRename(); }}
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
          <span id="lib-rename-title" class="dlg-title">{m.library_rename_title()}</span>
          <span class="dlg-subtitle"><bdi class="dlg-subtitle-text" dir="auto" title={renameDialog.oldName}>{renameDialog.oldName}</bdi></span>
        </div>
        <button type="button" class="icon-close" onclick={closeRename} disabled={renameDialog.busy} aria-label={m.common_close()}><IconX size={15} /></button>
      </div>
      <form onsubmit={(e) => { e.preventDefault(); void submitRename(); }}>
        <div class="modal-body">
        <div class="form-row">
          <div class="dlg-field-head">
            <label class="form-label" for="lib-rename-input">{m.library_rename_label()}</label>
            <span class="dlg-count" aria-hidden="true">{[...renameDialog.value].length}/255</span>
          </div>
          <input
            id="lib-rename-input"
            type="text"
            class="form-input"
            bind:this={renameInputEl}
            bind:value={renameDialog.value}
            disabled={renameDialog.busy}
            spellcheck="false"
            autocomplete="off"
            maxlength="255"
          />
        </div>
        {#if renameDialog.error}
          <p class="rename-error" role="alert">{renameDialog.error}</p>
        {/if}
        </div>
        <div class="modal-footer">
          <button type="button" class="ghost" onclick={closeRename} disabled={renameDialog.busy}>{m.common_cancel()}</button>
          <button type="submit" disabled={renameDialog.busy || !renameDialog.value.trim() || renameDialog.value.trim() === renameDialog.oldName}>{m.library_rename_save()}</button>
        </div>
      </form>
    </div>
  </div>
{/if}

{#if webSourcesDialog.open}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="modal-overlay"
    bind:this={webSourcesOverlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="lib-web-sources-title"
    aria-busy={webSourcesDialog.busy || webSourcesDialog.loading}
    tabindex="-1"
    onmousedown={(e) => (overlayPressTarget = e.target)}
    onclick={(e) => { if (e.target === e.currentTarget && overlayPressTarget === e.currentTarget) closeWebSources(); }}
    onkeydown={(e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        closeWebSources();
        return;
      }
      trapTabKey(e, webSourcesModalEl);
    }}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
    onoutrostart={inertDuringOutro}
  >
    <div
      class="modal-content rename-modal"
      bind:this={webSourcesModalEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="modal-header dlg-header">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="link" size={18} /></span>
        <div class="dlg-heading">
          <span id="lib-web-sources-title" class="dlg-title">{m.library_web_sources_title()}</span>
          <span class="dlg-subtitle"><bdi class="dlg-subtitle-text" dir="auto" title={webSourcesDialog.name}>{webSourcesDialog.name}</bdi></span>
        </div>
        <button type="button" class="icon-close" onclick={closeWebSources} disabled={webSourcesDialog.busy} aria-label={m.common_close()}><IconX size={15} /></button>
      </div>
      <form onsubmit={(e) => { e.preventDefault(); void submitWebSources(); }}>
        <div class="modal-body">
          <div class="form-row">
            <label class="form-label" for="lib-web-sources-input">{m.library_web_sources_label()}</label>
            <textarea
              id="lib-web-sources-input"
              class="form-input web-sources-input"
              rows="5"
              placeholder="https://"
              bind:this={webSourcesInputEl}
              bind:value={webSourcesDialog.value}
              disabled={webSourcesDialog.busy || webSourcesDialog.loading || webSourcesDialog.loadFailed}
              spellcheck="false"
              autocomplete="off"
              aria-describedby="lib-web-sources-help"
            ></textarea>
          </div>
          <p id="lib-web-sources-help" class="web-sources-help">
            {m.library_web_sources_help()}
            {#if !linksCarryMirrors}
              <strong>{m.library_web_sources_links_off()}</strong>
            {/if}
          </p>
          {#if webSourcesDialog.error}
            <p class="rename-error" role="alert">{webSourcesDialog.error}</p>
          {/if}
          {#if webSourcesDialog.loadFailed}
            <button type="button" class="ghost" bind:this={webSourcesRetryEl} onclick={() => void loadWebSources()}>{m.common_retry()}</button>
          {/if}
        </div>
        <div class="modal-footer">
          <button type="button" class="ghost" onclick={closeWebSources} disabled={webSourcesDialog.busy}>{m.common_cancel()}</button>
          <button type="submit" disabled={webSourcesDialog.busy || webSourcesDialog.loading || webSourcesDialog.loadFailed || webSourcesDialog.value === webSourcesDialog.loaded}>{m.common_save()}</button>
        </div>
      </form>
    </div>
  </div>
{/if}

{#if error}
  <div class="error-banner" role="alert">
    <span>{error}</span>
    <button class="ghost" onclick={() => error = null}>{m.common_dismiss()}</button>
  </div>
{/if}

{#if dndActive}
  <div
    class="dnd-overlay"
    class:hover={dndHover}
    role="presentation"
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
  >
    <div class="dnd-hint">
      <div class="dnd-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" width="42" height="42">
          <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
          <line x1="12" y1="11" x2="12" y2="17"/>
          <polyline points="9 14 12 11 15 14"/>
        </svg>
      </div>
      <div class="dnd-title">{m.library_dnd_title()}</div>
      <div class="dnd-sub">{m.library_dnd_sub()}</div>
    </div>
  </div>
{/if}

{#snippet openFolderButton(folder: string)}
  {#if !isServer}
    <button
      type="button"
      class="tree-btn tree-open"
      onclick={(e) => { e.stopPropagation(); void openTreeFolder(folder); }}
      title={m.library_open_this_folder()}
      aria-label={m.library_open_this_folder()}
    >
      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M2 6.2h12.4L13 12.4a1 1 0 0 1-1 .8H3.4a1 1 0 0 1-1-.7z"/>
        <path d="M2 6.2 3.3 4.4A1 1 0 0 1 4.1 4h2.1L7.6 5.4H12"/>
      </svg>
    </button>
  {/if}
{/snippet}

{#snippet globeIcon(off: boolean)}
  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <!-- Same 12-unit span as the folder glyphs beside it. The "off"
         outline opens at the bottom right, where the X sits. -->
    {#if off}
      <path d="M9.55 13.8A6 6 0 1 1 13.8 9.55"/>
    {:else}
      <circle cx="8" cy="8" r="6"/>
    {/if}
    <path d="M2 8h12"/>
    <path d="M8 2c-1.75 1.75-2.6 3.8-2.6 6s.85 4.25 2.6 6c1.75-1.75 2.6-3.8 2.6-6S9.75 3.75 8 2z"/>
    {#if off}
      <path d="M11.6 11.6l3.4 3.4M15 11.6l-3.4 3.4"/>
    {/if}
  </svg>
{/snippet}

{#snippet notSharedLink(folder: string | null, count: number)}
  <button
    type="button"
    class="tree-unshared"
    onclick={(e) => { e.stopPropagation(); showNotSharedIn(folder); }}
    title={m.library_folder_not_shared_title({ count: formatNumber(count) })}
  >
    <span class="tree-unshared-dot" aria-hidden="true"></span>
    {m.library_folder_not_shared({ count: formatNumber(count) })}
  </button>
{/snippet}

<div class="shared-layout" class:dragging={sidebarDragging}>
  <!-- Sidebar: folder filter tree -->
  {#if narrowLayout && foldersPanelOpen}
    <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
    <div
      class="sidebar-backdrop"
      onclick={closeFoldersPanel}
      transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
    ></div>
  {/if}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div
    class="sidebar"
    class:panel-open={narrowLayout && foldersPanelOpen}
    id="library-folders"
    bind:this={foldersPanelEl}
    onkeydown={onFoldersPanelKeydown}
    style={narrowLayout ? undefined : `width: ${sidebarWidth}px; min-width: ${sidebarWidth}px;`}
  >
    <div class="sidebar-header">
      <span class="sidebar-header-title">{m.library_shared_folders()}</span>
      <button type="button" class="sidebar-add-btn" onclick={handleAddFolder}>
        {m.library_add_folder()}
      </button>
      {#if narrowLayout}
        <button type="button" class="icon-close" onclick={closeFoldersPanel} aria-label={m.common_close()} title={m.common_close()}><IconX size={13} /></button>
      {/if}
    </div>
    <div class="folder-tree">
      <!-- The card takes a click anywhere on it; the keyboard and screen
           readers get the name button, so the buttons beside it stay their own. -->
      <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
      <div
        class="tree-item"
        class:active={filterFolder === null}
        onclick={() => selectFolder(null)}
      >
        <span class="tree-main">
          <span class="tree-icon">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" width="14" height="14" aria-hidden="true">
              <rect x="5" y="5" width="8.5" height="8.5" rx="1.2"/>
              <path d="M3 11V3.5a1 1 0 0 1 1-1H10"/>
            </svg>
          </span>
          <button
            type="button"
            class="tree-select"
            aria-current={filterFolder === null ? 'true' : undefined}
            onclick={(e) => { e.stopPropagation(); selectFolder(null); }}
          >
            <span class="tree-folder-name">{m.library_all_files()}</span>
          </button>
        </span>
        <div class="tree-meta">
          <span class="tree-stats">
            <span class="tree-count">{filesCountLabel(files.length)} &middot; {formatSize(libraryTotalSize)}</span>
            {#if shareScopeCounts.not_shared > 0}
              {@render notSharedLink(null, shareScopeCounts.not_shared)}
            {/if}
          </span>
        </div>
      </div>
      {#each folderRows as row (row.path)}
        {@const folder = row.path}
        {@const rowCategories = row.isShare ? [] : categoriesOfTreeFolder(folder).map(downloadCategoryLabel)}
        {@const namedOtherwise = rowCategories.some((label) => label.toLocaleLowerCase() !== row.name.toLocaleLowerCase())}
        {@const isActive = filterFolder !== null && pathsEqualForFolder(filterFolder, folder)}
        <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
        <div
          class="tree-item"
          class:child={!row.isShare}
          class:active={isActive}
          style="--depth: {row.depth}"
          data-long-press
          onclick={() => selectFolder(folder)}
          oncontextmenu={(e) => onFolderCtx(e, folder, row.isShare)}
        >
          <span class="tree-main">
            {#if row.hasChildren}
              <button
                type="button"
                class="tree-icon"
                class:open={row.expanded}
                onclick={(e) => toggleFolderExpanded(folder, e)}
                title={row.expanded ? m.library_folder_collapse() : m.library_folder_expand()}
                aria-label={row.expanded ? m.library_folder_collapse() : m.library_folder_expand()}
                aria-expanded={row.expanded}
              >
                {#if row.expanded}
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" width="14" height="14" aria-hidden="true">
                    <path d="M2 6.2h12.4L13 12.4a1 1 0 0 1-1 .8H3.4a1 1 0 0 1-1-.7z"/>
                    <path d="M2 6.2 3.3 4.4A1 1 0 0 1 4.1 4h2.1L7.6 5.4H12"/>
                  </svg>
                {:else}
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" width="14" height="14" aria-hidden="true">
                    <path d="M2 4.5a1 1 0 0 1 1-1h3l1.5 1.5H13a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z"/>
                  </svg>
                {/if}
              </button>
            {:else}
              <span class="tree-icon">
                <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" width="14" height="14" aria-hidden="true">
                  <path d="M2 4.5a1 1 0 0 1 1-1h3l1.5 1.5H13a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z"/>
                </svg>
              </span>
            {/if}
            <button
              type="button"
              class="tree-select"
              title={folder}
              aria-current={isActive ? 'true' : undefined}
              onclick={(e) => { e.stopPropagation(); selectFolder(folder); }}
              onkeydown={(e) => {
                if (e.key === 'ArrowRight' && row.hasChildren && !row.expanded) {
                  e.preventDefault();
                  toggleFolderExpanded(folder);
                } else if (e.key === 'ArrowLeft' && row.expanded) {
                  e.preventDefault();
                  toggleFolderExpanded(folder);
                }
              }}
            >
              <span class="tree-folder-name">{row.name}</span>
              {#if row.parent}<bdi class="tree-folder-parent" dir="auto">{row.parent}</bdi>{/if}
            </button>
            {#if rowCategories.length > 0}
              <!-- Where finished downloads of these categories go: says what the
                   folder is for, and names the category when the folder is
                   called something else. -->
              {@const names = categoryListFormat.format(rowCategories)}
              <span class="tree-category" title={m.library_folder_category_title({ names })}>
                <svg viewBox="0 0 20 20" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M10.6 2.5H16a1.5 1.5 0 0 1 1.5 1.5v5.4a1.5 1.5 0 0 1-.44 1.06l-6.6 6.6a1.5 1.5 0 0 1-2.12 0l-5.4-5.4a1.5 1.5 0 0 1 0-2.12l6.6-6.6a1.5 1.5 0 0 1 1.06-.44z"/>
                  <circle cx="13.6" cy="6.4" r="1.2"/>
                </svg>
                {#if namedOtherwise}<bdi dir="auto" aria-hidden="true">{names}</bdi>{/if}
                <span class="sr-only">{m.library_folder_category_title({ names })}</span>
              </span>
            {/if}
            {#if row.isShare}
              <!-- Quiet until pointed at: they act on the whole share, and three
                   coloured buttons on every card drowned out the folder name. -->
              <span class="tree-actions">
                {@render openFolderButton(folder)}
                <button
                  type="button"
                  class="tree-btn tree-unshare"
                  onclick={(e) => { e.stopPropagation(); handleUnshareFolder(folder); }}
                  title={m.library_unshare_folder_title()}
                  aria-label={m.library_unshare_folder_title()}
                >
                  {@render globeIcon(true)}
                </button>
                {#if !sharedByConfig(folder)}
                <button
                  type="button"
                  class="tree-btn tree-remove"
                  onclick={(e) => { e.stopPropagation(); handleRemoveFolder(folder); }}
                  title={m.library_remove_folder_btn_title()}
                  aria-label={m.library_remove_folder_btn_title()}
                >
                  <!-- A folder with a minus, not the trash can: this takes the
                       folder out of the Library and leaves the disk alone. -->
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M2 4.5a1 1 0 0 1 1-1h3l1.5 1.5H13a1 1 0 0 1 1 1V12a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1z"/>
                    <path d="M5.5 9h5"/>
                  </svg>
                </button>
                {/if}
              </span>
            {/if}
          </span>
          <div class="tree-meta">
            <span class="tree-stats">
              <span class="tree-count">
                {row.isShare ? filesCountLabel(row.count) : formatNumber(row.count)} &middot; {formatSize(row.size)}
              </span>
              {#if row.unshared > 0}
                {@render notSharedLink(folder, row.unshared)}
              {/if}
            </span>
            {#if !row.isShare && row.count > 0}
              <span class="tree-actions">{@render openFolderButton(folder)}</span>
            {/if}
            {#if row.isShare}
            {#if unapprovedFolders.some((f) => pathsEqualForFolder(f, folder))}
              <button
                type="button"
                class="tree-unapproved"
                onclick={(e) => { e.stopPropagation(); handleReapproveFolder(folder); }}
                title={m.library_folder_unapproved_title()}
              >
                {m.library_folder_reapprove()}
              </button>
            {/if}
            <span class="tree-prio-wrap">
              <span class="tree-prio-label" aria-hidden="true">{m.library_col_priority()}</span>
              <select
                class="tree-prio"
                class:tree-prio-set={!!folderPriorities[folder]}
                title={m.library_folder_priority_title()}
                aria-label={m.library_folder_priority_title()}
                value={folderPriorities[folder] ?? ''}
                onclick={(e) => e.stopPropagation()}
                onchange={(e) => { e.stopPropagation(); handleSetFolderPriority(folder, e.currentTarget.value, e.currentTarget); }}
              >
                <option value="">{m.library_folder_priority_default()}</option>
                <option value="verylow">{m.library_priority_verylow()}</option>
                <option value="low">{m.library_priority_low()}</option>
                <option value="normal">{m.library_priority_normal()}</option>
                <option value="high">{m.library_priority_high()}</option>
                <option value="release">{m.library_priority_release()}</option>
                <option value="auto">{m.library_priority_auto()}</option>
              </select>
            </span>
            {/if}
          </div>
        </div>
      {/each}
    </div>

    <div class="sidebar-section top-section">
      <button
        type="button"
        class="sidebar-section-header"
        aria-expanded={topPanelOpen}
        onclick={() => (topPanelOpen = !topPanelOpen)}
      >
        <span class="section-arrow" class:open={topPanelOpen} aria-hidden="true">
          <svg viewBox="0 0 12 12" width="10" height="10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
            <path d="M4 2.5 L8.5 6 L4 9.5" />
          </svg>
        </span>
        <span class="section-title">{m.library_top_uploads()}</span>
      </button>
      {#if topPanelOpen}
        <div class="top-metric-switch" role="tablist" aria-label={m.library_top_upload_scope()}>
          <button
            type="button"
            role="tab"
            aria-selected={topPanelScope === 'alltime'}
            class:active={topPanelScope === 'alltime'}
            onclick={() => (topPanelScope = 'alltime')}
            title={m.library_top_alltime_title()}
          >{m.library_top_alltime()}</button>
          <button
            type="button"
            role="tab"
            aria-selected={topPanelScope === 'session'}
            class:active={topPanelScope === 'session'}
            onclick={() => (topPanelScope = 'session')}
            title={m.library_top_session_title()}
          >{m.library_top_session()}</button>
        </div>
        <div class="top-metric-switch" role="tablist" aria-label={m.library_top_upload_metric()}>
          <button
            type="button"
            role="tab"
            aria-selected={topPanelMetric === 'bytes'}
            class:active={topPanelMetric === 'bytes'}
            onclick={() => (topPanelMetric = 'bytes')}
          >{m.library_top_by_bytes()}</button>
          <button
            type="button"
            role="tab"
            aria-selected={topPanelMetric === 'requests'}
            class:active={topPanelMetric === 'requests'}
            onclick={() => (topPanelMetric = 'requests')}
          >{m.library_top_by_uploads()}</button>
        </div>
        <div class="top-total">
          <span>{m.stats_total_uploaded()}</span>
          <strong>{formatSize(aggregateUploaded)}</strong>
        </div>
        <div class="top-list">
          {#if topFiles.length === 0}
            <div class="top-empty">
              {topPanelScope === 'session'
                ? m.library_top_empty_session()
                : aggregateUploaded > 0
                  ? m.library_top_history_unattributed()
                  : m.library_top_empty_alltime()}
            </div>
          {:else}
            {#each topFiles as tf, i (tf.path)}
              {@const val = topValueFor(tf)}
              {@const pct = topMaxValue > 0 ? Math.max(4, Math.round((val / topMaxValue) * 100)) : 0}
              <button
                type="button"
                class="top-row"
                class:selected={selectedPath === tf.path}
                onclick={() => selectAndRevealFile(tf.path)}
                title={tf.name}
              >
                <span class="top-rank">{i + 1}</span>
                <span class="top-body">
                  <span class="top-name">{tf.name}</span>
                  <span class="top-bar-wrap">
                    <span class="top-bar" style="width:{pct}%"></span>
                  </span>
                  <span class="top-value">
                    {topPanelMetric === 'bytes'
                      ? formatSize(val)
                      : plural(val, {
                          one: () => m.library_uploads_one({ count: formatNumber(val) }),
                          oneShowsCount: true,
                          few: () => m.library_uploads_few({ count: formatNumber(val) }),
                          other: () => m.library_uploads_other({ count: formatNumber(val) }),
                        })}
                  </span>
                </span>
              </button>
            {/each}
          {/if}
        </div>
      {/if}
    </div>
  </div>

  <!-- Sidebar resize handle -->
  <div
    class="sidebar-divider"
    onmousedown={onSidebarDown}
    onkeydown={(e) => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      sidebarWidth = e.key === 'ArrowLeft' ? Math.max(120, sidebarWidth - 10) : Math.min(400, sidebarWidth + 10);
      try { localStorage.setItem('library-sidebar-w', String(sidebarWidth)); } catch { /* kept for this session */ }
    }}
    role="slider"
    tabindex="0"
    aria-orientation="horizontal"
    aria-valuenow={sidebarWidth}
    aria-valuemin={120}
    aria-valuemax={400}
    aria-valuetext={`${sidebarWidth}px`}
    aria-label={m.library_resize_sidebar()}
  ></div>

  <!-- Main: file list -->
  <div class="file-list-area" class:drawer-open={!!selectedFile}>
    <!-- Always in the page, and with a tenth at a time: read out as shown, the
         line below was every file's name for as long as a scan ran. -->
    <span class="sr-only" role="status">{scanAnnouncement}</span>
    {#if stoppingHashing || scanning || hashProgress}
      <div class="scan-banner">
        <span class="spinner xs" aria-hidden="true"></span>
        <span class="scan-text">
          {#if stoppingHashing}
            {m.library_stopping_hashing()}
          {:else if hashProgress && hashProgress.upgrading >= hashProgress.total && hashProgress.total > 0}
            {m.library_upgrading_index({ current: formatNumber(hashProgress.current), total: formatNumber(hashProgress.total) })}
          {:else if hashProgress}
            {m.library_hashing_file({ current: formatNumber(hashProgress.current), total: formatNumber(hashProgress.total), name: hashProgress.file_name })}
          {:else}
            {m.library_scanning_files()}
          {/if}
        </span>
        {#if !stoppingHashing}
          <button class="scan-btn stop-btn" onclick={handleStopRequest} disabled={stopPreviewPending}>{m.common_stop()}</button>
        {/if}
      </div>
      {#if hashProgress && hashProgress.total > 0}
        <div class="hash-progress-track" role="progressbar" aria-valuemin={0} aria-valuemax={hashProgress.total} aria-valuenow={hashProgress.current} aria-label={m.library_hashing()}>
          <div class="hash-progress-fill" style="width:{Math.min(100, Math.round((hashProgress.current / hashProgress.total) * 100))}%"></div>
        </div>
      {/if}
    {:else if hashTopUp}
      <!-- Deliberately not the scan banner: no spinner, and it
           does not claim the Library is incomplete. Every file counted here is
           already shared, searchable and downloadable; what is being added is
           an AICH root, an Ember digest, or both — repair and verification data
           for whoever downloads it, never a condition of serving it. -->
      <div class="backfill-note">
        <span class="backfill-text">{m.library_digest_backfill({ current: formatNumber(hashTopUp[0]), total: formatNumber(hashTopUp[1]) })}</span>
        <button class="scan-btn stop-btn" onclick={handleStopTopUp}>{m.common_stop()}</button>
      </div>
    {/if}
    {#if stopConfirmVisible}
      <div class="confirm-banner">
        <span
          class="confirm-text"
          title={stopAtRiskFolders.length > 0 ? stopAtRiskFolders.join('\n') : undefined}
        >
          {#if stopAtRiskFolders.length > 0}
            {m.library_stop_confirm_folders({ folders: stopAtRiskLabel() })}
          {:else if stopConfirmUnknown}
            {m.library_stop_confirm_text()}
          {:else}
            {m.library_stop_confirm_safe()}
          {/if}
        </span>
        <button class="scan-btn resume-btn" onclick={handleStopCancel}>{m.common_cancel()}</button>
        <button class="scan-btn stop-btn" onclick={handleStopConfirm}>{m.common_stop()}</button>
      </div>
    {/if}
    {#if stoppedByUser && !stoppingHashing && !scanning && !stopConfirmVisible}
      <div class="scan-banner resume-banner">
        <span class="scan-text">{m.library_hashing_stopped()}</span>
        <button class="scan-btn resume-btn" onclick={handleResume}>{m.library_resume_hashing()}</button>
      </div>
    {/if}
    {#if scanTruncated}
      <div class="scan-banner scan-warning" role="status">
        <span class="scan-text">{m.library_scan_truncated({ limit: formatNumber(100000) })}</span>
      </div>
    {/if}
    {#if sharingHeldBack}
      <div class="scan-banner scan-warning" role="status">
        <span class="scan-text">{m.library_sharing_held_back()}</span>
        <button class="scan-btn resume-btn" onclick={handleResumeSharing} disabled={resumingSharing}>{m.library_sharing_resume()}</button>
      </div>
    {/if}
    {#if unsharedDownloads}
      <div class="scan-banner scan-warning" role="status">
        <span class="scan-text">{m.library_downloads_unshared({ path: unsharedDownloads })}</span>
        <button class="scan-btn resume-btn" onclick={handleShareDownloads} disabled={sharingDownloads}>{m.library_downloads_share()}</button>
        <button class="scan-btn" onclick={dismissUnsharedDownloads}>{m.common_dismiss()}</button>
      </div>
    {/if}
    <!-- Not by the count alone, which can be from just before the answer. -->
    {#if cloudFilesToAsk > 0 && $appSettings?.share_cloud_files == null}
      <div class="scan-banner scan-warning" role="status">
        <span class="scan-text">{plural(cloudFilesToAsk, {
          one: () => m.library_onedrive_question_one({ count: formatNumber(cloudFilesToAsk) }),
          oneShowsCount: true,
          other: () => m.library_onedrive_question_other({ count: formatNumber(cloudFilesToAsk) }),
        })}</span>
        <button class="scan-btn resume-btn" onclick={() => void answerCloudFiles(true)} disabled={answeringCloud}>{m.library_onedrive_share()}</button>
        <button class="scan-btn" onclick={() => void answerCloudFiles(false)} disabled={answeringCloud}>{m.library_onedrive_leave_out()}</button>
      </div>
    {/if}
    {#if unopenedShown}
      <div class="scan-banner scan-warning" role="status">
        <span class="scan-text">{plural(unopenedShares.length, {
          one: () => m.library_unopened_shares_one({ folder: unopenedShares[0] }),
          other: () => m.library_unopened_shares_other({
            count: formatNumber(unopenedShares.length),
            folders: unopenedShares.slice(0, 3).join(', ') + (unopenedShares.length > 3 ? ', …' : ''),
          }),
        })}</span>
        <button class="scan-btn" onclick={dismissUnopened}>{m.common_dismiss()}</button>
      </div>
    {/if}
    {#if onlineOnlyCount > 0}
      <div class="scan-banner" role="status">
        <span class="scan-text">{m.library_online_only({ count: formatNumber(onlineOnlyCount) })}</span>
        <button class="scan-btn" onclick={dismissOnlineOnly}>{m.common_dismiss()}</button>
      </div>
    {/if}
    <!-- With nothing listed, the empty state below says the same and offers
         the same button, so only one of the two is shown. -->
    {#if unapprovedFolders.length > 0 && files.length > 0}
      <div class="scan-banner scan-warning" role="status">
        <span class="scan-text">
          {plural(unapprovedFolders.length, {
            one: m.library_unapproved_banner_one,
            other: () => m.library_unapproved_banner_other({ count: formatNumber(unapprovedFolders.length) }),
          })}
        </span>
        <button class="scan-btn resume-btn" onclick={handleReapproveAll} disabled={reapprovingAll}>
          {m.library_reapprove_all()}
        </button>
      </div>
    {/if}
    {#if sortedFiles.length === 0 && hasActiveLibraryFilters && files.length > 0}
      <div class="empty-state">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="56" height="56" aria-hidden="true">
          <circle cx="11" cy="11" r="8"></circle>
          <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
          <line x1="11" y1="8" x2="11" y2="14"></line>
          <line x1="8" y1="11" x2="14" y2="11"></line>
        </svg>
        <p class="empty-title">{m.library_empty_no_matches()}</p>
        <button type="button" class="ghost empty-action" onclick={clearLibraryFilters}>{m.common_clear_filters()}</button>
      </div>
    {:else if sortedFiles.length === 0 && !initialLoadDone}
      <!-- Ahead of the "nothing shared yet" pitch: until a load has actually
           succeeded, an empty table means unknown, not empty. Offering Add
           Folder to someone whose library is merely still loading tells them
           their shares are gone. -->
      <div class="empty-state">
        {#if firstLoadSlow}
          <p class="empty-title">{m.library_load_timeout()}</p>
          <button type="button" class="empty-action" onclick={() => { error = null; void refresh(true); }}>{m.common_retry()}</button>
        {:else}
          <div class="spinner lg"></div>
          <p class="empty-title">{m.common_loading()}</p>
        {/if}
      </div>
    {:else if sortedFiles.length === 0 && !scanning && unapprovedFolders.length > 0}
      <!-- Ahead of "No shared files": the folders are still listed, Ember
           just will not walk them, and offering Add Folder sent people to
           re-add a folder that was already there. -->
      <div class="empty-state">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="56" height="56" aria-hidden="true">
          <path d="M3 7v13a1 1 0 0 0 1 1h16a1 1 0 0 0 1-1V9a1 1 0 0 0-1-1h-9l-2-2H4a1 1 0 0 0-1 1z"></path>
          <rect x="9" y="13" width="6" height="5" rx="1"></rect>
          <path d="M10.5 13v-1.5a1.5 1.5 0 0 1 3 0V13"></path>
        </svg>
        <p class="empty-title">{m.library_empty_unapproved()}</p>
        <p class="empty-sub">{m.library_empty_unapproved_sub()}</p>
        <button type="button" class="empty-action" onclick={handleReapproveAll} disabled={reapprovingAll}>{m.library_reapprove_all()}</button>
      </div>
    {:else if sortedFiles.length === 0 && !scanning}
      <div class="empty-state">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="56" height="56" aria-hidden="true">
          <path d="M3 7v13a1 1 0 0 0 1 1h16a1 1 0 0 0 1-1V9a1 1 0 0 0-1-1h-9l-2-2H4a1 1 0 0 0-1 1z"></path>
          <line x1="12" y1="13" x2="12" y2="17"></line>
          <line x1="10" y1="15" x2="14" y2="15"></line>
        </svg>
        <p class="empty-title">{m.library_empty_no_shared()}</p>
        <p class="empty-sub">{isServer ? m.server_library_empty_sub() : m.library_empty_no_shared_sub()}</p>
        <button type="button" class="empty-action" onclick={handleAddFolder}>{m.library_add_folder()}</button>
      </div>
    {:else if sortedFiles.length === 0 && scanning}
      <div class="empty-state">
        <div class="spinner lg"></div>
        <p class="empty-title">{m.library_waiting_scan()}</p>
      </div>
    {:else}
      <LibraryVirtualTable
        bind:this={libraryTableRef}
        {sortedFiles}
        {selectedPath}
        contextPath={ctxMenu?.file.path ?? null}
        onSelectPath={(path) => { requestSelectPath(path); }}
        onOpenFile={openSharedFile}
        onRowContextMenu={onCtx}
        {fileType}
        categoryLabel={fileCategoryLabel}
        {priorityLabel}
        {formatTransferred}
        {toggleSort}
        {sortOnKey}
        {arrow}
        {ariaSort}
        checkedPaths={checkedPaths}
        allChecked={allFilteredChecked}
        someChecked={someFilteredChecked}
        onToggleCheck={toggleCheck}
        onToggleCheckAll={toggleCheckAll}
        missingPaths={missingPathSet}
        notSharedTitle={notSharedReason}
        hashingIdle={hashingIdle()}
      />
    {/if}

    <!-- Also after Clear, while files are being deleted: Stop is here. -->
    {#if checkedCount > 0 || deleteStop}
      <div class="bulk-action-bar" bind:offsetHeight={bulkBarHeight} in:slide={{ duration: prefersReducedMotion.current ? 0 : 160 }}>
        <span class="bulk-count">{plural(checkedCount, { one: () => m.library_bulk_count_one({ count: formatNumber(checkedCount) }), oneShowsCount: true, other: () => m.library_bulk_count_other({ count: formatNumber(checkedCount) }) })}<span class="bulk-size"> · {formatSize(checkedTotalSize)}</span></span>
        {#if checkedHiddenCount > 0}
          <button
            type="button"
            class="bulk-hidden-note"
            onclick={clearLibraryFilters}
          >
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" width="11" height="11" aria-hidden="true">
              <path d="M2 3h12l-4.5 5.5V13l-3 1.5V8.5z"/>
            </svg>
            {plural(checkedHiddenCount, { one: () => m.library_bulk_hidden_one({ count: formatNumber(checkedHiddenCount) }), oneShowsCount: true, other: () => m.library_bulk_hidden_other({ count: formatNumber(checkedHiddenCount) }) })}
          </button>
        {/if}
        <div class="bulk-prio-group">
          <span class="bulk-label">{m.library_bulk_priority_label()}</span>
          <div class="bulk-prio-seg">
            {#each ['verylow', 'low', 'normal', 'high', 'release', 'auto'] as p}
              <button class="bulk-prio-btn" disabled={bulkBusy || checkedHashedCount === 0} onclick={() => bulkSetPriority(p as FileInfo['priority'])} title={checkedHashedCount === 0 ? m.library_bulk_need_hashed() : m.library_set_priority_title({ priority: priorityLabel(p) })}>{priorityLabel(p)}</button>
            {/each}
          </div>
        </div>
        <span class="bulk-sep" aria-hidden="true"></span>
        {#if checkedShareCount > 0}
          <button class="tb-btn" disabled={bulkBusy} onclick={() => bulkShare()} title={m.library_bulk_share_title()}>{m.library_bulk_share()}</button>
          <button class="tb-btn" disabled={bulkBusy} onclick={() => bulkShare('friends')} title={m.library_share_friends_title()}>{m.library_share_friends()}</button>
        {/if}
        {#if checkedShareCount === 0 || checkedUnshareCount > 0}
          <button class="tb-btn" disabled={bulkBusy || checkedUnshareCount === 0} onclick={bulkUnshare} title={checkedUnshareCount === 0 ? m.library_bulk_need_hashed() : m.library_bulk_unshare_title()}>{m.library_bulk_unshare()}</button>
        {/if}
        {#if checkedUnrestrictCount > 0 && checkedRestrictCount === 0}
          <button class="tb-btn" disabled={bulkBusy} onclick={() => bulkFriendsOnly(false)} title={m.library_bulk_friends_only_off_title()}>{m.library_bulk_friends_only_off()}</button>
        {:else}
          <button class="tb-btn" disabled={bulkBusy || checkedRestrictCount === 0} onclick={() => bulkFriendsOnly(true)} title={checkedRestrictCount === 0 ? m.library_bulk_need_shared() : m.library_bulk_friends_only_on_title()}>{m.library_bulk_friends_only_on()}</button>
        {/if}
        {#if checkedUntaggableCount > 0 && checkedTaggableCount === 0}
          <button class="tb-btn" disabled={bulkBusy} onclick={() => bulkEmberTag(false)} title={m.library_bulk_untag_title()}>{m.library_bulk_untag()}</button>
        {:else}
          <button class="tb-btn" disabled={bulkBusy || checkedTaggableCount === 0} onclick={() => bulkEmberTag(true)} title={checkedTaggableCount === 0 ? m.library_bulk_need_hashed() : m.library_bulk_tag_title()}>{m.library_bulk_tag()}</button>
        {/if}
        <button class="tb-btn" disabled={checkedHashedCount === 0} onclick={bulkCopyLinks} title={checkedHashedCount === 0 ? m.library_bulk_need_hashed() : m.library_bulk_copy_links_title()}>{m.library_copy_links()}</button>
        <button class="tb-btn" onclick={openCreateDialogFromSelection} title={m.library_bulk_new_collection_title()}>{m.library_bulk_new_collection()}</button>
        <span class="bulk-spacer"></span>
        {#if bulkProgress}
          <span class="bulk-progress" role="status">
            <span class="spinner"></span>
            {m.library_bulk_progress({
              done: formatNumber(bulkProgress.done),
              total: formatNumber(bulkProgress.total),
            })}
          </span>
        {/if}
        {#if deleteStop}
          <button class="tb-btn" disabled={deleteStop === 'asked'} onclick={() => (deleteStop = 'asked')}>{m.common_stop()}</button>
        {/if}
        <button class="tb-btn tb-danger" disabled={bulkBusy} onclick={bulkDelete} title={m.library_bulk_delete_title()}>{m.common_delete()}</button>
        <button class="tb-btn" onclick={clearChecked} title={m.library_bulk_clear_title()}>{m.common_clear()}</button>
      </div>
    {/if}

    <div class="status-bar" bind:offsetHeight={statusBarHeight}>
      {#if hasActiveLibraryFilters && filteredFiles.length !== files.length}
        <span>{m.library_status_showing({ shown: formatNumber(filteredFiles.length), total: formatNumber(files.length) })}</span>
        <span class="status-sep">&middot;</span>
      {/if}
      <span>{activeFolderLabel}</span>
      {#if selectedFile}
        <span class="status-sep">&middot;</span>
        <span class="status-selected" title={selectedFile.name}>{m.library_status_selected({ name: selectedFile.name })}</span>
      {/if}
    </div>
  </div>

  <!-- Side drawer for file details + comments -->
  {#if selectedFile}
    <div
      class="detail-drawer"
      style:--drawer-clear="{(checkedCount > 0 || deleteStop ? bulkBarHeight : 0) + statusBarHeight}px"
      transition:fly={{ x: 24, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="drawer-header">
        <FileTypeIcon kind={selectedKind} size={40} />
        <div class="drawer-header-text">
          <span class="drawer-title" title={selectedFile.name}><bdi dir="auto">{selectedFile.name}</bdi></span>
          <span class="drawer-subtitle">
            <span>{fileType(selectedFile.extension) || (selectedFile.extension ? selectedFile.extension.toUpperCase() : '—')}</span>
            <span class="drawer-sub-sep" aria-hidden="true">·</span>
            <span>{formatSize(selectedFile.size)}</span>
            {#if !selectedFile.shared}
              <span class="drawer-status drawer-status-unshared">{m.library_not_shared()}</span>
            {:else if selectedFile.friends_only}
              <span class="drawer-status drawer-status-friends" title={m.library_friends_only_badge_title()}>{m.library_friends_only_badge()}</span>
            {:else}
              <span class="drawer-status">{m.library_shared()}</span>
            {/if}
          </span>
        </div>
        <button
          type="button"
          class="icon-close drawer-close drawer-rename"
          disabled={!selectedFile.hash}
          onclick={() => { const f = selectedFile; if (f) openRename(f); }}
          title={selectedFile.hash ? m.library_rename_title() : m.library_rename_not_hashed()}
          aria-label={m.library_rename_title()}
        >
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="14" height="14" aria-hidden="true">
            <path d="M10.5 2.5l3 3L6 13H3v-3z"/>
          </svg>
        </button>
        <button type="button" class="icon-close drawer-close" onclick={() => requestSelectPath(null)} title={m.library_close_details()} aria-label={m.library_close_details()}>
          <IconX size={15} />
        </button>
      </div>

      <div class="drawer-actions">
        {#if inAppPlayerKind}
          <button class="drawer-action-btn" onclick={() => { const f = selectedFile; if (f) void openSharedFileExternally(f.path); }} title={isServer ? undefined : m.library_open_externally_title()}>
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
              <path d="M9 3h4v4"/>
              <path d="M13 3L7 9"/>
              <path d="M7 3H3.5A1.5 1.5 0 0 0 2 4.5v7A1.5 1.5 0 0 0 3.5 13h7A1.5 1.5 0 0 0 12 11.5V8"/>
            </svg>
            {isServer ? m.server_save_to_computer() : m.library_open_externally()}
          </button>
        {:else}
          <button class="drawer-action-btn" onclick={() => { const f = selectedFile; if (f) void openSharedFile(f.path); }} title={isServer ? undefined : m.library_open_file_title()}>
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
              <path d="M2 2.5h4.5l1.5 2H14v9H2z"/>
              <path d="M6 8.5l2 2 2-2"/>
              <line x1="8" y1="5" x2="8" y2="10.5"/>
            </svg>
            {isServer ? m.server_save_to_computer() : m.library_open_file()}
          </button>
        {/if}
        {#if !isServer}
          <button class="drawer-action-btn" onclick={() => { const f = selectedFile; if (f) void openSharedFolder(f.path); }} title={m.library_open_folder_title()}>
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
              <path d="M2 2.5h4.5l1.5 2H14v9H2z"/>
            </svg>
            {m.library_open_folder()}
          </button>
        {/if}
        {#if selectedFile.hash}
          <button class="drawer-action-btn" onclick={() => { const f = selectedFile; if (f) void drawerCopyLink(f); }}>
            {#if drawerCopied === 'link'}
              <svg class="copied-check" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" width="13" height="13" aria-hidden="true">
                <path d="m3.5 8.5 3 3 6-7"/>
              </svg>
            {:else}
              <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="13" height="13" aria-hidden="true">
                <path d="M6.5 9.5a3 3 0 0 0 4.2 0l2-2a3 3 0 0 0-4.2-4.2l-.8.8"/>
                <path d="M9.5 6.5a3 3 0 0 0-4.2 0l-2 2a3 3 0 0 0 4.2 4.2l.8-.8"/>
              </svg>
            {/if}
            {m.servers_copy_ed2k_link()}
          </button>
        {/if}
        <!-- Taking the file off the network or the disk: kept apart from the
             everyday actions, and icon-only so the row fits on one line. -->
        <span class="drawer-actions-end">
          {#if selectedFile.hash && isShareChosen(selectedFile)}
            <button
              class="drawer-icon-btn drawer-action-warn"
              disabled={drawerBusy}
              title={m.library_unshare_file_title()}
              aria-label={m.library_unshare_file_title()}
              onclick={() => { const f = selectedFile; if (f) void drawerChange(() => unshareOneFile(f)); }}
            >
              {@render globeIcon(true)}
            </button>
          {:else if canShare(selectedFile)}
            <button
              class="drawer-icon-btn drawer-action-share"
              disabled={drawerBusy}
              title={selectedFile.friends_only ? m.library_share_friends_title() : m.library_share_file_title()}
              aria-label={selectedFile.friends_only ? m.library_share_friends() : m.library_share_file_title()}
              onclick={() => { const f = selectedFile; if (f) void drawerChange(() => shareOneFile(f)); }}
            >
              {@render globeIcon(false)}
            </button>
          {/if}
          <button
            class="drawer-icon-btn drawer-action-danger"
            disabled={drawerBusy}
            title={m.library_delete_file_title()}
            aria-label={m.library_delete_file_title()}
            onclick={() => { const f = selectedFile; if (f) void drawerChange(() => deleteOneFile(f)); }}
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="3 6 5 6 21 6" />
              <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" />
              <line x1="10" y1="11" x2="10" y2="17" />
              <line x1="14" y1="11" x2="14" y2="17" />
            </svg>
          </button>
        </span>
      </div>

      <div class="drawer-body">
        {#if missingPathSet.has(selectedFile.path)}
          <div class="drawer-alert drawer-alert-danger" role="status">
            <span>{m.library_drawer_missing_banner()}</span>
            <button type="button" class="drawer-alert-btn" onclick={handleRemoveSelectedMissing}>{m.library_drawer_remove_missing()}</button>
          </div>
        {:else if !selectedFile.hash}
          <div class="drawer-alert drawer-alert-warn" role="status">
            <span>{stoppedByUser ? m.library_unhashed_stopped() : hashingIdle() ? m.library_hash_unread_title() : m.library_drawer_hashing()}</span>
          </div>
        {/if}

        <section class="drawer-block">
          <h3 class="drawer-block-title">{m.library_section_file()}</h3>
          <div class="details-meta-grid">
            <span class="meta-label">{m.library_meta_path()}</span>
            <span class="meta-value meta-copyable">
              <span class="meta-path" title={selectedFile.path}><bdi dir="auto">{selectedFile.path}</bdi></span>
              {@render copyButton('path', selectedFile.path, m.library_copied_path(), m.library_meta_copy_path())}
            </span>
            {#if selectedFile.modified_at}
              <span class="meta-label">{m.library_col_modified()}</span>
              <span class="meta-value">{formatDateTime(selectedFile.modified_at)}</span>
            {/if}
            {#if selectedFile.hash}
              <span class="meta-label">{m.library_meta_hash()}</span>
              <span class="meta-value meta-copyable">
                <code class="meta-hash" title={selectedFile.hash}>{selectedFile.hash}</code>
                {@render copyButton('hash', selectedFile.hash, m.library_copied_hash(), m.library_meta_copy_hash())}
              </span>
            {/if}
            {#if selectedFile.aich_hash}
              <span class="meta-label">{m.library_meta_aich()}</span>
              <span class="meta-value meta-copyable">
                <code class="meta-hash" title={selectedFile.aich_hash}>{selectedFile.aich_hash}</code>
                {@render copyButton('aich', selectedFile.aich_hash, m.library_copied_aich(), m.library_meta_copy_aich())}
              </span>
            {/if}
            {#if selectedFile.ember_file_hash}
              <span class="meta-label">{m.library_meta_ember()}</span>
              <span class="meta-value meta-copyable">
                <code class="meta-hash" title={selectedFile.ember_file_hash}>{selectedFile.ember_file_hash}</code>
                {@render copyButton('ember', selectedFile.ember_file_hash, m.library_copied_ember(), m.library_meta_copy_ember())}
              </span>
            {/if}
          </div>
        </section>

        <section class="drawer-block">
          <h3 class="drawer-block-title">{m.library_section_sharing()}</h3>
          <div class="details-meta-grid">
            <!-- Here rather than with the file's facts: a category is what
                 decides how a finished download is shared. -->
            <span class="meta-label">{m.transfers_col_category()}</span>
            <span class="meta-value">
              {fileCategoryLabel(selectedFile) || '—'}
              {#if selectedFile.hash && !fileCategoryLabel(selectedFile) && categorySubdirOfFile(selectedFile) === null}
                <span class="meta-hint">{m.library_category_outside_downloads()}</span>
              {/if}
            </span>
            <span class="meta-label">{m.library_col_published()}</span>
            <span class="meta-value meta-shared-row">
              {#if !selectedFile.shared}
                {@const reason = notSharedReason(selectedFile)}
                <span class="shared-status">{m.library_not_shared()}</span>
                {#if reason !== m.library_not_shared_title()}
                  <span class="meta-hint not-shared-reason">
                    {reason}
                    {#if selectedFile.never_shared}
                      <button type="button" class="link-btn" onclick={openSharingSettings}>{m.library_open_sharing_settings()}</button>
                    {:else if $appSettings?.share_completed_downloads !== false}
                      <button type="button" class="link-btn" onclick={() => (categoriesOpen = true)}>{m.library_categories_button()}</button>
                    {/if}
                  </span>
                {/if}
              {:else if selectedFile.hash}
                <span class="meta-badges">
                  {#if selectedFile.shared_kad}<span class="meta-badge meta-badge-kad" title={m.library_published_kad()}>KAD</span>{/if}
                  {#if selectedFile.shared_ed2k}<span class="meta-badge meta-badge-ed2k" title={m.library_published_ed2k()}>eD2K</span>{/if}
                  {#if selectedFile.shared_ember}<span class="meta-badge meta-badge-ember" title={m.library_published_ember()}>Ember</span>{/if}
                  {#if selectedFile.aich_hash}<span class="meta-badge meta-badge-aich" title={m.library_aich_available()}>AICH</span>{/if}
                </span>
                {#if !selectedFile.shared_kad && !selectedFile.shared_ed2k && !selectedFile.shared_ember}
                  <span class="shared-status">{unpublishedText(selectedFile.friends_only, publishNetworks)}</span>
                {/if}
              {:else}
                <span class="shared-status">{m.common_pending()}</span>
              {/if}
            </span>
            <!-- The same two settings the context menu changes, here where the
                 file is being looked at. Both wait for the hash, as there. -->
            <span class="meta-label" id="drawer-priority-label">{m.library_col_priority()}</span>
            <span class="meta-value">
              <!-- Neither remounted nor disabled while a change runs: both drop
                   keyboard focus, and arrowing through a closed select fires a
                   change per step. Once the change settles the select is set
                   back to the file's priority, so a refused one does not stay
                   selected. -->
              <select
                class="drawer-select prio-{selectedFile.priority}"
                aria-labelledby="drawer-priority-label"
                value={selectedFile.priority}
                disabled={!selectedFile.hash}
                onchange={(e) => {
                  const el = e.currentTarget;
                  const f = selectedFile;
                  const next = el.value as FileInfo['priority'];
                  if (!f || next === f.priority) return;
                  void drawerChange(() => applyFilePriority(f, next)).then(() => {
                    el.value = selectedFile?.priority ?? f.priority;
                  });
                }}
              >
                {#each PRIORITY_CHOICES as prio (prio)}
                  <option value={prio}>{priorityLabel(prio)}</option>
                {/each}
              </select>
            </span>
            <span class="meta-label">{m.library_friends_only_toggle()}</span>
            <span class="meta-value meta-toggle">
              <!-- Remounted from the file's state once a change settles: the
                   switch flips itself on click, and a change that failed must
                   not leave it showing what was only asked for. Keyed on
                   settles rather than on busy, so it remounts once per change
                   instead of twice, and focus is handed to the new one. -->
              <span class="meta-toggle-wrap" bind:this={friendsToggleWrap}>
                {#key `${selectedFile.path}:${selectedFile.friends_only}:${drawerSettled}`}
                  <ToggleSwitch
                    checked={selectedFile.friends_only}
                    disabled={!selectedFile.hash || !isShareChosen(selectedFile)}
                    ariaLabel={m.library_friends_only_toggle()}
                    onchange={(restrict) => {
                      const f = selectedFile;
                      if (!f || restrict === f.friends_only) return;
                      void drawerChange(() => applyFriendsOnly(f, restrict)).then(async () => {
                        await tick();
                        // Only the focus the old switch took with it, not the
                        // user's place in the comment box since.
                        const active = document.activeElement;
                        if (active && active !== document.body) return;
                        friendsToggleWrap?.querySelector<HTMLElement>('button, input, [role="switch"]')?.focus();
                      });
                    }}
                  />
                {/key}
              </span>
              <span class="meta-hint">{m.library_friends_only_hint()}</span>
            </span>
            {#if selectedFile.complete_sources > 0}
              <span class="meta-label">{m.library_col_peers()}</span>
              <span class="meta-value" title={m.library_meta_peers_title()}>
                {m.library_meta_peers_count({ count: formatNumber(selectedFile.complete_sources) })}
              </span>
            {/if}
          </div>
        </section>

        <section class="drawer-block">
          <h3 class="drawer-block-title">{m.library_section_activity()}</h3>
          <div class="activity-stats">
            <div class="activity-stat">
              <span class="activity-stat-label">{m.library_col_requests()}</span>
              <span class="activity-stat-value">{formatNumber(selectedFile.requests)}</span>
              {#if selectedFile.alltime_requests}
                <span class="activity-stat-sub">{m.library_drawer_alltime_value({ value: formatNumber(selectedFile.alltime_requests) })}</span>
              {/if}
            </div>
            <div class="activity-stat">
              <span class="activity-stat-label">{m.library_col_accepted()}</span>
              <span class="activity-stat-value">{formatNumber(selectedFile.accepted)}</span>
              {#if selectedFile.alltime_accepted}
                <span class="activity-stat-sub">{m.library_drawer_alltime_value({ value: formatNumber(selectedFile.alltime_accepted) })}</span>
              {/if}
            </div>
            <div class="activity-stat">
              <span class="activity-stat-label">{m.library_col_transferred()}</span>
              <span class="activity-stat-value">{formatSize(selectedFile.bytes_transferred)}</span>
              {#if selectedFile.alltime_transferred}
                <span class="activity-stat-sub">{m.library_drawer_alltime_value({ value: formatSize(selectedFile.alltime_transferred) })}</span>
              {/if}
            </div>
          </div>
          {#if selectedUploadRatio >= 0.01}
            <p class="activity-ratio">
              {m.library_drawer_ratio({ ratio: formatNumber(roundRatio(selectedUploadRatio)) })}
            </p>
          {/if}
        </section>

        {#if selectedMedia}
          <section class="drawer-block">
            <h3 class="drawer-block-title">{m.library_section_media()}</h3>
            <div class="details-meta-grid">
              {#if selectedMedia.title}
                <span class="meta-label">{m.library_meta_title()}</span>
                <span class="meta-value"><bdi dir="auto">{selectedMedia.title}</bdi></span>
              {/if}
              {#if selectedMedia.artist}
                <span class="meta-label">{m.library_meta_artist()}</span>
                <span class="meta-value"><bdi dir="auto">{selectedMedia.artist}</bdi></span>
              {/if}
              {#if selectedMedia.album}
                <span class="meta-label">{m.library_meta_album()}</span>
                <span class="meta-value"><bdi dir="auto">{selectedMedia.album}</bdi></span>
              {/if}
              {#if selectedMedia.duration}
                <span class="meta-label">{m.library_meta_duration()}</span>
                <span class="meta-value">{formatMediaLength(selectedMedia.duration)}</span>
              {/if}
              {#if selectedMedia.bitrate}
                <span class="meta-label">{m.library_meta_bitrate()}</span>
                <span class="meta-value">{m.library_meta_bitrate_value({ kbps: formatNumber(selectedMedia.bitrate) })}</span>
              {/if}
              {#if selectedMedia.codec}
                <span class="meta-label">{m.library_meta_codec()}</span>
                <span class="meta-value">{selectedMedia.codec}</span>
              {/if}
            </div>
          </section>
        {/if}

        {#if inAppPlayerKind && selectedPath}
          {#key selectedPath}
            <LibraryMediaPlayer
              path={selectedPath}
              kind={inAppPlayerKind}
              playId={mediaPlayId}
              playPath={mediaPlayPath}
              stopToken={playerStopToken}
            />
          {/key}
        {/if}

        {#if selectedHash}
          <section class="drawer-block drawer-block-comments">
            <div class="drawer-section-header">
              <h3 class="drawer-block-title">{m.library_comments_rating()}</h3>
              {#if commentLastSavedAt}
                <span class="comment-last-saved">{m.library_saved_at({ time: formatSavedTime(commentLastSavedAt) })}</span>
              {/if}
            </div>
            {#if commentLoading}
              <div class="comment-loading">{m.library_loading_comments()}</div>
            {:else if commentLoadFailed}
              <div class="comment-load-failed" role="alert">
                <span>{m.error_comments_get_failed()}</span>
                <button type="button" class="ghost" onclick={() => { if (selectedHash) loadComments(selectedHash); }}>{m.common_retry()}</button>
              </div>
            {:else}
              <div class="comment-our">
                <div class="comment-rating-row" role="group" aria-label={m.library_your_rating()}>
                  <span class="comment-label">{m.library_your_rating()}</span>
                  {#each [1,2,3,4,5] as star}
                    <!--
                      Named and stateful. The glyph was the accessible name, so
                      the control announced as "black star" / "white star" and
                      said nothing about the rating actually set — the filled-vs-
                      hollow distinction that carries the whole value was purely
                      visual.
                    -->
                    <button
                      type="button"
                      class="star-btn"
                      onclick={() => ourRating = star}
                      aria-label={starsText(star)}
                      aria-pressed={star <= ourRating}
                      title={starsText(star)}
                    >
                      <span aria-hidden="true">{star <= ourRating ? '\u2605' : '\u2606'}</span>
                    </button>
                  {/each}
                  {#if ourRating > 0}
                    <span class="rating-name" class:fake={ourRating === 1}>{ratingName(ourRating)}</span>
                    <button type="button" class="star-clear" onclick={() => ourRating = 0} title={m.library_clear_rating()} aria-label={m.library_clear_rating()}><IconX size={12} /></button>
                  {/if}
                </div>
                <div class="comment-input-row">
                  <textarea
                    class="comment-input"
                    placeholder={m.library_add_comment_placeholder()}
                    bind:value={ourComment}
                    maxlength={COMMENT_MAX_BYTES}
                    rows="2"
                    aria-describedby={ourComment.length > EMULE_COMMENT_LIMIT ? 'comment-limit-note' : undefined}
                    onkeydown={(e) => {
                      if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
                        e.preventDefault();
                        handleSaveComment();
                      }
                    }}
                  ></textarea>
                  <!--
                    Also gated on `commentDirty` (which the discard prompt
                    already tracks) and on the fetch: an enabled Save that
                    writes the same values back reports "Saved" for work it
                    didn't do, and pressing it before the fetch lands did
                    nothing at all with no explanation.
                  -->
                  <button
                    class="comment-save"
                    onclick={handleSaveComment}
                    disabled={commentSaveState === 'saving' || commentLoading || !commentDirty || commentOver > 0}
                  >
                    {commentSaveState === 'saving' ? m.library_saving() : m.common_save()}
                  </button>
                </div>
                {#if ourComment.length > EMULE_COMMENT_LIMIT}
                  <div class="comment-limit-note" id="comment-limit-note">
                    {m.library_comment_emule_limit({ count: formatNumber(ourComment.length), limit: formatNumber(EMULE_COMMENT_LIMIT) })}
                  </div>
                {/if}
                {#if commentOver > 0}
                  <div class="comment-limit-note comment-too-long" role="alert">{m.library_comment_too_long()}</div>
                {/if}
                <div class="comment-limit-note">{m.library_comment_kad_note()}</div>
                <!-- Always in the page, so screen readers hear what is put in it. -->
                <div class="comment-save-state" class:error={commentSaveState === 'error'} role="status">
                  {#if commentSaveState !== 'idle'}
                    <span class="comment-save-msg">{commentSaveMessage}</span>
                  {/if}
                </div>
              </div>
              {#if commentInfo?.peer_comments?.length}
                <div class="comment-peers">
                  <div class="comment-label">{m.library_peer_comments()}</div>
                  {#each commentInfo.peer_comments as pc, i (i)}
                    <div class="comment-peer-item">
                      <span class="comment-peer-name"><bdi dir="auto">{pc.user_name}</bdi></span>
                      <span
                        class="comment-peer-stars"
                        role="img"
                        aria-label={starsText(pc.rating)}
                      >
                        {#each [1,2,3,4,5] as s}
                          <span class="star-display" aria-hidden="true">{s <= pc.rating ? '\u2605' : '\u2606'}</span>
                        {/each}
                      </span>
                      {#if ratingName(pc.rating)}
                        <span class="rating-name" class:fake={pc.rating === 1} aria-hidden="true">{ratingName(pc.rating)}</span>
                      {/if}
                      {#if pc.comment}
                        <span class="comment-peer-text"><bdi dir="auto">{pc.comment}</bdi></span>
                      {/if}
                    </div>
                  {/each}
                </div>
              {:else}
                <div class="comment-empty">{m.library_no_peer_comments()}</div>
              {/if}
            {/if}
          </section>
        {/if}
      </div>
    </div>
  {/if}
</div>

<!-- Context menu -->
{#if ctxMenu}
  {@const fileHashed = !!ctxMenu.file.hash}
  {@const moveTargets = categoryMoveTargets(ctxMenu.file)}
  {@const tagAddTargets = emberTagTargets(ctxMenu.file, true)}
  {@const tagRemoveTargets = emberTagTargets(ctxMenu.file, false)}
  {@const feedTargetCount = feedTargets(ctxMenu.file).length}
  {@const multi = ctxActsOnChecked(ctxMenu.file)}
  {@const bulkLocked = multi && bulkBusy}
  {@const onlyThis = multi ? m.library_ctx_this_file_suffix() : ''}
  <!-- `bulkLocked`: the bulk actions drop a request made while another runs. -->
  <div class="ctx-menu" role="menu" bind:this={ctxMenuEl} use:ctxMenuPosition={{ x: ctxMenu.x, y: ctxMenu.y }}>
    <div class="ctx-header" role="presentation">
      <bdi dir="auto">{ctxMenu.file.name}</bdi>
    </div>
    <button class="ctx-item" role="menuitem" onclick={() => ctxAction('properties')}>{m.library_properties()}{onlyThis}</button>
    <button class="ctx-item" role="menuitem" onclick={() => ctxAction('open_file')}>{isServer ? m.server_save_to_computer() : m.library_open_file()}{onlyThis}</button>
    {#if !isServer}
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('open_folder')}>{m.library_open_folder()}{onlyThis}</button>
    {/if}
    <button
      class="ctx-item"
      role="menuitem"
      disabled={!fileHashed}
      title={fileHashed ? undefined : m.library_rename_not_hashed()}
      onclick={() => ctxAction('rename')}
    >{m.library_rename()}{onlyThis}</button>
    <button
      class="ctx-item"
      role="menuitem"
      disabled={!fileHashed}
      title={fileHashed ? m.library_web_sources_menu_title() : m.library_web_sources_not_hashed()}
      onclick={() => ctxAction('web_sources')}
    >{m.library_web_sources_menu()}{onlyThis}</button>
    {#if tagAddTargets.length > 0}
      <button class="ctx-item" role="menuitem" disabled={bulkBusy} title={m.library_bulk_tag_title()} onclick={() => ctxAction('tag_add')}>
        {tagAddTargets.length > 1
          ? m.library_ctx_tag_count({ count: formatNumber(tagAddTargets.length) })
          : m.library_bulk_tag()}
      </button>
    {/if}
    {#if tagRemoveTargets.length > 0}
      <button class="ctx-item" role="menuitem" disabled={bulkBusy} title={m.library_bulk_untag_title()} onclick={() => ctxAction('tag_remove')}>
        {tagRemoveTargets.length > 1
          ? m.library_ctx_untag_count({ count: formatNumber(tagRemoveTargets.length) })
          : m.library_bulk_untag()}
      </button>
    {/if}
    {#if moveTargets.length > 0}
      <!-- Only for files a category can move: hashed, and in Downloads. A
           category's destination is shown beside it, so the choice says where
           the file will go. One whose folder the file is already in can still
           be picked: the file stays put and its download takes the category. -->
      {@const here = moveTargets.length === 1 ? categorySubdirOfFile(moveTargets[0]) : null}
      <div
        class="ctx-item ctx-sub"
        class:ctx-sub-open={ctxCategorySub}
        role="menuitem"
        tabindex="0"
        aria-haspopup="menu"
        aria-expanded={ctxCategorySub}
        onmouseenter={() => enterHoverSub('category')}
        onmouseleave={leaveHoverSub}
        onclick={(e) => clickHoverSub(e, 'category')}
        onkeydown={(e) => {
          if (e.target !== e.currentTarget) return;
          if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowRight') {
            e.preventDefault();
            openHoverSub('category');
          }
        }}
      >
        {moveTargets.length > 1
          ? m.library_ctx_move_to_category_count({ count: formatNumber(moveTargets.length) })
          : m.library_ctx_move_to_category()}
        {#if ctxCategorySub}
          <div class="ctx-submenu ctx-scroll" role="menu" use:ctxSubmenuPlacement>
            {#if here !== null && categoryOptions.every((category) => sameCategorySubdir(here, categorySubdir(category, categoryFolders), IS_WINDOWS))}
              <!-- Every category files into the folder this file is already in,
                   usually because none has a folder of its own: say so, rather
                   than leave a column of greyed-out names to puzzle over. -->
              <div class="ctx-label ctx-note" role="presentation">{m.library_ctx_no_category_folders()}</div>
            {/if}
            {#each categoryOptions as category (category)}
              {@const subdir = categorySubdir(category, categoryFolders)}
              {@const isHere = here !== null && sameCategorySubdir(here, subdir, IS_WINDOWS)}
              <button
                class="ctx-item"
                role="menuitem"
                disabled={bulkBusy}
                title={isHere ? m.library_move_already_here() : undefined}
                onclick={() => ctxAction('move_category', category)}
              >
                {downloadCategoryLabel(category)}
                <span class="ctx-hint"><bdi dir="auto">{categoryDestinationLabel(subdir, finishedIn[0])}</bdi></span>
              </button>
            {/each}
            <div class="ctx-sep" role="separator"></div>
            <button class="ctx-item" role="menuitem" onclick={() => ctxAction('edit_categories')}>{m.library_ctx_edit_categories()}</button>
          </div>
        {/if}
      </div>
    {/if}
    {#if feedTargetCount > 0}
      <!-- Only for files a feed can list: shared with everyone, with their
           Ember digest. Added as an edit; the feed is published from Feeds. -->
      <div
        class="ctx-item ctx-sub"
        class:ctx-sub-open={ctxFeedSub}
        role="menuitem"
        tabindex="0"
        aria-haspopup="menu"
        aria-expanded={ctxFeedSub}
        onmouseenter={() => enterHoverSub('feed')}
        onmouseleave={leaveHoverSub}
        onclick={(e) => clickHoverSub(e, 'feed')}
        onkeydown={(e) => onSubmenuKey(e, 'feed')}
      >
        {feedTargetCount > 1
          ? m.library_ctx_add_to_feed_count({ count: formatNumber(feedTargetCount) })
          : m.library_ctx_add_to_feed()}
        {#if ctxFeedSub}
          <div class="ctx-submenu ctx-scroll" role="menu" use:ctxSubmenuPlacement>
            {#if myFeedsFailed}
              <div class="ctx-label ctx-note" role="presentation">{m.feeds_load_failed()}</div>
            {:else if myFeeds === null}
              <div class="ctx-label ctx-note" role="presentation">{m.common_loading()}</div>
            {:else if myFeeds.length === 0}
              <div class="ctx-label ctx-note" role="presentation">{m.library_ctx_no_feeds()}</div>
            {:else}
              {#each myFeeds as feed (feed.salt)}
                <button class="ctx-item" role="menuitem" onclick={() => ctxAction('add_to_feed', feed.salt)}>
                  <bdi dir="auto">{feed.title || m.library_feed_untitled()}</bdi>
                  <span class="ctx-hint">{formatNumber(feed.item_count)}</span>
                </button>
              {/each}
            {/if}
          </div>
        {/if}
      </div>
    {/if}
    <div class="ctx-sep" role="separator"></div>
    {#if fileHashed}
      <div
        class="ctx-item ctx-sub"
        class:ctx-sub-open={ctxPrioritySub}
        role="menuitem"
        tabindex="0"
        aria-haspopup="menu"
        aria-expanded={ctxPrioritySub}
        onmouseenter={() => enterHoverSub('priority')}
        onmouseleave={leaveHoverSub}
        onclick={(e) => clickHoverSub(e, 'priority')}
        onkeydown={(e) => onSubmenuKey(e, 'priority')}
      >
        {#if multi}
          {m.library_ctx_priority_count({ count: formatNumber(checkedHashedCount) })}
        {:else}
          {m.library_col_priority()}
          <span class="ctx-hint">{priorityLabel(ctxMenu.file.priority)}</span>
        {/if}
        {#if ctxPrioritySub}
          <div class="ctx-submenu" role="menu" use:ctxSubmenuPlacement>
            {#each ['verylow', 'low', 'normal', 'high', 'release'] as prio}
              <button
                class="ctx-item"
                role="menuitemradio"
                aria-checked={!multi && ctxMenu.file.priority === prio}
                disabled={bulkLocked}
                onclick={() => ctxAction('priority', prio)}
              >{priorityLabel(prio)}</button>
            {/each}
            <div class="ctx-sep" role="separator"></div>
            <button
              class="ctx-item"
              role="menuitemradio"
              aria-checked={!multi && ctxMenu.file.priority === 'auto'}
              disabled={bulkLocked}
              onclick={() => ctxAction('priority', 'auto')}
            >{m.library_priority_auto()}</button>
          </div>
        {/if}
      </div>
      <div
        class="ctx-item ctx-sub"
        class:ctx-sub-open={ctxCopySub}
        role="menuitem"
        tabindex="0"
        aria-haspopup="menu"
        aria-expanded={ctxCopySub}
        onmouseenter={() => enterHoverSub('copy')}
        onmouseleave={leaveHoverSub}
        onclick={(e) => clickHoverSub(e, 'copy')}
        onkeydown={(e) => onSubmenuKey(e, 'copy')}
      >
        {m.servers_copy_ed2k_link()}
        {#if ctxCopySub}
          <div class="ctx-submenu" role="menu" use:ctxSubmenuPlacement>
            <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_link')}>
              {multi ? m.library_ctx_copy_links_count({ count: formatNumber(checkedHashedCount) }) : m.library_copy_link_plain()}
            </button>
            {#if ctxMenu.file.aich_hash}
              <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_link', 'aich')}>{m.library_copy_link_aich()}{multi ? m.library_ctx_this_file_suffix() : ''}</button>
            {/if}
            <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_link', 'sources')}>{m.library_copy_link_sources()}{multi ? m.library_ctx_this_file_suffix() : ''}</button>
          </div>
        {/if}
      </div>
      <!-- Greyed out exactly where eMule greys it out — see `relatedSearchReady`. -->
      <button
        class="ctx-item"
        role="menuitem"
        disabled={!relatedSearchReady}
        onclick={() => ctxAction('find_related')}
        title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
      >{m.search_ctx_find_related()}{onlyThis}</button>
      <!-- eMule's right-click → Web services. Shown even when nothing is
           configured, so the feature is discoverable from the file it applies
           to rather than only from Settings. -->
      <div
        class="ctx-item ctx-sub"
        class:ctx-sub-open={ctxWebSub}
        role="menuitem"
        tabindex="0"
        aria-haspopup="menu"
        aria-expanded={ctxWebSub}
        onmouseenter={() => enterHoverSub('web')}
        onmouseleave={leaveHoverSub}
        onclick={(e) => clickHoverSub(e, 'web')}
        onkeydown={(e) => {
          if (e.target !== e.currentTarget) return;
          if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowRight') {
            e.preventDefault();
            openHoverSub('web');
          }
        }}
      >
        {m.webservices_ctx_menu()}{onlyThis}
        {#if ctxWebSub}
          {@const hash = ctxMenu.file.hash ?? ''}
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
              <button class="ctx-item ctx-disabled" role="menuitem" disabled>{m.webservices_ctx_none()}</button>
            {/if}
          </div>
        {/if}
      </div>
      {#if checkedCount > 1}
        <button
          class="ctx-item"
          role="menuitem"
          disabled={!relatedSearchReady}
          onclick={() => ctxAction('find_related_selected')}
          title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
        >{m.search_ctx_find_related_selected({
          // The search sends the clicked row plus the checked ones, so an
          // unchecked clicked row is one more than the checked count.
          count: formatNumber(checkedPaths.has(ctxMenu.file.path) ? checkedCount : checkedCount + 1),
        })}</button>
      {/if}
      <div class="ctx-sep" role="separator"></div>
      {#if ctxMenu.file.shared}
        <div
          class="ctx-item ctx-sub"
          class:ctx-sub-open={ctxSendSub}
          role="menuitem"
          tabindex="0"
          aria-haspopup="menu"
          aria-expanded={ctxSendSub}
          onmouseenter={() => enterHoverSub('send')}
          onmouseleave={leaveHoverSub}
          onclick={(e) => clickHoverSub(e, 'send')}
          onkeydown={(e) => onSubmenuKey(e, 'send')}
        >
          {m.library_send_to_friend()}{onlyThis}
          {#if ctxSendSub}
            <div class="ctx-submenu ctx-scroll" role="menu" use:ctxSubmenuPlacement>
              {#if sendableFriends.length === 0}
                <button class="ctx-item ctx-disabled" role="menuitem" disabled>{m.library_send_no_friends_online()}</button>
              {:else}
                {#each sendableFriends as friend (friend.user_hash)}
                  <button class="ctx-item" role="menuitem" onclick={() => ctxAction('send_to_friend', friend.user_hash)}>
                    <bdi dir="auto">{friend.nickname}</bdi>
                  </button>
                {/each}
              {/if}
            </div>
          {/if}
        </div>
        <button
          class="ctx-item"
          role="menuitem"
          disabled={ctxMenu.file.friends_only}
          onclick={() => ctxAction('republish')}
          title={ctxMenu.file.friends_only
            ? m.error_sharing_republish_not_public()
            : $networkStats.status === 'connected'
              ? m.library_republish_title_online()
              : m.library_republish_title_offline()}
        >{m.library_republish_kad()}{$networkStats.status !== 'connected' ? m.library_republish_offline_suffix() : ''}{onlyThis}</button>
      {/if}
      {#if multi ? checkedNeverSharedCount === checkedCount : ctxMenu.file.never_shared}
        <!-- In place of Share, which would not change it. The arrow keys pass
             over the line, so the item after it says it too. -->
        <button class="ctx-item ctx-disabled" id="ctx-never-shared" role="menuitem" disabled>
          {multi ? m.library_ctx_never_shared_many() : m.library_ctx_never_shared({ type: ctxMenu.file.never_shared ?? '' })}
        </button>
        <button
          class="ctx-item"
          role="menuitem"
          aria-describedby="ctx-never-shared"
          onclick={() => { closeCtx(); openSharingSettings(); }}
        >{m.library_open_sharing_settings()}</button>
      {/if}
      <!-- For several, also when the clicked one has nothing to take back but
           others have: Share does nothing for its type. -->
      {#if isShareChosen(ctxMenu.file) || (multi && !canShare(ctxMenu.file) && checkedUnshareCount > 0)}
        <button
          class="ctx-item"
          role="menuitemcheckbox"
          aria-checked={!!ctxMenu.file.friends_only}
          disabled={bulkLocked}
          onclick={() => ctxAction('friends_only', ctxMenu?.file.friends_only ? 'off' : 'on')}
          title={m.library_friends_only_hint()}
        >{multi
          ? ctxMenu.file.friends_only
            ? m.library_ctx_share_everyone_count({ count: formatNumber(checkedUnrestrictCount) })
            : m.library_ctx_friends_only_count({ count: formatNumber(checkedRestrictCount) })
          : m.library_friends_only_toggle()}</button>
        <button class="ctx-item" role="menuitem" disabled={bulkLocked} onclick={() => ctxAction('unshare')}>
          {multi ? m.library_ctx_unshare_count({ count: formatNumber(checkedUnshareCount) }) : m.library_bulk_unshare()}
        </button>
      {:else if multi ? checkedShareCount > 0 : canShare(ctxMenu.file)}
        <!-- One marked friends-only offers its two choices by name: a plain
             "Share" beside them would not say which it is. -->
        {#if multi || !ctxMenu.file.friends_only}
          <button class="ctx-item" role="menuitem" disabled={bulkLocked} onclick={() => ctxAction('share')}>
            {multi ? m.library_ctx_share_count({ count: formatNumber(checkedShareCount) }) : m.library_bulk_share()}
          </button>
        {/if}
        <button class="ctx-item" role="menuitem" disabled={bulkLocked} title={m.library_share_friends_title()} onclick={() => ctxAction('share_friends')}>
          {multi ? m.library_ctx_share_friends_count({ count: formatNumber(checkedShareCount) }) : m.library_share_friends()}
        </button>
        {#if multi ? checkedShareRestrictedCount > 0 : ctxMenu.file.friends_only}
          <button class="ctx-item" role="menuitem" disabled={bulkLocked} onclick={() => ctxAction('share_everyone')}>
            {multi ? m.library_ctx_share_everyone_count({ count: formatNumber(checkedShareCount) }) : m.library_share_everyone()}
          </button>
        {/if}
      {/if}
    {:else}
      <button class="ctx-item ctx-disabled" role="menuitem" disabled>{stoppedByUser ? m.library_hashing_stopped() : hashingIdle() ? m.library_hash_unread() : m.library_hashing_in_progress()}</button>
    {/if}
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item ctx-danger" role="menuitem" disabled={bulkLocked} onclick={() => ctxAction('delete')}>
      {multi ? m.library_ctx_delete_count({ count: formatNumber(checkedCount) }) : m.common_delete()}
    </button>
  </div>
{/if}

{#if folderCtx}
  {@const fc = folderCtx}
  <div class="ctx-menu" role="menu" bind:this={folderCtxEl} use:ctxMenuPosition={{ x: fc.x, y: fc.y }}>
    <div class="ctx-header" role="presentation">
      <bdi dir="auto">{fc.folder.split(/[\\/]/).filter(Boolean).pop() || fc.folder}</bdi>
    </div>
    {#if !isServer}
      <button class="ctx-item" role="menuitem" onclick={() => folderCtxAction('open')}>{m.library_open_this_folder()}</button>
    {/if}
    <button class="ctx-item" role="menuitem" onclick={() => folderCtxAction('copy_path')}>{m.library_meta_copy_path()}</button>
    {#if fc.isShare}
      {#if unapprovedFolders.some((f) => pathsEqualForFolder(f, fc.folder))}
        <button class="ctx-item" role="menuitem" title={m.library_folder_unapproved_title()} onclick={() => folderCtxAction('reapprove')}>{m.library_folder_reapprove()}</button>
      {/if}
      <div class="ctx-sep" role="separator"></div>
      {#if partlySharedFolders.includes(fc.folder) || folderRows.some((row) => row.path === fc.folder && row.unshared > row.neverShared)}
        <button class="ctx-item" role="menuitem" title={m.library_share_whole_folder_title()} onclick={() => folderCtxAction('share_whole')}>{m.library_share_whole_folder()}</button>
      {/if}
      <button class="ctx-item" role="menuitem" title={m.library_unshare_folder_title()} onclick={() => folderCtxAction('unshare')}>{m.library_bulk_unshare()}</button>
      {#if !sharedByConfig(fc.folder)}
        <button class="ctx-item ctx-danger" role="menuitem" onclick={() => folderCtxAction('remove')}>{m.library_remove_folder_btn_title()}</button>
      {/if}
    {/if}
  </div>
{/if}

<style>
  /* --- Drag & drop overlay --- */
  .dnd-overlay {
    position: fixed;
    inset: 0;
    z-index: 9800;
    pointer-events: none;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--overlay-bg);
    backdrop-filter: blur(2px);
    border: 3px dashed var(--accent);
    transition: background var(--transition-fast) ease;
  }
  .dnd-overlay.hover { background: color-mix(in srgb, var(--accent) 22%, transparent); }
  .dnd-hint {
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 22px 28px;
    text-align: center;
    color: var(--text-primary);
    box-shadow: var(--shadow-lg);
    max-width: 360px;
  }
  .dnd-icon { color: var(--accent); margin-bottom: 6px; }
  .dnd-title { font-size: var(--font-size-lg); font-weight: 600; margin-bottom: 4px; }
  .dnd-sub { font-size: var(--font-size-sm); color: var(--text-muted); }

  /* --- Layout --- */
  .page-header {
    gap: 10px;
    flex-wrap: wrap;
  }
  .page-header h2 { margin: 0; }
  .header-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  .header-btn,
  .header-menu-trigger {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 7px 12px;
    line-height: 1.25;
    white-space: nowrap;
  }

  .header-btn-icon {
    width: 15px;
    height: 15px;
    flex-shrink: 0;
    color: var(--text-secondary);
    transition: color var(--transition-fast);
  }
  .header-btn:hover:not(:disabled) .header-btn-icon,
  .header-menu-trigger:hover .header-btn-icon,
  .header-menu[open] > .header-menu-trigger .header-btn-icon {
    color: var(--text-primary);
  }
  .header-btn-icon.spinning {
    animation: header-spin 0.85s linear infinite;
  }
  @keyframes header-spin {
    to { transform: rotate(360deg); }
  }
  @media (prefers-reduced-motion: reduce) {
    .header-btn-icon.spinning { animation: none; }
  }

  .header-menu {
    position: relative;
  }
  .header-menu-trigger {
    list-style: none;
    padding-right: 10px;
    font-family: inherit;
    font-size: inherit;
    font-weight: 500;
    color: var(--text-primary);
    background: var(--btn-bg);
    border: 1px solid var(--btn-border);
    border-radius: var(--radius-sm);
    box-shadow: var(--btn-shadow);
    cursor: pointer;
    user-select: none;
    transition:
      background-color var(--transition-normal) ease,
      color var(--transition-normal) ease,
      border-color var(--transition-normal) ease,
      box-shadow var(--transition-normal) ease;
  }
  .header-menu-trigger::-webkit-details-marker {
    display: none;
  }
  .header-menu-trigger:hover,
  .header-menu[open] > .header-menu-trigger {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: color-mix(in srgb, var(--btn-border) 72%, var(--text-muted));
  }
  .header-menu-trigger:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  .header-menu-chevron {
    margin-inline-start: 1px;
    color: var(--text-muted);
    transition: transform var(--transition-fast), color var(--transition-fast);
  }
  .header-menu[open] .header-menu-chevron {
    transform: rotate(180deg);
    color: var(--text-primary);
  }
  .header-menu-panel {
    position: fixed;
    z-index: 9999;
    min-width: 196px;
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
  .header-menu-item {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    text-align: left;
    font-size: var(--font-size-sm);
    font-weight: 500;
    padding: 7px 10px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-primary);
    box-shadow: none;
    cursor: pointer;
    white-space: nowrap;
  }
  .header-menu-item:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }
  .header-menu-item:disabled {
    background: transparent;
    color: var(--text-disabled);
    cursor: not-allowed;
    opacity: 0.7;
  }
  .header-menu-icon {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
    color: var(--text-secondary);
  }
  .header-menu-item:hover:not(:disabled) .header-menu-icon {
    color: var(--text-primary);
  }
  .header-menu-label {
    flex: 1;
  }
  .header-menu-ext {
    width: 11px;
    height: 11px;
    flex-shrink: 0;
    color: var(--text-muted);
    opacity: 0.65;
    transition: opacity var(--transition-fast), transform var(--transition-fast);
  }
  .header-menu-item:hover:not(:disabled) .header-menu-ext {
    opacity: 1;
    transform: translate(1px, -1px);
  }

  .header-divider {
    width: 1px;
    align-self: stretch;
    margin: 4px 2px;
    background: var(--border);
  }

  .scan-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 12px;
    background: color-mix(in srgb, var(--accent) 8%, var(--bg-secondary));
    border-bottom: 1px solid color-mix(in srgb, var(--accent) 32%, var(--border));
    color: var(--badge-accent-text);
    font-size: var(--font-size-sm);
    flex-shrink: 0;
  }
  .scan-text { flex: 1; }
  /* Quieter than `.scan-banner` on purpose: this is an explanation for disk
     activity, not a state the user is waiting on. */
  .backfill-text { flex: 1 1 auto; min-width: 0; }
  .backfill-note {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 5px 12px;
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border);
    color: var(--text-secondary);
    font-size: var(--font-size-xs);
    flex-shrink: 0;
  }
  .hash-progress-track {
    height: 3px;
    background: var(--border);
    flex-shrink: 0;
    border-radius: var(--radius-pill);
    overflow: hidden;
  }
  .hash-progress-fill {
    height: 100%;
    background: var(--accent);
    transition: width 0.2s ease;
  }
  .confirm-banner {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 12px;
    background: color-mix(in srgb, var(--danger) 9%, var(--bg-secondary));
    border-bottom: 1px solid color-mix(in srgb, var(--danger) 36%, var(--border));
    color: var(--badge-danger-text);
    font-size: var(--font-size-sm);
    flex-shrink: 0;
  }
  .confirm-text { flex: 1; }
  .resume-banner {
    color: var(--badge-warning-text);
    background: color-mix(in srgb, var(--warning) 10%, var(--bg-secondary));
    border-bottom-color: color-mix(in srgb, var(--warning) 45%, var(--border));
  }
  .scan-warning {
    color: var(--warning);
    border-bottom-color: color-mix(in srgb, var(--warning) 45%, var(--border));
    background: color-mix(in srgb, var(--warning) 10%, var(--bg-secondary));
  }
  .scan-btn {
    padding: 2px 10px;
    font-size: var(--font-size-xs);
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    cursor: pointer;
    flex-shrink: 0;
  }
  .stop-btn { background: var(--danger); color: var(--on-danger); border-color: var(--danger); }
  .stop-btn:hover { opacity: 0.85; }
  .resume-btn { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
  .resume-btn:hover { opacity: 0.85; }

  .shared-layout {
    display: flex;
    flex: 1;
    overflow: hidden;
    min-height: 0;
  }
  .shared-layout.dragging { user-select: none; cursor: col-resize; }

  /* --- Sidebar --- */
  .sidebar {
    display: flex;
    flex-direction: column;
    background: var(--bg-secondary);
    border-right: 1px solid var(--border);
    overflow: hidden;
    box-shadow: var(--shadow-sm);
  }
  .sidebar-header {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 8px 5px 12px;
    font-size: var(--font-size-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
  }
  /* The button keeps its width; the caption gives way, because a sidebar
     dragged narrow still needs the action it labels. */
  .sidebar-header-title {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sidebar-add-btn {
    flex-shrink: 0;
    padding: 3px 9px;
    font-size: var(--font-size-xs);
    font-weight: 600;
    /* Both inherit from the uppercase section caption beside it. */
    text-transform: none;
    letter-spacing: normal;
  }
  .folder-tree { flex: 1 1 auto; overflow-y: auto; padding: 8px; min-height: 80px; container-type: inline-size; background: var(--bg-primary); }
  /* Beside a share's three buttons a narrow sidebar left the name almost no
     room, so below this the buttons take a line of their own under it. */
  @container (max-width: 220px) {
    .tree-item:not(.child) .tree-main { flex-wrap: wrap; row-gap: 4px; }
    .tree-item:not(.child) .tree-actions { flex-basis: 100%; padding-left: 32px; }
    .tree-main .tree-category { flex: 0 1 auto; min-width: 0; }
  }

  /* --- Top Uploads (popularity) panel --- */
  .sidebar-section {
    display: flex;
    flex-direction: column;
    border-top: 1px solid var(--border);
    background: var(--bg-secondary);
    flex-shrink: 0;
    max-height: 45%;
  }
  .sidebar-section-header {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 9px 12px;
    background: var(--bg-surface);
    border: none;
    border-bottom: 1px solid var(--border);
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    cursor: pointer;
    text-align: left;
  }
  .sidebar-section-header:hover { color: var(--text-primary); }
  .section-arrow {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 12px;
    color: var(--text-muted);
    transition: transform var(--transition-normal) ease;
  }
  .section-arrow.open { transform: rotate(90deg); }
  .section-title { flex: 1; }
  .top-metric-switch {
    display: flex;
    gap: 4px;
    padding: 6px 6px 4px;
  }
  .top-metric-switch button {
    flex: 1;
    padding: 3px 6px;
    font-size: var(--font-size-xs);
    background: var(--bg-primary);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }
  .top-metric-switch button:hover { color: var(--text-primary); }
  .top-metric-switch button.active {
    background: color-mix(in srgb, var(--accent) 10%, var(--bg-surface));
    border-color: color-mix(in srgb, var(--accent) 40%, var(--border));
    color: var(--text-primary);
    font-weight: 600;
  }
  .top-list {
    overflow-y: auto;
    padding: 4px 6px 8px;
    flex: 1;
    min-height: 0;
  }
  .top-total {
    display: flex;
    justify-content: space-between;
    gap: 8px;
    padding: 4px 10px 6px;
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    font-variant-numeric: tabular-nums;
  }
  .top-total strong {
    color: var(--text-primary);
    font-weight: 600;
  }
  .top-empty {
    padding: 10px 8px;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-style: italic;
    line-height: 1.4;
  }
  .top-row {
    display: flex;
    width: 100%;
    align-items: center;
    gap: 6px;
    padding: 4px 6px;
    margin-bottom: 2px;
    background: transparent;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    color: var(--text-secondary);
    cursor: pointer;
    font: inherit;
    text-align: left;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }
  .top-row:hover {
    background: var(--bg-hover);
    border-color: var(--border);
  }
  .top-row.selected {
    background: color-mix(in srgb, var(--accent) 10%, var(--bg-surface));
    border-color: color-mix(in srgb, var(--accent) 40%, var(--border));
    color: var(--text-primary);
  }
  .top-rank {
    flex-shrink: 0;
    width: 16px;
    text-align: right;
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }
  .top-body {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    flex: 1;
  }
  .top-name {
    font-size: var(--font-size-sm);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .top-bar-wrap {
    display: block;
    height: 3px;
    background: var(--bg-primary);
    border-radius: 2px;
    overflow: hidden;
  }
  .top-bar {
    display: block;
    height: 100%;
    background: linear-gradient(90deg, color-mix(in srgb, var(--accent) 70%, transparent), var(--accent));
    border-radius: 2px;
    transition: width 0.25s ease;
  }
  .top-value {
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }
  .tree-item {
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 6px;
    padding: 7px 10px;
    margin-bottom: 6px;
    margin-left: calc(var(--depth, 0) * 12px);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-md);
    background: var(--raised-bg);
    box-shadow: inset 3px 0 0 transparent, var(--raised-shadow);
    font-size: var(--font-size-sm);
    cursor: pointer;
    color: var(--text-secondary);
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast), box-shadow var(--transition-fast);
  }
  .tree-item.child {
    flex-direction: row;
    align-items: center;
    gap: 8px;
    padding: 4px 8px;
    margin-bottom: 2px;
    border-color: transparent;
    background: transparent;
    box-shadow: none;
  }
  .tree-item.child .tree-main {
    flex: 1 1 auto;
  }
  .tree-item.child .tree-meta {
    padding-left: 0;
    margin-left: auto;
    flex-wrap: nowrap;
  }
  .tree-item.child { flex-wrap: wrap; }
  .tree-item.child .tree-stats { flex-wrap: nowrap; }
  .tree-item.child .tree-unshared { font-size: var(--font-size-2xs); }
  .tree-item.child .tree-icon {
    width: 18px;
    height: 18px;
  }
  .tree-item:hover {
    background: var(--bg-hover);
    box-shadow: inset 3px 0 0 color-mix(in srgb, var(--accent) 45%, transparent), var(--raised-shadow);
  }
  .tree-item.active {
    background: color-mix(in srgb, var(--accent) 10%, var(--raised-bg));
    border-color: color-mix(in srgb, var(--accent) 45%, var(--raised-border));
    box-shadow: inset 3px 0 0 var(--accent), var(--raised-shadow);
    color: var(--text-primary);
  }
  .tree-item.child:hover {
    box-shadow: inset 3px 0 0 color-mix(in srgb, var(--accent) 45%, transparent);
  }
  .tree-item.child.active {
    box-shadow: inset 3px 0 0 var(--accent);
  }
  .tree-item:has(.tree-select:focus-visible) {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }
  /* The name is the row's one control; the card around it draws its focus. */
  button.tree-select {
    display: flex;
    align-items: center;
    flex: 1 1 auto;
    min-width: 0;
    margin: 0;
    padding: 0;
    border: none;
    border-radius: 0;
    background: none;
    color: inherit;
    font: inherit;
    text-align: left;
    transform: none;
  }
  button.tree-select:hover,
  button.tree-select:active:not(:disabled) {
    background: none;
    color: inherit;
    transform: none;
  }
  button.tree-select:focus-visible { outline: none; }
  .tree-main {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 0 0 auto;
  }
  /* A card's first line: icon, name, then the share's actions pushed right. */
  .tree-item:not(.child) .tree-main { display: flex; }
  /* Second line: what the folder holds, then its upload priority, lined up
     with the folder name (icon chip 24px + 8px gap). It wraps when the
     sidebar is narrow rather than squeezing the name. */
  .tree-meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 8px;
    padding-left: 32px;
    min-width: 0;
  }
  .tree-stats {
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 2px 10px;
    min-width: 0;
    flex: 1 1 auto;
  }
  /* Folder icon sits in a rounded tinted chip. When the folder has children
     the chip is the expander: a closed folder folds them away, an open one
     shows them. The global button style would otherwise paint it accent-blue. */
  .tree-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    padding: 0;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    color: var(--accent);
    flex-shrink: 0;
    line-height: 1;
  }
  button.tree-icon { cursor: pointer; }
  button.tree-icon:hover,
  button.tree-icon:active:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 22%, transparent);
    color: var(--accent);
    transform: none;
  }
  .tree-item.active .tree-icon,
  .tree-item.active button.tree-icon:hover {
    background: color-mix(in srgb, var(--accent) 22%, transparent);
    color: var(--accent);
  }
  .tree-folder-name {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    line-height: 1.3;
    font-size: var(--font-size-md);
    font-weight: 600;
    color: var(--text-primary);
  }
  /* Tells two shared folders of one name apart. */
  .tree-folder-parent {
    flex: 0 1 auto;
    min-width: 0;
    max-width: 50%;
    margin-left: 6px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
  }
  .tree-count {
    font-size: var(--font-size-xs);
    font-weight: 500;
    font-variant-numeric: tabular-nums;
    color: var(--text-secondary);
    white-space: nowrap;
    line-height: 22px;
  }
  .tree-item.active .tree-count { color: var(--text-primary); }
  /* Takes you to the files behind the count, so it reads as a link. */
  button.tree-unshared {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 22px;
    padding: 0;
    border: none;
    background: none;
    font-size: var(--font-size-xs);
    font-weight: 500;
    font-variant-numeric: tabular-nums;
    color: var(--badge-warning-text);
    white-space: nowrap;
    cursor: pointer;
    transform: none;
  }
  button.tree-unshared:hover,
  button.tree-unshared:focus-visible {
    background: none;
    color: var(--badge-warning-text);
    text-decoration: underline;
    transform: none;
  }
  button.tree-unshared:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
    border-radius: var(--radius-sm);
  }
  .tree-unshared-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--warning);
    flex-shrink: 0;
  }
  .tree-actions {
    display: inline-flex;
    gap: 2px;
    flex-shrink: 0;
  }
  .tree-actions button.tree-btn { color: var(--text-secondary); }
  .tree-prio-wrap {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    margin-left: auto;
    flex-shrink: 0;
  }
  .tree-prio-label {
    font-size: var(--font-size-2xs);
    font-weight: 500;
    color: var(--text-muted);
    white-space: nowrap;
  }
  /* The global `button` rule paints these accent-blue with white icons and
     7px 14px of padding. Name the element so color, fill, and padding win,
     otherwise both chips collapse to the same empty grey square. */
  button.tree-btn {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 0;
    line-height: 1;
    overflow: visible;
    transform: none;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }
  button.tree-btn svg {
    width: 13px;
    height: 13px;
    min-width: 13px;
    min-height: 13px;
    flex-shrink: 0;
    display: block;
    stroke: currentColor;
  }
  button.tree-btn:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }
  button.tree-btn:hover,
  button.tree-btn:active:not(:disabled) {
    transform: none;
  }
  /* Each takes the colour of what it does only when pointed at. */
  button.tree-btn.tree-unshare:hover,
  button.tree-btn.tree-unshare:focus-visible {
    color: color-mix(in srgb, var(--warning) 80%, var(--text-primary));
    border-color: color-mix(in srgb, var(--warning) 45%, var(--border));
    background: color-mix(in srgb, var(--warning) 16%, transparent);
  }
  button.tree-unapproved {
    flex-shrink: 0;
    height: 22px;
    padding: 0 8px;
    font-size: var(--font-size-xs);
    font-weight: 500;
    line-height: 20px;
    white-space: nowrap;
    border-radius: var(--radius-sm);
    color: var(--warning);
    border: 1px solid color-mix(in srgb, var(--warning) 55%, var(--border));
    background: color-mix(in srgb, var(--warning) 18%, var(--bg-secondary));
  }
  button.tree-unapproved:hover,
  button.tree-unapproved:focus-visible {
    color: var(--on-warning);
    border-color: var(--warning);
    background: var(--warning);
  }
  button.tree-unapproved:active:not(:disabled) {
    transform: none;
  }
  button.tree-btn.tree-open:hover,
  button.tree-btn.tree-open:focus-visible {
    color: var(--accent);
    border-color: color-mix(in srgb, var(--accent) 45%, var(--border));
    background: color-mix(in srgb, var(--accent) 14%, transparent);
  }
  /* Marks a download category's folder: the same tag as the Transfers page's
     categories, so the two read as one feature. */
  .tree-category {
    flex: none;
    display: inline-flex;
    align-items: center;
    gap: 3px;
    max-width: 100%;
    margin-left: 6px;
    padding: 1px 6px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    color: var(--accent);
    font-size: var(--font-size-2xs);
    font-weight: 600;
    line-height: 1.4;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  button.tree-btn.tree-remove:hover,
  button.tree-btn.tree-remove:focus-visible,
  button.tree-btn.tree-remove:active:not(:disabled) {
    color: var(--danger);
    border-color: color-mix(in srgb, var(--danger) 45%, var(--border));
    background: color-mix(in srgb, var(--danger) 14%, transparent);
  }
  /* Per-folder default upload priority. Always visible; highlighted when a
     non-default priority is set. */
  .tree-prio {
    flex-shrink: 0;
    max-width: 96px;
    height: 22px;
    margin: 0;
    padding: 0 18px 0 6px;
    font-size: var(--font-size-xs);
    font-weight: 500;
    line-height: 20px;
    border-radius: var(--radius-sm);
    border: 1px solid transparent;
    background-color: transparent;
    background-position: right 4px center;
    background-size: 10px;
    color: var(--text-secondary);
    cursor: pointer;
    transition: border-color var(--transition-fast), background-color var(--transition-fast);
  }
  .tree-item:hover .tree-prio,
  .tree-prio:focus {
    border-color: var(--border);
    background-color: var(--bg-secondary);
  }
  .tree-prio:focus {
    box-shadow: 0 0 0 2px var(--accent-halo);
  }
  .tree-prio.tree-prio-set {
    color: var(--badge-accent-text);
    border-color: color-mix(in srgb, var(--accent) 40%, var(--border));
  }

  .sidebar-divider {
    width: 4px;
    cursor: col-resize;
    background: var(--border);
    flex-shrink: 0;
    transition: background var(--transition-fast);
  }
  .sidebar-divider:hover { background: var(--accent); }
  /* Arrow keys resize it, so it needs to show where focus is, as the
     Transfers splitter does. */
  .sidebar-divider:focus-visible {
    background: var(--accent);
    outline: 2px solid var(--accent);
    outline-offset: -1px;
  }

  /* --- File list area --- */
  .file-list-area {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
  }

  /* --- Detail drawer (right side) --- */
  .detail-drawer {
    width: min(520px, 40vw);
    min-width: 0;
    max-width: 600px;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    border-left: 1px solid var(--border);
    background: var(--bg-secondary);
    overflow: hidden;
  }
  .drawer-header {
    display: flex;
    align-items: center;
    padding: 12px 12px 12px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
    gap: 11px;
  }
  .drawer-header-text {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .drawer-title {
    font-weight: 700;
    font-size: var(--font-size-base);
    line-height: 1.3;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    -webkit-box-orient: vertical;
    white-space: normal;
    word-break: break-word;
  }
  .drawer-subtitle {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 4px 6px;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    line-height: 1.3;
  }
  .drawer-sub-sep { opacity: 0.55; }
  .drawer-status {
    margin-left: 2px;
    padding: 0 7px;
    border-radius: var(--radius-pill);
    background: var(--accent-fill);
    border: 1px solid color-mix(in srgb, var(--accent) 35%, transparent);
    color: var(--accent);
    font-size: var(--font-size-xs);
    font-weight: 600;
    line-height: 16px;
  }
  /* Keep in step with `.shared-badge.friends` in LibraryVirtualTable. */
  .drawer-status.drawer-status-friends {
    background: color-mix(in srgb, var(--warning) 15%, transparent);
    border-color: color-mix(in srgb, var(--warning) 32%, transparent);
    color: var(--warning);
  }
  .drawer-status.drawer-status-unshared {
    background: transparent;
    border-color: var(--border);
    color: var(--text-muted);
  }
  .drawer-close {
    margin-top: 1px;
  }
  /* The close button's shape, without its danger tint: renaming is not a
     way out. */
  button.icon-close.drawer-rename:hover:not(:disabled) {
    color: var(--accent);
    border-color: color-mix(in srgb, var(--accent) 35%, var(--border));
    background: color-mix(in srgb, var(--accent) 12%, transparent);
  }
  button.icon-close.drawer-rename:active:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 20%, transparent);
  }
  .drawer-body {
    flex: 1;
    overflow-y: auto;
    padding: 10px 12px 16px;
    font-size: var(--font-size-sm);
    display: flex;
    flex-direction: column;
    gap: 10px;
    background: var(--bg-primary);
  }
  /* Each section a card, so File / Sharing / Activity read as groups rather
     than one long list of labels. */
  .drawer-block {
    display: flex;
    flex-direction: column;
    gap: 9px;
    padding: 10px 12px 12px;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-md);
    background: var(--raised-bg);
    box-shadow: var(--raised-shadow);
  }
  .drawer-block-title {
    margin: 0;
    font-weight: 700;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .drawer-block-comments .drawer-section-header {
    margin-bottom: 0;
  }
  .drawer-alert {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    font-size: var(--font-size-sm);
    line-height: 1.35;
  }
  .drawer-alert-danger {
    background: color-mix(in srgb, var(--danger) 14%, transparent);
    border: 1px solid color-mix(in srgb, var(--danger) 40%, var(--border));
    color: var(--danger);
  }
  .drawer-alert-warn {
    background: color-mix(in srgb, var(--warning) 14%, transparent);
    border: 1px solid color-mix(in srgb, var(--warning) 40%, var(--border));
    color: var(--warning);
  }
  .drawer-alert-btn {
    flex-shrink: 0;
    padding: 3px 8px;
    font-size: var(--font-size-xs);
    border-radius: var(--radius-sm);
    border: 1px solid currentColor;
    background: transparent;
    color: inherit;
    cursor: pointer;
  }
  .drawer-alert-btn:hover { opacity: 0.85; }
  .drawer-section-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .drawer-section-title {
    font-weight: 700;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    text-transform: uppercase;
    letter-spacing: 0.35px;
  }
  /* Fills the table area; everything else comes from app.css. */
  .empty-state {
    flex: 1;
  }
  .status-bar {
    padding: 6px 12px;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    border-top: 1px solid var(--border);
    background: var(--bg-secondary);
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .status-sep {
    opacity: 0.55;
  }
  .status-selected {
    color: var(--text-secondary);
    max-width: min(50vw, 420px);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Context menu styling is shared app-wide — see `.ctx-menu` in app.css. */

  /* --- Filter bar --- */
  .filter-bar {
    display: flex;
    flex-direction: column;
    gap: 0;
    padding: 6px 12px;
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }

  .library-filter-row {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .inline-stats {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin-left: auto;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    white-space: nowrap;
    flex-shrink: 0;
  }
  .inline-sep { opacity: 0.45; }
  .inline-stat { font-variant-numeric: tabular-nums; }

  .filter-search-wrap {
    flex: 1 1 340px;
    max-width: 520px;
    min-width: 220px;
    display: flex;
    align-items: center;
    gap: 8px;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-pill);
    padding: 0 10px;
    background: var(--bg-input);
  }

  .filter-search-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo);
  }

  .filter-search-icon {
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
  }

  .filter-search {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    padding: 7px 0;
    font-size: var(--font-size-sm);
    color: inherit;
  }

  .filter-search:focus {
    outline: none;
    box-shadow: none;
  }

  .filter-clear-btn {
    border: none;
    background: none;
    color: var(--text-secondary);
    width: 20px;
    height: 20px;
    border-radius: 50%;
    padding: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    cursor: pointer;
    line-height: 1;
  }

  .filter-clear-btn:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .filter-type {
    padding: 7px 28px 7px 10px;
    font-size: var(--font-size-sm);
    border: 1px solid var(--input-border);
    border-radius: var(--radius-sm);
    background-color: var(--bg-primary);
    color: inherit;
    cursor: pointer;
  }

  .clear-library-filters {
    font-size: var(--font-size-sm);
    padding: 7px 12px;
  }
  .dupes-toggle {
    padding: 7px 10px;
    font-size: var(--font-size-sm);
    border: 1px solid var(--btn-border);
    border-radius: var(--radius-sm);
    background: var(--btn-bg);
    box-shadow: var(--btn-shadow);
    color: var(--text-primary);
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .dupes-toggle:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: color-mix(in srgb, var(--btn-border) 72%, var(--text-muted));
  }
  .dupes-toggle.active {
    background: var(--accent-fill);
    border-color: color-mix(in srgb, var(--accent) 45%, var(--border));
    color: var(--text-primary);
    font-weight: 600;
  }
  .dupes-toggle.active::before {
    content: '\2713' / '';
    margin-inline-end: 5px;
    color: var(--accent);
  }
  .dupes-toggle:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .columns-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--text-secondary);
  }
  .missing-toggle.active {
    background: color-mix(in srgb, var(--danger) 20%, transparent);
    border-color: color-mix(in srgb, var(--danger) 55%, var(--border));
    color: var(--danger);
  }
  .missing-remove-btn {
    background: var(--danger);
    color: var(--on-danger);
    border-color: var(--danger);
  }
  .missing-remove-btn:hover:not(:disabled) { opacity: 0.85; background: var(--danger); }

  /* --- Bulk action bar --- */
  .bulk-action-bar {
    border-top: 1px solid var(--border);
    background: color-mix(in srgb, var(--accent) 10%, var(--bg-secondary));
    box-shadow: var(--shadow-up-sm);
    padding: 8px 14px;
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    flex-shrink: 0;
    font-size: var(--font-size-sm);
  }
  .bulk-count {
    font-weight: 600;
    color: var(--accent);
    padding: 2px 8px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--accent) 16%, transparent);
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .bulk-size {
    font-weight: 500;
    opacity: 0.8;
  }
  .bulk-sep {
    width: 1px;
    align-self: stretch;
    margin: 2px 2px;
    background: var(--border);
  }
  .bulk-spacer {
    flex: 1 1 auto;
    min-width: 8px;
  }
  /* Sits with the actions rather than in the status bar: the toolbar is where
     the click happened and where the disabled buttons are, so it is where the
     user is already looking for an explanation. */
  .bulk-progress {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex: 0 0 auto;
    color: var(--text-secondary);
    font-size: var(--font-size-xs);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  .bulk-hidden-note {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--font-size-xs);
    font-weight: 600;
    color: var(--warning);
    background: color-mix(in srgb, var(--warning) 14%, transparent);
    border: 1px solid color-mix(in srgb, var(--warning) 30%, transparent);
    border-radius: var(--radius-pill);
    padding: 1px 8px;
    margin-right: 4px;
    cursor: pointer;
    white-space: nowrap;
    font-family: inherit;
    transition: background var(--transition-fast) ease, border-color var(--transition-fast) ease;
  }
  .bulk-hidden-note:hover {
    background: color-mix(in srgb, var(--warning) 24%, transparent);
    border-color: color-mix(in srgb, var(--warning) 55%, transparent);
  }
  .bulk-hidden-note:focus-visible {
    outline: 2px solid var(--warning);
    outline-offset: 1px;
  }
  .bulk-label {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    white-space: nowrap;
  }
  .bulk-prio-group {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  /* Segmented control for the six priority levels. */
  .bulk-prio-seg {
    display: inline-flex;
    align-items: stretch;
    border: 1px solid var(--btn-border);
    border-radius: var(--radius-sm);
    box-shadow: var(--btn-shadow);
    overflow: hidden;
  }
  /* 22px inside the group's 1px border, level with the 24px `.tb-btn`s. */
  .bulk-prio-btn {
    font-size: var(--font-size-sm);
    font-weight: 500;
    padding: 2px 9px;
    min-height: 22px;
    border: none;
    border-left: 1px solid var(--btn-border);
    border-radius: 0;
    background: var(--btn-bg);
    color: var(--text-primary);
    cursor: pointer;
    white-space: nowrap;
    transition: background var(--transition-fast) ease, color var(--transition-fast) ease;
  }
  .bulk-prio-btn:first-child { border-left: none; }
  .bulk-prio-btn:hover:not(:disabled) {
    background: var(--accent);
    color: var(--on-accent);
  }

  /* --- Details meta grid --- */
  /* The label column fits its longest label (up to a cap) rather than a fixed
     72px, which a German "Veröffentlicht" overflowed into the values. */
  .details-meta-grid {
    display: grid;
    grid-template-columns: minmax(64px, max-content) minmax(0, 1fr);
    gap: 8px 12px;
    align-items: baseline;
  }
  .meta-label {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    text-align: left;
    white-space: nowrap;
    max-width: 130px;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .meta-value {
    color: var(--text-primary);
    word-break: break-word;
    font-size: var(--font-size-sm);
    min-width: 0;
  }
  .meta-copyable {
    display: flex;
    align-items: flex-start;
    gap: 6px;
  }
  /* Two lines of path before it gives up, so the folder is readable and not
     only its first few characters. */
  .meta-path {
    flex: 1;
    min-width: 0;
    color: var(--text-secondary);
    word-break: break-all;
    overflow: hidden;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    -webkit-box-orient: vertical;
    line-height: 1.4;
  }
  .meta-hash {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-family: var(--font-mono);
    font-size: var(--font-size-xs);
    line-height: 20px;
    color: var(--text-secondary);
  }
  .copy-icon-btn {
    flex-shrink: 0;
    width: 22px;
    height: 20px;
    padding: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }
  .copy-icon-btn svg { width: 13px; height: 13px; }
  .copy-icon-btn:hover {
    background: var(--bg-hover);
    border-color: var(--border);
    color: var(--accent);
  }
  .copy-icon-btn.copied,
  .copy-icon-btn.copied:hover {
    color: var(--success);
  }
  .copied-check { color: var(--success); }
  .drawer-select {
    max-width: 100%;
    padding: 3px 8px;
    font-size: var(--font-size-sm);
    font-weight: 600;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-sm);
    background: var(--bg-secondary);
    color: var(--text-primary);
    cursor: pointer;
  }
  .drawer-select:disabled { cursor: default; opacity: 0.6; }
  .drawer-select:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
  .drawer-select.prio-verylow { color: var(--priority-verylow); }
  .drawer-select.prio-low { color: var(--priority-low); }
  .drawer-select.prio-high { color: var(--warning); border-color: color-mix(in srgb, var(--warning) 45%, var(--border)); }
  .drawer-select.prio-release { color: var(--danger); border-color: color-mix(in srgb, var(--danger) 45%, var(--border)); }
  .drawer-select.prio-auto { color: var(--priority-auto); }
  .drawer-select option { color: var(--text-primary); }
  .meta-toggle {
    display: flex;
    align-items: flex-start;
    gap: 10px;
  }
  .meta-toggle-wrap {
    display: inline-flex;
    flex-shrink: 0;
  }
  .meta-hint {
    font-size: var(--font-size-xs);
    line-height: 1.4;
    color: var(--text-muted);
  }
  .meta-shared-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }
  .not-shared-reason {
    flex-basis: 100%;
  }
  .not-shared-reason .link-btn {
    padding: 0;
    border: none;
    background: none;
    color: var(--accent);
    font: inherit;
    text-decoration: underline;
    cursor: pointer;
  }
  .shared-status {
    font-size: var(--font-size-xs);
    font-weight: 600;
    padding: 1px 7px;
    border-radius: var(--radius-pill);
    border: 1px solid var(--border);
    background: var(--bg-secondary);
    color: var(--text-muted);
  }
  .shared-status.is-shared {
    color: var(--accent);
    border-color: color-mix(in srgb, var(--accent) 40%, var(--border));
    background: var(--accent-fill);
  }
  .activity-stats {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 8px;
  }
  .activity-stat {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 8px 9px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-secondary);
    min-width: 0;
  }
  .activity-ratio {
    margin: 0;
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
    font-variant-numeric: tabular-nums;
  }
  .activity-stat-label {
    font-size: var(--font-size-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.3px;
    color: var(--text-muted);
  }
  .activity-stat-value {
    font-size: var(--font-size-md);
    font-weight: 700;
    color: var(--text-primary);
    font-variant-numeric: tabular-nums;
  }
  .activity-stat-sub {
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
    line-height: 1.3;
  }
  .drawer-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    padding: 8px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-secondary);
    flex-shrink: 0;
  }
  .drawer-action-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 30px;
    box-sizing: border-box;
    padding: 0 10px;
    font-size: var(--font-size-sm);
    font-weight: 500;
    border: 1px solid var(--btn-border);
    border-radius: var(--radius-sm);
    background: var(--btn-bg);
    box-shadow: var(--btn-shadow);
    color: var(--text-primary);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }
  .drawer-action-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: var(--accent);
  }
  .drawer-action-btn svg {
    flex-shrink: 0;
  }
  .drawer-actions-end {
    display: inline-flex;
    gap: 6px;
    margin-left: auto;
  }
  /* Square, the height of the labelled buttons beside them. Named with the
     element so the global `button` colours and padding do not win. */
  button.drawer-icon-btn {
    width: 30px;
    height: 30px;
    padding: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: var(--radius-sm);
    border: 1px solid var(--btn-border);
    background: var(--btn-bg);
    box-shadow: var(--btn-shadow);
    cursor: pointer;
    transform: none;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }
  button.drawer-icon-btn svg {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
  }
  button.drawer-icon-btn:active:not(:disabled) { transform: none; }
  button.drawer-icon-btn:disabled {
    opacity: 0.55;
    cursor: default;
  }
  button.drawer-icon-btn.drawer-action-warn {
    color: color-mix(in srgb, var(--warning) 75%, var(--text-primary));
    border-color: color-mix(in srgb, var(--warning) 45%, var(--border));
    background: color-mix(in srgb, var(--warning) 8%, var(--bg-surface));
  }
  button.drawer-icon-btn.drawer-action-warn:hover:not(:disabled),
  button.drawer-icon-btn.drawer-action-warn:focus-visible {
    color: var(--on-warning);
    background: var(--warning);
    border-color: var(--warning);
  }
  button.drawer-icon-btn.drawer-action-share {
    color: var(--badge-success-text);
    border-color: color-mix(in srgb, var(--success) 45%, var(--border));
    background: color-mix(in srgb, var(--success) 8%, var(--bg-surface));
  }
  button.drawer-icon-btn.drawer-action-share:hover:not(:disabled),
  button.drawer-icon-btn.drawer-action-share:focus-visible {
    color: var(--on-success);
    background: var(--success);
    border-color: var(--success);
  }
  button.drawer-icon-btn.drawer-action-danger {
    color: var(--danger);
    border-color: color-mix(in srgb, var(--danger) 45%, var(--border));
    background: color-mix(in srgb, var(--danger) 7%, var(--bg-surface));
  }
  button.drawer-icon-btn.drawer-action-danger:hover:not(:disabled),
  button.drawer-icon-btn.drawer-action-danger:focus-visible {
    color: var(--on-danger);
    background: var(--danger);
    border-color: var(--danger);
  }
  button.drawer-icon-btn:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }
  .drawer-close + .drawer-close { margin-left: -7px; }
  .meta-badges { display: inline-flex; gap: 4px; }
  /* Tinted-chip recipe matching the same badges in the file table
     (LibraryVirtualTable's .shared-badge) so KAD/eD2K/AICH read as the
     same concept — and the same color — in both places. */
  .meta-badge {
    font-size: var(--font-size-2xs);
    font-weight: 600;
    padding: 1px 6px;
    border-radius: var(--radius-pill);
    letter-spacing: 0.3px;
    border: 1px solid transparent;
  }
  .meta-badge.meta-badge-kad {
    background: color-mix(in srgb, var(--kad-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--kad-color) 30%, transparent);
    color: var(--kad-color);
  }
  .meta-badge.meta-badge-ed2k {
    background: color-mix(in srgb, var(--ed2k-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--ed2k-color) 30%, transparent);
    color: var(--ed2k-color);
  }
  .meta-badge.meta-badge-ember {
    background: color-mix(in srgb, var(--ember-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--ember-color) 30%, transparent);
    color: var(--ember-color);
  }
  .meta-badge.meta-badge-aich {
    background: color-mix(in srgb, var(--aich-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--aich-color) 30%, transparent);
    color: var(--aich-color);
  }

  .drawer-section-divider {
    height: 1px;
    background: var(--border);
    margin: 10px 0;
  }

  /* --- Comment panel --- */
  .comment-last-saved {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
  }
  .comment-loading {
    color: var(--text-muted);
    font-style: italic;
    padding: 12px 2px;
  }
  .comment-load-failed {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
    padding: 8px 2px;
    color: var(--text-secondary);
  }
  .comment-our {
    margin-bottom: 10px;
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: var(--bg-secondary);
  }
  .comment-rating-row {
    display: flex;
    align-items: center;
    gap: 3px;
    margin-bottom: 8px;
    flex-wrap: wrap;
  }
  .comment-label {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    margin-right: 4px;
    font-weight: 600;
  }
  .star-btn {
    background: none;
    border: none;
    cursor: pointer;
    font-size: var(--font-size-lg);
    color: var(--warning);
    padding: 0 1px;
    line-height: 1;
  }
  .star-btn { transition: transform var(--transition-fast) ease; }
  .star-btn:hover { transform: scale(1.2); }
  .star-clear {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    background: none;
    border: none;
    cursor: pointer;
    color: var(--text-secondary);
    margin-left: 4px;
    padding: 0;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-sm);
    line-height: 1;
  }
  .star-clear:hover { color: var(--danger); }
  .comment-input-row {
    display: flex;
    align-items: flex-end;
    gap: 6px;
  }
  .comment-input {
    flex: 1;
    padding: 6px 8px;
    font-size: var(--font-size-sm);
    font-family: inherit;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-md);
    background: var(--bg-primary);
    color: inherit;
    outline: none;
    /* textarea-specific: vertical resize only with a sensible cap. */
    resize: vertical;
    min-height: 44px;
    max-height: 160px;
    line-height: 1.4;
  }
  .comment-input:focus { border-color: var(--accent); }
  .comment-save {
    padding: 6px 12px;
    font-size: var(--font-size-xs);
    border: 1px solid var(--accent);
    border-radius: var(--radius-sm);
    background: var(--accent);
    color: var(--on-accent);
    cursor: pointer;
    flex-shrink: 0;
    font-weight: 600;
  }
  .comment-save:hover { opacity: 0.85; }
  .comment-save-state {
    font-size: var(--font-size-xs);
    color: var(--success);
    font-weight: 600;
  }
  .comment-save-state.error {
    color: var(--danger);
  }
  .comment-save-msg {
    display: block;
    margin-top: 6px;
  }
  .comment-limit-note {
    margin-top: 6px;
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
  }
  .comment-too-long { color: var(--danger); }
  .comment-peers {
    margin-top: 4px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .comment-peer-item {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--bg-secondary) 85%, var(--bg-primary));
    flex-wrap: wrap;
  }
  .comment-peer-name {
    font-weight: 600;
    color: var(--accent);
    min-width: 60px;
  }
  .comment-peer-stars {
    color: var(--warning);
    font-size: var(--font-size-md);
    letter-spacing: 1px;
  }
  .star-display { pointer-events: none; }
  .rating-name { margin-left: 4px; font-size: var(--font-size-xs); color: var(--text-secondary); }
  .rating-name.fake { color: var(--danger); }
  .comment-peer-text {
    color: var(--text-secondary);
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .comment-empty {
    color: var(--text-muted);
    font-style: italic;
    font-size: var(--font-size-xs);
    padding: 10px 2px;
  }

  /* --- Collections section --- */
  .collection-section {
    border-bottom: 1px solid var(--border);
    background: var(--bg-secondary);
    flex-shrink: 0;
  }
  .collection-toggle-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding-right: 12px;
  }
  .collection-toggle {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: 1;
    padding: 8px 16px;
    border: none;
    background: none;
    color: inherit;
    font: inherit;
    font-size: var(--font-size-md);
    cursor: pointer;
    text-align: left;
  }
  .collection-toggle:hover { background: var(--bg-hover); }
  .toggle-arrow { font-size: var(--font-size-2xs); color: var(--text-muted); flex-shrink: 0; display: inline-block; transition: transform var(--transition-normal) ease; }
  .toggle-arrow.open { transform: rotate(90deg); }
  .collection-title { flex: 1; font-weight: 600; }
  .collection-meta { font-weight: 400; color: var(--text-muted); font-size: var(--font-size-sm); margin-left: 6px; }
  .coll-action-btn {
    padding: 3px 10px;
    font-size: var(--font-size-xs);
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    cursor: pointer;
    flex-shrink: 0;
  }
  .download-all-btn { background: var(--accent); color: var(--on-accent); border-color: var(--accent); }
  .download-all-btn:hover { opacity: 0.85; }
  .collection-files {
    max-height: 240px;
    overflow-y: auto;
    border-top: 1px solid var(--border);
  }
  .coll-loading {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 12px 16px;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
  }
  .coll-table { font-size: var(--font-size-sm); }
  .coll-table th {
    padding: 5px 10px;
    font-size: var(--font-size-xs);
    font-weight: 600;
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border);
    text-align: left;
    position: sticky;
    top: 0;
  }
  .coll-table td {
    padding: 4px 10px;
    border-bottom: 1px solid var(--border-light);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .coll-col-size { width: 90px; text-align: right; }
  .coll-col-hash { width: 160px; font-family: var(--font-mono); font-size: var(--font-size-xs); color: var(--text-muted); }
  .coll-col-folder { width: 28%; color: var(--text-secondary); }
  .coll-keep-folders {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
    cursor: pointer;
    flex-shrink: 0;
  }

  /* --- Create Collection modal --- */
  .modal-overlay {
    position: fixed;
    inset: 0;
    z-index: 10000;
    background: var(--overlay-bg);
    display: flex;
    align-items: center;
    justify-content: center;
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
    max-height: 80vh;
  }
  /* Create Collection, laid out like the File Details window: the collection
     up front, then details, format and files each on their own card. */
  .coll-modal {
    width: min(940px, calc(100vw - 2rem));
    max-width: calc(100vw - 2rem);
    height: min(680px, calc(100vh - 48px));
    max-height: calc(100vh - 48px);
  }
  .coll-modal .coll-body {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: minmax(0, 5fr) minmax(0, 6fr);
    gap: 12px;
    background: var(--bg-primary);
  }
  .coll-col {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
    overflow-y: auto;
  }
  .coll-files-card {
    min-height: 0;
  }
  .coll-files-card .coll-file-picker {
    flex: 1;
    min-height: 0;
    max-height: none;
  }
  @media (max-width: 760px) {
    .coll-modal {
      height: auto;
    }
    .coll-modal .coll-body {
      grid-template-columns: minmax(0, 1fr);
      overflow-y: auto;
    }
    .coll-files-card .coll-file-picker {
      max-height: 240px;
    }
  }
  .coll-untitled { color: var(--text-muted); }
  .coll-ext {
    font-family: var(--font-mono);
    font-size: var(--font-size-xs);
    color: var(--text-muted);
  }
  .coll-card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 14px;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-md);
    background: var(--raised-bg);
    box-shadow: var(--raised-shadow);
    min-width: 0;
  }
  .coll-card-head {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .coll-count {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }
  .coll-select-all {
    margin-left: auto;
    padding: 2px 8px;
    font-size: var(--font-size-xs);
  }
  .coll-fields {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px 12px;
  }
  .coll-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }
  .coll-field-label {
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
  }
  .coll-field .form-input {
    width: 100%;
    box-sizing: border-box;
  }
  .coll-formats {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }
  /* Radio cards: the choice is the card, and the selected one is filled. */
  .coll-format {
    position: relative;
    display: flex;
    flex-direction: column;
    gap: 3px;
    padding: 10px 12px 10px 34px;
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }
  .coll-format:hover { background: var(--bg-hover); }
  .coll-format input[type="radio"] {
    position: absolute;
    top: 11px;
    left: 12px;
    margin: 0;
    cursor: pointer;
  }
  .coll-format:has(input[type="radio"]:checked) {
    border-color: color-mix(in srgb, var(--accent) 55%, var(--border));
    background: var(--accent-fill);
  }
  .coll-format:has(input[type="radio"]:focus-visible) {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }
  .coll-format-name { font-size: var(--font-size-sm); font-weight: 600; color: var(--text-primary); }
  .coll-format-desc { font-size: var(--font-size-xs); line-height: 1.4; color: var(--text-muted); }
  .coll-keep-folders-option { margin-top: 8px; }
  .coll-format input[type="checkbox"] {
    position: absolute;
    top: 11px;
    left: 12px;
    margin: 0;
    cursor: pointer;
  }
  .coll-format:has(input[type="checkbox"]:focus-visible) {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }
  .coll-search {
    position: relative;
    display: flex;
  }
  .coll-search svg {
    position: absolute;
    top: 50%;
    left: 9px;
    width: 14px;
    height: 14px;
    transform: translateY(-50%);
    color: var(--text-muted);
    pointer-events: none;
  }
  .coll-search .form-input {
    width: 100%;
    box-sizing: border-box;
    padding-left: 28px;
  }
  @media (max-width: 560px) {
    .coll-fields,
    .coll-formats {
      grid-template-columns: 1fr;
    }
  }
  .ctx-label.ctx-note {
    max-width: 260px;
    padding: 5px 10px 7px 26px;
    font-size: var(--font-size-xs);
    font-weight: 400;
    letter-spacing: 0;
    text-transform: none;
    white-space: normal;
    color: var(--text-secondary);
  }
  .rename-modal {
    width: min(480px, calc(100vw - 2rem));
    max-width: calc(100vw - 2rem);
  }
  .rename-modal .form-row {
    flex-direction: column;
    align-items: stretch;
  }
  .rename-modal .form-label {
    width: auto;
  }
  .rename-modal .form-input {
    width: 100%;
    box-sizing: border-box;
  }
  .rename-error {
    margin: 8px 0 0;
    color: var(--danger);
    font-size: var(--font-size-sm);
    overflow-wrap: anywhere;
  }
  .web-sources-input {
    resize: vertical;
    min-height: 90px;
    font-family: var(--font-mono, monospace);
    font-size: var(--font-size-sm);
  }
  .web-sources-help {
    margin: 8px 0 0;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    line-height: 1.5;
  }
  .web-sources-help strong {
    display: block;
    margin-top: 4px;
    color: var(--warning);
    font-weight: 600;
  }
  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
  }
  .modal-title { font-weight: 600; font-size: var(--font-size-lg); }
  .modal-body { padding: 16px; overflow-y: auto; flex: 1; }
  .modal-footer {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 12px 16px;
    border-top: 1px solid var(--border);
  }
  .form-row {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 10px;
  }
  .form-label {
    font-size: var(--font-size-sm);
    font-weight: 600;
    color: var(--text-secondary);
    width: 80px;
    flex-shrink: 0;
  }
  .form-input {
    flex: 1;
    padding: 5px 8px;
    font-size: var(--font-size-sm);
    border: 1px solid var(--input-border);
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    color: inherit;
    outline: none;
  }
  .form-input:focus { border-color: var(--accent); }

  .coll-file-picker {
    max-height: 240px;
    overflow-y: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
  }
  .coll-pick-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 10px;
    font-size: var(--font-size-sm);
    cursor: pointer;
    border-bottom: 1px solid color-mix(in srgb, var(--border) 50%, transparent);
    transition: background var(--transition-fast);
  }
  .coll-pick-row:last-child { border-bottom: none; }
  .coll-pick-row:hover { background: var(--bg-hover); }
  .coll-pick-row.is-checked { background: var(--accent-fill); }
  .coll-pick-name {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .coll-pick-size { color: var(--text-muted); flex-shrink: 0; font-size: var(--font-size-xs); }
  .coll-pick-empty {
    padding: 16px;
    text-align: center;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
    font-style: italic;
  }

  /* Overlay the detail drawer earlier so the file table keeps usable width
     on 16" / mid laptop layouts (shared breakpoint --bp-lg ≈ 1200). */
  @media (max-width: 1200px) {
    .shared-layout {
      position: relative;
      --drawer-w: min(90vw, 480px);
    }
    .detail-drawer {
      position: absolute;
      inset: 0 0 var(--drawer-clear, 0px) auto;
      width: var(--drawer-w);
      min-width: 0;
      z-index: 1100;
      box-shadow: var(--shadow-panel-left);
    }
    /* What lies under the drawer cannot be scrolled out from under it, so the
       table gives up that width and keeps its scrollbar beside the drawer. */
    .file-list-area.drawer-open :global(.library-virtual-table-root) {
      margin-right: var(--drawer-w);
    }
  }

  @media (max-width: 760px) {
    .library-filter-row {
      align-items: stretch;
    }
    .filter-search-wrap {
      max-width: none;
      width: 100%;
    }
    .filter-type {
      flex: 1 1 130px;
      max-width: none;
    }
    /* The page scrolls to the list, which otherwise had no height left. */
    .shared-layout { flex-shrink: 0; min-height: max(240px, 70vh); }
    .inline-stats { display: none; }
    /* No room for the sidebar beside the table: it slides out over it from
       the header's Shared Folders button. */
    .sidebar-divider { display: none; }
    .sidebar {
      position: absolute;
      inset: 0 auto 0 0;
      z-index: 1050;
      width: min(85vw, 320px);
      box-shadow: 4px 0 18px rgba(0, 0, 0, 0.18);
      visibility: hidden;
      transform: translateX(-100%);
      transition: transform var(--transition-normal) ease, visibility 0s linear var(--transition-normal);
    }
    .sidebar.panel-open {
      visibility: visible;
      transform: none;
      transition: transform var(--transition-normal) ease;
    }
    .sidebar-backdrop {
      position: absolute;
      inset: 0;
      z-index: 1049;
      background: var(--overlay-bg);
    }
    .shared-layout { --drawer-w: min(100vw, 480px); }
    .modal-body { padding: 12px; }
    .modal-footer,
    .modal-header { padding-left: 12px; padding-right: 12px; }
  }
</style>
