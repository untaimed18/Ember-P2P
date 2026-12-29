<script lang="ts">
  import SearchBar from '$lib/components/SearchBar.svelte';
  import { searchFiles, searchWatchdogSecs, cancelSearch, searchMore, findNotes, publishNote, hasPublishedNote, removePublishedNote, markSpam, markNotSpam, undoMarkSpam, type PriorSpamVerdict, explainSpamResult, getDownloadHistory, getSearchFirstSeen, removeDownloadHistoryEntry, formatEd2kLink, formatEd2kLinks, SEARCH_METHODS, type SearchMethod, type RelatedPlan } from '$lib/api/search';
  import {
    pendingRelatedSearch,
    relationKindLabel,
    startRelatedSearch,
    RELATED_SEARCH_METHOD,
  } from '$lib/relatedSearch';
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import SpamDataDialog from '$lib/components/SpamDataDialog.svelte';
  import OwnNotesDialog from '$lib/components/OwnNotesDialog.svelte';
  import { getSettings } from '$lib/api/settings';
  import { libraryHasHashes, libraryHashesAmong } from '$lib/api/sharing';
  import { isUploadCounterPhase } from '$lib/sharedFileStats';
  import { getEmberDiagnostics } from '$lib/api/ember';
  import { setTransfersCategory, startDownload } from '$lib/api/transfers';
  import { setLocalCategory, transfers } from '$lib/stores/transfers';
  import { BUILTIN_DOWNLOAD_CATEGORIES, downloadCategoryLabel } from '$lib/downloadCategories';
  import { revealDownloadRequested } from '$lib/stores/transfersView';
  import { goto } from '$app/navigation';
  import type { Transfer } from '$lib/types';
  import { appSettings } from '$lib/stores/settings';
  import { openTransfersAfterDownload } from '$lib/openTransfers';
  import {
    MAX_SEARCH_TABS,
    activeSearchTabId,
    appendSearchResults,
    armSearchCompletionFallback,
    clearPendingSearchResults,
    clearSearchTimeoutForRequest,
    closeSearchTab,
    flushPendingSearchResults,
    forgetSettledRequest,
    newSearchNonce,
    oneResultPerHash,
    rivalSizes,
    openSearchTab,
    patchSearchTabByRequestId,
    patchSpamFlagByHash,
    rescoreTabAfterSpamMark,
    rescoreTabsAfterSpamUnmark,
    continuedSearchRequests,
    stoppingSearchRequests,
    SEARCH_PREFS_KEY,
    searchInvokeSettled,
    searchPageView,
    searchRowPatchEpoch,
    searchTabs,
    searchTimeouts,
    setActiveSearchTab,
    spamFilterEpoch,
    stripDisplayControls,
    type RelatedSearchInfo,
    type SearchTab,
  } from '$lib/stores/search';
  import {
    MAX_MIN_SOURCES,
    MAX_SEARCH_QUERY_LEN,
    clampFilterBytes,
    clampMinSources,
    clampQueryBytes,
    extensionOnlyQueryToken,
    isServerDirectiveQuery,
    queryHasNetworkKeyword,
    sizeRangeInverted,
  } from '$lib/searchQuery';
  import { holdRowOrder, rowRanks } from '$lib/searchRowOrder';
  import { networkStats, relatedSearchSupported, serverStatus } from '$lib/stores/network';
  import { onDestroy, onMount, tick, untrack } from 'svelte';
  import { get } from 'svelte/store';
  import { listen } from '@tauri-apps/api/event';
  import type { SearchResult, SpamExplanation } from '$lib/types';
  import { fitColumns, moveColumnEdge, readColumnWidths, type ColumnWidths, type SizableColumn } from '$lib/columnWidths';
  import { formatNumber, formatDecimal, formatSize, formatLiveSpeed, copyToClipboard, sizeUnitLabel, compareFileNames, formatRelativeTime, formatDateWithYear } from '$lib/utils';
  import { EMBER_DIAG_FAILURE_THRESHOLD, EMBER_JOIN_TIMEOUT_MS } from '$lib/emberJoin';
  import { setToastMessage, toastsFor } from '$lib/stores/toast';
  const { addActionToast, addToast } = toastsFor('search');
  /** For what a download started from here says, which is Transfers' too. */
  const { addToast: addDownloadToast } = toastsFor('search', 'downloads');
  import { inertBackground, menuKeydown, swallowKeyboardContextMenu, trapTabKey } from '$lib/a11y';
  import { ctxMenuPosition, ctxSubmenuPlacement } from '$lib/actions/ctxMenu';
  import { hoverSubmenus } from '$lib/hoverSubmenus';
  import { passiveScroll } from '$lib/actions/passiveScroll';
  import { adoptRowHeight, computeRowWindow } from '$lib/rowWindow';
  import { openWebService } from '$lib/api/settings';
  import { serviceAvailableFor } from '$lib/webServices';
  import IconX from '$lib/components/IconX.svelte';
  import DialogIcon from '$lib/components/DialogIcon.svelte';
  import DialogCardTitle from '$lib/components/DialogCardTitle.svelte';
  import FileTypeIcon from '$lib/components/FileTypeIcon.svelte';
  import { extensionFromPath, fileTypeKey, plausibleExtension } from '$lib/fileTypes';
  import { splitHighlights } from '$lib/highlight';
  import { foldForSearch } from '$lib/dockSearch';
  import { getLocale } from '$lib/paraglide/runtime';
  import { fade, scale, slide } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import * as m from '$lib/paraglide/messages';
  import { addedManyText, addedText, alreadyQueuedText } from '$lib/alreadyQueued';
  import { libraryCommentStays } from '$lib/api/comments';
  import {
    translateError,
    degradedReasonText,
    spamReasonTexts,
    spamProfileText,
    transferFailureReasonText,
  } from '$lib/i18n';
  import { plural } from '$lib/plural';
  import { ratingName } from '$lib/ratings';
  import { isShortcutLetter } from '$lib/shortcutKey';

  let searchMethod = $state<SearchMethod>('global');
  /** The method last picked in the dropdown. Selecting a tab shows its own
   *  method there, but a related tab's is not one the user chose — it always
   *  runs on the server — so selecting one puts this back instead. */
  let chosenSearchMethod = $state<SearchMethod>('global');
  let searchFileType: string = $state('');

  let barQuery = $state('');

  let activeTab = $derived.by(() => {
    const id = $activeSearchTabId;
    if (!id) return null;
    return $searchTabs.find((t) => t.id === id) ?? null;
  });

  let searchResultsList = $derived(activeTab?.results ?? []);

  // Every consumer below — the filter + sort, the checked-key reconcile, the
  // download-history prefetch — walks the whole accumulated result set, and
  // the store hands us a new snapshot on every animation-frame flush while a
  // search streams. Throttle the list they read to ~2.5x/sec: leading edge
  // plus one coalesced trailing sync, the same shape `downloadsByHash` uses
  // for the transfers store further down. The trailing timer is what
  // guarantees the last batch of a finished search always lands, so the table
  // never settles on a stale count.
  const RESULTS_SYNC_MIN_INTERVAL_MS = 400;
  // `$state.raw`, not `$state`: this array is only ever replaced wholesale by
  // `syncVisibleResults`, never mutated, and at up to `MAX_TAB_RESULTS` rows a
  // deep proxy would register a dependency per field read in `filterPass` —
  // working against the throttle this snapshot exists to feed.
  let visibleResults = $state.raw<SearchResult[]>([]);
  let resultsSyncedAt = 0;
  let resultsSyncTimer: ReturnType<typeof setTimeout> | null = null;
  let syncedTabId: string | null = null;
  let syncedLength = 0;
  let syncedPatchEpoch = 0;
  /** Whether the rows shown were a search's earlier ones: a list that takes
   *  their place can be longer, and is not one more batch to wait for. */
  let syncedEarlier = false;

  function syncVisibleResults(list: SearchResult[], tabId: string | null) {
    if (resultsSyncTimer !== null) {
      clearTimeout(resultsSyncTimer);
      resultsSyncTimer = null;
    }
    syncedTabId = tabId;
    syncedLength = list.length;
    syncedPatchEpoch = get(searchRowPatchEpoch);
    const earlier = !!untrack(() => activeTab)?.earlier;
    // Another list altogether: there is no order of it to hold on to.
    if (syncedEarlier && !earlier) {
      heldOrder = null;
      lastSort = null;
    }
    syncedEarlier = earlier;
    resultsSyncedAt = Date.now();
    visibleResults = list;
  }

  $effect(() => {
    const list = searchResultsList;
    const tabId = $activeSearchTabId;
    const patchEpoch = $searchRowPatchEpoch;
    const elapsed = Date.now() - resultsSyncedAt;
    // Bypass the throttle on: tab switch; a shorter list (Clear / close / cap
    // eviction); an in-place row edit; the 400ms interval; and the first 0→N
    // fill. Empty states read this snapshot, so delaying the first hits until
    // after search-complete flashes "No results" on a fast Ember complete.
    //
    // The row-edit case is the user's own mark spam / mark not spam and the
    // re-score behind it. Those keep the row count identical, so without the
    // epoch they fell through to the trailing timer and the row the user just
    // marked stayed on screen for up to the full interval.
    if (
      tabId !== syncedTabId ||
      list.length < syncedLength ||
      patchEpoch !== syncedPatchEpoch ||
      (syncedEarlier && !activeTab?.earlier) ||
      elapsed >= RESULTS_SYNC_MIN_INTERVAL_MS ||
      (syncedLength === 0 && list.length > 0)
    ) {
      syncVisibleResults(list, tabId);
    } else if (resultsSyncTimer === null) {
      resultsSyncTimer = setTimeout(() => {
        resultsSyncTimer = null;
        if (destroyed) return;
        syncVisibleResults(searchResultsList, syncedTabId);
      }, RESULTS_SYNC_MIN_INTERVAL_MS - elapsed);
    }
  });

  /**
   * What the polite live region says about the active tab's search: that it
   * started, how many results it has found — at most every
   * `SEARCH_ANNOUNCE_INTERVAL_MS` while they stream, which is still far more
   * often than anyone wants a count read out — and how it ended.
   *
   * Switching to a tab announces nothing: that is the user's own action, and
   * the tab strip already reads its count. A tab is announced as started only
   * within `SEARCH_ANNOUNCE_START_MS` of its search starting, which is when a
   * new search selects it.
   */
  let searchAnnouncement = $state('');
  const SEARCH_ANNOUNCE_INTERVAL_MS = 5_000;
  const SEARCH_ANNOUNCE_START_MS = 2_000;
  let announceSeq = 0;
  let announcedTabId: string | null = null;
  let announcedSearching = false;
  let announcedAt = 0;
  let announcedCount = 0;

  function announceSearch(text: string) {
    // Emptied first so the same words twice in a row are read out twice.
    const seq = ++announceSeq;
    searchAnnouncement = '';
    void tick().then(() => {
      if (seq === announceSeq && !destroyed) searchAnnouncement = text;
    });
  }

  let announceTabId = $derived(activeTab?.id ?? null);
  let announceSearching = $derived(activeTab?.isSearching ?? false);

  $effect(() => {
    const tabId = announceTabId;
    const searching = announceSearching;
    const count = visibleResults.length;
    untrack(() => {
      const now = Date.now();
      if (tabId !== announcedTabId) {
        const started = searching && now - (activeTab?.startedAt ?? 0) < SEARCH_ANNOUNCE_START_MS;
        announcedTabId = tabId;
        announcedSearching = searching;
        announcedAt = now;
        announcedCount = count;
        if (started) announceSearch(m.search_searching_indicator());
        return;
      }
      if (searching && !announcedSearching) {
        announcedSearching = true;
        announcedAt = now;
        announcedCount = count;
        announceSearch(m.search_searching_indicator());
        return;
      }
      if (!searching && announcedSearching) {
        announcedSearching = false;
        const tab = activeTab;
        if (tab?.error) {
          announceSearch(m.search_failed_with({ error: tab.error }));
          return;
        }
        if (tab?.interruption || tab?.earlier) {
          announceSearch([
            tab.interruption && m.search_interrupted({ reason: tab.interruption }),
            tab.earlier && m.search_earlier_kept(),
          ].filter(Boolean).join('. '));
          return;
        }
        const found = tab?.results.length ?? 0;
        // The throttled snapshot may still lack the last batch; the count
        // shown on screen is read from it.
        if (tab && visibleResults !== tab.results) syncVisibleResults(tab.results, tab.id);
        const shown = filteredResults.length;
        const complete = plural(found, {
          one: () => m.search_announce_complete_one({ count: formatNumber(found) }),
          oneShowsCount: true,
          other: () => m.search_announce_complete_other({ count: formatNumber(found) }),
        });
        announceSearch(
          shown < found
            ? `${complete}. ${plural(shown, {
                one: () => m.search_showing_filtered_one({ count: formatNumber(shown), total: formatNumber(found) }),
                oneShowsCount: true,
                other: () => m.search_showing_filtered_other({ count: formatNumber(shown), total: formatNumber(found) }),
              })}`
            : complete,
        );
        return;
      }
      if (searching && count !== announcedCount && now - announcedAt >= SEARCH_ANNOUNCE_INTERVAL_MS) {
        announcedAt = now;
        announcedCount = count;
        announceSearch(plural(count, {
          one: () => m.search_results_so_far_one({ count: formatNumber(count) }),
          oneShowsCount: true,
          other: () => m.search_results_so_far({ count: formatNumber(count) }),
        }));
      }
    });
  });

  let downloadHistoryMap = $state<Record<string, string>>({});
  let historyFetchedHashes = new Set<string>();
  let historyPendingHashes = new Set<string>();
  let historyFetchTimer: ReturnType<typeof setTimeout> | null = null;
  // Per-hash latest generation for optimistic mark/unmark so out-of-order IPC
  // completions cannot desync the UI from the latest user action. Generations
  // come from one counter for every hash, so a number is never reused: a hash
  // evicted below and marked again cannot be handed a generation an older
  // request still holds.
  const spamToggleGen = new Map<string, number>();
  let spamGenSeq = 0;
  /** Ceiling on that table. Nothing pruned it — a hash entered on the first
   *  mark and stayed for the session — so it gets the same bound as
   *  `SPAM_CACHE_MAX` below. An evicted hash was not marked since its
   *  eviction (a mark re-inserts it), which `spamMarkStillCurrent` relies on. */
  const SPAM_TOGGLE_MAX = 500;

  /** Where each bulk mark still running, or still offering its Undo, began.
   *  Entries claimed since then are kept past the ceiling: evicting one would
   *  forget that a row was changed by hand, and the batch would override it. */
  const spamGenProtected = new Set<{ from: number }>();

  /** Claim the next generation for a hash, evicting the least-recently-marked
   *  hashes once the table is over budget. */
  function nextSpamToggleGen(hash: string): number {
    const gen = ++spamGenSeq;
    // Re-inserted rather than overwritten so the hash moves to the back of the
    // insertion order eviction reads from, which keeps the entry a request is
    // waiting on out of reach of it. Insertion order is generation order.
    spamToggleGen.delete(hash);
    spamToggleGen.set(hash, gen);
    let floor = Infinity;
    for (const p of spamGenProtected) floor = Math.min(floor, p.from);
    while (spamToggleGen.size > SPAM_TOGGLE_MAX) {
      const oldest = spamToggleGen.entries().next().value;
      if (oldest === undefined || oldest[1] > floor) break;
      spamToggleGen.delete(oldest[0]);
    }
    return gen;
  }
  // Per-hash "last applied generation". `getDownloadHistory` IPC
  // round-trips can resolve out of order (cold DB vs warm cache),
  // and the previous merge happily let an older batch overwrite a
  // fresher per-hash status. Tracking the dispatch generation per
  // hash lets us skip the merge for any hash whose newer entry has
  // already landed — without throwing away unrelated hashes the
  // older batch fetched (which would happen with a single global
  // "latest" counter when batches query disjoint hash sets).
  let historyFetchGen = 0;
  const historyHashGen = new Map<string, number>();
  const HISTORY_BATCH_LIMIT = 5_000;
  /** Ceiling on the per-hash history bookkeeping. `pruneHistoryToVisible`
   *  already drops hashes no open tab references, but it only runs on tab
   *  close / clear results, and the search store now evicts low-availability
   *  rows from a full tab — so a hash can leave the visible set with nothing
   *  watching. Same shape as `SPAM_CACHE_MAX` below: object keys and Set/Map
   *  entries keep insertion order, so dropping from the front evicts the
   *  least-recently-added hash. Sits above what one tab can hold so ordinary
   *  browsing never evicts a hash that is still on screen (which would just
   *  make `queueHistoryFetch` re-request it). */
  const HISTORY_CACHE_MAX = 20_000;

  function trimHistoryHashSets() {
    while (historyFetchedHashes.size > HISTORY_CACHE_MAX) {
      const oldest = historyFetchedHashes.values().next().value;
      if (oldest === undefined) break;
      historyFetchedHashes.delete(oldest);
    }
    while (historyHashGen.size > HISTORY_CACHE_MAX) {
      const oldest = historyHashGen.keys().next().value;
      if (oldest === undefined) break;
      historyHashGen.delete(oldest);
    }
  }

  /** Only ever called from the debounced flush below, never from inside an
   *  effect: `Object.keys` on a `$state` proxy registers a dependency on the
   *  key set, so trimming from a tracked context would schedule the very
   *  effect that refills the map. `historyFetchedHashes` / `historyHashGen`
   *  are plain collections and safe to trim anywhere, hence the split. */
  function trimHistoryCaches() {
    const keys = Object.keys(downloadHistoryMap);
    for (let i = 0; i < keys.length - HISTORY_CACHE_MAX; i++) {
      delete downloadHistoryMap[keys[i]];
    }
    trimHistoryHashSets();
  }
  /** Consecutive failed flushes, bounding the retry loop below. */
  let historyFetchFailures = 0;
  const HISTORY_MAX_RETRIES = 3;

  async function flushHistoryFetch() {
    historyFetchTimer = null;
    if (historyPendingHashes.size === 0) return;
    const batch = [...historyPendingHashes].slice(0, HISTORY_BATCH_LIMIT);
    const remaining = historyPendingHashes.size > HISTORY_BATCH_LIMIT;
    for (const h of batch) historyPendingHashes.delete(h);
    const myGen = ++historyFetchGen;
    for (const h of batch) historyHashGen.set(h, myGen);
    try {
      const result = await getDownloadHistory(batch);
      if (destroyed) return;
      // Per-hash freshness check: only apply keys for which our gen
      // is still the most recent dispatch. Written key-by-key rather than
      // spread into a replacement object: `downloadHistoryMap` is `$state`,
      // so a keyed write is already reactive, and the spread copied every
      // hash ever seen on every batch.
      let applied = 0;
      for (const [h, status] of Object.entries(result)) {
        if (historyHashGen.get(h) === myGen) {
          downloadHistoryMap[h] = status;
          applied++;
        }
      }
      if (applied > 0) trimHistoryCaches();
      historyFetchFailures = 0;
    } catch (e) {
      console.error('Failed to fetch download history:', e);
      // Failed batch — forget the "already fetched" mark so they retry next cycle.
      for (const h of batch) {
        historyFetchedHashes.delete(h);
        // Clear our gen claim too so a future batch can re-attempt
        // without the stale-gen filter rejecting its results.
        if (historyHashGen.get(h) === myGen) historyHashGen.delete(h);
      }
      // Nothing else re-queues these: `queueHistoryFetch` only runs when the
      // result list or transfer state changes, so after a finished search the
      // badges would stay blank for good. Bounded so a persistently failing
      // history DB can't turn this into a hot poll.
      if (++historyFetchFailures <= HISTORY_MAX_RETRIES) {
        for (const h of batch) historyPendingHashes.add(h);
      }
    } finally {
      if (!destroyed && !historyFetchTimer && (remaining || historyPendingHashes.size > 0)) {
        historyFetchTimer = setTimeout(flushHistoryFetch, remaining ? 0 : 1_000);
      }
    }
  }

  function queueHistoryFetch(hashes: string[]) {
    let added = false;
    for (const h of hashes) {
      if (!h || historyFetchedHashes.has(h)) continue;
      historyFetchedHashes.add(h);
      historyPendingHashes.add(h);
      added = true;
    }
    if (!added) return;
    trimHistoryHashSets();
    // Coalesce high-frequency streaming updates into a single batched fetch.
    if (historyFetchTimer) return;
    historyFetchTimer = setTimeout(flushHistoryFetch, 250);
  }

  $effect(() => {
    // Touch the list length so the effect re-runs as streaming batches arrive,
    // but do the diffing inside queueHistoryFetch to avoid re-sending known
    // hashes. The actual invoke is debounced. Reads the throttled list so a
    // fast stream can't drive this whole-list pass at flush rate.
    const hashes = visibleResults.map(r => r.file.hash);
    if (hashes.length > 0) queueHistoryFetch(hashes);
  });

  // ---- "First seen" dates (`get_search_first_seen`) ----
  // Asked for the rows on screen, like the history badges above: every path a
  // result arrives by passes through here. A date never changes once known, so
  // a hash is asked for once and kept, up to the same cap as the history.
  let firstSeenMap = $state<Record<string, number>>({});
  /** Bumped when dates land, so a sort by First seen re-runs (`sortPass`). */
  let firstSeenVersion = $state(0);
  const firstSeenAsked = new Set<string>();
  const firstSeenPending = new Set<string>();
  let firstSeenTimer: ReturnType<typeof setTimeout> | null = null;
  let firstSeenFailures = 0;
  /** Wall clock for the relative dates, a minute at a time. */
  let firstSeenNow = $state(Math.floor(Date.now() / 1000));
  $effect(() => {
    const tick = setInterval(() => { firstSeenNow = Math.floor(Date.now() / 1000); }, 60_000);
    return () => clearInterval(tick);
  });

  function firstSeenOf(result: SearchResult): number {
    return result.file.hash ? (firstSeenMap[result.file.hash.toLowerCase()] ?? 0) : 0;
  }

  async function flushFirstSeen() {
    firstSeenTimer = null;
    if (firstSeenPending.size === 0) return;
    const batch = [...firstSeenPending].slice(0, HISTORY_BATCH_LIMIT);
    const remaining = firstSeenPending.size > HISTORY_BATCH_LIMIT;
    for (const h of batch) firstSeenPending.delete(h);
    try {
      const result = await getSearchFirstSeen(batch);
      if (destroyed) return;
      let applied = 0;
      for (const [h, ts] of Object.entries(result)) {
        if (firstSeenMap[h] !== ts) {
          firstSeenMap[h] = ts;
          applied++;
        }
      }
      if (applied > 0) {
        const keys = Object.keys(firstSeenMap);
        for (let i = 0; i < keys.length - HISTORY_CACHE_MAX; i++) delete firstSeenMap[keys[i]];
        firstSeenVersion++;
      }
      firstSeenFailures = 0;
    } catch (e) {
      console.error('Failed to fetch first-seen dates:', e);
      for (const h of batch) firstSeenAsked.delete(h);
      if (++firstSeenFailures <= HISTORY_MAX_RETRIES) {
        for (const h of batch) firstSeenPending.add(h);
      }
    } finally {
      if (!destroyed && !firstSeenTimer && (remaining || firstSeenPending.size > 0)) {
        firstSeenTimer = setTimeout(flushFirstSeen, remaining ? 0 : 1_000);
      }
    }
  }

  function queueFirstSeen(hashes: string[]) {
    let added = false;
    for (const raw of hashes) {
      const h = raw?.toLowerCase();
      if (!h || firstSeenAsked.has(h)) continue;
      firstSeenAsked.add(h);
      firstSeenPending.add(h);
      added = true;
    }
    if (!added) return;
    while (firstSeenAsked.size > HISTORY_CACHE_MAX) {
      const oldest = firstSeenAsked.values().next().value;
      if (oldest === undefined) break;
      firstSeenAsked.delete(oldest);
    }
    if (firstSeenTimer) return;
    firstSeenTimer = setTimeout(flushFirstSeen, 250);
  }

  // Turning search history off clears the stored dates, and turning it back on
  // lets new ones be recorded, so what this page holds is stale either way:
  // start over and ask again for the rows on screen.
  let firstSeenHistoryOn: boolean | undefined;
  $effect(() => {
    const on = $appSettings?.save_search_history ?? true;
    if (firstSeenHistoryOn !== undefined && on !== firstSeenHistoryOn) {
      untrack(() => {
        for (const h of Object.keys(firstSeenMap)) delete firstSeenMap[h];
        firstSeenAsked.clear();
        firstSeenPending.clear();
        firstSeenVersion++;
        if (columnVis.first_seen || sortField === 'first_seen') {
          queueFirstSeen(visibleResults.map(r => r.file.hash));
        }
      });
    }
    firstSeenHistoryOn = on;
  });

  $effect(() => {
    if (!columnVis.first_seen && sortField !== 'first_seen') return;
    const hashes = visibleResults.map(r => r.file.hash);
    if (hashes.length > 0) queueFirstSeen(hashes);
  });

  // Force a re-fetch of the cached download-history status for a hash. Without
  // this, `queueHistoryFetch` permanently skips any hash already in
  // `historyFetchedHashes`, so a download that finishes (or a history entry
  // that's removed) never updated the row badge until a full page reload.
  function invalidateHistory(hash: string) {
    if (!hash) return;
    historyFetchedHashes.delete(hash);
    historyHashGen.delete(hash);
  }

  // React to downloads finishing or being cancelled while results are on
  // screen: drop the stale "already fetched" mark for the file and re-queue,
  // so its completed/cancelled badge appears without a reload. A
  // `completedHandled` guard keeps this from re-firing on every transfers-store
  // tick for hashes that stay terminal in the list.
  // Bounded by the transfer list: a hash leaves it once it has left the list
  // and its departure has been handled. Evicting the oldest at a fixed cap
  // instead re-handled every terminal hash on every tick once more than the
  // cap sat in the list, each evicting the next.
  const completedHandled = new Set<string>();
  const seenDownloadHashes = new Set<string>();
  const HISTORY_SETTLE_RECHECK_MS = 5000;
  $effect(() => {
    const list = $transfers;
    if (destroyed) return;
    const present = new Set<string>();
    for (const t of list) {
      if (t.direction !== 'download' || !t.file_hash) continue;
      present.add(t.file_hash);
      seenDownloadHashes.add(t.file_hash);
      // Non-terminal download for this hash means a retry is in flight —
      // allow a later completed/failed to refresh history again (SF10).
      if (t.status !== 'completed' && t.status !== 'failed') {
        completedHandled.delete(t.file_hash);
        continue;
      }
      if (completedHandled.has(t.file_hash)) continue;
      completedHandled.add(t.file_hash);
      invalidateHistory(t.file_hash);
      queueHistoryFetch([t.file_hash]);
    }
    // Hash left the transfer list (cancel/remove) — refresh history badge.
    for (const hash of [...seenDownloadHashes]) {
      if (present.has(hash)) continue;
      seenDownloadHashes.delete(hash);
      if (completedHandled.has(hash)) continue;
      invalidateHistory(hash);
      queueHistoryFetch([hash]);
      // A cancel drops the row before the backend has written its history
      // entry, which waits on the teardown; asked only now, the badge would
      // stay blank until the page remounted.
      safeTimeout(() => {
        invalidateHistory(hash);
        queueHistoryFetch([hash]);
      }, HISTORY_SETTLE_RECHECK_MS);
    }
    for (const hash of completedHandled) {
      if (!present.has(hash)) completedHandled.delete(hash);
    }
  });

  // Destructive-action confirmation state. Shared by "Clear Results" and
  // "Close Tab". Skip confirmation for empty / non-destructive cases.
  type ConfirmAction =
    | { kind: 'clear-results'; tabId: string }
    | { kind: 'close-tab'; tab: SearchTab }
    | { kind: 'close-all-tabs'; ids: string[] }
    | { kind: 'copy-all-links'; results: SearchResult[] }
    /** Listed with another size as likely to be right. The rows as they were
     *  asked about: what is ticked can change while the question is up. */
    | { kind: 'download-size'; rows: SearchResult[]; checked: boolean; owned: boolean; category?: string };
  // Raw: only ever replaced, and a copy-all holds thousands of rows.
  let pendingConfirm: ConfirmAction | null = $state.raw(null);
  /** What the dialog asks, kept past the answer so its buttons do not change
   *  while it fades out. */
  let confirmKind = $state<ConfirmAction['kind']>('clear-results');
  let confirmOpen = $state(false);
  let confirmTitle = $state('');
  let confirmMessage = $state('');

  // Shown when the user tries to search with no usable network connected.
  let networkAlertOpen = $state(false);
  // Which method the refused search would have run on, which is not always the
  // one in the dropdown: a related search always runs on the server, so the
  // dialog has to ask for a server rather than explain a method that search
  // was never going to use.
  let networkAlertMethod = $state<SearchMethod>('global');

  function searchNetworkHint(method: SearchMethod): string {
    if (method === 'kad') return m.search_network_need_kad_hint();
    if (method === 'server') return m.search_network_need_server_hint();
    if (method === 'ember') {
      if (emberContacts === 0 && !emberJoinTimedOut) {
        return m.search_network_ember_joining_hint();
      }
      return m.search_network_need_ember_hint();
    }
    // Global with neither eMule net up: Ember may still be usable.
    if (!kadUpLive && !serverUpLive) {
      return emberContacts === 0 && !emberJoinTimedOut
        ? m.search_network_ember_joining_hint()
        : m.search_network_global_ember_only_hint();
    }
    return m.search_network_disconnected_hint();
  }

  function searchNetworkAlertMessage(method: SearchMethod): string {
    if (method === 'kad') return m.search_no_network_kad_message();
    if (method === 'server') return m.search_no_network_server_message();
    if (method === 'ember') return m.search_no_network_ember_message();
    return m.search_no_network_message();
  }

  // Live network readiness used by hints (must stay reactive).
  let kadUpLive = $derived($networkStats.status === 'connected');
  let serverUpLive = $derived($serverStatus === 'connected');
  /**
   * eMule's `CanSearchRelatedFiles()`: a connected server that advertises
   * `SRV_TCPFLG_RELATEDSEARCH`. It greys "Search Related Files" out otherwise,
   * because the co-share request has nowhere to go, and so do we.
   *
   * A capability we haven't been able to read yet counts as allowed — see
   * `relatedSearchSupported`.
   */
  let relatedSearchReady = $derived(serverUpLive && $relatedSearchSupported !== false);

  let selectedResultKey = $state<string | null>(null);
  let checkedKeys = $state(new Set<string>());
  let lastCheckedKey = $state<string | null>(null);
  let bulkDownloadPending = $state(false);
  let bulkDownloadMessage = $state('');
  // Track failure flag separately so the CSS class doesn't depend on
  // substring matching against the (now localized) status text.
  let bulkDownloadHasFailures = $state(false);
  /** Only the newest bulk message's timer clears it. */
  let bulkMessageToken = 0;
  let checkedCount = $derived(checkedKeys.size);
  /** What the ticked results weigh, shown beside the count before a bulk
   *  download. Over the throttled list, like every other whole-list pass. */
  let checkedTotalSize = $derived.by(() => {
    if (checkedKeys.size === 0) return 0;
    let bytes = 0;
    for (const result of visibleResults) {
      if (checkedKeys.has(resultKey(result))) bytes += result.file.size;
    }
    return bytes;
  });
  let spamExplainCache = $state<Record<string, SpamExplanation>>({});
  const SPAM_CACHE_MAX = 500;
  function setSpamCache(key: string, val: SpamExplanation) {
    const keys = Object.keys(spamExplainCache);
    if (keys.length >= SPAM_CACHE_MAX) {
      for (const k of keys.slice(0, keys.length - SPAM_CACHE_MAX + 1)) {
        delete spamExplainCache[k];
      }
    }
    spamExplainCache[key] = val;
  }
  const visibleByKey = $derived(new Map(visibleResults.map((r) => [resultKey(r), r] as const)));
  let selectedResult = $derived.by(() => {
    if (!selectedResultKey) return null;
    return visibleByKey.get(selectedResultKey) ?? null;
  });
  let notes: SearchResult[] = $state([]);
  let loadingNotes = $state(false);
  let noteRating = $state(0);
  let noteComment = $state('');
  let publishMessage = $state('');
  let publishSuccess = $state(true);
  let spamExplainLoading = $state(false);
  let spamExplainError: string | null = $state(null);
  let notesError: string | null = $state(null);
  let spamExplainPending = $state<Record<string, boolean>>({});
  let spamExplainErrors = $state<Record<string, string>>({});
  let spamTooltipKey = $state<string | null>(null);

  $effect(() => {
    void $spamFilterEpoch;
    untrack(() => {
      spamExplainCache = {};
      spamExplainPending = {};
      spamExplainErrors = {};
      spamExplainError = null;
    });
  });
  const FILE_TYPES = [
    { value: '', get label() { return m.search_filetype_any(); } },
    { value: 'Audio', get label() { return m.library_type_audio(); } },
    { value: 'Video', get label() { return m.library_type_video(); } },
    { value: 'Image', get label() { return m.library_type_image(); } },
    { value: 'Pro', get label() { return m.search_filetype_program(); } },
    { value: 'Doc', get label() { return m.library_type_document(); } },
    { value: 'Arc', get label() { return m.library_type_archive(); } },
    { value: 'Iso', get label() { return m.search_filetype_cd_image(); } },
    { value: 'EmuleCollection', get label() { return m.search_filetype_collection(); } },
  ];

  const SIZE_UNITS = [
    { value: 1, label: sizeUnitLabel(0) },
    { value: 1024, label: sizeUnitLabel(1) },
    { value: 1024 * 1024, label: sizeUnitLabel(2) },
    { value: 1024 * 1024 * 1024, label: sizeUnitLabel(3) },
  ];

  let filterType = $state('');
  // The four numeric filters are bound to `<input type="number">`, which Svelte
  // coerces to `number` (or `null` when the box is empty) — declaring them as
  // strings made every `!== ''` test true for a cleared field and made them
  // fail to round-trip through `localStorage`.
  let filterMinSize = $state<number | null>(null);
  let filterMinUnit = $state(1024 * 1024);
  let filterMaxSize = $state<number | null>(null);
  let filterMaxUnit = $state(1024 * 1024 * 1024);
  let filterExtension = $state('');
  /** An extension typed as the whole query, held for the next typed search
   *  rather than put in the empty Extension box, which would also filter the
   *  tab on screen. Shown as a chip by the query box while it is held, and
   *  dropped by its ×, by typing in the Extension box, by picking a method or a
   *  tab, and by clearing the query box. */
  let stagedExtension = $state('');
  let filterMinSources = $state<number | null>(null);
  // Client-side "complete sources" minimum. Unlike Min Sources (sent to the
  // remote node as a FT_SOURCES constraint), there is no standard eD2k search
  // tag for complete-source counts, so this filters the results we already
  // received (the count arrives on each hit as `file.complete_sources`).
  let filterMinComplete = $state<number | null>(null);
  let hideSpam = $state<boolean>(true);
  /** The tab whose spam a Show spam button revealed. Not saved, and not the
   *  Hide spam preference, for the reason `clearFilters` leaves that alone: a
   *  look at one tab's junk is not a decision about every later search. */
  let spamRevealedTabId = $state<string | null>(null);
  let hidingSpam = $derived(
    hideSpam && !(spamRevealedTabId !== null && spamRevealedTabId === $activeSearchTabId),
  );
  function revealSpamInTab() {
    spamRevealedTabId = get(activeSearchTabId);
    refocusIfLost(() => resultsTableEl);
  }
  let hideOwned = $state<boolean>(false);

  /**
   * Whether a result is effectively "already in the library" with nothing
   * to fetch.
   *
   * Keyed on the addresses rather than on the origin alone, because a row can
   * carry a mixed origin like `KAD · Local` when a file we share is also found
   * on the network. Where such a row names peers, it is downloadable and this
   * returns false; where it names none — which is the ordinary shape of an
   * Ember hit, and common for KAD and server hits, since they report
   * availability without embedding IPs — starting a download would fetch a file
   * this library already holds.
   *
   * For how the row is drawn. `download()` asks the Library itself, by hash.
   */
  function isInLibraryOnly(r: SearchResult): boolean {
    if (!r.result_origin?.includes('Local')) return false;
    const net = (r.source_addresses ?? []).filter((a) => a && a !== 'local');
    return net.length === 0;
  }

  function displayName(result: SearchResult): string {
    return stripDisplayControls(result.clean_name).trim() || stripDisplayControls(result.file.name);
  }

  /** The names a file is also shared under, as they can be shown: none that
   *  reads the same as the row's own or as another. */
  function otherNames(result: SearchResult): string[] {
    if (!result.other_names?.length) return [];
    const names = new Set(result.other_names.map((name) => stripDisplayControls(name).trim()));
    names.delete('');
    names.delete(stripDisplayControls(result.file.name).trim());
    names.delete(displayName(result));
    return [...names];
  }

  /** Whether `name` is for another kind of file than the row's own name, a
   *  program among videos for one. */
  function isOtherKind(result: SearchResult, name: string): boolean {
    const own = resultTypeKey(result);
    const kind = fileTypeKey(extensionFromPath(name));
    return !!own && !!kind && own !== kind;
  }

  /** The row whose other names are open, and where. Fixed to the window and
   *  drawn outside the table, whose cells clip what does not fit. */
  let namesOpen = $state<{ key: string; style: string } | null>(null);
  let namesPopoverEl: HTMLDivElement | undefined = $state();
  let namesOpenResult = $derived.by(() => {
    const key = namesOpen?.key;
    return key ? (filteredResults.find((r) => resultKey(r) === key) ?? null) : null;
  });
  const NAMES_POPOVER_ROOM_PX = 260;

  function toggleOtherNames(result: SearchResult, anchor: HTMLElement) {
    const key = resultKey(result);
    if (namesOpen?.key === key) {
      namesOpen = null;
      return;
    }
    const rect = anchor.getBoundingClientRect();
    const right = Math.max(8, window.innerWidth - rect.right);
    const above = rect.bottom + NAMES_POPOVER_ROOM_PX > window.innerHeight && rect.top > window.innerHeight - rect.bottom;
    // From whichever side leaves it the more room.
    const across = rect.left < window.innerWidth / 2 ? `left: ${Math.max(8, rect.left)}px;` : `right: ${right}px;`;
    namesOpen = {
      key,
      style: above
        ? `${across} bottom: ${window.innerHeight - rect.top + 4}px; max-height: ${rect.top - 12}px;`
        : `${across} top: ${rect.bottom + 4}px; max-height: ${window.innerHeight - rect.bottom - 12}px;`,
    };
  }

  function resultTypeKey(result: SearchResult) {
    return fileTypeKey(result.file.extension || extensionFromPath(result.file.name ?? ''));
  }
  let selectedOriginalName = $derived(stripDisplayControls(selectedResult?.file.name));

  /**
   * What the Sources number on a row actually counted.
   *
   * The column holds one field for every network, but the networks do not
   * measure the same thing. eD2K servers and KAD report a swarm estimate they
   * were told; Ember counts the distinct publishers that signed a record for the
   * file, which is a handful even for something widely shared. Sorting puts them
   * in one order regardless, so a row's own number needs to say which it is.
   */
  function sourceCountHint(r: SearchResult): string | undefined {
    const origin = r.result_origin || '';
    if (!origin.includes('Ember')) return undefined;
    if (origin !== 'Ember') return m.search_sources_ember_mixed_hint();
    return plural(r.availability, {
      one: m.search_sources_ember_hint_one,
      few: () => m.search_sources_ember_hint_few({ count: formatNumber(r.availability) }),
      other: () => m.search_sources_ember_hint_other({ count: formatNumber(r.availability) }),
    });
  }
  let spamProfile = $derived(
    ($appSettings?.spam_filter_profile as 'relaxed' | 'balanced' | 'aggressive' | undefined)
      ?? 'balanced',
  );
  let showSpamHelp = $state(false);
  let spamDataOpen = $state(false);
  let ownNotesOpen = $state(false);
  /** Room the toolbar for ticked rows takes at the bottom of the page, which
   *  a row the arrow keys bring into view has to clear. */
  let bulkBarHeight = $state(0);
  let contextMenu: { x: number; y: number; result: SearchResult } | null = $state(null);
  let ctxWebSub = $state(false);
  let ctxCategorySub = $state(false);
  // Opens on hover and on click, as the Library's submenus do; see `hoverSubmenus`.
  const ctxSubs = hoverSubmenus<'web' | 'category'>(
    () => (ctxWebSub ? 'web' : ctxCategorySub ? 'category' : null),
    (which) => {
      ctxWebSub = which === 'web';
      ctxCategorySub = which === 'category';
    },
  );
  /** What a download from the menu can go into: the categories the Transfers
   *  Category menu offers, less None, which plain Download already is. */
  let downloadCategories = $derived([...BUILTIN_DOWNLOAD_CATEGORIES, ...($appSettings?.download_categories ?? [])]);
  let ctxCategoryToChecked = $derived.by(() => {
    const menu = contextMenu;
    return !!menu && categoryGoesToChecked(menu.result);
  });
  // Empty until settings load, so the submenu shows its "configure in
  // Settings" hint rather than a stale list.
  let webServices = $derived($appSettings?.web_services ?? []);

  /// eMule's right-click → Web services, for one search result.
  ///
  /// The backend reads the template from settings by index, substitutes, and
  /// collects the native confirmation — so there is deliberately no prompt
  /// here and no URL assembled in this renderer.
  async function openWebServiceFor(result: SearchResult, index: number) {
    closeContextMenu();
    try {
      await openWebService(index, result.file.hash, result.file.name, result.file.size);
    } catch (e: unknown) {
      addToast('error', translateError(e));
    }
  }
  let notesRequestId = $state(0);

  // Text filter (eMule-style: space-separated AND tokens, "-" prefix = NOT)
  type FilterColumn = 'name' | 'size' | 'type' | 'sources' | 'origin' | 'hash' | 'all';
  let filterColumn: FilterColumn = $state('all');
  let filterTextInput = $state('');
  let filterText = $state('');
  let filterDebounceTimer: ReturnType<typeof setTimeout> | null = null;
  let showAdvancedFilters = $state(false);

  const FILTER_COLUMNS: { value: FilterColumn; readonly label: string }[] = [
    { value: 'name', get label() { return m.search_col_name(); } },
    { value: 'type', get label() { return m.search_col_type(); } },
    { value: 'size', get label() { return m.search_col_size(); } },
    { value: 'sources', get label() { return m.search_col_sources(); } },
    { value: 'origin', get label() { return m.search_col_source(); } },
    { value: 'hash', get label() { return m.search_col_hash(); } },
    { value: 'all', get label() { return m.search_col_all_fields(); } },
  ];

  // Optional, user-toggleable media-metadata columns (eMule FT_MEDIA_*). Length
  // and bitrate are shown by default (the two classic eMule media columns); the
  // rest — plus the complete-source count — are available from the Columns menu.
  type MediaColumn = 'length' | 'bitrate' | 'codec' | 'artist' | 'album' | 'title' | 'complete' | 'first_seen';
  const MEDIA_COLUMNS: { key: MediaColumn; readonly label: string }[] = [
    { key: 'first_seen', get label() { return m.search_col_first_seen(); } },
    { key: 'length', get label() { return m.search_col_length(); } },
    { key: 'bitrate', get label() { return m.search_col_bitrate(); } },
    { key: 'codec', get label() { return m.search_col_codec(); } },
    { key: 'artist', get label() { return m.search_col_artist(); } },
    { key: 'album', get label() { return m.search_col_album(); } },
    { key: 'title', get label() { return m.search_col_title(); } },
    { key: 'complete', get label() { return m.search_col_complete_sources(); } },
  ];
  const DEFAULT_COLUMN_VIS: Record<MediaColumn, boolean> = {
    length: true, bitrate: true, codec: true,
    artist: false, album: false, title: false,
    // Shown by default. It was hidden, and the only way to reach it was the
    // Columns button above the table — right-clicking the header, which is
    // where eMule keeps its column picker and where users look first, fell
    // through to the webview's own menu. So the column read as missing
    // entirely, which is the one thing it cannot afford to be: it says
    // whether anyone in the swarm holds the whole file.
    complete: true,
    // When this install first met the file in any search (#133). New in 1.8.6,
    // so stored prefs lack it and pick up this default without a revision.
    first_seen: true,
  };
  // Bumped when a default above changes in a way that should reach users who
  // already have prefs stored. `columnVis` is persisted wholesale on every
  // change, so a stored `false` from the old default would otherwise outlive
  // it forever, and there is no way to tell it apart from a deliberate choice.
  const COLUMN_VIS_REV = 1;
  let columnVis = $state<Record<MediaColumn, boolean>>({ ...DEFAULT_COLUMN_VIS });
  let showColumnMenu = $state(false);
  let syntaxHelpEl = $state<HTMLDetailsElement | undefined>(undefined);

  /** Shift a panel that just opened so all of it is on the page. Each hangs
   *  from its button's right edge, and in a narrow window that button can be
   *  at the left, which put half the panel behind the sidebar. */
  function keepPanelInView(e: Event) {
    const details = e.currentTarget as HTMLDetailsElement;
    const panel = details.querySelector<HTMLElement>('.syntax-popover, .column-menu-panel');
    if (!details.open || !panel || panel.style.position === 'fixed') return;
    panel.style.translate = '';
    const rect = panel.getBoundingClientRect();
    const left = (details.closest('.search-page')?.getBoundingClientRect().left ?? 0) + 8;
    const over = rect.right - (window.innerWidth - 8);
    const shift = rect.left < left ? left - rect.left : over > 0 ? -Math.min(over, rect.left - left) : 0;
    if (shift !== 0) panel.style.translate = `${Math.round(shift)}px`;
  }
  let tableHelpEl = $state<HTMLDetailsElement | undefined>(undefined);

  type ColumnKey = 'name' | 'size' | 'type' | 'origin' | 'sources' | MediaColumn | 'history';
  type ResultColumn = SizableColumn & {
    key: ColumnKey;
    cls: string;
    readonly label: string;
    readonly hint?: string;
  };
  /** The columns between the tick box and the download button, as they stand
   *  in the table. `width` is each one's share beside the others once the user
   *  sizes any; until then the stylesheet's percentages hold.
   *
   *  The Sources header says what the number is, because the number is
   *  reliably lower than what the Transfers pane shows once the download
   *  starts, and that difference reads as a bug. A search carries whatever
   *  estimate the answering node happened to hold; starting the download asks
   *  every network for sources directly. eMule's search list is the same, and
   *  for the same reason. */
  const RESULT_COLUMNS: ResultColumn[] = [
    { key: 'name', cls: 'col-name', get label() { return m.search_col_name(); }, width: 420, minWidth: 110 },
    { key: 'size', cls: 'col-size', get label() { return m.search_col_size(); }, width: 100, minWidth: 72 },
    { key: 'type', cls: 'col-type', get label() { return m.search_col_type(); }, width: 90, minWidth: 48 },
    { key: 'origin', cls: 'col-origin', get label() { return m.search_col_source(); }, width: 120, minWidth: 64 },
    { key: 'sources', cls: 'col-sources', get label() { return m.search_col_sources(); }, get hint() { return m.search_col_sources_hint(); }, width: 70, minWidth: 48 },
    { key: 'complete', cls: 'col-complete', get label() { return m.search_col_complete_sources(); }, get hint() { return m.search_col_complete_sources_hint(); }, width: 70, minWidth: 48 },
    { key: 'first_seen', cls: 'col-first-seen', get label() { return m.search_col_first_seen(); }, get hint() { return m.search_col_first_seen_hint(); }, width: 100, minWidth: 56 },
    { key: 'length', cls: 'col-length', get label() { return m.search_col_length(); }, width: 80, minWidth: 48 },
    { key: 'bitrate', cls: 'col-bitrate', get label() { return m.search_col_bitrate(); }, width: 80, minWidth: 48 },
    { key: 'codec', cls: 'col-codec', get label() { return m.search_col_codec(); }, width: 70, minWidth: 48 },
    { key: 'artist', cls: 'col-artist', get label() { return m.search_col_artist(); }, width: 110, minWidth: 56 },
    { key: 'album', cls: 'col-album', get label() { return m.search_col_album(); }, width: 110, minWidth: 56 },
    { key: 'title', cls: 'col-title', get label() { return m.search_col_title(); }, width: 110, minWidth: 56 },
    { key: 'history', cls: 'col-history', get label() { return m.search_th_history(); }, width: 100, minWidth: 64 },
  ];
  let shownColumns = $derived(
    RESULT_COLUMNS.filter((c) => (c.key in columnVis ? columnVis[c.key as MediaColumn] : true)),
  );

  /** The tick box and download button columns, which stay as they are. */
  const CHECK_COLUMN_PX = 32;
  const ACTION_COLUMN_PX = 36;
  /** Widths the user set, or null while the table lays itself out. */
  let columnWidths = $state.raw<ColumnWidths | null>(null);
  /** The widths while an edge is being dragged. */
  let dragWidths = $state.raw<ColumnWidths | null>(null);
  let resizingColumn = $state<ColumnKey | null>(null);
  let resultsTableWidth = $state(0);
  let columnRoom = $derived(resultsTableWidth - CHECK_COLUMN_PX - ACTION_COLUMN_PX);
  let fittedWidths = $derived(
    dragWidths ?? (columnWidths && columnRoom > 0 ? fitColumns(shownColumns, columnWidths, columnRoom) : null),
  );

  /** Each shown column's width as it is on screen, whoever set it. */
  function measuredWidths(): ColumnWidths | null {
    const cells = resultsTableEl?.tHead?.rows.item(0)?.cells;
    if (!cells || cells.length !== shownColumns.length + 2) return null;
    return Object.fromEntries(shownColumns.map((c, i) => [c.key, cells[i + 1].getBoundingClientRect().width]));
  }

  /** Keep the widths a drag or a double-click ended on. Columns not shown keep
   *  what they had. */
  function keepWidths(widths: ColumnWidths) {
    columnWidths = { ...columnWidths, ...widths };
    // A row whose network labels had wrapped is one line high from now on.
    scheduleRowWindowUpdate();
  }

  let endColumnResize: (() => void) | null = null;

  function beginColumnResize(event: MouseEvent, index: number) {
    if (event.button !== 0) return;
    event.preventDefault();
    event.stopPropagation();
    endColumnResize?.();
    const start = measuredWidths();
    if (!start) return;
    const columns = shownColumns;
    const startX = event.clientX;
    const { cursor, userSelect } = document.body.style;
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    resizingColumn = columns[index].key;
    const onMove = (e: MouseEvent) => {
      dragWidths = moveColumnEdge(columns, start, index, e.clientX - startX);
    };
    const onUp = () => {
      const widths = dragWidths;
      endColumnResize?.();
      if (!widths) return;
      keepWidths(widths);
      // Let go over the header, the drag ends in a click on it, which sorted
      // the table. That click comes before any timer.
      const swallow = (e: MouseEvent) => e.stopPropagation();
      window.addEventListener('click', swallow, { capture: true, once: true });
      setTimeout(() => window.removeEventListener('click', swallow, { capture: true }));
    };
    endColumnResize = () => {
      document.body.style.cursor = cursor;
      document.body.style.userSelect = userSelect;
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
      endColumnResize = null;
      resizingColumn = null;
      dragWidths = null;
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    window.addEventListener('blur', onUp);
  }

  const RESIZE_STEP = 10;

  /** Left and Right move the edge that has focus. */
  function onResizeKeydown(event: KeyboardEvent, index: number) {
    // The header it is in would sort on these, and the rows answer to them.
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      event.stopPropagation();
      return;
    }
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return;
    event.preventDefault();
    event.stopPropagation();
    const start = measuredWidths();
    if (start) keepWidths(moveColumnEdge(shownColumns, start, index, event.key === 'ArrowRight' ? RESIZE_STEP : -RESIZE_STEP));
  }

  /** What a cell's contents take up, clipped or not. */
  function contentWidth(cell: HTMLElement): number {
    const style = getComputedStyle(cell);
    const padding = parseFloat(style.paddingLeft) + parseFloat(style.paddingRight);
    const line = cell.querySelector<HTMLElement>('.name-cell-wrap');
    if (line) {
      // Its parts are shrunk to fit, so each is asked for its own full width.
      const parts = [...line.children].filter((part): part is Element => part.getClientRects().length > 0);
      const gap = parseFloat(getComputedStyle(line).columnGap) || 0;
      return padding + parts.reduce((sum, part) => sum + Math.max(part.scrollWidth, part.getBoundingClientRect().width), 0)
        + gap * Math.max(0, parts.length - 1);
    }
    const range = document.createRange();
    range.selectNodeContents(cell.querySelector('.th-label') ?? cell);
    // The network labels run past the box that holds them.
    const chips = cell.querySelector('.origin-chips')?.scrollWidth ?? 0;
    return padding + Math.max(chips, range.getBoundingClientRect().width);
  }

  /** Double-clicking an edge fits the column to the widest of the rows drawn. */
  function fitColumnToContents(event: MouseEvent, index: number) {
    event.preventDefault();
    event.stopPropagation();
    const start = measuredWidths();
    if (!start || !resultsTableEl) return;
    const { key, minWidth } = shownColumns[index];
    let wanted = minWidth;
    for (const row of resultsTableEl.querySelectorAll<HTMLTableRowElement>('thead tr, tr.result-row')) {
      const cell = row.cells.item(index + 1);
      if (cell) wanted = Math.max(wanted, Math.ceil(contentWidth(cell)) + 2);
    }
    keepWidths(moveColumnEdge(shownColumns, start, index, wanted - start[key]));
  }

  function resetColumns() {
    columnWidths = null;
    columnVis = { ...DEFAULT_COLUMN_VIS };
    scheduleRowWindowUpdate();
  }

  function toggleColumn(key: MediaColumn) {
    // Reassign (rather than mutate in place) so the persistence $effect, which
    // tracks `columnVis` by reference, re-runs and saves the change.
    columnVis = { ...columnVis, [key]: !columnVis[key] };
  }

  /// Right-clicking the header opens the Columns menu, the way the transfers
  /// tables do it. Without this the header had no handler at all, so the
  /// webview answered with Back/Forward/Stop/Reload — and picking Reload there
  /// throws away the results the user was looking at.
  function openColumnMenuFromHeader(e: MouseEvent) {
    e.preventDefault();
    // At the pointer, not under the Columns button: that button scrolls away
    // with the results while the sticky header stays, so once scrolled the
    // menu opened above the viewport and only the dead keyboard showed it.
    const panelHeight = (MEDIA_COLUMNS.length + 1) * 32 + 16;
    columnMenuAt = {
      x: Math.max(8, Math.min(e.clientX, window.innerWidth - 200)),
      y: Math.max(8, Math.min(e.clientY, window.innerHeight - panelHeight - 8)),
    };
    showColumnMenu = true;
  }

  let columnMenuEl = $state<HTMLDetailsElement | undefined>(undefined);
  let columnMenuPanelEl = $state<HTMLDivElement | undefined>(undefined);
  let columnMenuAt = $state<{ x: number; y: number } | null>(null);
  $effect(() => {
    if (!showColumnMenu) columnMenuAt = null;
  });
  // The guess above only keeps the pointer's corner on screen; the panel's
  // real size depends on the locale's labels, so it is measured once drawn
  // and pulled back inside the window. Writes only when it moves, so the
  // second run finds nothing to do.
  $effect(() => {
    const at = columnMenuAt;
    const panel = columnMenuPanelEl;
    if (!at || !panel) return;
    const rect = panel.getBoundingClientRect();
    const x = Math.max(8, Math.min(at.x, window.innerWidth - rect.width - 8));
    const y = Math.max(8, Math.min(at.y, window.innerHeight - rect.height - 8));
    if (x !== at.x || y !== at.y) columnMenuAt = { x, y };
  });

  /// Origins whose Complete Sources figure was counted by something able to
  /// count it: a server reads its own source table, an Ember row counts
  /// distinct signatures, a local row is our own file.
  const COUNTS_COMPLETE_SOURCES = ['Server', 'UDP', 'Ember', 'Local'];

  /// Whether to show this row's Complete Sources figure as a number at all.
  ///
  /// Mirrors `complete_sources_known` in `src-tauri/src/search/merge.rs`, which
  /// follows eMule: `CSearchFile::IsComplete` returns unknown for every
  /// Kademlia result, and the Kad rollup of `FT_COMPLETE_SOURCES` is commented
  /// out in `CSearchList::AddToList` as "not yet supported". A Kad publisher's
  /// count is its claim about a swarm it cannot see, and printing it next to a
  /// source count that was arrived at differently produced rows asserting more
  /// complete sources than sources.
  ///
  /// Derived from `result_origin` rather than carried as its own field because
  /// that string is merged by the same rules on both sides, so this cannot
  /// drift out of step with it.
  function completeSourcesKnown(origin: string | undefined): boolean {
    return (origin ?? '')
      .split('·')
      .some((part) => COUNTS_COMPLETE_SOURCES.includes(part.trim()));
  }

  /// One eD2k part (`PARTSIZE`). A file no larger than this has exactly one
  /// part, so anyone sharing it at all is sharing the whole thing — which is
  /// how eMule answers "complete?" for a result whose count it otherwise
  /// declines to trust (`CSearchListCtrl::GetCompleteSourcesDisplayString`).
  const PARTSIZE = 9_728_000;

  type CompleteState =
    | { kind: 'unknown' }
    /// Known complete, but with no usable denominator to express it as a share.
    | { kind: 'yes' }
    | { kind: 'ratio'; percent: number; complete: number; sources: number };

  /// What the Complete Sources column can say about a row.
  ///
  /// eMule shows this as a share of the sources rather than a bare count
  /// (`(uCompleteSources*100)/uSources`), which is the more useful reading: two
  /// complete sources out of three is a download that will finish, and two out
  /// of two hundred is one that probably will not.
  function completeState(r: SearchResult): CompleteState {
    const complete = r.file.complete_sources ?? 0;
    const sources = r.availability ?? 0;
    if (!completeSourcesKnown(r.result_origin)) {
      return r.file.size > 0 && r.file.size <= PARTSIZE
        ? { kind: 'yes' }
        : { kind: 'unknown' };
    }
    if (complete > 0 && sources > 0) {
      return {
        kind: 'ratio',
        // Floored at 1%, which is the one place this departs from eMule. Its
        // integer division prints 0% for one complete source among two
        // hundred, which reads exactly like the case where nobody has the
        // whole file — the opposite conclusion, on the one question this
        // column exists to answer. Reserving 0% for a genuine zero keeps that
        // distinction. Capped at 100% for the converse: a single server
        // claiming more complete sources than it has sources.
        percent: Math.min(100, Math.max(1, Math.floor((complete * 100) / sources))),
        complete,
        sources,
      };
    }
    // Complete with nothing to divide by, or a known zero — which is the
    // answer this column exists to give, so it is said as 0% rather than left
    // blank.
    return complete > 0 ? { kind: 'yes' } : { kind: 'ratio', percent: 0, complete: 0, sources };
  }

  /// Ranks by the share shown, so the column sorts by what it displays. eMule
  /// compares the same ratio. Unknown ranks lowest; the absolute count breaks
  /// ties so that two complete sources out of two do not outrank fifty out of
  /// fifty — but only where the column shows that count, so the `?` rows are
  /// not ordered by the claim the column declines to show.
  function completeSourcesForSort(r: SearchResult): number {
    const state = completeState(r);
    if (state.kind === 'unknown') return -100_000;
    if (state.kind === 'yes') return 100 * 100_000;
    return state.percent * 100_000 + Math.min(99_999, state.complete);
  }

  let destroyed = false;
  const miscTimers = new Set<ReturnType<typeof setTimeout>>();
  function safeTimeout(fn: () => void, ms: number) {
    const id = setTimeout(() => { miscTimers.delete(id); fn(); }, ms);
    miscTimers.add(id);
  }

  onDestroy(() => endColumnResize?.());
  onDestroy(() => {
    destroyed = true;
    if (filterDebounceTimer) {
      clearTimeout(filterDebounceTimer);
      filterDebounceTimer = null;
      filterText = filterTextInput;
      if (prefsRestored) persistPrefs();
    }
    // For coming back; see `searchPageView`.
    searchPageView.tabId = get(activeSearchTabId);
    searchPageView.barQuery = barQuery;
    searchPageView.filterText = filterText;
    searchPageView.checked = [...checkedKeys];
    if (historyFetchTimer) { clearTimeout(historyFetchTimer); historyFetchTimer = null; }
    if (resultsSyncTimer !== null) { clearTimeout(resultsSyncTimer); resultsSyncTimer = null; }
    // Leave searchTimeouts alone: tabs/`isSearching` persist in the layout-
    // scoped store, and grace/watchdog callbacks only patch that store. Clearing
    // them here used to strand spinners when search-complete was missed.
    // For the same reason this prunes `searchInvokeSettled` rather than
    // clearing it: an id whose fallback is still armed still needs its flag,
    // or a late getSettings() could re-arm the cancel watchdog against a
    // background tab's live search.
    for (const id of [...searchInvokeSettled]) forgetSettledRequest(id);
    for (const id of miscTimers) clearTimeout(id);
    // A related search still waiting on network readiness is abandoned when the
    // user leaves, rather than kept to fire unprompted next time this page is
    // opened.
    pendingRelatedSearch.set(null);
  });

  function onFilterTextInput() {
    if (filterDebounceTimer) clearTimeout(filterDebounceTimer);
    filterDebounceTimer = setTimeout(() => {
      filterDebounceTimer = null;
      if (destroyed) return;
      filterText = filterTextInput;
    }, 400);
  }

  function clearFilterText() {
    filterTextInput = '';
    filterText = '';
    if (filterDebounceTimer) {
      clearTimeout(filterDebounceTimer);
      filterDebounceTimer = null;
    }
  }

  /** Format a media length (seconds) as H:MM:SS or M:SS, eMule-style. */
  function formatMediaLength(secs: number): string {
    if (!secs || secs <= 0) return '\u2014';
    const h = Math.floor(secs / 3600);
    const m = Math.floor((secs % 3600) / 60);
    const s = Math.floor(secs % 60);
    const pad = (n: number) => n.toString().padStart(2, '0');
    return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${m}:${pad(s)}`;
  }

  function getColumnText(result: SearchResult, column: FilterColumn): string {
    const name = displayName(result);
    switch (column) {
      case 'name': return name;
      case 'size': return formatSize(result.file.size);
      case 'type': return `${resultTypeLabel(result)} ${result.file_type || plausibleExtension(result.file.extension)}`.trim();
      case 'sources': return String(result.availability);
      case 'origin': return `${originLabel(result.result_origin || '')} ${result.result_origin || ''}`.trim();
      case 'hash': return result.file.hash;
      case 'all':
        return [
          name,
          formatSize(result.file.size),
          resultTypeLabel(result),
          result.file_type || plausibleExtension(result.file.extension),
          String(result.availability),
          originLabel(result.result_origin || ''),
          result.result_origin || '',
          result.file.hash,
        ].join(' ');
    }
  }

  /** A message as the text either side of one placeholder, so what goes in
   *  it can be set in markup the message itself cannot carry. */
  function aroundPlaceholder(render: (marker: string) => string): [string, string] {
    const marker = '\u0000';
    const [before, after = ''] = render(marker).split(marker);
    return [before, after];
  }
  const filterHelpParts = aroundPlaceholder((minus) => m.search_filter_help({ minus }));
  /** The tip under the filter box repeats its placeholder, so it only takes a
   *  line while the box is in use. */
  let filterTextFocused = $state(false);

  /** Lists in the app language: "a, b and c", and the bare "a, b, c" a status
   *  line uses. Locale changes reload the page, so built once. */
  const conjunctionList = new Intl.ListFormat(getLocale(), { type: 'conjunction' });
  const unitList = new Intl.ListFormat(getLocale(), { type: 'unit', style: 'short' });

  // One reused collator instead of an implicit per-comparison one from
  // `String.prototype.localeCompare`, which allocates on every call during a
  // sort over thousands of rows. In the app language rather than the system's,
  // and numeric, so "Episode 2" sorts before "Episode 10".
  const sortCollator = new Intl.Collator(getLocale(), { numeric: true });

  /** Code points that render as nothing. A name led by one sorted ahead of
   *  every visible name, wherever its letters would put it. */
  const DEFAULT_IGNORABLE_RE = /\p{Default_Ignorable_Code_Point}/gu;

  /** What the name, Type and Origin columns show for a row, as it sorts.
   *  Cached on the row object for one sort field, as `filterHaystack` is:
   *  a sort compares each row about log n times. */
  let sortLabelCache = new WeakMap<SearchResult, string>();
  let sortLabelField: SortField | null = null;

  function sortLabel(result: SearchResult, field: 'name' | 'type' | 'origin'): string {
    if (sortLabelField !== field) {
      sortLabelCache = new WeakMap();
      sortLabelField = field;
    }
    const cached = sortLabelCache.get(result);
    if (cached !== undefined) return cached;
    const shown = field === 'name' ? displayName(result)
      : field === 'type' ? resultTypeLabel(result) || plausibleExtension(result.file.extension)
      : originLabel(result.result_origin || '');
    const label = shown.replace(DEFAULT_IGNORABLE_RE, '');
    sortLabelCache.set(result, label);
    return label;
  }

  // Parsed once per filter-text change rather than once per result row:
  // `isFilteredByText` runs for every row of the filter pass, which re-derives
  // on every streamed batch.
  let filterTokens = $derived.by(() => {
    const t = filterText.trim();
    if (!t) return [] as string[];
    return t.split(/\s+/).filter((s) => s !== '' && s !== '-');
  });
  /** The tokens as text terms, folded the way `filterHaystack` folds a row. */
  let filterTerms = $derived(
    filterTokens.map((token) => {
      const isNot = token.startsWith('-');
      return { isNot, term: foldForSearch(isNot ? token.slice(1) : token) };
    }),
  );

  /** Searchable text for one row under the active filter column, lowercased
   *  and with accents stripped (`foldForSearch`), so "jose" finds "José".
   *
   *  `getColumnText` formats a size, resolves a type label and splits an
   *  origin string, then joins the lot and folds it — all pure functions
   *  of the row. It was doing that per row on every filter pass, and the
   *  filter re-derives on each streamed batch as well as each debounced
   *  keystroke, so typing into a large tab redid the whole thing several times
   *  a second.
   *
   *  Keyed on the row object, which `mergeIntoTab` replaces whenever the row's
   *  data changes, so there is nothing to invalidate by hand. The whole map is
   *  dropped when the column changes, since every entry describes one column's
   *  text. A locale change cannot strand it: `setLocale` reloads the page. */
  let haystackCache = new WeakMap<SearchResult, string>();
  let haystackColumn: FilterColumn | null = null;

  function filterHaystack(result: SearchResult, column: FilterColumn): string {
    if (haystackColumn !== column) {
      haystackCache = new WeakMap();
      haystackColumn = column;
    }
    const cached = haystackCache.get(result);
    if (cached !== undefined) return cached;
    const text = foldForSearch(getColumnText(result, column));
    haystackCache.set(result, text);
    return text;
  }

  function isFilteredByText(result: SearchResult): boolean {
    const tokens = filterTokens;
    if (tokens.length === 0) return false;

    // Sources column: numeric equality (and optional >= with leading `>`),
    // not substring-on-number which made "1" match 10/12/21 (SF11).
    if (filterColumn === 'sources') {
      for (let i = 0; i < tokens.length; i++) {
        const token = tokens[i];
        const isNot = token.startsWith('-');
        let raw = (isNot ? token.slice(1) : token).trim();
        // `> 5` and `>= 5` as typed with a space: the operator takes the
        // number after it.
        if ((raw === '>' || raw === '>=') && i + 1 < tokens.length) raw += tokens[++i];
        const op = raw.startsWith('>=') ? '>=' : raw.startsWith('>') ? '>' : '';
        const n = Number.parseInt(raw.slice(op.length), 10);
        // No number yet — a bare `>` mid-typing, or a word — filters nothing,
        // rather than matching no row and emptying the table.
        if (!Number.isFinite(n)) continue;
        const found = op === '>=' ? result.availability >= n
          : op === '>' ? result.availability > n
          : result.availability === n;
        if (isNot === found) return true;
      }
      return false;
    }

    const target = filterHaystack(result, filterColumn);

    for (const { isNot, term } of filterTerms) {
      if (!term) continue;
      const found = target.includes(term);
      if (isNot === found) return true;
    }

    return false;
  }

  type SortField = 'name' | 'size' | 'type' | 'sources' | 'origin'
    | 'length' | 'bitrate' | 'codec' | 'artist' | 'album' | 'title' | 'complete' | 'first_seen';
  type SortDir = 'asc' | 'desc';
  let sortField: SortField = $state('sources');
  let sortDir: SortDir = $state('desc');

  // ---- Persistence: filters, sort, advanced open state, search method/type ----
  // Stored under a versioned key so a future shape change can be migrated or
  // discarded safely by bumping the suffix.
  const PREFS_KEY = SEARCH_PREFS_KEY;
  const VALID_FILTER_COLUMNS = new Set<FilterColumn>([
    'name', 'size', 'type', 'sources', 'origin', 'hash', 'all',
  ]);
  const VALID_SORT_FIELDS = new Set<SortField>([
    'name', 'size', 'type', 'sources', 'origin',
    'length', 'bitrate', 'codec', 'artist', 'album', 'title', 'complete', 'first_seen',
  ]);
  const VALID_SIZE_UNITS = new Set<number>(SIZE_UNITS.map((u) => u.value));
  const VALID_FILE_TYPES = new Set<string>(FILE_TYPES.map((t) => t.value));
  /** The longest text filter kept across a restart. */
  const MAX_SEARCH_FILTER_TEXT = 500;
  // Must be reactive: the persistence $effect below early-returns on this, and
  // a plain `let` would leave that run with zero tracked dependencies, so the
  // effect would never fire again and preferences would never be written.
  let prefsRestored = $state(false);

  function loadPersistedPrefs() {
    try {
      const raw = localStorage.getItem(PREFS_KEY);
      if (!raw) return;
      const p = JSON.parse(raw);
      if (!p || typeof p !== 'object') return;
      const savedMethod = SEARCH_METHODS.find((method) => method === p.searchMethod);
      if (savedMethod) {
        searchMethod = savedMethod;
        chosenSearchMethod = searchMethod;
      }
      if (typeof p.searchFileType === 'string' && VALID_FILE_TYPES.has(p.searchFileType)) {
        searchFileType = p.searchFileType;
      }
      if (typeof p.filterType === 'string' && VALID_FILE_TYPES.has(p.filterType)) {
        // Program is not a client display filter (matches backend / handleSearch).
        filterType = p.filterType === 'Pro' ? '' : p.filterType;
      }
      if (typeof p.filterColumn === 'string' && VALID_FILTER_COLUMNS.has(p.filterColumn as FilterColumn)) {
        filterColumn = p.filterColumn as FilterColumn;
      }
      if (typeof p.filterExtension === 'string' && p.filterExtension.length <= 16) {
        filterExtension = p.filterExtension;
      }
      if (typeof p.filterMinSize === 'number' && Number.isFinite(p.filterMinSize) && p.filterMinSize >= 0) {
        filterMinSize = p.filterMinSize;
      }
      if (typeof p.filterMaxSize === 'number' && Number.isFinite(p.filterMaxSize) && p.filterMaxSize >= 0) {
        filterMaxSize = p.filterMaxSize;
      }
      if (typeof p.filterMinUnit === 'number' && VALID_SIZE_UNITS.has(p.filterMinUnit)) {
        filterMinUnit = p.filterMinUnit;
      }
      if (typeof p.filterMaxUnit === 'number' && VALID_SIZE_UNITS.has(p.filterMaxUnit)) {
        filterMaxUnit = p.filterMaxUnit;
      }
      if (typeof p.filterMinSources === 'number') {
        // Saved by a build that did not bound it, a value `search_files`
        // refuses would fail every search from the first one after launch.
        filterMinSources = clampMinSources(p.filterMinSources) ?? null;
      }
      if (typeof p.filterMinComplete === 'number' && Number.isFinite(p.filterMinComplete)) {
        filterMinComplete = p.filterMinComplete;
      }
      if (p.columnVis && typeof p.columnVis === 'object') {
        const next = { ...columnVis };
        for (const c of MEDIA_COLUMNS) {
          if (typeof p.columnVis[c.key] === 'boolean') next[c.key] = p.columnVis[c.key];
        }
        // Prefs written before the current revision keep the defaults for any
        // column the revision changed, rather than the value they stored.
        if (p.columnVisRev !== COLUMN_VIS_REV) {
          next.complete = DEFAULT_COLUMN_VIS.complete;
        }
        columnVis = next;
      }
      columnWidths = readColumnWidths(RESULT_COLUMNS, p.columnWidths);
      if (
        typeof p.filterText === 'string'
        && p.filterText.length <= MAX_SEARCH_FILTER_TEXT
        && get(appSettings)?.save_search_history !== false
      ) {
        filterTextInput = p.filterText;
        filterText = p.filterText;
      }
      if (typeof p.hideSpam === 'boolean') hideSpam = p.hideSpam;
      if (typeof p.hideOwned === 'boolean') hideOwned = p.hideOwned;
      if (typeof p.showAdvancedFilters === 'boolean') showAdvancedFilters = p.showAdvancedFilters;
      if (typeof p.sortField === 'string' && VALID_SORT_FIELDS.has(p.sortField as SortField)) {
        sortField = p.sortField as SortField;
      }
      if (p.sortDir === 'asc' || p.sortDir === 'desc') {
        sortDir = p.sortDir;
      }
    } catch {
      try { localStorage.removeItem(PREFS_KEY); } catch { /* ignore */ }
    }
  }

  function persistPrefs() {
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify({
        searchMethod: chosenSearchMethod,
        searchFileType,
        filterType,
        filterColumn,
        filterExtension,
        filterMinSize,
        filterMaxSize,
        filterMinUnit,
        filterMaxUnit,
        filterMinSources,
        filterMinComplete,
        // What was being looked for, so kept on disk (and in backups) only
        // while search history is.
        filterText: ($appSettings?.save_search_history ?? true) ? filterText.slice(0, MAX_SEARCH_FILTER_TEXT) : '',
        columnVis,
        columnVisRev: COLUMN_VIS_REV,
        columnWidths,
        hideSpam,
        hideOwned,
        showAdvancedFilters,
        sortField,
        sortDir,
      }));
    } catch { /* quota/serialization — not fatal */ }
  }

  $effect(() => {
    if (!prefsRestored) return;
    // Reactivity markers: touch every persisted field so the effect runs
    // whenever any of them changes.
    void chosenSearchMethod; void searchFileType;
    void filterType; void filterColumn; void filterExtension;
    void filterMinSize; void filterMaxSize; void filterMinUnit; void filterMaxUnit;
    void filterMinSources; void filterMinComplete; void filterText; void $appSettings?.save_search_history; void columnVis; void columnWidths;
    void hideSpam; void hideOwned; void showAdvancedFilters;
    void sortField; void sortDir;
    persistPrefs();
  });

  function toggleSort(field: SortField) {
    if (sortField === field) {
      sortDir = sortDir === 'asc' ? 'desc' : 'asc';
    } else {
      sortField = field;
      const ascByDefault = field === 'name' || field === 'type' || field === 'origin'
        || field === 'codec' || field === 'artist' || field === 'album' || field === 'title';
      sortDir = ascByDefault ? 'asc' : 'desc';
    }
  }

  function sortIndicator(field: SortField): string {
    if (sortField !== field) return ' \u00A0';
    return sortDir === 'asc' ? ' \u25B2' : ' \u25BC';
  }

  /** By size as well as hash, unlike the store's key: which of a file's sizes
   *  is its own row can change as results arrive, and a tick or an open dialog
   *  has to stay with the size it was put on. */
  function resultKey(result: SearchResult): string {
    if (result.file.hash) return result.file.size ? `${result.file.hash}:${result.file.size}` : result.file.hash;
    if (result.file.id?.startsWith('pending:')) return `nohash-id:${result.file.id}`;
    if (result.file.path) return `nohash-path:${result.file.path}`;
    return `nohash:${result.file.name}:${result.file.size}`;
  }

  // Built once, and as sets rather than arrays.
  //
  // These were array literals inside `inferSearchTypeFromExtension`, so every
  // call allocated up to eight arrays and scanned them linearly. The backend
  // leaves `file_type` empty for KAD/Ember hits — which is why that function
  // exists — so sorting by the Type column ran it twice per comparison: at the
  // 15,000-row tab cap, on the order of 400,000 calls and millions of array
  // allocations per sort, repeated on every `visibleResults` sync while a
  // search streamed. `sortField` is persisted, so once a user sorted by Type
  // every later search stayed wedged.
  // Keep in sync with `search::index::infer_file_type` (eMule ED2KFT_*).
  const EXT_TYPE_SETS: ReadonlyArray<readonly [ReadonlySet<string>, string]> = [
    [new Set([
      'aac', 'ac3', 'aif', 'aifc', 'aiff', 'amr', 'ape', 'au', 'aud', 'audio',
      'cda', 'dmf', 'dsm', 'dts', 'far', 'flac', 'it', 'm1a', 'm2a', 'm4a', 'mdl',
      'med', 'mid', 'midi', 'mka', 'mod', 'mp1', 'mp2', 'mp3', 'mpa', 'mpc',
      'mtm', 'ogg', 'opus', 'psm', 'ptm', 'ra', 'rmi', 's3m', 'snd', 'stm', 'umx',
      'wav', 'wma', 'xm',
    ]), 'Audio'],
    [new Set([
      '3g2', '3gp', '3gp2', '3gpp', 'amv', 'asf', 'avi', 'bik', 'divx', 'dvr-ms',
      'flc', 'fli', 'flic', 'flv', 'hdmov', 'ifo', 'm1v', 'm2t', 'm2ts', 'm2v',
      'm4b', 'm4v', 'mkv', 'mov', 'movie', 'mp1v', 'mp2v', 'mp4', 'mpe', 'mpeg',
      'mpg', 'mpv', 'mpv1', 'mpv2', 'ogm', 'pva', 'qt', 'ram', 'ratdvd', 'rm',
      'rmm', 'rmvb', 'rv', 'smil', 'smk', 'swf', 'tp', 'ts', 'vid', 'video',
      'vob', 'vp6', 'webm', 'wm', 'wmv', 'xvid',
    ]), 'Video'],
    [new Set([
      'bmp', 'emf', 'gif', 'ico', 'jfif', 'jpe', 'jpeg', 'jpg', 'pct', 'pcx', 'pic',
      'pict', 'png', 'psd', 'psp', 'svg', 'tga', 'tif', 'tiff', 'webp', 'wmf',
      'wmp', 'xif',
    ]), 'Image'],
    [new Set([
      'bat', 'cmd', 'com', 'exe', 'hta', 'js', 'jse', 'msc', 'vbe', 'vbs', 'wsf',
      'wsh', 'apk', 'app', 'deb', 'rpm', 'scr',
    ]), 'Pro'],
    [new Set([
      'chm', 'css', 'diz', 'doc', 'dot', 'hlp', 'htm', 'html', 'nfo', 'pdf', 'pps',
      'ppt', 'ps', 'rtf', 'text', 'txt', 'wri', 'xls', 'xml', 'docx', 'xlsx',
      'pptx', 'odt', 'ods', 'odp', 'epub', 'djvu', 'lit', 'mobi', 'azw',
    ]), 'Doc'],
    [new Set([
      '7z', 'ace', 'alz', 'arc', 'arj', 'bz2', 'cab', 'cbr', 'cbz', 'gz', 'hqx',
      'lha', 'lzh', 'msi', 'pak', 'par', 'par2', 'rar', 'sit', 'sitx', 'tar',
      'tbz2', 'tgz', 'xpi', 'xz', 'z', 'zip',
    ]), 'Arc'],
    [new Set([
      'bin', 'bwa', 'bwi', 'bws', 'bwt', 'ccd', 'cue', 'dmg', 'img', 'iso', 'mdf',
      'mds', 'nrg', 'sub', 'toast',
    ]), 'Iso'],
    [new Set(['emulecollection']), 'EmuleCollection'],
  ];

  function inferSearchTypeFromExtension(extension: string | null | undefined): string {
    const ext = (extension ?? '').toLowerCase();
    for (const [exts, label] of EXT_TYPE_SETS) {
      if (exts.has(ext)) return label;
    }
    return '';
  }

  /** Resolved type per result row.
   *
   *  Memoised because the sort comparator, the filter haystack and the type
   *  label all ask for it, and it is a pure function of fields that never
   *  change without `mergeIntoTab` replacing the row object — which is exactly
   *  what a `WeakMap` key tracks, with no pruning to get wrong. */
  const resultTypeCache = new WeakMap<SearchResult, string>();

  function resultType(result: SearchResult): string {
    const cached = resultTypeCache.get(result);
    if (cached !== undefined) return cached;
    // By the name shown first, as the backend's type filter goes by it: the
    // published type is whatever its publisher says.
    const resolved = inferSearchTypeFromExtension(result.file.extension) || result.file_type;
    resultTypeCache.set(result, resolved);
    return resolved;
  }

  function resultTypeLabel(result: SearchResult): string {
    switch (resultType(result)) {
      case 'Audio': return m.library_type_audio();
      case 'Video': return m.library_type_video();
      case 'Image': return m.library_type_image();
      case 'Pro': return m.search_filetype_program();
      case 'Doc': return m.library_type_document();
      case 'Arc': return m.library_type_archive();
      case 'Iso': return m.search_filetype_cd_image();
      case 'EmuleCollection': return m.search_filetype_collection();
      default: return resultType(result);
    }
  }

  function originTokens(origin: string): { token: string; label: string; kind: string }[] {
    if (!origin.trim()) return [];
    return origin.split(' · ').map((token) => {
      switch (token) {
        case 'Local': return { token, label: m.search_origin_local(), kind: 'local' };
        case 'KAD': return { token, label: m.search_origin_kad(), kind: 'kad' };
        case 'Server': return { token, label: m.search_origin_server(), kind: 'ed2k' };
        case 'UDP': return { token, label: m.search_origin_udp(), kind: 'ed2k' };
        case 'Notes': return { token, label: m.search_origin_notes(), kind: 'notes' };
        case 'Ember': return { token, label: m.search_origin_ember(), kind: 'ember' };
        default: return { token, label: token, kind: 'other' };
      }
    });
  }

  function originLabel(origin: string): string {
    return originTokens(origin).map((t) => t.label).join(' · ');
  }

  function searchPhaseLabel(phase: string): string | null {
    switch (phase) {
      case 'Lookup': return m.search_phase_lookup();
      case 'Fetch': return m.search_phase_fetch();
      case 'KadNoContacts': return m.search_phase_kad_no_contacts();
      case 'KadBusy': return m.search_phase_kad_busy();
      case 'EmberBusy': return m.search_phase_ember_busy();
      default: return null;
    }
  }

  function searchNoticeLabel(notice: string): string | null {
    switch (notice) {
      case 'KadNoContacts': return m.search_phase_kad_no_contacts();
      case 'KadBusy': return m.search_phase_kad_busy();
      case 'EmberBusy': return m.search_phase_ember_busy();
      case 'EmberNoKeyword': return m.search_notice_ember_no_keyword();
      case 'ServerUnavailable': return m.search_notice_server_unavailable();
      case 'ServerNoAnswer': return m.search_notice_server_no_answer();
      case 'ServerNoLargeFiles': return m.search_notice_server_no_large_files();
      case 'NetworkNoKeyword': return m.search_notice_library_only();
      case 'FiltersServerOnly': return m.search_notice_filters_server_only();
      case 'ShortWords': return m.search_notice_short_words();
      case 'OrLimit': return m.search_notice_or_limit();
      case 'ServerDropped': return m.search_notice_server_dropped();
      default: return null;
    }
  }

  /** The networks the active tab's search could not ask or that never
   *  answered: shown with its results, so a partial answer does not pass for
   *  a complete one. */
  let tabNoticeText = $derived(
    (activeTab?.notices ?? []).map(searchNoticeLabel).filter((s): s is string => !!s).join(' · '),
  );

  function explainBatchFromTab(): { batchFileHashes: string[]; batchFileNames: string[] } {
    const tab = activeTab;
    const rows = (tab?.results ?? []).filter((r) => r.file.hash).slice(0, 256);
    return {
      batchFileHashes: rows.map((r) => r.file.hash),
      // Wire names, not `displayName`. The batch heuristics key on a normalized
      // filename, and `clean_name` has already collapsed dots/underscores and
      // title-cased, which would fold genuinely different names onto one key and
      // invent same-name/many-hashes collisions.
      batchFileNames: rows.map((r) => r.file.name),
    };
  }

  let searchTimeoutSecs = $state(120);
  let emberContacts = $state(0);
  let emberJoinTimedOut = $state(false);
  let emberJoinActiveSince = $state<number | null>(null);
  let emberDiagnosticsStale = $state(false);
  let emberSearchUsable = $derived(emberContacts > 0);
  // A wedged diagnostics poll leaves `emberContacts` at whatever it last was —
  // 0 for the whole session if the very first poll never landed. Gating submit
  // on that number then disables Search and blames the DHT for having no
  // peers, with a restart as the only way out. Once readiness is unknown,
  // let the search through and let the backend answer.
  let emberReadinessUnknown = $derived(emberDiagnosticsStale);
  let emberSearchAllowed = $derived(emberSearchUsable || emberReadinessUnknown);
  let searchSubmitBlocked = $derived(
    (searchMethod === 'ember' && !emberSearchAllowed)
      || (searchMethod === 'global' && !kadUpLive && !serverUpLive && !emberSearchAllowed),
  );
  // Whether the current method depends on Ember at all, i.e. whether a broken
  // diagnostics poll is worth telling the user about here.
  let emberDrivesThisSearch = $derived(
    searchMethod === 'ember' || (searchMethod === 'global' && !kadUpLive && !serverUpLive),
  );

  function recomputeEmberJoinState() {
    if (emberContacts > 0) {
      emberJoinActiveSince = null;
      emberJoinTimedOut = false;
      return;
    }
    if (emberJoinActiveSince === null) {
      emberJoinActiveSince = Date.now();
      emberJoinTimedOut = false;
    } else if (Date.now() - emberJoinActiveSince >= EMBER_JOIN_TIMEOUT_MS) {
      emberJoinTimedOut = true;
    }
  }

  $effect(() => {
    // Re-arm joining UX when Ember becomes usable (mirrors /ember). The two
    // reads below are the whole intended dependency set; the recompute reads
    // the same state it writes, so keep its reads out of the graph. It settles
    // today only because every write lands on an unchanged primitive — one
    // branch assigning a fresh `Date.now()` on the settled path would make
    // this a hard update-depth loop.
    void emberContacts;
    void emberDiagnosticsStale;
    untrack(recomputeEmberJoinState);
  });

  // Before the first render rather than in `onMount`: the results are already
  // in the store when the page comes back, and restoring afterwards filtered
  // and laid out the whole list under the default filters only to redo it.
  //
  // The panel comes back from the prefs alone. They are written on every
  // change, so they hold it as the user left it; laying the tab's original
  // search parameters over them threw away every filter edited since.
  loadPersistedPrefs();
  {
    const activeId = get(activeSearchTabId);
    const restoredTab = get(searchTabs).find((t) => t.id === activeId);
    if (restoredTab) barQuery = restoredTab.query;
    // Back from another page: the view as it was left. The text filter is a
    // lens over every tab; the rest belongs to the tab it was left on.
    const view = searchPageView;
    if (view.filterText !== null) {
      filterTextInput = view.filterText;
      filterText = view.filterText;
    }
    // Not the open details dialog: it loads its notes as it opens, and put
    // back without them it would claim the file has none.
    if (restoredTab && view.tabId === activeId) {
      if (view.barQuery !== null) barQuery = view.barQuery;
      checkedKeys = new Set(view.checked);
    }
  }
  prefsRestored = true;

  onMount(() => {
    // Arriving on this page puts the caret in the query box. Typing is what
    // someone came here to do, and it saves a click every single time.
    //
    // Deferred a frame rather than called here: `bind:this` is settled by the
    // time `onMount` runs, but the tab strip and the readiness hint above the
    // bar are still laying out, and focusing mid-layout can scroll the page to
    // an element that is about to move. `focusInput` selects as well as
    // focuses, so a query restored from a previous session is replaced by
    // typing rather than appended to.
    const focusFrame = requestAnimationFrame(() => searchBar?.focusInput({ showRecent: false }));
    restoreTabScroll(get(activeSearchTabId));
    getSettings()
      .then((s) => {
        searchTimeoutSecs = s.search_timeout_secs;
      })
      .catch((e) => {
        console.warn('search: getSettings failed', e);
      });

    // Poll Ember DHT contact count so the readiness strip can show "joining"
    // vs "ready" without navigating to /ember.
    let emberPoll: ReturnType<typeof setInterval> | undefined;
    let joinPoll: ReturnType<typeof setInterval> | undefined;
    // Tolerate transient blips the way /ember does — one lost poll is not a
    // broken service — and only declare readiness unknown once the command has
    // been unreachable for several ticks in a row.
    let emberDiagFailures = 0;
    // Guards this poll the way every other poll in the app is guarded.
    //
    // Without the visibility gate a minimized client kept asking every three
    // seconds for a strip nobody could see. Without the in-flight guard, the
    // 10 s timeout on `getEmberDiagnostics` let up to four requests overlap
    // with no ordering, so an older response could land after a newer one —
    // and `emberContacts` feeds `emberSearchUsable` → `searchSubmitBlocked`,
    // so a stale `0` disabled the Search button until the next tick.
    let emberDiagInFlight = false;
    let emberDiagMissedWhileHidden = false;
    const refreshEmber = () => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
        emberDiagMissedWhileHidden = true;
        return;
      }
      if (emberDiagInFlight) return;
      emberDiagInFlight = true;
      getEmberDiagnostics()
        .then((d) => {
          emberContacts = d.ember_dht_verified_contacts ?? 0;
          emberDiagFailures = 0;
          emberDiagnosticsStale = false;
        })
        .catch((e) => {
          emberDiagFailures += 1;
          if (emberDiagFailures >= EMBER_DIAG_FAILURE_THRESHOLD) emberDiagnosticsStale = true;
          console.error('Failed to poll Ember DHT readiness:', e);
        })
        .finally(() => {
          emberDiagInFlight = false;
        });
    };
    // Catch up on return rather than waiting out a full tick with a figure
    // that went stale while the window was away.
    const emberDiagOnVisible = () => {
      if (document.visibilityState === 'visible' && emberDiagMissedWhileHidden) {
        emberDiagMissedWhileHidden = false;
        refreshEmber();
      }
    };
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', emberDiagOnVisible);
    }
    refreshEmber();
    // Already mirrored in `$networkStats` every 3 s; keep a lighter fallback
    // cadence here for `emberDiagnosticsStale`, and run `joinPoll` only while
    // visible and still waiting to join.
    emberPoll = setInterval(refreshEmber, 10_000);
    joinPoll = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      if (emberContacts > 0 || emberJoinTimedOut) return;
      recomputeEmberJoinState();
    }, 1000);

    let unlistenHistory: (() => void) | undefined;
    let unlistenHistoryRemoved: (() => void) | undefined;
    let historyListenMounted = true;
    // One entry removed, from here or from Settings: its badge goes, and so
    // does a fetch on its way for it, whose answer would put the badge back.
    listen<{ hash: string }>('download-history-removed', (event) => {
      const removed = event.payload?.hash?.toLowerCase();
      if (!removed) return;
      const known = [...Object.keys(downloadHistoryMap), ...historyHashGen.keys(), ...completedHandled];
      for (const hash of new Set(known.filter((h) => h.toLowerCase() === removed))) {
        delete downloadHistoryMap[hash];
        invalidateHistory(hash);
        completedHandled.delete(hash);
      }
    }).then((u) => {
      if (historyListenMounted) unlistenHistoryRemoved = u; else u();
    }).catch((e) => {
      console.warn('search: download-history-removed listen failed', e);
    });
    listen('download-history-cleared', () => {
      downloadHistoryMap = {};
      historyFetchedHashes.clear();
      historyPendingHashes.clear();
      historyHashGen.clear();
      // Re-queue visible hashes — clearing the cache alone does not re-run the
      // searchResultsList effect, so badges would stay blank until results change.
      const hashes = searchResultsList.map((r) => r.file.hash);
      if (hashes.length > 0) queueHistoryFetch(hashes);
    }).then((u) => {
      if (historyListenMounted) unlistenHistory = u; else u();
    }).catch((e) => {
      console.warn('search: download-history-cleared listen failed', e);
    });
    return () => {
      historyListenMounted = false;
      unlistenHistory?.();
      unlistenHistoryRemoved?.();
      cancelAnimationFrame(focusFrame);
      if (emberPoll) clearInterval(emberPoll);
      if (joinPoll) clearInterval(joinPoll);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', emberDiagOnVisible);
      }
    };
  });
  let spamThreshold = $derived(spamProfile === 'aggressive' ? 45 : spamProfile === 'relaxed' ? 80 : 60);
  /** The spam help sentence, with its threshold and profile set in bold. */
  let spamHelpParts = $derived.by(() => {
    const threshold = formatNumber(spamThreshold);
    const profile = spamProfileText(spamProfile);
    return splitHighlights(
      m.search_spam_help({ threshold, profile }),
      [threshold, profile.toLowerCase()],
    );
  });

  function currentSearchQuery(): string {
    return activeTab?.query ?? '';
  }

  function explanationFromResult(result: SearchResult): SpamExplanation | null {
    if (!result.spam_reasons?.length) return null;
    return {
      score: result.spam_rating ?? 0,
      threshold: spamThreshold,
      profile: spamProfile,
      is_spam: !!result.is_spam,
      reasons: result.spam_reasons,
      reason_details: result.spam_reason_details,
    };
  }

  /** The signals to render, localized from their codes where the backend
   *  supplied them and shown as-is otherwise (see `spamReasonTexts`). */
  function spamSignals(explain: SpamExplanation): string[] {
    return spamReasonTexts(explain.reason_details, explain.reasons);
  }

  function rowIsCleanOfSpam(result: SearchResult): boolean {
    return !result.is_spam && (result.spam_rating ?? 0) === 0 && !(result.spam_reasons?.length);
  }

  function spamExplainFor(result: SearchResult): SpamExplanation | undefined {
    const stored = explanationFromResult(result);
    if (stored) return stored;
    // After a filter reset, rows come back with empty reasons. Don't revive
    // a pre-reset tooltip from the IPC cache.
    if (rowIsCleanOfSpam(result)) return undefined;
    return spamExplainCache[resultKey(result)];
  }

  function explainOpts(result: SearchResult) {
    return {
      serverIp: result.origin_server_ip ?? null,
      rating: result.rating ?? null,
      resultOrigin: result.result_origin ?? null,
      spamReasonDetails: result.spam_reason_details ?? null,
    };
  }

  let selectedSpam = $derived.by(() => {
    if (!selectedResult) return undefined;
    return spamExplainFor(selectedResult);
  });

  function hasSearchFilters(filters: import('$lib/api/search').SearchFilters | undefined, fileType?: string): boolean {
    // Positive numbers only, matching the wire and the backend's
    // `has_usable_filters`: `build_search_expression_with_node` drops a zero
    // numeric, so a `0` left in a size or sources box is not a constraint and
    // cannot stand in for a query. Counting it as one started a search whose
    // expression was empty, which the network answers by completing instantly
    // with nothing.
    const constrains = (v: number | undefined) => v !== undefined && Number.isFinite(v) && v > 0;
    return !!(
      fileType ||
      filters?.fileType ||
      filters?.fileExtension ||
      constrains(filters?.minSize) ||
      constrains(filters?.maxSize) ||
      constrains(filters?.minAvailability)
    );
  }

  // Keyed by the full status union so a status added later cannot rank as
  // zero unnoticed and let a finished copy mask a live download.
  const DL_STATUS_PRIORITY: Record<Transfer['status'], number> = {
    active: 6, verifying: 5, completing: 5, hashing: 5,
    queued: 4, searching: 4, paused: 3, insufficient: 3, noneneeded: 3,
    stopped: 2, completed: 1, failed: 0,
  };

  function buildDownloadsByHash(list: readonly Transfer[]): Map<string, Transfer> {
    const map = new Map<string, Transfer>();
    for (const t of list) {
      if (t.direction === 'download' && t.file_hash) {
        const existing = map.get(t.file_hash);
        if (!existing || (DL_STATUS_PRIORITY[t.status] ?? 0) > (DL_STATUS_PRIORITY[existing.status] ?? 0)) {
          map.set(t.file_hash, t);
        }
      }
    }
    return map;
  }

  // Maps each downloaded file's hash -> its most-relevant transfer so result
  // rows can show a live download badge. Rebuilding is cheap, but it fans out
  // to every visible row, so throttle rebuilds to ~2.5x/sec (leading edge plus
  // one coalesced trailing rebuild) instead of re-deriving on every 4–10 Hz
  // progress tick.
  let downloadsByHash = $state<Map<string, Transfer>>(buildDownloadsByHash(get(transfers)));
  let dlMapLastBuilt = 0;
  let dlMapTimer: ReturnType<typeof setTimeout> | null = null;
  const DL_MAP_MIN_INTERVAL_MS = 400;

  function downloadsByHashChanged(
    prev: Map<string, Transfer>,
    next: Map<string, Transfer>,
  ): boolean {
    if (prev.size !== next.size) return true;
    for (const [k, b] of next) {
      const a = prev.get(k);
      if (!a || a.id !== b.id || a.status !== b.status || Math.floor(a.progress) !== Math.floor(b.progress)) {
        return true;
      }
    }
    return false;
  }

  $effect(() => {
    void $transfers; // track the store
    const now = Date.now();
    const elapsed = now - dlMapLastBuilt;
    if (elapsed >= DL_MAP_MIN_INTERVAL_MS) {
      dlMapLastBuilt = now;
      const next = buildDownloadsByHash($transfers);
      if (downloadsByHashChanged(untrack(() => downloadsByHash), next)) {
        downloadsByHash = next;
      }
    } else if (dlMapTimer === null) {
      dlMapTimer = setTimeout(() => {
        dlMapTimer = null;
        dlMapLastBuilt = Date.now();
        const next = buildDownloadsByHash(get(transfers));
        if (downloadsByHashChanged(downloadsByHash, next)) {
          downloadsByHash = next;
        }
      }, DL_MAP_MIN_INTERVAL_MS - elapsed);
    }
  });

  onDestroy(() => {
    if (firstSeenTimer !== null) {
      clearTimeout(firstSeenTimer);
      firstSeenTimer = null;
    }
    if (dlMapTimer !== null) {
      clearTimeout(dlMapTimer);
      dlMapTimer = null;
    }
    if (rowWindowRaf !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rowWindowRaf);
      rowWindowRaf = null;
    }
  });

  function getDownloadTransfer(result: SearchResult): Transfer | undefined {
    return downloadsByHash.get(result.file.hash);
  }

  /** Statuses that mean a download is still in flight and should block a new
   * start_download from Search. Terminal failed/completed do not block retry. */
  const BLOCKING_DOWNLOAD_STATUSES = new Set([
    'searching', 'queued', 'active', 'paused', 'stopped',
    'verifying', 'completing', 'hashing', 'insufficient', 'noneneeded',
  ]);

  function getBlockingDownloadTransfer(result: SearchResult): Transfer | undefined {
    const t = getDownloadTransfer(result);
    if (!t) return undefined;
    return BLOCKING_DOWNLOAD_STATUSES.has(t.status) ? t : undefined;
  }

  /** Open Transfers on the download this result is already part of. */
  function showInTransfers(t: Transfer) {
    revealDownloadRequested.set(t.id);
    void goto('/transfers');
  }

  function dlBadgeLabel(t: Transfer): string {
    switch (t.status) {
      case 'searching': return m.search_dl_searching();
      case 'queued': return m.transfer_status_queued();
      case 'active': return `${Math.max(0, Math.min(100, Math.round(t.progress || 0)))}%`;
      case 'paused': return m.transfer_status_paused();
      case 'stopped': return m.transfer_status_stopped();
      case 'verifying': return m.transfer_status_verifying();
      case 'completing': return m.transfer_status_completing();
      case 'completed': return m.search_dl_downloaded();
      case 'failed': return m.transfer_status_failed();
      case 'hashing': return m.transfer_status_hashing();
      case 'insufficient': return m.transfer_status_insufficient();
      case 'noneneeded': return m.transfer_status_noneneeded();
      default: return m.common_unknown();
    }
  }

  function dlBadgeClass(t: Transfer): string {
    switch (t.status) {
      case 'completed': return 'tone-success';
      case 'active':
      case 'verifying':
      case 'completing':
      case 'hashing': return 'tone-accent';
      case 'paused':
      case 'stopped': return 'tone-warning';
      case 'failed':
      case 'insufficient':
      case 'noneneeded': return 'tone-danger';
      default: return 'tone-muted';
    }
  }

  function dlRowClass(t: Transfer | undefined): string {
    if (!t) return '';
    switch (t.status) {
      case 'completed': return 'row-dl-completed';
      case 'active':
      case 'verifying':
      case 'completing': return 'row-dl-active';
      case 'failed': return 'row-dl-failed';
      default: return 'row-dl-queued';
    }
  }

  let selectedDlTransfer = $derived.by(() =>
    selectedResult ? downloadsByHash.get(selectedResult.file.hash) : undefined
  );

  /** The pointer is over the results table. While it is, or while a row's
   *  context menu is open, rows already on screen keep their places instead
   *  of re-sorting as results stream in: a double-click (which downloads) or a
   *  menu could otherwise land on a different file than the one aimed at. The
   *  re-sort waiting behind the hold applies when it ends. */
  let pointerOverResults = $state(false);
  let orderHeld = $derived(pointerOverResults || contextMenu !== null);
  /** The order being held, for the sort and tab it was taken under. Written
   *  only by `sortPass`, which it exists to carry between passes. */
  let heldOrder: {
    sortKey: string;
    tabId: string | null;
    ranks: Map<string, number>;
    /** Rows there were when the hold began; ranks from here on came since. */
    settled: number;
  } | null = null;

  // Filter and the spam tally in one walk of the list; the sort is `sortPass`.
  let filterPass = $derived.by(() => {
    // Single-pass filter: the previous implementation chained up to 8
    // `.filter()` calls, each allocating a fresh array. On a busy search
    // this re-runs several times a second, so a result set of several
    // thousand rows meant we allocated tens of thousands of short-lived
    // intermediate entries per second just to get to the sort. Collapsing
    // the predicates and pre-parsing the filter inputs once keeps the hot
    // path allocation-light and cuts the re-derive cost roughly
    // proportionally to the number of active filters.
    const ext = filterExtension.trim().toLowerCase().replace(/^\./, '');
    const hasExt = ext.length > 0;
    // `sizeToBytes`, the same conversion the wire filter uses, so a fractional
    // size cannot mean one thing to the server and another to this table: the
    // boxes are `step="any"`, and rounding only on the way out left rows near
    // the boundary passing one filter and failing the other.
    const minBytes = sizeToBytes(filterMinSize, filterMinUnit) ?? 0;
    const maxBytes = sizeToBytes(filterMaxSize, filterMaxUnit) ?? 0;
    const minSrc = clampMinSources(filterMinSources) ?? 0;
    const minCompleteParsed = filterMinComplete !== null ? Math.trunc(filterMinComplete) : NaN;
    const minComplete = Number.isFinite(minCompleteParsed) && minCompleteParsed > 0 ? minCompleteParsed : 0;
    const hasType = !!filterType;
    const spamHidden = hidingSpam;
    const ownedHidden = hideOwned;

    const out: SearchResult[] = [];
    let spamCount = 0;
    let ownedCount = 0;
    let bothCount = 0;
    for (const r of visibleResults) {
      if (hasType && resultType(r) !== filterType) continue;
      if (hasExt && (r.file.extension ?? '').toLowerCase() !== ext) continue;
      if (minBytes > 0 && r.file.size < minBytes) continue;
      if (maxBytes > 0 && r.file.size > maxBytes) continue;
      // A library-only row's source count is the placeholder `1` the backend
      // fills in for a file that is on this disk rather than in a swarm, so it
      // survives this filter the way an unknown complete count survives the
      // next one. Mirrors `result_matches_client_filters` in merge.rs; a file
      // the network also answered for carries that count and a wider origin.
      if (minSrc > 0 && r.availability < minSrc && r.result_origin !== 'Local') continue;
      // A row whose complete count is unknown survives this filter rather than
      // being judged on a figure the column itself declines to show. eMule does
      // the same: `CSearchListCtrl::IsComplete` returns true for unknown.
      if (
        minComplete > 0
        && completeSourcesKnown(r.result_origin)
        && (r.file.complete_sources ?? 0) < minComplete
      ) continue;
      if (isFilteredByText(r)) continue;
      // Each count is of rows only its own filter hides, after every other
      // one: "Hide spam (12)" and "Show files I already have" must each bring
      // back as many as they say. A row both hide is in neither count — taking
      // away one of the two still leaves it hidden — but in `bothCount`, so
      // the empty state can still name what is hiding it.
      const spam = r.is_spam;
      const owned = ownedHidden && alreadyHave(r);
      if (spam && owned && spamHidden) {
        bothCount++;
        continue;
      }
      if (spam) {
        if (!owned) spamCount++;
        if (spamHidden) continue;
      }
      if (owned) {
        ownedCount++;
        continue;
      }
      out.push(r);
    }

    return { rows: out, spamCount, ownedCount, bothCount };
  });

  /** The last order `sortPass` produced, and what it was produced from. */
  let lastSort: {
    input: SearchResult[];
    sortKey: string;
    tabId: string | null;
    rows: SearchResult[];
    /** A full sort rather than a held order. */
    sorted: boolean;
    /** `firstSeenVersion` it read, when sorted by First seen. */
    firstSeen: number;
  } | null = null;

  /**
   * The filtered rows in table order. Apart from `filterPass` so the hold
   * starting or ending — every time the pointer crosses the table — costs no
   * filter, and no sort either unless rows came or went while it was held:
   * the order on screen is already the one wanted.
   */
  let sortPass = $derived.by(() => {
    const input = filterPass.rows;
    // A sort the user picks, or another tab, applies at once even mid-hold:
    // only the stream's re-sorting waits.
    const sortKey = `${sortField}:${sortDir}`;
    const tabId = $activeSearchTabId;
    const held = orderHeld;
    // Dates arrive after their rows, so a sort by First seen re-runs as they
    // land; held, they slot in without moving the rows under the pointer.
    const firstSeen = sortField === 'first_seen' ? firstSeenVersion : 0;
    const same = lastSort && lastSort.input === input && lastSort.sortKey === sortKey && lastSort.tabId === tabId
      && lastSort.firstSeen === firstSeen;
    if (same && lastSort && (held || lastSort.sorted)) {
      if (!held) heldOrder = null;
      else if (!heldOrder || heldOrder.sortKey !== sortKey || heldOrder.tabId !== tabId) {
        heldOrder = { sortKey, tabId, ranks: rowRanks(lastSort.rows, resultKey), settled: lastSort.rows.length };
      }
      return lastSort.rows;
    }

    const compare = (a: SearchResult, b: SearchResult) => {
      let cmp = 0;
      switch (sortField) {
        case 'name':
          cmp = compareFileNames(sortLabel(a, 'name'), sortLabel(b, 'name'));
          break;
        case 'size':
          cmp = a.file.size - b.file.size;
          break;
        case 'type':
          cmp = sortCollator.compare(sortLabel(a, 'type'), sortLabel(b, 'type'));
          break;
        case 'sources':
          // Equal numbers are not equal evidence. Ember's count is confirmed
          // publishers that each hold the whole file; every other network's is a
          // swarm figure a peer reported and nobody checked. Break the tie
          // toward the one that was counted rather than claimed.
          cmp =
            a.availability - b.availability ||
            (a.result_origin?.includes('Ember') ? 1 : 0) -
              (b.result_origin?.includes('Ember') ? 1 : 0);
          break;
        case 'origin':
          cmp = sortCollator.compare(sortLabel(a, 'origin'), sortLabel(b, 'origin'));
          break;
        case 'length':
          cmp = (a.media?.duration ?? 0) - (b.media?.duration ?? 0);
          break;
        case 'bitrate':
          cmp = (a.media?.bitrate ?? 0) - (b.media?.bitrate ?? 0);
          break;
        case 'complete':
          // Unknown sorts as zero, so the rows showing `?` group together
          // instead of being ordered by a number nobody can see. eMule lands in
          // the same place: its Kad rollup of `FT_COMPLETE_SOURCES` is left at
          // zero, so those rows sort at the bottom too.
          cmp = completeSourcesForSort(a) - completeSourcesForSort(b);
          break;
        case 'codec':
        case 'artist':
        case 'album':
        case 'title': {
          const mine = a.media?.[sortField] ?? '';
          const theirs = b.media?.[sortField] ?? '';
          // Most rows have none: last whichever way the column goes, or the
          // ones that do were pages down.
          if (!mine !== !theirs) return mine ? -1 : 1;
          cmp = sortCollator.compare(mine, theirs);
          break;
        }
        case 'first_seen':
          // A date not known yet sorts as the oldest, so newest-first leads
          // with what has a date.
          cmp = firstSeenOf(a) - firstSeenOf(b);
          break;
      }
      return sortDir === 'asc' ? cmp : -cmp;
    };
    const out = input.slice();
    let sorted = false;
    if (held && heldOrder && heldOrder.sortKey === sortKey && heldOrder.tabId === tabId) {
      holdRowOrder(out, heldOrder.ranks, resultKey, compare);
    } else {
      out.sort(compare);
      sorted = true;
      heldOrder = held ? { sortKey, tabId, ranks: rowRanks(out, resultKey), settled: out.length } : null;
    }
    lastSort = { input, sortKey, tabId, rows: out, sorted, firstSeen };
    return out;
  });

  let filteredResults: SearchResult[] = $derived(sortPass);
  /** Rows at the end of the list only because its order is being held. */
  let unsortedCount = $derived.by(() => {
    const rows = sortPass;
    const held = orderHeld ? heldOrder : null;
    if (!held || held.ranks.size === held.settled) return 0;
    return rows.reduce((n, r) => n + ((held.ranks.get(resultKey(r)) ?? 0) >= held.settled ? 1 : 0), 0);
  });
  let spamHiddenCount = $derived(filterPass.spamCount);
  let ownedHiddenCount = $derived(filterPass.ownedCount);
  /** Rows hidden by both the spam and the owned filter: in neither count. */
  let bothHiddenCount = $derived(filterPass.bothCount);

  /** Already in the library. A download still in progress, or a finished one
   *  whose file has since left the library, is not something we have. Judged
   *  by hash against the library as it is now: the `Local` tag a row got when
   *  the search started, or a download of the file having finished, is only
   *  a fallback until that has been asked, since neither follows the library
   *  and the tag does not cover a copy under another name. */
  function alreadyHave(r: SearchResult): boolean {
    const hash = r.file.hash?.toLowerCase();
    const known = hash ? ownedCache.get(hash) : undefined;
    if (known !== undefined) return known;
    return !!r.result_origin?.includes('Local') || (!!hash && finishedDownloadHashes.has(hash));
  }

  function finishedDownloads(list: readonly Transfer[]): Set<string> {
    const done = new Set<string>();
    for (const t of list) {
      if (t.direction === 'download' && t.status === 'completed' && t.file_hash) {
        done.add(t.file_hash.toLowerCase());
      }
    }
    return done;
  }

  /** The cache starts empty each time the page mounts, so without this a
   *  download that finished while the user was elsewhere showed its row on
   *  return until the library check hid it. Replaced only when its members
   *  change, not on every progress tick of the transfers store. */
  let finishedDownloadHashes = $state.raw(finishedDownloads(get(transfers)));
  $effect(() => {
    const done = finishedDownloads($transfers);
    untrack(() => {
      const prev = finishedDownloadHashes;
      if (done.size === prev.size && [...done].every((h) => prev.has(h))) return;
      finishedDownloadHashes = done;
    });
  });

  /** Library membership by hash, for every tab, until the library changes.
   *  Replaced rather than mutated so the filter pass sees each answer. */
  let ownedCache = $state.raw(new Map<string, boolean>());
  let ownedCheckTimer: ReturnType<typeof setTimeout> | undefined;
  /** When the first check still waiting was asked for: results streaming in
   *  every few hundred ms would otherwise push a plain debounce back forever. */
  let ownedCheckWaitingSince: number | null = null;
  let ownedCacheGeneration = 0;
  const OWNED_CHECK_DEBOUNCE_MS = 500;
  const OWNED_CHECK_MAX_WAIT_MS = 2000;
  const OWNED_CACHE_MAX = 100_000;

  function scheduleOwnedCheck(delayMs = OWNED_CHECK_DEBOUNCE_MS) {
    const now = Date.now();
    ownedCheckWaitingSince ??= now;
    const left = OWNED_CHECK_MAX_WAIT_MS - (now - ownedCheckWaitingSince);
    clearTimeout(ownedCheckTimer);
    ownedCheckTimer = setTimeout(() => void checkOwned(), Math.max(0, Math.min(delayMs, left)));
  }

  /** One check at a time: with a slow library, every results sync asking for
   *  the same unanswered rows again piled up requests of thousands of hashes. */
  let ownedCheckInFlight = false;
  let ownedCheckQueued = false;

  async function checkOwned() {
    ownedCheckWaitingSince = null;
    if (!hideOwned) return;
    if (ownedCheckInFlight) {
      ownedCheckQueued = true;
      return;
    }
    const generation = ownedCacheGeneration;
    const unchecked = [...new Set(
      visibleResults.map((r) => r.file.hash?.toLowerCase()).filter((h): h is string => !!h && !ownedCache.has(h)),
    )];
    if (unchecked.length === 0) return;
    ownedCheckInFlight = true;
    try {
      const owned = await libraryHashesAmong(unchecked);
      if (generation !== ownedCacheGeneration) return;
      // Bounded: a long session of broad searches starts over rather than
      // holding every hash it ever saw.
      const next = ownedCache.size > OWNED_CACHE_MAX ? new Map<string, boolean>() : new Map(ownedCache);
      for (const hash of unchecked) next.set(hash, owned.has(hash));
      ownedCache = next;
    } catch (e) {
      console.warn('search: could not check which results are in the library', e);
    } finally {
      ownedCheckInFlight = false;
      if (ownedCheckQueued && !destroyed) {
        ownedCheckQueued = false;
        scheduleOwnedCheck(0);
      }
    }
  }

  /** The library changed, so every answer may be out of date. The old ones
   *  stay on screen until the re-check lands, rather than every row falling
   *  back to its `Local` tag in between. */
  async function recheckOwned() {
    const generation = ++ownedCacheGeneration;
    const hashes = [...ownedCache.keys()];
    if (!hideOwned || hashes.length === 0) {
      ownedCache = new Map();
      // The bump discarded any first check still in flight.
      if (hideOwned) scheduleOwnedCheck(0);
      return;
    }
    try {
      const owned = await libraryHashesAmong(hashes);
      if (generation !== ownedCacheGeneration) return;
      // Merged, not replaced: a check started after the bump shares this
      // generation, and its answers are newer than anything asked here.
      const next = new Map(ownedCache);
      for (const hash of hashes) next.set(hash, owned.has(hash));
      ownedCache = next;
    } catch (e) {
      console.warn('search: could not re-check the library', e);
      if (generation === ownedCacheGeneration) ownedCache = new Map();
    }
    // A check discarded by the generation bump left its hashes unasked.
    if (generation === ownedCacheGeneration && !destroyed) scheduleOwnedCheck();
  }

  // Results stream in and the filter can be switched on at any time; checked
  // in batches rather than per arriving row. A list with nothing answered yet
  // — the page just mounted over results already in the store, or switched
  // to a tab nobody asked about — is asked at once, since every row is on its
  // fallback until then.
  $effect(() => {
    void visibleResults;
    if (!hideOwned) return;
    untrack(() => {
      const answered = visibleResults.some((r) => {
        const hash = r.file.hash?.toLowerCase();
        return !!hash && ownedCache.has(hash);
      });
      scheduleOwnedCheck(answered ? OWNED_CHECK_DEBOUNCE_MS : 0);
    });
  });

  // A download finishing into the library, or a file leaving it, changes what
  // the filter hides in tabs already open.
  onMount(() => {
    let unlisten: (() => void) | null = null;
    let live = true;
    let changeTimer: ReturnType<typeof setTimeout> | undefined;
    listen('shared-files-changed', (event) => {
      if (isUploadCounterPhase(event.payload)) return;
      // Hashing emits these in a stream; one re-check once it settles.
      clearTimeout(changeTimer);
      changeTimer = setTimeout(() => void recheckOwned(), 1000);
    })
      .then((fn) => { if (live) unlisten = fn; else fn(); })
      .catch((e) => console.warn('search: could not watch the library', e));
    return () => {
      live = false;
      unlisten?.();
      clearTimeout(changeTimer);
      clearTimeout(ownedCheckTimer);
    };
  });

  /* --- Row windowing ---------------------------------------------------
   *
   * Only the rows around the viewport are in the DOM. A tab holds up to
   * `MAX_TAB_RESULTS` (15,000) and every row here is a real `<tr>` with a
   * dozen cells, a download button and its own reactive `@const` block — so
   * with the whole list mounted, anything that invalidated the list walked all
   * of it. Marking one result as spam was the worst case and the reason this
   * exists: with "Hide spam" on it removes a keyed row, which re-runs every
   * surviving row's template and shifts `idx` on all of them. On a large
   * search that froze the window for seconds per click.
   *
   * `content-visibility: auto` used to stand in for this. It skips layout and
   * paint for offscreen rows, which helps scrolling and does nothing for the
   * cost above: the nodes are still created, still keyed, still re-evaluated.
   * The Library table windows its rows for the same reason
   * (`LibraryVirtualTable.svelte`); this is the table-friendly form of it,
   * two spacer rows around a slice, so the sticky header, the fixed column
   * layout and every cell stay exactly as they were.
   *
   * eMule's own search list is a Win32 list control and has never had this
   * problem — but `CSearchListCtrl::OnCommand` still wraps a spam mark in
   * `SetRedraw(false)` and a wait cursor, for the identical reason.
   */
  /** Until a row has been measured. The real height is whatever the row's
   *  tallest cell (the 26px action button plus its padding) comes to under
   *  the user's font and zoom, so it is measured rather than assumed. */
  const DEFAULT_ROW_HEIGHT = 34;
  let resultsScrollEl: HTMLDivElement | undefined = $state(undefined);
  let resultsBodyEl: HTMLTableSectionElement | undefined = $state(undefined);
  let rowHeight = $state(DEFAULT_ROW_HEIGHT);
  let rowWindowStart = $state(0);
  let rowWindowEnd = $state(0);
  let rowWindowRaf: number | null = null;

  /** Columns the table is currently rendering, for the spacer rows' `colspan`:
   *  those shown, the tick box and the download button. */
  let renderedColumnCount = $derived(shownColumns.length + 2);

  /** True once an empty window has scheduled a follow-up measure. Stops that
   *  follow-up from rescheduling itself if the rows are not in the DOM yet. */
  let rowMeasurePending = false;

  function updateRowWindow() {
    const scroller = resultsScrollEl;
    const body = resultsBodyEl;
    const total = filteredResults.length;
    if (!scroller || !body || total === 0) {
      rowWindowStart = 0;
      rowWindowEnd = 0;
      rowMeasurePending = false;
      return;
    }
    // This side owns the measuring, because only this side can read the DOM;
    // `computeRowWindow` and `adoptRowHeight` own the rules and are tested
    // against them. The average, not the first row: one wrapped origin chip
    // or spam badge is taller than its neighbours, and a scrollbar drag jumps
    // straight onto it. Measuring that single row and feeding the height back
    // into the window swapped two slices forever and never returned to the
    // event loop — the reload dialog. The wheel moves a row or two, stays on
    // the same height, and never started the swap.
    const rows = body.querySelectorAll<HTMLElement>('tr.result-row');
    if (rows.length > 0) {
      rowMeasurePending = false;
      const span = rows[rows.length - 1].getBoundingClientRect().bottom - rows[0].getBoundingClientRect().top;
      rowHeight = adoptRowHeight(rowHeight, span / rows.length);
    }
    const { start, end } = computeRowWindow({
      total,
      bodyTop: body.getBoundingClientRect().top - scroller.getBoundingClientRect().top,
      viewportHeight: scroller.clientHeight,
      rowHeight,
    });
    rowWindowStart = start;
    rowWindowEnd = end;
    // The first pass often runs before any result row is mounted, so it can
    // only guess the height. One follow-up frame measures the rows it just
    // asked for. Not on every window after that: measuring the slice a new
    // height selects is the loop above.
    if (rows.length === 0 && end > start && !rowMeasurePending) {
      rowMeasurePending = true;
      scheduleRowWindowUpdate();
    }
  }

  function scheduleRowWindowUpdate() {
    if (rowWindowRaf !== null) return;
    if (typeof requestAnimationFrame !== 'function') {
      updateRowWindow();
      return;
    }
    rowWindowRaf = requestAnimationFrame(() => {
      rowWindowRaf = null;
      if (!destroyed) updateRowWindow();
    });
  }

  let windowedResults = $derived(filteredResults.slice(rowWindowStart, rowWindowEnd));
  let rowsBelowWindow = $derived(Math.max(0, filteredResults.length - rowWindowEnd));

  $effect(() => {
    // The list or the elements changed; the scrollport did not, so this is the
    // one path that does not go through the scroll handler. `rowHeight` is
    // not read here. `updateRowWindow` writes it, and subscribing would run
    // this again on that write — a new height selects different rows, which
    // measure differently, and a scrollbar jump between those two heights
    // never returns.
    void filteredResults;
    void resultsScrollEl;
    void resultsBodyEl;
    untrack(() => updateRowWindow());
  });

  $effect(() => {
    const el = resultsScrollEl;
    if (!el || typeof ResizeObserver === 'undefined') return;
    // Through the scheduler, not straight into `updateRowWindow`. Measuring
    // synchronously from inside the observer callback forced three layout reads
    // and wrote `$state` per observation, and it can feed itself: a new row
    // window changes the content height, which can bring a scrollbar in or out
    // and so change the `clientHeight` this reads — the observation that
    // re-observes. The rAF coalescing is what stops that becoming a loop, and it
    // is the same path the scroll handler already takes.
    const ro = new ResizeObserver(() => scheduleRowWindowUpdate());
    ro.observe(el);
    return () => ro.disconnect();
  });

  // O(1) instead of two more full scans of `filteredResults`. The effect below
  // reconciles `checkedKeys` down to the visible set on every change, and
  // every write to it (`toggleCheck`, `toggleCheckAll`) only ever adds keys
  // taken from `filteredResults` — so the set is a subset of what's on screen
  // and its size alone answers both questions. This is the same invariant the
  // existing `checkedCount` toolbar counter already depends on.
  let allFilteredChecked = $derived(
    filteredResults.length > 0 && checkedCount === filteredResults.length
  );
  let someFilteredChecked = $derived(checkedCount > 0);
  let selectAllCheckbox: HTMLInputElement | undefined = $state(undefined);
  $effect(() => {
    if (selectAllCheckbox) {
      selectAllCheckbox.indeterminate = someFilteredChecked && !allFilteredChecked;
    }
  });
  // Keep the checked set confined to currently-visible results. A row can
  // be checked and then hidden by a filter change; without this the bulk
  // toolbar would count it ("N selected") while `downloadChecked` — which
  // only iterates `filteredResults` — would silently skip it, so the count
  // overstated what actually downloads. Reconciling to the visible set
  // (as the transfers page does for its selection) keeps `checkedCount`
  // and the bulk action in agreement. `untrack` so writing `checkedKeys`
  // here doesn't retrigger this effect.
  $effect(() => {
    const rows = filteredResults;
    untrack(() => {
      // Nothing ticked means nothing to reconcile, and that is the state the
      // page is in for all but a few seconds of its life — worth skipping the
      // whole-list key scan for. (Matches the old behaviour exactly: with an
      // empty set the loop below found nothing to drop either.)
      if (checkedKeys.size === 0) return;
      const visible = new Set(rows.map((r) => resultKey(r)));
      let changed = false;
      const next = new Set<string>();
      for (const k of checkedKeys) {
        if (visible.has(k)) next.add(k);
        else changed = true;
      }
      if (changed) {
        checkedKeys = next;
        if (lastCheckedKey && !visible.has(lastCheckedKey)) lastCheckedKey = null;
      }
    });
  });

  // Late results and progress push the completion fallback back.
  $effect(() => {
    for (const tab of $searchTabs) {
      if (!tab.isSearching) continue;
      if (!searchInvokeSettled.has(tab.requestId)) continue;
      void tab.results.length;
      void tab.progress?.results_so_far;
      void tab.progress?.phase;
      untrack(() => armSearchCompletionFallback(tab.requestId, tab.method));
    }
  });

  function shortenTabLabel(s: string, max = 28): string {
    const t = s.trim() || '—';
    return t.length <= max ? t : `${t.slice(0, max - 1)}…`;
  }

  /**
   * Turn a size box's number and unit into a byte count the backend can accept.
   *
   * The boxes are `step="any"`, so `1.5` GB is a legitimate thing to type — but
   * `search_files` declares `min_size` / `max_size` as `Option<u64>`, and serde
   * rejects a JSON float outright ("invalid type: floating point `104857.6`,
   * expected u64"). That error comes from argument deserialization, so it fires
   * before the command body runs: typing `0.1` into Min Size made *every*
   * search, on every network, fail with an unhelpful invalid-argument message
   * and no results. And because the box is persisted to `localStorage` and
   * restored behind nothing stricter than `Number.isFinite`, it stayed broken
   * across restarts until someone thought to clear the field.
   *
   * `clampFilterBytes` rounds, then holds the count to `MAX_SAFE_INTEGER`.
   */
  function sizeToBytes(value: number | null, unit: number): number | undefined {
    if (value === null) return undefined;
    return clampFilterBytes(value * unit);
  }

  /** Min size above max size: no file passes both, so the table would show
   *  nothing and a search could only come back empty. */
  let sizeRangeInvalid = $derived(
    sizeRangeInverted(sizeToBytes(filterMinSize, filterMinUnit), sizeToBytes(filterMaxSize, filterMaxUnit)),
  );

  /** Split a byte count back into the number and unit the size boxes hold. */
  function sizeToInput(
    bytes: number | undefined,
    fallbackUnit: number,
  ): { value: number | null; unit: number } {
    if (bytes === undefined || !Number.isFinite(bytes) || bytes <= 0) {
      return { value: null, unit: fallbackUnit };
    }
    // Largest unit that divides evenly, so 1 GB comes back as "1 GB" rather
    // than "1073741824 B".
    for (let i = SIZE_UNITS.length - 1; i >= 0; i--) {
      const unit = SIZE_UNITS[i].value;
      if (bytes % unit === 0) return { value: bytes / unit, unit };
    }
    return { value: bytes, unit: 1 };
  }

  /**
   * Point the method dropdown, the wire file type and the size / extension /
   * sources boxes back at the search the selected tab actually ran.
   *
   * These controls are shared by every tab, so leaving them alone meant the
   * panel described the *last* search while the table showed a different one.
   * That is not only confusing: the same boxes post-filter the rows on screen,
   * so a narrowing left over from another tab silently hid hits this one had
   * found, and pressing Search re-ran the dropdowns rather than the tab.
   *
   * The client-only view controls — text filter, min complete sources, column,
   * hide spam — are left as the user set them. They are a lens over whatever is
   * on screen rather than part of the search that was sent.
   */
  function restoreTabSearchParams(tab: SearchTab) {
    searchMethod = tab.related ? chosenSearchMethod : tab.method;
    searchFileType = tab.fileType ?? '';
    // Same rule as `handleSearch`: Program clears the local type filter so the
    // Arc/Iso hits a Pro-wire search brings back stay visible.
    filterType = searchFileType === 'Pro' ? '' : searchFileType;
    filterExtension = tab.filters?.fileExtension ?? '';
    const min = sizeToInput(tab.filters?.minSize, filterMinUnit);
    filterMinSize = min.value;
    filterMinUnit = min.unit;
    const max = sizeToInput(tab.filters?.maxSize, filterMaxUnit);
    filterMaxSize = max.value;
    filterMaxUnit = max.unit;
    filterMinSources = clampMinSources(tab.filters?.minAvailability) ?? null;
  }

  /** The panel controls a search reads, so a search started on another tab's
   *  behalf can hand them back if it is refused. */
  function snapshotSearchPanel(): () => void {
    const s = {
      barQuery, searchMethod, searchFileType, filterType, filterExtension,
      filterMinSize, filterMinUnit, filterMaxSize, filterMaxUnit, filterMinSources,
    };
    return () => {
      barQuery = s.barQuery;
      searchMethod = s.searchMethod;
      searchFileType = s.searchFileType;
      filterType = s.filterType;
      filterExtension = s.filterExtension;
      filterMinSize = s.filterMinSize;
      filterMinUnit = s.filterMinUnit;
      filterMaxSize = s.filterMaxSize;
      filterMaxUnit = s.filterMaxUnit;
      filterMinSources = s.filterMinSources;
    };
  }

  /** The strip shows two rows of tabs; keep the one on screen among them. By
   *  its own scroll, not `scrollIntoView`, which would move the page too. */
  let tabStripEl: HTMLDivElement | undefined = $state();
  $effect(() => {
    const id = $activeSearchTabId;
    const strip = tabStripEl;
    if (!id || !strip) return;
    void tick().then(() => {
      const el = strip.querySelector(`[data-search-tab-id="${CSS.escape(id)}"]`)?.closest('.search-tab');
      if (!el) return;
      const box = strip.getBoundingClientRect();
      const tab = el.getBoundingClientRect();
      if (tab.top < box.top) strip.scrollTop -= box.top - tab.top + 8;
      else if (tab.bottom > box.bottom) strip.scrollTop += tab.bottom - box.bottom + 10;
    });
  });

  function selectSearchTab(tabId: string) {
    // Clicking the tab already shown is not a switch, and must not throw away
    // its ticks, selection and filter edits as one.
    if (tabId === get(activeSearchTabId)) return;
    setActiveSearchTab(tabId);
    stagedExtension = '';
    // The scroller is shared by every tab; left where it was, a long tab
    // opened at the previous one's offset, thousands of rows in. Each tab
    // opens where it was last scrolled to instead.
    restoreTabScroll(tabId);
    const t = get(searchTabs).find((x) => x.id === tabId);
    if (t) {
      barQuery = t.query;
      restoreTabSearchParams(t);
    }
    selectedResultKey = null;
    notes = [];
    notesRequestId += 1;
    loadingNotes = false;
    spamExplainLoading = false;
    spamExplainError = null;
    clearChecked();
    closeContextMenu();
  }

  /**
   * Arrow-key navigation across search tabs: Left/Right move, Home/End jump to ends, and focus follows
   * selection so the selected tab is always the one activated.
   */
  function onTabKeydown(e: KeyboardEvent, tabId: string) {
    const tabs = get(searchTabs);
    if (tabs.length === 0) return;
    const idx = tabs.findIndex((t) => t.id === tabId);
    if (idx === -1) return;
    let target = -1;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      target = (idx + 1) % tabs.length;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      target = (idx - 1 + tabs.length) % tabs.length;
    } else if (e.key === 'Home') {
      target = 0;
    } else if (e.key === 'End') {
      target = tabs.length - 1;
    } else {
      return;
    }
    e.preventDefault();
    const nextTab = tabs[target];
    if (!nextTab) return;
    selectSearchTab(nextTab.id);
    requestAnimationFrame(() => {
      const el = document.querySelector<HTMLButtonElement>(
        `[data-search-tab-id="${nextTab.id}"]`,
      );
      el?.focus();
    });
  }

  /** Tab strip text. A related search is labelled by what it went looking for
   *  rather than by the seed filename: release names are long enough that every
   *  such tab truncated to the same unreadable prefix, while the derived title
   *  has already had all of that metadata stripped off it. */
  function searchTabLabel(tab: SearchTab): string {
    if (!tab.related) return shortenTabLabel(tab.query);
    // No derived title means the co-share request is the whole search, which is
    // the normal case on a server that can answer it. eMule names such a tab
    // after the seed files ("Related: <names>", its `strSpecialTitle`), and so
    // do we — it is the only thing left to tell two of them apart.
    const title = tab.related.queryLabel || tab.related.seedLabel;
    if (!title) return m.search_related_tab_label();
    return shortenTabLabel(m.search_related_tab_label_named({ title }));
  }

  /** Tooltip for a tab: the query for a normal search, and for a related search
   *  the seed file plus which signals it used and the keywords they derived —
   *  which is the only place that is discoverable. */
  function searchTabTitle(tab: SearchTab): string {
    if (!tab.related) return tab.query;
    const signals = conjunctionList.format(tab.related.kinds.map(relationKindLabel));
    const base = m.search_related_tab_title({ file: tab.related.seedLabel, signals });
    return tab.query ? `${base}\n${m.search_related_tab_query({ query: tab.query })}` : base;
  }

  /**
   * Run a finished tab's search again, with its own network, type and filters,
   * in its place in the strip. The filter panel is shared by every tab and
   * `handleSearch` reads it, so the tab's search goes into the panel first —
   * where the new tab, selected once it opens, then finds it, as a tab switch
   * would have left it.
   */
  function searchAgain(tab: SearchTab) {
    if (tab.isSearching || tab.related || !tab.query) return;
    const restorePanel = snapshotSearchPanel();
    barQuery = tab.query;
    restoreTabSearchParams(tab);
    // `handleSearch` refuses this one without a word, as it does for Enter,
    // because the Search button is disabled for it and the readiness hint
    // explains why; neither speaks for a tab the button may not be shown for.
    if (searchSubmitBlocked) {
      restorePanel();
      addToast('warning', searchNetworkHint(tab.method));
      return;
    }
    if (!handleSearch(tab.query, undefined, tab.id)) {
      restorePanel();
      return;
    }
    clearSearchTimeoutForRequest(tab.requestId);
    refocusIfLost(() => searchTabButton(get(activeSearchTabId)));
  }

  function requestCloseSearchTab(tab: SearchTab) {
    // Only confirm when closing would lose work: an in-flight search or
    // accumulated results. A closed, empty tab is always one click to drop,
    // and so is any tab for someone who turned the question off.
    const hasResults = tab.results.length > 0;
    if ((!tab.isSearching && !hasResults) || get(appSettings)?.confirm_close_search_tab === false) {
      performCloseSearchTab(tab);
      return;
    }
    pendingConfirm = { kind: 'close-tab', tab };
    confirmKind = 'close-tab';
    confirmTitle = tab.isSearching ? m.search_confirm_stop_close() : m.search_confirm_close_tab();
    const preview = tab.query.length > 60 ? `${tab.query.slice(0, 59)}…` : tab.query;
    confirmMessage = tab.isSearching
      ? m.search_confirm_stop_message({ preview })
      : plural(tab.results.length, {
          one: () => m.search_confirm_close_message_one({ preview, count: formatNumber(tab.results.length) }),
          oneShowsCount: true,
          other: () => m.search_confirm_close_message_other({ preview, count: formatNumber(tab.results.length) }),
        });
    confirmOpen = true;
  }

  /** Asks once for all of them, whatever `confirm_close_search_tab` says: one
   *  click here can lose every search there is. */
  function requestCloseAllSearchTabs() {
    const tabs = get(searchTabs);
    const ids = tabs.map((t) => t.id);
    if (!tabs.some((t) => t.isSearching || t.results.length > 0)) {
      performCloseAllSearchTabs(ids);
      return;
    }
    pendingConfirm = { kind: 'close-all-tabs', ids };
    confirmKind = 'close-all-tabs';
    confirmTitle = m.search_confirm_close_all_title();
    confirmMessage = m.search_confirm_close_all_message({ count: formatNumber(ids.length) });
    confirmOpen = true;
  }

  /** The tabs that were asked about: one opened since stays. The one on screen
   *  goes last, so the page is not switched through each of the others. */
  function performCloseAllSearchTabs(ids: string[]) {
    const active = get(activeSearchTabId);
    const closing = get(searchTabs).filter((t) => ids.includes(t.id));
    for (const tab of [...closing.filter((t) => t.id !== active), ...closing.filter((t) => t.id === active)]) {
      performCloseSearchTab(tab);
    }
    refocusIfLost(queryInput);
  }

  function performCloseSearchTab(tab: SearchTab) {
    clearSearchTimeoutForRequest(tab.requestId);
    const wasActive = get(activeSearchTabId) === tab.id;
    closeSearchTab(tab.id);
    searchPageView.scrollByTab.delete(tab.id);
    // Its × went with it.
    refocusIfLost(() => searchTabButton(get(activeSearchTabId)));
    // The closed tab's result hashes are no longer referenced; drop their
    // history bookkeeping so it doesn't accumulate across the session.
    pruneHistoryToVisible();
    // A background tab closing leaves the one on screen as it was.
    if (!wasActive) return;
    stagedExtension = '';
    selectedResultKey = null;
    notes = [];
    notesRequestId += 1;
    loadingNotes = false;
    spamExplainLoading = false;
    spamExplainError = null;
    clearChecked();
    closeContextMenu();
    restoreTabScroll(get(activeSearchTabId));
    const next = get(activeSearchTabId);
    if (next) {
      const nt = get(searchTabs).find((x) => x.id === next);
      if (nt) {
        barQuery = nt.query;
        // Closing a tab selects a neighbour, which is a tab switch by another
        // route — so the panel has to follow it here too, or it would go on
        // describing (and filtering by) the search that was just closed.
        restoreTabSearchParams(nt);
      }
    }
  }

  /**
   * Run a search.
   *
   * `plan` is set only when this is a "find related files" search, in which case
   * `query` is the keyword query the backend derived from the seed file rather
   * than anything the user typed. Related searches deliberately reuse this whole
   * function — the tab strip, the timeout watchdogs, the streaming merge and the
   * completion fallback all have to behave identically — and differ only in what
   * they send (seed hashes alongside the query), how the tab is labelled, and
   * that they may legitimately have no keywords at all when the co-share request
   * is carrying the search.
   *
   * Returns whether the search started, which it does — tab open, request
   * sent — before returning; the rest of it runs on without the caller.
   *
   * `replaceTabId` is Search again: the new tab takes that one's place, and an
   * extension staged for the next typed search stays staged.
   */
  function handleSearch(query: string, plan?: RelatedPlan, replaceTabId?: string): boolean {
    const staged = plan || replaceTabId ? '' : stagedExtension;
    // A related search runs on the server whatever the dropdown says — see
    // `RELATED_SEARCH_METHOD` for why — so it also skips the gate below, which
    // reads that dropdown. Its readiness is the server session, and it is
    // checked by `methodAllowed` further down like any server search.
    const method: SearchMethod = plan ? RELATED_SEARCH_METHOD : searchMethod;
    // The Search button is disabled in exactly these states, but pressing
    // Enter in the query box reaches this function directly — so without the
    // same gate, clicking did nothing while Enter popped the "no network"
    // dialog. The readiness hint above the results already explains every one
    // of these states on screen, so refusing quietly is the consistent
    // behaviour rather than a silent dead end.
    if (!plan && searchSubmitBlocked) {
      return false;
    }
    // Clamp the query length before it reaches IPC: ed2k search keywords are
    // short, and an unbounded string is a needless payload/edge-case vector.
    const q = clampQueryBytes(query.trim());
    // A related search carries no filters, because eMule's carries none:
    // `CSearchResultsWnd::SearchRelatedFiles` fills in an expression and a tab
    // title and leaves every filter field of a fresh `SSearchParams` at zero.
    // Ours share one filter panel across tabs, so a "Video" or a min-size left
    // over from the last hand-typed search would narrow a related search twice
    // over — as constraints on the wire, and again as the client-side filter
    // over the results — and hide the very files the seed went looking for.
    // Applied to the panel only once the search is past every gate below: a
    // refused one must leave the filters the user is looking at alone.
    const applyPanelFilters = () => {
      if (plan) {
        clearRelatedSearchFilters();
      } else {
        // eMule/backend: Program clears the local type filter so Arc/Iso hits
        // from a Pro-wire search remain visible. Keep Arc/Iso as client filters.
        filterType = searchFileType === 'Pro' ? '' : searchFileType;
      }
    };
    const wireFileType = plan ? undefined : searchFileType || undefined;
    // `sizeToBytes` rounds and bounds; NaN, Infinity (e.g. "1e400") and
    // negatives all come back as `undefined`, which is the same "no constraint"
    // the boxes mean when empty.
    const parsedMinSize = sizeToBytes(filterMinSize, filterMinUnit);
    const parsedMaxSize = sizeToBytes(filterMaxSize, filterMaxUnit);
    const searchFilterSnapshot: import('$lib/api/search').SearchFilters = plan
      ? {}
      : {
          fileExtension: filterExtension.trim() || staged || undefined,
          minSize: parsedMinSize,
          maxSize: parsedMaxSize,
          minAvailability: clampMinSources(filterMinSources),
        };
    // Nothing can pass both, so the search could only come back empty and the
    // table would hide whatever it found. The panel says why; open it so the
    // message is on screen.
    if (!plan && sizeRangeInverted(parsedMinSize, parsedMaxSize)) {
      showAdvancedFilters = true;
      addToast('warning', m.search_size_range_invalid());
      return false;
    }
    // A related search whose seed filename yielded no searchable word is still
    // runnable when the server can answer the co-share request from the hashes
    // alone, so it is exempt from the "type something" and "needs a keyword"
    // gates that a hand-typed query has to pass.
    const coShareOnly = !!plan && plan.co_share_hashes.length > 0 && !plan.query;
    if (!q && !coShareOnly && !hasSearchFilters(searchFilterSnapshot, wireFileType)) {
      // Pressing Search on an empty box used to do nothing at all — no tab, no
      // message, indistinguishable from a broken button. The Search button is
      // only disabled for a missing network, which the readiness hint explains
      // on screen; this state has nothing else saying it.
      addToast('warning', m.search_enter_query());
      return false;
    }
    // Checked before the keyword floor below, which a directive passes: its
    // text tokenizes into `ed2k` plus the hash, both comfortably over 3 bytes.
    if ((method === 'kad' || method === 'ember') && isServerDirectiveQuery(q)) {
      addToast('warning', m.search_directive_server_only());
      return false;
    }
    if ((method === 'kad' || method === 'ember') && !queryHasNetworkKeyword(q)) {
      addToast('warning', m.search_needs_keyword());
      return false;
    }
    // A bare `.mp3` names a token the publisher stripped before indexing, so on
    // a keyword DHT it walks a key nobody wrote. The extension is still a usable
    // *filter* — Ember sends it to the responders — so keep it for the next
    // search and ask for the word the walk needs, rather than running a search
    // that can only return the user's own library. Not into the Extension box:
    // that also filters the tab on screen, which this query was not about.
    {
      const bare = method === 'kad' || method === 'ember' ? extensionOnlyQueryToken(q) : null;
      if (bare) {
        if (filterExtension.trim()) {
          // The box already filters the tab on screen; changing it is visible,
          // where a staged value behind it would be overruled without a word.
          filterExtension = bare;
          stagedExtension = '';
          addToast('info', m.search_extension_filter_set({ ext: bare }));
        } else {
          stagedExtension = bare;
          addToast('info', m.search_extension_staged({ ext: bare }));
        }
        searchBar?.focusInput();
        return false;
      }
    }
    // Gate by the selected search method — KAD-only needs KAD, server-only
    // needs the eD2K server, Ember-only needs Ember peers, global needs
    // any of KAD / server / Ember.
    const kadUp = $networkStats.status === 'connected';
    const serverUp = $serverStatus === 'connected';
    const emberJoining = emberContacts === 0 && !emberJoinTimedOut;
    // Unknown readiness counts as allowed here for the same reason it does in
    // `searchSubmitBlocked`: refusing would report "no peers" for what is
    // really a dead diagnostics command.
    const emberReady = emberSearchAllowed;
    const emberNoPeers = emberContacts === 0 && emberJoinTimedOut;
    const methodAllowed =
      method === 'kad' ? kadUp :
      method === 'server' ? serverUp :
      method === 'ember' ? emberReady :
      kadUp || serverUp || emberReady;
    if (!methodAllowed) {
      // Joining / timed out with zero Ember contacts: keep the muted hint
      // only when Ember is the method that would have been used. KAD-only
      // and server-only still raise the disconnected dialog.
      const emberIsTheOnlyCandidate =
        method === 'ember' || (method === 'global' && !kadUp && !serverUp);
      if (emberIsTheOnlyCandidate && (emberJoining || emberNoPeers)) {
        return false;
      }
      networkAlertMethod = method;
      networkAlertOpen = true;
      return false;
    }
    applyPanelFilters();
    if (staged) {
      // The search carries it, so the panel shows it as the new tab's filter,
      // as selecting that tab later would.
      if (!filterExtension.trim()) filterExtension = staged;
      stagedExtension = '';
    }
    const previousSearching = get(searchTabs).filter((t) => t.isSearching);
    for (const t of previousSearching) {
      searchInvokeSettled.add(t.requestId);
      clearSearchTimeoutForRequest(t.requestId);
      flushPendingSearchResults(t.requestId);
      // `openSearchTab` is about to rotate this tab's id, so nothing will ever
      // consult the entry again. Every other settle path prunes the set; this
      // one grew it by an id per superseded search until the page unmounted.
      forgetSettledRequest(t.requestId);
    }
    // `probes` is ordered most-specific-first, so the first one carrying a query
    // is the best one-line answer to "what is this tab looking for".
    const relatedInfo: RelatedSearchInfo | undefined = plan
      ? {
          seedLabel: plan.seed_label,
          queryLabel: plan.probes.find((p) => p.query)?.query ?? '',
          kinds: plan.probes.map((p) => p.kind),
        }
      : undefined;
    const { requestId, stoppedOthers, evicted } = openSearchTab(q, method, wireFileType, searchFilterSnapshot, relatedInfo, replaceTabId);
    if (stoppedOthers) {
      addToast('info', m.search_previous_stopped());
    }
    for (const closed of evicted) {
      addToast('info', m.search_tab_evicted({ label: searchTabLabel(closed), max: formatNumber(MAX_SEARCH_TABS) }));
    }
    closeFileDetails();
    notes = [];
    clearChecked();
    closeContextMenu();
    let timeoutSec = searchTimeoutSecs;
    const searchPromise = searchFiles(q, method, requestId, wireFileType, searchFilterSnapshot, plan
      ? { relatedHashes: plan.co_share_hashes, excludeHashes: plan.exclude_hashes }
      : undefined);

    // Arm the watchdog once and expose a re-arm helper. getSettings() runs in
    // parallel with the search so a slow settings fetch can never block (and
    // therefore never race against) the search result path. If the search
    // settles first the watchdog is cleared by the success/error branch below
    // and the settings promise becomes a no-op.
    const armTimeout = (timeoutSecs: number) => {
      clearSearchTimeoutForRequest(requestId);
      const secs = searchWatchdogSecs(timeoutSecs);
      searchTimeouts.set(
        requestId,
        setTimeout(async () => {
          searchTimeouts.delete(requestId);
          try { await cancelSearch(requestId); } catch { /* best effort */ }
          // Same discard protocol as Stop: rotate the id so the cancel
          // oneshot cannot merge into this tab, keep streamed rows, and
          // only show a timeout error when the tab is still empty.
          searchInvokeSettled.add(requestId);
          flushPendingSearchResults(requestId);
          patchSearchTabByRequestId(requestId, (tab) => {
            if (!tab.isSearching) return tab;
            return {
              ...tab,
              requestId: newSearchNonce(),
              isSearching: false,
              progress: null,
              error: tab.results.length > 0 ? null : m.search_timeout_error({ secs }),
              interruption: tab.results.length > 0 ? m.search_timeout_error({ secs }) : undefined,
            };
          });
          forgetSettledRequest(requestId);
        }, secs * 1000),
      );
    };
    armTimeout(timeoutSec);

    getSettings()
      .then((s) => {
        if (searchInvokeSettled.has(requestId)) return;
        if (!searchTimeouts.has(requestId)) return; // search already finished
        if (s.search_timeout_secs !== timeoutSec) {
          timeoutSec = s.search_timeout_secs;
          searchTimeoutSecs = timeoutSec;
          armTimeout(timeoutSec);
        }
        // spamProfile tracks $appSettings reactively
      })
      .catch(() => {
        /* use cached timeout already set */
      });

    void settleSearchInvoke(searchPromise, requestId, method);
    return true;
  }

  /** The rest of `handleSearch`, once the search is under way: what its
   *  invoke's reply or failure does to the tab. */
  async function settleSearchInvoke(searchPromise: Promise<SearchResult[]>, requestId: number, method: SearchMethod) {
    try {
      const results = await searchPromise;
      // Search succeeded — cancel the long timeout watchdog so it doesn't
      // fire later and call cancelSearch() against a request the backend has
      // already closed, then arm a short completion fallback so a dropped
      // `search-complete` event can't leave the spinner stuck forever.
      searchInvokeSettled.add(requestId);
      clearSearchTimeoutForRequest(requestId);
      flushPendingSearchResults(requestId);
      // Stop, Clear and a newer search all rotate the tab's id and then cancel,
      // which is what resolves this invoke — after they pruned the id, so the
      // `add` above put it back for good.
      if (!get(searchTabs).some((t) => t.requestId === requestId)) {
        forgetSettledRequest(requestId);
        return;
      }
      if (results && results.length > 0) {
        appendSearchResults(requestId, results);
      }
      armSearchCompletionFallback(requestId, method);
    } catch (e: unknown) {
      searchInvokeSettled.add(requestId);
      clearSearchTimeoutForRequest(requestId);
      flushPendingSearchResults(requestId);
      if (!get(searchTabs).some((t) => t.requestId === requestId)) {
        forgetSettledRequest(requestId);
        return;
      }
      const msg = translateError(e, m.search_failed());
      console.error('Search failed:', e);
      patchSearchTabByRequestId(requestId, (tab) => ({
        ...tab,
        isSearching: false,
        progress: null,
        error: tab.results.length > 0 ? null : msg,
        interruption: tab.results.length > 0 ? msg : undefined,
      }));
      forgetSettledRequest(requestId);
    }
  }

  /*
   * A related search planned elsewhere (the Transfers or Library context menu,
   * or this page's own) arrives through `pendingRelatedSearch`.
   *
   * It is held while the server session is still coming up rather than
   * consumed on arrival: navigating here from another page can land mid
   * handshake, and starting then would raise the "no server" dialog on a
   * server that is seconds from being connected. This re-runs the moment that
   * resolves. A server that is simply not connected is not waited for — the
   * dialog from `handleSearch` is the answer there, the same one a manual
   * server search gets, and a related search cannot run without one.
   *
   * Deliberately not `searchSubmitBlocked`: that reads the method dropdown,
   * which a related search ignores, so an Ember-only user sitting on Ember
   * would have had theirs parked here indefinitely.
   */
  $effect(() => {
    const pending = $pendingRelatedSearch;
    if (!pending || $serverStatus === 'connecting') return;
    pendingRelatedSearch.set(null);
    // The keyword fallback's derived query goes in the box so it is visible and
    // editable, since results for a query the user never saw are otherwise
    // unexplainable. A co-share request has no such form: `related::<hash>` is
    // what goes on the wire, and typing that back in would be shredded by the
    // keyword parser — so the box is left empty and the tab label and tooltip
    // carry the explanation instead.
    barQuery = pending.plan.query ?? '';
    void handleSearch(barQuery, pending.plan);
  });

  /** One search result as a related-search seed. */
  function relatedSeed(result: SearchResult) {
    return {
      hash: result.file.hash,
      name: result.file.name,
      artist: result.media?.artist ?? null,
      album: result.media?.album ?? null,
    };
  }

  /** Find files related to `result` — the search-results context menu action. */
  async function findRelated(result: SearchResult) {
    closeContextMenu();
    await startRelatedSearch([relatedSeed(result)]);
  }

  /**
   * Find files related to all the ticked rows at once.
   *
   * eMule's menu item works on the whole selection — `CSearchListCtrl` hands
   * `SearchRelatedFiles` its `selectedList` — and one co-share request can name
   * several hashes (eserver 17.14 and later), so the server is asked about them
   * together rather than once per file.
   */
  async function findRelatedChecked() {
    closeContextMenu();
    await startRelatedSearch(
      filteredResults.filter((r) => checkedKeys.has(resultKey(r))).map(relatedSeed),
    );
  }

  /**
   * Search More: carry on the active tab's finished search where it stopped,
   * on the networks that can give more (the eD2K servers it did not reach, the
   * connected server's next pages). New rows land in the same tab, merged with
   * the ones it already has; Stop works on it as on any search.
   */
  let searchMoreBusy = $state(false);
  const continuedRequestIds = continuedSearchRequests;
  async function continueSearch() {
    const t = activeTab;
    if (!t || t.isSearching || !t.canSearchMore || searchMoreBusy) return;
    const requestId = t.requestId;
    searchMoreBusy = true;
    refocusIfLost(() => resultsTableEl ?? queryInput());
    // Shown as searching straight away, so a second click has nothing to press.
    patchSearchTabByRequestId(requestId, (tab) => ({
      ...tab,
      isSearching: true,
      canSearchMore: false,
      progress: null,
      error: null,
      interruption: undefined,
    }));
    // Before the invoke: Stop is offered from here on, and must already know
    // to keep this id.
    continuedRequestIds.add(requestId);
    try {
      const outcome = await searchMore(requestId);
      // Not in the set any more: Stop came while the invoke was out, and has
      // settled the tab already.
      if (!outcome.started) {
        if (continuedRequestIds.delete(requestId)) {
          const waiting = outcome.not_connected;
          patchSearchTabByRequestId(requestId, (tab) => ({
            ...tab,
            isSearching: false,
            canSearchMore: waiting,
            interruption: t.interruption,
          }));
          addToast('info', waiting ? m.search_network_need_server_hint() : m.search_more_nothing_left());
        }
        return;
      }
      if (!continuedRequestIds.has(requestId)) return;
      // There is no invoke left to wait on: `search-complete` ends it, and the
      // fallback covers that event going missing.
      searchInvokeSettled.add(requestId);
      armSearchCompletionFallback(requestId, t.method);
      addToast(
        'info',
        outcome.servers > 0
          ? plural(outcome.servers, {
              one: () => m.search_more_asking_one({ count: formatNumber(outcome.servers) }),
              oneShowsCount: true,
              other: () => m.search_more_asking_other({ count: formatNumber(outcome.servers) }),
            })
          : m.search_more_asking_server(),
      );
    } catch (e: unknown) {
      continuedRequestIds.delete(requestId);
      patchSearchTabByRequestId(requestId, (tab) => ({
        ...tab,
        isSearching: false,
        canSearchMore: true,
        interruption: t.interruption,
      }));
      addToast('error', translateError(e, m.search_more_failed()));
    } finally {
      searchMoreBusy = false;
    }
  }

  // `tabId` defaults to the active tab (toolbar Stop button), but a search
  // running in a background tab previously had no way to be stopped without
  // switching to it first — the tab strip's per-tab stop control below
  // passes its own tab's id explicitly.
  async function stopSearch(tabId?: string) {
    const t = tabId != null ? get(searchTabs).find((tab) => tab.id === tabId) ?? null : activeTab;
    if (!t?.isSearching) return;
    // The Stop pressed goes with the search it stopped.
    refocusIfLost(() => (tabId != null ? searchTabButton(tabId) : resultsTableEl ?? queryInput()));
    const stoppedId = t.requestId;
    clearSearchTimeoutForRequest(stoppedId);
    // The tab stops now; the cancel, which a busy network can hold for ten
    // seconds, is waited on only to say whether it got through.
    const continued = continuedRequestIds.delete(stoppedId);
    flushPendingSearchResults(stoppedId);
    if (continued) {
      // No `search_files` answer is left to discard, so the id stays and the
      // `search-complete` the cancel emits says whether Search More can
      // carry on. Until then its rows wait outside the tab.
      stoppingSearchRequests.add(stoppedId);
      patchSearchTabByRequestId(stoppedId, (tab) => ({
        ...tab,
        isSearching: false,
        progress: null,
        interruption: m.search_interrupted_by_stop(),
      }));
    } else {
      // Same discard protocol as `performClearResults`: the backend answers a
      // cancel by resolving the pending `search_files` oneshot with everything
      // it collected so far, so without rotating the id that payload merges
      // into the tab the user just stopped. Results already shown are kept —
      // this is Stop, not Clear. Nor is there anything left to continue: the
      // backend forgets a search stopped this way.
      searchInvokeSettled.add(stoppedId);
      patchSearchTabByRequestId(stoppedId, (tab) => ({
        ...tab,
        requestId: newSearchNonce(),
        isSearching: false,
        progress: null,
        canSearchMore: false,
        interruption: m.search_interrupted_by_stop(),
      }));
    }
    forgetSettledRequest(stoppedId);
    try {
      await cancelSearch(stoppedId);
    } catch (e) {
      console.error('Failed to cancel search:', e);
      // The backend `try_send`s the cancel, so a full command channel drops it,
      // and the search keeps running server-side while every result it finds
      // is discarded — the user should know the stop didn't reach the network.
      addToast('warning', m.search_stop_failed());
      // A continued search kept its id, and its rows would go on landing.
      if (continued) {
        stoppingSearchRequests.delete(stoppedId);
        patchSearchTabByRequestId(stoppedId, (tab) => ({
          ...tab,
          requestId: newSearchNonce(),
          canSearchMore: false,
        }));
      }
    }
  }

  function dismissTabError() {
    const id = get(activeSearchTabId);
    if (!id) return;
    // The banner goes, not the reason: an empty tab would otherwise say the
    // search found nothing.
    searchTabs.update((tabs) => tabs.map((tab) =>
      tab.id === id ? { ...tab, error: null, interruption: tab.interruption ?? tab.error ?? undefined } : tab));
    refocusIfLost(() => resultsTableEl ?? queryInput());
  }

  function queryInput(): HTMLElement | null {
    return document.querySelector<HTMLElement>('.search-area .search-bar input');
  }

  function searchTabButton(id: string | null): HTMLElement | null {
    return id ? document.querySelector<HTMLElement>(`[data-search-tab-id="${CSS.escape(id)}"]`) : null;
  }

  /**
   * The details dialog.
   *
   * It used to be a pane pinned under the results table, which put it below
   * however many rows the search had returned — so opening it from a row near
   * the top scrolled the thing you were reading off screen, and on a long list
   * you could not tell it had opened at all. As a modal it appears where the
   * user is looking, and the background is inert while it is up.
   */
  /** The query bar, so the `/` shortcut can hand it focus. */
  let searchBar: SearchBar | undefined = $state();
  let detailsOverlayEl: HTMLDivElement | undefined = $state();
  let detailsPressOnBackdrop = false;
  let detailsModalEl: HTMLDivElement | undefined = $state();
  let detailsCloseBtn: HTMLButtonElement | undefined = $state();
  let detailsReturnFocusEl: HTMLElement | null = null;

  function closeFileDetails() {
    selectedResultKey = null;
    notesRequestId += 1;
    loadingNotes = false;
    spamExplainLoading = false;
    spamExplainError = null;
  }

  // A tab that crosses `MAX_TAB_RESULTS` sheds its weakest rows by availability,
  // and `shedWeakestRows` knows nothing about which row the user is reading — so
  // an open details dialog can have its row evicted out from under it. The dialog
  // itself is gated on `selectedResult` and unmounts on its own, but the key
  // stayed set, and three things hang off that: the in-flight notes and
  // spam-explain guards compare against `selectedResult`, so `loadingNotes` and
  // `spamExplainLoading` were never cleared; the focus-restore effect stayed
  // armed; and the document Escape handler kept a branch that swallowed the key
  // with nothing on screen to close. Tear the rest down when the row goes.
  $effect(() => {
    if (selectedResultKey && selectedResult === null) {
      closeFileDetails();
    }
  });

  // Keyed on the dialog being open, not only on the element: the binding
  // stays set through the closing fade, and a background still inert then
  // turned away the focus handed back to the row below. A boolean, so a row
  // replaced by a streamed merge does not lift and re-apply it.
  let detailsOpen = $derived(!!selectedResult);
  $effect(() => {
    if (!detailsOverlayEl || !detailsOpen) return;
    return inertBackground(detailsOverlayEl);
  });

  // Focus the dialog on open, and hand focus back to whatever opened it on
  // close — usually the filename button in the row, which is where the user
  // was.
  $effect(() => {
    if (!selectedResultKey) return;
    const raf = requestAnimationFrame(() => detailsCloseBtn?.focus());
    return () => {
      cancelAnimationFrame(raf);
      const el = detailsReturnFocusEl;
      detailsReturnFocusEl = null;
      if (el && typeof document !== 'undefined' && document.contains(el)) {
        requestAnimationFrame(() => el.focus());
      }
    };
  });

  function handleDetailsKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      // Stopped here so the page-level handler does not also act on it; that
      // one stays as the fallback for when focus is somehow outside.
      e.preventDefault();
      e.stopPropagation();
      closeFileDetails();
      return;
    }
    trapTabKey(e, detailsModalEl);
  }

  async function showFileDetails(result: SearchResult) {
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    // Opened from the context menu, whose item goes with it: back to the row.
    const opener = ctxMenuEl?.contains(active) ? ctxReturnFocus : active;
    detailsReturnFocusEl = opener instanceof HTMLElement && opener !== document.body ? opener : null;
    selectedResultKey = resultKey(result);
    loadingNotes = true;
    spamExplainLoading = true;
    spamExplainError = null;
    notes = [];
    notesError = null;
    noteRating = 0;
    noteComment = '';
    publishMessage = '';
    // Only another file's dialog is free of a publish still out: reopening
    // the same file must not offer the button that would publish it twice.
    if (publishingHash !== result.file.hash) {
      publishingNote = false;
      publishSeq += 1;
    }
    const requestId = ++notesRequestId;
    const fileHash = result.file.hash;
    ownNotePublished = false;
    if (fileHash) refreshOwnNote(fileHash);
    const key = resultKey(result);
    const query = currentSearchQuery();
    // A library file still being hashed has nothing to look notes or a spam
    // verdict up by; both commands refuse it, and the dialog showed their two
    // errors for a file that is merely not hashed yet.
    if (!fileHash) {
      loadingNotes = false;
      spamExplainLoading = false;
      return;
    }

    // Load notes and spam explanation independently so one slow request
    // does not block the other from rendering in the details panel.
    void (async () => {
      if (get(networkStats).status !== 'connected') {
        // Nobody can be asked, which is not the same as nobody having one.
        notesError = m.search_notes_kad_offline();
        loadingNotes = false;
        return;
      }
      try {
        const loadedNotes = await findNotes(result.file.hash, result.file.size);
        if (!selectedResult || selectedResult.file.hash !== fileHash || requestId !== notesRequestId) return;
        notes = loadedNotes;
      } catch (e: unknown) {
        console.error('Failed to load notes:', e);
        // Otherwise a timed-out KAD lookup is indistinguishable from a file
        // that genuinely has no notes.
        if (requestId === notesRequestId && selectedResult?.file.hash === fileHash) {
          notesError = translateError(e, m.search_failed_load_notes());
        }
      } finally {
        if (requestId === notesRequestId && selectedResult?.file.hash === fileHash) {
          loadingNotes = false;
        }
      }
    })();

    void (async () => {
      try {
        const cached = explanationFromResult(result)
          ?? (rowIsCleanOfSpam(result) ? undefined : spamExplainCache[key]);
        if (cached) {
          setSpamCache(key, cached);
          return;
        }
        const explain = await explainSpamResult(
          result.file.hash,
          // The raw name the peer sent, which is what the score in the badge was
          // computed from. Passing the cleaned display name would re-score a
          // different string and under-report the reasons being explained.
          result.file.name,
          result.file.size,
          result.source_addresses,
          query,
          { ...explainOpts(result), ...explainBatchFromTab() },
        );
        if (!selectedResult || selectedResult.file.hash !== fileHash || requestId !== notesRequestId) return;
        setSpamCache(key, explain);
      } catch (e: unknown) {
        if (requestId === notesRequestId && selectedResult?.file.hash === fileHash) {
          spamExplainError = translateError(e, m.search_failed_evaluate_spam());
        }
      } finally {
        if (requestId === notesRequestId && selectedResult?.file.hash === fileHash) {
          spamExplainLoading = false;
        }
      }
    })();
  }

  async function ensureSpamExplanation(result: SearchResult): Promise<void> {
    const key = resultKey(result);
    const stored = explanationFromResult(result);
    if (stored) {
      setSpamCache(key, stored);
      return;
    }
    if (rowIsCleanOfSpam(result)) {
      delete spamExplainCache[key];
      return;
    }
    if (spamExplainCache[key] || spamExplainPending[key]) return;
    spamExplainPending[key] = true;
    delete spamExplainErrors[key];
    try {
      const explain = await explainSpamResult(
        result.file.hash,
        // Raw wire name — see the sibling call above.
        result.file.name,
        result.file.size,
        result.source_addresses,
        currentSearchQuery(),
        { ...explainOpts(result), ...explainBatchFromTab() },
      );
      setSpamCache(key, explain);
    } catch (e: unknown) {
      spamExplainErrors[key] = translateError(e, m.search_failed_explain_spam());
    } finally {
      spamExplainPending[key] = false;
    }
  }

  /** Viewport placement for the open spam tooltip. Fixed rather than absolute
   *  under its badge: the name cell clips its overflow for the ellipsis, and
   *  clipped the reasons along with it. */
  let spamTooltipStyle = $state('');
  const SPAM_TOOLTIP_ROOM_PX = 180;

  function openSpamTooltip(result: SearchResult, anchor: HTMLElement) {
    const key = resultKey(result);
    const rect = anchor.getBoundingClientRect();
    const right = Math.max(8, window.innerWidth - rect.right);
    spamTooltipStyle = rect.bottom + SPAM_TOOLTIP_ROOM_PX > window.innerHeight
      ? `right: ${right}px; bottom: ${window.innerHeight - rect.top + 6}px;`
      : `right: ${right}px; top: ${rect.bottom + 6}px;`;
    spamTooltipKey = key;
    void ensureSpamExplanation(result);
  }

  function closeSpamTooltip() {
    spamTooltipKey = null;
  }

  /** The whole page scrolls in a short window; what is fixed beside a row
   *  would stay put, as in `onResultsScroll`. */
  function onPageScroll() {
    if (spamTooltipKey !== null) closeSpamTooltip();
    namesOpen = null;
  }

  function onResultsScroll() {
    // Fixed to the viewport, the tooltip would stay put while its row moved.
    if (spamTooltipKey !== null) closeSpamTooltip();
    namesOpen = null;
    scheduleRowWindowUpdate();
    const tabId = get(activeSearchTabId);
    if (tabId && resultsScrollEl) searchPageView.scrollByTab.set(tabId, resultsScrollEl.scrollTop);
  }

  /**
   * Put the results back where `tabId` was scrolled to, or at the top. The
   * rows arrive a frame or two after the tab does, so a position past the end
   * of what is laid out so far is tried again until it fits or the list has
   * settled.
   */
  function restoreTabScroll(tabId: string | null) {
    if (!resultsScrollEl) return;
    const target = tabId ? (searchPageView.scrollByTab.get(tabId) ?? 0) : 0;
    resultsScrollEl.scrollTop = target;
    if (target === 0) return;
    let tries = 0;
    const retry = () => {
      if (destroyed || !resultsScrollEl || get(activeSearchTabId) !== tabId) return;
      if (Math.abs(resultsScrollEl.scrollTop - target) <= 1 || tries++ >= 20) return;
      resultsScrollEl.scrollTop = target;
      requestAnimationFrame(retry);
    };
    requestAnimationFrame(retry);
  }

  let publishingNote = $state(false);
  /** Lets only the newest message's timer clear it: an older one firing
   *  after a second publish wiped the new message early. */
  let publishMessageToken = 0;
  function showPublishMessage(text: string, success: boolean, ms: number) {
    publishMessage = text;
    publishSuccess = success;
    const token = ++publishMessageToken;
    safeTimeout(() => {
      if (token === publishMessageToken) publishMessage = '';
    }, ms);
  }

  /** The publish `publishingNote` describes. Opening another file's dialog
   *  clears the flag, so a publish still out for the last one does not hold
   *  this one's button. */
  let publishSeq = 0;
  /** The file the publish `publishingNote` describes is for. */
  let publishingHash: string | null = null;

  /** A note of ours on the file shown is out on KAD. */
  let ownNotePublished = $state(false);
  let removingNote = $state(false);
  /** Asked again after each change as well: the dialog may have been closed and
   *  opened for the same file since. */
  function refreshOwnNote(hash: string) {
    hasPublishedNote(hash)
      .then((has) => { if (selectedResult?.file.hash === hash) ownNotePublished = has; })
      .catch(() => {});
  }
  async function handleRemoveNote() {
    const hash = selectedResult?.file.hash;
    if (!hash || removingNote) return;
    removingNote = true;
    const requestId = notesRequestId;
    try {
      await removePublishedNote(hash);
      const removed = (await libraryCommentStays(hash))
        ? `${m.search_note_removed()} ${m.search_note_library_stays()}`
        : m.search_note_removed();
      if (requestId === notesRequestId) {
        showPublishMessage(removed, true, 9000);
      } else {
        addToast('success', removed);
      }
    } catch (e: unknown) {
      addToast('error', translateError(e, m.search_publish_failed()));
    } finally {
      removingNote = false;
      refreshOwnNote(hash);
    }
  }

  async function handlePublishNote() {
    if (!selectedResult?.file.hash || publishingNote) return;
    publishingNote = true;
    const publishId = ++publishSeq;
    publishingHash = selectedResult.file.hash;
    const publishedHash = publishingHash;
    publishMessage = '';
    // The backend can take seconds to answer, and the dialog may be showing
    // another file by then: that file's form and status line are not this
    // publish's to touch, so its outcome goes to a toast instead.
    const requestId = notesRequestId;
    const stillShown = () => requestId === notesRequestId;
    // 0 is "No rating"; the backend takes an integer 0..5.
    const rating = Math.max(0, Math.min(5, Math.round(Number(noteRating) || 0)));
    try {
      const raw = await publishNote(
        selectedResult.file.hash,
        rating,
        noteComment,
        // The real filename: this is republished to KAD for other clients, so it
        // has to be the name the file is actually shared under, not the cleaned
        // one this UI happens to display.
        selectedResult.file.name,
        selectedResult.file.size,
      );
      // The reply is a code, not text to show; any but queued means it started.
      const text = raw === 'search_note_publish_queued'
        ? m.search_note_publish_queued()
        : m.search_note_publish_started();
      if (!stillShown()) {
        addToast('success', text);
        return;
      }
      showPublishMessage(text, true, 3000);
      // Queued: not in the database by the time it is asked below.
      if (raw === 'search_note_publish_queued') safeTimeout(() => refreshOwnNote(publishedHash), 8000);
      noteComment = '';
      noteRating = 0;
    } catch (e: unknown) {
      const text = translateError(e, m.search_publish_failed());
      if (!stillShown()) {
        addToast('error', text);
        return;
      }
      showPublishMessage(text, false, 5000);
    } finally {
      if (publishedHash) refreshOwnNote(publishedHash);
      if (publishId === publishSeq) {
        publishingNote = false;
        publishingHash = null;
      }
    }
  }

  let downloadPending: Record<string, boolean> = $state({});

  /**
   * Pick the first *dialable* address from the candidate list.
   *
   * Returns `{ ip: '', port: 0 }` when nothing qualifies — the backend then
   * performs full KAD/server source discovery on its own, which is a working
   * download, just a slower start. Previously we passed `addresses[0]`
   * blindly, which could pin the transfer's first source to a bad peer when
   * the list was unordered.
   *
   * IPv4 only, and that matters: the eD2K download transport cannot use an
   * IPv6 peer, so `start_download` rejects an IPv6 primary outright. Taking
   * the first syntactically valid address therefore failed the *entire*
   * enqueue whenever a swarm happened to list an IPv6 peer first — including
   * when the very next address was a perfectly good IPv4 one. Skipping them
   * here costs nothing: the extras list drops IPv6 at the IPC boundary too.
   */
  function pickInitialSource(addresses: string[]): { ip: string; port: number } {
    for (const addr of addresses) {
      if (!addr) continue;
      const { ip, port } = parseAddress(addr);
      if (ip && port > 0 && ip !== '0.0.0.0' && isIpv4(ip)) {
        return { ip, port };
      }
    }
    return { ip: '', port: 0 };
  }

  /**
   * Dotted-quad check, matching what the backend will accept as a primary.
   *
   * Leading zeros are rejected because Rust's `Ipv4Addr` parser rejects them
   * (they are octal-ambiguous), and this predicate is only useful if it agrees
   * with the parser that decides the enqueue. Addresses reaching us are
   * rendered by that same type so they never carry one, but a predicate that
   * claims to mirror the backend has to actually mirror it.
   */
  function isIpv4(ip: string): boolean {
    const parts = ip.split('.');
    if (parts.length !== 4) return false;
    return parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
  }

  function parseAddress(addr: string): { ip: string; port: number } {
    if (!addr) return { ip: '', port: 0 };
    const bracketEnd = addr.lastIndexOf(']');
    if (bracketEnd >= 0) {
      const ip = addr.slice(0, bracketEnd + 1).replace(/^\[/, '').replace(/\]$/, '');
      const rest = addr.slice(bracketEnd + 1);
      const port = rest.startsWith(':') ? parseInt(rest.slice(1), 10) || 0 : 0;
      return { ip, port };
    }
    // Count colons to distinguish IPv6 from IPv4:port
    const colonCount = (addr.match(/:/g) || []).length;
    if (colonCount > 1) {
      // Unbracketed IPv6 — treat entire string as IP, no port
      return { ip: addr, port: 0 };
    }
    const lastColon = addr.lastIndexOf(':');
    if (lastColon > 0) {
      return { ip: addr.slice(0, lastColon), port: parseInt(addr.slice(lastColon + 1), 10) || 0 };
    }
    return { ip: addr, port: 0 };
  }

  /** Files started a moment ago, for the time until the transfer list, which
   *  refreshes at most every 400 ms, has them and the row says so. */
  const justStarted = new Set<string>();
  const JUST_STARTED_MS = 1500;

  /** A size to the byte, since two that differ can read the same rounded. */
  function exactSize(size: number): string {
    const bytes = `${formatNumber(size)} ${sizeUnitLabel(0)}`;
    return size < 1024 ? bytes : `${formatSize(size)} (${bytes})`;
  }

  /** Ask before a download whose size another result disputes. */
  function askAboutSize(ask: Omit<Extract<ConfirmAction, { kind: 'download-size' }>, 'kind'>, message: string) {
    if (destroyed || confirmOpen) {
      // The page has been left, or is asking something else, since the
      // download was asked for: a toast is where this can still be answered.
      addActionToast('warning', message, { label: m.transfers_download_anyway(), run: () => downloadAtSize(ask) }, () => {});
      return;
    }
    pendingConfirm = { kind: 'download-size', ...ask };
    confirmKind = 'download-size';
    confirmTitle = m.search_size_doubt_title();
    confirmMessage = message;
    confirmOpen = true;
  }

  /** What was asked about by `askAboutSize`, once the answer is yes. */
  function downloadAtSize(ask: { rows: SearchResult[]; checked: boolean; owned: boolean; category?: string }) {
    const accepted = { size: true, owned: ask.owned };
    if (ask.checked) void downloadChecked(ask.category, ask.rows, accepted);
    else void download(ask.rows[0], ask.category, accepted);
  }

  /** Which of `rows` are files the Library has, by hash and as it is now: a
   *  copy under another name, or one a network lists sources for, was
   *  downloaded again whole without a word. */
  async function ownedHashesAmong(rows: SearchResult[]): Promise<Set<string>> {
    const hashes = [...new Set(rows.map((r) => r.file.hash?.trim().toLowerCase()).filter((h): h is string => !!h))];
    if (hashes.length === 0) return new Set();
    try {
      return await libraryHashesAmong(hashes);
    } catch (e) {
      // A drive asleep or out of reach. The Library's own list still knows,
      // and asking about a file that turns out to be gone is the lesser harm.
      console.warn('search: could not check the library before a download', e);
      return new Set(await libraryHasHashes(hashes).catch(() =>
        rows.filter(isInLibraryOnly).map((r) => r.file.hash.toLowerCase())));
    }
  }

  /** Say which files the Library has already, and offer to download them all
   *  the same, as Transfers does for a pasted link. */
  function offerOwned(rows: SearchResult[], category?: string, listed?: SearchResult[]) {
    const count = rows.length;
    addActionToast(
      'info',
      count === 1
        ? m.transfers_already_in_library({ name: displayName(rows[0]) })
        : plural(count, {
            one: () => m.library_already_have_one({ count: formatNumber(count) }),
            oneShowsCount: true,
            other: () => m.library_already_have_other({ count: formatNumber(count) }),
          }),
      {
        label: m.transfers_download_anyway(),
        run: () => {
          if (count === 1) void download(rows[0], category, { owned: true, listed });
          else void downloadChecked(category, rows, { owned: true, listed });
        },
      },
      () => {},
    );
  }

  /** What a download has been asked about already: its size, or having the file.
   *  `listed` is the tab it was asked for in, which may not be on screen by the
   *  time a toast is answered. */
  type Accepted = { size?: boolean; owned?: boolean; listed?: SearchResult[] };

  async function download(result: SearchResult, category?: string, accepted: Accepted = {}) {
    const key = resultKey(result);
    if (downloadPending[key]) return;
    // The row's download button disables itself once `getDownloadTransfer`
    // finds a match (see its "mirrors `download()`'s early-exit checks"
    // comment below), but double-click and the context-menu "Download" item
    // both call this directly without checking first. Without this, either
    // path fires a redundant `startDownload` for a file that's already an
    // active transfer — harmless server-side (`already_queued: true`), but
    // it's an extra IPC round-trip and toast the disabled button exists
    // specifically to prevent.
    if (getBlockingDownloadTransfer(result)) {
      addDownloadToast('info', m.search_action_already_downloading_title());
      return;
    }

    const networkAddresses = (result.source_addresses ?? []).filter(
      (a) => a && a !== 'local'
    );

    // A library file still being hashed has no hash to be downloaded by.
    if (!result.file.hash?.trim() && isInLibraryOnly(result)) {
      addDownloadToast('info', m.search_already_in_library());
      return;
    }

    if (!result.file.hash?.trim()) {
      addToast('error', m.error_transfers_invalid_file_hash());
      return;
    }
    if (justStarted.has(result.file.hash)) return;

    // Read now: another tab can be on screen once the Library has answered.
    const listed = accepted.listed ?? activeTab?.results ?? [];
    if (!accepted.owned) {
      downloadPending[key] = true;
      const owned = await ownedHashesAmong([result]).finally(() => { downloadPending[key] = false; });
      if (owned.size > 0) {
        offerOwned([result], category, listed);
        return;
      }
      // Asked for again while the Library was looking, or by then under way.
      if (justStarted.has(result.file.hash) || getBlockingDownloadTransfer(result)) return;
    }

    const rivals = accepted.size ? [] : rivalSizes(listed, result);
    if (rivals.length > 0) {
      askAboutSize({ rows: [result], checked: false, owned: true, category }, m.search_size_doubt({
        size: exactSize(result.file.size),
        sizes: rivals.map(exactSize).join(' · '),
      }));
      return;
    }

    // Empty `source_addresses` is fine when we have a hash: KAD/server
    // results often report availability without embedding peer IPs. The
    // backend starts with `{ ip: '', port: 0 }` and runs full source
    // discovery.

    downloadPending[key] = true;
    try {
      const { ip: peerIp, port: peerPort } = pickInitialSource(networkAddresses);
      // Pass every other valid address from the search hit as extras
      // so the multi-source manager can attempt them in parallel
      // instead of waiting for the backend's KAD / server source
      // discovery to find them again. The backend re-validates and
      // dedups against the primary anyway, but we can save it the
      // round-trip by stripping the exact primary string here.
      const primaryAddr = peerIp && peerPort > 0 ? `${peerIp}:${peerPort}` : '';
      const extraSources = primaryAddr
        ? networkAddresses.filter((addr) => addr !== primaryAddr)
        : networkAddresses.slice();
      // The wire name, not `displayName`. This becomes the name on disk, and
      // the completed folder is a shared folder by default — so the cleaned
      // label would be republished to the network, title-cased and with its
      // dots turned to spaces, under a name no peer searching for the original
      // would match. `start_download` sanitizes it for the filesystem.
      const res = await startDownload(
        result.file.hash,
        result.file.name,
        result.file.size,
        peerIp,
        peerPort,
        extraSources,
        result.file.ember_file_hash,
        result.file.aich_hash,
        undefined,
        undefined,
        true,
      );
      const hash = result.file.hash;
      justStarted.add(hash);
      safeTimeout(() => justStarted.delete(hash), JUST_STARTED_MS);
      if (res.already_queued) {
        // Not given the category: the user already has this download, a
        // feed's perhaps, and it has a category of its own.
        addDownloadToast('success', alreadyQueuedText(res));
      } else if (category && (await setStartedCategory([res.transfer_id], category))) {
        const label = { category: downloadCategoryLabel(category) };
        addDownloadToast('success', res.paused
          ? m.search_added_paused_in_category(label)
          : m.search_download_queued_in_category(label));
      } else {
        addDownloadToast('success', addedText(res));
      }
      openTransfersAfterDownload(res.already_queued ? 0 : 1);
    } catch (e: unknown) {
      console.error('Download failed:', e);
      const msg = translateError(e, m.browse_download_failed());
      addToast('error', msg);
    } finally {
      downloadPending[key] = false;
    }
  }

  /** Give downloads just started from here `category`, as the Transfers
   *  Category menu would. False, having said why, when it could not be set. */
  async function setStartedCategory(ids: string[], category: string): Promise<boolean> {
    if (ids.length === 0) return true;
    try {
      const changes = await setTransfersCategory(ids, category);
      // The backend sends no event for this; show what it accepted right away.
      if (changes.changed.length > 0) setLocalCategory(new Set(changes.changed), category);
      if (changes.error) throw changes.error;
      return true;
    } catch (e: unknown) {
      addToast('error', translateError(e, m.transfers_operation_failed()));
      return false;
    }
  }

  /** Whether Download to Category in `result`'s menu goes to every checked
   *  result rather than that row: when the row is among several checked, as
   *  the Transfers menu's Category does. */
  function categoryGoesToChecked(result: SearchResult): boolean {
    return checkedCount > 1 && checkedKeys.has(resultKey(result));
  }

  function downloadToCategory(result: SearchResult, category: string) {
    const toChecked = categoryGoesToChecked(result);
    closeContextMenu();
    if (toChecked) void downloadChecked(category);
    else void download(result, category);
  }

  function clearFilters() {
    filterType = '';
    filterMinSize = null;
    filterMaxSize = null;
    filterExtension = '';
    filterMinSources = null;
    filterMinComplete = null;
    filterColumn = 'all';
    // `hideSpam` is deliberately not cleared, for the reason
    // `clearRelatedSearchFilters` gives: it is a standing preference about
    // junk rather than a narrowing of this search. It defaults to on and is
    // persisted, so clearing it here turned one click of a button — which
    // `hasActiveFilters` can show for an entirely unrelated filter — into
    // spam hiding being off for every future session.
    clearFilterText();
    refocusIfLost(() => document.getElementById('filter-text'));
  }

  /**
   * Drop every result filter for an incoming related search.
   *
   * eMule shows a related search in a results tab of its own, whose filter box
   * starts empty; the filter panel here is shared by all tabs, so it is emptied
   * instead. Everything `clearFilters` does except the spam toggle, which is a
   * standing preference about junk rather than a narrowing of this search.
   */
  function clearRelatedSearchFilters() {
    filterType = '';
    filterMinSize = null;
    filterMaxSize = null;
    filterExtension = '';
    filterMinSources = null;
    filterMinComplete = null;
    filterColumn = 'all';
    clearFilterText();
  }

  function showContextMenu(e: MouseEvent, result: SearchResult) {
    e.preventDefault();
    // Every opening starts with its submenu shut, however the last one closed.
    ctxSubs.open(null);
    // Raw pointer position: `ctxMenuPosition` measures the rendered panel and
    // keeps it on screen.
    contextMenu = { x: e.clientX, y: e.clientY, result };
    // The menu is rendered at the end of the page, and the row keys stand
    // down while it is open, so without this the keyboard could not reach it.
    const active = document.activeElement;
    ctxReturnFocus = active instanceof HTMLElement && active !== document.body ? active : null;
    void tick().then(() => ctxMenuEl?.querySelector<HTMLElement>('.ctx-item:not([disabled])')?.focus());
  }

  let ctxMenuEl: HTMLDivElement | undefined = $state(undefined);
  /** Where focus was when the menu opened, handed back when Escape closes it
   *  and when one of its items does. Not when a click elsewhere closes it:
   *  that has put focus where it wants. */
  let ctxReturnFocus: HTMLElement | null = null;

  function closeContextMenu() {
    const fromMenu = !!ctxMenuEl && ctxMenuEl.contains(document.activeElement);
    contextMenu = null;
    if (fromMenu) {
      const back = ctxReturnFocus;
      refocusIfLost(() => (back && document.contains(back) ? back : resultsTableEl));
    }
  }

  /** The control that had focus went with what it acted on (a menu item, a
   *  closed tab's ×): put focus on `target` rather than leave it on the page,
   *  once any dialog closing over it has had its turn to hand focus back. */
  function refocusIfLost(target: () => HTMLElement | null | undefined) {
    const attempt = () => {
      if (destroyed) return;
      const active = document.activeElement;
      if (active instanceof HTMLElement && active !== document.body && document.contains(active)) return;
      const el = target();
      // Neither with the recent searches dropping open, nor the list moving to
      // put its own top edge in view.
      if (el && el === queryInput()) searchBar?.focusInput({ showRecent: false });
      else el?.focus({ preventScroll: el === resultsTableEl });
    };
    requestAnimationFrame(() => requestAnimationFrame(attempt));
    safeTimeout(attempt, 300);
  }

  function clearSpamExplainForResult(result: SearchResult) {
    const key = resultKey(result);
    delete spamExplainCache[key];
    delete spamExplainErrors[key];
    spamExplainPending[key] = false;
  }

  /**
   * Why a row cannot be marked spam or not spam, or `undefined` when it can.
   *
   * The learned entry is keyed by hash and `mark_spam` rejects anything that
   * is not one, so a hashless row has nothing to record. A size variant claims
   * another size for a hash a row already lists: marking is by hash, here and
   * in the backend, so it would mark that other row's file too.
   */
  function spamMarkBlockedReason(result: SearchResult): string | undefined {
    if (!result.file.hash) return m.search_spam_requires_hash();
    if (result.size_variant) return m.search_spam_size_variant();
    return undefined;
  }

  /** Tell the backend `result` is spam, with everything the row can teach it. */
  function sendSpamMark(result: SearchResult, query = currentSearchQuery()): Promise<PriorSpamVerdict> {
    return markSpam(
      result.file.hash,
      // Raw wire name: the stored spam entry is matched against names peers
      // send, which never arrive pre-cleaned.
      result.file.name,
      result.file.size,
      result.source_addresses,
      query,
      // Only a UDP reply names the server that chose to return this row;
      // a TCP one carries the connected server whatever it sent.
      (result.result_origin ?? '').includes('UDP') ? result.origin_server_ip : null,
      result.result_origin,
    );
  }

  async function handleMarkSpam(result: SearchResult) {
    const hash = result.file.hash;
    // The menu items are disabled for these; this is the guard behind them.
    if (!hash || spamMarkBlockedReason(result)) return;
    const gen = nextSpamToggleGen(hash);
    // The tab the row belongs to, captured before the IPC: eMule re-rates
    // `pSpamFile->GetSearchID()`, not whatever search is on screen when the
    // call comes back.
    const markedTabId = activeTab?.id ?? null;
    const markedQuery = currentSearchQuery();
    // Close the menu first so the dismiss paints before filter/sort work.
    // Persist in the background; waiting on IPC (incl. disk) used to freeze the UI.
    closeContextMenu();
    await new Promise<void>((r) => requestAnimationFrame(() => r()));
    // The rows the re-score below may hide, to say so in the toast.
    const cleanBefore = new Set(
      ($searchTabs.find((t) => t.id === markedTabId)?.results ?? [])
        .filter((r) => !r.is_spam && r.file.hash !== hash)
        .map(resultKey),
    );
    const undoPatch = patchSpamFlagByHash(hash, true, spamThreshold, [m.search_spam_reason_manual_spam()]);
    clearSpamExplainForResult(result);
    try {
      const prior = await sendSpamMark(result, markedQuery);
      // A newer mark/unmark superseded this request — leave its optimistic state.
      if (spamToggleGen.get(hash) !== gen) return;
      // What the mark was *for*: the backend has just learned this filename,
      // its keyword-stripped form, its size and its sources, and every one of
      // those is a rule about the other rows in this tab.
      if (markedTabId) rescoreTabAfterSpamMark(markedTabId, 'spam');
      announceSpamMark(hash, gen, prior, markedTabId, cleanBefore, undoPatch);
    } catch (e) {
      console.error('Failed to mark spam:', e);
      if (spamToggleGen.get(hash) === gen) {
        undoPatch();
        addToast('error', m.search_failed_mark_spam());
      }
    }
  }

  /**
   * Say that a row went, and how many the re-score took with it, with an Undo.
   * The re-score lands after the toast is up, so its count follows while the
   * toast is on screen.
   */
  function announceSpamMark(
    hash: string,
    gen: number,
    prior: PriorSpamVerdict,
    tabId: string | null,
    cleanBefore: Set<string>,
    undoPatch: () => void,
  ) {
    const message = (hidden: number) => hidden === 0 || !hidingSpam
      ? m.search_marked_spam()
      : plural(hidden, {
        one: () => m.search_marked_spam_more_one({ count: formatNumber(hidden) }),
        oneShowsCount: true,
        other: () => m.search_marked_spam_more_other({ count: formatNumber(hidden) }),
      });
    if (prior === 'spam') {
      addToast('info', message(0));
      return;
    }
    let shown = 0;
    let stopWatching = () => {};
    const id = addActionToast(
      'info',
      message(0),
      {
        label: m.common_undo(),
        undo: true,
        run: () => {
          stopWatching();
          // Marked or unmarked again since: that choice stands.
          if (!spamMarkStillCurrent(hash, gen)) return;
          void undoSpamMark(hash, prior, undoPatch);
        },
      },
      () => stopWatching(),
    );
    stopWatching = searchTabs.subscribe((tabs) => {
      const tab = tabs.find((t) => t.id === tabId);
      if (!tab) return;
      let hidden = 0;
      for (const r of tab.results) if (r.is_spam && cleanBefore.has(resultKey(r))) hidden++;
      if (hidden === shown) return;
      shown = hidden;
      setToastMessage(id, message(hidden));
    });
  }

  async function undoSpamMark(hash: string, prior: PriorSpamVerdict, undoPatch: () => void) {
    const gen = nextSpamToggleGen(hash);
    undoPatch();
    try {
      await undoMarkSpam(hash, prior);
      if (spamToggleGen.get(hash) !== gen) return;
      rescoreTabsAfterSpamUnmark();
    } catch (e) {
      console.error('Failed to undo spam mark:', e);
      if (spamToggleGen.get(hash) === gen) {
        patchSpamFlagByHash(hash, true, spamThreshold, [m.search_spam_reason_manual_spam()]);
        addToast('error', m.search_failed_undo_spam());
      }
    }
  }

  /** Bulk marks and bulk undos still running; the bulk action waits for all. */
  let bulkSpamRuns = $state(0);
  let bulkSpamPending = $derived(bulkSpamRuns > 0);

  /** Whether `gen` is still the latest mark or unmark of `hash`. An entry the
   *  table evicted was not touched since (a newer choice re-inserts it, and
   *  `spamGenProtected` keeps it while a batch could act on the row), so a
   *  batch longer than the table still owns the rows it marked first. */
  function spamMarkStillCurrent(hash: string, gen: number): boolean {
    return (spamToggleGen.get(hash) ?? gen) === gen;
  }

  /**
   * Mark every ticked row as spam: eMule's MP_MARKASSPAM works on the whole
   * selection. Each file once, learned in list order, then one re-score and
   * one toast whose Undo takes back the lot.
   */
  async function markCheckedSpam() {
    if (bulkSpamPending || checkedKeys.size === 0) return;
    const tabId = activeTab?.id ?? null;
    const batchQuery = currentSearchQuery();
    const targets = filteredResults.filter((r) => checkedKeys.has(resultKey(r)) && !spamMarkBlockedReason(r));
    const byHash = new Map<string, SearchResult>();
    for (const r of targets) if (!byHash.has(r.file.hash)) byHash.set(r.file.hash, r);
    closeContextMenu();
    if (byHash.size === 0) {
      addToast('warning', m.search_spam_requires_hash());
      return;
    }
    // Generations past this were claimed after the batch started.
    const batchStart = spamGenSeq;
    const guard = { from: batchStart };
    spamGenProtected.add(guard);
    bulkSpamRuns++;
    const done: { hash: string; gen: number; prior: PriorSpamVerdict; undoPatch: () => void }[] = [];
    let failed = 0;
    let cleanBefore = new Set<string>();
    try {
      await new Promise<void>((r) => requestAnimationFrame(() => r()));
      cleanBefore = new Set(
        ($searchTabs.find((t) => t.id === tabId)?.results ?? [])
          .filter((r) => !r.is_spam && !byHash.has(r.file.hash))
          .map(resultKey),
      );
      // One at a time: each mark learns from the ones before it, and the
      // backend takes them one by one under its lock anyway. Each row is
      // claimed only as its turn comes, so a selection larger than the
      // generation table does not evict its own claims before they are used.
      for (const result of byHash.values()) {
        const hash = result.file.hash;
        // Marked or unmarked by hand while the batch ran: that choice stands.
        if ((spamToggleGen.get(hash) ?? 0) > batchStart) continue;
        const gen = nextSpamToggleGen(hash);
        const undoPatch = patchSpamFlagByHash(hash, true, spamThreshold, [m.search_spam_reason_manual_spam()]);
        clearSpamExplainForResult(result);
        try {
          const prior = await sendSpamMark(result, batchQuery);
          if (spamMarkStillCurrent(hash, gen)) done.push({ hash, gen, prior, undoPatch });
        } catch (e) {
          console.error('Failed to mark spam:', e);
          if (spamMarkStillCurrent(hash, gen)) {
            undoPatch();
            failed++;
          }
        }
      }
    } finally {
      bulkSpamRuns--;
    }
    if (done.length > 0) {
      if (tabId) rescoreTabAfterSpamMark(tabId, 'spam');
      // From the rows as they were ticked: once marked, hidden ones are gone
      // from the filtered list.
      const marked = new Set(done.map((d) => d.hash));
      const markedKeys = new Set(targets.filter((r) => marked.has(r.file.hash)).map(resultKey));
      checkedKeys = new Set([...checkedKeys].filter((key) => !markedKeys.has(key)));
      if (destroyed && searchPageView.tabId === tabId) {
        searchPageView.checked = searchPageView.checked.filter((key) => !markedKeys.has(key));
      }
      announceBulkSpamMark(done, tabId, cleanBefore, guard);
    } else {
      spamGenProtected.delete(guard);
    }
    if (failed > 0) addToast('error', m.search_failed_mark_spam_some({ count: formatNumber(failed) }));
  }

  /** `undoSpamMark` for a batch: one at a time, as the marks went, then one
   *  re-score and at most one error. */
  async function undoBulkSpamMarks(
    marks: { hash: string; gen: number; prior: PriorSpamVerdict; undoPatch: () => void }[],
    guard: { from: number },
  ) {
    bulkSpamRuns++;
    let failed = 0;
    try {
      for (const mark of [...marks].reverse()) {
        // Marked or unmarked again before the undo reached it: that choice stands.
        if (!spamMarkStillCurrent(mark.hash, mark.gen)) continue;
        const gen = nextSpamToggleGen(mark.hash);
        mark.undoPatch();
        try {
          await undoMarkSpam(mark.hash, mark.prior);
        } catch (e) {
          console.error('Failed to undo spam mark:', e);
          if (spamMarkStillCurrent(mark.hash, gen)) {
            patchSpamFlagByHash(mark.hash, true, spamThreshold, [m.search_spam_reason_manual_spam()]);
            failed++;
          }
        }
      }
    } finally {
      bulkSpamRuns--;
      spamGenProtected.delete(guard);
    }
    rescoreTabsAfterSpamUnmark();
    if (failed > 0) addToast('error', m.search_failed_undo_spam());
  }

  /** The bulk counterpart of `announceSpamMark`: one toast for the batch. */
  function announceBulkSpamMark(
    done: { hash: string; gen: number; prior: PriorSpamVerdict; undoPatch: () => void }[],
    tabId: string | null,
    cleanBefore: Set<string>,
    guard: { from: number },
  ) {
    const count = done.length;
    const markedText = plural(count, {
      one: () => m.search_marked_spam_bulk_one({ count: formatNumber(count) }),
      oneShowsCount: true,
      other: () => m.search_marked_spam_bulk_other({ count: formatNumber(count) }),
    });
    const message = (hidden: number) => hidden === 0 || !hidingSpam
      ? markedText
      : `${markedText} · ${plural(hidden, {
        one: () => m.search_spam_more_hidden_one({ count: formatNumber(hidden) }),
        oneShowsCount: true,
        other: () => m.search_spam_more_hidden_other({ count: formatNumber(hidden) }),
      })}`;
    const undoable = done.filter((d) => d.prior !== 'spam');
    if (undoable.length === 0) {
      spamGenProtected.delete(guard);
      addToast('info', message(0));
      return;
    }
    let shown = 0;
    let stopWatching = () => {};
    const id = addActionToast(
      'info',
      message(0),
      {
        label: m.common_undo(),
        undo: true,
        run: () => {
          stopWatching();
          void undoBulkSpamMarks(undoable, guard);
        },
      },
      () => {
        stopWatching();
        spamGenProtected.delete(guard);
      },
    );
    stopWatching = searchTabs.subscribe((tabs) => {
      const tab = tabs.find((t) => t.id === tabId);
      if (!tab) return;
      let hidden = 0;
      for (const r of tab.results) if (r.is_spam && cleanBefore.has(resultKey(r))) hidden++;
      if (hidden === shown) return;
      shown = hidden;
      setToastMessage(id, message(hidden));
    });
  }

  async function handleMarkNotSpam(result: SearchResult) {
    const hash = result.file.hash;
    if (!hash || spamMarkBlockedReason(result)) return;
    const gen = nextSpamToggleGen(hash);
    closeContextMenu();
    await new Promise<void>((r) => requestAnimationFrame(() => r()));
    const undoPatch = patchSpamFlagByHash(hash, false, 0, [m.search_spam_reason_manual_not_spam()]);
    clearSpamExplainForResult(result);
    try {
      await markNotSpam(hash);
      if (spamToggleGen.get(hash) !== gen) return;
      // Unmarking drops the collateral the mark taught — the filename, the
      // size, the IPs — so rows flagged only by those are clean again.
      rescoreTabsAfterSpamUnmark();
    } catch (e) {
      console.error('Failed to unmark spam:', e);
      if (spamToggleGen.get(hash) === gen) {
        undoPatch();
        addToast('error', m.search_failed_unmark_spam());
      }
    }
  }

  /** Per-row delete from download history. Complements the batch-clear
   *  buttons in Settings > Downloads: useful when a user wants a single
   *  completed/cancelled row to stop being badged on re-searches (e.g.
   *  they deleted the downloaded file and want to fetch it again).
   *
   *  After a successful remove, drop the hash from `downloadHistoryMap`
   *  so the row's class bindings (`history-completed-row` /
   *  `history-cancelled-row`) and the badge text update immediately —
   *  avoiding a page reload or a full `getDownloadHistory` re-poll.
   */
  async function handleRemoveFromHistory(result: SearchResult) {
    const hash = result.file.hash;
    // First, as the other items do: left open over the request, the item
    // could be pressed twice, and the close would then shut whatever menu
    // was open by the time it returned.
    closeContextMenu();
    try {
      await removeDownloadHistoryEntry(hash);
      delete downloadHistoryMap[hash];
      // Drop the cache marks so a later re-download of this file is allowed to
      // re-fetch and re-badge (otherwise the hash would stay permanently in
      // `historyFetchedHashes` and never refresh).
      invalidateHistory(hash);
      completedHandled.delete(hash);
      addToast('success', m.search_removed_from_history());
    } catch (e) {
      console.error('Failed to remove from history:', e);
      addToast('error', m.search_failed_remove_history());
    }
  }

  function historyStatusLabel(status: string | undefined): string {
    if (status === 'completed') return m.search_history_downloaded();
    if (status === 'cancelled') return m.search_history_cancelled();
    return m.common_unknown();
  }

  function requestClearResults() {
    const tab = activeTab;
    if (!tab || tab.results.length === 0) return;
    pendingConfirm = { kind: 'clear-results', tabId: tab.id };
    confirmKind = 'clear-results';
    confirmTitle = m.search_confirm_clear_title();
    confirmMessage = plural(tab.results.length, {
      one: () => m.search_confirm_clear_message_one({ count: formatNumber(tab.results.length) }),
      oneShowsCount: true,
      few: () => m.search_confirm_clear_message_few({ count: formatNumber(tab.results.length) }),
      other: () => m.search_confirm_clear_message_other({ count: formatNumber(tab.results.length) }),
    });
    if (tab.isSearching) confirmMessage += ` ${m.search_confirm_clear_stops()}`;
    confirmOpen = true;
  }

  // Bound the per-hash download-history bookkeeping to hashes still referenced
  // by an open tab. Without this, `downloadHistoryMap`, `historyFetchedHashes`,
  // `historyPendingHashes` and `historyHashGen` grow monotonically for the
  // page's lifetime (every unique result hash is added and never evicted).
  function pruneHistoryToVisible() {
    const live = new Set<string>();
    for (const t of get(searchTabs)) {
      for (const r of t.results) {
        const h = r?.file?.hash;
        if (h) live.add(h);
      }
    }
    const pruned: Record<string, string> = {};
    for (const [h, v] of Object.entries(downloadHistoryMap)) {
      if (live.has(h)) pruned[h] = v;
    }
    downloadHistoryMap = pruned;
    for (const h of [...historyFetchedHashes]) if (!live.has(h)) historyFetchedHashes.delete(h);
    for (const h of [...historyPendingHashes]) if (!live.has(h)) historyPendingHashes.delete(h);
    for (const h of [...historyHashGen.keys()]) if (!live.has(h)) historyHashGen.delete(h);
  }

  /** Empty `tabId`, the tab the confirmation named: another can have come
   *  on screen while it was up, a related search opening behind it. */
  function performClearResults(tabId: string) {
    const tab = get(searchTabs).find((t) => t.id === tabId);
    if (!tab) return;
    refocusIfLost(queryInput);
    const oldRequestId = tab.requestId;
    continuedRequestIds.delete(oldRequestId);
    if (tab.isSearching) {
      clearSearchTimeoutForRequest(oldRequestId);
      searchInvokeSettled.add(oldRequestId);
      void cancelSearch(oldRequestId).catch(() => { /* best effort */ });
    }
    // Rotate requestId and drop buffered stream merges so late oneshot /
    // search-results / flush cannot refill the cleared tab (SF9).
    const discardedId = oldRequestId;
    const freshId = newSearchNonce();
    clearPendingSearchResults(discardedId);
    searchInvokeSettled.add(discardedId);
    searchTabs.update((tabs) =>
      tabs.map((t) =>
        t.id === tabId
          ? {
              ...t,
              requestId: freshId,
              results: [],
              shed: undefined,
              shedKeys: undefined,
              memoryShed: undefined,
              earlier: undefined,
              waiting: undefined,
              interruption: undefined,
              error: null,
              isSearching: false,
              // Its id is gone, so the network cannot continue it.
              canSearchMore: false,
              progress: null,
            }
          : t,
      ),
    );
    forgetSettledRequest(discardedId);
    pruneHistoryToVisible();
    // What the page holds about the list on screen goes with it, and only then.
    if (get(activeSearchTabId) !== tabId) return;
    closeContextMenu();
    selectedResultKey = null;
    notes = [];
    spamExplainLoading = false;
    spamExplainError = null;
    downloadPending = {};
    spamExplainPending = {};
    spamExplainErrors = {};
    spamExplainCache = {};
    spamTooltipKey = null;
    clearChecked();
  }

  function handleConfirm() {
    const action = pendingConfirm;
    pendingConfirm = null;
    if (!action) return;
    if (action.kind === 'clear-results') {
      performClearResults(action.tabId);
    } else if (action.kind === 'close-tab') {
      performCloseSearchTab(action.tab);
    } else if (action.kind === 'close-all-tabs') {
      performCloseAllSearchTabs(action.ids);
    } else if (action.kind === 'copy-all-links') {
      void copyLinksFor(action.results, 'all');
    } else {
      downloadAtSize(action);
    }
  }

  function handleConfirmCancel() {
    pendingConfirm = null;
  }

  /** The row the keyboard is on: arrows move it, Space ticks it, Enter
   *  downloads it. Kept by key, so a re-sort or new results arriving leave
   *  it on the same file. */
  let cursorKey = $state<string | null>(null);
  /** Each listed row's position by key, built once per list for every lookup
   *  that would otherwise scan it: the cursor, the details row, a Shift-click
   *  range. Only built while something asks. */
  const filteredIndexByKey = $derived(new Map(filteredResults.map((r, i) => [resultKey(r), i] as const)));
  let cursorIndex = $derived(cursorKey ? (filteredIndexByKey.get(cursorKey) ?? -1) : -1);
  /** Where the cursor last was, for when a filter hides its row. */
  let lastCursorIndex = -1;
  // Another tab is another list; the cursor does not carry over by position.
  // On the id alone: the tab object itself is replaced as results arrive.
  const cursorTabId = $derived(activeTab?.id);
  $effect(() => {
    void cursorTabId;
    untrack(() => {
      cursorKey = null;
      lastCursorIndex = -1;
    });
  });
  // The cursor's row hidden by a filter moves the cursor to the row now in
  // its place, rather than leaving the next ↓ to jump back to the top.
  $effect(() => {
    const idx = cursorIndex;
    if (idx >= 0) {
      lastCursorIndex = idx;
      return;
    }
    if (cursorKey === null) return;
    const rows = filteredResults;
    untrack(() => {
      cursorKey = lastCursorIndex >= 0 && rows.length > 0
        ? resultKey(rows[Math.min(lastCursorIndex, rows.length - 1)])
        : null;
    });
  });

  let resultsTableEl: HTMLTableElement | undefined = $state(undefined);
  // The table is not mounted while the tab is empty or still on its first
  // hits, and leaving that way fires no `pointerleave`, which would hold the
  // order of the next list until the pointer happened to cross it.
  $effect(() => {
    if (!resultsTableEl) pointerOverResults = false;
  });

  /** A row's element id. Result keys can carry a path, so they are encoded:
   *  an id must not contain whitespace. */
  function resultRowId(key: string): string {
    return `search-row-${encodeURIComponent(key)}`;
  }

  let cursorRowId = $derived(
    cursorKey !== null && cursorIndex >= rowWindowStart && cursorIndex < rowWindowEnd
      ? resultRowId(cursorKey)
      : undefined,
  );

  /** The rows the last two presses landed on. A double-click downloads only
   *  when both were on the row it fires for: a row that moved between them,
   *  or a click that slipped to its neighbour, is not the file aimed at. */
  let rowPressPrev: string | null = null;
  let rowPressLast: string | null = null;
  function noteRowPress(key: string) {
    rowPressPrev = rowPressLast;
    rowPressLast = key;
  }
  function pressesLandedOn(key: string): boolean {
    return rowPressPrev === key && rowPressLast === key;
  }

  /**
   * The Menu key or Shift+F10: the cursor row's context menu, placed at the
   * row, as right-clicking it would. With no cursor yet, the first row's.
   *
   * Focus goes to the table first unless it is already on something in the
   * table, so Escape hands it back there rather than to the page.
   */
  async function openRowContextMenuFromKeyboard(index: number) {
    const result = filteredResults[index];
    if (!result) return;
    const key = resultKey(result);
    cursorKey = key;
    revealResultRow(index);
    const focused = document.activeElement;
    if (!(focused instanceof HTMLElement) || !resultsTableEl?.contains(focused)) {
      resultsTableEl?.focus({ preventScroll: true });
    }
    let row = document.getElementById(resultRowId(key));
    if (!row) {
      // Scrolled out of the rendered window: `revealResultRow` has asked for
      // the window that holds it on the next frame.
      await new Promise<void>((r) => requestAnimationFrame(() => r()));
      await tick();
      if (destroyed) return;
      row = document.getElementById(resultRowId(key));
    }
    const rect = (row ?? resultsTableEl)?.getBoundingClientRect();
    showContextMenu(
      new MouseEvent('contextmenu', {
        cancelable: true,
        clientX: rect ? rect.left + Math.min(24, rect.width / 2) : 0,
        clientY: rect ? rect.top + Math.min(16, rect.height / 2) : 0,
      }),
      result,
    );
  }

  /** Scroll a row into view. The table is windowed, so the row may not be
   *  mounted; its position follows from the measured row height. */
  function revealResultRow(index: number) {
    const scroller = resultsScrollEl;
    const body = resultsBodyEl;
    if (!scroller || !body) return;
    // In a short window the list itself can be below what the page shows.
    scroller.scrollIntoView({ block: 'nearest' });
    const scrollerTop = scroller.getBoundingClientRect().top;
    const bodyTop = body.getBoundingClientRect().top - scrollerTop + scroller.scrollTop;
    const headerHeight = body.parentElement?.querySelector('thead')?.getBoundingClientRect().height ?? 0;
    const rowTop = bodyTop + index * rowHeight;
    const rowBottom = rowTop + rowHeight;
    if (rowTop - headerHeight < scroller.scrollTop) {
      scroller.scrollTop = Math.max(0, rowTop - headerHeight);
    } else if (rowBottom > scroller.scrollTop + scroller.clientHeight) {
      scroller.scrollTop = rowBottom - scroller.clientHeight;
    } else {
      return;
    }
    scheduleRowWindowUpdate();
  }

  /** Where a keystroke is text being typed. A checkbox is an `<input>` but
   *  not one of these: clicking a row's tick focuses it, and the page's
   *  shortcuts must keep working after that. */
  function isTextEntry(el: EventTarget | null): boolean {
    if (!(el instanceof HTMLElement)) return false;
    if (el.isContentEditable || el.tagName === 'TEXTAREA') return true;
    return el instanceof HTMLInputElement && el.type !== 'checkbox';
  }

  function isActivationTarget(el: EventTarget | null): boolean {
    return (
      el instanceof HTMLElement &&
      !!el.closest('button, input, a[href], summary, select, [role="button"], [role="menuitem"], [role="tab"], [role="option"]')
    );
  }

  /** Arrow keys, Space and Enter over the results, as on the Library page. */
  function handleResultsKeydown(e: KeyboardEvent): boolean {
    if (e.ctrlKey || e.metaKey || e.altKey) return false;
    const total = filteredResults.length;
    if (total === 0) return false;
    const current = cursorIndex;
    if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
      // From the table or from nowhere in particular; a toolbar control or
      // the tab strip with focus is not asking about a row.
      const target = e.target;
      const fromResults = target === document.body
        || (target instanceof Node && !!resultsTableEl?.contains(target));
      if (!fromResults) return false;
      swallowKeyboardContextMenu();
      void openRowContextMenuFromKeyboard(current >= 0 ? current : 0);
      return true;
    }
    let nextIdx: number | null = null;
    if (e.key === 'ArrowDown') nextIdx = current < 0 ? 0 : Math.min(total - 1, current + 1);
    else if (e.key === 'ArrowUp') nextIdx = current <= 0 ? 0 : current - 1;
    else if (e.key === 'Home') nextIdx = 0;
    else if (e.key === 'End') nextIdx = total - 1;
    else if (e.key === 'PageDown') nextIdx = current < 0 ? 0 : Math.min(total - 1, current + 10);
    else if (e.key === 'PageUp') nextIdx = current <= 0 ? 0 : Math.max(0, current - 10);
    if (nextIdx !== null) {
      const next = filteredResults[nextIdx];
      if (e.shiftKey) {
        // Tick the rows swept over, never untick: sweeping back over a
        // ticked row must not drop it.
        const ticked = new Set(checkedKeys);
        const from = current < 0 ? nextIdx : current;
        for (let i = Math.min(from, nextIdx); i <= Math.max(from, nextIdx); i++) {
          ticked.add(resultKey(filteredResults[i]));
        }
        checkedKeys = ticked;
        lastCheckedKey = resultKey(next);
      }
      cursorKey = resultKey(next);
      revealResultRow(nextIdx);
      // A control clicked earlier (a checkbox or button in a row or the
      // toolbar, a sort header, the syntax help's summary) keeps focus, and
      // would take the Space or Enter meant for the row the cursor is now on.
      // Text fields never get here. The table takes it instead of the page, so
      // its active descendant — the cursor row — is what a screen reader reads.
      if (resultsTableEl && document.activeElement !== resultsTableEl) {
        resultsTableEl.focus({ preventScroll: true });
      }
      return true;
    }
    if (isActivationTarget(e.target)) return false;
    const cursor = current >= 0 ? filteredResults[current] : null;
    // A held key repeats: Space would flicker the tick, and Enter start
    // downloads again before the transfer list shows the first.
    if (e.repeat && (e.key === ' ' || e.key === 'Enter')) return cursor !== null;
    if (e.key === ' ' && cursor) {
      toggleCheck(resultKey(cursor), current, e.shiftKey);
      return true;
    }
    if (e.key === 'Enter') {
      if (checkedCount > 0) {
        void downloadChecked();
        return true;
      }
      if (cursor && !getBlockingDownloadTransfer(cursor)) {
        void download(cursor);
        return true;
      }
    }
    return false;
  }

  function toggleCheck(key: string, index: number, shiftKey: boolean) {
    const next = new Set(checkedKeys);
    const lastIdx = lastCheckedKey ? (filteredIndexByKey.get(lastCheckedKey) ?? -1) : -1;
    if (shiftKey && lastIdx >= 0 && lastIdx !== index) {
      const lo = Math.min(lastIdx, index);
      const hi = Math.max(lastIdx, index);
      for (let i = lo; i <= hi; i++) {
        const r = filteredResults[i];
        if (r) next.add(resultKey(r));
      }
    } else {
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
    }
    checkedKeys = next;
    lastCheckedKey = key;
  }

  function toggleCheckAll() {
    if (allFilteredChecked) {
      const filtered = new Set(filteredResults.map((r) => resultKey(r)));
      const next = new Set(checkedKeys);
      for (const k of filtered) next.delete(k);
      checkedKeys = next;
    } else {
      const next = new Set(checkedKeys);
      for (const r of filteredResults) next.add(resultKey(r));
      checkedKeys = next;
    }
  }

  function clearChecked() {
    checkedKeys = new Set();
    lastCheckedKey = null;
  }

  /** Clear selection, whose button goes with the bar it is on. */
  function dropSelection() {
    clearChecked();
    refocusIfLost(() => resultsTableEl);
  }

  // --- eD2K links ---
  // Copying links is how a search result gets shared or handed to another
  // client, so it works on one row, on the ticked rows, and on the whole
  // filtered list — the same three scopes the library offers.

  /** Above this many links, ask first: some apps take a long time to paste
   *  a list this size. Mirrors the library's threshold. */
  const COPY_ALL_LINKS_CONFIRM_AT = 5_000;
  let copyingLinks = $state<'all' | 'checked' | null>(null);

  /** Results that can actually produce a link, one per hash in the order
   *  they are listed. A hit still waiting on its hash has nothing to copy, and
   *  a size variant gives way to its file's own row: its link would pair the
   *  hash with a size the file does not have. */
  function linkableResults(results: SearchResult[]): SearchResult[] {
    return oneResultPerHash(results.filter((r) => !!r.file.hash?.trim()));
  }

  async function copyHash(hash: string) {
    if (await copyToClipboard(hash)) addToast('success', m.library_copied_hash());
    else addToast('error', m.search_copy_failed());
  }

  async function copyResultLink(result: SearchResult) {
    if (!result.file.hash?.trim()) {
      addToast('error', m.error_transfers_invalid_file_hash());
      return;
    }
    try {
      // The wire name, not `displayName`. `clean_name` is a label: it
      // url-decodes, turns dots into spaces and title-cases, so a link built
      // from it advertises a filename no peer will match — the same reason
      // Publish Note stopped using it. The backend percent-encodes whatever it
      // is given, so the raw name is safe to hand over.
      const link = await formatEd2kLink(
        result.file.name,
        result.file.size,
        result.file.hash,
        result.file.ember_file_hash,
      );
      if (!(await copyToClipboard(link))) {
        addToast('error', m.search_copy_failed());
        return;
      }
      addToast('success', m.search_copied_link_one({ count: formatNumber(1) }));
    } catch (e: unknown) {
      addToast('error', translateError(e, m.search_copy_failed()));
    }
  }

  async function copyLinksFor(results: SearchResult[], scope: 'all' | 'checked') {
    if (copyingLinks) return;
    const targets = linkableResults(results);
    if (targets.length === 0) {
      addToast('warning', m.search_copy_none());
      return;
    }
    copyingLinks = scope;
    try {
      const text = await formatEd2kLinks(
        targets.map((r) => ({
          // Wire name, as in `copyResultLink` above.
          name: r.file.name,
          size: r.file.size,
          hash: r.file.hash,
          emberFileHash: r.file.ember_file_hash || undefined,
        })),
      );
      if (!(await copyToClipboard(text))) {
        addToast('error', m.search_copy_failed());
        return;
      }
      addToast('success', plural(targets.length, {
        one: () => m.search_copied_link_one({ count: formatNumber(targets.length) }),
        oneShowsCount: true,
        other: () => m.search_copied_links_other({ count: formatNumber(targets.length) }),
      }));
    } catch (e: unknown) {
      addToast('error', translateError(e, m.search_copy_failed()));
    } finally {
      copyingLinks = null;
    }
  }

  function copyCheckedLinks() {
    void copyLinksFor(filteredResults.filter((r) => checkedKeys.has(resultKey(r))), 'checked');
  }

  function requestCopyAllLinks() {
    const targets = linkableResults(filteredResults);
    if (targets.length === 0) {
      addToast('warning', m.search_copy_none());
      return;
    }
    if (targets.length < COPY_ALL_LINKS_CONFIRM_AT) {
      void copyLinksFor(targets, 'all');
      return;
    }
    pendingConfirm = { kind: 'copy-all-links', results: targets };
    confirmKind = 'copy-all-links';
    confirmTitle = m.search_copy_all_confirm_title();
    confirmMessage = m.search_copy_all_confirm({ count: formatNumber(targets.length) });
    confirmOpen = true;
  }

  /** Download the ticked rows, or `rows` when an answer was about those.
   *  `accepted` as for `download`. */
  async function downloadChecked(
    category?: string,
    rows?: SearchResult[],
    accepted: Accepted = {},
  ) {
    if (bulkDownloadPending) {
      // An answer is gone once given: ask once more rather than drop it while
      // another batch is under way.
      if (rows && accepted.size) {
        askAboutSize(
          { rows, checked: true, owned: !!accepted.owned, category },
          m.search_size_doubt_many({ count: formatNumber(rows.length) }),
        );
      } else if (rows) {
        offerOwned(rows, category, accepted.listed);
      }
      return;
    }
    const inTab = accepted.listed ?? activeTab?.results ?? [];
    const ticked = rows ?? filteredResults.filter((r) => checkedKeys.has(resultKey(r)));
    if (ticked.length === 0) return;
    // One download per file: ticked beside the file's own row, a size variant
    // could be the one that started, with a size the file does not have.
    const toDownload = oneResultPerHash(ticked);
    bulkDownloadPending = true;
    const owned = accepted.owned ? new Set<string>() : await ownedHashesAmong(toDownload);
    bulkDownloadPending = false;
    const has = (r: SearchResult) =>
      r.file.hash?.trim() ? owned.has(r.file.hash.trim().toLowerCase()) : isInLibraryOnly(r);
    if (!accepted.size) {
      // Only files listed more than once can be in doubt, so the whole tab is
      // gone through once rather than once per ticked file.
      const wanted = new Set(toDownload.map((r) => r.file.hash));
      const listed = new Map<string, SearchResult[]>();
      for (const r of inTab) {
        if (!r.file.hash || !wanted.has(r.file.hash)) continue;
        const rows = listed.get(r.file.hash);
        if (rows) rows.push(r);
        else listed.set(r.file.hash, [r]);
      }
      const doubtful = toDownload.filter((r) =>
        !has(r)
        && !getBlockingDownloadTransfer(r)
        && rivalSizes(listed.get(r.file.hash) ?? [], r).length > 0);
      if (doubtful.length > 0) {
        askAboutSize(
          { rows: ticked, checked: true, owned: !!accepted.owned, category },
          m.search_size_doubt_many({ count: formatNumber(doubtful.length) }),
        );
        return;
      }
    }
    bulkDownloadPending = true;
    bulkDownloadMessage = '';
    bulkMessageToken += 1;
    bulkDownloadHasFailures = false;

    let queued = 0;
    let addedPaused = false;
    let failed = 0;
    let skippedLocal = 0;
    /** Those of them that could be downloaded all the same. */
    const skippedOwned: SearchResult[] = [];
    let alreadyQueued = 0;
    const failures: string[] = [];
    const started: string[] = [];
    // Rows that did not go, left ticked for another try.
    const failedKeys = new Set<string>();

    // Fan out with bounded concurrency so the backend doesn't get hammered
    // with hundreds of simultaneous start_download calls on a big selection.
    const CONCURRENCY = 6;
    let cursor = 0;
    async function worker() {
      while (true) {
        const idx = cursor++;
        if (idx >= toDownload.length) return;
        const result = toDownload[idx];
        const networkAddrs = (result.source_addresses ?? []).filter((a) => a && a !== 'local');
        // Before the hash: a library file still being hashed has none yet,
        // and is in the library all the same.
        if (has(result)) {
          skippedLocal++;
          if (result.file.hash?.trim()) skippedOwned.push(result);
          continue;
        }
        if (!result.file.hash?.trim()) {
          failed++;
          failedKeys.add(resultKey(result));
          failures.push(`${displayName(result)}: ${m.error_transfers_invalid_file_hash()}`);
          continue;
        }
        if (getBlockingDownloadTransfer(result)) {
          alreadyQueued++;
          continue;
        }
        // Same as single-row download: a hash without embedded addresses
        // still queues; the backend discovers sources.
        try {
          const { ip: peerIp, port: peerPort } = pickInitialSource(networkAddrs);
          // Same bulk-seed treatment as the single-row download path
          // — pass the rest of the search hit's addresses so the
          // multi-source manager can fan out in parallel.
          const primaryAddr = peerIp && peerPort > 0 ? `${peerIp}:${peerPort}` : '';
          const extraSources = primaryAddr
            ? networkAddrs.filter((addr) => addr !== primaryAddr)
            : networkAddrs.slice();
          // Wire name, as in the single-row download above.
          const res = await startDownload(
            result.file.hash,
            result.file.name,
            result.file.size,
            peerIp,
            peerPort,
            extraSources,
            result.file.ember_file_hash,
            result.file.aich_hash,
            undefined,
            undefined,
            true,
          );
          if (res.already_queued) {
            alreadyQueued++;
          } else {
            queued++;
            addedPaused ||= !!res.paused;
            started.push(res.transfer_id);
          }
        } catch (e) {
          failed++;
          failedKeys.add(resultKey(result));
          const msg = translateError(e, m.search_bulk_download_failed());
          failures.push(`${displayName(result)}: ${msg}`);
        }
      }
    }

    try {
      const workers: Promise<void>[] = [];
      for (let i = 0; i < Math.min(CONCURRENCY, toDownload.length); i++) {
        workers.push(worker());
      }
      await Promise.all(workers);
      if (category) await setStartedCategory(started, category);
    } finally {
      bulkDownloadPending = false;
      // Queued, queued already or in the library: done with, so unticked.
      // What failed stays ticked, ready for another go. A row ticked while
      // the batch ran was not part of it and keeps its tick. A variant left out
      // above is unticked too, so another go is at the file's own row.
      const handled = new Set(ticked.map(resultKey).filter((k) => !failedKeys.has(k)));
      if (handled.size > 0) {
        checkedKeys = new Set([...checkedKeys].filter((k) => !handled.has(k)));
        if (destroyed) {
          searchPageView.checked = searchPageView.checked.filter((k) => !handled.has(k));
        }
      }
    }

    const parts: string[] = [];
    if (queued > 0) {
      const count = formatNumber(queued);
      parts.push(addedPaused ? m.search_bulk_paused({ count }) : m.search_bulk_queued({ count }));
    }
    if (alreadyQueued > 0) parts.push(m.search_bulk_already_queued({ count: formatNumber(alreadyQueued) }));
    if (skippedLocal > 0) parts.push(m.search_bulk_already_in_library({ count: formatNumber(skippedLocal) }));
    if (failed > 0) {
      parts.push(plural(failed, {
        one: () => m.search_bulk_failed_one({ count: formatNumber(failed) }),
        oneShowsCount: true,
        other: () => m.search_bulk_failed_other({ count: formatNumber(failed) }),
      }));
    }
    bulkDownloadMessage = unitList.format(parts);
    bulkDownloadHasFailures = failed > 0;
    const token = ++bulkMessageToken;
    safeTimeout(() => {
      if (token !== bulkMessageToken) return;
      bulkDownloadMessage = '';
      bulkDownloadHasFailures = false;
    }, 3000);

    if (queued > 0 && failed === 0) {
      const count = formatNumber(queued);
      const local = formatNumber(skippedLocal);
      addDownloadToast('success', skippedLocal > 0 && !addedPaused
        ? plural(queued, {
            one: () => m.search_bulk_queued_with_local_one({ local, count }),
            oneShowsCount: true,
            other: () => m.search_bulk_queued_with_local_other({ count, local }),
          })
        : addedManyText(queued, addedPaused, count));
    } else if (queued === 0 && alreadyQueued > 0 && failed === 0) {
      addDownloadToast('info', m.search_already_in_queue());
    } else if (failed > 0) {
      const shown = failures.slice(0, 3);
      if (failures.length > shown.length) {
        shown.push(m.search_bulk_more({ count: formatNumber(failures.length - shown.length) }));
      }
      const details = shown.join(' · ');
      const queuedText = formatNumber(queued);
      const failedText = formatNumber(failed);
      const added = queued > 0 && addedPaused ? `${addedManyText(queued, true, queuedText)} · ` : '';
      addToast('error', queued > 0 && !addedPaused
        ? plural(failed, {
            one: () => m.search_bulk_failed_summary_queued_one({ queued: queuedText, details, failed: failedText }),
            oneShowsCount: true,
            other: () => m.search_bulk_failed_summary_queued_other({ failed: failedText, queued: queuedText, details }),
          })
        : added + plural(failed, {
            one: () => m.search_bulk_failed_summary_one({ details, failed: failedText }),
            oneShowsCount: true,
            other: () => m.search_bulk_failed_summary_other({ failed: failedText, details }),
          }));
    } else if (skippedLocal > skippedOwned.length) {
      addDownloadToast('info', m.search_bulk_already_in_library({ count: formatNumber(skippedLocal) }));
    }
    if (skippedOwned.length > 0) offerOwned(skippedOwned, category, inTab);
    // Not with failures: the rows still ticked here are the ones to retry.
    if (failed === 0) openTransfersAfterDownload(queued);
  }

  let hasActiveFilters = $derived(
    filterType !== '' ||
    filterMinSize !== null ||
    filterMaxSize !== null ||
    filterExtension !== '' ||
    filterMinSources !== null ||
    filterMinComplete !== null ||
    filterText !== ''
  );

  // Rows the table leaves out, which picks "Showing X of Y" over "Showing X".
  // Not only `hasActiveFilters`: Hide spam and Hide files I already have drop
  // rows on their own, with no filter chip set, and the line has to say why
  // the table is short of the tab's count.
  // Both sides come from `visibleResults`, not the live store list: mixing a
  // throttled count with an unthrottled one makes "showing X of Y" briefly
  // disagree with the rows actually on screen (and X - Y go negative).
  let resultsHidden = $derived(visibleResults.length - filteredResults.length);
  let allHiddenSpamLabel = $derived(
    plural(visibleResults.length, {
      one: m.search_all_hidden_spam_one,
      other: () => m.search_all_hidden_spam_other({ count: formatNumber(visibleResults.length) }),
    }),
  );
  let allHiddenOwnedLabel = $derived(
    plural(visibleResults.length, {
      one: m.search_all_hidden_owned_one,
      other: () => m.search_all_hidden_owned_other({ count: formatNumber(visibleResults.length) }),
    }),
  );
  // `.mp3` / `.mp4` on Ember or KAD walk a key publishers almost never
  // write (trailing three-letter extensions are stripped from the index).
  let extensionOnlyHintExt = $derived(
    activeTab && (activeTab.method === 'ember' || activeTab.method === 'kad')
      ? extensionOnlyQueryToken(activeTab.query)
      : null,
  );

  let advancedFilterCount = $derived(
    (filterColumn !== 'all' && filterText !== '' ? 1 : 0) +
    (filterMinSize !== null ? 1 : 0) +
    (filterMaxSize !== null ? 1 : 0) +
    (filterExtension !== '' ? 1 : 0) +
    (filterMinSources !== null ? 1 : 0) +
    // Not Hide spam or Hide files I already have: standing preferences, kept
    // across sessions, which Clear filters leaves alone too.
    (filterMinComplete !== null ? 1 : 0)
  );

</script>

{#snippet otherNamesList(result: SearchResult)}
  {@const names = otherNames(result)}
  <div class="names-title">{m.search_other_names_title()}</div>
  <ul class="names-list">
    {#each names as name (name)}
      <li class:other-kind={isOtherKind(result, name)}><bdi dir="auto">{name}</bdi></li>
    {/each}
  </ul>
  {#if names.some((name) => isOtherKind(result, name))}
    <p class="names-warning">{m.search_other_names_mixed()}</p>
  {/if}
{/snippet}

<svelte:document
  onpointerdown={(e) => {
    const inside = (el: HTMLElement | undefined) => e.target instanceof Node && !!el?.contains(e.target);
    // Open, the Columns menu also holds off the row keys, so a click that
    // only dismissed it visually would leave the keyboard dead.
    if (showColumnMenu && !inside(columnMenuEl)) showColumnMenu = false;
    // Its own button closes it by being clicked again.
    if (namesOpen && !inside(namesPopoverEl) && !(e.target instanceof Element && e.target.closest('.other-names-btn'))) {
      namesOpen = null;
    }
    for (const help of [syntaxHelpEl, tableHelpEl]) {
      if (help?.open && !inside(help)) help.open = false;
    }
  }}
  onkeydown={(e) => {
  // The spam data dialog takes its own keys; Ctrl+C there must not copy a
  // result's link from behind it.
  if (spamDataOpen || ownNotesOpen) return;
  if (e.key === 'Escape') {
    const openHelp = [syntaxHelpEl, tableHelpEl].find((help) => help?.open);
    if (openHelp) {
      openHelp.open = false;
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (showColumnMenu) {
      showColumnMenu = false;
      e.preventDefault();
      e.stopPropagation();
    } else if (namesOpen) {
      namesOpen = null;
      e.preventDefault();
      e.stopPropagation();
    } else if (spamTooltipKey || showSpamHelp) {
      // Shown on hover or focus, so dismissed without moving either.
      closeSpamTooltip();
      showSpamHelp = false;
      e.preventDefault();
      e.stopPropagation();
    } else if (contextMenu) {
      closeContextMenu();
      const back = ctxReturnFocus;
      ctxReturnFocus = null;
      if (back && document.contains(back)) back.focus();
      e.preventDefault();
      e.stopPropagation();
    } else if (
      e.target instanceof HTMLInputElement ||
      e.target instanceof HTMLSelectElement
    ) {
      const id = e.target.id;
      if (id === 'filter-text' && filterTextInput) {
        clearFilterText();
        e.preventDefault();
        e.stopPropagation();
      } else if (id.startsWith('filter-') || e.target.closest('.filter-bar')) {
        e.preventDefault();
        e.stopPropagation();
      }
    } else if (selectedResultKey) {
      closeFileDetails();
      e.preventDefault();
      e.stopPropagation();
    }
    return;
  }
  // Keys meant for another dialog, or for the chat dock, are not the results'.
  const keyTarget = e.target instanceof Element ? e.target : null;
  if (keyTarget?.closest('.chat-dock') || document.querySelector('[aria-modal="true"]')) return;
  // Ctrl/Cmd+F is find-in-results: the result filter, not the query box `/`
  // goes to.
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && isShortcutLetter(e, 'f')) {
    if (confirmOpen || networkAlertOpen || selectedResult) return;
    const filterBox = document.getElementById('filter-text');
    if (filterBox instanceof HTMLInputElement) {
      e.preventDefault();
      filterBox.focus();
      filterBox.select();
    }
    return;
  }
  // `/` jumps to the query box, matching the Library page. Ignored while a
  // field already has focus so it stays a typeable character there, and while a
  // modifier is held so it cannot shadow a browser or OS shortcut.
  if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey) {
    if (isTextEntry(e.target)) return;
    if (confirmOpen || selectedResult) return;
    e.preventDefault();
    searchBar?.focusInput();
    return;
  }
  // Ctrl+C copies the ticked results' links, or the cursor row's when nothing
  // is ticked; Copy all links is the button. Skipped while text is selected or
  // focus is in a field, so the normal copy still works in the query box.
  if ((e.ctrlKey || e.metaKey) && isShortcutLetter(e, 'c')) {
    if (isTextEntry(e.target)) return;
    if (confirmOpen || networkAlertOpen || selectedResult || !(window.getSelection()?.isCollapsed ?? true)) return;
    if (filteredResults.length === 0) return;
    if (checkedCount > 0) {
      e.preventDefault();
      copyCheckedLinks();
      return;
    }
    const cursorRow = cursorIndex >= 0 ? filteredResults[cursorIndex] : undefined;
    // A library file still being hashed has no link yet.
    if (!cursorRow?.file.hash?.trim()) return;
    e.preventDefault();
    void copyResultLink(cursorRow);
    return;
  }
  // Ctrl+A ticks every row listed and Ctrl+D none, as on the Library page.
  if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && (isShortcutLetter(e, 'a') || isShortcutLetter(e, 'd'))) {
    if (isTextEntry(e.target)) return;
    if (confirmOpen || networkAlertOpen || selectedResult || contextMenu || showColumnMenu) return;
    if (isShortcutLetter(e, 'a')) {
      if (filteredResults.length === 0) return;
      checkedKeys = new Set([...checkedKeys, ...filteredResults.map((r) => resultKey(r))]);
      lastCheckedKey = null;
    } else {
      if (checkedCount === 0) return;
      dropSelection();
    }
    e.preventDefault();
    return;
  }
  // Already answered by the control that has focus (the tab strip, a sort
  // header), or meant for a field, a dialog or a menu.
  if (e.defaultPrevented) return;
  const target = e.target as HTMLElement | null;
  const typing = target && (
    (target.tagName === 'INPUT' && (target as HTMLInputElement).type !== 'checkbox') ||
    target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable
  );
  if (typing || confirmOpen || networkAlertOpen || selectedResult || contextMenu || showColumnMenu) return;
  // Non-modal overlays too: the status bar's speed limits, the syntax help.
  if (target?.closest('[role="dialog"]') || syntaxHelpEl?.open || tableHelpEl?.open) return;
  if (handleResultsKeydown(e)) e.preventDefault();
}} />

<div class="search-page" onscroll={onPageScroll} style:scroll-padding-bottom="{checkedCount > 0 ? bulkBarHeight : 0}px">
<div class="page-header">
  <div>
    <h2>{m.search_title()}</h2>
    <p class="page-subtitle">{m.search_page_subtitle()}</p>
  </div>
</div>

<div class="search-area">
  <SearchBar
    bind:this={searchBar}
    bind:value={barQuery}
    placeholder={m.search_query_placeholder()}
    onsubmit={handleSearch}
    onclear={() => (stagedExtension = '')}
    recentKey="search-recent-queries-v1"
    historyEnabled={$appSettings?.save_search_history ?? true}
    maxLength={MAX_SEARCH_QUERY_LEN}
  />
  {#if stagedExtension}
    <span class="staged-ext-chip">
      {m.search_extension_staged_chip({ ext: stagedExtension })}
      <button
        type="button"
        class="staged-ext-remove"
        onclick={() => (stagedExtension = '')}
        title={m.search_extension_staged_remove()}
        aria-label={m.search_extension_staged_remove()}
      ><IconX size={10} /></button>
    </span>
  {/if}
  <select
    class="type-select"
    bind:value={() => searchMethod, (v) => {
      searchMethod = chosenSearchMethod = v;
      stagedExtension = '';
    }}
    title={m.search_method_title()}
    aria-label={m.search_method_title()}
  >
    <option value="global">{m.search_method_global()}</option>
    <option value="kad">{m.search_method_kad_only()}</option>
    <option value="server">{m.search_method_server_only()}</option>
    <option value="ember">{m.search_method_ember_only()}</option>
  </select>
  <label class="search-type-field" title={m.search_filetype_search_for_title()}>
    <span class="search-type-label">{m.search_filetype_search_for()}</span>
    <select class="type-select" bind:value={searchFileType} aria-describedby="search-type-hint">
      {#each FILE_TYPES as ft}
        <option value={ft.value}>{ft.label}</option>
      {/each}
    </select>
    <span id="search-type-hint" class="sr-only">{m.search_filetype_search_for_title()}</span>
  </label>
  <details class="syntax-help" bind:this={syntaxHelpEl} ontoggle={keepPanelInView}>
    <summary title={m.search_syntax_help()} aria-label={m.search_syntax_help()}>?</summary>
    <div class="syntax-popover" role="note">
      {#if searchMethod !== 'ember'}
        <p class="search-syntax-ed2k">{m.search_query_syntax_hint()}</p>
        <p class="search-syntax-ed2k">{m.search_query_syntax_min_term()}</p>
      {/if}
      {#if searchMethod === 'kad' || searchMethod === 'ember' || searchMethod === 'global'}
        <p class="search-syntax-ed2k">{m.search_query_syntax_extensions()}</p>
      {/if}
      {#if searchMethod === 'ember' || searchMethod === 'global'}
        <p class="search-syntax-ember">
          <span class="search-syntax-ember-tag">{m.search_origin_ember()}</span>
          <span>{m.search_query_syntax_hint_ember()}</span>
        </p>
      {/if}
    </div>
  </details>
  {#if activeTab?.isSearching}
    <button class="stop-btn" type="button" onclick={() => stopSearch()}>
      <svg viewBox="0 0 16 16" width="14" height="14" fill="currentColor" aria-hidden="true">
        <rect x="3.5" y="3.5" width="9" height="9" rx="2"/>
      </svg>
      {m.common_stop()}
    </button>
  {:else}
    <button onclick={() => searchBar?.submitQuery()} disabled={searchSubmitBlocked} title={searchSubmitBlocked ? searchNetworkHint(searchMethod) : undefined}>{m.search_title()}</button>
    {#if activeTab?.canSearchMore}
      <!-- Only offered when the finished search stopped on its own limits
           with somewhere left to ask; see `can_search_more`. -->
      <button
        type="button"
        class="secondary search-more-btn"
        onclick={() => void continueSearch()}
        disabled={searchMoreBusy}
        title={m.search_more_title()}
      >
        <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="7" cy="7" r="4.5"/>
          <path d="M10.5 10.5 14 14"/>
          <path d="M7 5v4M5 7h4"/>
        </svg>
        {m.search_more()}
      </button>
    {/if}
  {/if}
</div>

{#if $searchTabs.length > 0}
  <!-- A group of buttons, not a tablist: that may hold nothing but its tabs, and
       each of these has a Stop or Close beside it. -->
  <div class="search-tabs" role="group" aria-label={m.search_sessions_aria()} bind:this={tabStripEl}>
    {#each $searchTabs as tab (tab.id)}
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div
        class="search-tab"
        class:active={tab.id === $activeSearchTabId}
        title={searchTabTitle(tab)}
        onmousedown={(e) => { if (e.button === 1) e.preventDefault(); }}
        onauxclick={(e) => {
          // Middle-click closes, as a browser tab does; the mousedown above
          // keeps it from starting autoscroll.
          if (e.button !== 1) return;
          e.preventDefault();
          requestCloseSearchTab(tab);
        }}
      >
        <button
          type="button"
          class="search-tab-select"
          data-search-tab-id={tab.id}
          onclick={() => selectSearchTab(tab.id)}
          onkeydown={(e) => onTabKeydown(e, tab.id)}
          aria-current={tab.id === $activeSearchTabId ? 'true' : undefined}
          tabindex={tab.id === $activeSearchTabId ? 0 : -1}
        >
          <span class="search-tab-label">{searchTabLabel(tab)}</span>
          <span class="search-tab-meta" aria-label={tab.isSearching ? m.search_in_progress_aria() : plural(tab.results.length, { one: () => m.search_results_aria_one({ count: formatNumber(tab.results.length) }), oneShowsCount: true, other: () => m.search_results_aria({ count: formatNumber(tab.results.length) }) })}>
            {#if tab.isSearching}
              {m.search_searching_label()}
            {:else}
              {formatNumber(tab.results.length)}
            {/if}
          </span>
          {#if tab.isSearching}
            <span class="spinner xs" aria-hidden="true"></span>
          {/if}
        </button>
        <div class="search-tab-actions">
          {#if tab.isSearching}
            <!-- Lets a search running in a background tab be stopped without
                 switching to it first — the toolbar Stop button only ever
                 acts on `activeTab`. -->
            <button
              type="button"
              class="search-tab-action search-tab-stop"
              onclick={() => stopSearch(tab.id)}
              title={m.search_stop_tab()}
              aria-label={m.search_stop_tab_aria({ name: searchTabLabel(tab) })}
            >
              <svg viewBox="0 0 16 16" width="11" height="11" fill="currentColor" aria-hidden="true">
                <rect x="4" y="4" width="8" height="8" rx="1.75"/>
              </svg>
            </button>
          {:else if !tab.related && tab.query}
            <button
              type="button"
              class="search-tab-action search-tab-again"
              onclick={() => searchAgain(tab)}
              title={m.search_again_tab()}
              aria-label={m.search_again_tab_aria({ query: tab.query })}
            >
              <svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M13 3.5v3.25H9.75"/>
                <path d="M12.6 6.6A5 5 0 1 0 13 9.5"/>
              </svg>
            </button>
          {/if}
          <button
            type="button"
            class="search-tab-action search-tab-close"
            onclick={() => requestCloseSearchTab(tab)}
            title={m.search_close_tab()}
            aria-label={m.search_close_tab_aria({ name: searchTabLabel(tab) })}
          >
            <svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
              <path d="M4.25 4.25l7.5 7.5M11.75 4.25l-7.5 7.5"/>
            </svg>
          </button>
        </div>
      </div>
    {/each}
    {#if $searchTabs.length > 1}
      <button type="button" class="search-tabs-close-all" onclick={requestCloseAllSearchTabs}>{m.search_close_all_tabs()}</button>
    {/if}
  </div>
{/if}

<div class="filter-bar">
  <div class="filter-primary-row">
    <div class="filter-group filter-text-group">
      <label for="filter-text">{m.search_filter_results()}</label>
      <div class="filter-text-wrap">
        <input
          id="filter-text"
          type="text"
          placeholder={m.search_filter_text_placeholder()}
          bind:value={filterTextInput}
          oninput={onFilterTextInput}
          onfocus={() => (filterTextFocused = true)}
          onblur={() => (filterTextFocused = false)}
          aria-describedby="filter-text-help"
          class="filter-text-input"
        />
        {#if filterTextInput}
          <button type="button" class="filter-text-clear" onclick={() => { clearFilterText(); document.getElementById('filter-text')?.focus(); }} title={m.search_clear_filter_text()} aria-label={m.search_clear_filter_text()}>
            <svg viewBox="0 0 14 14" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
              <line x1="3.5" y1="3.5" x2="10.5" y2="10.5"/>
              <line x1="10.5" y1="3.5" x2="3.5" y2="10.5"/>
            </svg>
          </button>
        {/if}
      </div>
      <!-- Floats over what is below rather than taking a line: shown on focus
           and gone on blur, a line in the flow moved the results under the
           pointer as it went to click one. -->
      <p id="filter-text-help" class="filter-help" hidden={!filterTextFocused}>{filterHelpParts[0]}<code>-</code>{filterHelpParts[1]}</p>
    </div>

    <div class="filter-group">
      <label for="filter-type">{m.search_filetype_show_only()}</label>
      <select id="filter-type" bind:value={filterType} title={m.search_filter_by_filetype()} aria-describedby="filter-type-hint">
        {#each FILE_TYPES as ft}
          <option value={ft.value}>{ft.label}</option>
        {/each}
      </select>
      <span id="filter-type-hint" class="sr-only">{m.search_filter_by_filetype()}</span>
    </div>

    <button class="secondary advanced-toggle" aria-expanded={showAdvancedFilters} aria-controls={showAdvancedFilters ? 'search-advanced-filters' : undefined} onclick={() => (showAdvancedFilters = !showAdvancedFilters)}>
      {showAdvancedFilters ? m.search_hide_advanced() : (advancedFilterCount > 0 ? m.search_advanced_filters_count({ count: formatNumber(advancedFilterCount) }) : m.search_advanced_filters())}
    </button>

    {#if hasActiveFilters}
      <button class="secondary clear-filters" onclick={clearFilters}>{m.common_clear_filters()}</button>
    {/if}

    <div class="spam-controls">
      <label class="filter-toggle">
        <input
          type="checkbox"
          checked={hidingSpam}
          onchange={(e) => {
            hideSpam = e.currentTarget.checked;
            spamRevealedTabId = null;
          }}
        />
        <span>{m.search_hide_spam()}</span>
        {#if spamHiddenCount > 0}
          <span class="filter-count">({formatNumber(spamHiddenCount)})</span>
        {/if}
        <span class="filter-help-wrap">
          <button
            type="button"
            class="filter-help-icon"
            aria-label={m.search_explain_spam_hiding()}
            aria-describedby="spam-hiding-help"
            onmouseenter={() => (showSpamHelp = true)}
            onmouseleave={() => (showSpamHelp = false)}
            onfocus={() => (showSpamHelp = true)}
            onblur={() => (showSpamHelp = false)}
            onclick={() => (showSpamHelp = true)}
          >
            <svg viewBox="0 0 16 16" width="11" height="11" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="8" cy="8" r="6.25"/>
              <path d="M6.25 6.25c0-1 .75-1.75 1.75-1.75s1.75.75 1.75 1.75c0 1-1.75 1.25-1.75 2.75"/>
              <circle cx="8" cy="11.5" r="0.55" fill="currentColor" stroke="none"/>
            </svg>
          </button>
          <!-- Kept in the page while hidden so the button's description
               is there before it is opened. -->
          <div id="spam-hiding-help" class="filter-help-popover" role="tooltip" hidden={!showSpamHelp}>
            {#if hidingSpam && spamHiddenCount > 0}
              {plural(spamHiddenCount, {
                one: () => m.search_spam_hidden_count_one({ count: formatNumber(spamHiddenCount) }),
                oneShowsCount: true,
                other: () => m.search_spam_hidden_count({ count: formatNumber(spamHiddenCount) }),
              })}
            {:else}
              {m.search_spam_hidden_none()}
            {/if}
            <br />
            {#each spamHelpParts as part, partIdx (partIdx)}{#if part.mark}<strong>{part.text}</strong>{:else}{part.text}{/if}{/each}
          </div>
        </span>
      </label>
      <button type="button" class="secondary spam-data-btn" title={m.settings_spam_db_label()} onclick={() => (spamDataOpen = true)}>
        <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M8 1.75 2.75 3.75v4c0 3.1 2.2 5.4 5.25 6.5 3.05-1.1 5.25-3.4 5.25-6.5v-4Z"/>
          <path d="M5.75 8.25 7.25 9.75l3-3.25"/>
        </svg>
        {m.settings_spam_data_view()}
      </button>
    </div>
  </div>

  {#if showAdvancedFilters}
    <div class="filter-advanced-row" id="search-advanced-filters" transition:slide={{ duration: prefersReducedMotion.current ? 0 : 180 }}>
      <div class="filter-toggles" role="group" aria-label={m.search_visibility_filters_aria()}>
        <label class="filter-toggle" title={m.search_hide_owned_title()}>
          <input type="checkbox" bind:checked={hideOwned} />
          <span>{m.search_hide_owned()}</span>
          {#if hideOwned && ownedHiddenCount > 0}
            <span class="filter-count">({formatNumber(ownedHiddenCount)})</span>
          {/if}
        </label>
      </div>

      <div class="filter-group">
        <label for="filter-column">{m.search_filter_column()}</label>
        <select id="filter-column" bind:value={filterColumn} class="column-select" aria-label={m.search_filter_column()}>
          {#each FILTER_COLUMNS as col}
            <option value={col.value}>{col.label}</option>
          {/each}
        </select>
      </div>

      <div class="filter-group">
        <label for="filter-min-size">{m.search_min_size()}</label>
        <div class="size-input">
          <input
            id="filter-min-size"
            type="number"
            min="0"
            step="any"
            placeholder="—"
            bind:value={filterMinSize}
          />
          <!-- The visible label belongs to the number input beside it, so the
               unit picker had no accessible name of its own. -->
          <select bind:value={filterMinUnit} aria-label={m.search_min_size_unit()}>
            {#each SIZE_UNITS as u}
              <option value={u.value}>{u.label}</option>
            {/each}
          </select>
        </div>
      </div>

      <div class="filter-group">
        <label for="filter-max-size">{m.search_max_size()}</label>
        <div class="size-input">
          <input
            id="filter-max-size"
            type="number"
            min="0"
            step="any"
            placeholder="—"
            bind:value={filterMaxSize}
          />
          <select bind:value={filterMaxUnit} aria-label={m.search_max_size_unit()}>
            {#each SIZE_UNITS as u}
              <option value={u.value}>{u.label}</option>
            {/each}
          </select>
        </div>
      </div>

      <div class="filter-group">
        <label for="filter-ext">{m.search_extension()}</label>
        <input
          id="filter-ext"
          type="text"
          placeholder={m.search_ext_placeholder()}
          bind:value={filterExtension}
          oninput={() => (stagedExtension = '')}
          maxlength="16"
          class="ext-input"
        />
      </div>

      <div class="filter-group">
        <label for="filter-sources">{m.search_min_sources()}</label>
        <input
          id="filter-sources"
          type="number"
          min="1"
          max={MAX_MIN_SOURCES}
          step="1"
          placeholder="—"
          bind:value={
            () => filterMinSources,
            (v) => (filterMinSources = v !== null && v > MAX_MIN_SOURCES ? MAX_MIN_SOURCES : v)
          }
          onchange={() => (filterMinSources = clampMinSources(filterMinSources) ?? null)}
          class="sources-input"
        />
      </div>

      <div class="filter-group">
        <!-- The unit needs saying now that the column beside it reads as a
             percentage: this box still counts sources. -->
        <label for="filter-complete" title={m.search_min_complete_sources_hint()}>{m.search_min_complete_sources()}</label>
        <input
          id="filter-complete"
          type="number"
          min="1"
          step="1"
          placeholder="—"
          title={m.search_min_complete_sources_hint()}
          bind:value={filterMinComplete}
          class="sources-input"
        />
      </div>
    </div>
    {#if sizeRangeInvalid}
      <p class="filter-error" role="alert">{m.search_size_range_invalid()}</p>
    {/if}
  {/if}

</div>

<div class="page-content results-scroll" bind:this={resultsScrollEl} use:passiveScroll={onResultsScroll}>
  <div class="sr-only" role="status" aria-live="polite" aria-atomic="true">{searchAnnouncement}</div>
  {#if emberDrivesThisSearch && emberReadinessUnknown}
    <div class="search-readiness-hint" role="status">
      {m.search_network_ember_diagnostics_hint()}
    </div>
  {:else if (searchMethod === 'kad' && $networkStats.status !== 'connected')
    || (searchMethod === 'server' && $serverStatus !== 'connected')
    || (searchMethod === 'ember' && emberContacts === 0 && !emberJoinTimedOut)
    || (searchMethod === 'global'
      && $networkStats.status !== 'connected'
      && $serverStatus !== 'connected'
      && (emberContacts === 0 ? !emberJoinTimedOut : true))}
    <div class="search-readiness-hint" role="status">
      {searchNetworkHint(searchMethod)}
    </div>
  {:else if (searchMethod === 'ember' || (searchMethod === 'global' && !kadUpLive && !serverUpLive))
    && emberContacts === 0 && emberJoinTimedOut}
    <div class="search-readiness-hint search-readiness-muted" role="status">
      {m.search_network_ember_no_peers_hint()}
    </div>
  {:else if $networkStats.degraded && $networkStats.degraded_reason}
    <div class="search-readiness-hint search-readiness-muted" role="status">
      {m.search_network_degraded_hint({ reason: degradedReasonText($networkStats.degraded_reason) })}
    </div>
  {/if}
  {#if activeTab?.error}
    <div class="search-error-banner">
      <span>{m.search_failed_with({ error: activeTab.error })}</span>
      <button class="ghost" onclick={dismissTabError}>{m.common_dismiss()}</button>
    </div>
  {/if}
  {#if $searchTabs.length === 0}
    <div class="empty-state">
      <div class="icon" aria-hidden="true">
        <svg viewBox="0 0 48 48" width="48" height="48" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="20" cy="20" r="13"/>
          <line x1="30" y1="30" x2="41" y2="41"/>
        </svg>
      </div>
      <p class="empty-title">{m.search_empty_title()}</p>
      <p class="empty-sub">{m.search_empty_hint()}</p>
    </div>
  {:else if activeTab?.isSearching && visibleResults.length === 0}
    <div class="empty-state">
      <div class="spinner lg"></div>
      <p class="empty-title">{m.search_searching_network()}</p>
      {#if activeTab.progress}
        {@const phase = searchPhaseLabel(activeTab.progress.phase)}
        {@const nodes = activeTab.progress.nodes_contacted}
        {@const found = activeTab.progress.results_so_far}
        <p class="search-detail">
          {plural(nodes, {
            one: () => m.search_contacted_nodes_one({ count: formatNumber(nodes) }),
            oneShowsCount: true,
            other: () => m.search_contacted_nodes({ count: formatNumber(nodes) }),
          })}
          {#if found > 0}
            &middot; {plural(found, {
              one: () => m.search_results_so_far_one({ count: formatNumber(found) }),
              oneShowsCount: true,
              other: () => m.search_results_so_far({ count: formatNumber(found) }),
            })}
          {/if}
          {#if phase}
            &middot; {phase}
          {/if}
        </p>
      {/if}
    </div>
  {:else if visibleResults.length === 0 && !activeTab?.isSearching}
    <div class="empty-state">
      <div class="icon" aria-hidden="true">
        <svg viewBox="0 0 48 48" width="48" height="48" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="20" cy="20" r="13"/>
          <line x1="30" y1="30" x2="41" y2="41"/>
        </svg>
      </div>
      <!-- A related search that came back empty is not a query to reword:
           there is no query, only the co-share request, and the server
           answering "nothing" is a fact about its index rather than something
           the user can retype. Saying so is the difference between the
           feature looking broken and looking finished. -->
      {#if (activeTab?.memoryShed ?? 0) > 0}
        <!-- One of the older tabs a restart brings back without its rows. -->
        <p class="empty-title">{m.search_rows_not_kept()}</p>
        <p class="empty-sub">{m.search_rows_not_kept_hint()}</p>
      {:else if activeTab?.interruption}
        <!-- Cut off before it had anything: not a query to reword. -->
        <p class="empty-title">{m.search_interrupted({ reason: activeTab.interruption })}</p>
        {#if !activeTab.related && activeTab.query}
          <p class="empty-sub">{m.search_interrupted_hint()}</p>
        {/if}
      {:else}
        <p class="empty-title">{activeTab?.related ? m.search_no_results_related() : m.search_no_results()}</p>
        <!-- A search that failed is explained by the banner above; advice to
             reword the query would point at the wrong cause. -->
        {#if !activeTab?.error}
          <p class="empty-sub">{activeTab?.related ? m.search_no_results_related_hint() : m.search_no_results_hint()}</p>
        {/if}
      {/if}
      {#if activeTab && !activeTab.related && activeTab.query && ((activeTab.memoryShed ?? 0) > 0 || activeTab.interruption)}
        {@const again = activeTab}
        <button type="button" class="secondary" onclick={() => searchAgain(again)}>{m.search_again_tab()}</button>
      {/if}
      {#if extensionOnlyHintExt}
        <p class="empty-sub">{m.search_extension_keyword_hint({ ext: extensionOnlyHintExt })}</p>
      {/if}
      {#if tabNoticeText}
        <p class="empty-sub">{tabNoticeText}</p>
      {/if}
    </div>
  {:else}
    <div class="results-info">
      <div class="results-info-copy">
        <span>
          {#if activeTab?.isSearching}
            <span class="searching-indicator">{m.search_searching_indicator()}</span>
          {/if}
          {#if filteredResults.length > 0 && resultsHidden > 0}
            {plural(filteredResults.length, {
              one: () => m.search_showing_filtered_one({ total: formatNumber(visibleResults.length), count: formatNumber(filteredResults.length) }),
              oneShowsCount: true,
              other: () => m.search_showing_filtered_other({
                count: formatNumber(filteredResults.length),
                total: formatNumber(visibleResults.length),
              }),
            })}
          {:else if filteredResults.length > 0}
            {plural(filteredResults.length, { one: () => m.search_showing_one({ count: formatNumber(filteredResults.length) }), oneShowsCount: true, other: () => m.search_showing_other({ count: formatNumber(filteredResults.length) }) })}
          {:else if visibleResults.length > 0 && !hasActiveFilters}
            {@const spamHides = hidingSpam && spamHiddenCount + bothHiddenCount > 0}
            {@const ownedHides = hideOwned && ownedHiddenCount + bothHiddenCount > 0}
            {spamHides && ownedHides ? m.search_no_results_filters() : spamHides ? allHiddenSpamLabel : allHiddenOwnedLabel}
          {:else if visibleResults.length > 0}
            {plural(visibleResults.length, {
              one: m.search_zero_of_one,
              other: () => m.search_zero_of_other({ count: formatNumber(visibleResults.length) }),
            })}
          {:else}
            {m.search_zero_results()}
          {/if}
        </span>
        <!-- The all-hidden state above already says it; otherwise the count
             is only in the Advanced panel, which is usually closed. -->
        {#if hidingSpam && spamHiddenCount > 0 && (filteredResults.length > 0 || hasActiveFilters)}
          <span class="results-spam-hidden">
            {plural(spamHiddenCount, {
              one: () => m.search_spam_hidden_inline_one({ count: formatNumber(spamHiddenCount) }),
              oneShowsCount: true,
              other: () => m.search_spam_hidden_inline_other({ count: formatNumber(spamHiddenCount) }),
            })}
            <button type="button" class="ghost results-spam-show" onclick={revealSpamInTab}>{m.search_show_spam()}</button>
          </span>
        {/if}
        {#if activeTab?.earlier}
          <p class="results-extension-hint">{activeTab.earlier === 'shown' ? m.search_earlier_shown() : m.search_earlier_kept()}</p>
        {/if}
        {#if extensionOnlyHintExt}
          <p class="results-extension-hint">{m.search_extension_keyword_hint({ ext: extensionOnlyHintExt })}</p>
        {/if}
        {#if (activeTab?.shed ?? 0) > 0}
          <!-- A tab keeps a bounded number of rows and drops the least
               available first. Without saying so, a broad search looked as
               if it had lost hits. -->
          <p class="results-extension-hint">{m.search_results_shed({ count: formatNumber(activeTab?.shed ?? 0) })}</p>
        {/if}
        {#if (activeTab?.memoryShed ?? 0) > 0}
          <!-- Search again is offered for typed searches only. -->
          <p class="results-extension-hint">{(activeTab?.related ? m.search_results_shed_memory_related : m.search_results_shed_memory)({ count: formatNumber(activeTab?.memoryShed ?? 0) })}</p>
        {/if}
        {#if activeTab?.interruption}
          <p class="results-extension-hint">{m.search_interrupted({ reason: activeTab.interruption })}</p>
        {/if}
        {#if tabNoticeText}
          <p class="results-extension-hint">{tabNoticeText}</p>
        {/if}
      </div>
      <div class="results-info-actions">
        <details class="syntax-help table-help" bind:this={tableHelpEl} ontoggle={keepPanelInView}>
          <summary title={m.search_table_help()} aria-label={m.search_table_help()}>?</summary>
          <div class="syntax-popover" role="note">
            <p>{m.search_double_click_hint()}</p>
          </div>
        </details>
        <details class="column-menu" bind:open={showColumnMenu} bind:this={columnMenuEl} ontoggle={keepPanelInView}>
          <summary class="column-menu-summary" title={m.search_columns_aria()} aria-label={m.search_columns_aria()} aria-haspopup="true">
            <svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true">
              <rect x="2" y="2.5" width="12" height="11" rx="1.5"/>
              <line x1="6.5" y1="2.5" x2="6.5" y2="13.5"/>
              <line x1="10.5" y1="2.5" x2="10.5" y2="13.5"/>
            </svg>
            {m.search_columns_button()}
          </summary>
          <div
            class="column-menu-panel"
            bind:this={columnMenuPanelEl}
            role="group"
            aria-label={m.search_columns_aria()}
            style={columnMenuAt ? `position: fixed; left: ${columnMenuAt.x}px; top: ${columnMenuAt.y}px; right: auto;` : undefined}
          >
            {#each MEDIA_COLUMNS as col}
              <label class="column-menu-item">
                <input type="checkbox" checked={columnVis[col.key]} onchange={() => toggleColumn(col.key)} />
                <span>{col.label}</span>
              </label>
            {/each}
            <button type="button" class="column-menu-item column-menu-reset" onclick={resetColumns}>{m.transfers_reset_columns()}</button>
          </div>
        </details>
        <button
          class="secondary copy-links-btn"
          disabled={copyingLinks !== null || filteredResults.length === 0}
          aria-busy={copyingLinks === 'all'}
          title={m.search_copy_all_links_title()}
          onclick={requestCopyAllLinks}
        >{copyingLinks === 'all' ? m.library_copying() : m.search_copy_all_links()}</button>
        <button class="secondary clear-results-btn" onclick={requestClearResults}>{m.search_clear_results()}</button>
      </div>
    </div>
    <!-- The rows in the DOM are a ~28-row window over `filteredResults`, and the
         spacers standing in for the rest stay `aria-hidden` — their cells are
         empty, so anything that announced them would read out a run of blank
         rows. That left a screen reader being told the table's entire contents
         were the mounted slice: "row 4 of 28" on a search holding nine thousand
         hits, and no way to tell that scrolling would bring more. `aria-rowcount`
         with a per-row `aria-rowindex` is what the spec provides for a grid whose
         DOM holds only part of its rows. Both count the header row, which is why
         the data rows start at 2. -->
    <!-- Focus stays on the table while the arrow keys move the row cursor, and
         `aria-activedescendant` names the cursor row, so a screen reader
         follows it. Only while that row is mounted: the id of one outside the
         window points at nothing. -->
    <table
      class="search-results-table"
      class:columns-sized={fittedWidths !== null}
      role="grid"
      tabindex="0"
      aria-label={m.search_results_grid_aria()}
      aria-multiselectable="true"
      aria-rowcount={filteredResults.length + 1}
      aria-activedescendant={cursorRowId}
      bind:this={resultsTableEl}
      bind:clientWidth={resultsTableWidth}
      onpointerenter={() => (pointerOverResults = true)}
      onpointerleave={() => (pointerOverResults = false)}
    >
      {#if fittedWidths}
        <colgroup>
          <col style="width: {CHECK_COLUMN_PX}px" />
          {#each shownColumns as column (column.key)}
            <col style="width: {fittedWidths[column.key]}px" />
          {/each}
          <col style="width: {ACTION_COLUMN_PX}px" />
        </colgroup>
      {/if}
      <thead oncontextmenu={openColumnMenuFromHeader}>
        <tr aria-rowindex="1">
          <th class="col-check">
            <input
              type="checkbox"
              bind:this={selectAllCheckbox}
              checked={allFilteredChecked}
              disabled={filteredResults.length === 0}
              onchange={toggleCheckAll}
              aria-label={m.search_select_all_results()}
              title={m.search_select_all_results()}
            />
          </th>
          {#each shownColumns as column, index (column.key)}
            {@const sortKey = column.key === 'history' ? null : column.key}
            <th
              class={column.cls}
              class:sortable={sortKey !== null}
              class:resizing={resizingColumn === column.key}
              role="columnheader"
              title={column.hint}
              aria-sort={sortKey === null ? undefined : sortField !== sortKey ? 'none' : sortDir === 'asc' ? 'ascending' : 'descending'}
              tabindex={sortKey === null ? undefined : 0}
              onclick={() => sortKey && toggleSort(sortKey)}
              onkeydown={(e) => sortKey && (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), toggleSort(sortKey))}
            >
              <span class="th-label">{column.label}{sortKey ? sortIndicator(sortKey) : ''}</span>
              {#if index < shownColumns.length - 1}
                <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
                <div
                  class="col-resize-handle"
                  role="separator"
                  tabindex="0"
                  aria-orientation="vertical"
                  aria-valuenow={Math.round(fittedWidths?.[column.key] ?? column.width)}
                  aria-valuemin={column.minWidth}
                  aria-valuemax={Math.max(column.minWidth, Math.round(columnRoom))}
                  onfocus={(e) => {
                    // Not sized by hand yet, the width is the table's own.
                    const width = measuredWidths()?.[column.key];
                    if (width) e.currentTarget.setAttribute('aria-valuenow', String(Math.round(width)));
                  }}
                  aria-label={m.transfers_resize_column({ name: column.label })}
                  onmousedown={(e) => beginColumnResize(e, index)}
                  ondblclick={(e) => fitColumnToContents(e, index)}
                  onclick={(e) => e.stopPropagation()}
                  onkeydown={(e) => onResizeKeydown(e, index)}
                ></div>
              {/if}
            </th>
          {/each}
          <th class="col-action" aria-label={m.search_th_actions_aria()}></th>
        </tr>
      </thead>
      <tbody bind:this={resultsBodyEl}>
        <!-- Scroll space for the rows above and below the window. Empty cells
             with no padding, so each spacer is exactly the height of the rows
             it stands in for and the scrollbar matches the full list. -->
        {#if rowWindowStart > 0}
          <tr class="row-spacer" aria-hidden="true" style="height:{rowWindowStart * rowHeight}px">
            <td colspan={renderedColumnCount}></td>
          </tr>
        {/if}
        {#each windowedResults as result, windowIdx (resultKey(result))}
          {@const idx = rowWindowStart + windowIdx}
          {@const rKey = resultKey(result)}
          {@const dlTransfer = getDownloadTransfer(result)}
          {@const blockingDl = getBlockingDownloadTransfer(result)}
          {@const originChips = originTokens(result.result_origin || '')}
          {@const originText = originLabel(result.result_origin || '')}
          {@const spamExplain = spamExplainFor(result)}
          <tr
            id={resultRowId(rKey)}
            class="result-row {dlRowClass(dlTransfer)}"
            aria-rowindex={idx + 2}
            aria-selected={checkedKeys.has(rKey)}
            class:row-alt={(idx & 1) === 1}
            class:spam-row={result.is_spam}
            class:row-checked={checkedKeys.has(rKey)}
            class:row-cursor={cursorKey === rKey}
            class:in-library-row={isInLibraryOnly(result)}
            class:history-completed-row={!isInLibraryOnly(result) && downloadHistoryMap[result.file.hash] === 'completed'}
            class:history-cancelled-row={!isInLibraryOnly(result) && downloadHistoryMap[result.file.hash] === 'cancelled'}
            oncontextmenu={(e) => { cursorKey = rKey; showContextMenu(e, result); }}
            onmousedown={() => noteRowPress(rKey)}
            onclick={() => (cursorKey = rKey)}
            ondblclick={(e) => {
              if ((e.target as HTMLElement).closest('input, button')) return;
              if (!pressesLandedOn(rKey)) return;
              if (!blockingDl) download(result);
            }}
          >
            <td class="col-check">
              <input
                type="checkbox"
                checked={checkedKeys.has(rKey)}
                onclick={(e) => {
                  e.stopPropagation();
                  // The row's own click is stopped above, and the keyboard
                  // cursor must still land here.
                  cursorKey = rKey;
                  toggleCheck(rKey, idx, e.shiftKey);
                  // The native click has already flipped the DOM. Shift-clicking
                  // a row that is *inside* the range extends the selection
                  // without changing this row's membership, so the reactive
                  // `checked` expression above lands on the value it already
                  // had, Svelte sees no change and writes nothing back — leaving
                  // an unticked box on a row that is still selected, still
                  // highlighted, still counted, and still downloaded by the bulk
                  // actions. Restore it from the state that just settled.
                  e.currentTarget.checked = checkedKeys.has(rKey);
                }}
                aria-label={m.search_select_result({ name: displayName(result) })}
              />
            </td>
            <td class="col-name" title={displayName(result)}>
              <div class="name-cell-wrap">
                <FileTypeIcon kind={resultTypeKey(result)} size={18} />
                <button class="ghost link-btn" onclick={() => showFileDetails(result)}><bdi dir="auto">{displayName(result)}</bdi></button>
                {#if result.other_names?.length}
                  {@const names = otherNames(result)}
                  {#if names.length > 0}
                    <button
                      type="button"
                      class="other-names-btn"
                      class:other-kind={names.some((name) => isOtherKind(result, name))}
                      title={m.search_other_names_title()}
                      aria-label={m.search_other_names_aria({ name: displayName(result), count: formatNumber(names.length) })}
                      aria-expanded={namesOpen?.key === rKey}
                      onclick={(e) => toggleOtherNames(result, e.currentTarget)}
                    >+{formatNumber(names.length)}</button>
                  {/if}
                {/if}
                {#if dlTransfer}
                  <span class="badge sm {dlBadgeClass(dlTransfer)}" title="{dlBadgeLabel(dlTransfer)}: {dlTransfer.file_name}">
                    {dlBadgeLabel(dlTransfer)}
                  </span>
                {/if}
                {#if result.is_spam}
                  <div class="spam-flag-wrap">
                    <button
                      class="spam-flag-btn"
                      type="button"
                      aria-label={m.search_show_spam_reason()}
                      aria-describedby={spamTooltipKey === rKey ? `${resultRowId(rKey)}-spam-tip` : undefined}
                      onclick={(e) => openSpamTooltip(result, e.currentTarget)}
                      onfocus={(e) => openSpamTooltip(result, e.currentTarget)}
                      onmouseenter={(e) => openSpamTooltip(result, e.currentTarget)}
                      onmouseleave={closeSpamTooltip}
                      onblur={closeSpamTooltip}
                    >
                      {m.search_spam_label()}
                    </button>
                    {#if spamTooltipKey === resultKey(result)}
                      <!-- Live: the reasons usually arrive after focus has
                           already read out the "Evaluating" placeholder. -->
                      <div class="spam-tooltip" id="{resultRowId(rKey)}-spam-tip" role="tooltip" aria-live="polite" style={spamTooltipStyle}>
                        {#if spamExplainPending[resultKey(result)]}
                          <div class="spam-tooltip-title">{m.search_spam_evaluating()}</div>
                        {:else if spamExplainErrors[resultKey(result)]}
                          <div class="spam-tooltip-title">{spamExplainErrors[resultKey(result)]}</div>
                        {:else if spamExplain}
                          <div class="spam-tooltip-title">
                            {m.search_spam_score({
                              score: spamExplain.score,
                              threshold: spamExplain.threshold,
                              profile: spamProfileText(spamExplain.profile)
                            })}
                          </div>
                          <ul>
                            {#each spamSignals(spamExplain).slice(0, 4) as reason}
                              <li>{reason}</li>
                            {/each}
                          </ul>
                        {/if}
                      </div>
                    {/if}
                  </div>
                {/if}
              </div>
            </td>
            <td
              class="col-size"
              class:size-variant={result.size_variant}
              title={result.size_variant ? m.search_size_variant_title() : undefined}
            >{formatSize(result.file.size)}</td>
            <td class="col-type">{resultTypeLabel(result) || plausibleExtension(result.file.extension) || '\u2014'}</td>
            <td class="col-origin" title={originText}>
              {#if originChips.length > 0}
                <span class="origin-chips">
                  {#each originChips as chip (chip.token)}
                    <span class="origin-chip {chip.kind}">{chip.label}</span>
                  {/each}
                </span>
              {:else}
                {'\u2014'}
              {/if}
            </td>
            <td class="col-sources" title={sourceCountHint(result)}>
              <span class="source-count" class:high-sources={result.availability >= 10}>
                {formatNumber(result.availability)}
              </span>
            </td>
            {#if columnVis.complete}
              <!-- The share is what the cell has room for at this width; the
                   counts behind it ride along in the tooltip. -->
              {@const cs = completeState(result)}
              {#if cs.kind === 'unknown'}
                <td class="col-complete" title={m.common_unknown()}>?</td>
              {:else if cs.kind === 'yes'}
                <td class="col-complete" title={m.search_complete_single_part()}>{m.common_yes()}</td>
              {:else}
                <td class="col-complete" title={m.search_complete_ratio_title({ complete: formatNumber(cs.complete), sources: formatNumber(cs.sources) })}>{cs.percent}%</td>
              {/if}
            {/if}
            {#if columnVis.first_seen}
              {@const seen = firstSeenOf(result)}
              <td class="col-first-seen" title={seen ? m.search_first_seen_title({ date: formatDateWithYear(seen) }) : undefined}>
                {seen ? formatRelativeTime(seen, firstSeenNow) : '\u2014'}
              </td>
            {/if}
            {#if columnVis.length}
              <td class="col-length">{result.media?.duration ? formatMediaLength(result.media.duration) : '\u2014'}</td>
            {/if}
            {#if columnVis.bitrate}
              <td class="col-bitrate">{result.media?.bitrate ? m.search_bitrate_value({ kbps: formatNumber(result.media.bitrate) }) : '\u2014'}</td>
            {/if}
            {#if columnVis.codec}
              {@const codec = stripDisplayControls(result.media?.codec)}
              <td class="col-codec" title={codec}><bdi dir="auto">{codec || '\u2014'}</bdi></td>
            {/if}
            {#if columnVis.artist}
              {@const artist = stripDisplayControls(result.media?.artist)}
              <td class="col-artist" title={artist}><bdi dir="auto">{artist || '\u2014'}</bdi></td>
            {/if}
            {#if columnVis.album}
              {@const album = stripDisplayControls(result.media?.album)}
              <td class="col-album" title={album}><bdi dir="auto">{album || '\u2014'}</bdi></td>
            {/if}
            {#if columnVis.title}
              {@const title = stripDisplayControls(result.media?.title)}
              <td class="col-title" {title}><bdi dir="auto">{title || '\u2014'}</bdi></td>
            {/if}
            <td class="col-history">
              {#if isInLibraryOnly(result)}
                <span class="badge sm tone-accent" title={m.search_history_in_library_title()}>{m.search_history_in_library()}</span>
              {:else if downloadHistoryMap[result.file.hash] === 'completed'}
                <span class="badge sm tone-success" title={m.search_history_downloaded_title()}>{m.search_history_downloaded()}</span>
              {:else if downloadHistoryMap[result.file.hash] === 'cancelled'}
                <span class="badge sm tone-warning" title={m.search_history_cancelled_title()}>{m.search_history_cancelled()}</span>
              {/if}
            </td>
            <td class="col-action">
              <!-- Visible per-row download trigger so the primary
                   action isn't only discoverable via double-click or
                   the right-click menu. For a file the Library has it
                   shows a tick, and `download()` says so and offers to
                   download it all the same. -->
              {#if isInLibraryOnly(result)}
                <button
                  class="row-dl-btn"
                  type="button"
                  onclick={(e) => { e.stopPropagation(); void download(result); }}
                  title={m.search_action_already_in_library_title()}
                  aria-label={m.search_action_already_in_library_aria({ name: displayName(result) })}
                >
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <polyline points="3,8 7,12 13,4"/>
                  </svg>
                </button>
              {:else if blockingDl}
                <button
                  class="row-dl-btn"
                  type="button"
                  onclick={(e) => { e.stopPropagation(); showInTransfers(blockingDl); }}
                  title={m.search_action_show_in_transfers_title()}
                  aria-label={m.search_action_show_in_transfers_aria({ name: displayName(result) })}
                >
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <circle cx="8" cy="8" r="6.5"/>
                    <line x1="8" y1="4.5" x2="8" y2="9"/>
                    <line x1="8" y1="9" x2="11" y2="11"/>
                  </svg>
                </button>
              {:else}
                <button
                  class="row-dl-btn row-dl-btn-active"
                  type="button"
                  onclick={(e) => { e.stopPropagation(); download(result); }}
                  disabled={downloadPending[rKey]}
                  title={m.search_action_download_title()}
                  aria-label={m.search_action_download_aria({ name: displayName(result) })}
                >
                  {#if downloadPending[rKey]}
                    <span class="spinner xs" aria-hidden="true"></span>
                  {:else}
                    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <line x1="8" y1="2.5" x2="8" y2="11"/>
                      <polyline points="4.5,7.5 8,11 11.5,7.5"/>
                      <line x1="3" y1="13.5" x2="13" y2="13.5"/>
                    </svg>
                  {/if}
                </button>
              {/if}
            </td>
          </tr>
        {/each}
        {#if rowsBelowWindow > 0}
          <tr class="row-spacer" aria-hidden="true" style="height:{rowsBelowWindow * rowHeight}px">
            <td colspan={renderedColumnCount}></td>
          </tr>
        {/if}
      </tbody>
    </table>
    {#if unsortedCount > 0}
      <!-- Takes no room and no clicks: the rows under it stay where they are. -->
      <div class="unsorted-note" aria-hidden="true">
        <span>{m.search_unsorted_rows({ count: formatNumber(unsortedCount) })}</span>
      </div>
    {/if}
    {#if filteredResults.length === 0 && visibleResults.length > 0}
      <div class="empty-state">
        {#if hasActiveFilters}
          <div class="icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="48" height="48" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <path d="M22 3H2l8 9.46V19l4 2v-8.54L22 3z"/>
            </svg>
          </div>
          <p class="empty-title">{m.search_no_results_filters()}</p>
          <button type="button" class="ghost empty-action" onclick={clearFilters}>{m.common_clear_filters()}</button>
          {#if hideOwned && ownedHiddenCount > 0}
            <button type="button" class="ghost empty-action" onclick={() => (hideOwned = false)}>{m.search_show_owned()}</button>
          {/if}
        {:else}
          <div class="icon" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="48" height="48" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
              <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
              <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/>
              <line x1="1" y1="1" x2="23" y2="23"/>
            </svg>
          </div>
          {@const spamHides = hidingSpam && spamHiddenCount + bothHiddenCount > 0}
          {@const ownedHides = hideOwned && ownedHiddenCount + bothHiddenCount > 0}
          <p class="empty-title">
            {spamHides && ownedHides ? m.search_no_results_filters() : spamHides ? allHiddenSpamLabel : allHiddenOwnedLabel}
          </p>
          {#if spamHides}
            <button type="button" class="ghost empty-action" onclick={revealSpamInTab}>{m.search_show_spam()}</button>
          {/if}
          {#if hideOwned && ownedHiddenCount > 0}
            <button type="button" class="ghost empty-action" onclick={() => (hideOwned = false)}>{m.search_show_owned()}</button>
          {/if}
        {/if}
      </div>
    {/if}

    {#if namesOpen && namesOpenResult}
      {@const result = namesOpenResult}
      <div
        class="names-popover"
        role="group"
        aria-label={m.search_other_names_title()}
        style={namesOpen.style}
        bind:this={namesPopoverEl}
      >
        {@render otherNamesList(result)}
      </div>
    {/if}
    {#if contextMenu}
      <button
        type="button"
        class="ctx-backdrop"
        aria-label={m.search_close_context_menu()}
        onclick={closeContextMenu}
        oncontextmenu={(e) => { e.preventDefault(); closeContextMenu(); }}
      ></button>
      <div
        class="ctx-menu"
        role="menu"
        tabindex="-1"
        bind:this={ctxMenuEl}
        onkeydown={(e) => menuKeydown(e, e.currentTarget)}
        use:ctxMenuPosition={{ x: contextMenu.x, y: contextMenu.y }}
      >
        <div class="ctx-header" role="presentation">
          <bdi dir="auto">{displayName(contextMenu.result)}</bdi>
        </div>
        <button
          class="ctx-item"
          role="menuitem"
          disabled={!!getBlockingDownloadTransfer(contextMenu.result)}
          title={isInLibraryOnly(contextMenu.result)
            ? m.search_action_already_in_library_title()
            : getBlockingDownloadTransfer(contextMenu.result) ? m.search_action_already_downloading_title() : undefined}
          onclick={() => { if (contextMenu) download(contextMenu.result); closeContextMenu(); }}
        >{m.search_ctx_download()}</button>
        {#if getBlockingDownloadTransfer(contextMenu.result)}
          <button
            class="ctx-item"
            role="menuitem"
            onclick={() => {
              const t = contextMenu && getBlockingDownloadTransfer(contextMenu.result);
              closeContextMenu();
              if (t) showInTransfers(t);
            }}
          >{m.search_show_in_transfers()}</button>
        {/if}
        {#if checkedCount > 1}
          <button class="ctx-item" role="menuitem" onclick={() => { downloadChecked(); closeContextMenu(); }}>{m.search_ctx_download_selected({ count: formatNumber(checkedCount) })}</button>
        {/if}
        {#if !ctxCategoryToChecked && getBlockingDownloadTransfer(contextMenu.result)}
          <button class="ctx-item" role="menuitem" disabled>{m.search_ctx_download_to_category()}</button>
        {:else}
          <div
            class="ctx-item ctx-sub"
            class:ctx-sub-open={ctxCategorySub}
            role="menuitem"
            tabindex="0"
            aria-haspopup="menu"
            aria-expanded={ctxCategorySub}
            onmouseenter={() => ctxSubs.enter('category')}
            onmouseleave={ctxSubs.leave}
            onclick={(e) => ctxSubs.click(e, 'category')}
            onkeydown={(e) => {
              if (e.target !== e.currentTarget) return;
              if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowRight') {
                e.preventDefault();
                ctxSubs.open('category');
              }
            }}
          >
            {ctxCategoryToChecked
              ? m.search_ctx_download_selected_to_category({ count: formatNumber(checkedCount) })
              : m.search_ctx_download_to_category()}
            {#if ctxCategorySub}
              <div class="ctx-submenu" role="menu" use:ctxSubmenuPlacement>
                {#each downloadCategories as category (category)}
                  <button
                    class="ctx-item"
                    role="menuitem"
                    onclick={() => { if (contextMenu) downloadToCategory(contextMenu.result, category); }}
                  ><bdi dir="auto">{downloadCategoryLabel(category)}</bdi></button>
                {/each}
              </div>
            {/if}
          </div>
        {/if}
        <div class="ctx-sep" role="separator"></div>
        <button class="ctx-item" role="menuitem" disabled={!contextMenu.result.file.hash?.trim()} onclick={() => { if (contextMenu) void copyResultLink(contextMenu.result); closeContextMenu(); }}>{m.search_ctx_copy_link()}</button>
        {#if checkedCount > 1}
          <button class="ctx-item" role="menuitem" onclick={() => { copyCheckedLinks(); closeContextMenu(); }}>{m.search_ctx_copy_selected_links({ count: formatNumber(checkedCount) })}</button>
        {/if}
        <!--
          Greyed out exactly where eMule greys it out — see
          `relatedSearchReady`. A related search only ever asks the connected
          eD2k server (see `RELATED_SEARCH_METHOD`), so off a server that can
          answer the co-share question there is nobody to ask.
        -->
        <button
          class="ctx-item"
          role="menuitem"
          disabled={!relatedSearchReady}
          onclick={() => { if (contextMenu) void findRelated(contextMenu.result); }}
          title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
        >{m.search_ctx_find_related()}</button>
        {#if checkedCount > 1}
          <button
            class="ctx-item"
            role="menuitem"
            disabled={!relatedSearchReady}
            onclick={() => void findRelatedChecked()}
            title={relatedSearchReady ? m.search_ctx_find_related_title() : m.search_ctx_find_related_unavailable()}
          >{m.search_ctx_find_related_selected({ count: formatNumber(checkedCount) })}</button>
        {/if}
        <!-- eMule's right-click → Web services. Shown even when nothing is
             configured, so the feature is discoverable from a result rather
             than only from Settings. -->
        <div
          class="ctx-item ctx-sub"
          class:ctx-sub-open={ctxWebSub}
          role="menuitem"
          tabindex="0"
          aria-haspopup="menu"
          aria-expanded={ctxWebSub}
          onmouseenter={() => ctxSubs.enter('web')}
          onmouseleave={ctxSubs.leave}
          onclick={(e) => ctxSubs.click(e, 'web')}
          onkeydown={(e) => {
            if (e.target !== e.currentTarget) return;
            if (e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowRight') {
              e.preventDefault();
              ctxSubs.open('web');
            }
          }}
        >
          {m.webservices_ctx_menu()}
          {#if ctxWebSub}
            {@const hash = contextMenu.result.file.hash ?? ''}
            <div class="ctx-submenu" role="menu" use:ctxSubmenuPlacement>
              {#each webServices as service, index (service.url)}
                {@const usable = serviceAvailableFor(service.url, hash)}
                <button
                  class="ctx-item"
                  role="menuitem"
                  disabled={!usable}
                  title={usable ? service.url : m.webservices_ctx_no_hash()}
                  onclick={() => { if (contextMenu) void openWebServiceFor(contextMenu.result, index); }}
                ><bdi dir="auto">{service.name}</bdi></button>
              {/each}
              {#if webServices.length === 0}
                <button class="ctx-item ctx-disabled" role="menuitem" disabled>{m.webservices_ctx_none()}</button>
              {/if}
            </div>
          {/if}
        </div>
        <button class="ctx-item" role="menuitem" onclick={() => { if (contextMenu) showFileDetails(contextMenu.result); closeContextMenu(); }}>{m.search_ctx_details()}</button>
        <div class="ctx-sep" role="separator"></div>
        <!-- Greyed out with the reason as the tooltip rather than left to
             fail with a toast; see `spamMarkBlockedReason`. -->
        <!-- One or the other, by the row's verdict, as eMule's toggle does. -->
        {#if contextMenu.result.is_spam}
          <button
            class="ctx-item"
            role="menuitem"
            disabled={!!spamMarkBlockedReason(contextMenu.result)}
            title={spamMarkBlockedReason(contextMenu.result)}
            onclick={() => { if (contextMenu) handleMarkNotSpam(contextMenu.result); }}
          >{m.search_mark_not_spam()}</button>
        {:else}
          <button
            class="ctx-item"
            role="menuitem"
            disabled={!!spamMarkBlockedReason(contextMenu.result)}
            title={spamMarkBlockedReason(contextMenu.result)}
            onclick={() => { if (contextMenu) handleMarkSpam(contextMenu.result); }}
          >{m.search_mark_spam()}</button>
        {/if}
        {#if checkedCount > 1}
          <button
            class="ctx-item"
            role="menuitem"
            disabled={bulkSpamPending}
            onclick={() => void markCheckedSpam()}
          >{m.search_ctx_mark_selected_spam({ count: formatNumber(checkedCount) })}</button>
        {/if}
        {#if downloadHistoryMap[contextMenu.result.file.hash]}
          <div class="ctx-sep" role="separator"></div>
          <button
            class="ctx-item ctx-danger"
            role="menuitem"
            onclick={() => { if (contextMenu) handleRemoveFromHistory(contextMenu.result); }}
            title={m.search_remove_from_history_title({ status: historyStatusLabel(downloadHistoryMap[contextMenu.result.file.hash]) })}
          >
            {m.search_remove_from_history({ status: historyStatusLabel(downloadHistoryMap[contextMenu.result.file.hash]) })}
          </button>
        {/if}
      </div>
    {/if}
    {#if selectedResult}
      <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
      <div
        class="modal-overlay"
        bind:this={detailsOverlayEl}
        role="dialog"
        aria-modal="true"
        aria-labelledby="file-details-title"
        tabindex="-1"
        onmousedown={(e) => (detailsPressOnBackdrop = e.target === e.currentTarget)}
        onclick={(e) => {
          // A click that began and ended on the backdrop. Not a drag that
          // selected text in the dialog and let go outside it, nor the second
          // click of a double-click on the name that opened the dialog.
          if (e.target === e.currentTarget && detailsPressOnBackdrop && e.detail <= 1) closeFileDetails();
        }}
        onkeydown={handleDetailsKeydown}
        transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
      >
        <div
          class="modal-content file-details-modal"
          bind:this={detailsModalEl}
          transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
        >
        <div class="modal-header dlg-header">
          <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="file" size={18} /></span>
          <div class="dlg-heading">
            <span id="file-details-title" class="dlg-title">{m.search_file_details()}</span>
            <span class="dlg-subtitle">
              <span>{formatSize(selectedResult.file.size)}</span>
              {#if selectedSpam?.is_spam}
                <span class="dlg-chip danger">{m.search_spam_flagged({ profile: spamProfileText(selectedSpam.profile) })}</span>
              {/if}
            </span>
          </div>
          <button type="button" class="icon-close" bind:this={detailsCloseBtn} title={m.search_close_details_aria()} aria-label={m.search_close_details_aria()} onclick={closeFileDetails}>
            <IconX size={15} />
          </button>
        </div>
        <div class="modal-body">
          <!-- The filename is what the dialog is about, so it leads rather than
               sitting in the grid as one row among ten. -->
          <div class="detail-hero">
            <span class="sr-only">{m.search_detail_name()}</span>
            <bdi class="detail-hero-name" dir="auto">{displayName(selectedResult)}</bdi>
            <!-- Cleanup is lossy by design — it drops advertising and tidies
                 separators — so the name it produces is a label. Shown only when
                 the two actually differ, which keeps it off most files, and this
                 is the name the file downloads and reshares under. -->
            {#if selectedOriginalName && selectedOriginalName !== displayName(selectedResult)}
              <span class="detail-hero-original">
                {m.search_detail_original_name()}
                <bdi dir="auto">{selectedOriginalName}</bdi>
              </span>
            {/if}
            {#if otherNames(selectedResult).length > 0}
              <div class="detail-other-names">{@render otherNamesList(selectedResult)}</div>
            {/if}
          </div>

          <dl class="detail-grid">
            <dt>{m.search_detail_size()}</dt>
            <dd>{formatSize(selectedResult.file.size)}</dd>
            <dt>{m.search_detail_hash()}</dt>
            <dd class="detail-hash">
              <code>{selectedResult.file.hash}</code>
              {#if selectedResult.file.hash}
                <span class="detail-copy">
                  <button type="button" onclick={() => selectedResult && void copyHash(selectedResult.file.hash)}>{m.library_meta_copy_hash()}</button>
                  <button type="button" onclick={() => selectedResult && void copyResultLink(selectedResult)}>{m.search_ctx_copy_link()}</button>
                </span>
              {/if}
            </dd>
            <dt>{m.search_detail_sources()}</dt>
                <dd>{formatNumber(selectedResult.availability)}</dd>
            {#if selectedResult.result_origin}
              <dt>{m.search_hit_origin()}</dt>
              <dd>{originLabel(selectedResult.result_origin)}</dd>
            {/if}
          </dl>

          {#if selectedResult.media}
            <dl class="detail-grid">
              {#if selectedResult.media.duration}
                <dt>{m.search_detail_duration()}</dt>
                <dd>{formatMediaLength(selectedResult.media.duration)}</dd>
              {/if}
              {#if selectedResult.media.bitrate}
                <dt>{m.search_detail_bitrate()}</dt>
                <dd>{m.search_bitrate_value({ kbps: formatNumber(selectedResult.media.bitrate) })}</dd>
              {/if}
              {#if selectedResult.media.codec}
                <dt>{m.search_detail_codec()}</dt>
                <dd><bdi dir="auto">{stripDisplayControls(selectedResult.media.codec)}</bdi></dd>
              {/if}
              {#if selectedResult.media.artist}
                <dt>{m.search_detail_artist()}</dt>
                <dd><bdi dir="auto">{stripDisplayControls(selectedResult.media.artist)}</bdi></dd>
              {/if}
              {#if selectedResult.media.album}
                <dt>{m.search_detail_album()}</dt>
                <dd><bdi dir="auto">{stripDisplayControls(selectedResult.media.album)}</bdi></dd>
              {/if}
              {#if selectedResult.media.title}
                <dt>{m.search_detail_title()}</dt>
                <dd><bdi dir="auto">{stripDisplayControls(selectedResult.media.title)}</bdi></dd>
              {/if}
            </dl>
          {/if}
          <div class="detail-section">
            <div class="detail-row">
              <strong>{m.search_detail_spam_score()}</strong>
              {#if spamExplainLoading}
                {m.search_evaluating()}
              {:else if selectedSpam}
                {m.search_spam_score_value({ score: selectedSpam.score, threshold: selectedSpam.threshold })}
                {#if selectedSpam.is_spam}
                  <span class="spam-chip">{m.search_spam_flagged({ profile: spamProfileText(selectedSpam.profile) })}</span>
                {:else}
                  <span class="ham-chip">{m.search_spam_not_flagged({ profile: spamProfileText(selectedSpam.profile) })}</span>
                {/if}
              {:else}
                {selectedResult.spam_rating}
              {/if}
            </div>
            {#if spamExplainError}
              <div class="detail-row"><span class="error-msg">{spamExplainError}</span></div>
            {:else if selectedSpam}
              <div class="detail-row">
                <strong>{m.search_spam_signals()}</strong>
                <ul class="spam-reasons">
                  {#each spamSignals(selectedSpam) as reason}
                    <li>{reason}</li>
                  {/each}
                </ul>
              </div>
            {/if}
          </div>
          {#if selectedDlTransfer}
            <div class="detail-section">
              <DialogCardTitle icon="download" tag="h4">{m.search_download_status()}</DialogCardTitle>
              <dl class="detail-grid">
                <dt>{m.search_status_label()}</dt>
                <dd><span class="badge {dlBadgeClass(selectedDlTransfer)}">{dlBadgeLabel(selectedDlTransfer)}</span></dd>
                {#if selectedDlTransfer.status === 'active' || selectedDlTransfer.progress > 0}
                  <dt>{m.search_progress_label()}</dt>
                  <!--
                    Paired with the total and the percentage, so this is the
                    on-disk figure. `transferred` counts re-fetched bytes and
                    would read as more than the file size at 100%.
                  -->
                  <dd>{m.search_progress_value({ percent: formatDecimal(selectedDlTransfer.progress, 1), transferred: formatSize(selectedDlTransfer.completed_size ?? selectedDlTransfer.transferred), total: formatSize(selectedDlTransfer.total_size) })}</dd>
                {/if}
                {#if selectedDlTransfer.status === 'active' || selectedDlTransfer.speed > 0}
                  <dt>{m.search_speed_label()}</dt>
                  <dd>{selectedDlTransfer.speed > 0 ? formatLiveSpeed(selectedDlTransfer.speed) : '—'}</dd>
                {/if}
                {#if selectedDlTransfer.sources > 0}
                  <dt>{m.search_sources_label()}</dt>
                  <dd>{m.search_sources_value({ active: formatNumber(selectedDlTransfer.active_sources || 0), total: formatNumber(selectedDlTransfer.sources) })}</dd>
                {/if}
                {#if selectedDlTransfer.failure_reason || selectedDlTransfer.failure_code}
                  <dt>{m.search_error_label()}</dt>
                  <dd><span class="error-msg">{transferFailureReasonText(selectedDlTransfer.failure_reason, selectedDlTransfer.failure_code)}</span></dd>
                {/if}
              </dl>
            </div>
          {/if}

          <DialogCardTitle icon="chat" tag="h4">{m.search_notes_comments()}</DialogCardTitle>
          {#if loadingNotes}
            <p class="hint">{m.search_loading_notes()}</p>
          {:else if notesError}
            <p class="error-msg">{notesError}</p>
          {:else if notes.length === 0}
            <p class="hint">{m.search_no_notes()}</p>
          {:else}
            <div class="notes-list">
              {#each notes as note (note)}
                <div class="note-item">
                  <span class="note-peer"><bdi dir="auto">{note.peer_name || m.search_note_anonymous()}</bdi></span>
                  {#if note.rating}
                    {@const r = Math.round(Math.max(0, Math.min(5, note.rating ?? 0)))}
                    <span class="note-rating" class:fake={r === 1}><span aria-hidden="true">{'★'.repeat(r)}{'☆'.repeat(5 - r)}</span> {ratingName(r)}</span>
                  {/if}
                  {#if note.comment}
                    <span class="note-comment"><bdi dir="auto">{note.comment}</bdi></span>
                  {/if}
                </div>
              {/each}
            </div>
          {/if}
          
          <div class="publish-note">
            <DialogCardTitle icon="note" tag="h4">{m.search_add_note()}</DialogCardTitle>
            <div class="note-form">
              <label for="note-rating">{m.search_rating_label()}</label>
              <select id="note-rating" bind:value={noteRating}>
                <option value={0}>{m.search_rating_none()}</option>
                {#each [1, 2, 3, 4, 5] as n (n)}
                  <option value={n}>{m.search_rating_option({ count: formatNumber(n) })} · {ratingName(n)}</option>
                {/each}
              </select>
              <label for="note-comment">{m.search_comment_label()}</label>
              <span class="note-comment-field">
                <input id="note-comment" type="text" maxlength="128" bind:value={noteComment} placeholder={m.search_comment_placeholder()} />
                <span class="dlg-count" aria-hidden="true">{noteComment.length}/128</span>
              </span>
              <p class="note-public">
                {m.search_note_public_hint()}
                <button type="button" class="note-list-btn" onclick={() => (ownNotesOpen = true)}>{m.search_own_notes_open()}</button>
              </p>
              <button onclick={handlePublishNote} disabled={publishingNote || !selectedResult.file.hash}>{publishingNote ? m.search_publishing() : m.search_publish_note()}</button>
              {#if ownNotePublished}
                <button type="button" class="ghost" onclick={handleRemoveNote} disabled={removingNote || publishingNote}>{m.search_remove_note()}</button>
              {/if}
              {#if publishMessage}
                <span class={publishSuccess ? 'success-msg' : 'error-msg'}>{publishMessage}</span>
              {/if}
            </div>
          </div>
        </div>
        <div class="modal-footer">
          <button type="button" class="ghost" onclick={closeFileDetails}>{m.common_close()}</button>
          {#if getBlockingDownloadTransfer(selectedResult)}
            <button
              type="button"
              class="ghost"
              onclick={() => {
                const t = selectedResult && getBlockingDownloadTransfer(selectedResult);
                closeFileDetails();
                if (t) showInTransfers(t);
              }}
            >{m.search_show_in_transfers()}</button>
          {/if}
          <button
            type="button"
            disabled={!!getBlockingDownloadTransfer(selectedResult) || !!downloadPending[resultKey(selectedResult)]}
            title={isInLibraryOnly(selectedResult)
              ? m.search_action_already_in_library_title()
              : getBlockingDownloadTransfer(selectedResult) ? m.search_action_already_downloading_title() : undefined}
            onclick={() => { if (selectedResult) void download(selectedResult); }}
          >{m.search_ctx_download()}</button>
        </div>
        </div>
      </div>
    {/if}
  {/if}
</div>
{#if checkedCount > 0}
  <!-- Under the list, not above it: opening there, it pushed every row down
       under a pointer about to tick the next one. -->
  <div class="bulk-actions" bind:offsetHeight={bulkBarHeight} role="toolbar" aria-label={m.search_bulk_actions_aria()} in:slide={{ duration: prefersReducedMotion.current ? 0 : 160 }}>
    <span class="bulk-count">{plural(checkedCount, { one: () => m.search_bulk_selected_one({ count: formatNumber(checkedCount) }), oneShowsCount: true, other: () => m.search_bulk_selected_other({ count: formatNumber(checkedCount) }) })}<span class="bulk-size"> · {formatSize(checkedTotalSize)}</span></span>
    <button class="bulk-download-btn" onclick={() => void downloadChecked().finally(() => refocusIfLost(() => resultsTableEl))} disabled={bulkDownloadPending}>
      {bulkDownloadPending ? m.search_downloading_ellipsis() : plural(checkedCount, { one: () => m.search_bulk_download_one({ count: formatNumber(checkedCount) }), oneShowsCount: true, other: () => m.search_bulk_download_other({ count: formatNumber(checkedCount) }) })}
    </button>
    <button class="secondary bulk-copy-btn" onclick={copyCheckedLinks} disabled={copyingLinks !== null} aria-busy={copyingLinks === 'checked'} title={m.search_bulk_copy_links_title()}>
      {copyingLinks === 'checked' ? m.library_copying() : plural(checkedCount, { one: m.search_bulk_copy_link_one, other: () => m.search_bulk_copy_links_other({ count: formatNumber(checkedCount) }) })}
    </button>
    <button class="secondary bulk-spam-btn" onclick={() => void markCheckedSpam().finally(() => refocusIfLost(() => resultsTableEl))} disabled={bulkSpamPending} aria-busy={bulkSpamPending}>{m.search_mark_spam()}</button>
    <button class="secondary bulk-clear-btn" onclick={dropSelection} title={m.search_clear_selection_title()}>{m.search_clear_selection()}</button>
    {#if bulkDownloadMessage}
      <span class={bulkDownloadHasFailures ? 'error-msg' : 'success-msg'}>{bulkDownloadMessage}</span>
    {/if}
  </div>
{/if}
</div>

<SpamDataDialog bind:open={spamDataOpen} />
<OwnNotesDialog bind:open={ownNotesOpen} onremoved={(hash) => refreshOwnNote(hash)} />

<ConfirmDialog
  bind:open={confirmOpen}
  title={confirmTitle}
  message={confirmMessage}
  confirmLabel={confirmKind === 'close-tab'
    ? m.search_confirm_close_tab_btn()
    : confirmKind === 'close-all-tabs'
    ? m.search_close_all_tabs()
    : confirmKind === 'copy-all-links'
      ? m.search_copy_all_confirm_btn()
      : confirmKind === 'download-size'
        ? m.transfers_download_anyway()
        : m.search_confirm_clear_btn()}
  cancelLabel={confirmKind === 'copy-all-links' || confirmKind === 'download-size' ? m.common_cancel() : m.search_confirm_keep()}
  danger={confirmKind !== 'copy-all-links' && confirmKind !== 'download-size'}
  focusCancel={confirmKind === 'download-size'}
  onconfirm={handleConfirm}
  oncancel={handleConfirmCancel}
/>

<ConfirmDialog
  bind:open={networkAlertOpen}
  alert
  title={m.search_no_network_title()}
  message={searchNetworkAlertMessage(networkAlertMethod)}
  confirmLabel={m.common_ok()}
/>

<style>
  .note-rating.fake { color: var(--danger); }

  .note-public {
    flex: 1 1 100%;
    margin: 0;
    font-size: var(--font-size-xs);
    line-height: 1.45;
    color: var(--text-muted);
  }

  .note-list-btn {
    padding: 0;
    border: none;
    background: none;
    color: var(--accent);
    font-size: inherit;
    cursor: pointer;
  }

  .note-list-btn:hover {
    text-decoration: underline;
  }

  /* The page scrolls as a whole once its bars leave the results too little
     room: the list used to shrink to nothing instead. */
  .search-page {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden auto;
  }

  .search-page > * {
    flex-shrink: 0;
  }

  .search-page > .results-scroll {
    min-height: 220px;
  }

  .unsorted-note {
    position: sticky;
    bottom: 8px;
    left: 0;
    z-index: 3;
    height: 0;
    display: flex;
    justify-content: center;
    align-items: flex-end;
    pointer-events: none;
  }

  .unsorted-note span {
    max-width: calc(100% - 16px);
    padding: 4px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    text-align: center;
    background: var(--bg-secondary);
    box-shadow: var(--shadow-md);
    color: var(--text-secondary);
    font-size: var(--font-size-xs);
  }

  .search-area {
    display: flex;
    gap: 12px;
    padding: 14px 20px 12px;
    align-items: stretch;
    background: var(--bg-secondary);
    flex-wrap: wrap;
    border-bottom: 1px solid var(--border);
  }

  .staged-ext-chip {
    display: inline-flex;
    align-items: center;
    align-self: center;
    gap: 4px;
    padding: 3px 4px 3px 10px;
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    background: var(--accent-fill);
    color: var(--text-accent);
    font-size: var(--font-size-sm);
    white-space: nowrap;
  }

  .staged-ext-remove {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    padding: 0;
    border: none;
    border-radius: 50%;
    background: transparent;
    color: inherit;
    cursor: pointer;
  }

  .staged-ext-remove:hover {
    background: var(--bg-hover);
  }

  .search-area :global(.search-bar-wrap) {
    flex: 1 1 420px;
    min-width: 260px;
  }

  .type-select {
    padding: 7px 28px 7px 10px;
    font-size: var(--font-size-sm);
    font-weight: 600;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-md);
    background-color: var(--bg-surface);
    color: var(--text-secondary);
    flex-shrink: 0;
    cursor: pointer;
  }

  .type-select:focus {
    border-color: var(--accent);
    outline: none;
  }

  .search-type-field {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .search-type-field .type-select {
    align-self: stretch;
  }

  .search-type-label {
    font-size: var(--font-size-sm);
    color: var(--text-muted);
    white-space: nowrap;
  }

  .search-tabs {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    padding: 8px 20px 10px;
    align-items: center;
    border-bottom: 1px solid var(--border);
    /* Two rows of tabs and the edge of a third, which says there are more. */
    max-height: 108px;
    overflow: hidden auto;
    background: linear-gradient(to bottom, color-mix(in srgb, var(--bg-secondary) 88%, transparent), transparent);
  }

  .search-tab {
    display: flex;
    align-items: stretch;
    max-width: min(240px, 100%);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    background: var(--bg-surface);
    overflow: hidden;
    flex-shrink: 0;
    box-shadow: var(--raised-shadow);
    transition: transform var(--transition-fast) ease, box-shadow var(--transition-normal) ease, border-color var(--transition-normal) ease, background-color var(--transition-normal) ease;
  }

  .search-tab:hover {
    transform: translateY(-1px);
    border-color: var(--border-light);
    box-shadow: var(--shadow-md);
    background: var(--bg-secondary);
  }

  .search-tab.active {
    border-color: var(--accent);
    background: var(--bg-secondary);
    box-shadow: 0 0 0 1px color-mix(in srgb, var(--accent) 30%, transparent), var(--shadow-md);
  }

  .search-tab-select {
    display: flex;
    align-items: center;
    gap: 6px;
    flex: 1;
    min-width: 0;
    padding: 7px 6px 7px 11px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--font-size-md);
    font-weight: 500;
    cursor: pointer;
    text-align: left;
  }

  .search-tab-select:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
    border-radius: 0;
  }

  .search-tab-select:hover {
    background: var(--bg-hover);
  }

  .search-tab.active .search-tab-select {
    font-weight: 600;
  }

  .search-tab-label {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .search-tab-meta {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    background: color-mix(in srgb, var(--bg-hover) 78%, var(--bg-secondary));
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    padding: 1px 7px;
    line-height: 1.3;
    flex-shrink: 0;
  }

  .search-tab.active .search-tab-meta {
    color: var(--text-accent);
    border-color: color-mix(in srgb, var(--accent) 45%, var(--border));
    background: var(--accent-fill);
  }

  .search-tab-actions {
    display: flex;
    align-items: center;
    gap: 2px;
    padding: 4px 5px 4px 4px;
    border-left: 1px solid var(--border);
    flex-shrink: 0;
    background: color-mix(in srgb, var(--bg-tertiary) 35%, transparent);
  }

  .search-tab.active .search-tab-actions {
    background: var(--accent-fill);
  }

  .search-tab-action {
    width: 24px;
    height: 24px;
    padding: 0;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    transition:
      color var(--transition-fast) ease,
      background-color var(--transition-fast) ease,
      transform var(--transition-fast) ease;
  }

  .search-tab-action:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  .search-tab-action:active {
    transform: scale(0.94);
  }

  .search-tab-stop {
    color: var(--danger);
    background: color-mix(in srgb, var(--danger) 12%, transparent);
  }

  .search-tab-stop:hover,
  .search-tab-stop:focus-visible {
    color: var(--on-danger);
    background: var(--danger);
    outline-color: var(--danger);
  }

  .search-tab-close:hover,
  .search-tab-close:focus-visible {
    color: var(--on-danger);
    background: var(--danger);
    outline-color: var(--danger);
  }

  .search-tabs-close-all {
    flex-shrink: 0;
    padding: 5px 10px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--font-size-sm);
    cursor: pointer;
    transition: color var(--transition-fast) ease, background-color var(--transition-fast) ease;
  }

  .search-tabs-close-all:hover {
    background: var(--bg-hover);
    color: var(--danger);
  }

  .search-tabs-close-all:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  .search-tab-again:hover,
  .search-tab-again:focus-visible {
    color: var(--text-primary);
    background: color-mix(in srgb, var(--accent) 22%, transparent);
  }

  @media (max-width: 760px) {
    .search-tabs {
      gap: 6px;
      padding: 8px 12px 10px;
    }

    .search-tab {
      max-width: min(200px, 100%);
    }
  }

  .filter-bar {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 20px 14px;
    border-bottom: 1px solid var(--border);
    background: linear-gradient(to bottom, var(--bg-secondary), color-mix(in srgb, var(--bg-secondary) 70%, var(--bg-primary)));
  }

  .filter-primary-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px 12px;
    align-items: flex-end;
  }

  .filter-advanced-row {
    display: flex;
    flex-wrap: wrap;
    gap: 10px 12px;
    align-items: flex-end;
    border-top: 1px dashed var(--border);
    padding-top: 10px;
  }

  .filter-text-group {
    position: relative;
    min-width: 260px;
    max-width: 620px;
    flex: 1 1 360px;
  }

  .filter-text-wrap {
    display: flex;
    align-items: center;
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    overflow: hidden;
    background: var(--bg-surface);
    transition: border-color var(--transition-normal);
    min-height: 34px;
  }

  .filter-text-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo);
  }

  .column-select {
    background-color: var(--bg-input);
    font-size: var(--font-size-sm);
    padding: 6px 28px 6px 8px;
    min-width: 110px;
    color: var(--text-secondary);
  }

  .filter-text-input {
    flex: 1;
    border: none;
    outline: none;
    box-shadow: none;
    font-size: var(--font-size-md);
    padding: 5px 8px;
    background: transparent;
    color: var(--text-primary);
    min-width: 0;
  }

  .filter-text-input::placeholder {
    color: var(--text-muted);
  }

  .filter-text-clear {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    padding: 0;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: none;
    color: var(--text-secondary);
    cursor: pointer;
    line-height: 1;
    flex-shrink: 0;
  }

  .filter-text-clear:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .filter-group {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .filter-group label {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.4px;
  }

  .filter-group select,
  .filter-group input {
    font-size: var(--font-size-md);
    padding: 6px 8px;
    min-width: 0;
  }

  .filter-group select {
    min-width: 100px;
    padding-right: 28px;
  }

  .size-input {
    display: flex;
    gap: 4px;
  }

  .size-input input {
    width: 72px;
  }

  .size-input select {
    min-width: 72px;
  }

  .ext-input {
    width: 80px;
  }

  .sources-input {
    width: 64px;
  }

  .clear-filters {
    font-size: var(--font-size-sm);
    padding: 6px 12px;
  }

  .advanced-toggle {
    font-size: var(--font-size-sm);
    padding: 6px 12px;
  }

  .spam-controls {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-inline-start: auto;
  }

  .spam-data-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--font-size-sm);
    padding: 6px 12px;
  }

  .filter-help {
    position: absolute;
    top: calc(100% + 4px);
    inset-inline-start: 0;
    z-index: 20;
    max-width: 100%;
    margin: 0;
    padding: 5px 9px;
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    box-shadow: var(--shadow-md);
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    pointer-events: none;
  }

  .filter-error {
    margin: 6px 0 0;
    font-size: var(--font-size-xs);
    color: var(--danger);
  }

  .filter-help code {
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs);
    background: var(--bg-hover);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 0 4px;
  }

  .syntax-help {
    position: relative;
    flex-shrink: 0;
    align-self: stretch;
  }

  .syntax-help summary {
    list-style: none;
    width: 32px;
    height: 100%;
    min-height: 32px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: var(--font-size-base);
    font-weight: 700;
    color: var(--text-primary);
    border: 1px solid var(--btn-border);
    border-radius: var(--radius-md);
    background: var(--btn-bg);
    box-shadow: var(--btn-shadow);
    cursor: pointer;
  }

  .syntax-help summary::-webkit-details-marker {
    display: none;
  }

  .syntax-help summary:hover,
  .syntax-help[open] summary {
    color: var(--text-primary);
    border-color: var(--accent);
  }

  .syntax-help summary:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }

  .syntax-popover {
    position: absolute;
    top: calc(100% + 6px);
    right: 0;
    z-index: 20;
    width: min(420px, calc(100vw - 48px));
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-lg);
    animation: ctx-menu-in 0.12s ease-out;
  }

  .search-syntax-ed2k {
    margin: 0;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .search-syntax-ember {
    margin: 0;
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 7px 10px;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-secondary);
    background: color-mix(in srgb, var(--ember-color) 8%, var(--bg-surface));
    border: 1px solid color-mix(in srgb, var(--ember-color) 22%, var(--border));
    border-radius: var(--radius-md);
  }

  .search-syntax-ember-tag {
    flex-shrink: 0;
    margin-top: 1px;
    font-size: var(--font-size-2xs);
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--ember-color);
    padding: 1px 7px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--ember-color) 14%, transparent);
  }

  .results-info {
    /* Stays put while a narrow window scrolls the table sideways. */
    position: sticky;
    left: 0;
    /* Over the table's header, which its menus open across. */
    z-index: 4;
    padding: 10px 20px;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    border-bottom: 1px solid var(--border);
    background: var(--bg-secondary);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }

  .results-info-copy {
    flex: 1;
    min-width: 0;
  }

  .results-extension-hint {
    margin: 6px 0 0;
    line-height: 1.4;
  }

  .results-spam-hidden {
    margin-left: 10px;
    color: var(--text-muted);
  }

  .results-spam-show {
    margin-left: 4px;
    padding: 1px 8px;
    font-size: var(--font-size-sm);
  }

  .clear-results-btn {
    font-size: var(--font-size-sm);
    padding: 4px 10px;
  }

  .results-info-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }

  .table-help {
    align-self: auto;
  }

  .table-help summary {
    width: 28px;
    height: auto;
    min-height: 0;
    padding: 3px 0;
    font-size: var(--font-size-sm);
    border-radius: var(--radius-sm);
  }

  .table-help .syntax-popover p {
    margin: 0;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .column-menu {
    position: relative;
  }

  .column-menu-summary {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--font-size-sm);
    padding: 4px 10px;
    border: 1px solid var(--btn-border);
    border-radius: var(--radius-sm);
    background: var(--btn-bg);
    box-shadow: var(--btn-shadow);
    color: var(--text-primary);
    cursor: pointer;
    list-style: none;
    user-select: none;
  }

  .column-menu-summary::-webkit-details-marker {
    display: none;
  }

  .column-menu-summary:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .column-menu-summary:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }

  .column-menu[open] .column-menu-summary {
    border-color: var(--accent);
    color: var(--text-primary);
  }

  .column-menu-panel {
    position: absolute;
    top: calc(100% + 6px);
    right: 0;
    z-index: 9999;
    min-width: 180px;
    background: var(--ctx-surface);
    border: 1px solid var(--ctx-border);
    border-radius: var(--radius-md);
    box-shadow: var(--ctx-shadow);
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 2px;
    animation: ctx-menu-in 0.12s ease-out;
  }

  .column-menu-item {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    font-size: var(--font-size-md);
    color: var(--text-primary);
    cursor: pointer;
  }

  .column-menu-reset {
    width: 100%;
    margin-top: 4px;
    border: 0;
    border-top: 1px solid var(--ctx-border);
    border-radius: 0 0 var(--radius-sm) var(--radius-sm);
    background: transparent;
    text-align: left;
  }

  .column-menu-item:hover {
    background: var(--bg-hover);
  }

  .column-menu-item input[type="checkbox"] {
    margin: 0;
    cursor: pointer;
  }

  .bulk-actions {
    /* In sight in a window too short for the whole page. */
    position: sticky;
    bottom: 0;
    z-index: 5;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    padding: 8px 20px;
    background: color-mix(in srgb, var(--accent) 12%, var(--bg-secondary));
    border-top: 1px solid color-mix(in srgb, var(--accent) 40%, var(--border));
  }

  .bulk-count {
    font-size: var(--font-size-sm);
    font-weight: 600;
    color: var(--text-accent);
    font-variant-numeric: tabular-nums;
  }

  .bulk-size {
    font-weight: 500;
    opacity: 0.8;
  }

  .bulk-download-btn {
    padding: 5px 14px;
    font-size: var(--font-size-sm);
    font-weight: 600;
    border: none;
    border-radius: var(--radius-md);
    background: var(--accent);
    color: var(--on-accent);
    cursor: pointer;
    transition: opacity var(--transition-normal);
  }

  .bulk-download-btn:hover:not(:disabled) {
    opacity: 0.88;
  }

  .bulk-download-btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  .bulk-clear-btn,
  .bulk-copy-btn,
  .bulk-spam-btn {
    font-size: var(--font-size-sm);
    padding: 5px 10px;
  }

  .copy-links-btn {
    font-size: var(--font-size-sm);
    padding: 4px 10px;
  }

  .copy-links-btn:disabled,
  .bulk-copy-btn:disabled,
  .bulk-spam-btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }

  :global(tr.row-checked td) {
    background: var(--table-row-selected) !important;
  }
  /* The cursor row is where keyboard focus is shown once there is one; the
     ring is for reaching the table before any row is picked. */
  .search-results-table:focus {
    outline: none;
  }
  .search-results-table:focus-visible:not(:has(tr.row-cursor)) {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }

  /* The keyboard cursor: an outline, so it reads on ticked and unticked rows alike. */
  tr.row-cursor td {
    box-shadow: inset 0 1px 0 var(--accent), inset 0 -1px 0 var(--accent);
  }
  tr.row-cursor td:first-child {
    box-shadow: inset 2px 0 0 var(--accent), inset 0 1px 0 var(--accent), inset 0 -1px 0 var(--accent);
  }

  .col-check {
    width: 32px;
    text-align: center;
    padding-left: 6px !important;
    padding-right: 2px !important;
  }

  .col-check input[type="checkbox"] {
    margin: 0;
    cursor: pointer;
  }

  .col-name {
    width: 42%;
    max-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .col-size {
    width: 10%;
    text-align: right;
    font-variant-numeric: tabular-nums;
  }

  .col-size.size-variant {
    color: var(--warning);
    text-decoration: underline dotted;
    text-underline-offset: 3px;
    cursor: help;
  }

  .col-type {
    width: 9%;
  }

  .col-origin {
    width: 12%;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .origin-chips {
    display: inline-flex;
    flex-wrap: wrap;
    gap: 3px;
    vertical-align: middle;
  }

  /* In a column the user made narrow, clipped rather than stacked: every row
     would grow taller to show what the cell's tooltip says. */
  .columns-sized .origin-chips {
    flex-wrap: nowrap;
  }

  .origin-chip {
    font-size: 9px;
    font-weight: 600;
    padding: 0 5px;
    border-radius: var(--radius-pill);
    line-height: 16px;
    border: 1px solid transparent;
    white-space: nowrap;
  }

  .origin-chip.kad {
    background: color-mix(in srgb, var(--kad-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--kad-color) 30%, transparent);
    color: var(--kad-color);
  }

  .origin-chip.ember {
    background: color-mix(in srgb, var(--ember-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--ember-color) 30%, transparent);
    color: var(--ember-color);
  }

  .origin-chip.ed2k {
    background: color-mix(in srgb, var(--ed2k-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--ed2k-color) 30%, transparent);
    color: var(--ed2k-color);
  }

  .origin-chip.local,
  .origin-chip.notes,
  .origin-chip.other {
    background: color-mix(in srgb, var(--text-muted) 16%, transparent);
    border-color: color-mix(in srgb, var(--text-muted) 28%, transparent);
    color: var(--text-secondary);
  }

  .col-sources {
    width: 7%;
    text-align: right;
    font-variant-numeric: tabular-nums;
  }

  .col-history {
    width: 10%;
    text-align: center;
  }

  .col-action {
    width: 36px;
    text-align: center;
    padding: 0 4px;
  }

  .col-complete {
    width: 7%;
    text-align: right;
    font-variant-numeric: tabular-nums;
  }

  .col-first-seen {
    width: 10%;
    white-space: nowrap;
    color: var(--text-secondary);
  }

  .col-length,
  .col-bitrate {
    width: 8%;
    text-align: right;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .col-codec {
    width: 7%;
  }

  .col-artist,
  .col-album,
  .col-title {
    width: 11%;
    max-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .row-dl-btn {
    width: 26px;
    height: 26px;
    padding: 0;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }
  .row-dl-btn :global(svg) {
    width: 14px;
    height: 14px;
  }
  .row-dl-btn-active {
    color: var(--accent);
  }
  .row-dl-btn-active:hover {
    background: color-mix(in srgb, var(--accent) 18%, transparent);
    border-color: color-mix(in srgb, var(--accent) 32%, transparent);
    color: var(--accent);
  }
  .row-dl-btn:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -1px;
  }
  .row-dl-btn:disabled {
    cursor: default;
    opacity: 0.6;
  }

  :global(tr.in-library-row:not(.row-checked):not(:hover) td) {
    color: var(--accent);
  }

  :global(tr.history-cancelled-row:not(.row-checked):not(:hover) td) {
    color: var(--warning);
  }

  .search-results-table th {
    padding: 6px 10px;
    font-size: var(--font-size-xs);
  }

  .th-label {
    display: block;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .search-results-table th.resizing {
    color: var(--text-primary);
  }

  /* Over the column's right edge; the header cell is sticky, which anchors it. */
  .col-resize-handle {
    position: absolute;
    top: 0;
    right: 0;
    width: 9px;
    height: 100%;
    padding: 0;
    margin: 0;
    border: none;
    border-radius: 0;
    background: transparent;
    cursor: col-resize;
  }

  .col-resize-handle::after {
    content: '';
    position: absolute;
    top: 3px;
    bottom: 3px;
    right: 0;
    width: 1px;
    background: transparent;
    transition: background var(--transition-fast) ease;
  }

  thead:hover .col-resize-handle::after {
    background: var(--border);
  }

  .col-resize-handle:focus {
    outline: none;
  }

  .col-resize-handle:focus-visible::after {
    width: 2px;
  }

  .col-resize-handle:hover::after,
  .col-resize-handle:focus-visible::after,
  th.resizing .col-resize-handle::after {
    background: var(--accent);
  }

  .search-results-table td {
    padding: 4px 10px;
    font-size: var(--font-size-sm);
    line-height: 1.2;
    border-bottom-color: var(--table-row-divider);
  }

  .search-results-table tbody tr {
    height: 30px;
  }

  /*
   * The spacer above the viewport changes height as the window moves. Scroll
   * anchoring treats that as the page shifting and nudges scrollTop to hold
   * the rows still, which moves the window, which resizes the spacer. Dragging
   * the scrollbar keeps feeding new positions into that loop; past the first
   * screen the top spacer exists and the exchange runs until the page stops
   * responding. A wheel notch lands inside the overscan, so the spacer usually
   * does not change. Nothing is inserted above the rows while the user
   * scrolls, so anchoring has nothing to preserve.
   */
  .results-scroll {
    overflow-anchor: none;
  }

  /*
   * Deliberately no `content-visibility: auto` here. It skipped layout and
   * paint for offscreen rows but still built every one of them, which is the
   * cost that mattered — see the row-windowing block in the script. It would
   * also lie to the measurement that sizes the spacers, since a skipped row
   * reports its `contain-intrinsic-size` rather than its real height.
   */
  .row-spacer td {
    padding: 0;
    border: 0;
  }

  th.sortable {
    cursor: pointer;
    user-select: none;
  }

  th.sortable:hover {
    color: var(--text-primary);
  }

  th.sortable:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }

  table {
    table-layout: fixed;
    /* Below this the number columns were a digit wide; the list scrolls
       sideways instead. */
    min-width: 760px;
  }

  thead th {
    position: sticky;
    top: 0;
    z-index: 2;
    background: var(--table-head-bg);
  }

  /* Striping follows the row's place in the whole list, not its place in the
     DOM: the window renders a slice, and `:nth-child` would restripe the
     table on every scroll (and count the spacer rows while doing it). */
  tbody tr.row-alt td {
    background: var(--table-row-alt);
  }

  .source-count {
    display: inline-block;
    min-width: 22px;
    text-align: center;
    padding: 1px 5px;
    border-radius: var(--radius-pill);
    font-size: var(--font-size-xs);
    font-weight: 600;
    background: var(--bg-hover);
  }

  .source-count.high-sources {
    background: var(--accent-fill);
    color: var(--text-accent);
  }

  .search-more-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    white-space: nowrap;
  }
  .search-more-btn svg { flex-shrink: 0; }

  .stop-btn {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    background: var(--danger);
    color: var(--on-danger);
    border: none;
    border-radius: var(--radius-md);
    padding: 8px 16px 8px 14px;
    font-weight: 600;
    cursor: pointer;
    flex-shrink: 0;
    box-shadow: var(--shadow-sm);
    transition: background-color var(--transition-normal) ease, transform var(--transition-fast) ease, box-shadow var(--transition-normal) ease;
  }

  .stop-btn:hover {
    background: var(--danger-hover);
  }

  .stop-btn:active {
    transform: translateY(1px);
    box-shadow: none;
  }

  .stop-btn:focus-visible {
    outline: 2px solid var(--danger);
    outline-offset: 2px;
  }

  .searching-indicator {
    color: var(--accent);
    font-weight: 600;
    margin-right: 8px;
    animation: pulse-opacity 1.5s ease-in-out infinite;
  }

  @keyframes pulse-opacity {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.5; }
  }

  .hint, .search-detail {
    font-size: var(--font-size-md);
    color: var(--text-muted);
  }

  .error-msg {
    color: var(--danger);
    font-size: var(--font-size-xs);
    margin-left: 8px;
  }

  .success-msg {
    color: var(--success);
    font-size: var(--font-size-xs);
    margin-left: 8px;
  }

  .search-readiness-hint {
    padding: 9px 20px;
    font-size: var(--font-size-sm);
    color: var(--badge-warning-text);
    background: color-mix(in srgb, var(--warning) 9%, var(--bg-secondary));
    border-bottom: 1px solid color-mix(in srgb, var(--warning) 36%, var(--border));
  }

  .search-readiness-muted {
    color: var(--text-secondary);
  }

  /* --- File details modal --- */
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

  .file-details-modal {
    width: min(620px, 100%);
    max-height: min(680px, calc(100vh - 48px));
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

  /* The filename leads the dialog: it is the one thing the reader came to
     check, and release names are long enough to need the full width. */
  .detail-hero {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding-bottom: 12px;
    margin-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }

  .detail-hero-name {
    font-size: var(--font-size-base);
    font-weight: 600;
    line-height: 1.35;
    overflow-wrap: anywhere;
  }

  .detail-hero-original {
    font-size: var(--font-size-sm);
    color: var(--text-muted);
    overflow-wrap: anywhere;
  }

  /* Two columns rather than inline label-then-value: the values line up, so
     the eye can run down them instead of hunting along each row. */
  .detail-grid {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: 4px 12px;
    margin: 0 0 12px;
    font-size: var(--font-size-md);
  }

  .detail-grid dt {
    color: var(--text-muted);
    font-weight: 500;
  }

  .detail-grid dd {
    margin: 0;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .detail-hash {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 4px 12px;
  }

  .detail-copy {
    display: inline-flex;
    gap: 12px;
  }

  .detail-copy button {
    padding: 0;
    border: none;
    background: none;
    color: var(--accent);
    font-size: var(--font-size-xs);
    cursor: pointer;
  }

  .detail-copy button:hover {
    text-decoration: underline;
  }

  .detail-grid code {
    font-family: var(--font-mono);
    font-size: var(--font-size-sm);
    color: var(--text-muted);
    /* A 32-char hash is the one value worth selecting by hand. */
    user-select: all;
  }

  .detail-row {
    font-size: var(--font-size-md);
    margin-bottom: 6px;
  }

  .detail-section {
    margin-bottom: 12px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
  }

  .file-details-modal :global(.dlg-card-title) {
    margin: 16px 0 8px;
  }

  .detail-section :global(.dlg-card-title) {
    margin-top: 0;
  }

  .note-comment-field {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex: 1;
    min-width: 12em;
  }

  .note-comment-field input {
    flex: 1;
    min-width: 0;
  }

  .spam-chip,
  .ham-chip {
    display: inline-flex;
    align-items: center;
    margin-left: 8px;
    padding: 1px 8px;
    border-radius: var(--radius-pill);
    font-size: var(--font-size-xs);
    font-weight: 600;
  }

  .spam-chip {
    background: color-mix(in srgb, var(--danger) 16%, transparent);
    color: var(--danger);
  }

  .ham-chip {
    background: color-mix(in srgb, var(--success) 16%, transparent);
    color: var(--success);
  }

  .spam-reasons {
    margin: 6px 0 0 16px;
    display: grid;
    gap: 4px;
    color: var(--text-secondary);
  }

  .notes-list {
    margin: 8px 0;
  }

  .note-item {
    padding: 6px 0;
    border-bottom: 1px solid var(--border);
    font-size: var(--font-size-md);
    /* Peer-supplied and up to 4096 chars; without this an unbroken run turns
       the details panel into a horizontal scroller. */
    overflow-wrap: anywhere;
  }

  .publish-note {
    margin-top: 12px;
  }

  .note-form {
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: wrap;
  }

  .note-form label {
    font-size: var(--font-size-sm);
    color: var(--text-muted);
  }

  .note-form input[type="text"] {
    flex: 1;
    min-width: 200px;
  }

  .link-btn {
    text-align: left;
    font-size: inherit;
    color: var(--text-primary);
    padding: 0;
    text-decoration: none;
    line-height: 1.15;
    background: transparent;
    cursor: pointer;
  }

  .name-cell-wrap {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .name-cell-wrap .link-btn {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .other-names-btn {
    flex-shrink: 0;
    padding: 0 6px;
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    background: transparent;
    color: var(--text-secondary);
    font-size: var(--font-size-2xs);
    font-weight: 600;
    line-height: 1.5;
    font-variant-numeric: tabular-nums;
  }

  .other-names-btn:hover,
  .other-names-btn[aria-expanded='true'] {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .other-names-btn.other-kind {
    border-color: color-mix(in srgb, var(--warning) 55%, var(--border));
    color: var(--warning);
  }

  .names-popover {
    position: fixed;
    z-index: 9999;
    box-sizing: border-box;
    width: max-content;
    max-width: min(620px, calc(100vw - 16px));
    overflow-y: auto;
    padding: 10px 12px;
    border: 1px solid var(--ctx-border);
    border-radius: var(--radius-md);
    background: var(--ctx-surface);
    box-shadow: var(--ctx-shadow);
    font-size: var(--font-size-sm);
    animation: ctx-menu-in 0.12s ease-out;
  }

  .names-title {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    font-weight: 600;
  }

  .names-list {
    margin: 4px 0 0;
    padding: 0;
    list-style: none;
    color: var(--text-primary);
    overflow-wrap: anywhere;
    user-select: text;
  }

  .names-list li {
    padding: 2px 0;
  }

  .names-list li.other-kind {
    color: var(--warning);
  }

  .names-warning {
    margin: 6px 0 0;
    color: var(--text-secondary);
    font-size: var(--font-size-xs);
  }

  .detail-other-names {
    margin-top: 6px;
    font-size: var(--font-size-sm);
  }

  .spam-flag-wrap {
    position: relative;
    flex-shrink: 0;
    display: inline-flex;
    align-items: center;
  }

  .spam-flag-btn {
    padding: 1px 7px;
    border-radius: var(--radius-pill);
    border: 1px solid color-mix(in srgb, var(--danger) 55%, var(--border));
    background: color-mix(in srgb, var(--danger) 15%, transparent);
    color: var(--danger);
    font-size: var(--font-size-2xs);
    font-weight: 700;
    letter-spacing: 0.02em;
    line-height: 1.5;
  }

  .spam-flag-btn:hover {
    background: color-mix(in srgb, var(--danger) 22%, transparent);
  }

  .spam-tooltip {
    position: fixed;
    z-index: 9999;
    width: min(360px, 70vw);
    padding: 8px 10px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border);
    background: var(--bg-secondary);
    box-shadow: var(--shadow-md);
    color: var(--text-secondary);
    font-size: var(--font-size-xs);
    line-height: 1.35;
    animation: ctx-menu-in 0.12s ease-out;
  }

  .spam-tooltip-title {
    color: var(--text-primary);
    font-weight: 600;
    margin-bottom: 5px;
  }

  .spam-tooltip ul {
    margin: 0;
    padding-left: 14px;
    display: grid;
    gap: 3px;
  }

  .link-btn:hover {
    color: var(--text-primary);
    text-decoration: none;
    background: transparent;
  }

  .filter-toggles {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    padding-top: 2px;
  }

  .filter-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--font-size-sm);
    color: var(--text-primary);
    border: 1px solid var(--btn-border);
    border-radius: var(--radius-pill);
    background: var(--btn-bg);
    box-shadow: var(--btn-shadow);
    padding: 5px 10px;
    cursor: pointer;
    user-select: none;
    transition: border-color var(--transition-normal) ease, background-color var(--transition-normal) ease, color var(--transition-normal) ease;
  }

  .filter-toggle:hover {
    border-color: color-mix(in srgb, var(--btn-border) 72%, var(--text-muted));
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .filter-toggle:has(input:checked) {
    border-color: color-mix(in srgb, var(--accent) 50%, var(--border));
    background: var(--accent-fill);
    color: var(--text-primary);
  }

  .filter-toggle input[type="checkbox"] {
    margin: 0;
  }

  .filter-count {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
  }

  /* Beside Hide spam: what the filter has learned from your marks. */
  .filter-help-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
  }

  .filter-help-icon {
    width: 16px;
    height: 16px;
    border-radius: 50%;
    padding: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: var(--font-size-2xs);
    font-weight: 700;
    border: 1px solid var(--border);
    background: var(--bg-secondary);
    color: var(--text-muted);
    cursor: help;
  }

  .filter-help-icon:hover {
    color: var(--text-primary);
    border-color: var(--border-light);
  }

  .filter-help-popover {
    position: absolute;
    top: calc(100% + 8px);
    inset-inline-end: 0;
    width: min(320px, 72vw);
    z-index: 9999;
    padding: 8px 10px;
    border-radius: var(--radius-md);
    border: 1px solid var(--border);
    background: var(--bg-secondary);
    color: var(--text-secondary);
    font-size: var(--font-size-xs);
    line-height: 1.35;
    box-shadow: var(--shadow-md);
    animation: ctx-menu-in 0.12s ease-out;
  }

  /* Spam rows stay faded enough to de-prioritize but don't strike out
     the filename (line-through hurts readability and was the only
     non-color signal — we already have a "Spam" badge in the name
     cell). A left-border accent in the warning hue carries the row's
     status without painting the whole cell. */
  :global(tr.spam-row td) {
    color: var(--text-muted);
  }
  :global(tr.spam-row td:first-child) {
    box-shadow: inset 3px 0 0 0 var(--warning);
  }

  /* On the cells, as an image layer over whatever colour they already have:
     on the row it sat under the striped rows' opaque cell background, so
     every other downloading row showed no tint. A ticked row's `background`
     shorthand still clears it. */
  tr.row-dl-completed td {
    background-image: linear-gradient(color-mix(in srgb, var(--success) 5%, transparent), color-mix(in srgb, var(--success) 5%, transparent));
  }
  tr.row-dl-active td {
    background-image: linear-gradient(color-mix(in srgb, var(--accent) 5%, transparent), color-mix(in srgb, var(--accent) 5%, transparent));
  }
  tr.row-dl-queued td {
    background-image: linear-gradient(color-mix(in srgb, var(--text-secondary) 4%, transparent), color-mix(in srgb, var(--text-secondary) 4%, transparent));
  }
  tr.row-dl-failed td {
    background-image: linear-gradient(color-mix(in srgb, var(--danger) 5%, transparent), color-mix(in srgb, var(--danger) 5%, transparent));
  }

  /* Context menu styling is shared app-wide — see `.ctx-menu` in app.css. */

  @media (max-width: 1200px) {
    .search-area {
      padding: 10px 14px 8px;
      gap: 8px;
    }

    .filter-text-group {
      min-width: 0;
      max-width: none;
      flex: 1 1 100%;
    }

    .filter-primary-row,
    .filter-advanced-row {
      gap: 8px 10px;
    }
  }

  @media (max-width: 980px) {
    .filter-text-group {
      max-width: none;
    }

    .size-input input,
    .size-input select,
    .ext-input,
    .sources-input {
      width: 100%;
      min-width: 0;
    }

    .size-input {
      display: grid;
      grid-template-columns: 1fr 90px;
    }

    .filter-primary-row,
    .filter-advanced-row {
      align-items: stretch;
    }

    .filter-group {
      flex: 1 1 140px;
      min-width: 0;
    }

    .results-info {
      flex-direction: column;
      align-items: flex-start;
      gap: 8px;
    }

    /* Full-bleed on a narrow window: a centred card with margins wastes the
       width release names need. */
    .modal-overlay {
      padding: 0;
      align-items: stretch;
    }

    .file-details-modal {
      width: 100%;
      max-height: 100vh;
      border: none;
      border-radius: 0;
    }

    .detail-grid {
      grid-template-columns: minmax(0, 1fr);
      gap: 0 0;
    }

    .detail-grid dt {
      margin-top: 6px;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .modal-overlay,
    .modal-content {
      animation: none;
    }
  }
</style>
