<script lang="ts">
  import {
    getIpFilterStats,
    addIpFilterRange,
    removeIpFilterRange,
    setIpFilterEnabled,
    setBlockPrivateIps,
    downloadAndLoadIpfilter,
    updateIpfilterFromUrl,
    pickAndImportIpfilterFile,
    getIpFilterUpdateInfo,
    setIpFilterAutoUpdate,
    undoIpFilterEdit,
    type IpFilterApplyResult,
    type IpFilterUpdateInfo,
    type IpFilterStats,
    type IpFilterEntry,
  } from '$lib/api/security';
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import ToggleSwitch from '$lib/components/ToggleSwitch.svelte';
  import { passiveScroll } from '$lib/actions/passiveScroll';
  import { copyToClipboard, formatNumber, formatRelativeTime } from '$lib/utils';
  import { parseIpRange } from '$lib/ipRange';
  import { missingInterfaceNotice } from '$lib/networkBindWatch';
  import { isShortcutLetter } from '$lib/shortcutKey';
  import { onMount, tick, untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { listen } from '@tauri-apps/api/event';
  import * as m from '$lib/paraglide/messages';
  import { translateError } from '$lib/i18n';
  import { plural } from '$lib/plural';
  import { getSettings, patchSettings } from '$lib/api/settings';
  import { appSettings, setAppSettings } from '$lib/stores/settings';
  import { get } from 'svelte/store';
  import BannedUsersDialog from '$lib/components/BannedUsersDialog.svelte';
  import IdentityKeyNotice from '$lib/components/IdentityKeyNotice.svelte';
  import IpFilterChangesDialog from '$lib/components/IpFilterChangesDialog.svelte';
  import IconX from '$lib/components/IconX.svelte';
  import { toastsFor } from '$lib/stores/toast';
  import {
    installIpFilter,
    ipFilterApplyMessage,
    ipFilterInstalling,
    showIpFilterInstallsWith,
    type IpFilterInstallEnd,
  } from '$lib/ipFilterWatch';

  const { addActionToast, toastError, toastSuccess } = toastsFor('network');

  let stats = $state<IpFilterStats | null>(null);
  let loading = $state(true);
  /** What an action failed with. Stays until dismissed or the next action:
   *  scrolling, searching and sorting reload the list all the time. */
  let error: string | null = $state(null);
  /** Why the list could not be loaded, until it is. */
  let loadError: string | null = $state(null);
  /** An install that did not take effect at once. Also stays. */
  let notice: string | null = $state(null);
  let successMsg: string | null = $state(null);

  let customUrl = $state('');
  let showUrlForm = $state(false);
  let showChanges = $state(false);
  let confirmReplaceOpen = $state(false);

  let showBanned = $state(false);
  // Kept current by the dialog, which loads the list on mount, so the header
  // button can show how many are banned before it is opened.
  let bannedCount = $state(0);

  let showAddForm = $state(false);
  let newStartIp = $state('');
  let newEndIp = $state('');
  let newDescription = $state('');

  let confirmRemoveOpen = $state(false);
  let pendingRemoveEntry: IpFilterEntry | null = $state(null);

  let searchQuery = $state('');
  let sortBy: 'range' | 'hits' | 'description' = $state('hits');
  let sortAsc = $state(false);

  // IP filter lists can easily contain tens of thousands of ranges
  // (the default nipfilter.dat is ~60k rows). The backend pages at
  // 256 rows; virtualized scrolling maps that window onto the full
  // matched height so we never serialize the whole list over IPC.
  //
  // The height of a row as drawn, which the text size and the screen's
  // scaling have a say in: counting on 28 where it was 28.8 made the rows
  // jump as each window came in.
  let rowHeight = $state(28);
  /** Rows a window holds behind the view as it moves, the rest being ahead of
   *  it, and how near its ends the view may get before the next is fetched. */
  const IP_BEHIND = 60;
  const IP_MARGIN = 45;
  let scrollingUp = false;
  const IP_STATS_PAGE = 256;
  let ipBodyEl: HTMLTableSectionElement | undefined = $state();
  let ipScrollContainer: HTMLDivElement | undefined = $state();
  let ipScrollTop = $state(0);
  let ipViewportHeight = $state(400);
  let listOffset = $state(0);

  let matchedCount = $derived(stats?.matched_count ?? 0);
  // A browser draws nothing past some 33 million device pixels, which today's
  // default list exceeds on a screen scaled to 150%: its end was out of reach
  // without a word.
  let listCap = $derived(Math.floor(30_000_000 / (rowHeight * (window.devicePixelRatio || 1))));
  /** Rows the table can scroll to. */
  let shownCount = $derived(Math.min(matchedCount, listCap));

  let virtualIps = $derived.by(() => {
    const total = shownCount;
    if (!stats || total === 0) return { visible: [], startIdx: 0, topPad: 0, bottomPad: 0 };
    const startIdx = listOffset;
    const endIdx = startIdx + stats.entries.length;
    return {
      visible: stats.entries,
      startIdx,
      topPad: startIdx * rowHeight,
      bottomPad: Math.max(0, total - endIdx) * rowHeight,
    };
  });

  $effect(() => {
    void stats;
    // Not far down, where the browser rounds what it draws.
    if (untrack(() => listOffset) > 1000) return;
    const row = ipBodyEl?.querySelector('tr:not(.spacer-row)');
    const height = row?.getBoundingClientRect().height ?? 0;
    if (height > 0 && Math.abs(height - untrack(() => rowHeight)) > 0.05) rowHeight = height;
  });

  function desiredListOffset(): number {
    const firstVisible = Math.floor(ipScrollTop / rowHeight);
    const total = shownCount;
    const visibleCount = Math.ceil(ipViewportHeight / rowHeight);
    const before = scrollingUp ? Math.max(IP_BEHIND, IP_STATS_PAGE - visibleCount - IP_BEHIND) : IP_BEHIND;
    // A full window as long as the list has one, its end included.
    return Math.max(0, Math.min(firstVisible - before, total - IP_STATS_PAGE));
  }

  function windowCoversViewport(): boolean {
    if (!stats) return false;
    const total = shownCount;
    if (total === 0) return true;
    if (stats.entries.length === 0) return false;
    const firstVisible = Math.floor(ipScrollTop / rowHeight);
    const visibleCount = Math.max(1, Math.ceil(ipViewportHeight / rowHeight));
    const winEnd = listOffset + stats.entries.length;
    return (listOffset === 0 || firstVisible - IP_MARGIN >= listOffset)
      && (winEnd >= total || firstVisible + visibleCount + IP_MARGIN <= winEnd);
  }

  let windowFetchRunning = false;
  /** Bring in the rows around the view, one fetch after another until they
   *  are: waiting for the scrolling to stop left the list blank meanwhile. */
  async function followScroll() {
    if (windowFetchRunning) return;
    windowFetchRunning = true;
    try {
      let failed = false;
      while (!unmounted && stats && !windowCoversViewport()) {
        const offset = desiredListOffset();
        // Fetching the window already held would bring back the same rows.
        if (offset === listOffset) return;
        if (await loadStats({ quiet: true, offset })) {
          failed = false;
        } else if (failed) {
          return;
        } else {
          failed = true;
          await new Promise((r) => setTimeout(r, 500));
        }
      }
    } finally {
      windowFetchRunning = false;
    }
  }

  $effect(() => {
    if (!ipScrollContainer) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        ipViewportHeight = entry.contentRect.height;
      }
    });
    ro.observe(ipScrollContainer);
    ipViewportHeight = ipScrollContainer.clientHeight;
    return () => ro.disconnect();
  });

  // Reset scroll to top when the filter/sort reshapes the list so the
  // user isn't looking at arbitrary rows from the previous ordering.
  let searchSortPrimed = false;
  $effect(() => {
    void searchQuery; void sortBy; void sortAsc;
    untrack(() => {
      if (ipScrollContainer) ipScrollContainer.scrollTop = 0;
      ipScrollTop = 0;
      if (!searchSortPrimed) {
        searchSortPrimed = true;
        return;
      }
      scheduleStatsFetch({ offset: 0, debounceMs: 150 });
    });
  });

  // Also re-checked whenever new stats land, since a reload can come back
  // with a different window than the one the viewport is over.
  $effect(() => {
    void ipScrollTop;
    void ipViewportHeight;
    void stats;
    untrack(() => void followScroll());
  });

  let unmounted = false;
  let fetchTimer: ReturnType<typeof setTimeout> | undefined;

  function scheduleStatsFetch(opts: { quiet?: boolean; offset?: number; debounceMs: number }) {
    clearTimeout(fetchTimer);
    fetchTimer = setTimeout(() => {
      void loadStats(opts);
    }, opts.debounceMs);
  }

  onMount(() => {
    void loadUpdateInfo();
    const clock = setInterval(() => { nowSecs = Math.floor(Date.now() / 1000); }, 60_000);
    // The hits go up as Ember runs. Only at the top of the list and while no
    // row is pointed at or in focus, as the rows may trade places.
    const refresh = setInterval(() => {
      if (document.visibilityState !== 'visible') return;
      void loadUpdateInfo();
      if (confirmRemoveOpen || ipBodyEl?.matches(':hover') || ipBodyEl?.contains(document.activeElement)) return;
      if (stats ? ipScrollTop === 0 && !windowFetchRunning && !loading : !loading) void loadStats({ quiet: true });
    }, 30_000);
    const stopShowing = showIpFilterInstallsWith(showInstallEnd);
    const unlisten: (() => void)[] = [];
    const on = <T,>(event: string, handle: (payload: T) => void) => {
      void listen<T>(event, ({ payload }) => {
        if (!unmounted) handle(payload);
      }).then((stop) => {
        if (unmounted) stop();
        else unlisten.push(stop);
      });
    };
    // An automatic update that lands while the page is open: show it.
    on<IpFilterApplyResult>('ipfilter-auto-updated', (result) => {
      void showAutoUpdate(result?.outcome === 'applied');
    });
    // A list has been read, however long that took: the page may be saying
    // that there is none, or that it is yet to be switched to.
    on<{ ok: boolean }>('ipfilter-loaded', (load) => {
      if (load?.ok) notice = null;
      void loadStats({ quiet: true });
      void loadUpdateInfo();
    });
    void loadStats();
    return () => {
      unmounted = true;
      stopShowing();
      clearInterval(clock);
      clearInterval(refresh);
      clearTimeout(flashTimer);
      clearTimeout(fetchTimer);
      for (const stop of unlisten) stop();
    };
  });

  // --- Automatic updates of the default list ---
  let updateInfo = $state<IpFilterUpdateInfo | null>(null);
  // Seeded from the cached settings, so the switch does not flash off while
  // its state loads.
  let autoUpdate = $state(get(appSettings)?.ip_filter_auto_update ?? true);
  let autoUpdateSaving = $state(false);
  /** Unix seconds, advanced once a minute so "List updated …" keeps up. */
  let nowSecs = $state(Math.floor(Date.now() / 1000));

  async function loadUpdateInfo() {
    try {
      const info = await getIpFilterUpdateInfo();
      if (unmounted) return;
      nowSecs = Math.floor(Date.now() / 1000);
      updateInfo = info;
      if (!autoUpdateSaving) autoUpdate = info.autoUpdate;
    } catch {
      // The switch stays as it was; the page works without the date.
    }
  }

  /** An automatic update is said to have come in. The chat window can send that
   *  event too, so whether one did is read from Ember itself. */
  async function showAutoUpdate(applied: boolean) {
    const before = updateInfo?.updatedAt;
    await Promise.all([loadUpdateInfo(), loadStats({ quiet: true })]);
    if (unmounted || before === undefined || !updateInfo || updateInfo.updatedAt === before) return;
    if (applied) flash(m.security_ipfilter_auto_updated({ entries: formatNumber(stats?.range_count ?? 0) }));
    else notice = m.security_ipfilter_auto_update_not_applied();
  }

  async function persistAutoUpdate(next: boolean) {
    autoUpdateSaving = true;
    error = null;
    try {
      await setIpFilterAutoUpdate(next);
      await syncIpFilterSettingsCache();
      await loadUpdateInfo();
    } catch (e: unknown) {
      autoUpdate = !next;
      error = toErrorMsg(e);
    } finally {
      autoUpdateSaving = false;
    }
  }

  // --- Peers that connect to us ---
  let filterIncoming = $state(get(appSettings)?.filter_incoming_connections ?? false);
  let filterIncomingSaving = $state(false);
  // The same switch is in Settings.
  $effect(() => {
    const saved = $appSettings?.filter_incoming_connections;
    if (saved !== undefined && !untrack(() => filterIncomingSaving)) filterIncoming = saved;
  });

  async function persistFilterIncoming(next: boolean) {
    filterIncomingSaving = true;
    error = null;
    try {
      const { settings, outcome } = await patchSettings({ filter_incoming_connections: next });
      setAppSettings(settings);
      if (outcome === 'deferred') flash(m.settings_save_live_apply_deferred());
    } catch (e: unknown) {
      error = toErrorMsg(e);
      // The save may have gone through even so; ask rather than assume.
      filterIncoming = await getSettings().then((s) => s.filter_incoming_connections, () => !next);
    } finally {
      filterIncomingSaving = false;
    }
  }

  /** The switch is on, but the updates wait. */
  let autoUpdatePaused = $derived(
    autoUpdate && ((updateInfo !== null && !updateInfo.fromDefault) || stats?.enabled === false),
  );
  /** The switch's tooltip: what it does, and why it is waiting when it is. */
  let autoUpdateTitle = $derived(
    !autoUpdatePaused
      ? m.security_auto_update_title()
      : updateInfo && !updateInfo.fromDefault
        ? m.security_auto_update_paused_title()
        : m.security_auto_update_off_title(),
  );

  let loadStatsSeq = 0;
  // Number of optimistic enable/block-private toggles whose backend write is
  // still in flight. While > 0, a refresh that raced the toggle could carry a
  // pre-toggle snapshot of the switch fields and silently revert the UI, so we
  // preserve the optimistic switch state and let the toggle's own post-write
  // reload reconcile the authoritative value.
  let togglesInFlight = 0;
  /** A non-quiet load is outstanding and still owes the user a resolution.
   *
   *  Refresh bypasses the debounced scheduler, so it runs alongside the quiet
   *  fetches the scrolling IP list issues. A quiet one bumping `loadStatsSeq`
   *  discarded the user's Refresh, and if that quiet fetch then failed its
   *  `if (!quiet)` guard suppressed the message while `loading = false` ran
   *  anyway — leaving the Refresh with no data, no error and no spinner.
   *  Whichever request supersedes a visible one inherits the obligation to
   *  clear the spinner and report a failure. */
  let visibleLoadOutstanding = false;
  /** Resolves to whether this, or a later request, brought the list in. */
  async function loadStats(opts?: { quiet?: boolean; offset?: number }): Promise<boolean> {
    if (unmounted) return false;
    // Only the latest invocation commits, so overlapping refreshes (mount plus
    // the several post-action reloads) can't clobber newer stats out of order.
    const seq = ++loadStatsSeq;
    const quiet = opts?.quiet === true;
    const total = stats?.matched_count ?? 0;
    // Reloads after an action keep the rows under the viewport; only a new
    // search or sort asks for the top, and it passes 0 for that.
    let offset = opts?.offset ?? desiredListOffset();
    if (total > 0) offset = Math.min(offset, Math.max(0, total - 1));
    if (!quiet) {
      loading = true;
      visibleLoadOutstanding = true;
    }

    // The network task only starts serving commands after its full startup,
    // which runs UPnP gateway discovery (bounded to ~5s) concurrently with the
    // ipfilter load and then more init before the command loop begins. Opening
    // this page in that window — most notably the relaunch that finishes the
    // setup wizard — makes the first `get_ip_filter_stats` race startup and
    // time out. A one-shot load would then leave the page empty for the whole
    // session even though the filter is loaded in the backend, until the user
    // restarts the app. Retry with bounded backoff while we still have no
    // stats, so the list appears as soon as the network is ready (mirrors the
    // layout's getSettings startup-retry policy). Refreshes after stats exist
    // surface a single error immediately — the network is already up by then.
    const retryDelaysMs = stats ? [] : [300, 600, 1000, 1500, 2500];
    let lastErr: unknown = null;
    let askedForTail = false;
    for (let attempt = 0; ; attempt++) {
      try {
        const result = await getIpFilterStats({
          query: searchQuery,
          sort: sortBy,
          sortAsc,
          offset,
          limit: IP_STATS_PAGE,
        });
        if (unmounted || seq !== loadStatsSeq) return true;
        const matched = result.matched_count ?? 0;
        if (result.entries.length === 0 && offset > 0 && matched > 0 && !askedForTail) {
          // The list shrank past the window (a smaller list replaced it): ask
          // for its tail instead, which is where the scroll position clamps to.
          askedForTail = true;
          offset = Math.max(0, matched - IP_STATS_PAGE);
          continue;
        }
        listOffset = offset;
        if (togglesInFlight > 0 && stats) {
          stats = { ...result, enabled: stats.enabled, block_private: stats.block_private };
        } else {
          stats = result;
        }
        loadError = null;
        loading = false;
        // Fresh data is on screen, which satisfies any Refresh this request
        // superseded as well as its own.
        visibleLoadOutstanding = false;
        return true;
      } catch (e: unknown) {
        if (unmounted || seq !== loadStatsSeq) return true;
        lastErr = e;
        if (attempt >= retryDelaysMs.length) break;
        await new Promise((r) => setTimeout(r, retryDelaysMs[attempt]));
        if (unmounted || seq !== loadStatsSeq) return true;
      }
    }
    // Report when this request was itself user-visible, or when it took over
    // from one that was. Staying silent in the latter case is what left an
    // explicit Refresh looking like it had simply done nothing.
    if (!quiet || visibleLoadOutstanding) {
      // With the chosen VPN away Ember does not start its network, and so
      // answers nothing about the filter either.
      const why = await missingInterfaceNotice();
      if (unmounted || seq !== loadStatsSeq) return true;
      loadError = why ?? toErrorMsg(lastErr);
      visibleLoadOutstanding = false;
    }
    loading = false;
    return false;
  }

  function toErrorMsg(e: unknown): string {
    return translateError(e, m.error_operation_failed());
  }

  function rangeCountText(count: number): string {
    return plural(count, {
      one: () => m.security_range_count_one({ count: formatNumber(count) }),
      oneShowsCount: true,
      few: () => m.security_range_count_few({ count: formatNumber(count) }),
      other: () => m.security_ranges_count({ count: formatNumber(count) }),
    });
  }

  function hitsCountText(count: number): string {
    return plural(count, {
      one: () => m.security_hits_count_one({ count: formatNumber(count) }),
      oneShowsCount: true,
      few: () => m.security_hits_count_few({ count: formatNumber(count) }),
      other: () => m.security_hits_count({ count: formatNumber(count) }),
    });
  }

  let flashTimer: ReturnType<typeof setTimeout> | undefined;
  function flash(msg: string) {
    clearTimeout(flashTimer);
    successMsg = msg;
    flashTimer = setTimeout(() => (successMsg = null), 4000);
  }

  async function syncIpFilterSettingsCache() {
    try {
      // Backend already persisted the toggled value; do not patch a
      // possibly-stale getSettings snapshot (rapid on/off races).
      const current = await getSettings();
      setAppSettings(current);
    } catch {
      // Settings page will reload from disk on next visit.
    }
  }

  async function persistIpFilterEnabled(next: boolean) {
    if (!stats) return;
    const prev = !next;
    togglesInFlight++;
    error = null;
    try {
      await setIpFilterEnabled(next);
      await syncIpFilterSettingsCache();
      // Enabling may read the list first; `ipfilter-loaded` says when it is in.
      await loadStats();
    } catch (e: unknown) {
      stats.enabled = prev;
      error = toErrorMsg(e);
    } finally {
      togglesInFlight--;
    }
  }

  async function persistBlockPrivate(next: boolean) {
    if (!stats) return;
    const prev = !next;
    togglesInFlight++;
    error = null;
    try {
      await setBlockPrivateIps(next);
      await syncIpFilterSettingsCache();
    } catch (e: unknown) {
      stats.block_private = prev;
      error = toErrorMsg(e);
    } finally {
      togglesInFlight--;
    }
  }

  /** How an install ended, wherever it was started. */
  function showInstallEnd(end: IpFilterInstallEnd) {
    error = null;
    notice = null;
    if ('error' in end) {
      error = end.error;
      return;
    }
    const text = ipFilterApplyMessage(end.result);
    if (end.result.outcome === 'applied') flash(text);
    else if (end.result.outcome === 'failed') error = text;
    else notice = text;
    void loadStats({ quiet: true });
    void loadUpdateInfo();
  }

  /** The default list would take the place of one the user chose. */
  function handleDownload() {
    if ($ipFilterInstalling) return;
    if (updateInfo && !updateInfo.fromDefault) confirmReplaceOpen = true;
    else void installIpFilter('default', downloadAndLoadIpfilter);
  }

  function handleImport() {
    // The picker runs in the Rust core rather than here, so the chosen path
    // never travels over IPC — selecting a file in the OS dialog is what
    // authorizes the read. `null` means the user dismissed it.
    void installIpFilter('file', pickAndImportIpfilterFile);
  }

  /** Fetch an ipfilter from a user-supplied URL. Validation (scheme,
   *  host, private-IP filtering) happens backend-side in
   *  `update_ipfilter_from_url`; we only do a cheap front-end sanity
   *  pass here (non-empty + https://) so the most common mistake
   *  surfaces instantly instead of round-tripping. */
  async function handleUrlFetch() {
    const trimmed = customUrl.trim();
    if (!trimmed) {
      error = m.security_enter_url();
      return;
    }
    if (!trimmed.toLowerCase().startsWith('https://')) {
      error = m.security_url_must_be_https();
      return;
    }
    error = null;
    const installed = await installIpFilter('url', () => updateIpfilterFromUrl(trimmed));
    // Collapse the form on success — saves a click and signals
    // completion. The URL is preserved so users who want to refetch
    // the same list (e.g. after an upstream update) can reopen and
    // re-submit without retyping.
    if (installed && !unmounted && showUrlForm) closeUrlForm();
  }

  let urlFormBtn: HTMLButtonElement | undefined = $state();
  let addRangeBtn: HTMLButtonElement | undefined = $state();

  /** Close a form, handing the focus in it back to the button that opens it. */
  function closeUrlForm() {
    const focusWithin = document.getElementById('ipfilter-url-form')?.contains(document.activeElement);
    showUrlForm = false;
    if (focusWithin) urlFormBtn?.focus();
  }
  function closeAddForm() {
    const focusWithin = document.getElementById('ipfilter-add-form')?.contains(document.activeElement);
    showAddForm = false;
    if (focusWithin) addRangeBtn?.focus();
  }

  let searchInputEl: HTMLInputElement | undefined = $state();

  /** Ctrl+F, or `/` while nothing is being typed, goes to the search. */
  function handleKeydown(e: KeyboardEvent) {
    if (e.defaultPrevented || !searchInputEl || e.altKey) return;
    const el = e.target;
    if (document.querySelector('[aria-modal="true"]') || (el instanceof Element && el.closest('.chat-dock'))) return;
    const typing = el instanceof HTMLElement && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))
      && !(el instanceof HTMLInputElement && el.type === 'checkbox');
    const ctrl = e.ctrlKey || e.metaKey;
    if (ctrl ? !e.shiftKey && isShortcutLetter(e, 'f') : !typing && e.key === '/') {
      e.preventDefault();
      searchInputEl.focus();
      searchInputEl.select();
    }
  }

  async function copyRange(entry: IpFilterEntry) {
    const text = entry.start_ip === entry.end_ip ? entry.start_ip : `${entry.start_ip} - ${entry.end_ip}`;
    // Not a banner, which would move the rows under the pointer.
    if (await copyToClipboard(text)) toastSuccess(m.security_range_copied({ range: text }));
    else toastError(m.transfers_copy_failed());
  }

  let addingRange = $state(false);

  async function handleAddRange() {
    if (addingRange) return;
    const range = parseIpRange(newStartIp, newEndIp);
    if (!range) {
      error = m.security_invalid_ip_format();
      return;
    }
    const { start: startIp, end: endIp } = range;
    const desc = newDescription.trim();
    error = null;
    addingRange = true;
    try {
      await addIpFilterRange(startIp, endIp, desc);
      if (unmounted) return;
      flash(m.security_added_range({ start: startIp, end: endIp }));
      newStartIp = '';
      newEndIp = '';
      newDescription = '';
      closeAddForm();
      await loadStats();
    } catch (e: unknown) {
      if (unmounted) return;
      error = toErrorMsg(e);
    } finally {
      if (!unmounted) addingRange = false;
    }
  }

  function handleRemoveRange(entry: IpFilterEntry) {
    pendingRemoveEntry = entry;
    confirmRemoveOpen = true;
  }

  // `pendingRemoveEntry` is deliberately not cleared: the dialog still renders
  // its message during the outro. The next `handleRemoveRange` overwrites it.
  async function confirmRemoveRange() {
    if (!pendingRemoveEntry) return;
    const entry = pendingRemoveEntry;
    const held = stats?.entries.indexOf(entry) ?? -1;
    const row = held < 0 ? -1 : listOffset + held;
    error = null;
    try {
      await removeIpFilterRange(entry.start_ip, entry.end_ip);
      if (unmounted) return;
      addActionToast(
        'success',
        m.security_removed_range({ start: entry.start_ip, end: entry.end_ip }),
        { label: m.common_undo(), undo: true, run: () => void putBack(entry) },
        () => {},
      );
    } catch (e: unknown) {
      if (unmounted) return;
      error = toErrorMsg(e);
    }
    await loadStats();
    await tick();
    if (unmounted || !ipBodyEl) return;
    // The button that was pressed went with its row, and the focus with it.
    const active = document.activeElement;
    if (active && active !== document.body) return;
    const buttons = ipBodyEl.querySelectorAll<HTMLButtonElement>('.btn-remove');
    const next = row < 0 ? undefined : buttons[Math.min(Math.max(row - listOffset, 0), buttons.length - 1)];
    (next ?? ipScrollContainer)?.focus({ preventScroll: true });
  }

  async function putBack(entry: IpFilterEntry) {
    error = null;
    try {
      await undoIpFilterEdit(entry.start_ip, entry.end_ip, true);
      if (unmounted) return;
      flash(m.security_range_put_back({ start: entry.start_ip, end: entry.end_ip }));
    } catch (e: unknown) {
      // The toast that offers it outlives the page.
      if (unmounted) toastError(toErrorMsg(e));
      else error = toErrorMsg(e);
    }
    await loadStats();
  }

  function toggleSort(col: 'range' | 'hits' | 'description') {
    if (sortBy === col) {
      sortAsc = !sortAsc;
    } else {
      sortBy = col;
      sortAsc = col === 'range' || col === 'description';
    }
    if (ipScrollContainer) ipScrollContainer.scrollTop = 0;
    ipScrollTop = 0;
  }

  function sortOnKey(event: KeyboardEvent, action: () => void) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      action();
    }
  }

  function sortArrow(col: string): string {
    if (sortBy !== col) return ' \u00A0';
    return sortAsc ? ' \u25B2' : ' \u25BC';
  }

  function ariaSort(col: string): 'ascending' | 'descending' | 'none' {
    if (sortBy !== col) return 'none';
    return sortAsc ? 'ascending' : 'descending';
  }
</script>

<svelte:window onkeydown={handleKeydown} />

<div class="page-header">
  <div>
    <h2>{m.security_title()}</h2>
    <p class="page-subtitle">{m.security_page_subtitle()}</p>
  </div>
  <div class="header-actions">
    <!-- Not `disabled`, which would drop the focus on the button pressed. -->
    <button onclick={handleDownload} aria-disabled={$ipFilterInstalling !== null}>
      {$ipFilterInstalling === 'default' ? m.security_downloading() : m.security_download_ipfilter()}
    </button>
    <button class="ghost" onclick={handleImport} aria-disabled={$ipFilterInstalling !== null}>
      {$ipFilterInstalling === 'file' ? m.security_importing() : m.security_import_file()}
    </button>
    <!--
      Toggle the custom-URL form. Kept as a collapsible row so the
      default/import actions stay visible without a second click, and
      power-users who do want a custom source get a clearly-scoped
      input instead of a modal.
    -->
    <button
      class="ghost"
      bind:this={urlFormBtn}
      onclick={() => (showUrlForm = !showUrlForm)}
      aria-expanded={showUrlForm}
      aria-controls="ipfilter-url-form"
    >
      <!-- Not Cancel: a download under way goes on. -->
      {showUrlForm ? m.common_close() : m.security_from_url()}
    </button>
    <button class="ghost" onclick={() => (showBanned = true)} aria-haspopup="dialog">
      {m.security_banned_users()}
      {#if bannedCount > 0}
        <span class="count-pill">{formatNumber(bannedCount)}</span>
      {/if}
    </button>
    <button class="ghost" onclick={() => { if (!loading) void loadStats({ offset: listOffset }); }} aria-disabled={loading}>{m.common_refresh()}</button>
  </div>
</div>

<BannedUsersDialog bind:open={showBanned} bind:count={bannedCount} />
<IpFilterChangesDialog bind:open={showChanges} onchange={() => void loadStats({ quiet: true })} />

{#if showUrlForm}
  <div id="ipfilter-url-form" class="ipfilter-url-form" role="group" aria-label={m.security_fetch_url_aria()}>
    <label for="ipfilter-url-input" class="ipfilter-url-label">{m.security_url_label()}</label>
    <input
      id="ipfilter-url-input"
      type="url"
      placeholder="https://example.com/ipfilter.zip"
      bind:value={customUrl}
      readonly={$ipFilterInstalling === 'url'}
      onkeydown={(e) => { if (e.key === 'Enter' && !$ipFilterInstalling) void handleUrlFetch(); }}
    />
    <button
      onclick={() => { if (!$ipFilterInstalling && customUrl.trim()) void handleUrlFetch(); }}
      aria-disabled={$ipFilterInstalling !== null || !customUrl.trim()}
    >
      {$ipFilterInstalling === 'url' ? m.security_fetching() : m.security_fetch()}
    </button>
  </div>
{/if}

<div class="security-content">
  <IdentityKeyNotice />
  {#if error}
    <div class="error-banner" role="alert">
      <span>{error}</span>
      <button class="ghost" onclick={() => (error = null)}>{m.common_dismiss()}</button>
    </div>
  {/if}
  {#if loadError && loadError !== error}
    <div class="error-banner" role="alert">
      <span>{loadError}</span>
      <button class="ghost" onclick={() => (loadError = null)}>{m.common_dismiss()}</button>
    </div>
  {/if}
  {#if notice}
    <div class="warning-banner" role="status">
      <span>{notice}</span>
      <button class="ghost" onclick={() => (notice = null)}>{m.common_dismiss()}</button>
    </div>
  {/if}
  {#if successMsg}
    <div class="success-banner" role="status">
      <span>{successMsg}</span>
    </div>
  {/if}

  {#if loading && !stats}
    <div class="empty-state">
      <div class="spinner lg"></div>
      <p class="empty-title">{m.security_loading()}</p>
    </div>
  {:else if stats}
    <!-- Controls bar: toggles + stats inline -->
    <div class="controls-bar">
      <div class="controls-left">
        <span class="switch-title" title={m.security_filter_switch_title()}>
          <ToggleSwitch
            bind:checked={stats.enabled}
            label={m.settings_ip_filter_label()}
            onchange={(v) => { void persistIpFilterEnabled(v); }}
          />
        </span>
        <span class="switch-title" title={m.security_block_private_title()}>
          <ToggleSwitch
            bind:checked={stats.block_private}
            label={m.settings_block_private_label()}
            onchange={(v) => { void persistBlockPrivate(v); }}
          />
        </span>
        <span class="switch-title" title={m.settings_filter_incoming_hint()}>
          <ToggleSwitch
            bind:checked={filterIncoming}
            disabled={filterIncomingSaving}
            label={m.settings_filter_incoming_label()}
            onchange={(v) => { void persistFilterIncoming(v); }}
          />
        </span>
        <!-- Refreshes the bundled default list once it is a day old: on a
             timer, and at the next launch when the day ran out while Ember
             was closed. -->
        <span class="switch-title" title={autoUpdateTitle}>
          <ToggleSwitch
            bind:checked={autoUpdate}
            disabled={autoUpdateSaving}
            label={m.settings_ip_filter_auto_update_label()}
            onchange={(v) => { void persistAutoUpdate(v); }}
          />
        </span>
        <button
          class="secondary add-range-btn"
          bind:this={addRangeBtn}
          onclick={() => (showAddForm = !showAddForm)}
          aria-expanded={showAddForm}
          aria-controls="ipfilter-add-form"
        >
          {showAddForm ? m.common_cancel() : m.security_add_range()}
        </button>
        <button class="secondary add-range-btn" onclick={() => (showChanges = true)} aria-haspopup="dialog">
          {m.security_changes()}
        </button>
      </div>
      <div class="controls-right">
        <span class="inline-stat">
          {rangeCountText(stats.range_count)}
        </span>
        <span class="inline-sep">&middot;</span>
        <!-- Stands out once something has been blocked, but not in red: a
             block is the filter working, not a fault to fix. -->
        <span class="inline-stat" class:hits-stat={stats.total_hits > 0} title={m.security_hits_title()}>
          {hitsCountText(stats.total_hits)}
        </span>
        {#if updateInfo && updateInfo.updatedAt > 0}
          <span class="inline-sep">&middot;</span>
          <span class="inline-stat" title={autoUpdateTitle}>
            {autoUpdatePaused
              ? m.security_list_updated_paused({ when: formatRelativeTime(updateInfo.updatedAt, nowSecs) })
              : m.security_list_updated({ when: formatRelativeTime(updateInfo.updatedAt, nowSecs) })}
          </span>
        {/if}
      </div>
    </div>

    {#if stats.enabled && stats.ranges_ready}
      <!-- Off by default, which nothing here used to say: a range added to
           shut someone out left them downloading. -->
      <p class="incoming-note">
        {filterIncoming
          ? m.security_incoming_note_on()
          : m.security_incoming_note_off({ option: m.settings_filter_incoming_label() })}
      </p>
    {/if}

    {#if autoUpdate && !autoUpdatePaused && updateInfo && updateInfo.failedAt > 0}
      <p class="incoming-note">
        {updateInfo.refused
          ? m.security_auto_update_refused({ when: formatRelativeTime(updateInfo.failedAt, nowSecs) })
          : m.security_auto_update_failed({ when: formatRelativeTime(updateInfo.failedAt, nowSecs) })}
      </p>
    {/if}

    {#if stats.enabled && !stats.ranges_ready}
      <div class="error-banner" role="alert">
        <span>{m.security_filter_fail_closed_banner()}</span>
        <button type="button" onclick={handleDownload} aria-disabled={$ipFilterInstalling !== null}>
          {$ipFilterInstalling === 'default' ? m.security_downloading() : m.security_download_ipfilter()}
        </button>
      </div>
    {/if}

    {#if showAddForm}
      <div class="add-form" id="ipfilter-add-form" transition:slide={{ duration: prefersReducedMotion.current ? 0 : 180 }}>
        <form
          class="add-form-inner"
          onsubmit={(e) => { e.preventDefault(); void handleAddRange(); }}
        >
          <label class="add-field">
            <span class="add-field-label">{m.security_start_ip()}</span>
            <input bind:value={newStartIp} placeholder={m.security_start_ip_placeholder()} class="ip-input" aria-label={m.security_start_ip()} />
          </label>
          <span class="range-sep" aria-hidden="true">&mdash;</span>
          <label class="add-field">
            <span class="add-field-label">{m.security_end_ip()}</span>
            <input bind:value={newEndIp} placeholder={m.security_end_ip_placeholder()} class="ip-input" aria-label={m.security_end_ip()} />
          </label>
          <label class="add-field add-field-grow">
            <span class="add-field-label">{m.security_description_optional()}</span>
            <input bind:value={newDescription} placeholder={m.security_description_placeholder()} class="desc-input" aria-label={m.security_description_optional()} />
          </label>
          <button type="submit" class="add-form-submit" aria-disabled={addingRange || !newStartIp.trim()}>{m.common_add()}</button>
        </form>
      </div>
    {/if}

    <!-- Search toolbar -->
    <div class="table-toolbar">
      <div class="search-wrap">
        <span class="search-icon">
          <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
            <circle cx="8.5" cy="8.5" r="5.5"/><line x1="12.5" y1="12.5" x2="17" y2="17"/>
          </svg>
        </span>
        <input
          type="text"
          class="search-input"
          bind:this={searchInputEl}
          bind:value={searchQuery}
          placeholder={m.security_search_placeholder()}
          aria-label={m.security_search_placeholder()}
          onkeydown={(e) => {
            if (e.key !== 'Escape' || !searchQuery) return;
            e.preventDefault();
            e.stopPropagation();
            searchQuery = '';
          }}
        />
        {#if searchQuery}
          <button type="button" class="search-clear" onclick={() => { searchQuery = ''; }} title={m.security_clear_search()} aria-label={m.security_clear_search()}><IconX size={12} /></button>
        {/if}
      </div>
      <span class="result-count">
        {plural(matchedCount, {
          one: () => m.security_range_count_one({ count: formatNumber(matchedCount) }),
          oneShowsCount: true,
          few: () => m.security_range_count_few({ count: formatNumber(matchedCount) }),
          other: () => m.security_range_count_other({ count: formatNumber(matchedCount) }),
        })}
        {#if shownCount < matchedCount}
          <br />{m.security_list_capped({ count: formatNumber(shownCount) })}
        {/if}
      </span>
    </div>

    {#if stats.range_count === 0}
      <div class="empty-state">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="56" height="56" aria-hidden="true">
          <path d="M12 2l7 4v6c0 4.4-3 8.5-7 10-4-1.5-7-5.6-7-10V6l7-4z"></path>
        </svg>
        {#if !stats.enabled && (updateInfo?.updatedAt ?? 0) > 0}
          <!-- A list is installed; it is only read once it is used. -->
          <p class="empty-title">{m.security_empty_filter_off()}</p>
          <p class="empty-sub">{m.security_empty_filter_off_sub()}</p>
        {:else}
          <p class="empty-title">{m.security_empty_no_ranges()}</p>
          <p class="empty-sub">{m.security_empty_no_ranges_sub()}</p>
        {/if}
      </div>
    {:else if matchedCount === 0}
      <div class="empty-state">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="56" height="56" aria-hidden="true">
          <circle cx="11" cy="11" r="8"></circle>
          <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
        </svg>
        <p class="empty-title">{m.security_empty_no_matches()}</p>
        <p class="empty-sub">{m.security_empty_no_matches_sub()}</p>
        <button type="button" class="ghost empty-action" onclick={() => { searchQuery = ''; }}>{m.common_clear_filters()}</button>
      </div>
    {:else}
      <div
        class="table-area"
        tabindex="-1"
        bind:this={ipScrollContainer}
        use:passiveScroll={(e) => {
          const top = (e.target as HTMLDivElement).scrollTop;
          scrollingUp = top < ipScrollTop;
          ipScrollTop = top;
        }}
      >
        <!-- Only some rows are in the page: how many there are is said here. -->
        <table class="ip-table" aria-rowcount={matchedCount + 1}>
          <thead>
            <tr>
              <th
                class="sortable col-range"
                tabindex="0"
                role="columnheader"
                aria-sort={ariaSort('range')}
                onclick={() => toggleSort('range')}
                onkeydown={(e) => sortOnKey(e, () => toggleSort('range'))}
              >
                <span class="th-content">{m.security_col_ip_range()}{sortArrow('range')}</span>
              </th>
              <th
                class="sortable col-desc"
                tabindex="0"
                role="columnheader"
                aria-sort={ariaSort('description')}
                onclick={() => toggleSort('description')}
                onkeydown={(e) => sortOnKey(e, () => toggleSort('description'))}
              >
                <span class="th-content">{m.security_col_description()}{sortArrow('description')}</span>
              </th>
              <th
                class="sortable col-hits"
                tabindex="0"
                role="columnheader"
                aria-sort={ariaSort('hits')}
                onclick={() => toggleSort('hits')}
                onkeydown={(e) => sortOnKey(e, () => toggleSort('hits'))}
              >
                <span class="th-content">{m.security_col_hits()}{sortArrow('hits')}</span>
              </th>
              <th class="col-actions"></th>
            </tr>
          </thead>
          <tbody bind:this={ipBodyEl}>
            {#if virtualIps.topPad > 0}
              <tr class="spacer-row" aria-hidden="true" style="height: {virtualIps.topPad}px;"><td colspan="4"></td></tr>
            {/if}
            {#each virtualIps.visible as entry, i (`${entry.start_ip}-${entry.end_ip}`)}
              <tr aria-rowindex={virtualIps.startIdx + i + 2} class:row-alt={((virtualIps.startIdx + i) & 1) === 1}>
                <td class="ip-cell">
                  <button
                    type="button"
                    class="range-copy"
                    tabindex="-1"
                    onclick={() => void copyRange(entry)}
                    title={`${entry.start_ip} - ${entry.end_ip}\n${m.security_copy_range()}`}
                    aria-label={`${entry.start_ip} - ${entry.end_ip}. ${m.security_copy_range()}`}
                  >
                    <span class="ip-range">{entry.start_ip}</span>
                    <span class="range-arrow">&rarr;</span>
                    <span class="ip-range">{entry.end_ip}</span>
                  </button>
                </td>
                <td class="desc-cell" title={entry.description}>
                  <bdi dir="auto">{entry.description || '\u2014'}</bdi>
                </td>
                <td class="hits-cell">
                  {#if entry.hits === 0}
                    <span class="no-hits">0</span>
                  {:else if entry.hits >= 100}
                    <!-- Reserve the "danger" red for ranges that are
                         actually doing meaningful blocking; otherwise
                         every populated table reads as alarming. -->
                    <span class="hit-count hit-count-high">{formatNumber(entry.hits)}</span>
                  {:else}
                    <span class="hit-count">{formatNumber(entry.hits)}</span>
                  {/if}
                </td>
                <td class="actions-cell">
                  <button
                    type="button"
                    class="btn-remove"
                    onclick={() => handleRemoveRange(entry)}
                    onkeydown={(e) => {
                      // The keyboard's way to copy the range, which is no tab stop.
                      if (!(e.ctrlKey || e.metaKey) || e.shiftKey || !isShortcutLetter(e, 'c')) return;
                      e.preventDefault();
                      void copyRange(entry);
                    }}
                    title={m.security_remove_range_title()}
                    aria-label={m.security_remove_range_aria({ start: entry.start_ip, end: entry.end_ip })}
                  ><IconX size={13} /></button>
                </td>
              </tr>
            {/each}
            {#if virtualIps.bottomPad > 0}
              <tr class="spacer-row" aria-hidden="true" style="height: {virtualIps.bottomPad}px;"><td colspan="4"></td></tr>
            {/if}
          </tbody>
        </table>
      </div>
    {/if}
  {:else}
    <!-- Not loading and still no stats: every retry in `loadStats` ran out.
         Without this the page is an error banner over an empty body, and the
         only way back was to restart the app. -->
    <div class="empty-state">
      <p class="empty-title">{m.security_load_failed()}</p>
      <button type="button" class="empty-action" onclick={() => void loadStats()} disabled={loading}>
        {loading ? m.common_loading() : m.common_retry()}
      </button>
    </div>
  {/if}
</div>

<ConfirmDialog
  bind:open={confirmRemoveOpen}
  title={m.security_confirm_remove_title()}
  message={pendingRemoveEntry
    ? m.security_confirm_remove_message({ start: pendingRemoveEntry.start_ip, end: pendingRemoveEntry.end_ip })
    : m.security_confirm_remove_message_generic()}
  confirmLabel={m.common_remove()}
  danger={true}
  onconfirm={() => void confirmRemoveRange()}
/>

<ConfirmDialog
  bind:open={confirmReplaceOpen}
  title={m.security_replace_own_title()}
  message={m.security_replace_own_message()}
  confirmLabel={m.security_download_ipfilter()}
  focusCancel={true}
  onconfirm={() => void installIpFilter('default', downloadAndLoadIpfilter)}
/>

<style>
  /* Wraps rather than running off the page: five buttons, and longer ones in
     most languages. */
  .page-header {
    flex-wrap: wrap;
    gap: 12px 16px;
  }
  .header-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .table-area:focus-visible {
    outline: none;
  }
  button[aria-disabled='true'] {
    opacity: 0.6;
    cursor: default;
  }

  /* Collapsible "Fetch from URL" row. Sits directly under the
     page header when expanded so it's clearly scoped to the
     ipfilter actions above and doesn't disrupt the main content
     layout. */
  .ipfilter-url-form {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 16px;
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border);
  }
  .ipfilter-url-label {
    flex-shrink: 0;
    font-size: var(--font-size-sm);
    font-weight: 500;
    color: var(--text-secondary);
  }
  .ipfilter-url-form input[type='url'] {
    flex: 1;
    min-width: 0;
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--input-border);
    background: var(--bg-primary);
    color: var(--text-primary);
    font-family: inherit;
    font-size: var(--font-size-sm);
  }
  .ipfilter-url-form input[type='url']:focus {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo);
  }
  .ipfilter-url-form button {
    flex-shrink: 0;
  }

  .count-pill {
    display: inline-block;
    min-width: 18px;
    margin-left: 6px;
    padding: 0 6px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--danger) 18%, transparent);
    color: var(--danger);
    font-size: var(--font-size-2xs);
    font-weight: 600;
    line-height: 18px;
    text-align: center;
    font-variant-numeric: tabular-nums;
  }

  /* --- Banners --- */
  /* --- Controls bar (combines toggles + inline stats) --- */
  .controls-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 16px;
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
  }
  .controls-left {
    display: flex;
    align-items: center;
    gap: 18px;
    flex-wrap: wrap;
  }
  .switch-title {
    display: inline-flex;
  }
  .incoming-note {
    margin: 0;
    padding: 6px 16px;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-muted);
    border-bottom: 1px solid var(--border);
  }
  .controls-right {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    white-space: nowrap;
  }
  .inline-stat { font-variant-numeric: tabular-nums; }
  .inline-sep { opacity: 0.45; }
  .hits-stat { color: var(--text-primary); font-weight: 600; }

  .add-range-btn {
    font-size: var(--font-size-sm);
    padding: 4px 10px;
  }

  /* --- Add range form --- */
  .add-form {
    padding: 12px 16px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
  }
  .add-form-inner {
    display: flex;
    align-items: flex-end;
    gap: 10px;
    flex-wrap: wrap;
  }
  .add-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .add-field-grow {
    flex: 1;
    min-width: 140px;
  }
  .add-field-label {
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    font-weight: 500;
  }
  .ip-input {
    width: 156px;
    font-family: var(--font-mono);
    font-size: var(--font-size-sm);
  }
  .desc-input {
    width: 100%;
    font-size: var(--font-size-sm);
  }
  .range-sep {
    color: var(--text-muted);
    font-size: var(--font-size-base);
    flex-shrink: 0;
    align-self: end;
    padding-bottom: 6px;
  }
  .add-form-submit {
    align-self: end;
  }

  /* --- Search toolbar --- */
  .table-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 8px 16px;
    gap: 12px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-secondary);
  }
  .search-wrap {
    display: flex;
    align-items: center;
    gap: 8px;
    flex: 1;
    max-width: 400px;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-pill);
    padding: 0 8px;
    background: var(--bg-input);
    transition: border-color var(--transition-normal), box-shadow var(--transition-normal);
  }
  .search-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo);
  }
  .search-icon {
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    flex-shrink: 0;
  }
  .search-input {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    padding: 6px 0;
    font-size: var(--font-size-sm);
    color: inherit;
    outline: none;
    box-shadow: none;
  }
  .search-clear {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: none;
    background: transparent;
    color: var(--text-secondary);
    width: 20px;
    height: 20px;
    border-radius: 50%;
    padding: 0;
    cursor: pointer;
    flex-shrink: 0;
  }
  .search-clear:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }
  .result-count {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }

  /*
   * Page root: own flex-column container that replaces the global
   * .page-content so the inner .table-area can virtualize against a
   * bounded viewport. With the global .page-content (which has
   * `overflow: auto; flex: 1`) the table area would grow to the
   * height of its contents — 60,000+ rows × 28px = 1.6M pixels of
   * single-row spacer — and the browser would stall trying to lay
   * that out. Here the table body is what scrolls; the page does only
   * where a small window leaves the table less than its least height.
   */
  .security-content {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow: auto;
    min-height: 0;
  }

  /* --- Table --- */
  .table-area {
    flex: 1 0 200px;
    overflow: auto;
    min-height: 0;
  }
  .ip-table {
    width: 100%;
    /* Some of the description too, whatever the window. */
    min-width: 560px;
    border-collapse: collapse;
    font-size: var(--font-size-sm);
    table-layout: fixed;
  }
  .ip-table thead {
    position: sticky;
    top: 0;
    z-index: 1;
  }
  .ip-table th {
    padding: 4px 8px;
    text-align: left;
    white-space: nowrap;
    font-weight: 600;
    font-size: var(--font-size-xs);
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
    user-select: none;
    color: var(--text-secondary);
  }
  .ip-table th.sortable {
    cursor: pointer;
  }
  .ip-table th.sortable:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }
  .ip-table th.sortable:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .th-content {
    display: block;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  /* Two of the longest addresses, 33 characters of the rows' font. */
  .col-range { width: calc(var(--font-size-sm) * 20 + 48px); }
  .col-desc { width: auto; }
  /* `.ip-table th` left-aligns every header and outranks a bare column class. */
  .ip-table th.col-hits,
  .col-hits { width: calc(var(--font-size-sm) * 10); text-align: right; }
  .ip-table th.col-actions,
  .col-actions { width: 44px; text-align: center; }

  .ip-table td {
    padding: 3px 8px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    border-bottom: 1px solid color-mix(in srgb, var(--border) 40%, transparent);
    height: 28px;
    box-sizing: border-box;
  }
  .ip-table tbody tr {
    transition: background-color var(--transition-fast);
  }
  .ip-table tbody tr.row-alt td {
    background: var(--table-row-alt);
  }
  .ip-table tbody tr:hover td {
    background: var(--bg-hover);
  }
  /* Virtual spacer rows take space but don't render any content; skip
     the hover highlight so they don't flash on scroll-momentum
     pointer crossings. */
  .ip-table tbody tr.spacer-row {
    background: transparent;
  }
  .ip-table tbody tr.spacer-row td {
    border: none;
    padding: 0;
    background: transparent;
  }
  .ip-table tbody tr.spacer-row:hover td {
    background: transparent;
  }

  .ip-cell {
    font-family: var(--font-mono);
    font-size: var(--font-size-sm);
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .ip-range {
    color: var(--text-primary);
  }
  .range-copy,
  .range-copy:hover:not(:disabled) {
    background: none;
    box-shadow: none;
  }
  .range-copy {
    max-width: 100%;
    padding: 0;
    border: none;
    border-radius: var(--radius-sm);
    font: inherit;
    line-height: inherit;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    cursor: copy;
  }
  .range-copy:hover .ip-range {
    text-decoration: underline;
    text-decoration-color: var(--text-muted);
  }
  .range-copy:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -1px;
  }
  .range-arrow {
    color: var(--text-muted);
    margin: 0 4px;
    font-size: var(--font-size-2xs);
  }
  .desc-cell {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text-secondary);
  }
  .hits-cell {
    text-align: right;
    font-family: var(--font-mono);
    font-size: var(--font-size-sm);
    font-variant-numeric: tabular-nums;
  }
  .hit-count {
    color: var(--text-primary);
    font-weight: 600;
  }
  .hit-count-high {
    color: var(--danger);
  }
  .no-hits {
    color: var(--text-muted);
  }
  .actions-cell {
    text-align: center;
  }
  /* Remove button stays visible (no opacity-0 default) so touch and
     keyboard users can reach it without first hovering the row. A faded,
     uncoloured baseline keeps it from competing with the IP/description
     text; it turns red only on its own row. */
  .btn-remove {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    padding: 0;
    border: 1px solid transparent;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    line-height: 1;
    opacity: 0.7;
    transition: opacity var(--transition-normal), background var(--transition-fast), border-color var(--transition-fast), color var(--transition-fast);
  }
  .ip-table tbody tr:hover .btn-remove,
  .ip-table tbody tr:focus-within .btn-remove,
  .btn-remove:focus-visible {
    opacity: 1;
    border-color: color-mix(in srgb, var(--danger) 38%, var(--border));
    background: color-mix(in srgb, var(--danger) 12%, transparent);
    color: var(--danger);
  }
  .ip-table tbody tr .btn-remove:hover {
    color: var(--on-danger);
    border-color: var(--danger);
    background: var(--danger);
  }
</style>
