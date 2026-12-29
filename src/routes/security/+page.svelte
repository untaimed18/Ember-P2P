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
    type IpFilterUpdateInfo,
    type IpFilterStats,
    type IpFilterEntry,
  } from '$lib/api/security';
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import ToggleSwitch from '$lib/components/ToggleSwitch.svelte';
  import { passiveScroll } from '$lib/actions/passiveScroll';
  import { formatNumber, formatRelativeTime } from '$lib/utils';
  import { onMount, untrack } from 'svelte';
  import { slide } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { listen } from '@tauri-apps/api/event';
  import * as m from '$lib/paraglide/messages';
  import { translateError } from '$lib/i18n';
  import { plural } from '$lib/plural';
  import { getSettings, patchSettings } from '$lib/api/settings';
  import { appSettings, setAppSettings } from '$lib/stores/settings';
  import { get } from 'svelte/store';
  import { networkStats } from '$lib/stores/network';
  import BannedUsersDialog from '$lib/components/BannedUsersDialog.svelte';
  import IconX from '$lib/components/IconX.svelte';
  import { ipFilterApplyMessage } from '$lib/ipFilterWatch';

  let stats = $state<IpFilterStats | null>(null);
  let loading = $state(true);
  let error: string | null = $state(null);
  let successMsg: string | null = $state(null);

  let downloading = $state(false);
  let importing = $state(false);
  // Custom-URL ipfilter state. Separate from `downloading` so the
  // "Download default" and "Fetch from URL" buttons can surface
  // independent spinners, and the inline URL input stays visible
  // while the fetch is in flight.
  let customUrl = $state('');
  let urlFetching = $state(false);
  let showUrlForm = $state(false);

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
  const IP_ROW_HEIGHT = 28;
  const IP_OVERSCAN = 15;
  const IP_STATS_PAGE = 256;
  let ipScrollContainer: HTMLDivElement | undefined = $state();
  let ipScrollTop = $state(0);
  let ipViewportHeight = $state(400);
  let listOffset = $state(0);

  let matchedCount = $derived(stats?.matched_count ?? 0);

  let virtualIps = $derived.by(() => {
    const total = matchedCount;
    if (!stats || total === 0) return { visible: [], startIdx: 0, topPad: 0, bottomPad: 0 };
    const startIdx = listOffset;
    const endIdx = startIdx + stats.entries.length;
    return {
      visible: stats.entries,
      startIdx,
      topPad: startIdx * IP_ROW_HEIGHT,
      bottomPad: Math.max(0, total - endIdx) * IP_ROW_HEIGHT,
    };
  });

  function desiredListOffset(): number {
    const firstVisible = Math.floor(ipScrollTop / IP_ROW_HEIGHT);
    const raw = Math.max(0, firstVisible - IP_OVERSCAN);
    const total = stats?.matched_count ?? 0;
    if (total <= 0) return 0;
    return Math.min(raw, Math.max(0, total - 1));
  }

  function windowCoversViewport(): boolean {
    if (!stats) return false;
    const total = stats.matched_count ?? 0;
    if (total === 0) return true;
    if (stats.entries.length === 0) return false;
    const firstVisible = Math.floor(ipScrollTop / IP_ROW_HEIGHT);
    const visibleCount = Math.max(1, Math.ceil(ipViewportHeight / IP_ROW_HEIGHT));
    // A viewport taller than what is left of the list is covered by its end.
    const lastVisible = Math.min(total, firstVisible + visibleCount);
    const winEnd = listOffset + stats.entries.length;
    return firstVisible >= listOffset && lastVisible <= winEnd;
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
    untrack(() => {
      if (!stats) return;
      if (windowCoversViewport()) return;
      const offset = desiredListOffset();
      // Fetching the window already held would bring back the same rows.
      if (offset === listOffset) return;
      scheduleStatsFetch({ quiet: true, offset, debounceMs: 50 });
    });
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
    // An automatic update that lands while the page is open: show it.
    let unlistenAutoUpdate: (() => void) | null = null;
    void listen<number>('ipfilter-auto-updated', (event) => {
      if (unmounted) return;
      flash(m.security_ipfilter_auto_updated({ entries: formatNumber(event.payload ?? 0) }));
      void loadStats();
      void loadUpdateInfo();
    }).then((unlisten) => {
      if (unmounted) unlisten();
      else unlistenAutoUpdate = unlisten;
    });
    void (async () => {
      await loadStats();
      // Startup deferred ipfilter load may still be in flight — re-poll
      // briefly while enabled && !ranges_ready so we don't stick on empty.
      for (const delay of [500, 1000, 2000, 3000]) {
        if (unmounted) return;
        if (!stats?.enabled || stats.ranges_ready) return;
        await new Promise((r) => setTimeout(r, delay));
        if (unmounted) return;
        await loadStats();
      }
    })();
    return () => {
      unmounted = true;
      clearInterval(clock);
      clearTimeout(flashTimer);
      clearTimeout(fetchTimer);
      unlistenAutoUpdate?.();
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

  async function persistAutoUpdate(next: boolean) {
    autoUpdateSaving = true;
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

  /** The switch's tooltip: what it does, and why it is waiting when it is. */
  let autoUpdateTitle = $derived(
    autoUpdate && updateInfo && !updateInfo.fromDefault
      ? m.security_auto_update_paused_title()
      : m.security_auto_update_title(),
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
  async function loadStats(opts?: { quiet?: boolean; offset?: number }) {
    if (unmounted) return;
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
      error = null;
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
        if (unmounted || seq !== loadStatsSeq) return;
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
        error = null;
        loading = false;
        // Fresh data is on screen, which satisfies any Refresh this request
        // superseded as well as its own.
        visibleLoadOutstanding = false;
        return;
      } catch (e: unknown) {
        if (unmounted || seq !== loadStatsSeq) return;
        lastErr = e;
        if (attempt >= retryDelaysMs.length) break;
        await new Promise((r) => setTimeout(r, retryDelaysMs[attempt]));
        if (unmounted || seq !== loadStatsSeq) return;
      }
    }
    // Report when this request was itself user-visible, or when it took over
    // from one that was. Staying silent in the latter case is what left an
    // explicit Refresh looking like it had simply done nothing.
    if (!quiet || visibleLoadOutstanding) {
      error = toErrorMsg(lastErr);
      visibleLoadOutstanding = false;
    }
    loading = false;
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
    error = null;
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
    try {
      await setIpFilterEnabled(next);
      await syncIpFilterSettingsCache();
      // Enable may lazily load ipfilter.dat — refresh so range_count /
      // ranges_ready / entries match the live filter (SEC-01).
      await loadStats();
      // While deferred/lazy load is still in flight, keep polling briefly
      // so the empty list does not stick (SEC-02).
      if (next) {
        for (const delay of [400, 800, 1600]) {
          if (unmounted) return;
          if (stats?.ranges_ready && (stats.range_count > 0 || !stats.enabled)) break;
          if (stats && !stats.enabled) break;
          await new Promise((r) => setTimeout(r, delay));
          if (unmounted) return;
          await loadStats();
          if (stats?.ranges_ready) break;
        }
      }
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

  async function handleDownload() {
    downloading = true;
    error = null;
    try {
      const result = await downloadAndLoadIpfilter();
      if (unmounted) return;
      flash(ipFilterApplyMessage(result));
      await syncIpFilterSettingsCache();
      await loadStats();
      void loadUpdateInfo();
    } catch (e: unknown) {
      if (unmounted) return;
      error = toErrorMsg(e);
    } finally {
      if (!unmounted) downloading = false;
    }
  }

  async function handleImport() {
    importing = true;
    error = null;
    try {
      // The picker runs in the Rust core rather than here, so the chosen path
      // never travels over IPC — selecting a file in the OS dialog is what
      // authorizes the read. `null` means the user dismissed it.
      const result = await pickAndImportIpfilterFile();
      if (unmounted) return;
      if (result) {
        flash(ipFilterApplyMessage(result));
        await syncIpFilterSettingsCache();
        await loadStats();
        void loadUpdateInfo();
      }
    } catch (e: unknown) {
      if (unmounted) return;
      error = toErrorMsg(e);
    } finally {
      if (!unmounted) importing = false;
    }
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
    urlFetching = true;
    error = null;
    try {
      const result = await updateIpfilterFromUrl(trimmed);
      if (unmounted) return;
      flash(ipFilterApplyMessage(result));
      await syncIpFilterSettingsCache();
      await loadStats();
      void loadUpdateInfo();
      // Collapse the form on success — saves a click and signals
      // completion. The URL is preserved so users who want to refetch
      // the same list (e.g. after an upstream update) can reopen and
      // re-submit without retyping.
      showUrlForm = false;
    } catch (e: unknown) {
      if (unmounted) return;
      error = toErrorMsg(e);
    } finally {
      if (!unmounted) urlFetching = false;
    }
  }

  function isValidIpv4(ip: string): boolean {
    const parts = ip.split('.');
    if (parts.length !== 4) return false;
    return parts.every(p => { const n = Number(p); return Number.isInteger(n) && n >= 0 && n <= 255 && p === String(n); });
  }

  let addingRange = $state(false);

  async function handleAddRange() {
    if (addingRange) return;
    const startIp = newStartIp.trim();
    const endIp = newEndIp.trim();
    const desc = newDescription.trim();
    if (!startIp || !endIp) {
      error = m.security_both_ips_required();
      return;
    }
    if (!isValidIpv4(startIp) || !isValidIpv4(endIp)) {
      error = m.security_invalid_ip_format();
      return;
    }
    error = null;
    addingRange = true;
    try {
      await addIpFilterRange(startIp, endIp, desc);
      if (unmounted) return;
      flash(m.security_added_range({ start: startIp, end: endIp }));
      newStartIp = '';
      newEndIp = '';
      newDescription = '';
      showAddForm = false;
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
    error = null;
    let failure: string | null = null;
    try {
      await removeIpFilterRange(entry.start_ip, entry.end_ip);
      if (unmounted) return;
      flash(m.security_removed_range({ start: entry.start_ip, end: entry.end_ip }));
    } catch (e: unknown) {
      if (unmounted) return;
      failure = toErrorMsg(e);
    }
    await loadStats();
    // After the reload, which clears `error` as it starts and as it lands.
    if (failure && !unmounted) error = failure;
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

<div class="page-header">
  <div>
    <h2>{m.security_title()}</h2>
    <p class="page-subtitle">{m.security_page_subtitle()}</p>
  </div>
  <div class="header-actions">
    <button onclick={handleDownload} disabled={downloading}>
      {downloading ? m.security_downloading() : m.security_download_ipfilter()}
    </button>
    <button class="ghost" onclick={handleImport} disabled={importing}>
      {importing ? m.security_importing() : m.security_import_file()}
    </button>
    <!--
      Toggle the custom-URL form. Kept as a collapsible row so the
      default/import actions stay visible without a second click, and
      power-users who do want a custom source get a clearly-scoped
      input instead of a modal.
    -->
    <button
      class="ghost"
      onclick={() => { showUrlForm = !showUrlForm; if (!showUrlForm) error = null; }}
      aria-expanded={showUrlForm}
      aria-controls="ipfilter-url-form"
    >
      {showUrlForm ? m.common_cancel() : m.security_from_url()}
    </button>
    <button class="ghost" onclick={() => (showBanned = true)} aria-haspopup="dialog">
      {m.security_banned_users()}
      {#if bannedCount > 0}
        <span class="count-pill">{formatNumber(bannedCount)}</span>
      {/if}
    </button>
    <button class="ghost" onclick={() => void loadStats({ offset: listOffset })} disabled={loading}>{m.common_refresh()}</button>
  </div>
</div>

<BannedUsersDialog bind:open={showBanned} bind:count={bannedCount} />

{#if showUrlForm}
  <div id="ipfilter-url-form" class="ipfilter-url-form" role="group" aria-label={m.security_fetch_url_aria()}>
    <label for="ipfilter-url-input" class="ipfilter-url-label">{m.security_url_label()}</label>
    <input
      id="ipfilter-url-input"
      type="url"
      placeholder="https://example.com/ipfilter.zip"
      bind:value={customUrl}
      disabled={urlFetching}
      onkeydown={(e) => { if (e.key === 'Enter' && !urlFetching) handleUrlFetch(); }}
    />
    <button onclick={handleUrlFetch} disabled={urlFetching || !customUrl.trim()}>
      {urlFetching ? m.security_fetching() : m.security_fetch()}
    </button>
  </div>
{/if}

<div class="security-content">
  {#if $networkStats.secident_status === 'broken'}
    <div class="error-banner" role="alert">
      <span>{m.secident_key_unreadable()}</span>
    </div>
  {/if}
  {#if error}
    <div class="error-banner" role="alert">
      <span>{error}</span>
      <button class="ghost" onclick={() => (error = null)}>{m.common_dismiss()}</button>
    </div>
  {:else if successMsg}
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
        <ToggleSwitch
          bind:checked={stats.enabled}
          label={m.settings_ip_filter_label()}
          onchange={(v) => { void persistIpFilterEnabled(v); }}
        />
        <ToggleSwitch
          bind:checked={stats.block_private}
          label={m.settings_block_private_label()}
          onchange={(v) => { void persistBlockPrivate(v); }}
        />
        <span class="auto-update-toggle" title={m.settings_filter_incoming_hint()}>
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
        <span class="auto-update-toggle" title={autoUpdateTitle}>
          <ToggleSwitch
            bind:checked={autoUpdate}
            disabled={autoUpdateSaving}
            label={m.settings_ip_filter_auto_update_label()}
            onchange={(v) => { void persistAutoUpdate(v); }}
          />
        </span>
        <button class="secondary add-range-btn" onclick={() => (showAddForm = !showAddForm)}>
          {showAddForm ? m.common_cancel() : m.security_add_range()}
        </button>
      </div>
      <div class="controls-right">
        <span class="inline-stat">
          {rangeCountText(stats.range_count)}
        </span>
        <span class="inline-sep">&middot;</span>
        <!-- Stands out once something has been blocked, but not in red: a
             block is the filter working, not a fault to fix. -->
        <span class="inline-stat" class:hits-stat={stats.total_hits > 0}>
          {hitsCountText(stats.total_hits)}
        </span>
        {#if updateInfo && updateInfo.updatedAt > 0}
          <span class="inline-sep">&middot;</span>
          <span class="inline-stat" title={autoUpdateTitle}>
            {autoUpdate && !updateInfo.fromDefault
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

    {#if stats.enabled && !stats.ranges_ready}
      <div class="error-banner" role="alert">
        <span>{m.security_filter_fail_closed_banner()}</span>
        <button type="button" onclick={handleDownload} disabled={downloading}>
          {downloading ? m.security_downloading() : m.security_download_ipfilter()}
        </button>
      </div>
    {/if}

    {#if showAddForm}
      <div class="add-form" transition:slide={{ duration: prefersReducedMotion.current ? 0 : 180 }}>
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
          <button type="submit" class="add-form-submit" disabled={addingRange || !newStartIp.trim() || !newEndIp.trim()}>{m.common_add()}</button>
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
      </span>
    </div>

    {#if matchedCount === 0 && !searchQuery.trim()}
      <div class="empty-state">
        <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="56" height="56" aria-hidden="true">
          <path d="M12 2l7 4v6c0 4.4-3 8.5-7 10-4-1.5-7-5.6-7-10V6l7-4z"></path>
        </svg>
        <p class="empty-title">{m.security_empty_no_ranges()}</p>
        <p class="empty-sub">{m.security_empty_no_ranges_sub()}</p>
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
        bind:this={ipScrollContainer}
        use:passiveScroll={(e) => { ipScrollTop = (e.target as HTMLDivElement).scrollTop; }}
      >
        <table class="ip-table">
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
          <tbody>
            {#if virtualIps.topPad > 0}
              <tr class="spacer-row" style="height: {virtualIps.topPad}px;"><td colspan="4"></td></tr>
            {/if}
            {#each virtualIps.visible as entry, i (`${entry.start_ip}-${entry.end_ip}`)}
              <tr class:row-alt={((virtualIps.startIdx + i) & 1) === 1}>
                <td class="ip-cell">
                  <span class="ip-range">{entry.start_ip}</span>
                  <span class="range-arrow">&rarr;</span>
                  <span class="ip-range">{entry.end_ip}</span>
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
                    title={m.security_remove_range_title()}
                    aria-label={m.security_remove_range_aria({ start: entry.start_ip, end: entry.end_ip })}
                  ><IconX size={13} /></button>
                </td>
              </tr>
            {/each}
            {#if virtualIps.bottomPad > 0}
              <tr class="spacer-row" style="height: {virtualIps.bottomPad}px;"><td colspan="4"></td></tr>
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
  onconfirm={confirmRemoveRange}
/>

<style>
  .header-actions {
    display: flex;
    align-items: center;
    gap: 8px;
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
  .auto-update-toggle {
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
  .col-range { width: 36%; }
  .col-desc { width: auto; }
  /* `.ip-table th` left-aligns every header and outranks a bare column class. */
  .ip-table th.col-hits,
  .col-hits { width: 80px; text-align: right; }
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
