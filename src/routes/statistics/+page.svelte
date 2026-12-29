<script lang="ts">
  import { getStatistics, type TransferStats } from '$lib/api/statistics';
  import { getReputationStats, type ReputationStatsInfo } from '$lib/api/reputation';
  import {
    formatBytes,
    formatCalendarDate,
    formatClockTime,
    formatDateTime,
    formatDecimal,
    formatNumber,
    formatLiveSpeed as formatRate,
    formatDurationSecs as formatDuration,
    formatElapsed,
    withTimeout,
  } from '$lib/utils';
  import { onMount } from 'svelte';
  import RateGraph from '$lib/components/RateGraph.svelte';
  import * as m from '$lib/paraglide/messages';
  import { translateError } from '$lib/i18n';

  let stats = $state<TransferStats | null>(null);
  /** The term whose explanation is open. A button rather than only a hover
   *  title, so the keyboard and touch can reach it too. */
  let openHelp = $state<string | null>(null);
  let loading = $state(true);
  let error: string | null = $state(null);
  let refreshInterval: ReturnType<typeof setInterval> | null = null;
  let tickCounter = $state(0);
  let unmounted = false;
  // Session time from the backend at the last successful poll, plus the local
  // tick counter at that moment — interpolate between polls without falling
  // back to wall-clock math (H1).
  let elapsedAtFetch = 0;
  let tickAtFetch = 0;

  // Reputation-tracker snapshot, on the same 2-second cadence as the stats.
  // `null` before the first successful fetch so the section can say so instead
  // of showing zeros (zeros are misleading when the backend is briefly
  // unreachable).
  let repStats = $state<ReputationStatsInfo | null>(null);
  let failedRepLoads = $state(0);
  /** Unix seconds of the last load that brought reputation figures. */
  let repLoadedAt = $state(0);

  /** Retry / Refresh clicks still in flight, which show as a busy button. */
  let manualLoads = $state(0);

  // A failed poll keeps the last figures on screen, which then look live. After
  // this many misses in a row the page says how old they are.
  const STALE_AFTER_FAILURES = 2;
  let failedLoads = $state(0);
  /** Unix seconds of the last load that brought stats. */
  let lastLoadedAt = $state(0);

  // The backend answers from a copy the network keeps up to date every second,
  // so if the network stops, loads go on succeeding with the same figures. Told
  // by the graph's newest second no longer moving: over several loads, so
  // coming back to a page that was hidden does not count, and over some time,
  // so pressing Refresh repeatedly does not either.
  const STOPPED_AFTER_LOADS = 4;
  const STOPPED_AFTER_MS = 8000;
  let graphEnd = 0;
  let graphEndSince = 0;
  let sameEndLoads = 0;
  let networkStopped = $state(false);
  /** Whether the session time still runs in the backend. While it does not,
   *  counting on between loads only made the figure flick back at each one. */
  let clockRunning = $state(false);

  function noteGraphEnd(end: number) {
    const now = performance.now();
    if (end !== graphEnd) {
      graphEnd = end;
      graphEndSince = now;
      sameEndLoads = 0;
    } else {
      sameEndLoads++;
    }
    // 0 until the network has started, which may be waiting for a VPN.
    networkStopped =
      end > 0 && sameEndLoads >= STOPPED_AFTER_LOADS && now - graphEndSince >= STOPPED_AFTER_MS;
    clockRunning = end > 0 && sameEndLoads < 2;
  }

  /** Runs `load` one call at a time. A forced one (Refresh, Retry) goes ahead
   *  beside a poll that is still out, so a click never silently does nothing;
   *  an answer that lands after a newer one is dropped rather than rolling the
   *  figures back. */
  function poller<T>(load: () => Promise<T>, apply: (value: T) => void, fail: (error: unknown) => void) {
    let holder = 0;
    let requested = 0;
    let applied = 0;
    return async (force: boolean) => {
      if (unmounted || (holder !== 0 && !force)) return;
      const seq = ++requested;
      holder = seq;
      try {
        const value = await load();
        if (unmounted || seq < applied) return;
        applied = seq;
        apply(value);
      } catch (e) {
        if (unmounted || seq < applied) return;
        fail(e);
      } finally {
        if (holder === seq) holder = 0;
      }
    };
  }

  const loadTransferStats = poller(
    () => withTimeout(getStatistics(), 'get_statistics', 4000),
    (value) => {
      stats = value;
      elapsedAtFetch = value.session_elapsed_secs ?? 0;
      tickAtFetch = tickCounter;
      error = null;
      failedLoads = 0;
      lastLoadedAt = Math.floor(Date.now() / 1000);
      noteGraphEnd(value.rate_history?.recent_end ?? 0);
      loading = false;
    },
    (e) => {
      failedLoads++;
      // Only surface a blocking error screen on the very first load. Once we
      // have data, a transient poll failure must not blank the whole
      // dashboard — keep showing the last-known stats.
      if (!stats) error = translateError(e, m.error_operation_failed());
      loading = false;
    },
  );

  // On its own, not beside the stats: those are read from a ready copy, while
  // this asks the network loop, which can take seconds when it is busy and
  // held the whole page back for as long.
  const loadReputation = poller(
    () => withTimeout(getReputationStats(), 'get_reputation_stats', 4000),
    (value) => {
      repStats = value;
      failedRepLoads = 0;
      repLoadedAt = Math.floor(Date.now() / 1000);
    },
    () => {
      failedRepLoads++;
    },
  );

  async function loadStats(opts: { force?: boolean } = {}) {
    const force = opts.force ?? false;
    if (force) manualLoads++;
    await Promise.all([loadTransferStats(force), loadReputation(force)]);
    if (force) manualLoads--;
  }

  let tickInterval: ReturnType<typeof setInterval> | null = null;

  onMount(() => {
    loadStats();
    // Skip while hidden, matching the shared stats poll and the KAD page: two
    // IPC round-trips every 2s is pure waste behind a minimized window.
    const onVisibility = () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'visible') {
        loadStats();
      }
    };
    if (typeof document !== 'undefined') document.addEventListener('visibilitychange', onVisibility);
    refreshInterval = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      loadStats();
    }, 2000);
    tickInterval = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      // Stands still with the figures around it once the page calls them old.
      if (failedLoads >= STALE_AFTER_FAILURES) return;
      tickCounter++;
    }, 1000);
    return () => {
      unmounted = true;
      if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', onVisibility);
      if (refreshInterval) { clearInterval(refreshInterval); refreshInterval = null; }
      if (tickInterval) { clearInterval(tickInterval); tickInterval = null; }
    };
  });

  let sessionTime = $derived.by(() => {
    void tickCounter;
    if (!stats) return 0;
    return elapsedAtFetch + (clockRunning ? Math.max(0, tickCounter - tickAtFetch) : 0);
  });

  // Over the running time as last reported, so it moves with the figures it is
  // worked out from. Nothing yet in the first seconds, when it says little.
  function averageRate(bytes: number): number {
    const secs = stats?.session_elapsed_secs ?? 0;
    return secs >= 5 ? bytes / secs : 0;
  }

  let cumConnTime = $derived(
    stats ? stats.cum_conn_time + sessionTime : 0
  );

  // cum_ values are loaded from DB at startup and exclude the current session, so adding session_ is correct
  let totalDown = $derived(stats ? stats.cum_downloaded + stats.session_downloaded : 0);
  let totalUp = $derived(stats ? stats.cum_uploaded + stats.session_uploaded : 0);

  // Hero ratio is session-scoped (matches neighbouring session rate/time cards).
  // All-time ratio lives in the cumulative section below.
  let sessionRatio = $derived.by(() => {
    if (!stats) return null;
    if (stats.session_downloaded > 0) return stats.session_uploaded / stats.session_downloaded;
    if (stats.session_uploaded > 0) return Number.POSITIVE_INFINITY;
    return null;
  });

  let allTimeRatio = $derived.by(() => {
    if (totalDown > 0) return totalUp / totalDown;
    if (totalUp > 0) return Number.POSITIVE_INFINITY;
    return null;
  });

  function formatRatio(ratio: number | null): string {
    if (ratio === null) return '\u2014';
    if (!Number.isFinite(ratio)) return '\u221E';
    if (ratio >= 100) return formatDecimal(ratio, 0);
    if (ratio >= 10) return formatDecimal(ratio, 1);
    return formatDecimal(ratio, 2);
  }

  /** What a ratio is judged on is what it shows, so 1.00 is never in the
   *  warning colour, and not before enough has moved for it to mean anything. */
  const RATIO_FROM_BYTES = 10 * 1024 * 1024;
  function ratioTone(ratio: number | null, down: number, up: number): '' | 'ratio-good' | 'ratio-low' {
    if (ratio === null || down + up < RATIO_FROM_BYTES) return '';
    return Math.round(ratio * 100) >= 100 ? 'ratio-good' : 'ratio-low';
  }

  let sessionRatioLabel = $derived(formatRatio(sessionRatio));
  let allTimeRatioLabel = $derived(formatRatio(allTimeRatio));

  let totalOverhead = $derived(
    stats
      ? stats.overhead_server
        + stats.overhead_kad
        + stats.overhead_source_exchange
        + stats.overhead_file_request
        + (stats.overhead_epx ?? 0)
        + (stats.overhead_ember_dht ?? 0)
      : 0
  );

  // As for the totals above, the saved part leaves this session out.
  let allTimeOverhead = $derived(
    stats
      ? stats.cum_down_overhead + stats.cum_up_overhead + stats.session_down_overhead + stats.session_up_overhead
      : 0,
  );

  function overheadPct(part: number): number {
    if (!totalOverhead) return 0;
    return (part / totalOverhead) * 100;
  }

  // Render overhead rows in descending size so the biggest contributor
  // sits at the top. Zero-byte categories stay visible so a KAD/Ember
  // session still shows which pathways are silent versus active.
  // `help` explains each category, behind its "?" button. "Source Exchange", "EPX",
  // "File Requests" and "Ember DHT" are protocol vocabulary, and this section
  // was six bar charts of it with nothing saying what any of them are or why
  // a large number there is fine.
  type OverheadRow = { key: string; label: string; help: string; value: number; cls: string };
  /** The pointer or the keyboard is in the rows, or an explanation in them is
   *  open: they keep the order they were in, so none moves as it is reached
   *  for. A row that moves also loses the focus. */
  let overheadPointed = $state(false);
  let overheadFocused = $state(false);
  let overheadHeld = $derived(overheadPointed || overheadFocused || (openHelp?.startsWith('oh-') ?? false));
  let overheadOrder: string[] = [];
  let overheadRows = $derived.by<OverheadRow[]>(() => {
    if (!stats) return [];
    const rows: OverheadRow[] = [
      { key: 'server', label: m.stats_overhead_server(), help: m.stats_overhead_server_help(), value: stats.overhead_server, cls: 'oh-server' },
      { key: 'kad', label: m.stats_overhead_kad(), help: m.stats_overhead_kad_help(), value: stats.overhead_kad, cls: 'oh-kad' },
      { key: 'srcex', label: m.stats_overhead_source_exchange(), help: m.stats_overhead_source_exchange_help(), value: stats.overhead_source_exchange, cls: 'oh-srcex' },
      { key: 'freq', label: m.stats_overhead_file_requests(), help: m.stats_overhead_file_requests_help(), value: stats.overhead_file_request, cls: 'oh-freq' },
      { key: 'epx', label: m.stats_overhead_epx(), help: m.stats_overhead_epx_help(), value: stats.overhead_epx ?? 0, cls: 'oh-epx' },
      { key: 'emberdht', label: m.stats_overhead_ember_dht(), help: m.stats_overhead_ember_dht_help(), value: stats.overhead_ember_dht ?? 0, cls: 'oh-ember-dht' },
    ];
    if (overheadHeld && overheadOrder.length > 0) {
      return rows.sort((a, b) => overheadOrder.indexOf(a.key) - overheadOrder.indexOf(b.key));
    }
    rows.sort((a, b) => b.value - a.value);
    overheadOrder = rows.map((row) => row.key);
    return rows;
  });

  // Friendly "Apr 18, 2026" rendering for the cumulative-since label.
  // Returns an em-dash if we don't have a reset timestamp yet (fresh
  // install before the first session ends).
  function formatSinceDate(ts: number): string {
    return formatCalendarDate(ts, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  }

  // Said in a region that is always on the page: one that arrives together
  // with its text is often not read out.
  let notice = $derived.by(() => {
    if (!stats) return '';
    if (failedLoads >= STALE_AFTER_FAILURES && lastLoadedAt > 0) {
      return m.stats_stale_since({ time: formatClockTime(lastLoadedAt) });
    }
    if (networkStopped) return m.stats_stopped_since({ time: formatClockTime(stats.rate_history?.recent_end ?? 0) });
    return '';
  });

  // Marked as unavailable rather than disabled, which would drop the keyboard
  // focus of whoever just pressed it.
  let refreshBusy = $derived(loading || manualLoads > 0);
</script>

{#snippet termButton(id: string, label: string)}
  <button
    type="button"
    class="term-help"
    aria-expanded={openHelp === id}
    aria-controls="term-help-{id}"
    aria-label={m.kad_explain_term({ term: label })}
    onclick={() => (openHelp = openHelp === id ? null : id)}
  >?</button>
{/snippet}

{#snippet termHelp(id: string, help: string)}
  <p class="term-help-text" id="term-help-{id}" hidden={openHelp !== id}>{help}</p>
{/snippet}

{#snippet relayedLine(bytes: number)}
  <p class="relayed-line">
    <span class="term-row">
      {m.stats_relayed()}
      {@render termButton('relayed', m.stats_relayed())}
    </span>
    <span class="relayed-value">{formatBytes(bytes)}</span>
  </p>
  {@render termHelp('relayed', m.stats_relayed_help())}
{/snippet}

<div class="page-header">
  <div>
    <h2>{m.stats_title()}</h2>
    <p class="page-subtitle">{m.stats_page_subtitle()}</p>
  </div>
  <div class="header-actions">
    <button
      class="ghost"
      class:busy={refreshBusy}
      onclick={() => { if (!refreshBusy) loadStats({ force: true }); }}
      aria-disabled={refreshBusy}
      aria-busy={manualLoads > 0}
    >
      {#if manualLoads > 0}<span class="spinner xs" aria-hidden="true"></span>{/if}
      {m.common_refresh()}
    </button>
  </div>
</div>

<div class="page-content">
  <p class="stale-hint" class:quiet={!notice} role="status">{notice}</p>
  {#if loading}
    <div class="empty-state" role="status">
      <div class="spinner lg"></div>
      <p>{m.stats_loading()}</p>
    </div>
  {:else if error}
    <!-- `.empty-title` + `.empty-action`, like every other failed-load state.
         This was the one that reached for an inline `style="color: danger"`,
         which meant it alone ignored the theme's error treatment. -->
    <div class="empty-state">
      <p class="empty-title">{error}</p>
      <button
        class="empty-action"
        class:busy={manualLoads > 0}
        onclick={() => { if (manualLoads === 0) loadStats({ force: true }); }}
        aria-disabled={manualLoads > 0}
        aria-busy={manualLoads > 0}
      >
        {#if manualLoads > 0}<span class="spinner xs" aria-hidden="true"></span>{/if}
        {m.common_retry()}
      </button>
    </div>
  {:else if stats}
    <!-- Hero cards -->
    <div class="hero-row">
      <div class="stat-card hero-card">
        <div class="hero-icon down-icon" aria-hidden="true">
          <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
            <line x1="10" y1="3" x2="10" y2="15"/>
            <polyline points="5,10 10,15 15,10"/>
          </svg>
        </div>
        <div class="hero-body">
          <span class="value">{formatRate(stats.session_down_rate)}</span>
          <span class="label">{m.stats_download_rate()}</span>
          <span class="sub">{m.stats_average_peak({ average: formatRate(averageRate(stats.session_downloaded)), peak: formatRate(stats.session_peak_down_rate ?? 0) })}</span>
        </div>
      </div>
      <div class="stat-card hero-card">
        <div class="hero-icon up-icon" aria-hidden="true">
          <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
            <line x1="10" y1="17" x2="10" y2="5"/>
            <polyline points="5,10 10,5 15,10"/>
          </svg>
        </div>
        <div class="hero-body">
          <span class="value">{formatRate(stats.session_up_rate)}</span>
          <span class="label">{m.stats_upload_rate()}</span>
          <span class="sub">{m.stats_average_peak({ average: formatRate(averageRate(stats.session_uploaded)), peak: formatRate(stats.session_peak_up_rate ?? 0) })}</span>
        </div>
      </div>
      <div class="stat-card hero-card">
        <div class="hero-icon time-icon" aria-hidden="true">
          <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="10" cy="11" r="6.5"/>
            <line x1="10" y1="11" x2="10" y2="7"/>
            <line x1="10" y1="11" x2="13" y2="11"/>
            <line x1="8" y1="2.5" x2="12" y2="2.5"/>
          </svg>
        </div>
        <div class="hero-body">
          <span class="value">{formatElapsed(sessionTime)}</span>
          <span class="label">{m.stats_session_time()}</span>
        </div>
      </div>
      <div class="stat-card hero-card">
        <div class="hero-icon ratio-icon" aria-hidden="true">
          <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
            <line x1="6" y1="3.5" x2="6" y2="15"/>
            <polyline points="3.5,6 6,3.5 8.5,6"/>
            <line x1="14" y1="16.5" x2="14" y2="5"/>
            <polyline points="11.5,14 14,16.5 16.5,14"/>
          </svg>
        </div>
        <div class="hero-body">
          <span class="value {ratioTone(sessionRatio, stats.session_downloaded, stats.session_uploaded)}">{sessionRatioLabel}</span>
          <span class="term-row label">
            {m.stats_session_upload_ratio()}
            {@render termButton('ratio', m.stats_session_upload_ratio())}
          </span>
        </div>
      </div>
    </div>
    {@render termHelp('ratio', m.stats_ratio_help())}

    <RateGraph history={stats.rate_history} />

    <!-- Transfer summary -->
    <div class="section-row">
      <section class="card transfer-card">
        <div class="card-head">
          <span class="section-icon" aria-hidden="true">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <line x1="8" y1="2.5" x2="8" y2="11"/>
              <polyline points="4.5,7.5 8,11 11.5,7.5"/>
              <line x1="3" y1="13.5" x2="13" y2="13.5"/>
            </svg>
          </span>
          <h3>{m.stats_session_downloads()}</h3>
        </div>
        <div class="transfer-grid">
          <div class="big-stat">
            <span class="big-value down-color">{formatBytes(stats.session_downloaded)}</span>
            <span class="big-sub">{m.stats_transferred()}</span>
          </div>
          <div class="big-stat">
            <span class="big-value">{formatNumber(stats.session_completed_down)}</span>
            <span class="big-sub">{m.stats_completed()}</span>
          </div>
        </div>
      </section>

      <section class="card transfer-card">
        <div class="card-head">
          <span class="section-icon" aria-hidden="true">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <line x1="8" y1="13.5" x2="8" y2="5"/>
              <polyline points="4.5,8.5 8,5 11.5,8.5"/>
              <line x1="3" y1="2.5" x2="13" y2="2.5"/>
            </svg>
          </span>
          <h3>{m.stats_session_uploads()}</h3>
        </div>
        <div class="transfer-grid">
          <div class="big-stat">
            <span class="big-value up-color">{formatBytes(stats.session_uploaded)}</span>
            <span class="big-sub">{m.stats_transferred()}</span>
          </div>
          <div class="big-stat">
            <span class="big-value">{formatNumber(stats.session_completed_up)}</span>
            <span class="term-row">
              <span class="big-sub">{m.stats_completed_uploads()}</span>
              {@render termButton('whole-files', m.stats_completed_uploads())}
            </span>
          </div>
        </div>
        {@render termHelp('whole-files', m.stats_whole_files_help())}
        {#if stats.session_relayed > 0}
          {@render relayedLine(stats.session_relayed)}
        {/if}
      </section>
    </div>

    <!-- Cumulative -->
    <section class="card">
      <div class="card-head">
        <span class="section-icon" aria-hidden="true">
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="3,3 13,3 8,8 13,13 3,13"/>
          </svg>
        </span>
        <h3>{m.stats_all_time_totals()}</h3>
        {#if stats.stat_last_reset}
          <span
            class="head-aside"
            title={m.stats_cumulative_started_on({ when: formatDateTime(stats.stat_last_reset) })}
          >{m.stats_since({ date: formatSinceDate(stats.stat_last_reset) })}</span>
        {/if}
      </div>
      <div class="cum-grid">
        <div class="cum-item">
          <span class="cum-label">{m.stats_total_downloaded()}</span>
          <span class="cum-value down-color">{formatBytes(totalDown)}</span>
        </div>
        <div class="cum-item">
          <span class="cum-label">{m.stats_total_uploaded()}</span>
          <span class="cum-value up-color">{formatBytes(totalUp)}</span>
        </div>
        <div class="cum-item">
          <span class="cum-label">{m.stats_total_uptime()}</span>
          <span class="cum-value">{formatDuration(cumConnTime)}</span>
        </div>
        <div class="cum-item">
          <span class="cum-label">{m.stats_completed_downloads()}</span>
          <!-- cum_ excludes current session (DB snapshot at startup), so addition is intentional -->
          <span class="cum-value">{formatNumber(stats.cum_completed_down + stats.session_completed_down)}</span>
        </div>
        <div class="cum-item">
          <span class="term-row cum-label">
            {m.stats_completed_uploads()}
            {@render termButton('whole-files-total', m.stats_completed_uploads())}
          </span>
          <span class="cum-value">{formatNumber(stats.cum_completed_up + stats.session_completed_up)}</span>
        </div>
        <div class="cum-item">
          <span class="term-row cum-label">
            {m.stats_upload_download_ratio()}
            {@render termButton('ratio-total', m.stats_upload_download_ratio())}
          </span>
          <span class="cum-value {ratioTone(allTimeRatio, totalDown, totalUp)}">{allTimeRatioLabel}</span>
        </div>
        <div class="cum-item">
          <span class="cum-label">{m.stats_total_overhead()}</span>
          <span class="cum-value">{formatBytes(allTimeOverhead)}</span>
        </div>
        <div class="cum-item">
          <span class="term-row cum-label">
            {m.stats_relayed()}
            {@render termButton('relayed-total', m.stats_relayed())}
          </span>
          <span class="cum-value">{formatBytes((stats.cum_relayed ?? 0) + (stats.session_relayed ?? 0))}</span>
        </div>
      </div>
      {@render termHelp('whole-files-total', m.stats_whole_files_help())}
      {@render termHelp('ratio-total', m.stats_ratio_help())}
      {@render termHelp('relayed-total', m.stats_relayed_help())}
    </section>

    <!-- Overhead -->
    <section class="card">
      <div class="card-head">
        <span class="section-icon" aria-hidden="true">
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="9,1.5 4,9 8,9 7,14.5 12,7 8,7"/>
          </svg>
        </span>
        <h3>{m.stats_protocol_overhead()}</h3>
        <span class="head-aside">{m.stats_overhead_session_aside()} · {m.stats_overhead_total({ bytes: formatBytes(totalOverhead) })}</span>
      </div>

      <div
        class="overhead-bars"
        role="presentation"
        onpointerenter={() => (overheadPointed = true)}
        onpointerleave={() => (overheadPointed = false)}
        onfocusin={(e) => (overheadFocused = e.target instanceof Element && e.target.matches(':focus-visible'))}
        onfocusout={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) overheadFocused = false; }}
      >
        {#each overheadRows as row (row.key)}
          <div class="oh-row">
            <span class="term-row">
              <span class="oh-label" title={row.help}>{row.label}</span>
              {@render termButton(`oh-${row.key}`, row.label)}
            </span>
            <div class="oh-track">
              <div
                class="oh-fill {row.cls}"
                class:oh-nonzero={row.value > 0}
                style="width: {overheadPct(row.value)}%"
              ></div>
            </div>
            <span class="oh-value">{formatBytes(row.value)}</span>
          </div>
          {@render termHelp(`oh-${row.key}`, row.help)}
        {/each}
        {#if totalOverhead === 0}
          <p class="oh-empty">{m.stats_no_overhead()}</p>
        {/if}
      </div>

      <div class="overhead-session-row">
        <span class="oh-label">{m.stats_session_down_overhead()}</span>
        <span class="oh-value">{formatBytes(stats.session_down_overhead)}</span>
        <span class="oh-label">{m.stats_session_up_overhead()}</span>
        <span class="oh-value">{formatBytes(stats.session_up_overhead)}</span>
      </div>
    </section>

    <!--
      Peer reputation snapshot. Surfaces the in-memory
      `ReputationTracker` state: how many peers we have behavioural
      records for, how many are currently reputation-banned, and the
      total enforced IP-ban count (which also includes automatic IP
      bans — request flooding / corruption — that don't run through the
      per-user-hash tracker). Banned counts are coloured to draw
      attention — a non-zero value means we're actively filtering out
      misbehaving peers. Rendered only when we've had at least one
      successful fetch (`repStats != null`) so a transient backend
      hiccup doesn't make the row flash zeros and scare the user. When
      the fetch keeps failing, show an unavailable hint instead of
      hiding the section forever.
    -->
    {#if repStats}
      <section class="card">
        <div class="card-head">
          <span class="section-icon" aria-hidden="true">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <path d="M8 1.5 L2 4 V8 Q2 12.5 8 14.5 Q14 12.5 14 8 V4 Z"/>
              <polyline points="5.5,8 7.5,10 10.5,6"/>
            </svg>
          </span>
          <h3>{m.stats_peer_reputation()}</h3>
          {#if failedRepLoads < STALE_AFTER_FAILURES}
            <span class="head-aside">{m.stats_live_counters()}</span>
          {/if}
        </div>
        <p class="stale-hint rep-stale" class:quiet={failedRepLoads < STALE_AFTER_FAILURES} role="status">
          {failedRepLoads >= STALE_AFTER_FAILURES ? m.stats_reputation_stale({ time: formatClockTime(repLoadedAt) }) : ''}
        </p>
        <div class="reputation-row">
          <div class="rep-stat">
            <span class="term-row">
              <span class="rep-label" title={m.stats_tracked_peers_hint()}>{m.stats_tracked_peers()}</span>
              {@render termButton('rep-tracked', m.stats_tracked_peers())}
            </span>
            <span class="rep-value">{formatNumber(repStats.tracked_peers)}</span>
          </div>
          <div class="rep-stat">
            <span class="term-row">
              <span class="rep-label" title={m.stats_banned_peers_hint()}>{m.stats_banned_peers()}</span>
              {@render termButton('rep-banned-peers', m.stats_banned_peers())}
            </span>
            <span class="rep-value" class:rep-danger={repStats.banned_peers > 0}>
              {formatNumber(repStats.banned_peers)}
            </span>
          </div>
          <div class="rep-stat">
            <span class="term-row">
              <span class="rep-label" title={m.stats_banned_ips_hint()}>{m.stats_banned_ips()}</span>
              {@render termButton('rep-banned-ips', m.stats_banned_ips())}
            </span>
            <span class="rep-value" class:rep-danger={repStats.banned_ips > 0}>
              {formatNumber(repStats.banned_ips)}
            </span>
          </div>
        </div>
        {@render termHelp('rep-tracked', m.stats_tracked_peers_hint())}
        {@render termHelp('rep-banned-peers', m.stats_banned_peers_hint())}
        {@render termHelp('rep-banned-ips', m.stats_banned_ips_hint())}
      </section>
    {:else if failedRepLoads > 0}
      <section class="card">
        <div class="card-head">
          <span class="section-icon" aria-hidden="true">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <path d="M8 1.5 L2 4 V8 Q2 12.5 8 14.5 Q14 12.5 14 8 V4 Z"/>
              <polyline points="5.5,8 7.5,10 10.5,6"/>
            </svg>
          </span>
          <h3>{m.stats_peer_reputation()}</h3>
        </div>
        <p class="rep-unavailable">{m.stats_reputation_unavailable()}</p>
      </section>
    {/if}

  {/if}
</div>

<style>
  .page-content {
    padding: var(--page-padding);
    display: flex;
    flex-direction: column;
    gap: 16px;
    /* The cards below fold by the room the page has, not the window, which
       the sidebar shares: 478 px of it in the smallest window at the largest
       interface size. */
    container: stats / inline-size;
  }

  .stale-hint {
    margin: 0;
    font-size: var(--font-size-sm);
    color: var(--warning);
  }
  /* Nothing to say: there for screen readers, taking no room. */
  .stale-hint.quiet { position: absolute; margin: 0; }

  /* As a disabled button looks, under the pointer too. */
  .empty-action.busy,
  .header-actions .ghost.busy,
  .header-actions .ghost.busy:hover:not(:disabled) {
    background: var(--bg-disabled);
    color: var(--text-disabled);
    border-color: var(--border);
    box-shadow: none;
    opacity: 0.7;
    cursor: not-allowed;
  }

  /* ---- Hero row ---- */
  .hero-row {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
  }
  @container stats (max-width: 1080px) {
    .hero-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @container stats (max-width: 520px) {
    .hero-row { grid-template-columns: minmax(0, 1fr); }
  }
  /* The shared `.stat-card`, with an icon beside the number. */
  .hero-card {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  .hero-icon {
    width: 42px;
    height: 42px;
    border-radius: var(--radius-lg);
    display: flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }
  .hero-icon :global(svg) {
    width: 22px;
    height: 22px;
  }
  .down-icon  { background: color-mix(in srgb, var(--accent)  14%, transparent); color: var(--accent); }
  .up-icon    { background: color-mix(in srgb, var(--warning) 14%, transparent); color: var(--warning); }
  .time-icon  { background: color-mix(in srgb, var(--success) 14%, transparent); color: var(--success); }
  .ratio-icon { background: color-mix(in srgb, var(--stat-ratio) 14%, transparent); color: var(--stat-ratio); }
  .hero-body { display: flex; flex-direction: column; min-width: 0; }
  /* Wraps between a number and its unit rather than running out of the card. */
  .hero-card .value {
    margin-top: 0;
    overflow-wrap: anywhere;
  }
  .hero-card .sub {
    font-variant-numeric: tabular-nums;
  }
  .hero-card .label {
    margin-top: 2px;
  }

  /* ---- Section cards ---- */
  .card {
    background: var(--raised-bg);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    padding: 18px 20px;
    box-shadow: var(--raised-shadow);
  }
  .card-head {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 14px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border);
  }
  .card-head h3 {
    font-size: var(--font-size-base);
    font-weight: 600;
    color: var(--text-primary);
    margin: 0;
  }
  .section-icon {
    display: inline-flex;
    align-items: center;
    color: var(--text-secondary);
    opacity: 0.7;
  }
  .section-icon :global(svg) {
    width: 16px;
    height: 16px;
  }
  .head-aside {
    margin-left: auto;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }

  /* ---- Section row (side-by-side) ---- */
  .section-row {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
  }
  @container stats (max-width: 640px) {
    .section-row { grid-template-columns: minmax(0, 1fr); }
  }

  /* ---- Transfer cards ---- */
  .transfer-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
  }
  .big-stat { display: flex; flex-direction: column; align-items: center; text-align: center; min-width: 0; }
  .big-value {
    font-size: var(--font-size-2xl);
    font-weight: 700;
    color: var(--text-primary);
    font-variant-numeric: tabular-nums;
  }
  .big-sub {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    margin-top: 2px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }

  .transfer-card .term-help-text { margin-top: 12px; }
  .relayed-line {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 4px 12px;
    margin: 14px 0 0;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }
  .relayed-value {
    font-weight: 500;
    color: var(--text-primary);
    font-variant-numeric: tabular-nums;
  }

  .down-color { color: var(--accent); }
  .up-color   { color: var(--warning); }

  /* ---- Cumulative grid ---- */
  .cum-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 18px 24px;
  }
  @container stats (max-width: 860px) {
    .cum-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  .cum-grid ~ .term-help-text { margin-top: 14px; }
  .cum-item { display: flex; flex-direction: column; justify-content: space-between; }
  .cum-label {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    margin-bottom: 4px;
  }
  .cum-value {
    font-size: var(--font-size-lg);
    font-weight: 600;
    color: var(--text-primary);
    font-variant-numeric: tabular-nums;
  }

  .ratio-good { color: var(--success); }
  .ratio-low  { color: var(--warning); }

  /* ---- Overhead bars ---- */
  /* One grid for every row, so all bars start and end together and equal
     shares are equally long, whatever the labels. */
  .overhead-bars {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr) max-content;
    gap: 10px;
  }
  .overhead-bars > :global(p) { grid-column: 1 / -1; }
  .oh-row {
    display: grid;
    grid-column: 1 / -1;
    grid-template-columns: subgrid;
    align-items: center;
  }
  .oh-label {
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    white-space: nowrap;
  }
  /* Label and figure on one line, the bar under them. */
  @container stats (max-width: 520px) {
    .oh-row { grid-template-columns: minmax(0, 1fr) auto; row-gap: 6px; }
    .oh-track { grid-area: 2 / 1 / 3 / 3; }
    .oh-label { white-space: normal; }
  }
  .term-row {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .term-help {
    flex-shrink: 0;
    width: 15px;
    height: 15px;
    padding: 0;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--border);
    border-radius: 50%;
    background: transparent;
    color: var(--text-muted);
    font-size: 9px;
    font-weight: 700;
    line-height: 1;
  }
  .term-help:hover,
  .term-help[aria-expanded='true'] {
    background: transparent;
    color: var(--accent);
    border-color: var(--accent);
  }
  .term-help:focus-visible {
    outline-offset: 1px;
  }
  .term-help-text {
    margin: 0;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-secondary);
  }
  .reputation-row ~ .term-help-text {
    margin-top: 10px;
  }
  .oh-value {
    font-size: var(--font-size-sm);
    color: var(--text-primary);
    font-variant-numeric: tabular-nums;
    text-align: right;
    font-weight: 500;
  }
  .oh-track {
    height: 8px;
    background: var(--bg-tertiary);
    border-radius: var(--radius-pill);
    overflow: hidden;
  }
  .oh-fill {
    height: 100%;
    border-radius: var(--radius-pill);
    transition: width 0.4s ease;
  }
  /* Visible sliver only when the category contributed — a blanket
     min-width made every zero row look slightly active. */
  .oh-fill.oh-nonzero {
    min-width: 2px;
  }
  .oh-server { background: var(--accent); }
  .oh-kad    { background: var(--success); }
  .oh-srcex  { background: var(--warning); }
  .oh-freq   { background: var(--stat-ratio); }
  .oh-epx    { background: var(--ember-color); }
  .oh-ember-dht { background: var(--ember-dht-color); }
  .oh-empty {
    text-align: center;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
    padding: 8px 0;
  }

  .overhead-session-row {
    display: grid;
    grid-template-columns: auto auto auto auto;
    gap: 8px 20px;
    margin-top: 14px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    justify-content: start;
  }
  @container stats (max-width: 720px) {
    .overhead-session-row {
      grid-template-columns: minmax(0, 1fr) auto;
      justify-content: stretch;
    }
  }

  /* Reputation row on the statistics page. Stat pills side-by-side
     mirror the "total / active" pattern the overhead session row uses,
     keeping visual rhythm consistent across the page. Wraps so the
     third "Banned IPs" pill drops to a new line on narrow widths
     instead of overflowing the card. */
  .reputation-row {
    display: flex;
    flex-wrap: wrap;
    gap: 16px 32px;
    padding: 4px 0 2px;
  }
  .rep-stale { margin-bottom: 10px; }
  .rep-stat {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .rep-label {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    text-transform: uppercase;
    letter-spacing: 0.5px;
  }
  .rep-value {
    font-size: var(--font-size-xl);
    font-weight: 600;
    color: var(--text-primary);
    font-variant-numeric: tabular-nums;
  }
  .rep-value.rep-danger {
    color: var(--danger);
  }
  .rep-unavailable {
    margin: 0;
    padding: 4px 2px 2px;
    font-size: var(--font-size-sm);
    color: var(--text-muted);
  }
</style>
