<script lang="ts">
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import {
    getServerList,
    getConnectedServer,
    getLastServer,
    connectToServer,
    disconnectServer,
    addServer,
    removeServer,
    setServerStatic,
    setServerPriority,
    downloadServerMet,
    clearServerLogHistory,
  } from '$lib/api/server';
  import type { ServerInfo, ServerPriority } from '$lib/types';
  import { onMount, tick, untrack } from 'svelte';
  import { listen } from '@tauri-apps/api/event';
  import { fade } from 'svelte/transition';
  import { flip } from 'svelte/animate';
  import { prefersReducedMotion } from 'svelte/motion';
  import * as m from '$lib/paraglide/messages';
  import { translateError } from '$lib/i18n';
  import { serverMetDownloadedText } from '$lib/commandReplies';
  import { plural } from '$lib/plural';
  import {
    copyToClipboard,
    formatClockTime,
    formatCompactCount,
    formatNumber,
    withTimeout,
  } from '$lib/utils';
  import { ctxMenuPosition } from '$lib/actions/ctxMenu';
  import { menuKeydown, swallowKeyboardContextMenu } from '$lib/a11y';
  import { toastError } from '$lib/stores/toast';
  import { serverStatus } from '$lib/stores/network';
  import { serverLog, appendServerLog, clearServerLog } from '$lib/stores/serverLog';
  import { serverLogDetail, serverLogText } from '$lib/serverLogText';
  import IconX from '$lib/components/IconX.svelte';
  import { TableWindow } from '$lib/tableWindow.svelte';
  import { pickBestServer } from '$lib/bestServer';

  let servers: ServerInfo[] = $state([]);
  let connectedServer: ServerInfo | null = $state(null);
  let lastServer: { ip: string; port: number } | null = $state(null);
  let loading = $state(true);
  let error: string | null = $state(null);
  let successMsg: string | null = $state(null);
  let confirmRemoveAll = $state(false);
  /** Taken when the dialog opens: the list empties while it is still fading
   *  out, and a refresh while it is open must not widen what gets removed. */
  let removeAllSnapshot: ServerInfo[] = $state([]);
  let removeAllCount = $derived(removeAllSnapshot.length);
  let confirmRemoveOpen = $state(false);
  let pendingRemoveServers: ServerInfo[] = $state([]);

  // Add server form
  let newIp = $state('');
  let newPort = $state('4661');
  let newName = $state('');

  // Update server.met form. The default points at eMule Security's
  // curated "safe server list" — the same operator Ember already trusts
  // for ipfilter.zip (`commands/security.rs`) and nodes.dat
  // (`commands/settings.rs`). It's served over HTTPS (no MITM risk),
  // updated daily, and explicitly vetted against fake/spam servers.
  // Previously this was `http://www.gruk.org/server.met` — plain HTTP
  // and increasingly unreliable in 2026.
  let serverMetUrl = $state('https://upd.emule-security.org/server.met');
  let serverFilter = $state('');

  // Sorting — persisted to localStorage so a user who prefers
  // "Users, descending" or "Files, descending" doesn't have to re-pick
  // it every time they open the page or restart the app. Same approach
  // the library and search pages use for their filter/sort prefs.
  const SORT_PREFS_KEY = 'servers-sort-prefs';
  // Whitelist matches the columns the table renders + sorts on (see
  // `sortedServers` switch below). Any other persisted value is
  // ignored on load so a stale or hand-edited localStorage entry
  // can't break the table.
  const VALID_SORT_COLS = new Set([
    'name', 'ip', 'description', 'users', 'maxusers', 'files', 'maxfiles', 'failed', 'static',
    'priority',
  ]);
  let sortCol: string = $state('name');
  let sortAsc = $state(true);
  let sortPrefsLoaded = $state(false);

  function loadSortPrefs() {
    if (typeof localStorage === 'undefined') return;
    try {
      const raw = localStorage.getItem(SORT_PREFS_KEY);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === 'object') {
        if (typeof parsed.col === 'string' && VALID_SORT_COLS.has(parsed.col)) {
          sortCol = parsed.col;
        }
        if (typeof parsed.asc === 'boolean') {
          sortAsc = parsed.asc;
        }
      }
    } catch {
      // Corrupt entry — drop it so we don't keep failing every load.
      try { localStorage.removeItem(SORT_PREFS_KEY); } catch { /* ignore */ }
    }
  }

  // Persist whenever either field changes. Guarded by `sortPrefsLoaded`
  // so the initial defaults aren't written back over a saved value
  // before `loadSortPrefs()` has a chance to apply it.
  $effect(() => {
    void sortCol; void sortAsc;
    if (!sortPrefsLoaded || typeof localStorage === 'undefined') return;
    try {
      localStorage.setItem(SORT_PREFS_KEY, JSON.stringify({ col: sortCol, asc: sortAsc }));
    } catch { /* quota — non-fatal */ }
  });

  // Selection (multi-select support)
  let selectedServer: ServerInfo | null = $state(null);
  let selectedServers: Set<string> = $state(new Set());
  let lastClickedKey: string | null = $state(null);

  // Context menu
  let ctxMenu: { x: number; y: number; server: ServerInfo } | null = $state(null);
  let ctxMenuEl: HTMLDivElement | undefined = $state(undefined);
  /** The row a keyboard-opened menu came from, so Escape can hand focus back. */
  let ctxReturnFocus: HTMLElement | null = null;

  /** The connect request is on its way to the backend. That call returns as
   *  soon as the attempt is queued, so it says nothing about the handshake. */
  let connecting = $state(false);
  /** A connection is being set up: ours, or the backend's own auto-connect and
   *  reconnects. What the page shows, and what Cancel stops. */
  let showConnecting = $derived(!connectedServer && (connecting || $serverStatus === 'connecting'));
  // Monotonic id bumped whenever the user cancels/disconnects. A connect
  // attempt captures the current value and, if it has changed by the time the
  // (non-abortable) `connectToServer` IPC resolves, treats itself as cancelled
  // — suppressing its success/error UI and tearing down any connection that
  // landed after the user already hit Cancel.
  let connectGen = 0;
  let refreshInProgress = false;
  let pendingRefresh = false;
  let mounted = false;
  let logArea: HTMLDivElement | undefined = $state(undefined);

  // Follow the tail as lines arrive, and land at the tail on mount so
  // returning to the tab shows the newest messages rather than the oldest
  // surviving one. Suspended while the user has scrolled up, which only
  // became possible to do usefully now that the history outlives the page —
  // yanking them back to the bottom mid-read would undo the fix.
  const STICK_TO_BOTTOM_SLACK_PX = 24;
  let logScrollSettled = false;
  $effect(() => {
    // Track length only: re-running per entry would re-read the scroll
    // position after the user moved and defeat the scrolled-up check.
    const count = $serverLog.length;
    const el = logArea;
    if (!el || count === 0) return;
    if (logScrollSettled) {
      const distanceFromBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
      if (distanceFromBottom > STICK_TO_BOTTOM_SLACK_PX) return;
    }
    // First run for this mount: the pane opens at scrollTop 0, which for a
    // session's worth of restored history is the oldest line, so jump to the
    // tail unconditionally before the slack check starts applying.
    logScrollSettled = true;
    requestAnimationFrame(() => {
      if (logArea) logArea.scrollTop = logArea.scrollHeight;
    });
  });

  // The log pane's height, dragged from the bar above it and remembered across
  // launches. `null` until the user drags: the pane then keeps its default
  // sizing (fits its content, up to 30% of the layout).
  const LOG_HEIGHT_KEY = 'servers-log-height';
  const LOG_MIN_HEIGHT = 100;
  const LOG_MAX_HEIGHT = 520;
  /** The server list above always keeps at least this much. */
  const LIST_MIN_HEIGHT = 200;
  const LOG_KEY_STEP = 24;

  function loadLogHeight(): number | null {
    try {
      const n = Number(localStorage.getItem(LOG_HEIGHT_KEY));
      return Number.isFinite(n) && n >= LOG_MIN_HEIGHT ? n : null;
    } catch {
      return null;
    }
  }

  let layoutHeight = $state(0);
  let logHeight: number | null = $state(loadLogHeight());
  let logResizing = $state(false);

  /** Largest height the pane may take right now, so a shrunken window can
   *  never leave the server list with no room. Before the layout has been
   *  measured (0) only the fixed ceiling applies, so a saved height does not
   *  flash at the minimum on the first frame. */
  let logMaxHeight = $derived(
    layoutHeight > 0
      ? Math.max(LOG_MIN_HEIGHT, Math.min(LOG_MAX_HEIGHT, layoutHeight - LIST_MIN_HEIGHT))
      : LOG_MAX_HEIGHT,
  );
  let shownLogHeight = $derived(
    logHeight === null ? null : Math.min(Math.max(logHeight, LOG_MIN_HEIGHT), logMaxHeight),
  );

  function saveLogHeight() {
    if (logHeight === null) return;
    try { localStorage.setItem(LOG_HEIGHT_KEY, String(Math.round(logHeight))); } catch { /* quota — non-fatal */ }
  }

  function clampLogHeight(h: number): number {
    return Math.min(Math.max(h, LOG_MIN_HEIGHT), logMaxHeight);
  }

  let logLowerEl: HTMLDivElement | undefined = $state(undefined);

  function startLogResize(e: PointerEvent) {
    if (e.button !== 0 || !logLowerEl) return;
    e.preventDefault();
    const handle = e.currentTarget as HTMLElement;
    const startY = e.clientY;
    const startHeight = logLowerEl.getBoundingClientRect().height;
    logResizing = true;
    handle.setPointerCapture(e.pointerId);
    const onMove = (ev: PointerEvent) => {
      // Dragging up grows the pane, since it hangs from the bottom edge.
      logHeight = clampLogHeight(startHeight + (startY - ev.clientY));
    };
    const onEnd = () => {
      handle.removeEventListener('pointermove', onMove);
      handle.removeEventListener('pointerup', onEnd);
      handle.removeEventListener('pointercancel', onEnd);
      logResizing = false;
      saveLogHeight();
    };
    handle.addEventListener('pointermove', onMove);
    handle.addEventListener('pointerup', onEnd);
    handle.addEventListener('pointercancel', onEnd);
  }

  function logResizeKey(e: KeyboardEvent) {
    const current = logHeight ?? logLowerEl?.getBoundingClientRect().height ?? LOG_MIN_HEIGHT;
    let next: number | null = null;
    if (e.key === 'ArrowUp') next = current + LOG_KEY_STEP;
    else if (e.key === 'ArrowDown') next = current - LOG_KEY_STEP;
    else if (e.key === 'Home') next = LOG_MIN_HEIGHT;
    else if (e.key === 'End') next = logMaxHeight;
    if (next === null) return;
    e.preventDefault();
    logHeight = clampLogHeight(next);
    saveLogHeight();
  }

  /// Clears the view and the backend's replay buffer. Without the second half,
  /// the next reload would hand the cleared lines straight back.
  function clearLog() {
    clearServerLog();
    void clearServerLogHistory().catch(() => {
      // The visible log is already clear, which is what was asked for.
    });
  }

  onMount(() => {
    mounted = true;
    // Restore the user's sort choice BEFORE the first refresh paints
    // so the initial table render is already in their preferred order
    // rather than flashing the default "name asc" first.
    loadSortPrefs();
    sortPrefsLoaded = true;
    refresh();
    // Skip while hidden, matching the shared stats poll and the KAD page.
    const interval = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      refresh();
    }, 5000);

    const unlisteners: Array<() => void> = [];
    let destroyed = false;

    // `server-log` is deliberately NOT listened to here: the log is collected
    // by the network store for the app's lifetime (see `stores/serverLog.ts`),
    // because this component is destroyed on every tab switch and took the
    // history with it.
    (async () => {
      let u1: (() => void) | null = null;
      try {
        u1 = await listen<{ status: 'connected' | 'connecting' | 'disconnected' }>('server-status-changed', (_event) => {
          if (!mounted) return;
          refresh();
        });
        if (destroyed) { u1(); return; }
        unlisteners.push(u1);
      } catch (e) {
        console.warn('servers: failed to register server event listeners', e);
        if (u1) u1();
      }
    })();

    return () => {
      mounted = false;
      destroyed = true;
      clearInterval(interval);
      clearTimeout(flashTimer);
      for (const u of unlisteners) u();
    };
  });

  /** Callers whose refresh was queued behind one in flight, settled by the re-run. */
  let pendingRefreshWaiters: (() => void)[] = [];

  async function refresh(): Promise<void> {
    if (!mounted) return;
    if (refreshInProgress) {
      pendingRefresh = true;
      // Settled by the re-run, not now: the manual Refresh reports success
      // when this returns, and the pass in flight may predate the click.
      return new Promise((resolve) => pendingRefreshWaiters.push(resolve));
    }
    refreshInProgress = true;
    pendingRefresh = false;
    try {
      const [list, connected, last] = await Promise.allSettled([
        withTimeout(getServerList(), 'get_server_list', 4000),
        withTimeout(getConnectedServer(), 'get_connected_server', 4000),
        withTimeout(getLastServer(), 'get_last_server', 4000),
      ]);
      if (!mounted) return;
      // Only a hint for "Connect to best server", which ranks without it.
      if (last.status === 'fulfilled') lastServer = last.value;
      let hadFailure = false;
      if (list.status === 'fulfilled') {
        servers = list.value;
      } else {
        hadFailure = true;
      }
      if (connected.status === 'fulfilled') {
        connectedServer = connected.value;
      } else {
        hadFailure = true;
      }
      // Only clear the error this poll raised: validation, connect and
      // remove failures also live in `error`, and the 5 s poll would
      // otherwise wipe them before they were read.
      if (hadFailure) {
        // Not over an error the user has yet to read; this one recurs.
        if (!error) error = m.servers_refresh_failed();
      } else if (error === m.servers_refresh_failed()) {
        error = null;
      }
    } catch (e: unknown) {
      error = toErrorMsg(e);
    } finally {
      loading = false;
      refreshInProgress = false;
      const waiters = pendingRefreshWaiters;
      pendingRefreshWaiters = [];
      const settle = () => waiters.forEach((resolve) => resolve());
      if (pendingRefresh && mounted) {
        pendingRefresh = false;
        void refresh().finally(settle);
      } else {
        settle();
      }
    }
  }

  function toErrorMsg(e: unknown): string {
    return translateError(e, m.error_operation_failed());
  }

  let flashTimer: ReturnType<typeof setTimeout> | undefined;
  function flash(msg: string) {
    error = null;
    successMsg = msg;
    clearTimeout(flashTimer);
    flashTimer = setTimeout(() => { if (mounted) successMsg = null; }, 4000);
  }

  function log(msg: string) {
    appendServerLog(msg);
  }

  function formatLogTime(at: number): string {
    return formatClockTime(at / 1000);
  }

  async function handleConnect(server?: ServerInfo) {
    const target = server || selectedServer;
    if (!target) return;
    if (connecting) return;
    if (connectedServer?.ip === target.ip && connectedServer?.port === target.port) {
      flash(m.servers_already_connected({ name: target.name || target.ip, port: target.port }));
      return;
    }
    const gen = ++connectGen;
    connecting = true;
    error = null;
    try {
      // The backend logs leaving the server we are with, unless it refuses.
      await connectToServer(target.ip, target.port);
      if (gen !== connectGen) {
        // The user hit Cancel while this connect was in flight. `connectToServer`
        // can't be aborted mid-call, so undo any connection that completed after
        // the cancel and stay quiet (no success log/state for an aborted action).
        // Skip the teardown if a newer connect is already in progress
        // (`connecting === true`): that attempt now owns the single server
        // connection, and disconnecting here would kill the one it's
        // establishing.
        if (!connecting) {
          try {
            await disconnectServer();
          } catch (e: unknown) {
            // Left alone, the attempt the user cancelled would finish anyway.
            error = toErrorMsg(e);
          }
        }
        return;
      }
    } catch (e: unknown) {
      if (gen !== connectGen) return; // cancelled — suppress the stale error
      const msg = toErrorMsg(e);
      error = msg;
      log(m.servers_log_connection_failed({ error: msg }));
    } finally {
      if (gen === connectGen) connecting = false;
    }
  }

  async function handleDisconnect() {
    error = null;
    // Invalidate any in-flight connect so its result is undone/ignored, and
    // reflect the cancellation in the UI immediately rather than waiting for
    // the connect IPC to resolve.
    connectGen++;
    connecting = false;
    const prev = connectedServer;
    try {
      await disconnectServer();
      const msg = prev ? m.servers_disconnected() : m.servers_connect_cancelled();
      log(msg);
      flash(msg);
      await refresh();
      if (!selectedServer && prev) {
        const key = serverKey(prev);
        const found = servers.find(s => serverKey(s) === key);
        if (found) {
          selectedServer = found;
          selectedServers = new Set([key]);
          lastClickedKey = key;
        }
      }
    } catch (e: unknown) {
      error = toErrorMsg(e);
    }
  }

  // Accept either a dotted-quad IPv4 (with valid 0-255 octets) or a
  // syntactically-valid DNS hostname. This rejects obvious garbage (spaces,
  // control chars, empty labels) before the IPC round-trip; the backend still
  // performs the authoritative resolution/validation.
  function isValidServerHost(host: string): boolean {
    if (host.length === 0 || host.length > 253) return false;
    const octets = host.split('.');
    if (octets.length === 4 && octets.every(p => {
      const n = Number(p);
      return Number.isInteger(n) && n >= 0 && n <= 255 && p === String(n);
    })) {
      return true;
    }
    return /^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/.test(host);
  }

  let addingServer = $state(false);
  let updatingMet = $state(false);

  async function handleAddServer() {
    if (addingServer) return;
    const ip = newIp.trim();
    const portStr = newPort.trim();
    // Digits only: `parseInt` alone reads "80abc" as 80 and "4661.9" as 4661.
    const portNum = !portStr ? 4661 : /^\d{1,5}$/.test(portStr) ? Number(portStr) : NaN;
    const name = newName.trim();

    if (!ip) {
      error = m.servers_validation_ip_required();
      return;
    }
    if (!isValidServerHost(ip)) {
      error = m.servers_validation_ip_invalid();
      return;
    }
    if (isNaN(portNum) || portNum < 1 || portNum > 65535) {
      error = m.servers_validation_port_range();
      return;
    }
    const port = portNum;

    error = null;
    addingServer = true;
    try {
      await addServer(ip, port, name);
      const msg = m.servers_added({ address: `${ip}:${port}` });
      log(msg);
      flash(msg);
      newIp = '';
      newPort = '4661';
      newName = '';
      await refresh();
    } catch (e: unknown) {
      error = toErrorMsg(e);
    } finally {
      addingServer = false;
    }
  }

  function handleRemoveServer(server: ServerInfo) {
    pendingRemoveServers = [server];
    confirmRemoveOpen = true;
  }

  async function doRemoveServer(server: ServerInfo) {
    error = null;
    try {
      await removeServer(server.ip, server.port);
      const msg = m.servers_removed_one({ count: 1 });
      log(msg);
      flash(msg);
      const key = serverKey(server);
      if (selectedServers.has(key)) {
        const next = new Set(selectedServers);
        next.delete(key);
        selectedServers = next;
      }
      if (selectedServer?.ip === server.ip && selectedServer?.port === server.port) {
        selectedServer = null;
      }
      if (lastClickedKey === key) lastClickedKey = null;
      await refresh();
    } catch (e: unknown) {
      error = toErrorMsg(e);
    }
  }

  /** Sort key for the Priority column: Low < Normal < High. */
  function priorityRank(priority: ServerPriority): number {
    return priority === 'high' ? 2 : priority === 'low' ? 0 : 1;
  }

  function priorityLabel(priority: ServerPriority): string {
    return priority === 'high'
      ? m.servers_priority_high()
      : priority === 'low'
        ? m.servers_priority_low()
        : m.servers_priority_normal();
  }

  /**
   * Mark a server static, or let it become prunable again.
   *
   * Applies to the whole selection when there is one, like Remove does — the
   * reason to reach for this is usually a batch just imported from a
   * downloaded server.met.
   */
  async function applyStatic(target: ServerInfo, isStatic: boolean) {
    const targets = contextTargets(target);
    error = null;
    try {
      for (const server of targets) {
        await setServerStatic(server.ip, server.port, isStatic);
      }
      flash(isStatic ? m.servers_marked_static() : m.servers_unmarked_static());
      await refresh();
    } catch (e: unknown) {
      error = toErrorMsg(e);
    }
  }

  async function applyPriority(target: ServerInfo, priority: ServerPriority) {
    const targets = contextTargets(target);
    error = null;
    try {
      for (const server of targets) {
        await setServerPriority(server.ip, server.port, priority);
      }
      flash(m.servers_priority_set({ priority: priorityLabel(priority) }));
      await refresh();
    } catch (e: unknown) {
      error = toErrorMsg(e);
    }
  }

  /**
   * The rows a context-menu action applies to: the whole selection, or just
   * the right-clicked row when it stands alone.
   *
   * `target` is passed in rather than read back off `ctxMenu`, because these
   * actions run after `closeContextMenu()` has already cleared it.
   * `handleContextMenu` guarantees the right-clicked row is part of the
   * selection, so a multi-row selection always includes it.
   */
  function contextTargets(target: ServerInfo): ServerInfo[] {
    const selected = servers.filter((s) => selectedServers.has(serverKey(s)));
    return selected.length > 1 ? selected : [target];
  }

  function handleRemoveAll() {
    removeAllSnapshot = [...servers];
    confirmRemoveAll = true;
  }

  // Each removeServer() takes a slot in the backend's bounded network command
  // channel and triggers a synchronous server.met re-serialization there, so an
  // unbounded fan-out over a large imported list can surface "Network busy" on
  // an operation that should simply succeed.
  const REMOVE_SERVER_CONCURRENCY = 8;
  async function removeServersBounded(list: ServerInfo[]) {
    const results: PromiseSettledResult<unknown>[] = [];
    for (let i = 0; i < list.length; i += REMOVE_SERVER_CONCURRENCY) {
      results.push(
        ...(await Promise.allSettled(
          list.slice(i, i + REMOVE_SERVER_CONCURRENCY).map((s) => removeServer(s.ip, s.port)),
        )),
      );
    }
    return results;
  }

  async function doRemoveAll() {
    error = null;
    const results = await removeServersBounded(removeAllSnapshot);
    const removed = results.filter((r) => r.status === 'fulfilled').length;
    const failedCount = results.filter((r) => r.status === 'rejected').length;
    selectedServer = null;
    selectedServers = new Set();
    lastClickedKey = null;
    const msg = plural(removed, {
      one: () => m.servers_removed_one({ count: removed }),
      oneShowsCount: true,
      other: () => m.servers_removed_other({ count: removed }),
    });
    log(msg);
    if (failedCount > 0) {
      error = m.servers_removed_with_failures({ message: msg, failed: failedCount });
    } else {
      flash(msg);
    }
    await refresh();
  }

  async function handleUpdateServerMet() {
    if (updatingMet) return;
    const url = serverMetUrl.trim();
    if (!url || !url.includes('://')) {
      error = m.servers_validation_met_url();
      return;
    }
    error = null;
    updatingMet = true;
    log(m.servers_log_downloading_met({ url }));
    try {
      const msg = serverMetDownloadedText(await downloadServerMet(url));
      flash(msg);
      log(msg);
      await refresh();
    } catch (e: unknown) {
      const msg = toErrorMsg(e);
      error = msg;
      log(m.servers_log_failed({ error: msg }));
    } finally {
      updatingMet = false;
    }
  }

  function serverKey(s: ServerInfo): string {
    return `${s.ip}:${s.port}`;
  }

  function handleDoubleClick(server: ServerInfo) {
    handleConnect(server);
  }

  function selectServer(server: ServerInfo, e: MouseEvent | KeyboardEvent) {
    const key = serverKey(server);
    if (e.ctrlKey || e.metaKey) {
      const next = new Set(selectedServers);
      if (next.has(key)) next.delete(key); else next.add(key);
      selectedServers = next;
      if (next.has(key)) {
        selectedServer = server;
      } else if (next.size === 0) {
        selectedServer = null;
      } else if (selectedServer && serverKey(selectedServer) === key) {
        // Deselected the active row while others remain selected — promote
        // another still-selected server so Connect doesn't target a row the
        // user just unselected. (Keep current selection when an *other* row
        // is toggled off.)
        selectedServer = servers.find((s) => next.has(serverKey(s))) ?? null;
      }
      if (next.size === 0) lastClickedKey = null;
      else lastClickedKey = key;
    } else if (e.shiftKey && lastClickedKey) {
      const keys = filteredServers.map(serverKey);
      const startIdx = keys.indexOf(lastClickedKey);
      const endIdx = keys.indexOf(key);
      if (startIdx >= 0 && endIdx >= 0) {
        const lo = Math.min(startIdx, endIdx);
        const hi = Math.max(startIdx, endIdx);
        const next = new Set(selectedServers);
        for (let i = lo; i <= hi; i++) next.add(keys[i]);
        selectedServers = next;
      }
      selectedServer = server;
    } else {
      selectedServers = new Set([key]);
      selectedServer = server;
      lastClickedKey = key;
    }
  }

  function isSelected(server: ServerInfo): boolean {
    return selectedServers.has(serverKey(server));
  }

  function isConnected(server: ServerInfo): boolean {
    return connectedServer?.ip === server.ip && connectedServer?.port === server.port;
  }

  function handleContextMenu(e: MouseEvent, server: ServerInfo) {
    e.preventDefault();
    ctxReturnFocus = null;
    const key = serverKey(server);
    if (!selectedServers.has(key)) {
      selectedServers = new Set([key]);
      selectedServer = server;
      lastClickedKey = key;
    }
    ctxMenu = { x: e.clientX, y: e.clientY, server };
  }

  function handleRowKeydown(e: KeyboardEvent, server: ServerInfo) {
    // Leave the row's own buttons (the ✕) their native keyboard behavior.
    if (e.target !== e.currentTarget) return;
    if (e.key === 'Enter') {
      e.preventDefault();
      void handleConnect(server);
    } else if (e.key === ' ') {
      e.preventDefault();
      selectServer(server, e);
    } else if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
      e.preventDefault();
      e.stopPropagation();
      swallowKeyboardContextMenu();
      const row = e.currentTarget as HTMLElement;
      const rect = row.getBoundingClientRect();
      handleContextMenu(
        new MouseEvent('contextmenu', {
          clientX: rect.left + Math.min(24, rect.width / 2),
          clientY: rect.top + Math.min(16, rect.height / 2),
        }),
        server,
      );
      // The menu is rendered at the end of the page, so without this a
      // keyboard user would have to Tab through everything to reach it.
      ctxReturnFocus = row;
      void tick().then(() => ctxMenuEl?.querySelector<HTMLButtonElement>('.ctx-item')?.focus());
    } else {
      const index = serverIndexByKey.get(serverKey(server));
      const target = index === undefined ? null : rowNavTarget(index, e.key);
      if (target === null) return;
      e.preventDefault();
      void focusServerRow(target);
    }
  }

  function closeContextMenu() {
    ctxMenu = null;
    ctxReturnFocus = null;
  }

  async function ctxAction(action: string) {
    const target = ctxMenu?.server;
    const returnTo = ctxReturnFocus;
    closeContextMenu();
    if (returnTo?.isConnected) returnTo.focus();
    if (action === 'connect' && target) {
      await handleConnect(target);
    } else if (action === 'disconnect') {
      await handleDisconnect();
    } else if (action === 'remove') {
      await handleRemoveSelected();
    } else if (action === 'copy_ip' && target) {
      await copyOrWarn(`${target.ip}:${target.port}`, m.servers_copied_clipboard());
    } else if (action === 'copy_ed2k' && target) {
      await copyOrWarn(`ed2k://|server|${target.ip}|${target.port}|/`, m.servers_copied_ed2k());
    } else if (action === 'make_static' && target) {
      await applyStatic(target, true);
    } else if (action === 'clear_static' && target) {
      await applyStatic(target, false);
    } else if (action === 'priority_high' && target) {
      await applyPriority(target, 'high');
    } else if (action === 'priority_normal' && target) {
      await applyPriority(target, 'normal');
    } else if (action === 'priority_low' && target) {
      await applyPriority(target, 'low');
    }
  }

  /**
   * Copy with an outcome either way.
   *
   * Both context-menu copies were `try { … } catch {}`: on a denied clipboard
   * permission the menu closed, nothing was copied, and nothing said so —
   * indistinguishable from a successful copy until the user pasted. Goes
   * through the shared helper so the `execCommand` fallback applies here too.
   */
  async function copyOrWarn(text: string, okMessage: string) {
    if (await copyToClipboard(text)) {
      flash(okMessage);
    } else {
      toastError(m.kad_clipboard_unavailable());
    }
  }

  function handleRemoveSelected() {
    pendingRemoveServers = servers.filter(s => selectedServers.has(serverKey(s)));
    if (pendingRemoveServers.length > 0) confirmRemoveOpen = true;
  }

  async function doRemoveSelected(toRemove: ServerInfo[]) {
    error = null;
    const results = await removeServersBounded(toRemove);
    const count = results.filter((r) => r.status === 'fulfilled').length;
    const failedCount = results.filter((r) => r.status === 'rejected').length;
    selectedServers = new Set();
    selectedServer = null;
    lastClickedKey = null;
    const removedMsg = plural(count, {
      one: () => m.servers_removed_one({ count }),
      oneShowsCount: true,
      other: () => m.servers_removed_other({ count }),
    });
    log(removedMsg);
    // Mirror doRemoveAll: surface failures instead of flashing a success
    // toast when some (or all) removals were rejected.
    if (failedCount > 0) {
      error = m.servers_removed_with_failures({ message: removedMsg, failed: failedCount });
    } else if (count > 0) {
      flash(removedMsg);
    }
    await refresh();
  }

  // `pendingRemoveServers` is left as it is (the next open replaces it): the
  // dialog still shows its count while fading out, which read "Remove 0 servers".
  async function confirmPendingRemoval() {
    const pending = pendingRemoveServers;
    if (pending.length === 1) await doRemoveServer(pending[0]);
    else if (pending.length > 1) await doRemoveSelected(pending);
  }

  function toggleSort(col: string) {
    if (sortCol === col) sortAsc = !sortAsc;
    else { sortCol = col; sortAsc = true; }
  }

  function sortIndicator(col: string): string {
    if (sortCol !== col) return ' \u00A0';
    return sortAsc ? ' \u25B2' : ' \u25BC';
  }

  function ariaSortValue(col: string): 'ascending' | 'descending' | 'none' {
    if (sortCol !== col) return 'none';
    return sortAsc ? 'ascending' : 'descending';
  }

  function sortOnKey(e: KeyboardEvent, fn: () => void) {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fn(); }
  }

  /** Order two advertised limits, keeping "not advertised" (0) at the bottom
   *  whichever way the column is sorted. Returns a value that, once the
   *  caller's ascending/descending flip is applied, still places 0 last. */
  function compareLimit(a: number, b: number): number {
    if (a === b) return 0;
    if (a === 0) return sortAsc ? 1 : -1;
    if (b === 0) return sortAsc ? -1 : 1;
    return a - b;
  }

  let sortedServers = $derived.by(() => {
    const sorted = [...servers];
    sorted.sort((a, b) => {
      let cmp = 0;
      switch (sortCol) {
        case 'name': cmp = a.name.localeCompare(b.name); break;
        case 'ip': {
          const pa = a.ip.split('.').map(Number);
          const pb = b.ip.split('.').map(Number);
          const aIsIPv4 = pa.length === 4 && pa.every(n => !isNaN(n));
          const bIsIPv4 = pb.length === 4 && pb.every(n => !isNaN(n));
          if (aIsIPv4 && bIsIPv4) {
            for (let i = 0; i < 4 && cmp === 0; i++) cmp = pa[i] - pb[i];
          } else {
            cmp = a.ip.localeCompare(b.ip);
          }
          if (cmp === 0) cmp = a.port - b.port;
          break;
        }
        case 'description': cmp = a.description.localeCompare(b.description); break;
        case 'users': cmp = a.user_count - b.user_count; break;
        // Servers that don't advertise a limit report 0. Sort those last in
        // both directions rather than letting them monopolise the "smallest
        // capacity" end, where they would bury the small servers the column
        // exists to find.
        case 'maxusers': cmp = compareLimit(a.max_users, b.max_users); break;
        case 'files': cmp = a.file_count - b.file_count; break;
        case 'maxfiles': cmp = compareLimit(perUserFileLimit(a), perUserFileLimit(b)); break;
        case 'failed': cmp = a.fail_count - b.fail_count; break;
        case 'static': cmp = Number(a.is_static) - Number(b.is_static); break;
        // By what the priority *means* — Low, Normal, High — not by the
        // name, which would sort High before Low alphabetically.
        case 'priority': cmp = priorityRank(a.priority) - priorityRank(b.priority); break;
      }
      return sortAsc ? cmp : -cmp;
    });
    return sorted;
  });

  let filteredServers = $derived.by(() => {
    const query = serverFilter.trim().toLowerCase();
    if (!query) return sortedServers;
    return sortedServers.filter((server) => {
      const target = `${server.name} ${server.ip}:${server.port} ${server.description}`.toLowerCase();
      return target.includes(query);
    });
  });

  // A server.met from one of the big lists runs to thousands of entries, each a
  // row of a dozen cells; only the ones near the viewport are mounted. Lists
  // this short or shorter render whole and keep their row animations.
  const serverWindow = new TableWindow(() => filteredServers.length, {
    minRows: 150,
    rowHeight: 30,
    rowSelector: 'tr.server-row',
  });
  let windowedServers = $derived(serverWindow.slice(filteredServers));
  let serverIndexByKey = $derived(new Map(filteredServers.map((s, i) => [serverKey(s), i])));

  // Roving tabindex: only the mounted rows exist to tab through, so the table
  // is a single tab stop and the arrow keys walk the whole list instead.
  let focusedKey: string | null = $state(null);

  function isMountedIndex(index: number | undefined): boolean {
    return index !== undefined && index >= serverWindow.start && index < serverWindow.end;
  }

  let tabStopKey = $derived.by(() => {
    const preferred = [focusedKey, selectedServer && serverKey(selectedServer)].find(
      (key): key is string => !!key && isMountedIndex(serverIndexByKey.get(key)),
    );
    return preferred ?? (windowedServers[0] ? serverKey(windowedServers[0]) : null);
  });

  const ROW_PAGE = 10;

  function rowNavTarget(from: number, key: string): number | null {
    const last = filteredServers.length - 1;
    switch (key) {
      case 'ArrowDown': return Math.min(last, from + 1);
      case 'ArrowUp': return Math.max(0, from - 1);
      case 'PageDown': return Math.min(last, from + ROW_PAGE);
      case 'PageUp': return Math.max(0, from - ROW_PAGE);
      case 'Home': return 0;
      case 'End': return last;
      default: return null;
    }
  }

  function mountedServerRow(index: number): HTMLElement | undefined {
    if (!isMountedIndex(index)) return undefined;
    return serverWindow.body?.querySelectorAll<HTMLElement>('tr.server-row')[index - serverWindow.start];
  }

  async function focusServerRow(index: number) {
    const server = filteredServers[index];
    if (!server) return;
    focusedKey = serverKey(server);
    const headerHeight = serverWindow.body?.closest('table')?.tHead?.getBoundingClientRect().height ?? 0;
    serverWindow.reveal(index, headerHeight);
    await tick();
    mountedServerRow(index)?.focus({ preventScroll: serverWindow.active });
  }

  // Scrolling the focused row out of the window unmounts it, which would drop
  // focus to the document. Hold focus on the scroller until it is back.
  let parkedKey: string | null = null;

  $effect.pre(() => {
    const start = serverWindow.start;
    const end = serverWindow.end;
    const indexByKey = serverIndexByKey;
    untrack(() => {
      const active = document.activeElement;
      const row = active instanceof HTMLElement ? active.closest('tr.server-row') : null;
      if (!row || !serverWindow.body?.contains(row) || !focusedKey) return;
      const index = indexByKey.get(focusedKey);
      if (index !== undefined && index >= start && index < end) return;
      parkedKey = focusedKey;
      serverWindow.scroller?.focus({ preventScroll: true });
    });
  });

  $effect(() => {
    void serverWindow.start;
    void serverWindow.end;
    void serverIndexByKey;
    untrack(() => {
      if (!parkedKey || document.activeElement !== serverWindow.scroller) return;
      const index = serverIndexByKey.get(parkedKey);
      const row = index === undefined ? undefined : mountedServerRow(index);
      if (!row) return;
      parkedKey = null;
      row.focus({ preventScroll: true });
    });
  });

  function handleTableWrapKeydown(e: KeyboardEvent) {
    if (e.target !== e.currentTarget || !parkedKey) return;
    // A parked server that a filter or refresh has since removed has no index;
    // walk from just above the list rather than leave the keys dead.
    const target = rowNavTarget(serverIndexByKey.get(parkedKey) ?? -1, e.key);
    if (target === null || target < 0) return;
    e.preventDefault();
    void focusServerRow(target);
  }

  function formatCount(n: number): string {
    if (n === 0) return '\u2014';
    return formatCompactCount(n);
  }

  /** The per-user file limit to show for a server.
   *
   *  The soft limit is the one that actually bites — eMule caps what it offers
   *  at `min(soft, 200)` — but a server may advertise only a hard limit, and
   *  reporting "no limit" for one that has stated a cap of 5,000 is the wrong
   *  answer. Falls back so the column says something whenever the server said
   *  anything. */
  function perUserFileLimit(server: ServerInfo): number {
    return server.soft_files || server.hard_files;
  }

  /** Fraction of the server's user capacity currently in use, or null when the
   *  server doesn't advertise a capacity (most don't). */
  function userCapacityRatio(server: ServerInfo): number | null {
    if (server.max_users === 0 || server.user_count === 0) return null;
    return server.user_count / server.max_users;
  }

  // The point of knowing the capacity is knowing when a server is about to run
  // out of it, so flag the last tenth rather than making the user divide two
  // columns in their head on every row.
  const NEAR_CAPACITY_RATIO = 0.9;

  function isNearUserCapacity(server: ServerInfo): boolean {
    const ratio = userCapacityRatio(server);
    return ratio !== null && ratio >= NEAR_CAPACITY_RATIO;
  }

  function capacityHint(server: ServerInfo): string | undefined {
    const ratio = userCapacityRatio(server);
    if (ratio === null) return undefined;
    return m.servers_capacity_used({ percent: Math.min(100, Math.round(ratio * 100)) });
  }

  function handleKeydownAdd(e: KeyboardEvent) {
    if (e.key === 'Enter') handleAddServer();
  }

  function handleKeydownMet(e: KeyboardEvent) {
    if (e.key === 'Enter') handleUpdateServerMet();
  }

  let selectionCount = $derived(selectedServers.size);
  let failedServerCount = $derived(servers.filter((s) => s.fail_count >= 3).length);
  /** What Connect does with no row picked. */
  let bestServer = $derived(pickBestServer(servers, lastServer));
  let totalListedUsers = $derived(servers.reduce((sum, s) => sum + s.user_count, 0));
  let totalListedFiles = $derived(servers.reduce((sum, s) => sum + s.file_count, 0));

  async function handleManualRefresh() {
    await refresh();
    // `flash` clears the error banner, which may be holding something else.
    if (!error) flash(m.servers_list_refreshed());
  }

  $effect(() => {
    // The multi-selection is trimmed to the rows on screen, as on the Search
    // page: bulk actions and Remove act on the selection, and one that kept
    // rows the filter hid changed servers the user could no longer see. The
    // Connect target follows it, for the same reason.
    const visibleKeys = new Set(filteredServers.map(serverKey));
    untrack(() => {
      const next = new Set([...selectedServers].filter((key) => visibleKeys.has(key)));
      if (next.size !== selectedServers.size) {
        selectedServers = next;
      }
      if (selectedServer && !visibleKeys.has(serverKey(selectedServer))) {
        selectedServer = filteredServers.find((s) => next.has(serverKey(s))) ?? null;
      }
      if (lastClickedKey && !visibleKeys.has(lastClickedKey)) {
        lastClickedKey = null;
      }
    });
  });
</script>

<svelte:document onclick={closeContextMenu} onkeydown={(e) => {
  if (e.key !== 'Escape') return;
  if (ctxMenu) {
    const returnTo = ctxReturnFocus;
    closeContextMenu();
    if (returnTo && document.contains(returnTo)) returnTo.focus();
    e.preventDefault();
    e.stopPropagation();
  } else if (e.target instanceof HTMLInputElement && e.target.classList.contains('server-filter-input') && serverFilter) {
    serverFilter = '';
    e.preventDefault();
    e.stopPropagation();
  }
}} />

<div class="page-header">
  <div>
    <h2>{m.nav_ed2k_servers()}</h2>
    <p class="page-subtitle">{m.servers_page_subtitle()}</p>
  </div>
  <div class="header-actions">
    <button class="ghost" onclick={handleManualRefresh} disabled={loading}>{m.common_refresh()}</button>
    {#if selectionCount > 1}
      <button class="danger" onclick={handleRemoveSelected}>{m.servers_remove_selected_count({ count: selectionCount })}</button>
    {/if}
    {#if connectedServer || showConnecting}
      <button class="danger" onclick={handleDisconnect}>{showConnecting ? m.common_cancel() : m.servers_disconnect()}</button>
    {:else if selectedServer}
      <button onclick={() => handleConnect()}>{m.servers_connect()}</button>
    {:else if bestServer}
      <button onclick={() => bestServer && handleConnect(bestServer)} title={m.servers_connect_best_title()}>{m.servers_connect_best()}</button>
    {:else}
      <span title={m.servers_connect_select_hint()}>
        <button disabled>{m.servers_connect()}</button>
      </span>
    {/if}
  </div>
</div>

<div class="page-content servers-page">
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

  <div class="stats-row">
    <div class="stat-card">
      <div class="label">{m.servers_stat_in_list()}</div>
      <div class="value">{formatNumber(servers.length)}</div>
      <div class="sub">{m.servers_stat_users_files({ users: formatCount(totalListedUsers), files: formatCount(totalListedFiles) })}</div>
    </div>
    <div class="stat-card">
      <div class="label">{m.servers_stat_connected()}</div>
      <div class="value">{connectedServer ? m.common_yes() : showConnecting ? m.servers_status_connecting() : m.common_no()}</div>
      {#if connectedServer}
        <div class="sub">{connectedServer.name || `${connectedServer.ip}:${connectedServer.port}`}</div>
      {/if}
    </div>
    <div class="stat-card">
      <div class="label">{m.servers_stat_high_failure()}</div>
      <div class="value">{formatNumber(failedServerCount)}</div>
    </div>
  </div>

  <div class="server-layout" bind:clientHeight={layoutHeight}>
  <!-- Main area: server list (left) + side panel (right) -->
  <div class="server-upper">
    <div class="server-list-area">
      <div class="panel-toolbar">
        <span class="toolbar-label">
          {m.servers_panel_server_list()}
          <span class="toolbar-count">
            ({filteredServers.length}{serverFilter.trim() ? ` / ${servers.length}` : ''})
          </span>
        </span>
        <div class="toolbar-actions">
          <div class="server-filter-wrap">
            <input
              type="text"
              class="server-filter-input"
              bind:value={serverFilter}
              placeholder={m.servers_filter_placeholder()}
              aria-label={m.servers_filter_aria()}
            />
            {#if serverFilter}
              <button type="button" class="filter-clear" onclick={() => (serverFilter = '')} title={m.servers_filter_clear()} aria-label={m.servers_filter_clear()}><IconX size={12} /></button>
            {/if}
          </div>
          <button class="secondary btn-sm" onclick={handleRemoveAll} disabled={servers.length === 0}>{m.servers_remove_all()}</button>
        </div>
      </div>

      <!-- Focusable only to hold focus for a row scrolled out of the window;
           the keydown takes the arrow keys back to that row. -->
      <!-- svelte-ignore a11y_no_static_element_interactions -->
      <div
        class="server-table-wrap"
        bind:this={serverWindow.scroller}
        tabindex="-1"
        onkeydown={handleTableWrapKeydown}
        onblur={() => (parkedKey = null)}
      >
        {#if loading && servers.length === 0}
          <div class="empty-state compact">
            <div class="spinner lg"></div>
            <p>{m.servers_loading()}</p>
          </div>
        {:else if servers.length === 0}
          <div class="empty-state compact">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="48" height="48" aria-hidden="true">
              <rect x="2" y="3" width="20" height="7" rx="1.5"></rect>
              <rect x="2" y="14" width="20" height="7" rx="1.5"></rect>
              <line x1="6" y1="6.5" x2="6.01" y2="6.5"></line>
              <line x1="6" y1="17.5" x2="6.01" y2="17.5"></line>
              <line x1="10" y1="6.5" x2="16" y2="6.5"></line>
              <line x1="10" y1="17.5" x2="16" y2="17.5"></line>
            </svg>
            <p class="empty-title">{m.servers_empty_no_servers()}</p>
            <p class="empty-sub">{m.servers_empty_no_servers_sub()}</p>
          </div>
        {:else if filteredServers.length === 0}
          <div class="empty-state compact">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="48" height="48" aria-hidden="true">
              <circle cx="11" cy="11" r="8"></circle>
              <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
              <line x1="11" y1="8" x2="11" y2="14"></line>
              <line x1="8" y1="11" x2="14" y2="11"></line>
            </svg>
            <p class="empty-title">{m.servers_empty_no_matches()}</p>
            <p class="empty-sub">{m.servers_empty_no_matches_sub()}</p>
            <!-- The filter box is up in the toolbar, out of the eyeline of
                 someone reading an empty table, so put the way out here too —
                 the same move the KAD and Library empty states already make. -->
            <button type="button" class="ghost empty-action" onclick={() => (serverFilter = '')}>{m.common_clear_filters()}</button>
          </div>
        {:else}
          <table class="server-table">
            <thead>
              <tr>
                <th class="sortable" tabindex="0" role="columnheader" aria-sort={ariaSortValue('name')} onclick={() => toggleSort('name')} onkeydown={(e) => sortOnKey(e, () => toggleSort('name'))}>
                  {m.servers_col_name()}{sortIndicator('name')}
                </th>
                <th class="sortable" tabindex="0" role="columnheader" aria-sort={ariaSortValue('ip')} onclick={() => toggleSort('ip')} onkeydown={(e) => sortOnKey(e, () => toggleSort('ip'))}>
                  {m.servers_col_ip()}{sortIndicator('ip')}
                </th>
                <th class="sortable" tabindex="0" role="columnheader" aria-sort={ariaSortValue('description')} onclick={() => toggleSort('description')} onkeydown={(e) => sortOnKey(e, () => toggleSort('description'))}>
                  {m.servers_col_description()}{sortIndicator('description')}
                </th>
                <th class="sortable num" tabindex="0" role="columnheader" aria-sort={ariaSortValue('users')} onclick={() => toggleSort('users')} onkeydown={(e) => sortOnKey(e, () => toggleSort('users'))}>
                  {m.servers_col_users()}{sortIndicator('users')}
                </th>
                <th class="sortable num" tabindex="0" role="columnheader" title={m.servers_col_max_users_hint()} aria-sort={ariaSortValue('maxusers')} onclick={() => toggleSort('maxusers')} onkeydown={(e) => sortOnKey(e, () => toggleSort('maxusers'))}>
                  {m.servers_col_max_users()}{sortIndicator('maxusers')}
                </th>
                <th class="sortable num" tabindex="0" role="columnheader" aria-sort={ariaSortValue('files')} onclick={() => toggleSort('files')} onkeydown={(e) => sortOnKey(e, () => toggleSort('files'))}>
                  {m.servers_col_files()}{sortIndicator('files')}
                </th>
                <th class="sortable num" tabindex="0" role="columnheader" title={m.servers_col_max_files_hint()} aria-sort={ariaSortValue('maxfiles')} onclick={() => toggleSort('maxfiles')} onkeydown={(e) => sortOnKey(e, () => toggleSort('maxfiles'))}>
                  {m.servers_col_max_files()}{sortIndicator('maxfiles')}
                </th>
                <th class="sortable num" tabindex="0" role="columnheader" aria-sort={ariaSortValue('failed')} onclick={() => toggleSort('failed')} onkeydown={(e) => sortOnKey(e, () => toggleSort('failed'))}>
                  {m.servers_col_failed()}{sortIndicator('failed')}
                </th>
                <th class="sortable" tabindex="0" role="columnheader" title={m.servers_col_priority_hint()} aria-sort={ariaSortValue('priority')} onclick={() => toggleSort('priority')} onkeydown={(e) => sortOnKey(e, () => toggleSort('priority'))}>
                  {m.servers_col_priority()}{sortIndicator('priority')}
                </th>
                <th class="sortable" tabindex="0" role="columnheader" title={m.servers_col_static_hint()} aria-sort={ariaSortValue('static')} onclick={() => toggleSort('static')} onkeydown={(e) => sortOnKey(e, () => toggleSort('static'))}>
                  {m.servers_col_static()}{sortIndicator('static')}
                </th>
                <th>{m.servers_col_actions()}</th>
              </tr>
            </thead>
            <tbody bind:this={serverWindow.body}>
              {#if serverWindow.topPad > 0}
                <tr class="row-spacer" aria-hidden="true" style="height: {serverWindow.topPad}px;"><td colspan="11"></td></tr>
              {/if}
              {#each windowedServers as server, i (`${server.ip}:${server.port}`)}
                {@const rowKey = serverKey(server)}
                <tr
                  class="server-row"
                  class:row-alt={((serverWindow.start + i) & 1) === 1}
                  class:connected={isConnected(server)}
                  class:selected={isSelected(server)}
                  class:failed-server={server.fail_count >= 3}
                  tabindex={rowKey === tabStopKey ? 0 : -1}
                  aria-selected={isSelected(server)}
                  onfocus={() => (focusedKey = rowKey)}
                  onclick={(e: MouseEvent) => selectServer(server, e)}
                  ondblclick={() => handleDoubleClick(server)}
                  oncontextmenu={(e: MouseEvent) => handleContextMenu(e, server)}
                  onkeydown={(e) => handleRowKeydown(e, server)}
                  in:fade={{ duration: serverWindow.active || prefersReducedMotion.current ? 0 : 150 }}
                  animate:flip={{ duration: serverWindow.active || prefersReducedMotion.current ? 0 : 180 }}
                >
                  <td class="name-cell" title={server.name || m.servers_unnamed()}>
                    <span class="name-inner">
                      <span class="server-icon" class:connected-icon={isConnected(server)} aria-hidden="true">
                        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round">
                          <rect x="2" y="2.5" width="12" height="4.5" rx="1"/><rect x="2" y="9" width="12" height="4.5" rx="1"/>
                          <line x1="4.75" y1="4.75" x2="4.76" y2="4.75"/><line x1="4.75" y1="11.25" x2="4.76" y2="11.25"/>
                        </svg>
                      </span>
                      <bdi dir="auto">{server.name || m.servers_unnamed()}</bdi>
                      {#if server.filtered}
                        <span class="filtered-tag" title={m.servers_blocked_by_filter_title()}>{m.servers_blocked_by_filter()}</span>
                      {/if}
                    </span>
                  </td>
                  <td class="ip-cell">{server.ip} : {server.port}</td>
                  <td class="desc-cell" title={server.description}><bdi dir="auto">{server.description || '—'}</bdi></td>
                  <td class="num">{formatCount(server.user_count)}</td>
                  <td class="num" class:near-capacity={isNearUserCapacity(server)} title={capacityHint(server)}>
                    {formatCount(server.max_users)}
                  </td>
                  <td class="num">{formatCount(server.file_count)}</td>
                  <td class="num">{formatCount(perUserFileLimit(server))}</td>
                  <td class="num" class:fail-warn={server.fail_count > 0}>
                    {server.fail_count > 0 ? formatNumber(server.fail_count) : '—'}
                  </td>
                  <td class="priority-cell" class:priority-high={server.priority === 'high'} class:priority-low={server.priority === 'low'}>
                    {priorityLabel(server.priority)}
                  </td>
                  <!-- Yes *and* No. This was an em-dash for every
                       non-static server, which reads as "not applicable"
                       rather than "no" — and since a server only becomes
                       static by being added by hand, a list imported from a
                       server.met showed a column of dashes and nothing
                       else. -->
                  <td>{server.is_static ? m.common_yes() : m.common_no()}</td>
                  <td>
                    <button type="button" class="server-remove" tabindex={rowKey === tabStopKey ? 0 : -1} onclick={(e: MouseEvent) => { e.stopPropagation(); handleRemoveServer(server); }} ondblclick={(e: MouseEvent) => e.stopPropagation()} title={m.common_remove()} aria-label={m.servers_remove_aria({ name: server.name || `${server.ip}:${server.port}` })}><IconX size={12} /></button>
                  </td>
                </tr>
              {/each}
              {#if serverWindow.bottomPad > 0}
                <tr class="row-spacer" aria-hidden="true" style="height: {serverWindow.bottomPad}px;"><td colspan="11"></td></tr>
              {/if}
            </tbody>
          </table>
        {/if}
      </div>
    </div>

    <!-- Right side panel: what we are connected to first, as it is what the
         panel is read for; the forms used now and then below it. -->
    <div class="server-side-panel">
      <!-- My Info / Connected Server -->
      <div class="side-section">
        <div class="side-head">
          <div class="side-title">{m.servers_my_info_title()}</div>
          {#if connectedServer}
            <span class="badge connected" title={m.servers_info_status()}>
              <span class="badge-glyph" aria-hidden="true">&#x2713;</span>{m.servers_status_connected()}
            </span>
          {:else if showConnecting}
            <span class="badge connecting" title={m.servers_info_status()}>
              <span class="spinner xs current" aria-hidden="true"></span>{m.servers_status_connecting()}
            </span>
          {:else}
            <span class="badge disconnected" title={m.servers_info_status()}>
              <span class="badge-glyph" aria-hidden="true">&#x2715;</span>{m.servers_status_disconnected()}
            </span>
          {/if}
        </div>
        <div class="info-rows">
          {#if connectedServer}
            <div class="info-row">
              <span class="info-label">{m.servers_info_server()}</span>
              <span class="info-value">{connectedServer.name || connectedServer.ip}</span>
            </div>
            <div class="info-row">
              <span class="info-label">{m.servers_info_address()}</span>
              <span class="info-value mono">{connectedServer.ip}:{connectedServer.port}</span>
            </div>
            <div class="info-row">
              <span class="info-label">{m.servers_info_ed2k_id()}</span>
              <span class="info-value">
                {#if connectedServer.client_id}
                  <span class="mono">{connectedServer.client_id}</span>
                  {#if connectedServer.is_low_id}
                    <span class="badge sm lowid">{m.servers_lowid()}</span>
                  {:else}
                    <span class="badge sm highid">{m.servers_highid()}</span>
                  {/if}
                {:else}
                  <span class="muted">{m.servers_pending()}</span>
                {/if}
              </span>
            </div>
            <div class="info-row">
              <span class="info-label">{m.servers_col_users()}</span>
              <span class="info-value">
                {formatNumber(connectedServer.user_count)}
                {#if connectedServer.max_users > 0}
                  <span class="muted">/ {formatNumber(connectedServer.max_users)}</span>
                {/if}
              </span>
            </div>
            <div class="info-row">
              <span class="info-label">{m.servers_col_files()}</span>
              <span class="info-value">{formatNumber(connectedServer.file_count)}</span>
            </div>
            {@const perUserLimit = perUserFileLimit(connectedServer)}
            {#if perUserLimit > 0}
              <!-- The limit that decides how much of the user's library this
                   server can actually index, which is exactly the thing worth
                   knowing while connected to it. -->
              <div class="info-row">
                <span class="info-label">{m.servers_col_max_files()}</span>
                <span class="info-value">
                  {formatNumber(perUserLimit)}
                  {#if connectedServer.hard_files > perUserLimit}
                    <span class="muted">({m.servers_hard_limit({ count: formatNumber(connectedServer.hard_files) })})</span>
                  {/if}
                </span>
              </div>
            {/if}
          {:else if showConnecting}
            <p class="info-note">{m.servers_establishing()}</p>
          {:else}
            <p class="info-note">{m.servers_not_connected()}</p>
            {#if selectedServer || bestServer}
              <div class="info-actions">
                {#if selectedServer}
                  <button type="button" onclick={() => handleConnect()}>{m.servers_connect()}</button>
                {:else}
                  <button type="button" onclick={() => bestServer && handleConnect(bestServer)} title={m.servers_connect_best_title()}>{m.servers_connect_best()}</button>
                {/if}
              </div>
            {/if}
          {/if}
        </div>
      </div>

      <!-- Add Server -->
      <div class="side-section">
        <div class="side-title">{m.servers_new_server()}</div>
        <div class="form-stack">
          <div class="form-field">
            <label for="server-ip">{m.servers_ip_address()}</label>
            <input
              id="server-ip"
              type="text"
              bind:value={newIp}
              placeholder="192.168.1.1"
              onkeydown={handleKeydownAdd}
            />
          </div>
          <div class="form-row">
            <div class="form-field port-field">
              <label for="server-port">{m.servers_port()}</label>
              <input
                id="server-port"
                type="text"
                inputmode="numeric"
                bind:value={newPort}
                placeholder="4661"
                maxlength="5"
                onkeydown={handleKeydownAdd}
              />
            </div>
            <div class="form-field name-field">
              <label for="server-name">{m.servers_name_label()}</label>
              <input
                id="server-name"
                type="text"
                bind:value={newName}
                placeholder={m.servers_name_placeholder()}
                onkeydown={handleKeydownAdd}
              />
            </div>
          </div>
          <button class="form-btn" onclick={handleAddServer} disabled={addingServer || !String(newIp ?? '').trim()} aria-busy={addingServer}>{addingServer ? m.friends_adding() : m.servers_add_server()}</button>
        </div>
      </div>

      <!-- Update server.met -->
      <div class="side-section">
        <div class="side-title">{m.servers_update_met_title()}</div>
        <div class="form-stack">
          <div class="form-field">
            <label for="met-url">{m.servers_url_label()}</label>
            <input
              id="met-url"
              type="url"
              bind:value={serverMetUrl}
              placeholder="https://upd.emule-security.org/server.met"
              title={serverMetUrl}
              onkeydown={handleKeydownMet}
            />
          </div>
          <button class="form-btn secondary" onclick={handleUpdateServerMet} disabled={updatingMet || !String(serverMetUrl ?? '').trim()} aria-busy={updatingMet}>
            {#if updatingMet}<span class="spinner xs current" aria-hidden="true"></span>{/if}
            {updatingMet ? m.servers_updating() : m.servers_update()}
          </button>
        </div>
      </div>
    </div>
  </div>

  <!-- Bottom: Server log messages -->
  <!-- A focusable separator is a window splitter (ARIA): interactive by role. -->
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions, a11y_no_noninteractive_tabindex -->
  <div
    class="log-resize"
    class:dragging={logResizing}
    role="separator"
    aria-orientation="horizontal"
    aria-label={m.servers_log_title()}
    aria-valuemin={LOG_MIN_HEIGHT}
    aria-valuemax={logMaxHeight}
    aria-valuenow={Math.round(shownLogHeight ?? logLowerEl?.clientHeight ?? LOG_MIN_HEIGHT)}
    tabindex="0"
    onpointerdown={startLogResize}
    onkeydown={logResizeKey}
    ondblclick={() => {
      logHeight = null;
      try { localStorage.removeItem(LOG_HEIGHT_KEY); } catch { /* ignore */ }
    }}
  ></div>
  <div
    class="server-lower"
    class:sized={shownLogHeight !== null}
    style:height={shownLogHeight !== null ? `${shownLogHeight}px` : undefined}
    bind:this={logLowerEl}
  >
    <div class="log-toolbar">
      <span class="toolbar-label">{m.servers_log_title()}</span>
      <button class="secondary btn-sm" onclick={clearLog}>{m.common_clear()}</button>
    </div>
    <div class="log-area" bind:this={logArea}>
      {#if $serverLog.length === 0}
        <span class="log-placeholder">{m.servers_log_placeholder()}</span>
      {:else}
        {#each $serverLog as entry (entry.id)}
          <div class="log-line" title={serverLogDetail(entry)}>
            <span class="log-time">{formatLogTime(entry.at)}</span>
            <bdi dir="auto">{serverLogText(entry)}</bdi>
          </div>
        {/each}
      {/if}
    </div>
  </div>
</div>
</div>

{#if ctxMenu}
  <div
    class="ctx-menu"
    role="menu"
    tabindex="-1"
    bind:this={ctxMenuEl}
    onkeydown={(e) => menuKeydown(e, e.currentTarget)}
    use:ctxMenuPosition={{ x: ctxMenu.x, y: ctxMenu.y }}
  >
    <div class="ctx-header" role="presentation">
      <bdi dir="auto">{ctxMenu.server.name || `${ctxMenu.server.ip}:${ctxMenu.server.port}`}</bdi>
    </div>
    {#if !isConnected(ctxMenu.server)}
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('connect')}>{m.servers_connect()}</button>
    {:else}
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('disconnect')}>{m.servers_disconnect()}</button>
    {/if}
    <div class="ctx-sep" role="separator"></div>
    {#if ctxMenu.server.is_static}
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('clear_static')}>{m.servers_ctx_clear_static()}</button>
    {:else}
      <button class="ctx-item" role="menuitem" onclick={() => ctxAction('make_static')}>{m.servers_ctx_make_static()}</button>
    {/if}
    <div class="ctx-sep" role="separator"></div>
    <div class="ctx-header" role="presentation">{m.servers_col_priority()}</div>
    <button class="ctx-item" role="menuitemradio" aria-checked={ctxMenu.server.priority === 'high'} onclick={() => ctxAction('priority_high')}>
      {m.servers_priority_high()}
    </button>
    <button class="ctx-item" role="menuitemradio" aria-checked={ctxMenu.server.priority === 'normal'} onclick={() => ctxAction('priority_normal')}>
      {m.servers_priority_normal()}
    </button>
    <button class="ctx-item" role="menuitemradio" aria-checked={ctxMenu.server.priority === 'low'} onclick={() => ctxAction('priority_low')}>
      {m.servers_priority_low()}
    </button>
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_ip')}>{m.servers_copy_ip_port()}</button>
    <button class="ctx-item" role="menuitem" onclick={() => ctxAction('copy_ed2k')}>{m.servers_copy_ed2k_link()}</button>
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item ctx-danger" role="menuitem" onclick={() => ctxAction('remove')}>
      {selectionCount > 1
        ? m.servers_remove_selected_count({ count: selectionCount })
        : m.servers_remove_server()}
    </button>
  </div>
{/if}

<ConfirmDialog
  bind:open={confirmRemoveAll}
  title={m.servers_confirm_remove_all_title()}
  message={m.servers_confirm_remove_all_message({ count: removeAllCount })}
  confirmLabel={m.servers_remove_all()}
  danger={true}
  onconfirm={doRemoveAll}
/>
<ConfirmDialog
  bind:open={confirmRemoveOpen}
  title={m.servers_confirm_remove_title()}
  message={plural(pendingRemoveServers.length, {
    one: m.servers_confirm_remove_message_one,
    other: () => m.servers_confirm_remove_message_other({ count: pendingRemoveServers.length }),
  })}
  confirmLabel={m.common_remove()}
  danger={true}
  onconfirm={confirmPendingRemoval}
/>

<style>
  .header-actions {
    display: flex;
    gap: 8px;
    align-items: center;
  }

  .server-layout {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    min-height: 540px;
    background: var(--bg-secondary);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
  }

  .server-upper {
    display: flex;
    flex: 1;
    min-height: 200px;
    border-bottom: 1px solid var(--border);
  }

  .server-list-area {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-width: 0;
    border-right: 1px solid var(--border);
  }

  .panel-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
    flex-shrink: 0;
  }

  .toolbar-label {
    padding: 8px 16px;
    font-size: var(--font-size-md);
    font-weight: 600;
    color: var(--text-secondary);
  }

  .toolbar-actions {
    display: flex;
    gap: 8px;
    padding-right: 8px;
    align-items: center;
  }

  .btn-sm {
    padding: 3px 10px;
    font-size: var(--font-size-sm);
  }

  .toolbar-count {
    color: var(--text-muted);
    font-weight: 500;
    margin-left: 2px;
  }

  .server-filter-wrap {
    display: flex;
    align-items: center;
    min-width: 240px;
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    background: var(--bg-input);
    overflow: hidden;
    transition: border-color var(--transition-normal) ease;
  }

  .server-filter-wrap:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo);
  }

  .server-filter-input {
    width: 100%;
    border: none;
    outline: none;
    background: transparent;
    font-size: var(--font-size-sm);
    padding: 6px 8px;
    color: var(--text-primary);
    box-shadow: none;
  }

  .filter-clear {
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
  }

  .filter-clear:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .server-remove {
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
  }

  /* Red only on its own row: a red button on every row turns the list into
     a column of warnings. */
  tr:hover .server-remove,
  tr.selected .server-remove,
  tr:focus-visible .server-remove,
  .server-remove:focus-visible {
    border-color: color-mix(in srgb, var(--danger) 38%, var(--border));
    background: color-mix(in srgb, var(--danger) 12%, transparent);
    color: var(--danger);
  }

  tbody tr .server-remove:hover {
    color: var(--on-danger);
    border-color: var(--danger);
    background: var(--danger);
  }

  /* The table is windowed behind spacer rows; scroll anchoring would answer
     each spacer resize by moving scrollTop, and so the window, again (see
     `.results-scroll` on the search page). */
  .server-table-wrap {
    flex: 1;
    overflow: auto;
    min-height: 0;
    overflow-anchor: none;
  }

  .server-table-wrap:focus {
    outline: none;
  }

  .server-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--font-size-sm);
  }

  .server-table th {
    padding: 7px 10px;
    font-size: var(--font-size-xs);
    white-space: nowrap;
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--bg-secondary);
    border-bottom: 1px solid var(--border);
  }

  .server-table td {
    padding: 7px 10px;
    font-size: var(--font-size-sm);
    cursor: default;
    /* Global app.css adds td border-bottom; keep only the header row line */
    border-bottom: none;
  }

  /* Separate Name/IP columns with spacing instead of a divider line */
  .server-table th:first-child,
  .server-table td.name-cell {
    padding-right: 16px;
  }

  .server-table th:nth-child(2),
  .server-table td.ip-cell {
    padding-left: 14px;
  }

  .server-table th.num,
  .server-table td.num {
    text-align: right;
  }

  .server-table tbody tr {
    transition: background var(--transition-fast);
  }

  .server-table tbody tr:hover {
    background: var(--bg-hover);
  }

  /* From the list index, not `nth-child`: windowed rows change which child
     they are as the table scrolls. */
  .server-table tbody tr.row-alt:not(.selected):not(.connected) {
    background: var(--table-row-alt);
  }

  .server-table tbody tr.row-spacer,
  .server-table tbody tr.row-spacer:hover {
    background: transparent;
  }

  .server-table tbody tr.row-spacer td {
    padding: 0;
    border: 0;
  }

  .server-table tbody tr.selected {
    background: var(--table-row-selected);
  }

  .server-table tbody tr:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }

  .server-table tbody tr.connected td {
    color: var(--accent);
    font-weight: 500;
  }

  .server-table tbody tr.failed-server {
    opacity: 0.5;
  }

  /* The flex box sits inside the cell: a `td` laid out as flex stops being a
     table cell, and its row no longer lines up with the others. */
  .name-inner {
    display: flex;
    align-items: center;
    gap: 8px;
    white-space: nowrap;
    /* Names come from a remotely downloaded server.met and are capped at 4096
       chars backend-side, which is far past what this column can show. Clamp
       like .desc-cell rather than letting one hostile entry stretch the table. */
    max-width: 260px;
  }

  .name-inner bdi {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .filtered-tag {
    flex-shrink: 0;
    padding: 0 6px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--warning) 16%, transparent);
    color: var(--warning);
    font-size: var(--font-size-2xs);
    line-height: 16px;
  }

  .server-icon {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 20px;
    height: 20px;
    border-radius: var(--radius-sm);
    background: var(--bg-tertiary);
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .server-icon svg {
    width: 12px;
    height: 12px;
  }

  .server-icon.connected-icon {
    background: var(--accent);
    color: var(--on-accent);
  }

  .ip-cell {
    font-family: var(--font-mono);
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .desc-cell {
    max-width: 200px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--text-secondary);
  }

  .fail-warn {
    color: var(--danger);
    font-weight: 600;
  }

  /* A server within a tenth of its user capacity may refuse the connection, so
     it is worth spotting before picking it out of the list. */
  .near-capacity {
    color: var(--warning);
    font-weight: 600;
  }

  /* Normal is the default and stays unstyled, so the column only draws
     attention to the servers the user has actually moved. */
  .priority-cell {
    color: var(--text-secondary);
  }

  .priority-cell.priority-high {
    color: var(--success);
    font-weight: 600;
  }

  .priority-cell.priority-low {
    opacity: 0.7;
  }

  /* Side panel */
  /* Never scrolls sideways: every field and value below fits or wraps. */
  .server-side-panel {
    width: 340px;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    overflow-x: hidden;
    overflow-y: auto;
    background: var(--bg-surface);
  }

  .side-section {
    padding: 16px;
    border-bottom: 1px solid var(--border);
  }

  .side-section:last-child {
    border-bottom: 0;
  }

  .side-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 12px;
  }

  .side-head .side-title {
    margin-bottom: 0;
  }

  .side-title {
    font-size: var(--font-size-sm);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
    margin-bottom: 12px;
  }

  .form-stack {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  /* `min-width: 0` lets fields sharing a row shrink below their inputs'
     default width, which together overflowed the panel. */
  .form-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }

  .form-field label {
    font-size: var(--font-size-sm);
    color: var(--text-muted);
    font-weight: 500;
  }

  .form-field input {
    font-size: var(--font-size-sm);
    padding: 7px 10px;
    width: 100%;
    min-width: 0;
    box-sizing: border-box;
  }

  .form-field input::placeholder {
    color: var(--text-muted);
  }

  .form-row {
    display: flex;
    gap: 10px;
  }

  /* Five digits need no more; the name gets the rest of the row. */
  .port-field {
    flex: 0 0 96px;
  }

  .name-field {
    flex: 1;
  }

  #server-port {
    font-variant-numeric: tabular-nums;
  }

  .form-btn {
    align-self: flex-end;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--font-size-sm);
    padding: 6px 16px;
  }

  .info-rows {
    display: flex;
    flex-direction: column;
  }

  /* A label and its value, the value wrapping under its own end rather than
     pushing the panel wider: server names come from a server.met. */
  .info-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    font-size: var(--font-size-sm);
    padding: 6px 0;
    border-bottom: 1px solid color-mix(in srgb, var(--border) 55%, transparent);
  }

  .info-row:last-child {
    border-bottom: 0;
  }

  .info-note {
    margin: 0;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
    line-height: 1.5;
  }

  .info-actions {
    display: flex;
    padding-top: 12px;
  }

  .info-actions button {
    font-size: var(--font-size-sm);
    padding: 6px 14px;
  }

  .info-label {
    flex-shrink: 0;
    color: var(--text-muted);
    font-weight: 500;
  }

  .info-value {
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: flex-end;
    gap: 4px 6px;
    min-width: 0;
    color: var(--text-primary);
    font-weight: 600;
    text-align: end;
    overflow-wrap: anywhere;
    font-variant-numeric: tabular-nums;
  }

  .info-value .muted {
    color: var(--text-muted);
    font-weight: 500;
  }

  .info-value.mono {
    font-family: var(--font-mono);
    font-size: var(--font-size-xs);
  }

  /* Bottom log area */
  .server-lower {
    flex: 0 0 auto;
    max-height: 30%;
    min-height: 100px;
    display: flex;
    flex-direction: column;
  }

  /* Once the user has dragged it, the height is theirs: no 30% cap. */
  .server-lower.sized {
    flex: 0 0 auto;
    max-height: none;
  }

  /* The grip between the server list and the log. Straddles the list's bottom
     border, so the target is where the edge looks like it is. */
  .log-resize {
    flex-shrink: 0;
    height: 7px;
    margin: -4px 0 -3px;
    position: relative;
    z-index: 1;
    cursor: row-resize;
    touch-action: none;
    background: transparent;
    transition: background var(--transition-fast);
  }
  .log-resize:hover,
  .log-resize.dragging,
  .log-resize:focus-visible {
    background: color-mix(in srgb, var(--accent) 55%, transparent);
    outline: none;
  }
  .log-resize.dragging {
    background: var(--accent);
  }

  .log-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-inline-end: 8px;
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }

  .log-area {
    flex: 1;
    overflow-y: auto;
    padding: 8px 16px;
    font-family: var(--font-mono);
    font-size: var(--font-size-xs);
    background: color-mix(in srgb, var(--bg-primary) 70%, var(--bg-secondary));
    min-height: 0;
  }

  .log-placeholder {
    color: var(--text-muted);
    font-style: italic;
  }

  .log-line {
    color: var(--text-secondary);
    padding: 1px 0;
    white-space: pre-wrap;
    word-break: break-all;
  }

  /* Dimmed so a column of timestamps doesn't compete with the messages
     themselves, which is what the user is scanning for. */
  .log-time {
    color: var(--text-muted);
    margin-right: 8px;
  }

  /* Context menu styling is shared app-wide — see `.ctx-menu` in app.css. */

  /* Colors come from the shared `.badge` recipes in app.css, so a connection
     state reads the same here as on the KAD page. */
  .badge {
    gap: 5px;
  }

  .servers-page {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: var(--workspace-padding);
    overflow: auto;
  }

  .stats-row {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }

  .stats-row .stat-card .sub {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  @media (max-width: 980px) {
    .servers-page {
      padding: 10px;
    }

    .server-upper {
      flex-direction: column;
    }

    .server-list-area {
      border-right: 0;
      border-bottom: 1px solid var(--border);
      min-height: 300px;
    }

    .server-side-panel {
      width: 100%;
      max-height: 42vh;
      flex-direction: row;
      overflow: auto;
    }

    .side-section {
      min-width: 280px;
      border-bottom: 0;
      border-right: 1px solid var(--border);
    }

    .toolbar-actions {
      width: 100%;
      justify-content: space-between;
      padding: 6px 8px;
    }

    .server-filter-wrap {
      min-width: 180px;
      flex: 1;
    }
  }

  @media (max-width: 760px) {
    .page-header {
      align-items: flex-start;
      gap: 10px;
      flex-direction: column;
    }

    .header-actions {
      width: 100%;
      flex-wrap: wrap;
    }

    .stats-row {
      grid-template-columns: 1fr;
    }

    .server-lower {
      max-height: 220px;
    }
  }
</style>
