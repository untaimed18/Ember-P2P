<script lang="ts">
  import {
    kadConnect,
    kadRecheckFirewall,
    kadBootstrapIp,
    kadBootstrapUrl,
    kadBootstrapClients,
    getKadContacts,
    getKadSearches,
    kadCancelSearch,
  } from '$lib/api/kad';
  import { downloadNodesDat } from '$lib/api/settings';
  import { goto } from '$app/navigation';
  import { networkError, networkStats, serverStatus } from '$lib/stores/network';
  import { toastsFor } from '$lib/stores/toast';
  const { toastSuccess, toastError, toast: toastInfo } = toastsFor('network');
  import { passiveScroll } from '$lib/actions/passiveScroll';
  import { ctxMenuPosition } from '$lib/actions/ctxMenu';
  import type { KadContact, KadSearchEntry } from '$lib/types';
  import { onMount, tick, untrack } from 'svelte';
  import { fade, scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import * as m from '$lib/paraglide/messages';
  import { translateError, degradedReasonText } from '$lib/i18n';
  import { kadNodesLoadedText } from '$lib/commandReplies';
  import { inertBackground, inertDuringOutro, menuKeydown, swallowKeyboardContextMenu } from '$lib/a11y';
  import { copyToClipboard, formatDateTime, formatNumber, formatSize } from '$lib/utils';
  import IconX from '$lib/components/IconX.svelte';
  import DialogIcon from '$lib/components/DialogIcon.svelte';
  import NetworkStatusTiles from '$lib/components/NetworkStatusTiles.svelte';

  let contacts: KadContact[] = $state([]);
  let searches: KadSearchEntry[] = $state([]);
  let loading = $state(true);
  let kadError: string | null = $state(null);

  let contactSortCol: 'id' | 'type' | 'distance' = $state('type');
  let contactSortAsc = $state(true);
  let searchSortCol: string = $state('id');
  let searchSortAsc = $state(true);

  let contactFilter = $state('');
  // K31: with thousands of contacts, typing into the filter was laggy
  // because every keystroke recomputed the filtered list. We store the
  // raw input separately and debounce it into `contactFilter`, which is
  // what the derived list actually reads. 150ms is short enough to feel
  // instant but lets multi-char bursts collapse into a single repaint.
  let contactFilterInput = $state('');
  let contactFilterTimer: ReturnType<typeof setTimeout> | undefined;
  type ContactTypeFilter = 'all' | 'bootstrap' | '0' | '1' | '2' | '3' | '4';
  let contactTypeFilter: ContactTypeFilter = $state('all');

  let contactScrollContainer: HTMLDivElement | undefined = $state();
  let contactScrollTop = $state(0);
  let contactViewportHeight = $state(400);
  const CONTACT_ROW_HEIGHT = 26;
  const CONTACT_OVERSCAN = 15;

  let refreshInProgress = false;
  let mounted = $state(false);
  let pageVisible = $state(true);

  let refreshTimer: ReturnType<typeof setInterval> | undefined = $state();
  // Last `Date.now()` we fired the "empty contacts → refresh again
  // sooner than the 5s timer" branch. Throttles that branch to once
  // per 2s so a stuck-empty contact list can't trigger an
  // effect-reentrancy refresh storm. Plain `let`, not `$state`,
  // because it's read inside the same effect that writes it — a
  // reactive cell would loop the effect.
  let lastEmptyRefresh = 0;
  let rechecking = $state(false);
  let recheckTimer: ReturnType<typeof setTimeout> | undefined;
  let kadUsersHelpOpen = $state(false);

  let bootstrapOpen = $state(false);
  let bootstrapMode: BootstrapMode = $state('ip');
  let bootstrapIpHost = $state('');
  let bootstrapIpPort = $state('4672');
  let bootstrapUrl = $state('');
  let bootstrapPending = $state(false);
  let bootstrapOverlay: HTMLDivElement | undefined = $state(undefined);
  $effect(() => {
    if (!bootstrapOpen || !bootstrapOverlay) return;
    return inertBackground(bootstrapOverlay);
  });

  // K25: debounce Connect so a user who double-clicks the button doesn't
  // queue two connects.
  let connectPending = $state(false);

  onMount(() => {
    mounted = true;
    refreshInProgress = false;
    loadSearchColumnState();
    const connected = $networkStats.status === 'connected' || $networkStats.status === 'connecting';
    loading = connected;
    // K26: the $effect below is the single owner of the refresh timer.
    // onMount must NOT also create one — when the effect runs first and
    // sets `refreshTimer`, an unconditional assignment here would
    // overwrite the handle and leak the effect's interval (duplicate
    // polling until unmount). The effect fires on mount too, so a
    // connected-at-mount page still starts polling immediately.

    const onVisibility = () => { pageVisible = document.visibilityState === 'visible'; };
    pageVisible = document.visibilityState === 'visible';
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      mounted = false;
      document.removeEventListener('visibilitychange', onVisibility);
      if (refreshTimer) clearInterval(refreshTimer);
      refreshTimer = undefined;
      if (recheckTimer) { clearTimeout(recheckTimer); recheckTimer = undefined; }
      if (contactFilterTimer) { clearTimeout(contactFilterTimer); contactFilterTimer = undefined; }
      // Navigating away mid-drag would otherwise leave the whole app stuck
      // in the col-resize cursor with text selection disabled.
      searchResizeCleanup?.();
    };
  });

  function tickRefresh() {
    if (!pageVisible) return;
    void refresh();
  }

  $effect(() => {
    const connected = $networkStats.status === 'connected' || $networkStats.status === 'connecting';
    if (!mounted) return;
    if (connected && !refreshTimer) {
      // Show the spinner immediately on a fresh connect so the user doesn't
      // see "No KAD contacts" flash before the first refresh lands.
      untrack(() => {
        if (contacts.length === 0) loading = true;
      });
      void refresh();
      refreshTimer = setInterval(tickRefresh, 5000);
    } else if (connected && refreshTimer && contacts.length === 0) {
      // We're connected, the timer is already ticking, and we still
      // have nothing to show — fire one refresh so the initial paint
      // isn't blocked by the full 5s interval. Covers the mount path
      // above (which no longer calls refresh() directly).
      //
      // Throttle: this branch is reactive on `contacts.length`, and
      // `refresh()` itself reassigns `contacts`. If a refresh
      // resolves with another empty array (brand-new node, network
      // partition), the effect re-runs immediately and we'd hammer
      // the backend in a tight loop until contacts arrive. Only fire
      // one refresh per 2s here — the regular 5s timer handles the
      // steady state.
      const now = Date.now();
      if (now - lastEmptyRefresh > 2000) {
        lastEmptyRefresh = now;
        void refresh();
      }
    } else if (!connected && refreshTimer) {
      clearInterval(refreshTimer);
      refreshTimer = undefined;
    }
  });

  // When we regain visibility, kick off one refresh so the UI reflects activity
  // that accumulated while the tab was hidden. setInterval has been skipping
  // ticks via pageVisible, so the data can be up to interval-minutes stale.
  let wasHidden = false;
  $effect(() => {
    if (!pageVisible) {
      wasHidden = true;
      return;
    }
    // Only refresh on a genuine hidden→visible transition — not when the
    // refresh timer is (re)created while the page is already visible, which
    // the connect effect already refreshes for.
    if (wasHidden && refreshTimer) {
      wasHidden = false;
      void refresh();
    }
  });

  async function refresh() {
    if (refreshInProgress || !mounted) return;
    refreshInProgress = true;
    const wasEmpty = contacts.length === 0;
    try {
      const [c, s] = await Promise.allSettled([
        getKadContacts(),
        getKadSearches(),
      ]);
      if (!mounted) return;

      // If we disconnected while these fetches were in flight, the
      // disconnect effect has already cleared the lists — don't let a
      // stale in-flight result repopulate them onto the disconnected view.
      if ($networkStats.status === 'disconnected') return;

      if (c.status === 'fulfilled') contacts = c.value;
      if (s.status === 'fulfilled') searches = s.value;

      if (c.status === 'rejected' || s.status === 'rejected') {
        const raw = c.status === 'rejected'
          ? (c as PromiseRejectedResult).reason
          : (s as PromiseRejectedResult).reason;
        // `String(raw)` would print the backend's coded JSON envelope verbatim;
        // `toErrMsg` unwraps and localizes it.
        const msg = toErrMsg(raw, m.error_operation_failed());
        // Only surface the banner if we don't already have data to show; a
        // transient failure mid-session shouldn't stomp a healthy list.
        if (wasEmpty) kadError = msg;
      } else {
        kadError = null;
      }
    } finally {
      loading = false;
      refreshInProgress = false;
    }
  }

  function toErrMsg(e: unknown, fallback: string): string {
    return translateError(e, fallback);
  }

  // Connect only. There is deliberately no Disconnect: Ember depends on KAD
  // staying connected, so it is not something a user can switch off here.
  async function handleConnect() {
    // K25: ignore re-entrant clicks while a connect is in flight.
    if (connectPending || $networkStats.status !== 'disconnected') return;
    kadError = null;
    try {
      connectPending = true;
      loading = true;
      await kadConnect();
    } catch (e: unknown) {
      kadError = toErrMsg(e, m.kad_connection_failed());
      loading = false;
    } finally {
      connectPending = false;
    }
  }

  async function handleRecheckFirewall() {
    if (rechecking) return;
    rechecking = true;
    try {
      await kadRecheckFirewall();
    } catch (e: unknown) {
      toastError(toErrMsg(e, m.kad_firewall_recheck_failed()));
    } finally {
      // Leave the button disabled briefly so the user can see the action
      // registered and to match the backend's internal cooldown. Track the
      // timer id so we can clear it on unmount.
      if (recheckTimer) clearTimeout(recheckTimer);
      recheckTimer = setTimeout(() => {
        rechecking = false;
        recheckTimer = undefined;
      }, 2500);
    }
  }

  async function handleBootstrap() {
    if (bootstrapPending) return;
    bootstrapPending = true;
    // K0: show success toasts only after the backend confirms the work
    // (packet sent / download parsed / contacts inserted). Prior behaviour
    // toasted on command-enqueue, so a failed URL download still looked
    // like success in the UI.
    try {
      if (bootstrapMode === 'ip') {
        const host = bootstrapIpHost.trim();
        const portNum = Number.parseInt(bootstrapIpPort, 10);
        if (!host) { toastError(m.kad_bootstrap_host_required()); return; }
        if (!Number.isFinite(portNum) || portNum < 1 || portNum > 65535) {
          toastError(m.kad_bootstrap_port_range());
          return;
        }
        await kadBootstrapIp(host, portNum);
        toastSuccess(m.kad_bootstrap_from_host({ host, port: portNum }));
      } else if (bootstrapMode === 'url') {
        const url = bootstrapUrl.trim();
        if (!url) { toastError(m.kad_bootstrap_url_required()); return; }
        if (!/^https:\/\//i.test(url)) {
          toastError(m.kad_bootstrap_url_must_be_https());
          return;
        }
        toastSuccess(kadNodesLoadedText(await kadBootstrapUrl(url)));
      } else {
        if (contacts.length === 0) return;
        await kadBootstrapClients();
        toastSuccess(m.kad_bootstrap_from_known());
      }
      closeBootstrap();
      // Kick an immediate refresh so new contacts show quickly.
      void refresh();
    } catch (e: unknown) {
      // Show the concrete backend error so the user knows whether the
      // URL 404'd, the parse failed, the IP was unreachable, etc.
      toastError(toErrMsg(e, m.kad_bootstrap_failed()));
    } finally {
      bootstrapPending = false;
    }
  }

  /** The URL tab's shortcut: the backend's pinned default nodes.dat, so a
   *  first bootstrap needs no address. A deferred outcome still lands — the
   *  contact list polls every few seconds. */
  async function handleDefaultNodes() {
    if (bootstrapPending) return;
    bootstrapPending = true;
    try {
      const result = await downloadNodesDat();
      toastSuccess(
        result.outcome === 'applied' && result.appliedCount !== undefined
          ? m.kad_nodes_downloaded_applied({
              parsed: result.parsedCount,
              applied: result.appliedCount,
              bytes: formatSize(result.byteCount),
            })
          : m.kad_nodes_downloaded_deferred({
              parsed: result.parsedCount,
              bytes: formatSize(result.byteCount),
            }),
      );
      closeBootstrap();
      void refresh();
    } catch (e: unknown) {
      toastError(toErrMsg(e, m.kad_bootstrap_failed()));
    } finally {
      bootstrapPending = false;
    }
  }

  let bootstrapHostInput: HTMLInputElement | undefined = $state();
  let bootstrapUrlInput: HTMLInputElement | undefined = $state();

  let bootstrapReturnFocus: HTMLElement | null = null;

  function openBootstrap(mode: 'ip' | 'url' | 'clients' = 'ip') {
    // `inertBackground` blurs the trigger, so record it before opening to give
    // keyboard users somewhere to land on close (the shared dialogs all do this).
    const active = typeof document !== 'undefined' ? document.activeElement : null;
    bootstrapReturnFocus = active instanceof HTMLElement && active !== document.body ? active : null;
    bootstrapMode = mode;
    bootstrapOpen = true;
    // Give the DOM a tick to mount the modal, then move focus so keyboard
    // shortcuts (Escape / Ctrl+Enter) work without a preceding click.
    queueMicrotask(() => {
      setTimeout(() => {
        if (!mounted) return;
        if (mode === 'ip') bootstrapHostInput?.focus();
        else if (mode === 'url') bootstrapUrlInput?.focus();
        // 'clients' mode has neither input. Without this the overlay never
        // receives focus, and since its onkeydown is the only handler, Escape
        // and Ctrl+Enter would be dead until the user clicked or tabbed in.
        else bootstrapOverlay?.focus();
      }, 0);
    });
  }

  /** The user closing the dialog. A request in flight carries on — the backend
   *  has no cancel for it — and reports through its own toast when it lands;
   *  `bootstrapPending` keeps a second one from starting meanwhile. */
  function dismissBootstrap() {
    if (!bootstrapOpen) return;
    if (bootstrapPending) toastInfo(m.kad_bootstrap_continues_in_background());
    closeBootstrap();
  }

  function closeBootstrap() {
    if (!bootstrapOpen) return;
    bootstrapOpen = false;
    const el = bootstrapReturnFocus;
    bootstrapReturnFocus = null;
    // Deferred so `inertBackground`'s cleanup strips `inert` before the refocus.
    if (el) requestAnimationFrame(() => { if (document.contains(el)) el.focus(); });
  }

  // K30: cancel an active search from the row-level action button. We
  // optimistically remove it from the local list so the row disappears
  // immediately; the next periodic refresh confirms it's gone server-side.
  let cancellingSearches: Set<number> = $state(new Set());

  async function handleCancelSearch(id: number) {
    if (cancellingSearches.has(id)) return;
    cancellingSearches = new Set(cancellingSearches).add(id);
    try {
      await kadCancelSearch(id);
      searches = searches.filter((s) => s.id !== id);
      toastSuccess(m.kad_search_cancelled());
    } catch (e: unknown) {
      toastError(toErrMsg(e, m.kad_failed_to_cancel_search()));
    } finally {
      const next = new Set(cancellingSearches);
      next.delete(id);
      cancellingSearches = next;
    }
  }

  // K30: formats "started_at" (unix seconds) into a short relative age
  // string like "1m 23s" / "3h 5m" for the Age column.
  function formatSearchAge(startedAt: number): string {
    if (!startedAt) return '\u2014';
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - startedAt);
    if (diff < 60) return m.kad_search_age_seconds({ count: diff });
    const mins = Math.floor(diff / 60);
    const secs = diff % 60;
    if (mins < 60) {
      return secs > 0
        ? m.kad_search_age_minutes_seconds({ minutes: mins, seconds: secs })
        : m.kad_search_age_minutes({ minutes: mins });
    }
    const hrs = Math.floor(mins / 60);
    const mr = mins % 60;
    return m.kad_search_age_hours_minutes({ hours: hrs, minutes: mr });
  }

  async function copyText(text: string, label?: string) {
    // `copyToClipboard`, not `navigator.clipboard` directly: the webview API
    // needs a live user activation and is refused outright on some platforms,
    // so this reported the clipboard as unavailable where the OS clipboard was
    // perfectly writable.
    if (await copyToClipboard(text)) {
      toastInfo(label ?? m.common_copied());
    } else {
      toastError(m.kad_clipboard_unavailable());
    }
  }

  function getConnectButtonLabel(): string {
    return connectPending ? m.kad_connecting() : m.servers_connect();
  }

  const bootstrapModes = ['ip', 'url', 'clients'] as const;
  type BootstrapMode = (typeof bootstrapModes)[number];

  function bootstrapModeLabel(mode: BootstrapMode): string {
    switch (mode) {
      case 'ip': return m.kad_bootstrap_tab_ip();
      case 'url': return m.kad_bootstrap_tab_url();
      case 'clients': return m.kad_bootstrap_tab_clients();
    }
  }

  /**
   * Arrow/Home/End movement across the bootstrap tabs, per the ARIA tabs
   * pattern. Selection follows focus, which is right for three cheap panels
   * that fetch nothing on switch.
   *
   * Bound to each tab rather than the tablist: only the selected tab is in the
   * tab order (roving tabindex), so the container is never the thing holding
   * focus and has no business listening for keys.
   */
  function bootstrapTabsKeydown(e: KeyboardEvent) {
    const keys = ['ArrowLeft', 'ArrowRight', 'Home', 'End'];
    if (!keys.includes(e.key)) return;
    e.preventDefault();
    const current = bootstrapModes.indexOf(bootstrapMode);
    const next =
      e.key === 'Home'
        ? 0
        : e.key === 'End'
          ? bootstrapModes.length - 1
          : (current + (e.key === 'ArrowRight' ? 1 : -1) + bootstrapModes.length) %
            bootstrapModes.length;
    bootstrapMode = bootstrapModes[next];
    document.getElementById(`kad-bs-tab-${bootstrapModes[next]}`)?.focus();
  }

  function contactTypeName(t: number): string {
    switch (t) {
      case 0: return m.kad_type_active();
      case 1: return m.kad_type_verified();
      case 2: return m.kad_type_expiring();
      case 3: return m.kad_type_new();
      case 4: return m.kad_type_dead();
      default: return m.kad_type_unknown({ type: t });
    }
  }

  /** Publishing and routing upkeep are Ember's own errands, rerun on their
   *  own timers: cancelling one only delays it, so the row offers no button. */
  function userCancellable(type: string): boolean {
    return !(type.startsWith('Store ') || type === 'Node' || type === 'Buddy');
  }

  function kadSearchTypeLabel(type: string): string {
    switch (type) {
      case 'Node': return m.kad_search_type_node();
      case 'Keyword': return m.kad_search_type_keyword();
      case 'File': return m.kad_search_type_file();
      case 'Notes': return m.kad_search_type_notes();
      case 'Buddy': return m.kad_search_type_buddy();
      case 'Store File': return m.kad_search_type_store_file();
      case 'Store Keyword': return m.kad_search_type_store_keyword();
      case 'Store Notes': return m.kad_search_type_store_notes();
      default: return type;
    }
  }

  function kadSearchNameLabel(name: string): string {
    switch (name) {
      case 'Keyword Search': return m.kad_search_name_keyword();
      case 'Source Search': return m.kad_search_name_source();
      case 'Find Buddy': return m.kad_search_name_buddy();
      case 'Ember Rendezvous': return m.kad_search_name_rendezvous();
      default: return name;
    }
  }

  // Single-letter sigils paired with the color so type can be parsed
  // without relying on hue (WCAG "use of color" — color must not be
  // the only visual means of conveying information).
  const CONTACT_TYPE_GLYPHS: Record<number, string> = {
    0: 'A',
    1: 'V',
    2: 'E',
    3: 'N',
    4: 'D',
  };

  function getContactTypeLabel(contact: KadContact): string {
    if (contact.bootstrap) return m.kad_type_bootstrap();
    const name = contactTypeName(contact.type);
    const v = contact.version ? ` v${contact.version}` : '';
    return `${name}${v}`;
  }

  function getContactTypeGlyph(contact: KadContact): string {
    if (contact.bootstrap) return 'B';
    return CONTACT_TYPE_GLYPHS[contact.type] || '?';
  }

  // Plain string compare works consistently for fixed-length hex — localeCompare
  // can shuffle case-insensitive in some locales (e.g. 'a' vs 'B'), which is
  // confusing for bit-distance ordering.
  function hexCmp(a: string, b: string): number {
    const al = a.toLowerCase();
    const bl = b.toLowerCase();
    return al < bl ? -1 : al > bl ? 1 : 0;
  }

  let filteredContacts = $derived.by(() => {
    const needle = contactFilter.trim().toLowerCase();
    return contacts.filter((c) => {
      if (contactTypeFilter === 'bootstrap' && !c.bootstrap) return false;
      if (contactTypeFilter !== 'all' && contactTypeFilter !== 'bootstrap') {
        if (c.bootstrap) return false;
        if (c.type !== Number.parseInt(contactTypeFilter, 10)) return false;
      }
      if (needle && !c.id.toLowerCase().includes(needle) && !c.distance.toLowerCase().includes(needle)) {
        return false;
      }
      return true;
    });
  });

  let sortedContacts = $derived.by(() => {
    const sorted = [...filteredContacts];
    sorted.sort((a, b) => {
      let cmp = 0;
      if (contactSortCol === 'id') cmp = hexCmp(a.id, b.id);
      else if (contactSortCol === 'type') {
        // Bootstrap rows cluster at the top so the legend colors group.
        if (a.bootstrap !== b.bootstrap) cmp = a.bootstrap ? -1 : 1;
        else {
          cmp = a.type - b.type;
          if (cmp === 0) cmp = a.version - b.version;
        }
      }
      else if (contactSortCol === 'distance') cmp = hexCmp(a.distance, b.distance);
      return contactSortAsc ? cmp : -cmp;
    });
    return sorted;
  });

  let virtualContacts = $derived.by(() => {
    const total = sortedContacts.length;
    if (total === 0) return { visible: [], startIdx: 0, topPad: 0, bottomPad: 0 };
    const firstVisible = Math.floor(contactScrollTop / CONTACT_ROW_HEIGHT);
    const visibleCount = Math.ceil(contactViewportHeight / CONTACT_ROW_HEIGHT);
    const startIdx = Math.max(0, firstVisible - CONTACT_OVERSCAN);
    const endIdx = Math.min(total, firstVisible + visibleCount + CONTACT_OVERSCAN);
    return {
      visible: sortedContacts.slice(startIdx, endIdx),
      startIdx,
      topPad: startIdx * CONTACT_ROW_HEIGHT,
      bottomPad: (total - endIdx) * CONTACT_ROW_HEIGHT
    };
  });

  $effect(() => {
    if (!contactScrollContainer) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        contactViewportHeight = entry.contentRect.height;
      }
    });
    ro.observe(contactScrollContainer);
    contactViewportHeight = contactScrollContainer.clientHeight;
    return () => ro.disconnect();
  });

  // Reset scroll when filter or type changes so the user lands at top.
  $effect(() => {
    void contactFilter; void contactTypeFilter;
    untrack(() => {
      if (contactScrollContainer) contactScrollContainer.scrollTop = 0;
      contactScrollTop = 0;
    });
  });

  let sortedSearches = $derived.by(() => {
    const sorted = [...searches];
    sorted.sort((a, b) => {
      let cmp = 0;
      if (searchSortCol === 'id') cmp = a.id - b.id;
      else if (searchSortCol === 'target') cmp = a.target.localeCompare(b.target);
      else if (searchSortCol === 'type') cmp = a.type.localeCompare(b.type);
      else if (searchSortCol === 'name') cmp = a.name.localeCompare(b.name);
      else if (searchSortCol === 'status') cmp = a.status.localeCompare(b.status);
      else if (searchSortCol === 'load') cmp = a.load - b.load;
      else if (searchSortCol === 'packets_sent') cmp = a.packets_sent - b.packets_sent;
      else if (searchSortCol === 'responses') cmp = a.responses - b.responses;
      else if (searchSortCol === 'started_at') cmp = a.started_at - b.started_at;
      return searchSortAsc ? cmp : -cmp;
    });
    return sorted;
  });

  function sortContacts(col: 'id' | 'type' | 'distance') {
    if (contactSortCol === col) contactSortAsc = !contactSortAsc;
    else { contactSortCol = col; contactSortAsc = true; }
    if (contactScrollContainer) contactScrollContainer.scrollTop = 0;
    contactScrollTop = 0;
  }

  function sortSearches(col: string) {
    if (searchSortCol === col) searchSortAsc = !searchSortAsc;
    else { searchSortCol = col; searchSortAsc = true; }
  }

  function getSortArrow(current: string, col: string, asc: boolean): string {
    if (current !== col) return ' \u00A0';
    return asc ? ' \u25B2' : ' \u25BC';
  }

  /* --- Searches table columns ------------------------------------------
   *
   * The Searches table was the last one outside the column system the
   * transfers and library tables use, and it showed in two ways. Its header
   * had no `contextmenu` handler, so right-clicking it fell through to the
   * webview's own Back/Forward/Stop/Reload menu — and there is no app-wide
   * suppression to catch that. And with neither `table-layout: fixed` nor a
   * `<colgroup>`, the browser re-derived every width from the widest cell on
   * each 5s refresh, so the columns slid sideways whenever a packet counter
   * gained a digit or a search name changed length.
   *
   * Every column here sorts, and its `key` is the sort key `sortedSearches`
   * switches on, so the two cannot drift apart.
   */
  type KadSearchColumn = {
    key: string;
    /** A getter, so switching locale re-renders the header and the menu. */
    readonly label: string;
    width: number;
    minWidth: number;
  };

  const SEARCH_COLUMNS: KadSearchColumn[] = [
    // '#' is a symbol rather than prose, so it carries no message key.
    { key: 'id', label: '#', width: 44, minWidth: 34 },
    { key: 'target', get label() { return m.kad_search_col_key(); }, width: 150, minWidth: 80 },
    { key: 'type', get label() { return m.kad_search_col_type(); }, width: 96, minWidth: 60 },
    { key: 'name', get label() { return m.kad_search_col_name(); }, width: 130, minWidth: 70 },
    { key: 'status', get label() { return m.kad_search_col_status(); }, width: 88, minWidth: 66 },
    { key: 'load', get label() { return m.kad_search_col_load(); }, width: 100, minWidth: 60 },
    { key: 'packets_sent', get label() { return m.kad_search_col_packets(); }, width: 88, minWidth: 60 },
    { key: 'responses', get label() { return m.kad_search_col_responses(); }, width: 88, minWidth: 60 },
    { key: 'started_at', get label() { return m.kad_search_col_age(); }, width: 80, minWidth: 60 },
  ];

  /** Never hideable, so the header can't be emptied to the point where there
   *  is nothing left to right-click to get the other columns back. */
  const SEARCH_FIXED_COL = 'id';
  /** Reserved for the trailing Cancel button column. */
  const SEARCH_ACTIONS_WIDTH = 34;
  const SEARCH_WIDTHS_KEY = 'kad-search-col-widths';
  const SEARCH_HIDDEN_KEY = 'kad-search-col-hidden';

  // localStorage throws in private mode and on quota-exceeded.
  // `loadSearchColumnState` runs during mount, where an escaped throw would
  // abort page initialization, and `persistSearchWidths` runs from the resize
  // mouseup, where one would strand the drag with the body still in
  // `col-resize`.
  function safeGetItem(key: string): string | null { try { return localStorage.getItem(key); } catch { return null; } }
  function safeSetItem(key: string, value: string) { try { localStorage.setItem(key, value); } catch { /* ignore */ } }
  function safeRemoveItem(key: string) { try { localStorage.removeItem(key); } catch { /* ignore */ } }

  let searchColWidths = $state<Record<string, number>>(
    Object.fromEntries(SEARCH_COLUMNS.map((c) => [c.key, c.width])),
  );
  let searchColHidden = $state<Record<string, boolean>>(
    Object.fromEntries(SEARCH_COLUMNS.map((c) => [c.key, false])),
  );

  function searchColWidth(key: string): number {
    return searchColWidths[key] ?? SEARCH_COLUMNS.find((c) => c.key === key)?.width ?? 80;
  }

  let visibleSearchColumns = $derived(
    SEARCH_COLUMNS.filter((c) => c.key === SEARCH_FIXED_COL || !searchColHidden[c.key]),
  );
  const NUMERIC_SEARCH_COLUMNS = new Set(['load', 'packets_sent', 'responses']);

  let searchTableWidth = $derived(
    visibleSearchColumns.reduce((sum, c) => sum + searchColWidth(c.key), 0) + SEARCH_ACTIONS_WIDTH,
  );

  function persistSearchWidths() {
    safeSetItem(SEARCH_WIDTHS_KEY, JSON.stringify(searchColWidths));
  }

  function persistSearchHidden() {
    safeSetItem(
      SEARCH_HIDDEN_KEY,
      JSON.stringify(SEARCH_COLUMNS.filter((c) => searchColHidden[c.key]).map((c) => c.key)),
    );
  }

  function loadSearchColumnState() {
    const savedWidths = safeGetItem(SEARCH_WIDTHS_KEY);
    if (savedWidths) {
      try {
        const parsed = JSON.parse(savedWidths) as Record<string, unknown>;
        for (const col of SEARCH_COLUMNS) {
          const w = parsed[col.key];
          if (typeof w === 'number' && Number.isFinite(w)) {
            // Clamping up to `minWidth` on the way in also migrates anyone
            // whose stored width predates a column's minimum going up.
            searchColWidths[col.key] = Math.max(col.minWidth, Math.round(w));
          }
        }
      } catch { safeRemoveItem(SEARCH_WIDTHS_KEY); }
    }

    const savedHidden = safeGetItem(SEARCH_HIDDEN_KEY);
    if (savedHidden) {
      try {
        const parsed = JSON.parse(savedHidden);
        if (Array.isArray(parsed)) {
          searchColHidden = Object.fromEntries(
            SEARCH_COLUMNS.map((c) => [
              c.key,
              c.key !== SEARCH_FIXED_COL && parsed.includes(c.key),
            ]),
          );
        }
      } catch { safeRemoveItem(SEARCH_HIDDEN_KEY); }
    }
  }

  let searchColMenu: { x: number; y: number } | null = $state(null);
  let searchColMenuEl: HTMLDivElement | undefined = $state();
  let searchColReturnFocus: HTMLElement | null = null;

  function showSearchColumnMenu(x: number, y: number, header: HTMLElement | null) {
    searchColReturnFocus = header;
    searchColMenu = { x, y };
    void tick().then(() => searchColMenuEl?.querySelector<HTMLElement>('.ctx-item')?.focus());
  }

  function openSearchColumnMenu(e: MouseEvent) {
    e.preventDefault();
    e.stopPropagation();
    const header = e.target instanceof Element ? e.target.closest('th[tabindex="0"]') : null;
    showSearchColumnMenu(e.clientX, e.clientY, header instanceof HTMLElement ? header : null);
  }

  function searchHeaderKeydown(e: KeyboardEvent, key: string) {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      sortSearches(key);
    } else if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
      e.preventDefault();
      e.stopPropagation();
      swallowKeyboardContextMenu();
      const header = e.currentTarget as HTMLElement;
      const rect = header.getBoundingClientRect();
      showSearchColumnMenu(rect.left + Math.min(24, rect.width / 2), rect.bottom, header);
    }
  }

  function closeSearchColumnMenu() {
    searchColMenu = null;
    searchColReturnFocus = null;
  }

  /** Escape: close and put focus back on the header the menu was opened from,
   *  or the first header if hiding a column took that one away. */
  function dismissSearchColumnMenu() {
    const returnTo = searchColReturnFocus;
    closeSearchColumnMenu();
    const target = returnTo && document.contains(returnTo)
      ? returnTo
      : searchTableEl?.tHead?.querySelector<HTMLElement>('th[tabindex="0"]');
    target?.focus();
  }

  function toggleSearchColumn(key: string) {
    if (key === SEARCH_FIXED_COL) return;
    searchColHidden[key] = !searchColHidden[key];
    persistSearchHidden();
  }

  function resetSearchColumns() {
    searchColWidths = Object.fromEntries(SEARCH_COLUMNS.map((c) => [c.key, c.width]));
    searchColHidden = Object.fromEntries(SEARCH_COLUMNS.map((c) => [c.key, false]));
    persistSearchWidths();
    persistSearchHidden();
  }

  let searchTableEl: HTMLTableElement | undefined = $state();
  let searchResizeKey: string | null = $state(null);
  let searchResizeCleanup: (() => void) | null = null;

  function beginSearchResize(event: MouseEvent, key: string) {
    event.preventDefault();
    event.stopPropagation();
    searchResizeCleanup?.();

    const startX = event.clientX;
    const startWidth = searchColWidth(key);
    const minWidth = SEARCH_COLUMNS.find((c) => c.key === key)?.minWidth ?? 40;
    const prevCursor = document.body.style.cursor;
    const prevSelect = document.body.style.userSelect;
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    searchResizeKey = key;

    const onMove = (e: MouseEvent) => {
      searchColWidths[key] = Math.max(minWidth, Math.round(startWidth + (e.clientX - startX)));
    };
    const onUp = () => {
      // Unwind the drag before persisting, so the body can never be left in
      // `col-resize` by a storage failure.
      endSearchResize();
      persistSearchWidths();
    };
    // Hoisted, so `onUp` can close over it; only ever called once both exist.
    function endSearchResize() {
      document.body.style.cursor = prevCursor;
      document.body.style.userSelect = prevSelect;
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
      searchResizeCleanup = null;
      searchResizeKey = null;
    }

    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    window.addEventListener('blur', onUp);
    searchResizeCleanup = endSearchResize;
  }

  /** Double-clicking the handle fits the column to its widest rendered cell. */
  function autoSizeSearchColumn(event: MouseEvent, key: string) {
    event.preventDefault();
    event.stopPropagation();
    const index = visibleSearchColumns.findIndex((c) => c.key === key);
    if (!searchTableEl || index < 0) return;

    let best = SEARCH_COLUMNS.find((c) => c.key === key)?.minWidth ?? 40;
    const headerCell = searchTableEl.tHead?.rows.item(0)?.cells.item(index);
    if (headerCell instanceof HTMLElement) {
      best = Math.max(best, Math.ceil(headerCell.scrollWidth + 12));
    }
    for (const body of Array.from(searchTableEl.tBodies)) {
      for (const row of Array.from(body.rows)) {
        const cell = row.cells.item(index);
        if (cell instanceof HTMLElement) best = Math.max(best, Math.ceil(cell.scrollWidth + 12));
      }
    }

    searchColWidths[key] = best;
    persistSearchWidths();
  }

  /** The handle sits inside the header cell, whose click sorts the table. */
  function swallowResizeClick(event: MouseEvent) {
    event.preventDefault();
    event.stopPropagation();
  }

  let isConnected = $derived($networkStats.status === 'connected');

  /** KAD can still end up disconnected — a start that failed — and with no
   *  eD2K server either there is no network left that can answer "who has this file" —
   *  `network_ready_for_sources` in the backend is KAD *or* server. Say so
   *  here rather than letting it surface as searches that quietly return
   *  nothing.
   *
   *  `last_update_at` gates the startup flash: both stores initialise to
   *  'disconnected', so the condition is trivially true until the first
   *  stats poll or event lands, and the field is only set once one has.
   *  `connectPending` covers the moment between the click and the new status
   *  arriving. Neither 'connecting' state warns — those are on their way. */
  let noSourceNetwork = $derived(
    ($networkStats.last_update_at ?? 0) > 0 &&
      !connectPending &&
      $networkStats.status === 'disconnected' &&
      $serverStatus === 'disconnected',
  );

  $effect(() => {
    if ($networkStats.status === 'disconnected') {
      contacts = [];
      searches = [];
      if (contactScrollContainer) contactScrollContainer.scrollTop = 0;
      contactScrollTop = 0;
    }
  });
</script>

<!-- Dismissal for the Searches column menu. Guarded on the menu being open so
     this never competes with the bootstrap modal's own Escape handling. -->
<svelte:document
  onclick={closeSearchColumnMenu}
  onkeydown={(e) => {
    if (e.key === 'Escape' && searchColMenu) {
      e.preventDefault();
      e.stopPropagation();
      dismissSearchColumnMenu();
    }
  }}
/>

<div class="page-header">
  <!-- Subtitle, like the Ember page: this is a table of DHT peers, and it used
       to be the first screen after setup with nothing on it saying what KAD is
       or why the user is looking at it. -->
  <div>
    <h2>{m.nav_kad_network()}</h2>
    <p class="page-subtitle">{m.kad_page_subtitle()}</p>
  </div>
  {#if $networkStats.status === 'disconnected' || connectPending}
    <div class="header-actions">
      <button
        onclick={handleConnect}
        disabled={connectPending}
        aria-busy={connectPending}
      >
        {#if connectPending}
          <span class="spinner xs current" aria-hidden="true"></span>
        {/if}
        {getConnectButtonLabel()}
      </button>
    </div>
  {/if}
</div>

<!-- Two banners, not one: the page's own refresh and connect results come and
     go with every poll, while `networkError` (a port in use, a failed bind)
     holds for the session and has no other place on screen. -->
{#if $networkError}
  <div class="error-banner" role="alert">
    <span>{$networkError}</span>
    <button class="ghost" onclick={() => networkError.set(null)}>{m.common_dismiss()}</button>
  </div>
{/if}

{#if kadError && kadError !== $networkError}
  <div class="error-banner" role="alert">
    <span>{kadError}</span>
    <button class="ghost" onclick={() => { kadError = null; }}>{m.common_dismiss()}</button>
  </div>
{/if}

{#if noSourceNetwork}
  <div class="warning-banner" role="status">
    <span>{m.kad_no_source_network()}</span>
    <button class="ghost" onclick={() => goto('/servers')}>{m.nav_ed2k_servers()}</button>
  </div>
{/if}

<div class="kad-layout">
  <!-- Upper: Contacts list + Status panel -->
  <div class="kad-upper">
    <div class="kad-upper-left">
      <div class="panel-toolbar">
        <span class="toolbar-label">
          {m.kad_contacts_label()}
          {#if contactFilter.trim() || contactTypeFilter !== 'all'}
            ({m.kad_contacts_count_filtered({ filtered: formatNumber(filteredContacts.length), total: formatNumber(contacts.length) })})
          {:else}
            ({formatNumber(contacts.length)})
          {/if}
        </span>
        <input
          type="search"
          class="filter-input"
          placeholder={m.kad_filter_placeholder()}
          value={contactFilterInput}
          oninput={(e) => {
            contactFilterInput = (e.currentTarget as HTMLInputElement).value;
            if (contactFilterTimer) clearTimeout(contactFilterTimer);
            contactFilterTimer = setTimeout(() => {
              contactFilter = contactFilterInput;
              if (contactScrollContainer) contactScrollContainer.scrollTop = 0;
              contactScrollTop = 0;
            }, 150);
          }}
          disabled={contacts.length === 0}
          aria-label={m.kad_filter_aria()}
        />
        <select
          class="filter-select"
          bind:value={contactTypeFilter}
          disabled={contacts.length === 0}
          aria-label={m.kad_filter_type_aria()}
        >
          <option value="all">{m.kad_filter_all_types()}</option>
          <option value="bootstrap">{m.kad_type_bootstrap()}</option>
          <option value="0">{m.kad_type_active()}</option>
          <option value="1">{m.kad_type_verified()}</option>
          <option value="2">{m.kad_type_expiring()}</option>
          <option value="3">{m.kad_type_new()}</option>
          <option value="4">{m.kad_type_dead()}</option>
        </select>
      </div>

      <div
        class="panel-content scrollable scroll-shadows"
        bind:this={contactScrollContainer}
        use:passiveScroll={(e) => { contactScrollTop = (e.target as HTMLDivElement).scrollTop; }}
      >
        {#if $networkStats.status !== 'connected' && $networkStats.status !== 'connecting'}
          <div class="empty-state compact">
            <svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="48" height="48"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path><line x1="8" y1="12" x2="16" y2="12"></line><line x1="2" y1="2" x2="22" y2="22"></line></svg>
            <p class="empty-title">{m.kad_not_connected()}</p>
            <p class="empty-sub">{m.kad_press_connect()}</p>
            <!-- Same pending chrome as the header button. `handleConnect`
                 already drops re-clicks, but a button that stays enabled and
                 unchanged makes a slow connect look like a dead control. -->
            <button
              class="empty-action"
              onclick={handleConnect}
              disabled={connectPending}
              aria-busy={connectPending}
            >
              {#if connectPending}
                <span class="spinner xs current" aria-hidden="true"></span>
              {/if}
              {getConnectButtonLabel()}
            </button>
          </div>
        {:else if loading}
          <div class="empty-state compact">
            <div class="spinner lg"></div>
            <p>{m.kad_loading_contacts()}</p>
          </div>
        {:else if contacts.length === 0}
          <div class="empty-state compact">
            <svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="48" height="48"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>
            <p class="empty-title">{m.kad_empty_no_contacts()}</p>
            <p class="empty-sub">{m.kad_empty_no_contacts_sub()}</p>
            <!-- No "Known Contacts" here: it re-pings the routing table,
                 which is exactly what is empty. -->
            <div class="empty-actions">
              <button class="empty-action" onclick={() => openBootstrap('url')}>{m.kad_from_url()}</button>
              <button class="empty-action ghost" onclick={() => openBootstrap('ip')}>{m.kad_by_ip()}</button>
            </div>
          </div>
        {:else if filteredContacts.length === 0}
          <div class="empty-state compact">
            <svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="48" height="48"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line><line x1="11" y1="8" x2="11" y2="14"></line><line x1="8" y1="11" x2="14" y2="11"></line></svg>
            <p class="empty-title">{m.kad_empty_no_matches()}</p>
            <p class="empty-sub">{m.kad_empty_no_matches_sub()}</p>
            <button class="empty-action ghost" onclick={() => { contactFilterInput = ''; contactFilter = ''; contactTypeFilter = 'all'; }}>{m.common_clear_filters()}</button>
          </div>
        {:else}
          <table class="compact-table">
            <thead>
              <tr>
                <th class="sortable" tabindex="0" role="columnheader" aria-sort={contactSortCol === 'id' ? (contactSortAsc ? 'ascending' : 'descending') : 'none'} onclick={() => sortContacts('id')} onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), sortContacts('id'))}>
                  {m.kad_col_id()}{getSortArrow(contactSortCol, 'id', contactSortAsc)}
                </th>
                <th
                  class="sortable"
                  tabindex="0"
                  role="columnheader"
                  aria-sort={contactSortCol === 'type' ? (contactSortAsc ? 'ascending' : 'descending') : 'none'}
                  onclick={() => sortContacts('type')}
                  onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), sortContacts('type'))}
                  title={m.kad_type_lifecycle_help()}
                >
                  {m.kad_col_type()}{getSortArrow(contactSortCol, 'type', contactSortAsc)}
                </th>
                <th
                  class="sortable"
                  tabindex="0"
                  role="columnheader"
                  aria-sort={contactSortCol === 'distance' ? (contactSortAsc ? 'ascending' : 'descending') : 'none'}
                  onclick={() => sortContacts('distance')}
                  onkeydown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), sortContacts('distance'))}
                  title={m.kad_col_distance_help()}
                >
                  {m.kad_col_distance()}{getSortArrow(contactSortCol, 'distance', contactSortAsc)}
                </th>
              </tr>
            </thead>
            <tbody>
              {#if virtualContacts.topPad > 0}
                <tr class="spacer-row" style="height: {virtualContacts.topPad}px; border: none; background: transparent;"><td colspan="3" style="padding: 0; border: none; background: transparent;"></td></tr>
              {/if}
              {#each virtualContacts.visible as contact, i (contact.id)}
                <tr class="virtual-row" class:row-alt={(virtualContacts.startIdx + i) % 2 === 1}>
                  <td class="contact-id">
                    <div class="contact-cell-inner">
                      <!-- svelte-ignore a11y_no_static_element_interactions -->
                      <span class="cell-content" title={m.kad_double_click_to_copy({ value: contact.id })} ondblclick={() => copyText(contact.id, m.kad_copied_contact_id())}>{contact.id}</span>
                      <button type="button" class="copy-btn" aria-label={m.kad_copy_id()} onclick={() => copyText(contact.id, m.kad_copied_contact_id())} title={m.kad_copy_id()}>
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
                      </button>
                    </div>
                  </td>
                  <td>
                    <span class="contact-type type-{contact.bootstrap ? 'bootstrap' : contact.type}" class:unverified={!contact.ip_verified && contact.type < 3 && !contact.bootstrap}>
                      <span class="type-glyph" aria-hidden="true">{getContactTypeGlyph(contact)}</span>
                      {getContactTypeLabel(contact)}
                    </span>
                  </td>
                  <td class="distance">
                    <div class="contact-cell-inner">
                      <!-- svelte-ignore a11y_no_static_element_interactions -->
                      <span class="cell-content" title={m.kad_double_click_to_copy({ value: contact.distance })} ondblclick={() => copyText(contact.distance, m.kad_copied_distance())}>{contact.distance}</span>
                      <button type="button" class="copy-btn" aria-label={m.kad_copy_distance()} onclick={() => copyText(contact.distance, m.kad_copied_distance())} title={m.kad_copy_distance()}>
                        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
                      </button>
                    </div>
                  </td>
                </tr>
              {/each}
              {#if virtualContacts.bottomPad > 0}
                <tr class="spacer-row" style="height: {virtualContacts.bottomPad}px; border: none; background: transparent;"><td colspan="3" style="padding: 0; border: none; background: transparent;"></td></tr>
              {/if}
            </tbody>
          </table>
        {/if}
      </div>
    </div>

    <div class="kad-upper-right scroll-shadows">
      <div class="stats-panel">
        <div class="panel-title">{m.kad_network_status()}</div>

        <div class="stat-group">
          <div class="stat-tile tile-wide">
            <span class="stat-label">{m.kad_stat_status()}</span>
            <span class="badge {$networkStats.status}">
              <span class="badge-glyph" aria-hidden="true">
                {#if $networkStats.status === 'connected'}&#x2713;{:else if $networkStats.status === 'connecting'}&#x25CB;{:else}&#x2715;{/if}
              </span>
              {$networkStats.status === 'connected'
                ? m.kad_status_connected()
                : $networkStats.status === 'connecting'
                  ? m.kad_status_connecting()
                  : m.kad_status_disconnected()}
            </span>
          </div>
          <div class="stat-tile tile-wide">
            <span class="stat-label">{m.kad_stat_health()}</span>
            <span class="stat-value">
              {$networkStats.stale
                ? m.kad_health_stale()
                : $networkStats.degraded
                  ? (degradedReasonText($networkStats.degraded_reason) || m.kad_health_degraded())
                  : m.kad_health_healthy()}
            </span>
          </div>
        </div>

        <div class="stat-group stat-group-grid">
          <div class="stat-tile">
            <span class="stat-label">{m.kad_stat_contacts()}</span>
            <span class="stat-value stat-numeric">{formatNumber(contacts.length)}</span>
          </div>
          <div class="stat-tile">
            <span class="stat-label-row">
              <span class="stat-label" title={m.kad_stat_kad_users_title()}>{m.kad_stat_kad_users()}</span>
              <button
                type="button"
                class="term-help"
                aria-expanded={kadUsersHelpOpen}
                aria-controls="kad-users-help"
                aria-label={m.kad_explain_term({ term: m.kad_stat_kad_users() })}
                onclick={() => (kadUsersHelpOpen = !kadUsersHelpOpen)}
              >?</button>
            </span>
            <span class="stat-value stat-numeric">
              {$networkStats.status === 'disconnected' || $networkStats.kad_users_estimate == null
                ? '—'
                : formatNumber($networkStats.kad_users_estimate)}
            </span>
          </div>
        </div>
        <p class="tile-help" id="kad-users-help" hidden={!kadUsersHelpOpen}>{m.kad_stat_kad_users_title()}</p>

        <NetworkStatusTiles />

        <div class="stats-actions">
          <button
            class="ghost"
            onclick={() => openBootstrap('ip')}
            disabled={$networkStats.status === 'disconnected'}
            title={m.kad_bootstrap_title()}
          >
            {m.kad_bootstrap_button()}
          </button>
          <button
            class="ghost"
            onclick={handleRecheckFirewall}
            disabled={!isConnected || rechecking}
            title={rechecking ? m.kad_firewall_in_progress() : m.kad_firewall_recheck_title()}
          >
            {#if rechecking}
              <span class="spinner xs current" aria-hidden="true"></span> {m.kad_rechecking()}
            {:else}
              {m.kad_recheck_firewall()}
            {/if}
          </button>
        </div>
      </div>
    </div>
  </div>

  {#if bootstrapOpen}
    <!--
      K34: simple focus trap. The overlay has tabindex="-1" so clicking
      it focuses the container (unlocks Escape / Ctrl+Enter) and the
      Tab / Shift+Tab handler wraps focus within the first/last
      focusable descendants so the user can't tab out to the background
      page while the modal is open. `aria-busy` advertises the in-flight
      network call to assistive tech.
    -->
    <div
      class="modal-overlay"
      bind:this={bootstrapOverlay}
      role="dialog"
      aria-modal="true"
      aria-labelledby="kad-bootstrap-title"
      aria-busy={bootstrapPending}
      tabindex="-1"
      onkeydown={(e) => {
        if (e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
          dismissBootstrap();
          return;
        }
        if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !bootstrapPending) {
          e.preventDefault();
          void handleBootstrap();
          return;
        }
        if (e.key === 'Tab') {
          const container = e.currentTarget as HTMLElement;
          const focusables = container.querySelectorAll<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
          );
          if (focusables.length === 0) return;
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          const active = document.activeElement as HTMLElement | null;
          if (e.shiftKey && active === first) {
            e.preventDefault();
            last.focus();
          } else if (!e.shiftKey && active === last) {
            e.preventDefault();
            first.focus();
          }
        }
      }}
      transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
      onoutrostart={inertDuringOutro}
    >
      <div
        class="modal-content bootstrap-modal"
        transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
      >
        <div class="modal-header dlg-header">
          <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="network" size={18} /></span>
          <div class="dlg-heading">
            <h3 id="kad-bootstrap-title" class="dlg-title">{m.kad_bootstrap_modal_title()}</h3>
          </div>
          <button type="button" class="icon-close" aria-label={m.common_close()} onclick={dismissBootstrap}><IconX size={15} /></button>
        </div>
        <div class="modal-body">
          <!--
            Full tablist keyboard contract, not just the roles: Left/Right (and
            Home/End) move between tabs, only the selected tab is in the Tab
            order, and each tab points at the panel it controls. Announcing
            "tab, 1 of 3" while arrow keys did nothing was the worst of both
            worlds — a screen-reader user was told how to drive a control that
            only responded to Tab-then-Enter.
          -->
          <div class="bootstrap-tabs" role="tablist">
            {#each bootstrapModes as mode (mode)}
              <button
                type="button"
                role="tab"
                id={`kad-bs-tab-${mode}`}
                aria-selected={bootstrapMode === mode}
                aria-controls="kad-bs-panel"
                tabindex={bootstrapMode === mode ? 0 : -1}
                class:active={bootstrapMode === mode}
                onclick={() => (bootstrapMode = mode)}
                onkeydown={bootstrapTabsKeydown}
              >{bootstrapModeLabel(mode)}</button>
            {/each}
          </div>

          <div
            id="kad-bs-panel"
            role="tabpanel"
            aria-labelledby={`kad-bs-tab-${bootstrapMode}`}
            tabindex="-1"
          >
            {#if bootstrapMode === 'ip'}
              <p class="bootstrap-hint">{m.kad_bootstrap_hint_ip()}</p>
              <div class="form-row">
                <label class="form-label" for="kad-bs-host">{m.kad_bootstrap_host_label()}</label>
                <input
                  id="kad-bs-host"
                  type="text"
                  class="form-input"
                  bind:value={bootstrapIpHost}
                  bind:this={bootstrapHostInput}
                  placeholder={m.kad_bootstrap_host_placeholder()}
                  autocomplete="off"
                  onkeydown={(e) => { if (e.key === 'Enter' && !bootstrapPending && bootstrapIpHost.trim()) { e.preventDefault(); void handleBootstrap(); } }}
                />
              </div>
              <div class="form-row">
                <label class="form-label" for="kad-bs-port">{m.servers_port()}</label>
                <input
                  id="kad-bs-port"
                  type="number"
                  min="1"
                  max="65535"
                  class="form-input port-input"
                  bind:value={bootstrapIpPort}
                  placeholder="4672"
                />
              </div>
            {:else if bootstrapMode === 'url'}
              <p class="bootstrap-hint">
                {m.kad_bootstrap_hint_url_prefix()}
                <code>nodes.dat</code>
                {m.kad_bootstrap_hint_url_suffix()}
              </p>
              <div class="form-row">
                <label class="form-label" for="kad-bs-url">{m.servers_url_label()}</label>
                <input
                  id="kad-bs-url"
                  type="url"
                  class="form-input"
                  bind:value={bootstrapUrl}
                  bind:this={bootstrapUrlInput}
                  placeholder="https://example.com/nodes.dat"
                  autocomplete="off"
                  onkeydown={(e) => { if (e.key === 'Enter' && !bootstrapPending && bootstrapUrl.trim()) { e.preventDefault(); void handleBootstrap(); } }}
                />
              </div>
              <div class="bootstrap-default">
                <p class="bootstrap-hint">{m.kad_bootstrap_default_list_hint()}</p>
                <button type="button" class="ghost" onclick={handleDefaultNodes} disabled={bootstrapPending}>
                  {m.kad_bootstrap_default_list()}
                </button>
              </div>
            {:else}
              <p class="bootstrap-hint">{m.kad_bootstrap_hint_clients()}</p>
            {/if}
          </div>
        </div>
        <div class="modal-footer">
          <button class="ghost" onclick={dismissBootstrap}>{m.common_cancel()}</button>
          <button
            class="primary"
            onclick={handleBootstrap}
            disabled={bootstrapPending
              || (bootstrapMode === 'ip' && !bootstrapIpHost.trim())
              || (bootstrapMode === 'url' && !bootstrapUrl.trim())
              || (bootstrapMode === 'clients' && contacts.length === 0)}
          >
            {#if bootstrapPending}
              <span class="spinner xs current" aria-hidden="true"></span> {m.kad_working()}
            {:else}
              {m.kad_bootstrap_action()}
            {/if}
          </button>
        </div>
      </div>
    </div>
  {/if}

  <!-- Lower: Searches list (always visible, matches eMule) -->
  <div class="kad-lower">
    <div class="section-header">
      <span class="section-icon">
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" width="14" height="14">
          <circle cx="8" cy="8" r="6.5"/><line x1="8" y1="4.5" x2="8" y2="11.5"/><line x1="4.5" y1="8" x2="11.5" y2="8"/>
        </svg>
      </span>
      <span>{m.kad_searches_section({ count: searches.length })}</span>
    </div>
    <div class="panel-content scrollable scroll-shadows">
      {#if $networkStats.status !== 'connected' && $networkStats.status !== 'connecting'}
        <div class="empty-state compact">
          <svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="48" height="48"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path><line x1="8" y1="12" x2="16" y2="12"></line><line x1="2" y1="2" x2="22" y2="22"></line></svg>
          <p class="empty-title">{m.kad_not_connected()}</p>
          <p class="empty-sub">{m.kad_searches_empty_disconnected_sub()}</p>
          <button
            class="empty-action"
            onclick={handleConnect}
            disabled={connectPending}
            aria-busy={connectPending}
          >
            {#if connectPending}
              <span class="spinner xs current" aria-hidden="true"></span>
            {/if}
            {getConnectButtonLabel()}
          </button>
        </div>
      {:else if searches.length === 0}
        <div class="empty-state compact">
          <svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" width="48" height="48"><circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line></svg>
          <p class="empty-title">{m.kad_searches_empty_title()}</p>
          <p class="empty-sub">{m.kad_searches_empty_sub()}</p>
        </div>
      {:else}
        <table
          class="compact-table searches-table"
          bind:this={searchTableEl}
          style={`width: max(100%, ${searchTableWidth}px);`}
        >
          <colgroup>
            {#each visibleSearchColumns as column (column.key)}
              <col style={`width: ${searchColWidth(column.key)}px;`} />
            {/each}
            <!-- Deliberately unsized. Under a fixed layout the one column
                 without a width soaks up however much wider the panel is than
                 the rest put together, so the data columns keep exactly the
                 width they were dragged to instead of being stretched with
                 the window. -->
            <col />
          </colgroup>
          <thead oncontextmenu={openSearchColumnMenu}>
            <tr>
              {#each visibleSearchColumns as column (column.key)}
                <th
                  class="sortable"
                  class:num={NUMERIC_SEARCH_COLUMNS.has(column.key)}
                  class:resizing={searchResizeKey === column.key}
                  tabindex="0"
                  role="columnheader"
                  aria-sort={searchSortCol === column.key ? (searchSortAsc ? 'ascending' : 'descending') : 'none'}
                  onclick={() => sortSearches(column.key)}
                  onkeydown={(e) => searchHeaderKeydown(e, column.key)}
                >
                  <span class="header-content">
                    {column.label}{getSortArrow(searchSortCol, column.key, searchSortAsc)}
                  </span>
                  <button
                    type="button"
                    class="col-resize-handle"
                    tabindex="-1"
                    aria-label={m.transfers_resize_column({ name: column.label })}
                    onmousedown={(e) => beginSearchResize(e, column.key)}
                    ondblclick={(e) => autoSizeSearchColumn(e, column.key)}
                    onclick={swallowResizeClick}
                  ></button>
                </th>
              {/each}
              <th aria-label={m.servers_col_actions()}></th>
            </tr>
          </thead>
          <tbody>
            {#each sortedSearches as search (search.id)}
              <tr>
                {#each visibleSearchColumns as column (column.key)}
                  {#if column.key === 'id'}
                    <td>{search.id}</td>
                  {:else if column.key === 'target'}
                    <!-- Truncation is the cell's ellipsis rather than a slice
                         of the string, so widening the column shows more of
                         the key instead of the same 16 characters. -->
                    <td class="contact-id" title={search.target}>{search.target}</td>
                  {:else if column.key === 'type'}
                    <td>{kadSearchTypeLabel(search.type)}</td>
                  {:else if column.key === 'name'}
                    <td>{kadSearchNameLabel(search.name) || '—'}</td>
                  {:else if column.key === 'status'}
                    <td>
                      <span class="badge {search.status === 'stopping' ? 'tone-warning' : search.status}">
                        {search.status === 'active' ? m.kad_search_status_active() : m.kad_search_status_stopping()}
                      </span>
                    </td>
                  {:else if column.key === 'load'}
                    <td class="num">{formatNumber(search.load)} ({formatNumber(search.load_response)}/{formatNumber(search.load_total)})</td>
                  {:else if column.key === 'packets_sent'}
                    <td class="num">{formatNumber(search.packets_sent)} / {formatNumber(search.request_answer)}</td>
                  {:else if column.key === 'responses'}
                    <td class="num">{formatNumber(search.responses)}</td>
                  {:else if column.key === 'started_at'}
                    <td title={formatDateTime(search.started_at)}>{formatSearchAge(search.started_at)}</td>
                  {/if}
                {/each}
                <td>
                  {#if search.status === 'active' && userCancellable(search.type)}
                    <button
                      type="button"
                      class="cancel-btn"
                      title={m.kad_search_cancel_title()}
                      aria-label={m.kad_search_cancel_aria({ id: search.id })}
                      disabled={cancellingSearches.has(search.id)}
                      aria-busy={cancellingSearches.has(search.id)}
                      onclick={() => handleCancelSearch(search.id)}
                    >
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"></circle><line x1="15" y1="9" x2="9" y2="15"></line><line x1="9" y1="9" x2="15" y2="15"></line></svg>
                    </button>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  </div>

</div>

{#if searchColMenu}
  {@const menu = searchColMenu}
  <div
    class="ctx-menu ctx-scroll"
    role="menu"
    tabindex="-1"
    bind:this={searchColMenuEl}
    use:ctxMenuPosition={{ x: menu.x, y: menu.y }}
    onclick={(e) => e.stopPropagation()}
    onkeydown={(e) => menuKeydown(e, e.currentTarget)}
  >
    <div class="ctx-label" role="presentation">{m.kad_search_columns_title()}</div>
    {#each SEARCH_COLUMNS.filter((c) => c.key !== SEARCH_FIXED_COL) as column (column.key)}
      <button
        class="ctx-item"
        role="menuitemcheckbox"
        aria-checked={!searchColHidden[column.key]}
        onclick={() => toggleSearchColumn(column.key)}
      >{column.label}</button>
    {/each}
    <div class="ctx-sep" role="separator"></div>
    <!-- Borrowed from the transfers menu, as this page already borrows
         `servers_col_actions`: the wording is generic and translated. -->
    <button class="ctx-item" role="menuitem" onclick={resetSearchColumns}>{m.transfers_reset_columns()}</button>
  </div>
{/if}

<style>
  .header-actions {
    display: flex;
    gap: 8px;
    align-items: center;
  }

  .kad-layout {
    flex: 1;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    padding: var(--workspace-padding);
    gap: 12px;
    background: var(--bg-primary);
  }

  .kad-upper {
    display: flex;
    flex: 1;
    min-height: 0;
    gap: 12px;
  }

  .kad-upper-left {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-width: 0;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    overflow: hidden;
    background: var(--bg-secondary);
    box-shadow: var(--raised-shadow);
  }

  .kad-upper-right {
    width: 340px;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    gap: 12px;
    overflow-y: auto;
  }

  .panel-toolbar {
    display: flex;
    align-items: center;
    padding: 0;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
    flex-shrink: 0;
  }

  .toolbar-label {
    padding: 9px 14px;
    font-size: var(--font-size-md);
    font-weight: 600;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .filter-input {
    flex: 1 1 120px;
    min-width: 80px;
    max-width: 280px;
    margin: 4px 6px 4px 0;
    padding: 5px 12px;
    font-size: var(--font-size-sm);
    background: var(--bg-secondary);
    color: var(--text-primary);
    border: 1px solid var(--input-border);
    border-radius: var(--radius-pill);
  }
  .filter-input:focus {
    outline: none;
    border-color: var(--accent);
  }
  .filter-input:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .filter-select {
    margin: 4px 6px 4px 0;
    padding: 5px 24px 5px 10px;
    font-size: var(--font-size-sm);
    background-color: var(--bg-secondary);
    color: var(--text-primary);
    border: 1px solid var(--input-border);
    border-radius: var(--radius-pill);
  }
  .filter-select:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .empty-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    justify-content: center;
    margin-top: 10px;
  }

  /* --- Modal --- */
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
  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
  }
  .modal-header h3 { margin: 0; font-size: var(--font-size-lg); font-weight: 600; }
  .modal-body { padding: 16px 20px; overflow-y: auto; flex: 1; }
  .modal-footer {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 12px 20px;
    border-top: 1px solid var(--border);
  }
  .form-row {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 12px;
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
    padding: 7px 10px;
    font-size: var(--font-size-sm);
    border: 1px solid var(--input-border);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    color: inherit;
    outline: none;
  }
  .form-input:focus { border-color: var(--accent); }

  /* Bootstrap modal */
  .bootstrap-modal {
    width: min(520px, calc(100vw - 40px));
  }
  .bootstrap-tabs {
    display: flex;
    gap: 2px;
    margin-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }
  .bootstrap-tabs button {
    flex: 1;
    padding: 8px 10px;
    background: transparent;
    color: var(--text-secondary);
    border: none;
    border-bottom: 2px solid transparent;
    cursor: pointer;
    font-size: var(--font-size-sm);
    font-weight: 600;
  }
  .bootstrap-tabs button:hover {
    color: var(--text-primary);
  }
  .bootstrap-tabs button.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
  }
  .bootstrap-hint {
    font-size: var(--font-size-sm);
    color: var(--text-muted);
    margin: 0 0 12px 0;
    line-height: 1.5;
  }
  .bootstrap-default {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-top: 12px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
  }
  .bootstrap-default .bootstrap-hint {
    margin: 0;
  }
  .bootstrap-default button {
    flex-shrink: 0;
  }
  .bootstrap-hint code {
    font-family: var(--font-mono);
    background: var(--bg-tertiary);
    padding: 1px 4px;
    border-radius: var(--radius-sm);
  }
  .port-input {
    width: 110px;
  }

  .panel-content {
    flex: 1;
    min-height: 0;
  }

  .panel-content.scrollable {
    overflow: auto;
  }

  .panel-title {
    font-size: var(--font-size-sm);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
    margin-bottom: 10px;
  }

  .stats-panel {
    padding: 12px 14px;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    background: var(--raised-bg);
    box-shadow: var(--raised-shadow);
  }

  /*
   * Stats panel redesigned as stacked "stat tiles" grouped into three
   * logical sections: overall health, peer counts, and reachability.
   * Each tile stacks its label above its value so long values (badges,
   * IP addresses, "Not Mapped") get the full tile width and never
   * truncate. Group separators replace per-row dashed borders so the
   * card reads calmer and more scannable.
   *
   * Container-query responsive: two / four columns when the panel is
   * wide, one / two columns when it's narrow (sidebar-constrained).
   */
  .stats-panel {
    container-type: inline-size;
  }

  /* Tiles, groups and their collapse come from app.css, shared with the
     `NetworkStatusTiles` block this panel ends in. */
  .stat-group:first-of-type {
    padding-top: 0;
  }

  /* No `:last-of-type` reset here any more: the panel's last group lives in
     `NetworkStatusTiles`, which drops its own trailing rule. Stripping the
     border off the last group *this page* owns just deleted the separator
     between the KAD counters and the reachability tiles below them. */

  /* Action row at the foot of the Network Status panel (Bootstrap /
     Recheck Firewall). */
  .stats-actions {
    display: flex;
    gap: 8px;
    margin-top: 14px;
  }

  .stats-actions button {
    flex: 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    font-size: var(--font-size-sm);
    padding: 7px 10px;
    white-space: nowrap;
  }

  .tile-wide {
    grid-column: span 1;
  }

  /* The explanation behind a term, on a button so the keyboard and touch
     reach it too; same look as `NetworkStatusTiles`' own. */
  .stat-label-row {
    display: flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
  }

  .stat-label-row .stat-label {
    min-width: 0;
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
    font: inherit;
    font-size: 9px;
    font-weight: 700;
    line-height: 1;
    cursor: pointer;
  }

  .term-help:hover,
  .term-help[aria-expanded='true'] {
    background: transparent;
    color: var(--accent);
    border-color: var(--accent);
  }

  .term-help:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  .tile-help {
    margin: 6px 0 8px;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-secondary);
  }

  /* Numeric readouts get the larger "stat card" treatment so peer
     counts read at a glance. Tabular numerals keep digits aligned
     across rows. Qualified so it outranks the shared `.stat-tile .stat-value`
     whatever order the stylesheets load in. */
  .stat-tile .stat-numeric {
    font-size: var(--font-size-xl);
    font-weight: 700;
    font-variant-numeric: tabular-nums;
    letter-spacing: -0.3px;
  }

  .kad-lower {
    flex: 1 1 32%;
    max-height: 42%;
    display: flex;
    flex-direction: column;
    min-height: 120px;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    overflow: hidden;
    background: var(--bg-secondary);
    box-shadow: var(--raised-shadow);
  }

  .section-header {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 9px 14px;
    font-size: var(--font-size-md);
    font-weight: 600;
    color: var(--text-secondary);
    background: var(--bg-surface);
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }

  .section-icon {
    display: inline-flex;
    align-items: center;
    opacity: 0.6;
  }


  .compact-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--font-size-xs);
  }

  .compact-table th {
    padding: 5px 8px;
    font-size: var(--font-size-2xs);
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--bg-secondary);
    letter-spacing: 0.2px;
  }

  .compact-table td {
    padding: 3px 8px;
    font-size: var(--font-size-xs);
    line-height: 1.2;
  }

  .compact-table tbody tr {
    height: 26px;
  }

  .compact-table tbody tr.row-alt td,
  .compact-table tbody tr:nth-child(even):not(.virtual-row):not(.spacer-row) td {
    background: var(--table-row-alt);
  }

  /*
   * The fixed layout is the half of the resizable-columns work that CSS owns:
   * without it the browser keeps sizing each column from its widest cell, and
   * the `<colgroup>` the Svelte side emits is ignored — which is what had the
   * columns sliding sideways every time a counter gained a digit. The table
   * carries a definite inline `width` (summed from the column widths) for the
   * same reason; an intrinsic keyword like `max-content` would hand sizing
   * back to the content.
   */
  .searches-table {
    table-layout: fixed;
  }

  /* `.compact-table th` is already `position: sticky`, which is what gives the
     absolutely-positioned handle below something to anchor to. */
  .searches-table th {
    overflow: hidden;
    padding-right: 14px;
  }

  .searches-table th.resizing {
    color: var(--text-primary);
  }

  .header-content {
    display: block;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .searches-table .num {
    text-align: right;
    font-variant-numeric: tabular-nums;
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

  .searches-table th:hover .col-resize-handle::after,
  .searches-table th.resizing .col-resize-handle::after,
  .col-resize-handle:hover::after,
  .col-resize-handle:active::after {
    background: var(--accent);
  }

  .col-resize-handle:focus {
    outline: none;
  }

  /*
   * `.contact-id` and `.distance` are reused by the Searches table's
   * Key column (monospace hex + muted color). The Contacts table
   * additionally needs a flex layout so the hover-revealed Copy button
   * can sit on the right edge. Keep the `<td>` as a native table cell so
   * row borders and backgrounds remain continuous, and apply flex only
   * to the inner wrapper used by Contacts rows.
   */
  .contact-id {
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
  }

  .distance {
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs);
    color: var(--text-secondary);
  }

  .contact-cell-inner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-width: 0;
  }

  .cell-content {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .copy-btn {
    padding: 0 !important;
    min-width: 0;
    width: 18px;
    height: 18px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    opacity: 0;
    transition: opacity var(--transition-fast), color var(--transition-fast), background var(--transition-fast);
    color: var(--text-secondary);
    line-height: 1;
    background: none;
    border: 1px solid transparent;
    cursor: pointer;
  }

  .copy-btn svg {
    width: 12px;
    height: 12px;
  }

  tr:hover .copy-btn,
  .copy-btn:focus-visible {
    opacity: 1;
  }

  .copy-btn:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .contact-type {
    font-size: var(--font-size-2xs);
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  /* Single-letter sigil that pairs with the type color so the contact
     state is distinguishable without relying on hue. Sized to mimic a
     small chip; inherits its hue from `.contact-type`'s color rule so
     type-{n} colors flow through automatically. */
  .type-glyph {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 14px;
    height: 14px;
    border-radius: var(--radius-sm);
    font-size: 9px;
    font-weight: 700;
    line-height: 1;
    background: color-mix(in srgb, currentColor 18%, transparent);
    border: 1px solid color-mix(in srgb, currentColor 32%, transparent);
    text-transform: uppercase;
    flex-shrink: 0;
  }

  .type-0, .type-1 {
    color: var(--success);
  }

  .type-2 {
    color: var(--accent);
  }

  .type-3 {
    color: var(--warning);
  }

  .type-4 {
    color: var(--danger);
  }

  .type-bootstrap {
    color: var(--text-muted);
    font-style: italic;
  }

  .unverified {
    opacity: 0.6;
  }

  /* Per-row Cancel: compact danger chip that fits the 26px row and
     keeps the stop glyph readable (global button padding would clip it). */
  .cancel-btn {
    padding: 0 !important;
    min-width: 0;
    width: 22px;
    height: 22px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--danger);
    border: 1px solid color-mix(in srgb, var(--danger) 38%, var(--border));
    background: color-mix(in srgb, var(--danger) 12%, transparent);
    line-height: 1;
  }

  .cancel-btn svg {
    width: 14px;
    height: 14px;
  }

  .cancel-btn:hover:not(:disabled) {
    color: var(--on-danger);
    border-color: var(--danger);
    background: var(--danger);
  }

  .cancel-btn:disabled {
    opacity: 0.5;
    cursor: default;
  }

  /* Short laptop viewports: give the contact map more of the column and
     keep the lower pane from claiming a fixed ~38% that forces page scroll. */
  @media (max-height: 900px) {
    .kad-lower {
      flex: 0 1 28%;
      max-height: 34%;
      min-height: 100px;
    }
  }

  @media (max-width: 1200px) {
    .kad-layout {
      padding: 10px;
      gap: 10px;
    }

    .kad-upper {
      flex-direction: column;
      gap: 10px;
    }

    .kad-upper-right {
      width: 100%;
      max-height: 42%;
      flex-direction: row;
      align-items: stretch;
    }

    .stats-panel {
      flex: 1;
      min-width: 0;
    }

    .kad-lower {
      flex: 1;
      max-height: none;
      min-height: 160px;
    }
  }

  @media (max-width: 760px) {
    .kad-upper-right {
      flex-direction: column;
      max-height: none;
    }
  }
</style>
