<script lang="ts">
  import type { FileInfo } from '$lib/types';
  import FileTypeIcon from '$lib/components/FileTypeIcon.svelte';
  import { extensionFromPath, fileTypeKey } from '$lib/fileTypes';
  import { passiveScroll } from '$lib/actions/passiveScroll';
  import { ctxMenuPosition } from '$lib/actions/ctxMenu';
  import { menuKeydown, swallowKeyboardContextMenu } from '$lib/a11y';
  import { formatSize, formatNumber, formatDateTime, formatDateWithYear as formatDate } from '$lib/utils';
  import { onMount, onDestroy, tick, untrack } from 'svelte';
  import * as m from '$lib/paraglide/messages';
  import { networkStats, serverStatus } from '$lib/stores/network';
  import { unpublishedText } from '$lib/publishState';

  type SortField =
    | 'name'
    | 'size'
    | 'extension'
    | 'category'
    | 'priority'
    | 'hash'
    | 'requests'
    | 'accepted'
    | 'bytes_transferred'
    | 'folder'
    | 'complete_sources'
    | 'modified_at';

  type LibraryColumn = {
    key: string;
    label: () => string;
    width: number;
    minWidth: number;
    sortField?: SortField;
    /** Header tooltip, where the label alone doesn't explain the cells. */
    hint?: () => string;
  };

  // `shared` is sized for the badge row rather than its header: a file can
  // carry the share tick plus KAD / eD2K / Ember pills at once. Its
  // `minWidth` doubles as the migration for anyone whose saved width predates
  // the Ember badge, because `loadColumnState` clamps restored widths up to it.
  const ALL_COLUMNS: LibraryColumn[] = [
    { key: 'name',        label: () => m.library_col_filename(),    width: 280, minWidth: 140, sortField: 'name' },
    { key: 'size',        label: () => m.library_col_size(),        width: 75,  minWidth: 56,  sortField: 'size' },
    { key: 'type',        label: () => m.library_col_type(),        width: 70,  minWidth: 56,  sortField: 'extension' },
    { key: 'category',    label: () => m.transfers_col_category(),  width: 90,  minWidth: 60,  sortField: 'category' },
    { key: 'priority',    label: () => m.library_col_priority(),    width: 72,  minWidth: 60,  sortField: 'priority' },
    { key: 'transferred', label: () => m.library_col_transferred(), width: 90,  minWidth: 60,  sortField: 'bytes_transferred', hint: () => m.library_col_session_alltime_hint() },
    { key: 'sources',     label: () => m.library_col_peers(),       width: 118, minWidth: 84,  sortField: 'complete_sources' },
    { key: 'shared',      label: () => m.library_col_published(),   width: 132, minWidth: 96 },
    { key: 'hash',        label: () => m.library_col_file_id(),     width: 120, minWidth: 80,  sortField: 'hash' },
    { key: 'requests',    label: () => m.library_col_requests(),    width: 70,  minWidth: 50,  sortField: 'requests', hint: () => m.library_col_session_alltime_hint() },
    { key: 'accepted',    label: () => m.library_col_accepted(),    width: 70,  minWidth: 50,  sortField: 'accepted', hint: () => m.library_col_session_alltime_hint() },
    { key: 'folder',      label: () => m.library_col_folder(),      width: 100, minWidth: 60,  sortField: 'folder' },
    { key: 'modified',    label: () => m.library_col_modified(),    width: 100, minWidth: 80,  sortField: 'modified_at' },
  ];

  const DEFAULT_HIDDEN = new Set(['hash', 'requests', 'accepted', 'folder']);
  /** Columns whose cells are right-aligned numbers; their headers align with them. */
  const NUMERIC_COLUMNS = new Set(['size', 'requests', 'accepted', 'transferred', 'sources']);
  const FIXED_KEY = 'name';
  const STORAGE_WIDTHS = 'library-col-widths';
  const STORAGE_HIDDEN = 'library-col-hidden';
  const STORAGE_ORDER = 'library-col-order';

  let {
    sortedFiles,
    selectedPath,
    contextPath = null,
    onSelectPath,
    onOpenFile,
    onRowContextMenu,
    fileType,
    categoryLabel,
    priorityLabel,
    formatTransferred,
    toggleSort,
    sortOnKey,
    arrow,
    ariaSort,
    checkedPaths = new Set<string>(),
    allChecked = false,
    someChecked = false,
    onToggleCheck,
    onToggleCheckAll,
    missingPaths = new Set<string>(),
    highlight = '',
    hashingIdle = false,
  }: {
    sortedFiles: FileInfo[];
    selectedPath: string | null;
    /** Row under an open context menu (highlight without opening properties). */
    contextPath?: string | null;
    onSelectPath: (path: string) => void;
    onOpenFile: (path: string) => void;
    onRowContextMenu: (e: MouseEvent, file: FileInfo) => void;
    fileType: (ext: string) => string;
    /** The download category a file is filed under, as shown; '' for none. */
    categoryLabel: (file: FileInfo) => string;
    priorityLabel: (p: string) => string;
    formatTransferred: (session: number, alltime: number) => string;
    toggleSort: (field: SortField) => void;
    sortOnKey: (e: KeyboardEvent, field: SortField) => void;
    arrow: (field: string) => string;
    ariaSort: (field: string) => 'ascending' | 'descending' | 'none';
    checkedPaths?: Set<string>;
    allChecked?: boolean;
    someChecked?: boolean;
    onToggleCheck?: (path: string, shiftKey: boolean) => void;
    onToggleCheckAll?: () => void;
    missingPaths?: Set<string>;
    /** The search text the rows were filtered by, marked in each name. */
    highlight?: string;
    /** No scan or hash pass is running, and none was stopped: a row still
     *  without a hash is one whose read stalled, not one waiting its turn. */
    hashingIdle?: boolean;
  } = $props();

  let highlightLower = $derived(highlight.trim().toLowerCase());
  let publishNetworks = $derived({
    kad: $networkStats.status === 'connected',
    server: $serverStatus === 'connected',
    ember: ($networkStats.ember_dht_verified_contacts ?? 0) > 0,
  });

  /** `name` split around its first case-insensitive match of the search, the
   *  same test the filter uses; `null` when there is nothing to mark. */
  function splitOnMatch(name: string): [string, string, string] | null {
    const q = highlightLower;
    if (!q) return null;
    const lower = name.toLowerCase();
    // Lower-casing that changes the length (a few non-Latin letters) would
    // put the index on the wrong characters of the original.
    if (lower.length !== name.length) return null;
    const at = lower.indexOf(q);
    if (at < 0) return null;
    return [name.slice(0, at), name.slice(at, at + q.length), name.slice(at + q.length)];
  }

  // --- Virtualization ---
  const ROW_HEIGHT = 28;
  const OVERSCAN = 10;

  let scrollContainer: HTMLDivElement | undefined = $state(undefined);
  /** The sticky header sits inside the scroll container, above the rows. */
  let headerHeight = $state(0);
  // `indeterminate` is an IDL property only — it has no HTML attribute, so a
  // one-way `indeterminate={...}` in the template is a no-op in Svelte 5.
  // Drive it imperatively from an effect so the header checkbox shows the
  // partial-selection dash.
  let headerCheckbox: HTMLInputElement | undefined = $state(undefined);
  $effect(() => {
    if (headerCheckbox) headerCheckbox.indeterminate = someChecked && !allChecked;
  });
  let scrollTop = $state(0);
  let viewportHeight = $state(600);

  let scrollRaf = 0;
  let lastScrollEl: HTMLDivElement | null = null;

  function onTableScroll(e: Event) {
    lastScrollEl = e.target as HTMLDivElement;
    if (scrollRaf) return;
    scrollRaf = requestAnimationFrame(() => {
      scrollRaf = 0;
      if (lastScrollEl) scrollTop = lastScrollEl.scrollTop;
    });
  }

  let virtualSlice = $derived.by(() => {
    const totalRows = sortedFiles.length;
    if (totalRows === 0) return { startIdx: 0, endIdx: 0, topPad: 0, visible: [] as FileInfo[] };
    const firstVisible = Math.floor(scrollTop / ROW_HEIGHT);
    const visibleCount = Math.ceil(viewportHeight / ROW_HEIGHT);
    const startIdx = Math.max(0, firstVisible - OVERSCAN);
    const endIdx = Math.min(totalRows, firstVisible + visibleCount + OVERSCAN);
    return {
      startIdx,
      endIdx,
      topPad: startIdx * ROW_HEIGHT,
      visible: sortedFiles.slice(startIdx, endIdx),
    };
  });

  $effect(() => {
    const maxScroll = Math.max(0, sortedFiles.length * ROW_HEIGHT + headerHeight - viewportHeight);
    const current = untrack(() => scrollTop);
    if (current > maxScroll) {
      scrollTop = maxScroll;
      if (scrollContainer) scrollContainer.scrollTop = maxScroll;
    }
  });

  // Public: nudge a row into view if it isn't already visible. Used by
  // the parent page when the user moves keyboard selection with the
  // arrow keys — without this, the new selection can scroll out of
  // sight because the table is virtualized.
  export function scrollRowIntoView(index: number) {
    if (!scrollContainer || index < 0 || index >= sortedFiles.length) return;
    const rowTop = index * ROW_HEIGHT;
    const rowBottom = rowTop + ROW_HEIGHT;
    // Row offsets start below the header, which covers the top of the view.
    const rowsHeight = scrollContainer.clientHeight - headerHeight;
    const viewTop = scrollContainer.scrollTop;
    const viewBottom = viewTop + rowsHeight;
    let newTop: number | null = null;
    if (rowTop < viewTop) {
      newTop = rowTop;
    } else if (rowBottom > viewBottom) {
      newTop = rowBottom - rowsHeight;
    }
    if (newTop !== null) {
      scrollContainer.scrollTop = newTop;
      // Mirror `onTableScroll`'s effect on `scrollTop` immediately instead
      // of waiting for the native `scroll` event's rAF callback. Keyboard
      // navigation calls this synchronously before the next paint, so
      // without this `virtualSlice` would still be computed from the old
      // `scrollTop` for one frame — the newly-selected row could land in
      // the just-scrolled-past overscan gap and flash unhighlighted.
      scrollTop = newTop;
    }
  }

  // Public: let the parent page open the column show/hide/reorder menu
  // from a visible toolbar button. The menu was previously reachable only
  // by right-clicking a column header, with no on-screen hint that it
  // existed at all.
  export function openColumnMenu(e: MouseEvent) {
    // A click from the keyboard (Enter/Space on the button) has no pointer
    // position: open below the button rather than in the window's corner.
    const anchor = e.currentTarget;
    if (e.detail === 0 && anchor instanceof HTMLElement) {
      e.preventDefault();
      e.stopPropagation();
      const rect = anchor.getBoundingClientRect();
      showMenu({ x: rect.left, y: rect.bottom + 2 });
      return;
    }
    openMenu(e);
  }

  $effect(() => {
    const el = scrollContainer;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) viewportHeight = entry.contentRect.height;
    });
    ro.observe(el);
    viewportHeight = el.clientHeight;
    return () => ro.disconnect();
  });

  // --- Column state ---
  let colWidths = $state<Record<string, number>>(
    Object.fromEntries(ALL_COLUMNS.map(c => [c.key, c.width]))
  );
  let colHidden = $state<Record<string, boolean>>(
    Object.fromEntries(ALL_COLUMNS.map(c => [c.key, DEFAULT_HIDDEN.has(c.key)]))
  );
  let colOrder = $state<string[]>(ALL_COLUMNS.map(c => c.key));

  function safeGet(key: string): string | null {
    try { return localStorage.getItem(key); } catch { return null; }
  }

  function loadColumnState() {
    const savedWidths = safeGet(STORAGE_WIDTHS);
    if (savedWidths) {
      try {
        const parsed = JSON.parse(savedWidths) as Record<string, unknown>;
        for (const col of ALL_COLUMNS) {
          const w = parsed[col.key];
          if (typeof w === 'number' && Number.isFinite(w)) {
            colWidths[col.key] = Math.max(col.minWidth, Math.round(w));
          }
        }
      } catch { localStorage.removeItem(STORAGE_WIDTHS); }
    }

    const savedOrder = safeGet(STORAGE_ORDER);
    if (savedOrder) {
      try {
        const parsed = JSON.parse(savedOrder);
        if (Array.isArray(parsed)) colOrder = sanitizeOrder(parsed);
      } catch { localStorage.removeItem(STORAGE_ORDER); }
    }

    const savedHidden = safeGet(STORAGE_HIDDEN);
    if (savedHidden) {
      try {
        const parsed = JSON.parse(savedHidden);
        // Only a list replaces the defaults; anything else leaves them alone
        // rather than showing every default-hidden column.
        if (Array.isArray(parsed)) {
          colHidden = Object.fromEntries(ALL_COLUMNS.map(c => [c.key, false]));
          for (const k of parsed) {
            if (typeof k === 'string' && k !== FIXED_KEY && ALL_COLUMNS.some(c => c.key === k)) {
              colHidden[k] = true;
            }
          }
        }
      } catch { localStorage.removeItem(STORAGE_HIDDEN); }
    }
  }

  function sanitizeOrder(raw: unknown[]): string[] {
    const allKeys = ALL_COLUMNS.map(c => c.key);
    const seen = new Set<string>();
    const result: string[] = [];
    for (const v of raw) {
      if (typeof v === 'string' && !seen.has(v) && allKeys.includes(v)) {
        seen.add(v);
        result.push(v);
      }
    }
    for (const k of allKeys) {
      if (!seen.has(k)) result.push(k);
    }
    const fixedIdx = result.indexOf(FIXED_KEY);
    if (fixedIdx > 0) {
      result.splice(fixedIdx, 1);
      result.unshift(FIXED_KEY);
    }
    return result;
  }

  // Guarded like the `safeGet` reads above. `persistWidths` runs from the
  // resize mouseup before the drag listeners are removed, so an unguarded throw
  // there would strand the drag with the body stuck in `col-resize`.
  function persistWidths() {
    try {
      localStorage.setItem(STORAGE_WIDTHS, JSON.stringify(colWidths));
    } catch { /* storage unavailable — a lost column width is not worth failing on */ }
  }
  function persistSetup() {
    try {
      localStorage.setItem(STORAGE_HIDDEN, JSON.stringify(
        orderedColumns.filter(c => colHidden[c.key]).map(c => c.key)
      ));
      localStorage.setItem(STORAGE_ORDER, JSON.stringify(colOrder));
    } catch { /* storage unavailable */ }
  }

  let orderedColumns = $derived.by(() => {
    return colOrder
      .map(k => ALL_COLUMNS.find(c => c.key === k))
      .filter((c): c is LibraryColumn => !!c);
  });

  let visibleColumns = $derived.by(() => {
    return orderedColumns.filter(c => c.key === FIXED_KEY || !colHidden[c.key]);
  });

  function getColWidth(key: string): number {
    return colWidths[key] ?? ALL_COLUMNS.find(c => c.key === key)?.width ?? 80;
  }

  let tableMinWidth = $derived(
    visibleColumns.reduce((sum, c) => sum + getColWidth(c.key), 0) + (onToggleCheck ? 32 : 0)
  );

  // --- Column resize ---
  let activeResize: { key: string } | null = $state(null);
  let resizeCleanup: (() => void) | null = null;

  function endResize() {
    resizeCleanup?.();
    resizeCleanup = null;
    activeResize = null;
  }

  function beginResize(event: MouseEvent, key: string) {
    event.preventDefault();
    event.stopPropagation();
    endResize();
    const startX = event.clientX;
    const startW = getColWidth(key);
    const minW = ALL_COLUMNS.find(c => c.key === key)?.minWidth ?? 40;
    const prevCursor = document.body.style.cursor;
    const prevSelect = document.body.style.userSelect;
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
    activeResize = { key };

    const onMove = (e: MouseEvent) => {
      colWidths[key] = Math.max(minW, Math.round(startW + (e.clientX - startX)));
    };
    const onUp = () => {
      persistWidths();
      document.body.style.cursor = prevCursor;
      document.body.style.userSelect = prevSelect;
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
      resizeCleanup = null;
      activeResize = null;
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    window.addEventListener('blur', onUp);
    resizeCleanup = () => {
      document.body.style.cursor = prevCursor;
      document.body.style.userSelect = prevSelect;
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      window.removeEventListener('blur', onUp);
    };
  }

  function swallowClick(e: MouseEvent) { e.preventDefault(); e.stopPropagation(); }

  const RESIZE_STEP = 10;
  /** Where the arrow keys stop widening; a drag can go further. */
  const MAX_KEYBOARD_WIDTH = 800;

  function onResizeKeydown(e: KeyboardEvent, col: LibraryColumn) {
    // On the page these would open or check the selected row.
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    e.preventDefault();
    e.stopPropagation();
    const width = getColWidth(col.key);
    const next = width + (e.key === 'ArrowRight' ? RESIZE_STEP : -RESIZE_STEP);
    colWidths[col.key] = Math.max(col.minWidth, Math.min(Math.max(MAX_KEYBOARD_WIDTH, width), next));
    persistWidths();
  }

  // --- Column drag reorder ---
  let activeDrag: { key: string } | null = $state(null);
  let dropTarget: { key: string; position: 'before' | 'after' } | null = $state(null);
  let suppressClickUntil = 0;

  function canDrag(key: string): boolean {
    return key !== FIXED_KEY && !colHidden[key];
  }

  function onDragStart(e: DragEvent, key: string) {
    if (!canDrag(key)) { e.preventDefault(); return; }
    closeMenu();
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', key);
    }
    activeDrag = { key };
    dropTarget = null;
  }

  function onDragOver(e: DragEvent, key: string) {
    if (!activeDrag) return;
    if (activeDrag.key === key) {
      // Back over the column being dragged: dropping here changes nothing.
      dropTarget = null;
      return;
    }
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'move';
    const el = e.currentTarget;
    if (!(el instanceof HTMLElement)) return;
    const rect = el.getBoundingClientRect();
    const mid = rect.left + rect.width / 2;
    let pos: 'before' | 'after' = e.clientX < mid ? 'before' : 'after';
    if (key === FIXED_KEY) pos = 'after';
    dropTarget = { key, position: pos };
  }

  function onDrop(e: DragEvent, key: string) {
    if (!activeDrag) return;
    e.preventDefault();
    onDragOver(e, key);
    if (dropTarget) {
      const src = activeDrag.key;
      const next = [...colOrder];
      const srcIdx = next.indexOf(src);
      let tgtIdx = next.indexOf(dropTarget.key);
      if (srcIdx >= 0 && tgtIdx >= 0) {
        next.splice(srcIdx, 1);
        let insert = dropTarget.position === 'after' ? tgtIdx + 1 : tgtIdx;
        if (srcIdx < insert) insert -= 1;
        insert = Math.max(1, Math.min(insert, next.length));
        next.splice(insert, 0, src);
        next.splice(0, next.length, FIXED_KEY, ...next.filter(k => k !== FIXED_KEY));
        colOrder = next;
        persistSetup();
      }
      suppressClickUntil = Date.now() + 250;
    }
    activeDrag = null;
    dropTarget = null;
  }

  function onDragEnd() {
    if (activeDrag) suppressClickUntil = Date.now() + 250;
    activeDrag = null;
    dropTarget = null;
  }

  function isDropBefore(key: string): boolean {
    return dropTarget?.key === key && dropTarget.position === 'before';
  }
  function isDropAfter(key: string): boolean {
    return dropTarget?.key === key && dropTarget.position === 'after';
  }

  // --- Column context menu ---
  let colMenu: { x: number; y: number } | null = $state(null);
  let colMenuEl: HTMLDivElement | undefined = $state(undefined);
  /** What had focus when the menu opened, given back when it closes. */
  let colMenuReturnFocus: HTMLElement | null = null;

  function showMenu(at: { x: number; y: number }) {
    const active = document.activeElement;
    if (!colMenu && active instanceof HTMLElement && active !== document.body) colMenuReturnFocus = active;
    colMenu = at;
    // Without focus inside it, the arrow keys would move the row selection
    // underneath the menu.
    void tick().then(() => colMenuEl?.querySelector<HTMLElement>('[role^="menuitem"]')?.focus());
  }

  function openMenu(e: MouseEvent) {
    e.preventDefault();
    e.stopPropagation();
    showMenu({ x: e.clientX, y: e.clientY });
  }

  function closeMenu() {
    colMenu = null;
    colMenuReturnFocus = null;
  }

  function closeMenuAndRefocus() {
    const target = colMenuReturnFocus;
    closeMenu();
    if (target?.isConnected) target.focus();
  }

  // Registered for the capture phase: the page listens on the document too, and
  // a bubble-phase stop could not keep its Escape from also clearing the
  // selection (closing the drawer and stopping playback).
  function onDocumentKeydown(event: KeyboardEvent) {
    if (event.key === 'Escape' && colMenu) {
      event.preventDefault();
      event.stopPropagation();
      closeMenuAndRefocus();
    }
  }

  function onMenuKeydown(e: KeyboardEvent) {
    if (e.key === 'Tab') {
      closeMenuAndRefocus();
      return;
    }
    menuKeydown(e, colMenuEl);
  }

  function toggleVisibility(key: string) {
    if (key === FIXED_KEY) return;
    colHidden[key] = !colHidden[key];
    persistSetup();
  }

  function resetLayout() {
    colHidden = Object.fromEntries(ALL_COLUMNS.map(c => [c.key, DEFAULT_HIDDEN.has(c.key)]));
    colOrder = ALL_COLUMNS.map(c => c.key);
    colWidths = Object.fromEntries(ALL_COLUMNS.map(c => [c.key, c.width]));
    persistSetup();
    persistWidths();
  }

  function onHeaderClick(col: LibraryColumn) {
    if (Date.now() < suppressClickUntil) return;
    if (col.sortField) toggleSort(col.sortField);
  }

  // The table is one tab stop: focus stays on the scroll container, the page's
  // arrow keys move `selectedPath`, and `aria-activedescendant` points at the
  // selected row. A focused row would be lost to `<body>` as soon as
  // virtualization unmounted it.
  const uid = $props.id();
  function rowId(index: number): string {
    return `${uid}-row-${index}`;
  }

  let activeIndex = $derived(selectedPath ? sortedFiles.findIndex((f) => f.path === selectedPath) : -1);
  let activeRowId = $derived(
    activeIndex >= virtualSlice.startIdx && activeIndex < virtualSlice.endIdx ? rowId(activeIndex) : undefined,
  );

  function onGridKeydown(event: KeyboardEvent) {
    // Do not replace a checkbox's own native keyboard behavior.
    if (event.target !== event.currentTarget) return;
    const index = activeIndex;
    const file = index >= 0 ? sortedFiles[index] : undefined;
    if (!file) return;
    if (event.key === 'Enter') {
      event.preventDefault();
      event.stopPropagation();
      onOpenFile(file.path);
      return;
    }
    if (event.key === ' ') {
      event.preventDefault();
      event.stopPropagation();
      onSelectPath(file.path);
      onToggleCheck?.(file.path, event.shiftKey);
      return;
    }
    if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) {
      event.preventDefault();
      event.stopPropagation();
      swallowKeyboardContextMenu();
      // Beside the row the menu is for, brought into the rendered window first.
      scrollRowIntoView(index);
      void tick().then(() => {
        const row = document.getElementById(rowId(index)) ?? scrollContainer;
        const rect = row?.getBoundingClientRect();
        onRowContextMenu(
          new MouseEvent('contextmenu', {
            bubbles: true,
            cancelable: true,
            clientX: rect ? rect.left + Math.min(24, rect.width / 2) : 0,
            clientY: rect ? rect.top + Math.min(16, rect.height / 2) : 0,
          }),
          file,
        );
      });
    }
  }

  // --- Lifecycle ---
  onMount(() => {
    loadColumnState();
  });

  // Always run resize teardown on destroy, even if the user unmounts the
  // component mid-drag. Restore document cursor / user-select so the rest of
  // the app doesn't get stuck in col-resize mode after navigation.
  onDestroy(() => {
    if (scrollRaf) cancelAnimationFrame(scrollRaf);
    if (resizeCleanup) {
      try { resizeCleanup(); } catch { /* ignore */ }
      resizeCleanup = null;
      activeResize = null;
    }
    // Defensive: if cleanup missed (it shouldn't), explicitly reset body style.
    if (typeof document !== 'undefined') {
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    }
  });
</script>

<svelte:document onclick={() => closeMenu()} onkeydowncapture={onDocumentKeydown} />

<div class="library-virtual-table-root">
<!-- The header is inside the grid, held at the top as the rows scroll, so each
     cell is read with its column's name. -->
<div
  class="vtable-scroll scroll-shadows"
  class:no-cursor={activeIndex < 0}
  bind:this={scrollContainer}
  use:passiveScroll={onTableScroll}
  title={m.library_table_hint()}
  role="grid"
  tabindex="0"
  aria-label={m.library_files_grid_aria()}
  aria-rowcount={sortedFiles.length + 1}
  aria-activedescendant={activeRowId}
  onkeydown={onGridKeydown}
>
<div class="vtable-header" class:scrolled={scrollTop > 0} role="rowgroup" bind:clientHeight={headerHeight}>
  <table class="lib-table" role="presentation" style="min-width:{tableMinWidth}px;">
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <thead oncontextmenu={openMenu}>
      <!-- svelte-ignore a11y_no_redundant_roles -->
      <tr role="row" aria-rowindex={1}>
        {#if onToggleCheck}
          <!-- svelte-ignore a11y_no_redundant_roles -->
          <th class="col-check" role="columnheader">
            <input
              type="checkbox"
              bind:this={headerCheckbox}
              checked={allChecked}
              onchange={() => onToggleCheckAll?.()}
              aria-label={m.library_select_all_files()}
              title={m.library_select_all_files()}
            />
          </th>
        {/if}
        {#each visibleColumns as col (col.key)}
          <th
            style="width:{getColWidth(col.key)}px;min-width:{col.minWidth}px;"
            class:sortable={!!col.sortField}
            class:resizing={activeResize?.key === col.key}
            class:drag-enabled={canDrag(col.key)}
            class:drop-before={isDropBefore(col.key)}
            class:drop-after={isDropAfter(col.key)}
            class:num={NUMERIC_COLUMNS.has(col.key)}
            tabindex={col.sortField ? 0 : undefined}
            role="columnheader"
            draggable={canDrag(col.key)}
            aria-sort={col.sortField ? ariaSort(col.sortField) : undefined}
            onclick={() => onHeaderClick(col)}
            onkeydown={(e) => {
              if (!col.sortField || e.target !== e.currentTarget) return;
              sortOnKey(e, col.sortField);
              // Sorting is all these keys do here; on the page they would also
              // open or check the selected row.
              if (e.key === 'Enter' || e.key === ' ') e.stopPropagation();
            }}
            ondragstart={(e) => onDragStart(e, col.key)}
            ondragover={(e) => onDragOver(e, col.key)}
            ondrop={(e) => onDrop(e, col.key)}
            ondragend={onDragEnd}
          >
            <span class="header-content" title={col.hint?.() ?? col.label()}>
              {col.label()}{#if col.sortField}<span aria-hidden="true">{arrow(col.sortField)}</span>{/if}
            </span>
            <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
            <div
              class="col-resize-handle"
              role="separator"
              tabindex="0"
              aria-orientation="vertical"
              aria-valuenow={getColWidth(col.key)}
              aria-valuemin={col.minWidth}
              aria-valuemax={Math.max(MAX_KEYBOARD_WIDTH, getColWidth(col.key))}
              aria-label={m.library_resize_column({ name: col.label() })}
              onmousedown={(e) => beginResize(e, col.key)}
              onclick={swallowClick}
              onkeydown={(e) => onResizeKeydown(e, col)}
            ></div>
          </th>
        {/each}
      </tr>
    </thead>
  </table>
</div>
  <div class="vtable-spacer" role="presentation" style="height:{sortedFiles.length * ROW_HEIGHT}px;">
    <table class="lib-table vtable-body" role="presentation" style="transform:translateY({virtualSlice.topPad}px);min-width:{tableMinWidth}px;">
      <colgroup>
        {#if onToggleCheck}<col style="width:32px;" />{/if}
        {#each visibleColumns as col (col.key)}
          <col style="width:{getColWidth(col.key)}px;" />
        {/each}
      </colgroup>
      <tbody>
        {#each virtualSlice.visible as file, i (file.path)}
          <!-- The role is not redundant: the table is presentational, so the
               rows belong to the scroll container's grid. -->
          <!-- svelte-ignore a11y_no_redundant_roles -->
          <tr
            id={rowId(virtualSlice.startIdx + i)}
            role="row"
            aria-rowindex={virtualSlice.startIdx + i + 2}
            class:row-alt={((virtualSlice.startIdx + i) & 1) === 1}
            class:selected={selectedPath === file.path}
            class:ctx-target={contextPath === file.path && selectedPath !== file.path}
            class:row-missing={missingPaths.has(file.path)}
            aria-selected={selectedPath === file.path}
            onclick={() => onSelectPath(file.path)}
            ondblclick={() => onOpenFile(file.path)}
            oncontextmenu={(e) => { closeMenu(); onRowContextMenu(e, file); }}
            style="height:{ROW_HEIGHT}px;"
          >
            {#if onToggleCheck}
              <td class="col-check" role="gridcell" onclick={(e) => e.stopPropagation()}>
                <!-- Out of the Tab order: the grid is one stop, Space on its
                     row checks it, and a stop per row walked every file. -->
                <input
                  type="checkbox"
                  tabindex="-1"
                  checked={checkedPaths.has(file.path)}
                  onclick={(e) => {
                    e.stopPropagation();
                    const box = e.currentTarget;
                    onToggleCheck(file.path, e.shiftKey);
                    // A Shift range only adds, so a checked box Shift-clicked
                    // stays checked in state while the browser has already
                    // unticked it, and the binding writes nothing when the value
                    // has not changed. Put the box back to what state says.
                    void tick().then(() => { box.checked = checkedPaths.has(file.path); });
                  }}
                  aria-label={m.library_select_file({ name: file.name })}
                />
              </td>
            {/if}
            {#each visibleColumns as col (col.key)}
              {#if col.key === 'name'}
                {@const nameParts = splitOnMatch(file.name)}
                <td class="cell-name" role="gridcell" title={missingPaths.has(file.path) ? m.library_row_missing_title({ path: file.path }) : file.path}>
                  <FileTypeIcon kind={fileTypeKey(file.extension || extensionFromPath(file.path))} size={18} />
                  {#if missingPaths.has(file.path)}
                    <svg class="missing-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" width="12" height="12" aria-hidden="true">
                      <path d="M8 1.5 1 14h14z"/><line x1="8" y1="6.5" x2="8" y2="9.5"/><line x1="8" y1="11.5" x2="8" y2="11.5"/>
                    </svg>
                  {/if}
                  {#if nameParts}{nameParts[0]}<mark class="name-match">{nameParts[1]}</mark>{nameParts[2]}{:else}{file.name}{/if}
                </td>
              {:else if col.key === 'size'}
                <td class="cell-num" role="gridcell">{formatSize(file.size)}</td>
              {:else if col.key === 'type'}
                <td class="cell-type" role="gridcell" title={fileType(file.extension)}>{fileType(file.extension)}</td>
              {:else if col.key === 'category'}
                {@const category = categoryLabel(file)}
                <td class="cell-category" role="gridcell" title={category}>{category || '\u2014'}</td>
              {:else if col.key === 'priority'}
                <td class="cell-prio prio-{file.priority}" role="gridcell" title={priorityLabel(file.priority)}>{priorityLabel(file.priority)}</td>
              {:else if col.key === 'hash'}
                <td class="cell-hash" role="gridcell" title={file.hash || m.library_hashing()}>
                  {#if file.hash}
                    {file.hash.substring(0, 16)}&hellip;
                  {:else}
                    <span class="hashing-label">{m.library_hashing()}</span>
                  {/if}
                </td>
              {:else if col.key === 'requests'}
                <td class="cell-num" role="gridcell">{formatNumber(file.requests)}{file.alltime_requests ? ` (${formatNumber(file.alltime_requests)})` : ''}</td>
              {:else if col.key === 'accepted'}
                <td class="cell-num" role="gridcell">{formatNumber(file.accepted)}{file.alltime_accepted ? ` (${formatNumber(file.alltime_accepted)})` : ''}</td>
              {:else if col.key === 'transferred'}
                <td class="cell-num" role="gridcell">{formatTransferred(file.bytes_transferred, file.alltime_transferred)}</td>
              {:else if col.key === 'folder'}
                <td class="cell-folder" role="gridcell" title={file.folder}>{file.folder.split(/[\\/]/).filter(Boolean).pop() || file.folder}</td>
              {:else if col.key === 'modified'}
                <td class="cell-date" role="gridcell" title={file.modified_at ? formatDateTime(file.modified_at) : ''}>{formatDate(file.modified_at)}</td>
              {:else if col.key === 'sources'}
                <td class="cell-num" role="gridcell">{file.complete_sources ? formatNumber(file.complete_sources) : '\u2014'}</td>
              {:else if col.key === 'shared'}
                <!-- What varies among shared files is where each has actually
                     reached, so that is what a shared row shows. -->
                <td class="cell-shared" role="gridcell">
                  {#if !file.shared}
                    <span class="not-shared" title={m.library_not_shared_title()}>{m.library_not_shared()}</span>
                  {:else if !file.hash && hashingIdle}
                    <span class="hashing-label" title={m.library_hash_unread_title()}>{m.library_hash_unread()}</span>
                  {:else if !file.hash}
                    <span class="hashing-label">{m.common_pending()}</span>
                  {:else if file.friends_only || file.shared_kad || file.shared_ed2k || file.shared_ember}
                    <span class="shared-badges">
                      {#if file.friends_only}<span class="shared-badge friends" title={m.library_friends_only_badge_title()}>{m.library_friends_only_badge()}</span>{/if}
                      {#if file.shared_kad}<span class="shared-badge kad" title={m.library_published_kad()}>KAD</span>{/if}
                      {#if file.shared_ed2k}<span class="shared-badge ed2k" title={m.library_published_ed2k()}>eD2K</span>{/if}
                      {#if file.shared_ember}<span class="shared-badge ember" title={m.library_published_ember()}>Ember</span>{/if}
                      {#if file.aich_hash}<span class="shared-badge aich" title={m.library_aich_available()}>AICH</span>{/if}
                    </span>
                  {:else}
                    <span class="not-published" title={unpublishedText(file.friends_only, publishNetworks)}>&#x2014;</span>
                    <!-- Repair data, not a place the file has reached, so it
                         rides along without counting as published. -->
                    {#if file.aich_hash}
                      <span class="shared-badges"><span class="shared-badge aich" title={m.library_aich_available()}>AICH</span></span>
                    {/if}
                  {/if}
                </td>
              {/if}
            {/each}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>
</div>

{#if colMenu}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    class="ctx-menu ctx-scroll"
    role="menu"
    tabindex="-1"
    aria-label={m.library_columns_title()}
    bind:this={colMenuEl}
    use:ctxMenuPosition={{ x: colMenu.x, y: colMenu.y }}
    onclick={(e) => e.stopPropagation()}
    onkeydown={onMenuKeydown}
  >
    <div class="ctx-label" role="presentation">{m.library_columns_title()}</div>
    {#each orderedColumns.filter(c => c.key !== FIXED_KEY) as col (col.key)}
      <button
        class="ctx-item"
        role="menuitemcheckbox"
        aria-checked={!colHidden[col.key]}
        onclick={() => toggleVisibility(col.key)}
      >{col.label()}</button>
    {/each}
    <div class="ctx-sep" role="separator"></div>
    <button class="ctx-item" role="menuitem" onclick={resetLayout}>{m.library_reset_columns()}</button>
  </div>
{/if}

<style>
  .library-virtual-table-root {
    flex: 1;
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }

  .vtable-header {
    position: sticky;
    top: 0;
    z-index: 2;
    transition: box-shadow var(--transition-fast);
  }
  /* The scroll shadow is drawn under the header now, so it casts its own. */
  .vtable-header.scrolled {
    box-shadow: 0 4px 8px -4px var(--scroll-shadow);
  }
  .vtable-header table {
    margin-bottom: 0;
  }
  .vtable-scroll {
    flex: 1;
    overflow-y: auto;
    overflow-x: auto;
    min-height: 0;
  }
  .vtable-spacer {
    position: relative;
    width: 100%;
  }
  .vtable-body {
    position: absolute;
    left: 0;
    right: 0;
    will-change: transform;
  }

  .lib-table {
    width: 100%;
    border-collapse: collapse;
    font-size: var(--font-size-sm);
    table-layout: fixed;
  }
  .lib-table th {
    position: relative;
    padding: 4px 6px;
    text-align: left;
    white-space: nowrap;
    font-weight: 600;
    font-size: var(--font-size-xs);
    background: var(--table-head-bg);
    border-bottom: 1px solid var(--border);
    user-select: none;
    box-sizing: border-box;
    color: var(--text-secondary);
    overflow: hidden;
  }
  .lib-table th.sortable {
    cursor: pointer;
  }
  .lib-table th.num {
    text-align: right;
  }
  .lib-table th.sortable:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }
  .lib-table th.sortable:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  /* Pointing hand on hover (same as the fixed Filename column); the
     closed-hand cursor only appears while the header is actually pressed. */
  .lib-table th.drag-enabled {
    cursor: pointer;
  }
  .lib-table th.drag-enabled:active {
    cursor: grabbing;
  }
  .lib-table th.resizing {
    color: var(--text-primary);
  }
  .lib-table th.drop-before {
    box-shadow: inset 2px 0 0 var(--accent);
  }
  .lib-table th.drop-after {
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
    z-index: 1;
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
    transition: background var(--transition-fast);
  }
  .lib-table th:hover .col-resize-handle::after,
  .lib-table th.resizing .col-resize-handle::after,
  .col-resize-handle:hover::after,
  .col-resize-handle:active::after,
  .col-resize-handle:focus-visible::after {
    background: var(--accent);
  }
  .col-resize-handle:focus {
    outline: none;
  }
  .col-resize-handle:focus-visible::after {
    width: 3px;
  }

  .lib-table td {
    padding: 2px 6px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    border-bottom: 1px solid var(--table-row-divider);
    box-sizing: border-box;
    /* Rows are virtualized: <tr> nodes are reused as you scroll and their
       zebra (row-alt) parity flips on the reused node. A background-color
       transition (e.g. the global `td` rule) would shimmer during scroll, so
       keep cell background changes instant here. */
    transition: none;
  }
  .lib-table tbody tr {
    cursor: pointer;
    box-sizing: border-box;
    transition: background-color var(--transition-fast) ease;
  }
  .lib-table tbody tr.row-alt td {
    background: var(--table-row-alt);
  }
  .lib-table tbody tr:hover td {
    background: var(--bg-hover);
  }
  .vtable-scroll:focus {
    outline: none;
  }
  .vtable-scroll.no-cursor:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .vtable-scroll:focus-visible .lib-table tbody tr.selected td {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .lib-table tbody tr.selected td {
    background: var(--table-row-selected);
    color: var(--text-primary);
    border-bottom-color: color-mix(in srgb, var(--accent) 30%, var(--border));
  }
  .lib-table tbody tr.ctx-target td {
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    border-bottom-color: color-mix(in srgb, var(--accent) 22%, var(--border));
  }

  /* `.lib-table` for specificity: `.lib-table th` would otherwise left-align
     the header box while the rows' sat centred. */
  .lib-table .col-check {
    width: 32px;
    min-width: 32px;
    max-width: 32px;
    text-align: center;
    vertical-align: middle;
    padding: 0 4px !important;
  }
  .col-check input[type="checkbox"] {
    display: block;
    cursor: pointer;
    margin: 0 auto;
  }
  .cell-num {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .cell-hash {
    font-family: var(--font-mono);
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }
  .cell-folder {
    color: var(--text-muted);
  }
  .cell-date {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
  }
  .cell-shared {
    text-align: center;
    white-space: nowrap;
  }

  .hashing-label {
    color: var(--warning);
    font-size: var(--font-size-xs);
    font-style: italic;
  }
  .not-published {
    color: var(--text-muted);
  }
  .not-shared {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
  }
  .shared-badges {
    display: inline-flex;
    gap: 3px;
    margin-left: 4px;
    vertical-align: middle;
  }
  .shared-badge {
    font-size: 9px;
    font-weight: 600;
    padding: 0 4px;
    border-radius: var(--radius-pill);
    line-height: 15px;
    border: 1px solid transparent;
  }
  .shared-badge.kad {
    background: color-mix(in srgb, var(--kad-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--kad-color) 30%, transparent);
    color: var(--kad-color);
  }
  .shared-badge.ed2k {
    background: color-mix(in srgb, var(--ed2k-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--ed2k-color) 30%, transparent);
    color: var(--ed2k-color);
  }
  .shared-badge.ember {
    background: color-mix(in srgb, var(--ember-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--ember-color) 30%, transparent);
    color: var(--ember-color);
  }
  .shared-badge.aich {
    background: color-mix(in srgb, var(--aich-color) 15%, transparent);
    border-color: color-mix(in srgb, var(--aich-color) 30%, transparent);
    color: var(--aich-color);
  }
  /* Restricted shares read as a warning rather than a network badge: the
     other three say where a file reached, this one says where it will not. */
  .shared-badge.friends {
    background: color-mix(in srgb, var(--warning) 15%, transparent);
    border-color: color-mix(in srgb, var(--warning) 32%, transparent);
    color: var(--warning);
  }

  /* Missing files: path no longer resolves on disk. Dim the row and tint the
     name so broken shares stand out passively (not just under the filter). */
  .row-missing .cell-name {
    color: var(--danger);
  }
  /* Inline so the name keeps the cell's ellipsis; centred on the 28 px row. */
  .cell-name :global(.file-type-icon) {
    vertical-align: middle;
    margin: -2px 7px 0 0;
  }
  .row-missing .cell-name :global(.file-type-icon) {
    opacity: 0.55;
  }
  .name-match {
    background: color-mix(in srgb, var(--accent) 22%, transparent);
    color: inherit;
    border-radius: 2px;
    padding: 0 1px;
  }
  .row-missing :global(td:not(.cell-name)) {
    opacity: 0.55;
  }
  .missing-icon {
    color: var(--danger);
    vertical-align: -1px;
    margin-right: 3px;
    flex-shrink: 0;
  }

  .prio-verylow { color: var(--priority-verylow); }
  .prio-low { color: var(--priority-low); }
  .prio-normal { color: var(--text-secondary); }
  .prio-high { color: var(--warning); }
  .prio-release { color: var(--danger); font-weight: 600; }
  .prio-auto { color: var(--priority-auto); }

  /* Column context menu styling is shared app-wide — see `.ctx-menu` in app.css. */
</style>
