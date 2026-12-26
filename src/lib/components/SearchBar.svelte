<script lang="ts">
  import * as m from '$lib/paraglide/messages';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import IconX from './IconX.svelte';

  let {
    value = $bindable(''),
    placeholder = m.search_bar_placeholder(),
    onsubmit,
    onclear,
    recentKey,
    recentMax = 10,
    maxLength = 256,
    historyEnabled = true,
  }: {
    value?: string;
    placeholder?: string;
    /** Return `false` when the query was refused, so it stays out of the
     *  recent list: picking it again would only be refused again. */
    onsubmit?: (query: string) => boolean | void;
    /** The user emptied the box with its × or Escape. */
    onclear?: () => void;
    /**
     * When set, the component persists recent submitted queries under this
     * localStorage key and exposes them as a dropdown when the input is
     * focused with an empty value. Leave undefined on search bars where
     * history should not be tracked (e.g. filter inputs).
     */
    recentKey?: string;
    /** Maximum number of recent queries to keep. */
    recentMax?: number;
    /** Maximum accepted query length (characters); guards backend/UI from
     *  pathologically long pasted/automated input. */
    maxLength?: number;
    /**
     * Gate for persisting `recentKey` history (driven by the "Save search
     * history" setting). When false the component neither loads nor saves
     * recent queries and purges any already-stored history. Defaults to true
     * so callers that don't opt out keep the prior save-by-default behavior.
     */
    historyEnabled?: boolean;
  } = $props();

  let recent: string[] = $state([]);
  let showRecent = $state(false);
  let activeIndex = $state(-1);
  let wrapEl: HTMLDivElement | undefined = $state(undefined);
  let clearRecentConfirmOpen = $state(false);
  let inputEl: HTMLInputElement | undefined = $state(undefined);
  const recentListId = $derived(
    `search-recent-${(recentKey ?? 'default').replace(/[^a-z0-9_-]+/gi, '-')}`,
  );
  const activeOptionId = $derived(
    showRecent && activeIndex >= 0 && activeIndex < recent.length
      ? `${recentListId}-option-${activeIndex}`
      : undefined,
  );

  function loadRecent() {
    if (!recentKey) return;
    try {
      const raw = localStorage.getItem(recentKey);
      if (!raw) return;
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        // Once each: the list is keyed by the query, and a restored backup
        // writes it back as it was.
        recent = [...new Set(parsed.filter((s): s is string => typeof s === 'string'))].slice(0, recentMax);
      }
    } catch {
      try { localStorage.removeItem(recentKey); } catch { /* ignore */ }
    }
  }

  function saveRecent() {
    if (!recentKey || !historyEnabled) return;
    try { localStorage.setItem(recentKey, JSON.stringify(recent)); } catch { /* quota — non-fatal */ }
  }

  function addRecent(q: string) {
    const trimmed = q.trim();
    if (!trimmed || !recentKey || !historyEnabled) return;
    // De-dupe case-insensitively but keep the most recent casing.
    const lower = trimmed.toLowerCase();
    const filtered = recent.filter((r) => r.toLowerCase() !== lower);
    recent = [trimmed, ...filtered].slice(0, recentMax);
    saveRecent();
  }

  function removeRecent(q: string) {
    const removedIdx = recent.findIndex((r) => r === q);
    recent = recent.filter((r) => r !== q);
    // Keep the keyboard highlight pointing at the same logical row. Without
    // this, removing an item at/above `activeIndex` leaves the highlight on
    // the wrong entry (or past the end of the now-shorter list).
    if (removedIdx !== -1 && activeIndex >= 0) {
      if (removedIdx < activeIndex) activeIndex -= 1;
      else if (removedIdx === activeIndex) activeIndex = -1;
      if (activeIndex >= recent.length) activeIndex = recent.length - 1;
    }
    saveRecent();
  }

  function requestClearRecent() {
    clearRecentConfirmOpen = true;
  }

  function clearRecent() {
    recent = [];
    saveRecent();
  }

  function submit(q: string) {
    if (!onsubmit) return;
    if (onsubmit(q) !== false) addRecent(q);
    showRecent = false;
    activeIndex = -1;
  }

  function pickRecent(q: string) {
    value = q;
    submit(q);
  }

  /** Submit what the box holds, as Enter does — recent list included — for a
   *  page's own Search button. */
  export function submitQuery() {
    submit(value);
  }

  // Set only for the duration of a `focusInput({ showRecent: false })`: a box
  // focused for the user on arrival must not drop the recent list over the
  // filters below it before they have asked for anything.
  let quietFocus = false;

  /**
   * Put the caret in the query box.
   *
   * Exposed so a page can offer a "focus search" shortcut without reaching into
   * the DOM for an input this component owns.
   */
  export function focusInput(opts: { showRecent?: boolean } = {}) {
    quietFocus = opts.showRecent === false;
    inputEl?.focus();
    quietFocus = false;
    inputEl?.select();
  }

  function openRecentIfEmpty() {
    if (!showRecent && recentKey && historyEnabled && recent.length > 0 && value === '') {
      showRecent = true;
    }
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.isComposing || e.keyCode === 229) return;
    if (!showRecent && e.key === 'ArrowDown' && value === '' && recent.length > 0) {
      e.preventDefault();
      openRecentIfEmpty();
      return;
    }
    if (showRecent && recent.length > 0) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        activeIndex = (activeIndex + 1) % recent.length;
        return;
      }
      if (e.key === 'ArrowUp') {
        e.preventDefault();
        activeIndex = activeIndex <= 0 ? recent.length - 1 : activeIndex - 1;
        return;
      }
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        showRecent = false;
        activeIndex = -1;
        return;
      }
      if (e.key === 'Enter' && activeIndex >= 0 && activeIndex < recent.length) {
        e.preventDefault();
        pickRecent(recent[activeIndex]);
        return;
      }
      // Only Delete removes the highlighted entry. Backspace must stay a
      // plain text-editing key: `activeIndex` can be set by mere mouse hover,
      // so treating Backspace as "remove entry" would silently destroy a
      // saved search while the user is just fixing a typo.
      if (e.key === 'Delete' && activeIndex >= 0) {
        e.preventDefault();
        removeRecent(recent[activeIndex]);
        return;
      }
    }
    // Escape empties the box once the recent list is out of the way (the
    // branch above consumes the first press while it is open). The clear button
    // was previously the only way to do it, which is a mouse trip for something
    // every other search field in the app does from the keyboard.
    if (e.key === 'Escape' && value !== '') {
      e.preventDefault();
      e.stopPropagation();
      value = '';
      activeIndex = -1;
      onclear?.();
      return;
    }
    if (e.key === 'Enter') {
      // Auto-repeat would open a tab and fire a backend search per repeat,
      // with no cap on either.
      if (e.repeat) return;
      submit(value);
    }
  }

  function handleInput() {
    // Typing means the user is editing the query, not navigating the recent
    // list — drop any highlight (possibly left behind by mouse hover) so
    // Delete can't unexpectedly remove a saved search.
    activeIndex = -1;
    showRecent = !!recentKey && historyEnabled && recent.length > 0 && value === '';
  }

  function handleFocus() {
    if (quietFocus) return;
    openRecentIfEmpty();
  }

  function handleBlur(e: FocusEvent) {
    // Hide only when focus moves entirely outside the wrapper — letting the
    // user click a dropdown item without the list vanishing first.
    const next = e.relatedTarget as Node | null;
    if (next && wrapEl && wrapEl.contains(next)) return;
    showRecent = false;
    activeIndex = -1;
  }

  $effect(() => {
    if (!recentKey) return;
    if (historyEnabled) {
      loadRecent();
    } else {
      // History disabled (via the "Save search history" setting): drop the
      // in-memory list, close the dropdown, and purge the persisted entries so
      // turning the setting off actually erases past queries rather than just
      // hiding them. Re-enabling later starts fresh.
      recent = [];
      showRecent = false;
      activeIndex = -1;
      try { localStorage.removeItem(recentKey); } catch { /* ignore */ }
    }
  });
</script>

<div class="search-bar-wrap" bind:this={wrapEl}>
  <div class="search-bar">
    <span class="search-icon" aria-hidden="true">
      <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
        <circle cx="8.5" cy="8.5" r="5.5"/><line x1="12.5" y1="12.5" x2="17" y2="17"/>
      </svg>
    </span>
    {#if recentKey}
      <!--
        When `recentKey` is set the input acts as a combobox over a listbox
        of recent queries. Without the combobox role, aria-expanded/controls
        aren't valid on a plain textbox (svelte-check a11y warning).
      -->
      <input
        bind:this={inputEl}
        type="text"
        bind:value
        {placeholder}
        maxlength={maxLength}
        onkeydown={handleKeydown}
        oninput={handleInput}
        onfocus={handleFocus}
        onblur={handleBlur}
        onclick={openRecentIfEmpty}
        aria-label={m.search_bar_aria()}
        role="combobox"
        aria-autocomplete="list"
        aria-expanded={showRecent}
        aria-controls={recentListId}
        aria-activedescendant={activeOptionId}
        autocomplete="off"
      />
    {:else}
      <input
        bind:this={inputEl}
        type="text"
        bind:value
        {placeholder}
        maxlength={maxLength}
        onkeydown={handleKeydown}
        onfocus={handleFocus}
        onblur={handleBlur}
        aria-label={m.search_bar_aria()}
        autocomplete="off"
      />
    {/if}
    {#if value}
      <button
        type="button"
        class="clear-btn"
        onclick={() => {
          value = '';
          onclear?.();
          inputEl?.focus();
        }}
        title={m.search_bar_clear()}
        aria-label={m.search_bar_clear()}
      >
        <IconX size={11} />
      </button>
    {/if}
  </div>

  {#if recentKey && showRecent && recent.length > 0}
    <div class="recent-dropdown">
      <div class="recent-header">
        <span>{m.search_bar_recent_searches()}</span>
        <button type="button" class="recent-clear" onclick={requestClearRecent}>{m.search_bar_clear_all()}</button>
      </div>
      <div id={recentListId} role="listbox" aria-label={m.search_bar_recent_searches()}>
        {#each recent as q, i (q)}
          <div
            class="recent-item"
            class:active={i === activeIndex}
            role="option"
            id={`${recentListId}-option-${i}`}
            aria-selected={i === activeIndex}
            tabindex="-1"
            onmousedown={(e) => { e.preventDefault(); if (e.button === 0) pickRecent(q); }}
            onmouseenter={() => (activeIndex = i)}
          >
            <svg class="recent-icon" viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <circle cx="8" cy="8" r="6.25"/>
              <path d="M8 4.5V8l2.25 1.5"/>
            </svg>
            <span class="recent-text" title={q}>{q}</span>
            <!--
              Mouse affordance for `removeRecent`, which until now was only
              reachable by arrowing to a row and pressing Delete — a shortcut
              the cheat-sheet doesn't list, so in practice the only way to
              drop one bad query was "Clear all".

              Deliberately `aria-hidden` + untabbable: a `role="option"` must
              not contain interactive descendants, and keyboard users already
              have Delete on the focused row. This adds a pointer target
              without breaking the listbox contract.
            -->
            <button
              type="button"
              class="recent-remove"
              aria-hidden="true"
              tabindex="-1"
              title={m.common_remove()}
              onmousedown={(e) => { e.preventDefault(); e.stopPropagation(); if (e.button === 0) removeRecent(q); }}
            ><IconX size={11} /></button>
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>

<ConfirmDialog
  bind:open={clearRecentConfirmOpen}
  title={m.search_bar_clear_recent_dialog_title()}
  message={m.search_bar_clear_recent_dialog_message()}
  confirmLabel={m.search_bar_clear_all()}
  danger={true}
  onconfirm={clearRecent}
/>

<style>
  .search-bar-wrap {
    position: relative;
    flex: 1 1 420px;
    min-width: 260px;
  }

  .search-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    min-height: 42px;
    padding: 0 12px;
    border: 1px solid color-mix(in srgb, var(--border) 84%, transparent);
    border-radius: var(--radius-pill);
    background: linear-gradient(
      to bottom,
      color-mix(in srgb, var(--bg-input) 95%, var(--bg-surface) 5%),
      var(--bg-input)
    );
    box-shadow: var(--shadow-sm);
    transition: border-color var(--transition-normal) ease, box-shadow var(--transition-normal) ease;
  }

  .search-bar:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo), var(--shadow-md);
  }

  .search-icon {
    width: 22px;
    height: 22px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: 50%;
    background: var(--accent-fill);
    color: var(--text-accent);
    font-size: var(--font-size-md);
    font-weight: 700;
    flex-shrink: 0;
  }

  input {
    flex: 1;
    border: none;
    background: none;
    padding: 10px 0;
    font-size: var(--font-size-base);
    font-weight: 500;
    color: var(--text-primary);
    min-width: 0;
  }

  input:focus {
    border: none;
    outline: none;
    box-shadow: none;
  }

  input::placeholder {
    color: color-mix(in srgb, var(--text-muted) 85%, transparent);
    font-weight: 400;
  }

  .clear-btn {
    width: 24px;
    height: 24px;
    padding: 0;
    border: none;
    border-radius: 50%;
    background: transparent;
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    cursor: pointer;
  }

  .clear-btn:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .clear-btn:focus-visible {
    color: var(--text-primary);
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  .recent-dropdown {
    position: absolute;
    top: calc(100% + 6px);
    left: 0;
    right: 0;
    z-index: 9999;
    background: var(--ctx-surface);
    border: 1px solid var(--ctx-border);
    border-radius: var(--radius-md);
    box-shadow: var(--ctx-shadow);
    overflow: hidden;
    max-height: 280px;
    overflow-y: auto;
    animation: ctx-menu-in 0.12s ease-out;
  }

  .recent-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 6px 12px;
    font-size: var(--font-size-xs);
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
    background: color-mix(in srgb, var(--bg-secondary) 55%, transparent);
    border-bottom: 1px solid var(--border);
  }

  .recent-clear {
    background: none;
    border: none;
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    text-transform: none;
    letter-spacing: normal;
    cursor: pointer;
    padding: 2px 6px;
    border-radius: var(--radius-sm);
  }

  .recent-clear:hover {
    color: var(--text-primary);
    background: var(--bg-hover);
  }

  .recent-item {
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 32px;
    padding: 6px 12px;
    border: none;
    background: transparent;
    color: var(--text-primary);
    font-size: var(--font-size-md);
    text-align: left;
    cursor: pointer;
  }

  .recent-item.active,
  .recent-item:hover {
    background: var(--bg-hover);
  }

  .recent-item:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }

  .recent-icon {
    color: var(--text-muted);
    flex-shrink: 0;
  }

  .recent-text {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 1;
    min-width: 0;
  }

  .recent-remove {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    width: 18px;
    height: 18px;
    padding: 0;
    margin-left: auto;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    cursor: pointer;
    /* Revealed on the row the pointer is over, so a list of ten queries is
       not a column of ten delete buttons. */
    opacity: 0;
    transition: opacity var(--transition-fast), color var(--transition-fast);
  }

  .recent-item:hover .recent-remove,
  .recent-item.active .recent-remove {
    opacity: 1;
  }

  .recent-remove:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

</style>
