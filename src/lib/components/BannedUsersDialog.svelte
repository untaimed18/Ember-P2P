<script lang="ts">
  // The peers the user banned from Transfers and the addresses Ember blocked by
  // itself, each with an Unban button.
  // Loads on mount so the page can show how many there are before it opens.
  import * as m from '$lib/paraglide/messages';
  import {
    banPeer,
    getAutomaticBans,
    getBannedPeers,
    liftAutomaticBan,
    unbanPeer,
    type AutomaticBan,
    type BannedPeer,
  } from '$lib/api/kad';
  import { translateError } from '$lib/i18n';
  import { toastsFor } from '$lib/stores/toast';
  import { copyToClipboard, formatDateTime, formatNumber } from '$lib/utils';
  import IconX from './IconX.svelte';
  import { onMount, tick } from 'svelte';
  import { fade, scale } from 'svelte/transition';
  import { flip } from 'svelte/animate';
  import { prefersReducedMotion } from 'svelte/motion';
  import { inertBackground, trapTabKey } from '$lib/a11y';

  const { addActionToast, toastError, toastSuccess, toastWarning } = toastsFor('network');

  let { open = $bindable(false), count = $bindable(0) }: { open?: boolean; count?: number } = $props();

  let peers = $state<BannedPeer[]>([]);
  let automatic = $state<AutomaticBan[]>([]);
  let total = $derived(peers.length + automatic.length);
  /** More than this many get a search. */
  const SEARCH_FROM = 8;
  let query = $state('');
  /** Kept until the dialog is opened again: an unban must not take it away. */
  let searchable = $state(false);
  let wanted = $derived(searchable ? query.trim().toLowerCase() : '');
  const matches = (...texts: string[]) => texts.some((text) => text.toLowerCase().includes(wanted));
  let shownPeers = $derived(
    wanted ? peers.filter((p) => matches(p.name, p.user_hash, p.client_software, ...p.addresses)) : peers,
  );
  let shownAutomatic = $derived(
    wanted ? automatic.filter((b) => matches(b.name, b.address, b.user_hash)) : automatic,
  );
  let loaded = $state(false);
  /** Why the last load failed, until one succeeds. */
  let loadError = $state<string | null>(null);
  let retrying = $state(false);
  let unbanning = $state<string[]>([]);
  let error = $state<string | null>(null);
  let loadSeq = 0;
  /** Whether any load has succeeded, so the list on screen is a real one. */
  let listKnown = false;
  let unmounted = false;

  let panelEl: HTMLDivElement | undefined = $state();
  let overlayEl: HTMLDivElement | undefined = $state();
  let returnFocusEl: HTMLElement | null = null;

  let motion = $derived(prefersReducedMotion.current ? 0 : 1);

  async function load(opts?: { quiet?: boolean }) {
    const seq = ++loadSeq;
    // Apart: the network task answering late takes only its own half away.
    // It can take a while, so the user's own bans are shown before it does.
    const own = getBannedPeers();
    void own.then((list) => {
      if (unmounted || seq !== loadSeq || list.length === 0) return;
      peers = list;
      count = total;
      loaded = true;
    }, () => {});
    const [mine, theirs] = await Promise.allSettled([own, getAutomaticBans()]);
    if (unmounted || seq !== loadSeq) return;
    if (mine.status === 'fulfilled') peers = mine.value;
    if (theirs.status === 'fulfilled') automatic = theirs.value;
    count = total;
    loaded = true;
    const failed = mine.status === 'rejected' ? mine : theirs.status === 'rejected' ? theirs : null;
    if (!failed) {
      listKnown = true;
      loadError = null;
      return;
    }
    // A background refresh failing says nothing new about a list already
    // shown, such as the one an unban just emptied.
    if (opts?.quiet && listKnown) return;
    loadError = translateError(failed.reason, m.error_operation_failed());
    // With no list to show, the body reports the failure in its place. With
    // one, the failure only means it may be out of date.
    if (total > 0) error = loadError;
  }

  async function retryLoad() {
    if (retrying) return;
    retrying = true;
    try {
      await load();
    } finally {
      retrying = false;
    }
    // The Retry button goes with the failure it was offered for.
    await tick();
    if (!unmounted && open && panelEl && !panelEl.contains(document.activeElement)) panelEl.focus();
  }

  onMount(() => {
    void load({ quiet: true });
    return () => { unmounted = true; };
  });

  $effect(() => {
    if (!open) return;
    error = null;
    query = '';
    searchable = false;
    void load();
    const active = document.activeElement;
    if (active instanceof HTMLElement && active !== document.body) returnFocusEl = active;
    requestAnimationFrame(() => {
      (panelEl?.querySelector<HTMLButtonElement>('.icon-close') ?? panelEl)?.focus();
    });
    return () => {
      const el = returnFocusEl;
      returnFocusEl = null;
      if (el) requestAnimationFrame(() => { if (document.contains(el)) el.focus(); });
    };
  });

  $effect(() => {
    if (open && total > SEARCH_FROM) searchable = true;
  });

  $effect(() => {
    if (!open || !overlayEl) return;
    return inertBackground(overlayEl);
  });

  function displayName(peer: BannedPeer): string {
    return peer.name || m.common_unknown();
  }

  function initial(peer: BannedPeer): string {
    return peer.name ? [...peer.name.trim()][0]?.toUpperCase() ?? '?' : '?';
  }

  /** The address a ban was last recorded at, without the placeholder port 0
   *  an IP-only capture is stored with. */
  function lastAddress(peer: BannedPeer): string {
    const addr = peer.addresses[peer.addresses.length - 1];
    if (!addr) return '\u2014';
    return addr.endsWith(':0') ? addr.slice(0, -2) : addr;
  }

  async function copyHash(hash: string) {
    if (await copyToClipboard(hash)) toastSuccess(m.common_copied());
    else toastError(m.transfers_copy_failed());
  }

  async function unban(peer: BannedPeer) {
    if (unbanning.includes(peer.user_hash)) return;
    unbanning = [...unbanning, peer.user_hash];
    error = null;
    try {
      await unbanPeer(peer.user_hash);
      if (unmounted) return;
      const index = shownPeers.findIndex((p) => p.user_hash === peer.user_hash);
      const next = index < 0 ? undefined : (shownPeers[index + 1] ?? shownPeers[index - 1]);
      peers = peers.filter((p) => p.user_hash !== peer.user_hash);
      count = total;
      addActionToast(
        'success',
        m.security_unbanned_user({ name: displayName(peer) }),
        { label: m.common_undo(), undo: true, run: () => void reban(peer) },
        () => {},
      );
      await tick();
      focusAfterUnban(peer.user_hash, next?.user_hash);
    } catch (e: unknown) {
      if (unmounted) return;
      error = translateError(e, m.error_operation_failed());
    } finally {
      if (!unmounted) {
        unbanning = unbanning.filter((h) => h !== peer.user_hash);
        void load({ quiet: true });
      }
    }
  }

  const REASONS: Record<AutomaticBan['reason'], () => string> = {
    corrupt: m.security_autoban_reason_corrupt,
    flood: m.security_autoban_reason_flood,
    protocol: m.security_autoban_reason_protocol,
    behavior: m.security_autoban_reason_behavior,
  };

  function autoKey(ban: AutomaticBan): string {
    return `auto-${ban.address}-${ban.user_hash}`;
  }

  function autoName(ban: AutomaticBan): string {
    return ban.name || ban.address || ban.user_hash;
  }

  function untilText(ban: AutomaticBan): string {
    const time = formatDateTime(ban.expires_at, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    return m.security_autoban_until({ time });
  }

  async function lift(ban: AutomaticBan) {
    const key = autoKey(ban);
    if (unbanning.includes(key)) return;
    unbanning = [...unbanning, key];
    error = null;
    try {
      const free = await liftAutomaticBan(ban);
      if (unmounted) return;
      const index = shownAutomatic.findIndex((b) => autoKey(b) === key);
      const next = index < 0 ? undefined : (shownAutomatic[index + 1] ?? shownAutomatic[index - 1]);
      automatic = automatic.filter((b) => autoKey(b) !== key);
      count = total;
      if (free) toastSuccess(m.security_autoban_lifted({ name: autoName(ban) }));
      else toastWarning(m.security_autoban_still_banned({ name: autoName(ban) }));
      await tick();
      focusAfterUnban(key, next && autoKey(next));
    } catch (e: unknown) {
      if (unmounted) return;
      error = translateError(e, m.error_operation_failed());
    } finally {
      if (!unmounted) {
        unbanning = unbanning.filter((k) => k !== key);
        void load({ quiet: true });
      }
    }
  }

  /** The Unban button that was pressed leaves with its row, which drops focus
   *  to the document and out of reach of the dialog's Escape and Tab handling.
   *  Hand it to the row that took that place, or to the panel. Focus the user
   *  has since moved elsewhere in the dialog stays where it is. */
  function focusAfterUnban(removedHash: string, nextHash: string | undefined) {
    if (!open || !panelEl) return;
    const active = document.activeElement;
    const lost =
      !(active instanceof HTMLElement) ||
      !panelEl.contains(active) ||
      active.dataset.hash === removedHash;
    if (!lost) return;
    const nextBtn = nextHash
      ? panelEl.querySelector<HTMLButtonElement>(`.unban-btn[data-hash="${nextHash}"]`)
      : null;
    (nextBtn && !nextBtn.disabled ? nextBtn : panelEl).focus();
  }

  async function reban(peer: BannedPeer) {
    try {
      await banPeer(peer.user_hash);
    } catch (e: unknown) {
      toastError(translateError(e, m.error_operation_failed()));
    }
    if (!unmounted) void load({ quiet: true });
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      open = false;
      return;
    }
    trapTabKey(e, panelEl);
  }
</script>

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    class="banned-overlay"
    bind:this={overlayEl}
    onclick={() => (open = false)}
    onkeydown={onKeydown}
    transition:fade={{ duration: 150 * motion }}
  >
    <div
      class="banned-panel"
      role="dialog"
      aria-modal="true"
      aria-labelledby="banned-users-title"
      tabindex="-1"
      bind:this={panelEl}
      onclick={(e) => e.stopPropagation()}
      transition:scale={{ start: 0.96, opacity: 0, duration: 200 * motion }}
    >
      <header class="banned-header">
        <div class="banned-heading">
          <span class="dlg-avatar danger" aria-hidden="true">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 2l7 4v6c0 4.4-3 8.5-7 10-4-1.5-7-5.6-7-10V6l7-4z" />
              <line x1="8.5" y1="8.5" x2="15.5" y2="15.5" />
            </svg>
          </span>
          <div>
            <h3 id="banned-users-title">
              {m.security_banned_users()}
              {#if total > 0}
                <span class="banned-count">{formatNumber(total)}</span>
              {/if}
            </h3>
          </div>
        </div>
        <button type="button" class="icon-close" title={m.common_close()} aria-label={m.common_close()} onclick={() => (open = false)}>
          <IconX size={16} />
        </button>
      </header>

      {#if error}
        <div class="banned-message error" role="alert">{error}</div>
      {/if}

      {#if searchable}
        <div class="banned-search">
          <input
            type="text"
            bind:value={query}
            placeholder={m.security_banned_search()}
            aria-label={m.security_banned_search()}
            onkeydown={(e) => {
              if (e.key !== 'Escape' || !query) return;
              e.preventDefault();
              e.stopPropagation();
              query = '';
            }}
          />
        </div>
      {/if}

      <div class="banned-body">
        {#if !loaded}
          <div class="banned-placeholder">
            <span class="spinner"></span>
            <span>{m.common_loading()}</span>
          </div>
        {:else if loadError && total === 0}
          <div class="banned-placeholder" role="alert">
            <p class="banned-load-error">{loadError}</p>
            <button type="button" class="secondary retry-btn" onclick={() => void retryLoad()} aria-busy={retrying}>
              {#if retrying}
                <span class="spinner xs current" aria-hidden="true"></span>
              {/if}
              {m.common_retry()}
            </button>
          </div>
        {:else if total === 0}
          <div class="banned-placeholder">
            <span class="banned-empty-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24" width="40" height="40" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 2l7 4v6c0 4.4-3 8.5-7 10-4-1.5-7-5.6-7-10V6l7-4z" />
                <polyline points="8.5 12 11 14.5 15.5 9.5" />
              </svg>
            </span>
            <p class="banned-empty-title">{m.security_banned_users_empty()}</p>
          </div>
        {:else if shownPeers.length + shownAutomatic.length === 0}
          <div class="banned-placeholder" role="status">
            <p class="banned-empty-title">{m.security_banned_no_match()}</p>
          </div>
        {:else}
          {#if shownPeers.length > 0}
          <!-- Its own section, which the column headings stick within. -->
          <section>
          <div class="section-heading">
            <h4 id="banned-manual-title">
              {m.security_manual_bans_title()}
              <span class="section-count">{formatNumber(shownPeers.length)}</span>
            </h4>
            <p>{m.security_banned_users_hint()}</p>
          </div>
          <div class="banned-cols" aria-hidden="true">
            <span class="col-user">{m.security_banned_col_user()}</span>
            <span>{m.security_banned_col_client()}</span>
            <span>{m.security_banned_col_address()}</span>
            <span></span>
          </div>
          <ul class="banned-list" aria-labelledby="banned-manual-title">
            {#each shownPeers as peer (peer.user_hash)}
              <li
                class="banned-row"
                animate:flip={{ duration: 200 * motion }}
                out:fade={{ duration: 150 * motion }}
              >
                <span class="avatar" class:unknown={!peer.name} aria-hidden="true">{initial(peer)}</span>
                <div class="who">
                  <bdi dir="auto" class="name" class:unnamed={!peer.name}>{displayName(peer)}</bdi>
                  <button
                    type="button"
                    class="hash hash-copy"
                    title={`${peer.user_hash}\n${m.security_copy_hash()}`}
                    aria-label={`${peer.user_hash}. ${m.security_copy_hash()}`}
                    onclick={() => void copyHash(peer.user_hash)}
                  >{peer.user_hash}</button>
                </div>
                <bdi dir="auto" class="client">{peer.client_software || '\u2014'}</bdi>
                <span class="addr" title={peer.addresses.map((a) => (a.endsWith(':0') ? a.slice(0, -2) : a)).join('\n')}>
                  {lastAddress(peer)}
                </span>
                <button
                  type="button"
                  class="secondary unban-btn"
                  data-hash={peer.user_hash}
                  onclick={() => void unban(peer)}
                  disabled={unbanning.includes(peer.user_hash)}
                  aria-label={m.security_unban_aria({ name: displayName(peer) })}
                >
                  {#if unbanning.includes(peer.user_hash)}
                    <span class="spinner xs current" aria-hidden="true"></span>
                  {/if}
                  {m.security_unban()}
                </button>
              </li>
            {/each}
          </ul>
          </section>
          {/if}
          {#if shownAutomatic.length > 0}
            <div class="section-heading">
              <h4 id="banned-auto-title">
                {m.security_autoban_title()}
                <span class="section-count">{formatNumber(shownAutomatic.length)}</span>
              </h4>
              <p>{m.security_autoban_hint()}</p>
            </div>
            <ul class="banned-list" aria-labelledby="banned-auto-title">
              {#each shownAutomatic as ban (autoKey(ban))}
                <li
                  class="banned-row auto-row"
                  animate:flip={{ duration: 200 * motion }}
                  out:fade={{ duration: 150 * motion }}
                >
                  <span class="avatar unknown" aria-hidden="true">
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
                      <circle cx="12" cy="12" r="8.5" />
                      <path d="M12 7.5V12l3 2" />
                    </svg>
                  </span>
                  <div class="who">
                    <bdi dir="auto" class="name">{autoName(ban)}</bdi>
                    {#if ban.name && ban.address}
                      <span class="hash">{ban.address}</span>
                    {/if}
                  </div>
                  <span class="client" title={REASONS[ban.reason]()}>{REASONS[ban.reason]()}</span>
                  <span class="until" title={untilText(ban)}>{untilText(ban)}</span>
                  <button
                    type="button"
                    class="secondary unban-btn"
                    data-hash={autoKey(ban)}
                    onclick={() => void lift(ban)}
                    disabled={unbanning.includes(autoKey(ban))}
                    aria-label={m.security_unban_aria({ name: autoName(ban) })}
                  >
                    {#if unbanning.includes(autoKey(ban))}
                      <span class="spinner xs current" aria-hidden="true"></span>
                    {/if}
                    {m.security_unban()}
                  </button>
                </li>
              {/each}
            </ul>
          {/if}
        {/if}
      </div>

      <footer class="banned-footer">
        <button type="button" class="secondary" onclick={() => (open = false)}>{m.common_close()}</button>
      </footer>
    </div>
  </div>
{/if}

<style>
  .banned-overlay {
    position: fixed;
    inset: 0;
    z-index: 10000;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--overlay-bg);
  }

  .banned-panel {
    display: flex;
    flex-direction: column;
    width: min(760px, calc(100vw - 40px));
    max-height: min(78vh, 680px);
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow:
      inset 0 1px 0 var(--surface-highlight),
      var(--shadow-lg);
    overflow: hidden;
  }

  .banned-header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 16px;
    padding: 18px 20px 14px;
    border-bottom: 1px solid var(--border);
  }
  .banned-heading {
    display: flex;
    align-items: flex-start;
    gap: 12px;
    min-width: 0;
  }
  .banned-header h3 {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    font-size: var(--font-size-lg);
    font-weight: 600;
  }
  .banned-count {
    min-width: 20px;
    padding: 0 7px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--danger) 16%, transparent);
    color: var(--danger);
    font-size: var(--font-size-xs);
    font-weight: 600;
    line-height: 20px;
    text-align: center;
    font-variant-numeric: tabular-nums;
  }
  .banned-message {
    padding: 8px 20px;
    font-size: var(--font-size-sm);
    border-bottom: 1px solid var(--border);
  }
  .banned-message.error {
    color: var(--danger);
    background: color-mix(in srgb, var(--danger) 9%, var(--bg-secondary));
  }
  .banned-body {
    flex: 1;
    min-height: 180px;
    overflow-y: auto;
    padding: 8px 12px 12px;
    background: var(--bg-primary);
  }

  .banned-placeholder {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 10px;
    min-height: 200px;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
  }
  .banned-empty-icon {
    color: var(--success);
    opacity: 0.8;
  }
  .banned-empty-title {
    margin: 0;
    font-size: var(--font-size-md);
    color: var(--text-secondary);
  }
  .banned-load-error {
    margin: 0;
    max-width: 56ch;
    text-align: center;
    color: var(--danger);
  }
  .retry-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  /* Header and rows share one grid so the columns line up. */
  .banned-cols,
  .banned-row {
    display: grid;
    grid-template-columns: 34px minmax(0, 1.7fr) minmax(0, 1fr) minmax(0, 0.9fr) auto;
    align-items: center;
    column-gap: 12px;
  }
  .banned-cols {
    position: sticky;
    top: -8px;
    z-index: 1;
    padding: 8px 10px 6px;
    background: var(--bg-primary);
    font-size: var(--font-size-2xs);
    font-weight: 700;
    letter-spacing: 0.5px;
    text-transform: uppercase;
    color: var(--text-muted);
  }
  .banned-cols .col-user {
    grid-column: 1 / 3;
  }

  .banned-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .banned-row {
    padding: 9px 10px;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-md);
    background: var(--raised-bg);
    box-shadow: var(--raised-shadow);
    transition: border-color var(--transition-normal), background var(--transition-normal);
  }
  .banned-row:hover {
    border-color: var(--border-light);
    background: var(--bg-hover);
  }

  .section-heading {
    padding: 14px 10px 8px;
  }
  .section-heading:first-child {
    padding-top: 6px;
  }
  .section-count {
    margin-left: 4px;
    color: var(--text-muted);
    font-weight: 500;
    font-variant-numeric: tabular-nums;
  }
  .section-heading h4 {
    margin: 0;
    font-size: var(--font-size-md);
    font-weight: 600;
  }
  .section-heading p {
    margin: 3px 0 0;
    max-width: 72ch;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-muted);
  }
  .until {
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .avatar {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 34px;
    height: 34px;
    border-radius: 50%;
    background: color-mix(in srgb, var(--danger) 14%, var(--bg-secondary));
    color: var(--danger);
    font-weight: 600;
    font-size: var(--font-size-md);
  }
  .avatar.unknown {
    background: var(--bg-tertiary);
    color: var(--text-muted);
  }

  .who {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .name,
  .hash,
  .client,
  .addr {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .name {
    font-weight: 600;
    color: var(--text-primary);
  }
  .name.unnamed {
    font-weight: 500;
    font-style: italic;
    color: var(--text-secondary);
  }
  .hash {
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
  }
  .hash-copy,
  .hash-copy:hover:not(:disabled) {
    background: none;
    box-shadow: none;
    color: var(--text-muted);
  }
  .hash-copy {
    align-self: flex-start;
    max-width: 100%;
    padding: 0;
    border: none;
    font-weight: inherit;
    text-align: left;
    cursor: copy;
  }
  .hash-copy:hover {
    text-decoration: underline;
  }
  .hash-copy:focus-visible {
    outline-offset: -1px;
  }
  .client {
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }
  /* The reason is a few words, and is what the row is there to say. */
  .auto-row .client {
    white-space: normal;
  }
  .addr {
    font-family: var(--font-mono);
    font-size: var(--font-size-sm);
    font-variant-numeric: tabular-nums;
    color: var(--text-secondary);
  }

  .unban-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 14px;
    font-size: var(--font-size-sm);
  }

  .banned-footer {
    display: flex;
    justify-content: flex-end;
    padding: 12px 20px;
    border-top: 1px solid var(--border);
  }

  .banned-search {
    padding: 10px 20px;
    border-bottom: 1px solid var(--border);
  }
  .banned-search input {
    width: 100%;
  }

  /* A small window with a large interface: the footer has to stay in it. */
  @media (max-height: 520px) {
    .banned-panel {
      max-height: calc(100vh - 24px);
    }
    .banned-body,
    .banned-placeholder {
      min-height: 0;
    }
    .banned-header,
    .banned-footer {
      padding-block: 8px;
    }
  }

  @media (max-width: 620px) {
    .banned-cols {
      display: none;
    }
    .banned-row {
      grid-template-columns: 34px minmax(0, 1fr) auto;
      row-gap: 4px;
    }
    .client,
    .addr,
    .until {
      grid-column: 2;
    }
    .unban-btn {
      grid-column: 3;
      grid-row: 1 / 4;
    }
  }
</style>
