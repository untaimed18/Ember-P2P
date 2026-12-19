<script lang="ts">
  // Non-blocking corner card surfaced by the shared `updater` store: the
  // silent startup check populates it, and the user can install/restart or
  // dismiss without leaving their current page. The Settings → About card
  // drives the same store, so progress shown here also reflects a check
  // started from there.
  import * as m from '$lib/paraglide/messages';
  import { fly, slide } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { chatDockOpen } from '$lib/stores/chatTabs';
  import {
    updater,
    installUpdate,
    restartToUpdate,
    retryUpdate,
    runStagedInstaller,
    dismissNotice,
    systemTooOldMessage,
  } from '$lib/stores/updater';
  import IconX from '$lib/components/IconX.svelte';
  import ReleaseNotes from '$lib/components/ReleaseNotes.svelte';
  import { openEmberLink, openReleaseNotes } from '$lib/api/settings';
  import { silentUpdate, silentUpdateHandlesIt } from '$lib/stores/silentUpdate';

  let showNotes = $state(false);

  // An update silent updates are about to install needs no offer — until it
  // has waited a week without a quiet moment, when the notice comes back once
  // to say so.
  const silentWaiting = $derived(silentUpdateHandlesIt($silentUpdate));
  const silentWaitingLong = $derived(silentWaiting && $silentUpdate?.waitingLong === true);

  // A release this system cannot run: said here as well as in Settings → About,
  // which a user is otherwise unlikely to open before the next one is out.
  const tooOld = $derived($updater.phase === 'idle' ? $updater.systemTooOld : null);

  // Every phase that renders a dismiss control must honour `dismissed`;
  // `ready` and `error` both show "Later" and an ×, so leaving them
  // unconditionally visible made those buttons inert.
  const visible = $derived(
    (!$updater.dismissed &&
      (($updater.phase === 'available' && (!silentWaiting || silentWaitingLong)) ||
        $updater.phase === 'ready' ||
        $updater.phase === 'stalled' ||
        ($updater.phase === 'error' && $updater.version !== null) ||
        tooOld !== null)) ||
      $updater.phase === 'downloading' ||
      $updater.phase === 'installing',
  );

  const percent = $derived(
    $updater.total && $updater.total > 0
      ? Math.min(100, Math.round(($updater.downloaded / $updater.total) * 100))
      : null,
  );

  const inProgress = $derived(
    $updater.phase === 'downloading' || $updater.phase === 'installing',
  );

  // Collapse the release-notes section when the notice hides or the target
  // version changes, so a stale expanded state doesn't carry across update
  // cycles (the toggle only renders for `available`, so without this it would
  // reappear pre-expanded on the next available update).
  let notesForVersion: string | null = null;
  $effect(() => {
    if (!visible) {
      showNotes = false;
      notesForVersion = null;
    } else if ($updater.version !== notesForVersion) {
      showNotes = false;
      notesForVersion = $updater.version;
    }
  });
</script>

{#if visible}
  <div
    class="update-notice"
    class:dock-open={$chatDockOpen}
    role="status"
    aria-live="polite"
    transition:fly={{ y: prefersReducedMotion.current ? 0 : 16, duration: prefersReducedMotion.current ? 0 : 220 }}
  >
    <div class="notice-head">
      <span class="notice-spark" aria-hidden="true">
        <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
          <path d="M10 3v9" />
          <polyline points="6,8 10,12 14,8" />
          <line x1="5" y1="16" x2="15" y2="16" />
        </svg>
      </span>
      <div class="notice-title">
        {#if $updater.phase === 'ready'}
          {m.updater_ready_title()}
        {:else if $updater.phase === 'stalled'}
          {m.updater_stalled_title()}
        {:else if $updater.phase === 'error'}
          {m.updater_error_title()}
        {:else if tooOld}
          {m.updater_system_too_old_title({ version: tooOld.version })}
        {:else}
          {m.updater_available_title()}
        {/if}
      </div>
      {#if !inProgress}
        <button type="button" class="icon-close" onclick={dismissNotice} title={m.updater_dismiss_aria()} aria-label={m.updater_dismiss_aria()}><IconX size={14} /></button>
      {/if}
    </div>

    <p class="notice-body">
      {#if $updater.phase === 'ready'}
        {m.updater_ready_body({ version: $updater.version ?? '' })}
      {:else if $updater.phase === 'stalled'}
        {$updater.installerReady
          ? m.updater_stalled_body({ version: $updater.version ?? '' })
          : m.updater_stalled_body_gone({ version: $updater.version ?? '' })}
      {:else if $updater.phase === 'installing'}
        {m.updater_installing()}
      {:else if $updater.phase === 'downloading'}
        {percent !== null ? m.updater_downloading_pct({ pct: percent }) : m.updater_downloading()}
      {:else if $updater.phase === 'error'}
        {$updater.error ? m.updater_error_body({ detail: $updater.error }) : m.updater_check_failed()}
      {:else if tooOld}
        {systemTooOldMessage(tooOld)}
      {:else}
        {m.updater_available_body({ version: $updater.version ?? '' })}
        {#if silentWaitingLong}
          {' '}{m.silent_update_waiting_note()}
        {/if}
      {/if}
    </p>

    {#if $updater.phase === 'downloading'}
      <div class="notice-progress" class:indeterminate={percent === null}>
        <div class="notice-progress-fill" style={percent !== null ? `width:${percent}%` : undefined}></div>
      </div>
    {/if}

    {#if $updater.phase === 'available' && $updater.notes}
      <button class="notice-notes-toggle" onclick={() => (showNotes = !showNotes)} aria-expanded={showNotes}>
        {m.updater_whats_new()}
      </button>
      {#if showNotes}
        <div class="notice-notes" transition:slide={{ duration: prefersReducedMotion.current ? 0 : 180 }}><ReleaseNotes notes={$updater.notes} /></div>
      {/if}
    {/if}

    {#if ($updater.phase === 'available' || $updater.phase === 'ready') && $updater.version}
      {@const version = $updater.version}
      <div class="notice-links">
        <button type="button" onclick={() => void openReleaseNotes(version).catch(() => {})}>{m.updater_full_notes()}</button>
        <button type="button" onclick={() => void openEmberLink('guide').catch(() => {})}>{m.updater_user_guide()}</button>
      </div>
    {:else if tooOld}
      {@const version = tooOld.version}
      <div class="notice-links">
        <button type="button" onclick={() => void openReleaseNotes(version).catch(() => {})}>{m.updater_full_notes()}</button>
      </div>
    {/if}

    {#if !inProgress}
      <div class="notice-actions">
        {#if $updater.phase === 'ready'}
          <button class="ghost" onclick={dismissNotice}>{m.updater_later()}</button>
          <button class="primary" onclick={() => void restartToUpdate()}>{m.updater_restart_now()}</button>
        {:else if $updater.phase === 'stalled'}
          <button class="ghost" onclick={dismissNotice}>{m.updater_later()}</button>
          {#if $updater.installerReady}
            <!-- Runs the staged installer interactively. The first attempt was
                 the silent one; if something blocks this binary the user needs
                 to see the prompt rather than have it happen behind them. -->
            <button class="primary" onclick={() => void runStagedInstaller()}>{m.updater_stalled_run()}</button>
          {:else}
            <button class="primary" onclick={() => void retryUpdate()}>{m.updater_retry()}</button>
          {/if}
        {:else if $updater.phase === 'error'}
          <button class="ghost" onclick={dismissNotice}>{m.updater_later()}</button>
          <button class="primary" onclick={() => void retryUpdate()}>{m.updater_retry()}</button>
        {:else if tooOld}
          <button class="ghost" onclick={dismissNotice}>{m.common_dismiss()}</button>
          {#if tooOld.package === 'appimage'}
            <button class="primary" onclick={() => void openEmberLink('website').catch(() => {})}>{m.updater_system_too_old_get_deb()}</button>
          {/if}
        {:else}
          <button class="ghost" onclick={dismissNotice}>{m.updater_later()}</button>
          <button class="primary" onclick={() => void installUpdate()}>{m.updater_install()}</button>
        {/if}
      </div>
    {/if}
  </div>
{/if}

<style>
  .update-notice {
    position: fixed;
    right: 18px;
    bottom: calc(var(--statusbar-height) + 10px);
    z-index: 9500;
    width: min(340px, calc(100vw - 36px));
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow-lg);
    padding: 14px 16px 13px;
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .update-notice.dock-open {
    right: calc(min(420px, 40vw) + 18px);
  }

  .notice-head {
    display: flex;
    align-items: center;
    gap: 9px;
  }

  .notice-spark {
    display: grid;
    place-items: center;
    width: 26px;
    height: 26px;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--accent) 16%, transparent);
    color: var(--accent);
    flex-shrink: 0;
  }

  .notice-spark svg {
    width: 15px;
    height: 15px;
  }

  .notice-title {
    flex: 1;
    font-size: var(--font-size-md);
    font-weight: 700;
    color: var(--text-primary);
  }

  .notice-body {
    margin: 0;
    font-size: var(--font-size-md);
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .notice-progress {
    height: 6px;
    border-radius: var(--radius-pill);
    background: var(--bg-tertiary);
    overflow: hidden;
  }

  .notice-progress-fill {
    height: 100%;
    background: var(--accent);
    border-radius: var(--radius-pill);
    transition: width 0.2s ease;
  }

  .notice-progress.indeterminate .notice-progress-fill {
    width: 35%;
    animation: notice-indeterminate 1.1s ease-in-out infinite;
  }

  @keyframes notice-indeterminate {
    0% { transform: translateX(-120%); }
    100% { transform: translateX(320%); }
  }

  @media (prefers-reduced-motion: reduce) {
    .notice-progress.indeterminate .notice-progress-fill {
      animation: none !important;
    }
  }

  .notice-notes-toggle {
    align-self: flex-start;
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--font-size-sm);
    font-weight: 600;
    cursor: pointer;
    padding: 0;
  }

  .notice-notes {
    max-height: min(260px, 40vh);
    overflow-y: auto;
    padding: 8px 10px;
    background: var(--bg-primary);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
  }

  .notice-links {
    display: flex;
    flex-wrap: wrap;
    gap: 4px 14px;
  }

  .notice-links button {
    border: none;
    background: transparent;
    color: var(--accent);
    font-size: var(--font-size-sm);
    font-weight: 600;
    cursor: pointer;
    padding: 0;
  }

  .notice-links button:hover {
    text-decoration: underline;
  }

  .notice-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 2px;
  }

  /* A notice in the corner, so its buttons run a size down from a dialog's;
     their colours are the global ghost and primary ones. */
  .notice-actions button {
    padding: 6px 13px;
    font-size: var(--font-size-md);
  }
</style>
