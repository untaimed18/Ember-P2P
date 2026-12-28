<script lang="ts">
  // Asks, once in a while, whether someone would like to support Ember. When is
  // decided in `$lib/supportPrompt`.
  import * as m from '$lib/paraglide/messages';
  import { fade, scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { inertBackground, inertDuringOutro, returnFocus, trapTabKey } from '$lib/a11y';
  import { neverAskForSupport } from '$lib/supportPrompt';
  import BuyCoffeeButton from './BuyCoffeeButton.svelte';

  let { open = $bindable(false) }: { open?: boolean } = $props();

  let overlayEl: HTMLDivElement | undefined = $state(undefined);
  let panelEl: HTMLDivElement | undefined = $state(undefined);
  let laterEl: HTMLButtonElement | undefined = $state(undefined);
  /** Focused before it opened, restored as it closes. */
  let returnFocusEl: HTMLElement | null = null;
  const instanceId = Math.random().toString(36).slice(2, 10);

  function close() {
    open = false;
  }

  function never() {
    try {
      neverAskForSupport(localStorage);
    } catch (e) {
      console.warn('Could not save "Don\'t show again" for the support popup:', e);
    }
    close();
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      close();
      return;
    }
    trapTabKey(e, panelEl);
  }

  $effect(() => {
    if (!open) return;
    const active = document.activeElement;
    returnFocusEl = active instanceof HTMLElement && active !== document.body ? active : null;
    // The answer that does nothing: this comes up unasked, and a key meant for
    // the page must not open a browser or turn it off for good.
    const frame = requestAnimationFrame(() => laterEl?.focus());
    return () => {
      cancelAnimationFrame(frame);
      returnFocus(returnFocusEl, overlayEl);
      returnFocusEl = null;
    };
  });

  $effect(() => {
    if (!open || !overlayEl) return;
    return inertBackground(overlayEl);
  });
</script>

{#if open}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="support-overlay"
    bind:this={overlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="support-title-{instanceId}"
    aria-describedby="support-body-{instanceId}"
    tabindex="-1"
    onkeydown={handleKeydown}
    onclick={(e) => { if (e.target === e.currentTarget) close(); }}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
    onoutrostart={inertDuringOutro}
  >
    <div
      class="support-panel"
      bind:this={panelEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="support-hero">
        <div class="support-mark" aria-hidden="true">
          <img src="/icon.png" alt="" width="64" height="64" />
          <span class="support-cup">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
              <path d="M8.5 2.8c-.9 1-.9 2.2 0 3.2M12 2.8c-.9 1-.9 2.2 0 3.2" />
              <path d="M4 9.5h12v4.25A5.25 5.25 0 0 1 10.75 19h-1.5A5.25 5.25 0 0 1 4 13.75z" />
              <path d="M16 11h1.25a2.75 2.75 0 0 1 0 5.5H15.4M3 21.5h14" />
            </svg>
          </span>
        </div>
        <h2 id="support-title-{instanceId}">{m.support_title()}</h2>
        <p id="support-body-{instanceId}">{m.support_body()}</p>
      </div>

      <div class="support-action">
        <BuyCoffeeButton wide onopened={close} />
      </div>

      <div class="support-footer">
        <button type="button" class="ghost" onclick={never}>{m.toast_dont_show_again()}</button>
        <button type="button" class="secondary" bind:this={laterEl} onclick={close}>{m.support_later()}</button>
      </div>

      <button type="button" class="icon-close support-close" onclick={close} title={m.common_close()} aria-label={m.common_close()}>
        <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true">
          <path d="M3.5 3.5l9 9M12.5 3.5l-9 9" />
        </svg>
      </button>
    </div>
  </div>
{/if}

<style>
  .support-overlay {
    position: fixed;
    inset: 0;
    z-index: 10000;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--overlay-bg);
  }

  .support-panel {
    position: relative;
    width: min(400px, calc(100vw - 48px));
    max-height: calc(100vh - 48px);
    overflow-y: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    background: var(--bg-secondary);
    box-shadow:
      inset 0 1px 0 var(--surface-highlight),
      var(--shadow-lg);
  }

  /* The coffee button's yellow, as the About dialog's support row has it. */
  .support-hero {
    padding: 30px 28px 20px;
    background: linear-gradient(
      160deg,
      color-mix(in srgb, #ffdd00 24%, transparent) 0%,
      transparent 72%
    );
    text-align: center;
  }

  :global([data-theme='dark']) .support-hero {
    background: linear-gradient(
      160deg,
      color-mix(in srgb, #ffdd00 13%, transparent) 0%,
      transparent 72%
    );
  }

  .support-mark {
    position: relative;
    width: 64px;
    height: 64px;
    margin: 0 auto 16px;
  }

  .support-mark img {
    display: block;
    width: 64px;
    height: 64px;
    border-radius: 14px;
  }

  .support-cup {
    position: absolute;
    right: -11px;
    bottom: -9px;
    display: grid;
    place-items: center;
    width: 32px;
    height: 32px;
    border: 3px solid var(--bg-secondary);
    border-radius: var(--radius-pill);
    background: #ffdd00;
    color: #0d0c22;
  }

  .support-cup svg {
    width: 17px;
    height: 17px;
  }

  .support-hero h2 {
    margin: 0 0 8px;
    color: var(--text-primary);
    font-size: var(--font-size-2xl);
    font-weight: 700;
    line-height: 1.25;
  }

  .support-hero p {
    margin: 0;
    color: var(--text-secondary);
    font-size: var(--font-size-base);
    line-height: 1.55;
    text-wrap: pretty;
  }

  .support-action {
    padding: 0 28px 18px;
  }

  .support-footer {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 12px 18px;
    border-top: 1px solid var(--border);
  }

  .support-close {
    position: absolute;
    top: 10px;
    right: 10px;
  }
</style>
