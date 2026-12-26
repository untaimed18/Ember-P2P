<script lang="ts">
  // Paste eD2K links into a box and download them, the way eMule's
  // "Paste eD2K links" does. The clipboard-only paste used to be the only
  // route: nothing to see or edit before a batch was queued, and nothing at
  // all when the links were in a page the clipboard could not reach.
  import * as m from '$lib/paraglide/messages';
  import { untrack } from 'svelte';
  import { fade, scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { inertBackground, trapTabKey } from '$lib/a11y';
  import { distinctLinks, parseEd2kLinks, type Ed2kLinkBatch } from '$lib/api/search';
  import { formatBytes, formatNumber, readFromClipboard } from '$lib/utils';
  import { plural } from '$lib/plural';
  import { translateError } from '$lib/i18n';
  import IconX from './IconX.svelte';
  import DialogIcon from './DialogIcon.svelte';

  let {
    open = $bindable(false),
    initialText = null,
    busy = false,
    maxLength,
    onsubmit,
  }: {
    open?: boolean;
    /** Links to open with in place of the clipboard's. */
    initialText?: string | null;
    busy?: boolean;
    maxLength: number;
    /** The dialog stays open until this settles, and closes only if it
     *  resolves: a rejection is shown here with the links kept to retry. */
    onsubmit: (text: string) => void | Promise<void>;
  } = $props();

  const instanceId = Math.random().toString(36).slice(2, 10);
  const encoder = new TextEncoder();
  const byteLength = (value: string) => encoder.encode(value).length;
  /** The backend caps the paste in UTF-8 bytes, which non-Latin names exceed long before characters. */
  const overLimit = (value: string) => value.length > maxLength || byteLength(value) > maxLength;
  let text = $state('');
  let batch = $state<Ed2kLinkBatch | null>(null);
  let submitting = $state(false);
  let submitError = $state('');
  let dialogEl: HTMLDivElement | undefined = $state(undefined);
  let overlayEl: HTMLDivElement | undefined = $state(undefined);
  let textareaEl: HTMLTextAreaElement | undefined = $state(undefined);
  let returnFocusEl: HTMLElement | null = null;
  /** Where focus goes back to once the submitted batch is done: the opener
   *  is disabled while it runs, and a disabled button cannot take focus. */
  let deferredFocusEl: HTMLElement | null = null;

  function returnFocus(el: HTMLElement) {
    if (!document.contains(el)) return;
    if (el.matches(':disabled')) deferredFocusEl = el;
    else el.focus();
  }

  /** The `initialText` already in the box. */
  let takenText: string | null = null;

  // Opening fills the box from the clipboard when it holds links, so the
  // common case is one click more than the old paste, with a look first.
  $effect(() => {
    if (!open) return;
    const active = document.activeElement;
    if (active instanceof HTMLElement && active !== document.body) returnFocusEl = active;
    text = '';
    batch = null;
    submitError = '';
    let cancelled = false;
    const given = untrack(() => initialText);
    takenText = given;
    void (given !== null ? Promise.resolve(given) : readFromClipboard()).then((clip) => {
      if (cancelled || !clip || !/ed2k:\/\//i.test(clip) || overLimit(clip)) return;
      if (text === '') text = clip.trim();
    });
    requestAnimationFrame(() => textareaEl?.focus());
    return () => {
      cancelled = true;
      const el = returnFocusEl;
      returnFocusEl = null;
      if (el) requestAnimationFrame(() => returnFocus(el));
    };
  });

  // Links offered while the dialog is already up join the ones in it, once
  // any being added are done.
  $effect(() => {
    const offered = initialText;
    const waiting = submitting;
    untrack(() => {
      if (!open || waiting || offered === null || offered === takenText) return;
      takenText = offered;
      const had = text.trim();
      text = had === '' ? offered.trim() : `${had}\n${offered.trim()}`;
    });
  });

  $effect(() => {
    if (!open || !overlayEl) return;
    return inertBackground(overlayEl);
  });

  // Parsed as the user types, so the button says how many will be queued.
  $effect(() => {
    const value = text.trim();
    if (!open || value === '' || overLimit(value)) {
      batch = null;
      return;
    }
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void parseEd2kLinks(value)
        .then((result) => {
          if (!cancelled) batch = result;
        })
        .catch(() => {
          if (!cancelled) batch = null;
        });
    }, 200);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  });

  const tooLong = $derived(overLimit(text.trim()));
  const count = $derived(batch ? distinctLinks(batch.links).length : 0);
  /** Lines go unread only once the backend's cap is reached, which the links read then fill. */
  const cap = $derived(batch?.links.length ?? 0);

  function close() {
    // Not mid-submit: a failure has to have somewhere to show.
    if (submitting) return;
    open = false;
  }

  async function submit() {
    const value = text.trim();
    if (busy || submitting || value === '' || tooLong) return;
    submitError = '';
    submitting = true;
    try {
      // Parsed afresh: the count above trails typing and the clipboard fill.
      const parsed = await parseEd2kLinks(value).catch(() => null);
      if (!open || text.trim() !== value) return;
      if (!parsed || parsed.links.length === 0) {
        submitError = parsed ? m.transfers_add_links_none_found() : m.error_operation_failed();
        requestAnimationFrame(() => textareaEl?.focus());
        return;
      }
      try {
        await onsubmit(value);
      } catch (e: unknown) {
        submitError = translateError(e, m.error_operation_failed());
        requestAnimationFrame(() => textareaEl?.focus());
        return;
      }
      // Stays up for links offered meanwhile, which the effect above puts in.
      if (initialText !== null && initialText !== takenText) text = '';
      else open = false;
    } finally {
      submitting = false;
      // After the frame the close handed focus back in, and after the opener
      // is re-enabled; not if the user has put focus somewhere since.
      requestAnimationFrame(() => {
        const el = deferredFocusEl;
        deferredFocusEl = null;
        const active = document.activeElement;
        if (el && !open && (active === null || active === document.body)) returnFocus(el);
      });
    }
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      close();
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      e.stopPropagation();
      void submit();
      return;
    }
    trapTabKey(e, dialogEl);
  }
</script>

{#if open}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="confirm-overlay"
    bind:this={overlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="add-links-title-{instanceId}"
    aria-describedby="add-links-hint-{instanceId}"
    tabindex="-1"
    onkeydown={onKeydown}
    onclick={(e) => e.target === e.currentTarget && close()}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
  >
    <div
      class="confirm-dialog add-links-dialog"
      bind:this={dialogEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="dlg-header add-links-head">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="link" size={18} /></span>
        <div class="dlg-heading">
          <h3 id="add-links-title-{instanceId}" class="dlg-title">{m.transfers_add_links_title()}</h3>
        </div>
        <button type="button" class="icon-close" title={m.common_close()} aria-label={m.common_close()} disabled={submitting} onclick={close}><IconX size={15} /></button>
      </div>
      <p id="add-links-hint-{instanceId}">{m.transfers_add_links_hint()}</p>
      <textarea
        bind:this={textareaEl}
        bind:value={text}
        class="add-links-input"
        rows="8"
        spellcheck="false"
        autocomplete="off"
        placeholder={m.transfers_add_links_placeholder()}
        aria-label={m.transfers_add_links_title()}
        readonly={submitting}
        oninput={() => (submitError = '')}
      ></textarea>
      {#if submitError}
        <p class="add-links-error" role="alert">{submitError}</p>
      {/if}
      <div class="add-links-status" aria-live="polite">
        {#if tooLong}
          <span class="warn">{m.transfers_add_links_too_long({ size: formatBytes(byteLength(text.trim())), max: formatBytes(maxLength) })}</span>
        {:else if batch}
          {plural(count, {
            one: () => m.transfers_add_links_found_one({ count: formatNumber(count) }),
            oneShowsCount: true,
            other: () => m.transfers_add_links_found_other({ count: formatNumber(count) }),
          })}{#if batch.invalid > 0}
            {' '}{m.transfers_add_links_ignored({ count: formatNumber(batch.invalid) })}{/if}{#if batch.skipped > 0}
            {' '}{m.transfers_add_links_capped({ max: formatNumber(cap), count: formatNumber(batch.skipped) })}{/if}
        {/if}
      </div>
      <div class="dialog-actions">
        <button type="button" class="ghost" onclick={close} disabled={submitting}>{m.common_cancel()}</button>
        <button type="button" onclick={() => void submit()} disabled={busy || submitting || count === 0 || tooLong} aria-busy={busy || submitting}>
          {busy || submitting ? m.transfers_pasting() : m.transfers_add_links_submit()}
        </button>
      </div>
    </div>
  </div>
{/if}

<style>
  .add-links-dialog {
    width: min(560px, calc(100vw - 48px));
    max-width: none;
  }

  .add-links-head {
    margin-bottom: 12px;
  }

  .add-links-head h3 {
    margin: 0;
  }

  .add-links-input {
    width: 100%;
    min-height: 140px;
    resize: vertical;
    font-family: var(--font-mono);
    font-size: var(--font-size-sm);
    line-height: 1.45;
    white-space: pre;
    overflow-wrap: normal;
  }

  .add-links-status {
    min-height: 1.4em;
    margin: 8px 0 16px;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .add-links-status .warn {
    color: var(--warning);
  }

  .add-links-error {
    margin: 8px 0 0;
    font-size: var(--font-size-sm);
    color: var(--danger);
    overflow-wrap: anywhere;
  }
</style>
