<script lang="ts">
  import * as m from '$lib/paraglide/messages';
  import { untrack } from 'svelte';
  import { fade, scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { inertBackground, returnFocus, trapTabKey } from '$lib/a11y';
  // Defaults route through the translated catalog so callers that
  // omit `title`/`confirmLabel`/`cancelLabel` get a localized
  // dialog. Svelte 5 evaluates destructuring defaults at instance
  // mount time, so `m.*()` runs against the current locale on
  // every show — perfectly fine, because dialogs are short-lived.
  let {
    open = $bindable(false),
    title = m.confirm_default_title(),
    message = m.confirm_default_message(),
    confirmLabel = m.confirm_default_button(),
    cancelLabel = m.common_cancel(),
    danger = false,
    isolateMessage = false,
    // When true, render as a single-button informational alert: the Cancel
    // button is hidden and the confirm button acts as a plain "dismiss". The
    // overlay/Escape still close it. Defaults false so existing confirm dialogs
    // are unchanged.
    alert = false,
    onconfirm,
    oncancel,
    // When set, Escape and overlay click call this instead of `oncancel`.
    // Use it to distinguish an accidental dismiss from an explicit Cancel /
    // Reject button press (e.g. deep-link confirmations that must not
    // durable-ack on Escape).
    ondismiss,
    // Optional third action, between Cancel and Confirm. Used when a prompt
    // has two real answers (share only the dropped files vs the whole folder)
    // rather than a yes/no.
    altLabel,
    onalt,
    // The third action is the destructive one, drawn so.
    altDanger = false,
    // Focus Cancel on open without the danger styling, for a prompt that can
    // appear unasked, where a stray Enter must not confirm.
    focusCancel = false,
    // Focus the dialog itself rather than either button, for a prompt whose
    // Cancel is as permanent as its Confirm. Escape still dismisses.
    focusDialog = false,
    // Whether Ctrl+Enter confirms. Not for a prompt that can open while
    // someone is typing, in chat for one, where that sends.
    confirmByKey = true,
  }: {
    open?: boolean;
    title?: string;
    message?: string;
    confirmLabel?: string;
    cancelLabel?: string;
    danger?: boolean;
    focusCancel?: boolean;
    focusDialog?: boolean;
    confirmByKey?: boolean;
    isolateMessage?: boolean;
    alert?: boolean;
    onconfirm?: () => void;
    oncancel?: () => void;
    ondismiss?: () => void;
    altLabel?: string;
    onalt?: () => void;
    altDanger?: boolean;
  } = $props();

  let confirmBtn: HTMLButtonElement | undefined = $state(undefined);
  let cancelBtn: HTMLButtonElement | undefined = $state(undefined);
  let dialogEl: HTMLDivElement | undefined = $state(undefined);
  let overlayEl: HTMLDivElement | undefined = $state(undefined);
  // Element focused before the dialog opened, restored on close so keyboard
  // users land back where they were (mirrors ChatDock's return-focus pattern).
  let returnFocusEl: HTMLElement | null = null;
  const instanceId = Math.random().toString(36).slice(2, 10);
  // Guards against a second click firing `onconfirm`/`oncancel` again
  // while the dialog is still mounted during its ~150-200ms outro
  // transition (Svelte keeps transitioning-out elements, and their
  // listeners, live in the DOM until the transition finishes). A fast
  // double-click on a destructive action (cancel transfer, clear
  // completed, remove friend, ...) would otherwise invoke the callback
  // twice. Reset whenever the dialog (re)opens.
  let actionTaken = $state(false);

  function handleConfirm() {
    if (actionTaken) return;
    actionTaken = true;
    // Run the callback first so it sees the dialog still mounted and any
    // parent-owned state remains valid. Flipping `open` before the callback
    // can let the parent teardown (remove bindings, unmount the dialog)
    // race against the callback's state reads.
    onconfirm?.();
    open = false;
  }

  function handleCancel() {
    if (actionTaken) return;
    actionTaken = true;
    oncancel?.();
    open = false;
  }

  function handleAlt() {
    if (actionTaken || !onalt) return;
    actionTaken = true;
    onalt();
    open = false;
  }

  function handleDismiss() {
    if (actionTaken) return;
    actionTaken = true;
    (ondismiss ?? oncancel)?.();
    open = false;
  }

  function handleKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      handleDismiss();
      return;
    }
    if (confirmByKey && (e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      e.stopPropagation();
      handleConfirm();
      return;
    }
    trapTabKey(e, dialogEl);
  }

  function handleOverlayClick(e: MouseEvent) {
    if (e.target === e.currentTarget) handleDismiss();
  }

  $effect(() => {
    let openFocusFrame: number | undefined;
    if (open) {
      // Only on opening: a prop changing while the dialog is up must not take
      // the dialog's own button for the opener, or move focus a second time.
      untrack(() => {
        actionTaken = false;
        const preferCancel = (danger || focusCancel) && !alert;
        const active = typeof document !== 'undefined' ? document.activeElement : null;
        if (active instanceof HTMLElement && active !== document.body) returnFocusEl = active;
        openFocusFrame = requestAnimationFrame(() => {
          if (focusDialog) overlayEl?.focus();
          else if (preferCancel) cancelBtn?.focus();
          else confirmBtn?.focus();
        });
      });
    }
    return () => {
      // Drop a still-queued open-focus frame: a dialog opened and closed
      // within one frame would otherwise focus a button being torn down. The
      // restore below is deliberately *not* cancelled — it has to outlive this
      // effect to do its job, and it re-checks the element is still attached.
      if (openFocusFrame !== undefined) cancelAnimationFrame(openFocusFrame);
      // On close, return focus to the opener.
      returnFocus(returnFocusEl, overlayEl);
      returnFocusEl = null;
    };
  });

  // D32: make background content inert while the dialog is open so
  // screen readers and keyboard users can't reach behind the modal.
  // The dialog is usually mounted *inside* the page tree (within
  // `.app-shell`), so `inertBackground` walks up from the overlay and
  // inerts every sibling subtree along the way. Restores on close.
  $effect(() => {
    if (!open || !overlayEl) return;
    return inertBackground(overlayEl);
  });
</script>

{#if open}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="confirm-overlay"
    bind:this={overlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="confirm-title-{instanceId}"
    aria-describedby="confirm-message-{instanceId}"
    tabindex="-1"
    onkeydown={handleKeydown}
    onclick={handleOverlayClick}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
  >
    <div
      class="confirm-dialog"
      bind:this={dialogEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <h3 id="confirm-title-{instanceId}">{title}</h3>
      <p id="confirm-message-{instanceId}">
        {#if isolateMessage}<bdi dir="auto">{message}</bdi>{:else}{message}{/if}
      </p>
      <div class="dialog-actions">
        {#if !alert}
          <button bind:this={cancelBtn} class="ghost" onclick={handleCancel} disabled={actionTaken}>{cancelLabel}</button>
        {/if}
        {#if altLabel && onalt}
          <button type="button" class={altDanger ? 'danger' : 'ghost'} onclick={handleAlt} disabled={actionTaken}>{altLabel}</button>
        {/if}
        <button bind:this={confirmBtn} class={danger ? 'danger' : ''} onclick={handleConfirm} disabled={actionTaken}>{confirmLabel}</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .confirm-overlay:focus {
    outline: none;
  }

  /* A message of several paragraphs keeps its line breaks. */
  .confirm-dialog p {
    white-space: pre-line;
    overflow-wrap: anywhere;
  }
</style>
