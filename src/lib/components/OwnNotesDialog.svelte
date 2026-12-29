<script lang="ts">
  // The notes Ember publishes for you on KAD, each of which can be taken back.
  // Nothing else listed them: a note could only be removed from the details of
  // the file it was on, found again by searching for it.
  import * as m from '$lib/paraglide/messages';
  import { listPublishedNotes, removePublishedNote, type OwnNote } from '$lib/api/search';
  import { libraryCommentStays } from '$lib/api/comments';
  import { ratingName } from '$lib/ratings';
  import { translateError } from '$lib/i18n';
  import { formatRelativeTime, formatSize } from '$lib/utils';
  import { stripDisplayControls } from '$lib/stores/search';
  import IconX from './IconX.svelte';
  import { onDestroy, tick, untrack } from 'svelte';
  import { fade, scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { inertBackground, returnFocus, trapTabKey } from '$lib/a11y';

  let { open = $bindable(false), onremoved }: { open?: boolean; onremoved?: (fileHash: string) => void } = $props();

  let notes = $state<OwnNote[]>([]);
  let loaded = $state(false);
  let loadError = $state<string | null>(null);
  let error = $state<string | null>(null);
  /** The note last removed was on a file with a comment in the Library. */
  let libraryStays = $state(false);
  /** Files whose Remove is on its way. */
  let removing = $state<string[]>([]);
  let loadSeq = 0;
  let unmounted = false;

  let panelEl: HTMLDivElement | undefined = $state();
  let overlayEl: HTMLDivElement | undefined = $state();
  let returnFocusEl: HTMLElement | null = null;
  let motion = $derived(prefersReducedMotion.current ? 0 : 1);

  async function load() {
    const seq = ++loadSeq;
    loaded = false;
    loadError = null;
    try {
      const list = await listPublishedNotes();
      if (!unmounted && seq === loadSeq) notes = list;
    } catch (e: unknown) {
      if (!unmounted && seq === loadSeq) loadError = translateError(e, m.error_operation_failed());
    } finally {
      if (!unmounted && seq === loadSeq) {
        loaded = true;
        await tick();
        // Retry went with the error it was beside.
        if (open && !panelEl?.contains(document.activeElement)) panelEl?.focus();
      }
    }
  }

  function nameOf(note: OwnNote): string {
    return stripDisplayControls(note.file_name).trim() || note.file_hash;
  }

  async function remove(note: OwnNote) {
    const hash = note.file_hash;
    if (removing.includes(hash)) return;
    removing = [...removing, hash];
    error = null;
    libraryStays = false;
    try {
      await removePublishedNote(hash);
      onremoved?.(hash);
      if (unmounted) return;
      notes = notes.filter((n) => n.file_hash !== hash);
      await tick();
      // The button pressed went with its row.
      if (open && !panelEl?.contains(document.activeElement)) panelEl?.focus();
      const stays = await libraryCommentStays(hash);
      if (!unmounted) libraryStays = stays;
    } catch (e: unknown) {
      if (!unmounted) error = translateError(e, m.error_operation_failed());
    } finally {
      if (!unmounted) removing = removing.filter((h) => h !== hash);
    }
  }

  $effect(() => {
    if (!open) return;
    untrack(() => {
      error = null;
      libraryStays = false;
      void load();
    });
    const active = document.activeElement;
    if (active instanceof HTMLElement && active !== document.body) returnFocusEl = active;
    const raf = requestAnimationFrame(() => panelEl?.focus());
    return () => {
      cancelAnimationFrame(raf);
      returnFocus(returnFocusEl, overlayEl);
      returnFocusEl = null;
    };
  });

  $effect(() => {
    if (!open || !overlayEl) return;
    return inertBackground(overlayEl);
  });

  onDestroy(() => {
    unmounted = true;
  });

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
    class="notes-overlay"
    bind:this={overlayEl}
    onclick={(e) => { if (e.target === e.currentTarget) open = false; }}
    onkeydown={onKeydown}
    transition:fade={{ duration: 150 * motion }}
  >
    <div
      class="notes-panel"
      role="dialog"
      aria-modal="true"
      aria-labelledby="own-notes-title"
      aria-describedby="own-notes-hint"
      tabindex="-1"
      bind:this={panelEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: 200 * motion }}
    >
      <header>
        <div>
          <h3 id="own-notes-title">{m.search_own_notes_title()}</h3>
          <p id="own-notes-hint" class="muted">{m.search_own_notes_hint()}</p>
        </div>
        <button type="button" class="icon-close" title={m.common_close()} aria-label={m.common_close()} onclick={() => (open = false)}>
          <IconX size={16} />
        </button>
      </header>
      {#if error}
        <p class="failed" role="alert">{error}</p>
      {/if}
      <p class="muted stays" role="status">{libraryStays ? m.search_note_library_stays() : ''}</p>
      <div class="notes-body">
        {#if !loaded}
          <p class="placeholder"><span class="spinner"></span> {m.common_loading()}</p>
        {:else if loadError}
          <div class="placeholder" role="alert">
            <span class="failed">{loadError}</span>
            <button type="button" class="secondary" onclick={() => void load()}>{m.common_retry()}</button>
          </div>
        {:else if notes.length === 0}
          <p class="placeholder">{m.search_own_notes_empty()}</p>
        {:else}
          <ul>
            {#each notes as note (note.file_hash)}
              <li>
                <div class="what">
                  <bdi dir="auto" class="name" title={nameOf(note)}>{nameOf(note)}</bdi>
                  <span class="muted">
                    {#if note.rating > 0}<span class:fake={note.rating === 1}>{ratingName(note.rating)}</span>{/if}
                    {#if note.file_size}<span>{formatSize(note.file_size)}</span>{/if}
                    {#if note.last_publish > 0}<span>{formatRelativeTime(note.last_publish)}</span>{/if}
                  </span>
                  {#if note.comment}<bdi dir="auto" class="comment">{note.comment}</bdi>{/if}
                </div>
                <button
                  type="button"
                  class="secondary"
                  onclick={() => void remove(note)}
                  aria-disabled={removing.includes(note.file_hash)}
                  aria-label={m.search_own_notes_remove_aria({ name: nameOf(note) })}
                >
                  {#if removing.includes(note.file_hash)}<span class="spinner xs current" aria-hidden="true"></span>{/if}
                  {m.common_remove()}
                </button>
              </li>
            {/each}
          </ul>
        {/if}
      </div>
      <footer>
        <button type="button" class="secondary" onclick={() => (open = false)}>{m.common_close()}</button>
      </footer>
    </div>
  </div>
{/if}

<style>
  .notes-overlay {
    position: fixed;
    inset: 0;
    z-index: 10000;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--overlay-bg);
  }

  .notes-panel {
    display: flex;
    flex-direction: column;
    width: min(620px, calc(100vw - 40px));
    max-height: min(80vh, 640px);
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: inset 0 1px 0 var(--surface-highlight), var(--shadow-lg);
    outline: none;
    overflow: hidden;
  }

  header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 16px;
    padding: 16px 20px 12px;
    border-bottom: 1px solid var(--border);
  }

  h3 {
    margin: 0;
    font-size: var(--font-size-lg);
    font-weight: 600;
  }

  .muted {
    margin: 4px 0 0;
    font-size: var(--font-size-xs);
    line-height: 1.45;
    color: var(--text-muted);
  }

  .stays {
    margin: 0;
  }
  .stays:not(:empty) {
    padding: 8px 20px;
  }

  .failed {
    margin: 0;
    padding: 8px 20px;
    color: var(--danger);
    font-size: var(--font-size-sm);
  }

  .notes-body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
  }

  .placeholder {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    margin: 0;
    padding: 36px 20px;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
  }

  ul {
    margin: 0;
    padding: 0;
    list-style: none;
  }

  li {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 20px;
  }

  li + li {
    border-top: 1px solid var(--border);
  }

  li button {
    flex-shrink: 0;
  }

  /* Busy, not disabled: a disabled button drops focus out of the dialog. */
  li button[aria-disabled='true'] {
    cursor: wait;
    opacity: 0.65;
  }

  .what {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .what .muted {
    display: flex;
    gap: 10px;
    margin: 0;
  }

  .name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: var(--font-size-sm);
    font-weight: 500;
  }

  .comment {
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    overflow-wrap: anywhere;
  }

  .fake {
    color: var(--danger);
  }

  footer {
    display: flex;
    justify-content: flex-end;
    padding: 12px 20px;
    border-top: 1px solid var(--border);
  }
</style>
