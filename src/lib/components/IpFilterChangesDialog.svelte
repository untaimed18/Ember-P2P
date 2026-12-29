<script lang="ts">
  // The ranges the user added to or removed from the IP filter, each with the
  // way back. In the list itself an added range melts into its neighbours, and
  // a removed one is nowhere to be seen.
  import * as m from '$lib/paraglide/messages';
  import { getIpFilterEdits, undoIpFilterEdit, type IpFilterEdit } from '$lib/api/security';
  import { translateError } from '$lib/i18n';
  import { formatNumber } from '$lib/utils';
  import IconX from './IconX.svelte';
  import { tick } from 'svelte';
  import { fade, scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { inertBackground, trapTabKey } from '$lib/a11y';

  let { open = $bindable(false), onchange }: { open?: boolean; onchange?: () => void } = $props();

  let added = $state<IpFilterEdit[]>([]);
  let removed = $state<IpFilterEdit[]>([]);
  let loaded = $state(false);
  let error = $state<string | null>(null);
  let busy = $state<string | null>(null);
  let loadSeq = 0;

  let panelEl: HTMLDivElement | undefined = $state();
  let overlayEl: HTMLDivElement | undefined = $state();
  let motion = $derived(prefersReducedMotion.current ? 0 : 1);

  async function load() {
    const seq = ++loadSeq;
    try {
      const edits = await getIpFilterEdits();
      if (seq !== loadSeq) return;
      added = edits.added;
      removed = edits.removed;
    } catch (e: unknown) {
      if (seq !== loadSeq) return;
      error = translateError(e, m.error_operation_failed());
    }
    loaded = true;
  }

  $effect(() => {
    if (!open) return;
    error = null;
    void load();
    const opener = document.activeElement;
    requestAnimationFrame(() => {
      (panelEl?.querySelector<HTMLButtonElement>('.icon-close') ?? panelEl)?.focus();
    });
    return () => {
      loadSeq++;
      if (opener instanceof HTMLElement && opener !== document.body) {
        requestAnimationFrame(() => { if (document.contains(opener)) opener.focus(); });
      }
    };
  });

  $effect(() => {
    if (open && overlayEl) return inertBackground(overlayEl);
  });

  const keyOf = (edit: IpFilterEdit, wasRemoved: boolean) => `${wasRemoved}-${edit.startIp}-${edit.endIp}`;

  async function undo(edit: IpFilterEdit, wasRemoved: boolean) {
    if (busy) return;
    busy = keyOf(edit, wasRemoved);
    error = null;
    try {
      await undoIpFilterEdit(edit.startIp, edit.endIp, wasRemoved);
      onchange?.();
    } catch (e: unknown) {
      error = translateError(e, m.error_operation_failed());
    } finally {
      busy = null;
    }
    await load();
    // The button that was pressed leaves with its row.
    await tick();
    if (open && panelEl && !panelEl.contains(document.activeElement)) {
      (panelEl.querySelector<HTMLButtonElement>('.undo-btn') ?? panelEl).focus();
    }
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

{#snippet section(id: string, title: string, edits: IpFilterEdit[], wasRemoved: boolean)}
  {#if edits.length > 0}
    <h4 {id}>{title} <span class="count">{formatNumber(edits.length)}</span></h4>
    <ul aria-labelledby={id}>
      {#each edits as edit (keyOf(edit, wasRemoved))}
        <li>
          <div class="range">
            <span class="ips">{edit.startIp}{edit.endIp === edit.startIp ? '' : ` \u2192 ${edit.endIp}`}</span>
            {#if edit.description}<bdi dir="auto" class="desc" title={edit.description}>{edit.description}</bdi>{/if}
          </div>
          <button
            type="button"
            class="secondary undo-btn"
            aria-disabled={busy !== null}
            aria-label={wasRemoved
              ? m.security_changes_put_back_aria({ start: edit.startIp, end: edit.endIp })
              : m.security_changes_take_back_aria({ start: edit.startIp, end: edit.endIp })}
            onclick={() => void undo(edit, wasRemoved)}
          >
            {#if busy === keyOf(edit, wasRemoved)}<span class="spinner xs current" aria-hidden="true"></span>{/if}
            {wasRemoved ? m.security_changes_put_back() : m.security_changes_take_back()}
          </button>
        </li>
      {/each}
    </ul>
  {/if}
{/snippet}

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div
    class="overlay"
    bind:this={overlayEl}
    onclick={() => (open = false)}
    onkeydown={onKeydown}
    transition:fade={{ duration: 150 * motion }}
  >
    <div
      class="panel"
      role="dialog"
      aria-modal="true"
      aria-labelledby="ip-changes-title"
      aria-describedby="ip-changes-hint"
      tabindex="-1"
      bind:this={panelEl}
      onclick={(e) => e.stopPropagation()}
      transition:scale={{ start: 0.96, opacity: 0, duration: 200 * motion }}
    >
      <header>
        <div>
          <h3 id="ip-changes-title">{m.security_changes()}</h3>
          <p id="ip-changes-hint">{m.security_changes_hint()}</p>
        </div>
        <button type="button" class="icon-close" title={m.common_close()} aria-label={m.common_close()} onclick={() => (open = false)}>
          <IconX size={16} />
        </button>
      </header>
      {#if error}<div class="error" role="alert">{error}</div>{/if}
      <div class="body">
        {#if !loaded}
          <p class="empty">{m.common_loading()}</p>
        {:else if added.length === 0 && removed.length === 0}
          {#if !error}<p class="empty">{m.security_changes_empty()}</p>{/if}
        {:else}
          {@render section('ip-changes-added', m.security_changes_added(), added, false)}
          {@render section('ip-changes-removed', m.security_changes_removed(), removed, true)}
        {/if}
      </div>
      <footer>
        <button type="button" class="secondary" onclick={() => (open = false)}>{m.common_close()}</button>
      </footer>
    </div>
  </div>
{/if}

<style>
  .overlay {
    position: fixed;
    inset: 0;
    z-index: 10000;
    display: flex;
    align-items: center;
    justify-content: center;
    background: var(--overlay-bg);
  }
  .panel {
    display: flex;
    flex-direction: column;
    width: min(620px, calc(100vw - 40px));
    max-height: min(78vh, 620px);
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: inset 0 1px 0 var(--surface-highlight), var(--shadow-lg);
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
  header p {
    margin: 4px 0 0;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-muted);
  }
  .error {
    padding: 8px 20px;
    font-size: var(--font-size-sm);
    color: var(--danger);
    background: color-mix(in srgb, var(--danger) 9%, var(--bg-secondary));
    border-bottom: 1px solid var(--border);
  }
  .body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 6px 20px 14px;
    background: var(--bg-primary);
  }
  .empty {
    margin: 0;
    padding: 36px 0;
    text-align: center;
    color: var(--text-muted);
  }
  h4 {
    margin: 12px 0 6px;
    font-size: var(--font-size-md);
    font-weight: 600;
  }
  .count {
    color: var(--text-muted);
    font-weight: 500;
    font-variant-numeric: tabular-nums;
  }
  ul {
    margin: 0;
    padding: 0;
    list-style: none;
  }
  li {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 7px 0;
    border-bottom: 1px solid color-mix(in srgb, var(--border) 50%, transparent);
  }
  .range {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .ips {
    font-family: var(--font-mono);
    font-size: var(--font-size-sm);
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
  }
  .desc {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
  }
  .undo-btn {
    display: inline-flex;
    flex-shrink: 0;
    align-items: center;
    gap: 6px;
    padding: 4px 12px;
    font-size: var(--font-size-sm);
  }
  footer {
    display: flex;
    justify-content: flex-end;
    padding: 12px 20px;
    border-top: 1px solid var(--border);
  }
</style>
