<script lang="ts">
  // Cheat-sheet modal listing every keyboard shortcut the app
  // supports. Opened via ? or F1 (see Sidebar's global handler).
  // Grouped by scope so users can quickly scan to the shortcuts that
  // apply to where they are in the app.
  import * as m from '$lib/paraglide/messages';
  import { NAV_SHORTCUT_LIMIT, navItems, navShortcutDigit } from '$lib/navItems';
  import { binIsRecycleBin, shortcutAltSymbol, shortcutModSymbol } from '$lib/platform';
  import IconX from './IconX.svelte';
  import DialogIcon from './DialogIcon.svelte';
  import { fade, scale } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { inertBackground, returnFocus, trapTabKey } from '$lib/a11y';
  import { isServer } from '$lib/runtime';

  const modifierKey = shortcutModSymbol();
  const altKey = shortcutAltSymbol();
  type Shortcut = { keys: string[]; label: () => string };
  type Group = { title: () => string; shortcuts: Shortcut[] };

  let { open = $bindable(false) }: { open?: boolean } = $props();

  let panelEl: HTMLDivElement | undefined = $state();
  let overlayEl: HTMLDivElement | undefined = $state();
  // Element focused before the dialog opened, restored on close.
  let returnFocusEl: HTMLElement | null = null;

  // Auto-focus a real control when it opens so Escape works without the user
  // having to click inside first. We focus the close BUTTON rather than the
  // panel: the panel is tabindex="-1" and excluded from `trapTabKey`'s
  // focusable set, so focusing it would let Shift+Tab escape the trap to the
  // (inert) background.
  $effect(() => {
    if (open) {
      const active = typeof document !== 'undefined' ? document.activeElement : null;
      if (active instanceof HTMLElement && active !== document.body) returnFocusEl = active;
      requestAnimationFrame(() => {
        (panelEl?.querySelector<HTMLButtonElement>('.icon-close') ?? panelEl)?.focus();
      });
    }
    return () => {
      returnFocus(returnFocusEl, overlayEl);
      returnFocusEl = null;
    };
  });

  // Keep background content out of the AT/Tab order while the dialog is open.
  $effect(() => {
    if (!open || !overlayEl) return;
    return inertBackground(overlayEl);
  });

  // Derived from the sidebar's own list rather than restated here: Alt+N is
  // just an entry's position, so a hand-kept copy drifts the moment anything
  // is inserted or reordered — which is exactly what happened when the Ember
  // page was added in the middle and three rows started naming the wrong key.
  // Alt+1..9 then Alt+0 cover the first ten items; anything past that is
  // click-only and is left out.
  const navShortcuts: Shortcut[] = navItems
    .slice(0, NAV_SHORTCUT_LIMIT)
    .map((item, i) => ({
      keys: [altKey, navShortcutDigit(i) ?? String(i + 1)],
      label: () => m.shortcuts_jump_to({ page: item.label() }),
    }));

  // Settings sits past the Alt+1..0 range, so it carries its own conventional
  // key. Listed only when the positional map doesn't already reach it, to keep
  // one row per destination.
  const settingsHasNavDigit = navShortcuts.length >= navItems.length;

  // Group/shortcut labels are stored as thunks so the table re-
  // renders in the active locale on each open without us needing
  // to rebuild the array on locale changes (locale changes
  // trigger a full page reload anyway, but the thunk form is
  // future-proof if we ever opt out of the reload).
  let groups: Group[] = $derived([
    {
      title: () => m.shortcuts_section_global(),
      shortcuts: [
        { keys: ['?'], label: () => m.shortcuts_show_shortcuts() },
        { keys: ['F1'], label: () => m.shortcuts_show_shortcuts() },
        { keys: [modifierKey, 'B'], label: () => m.shortcuts_toggle_sidebar() },
        { keys: [modifierKey, 'Z'], label: () => m.shortcuts_undo_latest() },
        { keys: [modifierKey, '+'], label: () => m.shortcuts_interface_larger() },
        { keys: [modifierKey, '−'], label: () => m.shortcuts_interface_smaller() },
        { keys: [modifierKey, '0'], label: () => m.shortcuts_interface_reset() },
        ...navShortcuts,
        ...(settingsHasNavDigit
          ? []
          : [
              {
                keys: [modifierKey, ','],
                label: () => m.shortcuts_jump_to({ page: m.nav_settings() }),
              },
            ]),
      ],
    },
    {
      title: () => m.shortcuts_section_dialogs(),
      shortcuts: [
        { keys: [m.shortcuts_key_esc()], label: () => m.shortcuts_modal_close() },
        { keys: [modifierKey, m.shortcuts_key_enter()], label: () => m.shortcuts_modal_confirm() },
        { keys: [m.shortcuts_key_tab()], label: () => m.shortcuts_modal_cycle_focus() },
        { keys: [m.shortcuts_key_enter()], label: () => m.shortcuts_modal_submit_form() },
      ],
    },
    {
      title: () => m.shortcuts_section_tables(),
      shortcuts: [
        { keys: [m.shortcuts_key_click()], label: () => m.shortcuts_table_sort() },
        { keys: [m.shortcuts_key_shift(), m.shortcuts_key_click()], label: () => m.shortcuts_table_multiselect() },
        { keys: [m.shortcuts_key_double_click()], label: () => m.shortcuts_table_open() },
        { keys: [m.shortcuts_key_right_click()], label: () => m.shortcuts_table_context() },
        { keys: [m.shortcuts_key_shift(), 'F10'], label: () => m.shortcuts_table_context() },
      ],
    },
    {
      title: () => m.shortcuts_section_library(),
      shortcuts: [
        { keys: ['/'], label: () => m.shortcuts_library_focus_search() },
        { keys: [modifierKey, 'F'], label: () => m.shortcuts_library_focus_search() },
        { keys: [modifierKey, 'A'], label: () => m.shortcuts_library_select_all() },
        { keys: [modifierKey, 'D'], label: () => m.shortcuts_library_clear_selection() },
        { keys: [modifierKey, 'C'], label: () => m.shortcuts_library_copy_links() },
        { keys: [m.shortcuts_key_enter()], label: () => m.shortcuts_library_open() },
        { keys: ['F2'], label: () => m.shortcuts_library_rename() },
        {
          keys: [m.shortcuts_key_delete()],
          label: () => (binIsRecycleBin() ? m.shortcuts_library_delete() : m.shortcuts_library_delete_trash()),
        },
        { keys: [m.shortcuts_key_space()], label: () => m.shortcuts_library_toggle_check() },
        { keys: ['↑ / ↓'], label: () => m.shortcuts_library_navigate() },
        { keys: [m.shortcuts_key_shift(), '↑ / ↓'], label: () => m.shortcuts_search_extend() },
        { keys: [m.shortcuts_key_home_end()], label: () => m.shortcuts_library_jump_ends() },
        { keys: [m.shortcuts_key_page_up_down()], label: () => m.shortcuts_library_page() },
      ],
    },
    {
      title: () => m.shortcuts_section_search(),
      shortcuts: [
        { keys: ['/'], label: () => m.shortcuts_library_focus_search() },
        { keys: [modifierKey, 'F'], label: () => m.search_filter_results() },
        { keys: [modifierKey, 'A'], label: () => m.shortcuts_search_select_all() },
        { keys: [modifierKey, 'D'], label: () => m.shortcuts_library_clear_selection() },
        { keys: [modifierKey, 'C'], label: () => m.shortcuts_search_copy_links() },
        { keys: ['↑ / ↓'], label: () => m.shortcuts_search_navigate() },
        { keys: [m.shortcuts_key_shift(), '↑ / ↓'], label: () => m.shortcuts_search_extend() },
        { keys: [m.shortcuts_key_home_end()], label: () => m.shortcuts_search_jump_ends() },
        { keys: [m.shortcuts_key_page_up_down()], label: () => m.shortcuts_library_page() },
        { keys: [m.shortcuts_key_space()], label: () => m.shortcuts_library_toggle_check() },
        { keys: [m.shortcuts_key_enter()], label: () => m.shortcuts_search_download() },
      ],
    },
    {
      title: () => m.security_title(),
      shortcuts: [
        { keys: ['/'], label: () => m.shortcuts_library_focus_search() },
        { keys: [modifierKey, 'F'], label: () => m.shortcuts_library_focus_search() },
        { keys: [modifierKey, 'C'], label: () => m.shortcuts_security_copy_range() },
      ],
    },
    {
      title: () => m.nav_settings(),
      shortcuts: [
        { keys: ['/'], label: () => m.shortcuts_library_focus_search() },
        { keys: [modifierKey, 'F'], label: () => m.shortcuts_library_focus_search() },
        { keys: ['↑ / ↓'], label: () => m.shortcuts_settings_sections() },
        { keys: [m.shortcuts_key_enter()], label: () => m.shortcuts_settings_apply() },
        { keys: [m.shortcuts_key_esc()], label: () => m.shortcuts_settings_revert() },
      ],
    },
    {
      title: () => m.shortcuts_section_transfers(),
      shortcuts: [
        { keys: ['↑ / ↓'], label: () => m.shortcuts_transfers_navigate() },
        { keys: [m.shortcuts_key_home_end()], label: () => m.shortcuts_transfers_jump_ends() },
        { keys: [modifierKey, 'A'], label: () => m.shortcuts_transfers_select_all() },
        { keys: [m.shortcuts_key_space()], label: () => m.shortcuts_transfers_pause_resume() },
        { keys: [modifierKey, 'V'], label: () => m.shortcuts_transfers_paste_links() },
        { keys: ['F2'], label: () => m.shortcuts_transfers_rename() },
        { keys: [m.shortcuts_key_delete_backspace()], label: () => m.shortcuts_transfers_delete() },
        { keys: [m.shortcuts_key_shift(), m.shortcuts_key_delete()], label: () => m.shortcuts_transfers_delete_files() },
      ],
    },
    {
      title: () => m.shortcuts_section_chat(),
      shortcuts: [
        { keys: [modifierKey, '/'], label: () => m.shortcuts_toggle_chat() },
        { keys: [modifierKey, 'K'], label: () => m.shortcuts_chat_switcher() },
        // A browser keeps these for its own tabs and never hands them to the page.
        ...(isServer
          ? []
          : [
              { keys: [modifierKey, m.shortcuts_key_tab()], label: () => m.shortcuts_chat_cycle_tabs() },
              { keys: [modifierKey, 'W'], label: () => m.shortcuts_chat_close_tab() },
            ]),
        { keys: [m.shortcuts_key_esc()], label: () => m.shortcuts_chat_close_dock() },
      ],
    },
    {
      title: () => m.shortcuts_section_channels(),
      shortcuts: [
        { keys: [altKey, '↑ / ↓'], label: () => m.shortcuts_channels_prev_next() },
        { keys: [altKey, m.shortcuts_key_shift(), '↑ / ↓'], label: () => m.shortcuts_channels_unread_prev_next() },
        { keys: [modifierKey, 'K'], label: () => m.shortcuts_channels_search() },
        { keys: ['↑ / ↓'], label: () => m.shortcuts_channels_search_navigate() },
        { keys: [m.shortcuts_key_enter()], label: () => m.shortcuts_channels_search_open() },
        { keys: [modifierKey, 'F'], label: () => m.shortcuts_channels_find_messages() },
        { keys: ['↑'], label: () => m.shortcuts_channels_edit_last() },
      ],
    },
  ]);

  function onKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      open = false;
      return;
    }
    // Trap Tab within the panel so focus can't escape to the (inert)
    // background while the cheat-sheet is open.
    trapTabKey(e, panelEl);
  }
</script>

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
  <div class="shortcut-overlay" bind:this={overlayEl} onclick={() => (open = false)} onkeydown={onKeydown} transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}>
    <div
      class="shortcut-panel"
      role="dialog"
      aria-modal="true"
      aria-labelledby="kbd-shortcut-title"
      onclick={(e) => e.stopPropagation()}
      tabindex="-1"
      bind:this={panelEl}
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="shortcut-header dlg-header">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="keyboard" size={18} /></span>
        <div class="dlg-heading">
          <h3 id="kbd-shortcut-title" class="dlg-title">{m.shortcuts_dialog_title()}</h3>
        </div>
        <button type="button" class="icon-close" title={m.common_close()} aria-label={m.common_close()} onclick={() => (open = false)}><IconX size={16} /></button>
      </div>
      <!-- Focusable so the list can be scrolled from the keyboard: focus opens
           on the close button, and a scroll container is the one non-widget
           that needs a tab stop. -->
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div class="shortcut-body" tabindex="0" role="group" aria-labelledby="kbd-shortcut-title">
        <div class="shortcut-columns">
        {#each groups as group, gi (gi)}
          <section class="shortcut-group">
            <h4>{group.title()}</h4>
            <dl>
              {#each group.shortcuts as shortcut, i (gi + '-' + i)}
                <div class="shortcut-row">
                  <dt>
                    {#each shortcut.keys as key, j (j + '-' + key)}
                      {#if j > 0}<span class="shortcut-plus">+</span>{/if}
                      <kbd>{key}</kbd>
                    {/each}
                  </dt>
                  <dd>{shortcut.label()}</dd>
                </div>
              {/each}
            </dl>
          </section>
        {/each}
        </div>
      </div>
      <div class="shortcut-footer">
        <span class="shortcut-hint">{m.shortcuts_dialog_hint_press()} <kbd>{m.shortcuts_key_esc()}</kbd> {m.shortcuts_dialog_hint_to_close()}</span>
      </div>
    </div>
  </div>
{/if}

<style>
  .shortcut-overlay {
    position: fixed;
    inset: 0;
    background: var(--overlay-bg);
    z-index: 10000;
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .shortcut-panel {
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow:
      inset 0 1px 0 var(--surface-highlight),
      var(--shadow-lg);
    width: min(1000px, calc(100vw - 40px));
    max-height: min(90vh, 860px);
    display: flex;
    flex-direction: column;
  }
  .shortcut-header {
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
  }

  .shortcut-body {
    padding: 16px 20px;
    overflow-y: auto;
    flex: 1;
  }

  /* The groups flow down two columns, so the sheet reads at a glance rather
     than as one long list. On a wrapper of natural height inside the scroller:
     columns on a box of fixed height add more columns sideways instead of
     growing down. A group never splits across them. */
  .shortcut-columns {
    column-count: 2;
    column-gap: 32px;
  }

  .shortcut-group {
    break-inside: avoid;
    margin-bottom: 18px;
  }

  @media (max-width: 760px) {
    .shortcut-columns {
      column-count: 1;
    }
  }

  .shortcut-body:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }

  .shortcut-group h4 {
    margin: 0 0 8px 0;
    font-size: var(--font-size-xs);
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.6px;
    color: var(--text-muted);
  }

  .shortcut-group dl {
    display: flex;
    flex-direction: column;
    gap: 2px;
    margin: 0;
  }

  .shortcut-row {
    display: grid;
    grid-template-columns: 150px 1fr;
    align-items: center;
    gap: 12px;
    padding: 5px 0;
    border-bottom: 1px dashed color-mix(in srgb, var(--border) 55%, transparent);
  }

  .shortcut-row:last-child {
    border-bottom: none;
  }

  .shortcut-row dt {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
    margin: 0;
  }

  .shortcut-row dd {
    margin: 0;
    font-size: var(--font-size-md);
    color: var(--text-secondary);
  }

  .shortcut-plus {
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    padding: 0 1px;
  }

  kbd {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 22px;
    height: 22px;
    padding: 0 7px;
    background: var(--bg-surface);
    border: 1px solid var(--border);
    border-bottom-width: 2px;
    border-radius: var(--radius-sm);
    font-family: var(--font-mono);
    font-size: var(--font-size-xs);
    font-weight: 600;
    color: var(--text-primary);
    line-height: 1;
    box-shadow:
      inset 0 1px 0 var(--surface-highlight),
      var(--shadow-sm);
  }

  :global([data-theme="dark"]) kbd {
    background: var(--bg-tertiary);
  }

  .shortcut-footer {
    padding: 10px 20px;
    border-top: 1px solid var(--border);
    display: flex;
    justify-content: flex-end;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
  }

  .shortcut-hint kbd {
    min-width: auto;
    height: 18px;
    font-size: var(--font-size-2xs);
    padding: 0 5px;
    margin: 0 2px;
  }
</style>
