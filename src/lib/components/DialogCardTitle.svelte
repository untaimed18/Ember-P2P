<script lang="ts">
  import type { Snippet } from 'svelte';
  import DialogIcon, { type DialogIconName } from './DialogIcon.svelte';

  /** A dialog card's title, after a tinted icon tile; red for one whose card
   *  holds an action that cannot be undone. */
  let {
    icon,
    danger = false,
    tag = 'p',
    id,
    children,
  }: {
    icon: DialogIconName;
    danger?: boolean;
    /** The heading level the card's place in the dialog calls for. */
    tag?: 'p' | 'h3' | 'h4';
    id?: string;
    children: Snippet;
  } = $props();
</script>

<svelte:element this={tag} class="dlg-card-title" {id}>
  <span class="dlg-card-icon" class:danger aria-hidden="true"><DialogIcon name={icon} /></span>
  <span>{@render children()}</span>
</svelte:element>
