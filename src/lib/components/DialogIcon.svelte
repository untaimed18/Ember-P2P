<script lang="ts" module>
  /**
   * The line icons used in dialog headers and card titles, drawn on one 16px
   * grid with one stroke so every window's tiles read as a set.
   */
  export type DialogIconName =
    | 'pencil'
    | 'chat'
    | 'globe'
    | 'link'
    | 'megaphone'
    | 'clock'
    | 'key'
    | 'handover'
    | 'trash'
    | 'hash'
    | 'keyboard'
    | 'file'
    | 'layers'
    | 'user'
    | 'users'
    | 'bell'
    | 'share'
    | 'shield'
    | 'network'
    | 'folder'
    | 'info'
    | 'sliders'
    | 'download'
    | 'note'
    | 'list';
</script>

<script lang="ts">
  let { name, size = 14 }: { name: DialogIconName; size?: number } = $props();
</script>

<svg
  viewBox="0 0 16 16"
  fill="none"
  stroke="currentColor"
  stroke-width={name === 'hash' ? 1.7 : 1.5}
  stroke-linecap="round"
  stroke-linejoin="round"
  width={size}
  height={size}
  aria-hidden="true"
>
  {#if name === 'pencil'}
    <path d="M11.5 2.5l2 2L6 12l-3 1 1-3z"/>
  {:else if name === 'chat'}
    <path d="M2.5 3.5h11v7.5H7l-3 2.5V11H2.5z"/><path d="M5 6.2h6M5 8.6h4"/>
  {:else if name === 'globe'}
    <circle cx="8" cy="8" r="5.5"/><path d="M2.5 8h11M8 2.5c1.6 1.6 2.3 3.4 2.3 5.5S9.6 11.9 8 13.5M8 2.5C6.4 4.1 5.7 5.9 5.7 8s.7 3.9 2.3 5.5"/>
  {:else if name === 'link'}
    <path d="M6.5 9.5a3 3 0 004.2 0l2-2a3 3 0 00-4.2-4.2l-.8.8"/><path d="M9.5 6.5a3 3 0 00-4.2 0l-2 2a3 3 0 004.2 4.2l.8-.8"/>
  {:else if name === 'megaphone'}
    <path d="M2.5 6.5v3h2l4.5 3v-9l-4.5 3z"/><path d="M11.5 5.5a3.5 3.5 0 010 5"/>
  {:else if name === 'clock'}
    <circle cx="8" cy="8.5" r="5.5"/><path d="M8 5.7v2.8l1.8 1.2M6.5 1.8h3"/>
  {:else if name === 'key'}
    <circle cx="5.5" cy="10.5" r="3"/><path d="M7.6 8.4L13.5 2.5M11.5 4.5l1.5 1.5M10 6l1.2 1.2"/>
  {:else if name === 'handover'}
    <circle cx="6" cy="5.5" r="2.5"/><path d="M1.8 13.5a4.2 4.2 0 018.4 0"/><path d="M11 7.5h3.5M12.8 5.8l1.7 1.7-1.7 1.7"/>
  {:else if name === 'trash'}
    <path d="M2.5 4.5h11"/><path d="M6.5 4.5V3a1 1 0 011-1h1a1 1 0 011 1v1.5"/><path d="M4 4.5l.7 8.1a1 1 0 001 .9h4.6a1 1 0 001-.9l.7-8.1"/>
  {:else if name === 'hash'}
    <path d="M5.7 2.3L4.7 13.7M11.3 2.3l-1 11.4M2.3 6h11.4M2 10h11.4"/>
  {:else if name === 'keyboard'}
    <rect x="1.5" y="4" width="13" height="8.5" rx="1.5"/><path d="M4 6.7h.01M6.5 6.7h.01M9 6.7h.01M11.5 6.7h.01M4.5 9.7h7"/>
  {:else if name === 'file'}
    <path d="M9 1.8H4.5a1 1 0 00-1 1v10.4a1 1 0 001 1h7a1 1 0 001-1V5.3z"/><path d="M9 1.8v3.5h3.5"/>
  {:else if name === 'layers'}
    <path d="M8 2l6 3.2-6 3.2-6-3.2z"/><path d="M2 8.2l6 3.2 6-3.2"/><path d="M2 11l6 3.2 6-3.2"/>
  {:else if name === 'user'}
    <circle cx="8" cy="5.5" r="2.8"/><path d="M2.8 14a5.2 5.2 0 0110.4 0"/>
  {:else if name === 'users'}
    <circle cx="6" cy="6" r="2.2"/><path d="M2 13c0-2.2 1.8-4 4-4s4 1.8 4 4"/><circle cx="11.5" cy="6.5" r="1.7"/><path d="M11.2 13c.9-.7 1.5-1.8 1.5-3"/>
  {:else if name === 'bell'}
    <path d="M6.2 12.2a1.9 1.9 0 003.6 0"/><path d="M3.6 12.2h8.8l-1.1-1.6V7.4a3.3 3.3 0 00-6.6 0v3.2z"/>
  {:else if name === 'share'}
    <circle cx="4" cy="8" r="1.8"/><circle cx="12" cy="4" r="1.8"/><circle cx="12" cy="12" r="1.8"/><path d="M5.6 7.2l4.8-2.4M5.6 8.8l4.8 2.4"/>
  {:else if name === 'shield'}
    <path d="M8 1.8l5 2v4.1c0 3-2.1 5.3-5 6.3-2.9-1-5-3.3-5-6.3V3.8z"/>
  {:else if name === 'network'}
    <circle cx="8" cy="3.5" r="1.7"/><circle cx="3.5" cy="12" r="1.7"/><circle cx="12.5" cy="12" r="1.7"/><path d="M7.2 5l-2.9 5.5M8.8 5l2.9 5.5M5.2 12h5.6"/>
  {:else if name === 'folder'}
    <path d="M1.8 4.2a1 1 0 011-1h3.3l1.5 1.6h5.6a1 1 0 011 1v6.7a1 1 0 01-1 1H2.8a1 1 0 01-1-1z"/>
  {:else if name === 'info'}
    <circle cx="8" cy="8" r="6"/><path d="M8 7.3v3.8M8 4.9v.1"/>
  {:else if name === 'sliders'}
    <path d="M3 4.5h10M3 11.5h10"/><circle cx="6" cy="4.5" r="1.6"/><circle cx="10.5" cy="11.5" r="1.6"/>
  {:else if name === 'download'}
    <path d="M8 2.5v8M4.8 7.5L8 10.7l3.2-3.2M3 13.5h10"/>
  {:else if name === 'note'}
    <path d="M3.5 2.5h9v11h-9z"/><path d="M5.8 5.5h4.4M5.8 8h4.4M5.8 10.5h2.4"/>
  {:else}
    <path d="M5.5 4h8M5.5 8h8M5.5 12h8"/><path d="M2.5 4h.01M2.5 8h.01M2.5 12h.01"/>
  {/if}
</svg>
