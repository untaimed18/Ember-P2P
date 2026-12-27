<script lang="ts">
  import { formatDecimal } from '$lib/utils';

  let {
    value = 0,
    max = 100,
    color = '',
    status = '',
    showPercent = true,
    label = '',
  }: {
    value?: number;
    max?: number;
    color?: string;
    status?: string;
    showPercent?: boolean;
    /**
     * What this bar is measuring — normally the file name. Without it a page
     * of transfers announces as a column of unnamed progress bars reading
     * "62%", "9%", "100%", with no way to tell which row is which. Optional
     * because some callers sit inside an already-labelled row.
     */
    label?: string;
  } = $props();

  const STATUS_COLORS: Record<string, string> = {
    active: 'var(--accent)',
    completed: 'var(--success)',
    paused: 'var(--warning)',
    stopped: 'var(--text-muted)',
    failed: 'var(--danger)',
    queued: 'var(--text-muted)',
    searching: 'var(--text-muted)',
    verifying: 'var(--accent)',
    completing: 'var(--success)',
    hashing: 'var(--accent)',
  };

  let resolvedColor = $derived(color || STATUS_COLORS[status] || 'var(--accent)');
  // The percentage drawn over the fill has to read against that fill, so each
  // status colour brings the theme's text colour for it.
  const ON_COLORS: Record<string, string> = {
    'var(--success)': 'var(--on-success)',
    'var(--warning)': 'var(--on-warning)',
    'var(--danger)': 'var(--on-danger)',
  };
  let resolvedTextColor = $derived(ON_COLORS[resolvedColor] ?? 'var(--on-accent)');
  let raw = $derived(max > 0 ? (value / max) * 100 : 0);
  let percentage = $derived(Math.min(100, Math.max(0, Number.isFinite(raw) ? raw : 0)));
  // One decimal rounds 99.95+ up to "100.0". Download progress holds at
  // `size - 1` until parts verify, which would otherwise print 100% while
  // the row is still Active.
  let displayPercentage = $derived(percentage >= 100 ? 100 : Math.min(percentage, 99.9));
  let percentText = $derived(formatDecimal(displayPercentage, 1));
</script>

<div
  class="progress-bar"
  role="progressbar"
  aria-label={label || undefined}
  aria-valuenow={Math.floor(displayPercentage)}
  aria-valuemin={0}
  aria-valuemax={100}
>
  <div
    class="progress-fill"
    style="width: {percentage}%; background: {resolvedColor};"
  ></div>
  {#if showPercent}
    <span class="progress-text progress-text-track">{percentText}%</span>
    <span
      class="progress-text progress-text-fill"
      style="clip-path: inset(0 calc(100% - {percentage}%) 0 0); color: {resolvedTextColor};"
    >{percentText}%</span>
  {/if}
</div>

<style>
  .progress-bar {
    position: relative;
    /* Keeps the layers of the text inside the bar. Without it they counted
       against the page's own, and the percentages were drawn over a table's
       pinned header as the rows scrolled under it. */
    isolation: isolate;
    height: 16px;
    background: var(--bar-track);
    border: 1px solid var(--bar-track-border);
    border-radius: var(--radius-pill);
    overflow: hidden;
    min-width: 100px;
  }

  .progress-fill {
    position: absolute;
    top: 0;
    left: 0;
    bottom: 0;
    border-radius: inherit;
    transition: width 0.3s ease;
  }

  .progress-text {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: var(--font-size-xs);
    font-weight: 600;
    pointer-events: none;
  }

  .progress-text-track {
    color: var(--text-primary);
    z-index: 1;
  }

  .progress-text-fill {
    z-index: 2;
    transition: clip-path 0.3s ease;
  }

  @media (prefers-reduced-motion: reduce) {
    .progress-fill,
    .progress-text-fill {
      transition: none;
    }
  }
</style>
