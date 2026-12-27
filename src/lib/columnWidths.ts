/**
 * Column widths for a table that always fills its pane.
 *
 * Dragging a column's right edge moves that edge: what the column gains the
 * ones after it give up, then those before it, and what it loses goes to its
 * neighbour. The total never changes, so the table neither scrolls sideways nor
 * leaves a gap, and widths saved in one window size are scaled to the next.
 */

export interface SizableColumn {
  key: string;
  /** Width it takes, beside the others, until the user sets one. */
  width: number;
  minWidth: number;
}

export type ColumnWidths = Record<string, number>;

/**
 * `columns` at their saved widths, scaled together to `available` pixels. None
 * goes under its minimum unless there is not room for every minimum.
 */
export function fitColumns(columns: readonly SizableColumn[], saved: ColumnWidths, available: number): ColumnWidths {
  const fitted: ColumnWidths = {};
  const minimums = columns.reduce((sum, column) => sum + column.minWidth, 0);
  if (available <= minimums) {
    for (const column of columns) fitted[column.key] = (column.minWidth * available) / minimums;
    return fitted;
  }
  let open = columns.map((column) => ({ column, want: saved[column.key] ?? column.width }));
  let room = available;
  // Holding one at its minimum leaves the rest less, which can put another
  // under its own, so it is worked out again until none is.
  for (;;) {
    const scale = room / open.reduce((sum, { want }) => sum + want, 0);
    const short = open.filter(({ column, want }) => want * scale < column.minWidth);
    if (short.length === 0) {
      for (const { column, want } of open) fitted[column.key] = want * scale;
      return fitted;
    }
    for (const { column } of short) {
      fitted[column.key] = column.minWidth;
      room -= column.minWidth;
    }
    open = open.filter((entry) => !short.includes(entry));
  }
}

/**
 * `widths` with the right edge of `columns[index]` moved by `delta` pixels, as
 * far as the minimums let it go.
 */
export function moveColumnEdge(
  columns: readonly SizableColumn[],
  widths: ColumnWidths,
  index: number,
  delta: number,
): ColumnWidths {
  const next = { ...widths };
  if (index < 0 || index >= columns.length - 1 || delta === 0) return next;
  const growing = delta > 0;
  let left = Math.abs(delta);
  // The nearest gives first, and the one past it once that is at its minimum.
  // With nothing left to take after a column, it widens out of those before
  // it: the edge stays put, but it is not stuck beside a wide neighbour.
  const before = columns.slice(0, growing ? index : index + 1).reverse();
  const givers = growing ? [...columns.slice(index + 1), ...before] : before;
  for (const { key, minWidth } of givers) {
    if (left <= 0) break;
    const given = Math.min(left, Math.max(0, next[key] - minWidth));
    next[key] -= given;
    left -= given;
  }
  next[columns[growing ? index : index + 1].key] += Math.abs(delta) - left;
  return next;
}

/** Saved widths worth keeping: a positive number for a column there is. */
export function readColumnWidths(columns: readonly SizableColumn[], stored: unknown): ColumnWidths | null {
  if (!stored || typeof stored !== 'object') return null;
  const widths: ColumnWidths = {};
  for (const { key } of columns) {
    const width = (stored as Record<string, unknown>)[key];
    if (typeof width === 'number' && Number.isFinite(width) && width > 0 && width < 10_000) widths[key] = width;
  }
  return Object.keys(widths).length > 0 ? widths : null;
}
