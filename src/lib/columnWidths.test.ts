import { describe, expect, it } from 'vitest';
import { fitColumns, moveColumnEdge, readColumnWidths, type ColumnWidths, type SizableColumn } from './columnWidths';

const COLUMNS: SizableColumn[] = [
  { key: 'name', width: 400, minWidth: 100 },
  { key: 'size', width: 100, minWidth: 50 },
  { key: 'type', width: 100, minWidth: 50 },
];

const total = (widths: ColumnWidths) => Object.values(widths).reduce((sum, width) => sum + width, 0);

describe('fitColumns', () => {
  it('scales the columns together to the room there is', () => {
    expect(fitColumns(COLUMNS, {}, 600)).toEqual({ name: 400, size: 100, type: 100 });
    expect(fitColumns(COLUMNS, {}, 1200)).toEqual({ name: 800, size: 200, type: 200 });
    expect(fitColumns(COLUMNS, { name: 200, size: 300 }, 600)).toEqual({ name: 200, size: 300, type: 100 });
  });

  it('holds a column at its minimum and takes the difference from the rest', () => {
    const fitted = fitColumns(COLUMNS, { name: 1000, size: 10, type: 100 }, 400);
    expect(fitted).toEqual({ name: 300, size: 50, type: 50 });
  });

  it('shares out a pane too narrow for every minimum', () => {
    const fitted = fitColumns(COLUMNS, {}, 100);
    expect(total(fitted)).toBeCloseTo(100);
    expect(fitted.name).toBeCloseTo(50);
  });
});

describe('moveColumnEdge', () => {
  const widths = { name: 300, size: 100, type: 100 };

  it('widens a column out of the next ones, the nearest first', () => {
    expect(moveColumnEdge(COLUMNS, widths, 0, 30)).toEqual({ name: 330, size: 70, type: 100 });
    expect(moveColumnEdge(COLUMNS, widths, 0, 80)).toEqual({ name: 380, size: 50, type: 70 });
    expect(moveColumnEdge(COLUMNS, widths, 0, 500), 'as far as the minimums').toEqual({ name: 400, size: 50, type: 50 });
  });

  it('widens out of the ones before when those after have nothing left', () => {
    const squeezed = { name: 400, size: 50, type: 50 };
    expect(moveColumnEdge(COLUMNS, squeezed, 1, 80)).toEqual({ name: 320, size: 130, type: 50 });
    expect(moveColumnEdge(COLUMNS, widths, 1, 90), 'those after first').toEqual({ name: 260, size: 190, type: 50 });
  });

  it('gives what a column loses to its neighbour', () => {
    expect(moveColumnEdge(COLUMNS, widths, 1, -30)).toEqual({ name: 300, size: 70, type: 130 });
    expect(moveColumnEdge(COLUMNS, widths, 1, -90), 'then takes from the one before').toEqual({ name: 260, size: 50, type: 190 });
  });

  it('keeps the total, and leaves the last edge where it is', () => {
    for (const delta of [-1000, -70, 0, 45, 1000]) {
      for (const index of [0, 1]) expect(total(moveColumnEdge(COLUMNS, widths, index, delta))).toBe(500);
    }
    expect(moveColumnEdge(COLUMNS, widths, 2, 50)).toEqual(widths);
  });

  it('takes nothing from a column already under its minimum', () => {
    expect(moveColumnEdge(COLUMNS, { name: 300, size: 40, type: 100 }, 0, 20)).toEqual({ name: 320, size: 40, type: 80 });
  });
});

describe('readColumnWidths', () => {
  it('keeps usable widths of known columns only', () => {
    expect(readColumnWidths(COLUMNS, { name: 210, size: '90', type: -4, gone: 80 })).toEqual({ name: 210 });
    expect(readColumnWidths(COLUMNS, { gone: 80 })).toBeNull();
    expect(readColumnWidths(COLUMNS, null)).toBeNull();
  });
});
