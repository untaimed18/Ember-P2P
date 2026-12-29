import { describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import type { SearchResult } from '$lib/types';

vi.mock('@tauri-apps/api/core', () => ({ invoke: async () => [] }));
vi.mock('@tauri-apps/api/event', () => ({ listen: async () => () => {} }));
vi.mock('$app/environment', () => ({ dev: false, browser: false }));

const { appendSearchResults, openSearchTab, rivalSizes, searchTabs } = await import('$lib/stores/search');

function row(hash: string, size: number, origin = 'KAD', name = 'movie.avi'): SearchResult {
  return {
    file: { hash, size, name, extension: 'avi' } as SearchResult['file'],
    peer_id: '',
    peer_name: '',
    availability: 1,
    file_type: 'Video',
    source_addresses: [],
    spam_rating: 0,
    is_spam: false,
    clean_name: name,
    result_origin: origin,
  };
}

function tabRows(requestId: number): SearchResult[] {
  return get(searchTabs).find((t) => t.requestId === requestId)?.results ?? [];
}

describe('merging rows for one hash', () => {
  it('keeps a row claiming another size apart instead of folding it in', () => {
    const { requestId } = openSearchTab('movie', 'global');
    appendSearchResults(requestId, [row('aa', 700, 'Server')]);
    appendSearchResults(requestId, [row('aa', 9_999, 'KAD')]);
    appendSearchResults(requestId, [row('aa', 700, 'UDP'), row('aa', 9_999, 'Ember')]);

    const rows = tabRows(requestId);
    expect(rows).toHaveLength(2);
    const real = rows.find((r) => r.file.size === 700)!;
    expect(real.size_variant).toBeUndefined();
    expect(real.result_origin).toBe('Server · UDP');
    const other = rows.find((r) => r.file.size === 9_999)!;
    expect(other.size_variant).toBe(true);
    expect(other.result_origin).toBe('Ember · KAD');
  });

  it('merges a row of unknown size into the sized one', () => {
    const { requestId } = openSearchTab('clip', 'global');
    appendSearchResults(requestId, [row('bb', 0, 'KAD')]);
    appendSearchResults(requestId, [row('bb', 500, 'Server')]);
    appendSearchResults(requestId, [row('bb', 0, 'Ember')]);

    const rows = tabRows(requestId);
    expect(rows).toHaveLength(1);
    expect(rows[0].file.size).toBe(500);
    expect(rows[0].size_variant).toBeUndefined();
  });

  it('gives the file its row at the size more networks agree on', () => {
    const { requestId } = openSearchTab('fake first', 'global');
    appendSearchResults(requestId, [row('cc', 9_999, 'UDP'), row('dd', 1, 'KAD')]);
    appendSearchResults(requestId, [row('cc', 700, 'Server')]);
    expect(tabRows(requestId)[0].file.size).toBe(9_999);
    expect(rivalSizes(tabRows(requestId), tabRows(requestId)[0])).toEqual([700]);

    appendSearchResults(requestId, [row('cc', 700, 'KAD'), row('cc', 9_999, 'UDP')]);
    let rows = tabRows(requestId);
    expect(rows.map((r) => [r.file.hash, r.file.size, !!r.size_variant])).toEqual([
      ['cc', 700, false],
      ['dd', 1, false],
      ['cc', 9_999, true],
    ]);
    expect(rivalSizes(rows, rows[0])).toEqual([]);
    expect(rivalSizes(rows, rows[2])).toEqual([700]);

    // Later rows of either size still land on their own.
    appendSearchResults(requestId, [row('cc', 700, 'Ember'), row('cc', 9_999, 'UDP')]);
    rows = tabRows(requestId);
    expect(rows).toHaveLength(3);
    expect(rows[0].result_origin).toBe('Ember · KAD · Server');
    expect(rows[2].result_origin).toBe('UDP');
  });

  it('takes the size of the file on this disk over any network', () => {
    const { requestId } = openSearchTab('mine', 'global');
    appendSearchResults(requestId, [row('ee', 9_999, 'KAD'), row('ee', 9_999, 'UDP'), row('ee', 700, 'Local')]);
    const rows = tabRows(requestId);
    expect(rows[0].file.size).toBe(700);
    expect(rows[0].size_variant).toBeUndefined();
    expect(rivalSizes(rows, rows[0])).toEqual([]);
  });

  it('finds no rival for a file listed at one size', () => {
    const { requestId } = openSearchTab('plain', 'global');
    appendSearchResults(requestId, [row('ff', 700, 'KAD'), row('gg', 800, 'UDP')]);
    const rows = tabRows(requestId);
    expect(rivalSizes(rows, rows[0])).toEqual([]);
  });
});
