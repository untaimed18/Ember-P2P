import { describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import type { SearchResult } from '$lib/types';

vi.mock('@tauri-apps/api/core', () => ({ invoke: async () => [] }));
vi.mock('@tauri-apps/api/event', () => ({ listen: async () => () => {} }));
vi.mock('$app/environment', () => ({ dev: false, browser: false }));

const { appendSearchResults, openSearchTab, patchSearchTabByRequestId, rivalSizes, searchTabs } = await import('$lib/stores/search');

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

describe('searching again', () => {
  const tabOf = (requestId: number) => get(searchTabs).find((t) => t.requestId === requestId)!;
  const finish = (requestId: number) =>
    patchSearchTabByRequestId(requestId, (t) => ({ ...t, isSearching: false }));
  /** A finished search with `rows`, run again. */
  function again(...rows: SearchResult[]) {
    const first = openSearchTab('film', 'global');
    appendSearchResults(first.requestId, rows);
    finish(first.requestId);
    return openSearchTab('film', 'global', undefined, undefined, undefined, first.tabId).requestId;
  }

  it('shows the old results until a network gives new ones', () => {
    const id = again(row('a1', 1), row('a2', 2));
    expect(tabRows(id)).toHaveLength(2);
    expect(tabOf(id).earlier).toBe('shown');

    // The Library answers at once; it is no reason to drop the list.
    appendSearchResults(id, [row('mine', 3, 'Local')]);
    expect(tabRows(id).map((r) => r.file.hash)).toEqual(['a1', 'a2']);

    appendSearchResults(id, [row('b1', 4)]);
    expect(tabRows(id).map((r) => r.file.hash)).toEqual(['mine', 'b1']);
    expect(tabOf(id).earlier).toBeUndefined();
    appendSearchResults(id, [row('b2', 5)]);
    expect(tabRows(id)).toHaveLength(3);
  });

  it('keeps them when the new search ends with nothing', () => {
    const id = again(row('c1', 1));
    appendSearchResults(id, [row('mine', 3, 'Local')]);
    finish(id);
    expect(tabOf(id).earlier).toBe('kept');
    expect(tabRows(id).map((r) => r.file.hash)).toEqual(['c1', 'mine']);
    // The reply can still come after the end.
    appendSearchResults(id, [row('late', 9)]);
    expect(tabRows(id).map((r) => r.file.hash)).toEqual(['late']);
    expect(tabOf(id).earlier).toBeUndefined();
  });

  it('does not trade them for spam, which would leave the page empty', () => {
    const id = again(row('e1', 1));
    appendSearchResults(id, [{ ...row('junk', 2), is_spam: true }]);
    expect(tabRows(id).map((r) => r.file.hash)).toEqual(['e1']);
    // Seen again, it comes without its flag.
    appendSearchResults(id, [row('junk', 2, 'UDP')]);
    expect(tabRows(id).map((r) => r.file.hash)).toEqual(['e1']);
    appendSearchResults(id, [row('new', 3)]);
    expect(tabRows(id).map((r) => r.file.hash)).toEqual(['junk', 'new']);
  });

  it('adds what Search More finds to a list that was kept', () => {
    const id = again(row('f1', 1));
    finish(id);
    patchSearchTabByRequestId(id, (t) => ({ ...t, isSearching: true }));
    appendSearchResults(id, [row('more', 2)]);
    expect(tabRows(id).map((r) => r.file.hash)).toEqual(['f1', 'more']);
  });

  it('keeps them when another search takes over', () => {
    const id = again(row('d1', 1));
    const tabId = tabOf(id).id;
    openSearchTab('other', 'global');
    const left = get(searchTabs).find((t) => t.id === tabId)!;
    expect(left.earlier).toBe('kept');
    expect(left.interruption).toBeTruthy();
    expect(left.results).toHaveLength(1);
  });
});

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

  it('takes the kind of file from the name it shows', () => {
    const { requestId } = openSearchTab('setup', 'global');
    const named = (name: string, extension: string) => {
      const r = row('hh', 700, 'KAD', name);
      return { ...r, file: { ...r.file, extension } };
    };
    appendSearchResults(requestId, [named('setup.exe', 'exe')]);
    appendSearchResults(requestId, [named('Film.avi', 'avi')]);
    expect(tabRows(requestId)[0].file.name).toBe('setup.exe');
    expect(tabRows(requestId)[0].file.extension).toBe('exe');
  });

  it('takes a file the Library holds off the spam list, whichever row says so first', () => {
    const flagged = { ...row('ii', 700), is_spam: true, spam_rating: 80, spam_reasons: ['junk'] };
    const mine = {
      ...row('ii', 700),
      spam_reasons: ['Already in your Library'],
      spam_reason_details: [{ code: 'owned_file' }] as SearchResult['spam_reason_details'],
    };
    for (const order of [[flagged, mine], [mine, flagged]]) {
      const { requestId } = openSearchTab('mine again', 'global');
      for (const r of order) appendSearchResults(requestId, [r]);
      const [shown] = tabRows(requestId);
      expect(shown.is_spam).toBe(false);
      expect(shown.spam_rating).toBe(0);
      expect(shown.spam_reasons).toEqual(['Already in your Library']);
    }
  });

  it('takes the name most answers give, but not over the one on this disk', () => {
    const named = (name: string, origin: string, renames?: boolean) =>
      ({ ...row('ii', 700, origin, name), clean_name: `clean ${name}`, renames });
    const { requestId } = openSearchTab('names', 'global');
    appendSearchResults(requestId, [named('wrong.avi', 'UDP')]);
    appendSearchResults(requestId, [named('Film.avi', 'KAD')]);
    expect(tabRows(requestId)[0].file.name).toBe('wrong.avi');
    appendSearchResults(requestId, [named('Film.avi', 'Server', true)]);
    let [shown] = tabRows(requestId);
    expect([shown.file.name, shown.clean_name, shown.other_names]).toEqual(['Film.avi', 'clean Film.avi', ['wrong.avi']]);

    appendSearchResults(requestId, [named('Mine.avi', 'Local')]);
    appendSearchResults(requestId, [named('Film.avi', 'UDP', true)]);
    [shown] = tabRows(requestId);
    expect([shown.file.name, shown.clean_name]).toEqual(['Mine.avi', 'clean Mine.avi']);
  });

  it('changes the file type with the name', () => {
    const { requestId } = openSearchTab('types', 'global');
    appendSearchResults(requestId, [{ ...row('jj', 700, 'UDP', 'Film.avi'), file_type: 'Video' }]);
    appendSearchResults(requestId, [{ ...row('jj', 700, 'KAD', 'Film.exe'), file_type: 'Program', renames: true }]);
    expect(tabRows(requestId)[0].file_type).toBe('Program');
  });

  it('finds no rival for a file listed at one size', () => {
    const { requestId } = openSearchTab('plain', 'global');
    appendSearchResults(requestId, [row('ff', 700, 'KAD'), row('gg', 800, 'UDP')]);
    const rows = tabRows(requestId);
    expect(rivalSizes(rows, rows[0])).toEqual([]);
  });
});
