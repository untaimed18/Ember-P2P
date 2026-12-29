import { describe, expect, it } from 'vitest';
import {
  PERSIST_MAX_LISTED_TABS,
  PERSIST_MAX_RESULTS,
  PERSIST_MAX_TABS,
  RESTORED_REQUEST_ID,
  buildPersistPayload,
  forPersist,
  parsePersistedSearch,
  trimPersistPayload,
} from './searchPersistence';
import { MAX_MIN_SOURCES } from './searchQuery';
import type { SearchTab } from '$lib/stores/search';
import type { SearchResult } from '$lib/types';

function result(name: string): SearchResult {
  return {
    file: {
      id: name,
      name,
      path: '',
      size: 1,
      hash: name,
      aich_hash: '',
      ember_file_hash: '',
      extension: 'bin',
      complete_sources: 0,
    },
    availability: 1,
    clean_name: name,
    file_type: '',
    rating: null,
    media: null,
    comment: null,
    source_addresses: [],
    is_spam: false,
    result_origin: 'Server',
    origin_server_ip: null,
    spam_reasons: [],
    spam_reason_details: [],
  } as unknown as SearchResult;
}

function tab(id: string, resultCount = 1): SearchTab {
  return {
    id,
    requestId: 7,
    query: `q-${id}`,
    method: 'global',
    results: Array.from({ length: resultCount }, (_, i) => result(`${id}-${i}`)),
    resultIndex: new Map([['a', 0]]),
    isSearching: true,
    progress: { nodes_contacted: 3, results_so_far: 9, phase: 'searching' },
    error: null,
  } as unknown as SearchTab;
}

describe('forPersist', () => {
  it('lands a restored tab in a settled state', () => {
    // The request it was streaming is gone with the page, so nothing will ever
    // arrive to end a spinner left running.
    const stripped = forPersist(tab('a'));

    expect(stripped.isSearching).toBe(false);
    expect(stripped.progress).toBeNull();
  });

  it('gives up the request id so the next search cannot collide with it', () => {
    // A restored tab that kept its old id could capture a search made after
    // the restore — `updateTabByRequestId` matches on exactly this field.
    const stripped = forPersist(tab('a'));

    expect(stripped.requestId).toBe(RESTORED_REQUEST_ID);
    // Whatever the sentinel is, it must be something a live request can never
    // be: the nonce is positive and `validRequestId` rejects `<= 0`.
    expect(RESTORED_REQUEST_ID).toBeLessThan(1);
  });

  it('drops the result index, which JSON cannot carry', () => {
    const stripped = forPersist(tab('a'));

    expect(stripped.resultIndex).toBeUndefined();
    expect(JSON.parse(JSON.stringify(stripped)).resultIndex).toBeUndefined();
  });

  it('keeps the query and results that make a tab worth restoring', () => {
    const stripped = forPersist(tab('a', 3));

    expect(stripped.query).toBe('q-a');
    expect(stripped.results).toHaveLength(3);
  });

  it('caps the rows it stores', () => {
    const stripped = forPersist(tab('a', PERSIST_MAX_RESULTS + 250));

    expect(stripped.results).toHaveLength(PERSIST_MAX_RESULTS);
  });

  it('counts the rows it leaves out as dropped to save memory, apart from the overflow', () => {
    // A restored tab shows only what was stored, so the "results dropped" line
    // has to say so — without blaming the query for rows the storage quota
    // left out.
    const overflowing = {
      ...tab('a', PERSIST_MAX_RESULTS + 250),
      shed: 40,
      memoryShed: 10,
      shedKeys: new Set(['x']),
    };
    const stripped = forPersist(overflowing);

    expect(stripped.shed).toBe(40);
    expect(stripped.memoryShed).toBe(260);
    expect(stripped.shedKeys).toBeUndefined();
    expect(forPersist(tab('b', 3)).memoryShed).toBe(0);
  });

  it('adds the rows a smaller retry leaves out too', () => {
    const payload = buildPersistPayload([tab('a', PERSIST_MAX_RESULTS + 250)], 'a');
    const retried = trimPersistPayload(payload, 25).tabs[0];
    expect(retried.memoryShed).toBe(PERSIST_MAX_RESULTS + 225);
    expect(retried.shed).toBe(0);
  });

  it('takes no stored count it cannot add to', () => {
    const raw = JSON.stringify({
      tabs: [{ id: 'a', query: 'q', results: [], shed: 'many', memoryShed: -3 }],
      activeId: 'a',
    });
    const restored = parsePersistedSearch(raw).tabs[0];
    expect(restored.shed).toBe(0);
    expect(restored.memoryShed).toBe(0);
  });

  it('restores filters only as values the search command accepts', () => {
    // Search again re-sends a tab's filters and selecting it puts them back
    // in the panel; one the backend refuses would fail every later search.
    const raw = JSON.stringify({
      tabs: [{
        id: 'a',
        query: 'q',
        results: [],
        filters: { fileExtension: 'mkv', minSize: 1.5, maxSize: -1, minAvailability: 9_999_999_999 },
      }],
      activeId: 'a',
    });
    expect(parsePersistedSearch(raw).tabs[0].filters).toEqual({
      fileType: undefined,
      fileExtension: 'mkv',
      minSize: 2,
      maxSize: undefined,
      minAvailability: MAX_MIN_SOURCES,
    });
  });

  it('falls back to the default network for a method it does not know', () => {
    const raw = JSON.stringify({
      tabs: [
        { id: 'a', query: 'q', results: [], method: 'carrier-pigeon' },
        { id: 'b', query: 'q', results: [], method: 42 },
        { id: 'c', query: 'q', results: [], method: 'kad' },
      ],
      activeId: 'a',
    });
    expect(parsePersistedSearch(raw).tabs.map((t) => t.method)).toEqual(['global', 'global', 'kad']);
  });

  it('drops a file type that is not text', () => {
    const raw = JSON.stringify({
      tabs: [
        { id: 'a', query: 'q', results: [], fileType: { name: 'Video' } },
        { id: 'b', query: 'q', results: [], fileType: 'Audio' },
      ],
      activeId: 'a',
    });
    expect(parsePersistedSearch(raw).tabs.map((t) => t.fileType)).toEqual([undefined, 'Audio']);
  });

  it('drops a related label without its text, and the kinds it does not know', () => {
    // The tab strip reads every field of `related` while it renders.
    const raw = JSON.stringify({
      tabs: [
        { id: 'a', query: 'q', results: [], related: { seedLabel: 'seed.mkv', queryLabel: 'seed', kinds: ['series', 'telepathy', 7] } },
        { id: 'b', query: 'q', results: [], related: { seedLabel: 3, queryLabel: 'seed', kinds: [] } },
        { id: 'c', query: 'q', results: [], related: 'yes' },
        { id: 'd', query: 'q', results: [], related: { seedLabel: 's', queryLabel: '', kinds: 'series' } },
      ],
      activeId: 'a',
    });
    expect(parsePersistedSearch(raw).tabs.map((t) => t.related)).toEqual([
      { seedLabel: 'seed.mkv', queryLabel: 'seed', kinds: ['series'] },
      undefined,
      undefined,
      { seedLabel: 's', queryLabel: '', kinds: [] },
    ]);
  });

  it('keeps the first of two tabs with one id', () => {
    const raw = JSON.stringify({
      tabs: [
        { id: 'a', query: 'first', results: [] },
        { id: 'b', query: 'other', results: [] },
        { id: 'a', query: 'repeat', results: [] },
      ],
      activeId: 'a',
    });
    expect(parsePersistedSearch(raw).tabs.map((t) => t.query)).toEqual(['first', 'other']);
  });

  it('drops an error that is not text', () => {
    const raw = JSON.stringify({
      tabs: [{ id: 'a', query: 'q', results: [], error: { code: 'x' } }],
      activeId: 'a',
    });
    expect(parsePersistedSearch(raw).tabs[0].error).toBeNull();
  });

  it('keeps the best-sourced rows rather than the first ones stored', () => {
    // Arrival order is packet order. Keeping the head of the array threw away
    // the rows the user was most likely looking at.
    const overflowing = tab('a', 0);
    overflowing.results = [
      ...Array.from({ length: PERSIST_MAX_RESULTS }, (_, i) => {
        const r = result(`weak-${i}`);
        r.availability = 1;
        return r;
      }),
      Object.assign(result('well-sourced'), { availability: 500 }),
    ];

    const stripped = forPersist(overflowing);

    expect(stripped.results).toHaveLength(PERSIST_MAX_RESULTS);
    expect(stripped.results.some((r) => r.file.hash === 'well-sourced')).toBe(true);
  });

  it('drops a spam row before an unsourced honest one', () => {
    const overflowing = tab('a', 0);
    overflowing.results = [
      Object.assign(result('spam'), { availability: 900, is_spam: true }),
      Object.assign(result('honest'), { availability: 0 }),
    ];

    const stripped = forPersist(overflowing, 1);

    expect(stripped.results.map((r) => r.file.hash)).toEqual(['honest']);
  });
});

describe('buildPersistPayload', () => {
  it('round-trips through JSON', () => {
    const payload = buildPersistPayload([tab('a', 2), tab('b', 1)], 'b');
    const restored = parsePersistedSearch(JSON.stringify(payload));

    expect(restored.tabs.map((t) => t.id)).toEqual(['a', 'b']);
    expect(restored.activeId).toBe('b');
    expect(restored.tabs[0].results).toHaveLength(2);
  });

  const withRows = (tabs: SearchTab[]) => tabs.filter((t) => t.results.length > 0).map((t) => t.id);

  it('keeps every tab, the older ones without their rows', () => {
    const tabs = Array.from({ length: PERSIST_MAX_TABS + 3 }, (_, i) => tab(`t${i}`));
    const { tabs: kept } = buildPersistPayload(tabs, null);

    expect(kept.map((t) => t.id)).toEqual(tabs.map((t) => t.id));
    expect(withRows(kept)).toEqual(tabs.slice(3).map((t) => t.id));
    // Which is what says so on the page, and offers to search again.
    expect(kept[0].memoryShed).toBe(1);
    expect(kept[0].query).toBe('q-t0');
    expect(parsePersistedSearch(JSON.stringify({ tabs: kept, activeId: 't0' })).tabs).toHaveLength(tabs.length);
  });

  it('drops an older related tab, which could not be searched again', () => {
    const tabs = Array.from({ length: PERSIST_MAX_TABS + 2 }, (_, i) => tab(`t${i}`));
    tabs[0].related = { seedLabel: 's', queryLabel: '', kinds: [] };
    expect(buildPersistPayload(tabs, null).tabs.map((t) => t.id)).not.toContain('t0');
  });

  it('keeps no more tabs than the strip holds', () => {
    const tabs = Array.from({ length: PERSIST_MAX_LISTED_TABS + 5 }, (_, i) => tab(`t${i}`));
    expect(buildPersistPayload(tabs, null).tabs).toHaveLength(PERSIST_MAX_LISTED_TABS);
  });

  it('keeps earlier rows as what the search is left with', () => {
    const again = { ...tab('a', 2), earlier: 'shown' as const, waiting: [result('mine')] };
    const [saved] = buildPersistPayload([again], 'a').tabs;
    expect(saved.earlier).toBe('kept');
    expect(saved.waiting).toBeUndefined();
  });

  it('keeps the rows of the tab on screen wherever it sits in the strip', () => {
    const tabs = Array.from({ length: PERSIST_MAX_TABS + 3 }, (_, i) => tab(`t${i}`));
    const kept = withRows(buildPersistPayload(tabs, 't1').tabs);

    expect(kept).toHaveLength(PERSIST_MAX_TABS);
    expect(kept[0]).toBe('t1');
    expect(kept.at(-1)).toBe(`t${PERSIST_MAX_TABS + 2}`);
  });

  it('marks a tab saved while it was searching as cut short', () => {
    const [saved] = buildPersistPayload([tab('a', 3)], 'a').tabs;
    expect(saved.isSearching).toBe(false);
    expect(saved.interruption).toBeTruthy();

    const finished = { ...tab('b', 3), isSearching: false };
    expect(buildPersistPayload([finished], 'b').tabs[0].interruption).toBeUndefined();
  });

  it('honours a smaller row budget for a retry after a refused write', () => {
    const payload = buildPersistPayload([tab('a', 400)], 'a', 25);

    expect(payload.tabs[0].results).toHaveLength(25);
  });
});

describe('parsePersistedSearch', () => {
  it('restores nothing rather than throwing on unusable storage', () => {
    // Hand-edited or stale-schema storage must not stop the store hydrating.
    for (const raw of [null, '', 'not json', '{', '[]', 'null', '"a string"', '42']) {
      expect(parsePersistedSearch(raw)).toEqual({ tabs: [], activeId: null });
    }
  });

  it('drops entries that do not look like tabs, keeping the ones that do', () => {
    const raw = JSON.stringify({
      tabs: [
        { id: 'good', query: 'q', results: [], isSearching: false, progress: null },
        { id: 'no-query', results: [] },
        { query: 'no-id', results: [] },
        { id: 'no-results', query: 'q' },
        null,
        'nonsense',
      ],
      activeId: 'good',
    });

    const restored = parsePersistedSearch(raw);

    expect(restored.tabs.map((t) => t.id)).toEqual(['good']);
    expect(restored.activeId).toBe('good');
  });

  it('falls back to the first tab when the stored active id is gone', () => {
    const raw = JSON.stringify({
      tabs: [{ id: 'a', query: 'q', results: [] }],
      activeId: 'closed-tab',
    });

    expect(parsePersistedSearch(raw).activeId).toBe('a');
  });

  it('reports no active tab when nothing was restored', () => {
    const raw = JSON.stringify({ tabs: [], activeId: 'a' });

    expect(parsePersistedSearch(raw)).toEqual({ tabs: [], activeId: null });
  });

  it('settles a tab that was stored mid-search', () => {
    // Belt and braces: the writer already settles these, but storage written by
    // an older build could carry a live-looking tab.
    const raw = JSON.stringify({
      tabs: [
        {
          id: 'a',
          query: 'q',
          results: [],
          isSearching: true,
          progress: { nodes_contacted: 1, results_so_far: 2, phase: 'searching' },
        },
      ],
      activeId: 'a',
    });

    const restored = parsePersistedSearch(raw);

    expect(restored.tabs[0].isSearching).toBe(false);
    expect(restored.tabs[0].progress).toBeNull();
  });
});
