import { describe, expect, it } from 'vitest';
import { planIdleTrim, rememberShed, shedWeakestRows } from './searchOverflow';
import type { SearchResult } from '$lib/types';

/**
 * Overflow eviction used to sort the whole tab by `availability`, which is a
 * swarm estimate on an eD2K or KAD row and a count of confirmed publishers on an
 * Ember one. The two are not the same measurement and Ember's is always the
 * smaller, so every Ember row sorted below every ordinary one and a tab that
 * overflowed lost them all — the only rows no other network could have found.
 */
function row(hash: string, availability: number, origin: string, isSpam = false): SearchResult {
  return {
    file: {
      id: hash,
      name: `${hash}.bin`,
      path: '',
      size: 1024,
      hash,
      aich_hash: '',
      ember_file_hash: '',
      extension: 'bin',
      modified_at: 0,
      priority: 'normal',
      requests: 0,
      accepted: 0,
      bytes_transferred: 0,
      alltime_requests: 0,
      alltime_accepted: 0,
      alltime_transferred: 0,
      complete_sources: 0,
      folder: '',
      shared: false,
      friends_only: false,
      shared_kad: false,
      shared_ed2k: false,
      shared_ember: false,
    },
    peer_id: '',
    peer_name: '',
    availability,
    file_type: 'Pro',
    source_addresses: [],
    spam_rating: isSpam ? 80 : 0,
    is_spam: isSpam,
    clean_name: '',
    result_origin: origin,
  } as unknown as SearchResult;
}

describe('shedWeakestRows', () => {
  it('keeps the Ember rows a single numeric sort would have dropped first', () => {
    // Every KAD row claims a bigger swarm than any Ember row has publishers,
    // which is the ordinary case rather than a contrived one.
    const rows = [
      ...Array.from({ length: 40 }, (_, i) => row(`kad${i}`, 50 + i, 'KAD')),
      ...Array.from({ length: 5 }, (_, i) => row(`ember${i}`, 1 + i, 'Ember')),
    ];

    shedWeakestRows(rows, 20);

    expect(rows).toHaveLength(20);
    expect(rows.filter((r) => r.result_origin === 'Ember')).toHaveLength(5);
  });

  it('still sheds the weakest of each class', () => {
    const rows = [
      row('kad-strong', 90, 'KAD'),
      row('kad-weak', 1, 'KAD'),
      row('ember-strong', 4, 'Ember'),
      row('ember-weak', 1, 'Ember'),
    ];

    shedWeakestRows(rows, 2);

    expect(rows.map((r) => r.file.hash).sort()).toEqual(['ember-strong', 'kad-strong']);
  });

  it('leaves a tab that fits completely alone', () => {
    const rows = [row('a', 1, 'KAD'), row('b', 2, 'Ember')];
    shedWeakestRows(rows, 10);
    expect(rows.map((r) => r.file.hash)).toEqual(['a', 'b']);
  });

  it('sheds spam before any unflagged row, whatever the spam claims', () => {
    // The inflated count is the polluter's own claim, and "Hide spam" means
    // the rows it would have evicted are the only ones on screen.
    const rows = [
      row('spam-loud', 900, 'KAD', true),
      row('spam-louder', 800, 'KAD', true),
      row('honest-quiet', 1, 'KAD'),
      row('honest-silent', 0, 'KAD'),
    ];

    shedWeakestRows(rows, 2);

    expect(rows.map((r) => r.file.hash).sort()).toEqual(['honest-quiet', 'honest-silent']);
  });

  it('still ranks spam against spam by availability once only spam is left', () => {
    const rows = [
      row('spam-weak', 2, 'KAD', true),
      row('spam-strong', 40, 'KAD', true),
      row('honest', 5, 'KAD'),
    ];

    shedWeakestRows(rows, 2);

    expect(rows.map((r) => r.file.hash)).toEqual(['honest', 'spam-strong']);
  });

  it('sheds a flagged row near the top of its class before a clean row lower in another', () => {
    // Ranked only by position within each class, the Ember spam row sat at
    // position 5 and beat every clean KAD row from position 6 down.
    const rows = [
      ...Array.from({ length: 5 }, (_, i) => row(`ember${i}`, 10 - i, 'Ember')),
      row('ember-spam', 1, 'Ember', true),
      ...Array.from({ length: 12 }, (_, i) => row(`kad${i}`, 100 - i, 'KAD')),
    ];

    shedWeakestRows(rows, 17);

    expect(rows).toHaveLength(17);
    expect(rows.some((r) => r.is_spam)).toBe(false);
  });

  it('interleaves flagged rows across classes once only spam is left to keep', () => {
    const rows = [
      row('honest', 5, 'KAD'),
      ...Array.from({ length: 3 }, (_, i) => row(`kad-spam${i}`, 50 - i, 'KAD', true)),
      ...Array.from({ length: 3 }, (_, i) => row(`ember-spam${i}`, 3 - i, 'Ember', true)),
    ];

    shedWeakestRows(rows, 3);

    expect(rows.map((r) => r.file.hash)).toEqual(['honest', 'kad-spam0', 'ember-spam0']);
  });

  it('treats a mixed origin as Ember, since the publisher count is in the number', () => {
    const rows = [
      ...Array.from({ length: 10 }, (_, i) => row(`kad${i}`, 30 + i, 'KAD')),
      row('mixed', 2, 'Ember · KAD'),
    ];

    shedWeakestRows(rows, 5);

    expect(rows.some((r) => r.file.hash === 'mixed')).toBe(true);
  });

  it('keeps a file of the Library, which has no sources to speak for it', () => {
    const rows = [
      ...Array.from({ length: 10 }, (_, i) => row(`kad${i}`, 30 + i, 'KAD')),
      row('mine', 0, 'Local'),
    ];

    shedWeakestRows(rows, 3);

    expect(rows.map((r) => r.file.hash)).toContain('mine');
  });

  it('leaves room for the networks however many files the Library has', () => {
    const rows = [
      ...Array.from({ length: 50 }, (_, i) => row(`mine${i}`, 0, 'Local')),
      ...Array.from({ length: 50 }, (_, i) => row(`kad${i}`, 30 + i, 'KAD')),
    ];

    shedWeakestRows(rows, 20);

    expect(rows.filter((r) => r.result_origin === 'KAD')).toHaveLength(10);
  });
});

describe('rememberShed', () => {
  const kept = (...keys: string[]) => new Map(keys.map((key, i) => [key, i]));

  it('counts the keys an overflow dropped', () => {
    const shed = new Set<string>();
    expect(rememberShed(shed, ['a', 'b', 'c', 'd'], kept('a', 'c'))).toBe(2);
    expect([...shed]).toEqual(['b', 'd']);
  });

  it('counts a row dropped again only once', () => {
    // A broad search hears of the same file from server after server, so a
    // dropped row arriving again and losing again is the ordinary case.
    const shed = new Set(['b']);
    expect(rememberShed(shed, ['a', 'b', 'c'], kept('a'))).toBe(1);
    expect(shed.size).toBe(2);
  });

  it('forgets the oldest past its bound', () => {
    const shed = new Set(['old1', 'old2']);
    expect(rememberShed(shed, ['new1', 'new2'], kept(), 3)).toBe(2);
    expect([...shed]).toEqual(['old2', 'new1', 'new2']);
  });
});

describe('planIdleTrim', () => {
  const idle = (rows: number) => ({ rows, idle: true });
  const busy = (rows: number) => ({ rows, idle: false });

  it('keeps every row while the tabs together are under the cap', () => {
    // Leaving a finished tab used to cut it to a few thousand rows on the
    // spot, so coming back to it showed less than the search had found.
    expect(planIdleTrim([idle(15_000), busy(15_000)], 30_000, 3_000)).toBeNull();
  });

  it('takes rows from the oldest idle tab first, and only as many as the cap needs', () => {
    expect(planIdleTrim([idle(10_000), idle(10_000), busy(10_000)], 25_000, 3_000))
      .toEqual([5_000, 10_000, 10_000]);
  });

  it('moves on to the next idle tab once one is at its floor', () => {
    expect(planIdleTrim([idle(5_000), idle(10_000), busy(10_000)], 18_000, 3_000))
      .toEqual([3_000, 5_000, 10_000]);
  });

  it('never trims the tab on screen or one still searching', () => {
    expect(planIdleTrim([busy(15_000), busy(15_000)], 10_000, 3_000)).toBeNull();
  });

  it('leaves a tab already under the floor alone', () => {
    expect(planIdleTrim([idle(1_000), idle(9_000)], 8_000, 3_000)).toEqual([1_000, 7_000]);
  });
});
