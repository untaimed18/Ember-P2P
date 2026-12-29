/**
 * What a search tab drops when it overflows.
 *
 * Its own module rather than a private helper in `stores/search.ts` for the
 * reason `searchQuery.ts` gives: the store imports `$app/environment`, so a test
 * process cannot load it, and a rule with no test drifts. This one is pure.
 */
import type { SearchResult } from '$lib/types';

/**
 * Trim an overflowing tab down to `keep` rows, shedding the weakest.
 *
 * "Weakest" is `availability` — the merged source count, so the rows dropped are
 * the ones no peer claims to have and a user can least act on — except that a
 * row flagged as spam ranks below every unflagged one whatever it claims.
 * Availability on a spam row is the one number a polluter controls and the one
 * it inflates, so ranking on it alone let fake hits evict the honest rows
 * underneath them, and the tab shed rows the user could see to keep rows
 * "Hide spam" hides. eMule discounts the same number for the same reason:
 * `CSearchList::AddResultCount` credits a spam result with at most 5 sources
 * however many it claims. But it is ranked
 * *within each origin class* rather than across the whole list, because an Ember
 * publisher count and an eD2K swarm estimate are not the same measurement. A
 * single numeric sort put every Ember row below every ordinary one: Ember counts
 * the distinct signed publishers of a record, which is a handful, while a KAD or
 * server row carries a swarm figure in the tens or hundreds. Overflow therefore
 * discarded the Ember rows first and completely — the rows least like the rest of
 * the list, and on a young overlay the only ones no other network could have
 * found.
 *
 * Ranking by position within a class sheds the weakest of each instead. Ember is
 * a small minority of any result set big enough to overflow, so in practice it
 * survives whole and the cost is a few of the ordinary rows it displaces.
 *
 * The spam flag still outranks position across classes. Positions are counted
 * separately for flagged and unflagged rows, and the flag is compared first, so
 * a flagged Ember row near the top of its class cannot sort ahead of a clean
 * KAD row further down its own.
 *
 * The files of this Library are a class too: they carry no source count, so
 * they were the first to go, and with them what says a file is already here.
 *
 * Mutates `results` in place, because the caller has just built it.
 */
export function shedWeakestRows(results: SearchResult[], keep: number): void {
  if (results.length <= keep) return;
  // Strongest first: unflagged ahead of flagged, then by claimed sources.
  // Availability still orders the flagged rows among themselves, so if a tab
  // is so polluted that only spam is left to keep, the least implausible of it
  // survives.
  const flagged = (r: SearchResult) => (r.is_spam ? 1 : 0);
  const strongerFirst = (a: SearchResult, b: SearchResult) =>
    flagged(a) - flagged(b) || (b.availability || 0) - (a.availability || 0);
  const classOf = (r: SearchResult) =>
    ['Local', 'Ember'].find((origin) => (r.result_origin || '').includes(origin)) ?? 'other';
  // Indices rather than sorting the objects twice. `sort` is stable, so equal
  // strength keeps the earlier-seen hit inside each class.
  const rank = new Map<number, number>();
  for (const wantClass of ['Local', 'Ember', 'other']) {
    for (const wantFlagged of [0, 1]) {
      const members: number[] = [];
      for (let i = 0; i < results.length; i++) {
        if (classOf(results[i]) === wantClass && flagged(results[i]) === wantFlagged) members.push(i);
      }
      members.sort((a, b) => strongerFirst(results[a], results[b]));
      members.forEach((idx, position) => rank.set(idx, position));
    }
  }
  const ordered = results
    .map((row, i) => ({ row, rank: rank.get(i) ?? 0 }))
    .sort((a, b) => flagged(a.row) - flagged(b.row) || a.rank - b.rank || strongerFirst(a.row, b.row));
  for (let i = 0; i < keep; i++) results[i] = ordered[i].row;
  results.length = keep;
}

/**
 * How many rows each tab keeps once the open tabs together hold more than
 * `cap`, or `null` when they do not and nothing has to go.
 *
 * Only `idle` tabs give rows up, oldest (first) first, each down to no fewer
 * than `floor`, and only as many as it takes to get back under `cap` — so a
 * tab is trimmed for the memory the whole set is using, never just for having
 * been left. Entries for tabs that keep everything are their own row count.
 */
export function planIdleTrim(
  tabs: readonly { rows: number; idle: boolean }[],
  cap: number,
  floor: number,
): number[] | null {
  let excess = tabs.reduce((n, t) => n + t.rows, 0) - cap;
  if (excess <= 0) return null;
  const keep = tabs.map((t) => t.rows);
  let trimmed = false;
  for (let i = 0; i < tabs.length && excess > 0; i++) {
    if (!tabs[i].idle) continue;
    const cut = Math.min(tabs[i].rows - floor, excess);
    if (cut <= 0) continue;
    keep[i] -= cut;
    excess -= cut;
    trimmed = true;
  }
  return trimmed ? keep : null;
}

/** Dropped rows a tab remembers, so that one which comes back and is dropped
 *  again counts once. Past this the oldest are forgotten, and may count twice. */
export const MAX_REMEMBERED_SHED = 15_000;

/**
 * Remember the rows an overflow just dropped: the keys `before` held that
 * `after` does not. Returns how many of them `shed` did not hold already,
 * which is what the tab's count of dropped rows grows by.
 */
export function rememberShed(
  shed: Set<string>,
  before: Iterable<string>,
  after: ReadonlyMap<string, unknown>,
  limit = MAX_REMEMBERED_SHED,
): number {
  let added = 0;
  for (const key of before) {
    if (after.has(key) || shed.has(key)) continue;
    shed.add(key);
    added += 1;
  }
  for (const key of shed) {
    if (shed.size <= limit) break;
    shed.delete(key);
  }
  return added;
}
