import { get, writable, type Unsubscriber } from 'svelte/store';
import { listen } from '@tauri-apps/api/event';
import type { SearchResult } from '$lib/types';
import type { UnlistenFn } from '@tauri-apps/api/event';
import type { SearchMethod, SearchFilters, RelationKind } from '$lib/api/search';
import { cancelSearch, rescoreSearchResults } from '$lib/api/search';
import { planIdleTrim, rememberShed, shedWeakestRows } from '$lib/searchOverflow';
import { SEARCH_NOTICES } from '$lib/searchNotices';
import {
  PERSIST_RETRY_LIMITS,
  SEARCH_STORAGE_KEY,
  buildPersistPayload,
  parsePersistedSearch,
  trimPersistPayload,
  type PersistedSearch,
} from '$lib/searchPersistence';
import { appSettings } from './settings';
import { isChatWindow } from '$lib/windowRole';
import * as m from '$lib/paraglide/messages';
import { dev } from '$app/environment';

/** Marks a tab as the result of "find related files" rather than a typed
 *  query, so it can be labelled by the file it came from instead of by the
 *  derived keywords — which are an implementation detail the user never typed
 *  and would not recognise. */
export type RelatedSearchInfo = {
  /** Filename(s) the search was started from. */
  seedLabel: string;
  /** The most specific probe's query, which is what the tab is labelled with.
   *  Empty when the seed yielded no keywords at all and the co-share request is
   *  carrying the search on its own. */
  queryLabel: string;
  /** Signals in use, for explaining the tab. */
  kinds: RelationKind[];
};

export type SearchTab = {
  id: string;
  requestId: number;
  query: string;
  method: SearchMethod;
  fileType?: string;
  filters?: SearchFilters;
  /** Present only for a related search; see [`RelatedSearchInfo`]. */
  related?: RelatedSearchInfo;
  results: SearchResult[];
  /** Persistent `resultKey` -> index-into-`results` map. Kept on the tab so a
   *  streaming flush only touches the incoming batch instead of rebuilding an
   *  index over everything accumulated so far. Treated as a cache: any code
   *  that replaces `results` without maintaining it (e.g. Clear Results) is
   *  detected by the length check in `mergeIntoTab` and the map is rebuilt. */
  resultIndex?: Map<string, number>;
  isSearching: boolean;
  /** The finished search can be continued with Search More: it stopped on
   *  its own limits with eD2K servers left to ask, or with the connected
   *  server holding more pages. Only ever true on the latest search. */
  canSearchMore?: boolean;
  progress: { nodes_contacted: number; results_so_far: number; phase: string } | null;
  error: string | null;
  /** Results dropped because the tab reached its cap, least available first.
   *  Shown, so a broad search does not look as if it lost hits for no reason. */
  shed?: number;
  /** Keys of the dropped results, while the search can still send them
   *  again: one that comes back is shown and no longer dropped, and one
   *  dropped twice is counted once. Bounded by `MAX_REMEMBERED_SHED`. */
  shedKeys?: Set<string>;
  /** Results dropped to save memory rather than because the search overflowed
   *  the tab: while the open tabs together held too many rows (see
   *  `MAX_TOTAL_RESULTS`), or because a reload stored fewer than the tab had.
   *  Counted apart from `shed` because it calls for a different explanation —
   *  nothing about the query was too broad. */
  memoryShed?: number;
  /** Networks this search could not ask or that never answered, as the
   *  codes in `SEARCH_NOTICES`. */
  notices?: string[];
  /** Why the search ended before every network finished, when it had rows to
   *  show anyway (a timeout, a failure): `error` is only for a tab left with
   *  nothing. */
  interruption?: string;
  /** The rows are those of the search this one ran again. `shown` while new
   *  ones may still replace them, `kept` once it ended without any from the
   *  networks. */
  earlier?: 'shown' | 'kept';
  /** Library rows of the new search, waiting for that: the Library answers at
   *  once, and two rows of it are no replacement for a list. */
  waiting?: SearchResult[];
  /** When the search was started, as `Date.now()`. Absent on tabs restored
   *  from storage, which are old by definition. */
  startedAt?: number;
};

function withNotice(tab: SearchTab, notice: string): SearchTab {
  if (!SEARCH_NOTICES.has(notice) || tab.notices?.includes(notice)) return tab;
  return { ...tab, notices: [...(tab.notices ?? []), notice] };
}

/**
 * Restore the tabs a reload would otherwise have thrown away. The rules live in
 * `searchPersistence.ts`; what is left here is the storage itself.
 *
 * Written at `pagehide` rather than on every change: results arrive in batches
 * and a tab can hold thousands of rows, so serialising on each update would
 * cost far more than the one write that actually matters.
 */
/** The search page's preferences in `localStorage`. */
export const SEARCH_PREFS_KEY = 'search-prefs-v1';

/**
 * What the search page was showing when it was left, so coming back to it
 * finds it as it was. Lives as long as the window, as the tabs do; the page
 * reads it when it opens and writes it when it closes.
 */
export const searchPageView: {
  /** The tab the rest belongs to. */
  tabId: string | null;
  /** The search box, which may hold a query not run yet. */
  barQuery: string | null;
  filterText: string | null;
  checked: string[];
  /** Each tab's scroll position, by tab id. */
  scrollByTab: Map<string, number>;
} = { tabId: null, barQuery: null, filterText: null, checked: [], scrollByTab: new Map() };

/**
 * Whether anything has changed since the last write that landed.
 *
 * `visibilitychange`→hidden fires on every app switch, and building the payload
 * is not cheap — the row shed behind `forPersist` is several O(n log n) passes
 * over up to `PERSIST_MAX_TABS` tabs of up to `MAX_TAB_RESULTS` rows, all of it
 * synchronous on the thread that draws the window. Alt-tabbing away from a page
 * whose results have not moved since the last write now costs nothing.
 *
 * Every write to what gets persisted goes through `searchTabs` or
 * `activeSearchTabId`, so subscribing to both covers the whole surface. Cleared
 * only once `setItem` has actually succeeded: a write refused at every limit in
 * `PERSIST_RETRY_LIMITS` has to stay pending, or the quota that refused it would
 * cost the user the rest of the session's results as well.
 */
let persistDirty = true;
/** The same, for the copy kept across a restart. Apart because the two are
 *  written under different conditions: that one only while search history is
 *  on, and never before the settings are known. */
let restartCopyDirty = true;

/** How long the tabs must stay unchanged before they are written: results
 *  stream in bursts, and a tab can hold thousands of rows. */
const PERSIST_SETTLE_MS = 3000;

/** The same tabs in `localStorage`, so they are there after Ember restarts.
 *  Kept only while "Save search history" is on: with it off, a search ends
 *  with the window, as it always did. */
const SEARCH_RESTART_KEY = 'ember.searchTabs.saved.v1';

/** Rows per tab in that copy. Smaller than a reload's: `localStorage` is
 *  shared with every preference, and a copy that filled it would leave their
 *  writes failing. */
const RESTART_COPY_LIMITS = [100, 25];

/** The chat pop-out runs this module too, with no search page of its own.
 *  It shares `localStorage` with the main window, so it must neither read nor
 *  write the copy kept across a restart. */
const keepsRestartCopy = typeof window !== 'undefined' && !isChatWindow();

/** Whether searches may outlive the window. Unknown until the settings load,
 *  which leaves the stored copy alone either way. */
function keepSearchesAcrossRestart(): boolean | null {
  if (!keepsRestartCopy) return false;
  const settings = get(appSettings);
  return settings ? settings.save_search_history !== false : null;
}

function persistSearch() {
  if (typeof sessionStorage === 'undefined') return;
  const tabs = get(searchTabs);
  const activeId = get(activeSearchTabId);
  if (persistDirty) {
    if (tabs.length === 0) {
      try {
        sessionStorage.removeItem(SEARCH_STORAGE_KEY);
        persistDirty = false;
      } catch {
        /* nothing to lose */
      }
    } else if (writeSearchPayload(sessionStorage, SEARCH_STORAGE_KEY, tabs, activeId, PERSIST_RETRY_LIMITS)) {
      persistDirty = false;
    }
  }
  if (!restartCopyDirty || !keepsRestartCopy) return;
  const keep = keepSearchesAcrossRestart();
  if (keep === null) return;
  if (!keep || tabs.length === 0) {
    forgetSearchesAcrossRestart();
    restartCopyDirty = false;
  } else if (writeSearchPayload(localStorage, SEARCH_RESTART_KEY, tabs, activeId, RESTART_COPY_LIMITS)) {
    restartCopyDirty = false;
  }
}

/** Write the tabs to `storage`, smaller and smaller until it fits. */
function writeSearchPayload(
  storage: Storage,
  key: string,
  tabs: SearchTab[],
  activeId: string | null,
  limits: readonly number[],
): boolean {
  // Built once at the largest limit and then trimmed down, rather than rebuilt
  // from the live tabs per limit — see `trimPersistPayload`.
  let payload: PersistedSearch | null = null;
  for (const limit of limits) {
    payload = payload === null
      ? buildPersistPayload(tabs, activeId, limit)
      : trimPersistPayload(payload, limit);
    try {
      storage.setItem(key, JSON.stringify(payload));
      return true;
    } catch {
      // Quota, or a value that would not serialise. Try a smaller payload.
    }
  }
  return false;
}

function forgetSearchesAcrossRestart() {
  try {
    localStorage.removeItem(SEARCH_RESTART_KEY);
  } catch {
    /* nothing stored */
  }
}

/** Read the persisted blob, or `null` if it cannot be read at all, and
 *  whether it is the copy kept across a restart.
 *
 *  `persistSearch` already wraps its writes, but this read was guarded only
 *  against `sessionStorage` being undefined. A webview with storage disabled by
 *  policy throws `SecurityError` from the property access itself, and because
 *  this runs at module scope that throw takes the store — and the whole search
 *  page — down with it. */
function readPersistedSearch(): { raw: string | null; fromRestartCopy: boolean } {
  try {
    if (typeof sessionStorage === 'undefined') return { raw: null, fromRestartCopy: false };
    // This window's copy first: after a reload it is the newer. A fresh
    // window has none, and takes what the last one kept across the restart.
    const session = sessionStorage.getItem(SEARCH_STORAGE_KEY);
    if (session !== null || !keepsRestartCopy) return { raw: session, fromRestartCopy: false };
    return { raw: localStorage.getItem(SEARCH_RESTART_KEY), fromRestartCopy: true };
  } catch {
    return { raw: null, fromRestartCopy: false };
  }
}

const persistedRead = readPersistedSearch();
const persistedSearch = parsePersistedSearch(persistedRead.raw);
/** The tabs on screen are the ones the last window kept across a restart, and
 *  nothing has happened to them since: an update restart's own snapshot of the
 *  window it ended, taken at the last moment, is newer than they are. */
let tabsAreRestartCopy = persistedRead.fromRestartCopy && persistedSearch.tabs.length > 0;

export const searchTabs = writable<SearchTab[]>(persistedSearch.tabs);
export const activeSearchTabId = writable<string | null>(persistedSearch.activeId);

/**
 * The tabs to carry across an update restart, in the same shape a reload keeps.
 *
 * Needed because session storage does not survive the process ending, which is
 * exactly what an update does. `null` when there is nothing worth carrying.
 */
export function searchResumeSnapshot(): string | null {
  const tabs = get(searchTabs);
  if (tabs.length === 0) return null;
  try {
    return JSON.stringify(buildPersistPayload(tabs, get(activeSearchTabId)));
  } catch {
    return null;
  }
}

/**
 * Put back the tabs an update restart carried over, through the same validation
 * a reload's restore uses. Tabs searched in this window win: they are newer.
 * Tabs only restored from the copy kept across a restart do not.
 */
export function restoreSearchFromResume(raw: string): void {
  if (get(searchTabs).length > 0 && !tabsAreRestartCopy) return;
  const restored = parsePersistedSearch(raw);
  if (restored.tabs.length === 0) return;
  searchTabs.set(restored.tabs);
  activeSearchTabId.set(restored.activeId);
}

let settleTimer: ReturnType<typeof setTimeout> | null = null;

if (typeof window !== 'undefined') {
  // `pagehide` covers the reload and the window going away; the hidden branch
  // of `visibilitychange` is the backstop for paths that do not fire it.
  window.addEventListener('pagehide', persistSearch);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') persistSearch();
  });
  // See `persistDirty`. Both fire once on subscribe, which leaves the first
  // persist after a restore to write the restored payload straight back — one
  // wasted write, and the safe direction to be wrong in.
  // Quitting from the tray can end the window without either event, so the
  // tabs are also written once they have been still for a few seconds.
  let subscribed = false;
  const markDirty = () => {
    persistDirty = true;
    restartCopyDirty = true;
    // The subscriptions' first calls are the restore itself, not a change.
    if (subscribed) tabsAreRestartCopy = false;
    if (settleTimer !== null) clearTimeout(settleTimer);
    settleTimer = setTimeout(() => {
      settleTimer = null;
      if (keepSearchesAcrossRestart()) persistSearch();
    }, PERSIST_SETTLE_MS);
  };
  searchTabs.subscribe(markDirty);
  activeSearchTabId.subscribe(markDirty);
  subscribed = true;
  // Turning search history off takes the kept searches with it, at once; on
  // again, the tabs open now are kept from then on.
  let historyWasOn: boolean | null = null;
  appSettings.subscribe((settings) => {
    if (!settings || !keepsRestartCopy) return;
    const on = settings.save_search_history !== false;
    if (!on) {
      forgetSearchesAcrossRestart();
      // On the switch only: this fires for every settings change, and the
      // text filter carried between visits in this window is not history.
      if (historyWasOn !== false) forgetSearchFilterText();
    } else if (historyWasOn === false) {
      markDirty();
    }
    historyWasOn = on;
  });
}

/** Close every search and forget what was looked for, wherever it is kept. The
 *  open tabs too: they would be written again as the page goes. */
export function forgetSearches(): void {
  searchTabs.set([]);
  activeSearchTabId.set(null);
  forgetSearchesAcrossRestart();
  forgetSearchFilterText();
}

/** Take the text filter out of the saved search preferences and out of what
 *  the page will be shown with next: it is what was being looked for, kept
 *  only while search history is. Here rather than on the page, which is not
 *  open while the setting is changed. */
function forgetSearchFilterText() {
  searchPageView.filterText = null;
  searchPageView.barQuery = null;
  try {
    localStorage.removeItem('search-recent-queries-v1');
  } catch {
    /* ignore */
  }
  try {
    const libRaw = localStorage.getItem('library-filters-v1');
    if (libRaw) {
      const libPrefs = JSON.parse(libRaw);
      if (libPrefs && typeof libPrefs === 'object' && libPrefs.searchQuery) {
        libPrefs.searchQuery = '';
        localStorage.setItem('library-filters-v1', JSON.stringify(libPrefs));
      }
    }
  } catch {
    /* ignore */
  }
  try {
    const raw = localStorage.getItem(SEARCH_PREFS_KEY);
    if (!raw) return;
    const prefs = JSON.parse(raw);
    if (!prefs || typeof prefs !== 'object' || !prefs.filterText) return;
    prefs.filterText = '';
    localStorage.setItem(SEARCH_PREFS_KEY, JSON.stringify(prefs));
  } catch {
    /* nothing readable to clear */
  }
}

/** Bumped when learned spam data is wiped so the search page can drop
 *  tooltip caches that would otherwise outlive empty `spam_reasons`. */
export const spamFilterEpoch = writable(0);

/**
 * Bumped whenever a row is rewritten in place by something other than the
 * result stream — a spam mark, its undo, or a re-score.
 *
 * The search page reads a throttled snapshot of the active tab's results so a
 * streaming search cannot drive its whole-list passes at flush rate. That
 * throttle keys off the row *count*, which a spam mark does not change, so
 * hiding the row the user just marked could sit behind up to a full throttle
 * interval. These edits are user-initiated and arrive one at a time, so they
 * are exactly the case the throttle is not for: the page syncs immediately
 * when this changes.
 */
export const searchRowPatchEpoch = writable(0);

let initialized = false;
let unlisteners: UnlistenFn[] = [];
let unsubSettings: Unsubscriber | null = null;
let lastSpamSettingsKey: string | null = null;
// Seeded from the clock rather than 0: the backend outlives a webview reload,
// and a leg still running for the last page's request — an Ember walk emits
// its closing batch up to a minute on — would otherwise name an id this page
// is about to hand out again, and stream into that search. Searches are far
// rarer than milliseconds, so the ids keep rising across reloads, and stay
// well inside `Number.MAX_SAFE_INTEGER` and the backend's u64.
let searchNonce = Date.now();
// Bumped by `cleanupSearchStore`; see the matching comment in
// `stores/network.ts` for why `initSearchStore` needs to re-check this
// after its async listener registration before adopting the results.
let storeEpoch = 0;

export function newSearchNonce(): number {
  searchNonce += 1;
  return searchNonce;
}

function newTabId(): string {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) {
    return crypto.randomUUID();
  }
  return `t-${Date.now()}-${Math.random().toString(36).slice(2, 11)}`;
}

/*
 * `resultKey`, `combineOrigin`, `pickEmberDigest`, `MAX_PLAUSIBLE_SOURCES`,
 * `MAX_SOURCE_ADDRS` and the first-non-empty fields inside `mergeResult` below all
 * re-implement rules the backend already has in `src-tauri/src/search/merge.rs`
 * (this store merges the streamed batches a second time, per tab).
 * `scripts/fixtures/merge-contract.json` is the shared source of truth for the
 * parts that must agree, and both sides are tested against it —
 * `scripts/merge-contract.test.mjs` here, `merge_contract_fixture` there — so a
 * divergence fails a test instead of shipping.
 *
 * That Node test cannot import this module (Svelte-app TypeScript, no bundler on
 * that path), so it lifts the three pure function bodies out of the source text
 * and runs them: keep them pure and closed over nothing, and keep their signatures
 * on one line. What it cannot lift — the inline field rules in `mergeResult` — it
 * asserts the *shape* of instead, so those expressions have to stay recognisable. The divergences from Rust *are* deliberate where commented
 * (availability, filename, address cap) and are deliberately not in the fixture.
 */
function resultKey(result: SearchResult): string {
  if (result.file.hash) return result.size_variant ? `${result.file.hash}:${result.file.size}` : result.file.hash;
  if (result.file.id?.startsWith('pending:')) return `nohash-id:${result.file.id}`;
  if (result.file.path) return `nohash-path:${result.file.path}`;
  return `nohash:${result.file.name}:${result.file.size}`;
}

function combineOrigin(a: string, b: string): string {
  if (!b || a === b) return a || b;
  if (!a) return b;
  const parts = [...a.split(' · '), ...b.split(' · ')]
    .map((s) => s.trim())
    .filter(Boolean);
  return [...new Set(parts)].sort().join(' · ');
}

/**
 * Which Ember content digest a merged row keeps.
 *
 * Deliberately not "first non-empty wins", which is what this used to be. An
 * Ember keyword batch carries the plurality digest of the publishers in that
 * batch, and the closing batch is rebuilt from every record the walk gathered —
 * so the corrected value always arrives after the slice-local one it is meant to
 * replace, and keeping the first pinned a row to a digest a minority of
 * publishers claimed. That is what `startDownload` hands over as the digest to
 * enforce at completion, and enforcing a wrong one fails verification on every
 * retry.
 *
 * A `Local` digest still wins: it was computed from the bytes on this disk
 * (known.met), so no network claim replaces it.
 *
 * Mirrors `pick_ember_digest` in `src-tauri/src/search/merge.rs`; pinned for both
 * sides by `scripts/fixtures/merge-contract.json`. Keep it closed over nothing —
 * `scripts/merge-contract.test.mjs` lifts this body out and runs it.
 */
function pickEmberDigest(existingDigest: string, existingOrigin: string, incomingDigest: string): string {
  if (!incomingDigest) return existingDigest;
  if (!existingDigest) return incomingDigest;
  return existingOrigin.includes('Local') ? existingDigest : incomingDigest;
}

/**
 * Whether a merge adopts the incoming row's spam explanation or keeps the one
 * it holds.
 *
 * `spam_rating` is merged with max and `is_spam` with OR, so the two lists have
 * to follow the verdict that survived — otherwise a row shows a high score above
 * a signal list that only justifies a low one, which is exactly what a user
 * reads to decide whether to trust a file. The merged verdict is the OR, so the
 * explanation must come from a side that actually flagged the row; only once the
 * two agree on the verdict does the score decide. Asking merely "does incoming
 * newly flag, or outscore?" left a flagged 50 meeting an unflagged 60 keeping
 * `is_spam` while adopting the unflagged pass's reasons, and made the result
 * depend on which batch happened to arrive first.
 *
 * Mirrors `takes_incoming_spam_signals` in `src-tauri/src/search/merge.rs`;
 * pinned for both sides by `scripts/fixtures/merge-contract.json`. Keep it
 * closed over nothing — `scripts/merge-contract.test.mjs` lifts this body out
 * and runs it.
 */
function takesIncomingSpamSignals(existingIsSpam: boolean, existingRating: number, incomingIsSpam: boolean, incomingRating: number): boolean {
  if (incomingIsSpam !== existingIsSpam) return incomingIsSpam;
  return incomingRating > existingRating;
}

/** Per-hash user spam overrides. Honored by mergeResult so stream merges
 * cannot undo an explicit Mark spam / Mark not spam. Cleared on store cleanup,
 * and bounded by `SPAM_OVERRIDE_MAX` in between. */
const spamUserOverrides = new Map<string, { isSpam: boolean; spamRating: number; reasons?: string[] }>();
type SpamOverride = NonNullable<ReturnType<typeof spamUserOverrides.get>>;

/**
 * Ceiling on the override table, the same bound and the same treatment
 * `SPAM_CACHE_MAX` gives the search page's tooltip cache — and for the same
 * reason, that nothing else prunes it. This was emptied only by
 * `notifySpamFilterReset` and store teardown, so a long session spent marking
 * spam grew it for as long as the window stayed open.
 *
 * Set far above any plausible number of marks in flight at once, which is what
 * makes eviction safe here: `handleMarkSpam` reverts a failed IPC through the
 * entry this holds, so dropping one a request is still waiting on would lose the
 * revert. Reaching that would take 500 marks issued before the first came back.
 */
const SPAM_OVERRIDE_MAX = 500;

function setSpamOverride(hash: string, override: SpamOverride): void {
  // Deleted before it is set, so a re-mark moves the hash to the back of the
  // insertion order the eviction below reads: what gets dropped is then the mark
  // the user touched longest ago rather than whichever they happened to make
  // first, and never the one just written.
  spamUserOverrides.delete(hash);
  spamUserOverrides.set(hash, override);
  while (spamUserOverrides.size > SPAM_OVERRIDE_MAX) {
    const oldest = spamUserOverrides.keys().next().value;
    if (oldest === undefined) break;
    spamUserOverrides.delete(oldest);
  }
}

/** Ranking ceiling for peer-reported counts, matching MAX_PLAUSIBLE_SOURCES in
 * merge.rs (pinned by `scripts/fixtures/merge-contract.json`). ed2k carries this
 * count as a u16 on the wire, so anything above it is a claim no honest peer can
 * make. */
const MAX_PLAUSIBLE_SOURCES = 65535;
/** Pin with `scripts/fixtures/merge-contract.json` / `MAX_SOURCE_ADDRS` in merge.rs.
 * Sized to what `start_download` will actually accept (its `MAX_EXTRA_SOURCES_IPC`
 * is 64, and the network task seeds at most 49); addresses beyond that were kept
 * and shipped over IPC only to be dropped on arrival. */
const MAX_SOURCE_ADDRS = 64;

/** Other names kept for one row: names are free, so a reply could hang any
 *  number of them on a file. Pinned with `MAX_OTHER_NAMES` in merge.rs. */
const MAX_OTHER_NAMES = 20;

/** Every name either row knows the file by, without the one shown. */
function mergeOtherNames(shown: string, existing: SearchResult, incoming: SearchResult): string[] | undefined {
  const names = new Set([
    existing.file.name,
    ...(existing.other_names ?? []),
    incoming.file.name,
    ...(incoming.other_names ?? []),
  ]);
  names.delete(shown);
  names.delete('');
  return names.size > 0 ? [...names].slice(0, MAX_OTHER_NAMES) : undefined;
}

/** Whether a row carries anything that explains a spam verdict — the prose list
 *  or the coded one, since `spamReasonTexts` renders from either. */
function hasSpamExplanation(row: SearchResult): boolean {
  return !!(row.spam_reasons?.length || row.spam_reason_details?.length);
}

/** Whether the backend scored a row as a file the Library holds. */
function saysOwned(row: SearchResult): boolean {
  return !row.is_spam && !!row.spam_reason_details?.some((reason) => reason.code === 'owned_file');
}

function mergeResult(existing: SearchResult, incoming: SearchResult): SearchResult {
  const mergedAddresses = Array.from(new Set([...(existing.source_addresses || []), ...(incoming.source_addresses || [])])).slice(0, MAX_SOURCE_ADDRS);
  // Backend ed2k resights emit absolute noted availability; take max so we do
  // not double-sum. Cross-server summing happens in Rust before the emit.
  // Kad / mixed origins also use max (matches merge.rs).
  const availability = Math.min(
    Math.max(existing.availability || 0, incoming.availability || 0, mergedAddresses.length),
    MAX_PLAUSIBLE_SOURCES,
  );
  const existingMedia = existing.media || {};
  const incomingMedia = incoming.media || {};
  const media = {
    duration: existingMedia.duration ?? incomingMedia.duration,
    bitrate: existingMedia.bitrate ?? incomingMedia.bitrate,
    codec: existingMedia.codec || incomingMedia.codec,
    artist: existingMedia.artist || incomingMedia.artist,
    album: existingMedia.album || incomingMedia.album,
    title: existingMedia.title || incomingMedia.title,
  };
  const hasMedia = Object.values(media).some((v) => v != null && v !== '');
  const existingName = existing.file.name || '';
  const incomingName = incoming.file.name || '';
  // First-seen wins so a padded attacker name cannot rename the row. Exceptions:
  // the name most networks and servers give (`renames`), and above all a Local
  // (shared-library) name, which is of the file we actually have.
  const incomingIsLocal = (incoming.result_origin || '').includes('Local');
  const existingIsLocal = (existing.result_origin || '').includes('Local');
  const preferredName =
    (incomingIsLocal || incoming.renames) && !existingIsLocal && incomingName
      ? incomingName
      : existingName || incomingName;
  const hash = incoming.file.hash || existing.file.hash || '';
  const override = hash && !existing.size_variant ? spamUserOverrides.get(hash) : undefined;
  const spam_rating = override
    ? override.spamRating
    : Math.max(existing.spam_rating ?? 0, incoming.spam_rating ?? 0);
  // The Library was asked by hash and has this very file: that settles it,
  // whichever pass said so, and a flag from before the answer is no more.
  const owned = !override && (saysOwned(existing) || saysOwned(incoming));
  const is_spam = override
    ? override.isSpam
    : owned
    ? false
    // Search channels can disagree or report partial spam evaluation. Treat a
    // positive classification and the highest observed score conservatively;
    // a later unflagged hit must not erase an earlier warning for the same file
    // unless the user explicitly unmarked it (override above).
    : existing.is_spam || incoming.is_spam;
  // The English list and the coded list explain the same verdict, so they have
  // to travel together: prose from one scoring pass beside codes from another
  // would render two different explanations for one row. A user override
  // carries no codes — its text is already in the active locale.
  //
  // Which verdict's explanation to keep is `takesIncomingSpamSignals`, the same
  // rule `merge_into` applies in merge.rs. This used to adopt the incoming pair
  // whenever the incoming row was flagged at all, ignoring the score.
  const takeIncomingSignals = takesIncomingSpamSignals(
    !!existing.is_spam,
    existing.spam_rating ?? 0,
    !!incoming.is_spam,
    incoming.spam_rating ?? 0,
  );
  // An empty list from the winning side is normally adopted as-is, which is the
  // point: if the verdict came from that row, so does its explanation, and
  // "flagged, no reasons given" is a truthful one. Falling back to the other
  // side's list whenever this one is empty is the mix-and-match the rule above
  // exists to prevent.
  //
  // The exception is a *flagged* row that neither list explains, which is the
  // one outcome a user cannot read at all: the badge says spam, the tooltip is
  // blank, and `spam_rating` — merged with max, so it can come from the side that
  // was overruled — shows a score nothing on screen justifies. A verdict from
  // `existing.is_spam` with `existing.spam_reasons` absent, which is what a
  // channel that classifies without reporting signal detail sends, landed there
  // every time. So a flagged row keeps whichever side actually has an
  // explanation; only an unflagged row, or one both sides leave unexplained,
  // ends up with nothing.
  //
  // A deliberate divergence from `merge_into`, alongside the availability,
  // filename and address-cap ones the module header lists, and deliberately not
  // in `merge-contract.json` for the same reason they are not: Rust merges rows
  // for the wire, where an unexplained flag costs nothing, while this copy is the
  // one feeding the tooltip the badge promises.
  const preferredSignals = takeIncomingSignals ? incoming : existing;
  const otherSignals = takeIncomingSignals ? existing : incoming;
  const spamSignals = override?.reasons
    ? { spam_reasons: override.reasons, spam_reason_details: undefined }
    : owned
    ? (saysOwned(incoming) ? incoming : existing)
    : is_spam && !hasSpamExplanation(preferredSignals) && hasSpamExplanation(otherSignals)
      ? otherSignals
      : preferredSignals;
  // "This name under many hashes" was said of the name it had.
  const ofThisName = (reason: { code: string }) =>
    !incoming.renames || preferredName === existingName || reason.code !== 'batch_name_many_hashes';
  return {
    ...existing,
    ...incoming,
    file: {
      ...existing.file,
      ...incoming.file,
      name: preferredName,
      size: existing.file.size || incoming.file.size,
      hash: incoming.file.hash || existing.file.hash,
      // The type goes by this, and is of the file under the name shown: taken
      // from a hidden name, "setup.exe" was drawn as a video.
      extension: (preferredName === existingName ? existing : incoming).file.extension,
      // An AICH root is not voted on the way the Ember digest is — it arrives
      // whole from an `h=` link or known.met — so first non-empty wins here.
      aich_hash: existing.file.aich_hash || incoming.file.aich_hash,
      ember_file_hash: pickEmberDigest(
        existing.file.ember_file_hash || '',
        existing.result_origin || '',
        incoming.file.ember_file_hash || '',
      ),
      complete_sources: Math.min(
        Math.max(existing.file.complete_sources || 0, incoming.file.complete_sources || 0),
        MAX_PLAUSIBLE_SOURCES,
      ),
    },
    peer_id: existing.peer_id || incoming.peer_id,
    peer_name: existing.peer_name || incoming.peer_name,
    availability,
    // First non-empty wins on all three, which is what `merge_into` does. They
    // used to take the *incoming* value here while Rust kept the existing one, so
    // the same two rows merged to a different type, rating and comment depending
    // on which layer did the merging. Keeping the first is also the rule the
    // filename already follows, and for the same reason: a later answer for a
    // public hash is not evidence, and letting it overwrite is a free rewrite.
    file_type: existing.file_type || incoming.file_type,
    // Except that a type goes with the name: renamed `.exe`, it is no video.
    // With no type, it is one Ember does not know (`.lnk`), and no video either.
    ...(existingName && preferredName !== existingName && { file_type: incoming.file_type }),
    source_addresses: mergedAddresses,
    rating: existing.rating ?? incoming.rating,
    comment: existing.comment ?? incoming.comment,
    media: hasMedia ? media : existing.media || incoming.media,
    spam_rating: owned ? 0 : spam_rating,
    is_spam,
    origin_server_ip: existing.origin_server_ip || incoming.origin_server_ip,
    spam_reasons: spamSignals.spam_reasons,
    spam_reason_details: spamSignals.spam_reason_details?.filter(ofThisName),
    batch_reasons: existing.batch_reasons?.filter(ofThisName),
    // `clean_name` is derived from whichever `file.name` its own row carried, so
    // it has to follow the name we kept above. Taking the incoming one while
    // `file.name` keeps the first meant the row could display one filename and
    // hand a different one to `startDownload` — i.e. to disk. Falling back to
    // '' is safe: every consumer already falls back to `file.name`.
    clean_name:
      incomingName === preferredName
        ? incoming.clean_name || (existingName === preferredName ? existing.clean_name : '')
        : existing.clean_name,
    renames: undefined,
    other_names: mergeOtherNames(preferredName, existing, incoming),
    result_origin: combineOrigin(existing.result_origin || '', incoming.result_origin || ''),
  };
}

/**
 * Hard ceiling on the results one tab retains.
 *
 * Nothing upstream bounds accumulation: the ed2k TCP parser caps a single
 * packet at 1000 hits and UDP is bounded by the datagram, but a global search
 * keeps streaming those packets from every server and KAD node it reaches for
 * as long as it runs, so a broad query grew the array (and every full-list
 * pass the search page makes over it) without limit. 15k rows is far more than
 * any user scrolls and still merges and sorts in a few milliseconds.
 */
const MAX_TAB_RESULTS = 15_000;
/**
 * Overflowing a tab trims it to here rather than exactly to the cap, so the
 * eviction sort runs once per ~1.5k new results instead of once per flush for
 * the rest of the search.
 */
const TAB_RESULTS_LOW_WATER = MAX_TAB_RESULTS - 1_500;

/**
 * How much speaks for the size a row gives: the file on this disk above all,
 * else how many networks gave it. Not its source count, which one reply can put
 * at anything.
 */
function sizeSupport(row: SearchResult): number {
  const origins = (row.result_origin || '').split(' · ').filter(Boolean);
  return origins.includes('Local') ? Number.MAX_SAFE_INTEGER : origins.length;
}

/**
 * The other sizes `results` give `row`'s file with at least as much behind them
 * as its own. Only one size can be right, and a download started with another
 * never finishes, so any at all is worth asking about first.
 */
export function rivalSizes(results: readonly SearchResult[], row: SearchResult): number[] {
  const { hash, size } = row.file;
  if (!hash || !size) return [];
  const support = sizeSupport(row);
  const sizes = results
    .filter((r) => r.file.hash === hash && r.file.size && r.file.size !== size && sizeSupport(r) >= support)
    .map((r) => r.file.size);
  return [...new Set(sizes)];
}

/**
 * Make the variant at `variantAt` its file's own row when more speaks for its
 * size, and that row the variant. Which size came first used to decide it, so a
 * reply quick with a made-up one kept the row, and the download, for good.
 * The two trade places, so the file stays where it was in the list.
 */
function electSize(results: SearchResult[], index: Map<string, number>, variantAt: number): void {
  const variant = results[variantAt];
  const mainAt = index.get(variant.file.hash);
  if (mainAt === undefined || mainAt === variantAt) return;
  const main = results[mainAt];
  if (sizeSupport(variant) <= sizeSupport(main)) return;
  index.delete(resultKey(variant));
  // A mark is on the hash, so it stays with the file's own row.
  const override = spamUserOverrides.get(variant.file.hash);
  results[mainAt] = {
    ...variant,
    size_variant: undefined,
    ...(override && {
      is_spam: override.isSpam,
      spam_rating: override.spamRating,
      spam_reasons: override.reasons ?? main.spam_reasons,
      spam_reason_details: override.reasons ? undefined : main.spam_reason_details,
    }),
  };
  results[variantAt] = { ...main, size_variant: true };
  index.set(resultKey(results[variantAt]), variantAt);
}

/**
 * Merge one batch into a tab, preserving `mergeResult`'s dedup semantics
 * (source counts and origins are combined across duplicates) while touching
 * only the incoming rows. Returns a new tab object with a fresh `results`
 * array — consumers are `$derived` off it and would not see an in-place
 * mutation — but the id index is carried across flushes and updated in place.
 */
function mergeIntoTab(tab: SearchTab, incoming: SearchResult[]): SearchTab {
  if (incoming.length === 0) return tab;
  // Search More on a list that was kept adds to it, as to any other.
  if (tab.earlier === 'kept' && tab.isSearching) return mergeRows({ ...tab, earlier: undefined }, incoming);
  if (tab.earlier) {
    const waiting = [...(tab.waiting ?? []), ...incoming];
    const fresh = mergeRows({
      ...tab,
      results: [],
      resultIndex: new Map(),
      shed: undefined,
      shedKeys: undefined,
      memoryShed: undefined,
      earlier: undefined,
      waiting: undefined,
    }, waiting);
    // The old list goes for the first row a network gave. Not for spam, which
    // hidden would leave the page empty; judged once merged, since a second
    // sighting of a row comes without its flag.
    if (fresh.results.some((r) => r.result_origin !== 'Local' && !r.is_spam)) return fresh;
    return tab.earlier === 'shown' ? { ...tab, waiting } : mergeRows(tab, incoming);
  }
  return mergeRows(tab, incoming);
}

/** A search run again has ended: rows of the last one still here are what
 *  there is, with whatever the Library had to add. */
function endEarlier(tab: SearchTab): SearchTab {
  if (tab.isSearching || tab.earlier !== 'shown') return tab;
  return mergeRows({ ...tab, earlier: 'kept', waiting: undefined }, tab.waiting ?? []);
}

function mergeRows(tab: SearchTab, incoming: SearchResult[]): SearchTab {
  if (incoming.length === 0) return tab;
  const results = tab.results.slice();
  let index = tab.resultIndex;
  // Results are deduplicated by key, so one entry per row is the invariant.
  // A mismatch means something replaced `results` without the index (Clear
  // Results empties it), and the cheapest correct answer is to rebuild.
  if (!index || index.size !== results.length) {
    index = new Map<string, number>();
    for (let i = 0; i < results.length; i++) index.set(resultKey(results[i]), i);
  }
  let shed = tab.shed ?? 0;
  let shedKeys = tab.shedKeys;
  for (const row of incoming) {
    let result = row;
    let key = resultKey(result);
    let at = index.get(key);
    // A hash is public, so a reply can pair a real one with any size it likes;
    // folded in, it would put that size on the file's row, and on the download
    // started from it. A size of 0 claims nothing and merges as before.
    if (at !== undefined && result.file.hash && !result.size_variant) {
      const have = results[at].file.size;
      const claimed = result.file.size;
      if (have && claimed && have !== claimed) {
        result = { ...result, size_variant: true };
        key = resultKey(result);
        at = index.get(key);
      }
    } else if (at === undefined && result.file.hash && !result.size_variant && result.file.size) {
      // The file's own row was shed and a variant claiming this size kept;
      // pushed plain, the same hash and size would be listed twice.
      const variantAt = index.get(`${result.file.hash}:${result.file.size}`);
      if (variantAt !== undefined) {
        result = { ...result, size_variant: true };
        key = resultKey(result);
        at = variantAt;
      }
    }
    if (at === undefined) {
      if (shedKeys?.delete(key)) shed -= 1;
      index.set(key, results.length);
      results.push({
        ...result,
        availability: Math.min(result.availability || 0, MAX_PLAUSIBLE_SOURCES),
        file: {
          ...result.file,
          complete_sources: Math.min(result.file.complete_sources || 0, MAX_PLAUSIBLE_SOURCES),
        },
      });
    } else {
      results[at] = mergeResult(results[at], result);
    }
    if (result.size_variant) electSize(results, index, at ?? results.length - 1);
  }
  if (results.length > MAX_TAB_RESULTS) {
    shedWeakestRows(results, TAB_RESULTS_LOW_WATER);
    const kept = new Map<string, number>();
    for (let i = 0; i < results.length; i++) kept.set(resultKey(results[i]), i);
    shedKeys ??= new Set();
    shed += rememberShed(shedKeys, index.keys(), kept);
    index = kept;
  }
  return { ...tab, results, resultIndex: index, shed, shedKeys };
}

/** `tabs` itself when no tab has `requestId` or `fn` hands its tab back. */
function updateTabByRequestId(
  tabs: SearchTab[],
  requestId: number,
  fn: (tab: SearchTab) => SearchTab,
): SearchTab[] {
  const i = tabs.findIndex((t) => t.requestId === requestId);
  if (i === -1) return tabs;
  const updated = endEarlier(fn(tabs[i]));
  if (updated === tabs[i]) return tabs;
  const next = [...tabs];
  next[i] = updated;
  return next;
}

/**
 * `searchTabs.update`, but silent when `fn` hands back the same array.
 *
 * A writable holding an object notifies on every `set`, even of the value it
 * already has, and each notification makes the search page re-derive its whole
 * list and marks the tabs for saving.
 */
function updateTabs(fn: (tabs: SearchTab[]) => SearchTab[]): void {
  const tabs = get(searchTabs);
  const next = fn(tabs);
  if (next !== tabs) searchTabs.set(next);
}

function hasRequest(requestId: number): boolean {
  return get(searchTabs).some((t) => t.requestId === requestId);
}

/** Merge a batch into the tab owning `requestId`, then settle the idle tabs
 *  its growth may have taken past their total. */
function mergeByRequestId(tabs: SearchTab[], requestId: number, incoming: SearchResult[], activeId: string | null): SearchTab[] {
  const merged = updateTabByRequestId(tabs, requestId, (t) => mergeIntoTab(t, incoming));
  return merged === tabs ? tabs : settleIdleTabs(merged, activeId);
}

/** Update a tab by network request id (for invoke completion / errors). */
export function patchSearchTabByRequestId(requestId: number, fn: (tab: SearchTab) => SearchTab) {
  updateTabs((tabs) => updateTabByRequestId(tabs, requestId, fn));
}

/** The timer that would end each request: its cancel watchdog while the invoke
 *  is out, then the completion fallback. Kept here rather than on the search
 *  page: timers outlive a visit to it, and Search More reuses the request id,
 *  so the next visit has to be able to clear what the last one armed. */
export const searchTimeouts = new Map<number, ReturnType<typeof setTimeout>>();

/** Request ids whose invoke has settled (success or error). Prevents a late
 *  getSettings() from re-arming the cancel watchdog after the completion
 *  fallback is already in `searchTimeouts`. */
export const searchInvokeSettled = new Set<number>();

export function clearSearchTimeoutForRequest(requestId: number) {
  const t = searchTimeouts.get(requestId);
  if (t) {
    clearTimeout(t);
    searchTimeouts.delete(requestId);
  }
}

/** Drop a request's settled flag once nothing can re-arm a timer for it.
 *  Both the cancel watchdog and the completion fallback live in
 *  `searchTimeouts`, so an id with no entry left there has neither, and
 *  `getSettings`'s own `searchTimeouts.has` guard already covers it.
 *  Without this the set gained an entry per search. */
export function forgetSettledRequest(requestId: number) {
  if (!searchTimeouts.has(requestId)) searchInvokeSettled.delete(requestId);
}

// Grace period after the backend confirms a search finished (the
// `search_files` invoke resolved) during which we still expect the
// `search-complete` event to flip `isSearching` off. If that event is
// ever dropped on the IPC bridge the spinner would spin forever, so this
// fallback clears it — but only when no retry phase is still running
// (the retry path owns the spinner until its own completion).
// Kad-only: short grace (oneshot ≈ search end). Global/server: TCP/UDP can
// still stream for ~90s+ after the invoke returns.
const SEARCH_COMPLETE_GRACE_KAD_MS = 5000;
// UDP global can run queue+90s (~590s). The page re-arms this timer on late
// results/progress, which covers a busy stream; the 10min ceiling covers
// a sparse tail if search-complete is dropped.
const SEARCH_COMPLETE_GRACE_ED2K_MS = 600_000;

export function armSearchCompletionFallback(requestId: number, method: SearchMethod) {
  clearSearchTimeoutForRequest(requestId);
  const graceMs =
    method === 'kad' ? SEARCH_COMPLETE_GRACE_KAD_MS : SEARCH_COMPLETE_GRACE_ED2K_MS;
  searchTimeouts.set(
    requestId,
    setTimeout(() => {
      searchTimeouts.delete(requestId);
      forgetSettledRequest(requestId);
      patchSearchTabByRequestId(requestId, (tab) => {
        if (!tab.isSearching) return tab;
        return { ...tab, isSearching: false, progress: null };
      });
    }, graceMs),
  );
}

/**
 * `results` with one row per file hash, in the order listed. A size variant
 * gives way to its file's own row: it pairs the hash with a size the file does
 * not have. One with no such row in `results` stays, so picking only a variant
 * still means that variant. Rows with no hash yet are all kept.
 */
export function oneResultPerHash(results: readonly SearchResult[]): SearchResult[] {
  const out: SearchResult[] = [];
  const at = new Map<string, number>();
  for (const r of results) {
    const hash = r.file.hash?.trim().toLowerCase();
    if (!hash) {
      out.push(r);
      continue;
    }
    const i = at.get(hash);
    if (i === undefined) {
      at.set(hash, out.length);
      out.push(r);
    } else if (out[i].size_variant && !r.size_variant) {
      out[i] = r;
    }
  }
  return out;
}

// Mirrors the backend `is_invisible_or_bidi_control` set plus C0/C1 controls:
// `<bdi dir="auto">` isolates direction but does not neutralize an embedded RLO.
const DISPLAY_STRIP_RE =
  /[\u0000-\u001F\u007F-\u009F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2028\u2029\u2060-\u2064\u2066-\u2069\uFE00-\uFE0F\uFEFF\u{E0100}-\u{E01EF}]/gu;

/** Peer-supplied text without the characters that hide or reorder it. */
export function stripDisplayControls(text: string | null | undefined): string {
  return (text ?? '').replace(DISPLAY_STRIP_RE, '');
}

/** Merge results into the tab owning `requestId`. The only supported way to
 *  add results to a tab: it keeps the per-tab id index and the result cap in
 *  step, which a caller assembling `results` itself would not. */
export function appendSearchResults(requestId: number, incoming: SearchResult[]) {
  if (!Array.isArray(incoming) || incoming.length === 0) return;
  const activeId = get(activeSearchTabId);
  // The invoke reply can land after `search-complete` already settled an idle
  // background tab, and can take the open tabs past their total.
  updateTabs((tabs) => mergeByRequestId(tabs, requestId, incoming, activeId));
}

/**
 * Where the file with this hash sits in a tab, via the tab's own key index when
 * it is usable.
 *
 * Never a `size_variant` row: that is another size claimed for the hash, keyed
 * `hash:size`, and a verdict about the file is not one about the claim. So
 * when only a variant is left — the file's own row shed — there is no match.
 *
 * `resultKey` is the bare hash for every other hashed row, so an index hit is
 * the row and an index miss is authoritative — the same lookup `mergeIntoTab`
 * makes. The size check is the index's validity test (one entry per row is the
 * invariant); the identity check behind it keeps a stale index from patching
 * the wrong row, which a scan cannot do.
 */
function resultIndexOfHash(tab: SearchTab, fileHash: string): number {
  const index = tab.resultIndex;
  if (index && index.size === tab.results.length) {
    const at = index.get(fileHash);
    if (at === undefined) return -1;
    const row = tab.results[at];
    if (row?.file.hash === fileHash && !row.size_variant) return at;
  }
  return tab.results.findIndex((r) => r.file.hash === fileHash && !r.size_variant);
}

/** The fields a spam verdict owns. Restored together, because a score without
 *  the reasons that produced it explains nothing. */
function spamFieldsOf(r: SearchResult) {
  return {
    is_spam: r.is_spam,
    spam_rating: r.spam_rating,
    spam_reasons: r.spam_reasons,
    spam_reason_details: r.spam_reason_details,
  };
}

/**
 * Patch `is_spam` / `spam_rating` for a file hash across all tabs.
 * Only reallocates tabs/results that actually contain a match.
 * Records a user override so later stream merges cannot undo the choice.
 *
 * Returns the undo for the whole call — the rows *and* the override entry.
 * A failed `mark_spam` used to be reverted by patching the previous values
 * back through this same function, which restored the row but left
 * `spamUserOverrides` holding those values as though the user had chosen
 * them. `mergeResult` honours an override ahead of every later scoring pass,
 * so an IPC failure on a first-ever mark pinned the file to "not spam" for
 * the rest of the session: the backend could never flag it again, and nothing
 * short of resetting the learned data cleared it.
 */
export function patchSpamFlagByHash(
  fileHash: string,
  isSpam: boolean,
  spamRating: number,
  reasons?: string[],
): () => void {
  if (!fileHash) return () => {};
  const hadOverride = spamUserOverrides.has(fileHash);
  const previousOverride = spamUserOverrides.get(fileHash);
  setSpamOverride(fileHash, { isSpam, spamRating, reasons });
  // Keyed by tab id rather than by row position: the undo runs after an IPC
  // round-trip, by which time a streaming merge may have grown the tab.
  const undoRows: { tabId: string; fields: ReturnType<typeof spamFieldsOf> }[] = [];
  let patched = false;
  searchTabs.update((tabs) => {
    let anyChanged = false;
    const next = tabs.map((tab) => {
      const idx = resultIndexOfHash(tab, fileHash);
      if (idx === -1) return tab;
      const current = tab.results[idx];
      if (
        current.is_spam === isSpam
        && current.spam_rating === spamRating
        && (reasons === undefined || sameReasons(current.spam_reasons, reasons))
      ) {
        return tab;
      }
      anyChanged = true;
      undoRows.push({ tabId: tab.id, fields: spamFieldsOf(current) });
      const results = tab.results.slice();
      results[idx] = {
        ...current,
        is_spam: isSpam,
        spam_rating: spamRating,
        spam_reasons: reasons ?? current.spam_reasons,
        // The override's text is already translated, so it has no codes to
        // localize from; leaving the previous ones would re-render the
        // pre-override explanation.
        spam_reason_details: reasons ? undefined : current.spam_reason_details,
        batch_reasons: batchReasonsOf(current) ?? current.batch_reasons,
      };
      return { ...tab, results };
    });
    patched = anyChanged;
    return anyChanged ? next : tabs;
  });
  // After the tabs are committed, not inside the updater: the page reads both
  // stores in one effect, and bumping this while `searchTabs` is mid-update
  // would publish the signal ahead of the rows it is signalling.
  if (patched) searchRowPatchEpoch.update((n) => n + 1);
  return () => {
    if (hadOverride) setSpamOverride(fileHash, previousOverride!);
    else spamUserOverrides.delete(fileHash);
    if (undoRows.length === 0) return;
    let restored = false;
    searchTabs.update((tabs) => {
      let anyChanged = false;
      const next = tabs.map((tab) => {
        const undo = undoRows.find((u) => u.tabId === tab.id);
        if (!undo) return tab;
        const idx = resultIndexOfHash(tab, fileHash);
        if (idx === -1) return tab;
        anyChanged = true;
        const results = tab.results.slice();
        // Only the verdict goes back. Anything else the row picked up while
        // the IPC was in flight — a re-sight's source count, a second
        // origin — belongs to the merge, not to the mark being undone.
        results[idx] = { ...tab.results[idx], ...undo.fields };
        return { ...tab, results };
      });
      restored = anyChanged;
      return anyChanged ? next : tabs;
    });
    if (restored) searchRowPatchEpoch.update((n) => n + 1);
  };
}

function sameReasons(a: string[] | undefined, b: string[] | undefined): boolean {
  if (a === b) return true;
  if (!a || !b || a.length !== b.length) return false;
  return a.every((v, i) => v === b[i]);
}

/** Ceiling on open search tabs — the same bound `chatTabs.ts` puts on the
 *  chat dock. Set well below that store's 50 because a search tab is far
 *  heavier: each one holds its own result array, up to `MAX_TAB_RESULTS` rows.
 *  See `evictionIndex` for which tab a new one replaces. */
export const MAX_SEARCH_TABS = 20;

/** A search younger than this is not yet "found nothing", even stopped: its
 *  results may still be on the way, or the user stopped it a moment ago. */
const RECENT_SEARCH_MS = 10_000;

/**
 * The tab to close when a new one takes the strip past `MAX_SEARCH_TABS`: the
 * oldest finished tab that found nothing, which costs nothing to lose, and
 * otherwise the oldest. Never `keep`, the tab being opened.
 *
 * `wasSearching` holds the tabs this new search just stopped; they and any
 * search started within `RECENT_SEARCH_MS` do not count as empty.
 */
function evictionIndex(
  tabs: readonly SearchTab[],
  keep: SearchTab,
  wasSearching: ReadonlySet<string>,
  now: number,
): number {
  const empty = tabs.findIndex((t) =>
    t !== keep
    && !t.isSearching
    && !wasSearching.has(t.id)
    && now - (t.startedAt ?? 0) >= RECENT_SEARCH_MS
    && t.results.length === 0);
  if (empty !== -1) return empty;
  return tabs.findIndex((t) => t !== keep);
}

/**
 * Rows all open tabs may hold together before idle ones give some up.
 *
 * `MAX_TAB_RESULTS` bounds one tab; nothing bounded the set, so twenty finished
 * broad searches could sit on 300k rows no one was looking at. Six full tabs'
 * worth, so ordinary use never reaches it.
 */
const MAX_TOTAL_RESULTS = 90_000;
/**
 * The fewest rows an idle tab is trimmed to when the total is over
 * `MAX_TOTAL_RESULTS`. Low enough that the tab on screen and the one streaming,
 * at `MAX_TAB_RESULTS` each, plus every other tab at this floor still fit under
 * the cap, so the trim always gets there.
 */
const IDLE_TAB_FLOOR = 3_000;

/**
 * Settle the tabs the user is not looking at and nothing is streaming into.
 *
 * Their rows stay: coming back to a finished tab shows what it found. What goes
 * is what can be rebuilt — the key index, which `mergeIntoTab` rebuilds and
 * `resultIndexOfHash` scans without, and the dropped-key memory, unless Search
 * More can still bring those rows back. Rows are dropped only once the tabs
 * together pass `MAX_TOTAL_RESULTS`, from the oldest idle tabs first, and are
 * counted in `memoryShed` so the tab says why.
 */
function settleIdleTabs(tabs: SearchTab[], activeId: string | null): SearchTab[] {
  const isIdle = (t: SearchTab) => t.id !== activeId && !t.isSearching;
  const plan = planIdleTrim(
    tabs.map((t) => ({ rows: t.results.length, idle: isIdle(t) })),
    MAX_TOTAL_RESULTS,
    IDLE_TAB_FLOOR,
  );
  let changed = false;
  const next = tabs.map((tab, i) => {
    if (!isIdle(tab)) return tab;
    let settled = tab;
    const keep = plan?.[i];
    if (keep !== undefined && keep < tab.results.length) {
      const results = tab.results.slice();
      shedWeakestRows(results, keep);
      settled = {
        ...settled,
        results,
        memoryShed: (tab.memoryShed ?? 0) + tab.results.length - results.length,
      };
    }
    const dropShedKeys = !!settled.shedKeys && !settled.canSearchMore;
    if (settled.resultIndex || dropShedKeys) {
      settled = {
        ...settled,
        resultIndex: undefined,
        shedKeys: dropShedKeys ? undefined : settled.shedKeys,
      };
    }
    if (settled !== tab) changed = true;
    return settled;
  });
  return changed ? next : tabs;
}

/**
 * Search More runs that Stop leaves resumable: the backend sets them aside
 * under the same id, so Stop keeps the id instead of rotating it. Kept here
 * rather than on the search page, which forgot them when the user went to
 * another page and came back.
 */
export const continuedSearchRequests = new Set<number>();

/**
 * Continued searches stopped and not yet confirmed so: their id has to stay,
 * for Search More, so rows still on their way until the cancel lands would
 * land in a tab that already says it stopped. The `search-complete` the
 * cancel emits lets them through again.
 */
export const stoppingSearchRequests = new Set<number>();

/**
 * Searches a newer one replaced as the one the network may continue. A
 * `search-complete` for one of them, from a stop that landed after the new
 * search opened, cannot offer Search More again. The newest few are enough:
 * an older id's events have long been heard.
 */
const replacedSearchRequests = new Set<number>();
const REPLACED_SEARCHES_KEPT = 256;

function notContinuable(requestId: number) {
  replacedSearchRequests.add(requestId);
  if (replacedSearchRequests.size > REPLACED_SEARCHES_KEPT) {
    const oldest = replacedSearchRequests.values().next().value;
    if (oldest !== undefined) replacedSearchRequests.delete(oldest);
  }
}

/**
 * Cancel a search, retrying briefly when the network task is busy.
 *
 * A tab's request id is rotated the moment it stops being the active search,
 * so a cancel that never lands is invisible from here: nothing waits on it and
 * no late result will be attributed to the old id. What does not go away is the
 * walk — KAD and Ember keep querying until their own 60s expiry, holding
 * routing-table and search-manager slots the *next* search needs. `cancelSearch`
 * fails when the command channel is saturated, which is exactly when those
 * slots are scarcest, so one attempt is not enough.
 */
async function cancelSearchWithRetry(requestId: number): Promise<void> {
  const delaysMs = [0, 250, 1000];
  let lastError: unknown = null;
  for (const delay of delaysMs) {
    if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
    try {
      await cancelSearch(requestId);
      return;
    } catch (e) {
      lastError = e;
    }
  }
  console.warn(
    `Failed to cancel search ${requestId}; its DHT walks will expire on their own`,
    lastError,
  );
}

/**
 * Start a new search tab and select it. Returns tab id and request id for
 * invoke/searchFiles, and the tabs closed to make room for it.
 *
 * With `replaceTabId` naming an open tab, the new one takes that tab's place in
 * the strip instead of going on the end — Search again — with its rows until
 * new ones arrive (`SearchTab.earlier`), and, the count being unchanged,
 * nothing is closed to make room.
 */
export function openSearchTab(
  query: string,
  method: SearchMethod,
  fileType?: string,
  filters?: SearchFilters,
  related?: RelatedSearchInfo,
  replaceTabId?: string,
): { tabId: string; requestId: number; stoppedOthers: boolean; evicted: SearchTab[] } {
  const requestId = newSearchNonce();
  const id = newTabId();
  const now = Date.now();
  const tab: SearchTab = {
    id,
    requestId,
    query,
    method,
    fileType,
    filters,
    related,
    results: [],
    resultIndex: new Map(),
    isSearching: true,
    progress: null,
    error: null,
    startedAt: now,
  };
  let stoppedOthers = false;
  const evicted: SearchTab[] = [];
  searchTabs.update((tabs) => {
    // Capture original ids *before* rotating them: cancel and the pending
    // buffer are keyed by the in-flight request, not the discarded nonce.
    const searchingIds = tabs.filter((t) => t.isSearching).map((t) => t.requestId);
    const wasSearching = new Set(tabs.filter((t) => t.isSearching).map((t) => t.id));
    const next = tabs.map((t) => {
      // The network keeps only the latest search to continue; a new one
      // replaces it, so no older tab can offer Search More any longer.
      notContinuable(t.requestId);
      if (!t.isSearching) return t.canSearchMore ? { ...t, canSearchMore: false } : t;
      stoppedOthers = true;
      return endEarlier({
        ...t,
        isSearching: false,
        progress: null,
        requestId: newSearchNonce(),
        interruption: m.search_interrupted_by_newer(),
      });
    });
    const replaceAt = replaceTabId === undefined ? -1 : next.findIndex((t) => t.id === replaceTabId);
    if (replaceAt !== -1) {
      const replaced = next[replaceAt];
      pendingByRequest.delete(replaced.requestId);
      continuedSearchRequests.delete(replaced.requestId);
      searchPageView.scrollByTab.delete(replaced.id);
      if (replaced.results.length > 0) {
        // Shown until there is something to show instead: a search that
        // fails, or finds nothing, used to cost the list it was run from.
        tab.results = replaced.results;
        tab.resultIndex = undefined;
        tab.shed = replaced.shed;
        tab.memoryShed = replaced.memoryShed;
        tab.earlier = 'shown';
      }
      next[replaceAt] = tab;
    } else {
      next.push(tab);
    }
    while (next.length > MAX_SEARCH_TABS) {
      const at = evictionIndex(next, tab, wasSearching, now);
      if (at === -1) break;
      const [gone] = next.splice(at, 1);
      pendingByRequest.delete(gone.requestId);
      continuedSearchRequests.delete(gone.requestId);
      searchPageView.scrollByTab.delete(gone.id);
      evicted.push(gone);
    }
    for (const rid of searchingIds) {
      pendingByRequest.delete(rid);
      void cancelSearchWithRetry(rid);
    }
    return settleIdleTabs(next, id);
  });
  activeSearchTabId.set(id);
  return { tabId: id, requestId, stoppedOthers, evicted };
}

export function setActiveSearchTab(tabId: string | null) {
  activeSearchTabId.set(tabId);
  // Checked before writing: an object store notifies on every `set`, even of
  // the same array, and the search page re-derives its whole list from it.
  const tabs = get(searchTabs);
  const settled = settleIdleTabs(tabs, tabId);
  if (settled !== tabs) searchTabs.set(settled);
}

export function closeSearchTab(tabId: string): void {
  const tabs = get(searchTabs);
  const idx = tabs.findIndex((t) => t.id === tabId);
  if (idx === -1) return;
  const tab = tabs[idx];
  const remaining = tabs.filter((t) => t.id !== tabId);
  searchTabs.set(remaining);
  pendingByRequest.delete(tab.requestId);
  continuedSearchRequests.delete(tab.requestId);
  stoppingSearchRequests.delete(tab.requestId);
  const active = get(activeSearchTabId);
  if (active === tabId) {
    const newIdx = Math.max(0, idx - 1);
    activeSearchTabId.set(remaining[newIdx]?.id ?? remaining[0]?.id ?? null);
  }
  // Closed first: the cancel can wait out a busy network for half a minute,
  // and the tab stayed open, still filling, for as long. With the tab gone no
  // row of its request has anywhere to land.
  if (tab.isSearching) void cancelSearchWithRetry(tab.requestId);
}

// search-results coalescing buffer + flush scheduling. Hoisted to module
// scope (rather than living inside initSearchStore) so cleanupSearchStore can
// cancel a scheduled flush — otherwise a stale rAF/timeout could merge a
// buffered batch into the tabs we just cleared on teardown/re-init.
const pendingByRequest = new Map<number, SearchResult[]>();
let flushScheduled = false;
let flushRaf: number | null = null;
let flushTimeout: ReturnType<typeof setTimeout> | null = null;

/** Drop any coalesced `search-results` buffer for a request so a Clear
 * Results / discard cannot be refilled by a late flush (SF9). */
export function clearPendingSearchResults(requestId: number) {
  pendingByRequest.delete(requestId);
  renamedRows.delete(requestId);
}

/** `hash:size` of the rows of each request given another name, to be scored
 *  again under it once merged: the verdict they have is of the old one. */
const renamedRows = new Map<number, Set<string>>();

function noteRename(requestId: number, row: SearchResult) {
  row.renames = true;
  const tab = get(searchTabs).find((t) => t.requestId === requestId);
  const shown = tab?.results[
    tab.resultIndex?.get(`${row.file.hash}:${row.file.size}`) ?? resultIndexOfHash(tab, row.file.hash)
  ];
  // It is said again with every further sighting, and never to a Library row.
  // The rows of an earlier search still shown are not the ones it is about.
  if (shown && tab?.earlier !== 'shown' && (shown.file.name === row.file.name || shown.result_origin?.includes('Local'))) return;
  const keys = renamedRows.get(requestId) ?? new Set();
  renamedRows.set(requestId, keys.add(`${row.file.hash}:${row.file.size}`));
}

function rescoreRenamed(requestId: number) {
  const keys = renamedRows.get(requestId);
  if (!keys) return;
  const tab = get(searchTabs).find((t) => t.requestId === requestId);
  // Its rows are waiting behind those of the last search.
  if (tab?.earlier === 'shown') return;
  renamedRows.delete(requestId);
  const rows = tab?.results.filter((r) => keys.has(`${r.file.hash}:${r.file.size}`)) ?? [];
  if (!tab || rows.length === 0) return;
  rescoreRowsIntoTab(tab.id, tab.query, rows).catch((e) => {
    console.error('Failed to rescore renamed search results:', e);
  });
}

/** Merge any coalesced `search-results` for this request into its tab now.
 *  Stop / timeout / starting another search used to delete the buffer, which
 *  dropped LocalIndex hits that had arrived but not yet painted. */
export function flushPendingSearchResults(requestId: number) {
  const incoming = pendingByRequest.get(requestId);
  pendingByRequest.delete(requestId);
  if (!incoming || incoming.length === 0) return;
  const activeId = get(activeSearchTabId);
  updateTabs((tabs) => mergeByRequestId(tabs, requestId, incoming, activeId));
  rescoreRenamed(requestId);
}

function validRequestId(raw: unknown): number | null {
  return typeof raw === 'number' && Number.isSafeInteger(raw) && raw > 0 ? raw : null;
}

function validCount(raw: unknown): number {
  return typeof raw === 'number' && Number.isFinite(raw) ? Math.max(0, Math.floor(raw)) : 0;
}

function flushSearchResults() {
  flushScheduled = false;
  // Cancel rather than merely forget. `search-complete` calls this
  // synchronously, and an already-queued frame would otherwise survive with no
  // tracked handle — escaping `cleanupSearchStore`'s `cancelAnimationFrame`,
  // which exists precisely to stop a stale flush refilling cleared tabs.
  if (flushRaf !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(flushRaf);
  if (flushTimeout !== null) clearTimeout(flushTimeout);
  flushRaf = null;
  flushTimeout = null;
  if (pendingByRequest.size === 0) return;
  // Snapshot-and-clear the buffer up front rather than iterating the live
  // `pendingByRequest` reference and clearing it afterward. Both currently
  // execute back-to-back with no `await` between them, so nothing can slip
  // a new batch in between today — but aliasing instead of snapshotting
  // means any future change that adds an await (or a re-entrant caller)
  // would start silently dropping results. Matches the snapshot pattern
  // `flushProgress` already uses in `stores/transfers.ts`.
  const batch = new Map(pendingByRequest);
  pendingByRequest.clear();
  const activeId = get(activeSearchTabId);
  updateTabs((tabs) => {
    let next = tabs;
    for (const [requestId, incoming] of batch) {
      next = updateTabByRequestId(next, requestId, (t) => mergeIntoTab(t, incoming));
    }
    // A streaming tab growing is what takes the set past its total.
    return next === tabs ? tabs : settleIdleTabs(next, activeId);
  });
  for (const requestId of batch.keys()) rescoreRenamed(requestId);
}

function scheduleFlush() {
  if (flushScheduled) return;
  flushScheduled = true;
  if (typeof requestAnimationFrame === 'function' && typeof document !== 'undefined' && document.visibilityState === 'visible') {
    flushRaf = requestAnimationFrame(flushSearchResults);
    // Armed alongside the frame, not instead of it.
    //
    // The choice above is made when the batch arrives, and browsers do not run
    // frame callbacks for a hidden document — so a window minimized after a
    // frame was requested but before it fired left `flushScheduled` true with
    // nothing to clear it. Every later batch then appended to
    // `pendingByRequest` and returned here immediately, and because the
    // `MAX_TAB_RESULTS` ceiling lives inside `mergeIntoTab`, the buffer that
    // stopped draining was the one thing nothing else bounds. Whichever of the
    // two fires first flushes; `flushSearchResults` cancels the other.
    flushTimeout = setTimeout(flushSearchResults, 250);
  } else {
    // Hidden tab or non-DOM host (SSR / tests): fall back to a macrotask so we
    // still coalesce but don't hang the burst waiting for a visibilitychange
    // that might never come.
    flushTimeout = setTimeout(flushSearchResults, 32);
  }
}

function spamSettingsKey(
  s: { spam_filter_enabled: boolean; spam_filter_profile: string } | null | undefined,
): string | null {
  if (!s) return null;
  return `${s.spam_filter_enabled ? '1' : '0'}:${s.spam_filter_profile}`;
}

/** The reasons `carry_batch_signals` reads (spam.rs): facts about the search,
 *  which no later score can work out again. */
const BATCH_CODES = new Set([
  'batch_name_many_hashes',
  'batch_hash_many_names',
  'batch_source_concentration',
  'batch_size_flood',
]);

function batchReasonsOf(row: SearchResult) {
  const reasons = row.spam_reason_details?.filter((reason) => BATCH_CODES.has(reason.code));
  return reasons?.length ? reasons : undefined;
}

/**
 * Fold a re-scored batch back into the tab it came from.
 *
 * Only the verdict is adopted, so a row keeps everything the merge gave it.
 * `resultIndex` survives for the same reason: `resultKey` is derived from the
 * hash / id / path / name+size, none of which a re-score touches, and the map
 * is rebuilt in place order — so positions and keys are exactly what they
 * were and the next streamed batch can use the index instead of rebuilding it.
 */
function applyRescoredRows(tabId: string, sent: SearchResult[], scored: SearchResult[]) {
  if (scored.length === 0) return;
  // The command scores in place and keeps the order, but drops `size_variant`,
  // which only this store sets: keyed by its own fields, a variant's verdict
  // would land on the file's row. Keyed by the row sent, it lands on itself.
  // With its size: which of a file's sizes is its own row can change meanwhile.
  const sizedKey = (r: SearchResult) => (r.file.hash ? `${r.file.hash}:${r.file.size}` : resultKey(r));
  const keyOf = (r: SearchResult, j: number) => sizedKey(sent.length === scored.length ? sent[j] : r);
  // A chunked re-score outlives the tab it started on — closed, cleared, or
  // torn down with the page — so a chunk landing on nothing must not tell the
  // search page its rows changed and cost it a whole-list filter and sort.
  let applied = false;
  searchTabs.update((current) => {
    const i = current.findIndex((t) => t.id === tabId);
    if (i === -1) return current;
    // Keyed by `resultKey`, not `file.hash`. Hashless rows are a supported
    // case — `resultKey` has dedicated `nohash-id:` / `nohash-path:` /
    // `nohash:` branches for pending library entries and path-only local
    // hits — and every one of them keys to `''`, so a hash-keyed map kept
    // only the last and every other hashless row in the tab then adopted
    // that one row's spam verdict.
    const byKey = new Map(scored.map((r, j) => [keyOf(r, j), r]));
    const asSent = new Map(sent.map((r) => [sizedKey(r), r]));
    const results = current[i].results.map((r) => {
      const n = byKey.get(sizedKey(r));
      if (!n) return r;
      // Renamed or flagged as part of a flood while this score was out: that
      // is the newer word on it.
      const before = asSent.get(sizedKey(r));
      if (before && (before.file.name !== r.file.name || (batchReasonsOf(r) && !batchReasonsOf(before)))) return r;
      const override = r.file.hash && !r.size_variant ? spamUserOverrides.get(r.file.hash) : undefined;
      return {
        ...r,
        spam_rating: override?.spamRating ?? n.spam_rating,
        is_spam: override?.isSpam ?? n.is_spam,
        spam_reasons: override?.reasons ?? n.spam_reasons,
        spam_reason_details: override?.reasons ? undefined : n.spam_reason_details,
        batch_reasons: batchReasonsOf(n) ?? batchReasonsOf(r) ?? r.batch_reasons,
      };
    });
    const next = [...current];
    next[i] = { ...current[i], results };
    applied = true;
    return next;
  });
  if (applied) searchRowPatchEpoch.update((n) => n + 1);
}

/**
 * Rows per `rescore_search_results` call.
 *
 * The backend caps one call at 15,000 and chunks its own scoring so it cannot
 * sit on the spam lock; this is the other half of that, because the payload
 * crosses IPC and both `JSON.stringify` on the way out and the parse on the
 * way back run on the thread that draws the window. A whole tab is up to
 * `MAX_TAB_RESULTS` rows of several hundred bytes each — megabytes in one
 * blocking call. Split, the same rows cost the same total work in slices the
 * frame budget can absorb, and the tab updates as each lands instead of all
 * at the end.
 *
 * Safe to split because this pass looks at one row at a time: the command
 * deliberately scores without batch statistics, so a chunk boundary cannot
 * change a verdict.
 */
const RESCORE_IPC_CHUNK = 1_000;

async function rescoreRowsIntoTab(tabId: string, query: string, rows: SearchResult[]) {
  for (let i = 0; i < rows.length; i += RESCORE_IPC_CHUNK) {
    const sent = rows.slice(i, i + RESCORE_IPC_CHUNK).map((r) =>
      r.batch_reasons && !batchReasonsOf(r)
        ? { ...r, spam_reason_details: [...(r.spam_reason_details ?? []), ...r.batch_reasons] }
        : r);
    applyRescoredRows(tabId, sent, await rescoreSearchResults(sent, query));
  }
}

/** Re-score every open tab after spam settings change (SF8). Honors per-hash
 *  user mark/unmark overrides so an explicit classification is not overwritten.
 *  With `which`, only the rows it picks are sent. */
async function rescoreOpenTabs(which?: (r: SearchResult) => boolean) {
  const tabs = get(searchTabs);
  // Active tab first, so the one the user is looking at is corrected before the
  // work for up to nineteen others they cannot see. Each call is a full re-pass
  // over that tab's results against every learned spam name, so fanning all of
  // them out at once was the heaviest thing a single settings change could ask
  // the backend to do.
  const activeId = get(activeSearchTabId);
  const ordered = [...tabs].sort((a, b) =>
    a.id === activeId ? -1 : b.id === activeId ? 1 : 0,
  );
  for (const tab of ordered) {
    const rows = which ? tab.results.filter(which) : tab.results;
    if (rows.length === 0) continue;
    try {
      await rescoreRowsIntoTab(tab.id, tab.query, rows);
    } catch (e) {
      console.error('Failed to rescore search results:', e);
    }
  }
}

let openTabsRescoreTimer: ReturnType<typeof setTimeout> | null = null;
let openTabsRescoreAll = false;

/**
 * Re-score every open tab once a burst of changes to the learned data settles,
 * so ten files unmarked in a row cost one pass rather than ten. A change that
 * can only pull scores down passes `onlyScored`, which leaves out the rows with
 * no score to lose; one that can raise them re-scores every row.
 */
function rescoreOpenTabsSoon(onlyScored: boolean) {
  openTabsRescoreAll ||= !onlyScored;
  if (openTabsRescoreTimer !== null) clearTimeout(openTabsRescoreTimer);
  openTabsRescoreTimer = setTimeout(() => {
    openTabsRescoreTimer = null;
    const all = openTabsRescoreAll;
    openTabsRescoreAll = false;
    void rescoreOpenTabs(all ? undefined : (r) => r.is_spam || r.spam_rating > 0);
  }, SPAM_MARK_RESCORE_DEBOUNCE_MS);
}

/**
 * After a spam mark is taken back, by Undo or by marking the file not spam.
 * What the mark taught went into every search run since, in any tab, so every
 * open tab is re-scored, not only the one the mark was made in.
 */
export function rescoreTabsAfterSpamUnmark() {
  rescoreOpenTabsSoon(true);
}

/**
 * Re-score the tab a spam mark was made in, which is what marking one row is
 * for: the backend learns the filename, the name with the query words removed,
 * the size and the source IPs, and every one of those is a rule about *other*
 * rows. Without this the user marks the obvious fake and its nine siblings sit
 * there unflagged until the next search.
 *
 * eMule does exactly this — `CSearchList::MarkFileAsSpam` learns, then
 * `RecalculateSpamRatings(nSearchID, bExpectHigher, bExpectLower, ...)` re-rates
 * that one search — including the part that keeps it affordable: a mark can
 * only push scores up, so rows already flagged cannot change and are skipped;
 * an unmark can only pull them down, so rows already clean are skipped. Only
 * the rows whose verdict can actually move are sent.
 *
 * Coalesced, because eMule marks a whole selection and re-rates once
 * (`CSearchListCtrl::OnCommand`, MP_MARKASSPAM) while our context menu marks
 * one row per click. A burst of marks in both directions leaves nothing safely
 * skippable, so that case re-scores the lot.
 */
const SPAM_MARK_RESCORE_DEBOUNCE_MS = 400;
let spamMarkRescoreTimer: ReturnType<typeof setTimeout> | null = null;
let spamMarkRescorePending: { tabId: string; expectHigher: boolean; expectLower: boolean } | null = null;

export function rescoreTabAfterSpamMark(tabId: string, marked: 'spam' | 'not-spam') {
  if (!tabId) return;
  const expectHigher = marked === 'spam';
  if (spamMarkRescorePending && spamMarkRescorePending.tabId === tabId) {
    spamMarkRescorePending.expectHigher ||= expectHigher;
    spamMarkRescorePending.expectLower ||= !expectHigher;
  } else {
    // A mark in another tab supersedes rather than queues: the pending one was
    // for a list the user has moved on from, and the new tab is the one they
    // are looking at.
    spamMarkRescorePending = { tabId, expectHigher, expectLower: !expectHigher };
  }
  if (spamMarkRescoreTimer !== null) clearTimeout(spamMarkRescoreTimer);
  spamMarkRescoreTimer = setTimeout(() => {
    spamMarkRescoreTimer = null;
    const pending = spamMarkRescorePending;
    spamMarkRescorePending = null;
    if (pending) void runSpamMarkRescore(pending);
  }, SPAM_MARK_RESCORE_DEBOUNCE_MS);
}

async function runSpamMarkRescore(pending: {
  tabId: string;
  expectHigher: boolean;
  expectLower: boolean;
}) {
  const tab = get(searchTabs).find((t) => t.id === pending.tabId);
  if (!tab || tab.results.length === 0) return;
  const { expectHigher, expectLower } = pending;
  // Marks in both directions coalesced into this pass, so nothing is safely
  // skippable and the whole list is re-scored. Running the filter below on both
  // expectations at once excluded *every* row instead — a flagged row fails the
  // first test, an unflagged row fails the second — so the re-rating this
  // function exists for silently did nothing whenever a mark was followed by a
  // correcting unmark.
  const candidates =
    expectHigher && expectLower
      ? tab.results
      : tab.results.filter(
          (r) => !(r.is_spam && expectHigher) && !(!r.is_spam && expectLower),
        );
  if (candidates.length === 0) return;
  try {
    await rescoreRowsIntoTab(tab.id, tab.query, candidates);
  } catch (e) {
    console.error('Failed to rescore search results after a spam mark:', e);
  }
}

/** After Settings resets learned spam data: drop in-session marks and rescore open tabs. */
export async function notifySpamFilterReset() {
  spamUserOverrides.clear();
  spamFilterEpoch.update((n) => n + 1);
  if (openTabsRescoreTimer !== null) clearTimeout(openTabsRescoreTimer);
  openTabsRescoreTimer = null;
  openTabsRescoreAll = false;
  await rescoreOpenTabs();
}

/** After the learned spam data drops its verdict on `fileHash`, a spam mark
 *  or a not-spam one: drop this session's mark of it, which would otherwise
 *  keep its rows as they were, and rescore. */
export function notifySpamVerdictRemoved(fileHash: string) {
  spamUserOverrides.delete(fileHash);
  spamUserOverrides.delete(fileHash.toLowerCase());
  spamUserOverrides.delete(fileHash.toUpperCase());
  spamFilterEpoch.update((n) => n + 1);
  rescoreOpenTabsSoon(false);
}

export async function initSearchStore() {
  if (initialized) return;

  initialized = true;
  const myEpoch = storeEpoch;
  const registered: UnlistenFn[] = [];
  try {
    // `search-results` events are coalesced per request id across one
    // animation frame via the module-level `pendingByRequest`/`scheduleFlush`
    // (see above). A global-phase KAD/server search streams dozens of small
    // batches back-to-back; buffering folds them into one merge per tab per
    // frame instead of an O(N·B) rebuild per event.
    registered.push(await listen<{ request_id: number; results: SearchResult[]; renamed?: number[] }>('search-results', (event) => {
      const requestId = validRequestId(event.payload?.request_id);
      if (requestId === null) return;
      const incoming = event.payload.results;
      if (!Array.isArray(incoming)) return;
      // A leg still running for a stopped, superseded or closed search: no tab
      // will take these, so there is nothing to buffer or flush.
      if (!hasRequest(requestId) || stoppingSearchRequests.has(requestId)) return;
      if (dev) {
        const origins = new Set(incoming.map((r) => r.result_origin).filter(Boolean));
        if (origins.size > 0) {
          console.debug(`[search-results] req=${requestId} count=${incoming.length} origins=${[...origins].join(', ')}`);
        }
      }
      for (const i of event.payload.renamed ?? []) {
        if (incoming[i]) noteRename(requestId, incoming[i]);
      }
      const existing = pendingByRequest.get(requestId);
      if (existing) {
        // In-place concat beats recreating the array — the buffer is
        // internal, and we clear it at flush time.
        for (const r of incoming) existing.push(r);
      } else {
        pendingByRequest.set(requestId, incoming.slice());
      }
      scheduleFlush();
    }));
    registered.push(await listen<{ request_id: number; can_search_more?: boolean }>('search-complete', (event) => {
      const requestId = validRequestId(event.payload?.request_id);
      if (requestId === null) return;
      stoppingSearchRequests.delete(requestId);
      const canSearchMore = event.payload?.can_search_more === true && !replacedSearchRequests.has(requestId);
      // Flush any buffered `search-results` for this request synchronously
      // before flipping `isSearching` off — otherwise the spinner could
      // disappear while the last batch of results is still queued for the
      // next animation frame, and the UI would briefly show "done with
      // N results" where N is missing the final chunk.
      if (pendingByRequest.has(requestId)) {
        flushSearchResults();
      }
      const activeId = get(activeSearchTabId);
      updateTabs((tabs) => {
        const next = updateTabByRequestId(tabs, requestId, (t) => ({ ...t, isSearching: false, progress: null, canSearchMore }));
        return next === tabs ? tabs : settleIdleTabs(next, activeId);
      });
      rescoreRenamed(requestId);
    }));
    registered.push(await listen<{ request_id: number; nodes_contacted: number; results_so_far: number; phase: string }>(
      'search-progress',
      (event) => {
        const requestId = validRequestId(event.payload?.request_id);
        if (requestId === null) return;
        updateTabs((tabs) =>
          updateTabByRequestId(tabs, requestId, (t) => {
            if (!t.isSearching) return t;
            const phase = typeof event.payload?.phase === 'string' ? event.payload.phase : '';
            const nodes = validCount(event.payload?.nodes_contacted);
            const found = validCount(event.payload?.results_so_far);
            // A walk reports every second whether or not it moved, and a new
            // tab object re-derives the page's whole list.
            const p = t.progress;
            if (p && p.nodes_contacted === nodes && p.results_so_far === found && p.phase === phase) {
              return withNotice(t, phase);
            }
            return withNotice({
              ...t,
              progress: { nodes_contacted: nodes, results_so_far: found, phase },
            }, phase);
          }),
        );
      },
    ));
    registered.push(await listen<{ request_id: number; notice: string }>('search-notice', (event) => {
      const requestId = validRequestId(event.payload?.request_id);
      const notice = event.payload?.notice;
      if (requestId === null || typeof notice !== 'string') return;
      // Not gated on `isSearching`: a server that never answered is only
      // known to have not answered as its leg ends, which can be the end.
      updateTabs((tabs) => updateTabByRequestId(tabs, requestId, (t) => withNotice(t, notice)));
    }));
  } catch (e) {
    for (const u of registered) u();
    if (myEpoch === storeEpoch) initialized = false;
    console.error('Failed to initialize search store listeners:', e);
    throw e;
  }
  if (myEpoch !== storeEpoch) {
    // `cleanupSearchStore` ran while we were still registering (dev HMR
    // remount / rapid re-init). Unlisten what we just added rather than
    // adopting orphaned listeners into an already-torn-down store.
    for (const u of registered) u();
    return;
  }
  unlisteners.push(...registered);
  lastSpamSettingsKey = spamSettingsKey(get(appSettings));
  unsubSettings = appSettings.subscribe((s) => {
    const key = spamSettingsKey(s);
    if (key === lastSpamSettingsKey) return;
    lastSpamSettingsKey = key;
    if (key === null) return;
    void rescoreOpenTabs();
  });
}

export function cleanupSearchStore() {
  storeEpoch++;
  for (const unlisten of unlisteners) unlisten();
  unlisteners = [];
  unsubSettings?.();
  unsubSettings = null;
  lastSpamSettingsKey = null;
  initialized = false;
  // Cancel any scheduled result flush so a stale rAF/timeout can't merge a
  // buffered batch into the freshly-cleared tabs after teardown/re-init.
  if (flushRaf !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(flushRaf);
  if (flushTimeout !== null) clearTimeout(flushTimeout);
  flushRaf = null;
  flushTimeout = null;
  flushScheduled = false;
  pendingByRequest.clear();
  // The tab it was going to re-score is about to be dropped, and the overrides
  // it honours are cleared below.
  if (spamMarkRescoreTimer !== null) clearTimeout(spamMarkRescoreTimer);
  spamMarkRescoreTimer = null;
  spamMarkRescorePending = null;
  if (openTabsRescoreTimer !== null) clearTimeout(openTabsRescoreTimer);
  openTabsRescoreTimer = null;
  openTabsRescoreAll = false;
  continuedSearchRequests.clear();
  stoppingSearchRequests.clear();
  for (const timer of searchTimeouts.values()) clearTimeout(timer);
  searchTimeouts.clear();
  searchInvokeSettled.clear();
  spamUserOverrides.clear();
  spamFilterEpoch.update((n) => n + 1);
  // Save the tabs before dropping them, and leave the emptied store unsaved.
  // The init-failure screen runs this and then offers Retry, which is a
  // reload: its `pagehide` persisted the empty list, deleting the saved tabs
  // the reload was going to restore.
  persistSearch();
  searchTabs.set([]);
  activeSearchTabId.set(null);
  // The `.set()` calls above synchronously fire `markDirty()`, which arms
  // `settleTimer` and flips `restartCopyDirty`. Cancel both so a 3 s timer
  // doesn't persist the empty store and wipe localStorage after teardown.
  if (settleTimer !== null) {
    clearTimeout(settleTimer);
    settleTimer = null;
  }
  persistDirty = false;
  restartCopyDirty = false;
  searchPageView.tabId = null;
  searchPageView.barQuery = null;
  searchPageView.filterText = null;
  searchPageView.checked = [];
  searchPageView.scrollByTab.clear();
}
