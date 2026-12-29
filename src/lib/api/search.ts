import { invoke } from '@tauri-apps/api/core';
import type { SearchResult, SpamExplanation, SpamReason, SpamStats, DownloadHistoryStats } from '$lib/types';
import { clampFilterBytes, clampMinSources } from '$lib/searchQuery';

export const SEARCH_METHODS = ['global', 'server', 'kad', 'ember'] as const;
export type SearchMethod = (typeof SEARCH_METHODS)[number];

export interface SearchFilters {
  fileType?: string;
  fileExtension?: string;
  minSize?: number;
  maxSize?: number;
  minAvailability?: number;
}

/**
 * Extra arguments a "find related files" search carries. `relatedHashes` turns
 * the connected eD2K server's leg of the search into eMule's native co-share
 * request; `excludeHashes` keeps the seed files out of their own results.
 */
export interface RelatedSearchArgs {
  relatedHashes?: string[];
  excludeHashes?: string[];
}

/** The least `search_files` waits for its reply, whatever the timeout setting:
 *  a KAD keyword search's whole run plus slack (`search_reply_wait_secs` in
 *  `commands/search.rs`). */
const SEARCH_REPLY_MIN_SECS = 75;
/** How much longer than the backend the page's watchdog waits, so the
 *  backend's own reply, carrying KAD's last rows, lands first. */
const SEARCH_WATCHDOG_SLACK_SECS = 5;

/** Seconds before the page gives up on a search and cancels it. */
export function searchWatchdogSecs(timeoutSecs: number): number {
  return Math.max(timeoutSecs, SEARCH_REPLY_MIN_SECS) + SEARCH_WATCHDOG_SLACK_SECS;
}

/** The numeric filters as `search_files` can deserialize them. A value its
 *  argument types refuse fails the whole search before it starts. */
export function wireNumericFilters(filters: SearchFilters | undefined) {
  return {
    minSize: clampFilterBytes(filters?.minSize) ?? null,
    maxSize: clampFilterBytes(filters?.maxSize) ?? null,
    minAvailability: clampMinSources(filters?.minAvailability) ?? null,
  };
}

export async function searchFiles(query: string, method: SearchMethod = 'global', requestId: number, fileType?: string, filters?: SearchFilters, related?: RelatedSearchArgs): Promise<SearchResult[]> {
  return invoke('search_files', {
    query,
    method,
    requestId,
    fileType: fileType || filters?.fileType || null,
    fileExtension: filters?.fileExtension || null,
    ...wireNumericFilters(filters),
    relatedHashes: related?.relatedHashes?.length ? related.relatedHashes : null,
    excludeHashes: related?.excludeHashes?.length ? related.excludeHashes : null,
  });
}

export const RELATION_KINDS = ['co_share', 'series', 'album', 'volume', 'title'] as const;
/** Why a related search believes results are related to the seed file. */
export type RelationKind = (typeof RELATION_KINDS)[number];

export interface RelatedProbe {
  kind: RelationKind;
  /** `null` for `co_share`, which the server answers from its own index
   *  rather than from a keyword query. */
  query: string | null;
}

export interface RelatedPlan {
  /** Combined keyword query, or `null` when the filename yielded nothing
   *  searchable and only the co-share request can produce results. */
  query: string | null;
  probes: RelatedProbe[];
  co_share_hashes: string[];
  exclude_hashes: string[];
  seed_label: string;
}

export interface RelatedSeed {
  hash?: string | null;
  name?: string | null;
  artist?: string | null;
  album?: string | null;
}

/**
 * Work out what "find related files" should search for, given the file(s) the
 * user pointed at. Plans only — runs no search. Rejects when nothing usable can
 * be derived, so callers should surface the error rather than open an empty tab.
 */
export async function planRelatedSearch(seeds: RelatedSeed[]): Promise<RelatedPlan> {
  return invoke('plan_related_search', { seeds });
}

/**
 * Whether the connected eD2k server advertises `SRV_TCPFLG_RELATEDSEARCH`, so a
 * related search has somewhere to put its co-share question. False when no
 * server is connected. Mirrors the condition eMule greys its menu item on.
 */
export async function relatedSearchSupported(): Promise<boolean> {
  return invoke('related_search_supported');
}

export async function cancelSearch(requestId: number): Promise<void> {
  return invoke('cancel_search', { requestId });
}

/** What Search More found to do: the eD2K servers it asked that the search had
 *  not reached, and whether it asked the connected server for more pages.
 *  `started` is false when there was nothing left to ask. */
export interface SearchMoreOutcome {
  started: boolean;
  /** Not started, but there is more to ask once a server is connected. */
  not_connected: boolean;
  servers: number;
  server_pages: boolean;
}

/** Continue the latest finished search where it stopped. New results stream
 *  into the same request id, and `search-complete` fires for it again. */
export async function searchMore(requestId: number): Promise<SearchMoreOutcome> {
  return invoke('search_more', { requestId });
}

export type Ed2kLinkFile = {
  name: string;
  size: number;
  hash: string;
  emberFileHash?: string | null;
  aichHash?: string | null;
};

export async function formatEd2kLink(
  name: string,
  size: number,
  fileHash: string,
  emberFileHash?: string | null,
): Promise<string> {
  return invoke('format_ed2k_link', {
    name,
    size,
    fileHash,
    emberFileHash: emberFileHash?.trim() ? emberFileHash.trim() : null,
  });
}

/** What saving a Library file's web sources kept (`SavedLibraryWebSources`). */
export interface SavedLibraryWebSources {
  /** The list now kept, as copied links will carry it. */
  saved: string[];
  /** Lines that can never be a web source, as typed. */
  refused: string[];
  /** Valid ones past the per-file cap of 5, left out. */
  over_limit: string[];
}

/** The web sources a Library file's copied links carry: added by hand, or kept
 *  from a finished download's mirrors. */
export async function getLibraryWebSources(fileHash: string): Promise<string[]> {
  return invoke('get_library_web_sources', { fileHash });
}

/** Replace a Library file's web sources with `urls` (one address each). */
export async function setLibraryWebSources(fileHash: string, urls: string[]): Promise<SavedLibraryWebSources> {
  return invoke('set_library_web_sources', { fileHash, urls });
}

/** Format many standard eD2K links in one IPC call (newline-separated). */
export async function formatEd2kLinks(files: Ed2kLinkFile[]): Promise<string> {
  return invoke('format_ed2k_links', { files });
}

/**
 * Build an ed2k link variant. When `aichHash` (40-char hex) is supplied it is
 * embedded as a base32 `h=` segment; when `emberFileHash` (64-char hex) is
 * supplied it is embedded as `eh=`; when `withSources` is true our reachable
 * endpoint is appended as a `sources,` segment (errors if firewalled).
 */
export async function buildEd2kLink(
  name: string,
  size: number,
  fileHash: string,
  opts: { aichHash?: string; emberFileHash?: string; withSources?: boolean } = {},
): Promise<string> {
  return invoke('build_ed2k_link', {
    name,
    size,
    fileHash,
    aichHash: opts.aichHash ?? null,
    emberFileHash: opts.emberFileHash ?? null,
    withSources: opts.withSources ?? false,
  });
}

export type Ed2kLinkInfo = {
  name: string;
  size: number;
  hash: string;
  aich?: string;
  ember?: string;
  /** The link's `s=` HTTP/HTTPS mirrors that can be used, if any. */
  web_sources?: string[];
  /** The people the link names as having the file, as `ip:port`. */
  sources?: string[];
};

export async function parseEd2kLink(link: string): Promise<Ed2kLinkInfo> {
  return invoke('parse_ed2k_link', { link });
}

export type Ed2kLinkBatch = {
  links: Ed2kLinkInfo[];
  /** Non-blank lines that were not a valid ed2k file link. */
  invalid: number;
  /** Non-blank lines left unread once the per-paste cap was reached. */
  skipped: number;
};

/**
 * Parse a pasted block of newline-separated ed2k links. Use this for anything
 * that comes off the clipboard: `parseEd2kLink` accepts a multi-line blob and
 * silently returns only the first link, because the later lines survive as
 * `|`-segments its tag loop ignores.
 */
export async function parseEd2kLinks(text: string): Promise<Ed2kLinkBatch> {
  return invoke('parse_ed2k_links', { text });
}

/** A batch's links with each file once, the first of its links kept: the
 *  same file pasted twice is one download. The parser lowercases hashes. */
export function distinctLinks(links: Ed2kLinkInfo[]): Ed2kLinkInfo[] {
  const seen = new Set<string>();
  return links.filter((link) => {
    if (seen.has(link.hash)) return false;
    seen.add(link.hash);
    return true;
  });
}

/** Which networks a source ask reached. A `false` leg had nowhere to send it. */
export type SourceAskOutcome = {
  kad: boolean;
  ember: boolean;
  /** The connected eD2k server, asked over TCP. */
  server: boolean;
  /** `server` is false only because that server was asked for this file in the last 15 minutes. */
  server_recent: boolean;
  /** The other eligible servers, asked over UDP. */
  server_udp: boolean;
};

/**
 * Ask every connected network for the sources of a transfer's file. Resolves
 * once the asks are away; what they find goes into the transfer itself and is
 * reported per network by `transfer:source-search` events.
 */
export async function findSources(
  transferId: string,
  fileHash: string,
  fileSize: number,
): Promise<SourceAskOutcome> {
  return invoke('find_sources', { transferId, fileHash, fileSize });
}

export async function findNotes(fileHash: string, fileSize: number): Promise<SearchResult[]> {
  return invoke('find_notes', { fileHash, fileSize });
}

/** Whether we have a note on this file out on KAD. */
export async function hasPublishedNote(fileHash: string): Promise<boolean> {
  return invoke('has_published_note', { fileHash });
}

/** A note of ours out on KAD. */
export type OwnNote = {
  file_hash: string;
  file_name: string | null;
  file_size: number | null;
  rating: number;
  comment: string;
  /** Unix seconds; 0 when it has yet to go out. */
  last_publish: number;
};

/** Every note Ember publishes for us, the latest first. */
export async function listPublishedNotes(): Promise<OwnNote[]> {
  return invoke('list_published_notes');
}

/** Stop publishing our note on this file. Copies already out expire within
 *  about a day. */
export async function removePublishedNote(fileHash: string): Promise<void> {
  return invoke('remove_published_note', { fileHash });
}

export async function publishNote(fileHash: string, rating: number, comment: string, fileName?: string, fileSize?: number): Promise<string> {
  return invoke('publish_note', { fileHash, rating, comment, fileName: fileName ?? null, fileSize: fileSize ?? null });
}

export async function markSpam(
  fileHash: string,
  fileName: string,
  fileSize: number,
  sourceAddresses: string[],
  searchQuery: string,
  serverIp?: string | null,
  resultOrigin?: string | null,
): Promise<PriorSpamVerdict> {
  return invoke('mark_spam', {
    fileHash,
    fileName,
    fileSize,
    sourceAddresses,
    searchKeywords: [],
    serverIp: serverIp ?? null,
    searchQuery: searchQuery || null,
    resultOrigin: resultOrigin ?? null,
  });
}

export async function markNotSpam(fileHash: string): Promise<void> {
  return invoke('mark_not_spam', { fileHash });
}

/** Where a hash stood before `markSpam`; `undoMarkSpam` puts it back there. */
export type PriorSpamVerdict = 'unmarked' | 'not_spam' | 'auto_not_spam' | 'spam';

export async function undoMarkSpam(fileHash: string, prior: PriorSpamVerdict): Promise<void> {
  return invoke('undo_mark_spam', { fileHash, prior });
}

/** Take back a spam mark, with what it taught, however long ago it was made. */
export async function unmarkSpam(fileHash: string): Promise<void> {
  return invoke('unmark_spam', { fileHash });
}

/** Stop trusting a file marked not spam, or a finished download. */
export async function forgetNotSpam(fileHash: string): Promise<void> {
  return invoke('forget_not_spam', { fileHash });
}

export async function getSpamStats(): Promise<SpamStats> {
  return invoke('get_spam_stats');
}

/** One of the learned lists `SpamStats` counts. */
export type LearnedSpamList = 'spam' | 'not_spam' | 'names' | 'source_ips';

export interface LearnedSpamEntry {
  /** The file's eD2K hash, for the file lists. */
  hash: string | null;
  /** A file's name, a learned name, or an address; empty for a file whose
   *  name is not known. */
  text: string;
  /** A file's size, when it is known. */
  size: number | null;
  /** A not-spam file trusted because it finished downloading, not marked. */
  downloaded: boolean;
}

export interface LearnedSpamPage {
  entries: LearnedSpamEntry[];
  /** How many entries match the query. */
  matched: number;
  /** How many entries the list holds. */
  total: number;
}

/** Entries of `list` whose name, address or hash holds `query`, newest
 *  first, `limit` (at most 500) from `offset`. */
export async function getLearnedSpam(
  list: LearnedSpamList,
  query: string,
  offset: number,
  limit: number,
): Promise<LearnedSpamPage> {
  return invoke('get_learned_spam', { list, query, offset, limit });
}

export async function explainSpamResult(
  fileHash: string,
  fileName: string,
  fileSize: number,
  sourceAddresses: string[],
  searchQuery: string,
  opts?: {
    serverIp?: string | null;
    rating?: number | null;
    resultOrigin?: string | null;
    batchFileHashes?: string[];
    batchFileNames?: string[];
    spamReasonDetails?: SpamReason[] | null;
  },
): Promise<SpamExplanation> {
  return invoke('explain_spam_result', {
    fileHash,
    fileName,
    fileSize,
    sourceAddresses,
    searchKeywords: [],
    serverIp: opts?.serverIp ?? null,
    searchQuery: searchQuery || null,
    rating: opts?.rating ?? null,
    resultOrigin: opts?.resultOrigin ?? null,
    batchFileHashes: opts?.batchFileHashes ?? null,
    batchFileNames: opts?.batchFileNames ?? null,
    spamReasonDetails: opts?.spamReasonDetails ?? null,
  });
}

export async function resetSpamFilter(): Promise<string> {
  return invoke('reset_spam_filter');
}

export async function rescoreSearchResults(
  results: SearchResult[],
  searchQuery: string,
): Promise<SearchResult[]> {
  return invoke('rescore_search_results', { results, searchKeywords: [], searchQuery: searchQuery || null });
}

export async function getDownloadHistoryStats(): Promise<DownloadHistoryStats> {
  return invoke('get_download_history_stats');
}

export async function getDownloadHistory(hashes: string[]): Promise<Record<string, string>> {
  return invoke('get_download_history', { hashes });
}

/** When each of `hashes` was first seen in search results here (unix seconds,
 *  keyed by lowercase hash). One not seen before is stamped now, unless search
 *  history is off. At most 5,000 a call. */
export async function getSearchFirstSeen(hashes: string[]): Promise<Record<string, number>> {
  return invoke('get_search_first_seen', { hashes });
}

export async function clearDownloadHistory(status: string): Promise<void> {
  return invoke('clear_download_history', { status });
}

/**
 * Remove a single download-history row by file hash.
 *
 * Complements `clearDownloadHistory(status)`, which wipes an entire
 * status bucket at once. This function is the per-row delete used by
 * the search-results context menu so users can "forget" an individual
 * stale or mistagged history entry (e.g. a `cancelled` row they want
 * the search view to stop flagging) without blowing away every other
 * entry of the same status.
 */
export async function removeDownloadHistoryEntry(fileHash: string): Promise<void> {
  return invoke('remove_download_history_entry', { fileHash });
}

/** Which of the download history `getDownloadHistoryEntries` lists. */
export type DownloadHistoryStatus = 'all' | 'completed' | 'cancelled';

export interface DownloadHistoryEntry {
  file_hash: string;
  /** Empty for a file whose name was not known. */
  file_name: string;
  file_size: number;
  status: 'completed' | 'cancelled';
  /** When it was last recorded, in Unix seconds. */
  timestamp: number;
}

export interface DownloadHistoryPage {
  entries: DownloadHistoryEntry[];
  /** How many entries match the status and the query. */
  matched: number;
}

/** History entries of `status` whose name or hash holds `query`, newest
 *  first, `limit` (at most 500) from `offset`. */
export async function getDownloadHistoryEntries(
  status: DownloadHistoryStatus,
  query: string,
  offset: number,
  limit: number,
): Promise<DownloadHistoryPage> {
  return invoke('get_download_history_entries', { status, query, offset, limit });
}
