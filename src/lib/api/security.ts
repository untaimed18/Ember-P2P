import { invoke } from '@tauri-apps/api/core';
import * as m from '$lib/paraglide/messages';
import { getLocale } from '$lib/paraglide/runtime';
import type { AntiLeechSnapshot, AntiLeechReplaceResult } from '$lib/types';
import { isServer } from '$lib/runtime';
import { pickAndUpload } from '$lib/runtime/web/files';

export interface IpFilterEntry {
  start_ip: string;
  end_ip: string;
  description: string;
  hits: number;
}

export interface IpFilterStats {
  enabled: boolean;
  block_private: boolean;
  /** False while an enabled filter has not finished (or failed) loading ranges. */
  ranges_ready: boolean;
  range_count: number;
  /** Rows matching the current query, before offset/limit. */
  matched_count?: number;
  total_hits: number;
  entries: IpFilterEntry[];
}

export interface IpFilterStatsQuery {
  query?: string;
  sort?: 'range' | 'hits' | 'description';
  sortAsc?: boolean;
  offset?: number;
  limit?: number;
}

export type IpFilterApplyOutcome = 'applied' | 'deferred' | 'failed';

export interface IpFilterApplyResult {
  outcome: IpFilterApplyOutcome;
  entryCount: number;
}

export interface SecurityPolicyState {
  loaded: boolean;
  resetRequired: boolean;
  /** `databaseReplaced`: the bans are gone already, with a damaged database. */
  scope: { resetBans: boolean; resetReputation: boolean; databaseReplaced: boolean };
}

export async function getSecurityPolicyState(): Promise<SecurityPolicyState> {
  return invoke('get_security_policy_state');
}

export async function acknowledgeSecurityPolicyReset(): Promise<void> {
  return invoke('acknowledge_security_policy_reset');
}

export async function getIpFilterStats(opts?: IpFilterStatsQuery): Promise<IpFilterStats> {
  return invoke('get_ip_filter_stats', {
    query: opts?.query ?? '',
    sort: opts?.sort ?? 'hits',
    sortAsc: opts?.sortAsc ?? false,
    offset: opts?.offset ?? 0,
    limit: opts?.limit ?? 256,
  });
}

export async function addIpFilterRange(
  startIp: string,
  endIp: string,
  description: string
): Promise<void> {
  return invoke('add_ip_filter_range', { startIp, endIp, description });
}

export async function removeIpFilterRange(startIp: string, endIp: string): Promise<void> {
  return invoke('remove_ip_filter_range', { startIp, endIp });
}

export async function setIpFilterEnabled(enabled: boolean): Promise<void> {
  return invoke('set_ip_filter_enabled', { enabled });
}

export async function setBlockPrivateIps(blockPrivate: boolean): Promise<void> {
  return invoke('set_block_private_ips', { blockPrivate });
}

export async function downloadAndLoadIpfilter(): Promise<IpFilterApplyResult> {
  return invoke('download_and_load_ipfilter');
}

/** Where the installed IP filter came from and when. `fromDefault` is false
 *  for a list installed from a file or another URL, which the automatic
 *  updates leave alone. `updatedAt` is unix seconds, 0 when unknown.
 *  `failedAt` is when the last automatic update failed, 0 when none has since
 *  one worked; `refused` when that was over a list that cannot be right. */
export interface IpFilterUpdateInfo {
  autoUpdate: boolean;
  fromDefault: boolean;
  updatedAt: number;
  failedAt: number;
  refused: boolean;
}

export async function getIpFilterUpdateInfo(): Promise<IpFilterUpdateInfo> {
  return invoke('get_ip_filter_update_info');
}

/** The Auto-update switch: refresh the default list once it is a day old. */
export async function setIpFilterAutoUpdate(enabled: boolean): Promise<void> {
  return invoke('set_ip_filter_auto_update', { enabled });
}

/**
 * Download and load an ipfilter from a user-supplied URL.
 *
 * Complements `downloadAndLoadIpfilter` (fixed default URL) and
 * `pickAndImportIpfilterFile` (local file). Used for corporate / alternate
 * ipfilter distributions that aren't covered by the bundled default.
 * The backend validates the URL (DNS resolved, public-IP only, host
 * pinned), caps the response at 128 MiB, auto-extracts zip archives,
 * atomically writes to `ipfilter.dat`, and re-enables the filter.
 *
 * Returns a structured live-apply outcome; errors are reserved for download,
 * validation, and persistence failures.
 */
export async function updateIpfilterFromUrl(url: string): Promise<IpFilterApplyResult> {
  // The language of the question the backend asks; the words are its own.
  return invoke('update_ipfilter_from_url', { url, locale: getLocale() });
}

/** A range the user added or removed by hand. */
export interface IpFilterEdit {
  startIp: string;
  endIp: string;
  description: string;
}

export async function getIpFilterEdits(): Promise<{ added: IpFilterEdit[]; removed: IpFilterEdit[] }> {
  return invoke('get_ip_filter_edits');
}

/** Put back a range the user `removed`, or take back one they added. */
export async function undoIpFilterEdit(startIp: string, endIp: string, removed: boolean): Promise<void> {
  return invoke('undo_ip_filter_edit', { startIp, endIp, removed });
}

/** Make a new Secure Identification key in place of one that cannot be read.
 *  It is used from the next start. */
export async function replaceUnreadableIdentityKey(): Promise<void> {
  return invoke('replace_unreadable_identity_key');
}

/**
 * Opens a native picker in the Rust core and imports the chosen IP filter.
 *
 * The dialog deliberately lives in the backend: choosing a file there is the
 * user's authorization, whereas a path sent over IPC is not. Resolves to `null`
 * when the user dismisses the picker.
 */
export async function pickAndImportIpfilterFile(): Promise<IpFilterApplyResult | null> {
  if (isServer) {
    const upload = await pickAndUpload('.dat,.txt,.gz,.zip,.p2p,.p2b');
    return upload ? invoke('import_ipfilter_upload', { upload }) : null;
  }
  return invoke('pick_and_import_ipfilter_file', { title: m.picker_ipfilter(), filter: m.picker_filter_ipfilter() });
}

// ----- Anti-leech client filter ------------------------------------

export async function getAntileechPatterns(): Promise<AntiLeechSnapshot> {
  return invoke('get_antileech_patterns');
}

export async function setAntileechPatterns(patterns: string[]): Promise<AntiLeechReplaceResult> {
  return invoke('set_antileech_patterns', { patterns });
}

export async function setAntileechEnabled(enabled: boolean): Promise<void> {
  return invoke('set_antileech_enabled', { enabled });
}

export async function resetAntileechToDefaults(): Promise<AntiLeechSnapshot> {
  return invoke('reset_antileech_to_defaults');
}
