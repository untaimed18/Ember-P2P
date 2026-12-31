import { invoke } from '@tauri-apps/api/core';
import * as m from '$lib/paraglide/messages';
import { addToastToldOnce } from '$lib/stores/toast';

/** emberd's "This server" section: how it was started (`server_overview`). */
export interface ServerOverview {
  version: string;
  config_file: string | null;
  data_folder: string;
  web_address: string;
  https: boolean;
  download_folder: string | null;
  shared_folders: string[];
  browse_under: string[];
  min_password_chars: number;
  /** A newer emberd that is out, once a daily look found one. */
  new_version: string | null;
}

export function readServerOverview(): Promise<ServerOverview | null> {
  return invoke<ServerOverview | null>('server_overview');
}

const NOTICED_KEY = 'emberd-version-noticed';

/** Whether this browser has yet to be told of `version`, noting that it is.
 *  Without storage to note it in, it is told each time. */
export function firstNoticeOf(version: string, storage: Pick<Storage, 'getItem' | 'setItem'> | null): boolean {
  try {
    if (storage?.getItem(NOTICED_KEY) === version) return false;
    storage?.setItem(NOTICED_KEY, version);
  } catch {
    // Told again next time.
  }
  return true;
}

/** Say once in this browser that a newer emberd is out. Settings > This
 *  server goes on saying it. */
export async function noteNewVersion(wanted: () => boolean): Promise<void> {
  try {
    const overview = await readServerOverview();
    if (!overview?.new_version || !wanted()) return;
    if (!firstNoticeOf(overview.new_version, typeof localStorage === 'undefined' ? null : localStorage)) return;
    addToastToldOnce('info', m.server_new_version({ version: overview.new_version, current: overview.version }));
  } catch (e) {
    console.error('Failed to ask emberd for a new version:', e);
  }
}
