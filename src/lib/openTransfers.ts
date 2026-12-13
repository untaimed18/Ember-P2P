import { get } from 'svelte/store';
import { goto } from '$app/navigation';
import { page } from '$app/stores';
import { appSettings } from '$lib/stores/settings';
import { isChatWindow } from '$lib/windowRole';

/**
 * Open the Transfers page after the user started `started` downloads, if
 * Settings asks for it (`open_transfers_on_download`). Called once per action,
 * a batch included, and only for downloads the user started: nothing Ember
 * queues on its own moves the window. A batch that started nothing (all
 * already queued, or in the library) stays where it is. `navigate` is for a
 * caller the user did not just click, such as a deep link, that must not make
 * a page with unsaved edits ask about leaving.
 */
export function openTransfersAfterDownload(
  started: number,
  navigate: (href: string) => Promise<void> = goto,
): void {
  if (started <= 0 || isChatWindow()) return;
  if (get(appSettings)?.open_transfers_on_download !== true) return;
  if (get(page).url.pathname.startsWith('/transfers')) return;
  void navigate('/transfers').catch((e) => console.warn('Could not open Transfers:', e));
}
