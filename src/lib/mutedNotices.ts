import { get } from 'svelte/store';
import { setNoticeMuted } from '$lib/api/settings';
import { appSettings, setAppSettings } from '$lib/stores/settings';
import { addToast, removeToast, setToastMute, toasts } from '$lib/stores/toast';
import type { AppSettings } from '$lib/types';
import * as m from '$lib/paraglide/messages';

/**
 * Warnings that come back at every start while what they report lasts: the
 * offer of the connection check, UPnP not forwarding the ports, and the UDP
 * port taken by something else. The first one is news; the tenth is not, so
 * each offers "Don't show again". The names are `MUTABLE_NOTICES` in
 * `types.rs`.
 */
export const MUTABLE_NOTICES = ['doctor_offer', 'upnp_failed', 'udp_port_fallback'] as const;
export type MutableNotice = (typeof MUTABLE_NOTICES)[number];

export function isNoticeMuted(notice: MutableNotice, settings: AppSettings | null = get(appSettings)): boolean {
  return settings?.muted_notices?.includes(notice) === true;
}

/** Notices on screen now, by toast id. */
const live = new Map<number, MutableNotice>();
let unwatch: (() => void) | null = null;

/** Take down a notice muted after it went up: from another of its toasts, or
 *  by settings that were still loading when it was shown. */
function watchSettings() {
  if (unwatch) return;
  unwatch = appSettings.subscribe((settings) => {
    for (const [id, notice] of live) {
      if (!isNoticeMuted(notice, settings)) continue;
      live.delete(id);
      removeToast(id);
    }
  });
}

/**
 * Raise a notice with `show`, which returns the toast's id, unless the user
 * asked not to see it again; the toast offers that. Returns the id, or -1 when
 * nothing was shown.
 */
export function showMutableNotice(notice: MutableNotice, show: () => number): number {
  if (isNoticeMuted(notice)) return -1;
  const id = show();
  if (id < 0) return id;
  const onScreen = new Set(get(toasts).map((t) => t.id));
  for (const shown of live.keys()) {
    if (!onScreen.has(shown)) live.delete(shown);
  }
  live.set(id, notice);
  setToastMute(id, () => void muteNotice(notice));
  watchSettings();
  return id;
}

export async function muteNotice(notice: MutableNotice): Promise<void> {
  try {
    setAppSettings(await setNoticeMuted(notice, true));
  } catch (e) {
    console.warn('Could not hide the notice', e);
    addToast('error', m.notice_mute_failed(), 8000);
  }
}

/** The muted notices this build knows, in the order Settings lists them. */
export function mutedNotices(settings: AppSettings | null): MutableNotice[] {
  return MUTABLE_NOTICES.filter((notice) => isNoticeMuted(notice, settings));
}

export function noticeLabel(notice: MutableNotice): string {
  switch (notice) {
    case 'doctor_offer': return m.notice_label_doctor_offer();
    case 'upnp_failed': return m.notice_label_upnp_failed();
    case 'udp_port_fallback': return m.notice_label_udp_port_fallback();
  }
}
