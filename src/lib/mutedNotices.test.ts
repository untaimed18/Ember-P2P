import { afterEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';

const saved = vi.hoisted(() => ({ muted: [] as string[], revision: 1 }));
vi.mock('$lib/api/settings', () => ({
  getSettings: vi.fn(),
  setNoticeMuted: vi.fn(async (notice: string, muted: boolean) => {
    saved.muted = muted ? [...saved.muted, notice] : saved.muted.filter((n) => n !== notice);
    saved.revision += 1;
    return { muted_notices: saved.muted, settings_revision: saved.revision };
  }),
}));

import { appSettings, clearAppSettings, setAppSettings } from '$lib/stores/settings';
import { addToast, clearAllToasts, toasts } from '$lib/stores/toast';
import type { AppSettings } from '$lib/types';
import { isNoticeMuted, mutedNotices, showMutableNotice } from './mutedNotices';

const settingsWith = (muted: string[], revision = 1) =>
  ({ muted_notices: muted, settings_revision: revision }) as unknown as AppSettings;

afterEach(() => {
  clearAllToasts();
  clearAppSettings();
  saved.muted = [];
  saved.revision = 1;
});

describe('a notice that can be hidden', () => {
  it('shows with "Don\'t show again" until the user takes it', async () => {
    setAppSettings(settingsWith([]));
    const id = showMutableNotice('upnp_failed', () => addToast('warning', 'UPnP failed', 0));
    const [toast] = get(toasts);
    expect(toast.id).toBe(id);
    expect(toast.mute).toBeTypeOf('function');

    toast.mute!();
    await vi.waitFor(() => expect(isNoticeMuted('upnp_failed')).toBe(true));
    expect(get(toasts)).toEqual([]);
    expect(showMutableNotice('upnp_failed', () => addToast('warning', 'UPnP lost', 0))).toBe(-1);
    expect(get(toasts)).toEqual([]);
  });

  it('is taken down when settings that load late say it was hidden', () => {
    showMutableNotice('udp_port_fallback', () => addToast('warning', 'UDP moved', 6000));
    expect(get(toasts)).toHaveLength(1);
    setAppSettings(settingsWith(['udp_port_fallback']));
    expect(get(toasts)).toEqual([]);
  });

  it('leaves the other notices alone', () => {
    setAppSettings(settingsWith(['doctor_offer']));
    showMutableNotice('upnp_failed', () => addToast('warning', 'UPnP failed', 0));
    expect(get(toasts)).toHaveLength(1);
  });

  it('lists only the names this build knows, in order', () => {
    expect(mutedNotices(settingsWith(['udp_port_fallback', 'from_a_later_build', 'doctor_offer']))).toEqual([
      'doctor_offer',
      'udp_port_fallback',
    ]);
    expect(mutedNotices(null)).toEqual([]);
    expect(get(appSettings)).toBeNull();
  });
});
