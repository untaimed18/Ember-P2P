import { beforeEach, describe, expect, it, vi } from 'vitest';
import { writable } from 'svelte/store';

const nav = vi.hoisted(() => ({ goto: vi.fn(async () => {}) }));
const where = vi.hoisted(() => ({ path: '/search', chatWindow: false }));
vi.mock('$app/navigation', () => nav);
vi.mock('$app/stores', () => ({ page: writable({ url: new URL(`http://ember${where.path}`) }) }));
vi.mock('$lib/windowRole', () => ({ isChatWindow: () => where.chatWindow }));
vi.mock('$lib/api/settings', () => ({ getSettings: vi.fn() }));

import { page } from '$app/stores';
import { clearAppSettings, setAppSettings } from '$lib/stores/settings';
import type { AppSettings } from '$lib/types';
import { openTransfersAfterDownload } from './openTransfers';

function at(path: string) {
  (page as unknown as ReturnType<typeof writable>).set({ url: new URL(`http://ember${path}`) });
}

const withSwitch = (on: boolean) =>
  ({ open_transfers_on_download: on, settings_revision: Date.now() }) as unknown as AppSettings;

beforeEach(() => {
  nav.goto.mockClear();
  where.chatWindow = false;
  clearAppSettings();
  at('/search');
});

describe('opening Transfers after a download', () => {
  it('goes there once something started, with the switch on', () => {
    setAppSettings(withSwitch(true));
    openTransfersAfterDownload(3);
    expect(nav.goto).toHaveBeenCalledOnce();
    expect(nav.goto).toHaveBeenCalledWith('/transfers');
  });

  it('goes by the way a caller asks, so a deep link cannot raise a leave prompt', () => {
    setAppSettings(withSwitch(true));
    const quiet = vi.fn(async () => {});
    openTransfersAfterDownload(1, quiet);
    expect(quiet).toHaveBeenCalledWith('/transfers');
    expect(nav.goto).not.toHaveBeenCalled();
  });

  it('stays put with the switch off, or before settings are known', () => {
    openTransfersAfterDownload(1);
    setAppSettings(withSwitch(false));
    openTransfersAfterDownload(1);
    expect(nav.goto).not.toHaveBeenCalled();
  });

  it('stays put when nothing new started', () => {
    setAppSettings(withSwitch(true));
    openTransfersAfterDownload(0);
    expect(nav.goto).not.toHaveBeenCalled();
  });

  it('does nothing on Transfers already, or in the chat window', () => {
    setAppSettings(withSwitch(true));
    at('/transfers');
    openTransfersAfterDownload(1);
    at('/search');
    where.chatWindow = true;
    openTransfersAfterDownload(1);
    expect(nav.goto).not.toHaveBeenCalled();
  });
});
