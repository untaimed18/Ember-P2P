import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { isOwnClipboardText, noteOwnClipboardText } from './clipboardOwn';

describe('what Ember last copied', () => {
  let stored: Map<string, string>;
  let full: boolean;

  beforeEach(() => {
    stored = new Map();
    full = false;
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => {
        if (full) throw new Error('QuotaExceededError');
        stored.set(key, value);
      },
      removeItem: (key: string) => void stored.delete(key),
    });
  });
  afterEach(() => vi.unstubAllGlobals());

  it('is the newest copy, whichever window made it', () => {
    noteOwnClipboardText(' first ');
    expect(isOwnClipboardText('first')).toBe(true);
    const fromOtherWindow = [...stored];
    noteOwnClipboardText('second');
    stored = new Map(fromOtherWindow);
    expect(isOwnClipboardText('first')).toBe(true);
    expect(isOwnClipboardText('second')).toBe(false);
  });

  it('is not an older one left in storage that is full', () => {
    noteOwnClipboardText('old');
    full = true;
    noteOwnClipboardText('new');
    expect(isOwnClipboardText('new')).toBe(true);
    expect(isOwnClipboardText('old')).toBe(false);
  });

  it('is still known without any storage', () => {
    vi.stubGlobal('localStorage', undefined);
    noteOwnClipboardText('kept here');
    expect(isOwnClipboardText('kept here')).toBe(true);
  });
});
