import { get } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { holdReload, reloadHeld } from './reloading';

/** An element at the cursor: whether text is typed in it, and what it is in. */
function field(options: { text?: boolean; value?: string; draft?: boolean }) {
  return {
    matches: () => options.text !== false,
    closest: (selector: string) => (selector === '[data-keeps-draft]' && options.draft ? {} : null),
    value: options.value ?? '',
  };
}

const page = (activeElement: unknown, windows: Array<{ question: boolean }> = []) =>
  vi.stubGlobal('document', {
    activeElement,
    querySelectorAll: () => windows.map(({ question }) => ({ closest: () => (question ? {} : null) })),
  });

describe('a reload the page makes by itself', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('waits for what is typed where the cursor is', () => {
    page(null);
    expect(reloadHeld()).toBe(false);
    page(field({}));
    expect(reloadHeld(), 'nothing typed').toBe(false);
    page(field({ value: 'typed' }));
    expect(reloadHeld()).toBe(true);
    page(field({ value: 'typed', draft: true }));
    expect(reloadHeld(), 'kept across the reload').toBe(false);
    page(field({ value: 'on', text: false }));
    expect(reloadHeld(), 'a checkbox').toBe(false);
  });

  it('waits for a window, but not for the question emberd asks again', () => {
    page(null, [{ question: false }]);
    expect(reloadHeld()).toBe(true);
    page(null, [{ question: true }]);
    expect(reloadHeld()).toBe(false);
    page(null, [{ question: true }, { question: false }]);
    expect(reloadHeld()).toBe(true);
  });

  it('waits for whoever holds it', () => {
    let busy = true;
    const release = holdReload(() => busy);
    const broken = holdReload(() => { throw new Error('gone'); });
    expect(reloadHeld()).toBe(true);
    busy = false;
    expect(reloadHeld()).toBe(false);
    busy = true;
    release();
    broken();
    expect(reloadHeld()).toBe(false);
  });

  it('keeps the notices that were to stay', async () => {
    const kept = new Map<string, string>();
    vi.stubGlobal('sessionStorage', {
      getItem: (key: string) => kept.get(key) ?? null,
      setItem: (key: string, value: string) => void kept.set(key, value),
      removeItem: (key: string) => void kept.delete(key),
    });
    vi.resetModules();
    const before = await import('$lib/stores/toast');
    before.addToastToldOnce('warning', 'stays');
    before.removeToast(before.addToastToldOnce('warning', 'was closed'));
    before.addToast('error', 'may have passed', 0);
    before.addToast('info', 'passes');
    before.addActionToast('info', 'offers', { label: 'x', run: () => {} }, () => {}, 0);
    (await import('./reloading')).keepForReload();
    vi.resetModules();
    const after = await import('$lib/stores/toast');
    expect(get(after.toasts).map((t) => t.message)).toEqual(['stays']);
    vi.resetModules();
    expect(get((await import('$lib/stores/toast')).toasts), 'once').toEqual([]);
  }, 30_000);
});
