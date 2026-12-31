import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('$app/environment', () => ({ browser: true }));

class FakeStorage {
  readonly kept = new Map<string, string>();
  get length() {
    return this.kept.size;
  }
  getItem(key: string) {
    return this.kept.get(key) ?? null;
  }
  setItem(key: string, value: string) {
    this.kept.set(key, value);
  }
  removeItem(key: string) {
    this.kept.delete(key);
  }
  clear() {
    this.kept.clear();
  }
}

describe('what a browser keeps once someone signed out', () => {
  let local: FakeStorage;
  let session: FakeStorage;
  let page: EventTarget;

  beforeEach(() => {
    vi.resetModules();
    local = new FakeStorage();
    session = new FakeStorage();
    page = Object.assign(new EventTarget(), { location: { search: '', pathname: '/' } });
    vi.stubGlobal('localStorage', local);
    vi.stubGlobal('sessionStorage', session);
    vi.stubGlobal('window', page);
    vi.stubGlobal('document', Object.assign(new EventTarget(), { visibilityState: 'visible' }));
  });
  afterEach(() => vi.unstubAllGlobals());

  it('is nothing about the person, and every choice only it holds', async () => {
    const about = {
      'search-recent-queries-v1': '["a film"]',
      'ember.searchTabs.saved.v1': '{}',
      'ember.chatTabs.v1': JSON.stringify({ tabs: [{ hash: 'ab', name: 'Ada' }], activeHash: 'ab' }),
      'library-filters-v1': '{"searchQuery":"a film"}',
      'transfers-filter': 'a film',
      'share-browser-last-path': '/srv/media',
    };
    const choices = {
      'ember-theme': 'dark',
      PARAGLIDE_LOCALE: 'de',
      'ember.channels.notify.v1': '{"a":"none"}',
      'ember.channels.favourites.v1': '["b"]',
      'ember.channels.hidden.v1': '["c"]',
      'ember.channels.carried.v1': '["d"]',
      'library-col-hidden': '[]',
    };
    for (const [key, value] of Object.entries({ ...about, ...choices })) local.setItem(key, value);
    session.setItem('ember.chatDrafts.reload.v1', '{"ab":"hello"}');
    const { chatTabs } = await import('$lib/stores/chatTabs');
    expect(get(chatTabs)).toHaveLength(1);

    const { forgetPerson } = await import('./forgetPerson');
    forgetPerson();
    // As the page goes, what is still in memory is written.
    page.dispatchEvent(new Event('pagehide'));
    for (const key of Object.keys(about)) expect(local.getItem(key) ?? '', key).not.toMatch(/film|Ada|srv/);
    for (const [key, value] of Object.entries(choices)) expect(local.getItem(key), key).toBe(value);
    expect(session.length).toBe(0);
    // The stores behind it take a while to load on a busy machine.
  }, 60_000);

  it('is cleared after signing out, not after a session ran out', async () => {
    const reload = vi.fn();
    vi.stubGlobal('location', { reload });
    const signIn = await import('$lib/runtime/web/session');
    expect(signIn.signedOutHere()).toBe(false);
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch'); }));
    await expect(signIn.logOut()).rejects.toMatch(/emberd/);
    expect(signIn.signedOutHere(), 'still signed in').toBe(false);
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{"ok":true}')));
    await signIn.logOut();
    expect(signIn.signedOutHere()).toBe(true);
    expect(reload).toHaveBeenCalledTimes(1);
    signIn.noteSignedOut(false);
    expect(signIn.signedOutHere()).toBe(false);
  }, 60_000);
});
