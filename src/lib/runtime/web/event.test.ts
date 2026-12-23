import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

class FakeSocket {
  static made: FakeSocket[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((message: { data: string }) => void) | null = null;
  onclose: ((close: { code: number }) => void) | null = null;
  constructor() {
    FakeSocket.made.push(this);
  }
}

describe('the event stream', () => {
  const reload = vi.fn();
  let stored: Map<string, string>;
  let authenticated: boolean;

  /** The page as a load leaves it: signed in, with one listener. */
  async function loadPage() {
    vi.resetModules();
    FakeSocket.made = [];
    const session = await import('./session');
    const events = await import('./event');
    await events.listen('anything', () => {});
    session.markSignedIn();
    expect(FakeSocket.made).toHaveLength(1);
    return events;
  }

  function latest(): FakeSocket {
    return FakeSocket.made[FakeSocket.made.length - 1];
  }

  beforeEach(() => {
    vi.useFakeTimers();
    reload.mockClear();
    stored = new Map();
    authenticated = true;
    vi.stubGlobal('window', {});
    vi.stubGlobal('location', { protocol: 'http:', host: 'box:4711', reload });
    vi.stubGlobal('WebSocket', FakeSocket);
    vi.stubGlobal('sessionStorage', {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => void stored.set(key, value),
    });
    // Not a real `Response`, whose body may wait on the timers faked here.
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ authenticated }) })));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  it('opens at the first try without a word', async () => {
    const events = await loadPage();
    latest().onopen?.();
    expect(get(events.eventsConnected)).toBe(true);
    expect(reload).not.toHaveBeenCalled();
  });

  it('says a failed first try and reloads once the stream opens', async () => {
    const events = await loadPage();
    latest().onclose?.({ code: 1006 });
    expect(get(events.eventsConnected)).toBe(false);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(FakeSocket.made).toHaveLength(2);
    expect(reload).not.toHaveBeenCalled();
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('does not reload over and over when every first try fails', async () => {
    await loadPage();
    latest().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1_000);
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);

    const events = await loadPage();
    latest().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1_000);
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);
    expect(get(events.eventsConnected)).toBe(true);

    // Up and then dropped, it reloads as it always did.
    latest().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1_000);
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(2);
  });

  it('never reloads while the stream never opens', async () => {
    const events = await loadPage();
    for (let attempt = 0; attempt < 5; attempt++) {
      latest().onclose?.({ code: 1006 });
      await vi.advanceTimersByTimeAsync(5_000);
    }
    expect(FakeSocket.made).toHaveLength(6);
    expect(get(events.eventsConnected)).toBe(false);
    expect(reload).not.toHaveBeenCalled();
  });

  it('goes back to the sign-in once when the session has ended', async () => {
    await loadPage();
    authenticated = false;
    latest().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(20_000);
    expect(FakeSocket.made).toHaveLength(1);
    expect(reload).toHaveBeenCalledTimes(1);
  });
});
