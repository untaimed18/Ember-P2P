import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

class FakeSocket {
  static made: FakeSocket[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((message: { data: string }) => void) | null = null;
  onclose: ((close: { code: number }) => void) | null = null;
  closed = false;
  constructor() {
    FakeSocket.made.push(this);
  }
  close() {
    this.closed = true;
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

  it('moves to the new session after a password change without a reload', async () => {
    const events = await loadPage();
    const session = await import('./session');
    const heard: unknown[] = [];
    const say = (ws: FakeSocket, payload: unknown) =>
      ws.onmessage?.({ data: JSON.stringify({ event: 'news', payload }) });
    const before = latest();
    before.onopen?.();
    await events.listen('news', (event) => void heard.push(event.payload));
    await session.changePassword('old', 'new');
    const after = latest();
    expect(after).not.toBe(before);
    say(before, 1);
    expect(before.closed).toBe(false);
    after.onopen?.();
    expect(before.closed).toBe(true);
    say(before, 2);
    say(after, 3);
    expect(heard).toEqual([1, 3]);
    // The old one's end is not news; the new one's is.
    before.onclose?.({ code: 4001 });
    expect(get(events.eventsConnected)).toBe(true);
    expect(reload).not.toHaveBeenCalled();
    authenticated = false;
    after.onclose?.({ code: 4001 });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('reconnects when another tab changed the password', async () => {
    await loadPage();
    latest().onopen?.();
    latest().onclose?.({ code: 4001 });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(reload).not.toHaveBeenCalled();
    expect(FakeSocket.made).toHaveLength(2);
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('stays on the page when a refusal arrives around a password change', async () => {
    await loadPage();
    latest().onopen?.();
    const session = await import('./session');
    let answer: (reply: unknown) => void = () => {};
    vi.stubGlobal('fetch', vi.fn((path: string) =>
      path === '/api/password'
        ? new Promise((resolve) => (answer = resolve))
        : Promise.resolve({ ok: true, status: 200, json: async () => ({ authenticated }) })));
    authenticated = false;
    const changed = session.changePassword('old', 'new');
    session.loggedOut();
    await vi.advanceTimersByTimeAsync(100);
    authenticated = true;
    answer({ ok: true, status: 200 });
    await changed;
    session.loggedOut();
    await vi.advanceTimersByTimeAsync(100);
    expect(reload).not.toHaveBeenCalled();
    authenticated = false;
    session.loggedOut();
    await vi.advanceTimersByTimeAsync(100);
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('puts the reload off while something would be lost, and says so', async () => {
    const events = await loadPage();
    const { holdReload } = await import('../reloading');
    let busy = true;
    holdReload(() => busy);
    const again = vi.fn();
    latest().onopen?.();
    await events.listen(events.RECONNECTED_EVENT, again);
    const drop = async () => {
      latest().onclose?.({ code: 1006 });
      await vi.advanceTimersByTimeAsync(5_000);
    };
    await drop();
    latest().onopen?.();
    expect(reload).not.toHaveBeenCalled();
    expect(get(events.reloadWaiting)).toBe(true);
    expect(get(events.eventsConnected)).toBe(true);
    expect(again).toHaveBeenCalledTimes(1);

    // Down again meanwhile: not even once free, or the page would be gone.
    await drop();
    busy = false;
    await vi.advanceTimersByTimeAsync(5_000);
    expect(reload).not.toHaveBeenCalled();
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('reloads by itself once what held it is done', async () => {
    await loadPage();
    const { holdReload } = await import('../reloading');
    let busy = true;
    holdReload(() => busy);
    latest().onopen?.();
    latest().onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1_000);
    latest().onopen?.();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(reload).not.toHaveBeenCalled();
    busy = false;
    await vi.advanceTimersByTimeAsync(2_000);
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('says that live updates are blocked, but not over a restart', async () => {
    const events = await loadPage();
    latest().onclose?.({ code: 1006 });
    // Not reachable at all: a restart, however long.
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch'); }));
    await vi.advanceTimersByTimeAsync(30_000);
    expect(get(events.eventsBlocked)).toBe(false);
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ authenticated }) })));
    for (let tries = 0; tries < 2; tries++) {
      await vi.advanceTimersByTimeAsync(5_000);
      latest().onclose?.({ code: 1006 });
    }
    expect(get(events.eventsBlocked)).toBe(true);
    await vi.advanceTimersByTimeAsync(5_000);
    latest().onopen?.();
    expect(get(events.eventsBlocked)).toBe(false);
  });

  it('blames no proxy for pages opened while emberd is down, and asks one at a time', async () => {
    const events = await loadPage();
    latest().onopen?.();
    const down = vi.fn(async () => { throw new TypeError('Failed to fetch'); });
    vi.stubGlobal('fetch', down);
    latest().onclose?.({ code: 1006 });
    for (let page = 0; page < 4; page++) await events.listen(`page ${page}`, () => {});
    await vi.advanceTimersByTimeAsync(60_000);
    expect(FakeSocket.made).toHaveLength(1);
    expect(get(events.eventsBlocked)).toBe(false);
    // After 1, 2 and 4 seconds, then every 5.
    expect(down.mock.calls.length).toBeLessThanOrEqual(15);
  });

  it('gives up a try that nothing answers', async () => {
    const events = await loadPage();
    const hangs = latest();
    await vi.advanceTimersByTimeAsync(19_000);
    expect(hangs.closed).toBe(false);
    await vi.advanceTimersByTimeAsync(2_100);
    expect(hangs.closed).toBe(true);
    expect(get(events.eventsConnected)).toBe(false);
    expect(latest()).not.toBe(hangs);
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('goes on asking when the session turns out to hold after all', async () => {
    const events = await loadPage();
    latest().onopen?.();
    // Signed out, says the first answer; not so, say the rest.
    const answers = [false];
    vi.stubGlobal('fetch', vi.fn(async () => ({
      ok: true, status: 200, json: async () => ({ authenticated: answers.shift() ?? true }),
    })));
    latest().onclose?.({ code: 4001 });
    expect(get(events.eventsConnected)).toBe(false);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(FakeSocket.made).toHaveLength(2);
    expect(reload).not.toHaveBeenCalled();
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('drops a stream that went silent, after a second look', async () => {
    const events = await loadPage();
    const first = latest();
    first.onopen?.();
    const alive = () => first.onmessage?.({ data: '{"event":"emberd:alive","payload":null}' });
    for (let minute = 0; minute < 10; minute++) {
      await vi.advanceTimersByTimeAsync(25_000);
      alive();
    }
    expect(first.closed).toBe(false);

    // As after a sleep: hours on the clock, then what waited is handed over.
    vi.setSystemTime(Date.now() + 3_600_000);
    await vi.advanceTimersByTimeAsync(10_000);
    alive();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(first.closed).toBe(false);

    vi.setSystemTime(Date.now() + 3_600_000);
    await vi.advanceTimersByTimeAsync(14_000);
    expect(first.closed).toBe(true);
    expect(get(events.eventsConnected)).toBe(false);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(latest()).not.toBe(first);
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('has whoever listens wait for the stream, but not for ever', async () => {
    const events = await loadPage();
    let listening = 0;
    const count = () => void (listening += 1);
    void events.listen('a', () => {}).then(count);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(listening).toBe(0);
    latest().onopen?.();
    await vi.advanceTimersByTimeAsync(0);
    expect(listening).toBe(1);

    const slow = await loadPage();
    void slow.listen('a', () => {}).then(count);
    await vi.advanceTimersByTimeAsync(3_000);
    expect(listening).toBe(2);
    // Open at last: what the page read meanwhile may be out of date.
    latest().onopen?.();
    expect(reload).toHaveBeenCalledTimes(1);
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
