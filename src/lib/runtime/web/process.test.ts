import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { relaunch } from './process';

type Answer = { ok: boolean; status: number; text: () => Promise<string> };

const answer = (status: number, text = ''): Answer => ({ ok: status === 200, status, text: async () => text });
const UP = answer(200, 'ok');
const STOPPED = answer(503, 'the network has stopped');
const PROXY = answer(503, '<html>Service Unavailable</html>');

describe('restarting emberd', () => {
  const reload = vi.fn();
  /** What `/api/health` says now; null for no answer at all. */
  let health: Answer | null;

  beforeEach(() => {
    vi.useFakeTimers();
    reload.mockClear();
    health = UP;
    vi.stubGlobal('location', { reload });
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url === '/api/restart') return UP;
      if (!health) throw new TypeError('no answer');
      return health;
    }));
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('reloads once the new one answers', async () => {
    const done = relaunch();
    health = null;
    await vi.advanceTimersByTimeAsync(5_000);
    expect(reload).not.toHaveBeenCalled();
    health = UP;
    await vi.advanceTimersByTimeAsync(1_000);
    await done;
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('waits for the old one to go, though it answers to the end', async () => {
    const done = relaunch();
    health = STOPPED;
    await vi.advanceTimersByTimeAsync(30_000);
    expect(reload).not.toHaveBeenCalled();
    health = null;
    await vi.advanceTimersByTimeAsync(2_000);
    health = UP;
    await vi.advanceTimersByTimeAsync(1_000);
    await done;
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('reloads for a new one that came back without a network', async () => {
    const done = relaunch();
    health = null;
    await vi.advanceTimersByTimeAsync(3_000);
    health = STOPPED;
    await vi.advanceTimersByTimeAsync(1_000);
    await done;
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it('does not take a proxy for emberd', async () => {
    const done = relaunch();
    health = PROXY;
    await vi.advanceTimersByTimeAsync(90_000);
    expect(reload).not.toHaveBeenCalled();
    health = UP;
    await vi.advanceTimersByTimeAsync(1_000);
    await done;
    expect(reload).toHaveBeenCalledTimes(1);
  });
});
