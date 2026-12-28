import { describe, expect, it, vi } from 'vitest';
import { sendIdFor, settleSend, wentAfterAll } from './chatSendIds';

describe('chat send ids', () => {
  it('keeps the id of a message that is tried again, and of nothing else', () => {
    const first = sendIdFor('a', 'hi', null);
    expect(first).toMatch(/^[0-9a-f]{32}$/);
    expect(sendIdFor('a', 'hi', null)).toBe(first);
    expect(sendIdFor('b', 'hi', null)).not.toBe(first);
    expect(sendIdFor('a', 'hi', 'ff')).not.toBe(first);
    const second = sendIdFor('a', 'hello', null);
    expect(second).not.toBe(first);
    settleSend('a');
    expect(sendIdFor('a', 'hello', null)).not.toBe(second);
  });

  it('forgets one that went after all, and one tried long ago', () => {
    const id = sendIdFor('c', 'ok', null);
    expect(wentAfterAll('c', 'ff')).toBeNull();
    expect(wentAfterAll('c', id)).toEqual({ text: 'ok', replyTo: null });
    expect(wentAfterAll('c', id)).toBeNull();
    const next = sendIdFor('c', 'ok', null);
    expect(next).not.toBe(id);
    vi.useFakeTimers({ now: Date.now() + 10 * 60_000 });
    expect(sendIdFor('c', 'ok', null)).not.toBe(next);
    vi.useRealTimers();
  });
});
