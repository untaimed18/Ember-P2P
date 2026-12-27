import { describe, expect, it } from 'vitest';
import {
  EarlyRoomDeliveries,
  keepEdit,
  noteSlowModeWait,
  slowModeWaitUntil,
  stepSlowModeAnnouncer,
  takeKeptEdit,
  type SlowModeAnnouncer,
} from './conversationState';

describe('what a conversation keeps while another is open', () => {
  it('hands an unfinished edit back once, to its own conversation', () => {
    const edit = { id: 7, original: 'half', text: 'half a thou' };
    keepEdit('room', edit);
    expect(takeKeptEdit('other')).toBeNull();
    expect(takeKeptEdit('room')).toEqual(edit);
    expect(takeKeptEdit('room')).toBeNull();
  });

  it('goes on with what is left of a slow-mode wait', () => {
    noteSlowModeWait('room', 40_000);
    expect(slowModeWaitUntil('room', 30, 20_000)).toBe(40_000);
    expect(slowModeWaitUntil('other', 30, 20_000)).toBe(0);
    expect(slowModeWaitUntil('room', 5, 20_000), 'shortened since').toBe(25_000);
    expect(slowModeWaitUntil('room', 30, 40_000), 'over').toBe(0);
    noteSlowModeWait('room', 60_000);
    expect(slowModeWaitUntil('room', 0, 50_000), 'turned off since').toBe(0);
  });
});

describe('EarlyRoomDeliveries', () => {
  it('applies a report that beat the send to the row it names, once', () => {
    const early = new EarlyRoomDeliveries();
    expect(early.hold(7, 'failed', true)).toBe(true);
    const row = { id: 7, delivery: 'delivered', message: 'hi' };
    expect(early.apply(row)).toEqual({ ...row, delivery: 'failed' });
    expect(early.apply(row)).toBe(row);
    expect(early.size).toBe(0);
  });

  it('keeps nothing when no send is waiting to add the row', () => {
    const early = new EarlyRoomDeliveries();
    expect(early.hold(7, 'queued', false)).toBe(false);
    expect(early.size).toBe(0);
  });

  it('leaves other rows alone and forgets everything on a switch', () => {
    const early = new EarlyRoomDeliveries();
    early.hold(1, 'queued', true);
    const other = { id: 2, delivery: 'delivered' };
    expect(early.apply(other)).toBe(other);
    early.clear();
    expect(early.apply({ id: 1, delivery: 'delivered' }).delivery).toBe('delivered');
  });
});

describe('stepSlowModeAnnouncer', () => {
  const run = (steps: [string, boolean][]) => {
    let state: SlowModeAnnouncer = { key: 'room-a', waiting: false };
    return steps.map(([key, waiting]) => {
      const { next, say } = stepSlowModeAnnouncer(state, key, waiting);
      state = next;
      return say;
    });
  };

  it('speaks only the start and the end of a wait', () => {
    expect(
      run([
        ['room-a', true],
        ['room-a', true],
        ['room-a', true],
        ['room-a', false],
        ['room-a', false],
      ]),
    ).toEqual(['started', null, null, 'ready', null]);
  });

  it('does not call a wait over because the conversation changed', () => {
    expect(
      run([
        ['room-a', true],
        ['room-b', false],
        ['room-b', false],
        ['room-b', true],
      ]),
    ).toEqual(['started', 'clear', null, 'started']);
  });

  it('clears on a switch into a room already waiting, and says when that wait is over', () => {
    expect(run([['room-b', true], ['room-b', false]])).toEqual(['clear', 'ready']);
    expect(run([['room-b', true], ['room-b', true], ['room-b', false]])).toEqual(['clear', null, 'ready']);
  });
});
