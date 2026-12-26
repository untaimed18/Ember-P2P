import { describe, expect, it } from 'vitest';
import {
  foldPresence,
  presenceOf,
  presentCount,
  ROOM_NOT_HEARD,
  roomHeardOf,
  type PresenceRow,
} from './channelPresence';

// The shipped values of `channel_presence_config`.
const windows = { mesh_fresh_secs: 150, dht_fresh_secs: 1200, silent_secs: 300 };
const T = 1_700_000_000;

const row = (over: Partial<PresenceRow> = {}): PresenceRow => ({
  is_self: false,
  banned: false,
  last_seen: T,
  live_seen: 0,
  signed_off_at: 0,
  ...over,
});

describe('presenceOf', () => {
  it('goes by how lately a member was seen', () => {
    const at = (now: number) => presenceOf(row(), ROOM_NOT_HEARD, windows, now);
    expect(at(T + 150)).toBe('online');
    expect(at(T + 151)).toBe('away');
    expect(at(T + 1200)).toBe('away');
    expect(at(T + 1201)).toBe('offline');
    expect(presenceOf(row({ last_seen: 0 }), ROOM_NOT_HEARD, windows, T)).toBe('offline');
  });

  it('shows a member who signed off as offline at once', () => {
    const closed = row({ live_seen: T, signed_off_at: T + 5 });
    expect(presenceOf(closed, { since: T, at: T + 5 }, windows, T + 5)).toBe('offline');
  });

  it('drops a live member after the short window while the room goes on', () => {
    const silent = row({ live_seen: T });
    expect(presenceOf(silent, { since: T, at: T + 300 }, windows, T + 300)).toBe('away');
    expect(presenceOf(silent, { since: T, at: T + 301 }, windows, T + 301)).toBe('offline');
  });

  it('keeps the wide window for a member known only from the DHT', () => {
    expect(presenceOf(row(), { since: T, at: T + 900 }, windows, T + 900)).toBe('away');
  });

  it('says nothing of a silence we were not there to hear', () => {
    const silent = row({ live_seen: T });
    // Nobody heard since: we lost the room.
    expect(presenceOf(silent, { since: T, at: T }, windows, T + 900)).toBe('away');
    // Heard again just now: they get the whole window from here.
    expect(presenceOf(silent, { since: T + 900, at: T + 900 }, windows, T + 900)).toBe('away');
  });

  it('says nothing of a silence in a large room, however long it is heard', () => {
    const silent = row({ live_seen: T });
    for (const now of [T + 301, T + 600, T + 1200]) {
      expect(presenceOf(silent, { since: now, at: now }, windows, now)).toBe('away');
    }
  });

  it('settles a silence by the stretch alone, as in a room of two', () => {
    // No row moves when the other one crashed: only the room's stretch does.
    const silent = row({ live_seen: T });
    const now = T + 345;
    expect(presenceOf(silent, { since: T, at: T }, windows, now)).toBe('away');
    const heard = roomHeardOf([{ room_heard_since: T, room_heard_at: now }]);
    expect(presenceOf(silent, heard, windows, now)).toBe('offline');
  });

  it('trusts a record well newer than what was last heard', () => {
    const unheard = row({ last_seen: T + 360, live_seen: T });
    expect(presenceOf(unheard, { since: T, at: T + 720 }, windows, T + 720)).toBe('away');
  });

  it('reads rows and windows from before the newer fields', () => {
    const plain: PresenceRow = { is_self: false, banned: false, last_seen: T };
    const older = { mesh_fresh_secs: 150, dht_fresh_secs: 1200 };
    expect(presenceOf(plain, ROOM_NOT_HEARD, older, T + 10)).toBe('online');
    expect(presenceOf(plain, ROOM_NOT_HEARD, older, T + 900)).toBe('away');
  });

  it('always has us here', () => {
    expect(presenceOf(row({ is_self: true, last_seen: 0 }), ROOM_NOT_HEARD, windows, T)).toBe('online');
  });
});

describe('presentCount', () => {
  it('counts everyone not offline and not banned', () => {
    const rows = [
      row({ is_self: true, last_seen: 0 }),
      row(),
      row({ last_seen: T - 600 }),
      row({ live_seen: T, signed_off_at: T + 1 }),
      row({ banned: true }),
      row({ last_seen: T - 5000 }),
    ];
    expect(presentCount(rows, ROOM_NOT_HEARD, windows, T + 1)).toBe(3);
  });
});

describe('foldPresence', () => {
  it('moves times forward only, and never past the clock', () => {
    const held = row({ live_seen: T });
    expect(foldPresence(held, { last_seen: T - 10, live_seen: T - 10, signed_off_at: 0 }, T)).toBe(held);
    const moved = foldPresence(held, { last_seen: T + 500, live_seen: T + 500, signed_off_at: 0 }, T + 20);
    expect(moved).toMatchObject({ last_seen: T + 20, live_seen: T + 20 });
  });

  it('takes a sign-off, and its end, from the backend', () => {
    const closed = foldPresence(row(), { last_seen: T + 5, live_seen: T, signed_off_at: T + 5 }, T + 6);
    expect(presenceOf(closed, ROOM_NOT_HEARD, windows, T + 6)).toBe('offline');
    // Back, by a clock that runs behind ours: the times alone do not show it.
    const back = foldPresence(closed, { last_seen: T + 5, live_seen: T, signed_off_at: 0 }, T + 40);
    expect(presenceOf(back, ROOM_NOT_HEARD, windows, T + 40)).toBe('online');
  });

  it('lets a chat line end a sign-off only by being newer', () => {
    const closed = row({ signed_off_at: T + 5 });
    expect(foldPresence(closed, { last_seen: T + 5 }, T + 10).signed_off_at).toBe(T + 5);
    expect(foldPresence(closed, { last_seen: T + 6 }, T + 10).signed_off_at).toBe(0);
  });
});

describe('roomHeardOf', () => {
  it('reads the stretch off any row, and none off an older backend', () => {
    expect(roomHeardOf([{ room_heard_since: 5, room_heard_at: 9 }])).toEqual({ since: 5, at: 9 });
    expect(roomHeardOf([{}])).toEqual(ROOM_NOT_HEARD);
    expect(roomHeardOf([])).toEqual(ROOM_NOT_HEARD);
  });
});
