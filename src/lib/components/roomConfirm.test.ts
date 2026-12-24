import { describe, expect, it } from 'vitest';
import { aboutRoom, roomTarget, stillInRoom } from './roomConfirm';

describe('a room confirmation', () => {
  it('keeps the room it was opened for when the selection moves on', () => {
    let selected = { channel_id: 'a', name: 'Old room' };
    const target = roomTarget(selected);
    selected = { channel_id: 'b', name: 'New room' };
    expect(selected.channel_id).toBe('b');
    expect(target).toEqual({ id: 'a', name: 'Old room' });
    expect(roomTarget(null)).toBeNull();
  });

  it('knows when its room has gone', () => {
    const rooms = [
      { channel_id: 'here', in_room: true, deleted: false },
      { channel_id: 'left', in_room: false, deleted: false },
      { channel_id: 'deleted', in_room: true, deleted: true },
    ];
    expect(stillInRoom(rooms, 'here')).toBe(true);
    for (const id of ['left', 'deleted', 'unknown']) expect(stillInRoom(rooms, id)).toBe(false);
  });

  it('names its room above wording that does not', () => {
    expect(aboutRoom({ id: 'a', name: 'Lobby' }, 'Sure?')).toBe('Lobby\n\nSure?');
    expect(aboutRoom({ id: 'a', name: ' ' }, 'Sure?')).toBe('Sure?');
    expect(aboutRoom(null, 'Sure?')).toBe('Sure?');
  });
});
