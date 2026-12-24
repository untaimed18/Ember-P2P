/**
 * The room a confirmation on the Channels page is about, as it was when the
 * dialog opened.
 *
 * A join or a create that finishes under an open dialog selects its own room,
 * so a confirmation that read the selection could be answered for a room it
 * had not named. What a dialog says and what it does both come from these.
 */
export interface RoomTarget {
  id: string;
  name: string;
}

/** A member of that room, with the label they had in its member list. */
export interface MemberTarget extends RoomTarget {
  pubkey: string;
  label: string;
}

export function roomTarget(
  room: { channel_id: string; name: string } | null | undefined,
): RoomTarget | null {
  return room ? { id: room.channel_id, name: room.name } : null;
}

/** Whether this device is still in the room: it can be left, removed or
 *  deleted by its owner while a dialog about it is open. */
export function stillInRoom(
  rooms: readonly { channel_id: string; in_room: boolean; deleted: boolean }[],
  id: string,
): boolean {
  return rooms.some((room) => room.channel_id === id && room.in_room && !room.deleted);
}

/** A confirmation's text under the room's name, for the ones whose wording
 *  does not say which room they mean. */
export function aboutRoom(target: RoomTarget | null, body: string): string {
  const name = target?.name.trim();
  return name ? `${name}\n\n${body}` : body;
}
