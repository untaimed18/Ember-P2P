/**
 * Who is in a room right now, as the Channels page draws it.
 *
 * The same rule as `member_presence` in `src-tauri/src/network/channel_presence.rs`,
 * which counts the rooms in the list: a change to one belongs in the other, or
 * the figure beside a room jumps when it is opened. It is kept here as well
 * because a roster on screen ages by the second and is not re-read for it.
 */

export type Presence = 'online' | 'away' | 'offline';

/** The windows, in seconds, from `channel_presence_config`. */
export interface PresenceWindows {
  mesh_fresh_secs: number;
  dht_fresh_secs: number;
  /** Absent from a backend that does not tell a silent member apart. */
  silent_secs?: number;
}

/** What presence reads of a member row. The optional fields are absent from a
 *  backend older than they are, and count as 0. */
export interface PresenceRow {
  is_self: boolean;
  banned: boolean;
  last_seen: number;
  live_seen?: number;
  signed_off_at?: number;
}

/** The unbroken stretch over which every member there would have been heard, as
 *  the backend judges it: it starts over when we lose the room, and has no
 *  length in a room too large to hear everybody in. */
export interface RoomHeard {
  since: number;
  at: number;
}

export const ROOM_NOT_HEARD: RoomHeard = { since: 0, at: 0 };

/** One row of an `ember:channel-presence` event. */
export interface PresenceDeltaRow {
  member_pubkey: string;
  last_seen: number;
  live_seen?: number;
  signed_off_at?: number;
}

/** The stretch as a member list carries it, the same on every row. */
export function roomHeardOf(
  rows: readonly { room_heard_since?: number; room_heard_at?: number }[],
): RoomHeard {
  const row = rows[0];
  return row ? { since: row.room_heard_since ?? 0, at: row.room_heard_at ?? 0 } : ROOM_NOT_HEARD;
}

/**
 * Which of three states to draw a member in.
 *
 * `online` is mesh-confirmed: they announced themselves on the live mesh, or
 * we verified a frame they signed, within a few beats. `away` is seen lately
 * with nothing to say they have gone, which is the strongest claim a
 * ten-minute DHT republish read by a lossy walk can support.
 *
 * Two things say that they have gone. A sign-off is their own word, and stands
 * until something newer of theirs arrives. Silence counts for a member we were
 * hearing live, but only over the stretch the backend says it means something
 * for: not when we have lost the room, nor in a large one, where most members
 * are heard only now and then. A member whose DHT record
 * is well newer than what we last heard is alive where we cannot hear them,
 * and keeps the wide window like one we never heard.
 */
export function presenceOf(
  row: PresenceRow,
  heard: RoomHeard,
  windows: PresenceWindows,
  nowSecs: number,
): Presence {
  if (row.is_self) return 'online';
  if ((row.signed_off_at ?? 0) > 0) return 'offline';
  const live = row.live_seen ?? 0;
  const seen = Math.max(row.last_seen, live);
  if (seen <= 0) return 'offline';
  const age = nowSecs - seen;
  if (age <= windows.mesh_fresh_secs) return 'online';
  if (age > windows.dht_fresh_secs) return 'offline';
  const silent = windows.silent_secs;
  if (
    silent !== undefined
    && live > 0
    && seen - live <= silent
    && heard.at - Math.max(seen, heard.since) > silent
  ) {
    return 'offline';
  }
  return 'away';
}

/** How many of a roster are in the room, us included: what `present_count`
 *  gives the room list. The whole roster is the wrong number to show, since it
 *  includes everyone who has ever been counted present, which in a public room
 *  is every visitor it has had. */
export function presentCount(
  rows: readonly PresenceRow[],
  heard: RoomHeard,
  windows: PresenceWindows,
  nowSecs: number,
): number {
  return rows.filter((row) => !row.banned && presenceOf(row, heard, windows, nowSecs) !== 'offline')
    .length;
}

/**
 * Fold one presence delta into a member row. Hands back the same row when
 * nothing moved.
 *
 * The times only ever move forward: a late batch must not walk a row back to an
 * older stamp than it already holds. They are held to `wallSecs` because not
 * every caller's stamp is bounded already. The backend clamps what it emits,
 * but a live chat line carries its author's own time, which may run up to
 * `CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS` ahead, and a future stamp would keep
 * the dot lit until the clock caught up *plus* the freshness window.
 *
 * A sign-off is taken as the backend says it stands. A delta that does not say,
 * from an older backend or a chat line, ends one only by being newer than it,
 * and there the author's own time is compared, as the sign-off's is.
 */
export function foldPresence<T extends PresenceRow>(
  row: T,
  delta: Omit<PresenceDeltaRow, 'member_pubkey'>,
  wallSecs: number,
): T {
  const lastSeen = Math.max(row.last_seen, Math.min(delta.last_seen, wallSecs));
  const wasLive = row.live_seen ?? 0;
  const live = Math.max(wasLive, Math.min(delta.live_seen ?? 0, wallSecs));
  const wasOff = row.signed_off_at ?? 0;
  const off = delta.signed_off_at ?? (delta.last_seen > wasOff ? 0 : wasOff);
  if (lastSeen === row.last_seen && live === wasLive && off === wasOff) return row;
  return { ...row, last_seen: lastSeen, live_seen: live, signed_off_at: off };
}
