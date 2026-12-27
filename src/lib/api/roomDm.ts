import { invoke } from '@tauri-apps/api/core';

/** A private conversation with one room member. */
export interface RoomDmThread {
  member_pubkey: string;
  name: string;
  /** `request`: they wrote first and wait for an answer. `open`: talking.
   *  `declined`: refused, for a while. */
  state: 'request' | 'open' | 'declined';
  /** What they said to us: nothing yet, `accepted` or `declined`. */
  peer_state: '' | 'accepted' | 'declined';
  /** The room it goes through. */
  channel_id: string;
  updated_at: number;
  unread: number;
  last_text: string;
  last_at: number;
  /** A room both are still in carries it. */
  can_send: boolean;
  /** The rooms that could carry it, the one it goes through first. */
  shared_rooms: string[];
  /** They are a friend: friend chat is the place to talk. */
  is_friend: boolean;
  /** Their `ember2:` friend code, for Add friend once no room carries the
   *  conversation; empty if their key has none. */
  friend_code: string;
}

export interface RoomDmMessage {
  message_id: string;
  member_pubkey: string;
  direction: 'in' | 'out';
  text: string;
  timestamp: number;
  /** Ours: `sending`, `delivered`, `failed`. Theirs: `received`. */
  status: 'sending' | 'delivered' | 'failed' | 'received';
  /** Its stored row, which orders messages sharing a timestamp; 0 for one
   *  not read back from storage. */
  seq: number;
  /** Its disappearing-message timer in seconds; 0 for none. */
  ttl_secs: number;
  /** When it goes, in seconds; 0 until its timer starts (delivery for ours,
   *  reading for theirs). */
  expires_at: number;
  /** Ours, left in their mailbox on the Rendezvous server to collect. */
  mailboxed: boolean;
}

export const ROOM_DM_MESSAGE_EVENT = 'ember:dm-message';
export const ROOM_DM_STATUS_EVENT = 'ember:dm-status';
export const ROOM_DM_THREAD_EVENT = 'ember:dm-thread';

export interface RoomDmMessageEvent {
  member_pubkey: string;
  name: string;
  message_id: string;
  text: string;
  timestamp: number;
  request: boolean;
  new_thread: boolean;
}

export interface RoomDmStatusEvent {
  member_pubkey: string;
  message_id: string;
  status: RoomDmMessage['status'];
  /** Set when one still sending was left in their mailbox. */
  mailboxed?: boolean;
}

export function listRoomDmThreads(): Promise<RoomDmThread[]> {
  return invoke('list_room_dm_threads');
}

/** The newest `limit` messages before the one at `before` (its timestamp) and
 *  `beforeSeq` (its row), or the newest of all. */
export function getRoomDmMessages(
  member: string,
  before?: number,
  limit?: number,
  beforeSeq?: number,
): Promise<RoomDmMessage[]> {
  return invoke('get_room_dm_messages', {
    member,
    before: before ?? null,
    beforeSeq: beforeSeq ?? null,
    limit: limit ?? null,
  });
}

export function sendRoomDm(member: string, text: string): Promise<RoomDmMessage> {
  return invoke('send_room_dm', { member, text });
}

export function answerRoomDmRequest(member: string, accept: boolean): Promise<void> {
  return invoke('answer_room_dm_request', { member, accept });
}

export function markRoomDmRead(member: string): Promise<void> {
  return invoke('mark_room_dm_read', { member });
}

export function deleteRoomDmThread(member: string): Promise<void> {
  return invoke('delete_room_dm_thread', { member });
}

/** Remove someone's request here and send them nothing: for a member being
 *  ignored, who then sees their messages go undelivered. */
export function dropRoomDmRequest(member: string): Promise<void> {
  return invoke('drop_room_dm_request', { member });
}

export function retryRoomDm(member: string, messageId: string): Promise<void> {
  return invoke('retry_room_dm', { member, messageId });
}

/** The timer what is sent to `member` goes with, in seconds; 0 for none. */
export function getRoomDmDisappear(member: string): Promise<number> {
  return invoke('get_room_dm_disappear', { member });
}

/** Choose the timer for what is sent to `member` from now on. */
export function setRoomDmDisappear(member: string, ttlSecs: number): Promise<void> {
  return invoke('set_room_dm_disappear', { member, ttlSecs });
}
