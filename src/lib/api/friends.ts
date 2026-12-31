import { invoke } from '@tauri-apps/api/core';
import * as m from '$lib/paraglide/messages';
import type { FriendStatus } from '$lib/types';
import { isServer } from '$lib/runtime';
import { pickAndUpload, saveOffered } from '$lib/runtime/web/files';

export interface FriendInfo {
  user_hash: string;
  /** The name to show: the user's label when they set one, else the name the
   *  friend chose. */
  nickname: string;
  /** The user's own label for this friend; empty when they set none. */
  alias: string;
  /** The name the friend chose, as their last verified session said. */
  self_name: string;
  added_at: number;
  last_ip: string;
  last_port: number;
  last_seen: number;
  mutual: boolean;
  /** They removed us and have not added us back: our side is one-sided, and
   *  nothing more can be sent to them. */
  removed_you?: boolean;
  /** Their Ember last said it shows replies, edits and reactions. */
  chat_v2?: boolean;
}

export interface BlockedInfo {
  user_hash: string;
  /** Last known name, copied out of the friend or request row before
   *  blocking deleted it. Empty if none was ever recorded. */
  nickname: string;
  blocked_at: number;
}

export interface FriendRequestInfo {
  /** So many wait that some new ones are turned away. The same on each. */
  list_full?: boolean;
  sender_hash: string;
  sender_nickname: string;
  received_at: number;
  /**
   * True iff the request arrived on a secure-v2 session, whose
   * Noise IK handshake proved the peer holds the Ember key
   * behind `sender_hash`.
   *
   * False for a request that came in on a plain eD2K upload or
   * download session: the advertised pubkey may bind to the
   * hash, but that pair is public and can be replayed, so it
   * proves nothing. The Friends page then shows an "Unverified"
   * badge and users should only accept if they recognise the
   * requester.
   */
  verified: boolean;
}

/**
 * Delivery state of an outbound message. Received messages are always
 * `delivered`; only messages we sent can be waiting or abandoned.
 */
export type ChatDelivery = 'delivered' | 'queued' | 'failed';

export interface ChatMessage {
  id: number;
  direction: 'sent' | 'received';
  message: string;
  timestamp: number;
  read: boolean;
  delivery: ChatDelivery;
  /** The friend has opened this outbound message. Incoming rows are false. */
  seen?: boolean;
  /** When this disappearing message is deleted, in Unix seconds, once its
   *  timer has started (at delivery for ours, when read for theirs). */
  expires_at?: number | null;
  /** The message id (hex) a reply, an edit or a reaction names. Every sent
   *  message has one; a received one has one when the friend's Ember sent it. */
  msg_id?: string | null;
  /** The id of the message this one answers. */
  reply_to?: string | null;
  /** When it was last edited, in Unix seconds. */
  edited_at?: number | null;
  /** Our reaction to it, and the friend's: codes from 1 to 20. */
  my_reaction?: number | null;
  their_reaction?: number | null;
  /** Queued, with a copy waiting on the server for the friend to collect. */
  on_server?: boolean;
  /** Its text could not be opened: `message` is only a placeholder. */
  unavailable?: boolean;
}

/** A disappearing message whose timer just started. */
export interface ChatExpiry {
  id: number;
  expires_at: number;
}

export interface ChatSendResult {
  delivery: ChatDelivery;
  /** Durable row id for queued sends, and for one an earlier try had delivered;
   *  null when the message was delivered live, which an event tells of. */
  id: number | null;
  /** The queued message's id, which a reply, an edit or a reaction names. */
  msg_id?: string | null;
}

export async function getFriends(): Promise<FriendInfo[]> {
  return invoke('get_friends');
}

/** `nameIsTheirs`: the name is one the peer goes by (a room nickname, an eD2K
 *  name) rather than one the user typed, so it only stands in for theirs and
 *  never becomes the user's label. */
export async function addFriend(
  userHashHex: string,
  nickname?: string,
  nameIsTheirs = false,
): Promise<void> {
  return invoke('add_friend', { userHashHex, nickname: nickname || null, nameIsTheirs });
}

export async function removeFriend(userHashHex: string): Promise<void> {
  return invoke('remove_friend', { userHashHex });
}

/** Remove them and refuse anything further from that identity. Unlike
 *  `removeFriend`, the decision survives: they cannot request their way
 *  back in. Deletes the chat history, same as removal. */
export async function blockFriend(userHashHex: string): Promise<void> {
  return invoke('block_friend', { userHashHex });
}

/** Lift a block. Does not restore the friendship — the two have to add
 *  each other again. */
export async function unblockFriend(userHashHex: string): Promise<void> {
  return invoke('unblock_friend', { userHashHex });
}

export async function getBlockedFriends(): Promise<BlockedInfo[]> {
  return invoke('get_blocked_friends');
}

/** True when chat history is sealed because its encryption key could not be
 *  recovered. Everything else in the app works; conversations read as
 *  unavailable and sending fails until the key file is restored. */
export async function isChatLocked(): Promise<boolean> {
  return invoke('is_chat_locked');
}

/** Set the user's label for a friend; an empty one goes back to their own name. */
export async function updateFriendNickname(userHashHex: string, nickname: string): Promise<void> {
  return invoke('update_friend_nickname', { userHashHex, nickname });
}

/** Our current `ember3:` Friend Code. */
export async function getMyEmberHash(): Promise<string> {
  return invoke('get_my_ember_hash');
}

/** Mint a new intro secret, invalidating every Friend Code shared so far.
 *  Resolves with the new code. */
export async function resetFriendCode(): Promise<string> {
  return invoke('reset_friend_code');
}

/**
 * Send a message. Resolves with `queued` rather than rejecting when the friend
 * is unreachable — the message is stored and flushed on the next session.
 */
export async function sendChatMessage(
  userHashHex: string,
  message: string,
  replyTo?: string | null,
  /** The message id (hex) to send it under: the same for every try at one
   *  message, so that one which seemed to fail is not sent twice. */
  msgId?: string | null,
): Promise<ChatSendResult> {
  return invoke('send_chat_message', { userHashHex, message, replyTo: replyTo ?? null, msgId: msgId ?? null });
}

/** The message of a conversation with this message id, for the quote above a
 *  reply whose message is not loaded. `null` once it is gone. */
export async function getChatReplyTarget(friendHash: string, msgId: string): Promise<ChatMessage | null> {
  return invoke('get_chat_reply_target', { friendHash, msgId });
}

/** Change the text of a message we sent, within 15 minutes of sending it. */
export async function editChatMessage(userHashHex: string, id: number, message: string): Promise<void> {
  return invoke('edit_chat_message', { userHashHex, id, message });
}

/** React to a message the friend sent; 0 withdraws our reaction. */
export async function setChatReaction(userHashHex: string, id: number, reaction: number): Promise<void> {
  return invoke('set_chat_reaction', { userHashHex, id, reaction });
}

/** Drop one of our sent messages the outbox gave up on, after resending it. */
export async function discardFailedChatMessage(userHashHex: string, id: number): Promise<void> {
  return invoke('discard_failed_chat_message', { userHashHex, id });
}

export async function getChatMessages(friendHash: string, limit?: number, beforeId?: number): Promise<ChatMessage[]> {
  return invoke('get_chat_messages', { friendHash, limit: limit ?? 50, beforeId: beforeId ?? null });
}

/** Mark a conversation read. Returns the disappearing timers that reading
 *  started. */
export async function markMessagesRead(friendHash: string): Promise<ChatExpiry[]> {
  return invoke('mark_messages_read', { friendHash });
}

/** Tell every window and browser tab that one of a friend's file offers, or
 *  with no `fileHash` all of them, is no longer pending. */
export async function dismissFileOffer(userHash: string, fileHash?: string): Promise<void> {
  return invoke('dismiss_file_offer', { userHash, fileHash: fileHash ?? null });
}

/** Delete the whole conversation with a friend from this computer. */
export async function deleteChatHistory(userHashHex: string): Promise<void> {
  return invoke('delete_chat_history', { userHashHex });
}

/** Delete one message from this computer; a queued one is never sent. */
export async function deleteChatMessage(userHashHex: string, id: number): Promise<void> {
  return invoke('delete_chat_message', { userHashHex, id });
}

/** Live composing signal. Resolves even if the friend is offline — the packet is dropped. */
export async function sendChatTyping(userHashHex: string, typing: boolean): Promise<void> {
  return invoke('send_chat_typing', { userHashHex, typing });
}

/** Per friend: `[hash, unread, newest unread row id]`. A message stored after
 *  the count has a higher id, which is how a live bump is told apart from one
 *  the count already holds. */
export async function getUnreadMessageCounts(): Promise<[string, number, number][]> {
  return invoke('get_unread_message_counts');
}

/** Mark every friend conversation read but for disappearing messages not yet
 *  opened, whose timers start only when they are read. Returns what is left
 *  unread, as `getUnreadMessageCounts` does. */
export async function markAllChatsRead(): Promise<[string, number, number][]> {
  return invoke('mark_all_chats_read');
}

/**
 * Offer one of our shared files to a friend. Sends an invitation only — the
 * friend chooses whether to download it.
 */
export async function offerFileToFriend(userHashHex: string, fileHash: string): Promise<void> {
  return invoke('offer_file_to_friend', { userHashHex, fileHash });
}

/** Payload of the `ember:file-offer` event. */
export interface IncomingFileOffer {
  user_hash: string;
  file_hash: string;
  file_name: string;
  file_size: number;
  ember_file_hash?: string;
  /** The sender restricts this file to friends; our copy will be friends-only. */
  friends_only?: boolean;
}

/** Where a chat attachment is. See `network/chat_attach.rs` for who moves it. */
export type ChatAttachmentStatus =
  /** Sent while the friend could not be reached; offered once they can be. */
  | 'queued'
  | 'offered'
  | 'awaiting'
  | 'accepted'
  | 'active'
  | 'complete'
  | 'declined'
  | 'too_large'
  | 'busy'
  | 'not_allowed'
  | 'cancelled'
  | 'unreachable'
  | 'source_gone'
  | 'failed'
  | 'expired'
  /** Queued, but the friend was not reachable before it lapsed. */
  | 'undelivered';

/** One file sent in chat, in either direction. Also the `ember:attach-update`
 *  payload, so an event and a listed row can be merged by `xfer_id`. */
export interface ChatAttachment {
  xfer_id: string;
  user_hash: string;
  direction: 'sent' | 'received';
  name: string;
  size: number;
  transferred: number;
  status: ChatAttachmentStatus;
  created_at: number;
  /** A received file that finished and can be opened. */
  has_file: boolean;
  /** A program, shortcut or script, or one named like a document. */
  risky: boolean;
  /** Bumped each time the transfer is tried again; 0 on its first attempt. */
  attempt: number;
  /** "Try again" can do something for this row on this side. */
  retryable: boolean;
}

/** Statuses a transfer never leaves. */
export const CHAT_ATTACHMENT_TERMINAL: ReadonlySet<ChatAttachmentStatus> = new Set([
  'complete',
  'declined',
  'too_large',
  'busy',
  'not_allowed',
  'cancelled',
  'unreachable',
  'source_gone',
  'failed',
  'expired',
  'undelivered',
]);

/**
 * Fold an update into the attachment already shown. A row that has ended keeps
 * its ending: a list snapshot or a progress tick taken before it ended can
 * arrive after it, and nothing moves a transfer out of a terminal status.
 * Progress ticks carry no new status, so one that crosses a snapshot in flight
 * must not drag the bar backwards either.
 *
 * "Try again" is the one way out of an ending, and it starts a new attempt:
 * anything from a later attempt wins, and anything from an earlier one is late.
 */
export function mergeChatAttachment(prev: ChatAttachment, next: ChatAttachment): ChatAttachment {
  if (next.attempt !== prev.attempt) {
    return next.attempt > prev.attempt ? next : prev;
  }
  if (CHAT_ATTACHMENT_TERMINAL.has(prev.status) && !CHAT_ATTACHMENT_TERMINAL.has(next.status)) {
    return prev;
  }
  if (prev.status === 'active' && next.status === 'active') {
    return { ...next, transferred: Math.max(prev.transferred, next.transferred) };
  }
  return next;
}

/** Pick a file and offer it to a friend. `null` when the picker was closed. */
export async function pickAndSendChatAttachment(
  userHashHex: string,
): Promise<ChatAttachment | null> {
  if (isServer) {
    const upload = await pickAndUpload();
    return upload ? invoke('send_chat_attachment_upload', { userHashHex, upload }) : null;
  }
  return invoke('pick_and_send_chat_attachment', { userHashHex, title: m.picker_file_to_send() });
}

export async function respondChatAttachment(xferId: string, accept: boolean): Promise<void> {
  return invoke('respond_chat_attachment', { xferId, accept });
}

export async function cancelChatAttachment(xferId: string): Promise<void> {
  return invoke('cancel_chat_attachment', { xferId });
}

/** Try a transfer that ended without the file again, on the same card. */
export async function retryChatAttachment(xferId: string): Promise<void> {
  return invoke('retry_chat_attachment', { xferId });
}

export async function listChatAttachments(userHashHex: string): Promise<ChatAttachment[]> {
  return invoke('list_chat_attachments', { userHashHex });
}

/** Open a received file, or with `reveal` show it in its folder. */
export async function openChatAttachment(xferId: string, reveal: boolean): Promise<void> {
  return invoke('open_chat_attachment', { xferId, reveal });
}

/** emberd: save a received file to this browser's computer. */
export async function saveChatAttachment(xferId: string): Promise<void> {
  await saveOffered(await invoke<string>('save_chat_attachment', { xferId }));
}

export async function openChatFilesFolder(): Promise<void> {
  return invoke('open_chat_files_folder');
}

/** Narrow an `ember:attach-update` payload before it touches any state. */
export function parseChatAttachment(raw: unknown): ChatAttachment | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  const hex = (v: unknown, len: number) =>
    typeof v === 'string' && v.length === len && /^[0-9a-f]+$/.test(v) ? v : null;
  const xfer_id = hex(r.xfer_id, 32);
  const user_hash = hex(r.user_hash, 32);
  if (!xfer_id || !user_hash) return null;
  if (r.direction !== 'sent' && r.direction !== 'received') return null;
  const statuses: ChatAttachmentStatus[] = [
    'queued', 'offered', 'awaiting', 'accepted', 'active', 'complete', 'declined',
    'too_large', 'busy', 'not_allowed', 'cancelled', 'unreachable', 'source_gone', 'failed',
    'expired', 'undelivered',
  ];
  const status = statuses.find((s) => s === r.status);
  if (!status) return null;
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0);
  return {
    xfer_id,
    user_hash,
    direction: r.direction,
    name: typeof r.name === 'string' ? r.name.slice(0, 255) : '',
    size: num(r.size),
    transferred: num(r.transferred),
    status,
    created_at: num(r.created_at),
    has_file: r.has_file === true,
    risky: r.risky === true,
    attempt: Math.floor(num(r.attempt)),
    retryable: r.retryable === true,
  };
}

export async function retryFriendSearch(userHashHex: string): Promise<void> {
  return invoke('retry_friend_search', { userHashHex });
}

export async function isFriendDiscoverable(): Promise<boolean> {
  return invoke('is_friend_discoverable');
}

/** Whether the last rendezvous registration found this identity online on
 *  another device too. */
export async function isIdentityOnlineElsewhere(): Promise<boolean> {
  return invoke('is_identity_online_elsewhere');
}

/** Hex hashes of friends the backend currently considers online. Used to seed
 *  the online set at startup so friends don't all show offline until the next
 *  `ember:friend-online` transition. */
export async function getOnlineFriends(): Promise<string[]> {
  return invoke('get_online_friends');
}

/** Statuses of online friends that set one, by lowercase hex hash. An online
 *  friend missing from it is plain online. */
export async function getFriendStatuses(): Promise<Record<string, FriendStatus>> {
  return invoke('get_friend_statuses');
}

export interface IdleAwayInfo {
  /** Friends see us Away now because we have been idle. */
  active: boolean;
  /** This build can tell how long we have been idle at all. */
  supported: boolean;
}

export async function getIdleAway(): Promise<IdleAwayInfo> {
  return invoke('get_idle_away');
}

/** What a friend is asked to narrow their listing to, before its 1,000-file
 *  cap. A friend on a build before 1.8.0 answers in full instead. */
export interface BrowseFilterRequest {
  text: string;
  /** A type filter's name (`Audio`, `Archive`, `CD/DVD`, …), or null for any. */
  fileType: string | null;
}

export async function browseFriend(
  userHashHex: string,
  requestId: string,
  filter?: BrowseFilterRequest,
): Promise<void> {
  return invoke('browse_friend', { userHashHex, requestId, filter: filter ?? null });
}

export async function cancelBrowseFriend(
  userHashHex: string,
  requestId: string,
): Promise<void> {
  return invoke('cancel_browse_friend', { userHashHex, requestId });
}

export async function getFriendRequests(): Promise<FriendRequestInfo[]> {
  return invoke('get_friend_requests');
}

export async function acceptFriendRequest(senderHash: string): Promise<void> {
  return invoke('accept_friend_request', { senderHash });
}

export async function rejectFriendRequest(senderHash: string): Promise<void> {
  return invoke('reject_friend_request', { senderHash });
}

/** Decline every friend request waiting. */
export async function rejectAllFriendRequests(): Promise<void> {
  return invoke('reject_all_friend_requests');
}

/** A file a friend offered that waits for an answer. */
export interface WaitingFileOffer {
  user_hash: string;
  file_hash: string;
  file_name: string;
  file_size: number;
  ember_file_hash: string | null;
  friends_only: boolean;
}

/** The files friends have offered that wait for an answer, oldest first. */
export async function getFileOffers(): Promise<WaitingFileOffer[]> {
  return invoke('get_file_offers');
}

export interface BrowseFileEntry {
  hash: string;
  size: number;
  name: string;
  /** Optional 40-char hex AICH root when the peer includes it. */
  aich_hash?: string;
  /** Optional 64-char hex BLAKE3 digest when the peer includes it. */
  ember_file_hash?: string;
  /** Set when the friend restricts this file; a download of it stays friends-only. */
  friends_only?: boolean;
  /** The folder it is in, from its shared folder down, `/`-separated; only
   *  when the friend shows folders (1.8.0). */
  folder?: string;
  /** Playback length in seconds, when the friend knows it (1.8.0). */
  duration?: number;
  /** In kbps (1.8.0). */
  bitrate?: number;
  codec?: string;
}
