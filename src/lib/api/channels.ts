import { invoke } from '@tauri-apps/api/core';
import type { PresenceDeltaRow } from '$lib/channelPresence';
import * as m from '$lib/paraglide/messages';
import { isServer } from '$lib/runtime';
import { pickAndUpload, saveOffered } from '$lib/runtime/web/files';

export interface ChannelInfo {
  channel_id: string;
  pubkey: string;
  name: string;
  visibility: 'public' | 'private' | string;
  is_owner: boolean;
  topic: string;
  welcome: string;
  joined_at: number;
  last_active: number;
  /** Members in the room now, including this device; counted as `presentCount`
   *  in `$lib/channelPresence` counts an open room. */
  member_count: number;
  /** Everyone on this device's roster for the room, present or not, less the
   *  banned. Holds still as people come and go, so it is what rooms are
   *  ranked by. */
  roster_count: number;
  unread: number;
  you_are_banned: boolean;
  you_are_moderator: boolean;
  successor_id: string;
  predecessor_id: string;
  successor_nominee: string;
  claim_after_days: number;
  /** When the owner last republished; the claim window counts from here. */
  moderation_updated_at: number;
  /** This device is the nominee and the owner has been silent past the window. */
  can_claim: boolean;
  /** The room's key has rotated past what we hold, so new messages are unreadable. */
  key_behind: boolean;
  /** Owner's user pubkey, empty until a signed moderation record naming them arrives. */
  owner_pubkey: string;
  /** This device is currently inside the room. */
  in_room: boolean;
  /** Owner has permanently deleted this room. */
  deleted: boolean;
  /** The registry lists this room, which we do not own, as deleted, and no
   *  signed delete from its owner has been seen yet. It cannot be joined; it
   *  can be removed from the list. Absent from older backends. */
  deleted_by_owner?: boolean;
  /** Only the owner may hand out invites. A guard against a careless re-share,
   *  not against a member who patches their client — they hold the key too. */
  invites_owner_only: boolean;
  /** Seconds a member must wait between messages; 0 when slow mode is off. */
  slow_mode_secs: number;
  /** Only the owner and moderators may post. Enforced by each sender, like
   *  slow mode; reactions stay open. */
  announce_only: boolean;
  /** Wire ids of the owner's pinned messages, oldest pin first. */
  pinned_msg_ids: string[];
  /** The owner's default language code for the room, empty for none. Shown as
   *  a flag; nothing is filtered on it. */
  language: string;
  /** Lines sent here that this version cannot show because they need a newer
   *  Ember. Cleared by {@link dismissChannelNewerLines}. */
  newer_lines: number;
  /** The room's current key needs a newer Ember to open, so new messages stay
   *  locked until this device updates. Only ever set alongside `key_behind`. */
  newer_key: boolean;
  /** Members send this room's messages in an envelope only a newer Ember
   *  reads, so some never arrive here. Cleared with `newer_lines`. */
  newer_envelope: boolean;
}

/** Most messages a room can pin, mirroring `CHANNEL_PIN_MAX` in
 *  `src-tauri/src/network/ember/dht/publish.rs`. */
export const CHANNEL_PIN_MAX = 3;

/** One pinned message as the pin bar draws it. */
export interface ChannelPinInfo {
  msg_id: string;
  /** The line as this device holds it, or null when it has not arrived here. */
  message: ChannelReplyParent | null;
  /** Removed from this device, which the bar hides. */
  deleted: boolean;
}

/** Slow-mode delays an owner can pick, mirroring `SLOW_MODE_CHOICES` in
 *  `src-tauri/src/commands/channels.rs`. The backend refuses anything else, so
 *  the two lists have to agree. */
export const SLOW_MODE_CHOICES = [0, 5, 10, 30, 60, 300] as const;

export interface ChannelMemberInfo {
  member_pubkey: string;
  nickname: string;
  last_seen: number;
  /** When they were last heard live on the mesh this session, 0 if never.
   *  This and the three below are absent from older backends. */
  live_seen?: number;
  /** When they closed Ember, by their own clock; 0 while no sign-off stands. */
  signed_off_at?: number;
  /** The stretch over which every member there would have been heard, the same
   *  on every row; see `RoomHeard` in `$lib/channelPresence`. */
  room_heard_since?: number;
  room_heard_at?: number;
  banned: boolean;
  /** The ban is the owner's, which a moderator may not lift. Absent from
   *  older backends. */
  banned_by_owner?: boolean;
  is_self: boolean;
  moderator: boolean;
  /** BLAKE3(pubkey)[..16] hex, same identity friends use. Empty if the key is invalid. */
  ember_hash: string;
  /** The language the member publishes, a code from `CHANNEL_LANGUAGES`;
   *  empty when they publish none or run a build without it. */
  language: string;
  /** A second language they publish beside it; empty for none. */
  language2: string;
}

/** The windows the roster's presence dots are drawn with.
 *
 *  Read from the backend rather than declared here. The same numbers decide
 *  which members this device gossips to, so a copy in the UI is one that can
 *  drift from the one the protocol runs on. */
export interface ChannelPresenceConfig {
  /** Heard from on the live mesh within this many seconds: online. */
  mesh_fresh_secs: number;
  /** Heard from by any means within this many seconds: recently here. */
  dht_fresh_secs: number;
  /** Heard live and then silent for this many seconds, in a room that is still
   *  heard: offline. Absent from older backends. */
  silent_secs?: number;
  /** How often a member announces itself. */
  beat_secs: number;
}

/** Payload of `ember:channel-presence`: rows whose presence moved, none when
 *  only the stretch the room is heard over did.
 *
 *  Distinct from `ember:channel-members`, which means the roster changed shape
 *  and costs a full re-read. Presence moves far more often than membership
 *  does, so it travels as a delta. */
export interface ChannelPresenceDelta {
  channel_id: string;
  members: PresenceDeltaRow[];
  /** See {@link ChannelMemberInfo.room_heard_since}. */
  room_heard_since?: number;
  room_heard_at?: number;
  /** Somebody signed off or came back, which moves the room's count at once. */
  standing_changed?: boolean;
}

/** Whether an originated room line reached anybody. Received lines are always
 *  `delivered` — we have it, which is the whole claim. */
export type ChannelDelivery = 'delivered' | 'queued' | 'failed';

export interface ChannelMessageInfo {
  id: number;
  sender_pubkey: string;
  direction: 'sent' | 'received' | string;
  message: string;
  timestamp: number;
  read: boolean;
  /** When the author last revised this line, or 0 if they never did. */
  edited_at: number;
  /**
   * Wire identity of the line, shared by every member. Reactions and edits
   * arriving from the network name a message this way — the local row id is
   * meaningless to the peer that sent it — so the UI needs this to match them up.
   */
  msg_id: string;
  delivery: ChannelDelivery;
  /** Wire id of the message this one replies to, or null for a plain line.
   *  Signed by the author along with the text; `message` is the body alone. */
  reply_to: string | null;
  /** The parent was written by this device's identity — someone answering us,
   *  which notifications treat like a mention. False when the parent is not
   *  held here, since nothing else says who wrote it. */
  reply_to_me: boolean;
  /** The parent as this device holds it now, or null when it is not here. */
  reply_parent: ChannelReplyParent | null;
  /** The parent is missing because it was removed from this device, rather
   *  than never received. */
  reply_parent_deleted: boolean;
}

/** What a reply's quote needs of the message it answers. */
export interface ChannelReplyParent {
  /** Local row id, which is what the transcript pages and jumps by. */
  id: number;
  sender_pubkey: string;
  /** The start of the parent's text, formatting markers included. */
  excerpt: string;
}

/** Wire values for a reaction. `None` withdraws one. The rest of the curated
 *  set, and the glyph each code draws as, is in `$lib/channelReactions`. */
export const REACTION_NONE = 0;
export const REACTION_UP = 1;
export const REACTION_DOWN = 2;
export const REACTION_HEART = 3;

/** How many members hold one reaction on one line. */
export interface ChannelReactionTally {
  reaction: number;
  count: number;
  /** A few member keys, ours first when we are among them. May be shorter
   *  than `count`; the rest are summed into "and N others". */
  members: string[];
}

/** Reaction tally for one line, counted by the backend. */
export interface ChannelReactionInfo {
  msg_id: string;
  /** Curated reactions somebody holds, in code order. */
  reactions: ChannelReactionTally[];
  /** This device's own reaction, so its button can show as pressed. 0 is none.
   *  One per member: picking another replaces it. */
  mine: number;
}

export interface ChannelInviteInfo {
  uri: string;
  channel_id: string;
  name: string;
  private: boolean;
}

export interface GatheredChannelInfo {
  channel_id: string;
  pubkey: string;
  name: string;
  private: boolean;
  joined: boolean;
  /** Members announcing themselves right now, or null when we could not find
   *  out. A confirmed 0 is not the same as an unanswered probe. */
  member_count: number | null;
  /** Default language code from the room's signed listing, empty for none. */
  language: string;
  /** How many of those present are friends, when the size was read; null for
   *  a room whose size was not looked up, which a long directory leaves to
   *  all but its first rooms. */
  friends_present: number | null;
  /** Unix seconds this device first saw the listing: the walk's own time for
   *  one it had not seen before, null when not known (a cached or partial
   *  result). */
  listed_since: number | null;
}

export async function listChannels(): Promise<ChannelInfo[]> {
  return invoke('list_channels');
}

export async function createChannel(
  name: string,
  privateChannel: boolean,
  language: string | null = null,
): Promise<ChannelInviteInfo> {
  return invoke('create_channel', { name, private: privateChannel, language });
}

export async function joinChannel(uri: string): Promise<ChannelInfo> {
  return invoke('join_channel', { uri });
}

export async function enterChannel(channelId: string): Promise<ChannelInfo> {
  return invoke('enter_channel', { channelId });
}

export async function leaveChannel(channelId: string): Promise<void> {
  return invoke('leave_channel', { channelId });
}

/** Drop a room we have left off this device, along with its saved messages. */
export async function forgetChannel(channelId: string): Promise<void> {
  return invoke('forget_channel', { channelId });
}

export const CHANNEL_USERNAME_MIN = 2;
export const CHANNEL_USERNAME_MAX = 12;

/** Letters and numbers only; keeps the typed casing. */
export function sanitizeChannelUsernameInput(raw: string): string {
  return raw.replace(/[^A-Za-z0-9]/g, '').slice(0, CHANNEL_USERNAME_MAX);
}

export function isValidChannelUsername(raw: string): boolean {
  const trimmed = raw.trim();
  return (
    trimmed.length >= CHANNEL_USERNAME_MIN &&
    trimmed.length <= CHANNEL_USERNAME_MAX &&
    /^[A-Za-z0-9]+$/.test(trimmed) &&
    trimmed.toLowerCase() !== 'anonymous'
  );
}

export async function claimChannelUsername(name: string): Promise<string> {
  return invoke('claim_channel_username', { name });
}

export async function deleteOwnedChannel(channelId: string): Promise<void> {
  return invoke('delete_owned_channel', { channelId });
}

export async function getChannelInvite(channelId: string): Promise<ChannelInviteInfo> {
  return invoke('get_channel_invite', { channelId });
}

export async function listChannelMembers(channelId: string): Promise<ChannelMemberInfo[]> {
  return invoke('list_channel_members', { channelId });
}

export async function channelPresenceConfig(): Promise<ChannelPresenceConfig> {
  return invoke('channel_presence_config');
}

/** Name the room on screen so the backend walks its presence at the rate
 *  somebody watching it would expect. `null` when no room is open. */
export async function setChannelFocus(channelId: string | null): Promise<void> {
  return invoke('set_channel_focus', { channelId });
}

export async function getChannelMessages(
  channelId: string,
  limit?: number,
  beforeId?: number,
): Promise<ChannelMessageInfo[]> {
  return invoke('get_channel_messages', {
    channelId,
    limit: limit ?? 50,
    beforeId: beforeId ?? null,
  });
}

/**
 * Send a line to a room. `replyTo` is the wire id (`msg_id`) of a message in
 * the same room that this line answers; the backend refuses one it does not
 * hold with `channels_reply_target_invalid`. The reference is signed with the
 * text, and older Embers show the line as an ordinary message.
 */
export async function sendChannelMessage(
  channelId: string,
  message: string,
  replyTo?: string | null,
): Promise<ChannelMessageInfo> {
  return invoke('send_channel_message', { channelId, message, replyTo: replyTo ?? null });
}

/** Bytes a reply's signed reference adds to the frame a room line goes out in.
 *  Mirrors `CHAT_V2_REPLY_BYTES` in `src-tauri/src/network/ember/channel.rs`;
 *  every room line limit counts it, so a reply leaves this much less room. */
export const REPLY_REFERENCE_BYTES = 19;

/** The longest room line, in UTF-8 bytes of what was typed, that goes out.
 *  Its sealed frame has to fit one datagram through a relay hop, which stops
 *  well short of the 4096-byte text cap, and the backend refuses a longer one
 *  with `channels_message_too_long_to_send`. The frame carries the text as
 *  typed, emoji joiners included. A reply leaves `REPLY_REFERENCE_BYTES`
 *  less. Mirrors `CHANNEL_LINE_MAX_TEXT_BYTES` in
 *  `src-tauri/src/commands/channels.rs`. */
export const CHANNEL_LINE_MAX_TEXT_BYTES = 3704;

/** `CHANNEL_LINE_MAX_TEXT_BYTES` for a revision, whose frame also carries the
 *  line's original time. A revised reply keeps its reference, so it too
 *  leaves `REPLY_REFERENCE_BYTES` less. Mirrors `CHANNEL_EDIT_MAX_TEXT_BYTES`. */
export const CHANNEL_EDIT_MAX_TEXT_BYTES = 3693;

export async function markChannelMessagesRead(channelId: string): Promise<void> {
  return invoke('mark_channel_messages_read', { channelId });
}

/** The line left half-typed in a room, sealed with the chat key on disk.
 *  Empty when there is none or chat is locked. */
export async function getChannelDraft(channelId: string): Promise<string> {
  return invoke('get_channel_draft', { channelId });
}

/** Writes per room, chained so they land in the order they were made: each is
 *  its own blocking task on the backend, and a save that overtook the clear
 *  sent after it put a line already sent back as the draft. */
const draftWrites = new Map<string, Promise<void>>();

/** Keep a room's draft across restarts; an empty `text` drops it. */
export function setChannelDraft(channelId: string, text: string): Promise<void> {
  const write = (draftWrites.get(channelId) ?? Promise.resolve())
    .catch(() => {})
    .then(() => invoke<void>('set_channel_draft', { channelId, text }));
  draftWrites.set(channelId, write);
  void write.finally(() => {
    if (draftWrites.get(channelId) === write) draftWrites.delete(channelId);
  }).catch(() => {});
  return write;
}

/** Substring search over this device's stored history for one room. Local
 *  only — nothing is asked of the network. */
export async function searchChannelMessages(
  channelId: string,
  query: string,
  limit?: number,
): Promise<ChannelMessageInfo[]> {
  return invoke('search_channel_messages', { channelId, query, limit: limit ?? 50 });
}

/** Remove one message from this device. Does not propagate: the protocol has
 *  no redaction, so every other member keeps their copy. */
export async function deleteChannelMessage(
  channelId: string,
  messageId: number,
): Promise<void> {
  return invoke('delete_channel_message', { channelId, messageId });
}

/**
 * Revise one of your own messages. Unlike deleting, this *does* propagate: the
 * revision is signed and flooded, and every member checks for themselves that it
 * came from the line's author and arrived inside the edit window.
 *
 * Members who were offline get it on their next catch-up. One who has had the
 * original on screen past the window will keep showing what they were sent —
 * there is no arbiter of time in a room, so refusing is the safe side.
 */
export async function editChannelMessage(
  channelId: string,
  messageId: number,
  message: string,
): Promise<ChannelMessageInfo> {
  return invoke('edit_channel_message', { channelId, messageId, message });
}

/** Set or withdraw this device's reaction to a message. */
export async function setChannelMessageReaction(
  channelId: string,
  messageId: number,
  reaction: number,
): Promise<void> {
  return invoke('set_channel_message_reaction', { channelId, messageId, reaction });
}

/** Tell the room this device is (or has stopped) composing. Best effort: the
 *  backend drops it whenever it has nobody to tell or no right to say it. */
export async function sendChannelTyping(channelId: string, typing: boolean): Promise<void> {
  return invoke('send_channel_typing', { channelId, typing });
}

/** Every live reaction tally in a room, in one read rather than one per bubble. */
export async function getChannelReactions(
  channelId: string,
): Promise<ChannelReactionInfo[]> {
  return invoke('get_channel_reactions', { channelId });
}

/** Walk the public index. Each shard is also emitted on `ember:channels-found`
 *  as it lands, so a caller can fill the list in rather than wait for the
 *  slowest walk; the resolved value is still the complete set.
 *
 *  `walk` is echoed on every one of those events. Shards from a finished walk
 *  can still arrive after the next one has started, and without a token there is
 *  nothing to tell them apart — they merged into the newer walk's results as
 *  though just found. The caller names the walk because the events begin before
 *  this promise settles. */
export async function gatherChannels(walk: string): Promise<GatheredChannelInfo[]> {
  return invoke('gather_channels', { walk });
}

/** One `ember:channels-found` payload. */
export interface GatheredChannelBatch {
  walk: string;
  channels: GatheredChannelInfo[];
}

/** One `ember:channel-size` payload. */
export interface ChannelSizeUpdate {
  channel_id: string;
  member_count: number;
  friends_present: number;
}

/** Look up how many members are present in public rooms this device is not in.
 *  Each is sent on `ember:channel-size` as it is read. A long list is worked
 *  through over several calls, and a room asked about moments ago is skipped. */
export async function refreshChannelSizes(
  rooms: readonly Pick<GatheredChannelInfo, 'channel_id' | 'pubkey'>[],
): Promise<void> {
  return invoke('refresh_channel_sizes', {
    rooms: rooms.map(({ channel_id, pubkey }) => ({ channel_id, pubkey })),
  });
}

/** What the last walk found, from the local cache and without touching the
 *  network, with the member counts read since Ember started. Hints only — the
 *  walk that follows is what confirms them. */
export async function cachedChannels(): Promise<GatheredChannelInfo[]> {
  return invoke('cached_channels');
}

export async function updateChannelModeration(
  channelId: string,
  topic: string,
  welcome: string,
): Promise<ChannelInfo> {
  return invoke('update_channel_moderation', { channelId, topic, welcome });
}

/** Rename a room this device owns. Fails with `channels_name_taken` when the
 *  name belongs to another room, and `channels_rename_too_soon` within a day
 *  of the last rename. */
export async function renameChannel(channelId: string, name: string): Promise<ChannelInfo> {
  return invoke('rename_channel', { channelId, name });
}

/** True when the ban waits on an owner who is offline: they decide the room's
 *  bans, and may undo a moderator's they never heard of. */
export async function banChannelMember(channelId: string, memberPubkey: string): Promise<boolean> {
  return invoke('ban_channel_member', { channelId, memberPubkey });
}

export async function unbanChannelMember(channelId: string, memberPubkey: string): Promise<void> {
  return invoke('unban_channel_member', { channelId, memberPubkey });
}

export async function addChannelModerator(channelId: string, memberPubkey: string): Promise<void> {
  return invoke('add_channel_moderator', { channelId, memberPubkey });
}

export async function removeChannelModerator(channelId: string, memberPubkey: string): Promise<void> {
  return invoke('remove_channel_moderator', { channelId, memberPubkey });
}

export async function transferChannelOwnership(
  channelId: string,
  memberPubkey: string,
): Promise<void> {
  return invoke('transfer_channel_ownership', { channelId, memberPubkey });
}

export async function setChannelSuccessorNominee(
  channelId: string,
  memberPubkey: string | null,
  claimAfterDays: number | null,
): Promise<ChannelInfo> {
  return invoke('set_channel_successor_nominee', { channelId, memberPubkey, claimAfterDays });
}

export async function claimChannelOwnership(channelId: string): Promise<ChannelInfo> {
  return invoke('claim_channel_ownership', { channelId });
}

/** Mint a fresh content key for a private room. Every invite handed out before
 *  this stops working, which is the point — it is the remedy for a leaked
 *  link. Owner only, and meaningless on a public room. */
export async function rotateChannelRoomKey(channelId: string): Promise<ChannelInfo> {
  return invoke('rotate_channel_room_key', { channelId });
}

/** Owner only. Rides the signed moderation snapshot, so members learn it the
 *  same way they learn bans. */
export async function setChannelInvitePolicy(
  channelId: string,
  ownerOnly: boolean,
): Promise<ChannelInfo> {
  return invoke('set_channel_invite_policy', { channelId, ownerOnly });
}

/** Owner only. Seconds a member must wait between messages, 0 to turn it off.
 *  Rides the same signed snapshot as the invite policy above. */
export async function setChannelSlowMode(
  channelId: string,
  secs: number,
): Promise<ChannelInfo> {
  return invoke('set_channel_slow_mode', { channelId, secs });
}

/** Owner only. Only the owner and moderators may post while this is on. */
export async function setChannelAnnounceOnly(
  channelId: string,
  announceOnly: boolean,
): Promise<ChannelInfo> {
  return invoke('set_channel_announce_only', { channelId, announceOnly });
}

/** `null` clears the room's default language. */
export async function setChannelLanguage(
  channelId: string,
  language: string | null,
): Promise<ChannelInfo> {
  return invoke('set_channel_language', { channelId, language });
}

/** Owner only. Pin or unpin one message by its wire id. */
export async function setChannelMessagePinned(
  channelId: string,
  msgId: string,
  pinned: boolean,
): Promise<ChannelInfo> {
  return invoke('set_channel_message_pinned', { channelId, msgId, pinned });
}

/** The user has seen that some of a room's lines need a newer Ember. Resolves
 *  with the room as it reads now. */
export async function dismissChannelNewerLines(channelId: string): Promise<ChannelInfo> {
  return invoke('dismiss_channel_newer_lines', { channelId });
}

/** The room's pins, oldest first, resolved against local history. */
export async function getChannelPins(channelId: string): Promise<ChannelPinInfo[]> {
  return invoke('get_channel_pins', { channelId });
}

/** `ember2:<hash>:<pubkey>` for a room member, ready to hand to `addFriend`.
 *  The hash is derived from the member's Ed25519 key on the backend, which is
 *  the one place that binding is implemented. */
export async function channelMemberFriendCode(memberPubkey: string): Promise<string> {
  return invoke('channel_member_friend_code', { memberPubkey });
}

/** Direction and stage of one Ember Transfer. `awaiting` is an offer sitting
 *  in front of the user; `offered` is one we sent and nobody has answered. */
export type ChannelTransferStatus =
  | 'offered'
  | 'awaiting'
  | 'accepted'
  | 'active'
  | 'complete'
  | 'declined'
  | 'cancelled'
  | 'stalled'
  | 'expired'
  | 'failed'
  | 'busy'
  | 'too_large'
  | 'not_allowed'
  | 'source_gone'
  // A file asked for from a member's room library: waiting for a free
  // transfer, asked for, or one they could not send.
  | 'queued'
  | 'requested'
  | 'unavailable';

export interface ChannelTransferInfo {
  xfer_id: string;
  channel_id: string;
  peer_pubkey: string;
  direction: 'send' | 'receive';
  name: string;
  size: number;
  transferred: number;
  status: ChannelTransferStatus;
  /** A program, shortcut or script, or one named like a document. */
  risky?: boolean;
}

/** Offer one file to one member. Returns the transfer id, or `null` if the
 *  user dismissed the picker. Nothing is sent until they accept.
 *
 *  The file dialog is opened by the backend rather than here: choosing a file
 *  in the OS dialog is the authorization for reading it, and a path sent over
 *  IPC is not. */
export async function pickAndOfferChannelTransfer(
  channelId: string,
  memberPubkey: string,
): Promise<string | null> {
  if (isServer) {
    const upload = await pickAndUpload();
    return upload ? invoke('offer_channel_transfer_upload', { channelId, memberPubkey, upload }) : null;
  }
  return invoke('pick_and_offer_channel_transfer', {
    channelId,
    memberPubkey,
    title: m.picker_file_to_send(),
  });
}

export async function respondChannelTransfer(xferId: string, accept: boolean): Promise<void> {
  return invoke('respond_channel_transfer', { xferId, accept });
}

export async function cancelChannelTransfer(xferId: string): Promise<void> {
  return invoke('cancel_channel_transfer', { xferId });
}

export async function listChannelTransfers(): Promise<ChannelTransferInfo[]> {
  return invoke('list_channel_transfers');
}

/** What a look for this identity's rooms found. */
export interface OwnedRoomScan {
  /** Rooms put back on this device, or made ours again. */
  recovered: number;
  /** The identity's list of rooms was read. False when the network could not
   *  be reached well enough to be sure; the look is worth repeating then. */
  confirmed: boolean;
  /** Rooms in the list that could not be settled this time. Ember keeps
   *  looking at them on its own. */
  unsettled: number;
  /** Rooms this device runs that the registry lists as deleted, waiting on
   *  the user's answer. */
  deleted_elsewhere: number;
}

/** Emitted when rooms this identity owns were put back: `{ count }`. */
export const CHANNELS_RECOVERED_EVENT = 'ember:channels-recovered';

/** Look the network over for rooms this identity owns that this device does
 *  not hold, and put them back. */
export async function recoverOwnedChannels(): Promise<OwnedRoomScan> {
  return invoke('recover_owned_channels');
}

/** Emitted when rooms this device runs turned out to be listed as deleted:
 *  `{ count }`. */
export const ROOMS_DELETED_ELSEWHERE_EVENT = 'ember:channels-deleted-elsewhere';

/** A room we own that the name registry lists as deleted while this device
 *  still runs it: deleted on another device, or after the backup this one was
 *  restored from. */
export interface RoomDeletedElsewhere {
  channel_id: string;
  name: string;
}

export async function listRoomsDeletedElsewhere(): Promise<RoomDeletedElsewhere[]> {
  return invoke('list_rooms_deleted_elsewhere');
}

/** `delete` purges the room here as deleting it would have; otherwise it is
 *  kept and never asked about again. */
export async function confirmRoomDeletedElsewhere(channelId: string, del: boolean): Promise<void> {
  return invoke('confirm_room_deleted_elsewhere', { channelId, delete: del });
}

/** Open the folder received room transfers are saved to. It is not shared,
 *  unlike `Downloads`. */
export async function openChannelFilesFolder(): Promise<void> {
  return invoke('open_channel_files_folder');
}

/** emberd: save a file received in a room, or fetched from its library, to
 *  this browser's computer. */
export async function saveChannelTransfer(xferId: string): Promise<void> {
  await saveOffered(await invoke<string>('save_channel_transfer', { xferId }));
}

/** emberd: take a received file off the room's list; it stays on the server. */
export async function dismissChannelTransfer(xferId: string): Promise<void> {
  await invoke('dismiss_channel_transfer', { xferId });
}

