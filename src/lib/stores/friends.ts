import { writable, get } from 'svelte/store';
import { emit, listen } from '@tauri-apps/api/event';
import type { UnlistenFn } from '@tauri-apps/api/event';
import { confusableSkeleton, isAppFocused, mixesLookalikeScripts } from '$lib/utils';
import {
  getFileOffers,
  getFriendRequests,
  getFriends,
  getFriendStatuses,
  getIdleAway,
  getOnlineFriends,
  getUnreadMessageCounts,
  dismissFileOffer,
  markAllChatsRead,
  isFriendDiscoverable,
  isIdentityOnlineElsewhere,
  parseChatAttachment,
  type FriendInfo,
  type FriendRequestInfo,
  type IncomingFileOffer,
} from '$lib/api/friends';
import type { FriendStatus, StartDownloadResponse } from '$lib/types';
import { appSettings } from '$lib/stores/settings';
import { toastsFor } from '$lib/stores/toast';
import { notify, shouldNotify } from '$lib/notifications';
import { chatWindowShows, isChatWindow } from '$lib/windowRole';
import * as m from '$lib/paraglide/messages';

const { toast, toastError, toastSuccess } = toastsFor('friends');

export const onlineFriends = writable<Set<string>>(new Set());
/** The status each online friend last sent, by lowercase hash. Only read
 *  through {@link friendPresence}, which shows offline for a friend not in
 *  {@link onlineFriends} whatever is here. */
export const friendStatuses = writable<Map<string, FriendStatus>>(new Map());

/** Friends see us Away now because we have been idle, while our chosen status
 *  is Online. */
export const idleAway = writable(false);
/** This build can tell how long we have been idle at all. */
export const idleAwaySupported = writable(false);

/** What a friend shows: offline without a session, else the status they set. */
export type FriendPresence = FriendStatus | 'offline';

export function friendPresence(
  friendHash: string,
  online: Set<string>,
  statuses: Map<string, FriendStatus>,
): FriendPresence {
  const hash = friendHash.toLowerCase();
  if (!online.has(hash)) return 'offline';
  return statuses.get(hash) ?? 'online';
}

export function friendPresenceLabel(presence: FriendPresence): string {
  switch (presence) {
    case 'away':
      return m.friends_status_away();
    case 'busy':
      return m.friends_status_busy();
    case 'online':
      return m.chat_online_label();
    default:
      return m.chat_offline_label();
  }
}

export const FRIEND_STATUSES: readonly FriendStatus[] = ['online', 'away', 'busy'];

function validFriendStatus(raw: unknown): FriendStatus | null {
  return FRIEND_STATUSES.find((s) => s === raw) ?? null;
}

/** Bumped by every status or offline event for a friend, so a fetch begun
 *  before one cannot put back what it replaced. */
const statusEventSeq = new Map<string, number>();
/** Friends to re-read, with the event count each was queued at. */
let statusRefetch = new Map<string, number>();
let statusRefetchTimer: ReturnType<typeof setTimeout> | null = null;

function noteStatusEvent(hash: string) {
  statusEventSeq.set(hash, (statusEventSeq.get(hash) ?? 0) + 1);
}

/**
 * Re-read what the backend holds for friends who just came back online. A
 * session the backend had given up on can recover without sending a status
 * again, and this side dropped it when they went offline. Coalesced, since
 * many friends come online together.
 */
function refetchFriendStatus(hash: string) {
  statusRefetch.set(hash, statusEventSeq.get(hash) ?? 0);
  if (statusRefetchTimer !== null) return;
  statusRefetchTimer = setTimeout(() => {
    statusRefetchTimer = null;
    const queued = statusRefetch;
    statusRefetch = new Map();
    const epoch = storeEpoch;
    getFriendStatuses()
      .then((all) => {
        if (epoch !== storeEpoch) return;
        for (const [friend, seq] of queued) {
          if ((statusEventSeq.get(friend) ?? 0) !== seq) continue;
          setFriendStatusEntry(friend, validFriendStatus(all[friend]));
        }
      })
      .catch((e) => console.warn('friends: status refetch failed', e));
  }, 250);
}

function setFriendStatusEntry(hash: string, status: FriendStatus | null) {
  friendStatuses.update((map) => {
    if (status === null ? !map.has(hash) : map.get(hash) === status) return map;
    const next = new Map(map);
    if (status === null) next.delete(hash);
    else next.set(hash, status);
    return next;
  });
}
/**
 * Friend hash → nickname, for surfaces that have only a hash in hand.
 *
 * Desktop notifications are the reason this exists at the store level rather
 * than on the Friends page: "Ana is online" has to work on a launch where the
 * user never opened `/friends`, and `a1b2c3d4… is online` is not a sentence
 * worth interrupting anyone for. Seeded once during init and kept fresh by
 * {@link rememberFriendName} from the pages that already hold the list.
 */
export const friendNames = writable<Map<string, string>>(new Map());
export const unreadCounts = writable<Map<string, number>>(new Map());
export const friendRequests = writable<FriendRequestInfo[]>([]);
/**
 * Shared friend list so the dock picker, channel "Add friend", and the
 * Friends page all see the same rows. Seeded during init and refreshed
 * whenever a confirmation event or the Friends page reloads the table.
 */
export const friendsList = writable<FriendInfo[]>([]);
export const searchingFriends = writable<Set<string>>(new Set());
export const isDiscoverable = writable(false);
let friendsSeedFailedToast = false;

function noteFriendsSeedFailure(what: string, e: unknown) {
  console.warn(`friends: seed ${what} failed`, e);
  if (!friendsSeedFailedToast) {
    friendsSeedFailedToast = true;
    toastError(m.friends_init_failed());
  }
}
/**
 * Whether a registration attempt has actually come back failed, as opposed to
 * simply not having succeeded yet. The two look identical through
 * `isDiscoverable` — both are `false` — but they warrant different treatment:
 * one is a cold start still settling, the other a confirmed fault the UI can
 * report straight away.
 */
export const discoverabilityFailed = writable(false);
/**
 * Unsolicited file offers from friends, awaiting a decision. Kept in a store
 * rather than a transient toast because accepting one starts a download, and
 * that is not a choice to lose to a dismissed notification.
 */
export const fileOffers = writable<IncomingFileOffer[]>([]);

/** The friend whose open chat is scrolled up from its newest message: what
 *  arrives there has not been seen. */
export const chatScrolledUp = writable<string | null>(null);
/** {@link offerKey} of the offer being accepted, or null. Shared because the
 *  Friends page and the chat dock list the same offers. */
export const acceptingOffer = writable<string | null>(null);

export function offerKey(userHash: string, fileHash: string): string {
  return `${userHash.toLowerCase()}:${fileHash.toLowerCase()}`;
}
/**
 * Mutual friends we hold no key for and no longer publish the legacy intro
 * for, from the latest presence registration. Only a current Friend Code lets
 * them find us. Nothing can be asked for it, so it fills on the first
 * registration after launch and is kept here so that it outlives the page.
 */
export const legacyStrandedFriends = writable<Set<string>>(new Set());

/**
 * The Rendezvous server saw this identity registered by another running
 * Ember as well: the same identity is online on two devices, and friends'
 * messages split between them. From the latest registration.
 */
export const identityOnlineElsewhere = writable(false);

// L19: per-friend timers that automatically clear stale "searching"
// state. The backend emits `friend-searching` and is supposed to
// follow up with either `friend-confirmed`, `friend-search-failed`,
// or `friend-online` — but if the worker crashes mid-search or the
// terminal event is lost on the IPC bridge, the friend-row spinner
// would otherwise spin forever. After SEARCH_TTL_MS we forcibly
// drop the entry; the user can re-trigger the search if they
// actually want one.
const SEARCH_TTL_MS = 60_000;
const searchTimers = new Map<string, ReturnType<typeof setTimeout>>();
const FRIEND_HASH_RE = /^[0-9a-f]{32}$/i;

function validFriendHash(raw: unknown): string | null {
  return typeof raw === 'string' && FRIEND_HASH_RE.test(raw) ? raw.toLowerCase() : null;
}

function safeEventText(raw: unknown, max = 4096): string {
  return typeof raw === 'string' ? raw.slice(0, max) : '';
}

/**
 * Display name for a friend hash, falling back to a short form of the hash.
 *
 * The fallback is deliberately still shown rather than suppressing whatever
 * needed a name: a nickname is empty for a friend added by code who never
 * chose one, and "someone you added is online" is worse than eight hex digits.
 */
export function friendDisplayName(friendHash: string): string {
  return friendLabel(friendHash, undefined, get(friendNames));
}

let skeletonCountsFor: Map<string, string> | null = null;
let skeletonCounts = new Map<string, number>();

/** How many friends' names fold to each skeleton. Cached per map: the store
 *  only ever replaces the map, so identity is the change signal. */
function friendSkeletonCounts(names: Map<string, string>): Map<string, number> {
  if (names !== skeletonCountsFor) {
    skeletonCountsFor = names;
    skeletonCounts = new Map();
    for (const name of names.values()) {
      const key = confusableSkeleton(name);
      skeletonCounts.set(key, (skeletonCounts.get(key) ?? 0) + 1);
    }
  }
  return skeletonCounts;
}

/**
 * Whether a friend's name alone does not say which friend it is: another
 * friend's name looks the same once lookalike characters are folded, or the
 * name mixes Latin, Cyrillic and Greek letters the way a spoof does.
 */
export function friendNameIsAmbiguous(
  friendHash: string,
  name: string,
  names: Map<string, string>,
): boolean {
  if (mixesLookalikeScripts(name)) return true;
  const key = confusableSkeleton(name);
  let others = friendSkeletonCounts(names).get(key) ?? 0;
  const own = names.get(friendHash.toLowerCase());
  if (own !== undefined && confusableSkeleton(own) === key) others -= 1;
  return others > 0;
}

/**
 * Display label for a friend: the name, with a short hash beside it when the
 * name is ambiguous (see {@link friendNameIsAmbiguous}), or the short hash
 * alone when there is no name.
 *
 * `nickname` overrides the cached name for callers that hold a fresher one;
 * `names` is passed in so a component can supply `$friendNames` and re-render
 * when the cache changes.
 */
export function friendLabel(
  friendHash: string,
  nickname: string | null | undefined,
  names: Map<string, string>,
): string {
  const hash = friendHash.toLowerCase();
  const short = `${hash.slice(0, 8)}\u2026`;
  const name = (nickname ?? '').trim() || (names.get(hash) ?? '').trim();
  if (!name) return short;
  return friendNameIsAmbiguous(hash, name, names) ? `${name} (${short})` : name;
}

/** Record (or refresh) one friend's nickname. */
export function rememberFriendName(friendHash: string, nickname: string): void {
  const hash = friendHash.toLowerCase();
  const name = nickname.trim();
  if (!name) return;
  friendNames.update((names) => {
    if (names.get(hash) === name) return names;
    const next = new Map(names);
    next.set(hash, name);
    return next;
  });
}

/** Replace the cache from an authoritative list. A name the list no longer
 *  carries goes too: a removed friend's name would otherwise keep counting
 *  toward {@link friendNameIsAmbiguous} for everyone still listed. */
export function rememberFriendNames(friends: FriendInfo[]): void {
  const next = new Map<string, string>();
  for (const friend of friends) {
    const name = (friend.nickname ?? '').trim();
    if (name) next.set(friend.user_hash.toLowerCase(), name);
  }
  friendNames.update((names) => {
    if (names.size !== next.size) return next;
    for (const [hash, name] of next) if (names.get(hash) !== name) return next;
    return names;
  });
}

/** Drop one friend's name, for an identity that was removed or blocked. */
export function forgetFriendName(friendHash: string): void {
  const hash = friendHash.toLowerCase();
  friendNames.update((names) => {
    if (!names.has(hash)) return names;
    const next = new Map(names);
    next.delete(hash);
    return next;
  });
}

/**
 * Tickets ordering the `get_friends` fetches that land in {@link friendsList}.
 *
 * Three surfaces load this list — the Friends page, the Transfers known-peers
 * table, and the confirm-event refresh below — and only the page had an
 * ordering guard, which it applied to its own state rather than to the shared
 * store. Without one here, a slow fetch can land on top of a newer one and
 * put back a row the user just removed or blocked.
 */
let friendsFetchTicket = 0;
let friendsFetchLanded = 0;

/** Take a ticket before awaiting `getFriends`, then hand it to
 *  {@link commitFriendsList} with the result. */
export function beginFriendsListFetch(): number {
  return ++friendsFetchTicket;
}

/** Whether {@link friendsList} holds a list the backend gave, rather than the
 *  empty one it starts with. */
let friendsListWritten = false;

function writeFriendsList(friends: FriendInfo[]): void {
  friendsListWritten = true;
  friendsList.set(friends);
  rememberFriendNames(friends);
}

/** True once a fetch has filled {@link friendsList}: an empty list is then
 *  "no friends", not "not loaded". */
export function friendsListLoaded(): boolean {
  return friendsListWritten;
}

/** Publish a fetch's result unless a newer one already landed. Returns
 *  whether it was taken, so a caller can skip side effects (closing chat
 *  tabs, say) it would otherwise base on a superseded list. */
export function commitFriendsList(ticket: number, friends: FriendInfo[]): boolean {
  if (ticket < friendsFetchLanded) return false;
  friendsFetchLanded = ticket;
  writeFriendsList(friends);
  return true;
}

/** Refuse every ticket handed out so far; the next one is still taken. */
function retireFriendsFetches(): void {
  friendsFetchLanded = friendsFetchTicket + 1;
}

/**
 * Apply an edit the backend has already accepted (a rename, say) without
 * waiting for a fetch. Every fetch still in flight was issued before the edit
 * and would put the old row back, so all of them are retired. Follow with
 * {@link refreshFriendsList} for the row as the backend stored it.
 */
export function patchFriendsList(edit: (friends: FriendInfo[]) => FriendInfo[]): void {
  retireFriendsFetches();
  writeFriendsList(edit(get(friendsList)));
}

/** Resolves with the list it published, or `null` when it failed or a newer
 *  fetch had already landed. */
export async function refreshFriendsList(): Promise<FriendInfo[] | null> {
  const epoch = storeEpoch;
  const ticket = beginFriendsListFetch();
  try {
    const friends = await getFriends();
    if (epoch !== storeEpoch) return null;
    return commitFriendsList(ticket, friends) ? friends : null;
  } catch (e) {
    console.warn('friends: refresh list failed', e);
    return null;
  }
}

/**
 * Coalesces a burst of confirmations into one `get_friends`.
 *
 * `ember:friend-confirmed` is not just the moment a friendship completes:
 * every rediscovery sweep re-emits it for each friend that already has a live
 * session, so a refresh per event meant one IPC round trip per friend per
 * sweep — doubled while the Friends page is open, since it reloads on the
 * same event. Same trailing debounce, and for the same reason, as
 * `scheduleFriendRequestRefetch`.
 */
let friendsListRefreshTimer: ReturnType<typeof setTimeout> | null = null;

function scheduleFriendsListRefresh() {
  if (friendsListRefreshTimer !== null) return;
  friendsListRefreshTimer = setTimeout(() => {
    friendsListRefreshTimer = null;
    void refreshFriendsList();
  }, 250);
}

function clearSearchTimer(hash: string) {
  const t = searchTimers.get(hash);
  if (t !== undefined) {
    clearTimeout(t);
    searchTimers.delete(hash);
  }
}
function armSearchTimer(hash: string) {
  clearSearchTimer(hash);
  searchTimers.set(
    hash,
    setTimeout(() => {
      searchTimers.delete(hash);
      searchingFriends.update((s) => {
        const next = new Set(s);
        next.delete(hash);
        return next;
      });
    }, SEARCH_TTL_MS),
  );
}

// The friend hash of the chat that's currently open and focused in
// the UI. Set by `ChatConversation` when it mounts/unmounts (which
// in turn is driven by the active tab in the multi-conversation
// `ChatDock`). Used to skip `unreadCounts` increments for messages
// the user is actively looking at — without this, a chat-message
// event arriving while the conversation is open would still bump
// the unread badge, leaving phantom counts when the user switches
// tabs or closes the dock. The store mirrors this outside
// `unreadCounts` because the chat-message listener fires regardless
// of which UI surface is mounted.
export const activeChatHash = writable<string | null>(null);

/** Chat-attachment moments already announced, as `xfer_id:moment`. Bounded,
 *  oldest first out; a stale entry costs at most one repeated notification. */
const announcedAttachments = new Set<string>();

// Dedup window for inbound `ember:chat-message` events. The backend can deliver
// the same logical message twice in quick succession (the download- and
// upload-side session loops both surface it), which would otherwise double-bump
// the unread badge. Keyed by the durable row id when the event carries one: the
// timestamp is whole seconds, so the same word sent twice inside one second is
// two messages with one `(hash, timestamp, body)` tuple. The tuple is only the
// fallback for an emit without an id. `ChatConversation` applies an equivalent
// dedup to the rendered bubble list.
const recentChatSigs = new Map<string, number>();
const CHAT_SIG_TTL_MS = 10_000;

/**
 * What live events changed while the startup snapshots were in flight. A
 * snapshot can predate those events, so for a hash recorded here the store's
 * current value beats the snapshot's. Null outside a seed.
 */
interface SeedLive {
  online: Set<string>;
  statuses: Set<string>;
  idleAway: boolean;
  requests: Set<string>;
  /** Hash → whether it was cleared, rather than only bumped. */
  unread: Map<string, boolean>;
  /** Hash → the row ids of the messages that bumped it; `NaN` for an event
   *  that carried none. */
  unreadIds: Map<string, number[]>;
  discoverable: boolean;
  /** A registration said whether we are online elsewhere. */
  elsewhere: boolean;
}
let seedLive: SeedLive | null = null;

let initialized = false;
let unlisteners: UnlistenFn[] = [];
// Bumped by `cleanupFriendsStore`; see the matching comment in
// `stores/network.ts` for why `initFriendsStore` re-checks this after each
// await in its (long) async setup chain before writing to any store.
let storeEpoch = 0;

// Coalesces bursts of `ember:friend-request` events into a single
// `getFriendRequests` IPC call. The optimistic merge in the event
// listener handles the common case (one peer, one request); the
// debounced refetch is a safety net for edge cases like
// "request arrived before this window finished its initial load"
// or "a sibling window mutated the table". 250 ms is short enough
// that the user perceives the panel as responsive but long enough
// that a duplicate event from the upload + download side of a
// single peer connection collapses into one fetch.
let friendRequestRefetchTimer: ReturnType<typeof setTimeout> | null = null;
/** Bumped on optimistic accept/reject so in-flight debounced refetches
 *  can't resurrect a row the user just dismissed. */
let friendRequestsGen = 0;
/** >0 while an accept/reject IPC is in flight — refetch must not
 *  blind-set the store over the optimistic removal. */
let friendRequestMutationInFlight = 0;

/** Call around optimistic accept/reject so stale refetches are ignored. */
export function beginFriendRequestMutation() {
  friendRequestMutationInFlight++;
  friendRequestsGen++;
}

export function endFriendRequestMutation() {
  friendRequestMutationInFlight = Math.max(0, friendRequestMutationInFlight - 1);
  friendRequestsGen++;
  if (friendRequestMutationInFlight === 0 && friendRequestReloadDropped) {
    friendRequestReloadDropped = false;
    scheduleFriendRequestRefetch();
  }
}

/** A {@link reloadFriendRequests} was dropped, so nothing has reconciled the
 *  list since; the last mutation to finish schedules a refetch. */
let friendRequestReloadDropped = false;

/** Remove a request the user just answered or blocked. Bumps the generation:
 *  any fetch already in flight may still hold the row. */
export function dropFriendRequest(senderHash: string): void {
  const hash = senderHash.toLowerCase();
  friendRequestsGen++;
  friendRequests.update((cur) => {
    const next = cur.filter((r) => r.sender_hash !== hash);
    return next.length === cur.length ? cur : next;
  });
}

/**
 * Re-read the request queue after a local accept, reject or add. Dropped when
 * another mutation began, ended or removed a row meanwhile, since the answer
 * may predate that change and put a dismissed row back.
 */
export async function reloadFriendRequests(): Promise<void> {
  const epoch = storeEpoch;
  const gen = friendRequestsGen;
  try {
    const reqs = await getFriendRequests();
    if (epoch !== storeEpoch) return;
    if (gen !== friendRequestsGen) {
      retryDroppedFriendRequestRead();
      return;
    }
    friendRequests.set(reqs);
  } catch (e) {
    // The optimistic update already adjusted the list.
    console.warn('friends: request reload failed', e);
  }
}

/** A read of the request queue was discarded because the list changed under
 *  it. Something still has to reconcile: the last mutation to finish if one
 *  is running, otherwise a fresh debounced read. */
function retryDroppedFriendRequestRead() {
  if (friendRequestMutationInFlight > 0) friendRequestReloadDropped = true;
  else scheduleFriendRequestRefetch();
}

function scheduleFriendRequestRefetch() {
  if (friendRequestRefetchTimer !== null) return;
  friendRequestRefetchTimer = setTimeout(() => {
    friendRequestRefetchTimer = null;
    const gen = friendRequestsGen;
    const epoch = storeEpoch;
    getFriendRequests()
      .then((reqs) => {
        if (epoch !== storeEpoch) return;
        if (friendRequestMutationInFlight > 0 || gen !== friendRequestsGen) {
          retryDroppedFriendRequestRead();
          return;
        }
        friendRequests.set(reqs);
      })
      .catch((err) => {
        // L16: previously a bare comment swallowed every failure
        // including transient IPC errors that we'd want to know
        // about during development. The optimistic merge already
        // wrote a row from the event payload, so the UI isn't
        // wrong — but a persistent refetch failure means later
        // mutations from sibling windows won't be picked up. Log
        // at warn level so a recurring failure shows up in
        // devtools without spamming the user.
        console.warn('friendRequestRefetch failed:', err);
      });
  }, 250);
}

export async function initFriendsStore() {
  if (initialized) return;
  initialized = true;
  const myEpoch = storeEpoch;

  const registered: UnlistenFn[] = [];
  try {
    registered.push(
      await listen<{ user_hash: string }>('ember:friend-online', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        // Only notify on an actual offline→online edge. The backend re-emits
        // this for a friend already in the set (a second session, a heartbeat
        // that re-confirms presence), and "Ana is online" arriving every few
        // minutes for a friend who never left is the fastest way to get the
        // whole feature switched off.
        const wasOnline = get(onlineFriends).has(hash);
        seedLive?.online.add(hash);
        onlineFriends.update((s) => (s.has(hash) ? s : new Set([...s, hash])));
        if (!wasOnline) refetchFriendStatus(hash);
        searchingFriends.update((s) => { const next = new Set(s); next.delete(hash); return next; });
        clearSearchTimer(hash);
        if (!wasOnline && shouldNotify('friend_online', hash)) {
          void notify('friend_online', m.notify_friend_online({ name: friendDisplayName(hash) }), '', hash);
        }
      }),
    );
    registered.push(
      await listen<{ user_hash: string }>('ember:friend-offline', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        seedLive?.online.add(hash);
        seedLive?.statuses.add(hash);
        noteStatusEvent(hash);
        onlineFriends.update((s) => { const next = new Set(s); next.delete(hash); return next; });
        setFriendStatusEntry(hash, null);
      }),
    );
    registered.push(
      await listen<{ user_hash: string; status: string }>('ember:friend-status', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        const status = validFriendStatus(event.payload?.status);
        if (!hash || !status) return;
        seedLive?.statuses.add(hash);
        noteStatusEvent(hash);
        setFriendStatusEntry(hash, status);
      }),
    );
    registered.push(
      await listen<{ active: boolean }>('ember:idle-away', (event) => {
        if (seedLive) seedLive.idleAway = true;
        idleAway.set(event.payload?.active === true);
      }),
    );
    registered.push(
      await listen<{ user_hash: string; id?: number; direction: string; message?: string; timestamp?: number; disappearing?: boolean }>('ember:chat-message', (event) => {
        const p = event.payload;
        const hash = validFriendHash(p?.user_hash);
        if (!hash) return;
        if (p.direction !== 'received') return;
        // Suppress backend double-emits so the unread badge counts each
        // inbound message once (see `recentChatSigs` above).
        const now = Date.now();
        for (const [k, exp] of recentChatSigs) {
          if (exp <= now) recentChatSigs.delete(k);
        }
        const sig =
          typeof p.id === 'number' && p.id > 0
            ? `${hash}#${p.id}`
            : `${hash}|${p.timestamp ?? ''}|${safeEventText(p.message)}`;
        if (recentChatSigs.has(sig)) return;
        recentChatSigs.set(sig, now + CHAT_SIG_TTL_MS);
        // If the chat with this friend is open and focused, the
        // user is reading the message in real time — incrementing
        // `unreadCounts` would leave a phantom badge until the
        // tab loses focus and is reactivated. `ChatConversation`
        // separately marks the message read on the backend.
        // A mounted conversation in a hidden, minimized or unfocused window
        // is NOT being read, so it must still raise a badge.
        const beingRead =
          (isAppFocused() && get(activeChatHash) === hash && get(chatScrolledUp) !== hash) ||
          chatWindowShows(hash);
        if (!beingRead) {
          if (seedLive) {
            if (!seedLive.unread.has(hash)) seedLive.unread.set(hash, false);
            const ids = seedLive.unreadIds.get(hash) ?? [];
            ids.push(typeof p.id === 'number' && p.id > 0 ? p.id : NaN);
            seedLive.unreadIds.set(hash, ids);
          }
          if (markAllBumps) {
            const ids = markAllBumps.get(hash) ?? [];
            ids.push(typeof p.id === 'number' && p.id > 0 ? p.id : NaN);
            markAllBumps.set(hash, ids);
          }
          if (typeof p.id === 'number' && p.id > 0) {
            const ids = bumpedIds.get(hash);
            if (ids) ids.push(p.id);
            else bumpedIds.set(hash, [p.id]);
          }
          bumpUnread(hash);
        }
        // Deliberately *not* gated on `beingRead`, which is what returning
        // early here used to do. That test reads "visible" as "watched", so a
        // chat open behind an editor on a second monitor counted as read and
        // the handler returned before the notification policy was ever
        // consulted — silencing the one case `emberIsFocused` exists for.
        // `shouldNotify` owns this question and answers it with visible *and*
        // focused.
        //
        // The preview is capped hard: the shell renders it outside anything the
        // webview controls, and the backend strips direction overrides from
        // whatever gets there and escapes markup on the shells that parse it.
        if (shouldNotify('friend_message', hash)) {
          // The system keeps notifications in a history of its own, where the
          // text of a disappearing message would outlast it.
          const shown = p.disappearing !== true && get(appSettings)?.notify_message_text !== false;
          void notify(
            'friend_message',
            friendDisplayName(hash),
            shown ? safeEventText(p.message, 200) : m.notify_new_message(),
            hash,
          );
        }
      }),
    );
    // A message Ember could not keep. The friend's Ember has it as delivered.
    registered.push(
      await listen<{ user_hash: string; reason: string }>('ember:chat-unsaved', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash || isChatWindow()) return;
        const name = friendDisplayName(hash);
        toastError(
          event.payload.reason === 'locked' ? m.chat_unsaved_locked({ name }) : m.chat_unsaved_storage({ name }),
        );
      }),
    );
    registered.push(
      await listen('ember:friend-requests-changed', () => scheduleFriendRequestRefetch()),
    );
    // A deleted conversation takes its unread messages with it.
    registered.push(
      await listen<{ user_hash: string }>('ember:chat-cleared', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (hash) dropUnread(hash);
      }),
    );
    // From the backend, so it reaches every window and browser tab, the one
    // that read them included.
    registered.push(
      await listen<{ chats: { user_hash: string; up_to: number | null; left: number }[] }>(
        'ember:chats-marked-read',
        (event) => {
          const chats = event.payload?.chats;
          if (!Array.isArray(chats)) return;
          for (const chat of chats) {
            const hash = validFriendHash(chat?.user_hash);
            if (hash) applyMarkedRead(hash, chat.up_to, chat.left);
          }
        },
      ),
    );
    registered.push(
      await listen<{ user_hash: string }>(UNREAD_CLEARED_EVENT, (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (hash) dropUnread(hash);
      }),
    );
    registered.push(
      await listen<{ user_hash: string; count: number }>(UNREAD_SET_EVENT, (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        const count = event.payload?.count;
        if (hash && Number.isSafeInteger(count) && count > 0) setUnread(hash, count);
      }),
    );
    registered.push(
      await listen<{ user_hash: string; file_hash: string | null }>('ember:file-offer-dismissed', (event) => {
        const user_hash = validFriendHash(event.payload?.user_hash);
        if (!user_hash) return;
        if (event.payload.file_hash === null) {
          dropFileOffersForFriend(user_hash);
          return;
        }
        const file_hash = validFriendHash(event.payload.file_hash);
        if (file_hash) dropFileOffer(user_hash, file_hash);
      }),
    );
    registered.push(
      await listen<IncomingFileOffer>('ember:file-offer', (event) => {
        const user_hash = validFriendHash(event.payload?.user_hash);
        const file_hash = validFriendHash(event.payload?.file_hash);
        if (!user_hash || !file_hash) return;
        const file_name = safeEventText(event.payload?.file_name, 256);
        const file_size = Number(event.payload?.file_size) || 0;
        const emberRaw = (event.payload?.ember_file_hash ?? '').trim().toLowerCase();
        const ember_file_hash =
          emberRaw.length === 64 && /^[0-9a-f]+$/.test(emberRaw) ? emberRaw : undefined;
        const friends_only = event.payload?.friends_only === true;
        addFileOffer({ user_hash, file_hash, file_name, file_size, ember_file_hash, friends_only });
        if (shouldNotify('friend_message', user_hash)) {
          void notify(
            'friend_message',
            m.notify_file_offer_title({ name: friendDisplayName(user_hash) }),
            get(appSettings)?.notify_message_text !== false ? file_name : '',
            user_hash,
          );
        }
      }),
    );
    registered.push(
      await listen('ember:attach-update', (event) => {
        const a = parseChatAttachment(event.payload);
        if (!a || a.direction !== 'received') return;
        // Two moments are worth interrupting for, and only when the user is not
        // already looking at that conversation: a file waiting for an answer,
        // and one that arrived by itself under the auto-accept ceiling.
        // Progress ticks repeat the same status many times a second, so each
        // (transfer, attempt, moment) is announced once. The attempt is part of
        // it because "Try again" brings the same transfer back to an offer.
        const moment = a.status === 'awaiting' ? 'offer' : a.status === 'complete' ? 'done' : null;
        if (!moment) return;
        const key = `${a.xfer_id}:${a.attempt}:${moment}`;
        if (announcedAttachments.has(key)) return;
        announcedAttachments.add(key);
        if (announcedAttachments.size > 500) {
          const oldest = announcedAttachments.values().next().value;
          if (oldest !== undefined) announcedAttachments.delete(oldest);
        }
        if (get(activeChatHash) === a.user_hash && isAppFocused()) return;
        if (chatWindowShows(a.user_hash)) return;
        // Counted with the unread messages, or nothing inside Ember says a file
        // is there. Opening the chat marks it read, which takes both down.
        bumpUnread(a.user_hash);
        if (!shouldNotify('friend_message', a.user_hash)) return;
        const name = friendDisplayName(a.user_hash);
        void notify(
          'friend_message',
          moment === 'offer'
            ? m.chat_attach_notify_offer({ name })
            : m.chat_attach_notify_received({ name }),
          get(appSettings)?.notify_message_text !== false ? safeEventText(a.name, 256) : '',
          a.user_hash,
        );
      }),
    );
    registered.push(
      await listen<{ sender_hash: string; nickname: string; verified?: boolean }>(
        'ember:friend-request',
        (event) => {
          const sender_hash = validFriendHash(event.payload?.sender_hash);
          if (!sender_hash) return;
          const nickname = safeEventText(event.payload?.nickname, 128);
          const verified = event.payload?.verified;
          // Only for a request that is genuinely new. The backend can emit the
          // same one twice (see the dedupe note below), and a duplicate must
          // not produce a second notification even though the merge below is
          // idempotent.
          const alreadyPending = get(friendRequests).some(
            (r) => r.sender_hash === sender_hash,
          );
          seedLive?.requests.add(sender_hash);
          // Optimistic merge from the event payload so we don't pay
          // for a full DB round-trip on every inbound request. The
          // backend may emit the same logical request twice in quick
          // succession (the upload-side handler in `upload.rs` and
          // the friend-session loop in `friend_connect.rs` can both
          // fire from a single peer connection). Without a local
          // dedupe each event triggered a fresh `getFriendRequests`
          // IPC call.
          friendRequests.update((cur) => {
            const idx = cur.findIndex((r) => r.sender_hash === sender_hash);
            const newRow: FriendRequestInfo = {
              sender_hash,
              sender_nickname:
                nickname || (idx >= 0 ? cur[idx].sender_nickname : ''),
              received_at: Math.floor(Date.now() / 1000),
              // "verified once, always verified" mirrors the backend
              // `MAX(verified, excluded.verified)` upsert in
              // `db.add_friend_request`. A spoofer can't down-rate
              // an existing verified row by flooding unverified
              // duplicates from another channel.
              verified:
                (idx >= 0 && cur[idx].verified) || verified === true,
            };
            // Front, not back. `get_friend_requests` returns `received_at DESC`,
            // so appending put a just-arrived request at the bottom of the list
            // and the debounced refetch then moved it to the top a quarter of a
            // second later — with `animate:flip` on the cards, visibly.
            if (idx === -1) return [newRow, ...cur];
            const next = cur.slice();
            // Preserve the original received_at on update so the
            // sort order (most-recent-first) stays stable across
            // duplicate events.
            next[idx] = { ...newRow, received_at: cur[idx].received_at };
            return next;
          });

          // Trailing-edge debounced reconciliation against the
          // backend, in case the optimistic merge missed something
          // (older request rows from a previous session, or fields
          // we don't carry on the event). Coalesces bursts into a
          // single fetch.
          scheduleFriendRequestRefetch();

          if (!alreadyPending && shouldNotify('friend_request')) {
            // A stranger named like an existing friend is exactly the case the
            // short hash is for.
            const name = friendLabel(sender_hash, nickname, get(friendNames));
            void notify(
              'friend_request',
              m.notify_friend_request_title(),
              m.notify_friend_request_body({ name }),
            );
          }
        },
      ),
    );
    registered.push(
      await listen<{ user_hash: string }>('ember:friend-renamed', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        // The open chat tab keeps its own copy of the name. Both windows hear
        // the event; the main one renames the tab, which forwards it.
        void refreshFriendsList().then(() => {
          if (isChatWindow()) return;
          const f = get(friendsList).find((row) => row.user_hash.toLowerCase() === hash);
          if (!f) return;
          const name = f.nickname || `${hash.slice(0, 8)}\u2026`;
          void import('$lib/stores/chatTabs')
            .then(({ renameTab }) => renameTab(hash, name))
            .catch((e) => console.warn('friends: could not rename the chat tab', e));
        });
      }),
    );
    registered.push(
      await listen<{ user_hash: string }>('ember:friend-confirmed', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        searchingFriends.update((s) => { const next = new Set(s); next.delete(hash); return next; });
        clearSearchTimer(hash);
        scheduleFriendsListRefresh();
      }),
    );
    registered.push(
      await listen<{ user_hash: string }>('ember:friend-request-declined', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        // The backend has already dropped the one-sided row, so this is the
        // sentence that closes it: the card said "waiting for them to accept"
        // and would otherwise have said so for good.
        const name = friendDisplayName(hash);
        clearUnread(hash);
        clearFriendSearch(hash);
        clearFileOffersForFriend(hash);
        scheduleFriendsListRefresh();
        // Imported here rather than at the top: `chatTabs` reads `unreadCounts`
        // from this module, so a static import would close a cycle between the
        // two for the sake of one call.
        void import('$lib/stores/chatTabs')
          .then(({ removeChatForFriend }) => removeChatForFriend(hash))
          .catch((e) => console.warn('friends: could not close the declined chat tab', e));
        // Both windows hear the event; the main one says it, once.
        if (!isChatWindow()) toast(m.friends_request_declined({ name }));
      }),
    );
    registered.push(
      await listen<{ user_hash: string }>('ember:friend-removed-you', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        // They stay listed, with the conversation, marked as having removed
        // us; nothing more can be sent to them, and the card says why.
        const name = friendDisplayName(hash);
        friendsList.update((list) =>
          list.map((f) => (f.user_hash.toLowerCase() === hash ? { ...f, mutual: false, removed_you: true } : f)),
        );
        onlineFriends.update((s) => {
          if (!s.has(hash)) return s;
          const next = new Set(s);
          next.delete(hash);
          return next;
        });
        clearFileOffersForFriend(hash);
        scheduleFriendsListRefresh();
        if (!isChatWindow()) toast(m.friends_removed_you({ name }));
      }),
    );
    registered.push(
      await listen<{ user_hash: string; chat_v2: boolean }>('ember:friend-chat-v2', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        const chatV2 = event.payload.chat_v2 === true;
        friendsList.update((list) =>
          list.map((f) => (f.user_hash.toLowerCase() === hash && f.chat_v2 !== chatV2 ? { ...f, chat_v2: chatV2 } : f)),
        );
      }),
    );
    registered.push(
      await listen<{ sender_hash: string }>('ember:friend-request-withdrawn', (event) => {
        const hash = validFriendHash(event.payload?.sender_hash);
        if (!hash) return;
        // They cancelled before we answered, so the card goes without comment —
        // there is nothing left to accept and nothing for the user to decide.
        seedLive?.requests.add(hash);
        friendRequests.update((cur) => cur.filter((r) => r.sender_hash !== hash));
        scheduleFriendRequestRefetch();
      }),
    );
    registered.push(
      await listen<{ user_hash: string; nickname?: string }>('ember:friend-auto-confirmed', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        // They accepted an add we initiated, so the friendship completed
        // without asking us. Drop any leftover request row from the old
        // path that queued that accept, then say what happened — otherwise
        // the reply the user was waiting for arrives with no sign at all.
        seedLive?.requests.add(hash);
        friendRequests.update((cur) => cur.filter((r) => r.sender_hash !== hash));
        scheduleFriendRequestRefetch();
        // The payload is the name they chose; a label the user gave them wins.
        const nickname = safeEventText(event.payload?.nickname, 128);
        if (!get(friendNames).has(hash)) rememberFriendName(hash, nickname);
        const name = friendLabel(hash, null, get(friendNames));
        if (!isChatWindow()) toastSuccess(m.friends_auto_confirmed({ name }));
        scheduleFriendsListRefresh();
      }),
    );
    registered.push(
      await listen<{
        discoverable: boolean;
        nodes: number;
        reason?: string;
        initial?: boolean;
        intro_ok?: boolean;
        legacy_stranded_friends?: unknown;
        elsewhere?: boolean;
      }>('ember:friend-discoverable', (event) => {
        // A failed registration carries no presence detail; keep the last answer.
        if (typeof event.payload?.intro_ok === 'boolean') {
          const raw = event.payload.legacy_stranded_friends;
          const hashes = Array.isArray(raw)
            ? raw.map(validFriendHash).filter((h): h is string => h !== null)
            : [];
          legacyStrandedFriends.set(new Set(hashes));
          if (seedLive) seedLive.elsewhere = true;
          identityOnlineElsewhere.set(event.payload.elsewhere === true);
        }
        if (typeof event.payload?.discoverable === 'boolean') {
          if (seedLive) seedLive.discoverable = true;
          isDiscoverable.set(event.payload.discoverable);
          // Only an *initial* registration failure counts as confirmed: it
          // means presence was never established. A failed heartbeat also
          // reports `discoverable: false`, but it is retried on the next tick
          // and is usually a moment's packet loss, so treating it as proof put
          // a fault banner on screen for nothing. Those fall through to the
          // page's grace period, which reports them only if they persist.
          discoverabilityFailed.set(
            !event.payload.discoverable && event.payload.initial === true,
          );
        }
      }),
    );
    registered.push(
      await listen<{ user_hash: string }>('ember:friend-searching', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        searchingFriends.update((s) => new Set([...s, hash]));
        // Arm/refresh the auto-clear so a missing terminal event
        // (e.g. backend crash mid-search) doesn't strand the
        // spinner.
        armSearchTimer(hash);
      }),
    );
    registered.push(
      await listen<{ user_hash: string; reason?: string }>('ember:friend-search-failed', (event) => {
        const hash = validFriendHash(event.payload?.user_hash);
        if (!hash) return;
        searchingFriends.update((s) => { const next = new Set(s); next.delete(hash); return next; });
        clearSearchTimer(hash);
      }),
    );
  } catch (e) {
    for (const u of registered) u();
    if (myEpoch === storeEpoch) initialized = false;
    console.error('Failed to initialize friends store listeners:', e);
    throw e;
  }
  if (myEpoch !== storeEpoch) {
    // `cleanupFriendsStore` ran while we were still registering (dev HMR
    // remount / rapid re-init). Unlisten what we just added rather than
    // adopting orphaned listeners into an already-torn-down store.
    for (const u of registered) u();
    return;
  }
  unlisteners.push(...registered);

  // The seeds are independent and run together. Each re-checks `myEpoch`
  // before touching a store: a cleanup that lands while one is in flight must
  // not let its response repopulate a store that was just reset for the next
  // init cycle. The listeners above are live throughout, so each seed also
  // defers to what they changed meanwhile (see `SeedLive`).
  const live: SeedLive = {
    online: new Set(),
    statuses: new Set(),
    idleAway: false,
    requests: new Set(),
    unread: new Map(),
    unreadIds: new Map(),
    discoverable: false,
    elsewhere: false,
  };
  seedLive = live;

  const seedRequests = async () => {
    const gen = friendRequestsGen;
    try {
      const reqs = await getFriendRequests();
      if (myEpoch !== storeEpoch) return;
      // The list changed meanwhile (a block does not reload it), so this
      // answer may be stale; read again rather than leave it unreconciled.
      if (gen !== friendRequestsGen) {
        retryDroppedFriendRequestRead();
        return;
      }
      friendRequests.update((cur) => {
        if (live.requests.size === 0) return reqs;
        const kept = cur.filter((r) => live.requests.has(r.sender_hash));
        const rest = reqs.filter((r) => !live.requests.has(r.sender_hash));
        return [...kept, ...rest].sort((a, b) => b.received_at - a.received_at);
      });
    } catch (e) {
      noteFriendsSeedFailure('getFriendRequests', e);
    }
  };

  const seedUnread = async () => {
    try {
      // A message is stored before it is announced, so the snapshot is exact
      // for every friend nothing happened to while it was being read. For one
      // that was bumped meanwhile, the snapshot holds every message up to its
      // newest unread id and none after: the bumps with a higher id are the
      // ones to add, and a friend the snapshot leaves out had nothing unread,
      // so all of its bumps are new. A clear (which follows a successful
      // mark-read) stands. Only a bump whose event carried no id falls back to
      // the larger of the two counts.
      live.unread = new Map();
      live.unreadIds = new Map();
      const counts = await getUnreadMessageCounts();
      if (myEpoch !== storeEpoch) return;
      const touched = live.unread;
      const bumpedIds = live.unreadIds;
      const snapshot = new Map<string, { count: number; newest: number }>();
      for (const [hash, count, newest] of counts) {
        snapshot.set(hash.toLowerCase(), { count, newest: Number(newest) || 0 });
      }
      unreadCounts.update((cur) => {
        const next = new Map<string, number>();
        for (const [hash, { count }] of snapshot) {
          if (count > 0 && !touched.has(hash)) next.set(hash, count);
        }
        for (const [hash, cleared] of touched) {
          const now = cur.get(hash) ?? 0;
          const seen = snapshot.get(hash);
          const ids = bumpedIds.get(hash) ?? [];
          let n: number;
          if (cleared) n = now;
          else if (ids.every(Number.isFinite)) {
            n = (seen?.count ?? 0) + ids.filter((id) => id > (seen?.newest ?? 0)).length;
          } else n = Math.max(now, seen?.count ?? 0);
          if (n > 0) next.set(hash, n);
        }
        return next;
      });
    } catch (e) {
      noteFriendsSeedFailure('getUnreadMessageCounts', e);
    }
  };

  // M6: previously `isDiscoverable` only flipped when the backend
  // emitted `ember:friend-discoverable`, which doesn't fire until
  // the rendezvous reachability check completes. On startup the
  // Friends page therefore showed "Not Discoverable" for several
  // seconds even when the user already had discovery enabled in a
  // prior session. Seed the store from the same backend status the
  // event would carry, so the UI is correct on first paint.
  const seedDiscoverable = async () => {
    try {
      const discoverable = await isFriendDiscoverable();
      if (myEpoch !== storeEpoch || live.discoverable) return;
      isDiscoverable.set(discoverable);
    } catch (e) {
      noteFriendsSeedFailure('isFriendDiscoverable', e);
    }
  };

  // The two-device warning likewise, which otherwise waited for the next
  // heartbeat, up to two minutes, in a window opened between two.
  const seedElsewhere = async () => {
    try {
      const elsewhere = await isIdentityOnlineElsewhere();
      if (myEpoch !== storeEpoch || live.elsewhere) return;
      identityOnlineElsewhere.set(elsewhere);
    } catch (e) {
      noteFriendsSeedFailure('isIdentityOnlineElsewhere', e);
    }
  };

  // Seed the online set from the backend's current view so friends don't all
  // show offline (chat/browse disabled) until the next `ember:friend-online`
  // transition. A friend an online/offline event moved meanwhile keeps what
  // the event said.
  const seedOnline = async () => {
    try {
      const online = await getOnlineFriends();
      if (myEpoch !== storeEpoch) return;
      onlineFriends.update((s) => {
        const next = new Set(s);
        for (const raw of online) {
          const hash = raw.toLowerCase();
          if (!live.online.has(hash)) next.add(hash);
        }
        return next.size === s.size ? s : next;
      });
    } catch (e) {
      noteFriendsSeedFailure('getOnlineFriends', e);
    }
  };

  const seedStatuses = async () => {
    try {
      const statuses = await getFriendStatuses();
      if (myEpoch !== storeEpoch) return;
      for (const [raw, rawStatus] of Object.entries(statuses)) {
        const hash = validFriendHash(raw);
        const status = validFriendStatus(rawStatus);
        if (hash && status && !live.statuses.has(hash)) setFriendStatusEntry(hash, status);
      }
    } catch (e) {
      // Not worth the load-failed toast: friends show plain online until the
      // next status event, which every new session sends.
      console.warn('friends: seed getFriendStatuses failed', e);
    }
  };

  const seedIdleAway = async () => {
    try {
      const info = await getIdleAway();
      if (myEpoch !== storeEpoch) return;
      idleAwaySupported.set(info.supported);
      if (!live.idleAway) idleAway.set(info.active);
    } catch (e) {
      console.warn('friends: seed getIdleAway failed', e);
    }
  };

  // Names, so a notification raised before the user has opened /friends can
  // still say who it is about. Ticketed like every other fetch, so a page that
  // loaded the list meanwhile is not rolled back to this one.
  const seedFriends = async () => {
    const seedTicket = beginFriendsListFetch();
    try {
      const friends = await getFriends();
      if (myEpoch !== storeEpoch) return;
      commitFriendsList(seedTicket, friends);
    } catch (e) {
      noteFriendsSeedFailure('getFriends', e);
    }
  };

  // Offers made before this page was opened, or before a restart.
  const seedFileOffers = async () => {
    try {
      const waiting = await getFileOffers();
      if (myEpoch !== storeEpoch) return;
      const held = get(fileOffers);
      for (const offer of waiting) {
        const user_hash = validFriendHash(offer.user_hash);
        const file_hash = validFriendHash(offer.file_hash);
        if (!user_hash || !file_hash) continue;
        if (held.some((o) => o.user_hash === user_hash && o.file_hash === file_hash)) continue;
        addFileOffer({
          user_hash,
          file_hash,
          file_name: safeEventText(offer.file_name, 256),
          file_size: Number(offer.file_size) || 0,
          ember_file_hash: offer.ember_file_hash ?? undefined,
          friends_only: offer.friends_only === true,
        });
      }
    } catch (e) {
      console.warn('friends: seed getFileOffers failed', e);
    }
  };

  await Promise.all([
    seedFileOffers(),
    seedRequests(),
    seedUnread(),
    seedDiscoverable(),
    seedElsewhere(),
    seedOnline(),
    seedStatuses(),
    seedIdleAway(),
    seedFriends(),
  ]);
  if (seedLive === live) seedLive = null;
}

/** Frontend-only: a window cleared a friend's unread count. The other window
 *  counts the same messages from the same events, and cannot see the read. */
const UNREAD_CLEARED_EVENT = 'ember-ui:unread-cleared';

/** Row ids of the messages that raised each friend's badge since it was last
 *  cleared, so a read can tell the ones it covered from later ones. */
const bumpedIds = new Map<string, number[]>();

/**
 * The backend marked a friend's messages read, up to row `upTo` but for `left`
 * of them. A message past it arrived while that was being done and keeps its
 * badge. With no `upTo` everything goes.
 */
function applyMarkedRead(hash: string, upTo: unknown, left: unknown) {
  const later = typeof upTo === 'number' ? (bumpedIds.get(hash) ?? []).filter((id) => id > upTo) : [];
  const count = (typeof left === 'number' && Number.isSafeInteger(left) && left > 0 ? left : 0) + later.length;
  dropUnread(hash);
  if (count === 0) return;
  if (later.length > 0) bumpedIds.set(hash, later);
  setUnread(hash, count);
}

function dropUnread(friendHash: string) {
  const hash = friendHash.toLowerCase();
  seedLive?.unread.set(hash, true);
  bumpedIds.delete(hash);
  unreadCounts.update((m) => {
    if (!m.has(hash) && !m.has(friendHash)) return m;
    const next = new Map(m);
    next.delete(hash);
    next.delete(friendHash);
    return next;
  });
}

export function clearUnread(friendHash: string) {
  dropUnread(friendHash);
  void emit(UNREAD_CLEARED_EVENT, { user_hash: friendHash.toLowerCase() }).catch(() => {});
}

/** Frontend-only: a window set a friend's unread count to what the backend
 *  left unread, as `markAllFriendChatsRead` does. */
const UNREAD_SET_EVENT = 'ember-ui:unread-set';

/** One more thing in `hash`'s conversation nobody has looked at. */
function bumpUnread(hash: string) {
  unreadCounts.update((m) => new Map(m).set(hash, (m.get(hash) || 0) + 1));
}

/** Show an offer, in place of an earlier one of the same file. Bounded, so a
 *  misbehaving friend cannot grow the list without end. */
function addFileOffer(offer: IncomingFileOffer) {
  fileOffers.update((offers) =>
    [
      ...offers.filter((o) => !(o.user_hash === offer.user_hash && o.file_hash === offer.file_hash)),
      offer,
    ].slice(-20),
  );
}

function setUnread(hash: string, count: number) {
  unreadCounts.update((current) => {
    if (current.get(hash) === count) return current;
    const next = new Map(current);
    next.set(hash, count);
    return next;
  });
}

/** Mark every friend conversation read but for disappearing messages not yet
 *  opened (see `markAllChatsRead`), and bring the counts down to what is left,
 *  in both windows. Returns how many friends still have unread messages,
 *  which are those. */
export async function markAllFriendChatsRead(): Promise<number> {
  const bumps = new Map<string, number[]>();
  markAllBumps = bumps;
  let rows: [string, number, number][];
  try {
    rows = await markAllChatsRead();
  } finally {
    if (markAllBumps === bumps) markAllBumps = null;
  }
  // What is left, plus the messages announced while it was being worked out
  // that it does not hold: those with an id past its newest for a friend it
  // lists, all of them for one it leaves out, as the startup count reckons.
  const left = new Map<string, number>();
  for (const [hash, count, newest] of rows) {
    const key = hash.toLowerCase();
    const ids = bumps.get(key) ?? [];
    left.set(key, count + ids.filter((id) => !Number.isFinite(id) || id > (Number(newest) || 0)).length);
  }
  for (const [hash, ids] of bumps) {
    if (!left.has(hash) && ids.length > 0) left.set(hash, ids.length);
  }
  for (const hash of get(unreadCounts).keys()) {
    if (!left.has(hash.toLowerCase())) clearUnread(hash);
  }
  for (const [hash, count] of left) {
    setUnread(hash, count);
    void emit(UNREAD_SET_EVENT, { user_hash: hash, count }).catch(() => {});
  }
  return left.size;
}

/** Messages announced while `markAllFriendChatsRead` waits for the backend:
 *  hash → their row ids, `NaN` for an event that carried none. */
let markAllBumps: Map<string, number[]> | null = null;

/**
 * Clear any in-progress search state (spinner) and its auto-clear timer for a
 * friend. Called when a friend is removed from the list so a search that was
 * mid-flight doesn't leave a spinner spinning against a now-gone row (and so
 * the TTL timer doesn't fire later against stale state).
 */
export function clearFriendSearch(friendHash: string) {
  const hash = friendHash.toLowerCase();
  clearSearchTimer(hash);
  clearSearchTimer(friendHash);
  searchingFriends.update((s) => {
    if (!s.has(hash) && !s.has(friendHash)) return s;
    const next = new Set(s);
    next.delete(hash);
    next.delete(friendHash);
    return next;
  });
}

export function cleanupFriendsStore() {
  storeEpoch++;
  // The list is emptied below; until a fetch fills it again it is not loaded,
  // or the layout would reconcile chat tabs against an empty list and close
  // every one.
  friendsListWritten = false;
  for (const unlisten of unlisteners) {
    try {
      unlisten();
    } catch (e) {
      console.warn('Failed to unlisten friends store listener:', e);
    }
  }
  unlisteners = [];
  initialized = false;
  if (friendRequestRefetchTimer !== null) {
    clearTimeout(friendRequestRefetchTimer);
    friendRequestRefetchTimer = null;
  }
  if (friendsListRefreshTimer !== null) {
    clearTimeout(friendsListRefreshTimer);
    friendsListRefreshTimer = null;
  }
  if (statusRefetchTimer !== null) {
    clearTimeout(statusRefetchTimer);
    statusRefetchTimer = null;
  }
  statusRefetch = new Map();
  statusEventSeq.clear();
  // Retire every ticket outstanding at teardown without rewinding the
  // counter. Resetting both to zero would hand the next session ticket
  // numbers a fetch from the previous one is still holding, and the page
  // callers commit against their own `destroyed`/`mounted` flag rather than
  // `storeEpoch` — so a remount is exactly when a stale list could land.
  retireFriendsFetches();
  friendRequestsGen++;
  friendRequestMutationInFlight = 0;
  friendRequestReloadDropped = false;
  seedLive = null;
  // Re-armed for the next init. Latched for the lifetime of the module, the
  // "already said so" memo meant a second cycle that failed again — Ember turned
  // off and on, a dev remount — loaded nothing and said nothing, leaving an empty
  // friends list looking like an empty friends list.
  friendsSeedFailedToast = false;
  // L19: tear down any outstanding search-TTL timers; otherwise
  // a re-init would re-arm them on top of stale state.
  for (const t of searchTimers.values()) clearTimeout(t);
  searchTimers.clear();
  recentChatSigs.clear();
  bumpedIds.clear();
  announcedAttachments.clear();
  onlineFriends.set(new Set());
  friendStatuses.set(new Map());
  idleAway.set(false);
  friendNames.set(new Map());
  unreadCounts.set(new Map());
  friendRequests.set([]);
  friendsList.set([]);
  searchingFriends.set(new Set());
  isDiscoverable.set(false);
  discoverabilityFailed.set(false);
  fileOffers.set([]);
  acceptingOffer.set(null);
  legacyStrandedFriends.set(new Set());
  identityOnlineElsewhere.set(false);
  activeChatHash.set(null);
  chatScrolledUp.set(null);
}

/** Accept an unsolicited friend file offer through the normal download path.
 *  Resolves with `null`, starting nothing, while another accept is running. */
export async function acceptIncomingFileOffer(
  offer: IncomingFileOffer,
): Promise<StartDownloadResponse | null> {
  if (get(acceptingOffer) !== null) return null;
  acceptingOffer.set(offerKey(offer.user_hash, offer.file_hash));
  try {
    const { startDownload } = await import('$lib/api/transfers');
    const friend = get(friendsList).find(
      (row) => row.user_hash.toLowerCase() === offer.user_hash.toLowerCase(),
    );
    const ip = friend?.last_ip?.trim() ?? '';
    const port = friend?.last_port ?? 0;
    const res = await startDownload(
      offer.file_hash,
      offer.file_name,
      offer.file_size,
      ip && port > 0 ? ip : '',
      ip && port > 0 ? port : 0,
      undefined,
      offer.ember_file_hash,
      undefined,
      offer.user_hash,
    );
    clearFileOffer(offer.user_hash, offer.file_hash);
    return res;
  } finally {
    acceptingOffer.set(null);
  }
}

function dropFileOffer(userHash: string, fileHash: string) {
  const user = userHash.toLowerCase();
  const file = fileHash.toLowerCase();
  fileOffers.update((offers) => {
    const next = offers.filter(
      (o) => !(o.user_hash.toLowerCase() === user && o.file_hash.toLowerCase() === file),
    );
    return next.length === offers.length ? offers : next;
  });
}

/** Drop an offer once the user has accepted or dismissed it, in every window. */
export function clearFileOffer(userHash: string, fileHash: string) {
  dropFileOffer(userHash, fileHash);
  // Every window and browser tab collects offers from the same event, so the
  // others have to be told.
  void dismissFileOffer(userHash, fileHash).catch(() => {});
}

function dropFileOffersForFriend(userHash: string) {
  const hash = userHash.toLowerCase();
  fileOffers.update((offers) => {
    const next = offers.filter((o) => o.user_hash.toLowerCase() !== hash);
    return next.length === offers.length ? offers : next;
  });
}

/** Drop every pending offer from an identity that was removed or blocked, in
 *  every window. */
export function clearFileOffersForFriend(userHash: string) {
  dropFileOffersForFriend(userHash);
  void dismissFileOffer(userHash).catch(() => {});
}
