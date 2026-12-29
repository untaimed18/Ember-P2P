<script lang="ts">
  import { getFriends, addFriend, removeFriend, blockFriend, unblockFriend, getBlockedFriends, isChatLocked, updateFriendNickname, getMyEmberHash, resetFriendCode, acceptFriendRequest, rejectFriendRequest, rejectAllFriendRequests, retryFriendSearch, type FriendInfo, type FriendRequestInfo, type BlockedInfo } from '$lib/api/friends';
  import { friendsFeeds } from '$lib/api/feeds';
  import { carriesIntroSecret, friendHashFromCode, isAcceptedFriendInput } from '$lib/friendCode';
  import { kadRecheckFirewall } from '$lib/api/kad';
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import { startChatOver } from '$lib/api/backup';
  import BrowseFriendDialog from '$lib/components/BrowseFriendDialog.svelte';
  import { openChat as openChatTab, removeChatForFriend, renameTab as renameChatTab, retainChatTabs } from '$lib/stores/chatTabs';
  import { onMount, untrack } from 'svelte';
  import { goto } from '$app/navigation';
  import { page } from '$app/stores';
  import { listen } from '@tauri-apps/api/event';
  import { fade, fly, slide } from 'svelte/transition';
  import { flip } from 'svelte/animate';
  import { prefersReducedMotion } from 'svelte/motion';
  import { toast, toastError, toastWarning } from '$lib/stores/toast';
  import { copyToClipboard, formatBytes, formatCalendarDate } from '$lib/utils';
  import * as m from '$lib/paraglide/messages';
  import { addedText, alreadyQueuedText } from '$lib/alreadyQueued';
  import { openTransfersAfterDownload } from '$lib/openTransfers';
  import { translateError } from '$lib/i18n';
  import { plural } from '$lib/plural';
  import {
    onlineFriends as onlineFriendsStore,
    friendStatuses as friendStatusesStore,
    idleAway as idleAwayStore,
    friendPresence as presenceOf,
    friendPresenceLabel,
    FRIEND_STATUSES,
    type FriendPresence,
    unreadCounts as unreadCountsStore,
    friendRequests as friendRequestsStore,
    searchingFriends as searchingFriendsStore,
    clearFriendSearch,
    isDiscoverable as isDiscoverableStore,
    discoverabilityFailed as discoverabilityFailedStore,
    clearUnread,
    markAllFriendChatsRead,
    beginFriendRequestMutation,
    endFriendRequestMutation,
    dropFriendRequest,
    reloadFriendRequests,
    fileOffers as fileOffersStore,
    clearFileOffer,
    clearFileOffersForFriend,
    forgetFriendName,
    friendLabel as sharedFriendLabel,
    friendNames as friendNamesStore,
    friendsList as friendsListStore,
    beginFriendsListFetch,
    commitFriendsList,
    patchFriendsList,
    refreshFriendsList,
    acceptIncomingFileOffer,
    acceptingOffer as acceptingOfferStore,
    offerKey,
    legacyStrandedFriends as legacyStrandedFriendsStore,
    identityOnlineElsewhere,
  } from '$lib/stores/friends';
  import { minuteClock } from '$lib/stores/clock';
  import { appSettings, setAppSettings } from '$lib/stores/settings';
  import { setFriendStatus } from '$lib/api/settings';
  import type { FriendStatus } from '$lib/types';
  import { networkStats } from '$lib/stores/network';
  import { menuKeydown } from '$lib/a11y';
  import IconX from '$lib/components/IconX.svelte';
  import IconGear from '$lib/components/IconGear.svelte';
  import FriendSettingsDialog from '$lib/components/FriendSettingsDialog.svelte';
  import { OpenFriend } from '$lib/openFriend.svelte';
  import { chatAllowedWith, chatOffByFriendSetting, friendNameTooLong, friendOverrides, FRIEND_NAME_MAX_CHARS } from '$lib/friendSettings';

  let friends: FriendInfo[] = $derived($friendsListStore);
  function chatDisabledFor(hash: string): boolean {
    return !chatAllowedWith($appSettings, hash);
  }
  /** The friend whose settings dialog is open. */
  const settingsFor = new OpenFriend(() => $friendsListStore);
  /** Whether a friend has any setting of their own, for the dot on the gear. */
  function hasOverrides(hash: string): boolean {
    return Object.keys(friendOverrides($appSettings, hash)).length > 0;
  }
  let loading = $state(true);
  let error: string | null = $state(null);
  /** Has `getFriends()` ever come back? An empty list only means "no friends
   *  yet" once it has. Before that, an empty list is a load that failed or
   *  hasn't landed, and pitching "add your first friend" at someone whose
   *  friends simply didn't load tells them their list is gone. */
  let friendsLoaded = $state(false);
  let successMsg: string | null = $state(null);

  let myHash = $state('');
  let myHashCopied = $state(false);
  let myHashCopyTimer: ReturnType<typeof setTimeout> | undefined;
  let confirmResetCodeOpen = $state(false);
  let resettingCode = $state(false);
  let legacyStrandedFriends = $derived($legacyStrandedFriendsStore);

  let showAddForm = $state(false);
  let newHash = $state('');
  let newNickname = $state('');
  /** The name a link filled in, which is the one they go by: added as it
   *  stands, it is kept as theirs, not as the user's own label. */
  let linkedName: string | null = null;
  let addError: string | null = $state(null);

  let confirmRemoveOpen = $state(false);
  let pendingRemove: FriendInfo | null = $state(null);
  /** Display copy for the remove/withdraw dialog. Outlives `pendingRemove` so
   *  the text stays put while the dialog animates out. */
  let removeDialog: { name: string; mutual: boolean } = $state({ name: '', mutual: true });

  let confirmBlockOpen = $state(false);
  /** Either a friend or a stranger from the approval queue — blocking works
   *  the same for both, so only the name and hash are carried. */
  let pendingBlock: { user_hash: string; nickname: string } | null = $state(null);
  /** Display name for the block dialog, kept for its outro like `removeDialog`. */
  let blockDialogName = $state('');
  /** Blocking someone who only sent a request: there is no friendship or chat
   *  to remove, so the dialog says what blocking them does instead. */
  let blockDialogRequest = $state(false);
  let blocked: BlockedInfo[] = $state([]);
  let blockedOpen = $state(false);
  let unblocking: Set<string> = $state(new Set());
  /** Chat history sealed because its key could not be recovered. Worth saying
   *  plainly: the app otherwise looks healthy, so conversations reading as
   *  empty and sends failing would be a mystery. */
  let chatLocked = $state(false);

  let editingHash: string | null = $state(null);
  let editNickname = $state('');

  let searchQuery = $state('');
  let searchInputEl: HTMLInputElement | undefined = $state();
  let copiedHash: string | null = $state(null);
  let copyTimer: ReturnType<typeof setTimeout> | undefined;

  let onlineFriends: Set<string> = $derived($onlineFriendsStore);
  let unreadCounts: Map<string, number> = $derived($unreadCountsStore);

  function isFriendOnline(hash: string): boolean {
    return onlineFriends.has(hash.toLowerCase());
  }

  let friendRequests: FriendRequestInfo[] = $derived($friendRequestsStore);
  let pendingOffers = $derived($fileOffersStore);

  /** Blank for a sizeless offer; otherwise the app-wide byte format, so an
   *  offer and the transfer it becomes are not measured differently. */
  function formatOfferSize(bytes: number): string {
    return bytes ? formatBytes(bytes) : '';
  }

  /**
   * Accept an offer by starting an ordinary download, seeded with the offering
   * friend as a source. Nothing about the push path bypasses the normal
   * transfer pipeline.
   */
  async function acceptOffer(offer: {
    user_hash: string;
    file_hash: string;
    file_name: string;
    file_size: number;
    ember_file_hash?: string;
  }) {
    try {
      const res = await acceptIncomingFileOffer(offer);
      if (!res) return;
      // The backend reports an offer we already hold as `already_queued`
      // rather than an error, so saying "downloading" would claim something
      // new started when nothing did.
      flash(
        res.already_queued
          ? alreadyQueuedText(res, offer.file_name)
          : res.paused
            ? addedText(res, offer.file_name)
            : m.friends_offer_accepted({ name: offer.file_name }),
      );
      openTransfersAfterDownload(res.already_queued ? 0 : 1);
    } catch (e: unknown) {
      error = toErr(e);
    }
  }
  let failedSearchToastsShown = new Set<string>();
  const FRIEND_HASH_RE = /^[0-9a-f]{32}$/i;

  function validFriendHash(raw: unknown): string | null {
    return typeof raw === 'string' && FRIEND_HASH_RE.test(raw) ? raw.toLowerCase() : null;
  }

  // Whenever a friend comes online, reset our "we already toasted for this
  // hash" memo so the next offline search failure can re-toast. Reactively
  // driven from the onlineFriends store (no separate Tauri listener needed).
  $effect(() => {
    for (const hash of onlineFriends) failedSearchToastsShown.delete(hash);
  });
  let searchingFriends: Set<string> = $derived($searchingFriendsStore);
  let reconnectingFriends = $state(new Set<string>());
  // The shared store, which the `firewall-status` event and the app-wide poll
  // both keep current; a fetch and listener of the page's own duplicated it.
  // Not while disconnected: the store marks that firewalled too, and the
  // banner's advice is about reachability, not about being offline.
  let isFirewalled = $derived($networkStats.firewalled && $networkStats.status !== 'disconnected');
  // A symmetric NAT re-maps per destination, so hole punching cannot get
  // through and a firewalled friend genuinely cannot be reached without port
  // forwarding. Every other NAT class can be punched, so the advice differs.
  //
  // Read from the shared store rather than a local snapshot: the STUN NAT probe
  // resolves well after this page mounts and emits no event of its own, so a
  // one-shot fetch would leave a symmetric user reading the softer advice
  // indefinitely. The store is polled app-wide from `+layout.svelte`.
  let isSymmetricNat = $derived($networkStats.nat_type === 'Symmetric');
  let recheckingFirewall = $state(false);
  let recheckError: string | null = $state(null);

  let browseOpen = $state(false);
  let browseFriendHash = $state('');
  let browseFriendName = $state('');
  let browseFriendIp = $state('');
  let browseFriendPort = $state(0);

  const HOW_COLLAPSED_KEY = 'friends-how-collapsed';
  let howOpen = $state(readHowOpen());
  function readHowOpen(): boolean {
    try { return localStorage.getItem(HOW_COLLAPSED_KEY) !== '1'; } catch { return true; }
  }
  function saveHowOpen() {
    try {
      if (howOpen) localStorage.removeItem(HOW_COLLAPSED_KEY);
      else localStorage.setItem(HOW_COLLAPSED_KEY, '1');
    } catch { /* storage unavailable: it opens again next time */ }
  }

  let isDiscoverable = $derived($isDiscoverableStore);
  let registrationFailed = $derived($discoverabilityFailedStore);
  let processingRequests: Set<string> = $state(new Set());
  let adding = $state(false);

  // Module-scoped lifecycle flag used by async loaders below so they don't
  // patch state after navigation.
  let destroyed = false;

  function autoFocus(node: HTMLElement) {
    node.focus();
  }

  let flashTimer: ReturnType<typeof setTimeout> | undefined;

  /** Whose name is being edited stays where it was: moved to the other list as
   *  they came or went, the field lost the focus, which saves what it holds. */
  let editingListedOnline = $state(false);
  let editedFrom = $state('');
  function listedOnline(hash: string): boolean {
    return hash === editingHash ? editingListedOnline : isFriendOnline(hash);
  }
  function listedName(f: FriendInfo): string {
    return ((f.user_hash === editingHash ? editedFrom : f.nickname) || f.user_hash).toLowerCase();
  }

  let filtered = $derived.by(() => {
    let list = friends;
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      list = list.filter(
        (f) =>
          f.user_hash === editingHash ||
          f.user_hash.toLowerCase().includes(q) ||
          f.nickname.toLowerCase().includes(q) ||
          (f.self_name ?? '').toLowerCase().includes(q),
      );
    }
    return list.slice().sort((a, b) => {
      const aOn = listedOnline(a.user_hash) ? 0 : 1;
      const bOn = listedOnline(b.user_hash) ? 0 : 1;
      if (aOn !== bOn) return aOn - bOn;
      return listedName(a).localeCompare(listedName(b));
    });
  });

  let onlineFiltered = $derived(filtered.filter(f => listedOnline(f.user_hash)));
  let offlineFiltered = $derived(filtered.filter(f => !listedOnline(f.user_hash)));
  // Count only friends that are online — `onlineFriends` (the raw store set)
  // can momentarily hold a hash that isn't in the current friend list, which
  // would inflate the header count.
  let onlineFriendCount = $derived(friends.filter(f => isFriendOnline(f.user_hash)).length);
  let anyUnread = $derived(friends.some((f) => (unreadCounts.get(f.user_hash.toLowerCase()) ?? 0) > 0));
  let markingAllRead = $state(false);

  async function markAllRead() {
    if (markingAllRead) return;
    markingAllRead = true;
    try {
      // What is left unread is disappearing messages nobody has opened.
      if ((await markAllFriendChatsRead()) > 0) toast(m.friends_mark_all_read_kept());
    } catch (e) {
      console.warn('Friends: mark all as read failed', e);
      toastError(translateError(e, m.friends_mark_all_read_failed()));
    } finally {
      markingAllRead = false;
    }
  }

  function openChat(f: FriendInfo) {
    if (chatDisabledFor(f.user_hash)) return;
    // Delegate to the global multi-conversation dock. It opens the
    // dock if not already visible, adds (or focuses) a tab for this
    // friend, and lets the user keep chatting while navigating to
    // other pages. Unread is cleared only after mark-as-read succeeds,
    // so a failed IPC cannot hide a badge for messages that are still unread.
    openChatTab(f.user_hash, f.nickname || f.user_hash.slice(0, 8) + '\u2026');
  }

  /** Each friend's key and the feeds of theirs this device knows, by hash. */
  let friendFeeds = $state<Record<string, { publisher: string; known: number }>>({});

  function loadFriendFeeds() {
    friendsFeeds()
      .then((found) => { if (!destroyed) friendFeeds = found; })
      .catch((e) => console.warn('friends: failed to read their feeds:', e));
  }

  /** Discover, showing this friend's feeds only. */
  function openFriendFeeds(publisher: string) {
    void goto(`/feeds?publisher=${encodeURIComponent(publisher)}`).catch(() => {});
  }

  function openBrowse(f: FriendInfo) {
    browseFriendHash = f.user_hash;
    browseFriendName = f.nickname || f.user_hash.slice(0, 8) + '\u2026';
    browseFriendIp = f.last_ip || '';
    browseFriendPort = f.last_port || 0;
    browseOpen = true;
  }

  function closeBrowse() {
    browseOpen = false;
  }

  function formatLastSeen(ts: number, now: number): string {
    if (!ts) return '';
    const diff = now - ts;
    if (diff < 60) return m.friends_just_now();
    if (diff < 3600) return m.friends_minutes_ago({ minutes: Math.floor(diff / 60) });
    if (diff < 86400) return m.friends_hours_ago({ hours: Math.floor(diff / 3600) });
    return formatCalendarDate(ts, { month: 'short', day: 'numeric' });
  }

  function friendPresence(f: FriendInfo): FriendPresence {
    return presenceOf(f.user_hash, onlineFriends, $friendStatusesStore);
  }

  async function handleAcceptRequest(req: FriendRequestInfo) {
    if (processingRequests.has(req.sender_hash)) return;
    processingRequests.add(req.sender_hash);
    processingRequests = new Set(processingRequests);
    beginFriendRequestMutation();
    try {
      await acceptFriendRequest(req.sender_hash);
      // Optimistically drop the accepted row so it disappears immediately even
      // if the follow-up reconciliation fetch fails.
      dropFriendRequest(req.sender_hash);
      flash(m.friends_accepted_request({ name: req.sender_nickname || req.sender_hash.slice(0, 8) + '\u2026' }));
      await reloadFriendRequests();
      await loadFriends();
    } catch (e: unknown) {
      error = toErr(e);
      // Accept can fail because the request no longer exists (withdrawn, or
      // handled in another window). Resync so a stale row doesn't linger.
      await reloadFriendRequests();
    } finally {
      endFriendRequestMutation();
      processingRequests.delete(req.sender_hash);
      processingRequests = new Set(processingRequests);
    }
  }

  async function handleRetrySearch(f: FriendInfo) {
    // Re-trigger a rendezvous/DHT search for an offline friend. The backend
    // emits `ember:friend-searching` (which drives the row's "Searching…"
    // state) and then a terminal online/failed event, so no extra local
    // spinner state is needed here.
    if (searchingFriends.has(f.user_hash) || reconnectingFriends.has(f.user_hash)) return;
    reconnectingFriends = new Set(reconnectingFriends).add(f.user_hash);
    try {
      await retryFriendSearch(f.user_hash);
    } catch (e: unknown) {
      error = toErr(e);
    } finally {
      const next = new Set(reconnectingFriends);
      next.delete(f.user_hash);
      reconnectingFriends = next;
    }
  }

  /** The most requests the backend keeps waiting; past it new ones are refused. */
  const MAX_FRIEND_REQUESTS = 100;
  /** What resetting the code along with a removal or a block does, and does not. */
  const codeNote = `${m.friends_confirm_code_note()} ${m.friends_reset_code_ip_note()}`;
  let confirmRejectAllOpen = $state(false);
  let rejectingAll = $state(false);

  async function handleRejectAll() {
    confirmRejectAllOpen = false;
    if (rejectingAll) return;
    rejectingAll = true;
    beginFriendRequestMutation();
    let failure: string | null = null;
    try {
      await rejectAllFriendRequests();
      flash(m.friends_rejected_all());
    } catch (e: unknown) {
      failure = toErr(e);
    } finally {
      await reloadFriendRequests();
      endFriendRequestMutation();
      rejectingAll = false;
      if (failure) error = failure;
    }
  }

  let confirmStartChatOverOpen = $state(false);
  /** A new chat key is in place, and used from the next start. */
  let chatStartsOver = $state(false);

  async function handleStartChatOver() {
    confirmStartChatOverOpen = false;
    try {
      await startChatOver();
      chatStartsOver = true;
    } catch (e: unknown) {
      error = toErr(e);
    }
  }

  async function handleRejectRequest(req: FriendRequestInfo) {
    if (processingRequests.has(req.sender_hash)) return;
    processingRequests.add(req.sender_hash);
    processingRequests = new Set(processingRequests);
    beginFriendRequestMutation();
    try {
      await rejectFriendRequest(req.sender_hash);
      dropFriendRequest(req.sender_hash);
      flash(m.friends_rejected_local());
      await reloadFriendRequests();
      await loadFriends();
    } catch (e: unknown) {
      error = toErr(e);
      await reloadFriendRequests();
    } finally {
      endFriendRequestMutation();
      processingRequests.delete(req.sender_hash);
      processingRequests = new Set(processingRequests);
    }
  }

  /**
   * Backstop for the case where no attempt ever reports back at all.
   *
   * A registration that genuinely fails emits `ember:friend-discoverable`
   * with a reason, and that path shows the warning immediately — this timer
   * is not how a real fault is meant to surface. What it covers is silence:
   * an attempt that hangs, or one that never starts because the external IP
   * has yet to be confirmed. It therefore sits past the backend's 60-second
   * registration watchdog on purpose, so the UI never reports a fault while
   * an attempt is still legitimately running. Erring the other way would put
   * a warning on screen during ordinary startups, and one that cries wolf
   * costs us the times it is right.
   */
  const DISCOVERABILITY_GRACE_MS = 90_000;
  let undiscoverable = $state(false);
  /** Deliberately not `$state`. The effect below re-runs on every network
   *  stats poll, so a reactive handle would restart the countdown each time
   *  and the grace period would never elapse. */
  let discoverabilityTimer: ReturnType<typeof setTimeout> | undefined;

  $effect(() => {
    const stalled = $networkStats.status === 'connected' && !isDiscoverable;
    if (!stalled) {
      clearTimeout(discoverabilityTimer);
      discoverabilityTimer = undefined;
      undiscoverable = false;
      return;
    }
    // An attempt that came back failed needs no waiting out — the grace
    // period exists to tell "still trying" apart from "cannot", and the
    // backend has just answered that question.
    if (registrationFailed) {
      clearTimeout(discoverabilityTimer);
      discoverabilityTimer = undefined;
      undiscoverable = true;
      return;
    }
    // Left assigned after it fires, so the poll-driven re-runs above see an
    // armed timer and do not queue another one behind it.
    discoverabilityTimer ??= setTimeout(() => {
      undiscoverable = true;
    }, DISCOVERABILITY_GRACE_MS);
  });

  let recheckTimer: ReturnType<typeof setTimeout> | undefined;

  async function handleRecheckFirewall() {
    recheckingFirewall = true;
    recheckError = null;
    try {
      await kadRecheckFirewall();
    } catch (e) {
      if (destroyed) return;
      recheckError = translateError(e, m.error_operation_failed());
      recheckingFirewall = false;
      return;
    }
    if (destroyed) return;
    clearTimeout(recheckTimer);
    recheckTimer = setTimeout(() => { recheckingFirewall = false; }, 5000);
  }

  // A recheck that found us reachable is done, whenever the store hears it.
  $effect(() => {
    if (!isFirewalled) recheckingFirewall = false;
  });

  $effect(() => {
    const addParam = $page.url.searchParams.get('add');
    if (!addParam) return;
    const nameParam = [...($page.url.searchParams.get('name') ?? '').trim()]
      .slice(0, FRIEND_NAME_MAX_CHARS)
      .join('')
      .trim();
    showAddForm = true;
    untrack(() => {
      if (nameParam) newNickname = nameParam;
      else if (newHash.trim() !== addParam.trim()) newNickname = '';
    });
    linkedName = nameParam || null;
    newHash = addParam;
    addError = null;
    untrack(() => {
      const next = new URL($page.url);
      next.searchParams.delete('add');
      next.searchParams.delete('name');
      void goto(`${next.pathname}${next.search}${next.hash}`, {
        replaceState: true,
        keepFocus: true,
        noScroll: true,
      }).catch(() => {});
    });
  });

  onMount(() => {
    destroyed = false;
    loadFriends();
    loadBlocked();
    loadMyHash();
    loadFriendFeeds();
    isChatLocked()
      .then(v => { if (!destroyed) chatLocked = v; })
      .catch((e) => {
        console.warn('friends: failed to read chat lock state:', e);
        if (!destroyed) chatLocked = true;
      });
    const unlistenFns: (() => void)[] = [];

    // Page-local listeners for side effects not already covered by the shared
    // friends store (which already handles online/offline state updates).
    // We intentionally do NOT register another listener for 'ember:friend-online'
    // — we rely on the `onlineFriendsStore` subscription above to drive
    // `onlineFriends`, and the effect below takes care of the toast-clear
    // side effect. This avoids double event handling when the page is open.
    // 'ember:friend-confirmed' is likewise left to the store, whose debounced
    // refresh writes the same `friendsList` this page renders from; a reload
    // here per event doubled the `get_friends` calls of every rediscovery sweep.

    listen<{ user_hash: string; reason?: string; legacy_code?: boolean }>('ember:friend-search-failed', (event) => {
      if (destroyed) return;
      const hash = validFriendHash(event.payload?.user_hash);
      if (!hash) return;
      const reason = typeof event.payload?.reason === 'string' ? event.payload.reason : 'error';
      const f = friends.find(fr => fr.user_hash === hash);
      const name = f ? (f.nickname || hash.slice(0, 8) + '\u2026') : hash.slice(0, 8) + '\u2026';
      // Reconnect sweeps run on their own, so "offline / unreachable / not
      // found" outcomes are not events the user asked about — the friend card
      // already shows presence. Only surface outcomes they can act on.
      let msg: string | null;
      switch (reason) {
        case 'firewalled':
          msg = m.friends_search_firewalled({ name });
          break;
        case 'secure_v2_required':
          msg = m.error_secure_friend_v2_required();
          break;
        case 'not_found':
          // Someone added from an older code or a bare ID, who has not added
          // us back, can only be found if they still run an old build. An
          // established friend going unfound is just offline.
          msg = event.payload?.legacy_code === true && f && !f.mutual
            ? m.friends_search_needs_new_code({ name })
            : null;
          break;
        default:
          msg = null;
      }
      if (!msg) return;
      // Dedupe after picking the message so a silent sweep result can't
      // suppress the actionable toast that follows it.
      if (failedSearchToastsShown.has(hash)) return;
      failedSearchToastsShown.add(hash);
      while (failedSearchToastsShown.size > 500) {
        const oldest = failedSearchToastsShown.values().next().value;
        if (oldest === undefined) break;
        failedSearchToastsShown.delete(oldest);
      }
      toastWarning(msg);
    }).then(fn => { if (destroyed) fn(); else unlistenFns.push(fn); })
      .catch((e) => console.error('friends: failed to register ember:friend-search-failed listener', e));

    window.addEventListener('pointerdown', onCardMenuPointerDown, true);
    window.addEventListener('keydown', onCardMenuKeydown, true);

    return () => {
      destroyed = true;
      clearTimeout(flashTimer);
      clearTimeout(copyTimer);
      clearTimeout(myHashCopyTimer);
      clearTimeout(recheckTimer);
      clearTimeout(discoverabilityTimer);
      window.removeEventListener('pointerdown', onCardMenuPointerDown, true);
      window.removeEventListener('keydown', onCardMenuKeydown, true);
      unlistenFns.forEach(fn => fn());
    };
  });

  let myHashError = $state(false);

  async function loadMyHash() {
    try {
      const h = await getMyEmberHash();
      if (destroyed) return;
      myHash = h;
      myHashError = false;
    } catch {
      if (destroyed) return;
      myHash = '';
      myHashError = true;
    }
  }

  function flash(msg: string) {
    error = null;
    clearTimeout(flashTimer);
    successMsg = msg;
    flashTimer = setTimeout(() => (successMsg = null), 4000);
  }

  function toErr(e: unknown): string {
    return translateError(e, m.error_operation_failed());
  }

  let myStatus: FriendStatus = $derived($appSettings?.friend_status ?? 'online');
  /** What friends see: Away replaces Online while we are idle. */
  let myShownStatus: FriendStatus = $derived(myStatus === 'online' && $idleAwayStore ? 'away' : myStatus);
  let savingStatus = $state(false);
  async function changeMyStatus(select: HTMLSelectElement) {
    const next = FRIEND_STATUSES.find((s) => s === select.value);
    if (savingStatus || !next || next === myStatus) return;
    savingStatus = true;
    try {
      setAppSettings(await setFriendStatus(next));
    } catch (e: unknown) {
      // The select shows what was picked, not what was saved.
      select.value = myStatus;
      error = translateError(e, m.friends_my_status_failed());
    } finally {
      savingStatus = false;
    }
  }

  let loadFriendsSeq = 0;
  /** `clearError` is false for background-event-driven reloads, which must not
   *  wipe a failure message the user is still reading. */
  async function loadFriends(clearError = true) {
    if (destroyed) return;
    // Guard against overlapping loads (mount plus a mutation's reload, or
    // rapid mutations) resolving out of order and clobbering newer data with a
    // stale snapshot. Only the most recent invocation commits its result.
    const seq = ++loadFriendsSeq;
    // The list itself now lives in the shared store, which the Transfers table
    // and the confirm-event refresh also write. `loadFriendsSeq` only orders
    // this page's own loads, so take a store ticket too and let the newest
    // fetch win whichever surface started it.
    const ticket = beginFriendsListFetch();
    loading = true;
    if (clearError) error = null;
    try {
      const list = await getFriends();
      if (destroyed || seq !== loadFriendsSeq) return;
      friendsLoaded = true;
      // `commitFriendsList` refreshes the store's name cache on the way in, so
      // surfaces holding only a hash — desktop notifications in particular —
      // can still name a friend. Skip the tab reconcile when a newer list has
      // already landed, or this one would close a tab against stale rows.
      if (commitFriendsList(ticket, list)) {
        retainChatTabs(list.map((f) => f.user_hash));
      }
    } catch (e: unknown) {
      if (destroyed || seq !== loadFriendsSeq) return;
      error = toErr(e);
    } finally {
      if (!destroyed && seq === loadFriendsSeq) loading = false;
    }
  }

  async function loadBlocked() {
    if (destroyed) return;
    try {
      const list = await getBlockedFriends();
      if (!destroyed) blocked = list;
    } catch (e: unknown) {
      // A failed block list must not take the page down with it — the
      // friends list above is the primary content and loads independently.
      console.warn('friends: failed to load blocked identities:', e);
    }
  }

  /** The header's Refresh: everything this page loads from the backend. */
  async function refreshAll() {
    await Promise.all([loadFriends(), reloadFriendRequests(), loadBlocked()]);
  }

  function confirmBlock(user_hash: string, nickname: string, fromRequest = false) {
    pendingBlock = { user_hash, nickname };
    blockDialogName = nickname || user_hash.slice(0, 8) + '\u2026';
    blockDialogRequest =
      fromRequest && !friends.some((f) => f.user_hash.toLowerCase() === user_hash.toLowerCase());
    confirmBlockOpen = true;
  }

  async function handleBlock(alsoResetCode = false) {
    if (!pendingBlock) return;
    const target = pendingBlock;
    confirmBlockOpen = false;
    pendingBlock = null;
    // Holds the accept/reject buttons on any matching request card while this
    // runs, so the two cannot be dispatched against the same identity at once.
    processingRequests.add(target.user_hash);
    processingRequests = new Set(processingRequests);
    beginFriendRequestMutation();
    let reportedOk = false;
    // Held rather than assigned to `error` straight away: the reload below
    // calls `loadFriends`, which clears `error` as its own first act, so a
    // message set here would be wiped before it ever painted — leaving a failed
    // block indistinguishable from one that did nothing.
    let failure: string | null = null;
    try {
      await blockFriend(target.user_hash);
      reportedOk = true;
      flash(m.friends_blocked({ name: target.nickname || target.user_hash.slice(0, 8) + '\u2026' }));
    } catch (e: unknown) {
      failure = toErr(e);
    } finally {
      await Promise.all([loadFriends(), loadBlocked()]);
      if (failure) error = failure;
      // Decide from the reloaded list rather than from whether the call
      // threw. The row is committed before the live teardown is
      // acknowledged, so a rejection can still mean "blocked, but the
      // network task did not confirm" — and skipping the cleanup then would
      // leave an open chat tab and an online marker for someone who is in
      // fact blocked. A failure earlier than the write leaves no row, and
      // this correctly does nothing.
      if (reportedOk || blocked.some(b => b.user_hash.toLowerCase() === target.user_hash.toLowerCase())) {
        // Blocking subsumes removal, so the same cleanup applies: online
        // marker, unread badge, in-flight search, chat tab, pending request.
        onlineFriendsStore.update(s => { const next = new Set(s); next.delete(target.user_hash); return next; });
        clearUnread(target.user_hash);
        clearFriendSearch(target.user_hash);
        removeChatForFriend(target.user_hash);
        dropFriendRequest(target.user_hash);
        clearFileOffersForFriend(target.user_hash);
        forgetFriendName(target.user_hash);
      }
      endFriendRequestMutation();
      processingRequests.delete(target.user_hash);
      processingRequests = new Set(processingRequests);
      if (alsoResetCode && !failure) await handleResetCode();
    }
  }

  async function handleUnblock(b: BlockedInfo) {
    if (unblocking.has(b.user_hash)) return;
    unblocking = new Set(unblocking).add(b.user_hash);
    try {
      await unblockFriend(b.user_hash);
      flash(m.friends_unblocked({ name: b.nickname || b.user_hash.slice(0, 8) + '\u2026' }));
      await loadBlocked();
    } catch (e: unknown) {
      error = toErr(e);
    } finally {
      const next = new Set(unblocking);
      next.delete(b.user_hash);
      unblocking = next;
    }
  }

  // A bare public key's Friend ID is a BLAKE3 digest only the backend derives,
  // so the self/duplicate/blocked checks for that form are left to
  // `add_friend`, which reports each as a coded error.
  async function handleAdd() {
    if (adding) return;
    addError = null;
    const hash = newHash.trim();
    const nick = newNickname.trim();
    if (!hash) { addError = m.friends_validation_hash_required(); return; }
    if (!isAcceptedFriendInput(hash)) { addError = m.friends_validation_hash_format(); return; }
    if (friendNameTooLong(nick)) { addError = m.friend_settings_name_too_long({ max: FRIEND_NAME_MAX_CHARS }); return; }
    const canonicalHash = friendHashFromCode(hash);
    // A current code for someone already listed is how a one-sided add made
    // from an older code becomes findable, so it goes through as an update.
    let updatedFriend: FriendInfo | undefined;
    if (canonicalHash !== null) {
      if (myHash && canonicalHash === friendHashFromCode(myHash)) {
        addError = m.friends_validation_self_add();
        return;
      }
      const existing = friends.find((f) => f.user_hash.toLowerCase() === canonicalHash);
      if (existing && !carriesIntroSecret(hash)) {
        addError = m.friends_validation_already_friend();
        return;
      }
      updatedFriend = existing;
      if (blocked.some((b) => b.user_hash.toLowerCase() === canonicalHash)) {
        addError = m.friends_validation_blocked();
        return;
      }
    }
    adding = true;
    try {
      const before = new Set(friends.map((f) => f.user_hash.toLowerCase()));
      // For a public key, re-adding an existing friend is an upsert rather than
      // an error, so the only way to tell it apart is whether a row appeared.
      await addFriend(hash, nick || undefined, nick !== '' && nick === linkedName);
      linkedName = null;
      if (updatedFriend) {
        failedSearchToastsShown.delete(updatedFriend.user_hash.toLowerCase());
        flash(m.friends_code_updated({
          name: nick || updatedFriend.nickname || updatedFriend.user_hash.slice(0, 8) + '\u2026',
        }));
      } else if (canonicalHash) {
        flash(m.friends_added({ name: nick || canonicalHash.slice(0, 8) + '\u2026' }));
      }
      newHash = '';
      newNickname = '';
      showAddForm = false;
      await reloadFriendRequests();
      await loadFriends();
      // `flash` clears `error`, so skip it when the reload failed rather than
      // hide that failure behind a name the stale list cannot supply anyway.
      if (!canonicalHash && !error) {
        const added = friends.find((f) => !before.has(f.user_hash.toLowerCase()));
        flash(added
          ? m.friends_added({ name: nick || added.user_hash.slice(0, 8) + '\u2026' })
          : m.friends_validation_already_friend());
      }
    } catch (e: unknown) {
      addError = toErr(e);
    } finally {
      adding = false;
    }
  }

  function confirmRemoveFriend(f: FriendInfo) {
    pendingRemove = f;
    // Held separately because `handleRemove` clears `pendingRemove` before the
    // dialog finishes its outro, which would blank the name and flip the copy
    // back to the established-friend wording mid-animation.
    removeDialog = {
      name: f.nickname || f.user_hash.slice(0, 8) + '\u2026',
      // Someone who removed us is removed, not a request withdrawn.
      mutual: f.mutual || f.removed_you === true,
    };
    confirmRemoveOpen = true;
  }

  async function handleRemove(alsoResetCode = false) {
    if (!pendingRemove) return;
    const f = pendingRemove;
    confirmRemoveOpen = false;
    pendingRemove = null;
    try {
      await removeFriend(f.user_hash);
      onlineFriendsStore.update(s => { const next = new Set(s); next.delete(f.user_hash); return next; });
      clearUnread(f.user_hash);
      // Drop any in-flight "searching" spinner/timer for the removed friend so
      // it doesn't keep spinning against a row that's about to disappear.
      clearFriendSearch(f.user_hash);
      // Close any open chat tab for the removed friend; leaving it
      // open would show a session for someone who is no longer in
      // the user's friend list and silently fail to send.
      removeChatForFriend(f.user_hash);
      clearFileOffersForFriend(f.user_hash);
      forgetFriendName(f.user_hash);
      const shown = f.nickname || f.user_hash.slice(0, 8) + '\u2026';
      flash(
        f.mutual || f.removed_you
          ? m.friends_removed({ name: shown })
          : m.friends_request_withdrawn({ name: shown }),
      );
      await loadFriends();
      if (alsoResetCode) await handleResetCode();
    } catch (e: unknown) {
      error = toErr(e);
    }
  }

  function startEdit(f: FriendInfo) {
    editingListedOnline = isFriendOnline(f.user_hash);
    editingHash = f.user_hash;
    editNickname = f.nickname;
    editedFrom = f.nickname;
  }

  let saveEditPending = false;
  async function saveEdit() {
    if (!editingHash || saveEditPending) return;
    saveEditPending = true;
    const hash = editingHash;
    const nick = editNickname.trim();
    // The editor stays open and says why next to the field.
    if (friendNameTooLong(nick)) {
      saveEditPending = false;
      return;
    }
    // Clicked into and out of unchanged, as their settings dialog does: no
    // save. `renameFriend` reads a name equal to theirs as "no label", and
    // until their session says what they are called, theirs is a stand-in
    // equal to the label — a typed name, or one carried over from before
    // labels — so saving it unchanged would drop the label for good.
    // Against the name it opened with: they may have renamed themselves since,
    // and their old name must not become a label.
    if (nick === editedFrom.trim()) {
      if (editingHash === hash) editingHash = null;
      saveEditPending = false;
      return;
    }
    try {
      await renameFriend(hash, nick);
      // Blur-to-save means the user may already be renaming a different friend
      // by the time this resolves; only close the editor if it is still ours.
      if (editingHash === hash) editingHash = null;
    } catch (e: unknown) {
      error = toErr(e);
    } finally {
      saveEditPending = false;
    }
  }

  /** Save a friend's name, from the card or from their settings, and carry it
   *  to every place that shows it. */
  async function renameFriend(hash: string, nick: string): Promise<void> {
    const selfName = friends.find((f) => f.user_hash === hash)?.self_name ?? '';
    // Their own name, saved unchanged or typed back, is no label: the card
    // keeps following their renames.
    const label = nick === selfName ? '' : nick;
    await updateFriendNickname(hash, label);
    const shown = label || selfName;
    patchFriendsList((list) =>
      list.map((f) => (f.user_hash === hash ? { ...f, alias: label, nickname: shown } : f)),
    );
    showFriendName(hash, shown, label);
    // The backend drops characters it will not store, so the saved name can
    // differ from the typed one. Whatever list the store holds once this
    // settles postdates the rename.
    void refreshFriendsList().then(() => {
      const saved = friends.find((f) => f.user_hash === hash);
      if (saved && saved.nickname !== shown) showFriendName(hash, saved.nickname, saved.alias);
    });
  }

  /** The open settings dialog and the chat tab keep their own copy of the
   *  name; the list and the name cache follow the store. */
  function showFriendName(hash: string, nick: string, alias: string) {
    const open = settingsFor.current;
    if (open?.user_hash === hash) settingsFor.current = { ...open, nickname: nick, alias };
    renameChatTab(hash, nick || hash.slice(0, 8) + '\u2026');
  }

  function cancelEdit() {
    editingHash = null;
  }

  function editKeydown(e: KeyboardEvent) {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'Enter') saveEdit();
    else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      cancelEdit();
    }
  }

  function addFormKeydown(e: KeyboardEvent) {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'Enter') handleAdd();
    else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      showAddForm = false;
      addError = null;
    }
  }

  function formatDate(ts: number): string {
    if (!ts) return '';
    return formatCalendarDate(ts, {
      year: 'numeric', month: 'short', day: 'numeric',
    });
  }

  // The per-card overflow menu is a native `<details>`, matching the toolbar
  // menu on the Transfers page. `<details>` only closes on its own summary, so
  // selecting an item, clicking elsewhere, or pressing Escape closes it here.
  function closeCardMenu(from: HTMLElement) {
    const menu = from.closest('details');
    if (menu) closeDetails(menu);
  }

  /** Focus left on a now-hidden item is lost, and a dialog opened from the
   *  menu would have nowhere to return it, so it goes back to the summary. */
  function closeDetails(menu: HTMLDetailsElement) {
    if (menu.contains(document.activeElement)) menu.querySelector('summary')?.focus();
    menu.open = false;
  }

  function closeCardMenus(keepContaining?: Element | null) {
    for (const el of document.querySelectorAll<HTMLDetailsElement>('.card-more[open]')) {
      if (keepContaining && el.contains(keepContaining)) continue;
      closeDetails(el);
    }
  }

  function onCardMenuToggle(e: Event) {
    const menu = e.currentTarget as HTMLDetailsElement;
    if (menu.open) closeCardMenus(menu);
  }

  function onCardMenuPointerDown(e: PointerEvent) {
    const target = e.target instanceof Element ? e.target : null;
    closeCardMenus(target);
  }

  function onCardMenuKeydown(e: KeyboardEvent) {
    if (e.key !== 'Escape') return;
    // Only swallow Escape when a menu is actually open, so dialogs and the
    // nickname editor keep their own Escape handling.
    if (!document.querySelector('.card-more[open]')) return;
    closeCardMenus();
    e.preventDefault();
    e.stopPropagation();
  }

  // Both go through `copyToClipboard` for its execCommand fallback (WebView2
  // can deny the async clipboard API) and report failure — silently doing
  // nothing is a bad outcome for the main "share my Ember ID" action.
  async function copyHash(hash: string) {
    if (!(await copyToClipboard(hash))) {
      toastError(m.kad_clipboard_unavailable());
      return;
    }
    clearTimeout(copyTimer);
    copiedHash = hash;
    copyTimer = setTimeout(() => (copiedHash = null), 1500);
  }

  async function handleResetCode() {
    confirmResetCodeOpen = false;
    if (resettingCode) return;
    resettingCode = true;
    try {
      const code = await resetFriendCode();
      if (destroyed) return;
      myHash = code;
      myHashError = false;
      myHashCopied = false;
      flash(m.friends_reset_code_done());
    } catch (e: unknown) {
      if (!destroyed) error = toErr(e);
    } finally {
      resettingCode = false;
    }
  }

  async function copyMyHash() {
    if (!(await copyToClipboard(myHash))) {
      toastError(m.kad_clipboard_unavailable());
      return;
    }
    clearTimeout(myHashCopyTimer);
    myHashCopied = true;
    myHashCopyTimer = setTimeout(() => (myHashCopied = false), 1500);
  }

</script>

<!-- Someone who never accepted has no upload priority to lose and is not
     really a friend being removed, so the established-friend wording would
     describe a consequence that does not exist. -->
<ConfirmDialog
  bind:open={confirmRemoveOpen}
  title={removeDialog.mutual ? m.friends_confirm_remove_title() : m.friends_confirm_withdraw_title()}
  message={removeDialog.mutual
    ? `${m.friends_confirm_remove_message({ name: removeDialog.name })} ${codeNote}`
    : m.friends_confirm_withdraw_message({ name: removeDialog.name })}
  confirmLabel={removeDialog.mutual ? m.common_remove() : m.friends_withdraw_title()}
  danger={true}
  onconfirm={() => void handleRemove()}
  altLabel={removeDialog.mutual ? m.friends_remove_and_reset() : undefined}
  onalt={removeDialog.mutual ? () => void handleRemove(true) : undefined}
  altDanger={true}
/>

<ConfirmDialog
  bind:open={confirmRejectAllOpen}
  title={m.friends_reject_all_title()}
  message={m.friends_reject_all_message({ count: friendRequests.length })}
  confirmLabel={m.friends_reject_all()}
  danger={true}
  onconfirm={handleRejectAll}
/>

<ConfirmDialog
  bind:open={confirmStartChatOverOpen}
  title={m.friends_chat_start_over_title()}
  message={m.friends_chat_start_over_message()}
  confirmLabel={m.friends_chat_start_over()}
  danger={true}
  focusCancel={true}
  onconfirm={handleStartChatOver}
/>

<ConfirmDialog
  bind:open={confirmResetCodeOpen}
  title={m.friends_reset_code_confirm_title()}
  message={m.friends_reset_code_confirm_message()}
  confirmLabel={m.friends_reset_code()}
  danger={true}
  onconfirm={handleResetCode}
/>

<ConfirmDialog
  bind:open={confirmBlockOpen}
  title={m.friends_confirm_block_title()}
  message={blockDialogRequest
    ? `${m.friends_confirm_block_request_message({ name: blockDialogName })} ${codeNote}`
    : `${m.friends_confirm_block_message({ name: blockDialogName })} ${codeNote}`}
  confirmLabel={m.friends_block()}
  danger={true}
  onconfirm={() => void handleBlock()}
  altLabel={m.friends_block_and_reset()}
  onalt={() => void handleBlock(true)}
  altDanger={true}
/>

<BrowseFriendDialog
  bind:open={browseOpen}
  friendHash={browseFriendHash}
  friendName={browseFriendName}
  friendLastIp={browseFriendIp}
  friendLastPort={browseFriendPort}
  onclose={closeBrowse}
/>

{#if settingsFor.current}
  <FriendSettingsDialog
    friend={settingsFor.current}
    onrename={renameFriend}
    onclose={() => (settingsFor.current = null)}
  />
{/if}

<div class="page-header">
  <div>
    <h2 class="friends-title">
      {m.nav_friends()}
    </h2>
    <p class="page-subtitle">{m.friends_page_subtitle()}</p>
  </div>
  <div class="header-actions">
    {#if anyUnread}
      <button
        class="ghost"
        title={m.friends_mark_all_read_title()}
        disabled={markingAllRead}
        aria-busy={markingAllRead ? 'true' : undefined}
        onclick={markAllRead}
      >{markingAllRead ? m.friends_marking_all_read() : m.friends_mark_all_read()}</button>
    {/if}
    <button class="ghost" onclick={() => void refreshAll()} disabled={loading}>{m.common_refresh()}</button>
  </div>
</div>

<div class="page-content friends-content">
  <div class="alerts-stack">
    {#if error}
      <div class="banner error-banner" role="alert">
        <span>{error}</span>
        <button class="ghost" onclick={() => (error = null)}>{m.common_dismiss()}</button>
      </div>
    {:else if successMsg}
      <div class="banner success-banner" role="status">
        <span>{successMsg}</span>
      </div>
    {/if}

    {#if isFirewalled}
      <div class="banner firewall-banner" role="status">
        <div class="firewall-banner-content">
          <svg class="firewall-icon" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <path d="M10 1l7 3v5c0 4.5-3 8.5-7 10-4-1.5-7-5.5-7-10V4z"/>
            <line x1="10" y1="7" x2="10" y2="11"/>
            <circle cx="10" cy="14" r="0.5" fill="currentColor" stroke="none"/>
          </svg>
          <div class="firewall-text">
            <strong>{m.friends_firewall_title()}</strong>
            {isSymmetricNat ? m.friends_firewall_body_symmetric() : m.friends_firewall_body()}
          </div>
        </div>
        <button class="firewall-recheck" onclick={handleRecheckFirewall} disabled={recheckingFirewall}>
          {recheckingFirewall ? m.friends_firewall_checking() : m.friends_firewall_recheck()}
        </button>
        {#if recheckError}
          <span class="firewall-recheck-error" role="status">{m.friends_firewall_recheck_failed({ error: recheckError })}</span>
        {/if}
      </div>
    {/if}

    {#if chatLocked}
      <div class="banner undiscoverable-banner" role="alert">
        <div class="firewall-banner-content">
          <svg class="undiscoverable-icon" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <rect x="4" y="9" width="12" height="8" rx="1.5"/>
            <path d="M7 9V6.5a3 3 0 0 1 6 0V9"/>
          </svg>
          <div class="firewall-text">
            <strong>{m.friends_chat_locked_title()}</strong>
            {chatStartsOver ? m.friends_chat_start_over_done() : m.friends_chat_locked_body()}
          </div>
        </div>
        {#if !chatStartsOver}
          <button class="firewall-recheck" onclick={() => void goto('/settings?section=backup')}>
            {m.friends_chat_locked_restore()}
          </button>
          <button class="firewall-recheck" onclick={() => (confirmStartChatOverOpen = true)}>
            {m.friends_chat_start_over()}
          </button>
        {/if}
      </div>
    {/if}

    <!-- Only when not firewalled, which is the case that had no signal at
         all. A firewalled user already has the banner above telling them
         their reachability is limited, and stacking a second one would bury
         the advice that is actually actionable. No retry control: the network
         task is already retrying every ten seconds, so a button would do
         nothing the app is not doing anyway. -->
    {#if !isFirewalled && undiscoverable}
      <div class="banner undiscoverable-banner" role="status">
        <div class="firewall-banner-content">
          <svg class="undiscoverable-icon" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="10" cy="10" r="7.5"/>
            <line x1="5" y1="5" x2="15" y2="15"/>
          </svg>
          <div class="firewall-text">
            <strong>{m.friends_undiscoverable_title()}</strong>
            {m.friends_undiscoverable_body()}
          </div>
        </div>
      </div>
    {/if}
  </div>

  <!-- Your Friend Code + network status -->
  {#if myHash}
    <div class="my-id-card">
      <div class="my-id-left">
        <div class="my-id-icon" aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="5" width="18" height="14" rx="2"/>
            <circle cx="9" cy="12" r="2.5"/>
            <path d="M15 10h3M15 14h2"/>
          </svg>
        </div>
        <div class="my-id-info">
          <span class="my-id-label">{m.friends_your_id_label()}</span>
          <span class="my-id-hash">{myHash}</span>
          <span class="my-id-hint">{m.friends_id_share_hint()}</span>
          <!-- Discoverability only: the banner above already says firewalled. -->
          {#if isDiscoverable}
            <span class="my-id-status discoverable">{m.friends_status_discoverable()}</span>
          {:else if undiscoverable}
            <span class="my-id-status undiscoverable">{m.friends_status_undiscoverable()}</span>
          {/if}
          {#if $identityOnlineElsewhere}
            <!-- Not a live region: it holds for as long as both run, and is
                 read with the rest of the card. -->
            <span class="my-id-status undiscoverable">{m.friends_identity_elsewhere()}</span>
          {/if}
          <div class="my-status-row">
            <span
              class="my-status-dot"
              class:dot-online={myShownStatus === 'online'}
              class:dot-away={myShownStatus === 'away'}
              class:dot-busy={myShownStatus === 'busy'}
              aria-hidden="true"
            ></span>
            <label for="my-friend-status">{m.friends_my_status_label()}</label>
            <select
              id="my-friend-status"
              value={myStatus}
              disabled={!$appSettings || savingStatus}
              aria-describedby="my-friend-status-hint"
              onchange={(e) => void changeMyStatus(e.currentTarget)}
            >
              {#each FRIEND_STATUSES as status (status)}
                <option value={status}>{friendPresenceLabel(status)}</option>
              {/each}
            </select>
          </div>
          <span id="my-friend-status-hint" class="my-status-hint">
            {myShownStatus !== myStatus ? m.friends_my_status_idle() : m.friends_my_status_hint()}
          </span>
        </div>
      </div>
      <div class="my-id-actions">
        <button type="button" class="my-id-copy" class:copied={myHashCopied} onclick={copyMyHash}>
          {#if myHashCopied}
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <polyline points="3 8 7 12 13 4"/>
            </svg>
            {m.common_copied()}
          {:else}
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <rect x="5" y="5" width="9" height="9" rx="1.5"/>
              <path d="M3 11V3a1.5 1.5 0 011.5-1.5H11"/>
            </svg>
            {m.common_copy()}
          {/if}
        </button>
        <button
          type="button"
          class="ghost my-id-reset"
          onclick={() => { confirmResetCodeOpen = true; }}
          disabled={resettingCode}
        >{m.friends_reset_code()}</button>
      </div>
    </div>
  {:else if myHashError}
    <!-- Hiding the card outright made a transient failure look like the app
         had no identity, with nothing to retry and no explanation. -->
    <div class="my-id-card">
      <div class="my-id-left">
        <div class="my-id-info">
          <span class="my-id-label">{m.friends_your_id_label()}</span>
          <span class="my-id-hint">{m.friends_id_load_failed()}</span>
        </div>
      </div>
      <button type="button" class="my-id-copy" onclick={() => void loadMyHash()}>{m.common_retry()}</button>
    </div>
  {/if}

  <!-- How Friends work -->
  <!-- Read off the element: this runs before the binding has caught up. -->
  <details class="how-panel" bind:open={howOpen} ontoggle={(e) => { howOpen = e.currentTarget.open; saveHowOpen(); }}>
    <summary class="how-title">{m.friends_how_title()}</summary>
    <ul class="how-list">
      <li>{m.friends_how_share()}</li>
      <li>{m.friends_how_mutual()}</li>
      <li>{m.friends_how_priority()}</li>
      <li>{m.friends_how_encrypted()}</li>
    </ul>
  </details>

  <!-- Pending friend requests -->
  {#if pendingOffers.length > 0}
    <div class="requests-section">
      <div class="requests-header">
        <span class="requests-title">{m.friends_offers_title()}</span>
        <span class="requests-badge">{pendingOffers.length}</span>
      </div>
      <div class="requests-list">
        {#each pendingOffers as offer (offerKey(offer.user_hash, offer.file_hash))}
          {@const accepting = $acceptingOfferStore === offerKey(offer.user_hash, offer.file_hash)}
          <div
            class="request-card"
            in:fly={{ y: 6, duration: prefersReducedMotion.current ? 0 : 200 }}
            out:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
            animate:flip={{ duration: prefersReducedMotion.current ? 0 : 200 }}
          >
            <div class="request-avatar">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                <path d="M12 16V4" />
                <path d="M7 9l5-5 5 5" />
                <path d="M4 17v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2" />
              </svg>
            </div>
            <div class="request-info">
              <span class="request-name">
                <bdi>{offer.file_name}</bdi>
                {#if offer.friends_only}
                  <span class="request-badge request-badge-friends" title={m.browse_friends_only_title()}>{m.library_friends_only_badge()}</span>
                {/if}
              </span>
              <span class="request-hash">
                {m.friends_offer_from({ name: sharedFriendLabel(offer.user_hash, null, $friendNamesStore) })}
                {#if offer.file_size}&nbsp;&middot;&nbsp;{formatOfferSize(offer.file_size)}{/if}
              </span>
            </div>
            <div class="request-actions">
              <button
                class="request-accept"
                disabled={$acceptingOfferStore !== null}
                aria-busy={accepting}
                onclick={() => acceptOffer(offer)}
              >{accepting ? m.browse_downloading() : m.friends_offer_download()}</button>
              <!-- Only the offer being accepted is held, as in the dock:
                   dismissing another one starts nothing. -->
              <button
                class="request-reject"
                disabled={accepting}
                onclick={() => clearFileOffer(offer.user_hash, offer.file_hash)}
              >{m.common_dismiss()}</button>
            </div>
          </div>
        {/each}
      </div>
    </div>
  {/if}

  {#if friendRequests.length > 0}
    <div class="requests-section">
      <div class="requests-header">
        <span class="requests-title">{m.friends_requests_title()}</span>
        <span class="requests-badge">{friendRequests.length}</span>
        {#if friendRequests.length > 1}
          <button class="firewall-recheck" onclick={() => (confirmRejectAllOpen = true)} disabled={rejectingAll}>
            {m.friends_reject_all()}
          </button>
        {/if}
      </div>
      {#if friendRequests.length >= MAX_FRIEND_REQUESTS || friendRequests.some((req) => req.list_full)}
        <p class="requests-explainer" role="status">{m.friends_requests_full()}</p>
      {/if}
      <!-- The badges below are the most prominent thing on each card and read
           as a verdict on the person. Say once, in the open, that they are a
           statement about a signature — the distinction was only ever in a
           tooltip nobody hovers. -->
      <p class="requests-explainer">{m.friends_requests_verified_explainer()}</p>
      <div class="requests-list">
        {#each friendRequests as req (req.sender_hash)}
          {@const reqName = sharedFriendLabel(req.sender_hash, req.sender_nickname, $friendNamesStore)}
          <div
            class="request-card"
            in:fly={{ y: 6, duration: prefersReducedMotion.current ? 0 : 200 }}
            out:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
            animate:flip={{ duration: prefersReducedMotion.current ? 0 : 200 }}
          >
            <div class="request-avatar">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="8" r="4"/>
                <path d="M4 21c0-4.418 3.582-8 8-8s8 3.582 8 8"/>
              </svg>
            </div>
            <div class="request-info">
              <span class="request-name">
                <!--
                  M14: nickname is peer-controlled. Wrap in `<bdi>`
                  so RTL/LTR override characters embedded in a
                  malicious nickname can't reorder the surrounding
                  layout (e.g. flipping "Verified"/"Unverified"
                  next to a different name). Default Svelte
                  escaping prevents XSS; this closes the
                  bidi-spoofing presentation gap.
                -->
                <bdi dir="auto" title={req.sender_nickname || undefined}>{req.sender_nickname || m.friends_unknown_sender()}</bdi>
                {#if req.verified}
                  <!-- "Verified" badge: see commit history for the
                       cryptographic semantics. -->
                  <span class="request-badge request-badge-verified" title={m.friends_request_verified_title()}>{m.friends_request_verified()}</span>
                {:else}
                  <!-- Unverified: peer didn't complete identity
                       verification on this session. -->
                  <span class="request-badge request-badge-unverified" title={m.friends_request_unverified_title()}>{m.friends_request_unverified()}</span>
                {/if}
              </span>
              <span class="request-hash" title={req.sender_hash}>{req.sender_hash.slice(0, 8)}&hellip;{req.sender_hash.slice(-6)}</span>
            </div>
            <div class="request-actions">
              <button class="request-accept" onclick={() => handleAcceptRequest(req)} disabled={processingRequests.has(req.sender_hash)} aria-label={m.friends_accept_aria({ name: reqName })}>{m.friends_accept()}</button>
              <button class="request-reject" onclick={() => handleRejectRequest(req)} disabled={processingRequests.has(req.sender_hash)} aria-label={m.friends_reject_aria({ name: reqName })}>{m.friends_reject()}</button>
              <!-- Rejecting only clears the row; the same stranger can ask
                   again immediately. Blocking from here is the way to make
                   a persistent requester stop. -->
              <button class="request-block" onclick={() => confirmBlock(req.sender_hash, req.sender_nickname, true)} disabled={processingRequests.has(req.sender_hash)} aria-label={m.friends_block_aria({ name: reqName })}>{m.friends_block()}</button>
            </div>
          </div>
        {/each}
      </div>
    </div>
  {/if}

  <!-- Controls bar -->
  <div class="controls-bar">
    <div class="controls-left">
      <button
        class="add-btn"
        class:primary={!showAddForm}
        class:secondary={showAddForm}
        onclick={() => { showAddForm = !showAddForm; addError = null; }}
      >
        {showAddForm ? m.common_cancel() : m.friends_add_friend()}
      </button>
    </div>
    <div class="controls-right">
      {#if friends.length > 0}
        <div class="search-wrap">
          <span class="search-icon">
            <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
              <circle cx="8.5" cy="8.5" r="5.5"/><line x1="12.5" y1="12.5" x2="17" y2="17"/>
            </svg>
          </span>
          <input
            type="text"
            class="search-input"
            bind:this={searchInputEl}
            bind:value={searchQuery}
            placeholder={m.common_search_placeholder()}
            aria-label={m.common_search()}
            onkeydown={(e) => {
              if (e.key !== 'Escape' || !searchQuery || e.isComposing || e.keyCode === 229) return;
              e.preventDefault();
              e.stopPropagation();
              searchQuery = '';
            }}
          />
          {#if searchQuery}
            <button type="button" class="search-clear" onclick={() => { searchQuery = ''; }} title={m.friends_clear_search()} aria-label={m.friends_clear_search()}><IconX size={12} /></button>
          {/if}
        </div>
      {/if}
      <span class="inline-stat">
        {plural(friends.length, {
          one: () => m.friends_online_count_one({ online: onlineFriendCount, total: friends.length }),
          oneShowsCount: true,
          few: () => m.friends_online_count_few({ online: onlineFriendCount, total: friends.length }),
          other: () => m.friends_online_count_other({ online: onlineFriendCount, total: friends.length }),
        })}
      </span>
    </div>
  </div>

  {#if showAddForm}
    <div class="add-form">
      <!-- Labelled above, not only by placeholders that go once there is
           text; the nickname counted against its cap like other names. -->
      <div class="add-form-inner">
        <label class="add-field hash-field">
          <span class="add-field-label">{m.friends_hash_placeholder()}</span>
          <input
            type="text"
            bind:value={newHash}
            placeholder="ember3:"
            maxlength="192"
            spellcheck="false"
            autocomplete="off"
            class="hash-input"
            onkeydown={addFormKeydown}
          />
        </label>
        <label class="add-field nick-field">
          <span class="dlg-field-head">
            <span class="add-field-label">{m.friends_nickname_placeholder()}</span>
            <span class="dlg-count" aria-hidden="true">{[...newNickname].length}/64</span>
          </span>
          <input
            type="text"
            bind:value={newNickname}
            maxlength="64"
            class="nick-input"
            onkeydown={addFormKeydown}
          />
        </label>
        <button onclick={handleAdd} disabled={!newHash.trim() || adding}>{adding ? m.friends_adding() : m.common_add()}</button>
      </div>
      {#if addError}
        <!-- Announced: the field it belongs to is above it and keeps focus,
             so a silent message is one a screen-reader user never hears. -->
        <div class="field-error" role="alert">{addError}</div>
      {/if}
    </div>
  {/if}

  {#if searchQuery.trim() && friends.length > 0}
    <div class="result-count-row">
      <span class="result-count">
        {plural(filtered.length, {
          one: () => m.friends_match_count_one({ count: filtered.length }),
          oneShowsCount: true,
          few: () => m.friends_match_count_few({ count: filtered.length }),
          other: () => m.friends_match_count_other({ count: filtered.length }),
        })}
      </span>
    </div>
  {/if}

  {#if loading && friends.length === 0}
    <div class="empty-state">
      <div class="spinner lg"></div>
      <p>{m.friends_loading()}</p>
    </div>
  {:else if friends.length === 0 && !friendsLoaded}
    <!-- Nothing on screen and no successful load yet: it failed, or it is
         still arriving. Either way this is not an empty friends list. -->
    <div class="empty-state">
      {#if error}
        <p class="empty-title">{m.friends_load_failed()}</p>
        <button class="empty-action" onclick={() => loadFriends()} disabled={loading}>
          {loading ? m.common_loading() : m.common_retry()}
        </button>
      {:else}
        <div class="spinner lg"></div>
        <p>{m.friends_loading()}</p>
      {/if}
    </div>
  {:else if friends.length === 0}
    <div class="empty-state">
      <div class="empty-icon">
        <svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="18" cy="16" r="6"/>
          <path d="M6 38c0-6.627 5.373-12 12-12h0c6.627 0 12 5.373 12 12"/>
          <circle cx="36" cy="16" r="5"/>
          <path d="M42 38c0-5.523-4.477-10-10-10-1.5 0-2.93.33-4.21.92"/>
          <line x1="36" y1="28" x2="36" y2="34"/>
          <line x1="33" y1="31" x2="39" y2="31"/>
        </svg>
      </div>
      <p class="empty-title">{m.friends_empty_title()}</p>
      <p class="empty-sub">{m.friends_empty_sub()}</p>
      <button class="empty-action" onclick={() => { showAddForm = true; addError = null; }}>{m.friends_add_friend()}</button>
    </div>
  {:else if filtered.length === 0}
    <!-- Like the other pages' no-match states: what happened, and the way out. -->
    <div class="empty-state">
      <svg class="icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><line x1="20" y1="20" x2="16" y2="16"/></svg>
      <p class="empty-title">{m.friends_no_matches()}</p>
      <p class="empty-sub">{m.friends_no_matches_sub()}</p>
      <!-- The button goes with the state it ends, so focus moves to the
           search box rather than falling back to the top of the page. -->
      <button type="button" class="ghost empty-action" onclick={() => { searchQuery = ''; searchInputEl?.focus(); }}>{m.friends_clear_search()}</button>
    </div>
  {:else}
    <!--
      Compact friend row. Presence is stated once (the avatar dot) because the
      section headers above already group online vs offline, and unread is
      counted on the Chat button, the same pill the room list and the dock
      use, whatever the status line is busy saying. Reference
      data (internal ID, last address, added date) and the secondary actions live
      in the overflow menu so the resting card is name + status + Chat.
    -->
    {#snippet friendCard(f: FriendInfo, isOnline: boolean)}
      {@const presence = friendPresence(f)}
      {@const unread = unreadCounts.get(f.user_hash.toLowerCase()) ?? 0}
      {@const searching = searchingFriends.has(f.user_hash) || reconnectingFriends.has(f.user_hash)}
      {@const truncatedId = `${f.user_hash.slice(0, 8)}\u2026${f.user_hash.slice(-6)}`}
      {@const lastAddr = f.last_ip && f.last_port > 0 ? `${f.last_ip}:${f.last_port}` : (f.last_ip || '')}
      {@const shortName = f.nickname || f.user_hash.slice(0, 8)}
      {@const feeds = friendFeeds[f.user_hash.toLowerCase()]}
      <div class="friend-card" class:editing={editingHash === f.user_hash}>
        <div class="card-avatar">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="12" cy="8" r="4"/>
            <path d="M4 21c0-4.418 3.582-8 8-8s8 3.582 8 8"/>
          </svg>
          <!-- Named rather than decorative: the status line below states
               presence only when nothing higher-priority (searching, unread,
               waiting-accept) has taken that slot, so on a busy card the dot
               is the only place online/offline is said at all. -->
          <span
            class="status-dot"
            class:dot-online={presence === 'online'}
            class:dot-away={presence === 'away'}
            class:dot-busy={presence === 'busy'}
            class:dot-offline={presence === 'offline'}
            role="img"
            aria-label={friendPresenceLabel(presence)}
          ></span>
        </div>

        <div class="card-identity">
          {#if editingHash === f.user_hash}
            <input
              type="text"
              class="edit-input"
              bind:value={editNickname}
              onkeydown={editKeydown}
              onblur={saveEdit}
              maxlength="64"
              placeholder={f.self_name || m.friends_nickname_edit_placeholder()}
              use:autoFocus
              aria-label={m.friends_nickname_edit_placeholder()}
              aria-invalid={friendNameTooLong(editNickname)}
              aria-describedby={friendNameTooLong(editNickname) ? `edit-error-${f.user_hash}` : undefined}
            />
            {#if friendNameTooLong(editNickname)}
              <span id="edit-error-{f.user_hash}" class="edit-error" role="alert">
                {m.friend_settings_name_too_long({ max: FRIEND_NAME_MAX_CHARS })}
              </span>
            {/if}
          {:else}
            <div class="card-name-row">
              <button class="nick-btn" onclick={() => startEdit(f)} title={m.friends_edit_nickname_title()} aria-label={m.friends_edit_nickname_aria({ name: f.nickname ? shortName : m.friends_no_nickname() })}>
                <!-- `<bdi>` isolates the peer-supplied nickname from
                     the surrounding UI direction. -->
                {#if f.nickname}<bdi dir="auto">{f.nickname}</bdi>{:else}{m.friends_no_nickname()}{/if}
              </button>
              {#if f.mutual && isOnline}
                <!-- Icon only: the encryption guarantee is identical for every
                     mutual online friend, so spelling it out on each card was
                     pure repetition. Wording stays in the tooltip. -->
                <span class="lock-glyph" role="img" title={m.friends_encrypted_chat_title()} aria-label={m.friends_encrypted_chat()}>
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <rect x="3.5" y="7" width="9" height="6.5" rx="1.5"/>
                    <path d="M5.5 7V5.5a2.5 2.5 0 0 1 5 0V7"/>
                  </svg>
                </span>
              {/if}
            </div>
            <!-- Under a label, the name they chose stays in view, so a label
                 never hides who this is and their renames still show. -->
            {#if f.alias && f.self_name && f.self_name !== f.alias}
              <bdi
                dir="auto"
                class="self-name"
                title={m.friends_self_name_title({ name: f.self_name })}
              >{f.self_name}</bdi>
            {/if}
          {/if}
          <!-- Exactly one status line, highest-priority state wins. -->
          <span class="card-substatus">
            {#if searching}
              <span class="status-searching">{m.friends_status_searching()}</span>
            {:else if f.removed_you}
              <span class="status-pending">{m.friends_status_removed_you()}</span>
            {:else if !f.mutual}
              <span class="status-pending">{m.friends_status_waiting_accept()}</span>
            {:else if unread > 0}
              <span class="status-unread">
                {plural(unread, {
                  one: () => m.friends_unread_one({ count: unread }),
                  oneShowsCount: true,
                  few: () => m.friends_unread_few({ count: unread }),
                  other: () => m.friends_unread_other({ count: unread }),
                })}
              </span>
            {:else if presence === 'online'}
              <span class="status-online">{m.friends_status_online()}</span>
            {:else if presence === 'away'}
              <span class="status-away">{m.friends_status_away()}</span>
            {:else if presence === 'busy'}
              <span class="status-busy">{m.friends_status_busy()}</span>
            {:else if f.last_seen}
              {m.friends_status_last_seen({ when: formatLastSeen(f.last_seen, $minuteClock) })}
            {:else}
              {m.friends_status_added({ when: formatDate(f.added_at) })}
            {/if}
          </span>
          {#if f.mutual && !isOnline && legacyStrandedFriends.has(f.user_hash.toLowerCase())}
            <span class="card-legacy-hint">{m.friends_legacy_stranded_hint()}</span>
          {/if}
          {#if (feeds?.known ?? 0) > 0 && feeds}
            <button type="button" class="card-feeds-link" onclick={() => openFriendFeeds(feeds.publisher)}>
              {plural(feeds.known, {
                one: () => m.friends_feeds_known_one({ count: feeds.known }),
                oneShowsCount: true,
                few: () => m.friends_feeds_known_few({ count: feeds.known }),
                other: () => m.friends_feeds_known_other({ count: feeds.known }),
              })}
            </button>
          {/if}
        </div>

        <div class="card-controls">
          <button
            class="chat-btn"
            onclick={() => openChat(f)}
            disabled={chatDisabledFor(f.user_hash)}
            title={chatDisabledFor(f.user_hash)
              ? chatOffByFriendSetting($appSettings, f.user_hash)
                ? m.chat_dock_chat_disabled_friend()
                : m.chat_dock_chat_disabled()
              : isOnline ? m.friends_encrypted_chat_title() : m.friends_action_chat()}
          >
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
              <path d="M2 3h12v8H5l-3 3z"/>
            </svg>
            <span class="chat-btn-label">{m.friends_action_chat()}</span>
            {#if unread > 0}
              <span class="count-pill" aria-hidden="true">{unread > 99 ? '99+' : unread}</span>
              <span class="sr-only">
                {plural(unread, {
                  one: () => m.friends_unread_one({ count: unread }),
                  oneShowsCount: true,
                  few: () => m.friends_unread_few({ count: unread }),
                  other: () => m.friends_unread_other({ count: unread }),
                })}
              </span>
            {/if}
          </button>

          <button
            type="button"
            class="card-settings-btn"
            class:has-overrides={hasOverrides(f.user_hash)}
            disabled={!$appSettings}
            onclick={() => (settingsFor.current = f)}
            title={hasOverrides(f.user_hash)
              ? m.friend_settings_open_custom({ name: shortName })
              : m.friend_settings_open({ name: shortName })}
            aria-label={hasOverrides(f.user_hash)
              ? m.friend_settings_open_custom({ name: shortName })
              : m.friend_settings_open({ name: shortName })}
          >
            <IconGear size={15} weight={1.3} />
          </button>

          <details class="card-more" ontoggle={onCardMenuToggle}>
            <summary class="card-more-btn" title={m.common_more()} aria-haspopup="menu" aria-label={m.common_more()}>
              <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
                <circle cx="3.5" cy="8" r="1.4"/>
                <circle cx="8" cy="8" r="1.4"/>
                <circle cx="12.5" cy="8" r="1.4"/>
              </svg>
            </summary>
            <div
              class="card-more-menu"
              role="menu"
              tabindex="-1"
              aria-describedby="card-facts-{f.user_hash}"
              onkeydown={(e) => menuKeydown(e, e.currentTarget)}
            >
              <button
                type="button"
                role="menuitem"
                onclick={(e) => { closeCardMenu(e.currentTarget); openBrowse(f); }}
                disabled={!f.mutual || !isOnline}
                title={!f.mutual
                  ? f.removed_you ? m.friends_status_removed_you() : m.friends_action_waiting_accept()
                  : isOnline
                    ? m.friends_action_browse_files()
                    : m.friends_action_browse_offline()}
              >{m.friends_action_browse_files()}</button>
              {#if feeds}
                <button
                  type="button"
                  role="menuitem"
                  onclick={(e) => { closeCardMenu(e.currentTarget); openFriendFeeds(feeds.publisher); }}
                  title={m.friends_action_feeds_title()}
                >{m.friends_action_feeds()}</button>
              {/if}
              {#if f.mutual && !isOnline}
                <button
                  type="button"
                  role="menuitem"
                  onclick={(e) => { closeCardMenu(e.currentTarget); handleRetrySearch(f); }}
                  disabled={searching}
                  title={m.friends_action_reconnect_title()}
                >{searching ? m.friends_status_searching() : m.friends_action_reconnect()}</button>
              {/if}
              <!-- The internal ID no longer finds anyone, so it is offered for
                   troubleshooting only and named so it is not mistaken for
                   the shareable Friend Code.
                   Deliberately does NOT close the menu: the label flips to
                   "Copied!" for 1.5s, which the user could not see otherwise. -->
              <button
                type="button"
                role="menuitem"
                class="menu-item-stacked"
                onclick={() => copyHash(f.user_hash)}
                title={`${m.friends_copy_id_hint()}\n${f.user_hash}`}
                aria-label={copiedHash === f.user_hash
                  ? m.friends_copied_id_aria()
                  : m.friends_copy_id_aria({ name: shortName })}
              >
                <span>{copiedHash === f.user_hash ? m.friends_copied_title() : m.friends_copy_id_title()}</span>
                <span class="menu-item-sub">{truncatedId}</span>
              </button>
              <!-- A menu may only hold items, so the facts are hidden from the
                   menu's tree and read as its description instead. -->
              <div class="card-more-facts" id="card-facts-{f.user_hash}" aria-hidden="true">
                {#if lastAddr}
                  <span class="card-more-fact">{m.friends_last_address({ addr: lastAddr })}</span>
                {/if}
                <span class="card-more-fact">{m.friends_status_added({ when: formatDate(f.added_at) })}</span>
              </div>
              <button
                type="button"
                role="menuitem"
                class="menu-item-danger"
                onclick={(e) => { closeCardMenu(e.currentTarget); confirmRemoveFriend(f); }}
                aria-label={f.mutual || f.removed_you
                  ? m.friends_remove_aria({ name: shortName })
                  : m.friends_withdraw_aria({ name: shortName })}
              >{f.mutual || f.removed_you ? m.friends_remove_title() : m.friends_withdraw_title()}</button>
              <button
                type="button"
                role="menuitem"
                class="menu-item-danger"
                onclick={(e) => { closeCardMenu(e.currentTarget); confirmBlock(f.user_hash, f.nickname); }}
                aria-label={m.friends_block_aria({ name: shortName })}
              >{m.friends_block()}</button>
            </div>
          </details>
        </div>
      </div>
    {/snippet}

    {#if onlineFiltered.length > 0}
      <div class="section-divider">
        <span class="section-dot online-dot-label"></span>
        <span class="section-label">{m.friends_section_online({ count: onlineFiltered.length })}</span>
      </div>
      <div class="cards-grid">
        {#each onlineFiltered as f (f.user_hash)}
          <div
            class="card-slot"
            in:fly={{ y: 6, duration: prefersReducedMotion.current ? 0 : 200 }}
            out:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
            animate:flip={{ duration: prefersReducedMotion.current ? 0 : 200 }}
          >{@render friendCard(f, true)}</div>
        {/each}
      </div>
    {/if}

    {#if offlineFiltered.length > 0}
      <div class="section-divider" class:mt-section={onlineFiltered.length > 0}>
        <span class="section-dot offline-dot-label"></span>
        <span class="section-label">{m.friends_section_offline({ count: offlineFiltered.length })}</span>
      </div>
      <div class="cards-grid">
        {#each offlineFiltered as f (f.user_hash)}
          <div
            class="card-slot"
            in:fly={{ y: 6, duration: prefersReducedMotion.current ? 0 : 200 }}
            out:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
            animate:flip={{ duration: prefersReducedMotion.current ? 0 : 200 }}
          >{@render friendCard(f, false)}</div>
        {/each}
      </div>
    {/if}
  {/if}

  <!-- Collapsed by default and hidden entirely when empty: a block list is
       something the user consults deliberately, not standing content. -->
  {#if blocked.length > 0}
    <div class="blocked-section">
      <button
        type="button"
        class="blocked-toggle"
        aria-expanded={blockedOpen}
        onclick={() => (blockedOpen = !blockedOpen)}
      >
        <span class="blocked-chevron" class:open={blockedOpen} aria-hidden="true">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M9 18l6-6-6-6"/>
          </svg>
        </span>
        <span class="blocked-title">{m.friends_blocked_title()}</span>
        <span class="blocked-badge">{blocked.length}</span>
      </button>
      {#if blockedOpen}
        <div class="blocked-list" transition:slide={{ duration: prefersReducedMotion.current ? 0 : 180 }}>
          {#each blocked as b (b.user_hash)}
            <div class="blocked-row">
              <div class="blocked-info">
                <!-- Peer-controlled name: same bidi neutralisation as the
                     friend and request cards. -->
                <bdi dir="auto" class="blocked-name">{b.nickname || m.friends_unknown_sender()}</bdi>
                <span class="blocked-hash" title={b.user_hash}>{b.user_hash.slice(0, 8)}&hellip;{b.user_hash.slice(-6)}</span>
              </div>
              <button class="ghost" onclick={() => handleUnblock(b)} disabled={unblocking.has(b.user_hash)} aria-label={m.friends_unblock_aria({ name: b.nickname || b.user_hash.slice(0, 8) + '\u2026' })}>{m.friends_unblock()}</button>
            </div>
          {/each}
        </div>
        <p class="blocked-hint">{m.friends_blocked_hint()}</p>
      {/if}
    </div>
  {/if}
</div>

<style>
  .friends-title {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    margin: 0;
  }

  .friends-content {
    padding: 20px;
  }

  /* --- Banners --- */
  .alerts-stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin-bottom: 12px;
  }

  .alerts-stack:empty {
    display: none;
  }

  /* Inset card banner; keep in step with Channels' and Ember's. */
  .banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 14px;
    border-radius: var(--radius-md);
    margin-bottom: 0;
    font-size: var(--font-size-md);
  }

  .error-banner {
    background: color-mix(in srgb, var(--danger) 8%, var(--bg-surface));
    border: 1px solid color-mix(in srgb, var(--danger) 35%, var(--border));
    color: var(--badge-danger-text);
  }

  .success-banner {
    background: color-mix(in srgb, var(--success) 8%, var(--bg-surface));
    border: 1px solid color-mix(in srgb, var(--success) 35%, var(--border));
    color: var(--badge-success-text);
  }

  /* --- Your Friend ID card --- */
  .my-id-card {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 14px 18px;
    background: var(--raised-bg);
    border: 1px solid color-mix(in srgb, var(--accent) 32%, var(--raised-border));
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
    margin-bottom: 12px;
  }

  .my-id-left {
    display: flex;
    align-items: center;
    gap: 14px;
    min-width: 0;
  }

  .my-id-icon {
    width: 38px;
    height: 38px;
    flex-shrink: 0;
    border-radius: var(--radius-md);
    background: var(--accent-dim);
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--accent);
  }

  .my-id-icon svg {
    width: 20px;
    height: 20px;
  }

  .my-id-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .my-id-label {
    font-size: var(--font-size-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
  }

  .my-id-hash {
    font-family: var(--font-mono);
    font-size: var(--font-size-md);
    color: var(--text-primary);
    letter-spacing: 0.4px;
    user-select: all;
    word-break: break-all;
  }

  .my-id-hint {
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    margin-top: 2px;
  }

  .my-id-status {
    display: inline-flex;
    align-items: center;
    width: fit-content;
    margin-top: 4px;
    padding: 2px 8px;
    border-radius: var(--radius-pill);
    font-size: var(--font-size-xs);
    font-weight: 600;
  }

  .my-id-status.discoverable {
    background: color-mix(in srgb, var(--success) 16%, transparent);
    color: var(--success);
  }

  .my-id-status.undiscoverable {
    background: color-mix(in srgb, var(--danger) 14%, transparent);
    color: color-mix(in srgb, var(--danger) 85%, var(--text-primary));
  }

  .my-status-row {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 8px;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .my-status-dot {
    width: 10px;
    height: 10px;
    flex-shrink: 0;
    border-radius: 50%;
  }

  .my-status-hint {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
  }

  .my-id-copy {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 6px 14px;
    border: 1px solid var(--accent);
    border-radius: var(--radius-md);
    background: var(--btn-bg);
    box-shadow: var(--btn-shadow);
    color: var(--accent);
    font-size: var(--font-size-sm);
    font-weight: 600;
    font-family: inherit;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .my-id-copy:hover {
    background: var(--accent);
    color: var(--on-accent);
  }

  .my-id-copy.copied {
    border-color: var(--success);
    color: var(--success);
  }

  .my-id-copy.copied:hover {
    background: transparent;
    color: var(--success);
  }

  .my-id-copy svg {
    width: 13px;
    height: 13px;
  }

  .my-id-actions {
    display: flex;
    flex-direction: column;
    align-items: stretch;
    gap: 6px;
    flex-shrink: 0;
  }

  .my-id-reset {
    font-size: var(--font-size-xs);
    padding: 4px 10px;
    white-space: nowrap;
  }

  /* --- How Friends work --- */
  .how-panel {
    padding: 12px 16px;
    margin-bottom: 12px;
    background: var(--raised-bg);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
  }

  .how-title {
    font-size: var(--font-size-sm);
    font-weight: 600;
    color: var(--text-primary);
    cursor: pointer;
    width: fit-content;
  }

  .how-list {
    margin: 6px 0 0;
    padding-left: 18px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .how-list li::marker {
    color: var(--accent);
  }

  /* --- Controls bar --- */
  .controls-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 10px 16px;
    background: var(--raised-bg);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
    margin-bottom: 12px;
    gap: 12px;
  }

  .controls-left {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-shrink: 0;
  }

  .controls-right {
    display: flex;
    align-items: center;
    gap: 12px;
  }

  .add-btn {
    font-weight: 600;
    font-size: var(--font-size-sm);
  }

  .add-btn.primary {
    padding: 6px 14px;
    border: 1px solid var(--accent);
    border-radius: var(--radius-md);
    background: var(--accent);
    color: var(--on-accent);
    cursor: pointer;
    font-family: inherit;
  }

  .add-btn.primary:hover {
    background: var(--accent-hover);
    border-color: var(--accent-hover);
  }

  .inline-stat {
    font-size: var(--font-size-sm);
    color: var(--text-muted);
    font-weight: 500;
    white-space: nowrap;
    flex-shrink: 0;
  }

  /* --- Add form --- */
  .add-form {
    background: var(--raised-bg);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
    padding: 14px 16px;
    margin-bottom: 12px;
  }

  .add-form-inner {
    display: flex;
    gap: 10px;
    align-items: flex-end;
    flex-wrap: wrap;
  }

  .add-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .hash-field {
    flex: 2;
    min-width: 200px;
  }

  .nick-field {
    flex: 1;
    min-width: 140px;
  }

  .add-field-label {
    font-size: var(--font-size-sm);
    font-weight: 500;
    color: var(--text-secondary);
  }

  .add-form-inner input {
    padding: 7px 10px;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-md);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--font-size-md);
    font-family: inherit;
  }

  .add-form-inner input:focus {
    border-color: var(--accent);
    outline: none;
    box-shadow: 0 0 0 2px var(--accent-halo);
  }

  .hash-input {
    font-family: var(--font-mono);
    letter-spacing: 0.3px;
  }

  .field-error {
    font-size: var(--font-size-sm);
    color: var(--danger);
    margin-top: 8px;
    padding-left: 2px;
  }

  /* --- Search in controls bar --- */
  .search-wrap {
    position: relative;
    width: 200px;
  }

  .search-icon {
    position: absolute;
    left: 10px;
    top: 50%;
    transform: translateY(-50%);
    color: var(--text-muted);
    pointer-events: none;
    display: flex;
  }

  .search-input {
    width: 100%;
    padding: 5px 26px 5px 30px;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-pill);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--font-size-sm);
    font-family: inherit;
  }

  .search-input:focus {
    border-color: var(--accent);
    outline: none;
    box-shadow: 0 0 0 2px var(--accent-halo);
  }

  .search-clear {
    position: absolute;
    right: 4px;
    top: 50%;
    transform: translateY(-50%);
    width: 20px;
    height: 20px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 0;
  }

  .search-clear:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .result-count-row {
    margin-bottom: 8px;
  }

  .result-count {
    font-size: var(--font-size-sm);
    color: var(--text-muted);
  }

  /* --- Card grid --- */
  .cards-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(340px, 100%), 1fr));
    gap: 12px;
  }

  /* Carries the card's arrive/leave/move motion; a grid so the card inside
     still stretches to its row's height. */
  .card-slot {
    display: grid;
    min-width: 0;
  }

  /* Single row: avatar · identity · controls. No `overflow: hidden` — the
     overflow menu is absolutely positioned and must escape the card. */
  .friend-card {
    background: var(--raised-bg);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 14px;
    transition: border-color var(--transition-normal), box-shadow var(--transition-normal);
  }

  .friend-card:hover {
    border-color: color-mix(in srgb, var(--raised-border) 65%, var(--accent));
    box-shadow: var(--shadow-md);
  }

  .friend-card.editing {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo);
  }

  .card-avatar {
    width: 40px;
    height: 40px;
    flex-shrink: 0;
    border-radius: 50%;
    background: var(--accent-dim);
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--accent);
  }

  .card-avatar svg {
    width: 22px;
    height: 22px;
  }

  .card-identity {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .card-name-row {
    display: flex;
    align-items: center;
    gap: 5px;
    min-width: 0;
  }

  .lock-glyph {
    display: inline-flex;
    color: var(--accent);
    flex-shrink: 0;
  }

  .self-name {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .lock-glyph svg {
    width: 11px;
    height: 11px;
  }

  .card-substatus {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .card-legacy-hint {
    font-size: var(--font-size-xs);
    color: var(--warning);
    line-height: 1.35;
  }

  .card-feeds-link {
    align-self: flex-start;
    padding: 0;
    border: none;
    background: none;
    font: inherit;
    font-size: var(--font-size-xs);
    color: var(--accent);
    cursor: pointer;
  }

  .card-feeds-link:hover {
    text-decoration: underline;
  }

  .status-online {
    color: var(--success);
    font-weight: 600;
  }

  .status-away {
    color: var(--warning);
    font-weight: 600;
  }

  .status-busy {
    color: var(--danger);
    font-weight: 600;
  }

  .status-unread {
    color: var(--accent);
    font-weight: 600;
  }

  .nick-btn {
    border: none;
    background: none;
    color: var(--text-primary);
    font-weight: 600;
    font-size: var(--font-size-base);
    font-family: inherit;
    padding: 2px 4px;
    margin: -2px -4px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    display: block;
    text-align: left;
    transition: color var(--transition-fast);
  }

  .nick-btn:hover {
    color: var(--accent);
    background: var(--bg-hover);
  }

  .edit-input {
    width: 100%;
    padding: 4px 8px;
    border: 1px solid var(--accent);
    border-radius: var(--radius-sm);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--font-size-base);
    font-family: inherit;
    font-weight: 600;
  }

  .edit-input:focus {
    outline: none;
    box-shadow: 0 0 0 2px var(--accent-halo);
  }

  .edit-input[aria-invalid='true'] {
    border-color: var(--danger);
  }

  .edit-error {
    font-size: var(--font-size-xs);
    color: var(--danger);
  }

  @keyframes badge-pulse {
    0%, 100% { opacity: 1; }
    50% { opacity: 0.5; }
  }

  /* --- Card controls: one primary action plus an overflow menu --- */
  .card-controls {
    display: flex;
    align-items: center;
    gap: 2px;
    flex-shrink: 0;
  }

  .chat-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 5px 10px;
    border: 1px solid color-mix(in srgb, var(--accent) 28%, transparent);
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    color: var(--accent);
    font-size: var(--font-size-xs);
    font-weight: 600;
    font-family: inherit;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), border-color var(--transition-fast);
  }

  .chat-btn:hover:not(:disabled) {
    background: color-mix(in srgb, var(--accent) 20%, transparent);
    border-color: color-mix(in srgb, var(--accent) 45%, transparent);
  }

  .chat-btn:disabled {
    background: transparent;
    color: var(--text-muted);
    opacity: 0.5;
    cursor: not-allowed;
  }

  .chat-btn svg {
    width: 13px;
    height: 13px;
    flex-shrink: 0;
  }

  .card-more {
    position: relative;
  }

  .card-more > summary {
    list-style: none;
    width: 26px;
    height: 26px;
    border-radius: var(--radius-sm);
    color: var(--text-muted);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .card-more > summary::-webkit-details-marker {
    display: none;
  }

  .card-more > summary:hover,
  .card-more[open] > summary {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .card-more > summary svg {
    width: 14px;
    height: 14px;
  }

  .card-settings-btn {
    width: 26px;
    height: 26px;
    padding: 0;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .card-settings-btn:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* This friend has settings of their own: the gear reads as switched on. */
  .card-settings-btn.has-overrides {
    background: var(--accent-fill);
    color: var(--accent);
  }

  .card-settings-btn.has-overrides:hover {
    background: color-mix(in srgb, var(--accent) 24%, transparent);
    color: var(--accent-hover);
  }

  .card-more-menu {
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    z-index: 9999;
    min-width: 190px;
    padding: 4px;
    background: var(--ctx-surface);
    border: 1px solid var(--ctx-border);
    border-radius: var(--radius-md);
    box-shadow: var(--ctx-shadow);
    display: flex;
    flex-direction: column;
    animation: ctx-menu-in 0.12s ease-out;
  }

  .card-more-menu button {
    text-align: left;
    font-size: var(--font-size-sm);
    font-family: inherit;
    padding: 6px 10px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-primary);
    cursor: pointer;
  }

  .card-more-menu button:hover:not(:disabled) {
    background: var(--bg-hover);
  }

  .card-more-menu button:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .menu-item-stacked {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .menu-item-sub {
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs);
    letter-spacing: 0.2px;
    color: var(--text-muted);
  }

  .menu-item-danger:hover:not(:disabled) {
    color: var(--danger);
  }

  /* Reference facts, not actions — separated so they don't read as
     clickable rows in the menu. */
  .card-more-facts {
    display: flex;
    flex-direction: column;
    gap: 2px;
    margin: 4px 0;
    padding: 6px 10px;
    border-top: 1px solid var(--border);
    border-bottom: 1px solid var(--border);
  }

  .card-more-fact {
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
  }

  /* --- Empty state --- */
  .empty-state {
    text-align: center;
    padding: 56px 24px;
    color: var(--text-muted);
  }

  .empty-icon {
    width: 64px;
    height: 64px;
    margin: 0 auto 16px;
    border-radius: 50%;
    background: var(--bg-surface);
    border: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-muted);
  }

  .empty-icon svg {
    width: 32px;
    height: 32px;
  }

  /* Title, supporting line and action come from app.css; only the width cap
     is Friends' own. */
  .empty-sub {
    max-width: 360px;
    margin: 0 auto;
  }

  /* --- Online status --- */
  .card-avatar {
    position: relative;
  }


  .status-dot {
    position: absolute;
    bottom: -1px;
    right: -1px;
    width: 10px;
    height: 10px;
    border-radius: 50%;
    border: 2px solid var(--bg-surface);
  }

  .dot-online {
    background: var(--success);
  }

  .dot-away {
    background: var(--warning);
  }

  .dot-busy {
    background: var(--danger);
  }

  .dot-offline {
    background: var(--text-muted);
  }


  /* --- Section dividers --- */
  .section-divider {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 4px;
    margin-bottom: 8px;
  }

  .section-divider.mt-section {
    margin-top: 18px;
  }

  .section-dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
  }

  .online-dot-label {
    background: var(--success);
  }

  .offline-dot-label {
    background: var(--text-muted);
  }

  .section-label {
    font-size: var(--font-size-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
  }

  .status-searching {
    color: var(--warning);
    font-weight: 500;
    animation: badge-pulse 2s ease-in-out infinite;
  }

  /* Idle "we added them, they haven't accepted yet" state. Static
     (no pulse animation) to distinguish from the active-search
     spinner above and to avoid implying the app is doing work
     when it isn't. Same warning hue as `.status-searching` so the
     two pre-mutual states still read as a single "not yet
     friends" group. */
  .status-pending {
    color: var(--text-muted);
    font-weight: 500;
  }

  @media (prefers-reduced-motion: reduce) {
    .status-searching {
      animation: none;
    }
  }

  /*
   * Narrow windows. Values match the shared `--bp-*` tokens in app.css
   * (`@media` can't read custom properties, so they're written literally
   * here the way every other page does it).
   *
   * The two horizontal bars are what break first: the ID card puts a
   * 40-character hash next to a Copy button, and the controls bar puts a
   * fixed 200px search box next to the online/total count. Both were still
   * `justify-content: space-between` rows at any width, so the hash and the
   * search field squeezed each other well before the sidebar collapsed.
   */
  @media (max-width: 980px) {
    .my-id-card {
      flex-direction: column;
      align-items: stretch;
      gap: 12px;
    }

    .my-id-copy {
      justify-content: center;
    }

    .controls-bar {
      flex-wrap: wrap;
    }

    .controls-right {
      flex: 1;
      flex-wrap: wrap;
      justify-content: flex-end;
    }

    .search-wrap {
      flex: 1;
      min-width: 160px;
      width: auto;
    }
  }

  @media (max-width: 760px) {
    .controls-bar,
    .controls-left,
    .controls-right {
      align-items: stretch;
      flex-direction: column;
    }

    .controls-right {
      justify-content: stretch;
    }

    .search-wrap {
      width: auto;
    }

    /* Name + status can take the full width; Chat and the overflow menu
       drop underneath rather than crushing the nickname to a few glyphs. */
    .friend-card {
      flex-wrap: wrap;
    }

    .card-identity {
      min-width: 0;
      flex: 1 1 100%;
      order: 1;
    }

    .card-avatar {
      order: 0;
    }

    .card-controls {
      order: 2;
      margin-left: auto;
    }

    .add-field {
      flex: 1 1 100%;
    }
  }

  /* --- Friend requests section --- */
  .requests-section {
    background: var(--raised-bg);
    border: 1px solid color-mix(in srgb, var(--accent) 35%, var(--raised-border));
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
    margin-bottom: 12px;
    overflow: hidden;
  }

  .requests-header {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
  }

  .requests-title {
    font-size: var(--font-size-sm);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-secondary);
  }

  .requests-explainer {
    padding: 8px 16px 0;
    font-size: var(--font-size-sm);
    color: var(--text-muted);
    line-height: 1.45;
  }

  .requests-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 18px;
    height: 18px;
    border-radius: var(--radius-pill);
    background: var(--accent);
    color: var(--on-accent);
    font-size: var(--font-size-2xs);
    font-weight: 700;
    padding: 0 5px;
    line-height: 1;
  }

  .requests-list {
    display: flex;
    flex-direction: column;
  }

  .request-card {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 12px;
    padding: 10px 16px;
  }

  .request-card + .request-card {
    border-top: 1px solid color-mix(in srgb, var(--border) 50%, transparent);
  }

  .request-avatar {
    width: 32px;
    height: 32px;
    flex-shrink: 0;
    border-radius: 50%;
    background: var(--accent-dim);
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--accent);
  }

  .request-avatar svg {
    width: 16px;
    height: 16px;
  }

  /* The basis is what pushes the actions onto their own line when the card
     is too narrow for both, rather than squeezing the name to nothing. */
  .request-info {
    flex: 1 1 160px;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .request-name {
    font-size: var(--font-size-md);
    font-weight: 600;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .request-name bdi {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .request-hash {
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
    letter-spacing: 0.3px;
  }

  /* Verification badges on incoming friend requests. "Verified"
     means the request arrived on a secure-v2 session, whose Noise IK
     handshake proved the peer holds the key behind its ember_hash.
     "Unverified" means it came in on a plain eD2K session, where
     nothing proves that; users should only accept from people they
     recognise. */
  .request-badge {
    display: inline-flex;
    align-items: center;
    font-size: var(--font-size-2xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.4px;
    padding: 1px 6px;
    border-radius: var(--radius-pill);
    flex: none;
  }
  .request-badge-verified {
    background: color-mix(in srgb, var(--success) 18%, transparent);
    color: var(--success);
    border: 1px solid color-mix(in srgb, var(--success) 40%, transparent);
  }
  .request-badge-unverified {
    background: color-mix(in srgb, var(--warning) 14%, transparent);
    color: var(--warning);
    border: 1px solid color-mix(in srgb, var(--warning) 35%, transparent);
  }
  .request-badge-friends {
    background: var(--accent-dim);
    color: var(--accent);
    border: 1px solid color-mix(in srgb, var(--accent) 35%, transparent);
  }

  .request-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    min-width: 0;
    margin-inline-start: auto;
  }

  .request-accept {
    padding: 5px 14px;
    border: none;
    border-radius: var(--radius-md);
    background: var(--accent);
    color: var(--on-accent);
    font-size: var(--font-size-xs);
    font-weight: 600;
    font-family: inherit;
    cursor: pointer;
    transition: opacity var(--transition-fast);
  }

  .request-accept:hover {
    opacity: 0.85;
  }

  .request-reject {
    padding: 5px 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    font-weight: 600;
    font-family: inherit;
    cursor: pointer;
    transition: color var(--transition-fast), border-color var(--transition-fast);
  }

  .request-reject:hover {
    color: var(--danger);
    border-color: var(--danger);
  }

  .request-block {
    padding: 5px 14px;
    border: 1px solid transparent;
    border-radius: var(--radius-md);
    background: transparent;
    color: var(--text-muted);
    font-size: var(--font-size-xs);
    font-weight: 600;
    font-family: inherit;
    cursor: pointer;
    transition: color var(--transition-fast), border-color var(--transition-fast);
  }

  .request-block:hover {
    color: var(--danger);
    border-color: var(--danger);
  }

  .request-accept:disabled,
  .request-block:disabled,
  .request-reject:disabled {
    opacity: 0.5;
    cursor: default;
  }

  /* --- Blocked identities --- */
  .blocked-section {
    margin-top: 20px;
    border-top: 1px solid var(--border);
    padding-top: 12px;
  }

  .blocked-toggle {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 100%;
    padding: 6px 2px;
    border: none;
    background: transparent;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
    font-weight: 600;
    font-family: inherit;
    cursor: pointer;
    text-align: left;
  }

  .blocked-toggle:hover {
    color: var(--text-secondary);
  }

  .blocked-chevron {
    display: inline-flex;
    width: 14px;
    height: 14px;
    transition: transform var(--transition-fast);
  }

  .blocked-chevron.open {
    transform: rotate(90deg);
  }

  .blocked-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 18px;
    height: 18px;
    border-radius: var(--radius-pill);
    background: var(--bg-tertiary);
    color: var(--text-muted);
    font-size: var(--font-size-2xs);
    font-weight: 700;
    padding: 0 5px;
    line-height: 1;
  }

  .blocked-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin-top: 8px;
  }

  .blocked-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 12px;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-md);
    background: var(--raised-bg);
    box-shadow: var(--raised-shadow);
  }

  .blocked-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .blocked-name {
    font-size: var(--font-size-sm);
    font-weight: 600;
    color: var(--text-secondary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .blocked-hash {
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs);
    color: var(--text-muted);
  }

  .blocked-hint {
    margin: 8px 2px 0;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
  }

  /* --- Firewall warning banner --- */
  .firewall-banner {
    background: color-mix(in srgb, var(--warning) 8%, var(--bg-surface));
    border: 1px solid color-mix(in srgb, var(--warning) 40%, var(--border));
    color: var(--text-secondary);
    padding: 12px 16px;
    border-radius: var(--radius-lg);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
  }

  /* Shares the firewall banner's shape but reads as a fault rather than a
     limitation: being unreachable by friends is a broken state, not a
     degraded one. */
  .undiscoverable-banner {
    background: color-mix(in srgb, var(--danger) 7%, var(--bg-surface));
    border: 1px solid color-mix(in srgb, var(--danger) 35%, var(--border));
    color: var(--text-secondary);
    padding: 12px 16px;
    border-radius: var(--radius-lg);
    display: flex;
    align-items: center;
    gap: 14px;
    flex-wrap: wrap;
  }

  .undiscoverable-banner .firewall-text strong {
    color: var(--danger);
  }

  .undiscoverable-icon {
    width: 20px;
    height: 20px;
    flex-shrink: 0;
    color: var(--danger);
    margin-top: 1px;
  }

  .firewall-banner-content {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    min-width: 0;
  }

  .firewall-icon {
    width: 20px;
    height: 20px;
    flex-shrink: 0;
    color: var(--warning);
    margin-top: 1px;
  }

  .firewall-text {
    font-size: var(--font-size-sm);
    line-height: 1.5;
  }

  .firewall-text strong {
    color: var(--warning);
  }

  .firewall-recheck {
    padding: 5px 14px;
    border: 1px solid color-mix(in srgb, var(--warning) 50%, var(--border));
    border-radius: var(--radius-md);
    background: transparent;
    color: var(--warning);
    font-size: var(--font-size-xs);
    font-weight: 600;
    font-family: inherit;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    transition: background var(--transition-fast), opacity var(--transition-fast);
  }

  .firewall-recheck-error {
    margin-left: 10px;
    font-size: var(--font-size-xs);
    color: var(--danger);
    align-self: center;
    flex-basis: 100%;
  }

  .firewall-recheck:hover:not(:disabled) {
    background: color-mix(in srgb, var(--warning) 15%, transparent);
  }

  .firewall-recheck:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }



</style>
