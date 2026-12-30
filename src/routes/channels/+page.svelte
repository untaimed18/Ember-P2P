<script lang="ts">
  import { onMount, tick, untrack } from 'svelte';
  import { fade, fly, scale, slide } from 'svelte/transition';
  import { prefersReducedMotion } from 'svelte/motion';
  import { backOut } from 'svelte/easing';
  import { inertBackground, trapTabKey } from '$lib/a11y';
  import { goto } from '$app/navigation';
  import { page } from '$app/stores';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { MQ_MAX_LG } from '$lib/layoutBreakpoints';
  import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
  import ChatConversation from '$lib/components/ChatConversation.svelte';
  import ToggleSwitch from '$lib/components/ToggleSwitch.svelte';
  import IconX from '$lib/components/IconX.svelte';
  import IconGear from '$lib/components/IconGear.svelte';
  import ChannelLanguagePicker from '$lib/components/ChannelLanguagePicker.svelte';
  import DialogCardTitle from '$lib/components/DialogCardTitle.svelte';
  import DialogIcon, { type DialogIconName } from '$lib/components/DialogIcon.svelte';

  /** Channel settings' card titles, by section. */
  const RS_TITLE_ICONS: Record<'name' | 'topic' | 'language' | 'invite' | 'announce' | 'slow' | 'key' | 'succession' | 'delete', DialogIconName> = {
    name: 'pencil',
    topic: 'chat',
    language: 'globe',
    invite: 'link',
    announce: 'megaphone',
    slow: 'clock',
    key: 'key',
    succession: 'handover',
    delete: 'trash',
  };
  import RoomLibrarySettingsDialog from '$lib/components/RoomLibrarySettingsDialog.svelte';
  import RoomLibraryBrowser from '$lib/components/RoomLibraryBrowser.svelte';
  import {
    aboutRoom,
    roomTarget,
    stillInRoom,
    type MemberTarget,
    type RoomTarget,
  } from '$lib/components/roomConfirm';
  import {
    getRoomLibrary,
    listRoomLibraryMembers,
    ROOM_LIBRARY_ERROR_EVENT,
    ROOM_LIBRARY_EVENT,
  } from '$lib/api/roomLibrary';
  import {
    type ChannelLanguage,
    channelLanguageFlagSrc,
    channelLanguageName,
    channelLanguageSearchText,
    isChannelLanguage,
  } from '$lib/channelLanguages';
  import { appSettings, loadAppSettings } from '$lib/stores/settings';
  import {
    cancelHeldDmAnswer,
    declineDmRequest,
    dmPreview,
    dmRequests,
    ignoreDmMemberSilently,
    ignoreDmRequester,
    keepDmTab,
    openPrivateChat,
    refreshDmThreads,
  } from '$lib/stores/roomDm';
  import { answerRoomDmRequest, type RoomDmThread } from '$lib/api/roomDm';
  import {
    copyToClipboard,
    disambiguatedMemberName,
    formatBytes,
    formatTimeLeft,
    formatDateTime,
    formatRelativeTime,
    formatLiveSpeed,
    nameLookalikes,
    shortPubkey,
  } from '$lib/utils';
  import {
    keepXferSamples,
    noteXferBytes,
    xferRate,
    xferSecondsLeft,
    type RateSamples,
  } from '$lib/xferRate';
  import { toastsFor } from '$lib/stores/toast';
  const { toast, toastError, toastSuccess, toastWarning } = toastsFor('channels');
  import { aroundPlaceholder, translateError } from '$lib/i18n';
  import { isServer } from '$lib/runtime';
  import { plural } from '$lib/plural';
  import {
    checkForUpdates,
    installUpdate,
    restartToUpdate,
    runStagedInstaller,
    updater,
  } from '$lib/stores/updater';
  import * as m from '$lib/paraglide/messages';
  import {
    addChannelModerator,
    banChannelMember,
    cachedChannels,
    cancelChannelTransfer,
    CHANNEL_USERNAME_MAX,
    channelMemberFriendCode,
    createChannel,
    isValidChannelUsername,
    deleteOwnedChannel,
    listRoomsDeletedElsewhere,
    confirmRoomDeletedElsewhere,
    ROOMS_DELETED_ELSEWHERE_EVENT,
    type RoomDeletedElsewhere,
    dismissChannelNewerLines,
    enterChannel,
    forgetChannel,
    gatherChannels,
    refreshChannelSizes,
    type ChannelSizeUpdate,
    getChannelInvite,
    joinChannel,
    leaveChannel,
    listChannelMembers,
    markChannelMessagesRead,
    openChannelFilesFolder,
    saveChannelTransfer,
    dismissChannelTransfer,
    channelPresenceConfig,
    setChannelFocus,
    pickAndOfferChannelTransfer,
    removeChannelModerator,
    respondChannelTransfer,
    rotateChannelRoomKey,
    setChannelInvitePolicy,
    setChannelSlowMode,
    setChannelAnnounceOnly,
    setChannelLanguage,
    SLOW_MODE_CHOICES,
    claimChannelOwnership,
    claimChannelUsername,
    sanitizeChannelUsernameInput,
    searchChannelMessages,
    setChannelSuccessorNominee,
    transferChannelOwnership,
    unbanChannelMember,
    updateChannelModeration,
    renameChannel,
    type ChannelInfo,
    type ChannelMemberInfo,
    type ChannelMessageInfo,
    type ChannelPresenceConfig,
    type ChannelPresenceDelta,
    type ChannelTransferInfo,
    type GatheredChannelInfo,
    type GatheredChannelBatch,
  } from '$lib/api/channels';
  import {
    foldPresence,
    presenceOf as memberPresence,
    presentCount,
    ROOM_NOT_HEARD,
    roomHeardOf,
    type Presence,
    type PresenceDeltaRow,
    type RoomHeard,
  } from '$lib/channelPresence';
  import { addFriend } from '$lib/api/friends';
  import { friendsList, friendRequests, refreshFriendsList } from '$lib/stores/friends';
  import { clearDraft } from '$lib/stores/chatTabs';
  import { setPendingReply } from '$lib/channelReply';
  import {
    activeChannelId,
    channels as channelsStore,
    channelNotifyLevels,
    channelUnreadMentions,
    clearChannelUnread,
    favouriteChannels,
    forgetChannelFavourite,
    forgetChannelNotifyLevel,
    hiddenChannels,
    hideChannel,
    ignoredMembers,
    ignoredKeysForChannel,
    ignoreScopeFor,
    forgetChannelIgnores,
    notifyLevelOf,
    refreshChannels,
    unhideChannel,
    replaceChannel,
    setChannelInRoom,
    setChannelMemberCount,
    setChannelNotifyLevel,
    channelSnoozes,
    effectiveNotifyLevels,
    endChannelSnooze,
    snoozeChannel,
    snoozedUntil,
    type SnoozeChoice,
    upsertChannel,
    restoreActiveChannelOnEnter,
    stashActiveChannelOnLeave,
    takeStashedChannelSelection,
    toggleChannelFavourite,
    toggleMemberIgnore,
    toggleMemberIgnoreInChannel,
    unreadBadgeTone,
    channelTransfers,
    mergeChannelTransfers,
    channelTransferDismissed,
    type ChannelNotifyLevel,
  } from '$lib/stores/channels';
  import {
    cycleIndex,
    highlightIndex,
    rankRooms,
    searchEnterTarget,
    sectionRooms,
  } from '$lib/channelSections';
  import { afterJoin, canChangeBan } from '$lib/channelActions';
  import { LIKELY_SPAM_SCORE, listingSpamScores } from '$lib/channelListingSpam';
  import { isApplePlatform, shortcutAltSymbol, shortcutModAria, shortcutModSymbol } from '$lib/platform';
  import { isShortcutLetter } from '$lib/shortcutKey';

  let channelList = $derived($channelsStore.filter((c) => !c.deleted));
  let joinedCount = $derived(channelList.filter((c) => c.in_room).length);
  let selectedId = $derived($activeChannelId);
  /** Raw: only ever replaced whole, on every message and presence change, and
   *  every name lookup would pay for a deep proxy over a full room. */
  let members: ChannelMemberInfo[] = $state.raw([]);
  let membersLoading = $state(false);
  let membersError: string | null = $state(null);
  /** The room `members` was read for. An empty list only means "just you"
   *  once it is this room's; until then the pane is still loading. */
  let membersFor: string | null = $state(null);
  let loading = $state(true);
  /** Set by the first `list_channels` that succeeds, not the first attempt.
   *  Discover fills the same list from the cache within milliseconds, so
   *  gating the spinner on "any rows yet" hid the fact that the rooms you have
   *  actually joined were still loading — or had failed to load at all. */
  let channelsLoaded = $state(false);
  let discovering = $state(false);
  /** True for any Discover walk, including the 60s refresh. The Find button
   *  uses `discovering` so a background walk does not lock the control. */
  let gatherInFlight = $state(false);
  /** A Discover walk has finished on this visit, so an empty list is empty. */
  let directorySearched = $state(false);
  /** Which walk the shard events arriving now belong to. Random rather than a
   *  counter: a previous visit's walk can still be emitting after this page has
   *  remounted, and a counter would have restarted at the same number. */
  let gatherWalk = '';
  let pendingNotifyEmpty = $state(false);
  /** Raw: only ever replaced whole, and a deep proxy made every read in the
   *  per-row lookups below pay for tracking a list that can run to hundreds. */
  let discovered: GatheredChannelInfo[] = $state.raw([]);
  let discoveredById = $derived(new Map(discovered.map((item) => [item.channel_id, item])));
  /** Sizes Discover ranks on: each room's first known one, brought up to date
   *  only when a walk ends. The counts themselves change every few seconds, and
   *  ranking on those would move the rows under the pointer. */
  let directoryCounts: ReadonlyMap<string, number | null> = $state.raw(new Map());
  /** How often the counts of rooms we are not in are looked up. */
  const ROOM_SIZES_MS = 30_000;
  /** Rounds of sizing under way. A second may start while a slow one runs, so
   *  rooms found meanwhile need not wait for it. The backend passes over a room
   *  asked about moments ago. */
  let sizingRounds = 0;
  const MAX_SIZING_ROUNDS = 2;
  let sizeRoomsAgain = false;
  /** Set as the page goes, for work still waiting on an answer. The page's
   *  own derived values, `selectedId` among them, stay as they were then, so
   *  comparing them says nothing any more. */
  let pageGone = false;

  /** What went wrong, on the page, or as a pop-up once the page is gone. */
  function showError(e: unknown) {
    const text = translateError(e, m.error_operation_failed());
    if (pageGone) toastError(text);
    else error = text;
  }
  let copyingInvite = $state(false);
  let deletingOwned = $state(false);
  let transferring = $state(false);
  let createName = $state('');
  let createPrivate = $state(false);
  let createLanguage = $state<ChannelLanguage | null>(null);
  let joinUri = $state('');
  let error: string | null = $state(null);
  let leaveOpen = $state(false);
  let deleteOpen = $state(false);
  /** Each confirmation's room, captured as it opens; see `roomConfirm.ts`.
   *  Kept once answered, so the wording does not change as it closes. */
  let deleteTarget = $state<RoomTarget | null>(null);
  let rotateTarget = $state<RoomTarget | null>(null);
  let claimTarget = $state<RoomTarget | null>(null);
  let leaveTarget = $state<RoomTarget | null>(null);
  let forgetOpen = $state(false);
  /** `stored`: whether the room being removed has saved messages here, or is
   *  only a Discover listing, which removing just hides. */
  let forgetTarget = $state<(RoomTarget & { stored: boolean }) | null>(null);
  let forgettingIds = $state<string[]>([]);
  let usernameDraft = $state('');
  let claimingUsername = $state(false);
  let editTopic = $state('');
  let editWelcome = $state('');
  let editingModeration = $state(false);
  let savingModeration = $state(false);
  let moderatingMember = $state<string | null>(null);
  let claiming = $state(false);
  /** Matches MAX_CHANNEL_NAME_CHARS in src-tauri/src/commands/channels.rs. */
  const CHANNEL_NAME_MAX = 32;
  /** Matches MAX_CHANNEL_NAME there: the published record's ceiling, which
   *  a CJK name reaches at about 21 characters, well inside the count. */
  const CHANNEL_NAME_MAX_BYTES = 64;
  const utf8 = new TextEncoder();
  let createNameTooLong = $derived(utf8.encode(createName.trim()).length > CHANNEL_NAME_MAX_BYTES);
  let renameDraft = $state('');
  let renaming = $state(false);
  let renameTooLong = $derived(utf8.encode(renameDraft.trim()).length > CHANNEL_NAME_MAX_BYTES);
  /** Matches the backend default; the backend clamps to 7–365 either way. */
  const DEFAULT_CLAIM_DAYS = 14;
  const CLAIM_WINDOWS = [7, 14, 30, 90, 180, 365];
  let transferTarget = $state<MemberTarget | null>(null);
  let transferOpen = $state(false);
  /** The member a Ban is waiting on confirmation for, and whether banning
   *  them rotates the room's key (an owner, in a private room), read when the
   *  menu item was pressed so the dialog's wording cannot change under it. */
  let banTarget = $state<(MemberTarget & { rotates: boolean }) | null>(null);
  let banOpen = $state(false);
  let demoteTarget = $state<MemberTarget | null>(null);
  let demoteOpen = $state(false);
  let claimOpen = $state(false);
  let composeMode = $state<'create' | 'join' | null>(null);
  let membersOpen = $state(true);
  /** The directory stays up alongside an open room; the header toggle hands the
   *  whole workspace to the conversation for anyone who wants it that way.
   *
   *  Open by default and remembered, because collapsing used to be automatic on
   *  entering a room: the one pane that shows what is happening in every other
   *  room vanished exactly when the page started being used, and re-opening it
   *  never took — clicking the next room closed it again. */
  let listCollapsed = $state(false);
  const LIST_COLLAPSED_KEY = 'channels-list-collapsed';

  /** The room list's width follows the space the page has, not the names in
   *  it: a column sized to its rooms would jump as Discover streams them in.
   *  360 keeps a small window's conversation usable; 440 holds a full-length
   *  name and its language flag on one line. Narrower, a long name wraps. */
  const LIST_WIDTH_MIN = 360;
  const LIST_WIDTH_MAX = 440;
  const LIST_WIDTH_SHARE = 0.32;
  let workspaceEl = $state<HTMLDivElement>();
  let listWidth = $state(LIST_WIDTH_MIN);
  /** Set for the frames a window resize moves the list, so the collapse
   *  transition does not make it trail the edge being dragged. */
  let listWidthSnapping = $state(false);

  $effect(() => {
    const el = workspaceEl;
    if (!el) return;
    let unsnap = 0;
    const observer = new ResizeObserver(([entry]) => {
      const next = Math.round(
        Math.min(LIST_WIDTH_MAX, Math.max(LIST_WIDTH_MIN, entry.contentRect.width * LIST_WIDTH_SHARE)),
      );
      if (next === listWidth) return;
      listWidthSnapping = true;
      listWidth = next;
      cancelAnimationFrame(unsnap);
      unsnap = requestAnimationFrame(() => {
        unsnap = requestAnimationFrame(() => (listWidthSnapping = false));
      });
    });
    observer.observe(el);
    return () => {
      observer.disconnect();
      cancelAnimationFrame(unsnap);
    };
  });
  let listCollapsedLoaded = $state(false);
  let roomInfoOpen = $state(false);
  let listQuery = $state('');

  function loadListCollapsed() {
    if (typeof localStorage === 'undefined') return;
    try {
      const raw = localStorage.getItem(LIST_COLLAPSED_KEY);
      // Only the two values we write count. A missing, stale, or hand-edited
      // entry leaves the default open rather than being coerced into a
      // collapse nobody asked for.
      if (raw === 'true' || raw === 'false') listCollapsed = raw === 'true';
    } catch {
      // Corrupt or blocked — drop it so we don't keep failing every load.
      try { localStorage.removeItem(LIST_COLLAPSED_KEY); } catch { /* ignore */ }
    }
  }

  // Guarded by `listCollapsedLoaded` so the default isn't written back over a
  // saved choice before `loadListCollapsed()` has had a chance to apply it.
  $effect(() => {
    void listCollapsed;
    if (!listCollapsedLoaded || typeof localStorage === 'undefined') return;
    try {
      localStorage.setItem(LIST_COLLAPSED_KEY, String(listCollapsed));
    } catch { /* quota — non-fatal */ }
  });
  /** Separate in-flight flags per operation. One shared "form busy" gate meant
   *  creating a room, pasting an invite, and joining from Discover all blocked
   *  each other despite touching nothing in common. */
  let creating = $state(false);
  let joiningForm = $state(false);
  let joiningIds = $state<string[]>([]);
  /** The room just walked into, so its row settles into Your rooms rather
   *  than appearing there in one frame. Cleared once the movement has played. */
  let justJoinedId = $state<string | null>(null);
  let justJoinedTimer: ReturnType<typeof setTimeout> | undefined;
  /** Members who turned up while their room was open, for their arrival in the
   *  list. A room's first read is not arrivals: everyone would slide in. */
  let arrivedMembers = $state<string[]>([]);
  const arrivalTimers = new Set<ReturnType<typeof setTimeout>>();
  /** The welcome card over a room just joined. `key` tells its timer apart
   *  from one left running by an earlier join of the same room. The room's
   *  name and language are its own: read from the open room instead, a card
   *  leaving because another room was opened named that one on its way out. */
  let joinWelcome = $state<{ id: string; key: number; name: string; language: string } | null>(null);
  let joinWelcomeTimer: ReturnType<typeof setTimeout> | undefined;
  $effect(() => () => {
    clearTimeout(justJoinedTimer);
    clearTimeout(joinWelcomeTimer);
    clearTimeout(membersSettleTimer);
    for (const timer of arrivalTimers) clearTimeout(timer);
    for (const timer of freshListingTimers) clearTimeout(timer);
  });

  /** Longest arrival in the list, with room to spare. */
  const ARRIVAL_MS = 1800;

  /** Unread badges bump when their count climbs, but not as the page first
   *  draws them: every room with a backlog bouncing at once is noise. */
  let badgesLive = $state(false);
  $effect(() => {
    if (loading || badgesLive) return;
    const timer = setTimeout(() => (badgesLive = true), 600);
    return () => clearTimeout(timer);
  });

  /** Bumped when the open room's roster grows or shrinks, not when another
   *  room's is shown, so the count only moves for a real change. */
  let memberCountBump = $state(0);

  /** False while a room's roster is first drawn, so its online dots appear
   *  still; true after, so one that turns up later pops in. Reset in the same
   *  write that shows another room's roster (`settleMembersFor`): an effect
   *  would run after that first draw, still reading the last room's `true`. */
  let membersSettled = $state(false);
  let membersSettleTimer: ReturnType<typeof setTimeout> | undefined;

  function settleMembersFor(id: string) {
    if (membersFor === id) return;
    membersSettled = false;
    // Or the count, drawn afresh for this room, plays the last room's bump.
    memberCountBump = 0;
    clearTimeout(membersSettleTimer);
    membersSettleTimer = setTimeout(() => (membersSettled = true), 800);
  }

  /** Rooms a Discover walk has just turned up, beyond the ones already
   *  listed, so they ease in as they are found rather than popping. */
  let freshListings = $state<string[]>([]);
  const freshListingTimers = new Set<ReturnType<typeof setTimeout>>();

  function markFreshListings(ids: string[]) {
    if (ids.length === 0) return;
    freshListings = [...new Set([...freshListings, ...ids])];
    const timer = setTimeout(() => {
      freshListingTimers.delete(timer);
      freshListings = freshListings.filter((id) => !ids.includes(id));
    }, ARRIVAL_MS);
    freshListingTimers.add(timer);
  }

  /** Long enough to read a room's name and a line under it, short enough that
   *  it is gone before anyone wonders how to close it. */
  const JOIN_WELCOME_MS = 3400;
  /** Where the welcome badge's sparks fly, in degrees, and when each leaves. */
  const JOIN_SPARKS = [
    { angle: -90, delay: 0 },
    { angle: -30, delay: 40 },
    { angle: 30, delay: 80 },
    { angle: 90, delay: 20 },
    { angle: 150, delay: 60 },
    { angle: 210, delay: 100 },
  ];

  /** Play a room's arrival and bring its new place in the list into view, which
   *  a join from far down Discover would otherwise leave off-screen. */
  async function markJustJoined(room: Pick<ChannelInfo, 'channel_id' | 'name' | 'language'>) {
    const id = room.channel_id;
    justJoinedId = id;
    clearTimeout(justJoinedTimer);
    justJoinedTimer = setTimeout(() => {
      if (justJoinedId === id) justJoinedId = null;
    }, ARRIVAL_MS);
    const key = Date.now();
    joinWelcome = { id, key, name: room.name, language: room.language };
    clearTimeout(joinWelcomeTimer);
    joinWelcomeTimer = setTimeout(() => {
      if (joinWelcome?.key === key) joinWelcome = null;
    }, JOIN_WELCOME_MS);
    await tick();
    document
      .querySelector<HTMLElement>(`.chan-row[data-room-id="${id}"]`)
      ?.scrollIntoView({ block: 'nearest', behavior: prefersReducedMotion.current ? 'auto' : 'smooth' });
  }

  function markArrivedMembers(keys: string[]) {
    if (keys.length === 0) return;
    arrivedMembers = [...new Set([...arrivedMembers, ...keys])];
    const timer = setTimeout(() => {
      arrivalTimers.delete(timer);
      arrivedMembers = arrivedMembers.filter((key) => !keys.includes(key));
    }, ARRIVAL_MS);
    arrivalTimers.add(timer);
  }

  /**
   * A newcomer's row opens to its height as it fades in, so the members below
   * glide down to make room instead of jumping. Instant for everyone else —
   * the list redraws on every roster change — and with reduced motion.
   */
  function memberArrive(node: HTMLElement, { arriving }: { arriving: boolean }) {
    if (!arriving || prefersReducedMotion.current) return { duration: 0 };
    const style = getComputedStyle(node);
    const height = node.offsetHeight;
    const paddingTop = parseFloat(style.paddingTop);
    const paddingBottom = parseFloat(style.paddingBottom);
    return {
      duration: 360,
      easing: (t: number) => 1 - Math.pow(1 - t, 3),
      css: (t: number, u: number) =>
        `overflow: hidden; height: ${t * height}px;` +
        `padding-top: ${t * paddingTop}px; padding-bottom: ${t * paddingBottom}px;` +
        `opacity: ${Math.min(1, t * 1.4)}; transform: translateX(${u * 10}px);`,
    };
  }
  /** Which member a handoff offer went to this session, per room. `ChannelInfo`
   *  carries no pending-handoff field, and the backend refuses only a switch to
   *  a different member — re-offering to the same one is the retry path for a
   *  dropped gossip offer, so keep that action reachable. */
  let transferSent = $state<Record<string, string>>({});
  /** A `?join=` invite is waiting on the user, so the list must not open a
   *  room over the top of it. Separate from `joinUri` so dismissing the form
   *  doesn't have to discard what they typed. */
  let deepLinkJoin = $state(false);
  /** In-room history search. Local only, so it finds what this device kept. */
  let searchOpen = $state(false);
  let roomSearchEl: HTMLInputElement | undefined = $state();
  let searchQuery = $state('');
  let searchHits: ChannelMessageInfo[] = $state([]);
  let searching = $state(false);
  let searchRan = $state(false);
  let searchError: string | null = $state(null);
  /** A search hit the transcript should scroll to. A fresh object per click so
   *  picking the same hit twice still moves it. */
  let transcriptFocus = $state<{ id: number } | null>(null);
  /** Guards against a superseded query's reply landing last and showing hits
   *  for text the box no longer contains. */
  let searchGen = 0;
  /** The same guard for the roster, which is re-fetched from several places at
   *  once: selection, presence gossip, moderation changes, and handoff. */
  let membersGen = 0;
  /** Focus is a *write*, so the roster's generation guard does not transfer:
   *  discarding a superseded reply is no help when the backend has already
   *  acted on it. Switching rooms A→B quickly left two `set_channel_focus`
   *  calls racing, and if A's landed last the backend walked A's presence at
   *  the watched rate while the UI showed B. One call in flight at a time,
   *  with only the newest selection held as pending, makes the last selection
   *  the last write. `undefined` means "nothing queued" — distinct from the
   *  `null` that means "no room open". */
  let focusInFlight = false;
  let focusPending: string | null | undefined = undefined;

  async function pushChannelFocus(id: string | null) {
    focusPending = id;
    if (focusInFlight) return;
    focusInFlight = true;
    try {
      while (focusPending !== undefined) {
        const next = focusPending;
        focusPending = undefined;
        await setChannelFocus(next).catch(() => {});
      }
    } finally {
      focusInFlight = false;
    }
  }
  /** This visit followed a previous one on the same session, so whatever the
   *  user had open — including the directory — is the selection to keep. */
  let returningToChannels = false;
  /** Members we have a send action in flight for, so the menu item can't be
   *  double-fired while the file is being hashed. */
  let sendingTo = $state<string[]>([]);
  let addingFriend = $state<string[]>([]);

  let selected = $derived(
    channelList.find((c) => c.channel_id === selectedId && c.in_room) ?? null,
  );
  let roomSettingsOverlayEl = $state<HTMLDivElement>();
  let roomSettingsEl = $state<HTMLDivElement>();
  let roomSettingsShown = $derived(!!selected?.is_owner && roomInfoOpen);
  /** A drag that starts in a field and is released over the backdrop still
   *  clicks the overlay, so closing waits for a press that began there. */
  let roomSettingsBackdropPress = false;

  $effect(() => {
    if (!roomSettingsShown || !roomSettingsOverlayEl) return;
    return inertBackground(roomSettingsOverlayEl);
  });

  /** Where the window should open to, for a prompt that is about one part of
   *  it: the successor banner opens it at Succession, near the bottom. */
  let roomSettingsSection = $state<'succession' | null>(null);
  let successionEl = $state<HTMLDivElement>();

  function openRoomSettings(section: 'succession' | null = null) {
    roomSettingsSection = section;
    roomInfoOpen = true;
  }

  // Focus moves into the window so Tab starts inside it and a screen reader
  // hears its title, and goes back to whatever opened it — the gear — after.
  $effect(() => {
    if (!roomSettingsShown) return;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    void tick().then(() => {
      roomSettingsEl?.focus();
      if (untrack(() => roomSettingsSection) === 'succession') {
        successionEl?.scrollIntoView({ block: 'start' });
      }
      roomSettingsSection = null;
    });
    return () => {
      if (opener?.isConnected) opener.focus();
    };
  });

  /** Closing without saving drops the drafts, so the next open shows the room
   *  as it is and moderation events go back to keeping the fields current. */
  function closeRoomSettings() {
    roomInfoOpen = false;
    // A save still in flight re-seeds these when it lands; resetting them now
    // would lose what was typed if that save fails.
    if (savingModeration || renaming) return;
    editingModeration = false;
    editTopic = selected?.topic ?? '';
    editWelcome = selected?.welcome ?? '';
    renameDraft = selected?.name ?? '';
  }

  /** A typed name, topic or welcome that was never saved. The other settings
   *  save as they are changed. */
  let roomSettingsDirty = $derived(
    !!selected
      && roomSettingsShown
      && ((editingModeration && (editTopic !== selected.topic || editWelcome !== selected.welcome))
        || (!!renameDraft.trim() && renameDraft.trim() !== selected.name)),
  );
  let discardSettingsOpen = $state(false);

  function requestCloseRoomSettings() {
    if (roomSettingsDirty && !savingModeration && !renaming) {
      discardSettingsOpen = true;
      return;
    }
    closeRoomSettings();
  }

  function onRoomSettingsKey(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      requestCloseRoomSettings();
      return;
    }
    trapTabKey(e, roomSettingsEl);
  }

  let needsUsername = $derived(!($appSettings?.channel_username ?? '').trim());
  let canModerate = $derived(!!selected && (selected.is_owner || selected.you_are_moderator));
  /**
   * One gate across every owner moderation command — topic/welcome, ban, unban,
   * promote, demote, nominate.
   *
   * Not what keeps them correct: each is a read-modify-write of the whole signed
   * snapshot, but the backend serialises them itself on `MODERATION_LOCK`
   * (`src-tauri/src/commands/channels.rs`), so an overlap queues rather than
   * losing an update. What this does is keep the UI honest — one write at a time
   * means the controls reflect one state, and the flag is not cleared out from
   * under an operation that is still running.
   */
  let moderationBusy = $derived(savingModeration || moderatingMember !== null);
  let transferPendingTo = $derived(
    selected && !selected.successor_id ? transferSent[selected.channel_id] ?? null : null,
  );
  /**
   * Memoised primitives for `ChatConversation`. Passing `selected.name` and
   * friends inline made its props depend on `selected`'s object *identity*, and
   * every write to the channels store allocates fresh row objects — so the
   * effect in that component which marks the room read re-triggered itself
   * through its badge, wiping the composer on each pass. A `$derived` only
   * propagates when the value really differs, which keeps that boundary stable
   * no matter how often the store churns.
   */
  /**
   * "Owner is away, X can take over" — but only worth saying once the owner has
   * actually gone quiet. `presenceNow` ticks, so the countdown moves on its own.
   */
  let nomineeNotice = $derived.by(() => {
    if (!selected?.successor_nominee || selected.claim_after_days <= 0) return '';
    const who = memberNames[selected.successor_nominee] || shortId(selected.successor_nominee);
    if (selected.can_claim) return m.channels_owner_inactive_now({ name: who });
    if (selected.moderation_updated_at <= 0) return '';
    // `presenceNow` is already unix seconds. Dividing it again put the notice
    // about twenty thousand days in the future, so the banner never appeared.
    const elapsedDays = (presenceNow - selected.moderation_updated_at) / 86400;
    const left = Math.ceil(selected.claim_after_days - elapsedDays);
    // Only worth mentioning once the owner has actually started to go quiet.
    if (left <= 0 || elapsedDays < selected.claim_after_days / 2) return '';
    return plural(left, {
      one: () => m.channels_owner_inactive_one({ name: who, days: left }),
      oneShowsCount: true,
      other: () => m.channels_owner_inactive({ name: who, days: left }),
    });
  });
  let selectedNotifyLevel = $derived<ChannelNotifyLevel>(
    selected ? notifyLevelOf($channelNotifyLevels, selected.channel_id) : 'all',
  );
  const NOTIFY_CHOICES: { level: ChannelNotifyLevel; label: () => string }[] = [
    { level: 'all', label: () => m.channels_notify_all() },
    { level: 'mentions', label: () => m.channels_notify_mentions() },
    { level: 'none', label: () => m.channels_notify_none() },
  ];
  let roomDesktopAlertsOff = $derived(
    !!$appSettings && (!$appSettings.notifications_enabled || !$appSettings.notify_channel_message),
  );
  function notifyLevelLabel(level: ChannelNotifyLevel): string {
    return (NOTIFY_CHOICES.find((choice) => choice.level === level) ?? NOTIFY_CHOICES[0]).label();
  }
  let selectedSnoozedUntil = $derived(
    selected ? snoozedUntil($channelSnoozes, selected.channel_id) : null,
  );
  const SNOOZE_CHOICES: { choice: SnoozeChoice; label: () => string }[] = [
    { choice: '1h', label: () => m.channels_snooze_1h() },
    { choice: '8h', label: () => m.channels_snooze_8h() },
    { choice: 'tomorrow', label: () => m.channels_snooze_tomorrow() },
  ];
  let bellTitle = $derived(
    selectedSnoozedUntil !== null
      ? m.channels_snoozed_until({ time: snoozeEndLabel(selectedSnoozedUntil) })
      : m.channels_notify_title({ level: notifyLevelLabel(selectedNotifyLevel) }),
  );
  /**
   * Welcome messages the reader hid, by room, against the text they hid. A
   * fingerprint rather than the text, so the page does not keep a second copy
   * of every room's welcome; when the owner rewrites it the fingerprint stops
   * matching and the new one is shown again.
   */
  const FOLDED_WELCOMES_KEY = 'ember.channels.welcome-folded.v1';
  const FOLDED_WELCOMES_MAX = 200;

  function welcomeFingerprint(text: string): string {
    let hash = 5381;
    for (let i = 0; i < text.length; i++) hash = ((hash * 33) ^ text.charCodeAt(i)) >>> 0;
    return `${text.length}:${hash.toString(36)}`;
  }

  function loadFoldedWelcomes(): Record<string, string> {
    try {
      const parsed: unknown = JSON.parse(localStorage.getItem(FOLDED_WELCOMES_KEY) ?? '{}');
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
      return Object.fromEntries(
        Object.entries(parsed).filter(
          (entry): entry is [string, string] => /^[0-9a-f]{32}$/.test(entry[0]) && typeof entry[1] === 'string',
        ),
      );
    } catch {
      return {};
    }
  }

  let foldedWelcomes = $state<Record<string, string>>(loadFoldedWelcomes());
  let selectedWelcomeHidden = $derived(
    !!selected?.welcome.trim()
      && foldedWelcomes[selected.channel_id] === welcomeFingerprint(selected.welcome),
  );

  /**
   * Owners asked to name a successor once their room has people in it.
   *
   * Without one, an owner who vanishes leaves a room nobody can ever moderate
   * again, and the setting that prevents it sits in Room settings where nobody
   * goes looking until it is too late. Asked once per room: Not now is kept
   * on this device, and naming anyone ends it.
   */
  const SUCCESSOR_PROMPT_MEMBERS = 3;
  const SUCCESSOR_PROMPT_KEY = 'ember.channels.successor-prompt-dismissed.v1';
  const SUCCESSOR_PROMPT_MAX = 200;

  function loadSuccessorPromptDismissed(): string[] {
    try {
      const parsed: unknown = JSON.parse(localStorage.getItem(SUCCESSOR_PROMPT_KEY) ?? '[]');
      return Array.isArray(parsed)
        ? parsed.filter((id): id is string => typeof id === 'string' && /^[0-9a-f]{32}$/.test(id))
        : [];
    } catch {
      return [];
    }
  }

  let successorPromptDismissed = $state<string[]>(loadSuccessorPromptDismissed());
  let successorPromptShown = $derived(
    !!selected
      && selected.is_owner
      && !selected.successor_id
      && !selected.successor_nominee
      && !successorPromptDismissed.includes(selected.channel_id)
      && members.filter((mem) => !mem.is_self && !mem.banned).length >= SUCCESSOR_PROMPT_MEMBERS,
  );

  function dismissSuccessorPrompt(channelId: string) {
    successorPromptDismissed = [...successorPromptDismissed.filter((id) => id !== channelId), channelId].slice(
      -SUCCESSOR_PROMPT_MAX,
    );
    try {
      localStorage.setItem(SUCCESSOR_PROMPT_KEY, JSON.stringify(successorPromptDismissed));
    } catch {
      // Quota exceeded / private mode. Holds for this session.
    }
  }

  function toggleWelcomeFold(channelId: string, welcome: string) {
    const print = welcomeFingerprint(welcome);
    const { [channelId]: current, ...rest } = foldedWelcomes;
    // Oldest first, and a fold re-inserts, so the cap drops the stalest.
    const kept = Object.entries(rest).slice(-(FOLDED_WELCOMES_MAX - 1));
    foldedWelcomes = Object.fromEntries(current === print ? kept : [...kept, [channelId, print]]);
    try {
      localStorage.setItem(FOLDED_WELCOMES_KEY, JSON.stringify(foldedWelcomes));
    } catch {
      // Quota exceeded / private mode. The fold still holds for this session.
    }
  }

  /** The time alone when the snooze ends today, with the day when it does not. */
  function snoozeEndLabel(until: number): string {
    const sameDay = new Date(until).toDateString() === new Date().toDateString();
    return formatDateTime(
      Math.floor(until / 1000),
      sameDay ? { hour: 'numeric', minute: '2-digit' } : { weekday: 'short', hour: 'numeric', minute: '2-digit' },
    );
  }
  /** A public room's key is in its public listing, so "encrypted" alone
   *  would promise more than the padlock can keep. */
  let selectedEncTitle = $derived(
    selected?.visibility === 'private'
      ? m.channels_encrypted_title_private()
      : m.channels_encrypted_title_public(),
  );
  let selectedChannelId = $derived(selected?.channel_id ?? '');
  let selectedName = $derived(selected?.name ?? '');
  let selectedBanned = $derived(selected?.you_are_banned ?? false);
  let selectedPrivate = $derived(selected?.visibility === 'private');

  /** Room libraries: members whose libraries are open to each room, as they
   *  last said, and whether ours is open to the room shown. */
  let libraryMembers = $state<Record<string, string[]>>({});
  let ownLibraryOpen = $state<Record<string, boolean>>({});
  let librarySettingsOpen = $state(false);
  /** The room each library window was opened for, whatever is selected since. */
  let librarySettingsRoom = $state('');
  let libraryBrowseOpen = $state(false);
  let libraryBrowseMember = $state<{ channelId: string; pubkey: string; name: string } | null>(null);
  let selectedLibraryMembers = $derived(new Set(libraryMembers[selectedChannelId] ?? []));

  $effect(() => {
    const id = selectedChannelId;
    if (!id || !selectedPrivate) return;
    untrack(() => {
      listRoomLibraryMembers(id)
        .then((list) => {
          libraryMembers = { ...libraryMembers, [id]: list.map((pk) => pk.toLowerCase()) };
        })
        .catch(() => {});
      getRoomLibrary(id)
        .then((info) => (ownLibraryOpen = { ...ownLibraryOpen, [id]: info.open }))
        .catch(() => {});
    });
  });

  function openLibrarySettings(channelId: string) {
    librarySettingsRoom = channelId;
    librarySettingsOpen = true;
  }

  function openLibraryBrowser(mem: ChannelMemberInfo) {
    libraryBrowseMember = { channelId: selectedChannelId, pubkey: mem.member_pubkey, name: roomMemberLabel(mem) };
    libraryBrowseOpen = true;
  }
  let selectedKeyBehind = $derived(selected?.key_behind ?? false);
  /** Zero for anyone the room exempts, so the composer has one number to read
   *  rather than a rule to re-derive. */
  /** Members only come in partway: catch-up brings the most recent lines from
   *  before they joined and nothing earlier. The owner has been here since
   *  the start. */
  let selectedHistoryNote = $derived(selected && !selected.is_owner ? m.channels_history_start() : '');
  let selectedSlowMode = $derived(
    selected && !selected.is_owner && !selected.you_are_moderator
      ? selected.slow_mode_secs
      : 0,
  );
  /** Posting is closed to this member: an announcement-only room they neither
   *  own nor moderate. The same exemption as slow mode. */
  let selectedAnnounceBlocked = $derived(
    !!selected && selected.announce_only && !selected.is_owner && !selected.you_are_moderator,
  );
  /**
   * Handles the composer can complete after `@`.
   *
   * Raw nicknames, not `memberNames`: that map carries display labels — "You",
   * or a disambiguated "Ada (a1b2c3)" — which are right for the roster and
   * wrong to type into a message. Self and banned members are left out; you do
   * not address yourself, and naming someone the room has evicted only invites
   * a reply that will not arrive.
   */
  let mentionCandidates = $derived(
    [
      ...new Set(
        members
          .filter((mem) => !mem.is_self && !mem.banned && mem.nickname.trim().length > 0)
          .map((mem) => mem.nickname.trim()),
      ),
    ].sort((a, b) => a.localeCompare(b)),
  );
  /** Who is on the roster and what they are called: moves only when that
   *  does, where `members` moves with every message heard. */
  let rosterNames = $derived(
    members.map((mem) => `${mem.member_pubkey}\u0000${mem.nickname}`).join('\u0001'),
  );
  /** How many go by each name, look-alikes together. Counted once per roster:
   *  asked member by member, a full room compared every name with every other
   *  each time anybody spoke. */
  let nameCounts = $derived.by(() => {
    void rosterNames;
    return untrack(() => nameLookalikes(members.map((mem) => mem.nickname)));
  });
  let memberNames = $derived.by(() => {
    void rosterNames;
    void nameCounts;
    return untrack(() => Object.fromEntries(members.map((mem) => [mem.member_pubkey, roomMemberLabel(mem)])));
  });
  /** Discover rows from the last pass, by room id. Plain rather than state:
   *  written from inside `directoryList`, and read only there. */
  let discoverRowCache = new Map<string, ChannelInfo>();
  /** Stored rows redrawn with a listing's language, from the last pass, kept
   *  the way `discoverRowCache` is. */
  let listedLanguageCache = new Map<string, { source: ChannelInfo; row: ChannelInfo }>();

  /**
   * A stored room with the language its Discover listing carries where the
   * row's own is missing or out of date.
   *
   * A room's stored language comes from the owner's snapshot, which is looked
   * up only while we are in the room. Left before the first one landed, the
   * row has none for good, and left after, it keeps whatever the owner had
   * then; the listing is the owner's too and is heard on every walk. Inside the
   * room the snapshot is current, so the listing only fills the gap before the
   * first one lands: after that, an empty language is the owner's "none".
   */
  function withListedLanguage(
    ch: ChannelInfo,
    listed: string,
    next: Map<string, { source: ChannelInfo; row: ChannelInfo }>,
  ): ChannelInfo {
    // A code from a later build's longer list draws nothing, so it must not
    // displace one this build can.
    if (!isChannelLanguage(listed)) listed = '';
    const language = ch.in_room
      ? ch.language || (ch.moderation_updated_at === 0 ? listed : '')
      : listed || ch.language;
    if (language === ch.language) return ch;
    const prev = listedLanguageCache.get(ch.channel_id);
    const row = prev && prev.source === ch && prev.row.language === language ? prev.row : { ...ch, language };
    next.set(ch.channel_id, { source: ch, row });
    return row;
  }
  let directoryList = $derived.by(() => {
    const hidden = new Set(
      $channelsStore.filter((c) => c.deleted).map((c) => c.channel_id),
    );
    // Removing a room has to outlast the next Discover sweep, which re-adds
    // anything still listed a minute later.
    for (const id of $hiddenChannels) hidden.add(id);
    const byId = new Map<string, ChannelInfo>();
    const listed = new Map<string, { source: ChannelInfo; row: ChannelInfo }>();
    for (const ch of channelList) {
      // Never hide a room we are standing in. Removal is only offered once
      // you are out, but the conversation pane reads membership straight from
      // the store, so a joined room missing from the list would be a room you
      // are in with no way back to it.
      if (hidden.has(ch.channel_id) && !ch.in_room) continue;
      const listing = ch.visibility === 'public' ? discoveredById.get(ch.channel_id) : undefined;
      byId.set(ch.channel_id, withListedLanguage(ch, listing?.language ?? '', listed));
    }
    listedLanguageCache = listed;
    const rows = new Map<string, ChannelInfo>();
    for (const item of discoveredById.values()) {
      if (hidden.has(item.channel_id) || byId.has(item.channel_id)) continue;
      const row = discoverRow(item, discoverRowCache.get(item.channel_id));
      rows.set(item.channel_id, row);
      byId.set(item.channel_id, row);
    }
    discoverRowCache = rows;
    return [...byId.values()];
  });

  /**
   * A directory listing drawn as a room row, reusing the previous row while
   * nothing it shows has changed.
   *
   * `directoryList` re-runs on every channels-store write — each unread bump —
   * and a fresh object per listing handed every keyed Discover row a new item,
   * so a busy room re-rendered the whole directory once a message.
   */
  function discoverRow(item: GatheredChannelInfo, prev: ChannelInfo | undefined): ChannelInfo {
    const memberCount = item.member_count ?? 0;
    if (
      prev
      && prev.pubkey === item.pubkey
      && prev.name === item.name
      && prev.member_count === memberCount
      && prev.in_room === item.joined
      && prev.language === item.language
    ) {
      return prev;
    }
    return {
      channel_id: item.channel_id,
      pubkey: item.pubkey,
      name: item.name,
      visibility: 'public',
      is_owner: false,
      topic: '',
      welcome: '',
      joined_at: 0,
      last_active: 0,
      member_count: memberCount,
      // No roster until joined; ranking reads the directory's count instead.
      roster_count: 0,
      unread: 0,
      you_are_banned: false,
      you_are_moderator: false,
      successor_id: '',
      predecessor_id: '',
      successor_nominee: '',
      claim_after_days: 0,
      moderation_updated_at: 0,
      can_claim: false,
      key_behind: false,
      owner_pubkey: '',
      in_room: item.joined,
      deleted: false,
      // A room we have not joined tells us nothing about its invite policy,
      // and the control that reads this is owner-only anyway.
      invites_owner_only: false,
      // Likewise: its slow mode arrives with the moderation record on join.
      slow_mode_secs: 0,
      announce_only: false,
      pinned_msg_ids: [],
      // From the room's signed listing, so it shows before joining.
      language: item.language ?? '',
      newer_lines: 0,
      newer_key: false,
      newer_envelope: false,
    };
  }
  /** Only the owner may hand out invites here, and we are not the owner. */
  let invitesClosed = $derived(!!selected && selected.invites_owner_only && !selected.is_owner);
  function roomNameOf(channelId: string): string {
    return directoryList.find((c) => c.channel_id === channelId)?.name
      ?? channelList.find((c) => c.channel_id === channelId)?.name
      ?? discoveredById.get(channelId)?.name
      ?? '';
  }
  /** Rooms with a row on this device. A Discover-only listing has no row to
   *  delete, so removing one is a hide and nothing more. */
  let storedChannelIds = $derived(new Set(channelList.map((c) => c.channel_id)));
  /**
   * Largest rooms first; see `rankRooms`. Joined rooms rank on their whole
   * roster (`roster_count`), Discover rooms on `directoryCounts`. Neither is
   * the chip's present-now count, which moves as people come and go and would
   * shuffle the list under the pointer.
   */
  let sortedChannels = $derived(rankRooms(directoryList, directoryCounts));
  let visibleChannels = $derived.by(() => {
    const q = listQuery.trim().toLowerCase();
    const list = sortedChannels;
    if (!q) return list;
    // "German" finds German rooms, but not from a letter or two, which every
    // language name would match.
    const byLanguage = q.length >= 3;
    return list.filter(
      (ch) =>
        ch.name.toLowerCase().includes(q) ||
        ch.topic.toLowerCase().includes(q) ||
        (byLanguage && isChannelLanguage(ch.language) && channelLanguageSearchText(ch.language).includes(q)),
    );
  });
  let favouriteSet = $derived(new Set($favouriteChannels));
  let roomSections = $derived(sectionRooms(visibleChannels, $favouriteChannels));
  /** Scored across every listing, not just those the search leaves, so a
   *  flood of copies is still a flood while the user types its name. */
  let listingScores = $derived(listingSpamScores([...discoveredById.values()]));
  let showLikelySpam = $state(false);
  let likelySpam = $derived(
    roomSections.discover.filter((ch) => (listingScores.get(ch.channel_id) ?? 0) >= LIKELY_SPAM_SCORE),
  );
  let likelySpamIds = $derived(new Set(likelySpam.map((ch) => ch.channel_id)));
  /** Discover as drawn: likely spam folded away unless the user asked for it. */
  let discoverShown = $derived(
    showLikelySpam ? roomSections.discover : roomSections.discover.filter((ch) => !likelySpamIds.has(ch.channel_id)),
  );
  /** Every joined room in display order, whatever the search box holds:
   *  Alt+↑/↓ steps through the rooms you are in, not the ones a half-typed
   *  query happens to leave on screen. */
  let joinedInOrder = $derived(sectionRooms(sortedChannels, $favouriteChannels).yours);
  /** Every row in the order it is drawn, which is the order the search box's
   *  arrow keys walk. */
  let orderedRows = $derived([...roomSections.yours, ...discoverShown]);
  let unreadJoinedIds = $derived(
    channelList.filter((c) => c.in_room && c.unread > 0).map((c) => c.channel_id),
  );
  let markingAllRead = $state(false);
  let listSearchEl: HTMLInputElement | undefined = $state();
  let listScrollEl: HTMLDivElement | undefined = $state();
  /** The room the search box's arrow keys are on, by id. An index went stale
   *  whenever a Discover batch landed or a count moved, and the highlight
   *  jumped to whichever room slid into that slot. */
  let listHighlightId = $state<string | null>(null);
  let listHighlight = $derived(highlightIndex(orderedRows, listHighlightId));
  let highlightedRow = $derived(listHighlight >= 0 ? orderedRows[listHighlight] : null);
  $effect(() => {
    if (listHighlightId !== null && listHighlight < 0) listHighlightId = null;
  });
  /** Senders hidden in the room on screen: those ignored everywhere, plus
   *  anyone scoped to this one. */
  let roomIgnoredKeys = $derived(ignoredKeysForChannel($ignoredMembers, selectedId));
  /** Hits the transcript can actually show. An ignored sender's messages are
   *  drawn nowhere, so offering them here would be a dead click. */
  let visibleSearchHits = $derived(
    roomIgnoredKeys.length === 0
      ? searchHits
      : searchHits.filter(
          (hit) => !hit.sender_pubkey || !roomIgnoredKeys.includes(hit.sender_pubkey.toLowerCase()),
        ),
  );
  /** Who is here first: the list is for finding someone to talk to, and
   *  ordering by name alone buried the members who could answer among the
   *  ones last seen days ago. */
  const PRESENCE_RANK = { online: 0, away: 1, offline: 2 } as const;
  const memberSortCollator = new Intl.Collator();

  // Only changes when a member actually crosses an online/away/offline bucket
  // boundary (typically minutes apart), not on every 1s `presenceNow` tick.
  let memberPresenceSignature = $derived(
    members.map((m) => PRESENCE_RANK[presenceOf(m, presenceNow)]).join(''),
  );

  let sortedMembers = $derived.by(() => {
    void memberPresenceSignature;
    const now = untrack(() => presenceNow);
    return members.slice().sort((a, b) => {
      if (a.is_self !== b.is_self) return a.is_self ? -1 : 1;
      if (a.banned !== b.banned) return a.banned ? 1 : -1;
      const presence =
        PRESENCE_RANK[presenceOf(a, now)] - PRESENCE_RANK[presenceOf(b, now)];
      if (presence !== 0) return presence;
      if (a.moderator !== b.moderator) return a.moderator ? -1 : 1;
      const an = (a.nickname || a.member_pubkey).toLowerCase();
      const bn = (b.nickname || b.member_pubkey).toLowerCase();
      return memberSortCollator.compare(an, bn);
    });
  });

  /** From this many members the pane offers a filter: below it, the whole
   *  list is already in view. */
  const MEMBER_FILTER_FROM = 10;
  let memberQuery = $state('');
  /** The members pane's list: everyone, or those whose name, or key, the
   *  filter matches. */
  let shownMembers = $derived.by(() => {
    const q = memberQuery.trim().toLowerCase();
    if (!q) return sortedMembers;
    return sortedMembers.filter(
      (mem) => roomMemberLabel(mem).toLowerCase().includes(q) || mem.member_pubkey.toLowerCase().startsWith(q),
    );
  });

  /** The conversation pane, which fades in when another room opens. */
  let conversationEl = $state<HTMLElement | null>(null);
  /** The room last shown; undefined until the page has drawn one, so the
   *  room open on arrival comes in with the page rather than after it. */
  let roomShown: string | null | undefined;
  $effect(() => {
    const id = selectedId;
    untrack(() => {
      const switched = roomShown !== undefined && roomShown !== id;
      roomShown = id;
      if (!switched) return;
      // Whoever was looked for in the last room is not in this one.
      memberQuery = '';
      // Opacity only: a transform would move the pane's fixed menus with it.
      if (id && conversationEl && !prefersReducedMotion.current) {
        conversationEl.animate([{ opacity: 0.35 }, { opacity: 1 }], { duration: 180, easing: 'ease-out' });
      }
    });
  });

  function autoFocus(node: HTMLElement) {
    node.focus();
  }

  /** Focus goes back to the trigger: the item that was pressed is inside a
   *  menu that is no longer drawn, and focus left there falls to the body. */
  function closeCardMenu(from: HTMLElement) {
    const details = from.closest('details') as HTMLDetailsElement | null;
    details?.removeAttribute('open');
    details?.querySelector('summary')?.focus();
  }

  /** Arrow keys walk an open menu's items, from its trigger or from inside. */
  function moveMenuFocus(menu: HTMLElement, e: KeyboardEvent) {
    const items = [...menu.querySelectorAll<HTMLElement>('[role^="menuitem"]:not(:disabled)')];
    if (items.length === 0) return;
    e.preventDefault();
    const at = items.indexOf(document.activeElement as HTMLElement);
    const next =
      e.key === 'Home' ? 0
      : e.key === 'End' ? items.length - 1
      : cycleIndex(at, items.length, e.key === 'ArrowDown' ? 1 : -1);
    items[next]?.focus();
  }

  function closeCardMenus(keepContaining?: Element | null) {
    for (const el of document.querySelectorAll<HTMLDetailsElement>('.card-more[open]')) {
      if (keepContaining && el.contains(keepContaining)) continue;
      el.open = false;
    }
  }

  function onCardMenuPointerDown(e: PointerEvent) {
    const target = e.target instanceof Element ? e.target : null;
    closeCardMenus(target);
  }

  /** A menu closes once focus moves somewhere else — Tab included, since its
   *  items sit out of the tab order and Tab from one moves straight past the
   *  menu. Focus going nowhere is left to the pointerdown handler: WebKit does
   *  not focus a clicked button, so a click on an item reads as focus leaving,
   *  and closing then would swallow the click. */
  function onCardMenuFocusOut(e: FocusEvent) {
    const menu = e.target instanceof Element ? e.target.closest('.card-more[open]') : null;
    if (!menu) return;
    const next = e.relatedTarget instanceof Node ? e.relatedTarget : null;
    if (!next || menu.contains(next)) return;
    (menu as HTMLDetailsElement).open = false;
  }

  /**
   * Alt+↑/↓ steps through joined rooms; Ctrl/⌘+K searches the room list and
   * Ctrl/⌘+F the open room's messages.
   *
   * On `document`, which runs ahead of the dock's `window` listener, and the
   * dock stands down on `defaultPrevented` — so claiming Ctrl+K here is what
   * keeps it from opening its switcher too. Keys pressed inside the dock are
   * left alone, which is what lets the dock keep Ctrl+K while the user is
   * working there. With no list on screen to search, the key passes through.
   */
  function onPageShortcut(e: KeyboardEvent) {
    if (e.defaultPrevented) return;
    const menuKey =
      !e.altKey && !e.ctrlKey && !e.metaKey
      && ['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key);
    // With Shift, to the next room with something unread instead.
    const roomStep =
      e.altKey && !e.ctrlKey && !e.metaKey
      && (e.key === 'ArrowUp' || e.key === 'ArrowDown');
    const searchKey =
      (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && isShortcutLetter(e, 'k');
    const findKey =
      (e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && isShortcutLetter(e, 'f');
    // Everything below costs a DOM query, and this runs on every keypress.
    if (!menuKey && !roomStep && !searchKey && !findKey) return;
    if (document.querySelector('[aria-modal="true"]')) return;
    const target = e.target instanceof HTMLElement ? e.target : null;
    if (target?.closest('.chat-dock')) return;
    if (menuKey) {
      const menu = target?.closest('.card-more[open]')?.querySelector<HTMLElement>('.card-more-menu');
      if (menu) moveMenuFocus(menu, e);
      return;
    }
    if (roomStep) {
      // Alt+↓ opens a native select, and on macOS Option+arrows move the caret
      // by paragraph, so those keep their own meaning.
      if (target?.tagName === 'SELECT') return;
      if (
        isApplePlatform()
        && (target?.tagName === 'TEXTAREA' || target?.tagName === 'INPUT' || target?.isContentEditable)
      ) {
        return;
      }
      // A half-filled create or join form would be thrown out by the switch.
      // The room settings drafts need no guard here: they live in a modal,
      // and the check above already stands down while one is open.
      if (target?.closest('.add-form')) return;
      // So would a message being edited in the open room; go back to it, as
      // Reply does, to be saved or cancelled first.
      // One open in the chat dock is not in the way.
      const edit = [...document.querySelectorAll<HTMLElement>('.bubble-edit-input')].find(
        (input) => !input.closest('.chat-dock'),
      );
      if (edit) {
        e.preventDefault();
        edit.focus();
        return;
      }
      const rooms = joinedInOrder;
      if (rooms.length === 0) return;
      e.preventDefault();
      const at = rooms.findIndex((c) => c.channel_id === selectedId);
      const step = e.key === 'ArrowDown' ? 1 : -1;
      const next = e.shiftKey ? nextUnreadRoom(rooms, at, step) : rooms[cycleIndex(at, rooms.length, step)];
      if (next && next.channel_id !== selectedId) void selectChannel(next.channel_id);
      return;
    }
    if (findKey) {
      if (!selected) return;
      e.preventDefault();
      void openRoomSearch();
      return;
    }
    if (!listSearchEl) return;
    e.preventDefault();
    void focusListSearch();
  }

  /** The next joined room after `at`, going `step`, with something unread:
   *  one whose badge would interrupt first, since a muted room's unread is
   *  what the user chose not to be pulled to, then any. Null when none is. */
  function nextUnreadRoom(rooms: ChannelInfo[], at: number, step: 1 | -1): ChannelInfo | null {
    const n = rooms.length;
    const start = at < 0 ? (step > 0 ? -1 : n) : at;
    const loud = (c: ChannelInfo) =>
      unreadBadgeTone(
        notifyLevelOf($effectiveNotifyLevels, c.channel_id),
        $channelUnreadMentions.includes(c.channel_id),
      ) === 'loud';
    for (const wanted of [loud, () => true]) {
      for (let i = 1; i <= n; i++) {
        const room = rooms[(((start + step * i) % n) + n) % n];
        if (room.channel_id !== selectedId && room.unread > 0 && wanted(room)) return room;
      }
    }
    return null;
  }

  /** The room shortcuts, shown where a room would be while none is open. */
  const roomShortcutHints = [
    { keys: [shortcutModSymbol(), 'K'], label: () => m.shortcuts_channels_search() },
    { keys: [shortcutAltSymbol(), '↑ / ↓'], label: () => m.shortcuts_channels_prev_next() },
    { keys: [shortcutAltSymbol(), m.shortcuts_key_shift(), '↑ / ↓'], label: () => m.shortcuts_channels_unread_prev_next() },
  ];

  /** Ctrl/⌘+F: opens the room's message search, or returns to it if open. */
  async function openRoomSearch() {
    searchOpen = true;
    await tick();
    roomSearchEl?.focus();
    roomSearchEl?.select();
  }

  async function focusListSearch() {
    if (listCollapsed && selected) listCollapsed = false;
    // Narrow layouts draw one pane at a time, and the list is the one behind an
    // open room. Nothing else would bring it forward.
    if (selected && listSearchEl && listSearchEl.getClientRects().length === 0) clearSelection();
    await tick();
    listSearchEl?.focus();
    listSearchEl?.select();
  }

  async function moveListHighlight(step: 1 | -1) {
    const id = orderedRows[cycleIndex(listHighlight, orderedRows.length, step)]?.channel_id ?? null;
    listHighlightId = id;
    if (!id) return;
    await tick();
    listScrollEl
      ?.querySelector(`[data-room-id="${id}"]`)
      ?.scrollIntoView({ block: 'nearest' });
  }

  async function openListRow(ch: ChannelInfo) {
    listHighlightId = null;
    if (!ch.in_room) {
      previewId = ch.channel_id;
      return;
    }
    listQuery = '';
    await selectChannel(ch.channel_id);
    // Picking a room from the keyboard is a request to talk in it; leaving
    // focus in the search box would send the next keystrokes there instead.
    await tick();
    document.querySelector<HTMLTextAreaElement>('.conversation-pane textarea:not([disabled])')?.focus();
  }

  function onListSearchKeydown(e: KeyboardEvent) {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'Escape') {
      if (!listQuery && listHighlightId === null) return;
      e.preventDefault();
      e.stopPropagation();
      listQuery = '';
      listHighlightId = null;
      return;
    }
    // Alt+arrows switch rooms; that belongs to the page handler.
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (orderedRows.length === 0) return;
      e.preventDefault();
      void moveListHighlight(e.key === 'ArrowDown' ? 1 : -1);
      return;
    }
    if (e.key === 'Enter') {
      const row = searchEnterTarget(orderedRows, highlightedRow, listQuery);
      if (!row) return;
      e.preventDefault();
      void openListRow(row);
    }
  }

  /** Marks each room on its own. Its pill comes down with the backend's
   *  `ember:channel-marked-read`, once that room's write has landed — a pill
   *  cleared ahead of a failed mark comes back on the next refresh, which
   *  reads as the button not working.
   *
   *  Every joined room, not only those the search leaves on screen; the
   *  button's label and tooltip say so. */
  async function markAllRead() {
    const ids = unreadJoinedIds;
    if (markingAllRead || ids.length === 0) return;
    markingAllRead = true;
    try {
      const results = await Promise.allSettled(ids.map((id) => markChannelMessagesRead(id)));
      const failed = results.find(
        (result): result is PromiseRejectedResult => result.status === 'rejected',
      );
      // The per-room error names one room's failure and carries backend detail;
      // the toast is about the batch.
      if (failed) {
        console.warn('Channels: mark all as read failed for some rooms', failed.reason);
        toastError(m.channels_mark_all_read_failed());
      }
    } finally {
      markingAllRead = false;
    }
  }

  /** Opens a room row's menu upward when there is no room for it below: the
   *  list scrolls, and a menu hanging off the last row would be cut off. */
  function placeRowMenu(e: Event) {
    const details = e.currentTarget as HTMLDetailsElement;
    const menu = details.querySelector<HTMLElement>('.card-more-menu');
    if (!menu) return;
    delete menu.dataset.up;
    if (!details.open || !listScrollEl) return;
    const box = listScrollEl.getBoundingClientRect();
    const rect = menu.getBoundingClientRect();
    const above = details.getBoundingClientRect().top - box.top;
    if (rect.bottom > box.bottom && above > rect.height) menu.dataset.up = '';
  }

  function onPageKeydown(e: KeyboardEvent) {
    if (e.key !== 'Escape') {
      onPageShortcut(e);
      return;
    }
    // Something closer to the press already handled it — a picker or menu
    // that closes itself on Escape — so it must not close this page's pane too.
    if (e.defaultPrevented) return;
    // The dock answers Escape on `window`, which this `document` listener runs
    // ahead of — and it stands down on `defaultPrevented`, so a press in the
    // dock's composer or search would close this page's pane instead.
    if (e.target instanceof Element && e.target.closest('.chat-dock')) return;
    if (document.querySelector('.card-more[open]')) {
      const owner = document.activeElement?.closest('.card-more[open]');
      closeCardMenus();
      owner?.querySelector('summary')?.focus();
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (roomInfoOpen) {
      requestCloseRoomSettings();
      e.preventDefault();
      return;
    }
    if (composeMode) {
      composeMode = null;
      deepLinkJoin = false;
      error = null;
      e.preventDefault();
      return;
    }
    if (membersOpen && typeof window !== 'undefined' && window.matchMedia(MQ_MAX_LG).matches) {
      void setMembersOpen(false);
      e.preventDefault();
    }
  }

  /**
   * The windows presence is judged against, read from the backend.
   *
   * The same numbers decide which members this device will gossip to, so a
   * second copy here is one that can drift from the one the protocol runs on.
   * Seeded with the shipped values so the first paint has something sane before
   * the config lands.
   */
  let presenceConfig = $state<ChannelPresenceConfig>({
    mesh_fresh_secs: 150,
    dht_fresh_secs: 20 * 60,
    silent_secs: 300,
    beat_secs: 45,
  });

  /** How long the room on screen has been heard without a break; what a
   *  member's silence is measured against. Goes with `members`. */
  let roomHeard = $state<RoomHeard>(ROOM_NOT_HEARD);

  /** Ticks the clock the presence check reads. Freshness is measured against
   *  wall-clock, which no amount of roster reactivity refreshes on its own, so
   *  without this a member keeps whatever dot they had when the list was last
   *  fetched — potentially long past the window. */
  let presenceNow = $state(Math.floor(Date.now() / 1000));

  /** Which of three states to draw a member of the room on screen in; the
   *  rule is in `$lib/channelPresence`. */
  function presenceOf(mem: ChannelMemberInfo, nowSecs: number): Presence {
    return memberPresence(mem, roomHeard, presenceConfig, nowSecs);
  }

  /** Fold rows whose presence moved into the roster in place.
   *
   *  A delta, so a room where somebody is talking does not re-read the whole
   *  member list to learn that a few numbers changed. */
  function applyPresenceDelta(rows: PresenceDeltaRow[]) {
    if (rows.length === 0) return;
    const wall = Math.floor(Date.now() / 1000);
    const byKey = new Map(rows.map((row) => [row.member_pubkey.toLowerCase(), row]));
    let changed = false;
    const next = members.map((mem) => {
      const row = byKey.get(mem.member_pubkey.toLowerCase());
      const moved = row ? foldPresence(mem, row, wall) : mem;
      if (moved !== mem) changed = true;
      return moved;
    });
    if (!changed) return;
    members = next;
    presenceNow = wall;
  }

  /** Advance one roster row's last_seen from a live chat line.
   *
   *  The backend sends the same fact as a presence delta a moment later, so
   *  this only buys the tick in between — but that tick is while the line is
   *  appearing on screen, which is exactly when a reader looks across at the
   *  member who sent it. Joins and leaves stay with presence ingest. */
  function noteMemberHeard(pubkey: string, at: number) {
    if (!pubkey || at <= 0) return;
    applyPresenceDelta([{ member_pubkey: pubkey, last_seen: at }]);
  }

  function newGatherWalk(): string {
    if (typeof crypto !== 'undefined' && crypto.randomUUID) {
      return crypto.randomUUID();
    }
    return `w-${Date.now()}-${Math.random().toString(36).slice(2, 11)}`;
  }

  function toggleCompose(mode: 'create' | 'join') {
    if (needsUsername && composeMode !== mode) return;
    composeMode = composeMode === mode ? null : mode;
    if (composeMode !== 'join') deepLinkJoin = false;
    error = null;
  }

  /** Rooms this device runs that the registry lists as deleted, each waiting
   *  on the owner's answer; see `confirm_room_deleted_elsewhere`. */
  let deletedElsewhere = $state<RoomDeletedElsewhere[]>([]);
  let answeringDeleted = $state<string | null>(null);
  let deletedElsewhereSeq = 0;
  let removeElsewhereTarget = $state<RoomDeletedElsewhere | null>(null);
  let removeElsewhereOpen = $state(false);

  async function loadDeletedElsewhere() {
    const seq = ++deletedElsewhereSeq;
    try {
      const rooms = await listRoomsDeletedElsewhere();
      if (seq === deletedElsewhereSeq) deletedElsewhere = rooms;
    } catch (e) {
      console.warn('channels: could not read rooms deleted elsewhere', e);
    }
  }

  /** A private-message request being answered, by member key. */
  let answeringDm = $state<string | null>(null);

  async function answerDmRequest(member: string, accept: boolean, name = '') {
    if (answeringDm) return;
    answeringDm = member;
    if (accept) cancelHeldDmAnswer(member);
    try {
      await answerRoomDmRequest(member, accept);
      if (accept) keepDmTab(member, name);
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      answeringDm = null;
      void refreshDmThreads();
    }
  }

  async function ignoreEverywhereSilently(member: string, name: string) {
    const holdsBanner = answeringDm === null;
    if (holdsBanner) answeringDm = member;
    try {
      await ignoreDmMemberSilently(member, name);
    } finally {
      if (holdsBanner) answeringDm = null;
    }
  }

  // A Decline or Ignore from a banner waits behind an Undo in the DM store,
  // which hides the request everywhere until it is sent or taken back.
  let dmRequestsOpen = $state(false);

  function askRemoveDeletedElsewhere(room: RoomDeletedElsewhere) {
    removeElsewhereTarget = room;
    removeElsewhereOpen = true;
  }

  async function answerDeletedElsewhere(channelId: string, del: boolean) {
    if (answeringDeleted) return;
    answeringDeleted = channelId;
    try {
      await confirmRoomDeletedElsewhere(channelId, del);
      deletedElsewhere = deletedElsewhere.filter((room) => room.channel_id !== channelId);
      if (del) {
        // What deleting the room from its own menu clears.
        forgetChannelNotifyLevel(channelId);
        forgetChannelFavourite(channelId);
        forgetChannelIgnores(channelId);
        discovered = discovered.filter((item) => item.channel_id !== channelId);
        // The store, not `selectedId`: from a page since left, this could
        // close the room opened after coming back.
        if ($activeChannelId === channelId) clearSelection();
        await tick();
        clearDraft(`ch:${channelId}`);
        setPendingReply(channelId, null);
        await refreshChannels().catch(() => {});
      }
    } catch (e) {
      showError(e);
    } finally {
      answeringDeleted = null;
      void loadDeletedElsewhere();
    }
  }

  onMount(() => {
    restoreActiveChannelOnEnter();
    returningToChannels = takeStashedChannelSelection();
    if (typeof window !== 'undefined' && window.matchMedia(MQ_MAX_LG).matches) {
      membersOpen = false;
    }
    // Before the first paint, so a room restored just above opens against the
    // directory the user left up rather than flashing it in or out.
    loadListCollapsed();
    listCollapsedLoaded = true;
    loadChannels();
    void refreshDirectory(false);
    const sizesTimer = setInterval(() => {
      if (document.visibilityState === 'visible') void refreshRoomSizes();
    }, ROOM_SIZES_MS);
    const onSizesVisibilityChange = () => {
      if (document.visibilityState === 'visible') void refreshRoomSizes();
    };
    document.addEventListener('visibilitychange', onSizesVisibilityChange);
    let unlistenSizes: UnlistenFn | undefined;
    listen<ChannelSizeUpdate>('ember:channel-size', (event) => applyRoomSize(event.payload))
      .then((fn) => {
        if (cancelled) fn();
        else unlistenSizes = fn;
      })
      .catch((e) => console.error('Failed to register channel-size listener:', e));
    // A background browse is sixteen DHT walks; skip it while the
    // window is hidden or in the tray, like every other poll in the app, and
    // catch up once on the way back if a tick was skipped.
    let gatherMissedWhileHidden = false;
    const gatherTimer = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') {
        gatherMissedWhileHidden = true;
        return;
      }
      void refreshDirectory(false);
    }, 60_000);
    const onGatherVisibilityChange = () => {
      if (document.visibilityState !== 'visible' || !gatherMissedWhileHidden) return;
      gatherMissedWhileHidden = false;
      void refreshDirectory(false);
    };
    document.addEventListener('visibilitychange', onGatherVisibilityChange);
    let cancelled = false;
    // Members, moderation and handoff events each re-read the whole list, and
    // gossip delivers them in bursts. One read per window, carrying out what
    // any of the folded events asked to happen after it.
    let listRefreshTimer: ReturnType<typeof setTimeout> | undefined;
    let listRefreshReseed = false;
    let listRefreshRoster = false;
    const scheduleListRefresh = (after: { reseed?: boolean; roster?: boolean } = {}) => {
      listRefreshReseed ||= !!after.reseed;
      listRefreshRoster ||= !!after.roster;
      if (listRefreshTimer !== undefined) return;
      listRefreshTimer = setTimeout(() => {
        listRefreshTimer = undefined;
        const reseed = listRefreshReseed;
        const roster = listRefreshRoster;
        listRefreshReseed = false;
        listRefreshRoster = false;
        if (cancelled) return;
        const seededFor = selectedId;
        const seededName = selected?.name;
        refreshChannels()
          .then(() => {
            if (cancelled) return;
            // A new name follows into the field unless one is being typed.
            if (seededFor && seededFor === selectedId && renameDraft === seededName) {
              renameDraft = selected?.name ?? renameDraft;
            }
            if (reseed) {
              const ch = $channelsStore.find((c) => c.channel_id === selectedId);
              if (ch && !editingModeration) {
                editTopic = ch.topic;
                editWelcome = ch.welcome;
              }
            }
            if (roster && selectedId) void refreshMembers(selectedId);
          })
          .catch(() => {});
      }, LIST_REFRESH_MS);
    };
    channelPresenceConfig()
      .then((config) => {
        if (!cancelled) presenceConfig = config;
      })
      .catch(() => {});
    void loadDeletedElsewhere();
    let unlistenDeletedElsewhere: UnlistenFn | undefined;
    listen(ROOMS_DELETED_ELSEWHERE_EVENT, () => void loadDeletedElsewhere())
      .then((fn) => {
        if (cancelled) fn();
        else unlistenDeletedElsewhere = fn;
      })
      .catch((e) => console.error('Failed to register deleted-elsewhere listener:', e));
    let unlistenMembers: UnlistenFn | undefined;
    listen<{ channel_id: string }>('ember:channel-members', (event) => {
      const id = event.payload.channel_id;
      scheduleListRefresh();
      if (id === selectedId) void refreshMembers(id);
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenMembers = fn;
      })
      .catch((e) => console.error('Failed to register channel-members listener:', e));
    // The roster changing shape costs a full re-read; a member being heard from
    // does not, and happens far more often. Only the open room is applied —
    // rows for a room that is not on screen are re-read when it is opened, and
    // its count when somebody there signs off or comes back.
    let unlistenPresence: UnlistenFn | undefined;
    listen<ChannelPresenceDelta>('ember:channel-presence', (event) => {
      if (event.payload.standing_changed) scheduleListRefresh();
      if (event.payload.channel_id !== selectedId) return;
      if (event.payload.room_heard_at !== undefined) roomHeard = roomHeardOf([event.payload]);
      applyPresenceDelta(event.payload.members ?? []);
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenPresence = fn;
      })
      .catch((e) => console.error('Failed to register channel-presence listener:', e));
    let unlistenChat: UnlistenFn | undefined;
    listen<{
      channel_id: string;
      sender_pubkey?: string;
      timestamp?: number;
    }>('ember:channel-message', (event) => {
      if (event.payload.channel_id !== selectedId) return;
      noteMemberHeard(event.payload.sender_pubkey ?? '', event.payload.timestamp ?? 0);
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenChat = fn;
      })
      .catch((e) => console.error('Failed to register channel-message listener:', e));
    let unlistenModeration: UnlistenFn | undefined;
    listen<{ channel_id: string }>('ember:channel-moderation', (event) => {
      const id = event.payload.channel_id;
      scheduleListRefresh({ reseed: true });
      if (id === selectedId) void refreshMembers(id);
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenModeration = fn;
      })
      .catch((e) => console.error('Failed to register channel-moderation listener:', e));
    // Something in a room needs a newer Ember: its banner comes with the room.
    // Coalesced, because anyone who can post in a public room can send these
    // as fast as they can chat, and each one is a full re-read of the list.
    let unlistenNewer: UnlistenFn | undefined;
    let newerRefresh: ReturnType<typeof setTimeout> | undefined;
    listen<{ channel_id: string }>('ember:channel-newer', () => {
      if (newerRefresh !== undefined) return;
      newerRefresh = setTimeout(() => {
        newerRefresh = undefined;
        if (!cancelled) refreshChannels().catch(() => {});
      }, NEWER_REFRESH_MS);
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenNewer = fn;
      })
      .catch((e) => console.error('Failed to register channel-newer listener:', e));
    let unlistenHandoff: UnlistenFn | undefined;
    listen<{ channel_id: string; successor_id?: string; phase?: string }>('ember:channel-handoff', (event) => {
      if (event.payload?.phase === 'failed') toastError(m.error_channels_handoff_stuck());
      // Only the room that actually moved: wiping the map cleared the pending
      // banner for every other room too.
      const moved = event.payload?.channel_id;
      if (moved) {
        transferSent = Object.fromEntries(
          Object.entries(transferSent).filter(([key]) => key !== moved),
        );
      }
      scheduleListRefresh({ roster: true });
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenHandoff = fn;
      })
      .catch((e) => console.error('Failed to register channel-handoff listener:', e));
    let unlistenLibrary: UnlistenFn | undefined;
    listen<{ channel_id: string; member_pubkey: string; open: boolean }>(ROOM_LIBRARY_EVENT, (event) => {
      const p = event.payload;
      if (!p?.channel_id || !p.member_pubkey) return;
      const member = p.member_pubkey.toLowerCase();
      const others = (libraryMembers[p.channel_id] ?? []).filter((pk) => pk !== member);
      libraryMembers = { ...libraryMembers, [p.channel_id]: p.open ? [...others, member] : others };
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenLibrary = fn;
      })
      .catch((e) => console.error('Failed to register room-library listener:', e));
    let unlistenLibraryError: UnlistenFn | undefined;
    listen<{ error: string }>(ROOM_LIBRARY_ERROR_EVENT, (event) => {
      toastError(translateError(event.payload?.error, m.browse_download_failed()));
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenLibraryError = fn;
      })
      .catch((e) => console.error('Failed to register room-library-error listener:', e));
    // One index shard answered. Sixteen of these arrive per browse, in whatever
    // order the DHT returns them, so the list grows as the walk proceeds instead
    // of appearing all at once when the slowest shard gives up.
    let unlistenFound: UnlistenFn | undefined;
    listen<GatheredChannelBatch>('ember:channels-found', (event) => {
      // The walk that asked, not merely "a walk is running". Shards from the
      // previous browse can still land after this one has started, and merging
      // them showed rooms as freshly found that were a minute stale.
      if (!gatherInFlight || event.payload?.walk !== gatherWalk) return;
      const batch = event.payload.channels ?? [];
      if (batch.length === 0) return;
      const byId = new Map(discovered.map((item) => [item.channel_id, item]));
      // The first rooms of an empty list are the list, not arrivals.
      if (byId.size > 0) {
        markFreshListings(batch.filter((item) => !byId.has(item.channel_id)).map((item) => item.channel_id));
      }
      for (const item of batch) {
        byId.set(item.channel_id, withKnownMemberCount(item, byId.get(item.channel_id)));
      }
      discovered = [...byId.values()];
      void refreshRoomSizes();
    })
      .then((fn) => {
        if (cancelled) fn();
        else unlistenFound = fn;
      })
      .catch((e) => console.error('Failed to register channels-found listener:', e));
    // In-flight transfers live in the shell store so offers toast even when
    // this page is not mounted. Merge a snapshot here in case one started
    // between store init and this visit.
    void mergeChannelTransfers();
    document.addEventListener('pointerdown', onCardMenuPointerDown);
    document.addEventListener('focusout', onCardMenuFocusOut);
    document.addEventListener('keydown', onPageKeydown);
    // Local arithmetic against a clock, not a poll: nothing is fetched here.
    // Paused while hidden so minimized windows do no 1 Hz work; snapped back
    // to current wall time as soon as the window returns.
    const tickPresenceClock = () => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      presenceNow = Math.floor(Date.now() / 1000);
    };
    const presenceTimer = setInterval(tickPresenceClock, 1_000);
    document.addEventListener('visibilitychange', tickPresenceClock);
    return () => {
      cancelled = true;
      clearInterval(presenceTimer);
      document.removeEventListener('visibilitychange', tickPresenceClock);
      pageGone = true;
      clearInterval(sizesTimer);
      document.removeEventListener('visibilitychange', onSizesVisibilityChange);
      unlistenSizes?.();
      clearInterval(gatherTimer);
      document.removeEventListener('visibilitychange', onGatherVisibilityChange);
      unlistenMembers?.();
      unlistenPresence?.();
      unlistenDeletedElsewhere?.();
      unlistenChat?.();
      unlistenModeration?.();
      unlistenNewer?.();
      clearTimeout(newerRefresh);
      clearTimeout(listRefreshTimer);
      unlistenHandoff?.();
      unlistenLibrary?.();
      unlistenLibraryError?.();
      unlistenFound?.();
      document.removeEventListener('pointerdown', onCardMenuPointerDown);
      document.removeEventListener('focusout', onCardMenuFocusOut);
      document.removeEventListener('keydown', onPageKeydown);
      // Leaving the page is not leaving the room, but it does mean nobody is
      // reading this roster, so it goes back to the resting walk rate.
      void pushChannelFocus(null);
      stashActiveChannelOnLeave();
    };
  });

  /** Mirror the open room to the backend, which walks that room's presence at
   *  the rate somebody watching it would expect and drops the one it replaces
   *  back to resting.
   *
   *  An effect rather than a line in `selectChannel`, because the selection is
   *  also set and cleared by leaving a room, deleting one, following a deep
   *  link, and being restored on the way back to this page — each of which
   *  would otherwise have to remember, and one of them already had forgotten.
   *  Repeats of the room the backend already holds are ignored there.
   *
   *  Pushed through `pushChannelFocus` so two selections cannot be in flight
   *  at once — the backend ignoring a repeat of the room it already holds says
   *  nothing about the order two *different* rooms arrive in. */
  $effect(() => {
    void pushChannelFocus(selectedId);
  });

  /** Read the roster of whatever room is on screen without one. Opening a room
   *  fetches it, but a room can also come back on screen without being opened
   *  (restored on the way back to this page) and then waited on the room list
   *  loading first, which may be slow or fail; the pane said "just you" all the
   *  while. A failed read stays failed, with its Retry, rather than looping. */
  $effect(() => {
    const id = selected?.channel_id;
    if (!id) return;
    untrack(() => {
      if (membersFor !== id && !membersLoading && !membersError) void refreshMembers(id);
    });
  });

  $effect(() => {
    const joinParam = $page.url.searchParams.get('join');
    if (!joinParam) return;
    joinUri = joinParam;
    composeMode = 'join';
    deepLinkJoin = true;
    error = null;
    untrack(() => {
      // Closing the room would drop settings typed in it and not saved; the
      // form waits behind them instead.
      if (!roomSettingsDirty) {
        activeChannelId.set(null);
        members = [];
        membersFor = null;
        membersLoading = false;
        membersError = null;
      }
      const next = new URL($page.url);
      next.searchParams.delete('join');
      void goto(`${next.pathname}${next.search}${next.hash}`, {
        replaceState: true,
        keepFocus: true,
        noScroll: true,
      }).catch(() => {});
    });
  });

  async function loadChannels() {
    loading = true;
    error = null;
    // Consumed here rather than read: a retry after a failed load is a fresh
    // attempt, and by then opening the newest room is the helpful default again.
    const returning = returningToChannels;
    returningToChannels = false;
    try {
      await refreshChannels();
      if (pageGone) return;
      channelsLoaded = true;
      const current = selectedId;
      if (current && !$channelsStore.some((c) => c.channel_id === current && c.in_room)) {
        activeChannelId.set(null);
        members = [];
        membersFor = null;
        membersLoading = false;
        membersError = null;
      } else if (current) {
        // `activeChannelId` is a module-level store, but the roster and the
        // moderation drafts are component state and the layout keys this page
        // on the pathname — so navigating away and back keeps the selection
        // while resetting everything around it. Re-seed both: otherwise the
        // members pane sits on its loading text forever, and the owner's topic,
        // welcome and name come up blank, which saving from there would persist.
        const ch = $channelsStore.find((c) => c.channel_id === current);
        if (!editingModeration) {
          editTopic = ch?.topic ?? '';
          editWelcome = ch?.welcome ?? '';
        }
        renameDraft = ch?.name ?? '';
        if (members.length === 0) await refreshMembers(current, true);
      } else if (
        $channelsStore.some((c) => c.in_room && !c.deleted) &&
        !deepLinkJoin &&
        // Not on the way back in. Closing a room to browse the directory is a
        // choice, and re-opening one over the top of it discarded it.
        !returning
      ) {
        const newest = $channelsStore
          .filter((c) => c.in_room && !c.deleted)
          .slice()
          .sort((a, b) => b.last_active - a.last_active)[0];
        if (newest) await selectChannel(newest.channel_id);
      }
    } catch (e) {
      // Not as a pop-up: nobody asked for this, the page did on opening.
      if (!pageGone) error = translateError(e, m.error_operation_failed());
    } finally {
      loading = false;
    }
  }

  /** Apply only while `id` is still the open room *and* this is still the newest
   *  request for it, so a slow reply cannot replace the current roster. The room
   *  check alone was not enough: leaving a room and coming straight back makes
   *  the stale reply's id match again, and it would land on top of the fresh
   *  one. Same generation guard the history search uses. */
  async function refreshMembers(id: string, notify = false) {
    // Another room's roster must not outdate the one being read for this.
    const gen = id === selectedId ? ++membersGen : -1;
    if (id === selectedId && members.length === 0) {
      membersLoading = true;
      membersError = null;
    }
    try {
      const mems = await listChannelMembers(id);
      if (gen === membersGen && id === selectedId) {
        // Only against a roster already on screen for this room.
        if (membersFor === id && members.length > 0) {
          const known = new Set(members.map((mem) => mem.member_pubkey));
          markArrivedMembers(
            mems
              .filter((mem) => !mem.is_self && !mem.banned && !known.has(mem.member_pubkey))
              .map((mem) => mem.member_pubkey),
          );
          if (mems.length !== members.length) memberCountBump++;
        }
        settleMembersFor(id);
        roomHeard = roomHeardOf(mems);
        members = mems;
        membersFor = id;
        membersLoading = false;
        membersError = null;
      }
      // Written even when empty: gating on a non-empty roster meant a room
      // that had emptied kept whatever count it last reported. Not generation
      // gated — it names the room it counted, so a late reply is still true.
      setChannelMemberCount(
        id,
        presentCount(mems, roomHeardOf(mems), presenceConfig, Math.floor(Date.now() / 1000)),
      );
    } catch (e) {
      if (gen === membersGen && id === selectedId) {
        membersLoading = false;
        membersError = translateError(e, m.error_operation_failed());
        if (notify && !pageGone) toastError(membersError);
      }
    }
  }

  /** Confirmed size for the directory chip: who is present now in a joined
   *  room, the directory's figure for the rest. `null` means the probe did not
   *  answer, which must not look like an empty room. */
  function directoryMemberCount(ch: ChannelInfo): number | null {
    if (ch.in_room && ch.channel_id === selectedId && members.length > 0) {
      return presentCount(members, roomHeard, presenceConfig, presenceNow);
    }
    if (!ch.in_room) {
      const gathered = discoveredById.get(ch.channel_id);
      if (gathered) return gathered.member_count;
    }
    // Joined rooms include this device, so a 0 from the table is "not
    // loaded yet" rather than an empty room — hide it instead of flashing 0.
    return ch.member_count > 0 ? ch.member_count : null;
  }

  /** Only a browse that reached the network reports a size, so `null` means the
   *  question went unanswered and the last real answer should stand rather than
   *  blink out of the card. A number — including 0 — replaces it, which is how
   *  a room that has emptied stops claiming members it no longer has. */
  function withKnownMemberCount(
    next: GatheredChannelInfo,
    prev: GatheredChannelInfo | undefined,
  ): GatheredChannelInfo {
    if (!prev) return next;
    // The friends among them are read with the size, so they stand or go
    // together; when the listing was first seen does not change.
    const sized =
      next.member_count !== null || prev.member_count === null
        ? next
        : { ...next, member_count: prev.member_count, friends_present: prev.friends_present ?? null };
    return sized.listed_since == null && prev.listed_since != null
      ? { ...sized, listed_since: prev.listed_since }
      : sized;
  }

  async function selectChannel(id: string) {
    // The room on screen is known to the whole app, which keeps its badge and
    // pop-ups quiet. Nothing is on screen once the page is gone.
    if (pageGone) return;
    const ch = $channelsStore.find((c) => c.channel_id === id);
    if (!ch?.in_room) {
      // A joined row the directory cache drew while the room list itself has
      // never loaded: there is nothing here to open it from, and the click
      // used to do nothing at all. Try the list again, and open the room if
      // it arrives.
      if (!ch && !channelsLoaded && !loading) {
        await loadChannels();
        if ($channelsStore.some((c) => c.channel_id === id && c.in_room)) await selectChannel(id);
      }
      return;
    }
    if (id === selectedId && membersFor === id) {
      // Already open: back to the conversation from a search or the room's
      // details, and a fresh roster behind the one on screen. Emptied first,
      // the names and the member list blinked out and in again.
      roomInfoOpen = false;
      resetSearch();
      clearChannelUnread(id);
      void refreshMembers(id);
      return;
    }
    activeChannelId.set(id);
    members = [];
    membersFor = null;
    membersLoading = true;
    membersError = null;
    editTopic = ch.topic ?? '';
    editWelcome = ch.welcome ?? '';
    editingModeration = false;
    renameDraft = ch.name;
    roomInfoOpen = false;
    resetSearch();
    // Ahead of the fetch: a roster that fails to load must not leave an unread
    // badge on the room the user is now reading.
    clearChannelUnread(id);
    void refreshMembers(id, true);
  }

  function resetSearch() {
    searchGen++;
    searchOpen = false;
    searchQuery = '';
    searchHits = [];
    searchedNeedle = '';
    searchRan = false;
    searching = false;
    searchError = null;
    transcriptFocus = null;
  }

  /** Emptying the box puts the room back as it was, rather than leaving the
   *  last query's hits under a field that no longer asks for them. */
  function clearSearchResults() {
    searchGen++;
    searchHits = [];
    searchedNeedle = '';
    searchRan = false;
    searching = false;
    searchError = null;
  }

  function closeSearchOnEscape(e: KeyboardEvent) {
    if (e.key !== 'Escape') return;
    e.preventDefault();
    e.stopPropagation();
    resetSearch();
  }

  function focusHit(messageId: number) {
    transcriptFocus = { id: messageId };
  }

  /** How long a banner, the search bar or its results take to slide open;
   *  none for reduced motion. In only: the room view is not rebuilt per room,
   *  so an outro would show the last room's banner over the next one. */
  let revealMs = $derived(prefersReducedMotion.current ? 0 : 180);

  /** The query the hits on screen answer, lowercased the way the backend
   *  matched it. Not `searchQuery`, which the user may already be retyping. */
  let searchedNeedle = $state('');
  /** How much of the line before a match stays visible; the row is one line
   *  cut at the end, so a match deep in a long message would be cut off. */
  const HIT_LEAD_CHARS = 40;

  /** A hit's line split around its match, or null to show it plain when the
   *  match can't be located (case folding that changes the length, say). */
  function hitParts(text: string): { before: string; match: string; after: string } | null {
    const needle = searchedNeedle;
    if (!needle) return null;
    const lower = text.toLowerCase();
    if (lower.length !== text.length) return null;
    const at = lower.indexOf(needle);
    if (at < 0) return null;
    let start = at > HIT_LEAD_CHARS ? at - HIT_LEAD_CHARS : 0;
    if (start > 0 && /[\uDC00-\uDFFF]/.test(text[start])) start++;
    return {
      before: (start > 0 ? '…' : '') + text.slice(start, at),
      match: text.slice(at, at + needle.length),
      after: text.slice(at + needle.length),
    };
  }

  async function runSearch() {
    const id = selectedId;
    const query = searchQuery.trim();
    if (!id || !query) {
      searchHits = [];
      searchRan = false;
      return;
    }
    const gen = ++searchGen;
    searching = true;
    searchError = null;
    try {
      const hits = await searchChannelMessages(id, query);
      // Apply only if this is still the newest query for the still-open room:
      // a slower earlier search must not overwrite a later one's hits.
      if (gen === searchGen && id === selectedId) {
        searchHits = hits;
        searchedNeedle = query.toLowerCase();
        searchRan = true;
      }
    } catch (e) {
      if (gen === searchGen && id === selectedId) {
        // Drop the previous query's hits with it. Leaving them under the new
        // term, with only a toast to say otherwise, reads as results.
        searchHits = [];
        searchRan = true;
        searchError = translateError(e, m.error_operation_failed());
      }
    } finally {
      if (gen === searchGen) searching = false;
    }
  }

  function clearSelection() {
    activeChannelId.set(null);
    members = [];
    membersFor = null;
    membersLoading = false;
    membersError = null;
    roomInfoOpen = false;
  }

  async function handleCreate() {
    if (creating || !createName.trim() || createNameTooLong) return;
    if (needsUsername) {
      composeMode = 'create';
      return;
    }
    error = null;
    creating = true;
    const openedFrom = selectedId;
    try {
      const invite = await createChannel(createName.trim(), createPrivate, createLanguage);
      createName = '';
      createPrivate = false;
      createLanguage = null;
      composeMode = null;
      deepLinkJoin = false;
      // The clipboard write needs nothing from the list refresh, so overlap
      // them. `refreshChannels` rather than `loadChannels`: we select the new
      // room explicitly below, so the latter's roster fetch for whatever was
      // previously open would be thrown away.
      // The room exists from here on. A refresh that fails must not read as a
      // failed create, which sent people to make it a second time.
      const [copied] = await Promise.all([
        copyToClipboard(invite.uri),
        refreshChannels().catch((e) => console.warn('refreshChannels after create failed:', e)),
      ]);
      await openJoinedRoom({ channel_id: invite.channel_id, name: invite.name, in_room: true }, openedFrom);
      if (copied) {
        toastSuccess(m.channels_invite_copied());
      } else {
        toastError(m.kad_clipboard_unavailable());
      }
    } catch (e) {
      showError(e);
    } finally {
      creating = false;
    }
  }

  /** Open a room just joined or created, or say it was joined: see
   *  `afterJoin`. */
  async function openJoinedRoom(
    joined: Pick<ChannelInfo, 'channel_id' | 'name' | 'in_room'>,
    openedFrom: string | null,
  ) {
    const then = afterJoin({
      pageGone,
      selectedId,
      openedFrom,
      settingsDirty: roomSettingsDirty,
      inRoom: joined.in_room,
      joinedId: joined.channel_id,
    });
    if (then === 'open') {
      await selectChannel(joined.channel_id);
    } else if (then === 'toast') {
      toastSuccess(m.channels_joined_title({ room: joined.name }));
    }
  }

  /** `discoveredId` marks a join started from the Discover list. Those must not
   *  touch the invite box or close a form the user is still filling in, and
   *  each row gets its own in-flight slot so several can run at once. */
  async function handleJoin(uri = joinUri, discoveredId?: string) {
    if (needsUsername) {
      composeMode = composeMode ?? 'join';
      return;
    }
    if (discoveredId) {
      if (joiningIds.includes(discoveredId)) return;
      joiningIds = [...joiningIds, discoveredId];
    } else {
      if (joiningForm) return;
      joiningForm = true;
    }
    error = null;
    const openedFrom = selectedId;
    try {
      const joined = await joinChannel(uri.trim());
      unhideChannel(joined.channel_id);
      if (!discoveredId) {
        joinUri = '';
        composeMode = null;
        deepLinkJoin = false;
      }
      discovered = discovered.map((item) =>
        item.channel_id === joined.channel_id ? { ...item, joined: joined.in_room } : item,
      );
      upsertChannel(joined);
      if (joined.in_room) void markJustJoined(joined);
      void refreshChannels().catch(() => {});
      await openJoinedRoom(joined, openedFrom);
    } catch (e) {
      showError(e);
    } finally {
      if (discoveredId) {
        joiningIds = joiningIds.filter((channelId) => channelId !== discoveredId);
      } else {
        joiningForm = false;
      }
    }
  }

  async function handleLeave() {
    const id = leaveTarget?.id;
    // Left or deleted while the question was up: there is nothing to leave.
    if (!id || !stillInRoom($channelsStore, id)) return;
    const wasOpen = selectedId === id;
    // Those who stay, so its size does not go with us until the next lookup.
    const row = $channelsStore.find((ch) => ch.channel_id === id);
    const others = ((row && directoryMemberCount(row)) ?? 0) - 1;
    if (wasOpen) {
      activeChannelId.set(null);
      members = [];
      membersFor = null;
      membersLoading = false;
      membersError = null;
      resetSearch();
    }
    setChannelInRoom(id, false);
    transferSent = Object.fromEntries(
      Object.entries(transferSent).filter(([key]) => key !== id),
    );
    discovered = discovered.map((item) =>
      item.channel_id === id
        ? { ...item, joined: false, member_count: others > 0 ? others : item.member_count }
        : item,
    );
    try {
      await leaveChannel(id);
      clearDraft(`ch:${id}`);
      setPendingReply(id, null);
      forgetChannelFavourite(id);
      void refreshChannels().catch(() => {});
      void refreshRoomSizes();
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
      // The optimistic walk-out has to come back too, not just the row.
      // Refreshing alone restored membership in the list while leaving the
      // user out on the directory, still a member and with no way to tell.
      await refreshChannels().catch((err) => console.warn('refreshChannels after failed leave failed:', err));
      discovered = discovered.map((item) =>
        item.channel_id === id ? { ...item, joined: true } : item,
      );
      // Not over a room opened since.
      if (wasOpen && selectedId === null) await selectChannel(id);
    }
  }

  async function handleCopyInvite() {
    if (!selectedId || copyingInvite) return;
    copyingInvite = true;
    try {
      const invite = await getChannelInvite(selectedId);
      if (await copyToClipboard(invite.uri)) {
        toastSuccess(m.channels_invite_copied());
      } else {
        toastError(m.kad_clipboard_unavailable());
      }
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      copyingInvite = false;
    }
  }

  function rankOnCurrentSizes() {
    directoryCounts = new Map(discovered.map((item) => [item.channel_id, item.member_count]));
  }

  /** Ask for the sizes of the rooms Discover lists. Each arrives on its own
   *  event. Asked again at once when more rooms turned up meanwhile. */
  async function refreshRoomSizes() {
    if (sizingRounds >= MAX_SIZING_ROUNDS) {
      sizeRoomsAgain = true;
      return;
    }
    sizingRounds++;
    try {
      do {
        sizeRoomsAgain = false;
        const rooms = discovered.filter((item) => !item.joined && !item.private);
        if (rooms.length > 0) await refreshChannelSizes(rooms);
      } while (sizeRoomsAgain && !pageGone);
    } catch {
      // Not connected yet, or the network is busy: the next round asks again.
    } finally {
      sizingRounds--;
    }
  }

  function applyRoomSize(size: ChannelSizeUpdate) {
    const { channel_id, member_count, friends_present } = size;
    const known = discoveredById.get(channel_id);
    if (!known || (known.member_count === member_count && known.friends_present === friends_present)) return;
    if (directoryCounts.get(channel_id) == null) {
      directoryCounts = new Map(directoryCounts).set(channel_id, member_count);
    }
    discovered = discovered.map((item) =>
      item.channel_id === channel_id ? { ...item, member_count, friends_present } : item,
    );
  }

  async function refreshDirectory(notifyEmpty: boolean) {
    // A browse walks sixteen index shards and then sizes what it found, which
    // on a slow network can outlast the interval that started it. Without this
    // those runs stack up and each one re-issues the whole set of lookups.
    // The Find button is a separate flag: a background walk must not lock it,
    // and a click during one should still report emptiness when that walk ends.
    if (gatherInFlight) {
      if (notifyEmpty) {
        pendingNotifyEmpty = true;
        discovering = true;
      }
      return;
    }
    gatherInFlight = true;
    gatherWalk = newGatherWalk();
    if (notifyEmpty || pendingNotifyEmpty) discovering = true;
    let found: GatheredChannelInfo[] | null = null;
    let newCount = 0;
    let err: unknown = null;
    try {
      if (discovered.length === 0) {
        try {
          discovered = await cachedChannels();
          rankOnCurrentSizes();
        } catch {
          // A cold cache is the normal first run, not a failure to report.
        }
      }
      void refreshRoomSizes();
      const result = await gatherChannels(gatherWalk);
      const prior = new Map(discovered.map((item) => [item.channel_id, item]));
      newCount = result.filter((item) => !item.joined && !prior.has(item.channel_id)).length;
      discovered = result.map((item) =>
        withKnownMemberCount(item, prior.get(item.channel_id)),
      );
      rankOnCurrentSizes();
      // The rooms this walk turned up have no size yet.
      void refreshRoomSizes();
      await refreshChannels();
      found = result;
    } catch (e) {
      err = e;
    } finally {
      // Drop the lock before sampling pendingNotifyEmpty so a Find that
      // arrived as we finished starts a real walk instead of setting a flag
      // this invocation then forgets. Clearing `discovering` only if no
      // walk started under us avoids wiping that Find's Searching label.
      gatherInFlight = false;
      directorySearched = true;
      const shouldNotify = notifyEmpty || pendingNotifyEmpty;
      pendingNotifyEmpty = false;
      if (shouldNotify) {
        if (err) toastError(translateError(err, m.error_operation_failed()));
        else if (found && found.length === 0) toast(m.channels_none_found());
        // A click that changed nothing on screen still says it looked.
        else if (found && newCount === 0) toast(m.channels_discover_up_to_date());
        else if (found) {
          toast(
            plural(newCount, {
              one: () => m.channels_discover_new_one({ count: newCount }),
              oneShowsCount: true,
              other: () => m.channels_discover_new_other({ count: newCount }),
            }),
          );
        }
      }
      if (!gatherInFlight) {
        discovering = false;
      }
    }
  }

  async function handleDiscover() {
    await refreshDirectory(true);
  }

  /** A Discover row opened to look at before joining. Read from the list, so
   *  it closes by itself once the room is joined or drops out of it. */
  let previewId = $state<string | null>(null);
  let previewRoom = $derived(
    previewId
      ? directoryList.find((c) => c.channel_id === previewId && !c.in_room && !c.deleted_by_owner) ?? null
      : null,
  );
  let previewOverlayEl = $state<HTMLDivElement>();
  let previewEl = $state<HTMLDivElement>();
  let previewBackdropPress = false;

  $effect(() => {
    if (!previewRoom || !previewOverlayEl) return;
    return inertBackground(previewOverlayEl);
  });

  $effect(() => {
    if (!previewId) return;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    void tick().then(() => {
      (previewEl?.querySelector<HTMLElement>('.room-preview-join:not(:disabled)') ?? previewEl)?.focus();
    });
    return () => {
      if (opener?.isConnected) opener.focus();
    };
  });

  $effect(() => {
    if (previewId && !previewRoom) previewId = null;
  });

  function onPreviewKey(e: KeyboardEvent) {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      previewId = null;
      return;
    }
    trapTabKey(e, previewEl);
  }

  function joinFromPreview(ch: ChannelInfo) {
    previewId = null;
    void joinCard(ch);
  }

  async function joinCard(ch: ChannelInfo) {
    if (needsUsername) {
      toast(m.channels_username_required());
      return;
    }
    if (joiningIds.includes(ch.channel_id)) return;
    joiningIds = [...joiningIds, ch.channel_id];
    error = null;
    const openedFrom = selectedId;
    try {
      const local = $channelsStore.find(
        (row) => row.channel_id === ch.channel_id && !row.deleted,
      );
      const joined = local
        ? await enterChannel(ch.channel_id)
        : await joinChannel(
            `ember-channel:${ch.channel_id}?pk=${ch.pubkey}&name=${encodeURIComponent(ch.name)}`,
          );
      unhideChannel(joined.channel_id);
      discovered = discovered.map((item) =>
        item.channel_id === joined.channel_id ? { ...item, joined: joined.in_room } : item,
      );
      upsertChannel(joined);
      if (joined.in_room) void markJustJoined(joined);
      void refreshChannels().catch(() => {});
      await openJoinedRoom(joined, openedFrom);
    } catch (e) {
      showError(e);
    } finally {
      joiningIds = joiningIds.filter((id) => id !== ch.channel_id);
    }
  }

  function requestLeave(channelId: string) {
    leaveTarget = { id: channelId, name: roomNameOf(channelId) };
    leaveOpen = true;
  }

  function requestForget(channelId: string) {
    forgetTarget = {
      id: channelId,
      name: roomNameOf(channelId),
      stored: storedChannelIds.has(channelId),
    };
    forgetOpen = true;
  }

  /** The room a confirmation was about is no longer one this device is in:
   *  say so instead of acting on whatever is open now. */
  function roomGone(id: string): boolean {
    if (stillInRoom($channelsStore, id)) return false;
    toastError(m.error_channels_not_found());
    return true;
  }

  async function handleForget() {
    const target = forgetTarget;
    if (!target || forgettingIds.includes(target.id)) return;
    const id = target.id;
    // Joined while the question was up: it was about a room that was not.
    if (stillInRoom($channelsStore, id)) return;
    forgettingIds = [...forgettingIds, id];
    // Hide first: a public room is still listed after we drop our copy of it,
    // so this is the half that actually takes it off the list; the delete
    // below is what clears the saved messages. The hide must stick after a
    // successful delete even if the following refresh throws — otherwise
    // Discover would resurrect the room.
    hideChannel(id);
    let deleted = false;
    try {
      // Only what the question said: hiding a listing deletes nothing.
      if (target.stored && storedChannelIds.has(id)) await forgetChannel(id);
      deleted = true;
      // Only once it is really gone: a forget that failed brings the room
      // back, and it has to come back muted and ignoring whom it did.
      forgetChannelNotifyLevel(id);
      forgetChannelFavourite(id);
      forgetChannelIgnores(id);
      clearDraft(`ch:${id}`);
      setPendingReply(id, null);
      // The room is gone either way; a list that failed to reload is not a
      // failed forget, and saying so invited a second attempt.
      await refreshChannels().catch((e) => console.warn('refreshChannels after forget failed:', e));
    } catch (e) {
      if (!deleted) unhideChannel(id);
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      forgettingIds = forgettingIds.filter((each) => each !== id);
    }
  }

  async function handleDeleteOwned() {
    const id = deleteTarget?.id;
    if (!id || deletingOwned || roomGone(id)) return;
    deletingOwned = true;
    try {
      await deleteOwnedChannel(id);
      forgetChannelNotifyLevel(id);
      forgetChannelFavourite(id);
      forgetChannelIgnores(id);
      discovered = discovered.filter((item) => item.channel_id !== id);
      // Another room may have been opened since; it stays as it is.
      if ($activeChannelId === id) {
        clearSelection();
        resetSearch();
      }
      // After the conversation unmounts — its cleanup stashes the composer,
      // and a draft for a room we just deleted should not come back. Effects
      // flush in a microtask, so clearing in this tick ran before that cleanup.
      await tick();
      clearDraft(`ch:${id}`);
      setPendingReply(id, null);
      await refreshChannels().catch((e) => console.warn('refreshChannels after delete failed:', e));
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      deletingOwned = false;
      void loadDeletedElsewhere();
    }
  }

  async function handleClaimUsername() {
    if (claimingUsername) return;
    claimingUsername = true;
    error = null;
    try {
      await claimChannelUsername(usernameDraft.trim());
      usernameDraft = '';
      await loadAppSettings();
      if (selectedId) void refreshMembers(selectedId);
    } catch (e) {
      showError(e);
    } finally {
      claimingUsername = false;
    }
  }

  async function handleSaveModeration() {
    const id = selectedId;
    if (!id || moderationBusy) return;
    savingModeration = true;
    try {
      const updated = await updateChannelModeration(id, editTopic, editWelcome);
      replaceChannel(updated);
      // The form is the selected room's; if that has changed, the room now on
      // screen still has its own edit open. Re-seeded from what was stored,
      // which the backend may have trimmed.
      if (selectedId === id) {
        editingModeration = false;
        editTopic = updated.topic;
        editWelcome = updated.welcome;
      }
      toastSuccess(m.channels_moderation_saved());
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      savingModeration = false;
    }
  }

  async function handleRename() {
    const id = selectedId;
    const name = renameDraft.trim();
    if (!id || renaming || !name || name === selected?.name || renameTooLong) return;
    renaming = true;
    try {
      const updated = await renameChannel(id, name);
      replaceChannel(updated);
      if (selectedId === id) renameDraft = updated.name;
      toastSuccess(m.channels_rename_saved());
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      renaming = false;
    }
  }

  /** `member` in the open room, for a question about them there. */
  function memberTarget(member: ChannelMemberInfo): MemberTarget | null {
    const room = roomTarget(selected);
    return room ? { ...room, pubkey: member.member_pubkey, label: roomMemberLabel(member) } : null;
  }

  function requestBan(member: ChannelMemberInfo) {
    const target = memberTarget(member);
    if (!target) return;
    banTarget = { ...target, rotates: !!selected?.is_owner && selected.visibility === 'private' };
    banOpen = true;
  }

  // The target stays set while the dialog animates closed, so its title does
  // not lose the name; the next request replaces it.
  function confirmBan() {
    if (banTarget) void handleBan(banTarget.id, banTarget.pubkey, banTarget.rotates);
  }

  async function handleBan(id: string, memberPubkey: string, rotates: boolean) {
    if (moderationBusy || roomGone(id)) return;
    moderatingMember = memberPubkey;
    try {
      const ownerAway = await banChannelMember(id, memberPubkey);
      if (ownerAway) toastWarning(m.channels_ban_owner_away());
      await refreshMembers(id, true);
      // Worth saying out loud: the removal also killed every invite link the
      // owner has ever handed out for this room.
      if (rotates) toastSuccess(m.channels_rotated_notice());
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      moderatingMember = null;
    }
  }

  async function handleUnban(id: string, memberPubkey: string) {
    if (moderationBusy || roomGone(id)) return;
    moderatingMember = memberPubkey;
    try {
      await unbanChannelMember(id, memberPubkey);
      await refreshMembers(id, true);
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      moderatingMember = null;
    }
  }

  async function handleAddModerator(id: string, memberPubkey: string) {
    if (moderationBusy || roomGone(id)) return;
    moderatingMember = memberPubkey;
    try {
      await addChannelModerator(id, memberPubkey);
      await refreshMembers(id, true);
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      moderatingMember = null;
    }
  }

  function requestRemoveModerator(member: ChannelMemberInfo) {
    demoteTarget = memberTarget(member);
    demoteOpen = demoteTarget !== null;
  }

  function confirmRemoveModerator() {
    if (demoteTarget) void handleRemoveModerator(demoteTarget.id, demoteTarget.pubkey);
  }

  async function handleRemoveModerator(id: string, memberPubkey: string) {
    if (moderationBusy || roomGone(id)) return;
    moderatingMember = memberPubkey;
    try {
      await removeChannelModerator(id, memberPubkey);
      await refreshMembers(id, true);
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      moderatingMember = null;
    }
  }

  let rotateOpen = $state(false);
  let rotatingKey = $state(false);
  let savingInvitePolicy = $state(false);
  let inviteOwnerOnly = $state(false);
  let savingSlowMode = $state(false);
  let savingAnnounce = $state(false);
  let announceOnly = $state(false);

  $effect(() => {
    if (savingInvitePolicy) return;
    inviteOwnerOnly = selected?.invites_owner_only ?? false;
  });

  $effect(() => {
    if (savingAnnounce) return;
    announceOnly = selected?.announce_only ?? false;
  });

  async function handleAnnounceOnly(on: boolean) {
    const id = selectedId;
    if (!id || savingAnnounce) return;
    savingAnnounce = true;
    try {
      replaceChannel(await setChannelAnnounceOnly(id, on));
    } catch (e) {
      announceOnly = !on;
      toastError(translateError(e, m.error_operation_failed()));
      await refreshChannels().catch(() => {});
    } finally {
      savingAnnounce = false;
    }
  }

  let savingLanguage = $state(false);
  let roomLanguage = $state<ChannelLanguage | null>(null);

  $effect(() => {
    if (savingLanguage) return;
    const code = selected?.language;
    roomLanguage = isChannelLanguage(code) ? code : null;
  });

  async function handleLanguage(language: ChannelLanguage | null) {
    const id = selectedId;
    if (!id || savingLanguage) return;
    savingLanguage = true;
    try {
      replaceChannel(await setChannelLanguage(id, language));
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
      await refreshChannels().catch(() => {});
    } finally {
      savingLanguage = false;
    }
  }

  function slowModeLabel(secs: number): string {
    if (secs <= 0) return m.channels_slow_mode_off();
    if (secs % 60 === 0) return m.channels_slow_mode_minutes({ count: secs / 60 });
    return m.channels_slow_mode_seconds({ count: secs });
  }

  /** Whether it was saved. A refused choice has to be put back on the select
   *  by its caller: the value it is drawn from never changed, so Svelte has
   *  nothing to write and the refused option stayed showing. */
  async function handleSlowMode(secs: number): Promise<boolean> {
    const id = selectedId;
    if (!id || savingSlowMode) return false;
    savingSlowMode = true;
    try {
      replaceChannel(await setChannelSlowMode(id, secs));
      return true;
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
      await refreshChannels().catch(() => {});
      return false;
    } finally {
      savingSlowMode = false;
    }
  }

  /** Put a select back on the value it is drawn from after a refused change. */
  function restoreSelect(el: HTMLSelectElement, value: string) {
    el.value = value;
  }

  async function handleInvitePolicy(ownerOnly: boolean) {
    const id = selectedId;
    if (!id || savingInvitePolicy) return;
    savingInvitePolicy = true;
    try {
      replaceChannel(await setChannelInvitePolicy(id, ownerOnly));
    } catch (e) {
      inviteOwnerOnly = !ownerOnly;
      toastError(translateError(e, m.error_operation_failed()));
      await refreshChannels().catch(() => {});
    } finally {
      savingInvitePolicy = false;
    }
  }

  function requestDelete() {
    deleteTarget = roomTarget(selected);
    deleteOpen = deleteTarget !== null;
  }

  function requestRotate() {
    rotateTarget = roomTarget(selected);
    rotateOpen = rotateTarget !== null;
  }

  function requestClaim() {
    claimTarget = roomTarget(selected);
    claimOpen = claimTarget !== null;
  }

  async function handleRotateKey() {
    const id = rotateTarget?.id;
    if (!id || rotatingKey || roomGone(id)) return;
    rotatingKey = true;
    try {
      replaceChannel(await rotateChannelRoomKey(id));
      toastSuccess(m.channels_rotated_notice());
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      rotatingKey = false;
    }
  }

  function requestTransfer(member: ChannelMemberInfo) {
    transferTarget = memberTarget(member);
    transferOpen = transferTarget !== null;
  }

  async function handleTransfer() {
    const target = transferTarget;
    if (!target || transferring || roomGone(target.id)) return;
    transferring = true;
    try {
      await transferChannelOwnership(target.id, target.pubkey);
      transferSent = { ...transferSent, [target.id]: target.pubkey };
      toastSuccess(m.channels_transfer_started());
      await refreshChannels().catch((e) => console.warn('refreshChannels after transfer failed:', e));
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      transferring = false;
    }
  }

  /** Whether it was saved; see `handleSlowMode`. */
  async function handleNominee(memberPubkey: string, days = DEFAULT_CLAIM_DAYS): Promise<boolean> {
    const id = selectedId;
    // Takes the gate it was already setting. Writing `savingModeration` without
    // checking it meant two of these could overlap, and whichever finished first
    // cleared the flag the other was still relying on — re-enabling every
    // moderation control while a write was in flight.
    if (!id || moderationBusy) return false;
    savingModeration = true;
    try {
      await setChannelSuccessorNominee(id, memberPubkey || null, memberPubkey ? days : null);
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
      return false;
    } finally {
      savingModeration = false;
    }
    toastSuccess(m.channels_succession_saved());
    await refreshChannels().catch((e) => console.warn('refreshChannels after nominee failed:', e));
    return true;
  }

  async function handleClaim() {
    const id = claimTarget?.id;
    if (!id || claiming || roomGone(id)) return;
    claiming = true;
    try {
      const successor = await claimChannelOwnership(id);
      toastSuccess(m.channels_claimed());
      await refreshChannels().catch((e) => console.warn('refreshChannels after claim failed:', e));
      // Not over a room opened while it ran.
      if (selectedId === id) await selectChannel(successor.channel_id);
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      claiming = false;
    }
  }

  let openingSuccessor = $state(false);

  async function openSuccessor() {
    const id = selected?.successor_id;
    if (!id || openingSuccessor) return;
    openingSuccessor = true;
    try {
      await refreshChannels().catch(() => {});
      const successor = $channelsStore.find((c) => c.channel_id === id);
      if (!successor || successor.deleted) toastError(m.error_channels_not_found());
      else if (successor.in_room) await selectChannel(id);
      // Left since the move: go back in, which opens it too.
      else await joinCard(successor);
    } finally {
      openingSuccessor = false;
    }
  }

  function shortId(id: string): string {
    return shortPubkey(id);
  }

  function roomMemberLabel(mem: { nickname: string; member_pubkey: string; is_self: boolean }): string {
    if (mem.is_self) return m.channels_you();
    return disambiguatedMemberName(mem.nickname, mem.member_pubkey, nameCounts);
  }

  /** Anyone other than yourself has a menu now: ignoring is available to every
   *  member, where the moderation items below are not. */
  function memberHasMenu(mem: ChannelMemberInfo): boolean {
    return !!selected && !mem.is_self;
  }

  function isChannelOwner(mem: ChannelMemberInfo): boolean {
    if (!selected) return false;
    if (mem.is_self && selected.is_owner) return true;
    const owner = selected.owner_pubkey;
    return !!owner && mem.member_pubkey.toLowerCase() === owner.toLowerCase();
  }

  /** Right-click opens the same menu the button does, rather than a second one
   *  that would have to be kept in step with it. Shared by member and room rows. */
  function openCardMenu(e: MouseEvent) {
    openMenuIn(e, e.currentTarget as HTMLElement);
  }

  /** A member's name opens their menu, as a right-click on the row does. Not
   *  while the name is being selected to copy it. */
  function openMemberMenuFromName(e: MouseEvent) {
    if (window.getSelection()?.toString()) return;
    const row = (e.currentTarget as HTMLElement).closest('li');
    if (row) openMenuIn(e, row);
  }

  function openMenuIn(e: MouseEvent, row: HTMLElement) {
    const menu = row.querySelector('details.card-more') as HTMLDetailsElement | null;
    if (!menu) return;
    e.preventDefault();
    closeCardMenus(menu);
    menu.open = true;
    // Nothing was focused to open it, so without this the arrow keys and
    // Escape would be talking to whatever had focus before.
    menu.querySelector<HTMLElement>('[role^="menuitem"]:not(:disabled)')?.focus();
  }

  /**
   * Friend ID → how we already know that person, rebuilt only when the friend
   * list or the request queue changes.
   *
   * Indexed rather than scanned because the roster reads this per member while
   * it re-renders on every presence tick, and a linear pass over friends plus
   * requests for each of them turns a large room into real work once a second.
   */
  let friendRelationByHash = $derived.by(() => {
    const byHash = new Map<string, 'mutual' | 'listed' | 'incoming'>();
    for (const row of $friendsList) {
      byHash.set(row.user_hash.toLowerCase(), row.mutual ? 'mutual' : 'listed');
    }
    for (const req of $friendRequests) {
      // Someone already on the list is described by that, not by a request
      // still sitting in the queue.
      const hash = req.sender_hash.toLowerCase();
      if (!byHash.has(hash)) byHash.set(hash, 'incoming');
    }
    return byHash;
  });

  function memberFriendRelation(mem: ChannelMemberInfo): 'none' | 'mutual' | 'listed' | 'incoming' {
    const hash = (mem.ember_hash || '').toLowerCase();
    if (!hash) return 'none';
    return friendRelationByHash.get(hash) ?? 'none';
  }

  async function handleAddFriend(mem: ChannelMemberInfo) {
    const pk = mem.member_pubkey;
    if (addingFriend.includes(pk)) return;
    const relation = memberFriendRelation(mem);
    const name = roomMemberLabel(mem);
    if (relation === 'mutual') {
      toastSuccess(m.channels_friend_already({ name }));
      return;
    }
    if (relation === 'listed') {
      toastSuccess(m.channels_friend_already_listed({ name }));
      return;
    }
    if (relation === 'incoming') {
      toast(m.channels_friend_they_asked({ name }));
      return;
    }
    addingFriend = [...addingFriend, pk];
    try {
      const code = await channelMemberFriendCode(pk);
      await addFriend(code, mem.nickname || undefined, true);
      await refreshFriendsList();
      toastSuccess(m.channels_friend_added({ name }));
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      addingFriend = addingFriend.filter((k) => k !== pk);
    }
  }

  async function handleSendFile(mem: ChannelMemberInfo) {
    const id = selectedId;
    const pk = mem.member_pubkey;
    if (!id || sendingTo.includes(pk)) return;
    // Claimed before the picker opens, not after. Hashing a large file takes a
    // moment, and the menu item is only disabled once this is set — so a
    // second click while the dialog was up used to start a second offer.
    sendingTo = [...sendingTo, pk];
    try {
      // The picker lives in the backend: it is what authorizes reading the
      // file, so the path must never originate here. `null` means dismissed.
      const xferId = await pickAndOfferChannelTransfer(id, pk);
      if (xferId === null) return;
      toastSuccess(m.channels_xfer_offer_sent({ name: roomMemberLabel(mem) }));
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      sendingTo = sendingTo.filter((k) => k !== pk);
    }
  }

  /** Transfers with an answer in flight. Without this a second click sends a
   *  second reply, and the backend answers the first one and rejects the
   *  second with "no longer waiting" — an error for doing nothing wrong. */
  let respondingTo = $state<string[]>([]);

  async function handleRespondTransfer(xferId: string, accept: boolean) {
    if (respondingTo.includes(xferId)) return;
    respondingTo = [...respondingTo, xferId];
    try {
      await respondChannelTransfer(xferId, accept);
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      respondingTo = respondingTo.filter((id) => id !== xferId);
    }
  }

  async function handleCancelTransfer(xferId: string) {
    if (respondingTo.includes(xferId)) return;
    respondingTo = [...respondingTo, xferId];
    try {
      await cancelChannelTransfer(xferId);
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      respondingTo = respondingTo.filter((id) => id !== xferId);
    }
  }

  /** Transfers belonging to the room on screen. A transfer is between two
   *  people in one room, so showing another room's would be noise.
   *
   *  Offers waiting on an answer come first — they are the only rows that
   *  need the user to do something, and they expire. Everything else keeps a
   *  stable order so a progress bar does not jump around as it fills. */
  let roomTransfers = $derived(
    Object.values($channelTransfers)
      .filter((t) => t.channel_id === selectedChannelId)
      // An offer from someone ignored here is left to expire unseen, as the
      // toast and the nav badge already leave it; one already under way stays.
      .filter((t) => t.status !== 'awaiting' || !roomIgnoredKeys.includes(t.peer_pubkey.toLowerCase()))
      .sort((a, b) => {
        const waiting = (t: ChannelTransferInfo) => (t.status === 'awaiting' ? 0 : 1);
        return waiting(a) - waiting(b) || a.xfer_id.localeCompare(b.xfer_id);
      }),
  );

  function transferLabel(t: ChannelTransferInfo): string {
    const who = memberNames[t.peer_pubkey] || shortId(t.peer_pubkey);
    switch (t.status) {
      case 'awaiting':
        return m.channels_xfer_awaiting({ name: who });
      case 'offered':
        return m.channels_xfer_offered({ name: who });
      case 'accepted':
      case 'active':
        return t.direction === 'send'
          ? m.channels_xfer_sending({ name: who })
          : m.channels_xfer_receiving({ name: who });
      case 'complete':
        return t.direction === 'send'
          ? m.channels_xfer_sent({ name: who })
          : m.channels_xfer_received({ name: who });
      case 'declined':
        return t.direction === 'send'
          ? m.channels_xfer_declined({ name: who })
          : m.channels_xfer_you_declined();
      case 'busy':
        return m.channels_xfer_peer_busy({ name: who });
      case 'too_large':
        return m.channels_xfer_peer_too_large({ name: who });
      case 'not_allowed':
        return m.channels_xfer_peer_refuses({ name: who });
      case 'expired':
        return m.channels_xfer_expired();
      case 'stalled':
        return m.channels_xfer_stalled();
      case 'source_gone':
        return m.channels_xfer_source_gone();
      case 'cancelled':
        return m.channels_xfer_cancelled();
      case 'queued':
        return m.channels_library_xfer_queued({ name: who });
      case 'requested':
        return m.channels_library_xfer_requested({ name: who });
      case 'unavailable':
        return m.channels_library_xfer_unavailable({ name: who });
      default:
        return m.channels_xfer_failed();
    }
  }

  const XFER_FAILED = new Set(['stalled', 'source_gone', 'failed', 'busy', 'too_large', 'not_allowed', 'unavailable']);

  function xferTone(t: ChannelTransferInfo): 'awaiting' | 'moving' | 'done' | 'failed' | 'ended' {
    switch (t.status) {
      case 'awaiting':
        return 'awaiting';
      case 'offered':
      case 'accepted':
      case 'active':
      case 'queued':
      case 'requested':
        return 'moving';
      case 'complete':
        return 'done';
      default:
        return XFER_FAILED.has(t.status) ? 'failed' : 'ended';
    }
  }

  function xferPct(t: ChannelTransferInfo): number {
    return t.size > 0 ? Math.min(100, Math.floor((t.transferred / t.size) * 100)) : 0;
  }

  /** Every transfer's latest progress, for its speed. Kept across rooms, so
   *  walking away and back does not start the number over. */
  let xferSamples = $state.raw<RateSamples>(new Map());
  $effect(() => {
    const all = Object.values($channelTransfers);
    const now = Date.now();
    untrack(() => {
      let next = keepXferSamples(xferSamples, new Set(all.map((t) => t.xfer_id)));
      for (const t of all) {
        if (t.status === 'active') next = noteXferBytes(next, t.xfer_id, t.transferred, now);
      }
      xferSamples = next;
    });
  });

  /** Ticks while something here is moving, so a speed that stopped being
   *  reported goes away instead of sitting there looking live. */
  let xferNow = $state(Date.now());
  let roomXferMoving = $derived(roomTransfers.some((t) => t.status === 'active'));
  $effect(() => {
    if (!roomXferMoving) return;
    const timer = setInterval(() => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      xferNow = Date.now();
    }, 1000);
    return () => clearInterval(timer);
  });

  /** Offers waiting on this user to answer them. */
  let roomOffersWaiting = $derived(roomTransfers.filter((t) => t.status === 'awaiting').length);
  /** How long `ember:channel-newer` events are gathered into one list re-read. */
  const NEWER_REFRESH_MS = 2_000;
  /** The same for members, moderation and handoff events, kept short because
   *  a ban or a handoff is something the user is waiting to see land. */
  const LIST_REFRESH_MS = 250;
  let newerLinesLabel = $derived.by(() => {
    const count = selected?.newer_lines ?? 0;
    return plural(count, {
      one: () => m.channels_newer_lines_one({ count }),
      // Not `oneShowsCount`: the singular speaks of one message, so Russian 21, 31, … take `other`.
      other: () => m.channels_newer_lines_other({ count }),
    });
  });
  let dismissingNewer = $state(false);
  async function dismissNewer(channelId: string) {
    if (dismissingNewer) return;
    dismissingNewer = true;
    try {
      replaceChannel(await dismissChannelNewerLines(channelId));
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      dismissingNewer = false;
    }
  }
  let updateBusy = $derived(
    $updater.phase === 'checking' || $updater.phase === 'downloading' || $updater.phase === 'installing',
  );

  let membersToggleLabel = $derived.by(() => {
    if (membersOpen) return m.channels_hide_members();
    if (roomOffersWaiting === 0) return m.channels_show_members();
    return plural(roomOffersWaiting, {
      one: () => m.channels_show_members_offers_one({ count: roomOffersWaiting }),
      oneShowsCount: true,
      other: () => m.channels_show_members_offers_other({ count: roomOffersWaiting }),
    });
  });
  let roomXferRate = $derived(
    roomTransfers.reduce(
      (sum, t) => (t.status === 'active' ? sum + xferRate(xferSamples, t.xfer_id, xferNow) : sum),
      0,
    ),
  );

  /** Collapsed to its header by the user; an arriving offer opens it again,
   *  since the buttons that answer it are inside. */
  let xferCollapsed = $state(false);

  /** A new offer in the room on screen brings the members pane out with the
   *  drawer open, where Accept and Deny are. Not on narrow layouts, where
   *  the pane covers the conversation: there the badge on the toggle says it. */
  function bringOutXferDrawer() {
    xferCollapsed = false;
    if (!membersOpen && typeof window !== 'undefined' && !window.matchMedia(MQ_MAX_LG).matches) {
      membersOpen = true;
    }
  }
  /** The banner's way to the offers: unlike an arriving offer, the user asked,
   *  so the pane opens even where it covers the conversation. */
  function reviewRoomOffers() {
    xferCollapsed = false;
    void setMembersOpen(true);
  }

  let membersSlotEl: HTMLDivElement | undefined = $state(undefined);
  let membersToggleEl: HTMLButtonElement | undefined = $state(undefined);
  let membersCloseEl: HTMLButtonElement | undefined = $state(undefined);

  /** Where the pane covers the conversation, focus goes into it on the way in
   *  and back to the toggle on the way out; otherwise it would stay behind on
   *  a page the pane is drawn over. */
  async function setMembersOpen(open: boolean) {
    const focusInside = !!membersSlotEl?.contains(document.activeElement);
    membersOpen = open;
    if (!window.matchMedia(MQ_MAX_LG).matches) return;
    await tick();
    if (open) membersCloseEl?.focus();
    else if (focusInside) membersToggleEl?.focus();
  }
  let roomOffersLabel = $derived(
    plural(roomOffersWaiting, {
      one: m.channels_offers_waiting_one,
      other: () => m.channels_offers_waiting_other({ count: roomOffersWaiting }),
    }),
  );
  const offersSeen = new Set<string>();
  $effect(() => {
    const allTransferIds = new Set(Object.keys($channelTransfers));
    for (const id of offersSeen) {
      if (!allTransferIds.has(id)) offersSeen.delete(id);
    }
    const fresh = roomTransfers.filter((t) => t.status === 'awaiting' && !offersSeen.has(t.xfer_id));
    if (fresh.length === 0) return;
    for (const t of fresh) offersSeen.add(t.xfer_id);
    untrack(bringOutXferDrawer);
  });
</script>

<!-- What the newer-Ember banners offer: the next step the updater can take. -->
{#snippet updateAction()}
  {#if isServer}
    <!-- emberd does not update itself; Settings says how to. -->
  {:else if $updater.phase === 'available'}
    <button type="button" class="ghost" onclick={() => void installUpdate()}>{m.updater_install()}</button>
  {:else if $updater.phase === 'ready'}
    <button type="button" class="ghost" onclick={() => void restartToUpdate()}>{m.updater_restart_now()}</button>
  {:else if $updater.phase === 'stalled' && $updater.installerReady}
    <button type="button" class="ghost" onclick={() => void runStagedInstaller()}>{m.updater_stalled_run()}</button>
  {:else}
    <!-- Said here, so a check that finds nothing is not a button that just
         flips back. The sender may be on a build that is not out yet. -->
    {#if $updater.phase === 'uptodate'}
      <span class="newer-result">{m.updater_uptodate()}</span>
    {:else if $updater.phase === 'error'}
      <span class="newer-result">{m.updater_error_title()}</span>
    {/if}
    <button type="button" class="ghost" disabled={updateBusy} onclick={() => void checkForUpdates()}>
      {$updater.phase === 'checking' ? m.updater_checking() : m.settings_about_check_btn()}
    </button>
  {/if}
{/snippet}

<!-- Members in outline while the roster loads. -->
{#snippet memberSkeleton()}
  <div class="member-skeleton" role="status">
    <span class="sr-only">{m.common_loading()}</span>
    {#each [0, 1, 2, 3, 4] as row (row)}
      <div class="member-skel-row" aria-hidden="true">
        <span class="skel skel-avatar"></span>
        <span class="skel-lines">
          <span class="skel skel-line" style:width={`${68 - row * 8}%`}></span>
          <span class="skel skel-line short"></span>
        </span>
      </div>
    {/each}
  </div>
{/snippet}

{#snippet howBody()}
  <p class="how-lede">{m.channels_page_subtitle()}</p>
  <p class="how-limits">{m.channels_public_readable()}</p>
  <p class="how-limits">{m.channels_limits_note()}</p>
{/snippet}

<div class="page-header">
  <div class="header-title">
    <h2>
      {m.nav_channels()}
    </h2>
    <!-- Rooms you are in, not rows in the list. The list also carries every
         public room Discover turned up, so counting it read "14 rooms" to
         someone who had joined two. -->
    {#if joinedCount > 0}
      <span class="header-count">
        {plural(joinedCount, {
          one: () => m.channels_count_one({ count: joinedCount }),
          oneShowsCount: true,
          other: () => m.channels_count_other({ count: joinedCount }),
        })}
      </span>
      <!-- Someone already in a room has read this, or does not need it, so it
           folds into a button instead of holding a row above every room. -->
      <details class="card-more how-more">
        <summary title={m.channels_how_title()} aria-label={m.channels_how_title()}>
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <circle cx="8" cy="8" r="6.5"/>
            <path d="M6.2 6.2a1.9 1.9 0 113.2 1.4c-.7.5-1.4.9-1.4 1.9"/>
            <path d="M8 11.7v.1"/>
          </svg>
        </summary>
        <div class="how-pop">
          <p class="how-pop-title">{m.channels_how_title()}</p>
          {@render howBody()}
        </div>
      </details>
    {/if}
  </div>
  <div class="header-actions">
    <!-- Each button holds both of its labels in one cell and shows one, so it
         is as wide as the longer either way and its neighbours never move. -->
    <button class="ghost" onclick={handleDiscover} disabled={discovering}>
      <span class="label-stack">
        <span class="label-alt" class:shown={discovering}>
          <span class="spinner xs" aria-hidden="true"></span>
          {m.channels_discovering()}
        </span>
        <span class="label-alt" class:shown={!discovering}>
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M13.5 8a5.5 5.5 0 1 1-1.6-3.9"/><polyline points="13.5 2.5 13.5 5.5 10.5 5.5"/>
          </svg>
          {m.channels_discover()}
        </span>
      </span>
    </button>
    <button
      class="ghost"
      class:active-toggle={composeMode === 'join'}
      onclick={() => toggleCompose('join')}
      disabled={needsUsername && composeMode !== 'join'}
      title={needsUsername && composeMode !== 'join' ? m.channels_username_required() : undefined}
    >
      <span class="label-stack">
        <span class="label-alt" class:shown={composeMode === 'join'}>{m.common_cancel()}</span>
        <span class="label-alt" class:shown={composeMode !== 'join'}>
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M9.5 2.5h3a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-3"/><polyline points="6.5 5 9.5 8 6.5 11"/><line x1="9.5" y1="8" x2="2.5" y2="8"/>
          </svg>
          {m.channels_join_title()}
        </span>
      </span>
    </button>
    <!-- With its form open it is the way out, and looks as Join does then. -->
    <button
      class={composeMode === 'create' ? 'ghost active-toggle' : 'primary'}
      onclick={() => toggleCompose('create')}
      disabled={needsUsername && composeMode !== 'create'}
      title={needsUsername && composeMode !== 'create' ? m.channels_username_required() : undefined}
    >
      <span class="label-stack">
        <span class="label-alt" class:shown={composeMode === 'create'}>{m.common_cancel()}</span>
        <span class="label-alt" class:shown={composeMode !== 'create'}>
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" aria-hidden="true">
            <line x1="8" y1="3" x2="8" y2="13"/><line x1="3" y1="8" x2="13" y2="8"/>
          </svg>
          {m.channels_create()}
        </span>
      </span>
    </button>
  </div>
</div>

<div class="page-content channels-page">
  <!-- The welcome card is drawn with the room it greets, and a live region
       inserted along with its text is not announced, so the card speaks from
       here. -->
  <span class="sr-only" aria-live="polite">
    {joinWelcome && joinWelcome.id === selected?.channel_id
      ? `${m.channels_joined_title({ room: joinWelcome.name })} ${m.channels_joined_body()}`
      : ''}
  </span>
  {#if joinedCount === 0}
    <details class="how-panel">
      <summary class="how-title">{m.channels_how_title()}</summary>
      {@render howBody()}
    </details>
  {/if}

  {#if error}
    <div class="banner error-banner" role="alert">
      <span>{error}</span>
      <!-- The full-page Retry only shows while the list is empty, and the
           directory cache can fill it before the room list ever loads. -->
      <div class="banner-actions">
        {#if !channelsLoaded}
          <button class="ghost" onclick={() => void loadChannels()} disabled={loading}>
            {loading ? m.common_loading() : m.common_retry()}
          </button>
        {/if}
        <button class="ghost" onclick={() => (error = null)}>{m.common_dismiss()}</button>
      </div>
    </div>
  {/if}

  {#snippet publicGlyph()}
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" aria-hidden="true">
      <circle cx="8" cy="8" r="6"/><path d="M2 8h12M8 2c1.8 1.7 2.6 3.7 2.6 6S9.8 12.3 8 14M8 2C6.2 3.7 5.4 5.7 5.4 8s.8 4.3 2.6 6"/>
    </svg>
  {/snippet}
  {#snippet privateGlyph()}
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <rect x="3" y="7" width="10" height="6.5" rx="1.5"/><path d="M5.3 7V5a2.7 2.7 0 0 1 5.4 0v2"/>
    </svg>
  {/snippet}

  {#snippet dmRequestRow(request: RoomDmThread, className: string)}
    <!-- Someone in a room wrote privately first. Nothing of it counts as
         unread until it is accepted. -->
    {@const requestName = request.name || m.channels_dm_someone()}
    <div class={className} role="region" aria-label={m.channels_dm_request_banner({ name: requestName })}>
      <span>
        {m.channels_dm_request_banner({ name: requestName })}
        {#if request.last_text}
          <span class="dm-request-preview"><bdi dir="auto">{dmPreview(request.last_text)}</bdi></span>
        {/if}
      </span>
      <div class="banner-actions">
        <button class="ghost" onclick={() => openPrivateChat(request.member_pubkey, request.name)}>
          {m.channels_dm_open()}
        </button>
        <button class="primary" disabled={answeringDm !== null} onclick={() => void answerDmRequest(request.member_pubkey, true, request.name)}>
          {m.channels_dm_accept()}
        </button>
        <button class="ghost" disabled={answeringDm !== null} onclick={() => declineDmRequest(request.member_pubkey, request.name)}>
          {m.channels_dm_decline()}
        </button>
        <!-- Sends them nothing: the request goes, and whatever they send
             next anywhere is dropped. -->
        <button
          class="ghost dm-request-ignore"
          disabled={answeringDm !== null}
          onclick={() => ignoreDmRequester(request.member_pubkey, request.name)}
        >
          {m.channels_ignore_everywhere()}
        </button>
      </div>
    </div>
  {/snippet}

  {#if $dmRequests.length > 1}
    <div class="banner dm-request-group">
      <div class="dm-request-group-head">
        <span>{m.channels_dm_requests_title({ count: $dmRequests.length })}</span>
        <button
          class="ghost"
          aria-expanded={dmRequestsOpen}
          aria-controls="dm-request-list"
          onclick={() => (dmRequestsOpen = !dmRequestsOpen)}
        >{dmRequestsOpen ? m.channels_dm_requests_hide() : m.channels_dm_requests_show()}</button>
      </div>
      {#if dmRequestsOpen}
        <div id="dm-request-list" class="dm-request-list">
          {#each $dmRequests as request (request.member_pubkey)}
            {@render dmRequestRow(request, 'dm-request-item')}
          {/each}
        </div>
      {/if}
    </div>
  {:else}
    {#each $dmRequests as request (request.member_pubkey)}
      {@render dmRequestRow(request, 'banner dm-request-banner')}
    {/each}
  {/if}

  {#each deletedElsewhere as room (room.channel_id)}
    {@const [before, after] = aroundPlaceholder((name) => m.channels_deleted_elsewhere_body({ name }))}
    <!-- The registry says this room was deleted, but this device still runs
         it: a restore from an older backup, or a delete on another device.
         The registry's word alone never removes it; the owner does. -->
    <div class="banner deleted-elsewhere-banner" role="status">
      <span>{before}<strong><bdi dir="auto">{room.name}</bdi></strong>{after}</span>
      <div class="banner-actions">
        <button class="ghost" onclick={() => askRemoveDeletedElsewhere(room)} disabled={answeringDeleted !== null}>
          {answeringDeleted === room.channel_id ? m.common_loading() : m.channels_deleted_elsewhere_delete()}
        </button>
        <button class="ghost" onclick={() => void answerDeletedElsewhere(room.channel_id, false)} disabled={answeringDeleted !== null}>
          {m.channels_deleted_elsewhere_keep()}
        </button>
      </div>
    </div>
  {/each}

  {#if needsUsername}
    <form
      class="add-form"
      onsubmit={(e) => {
        e.preventDefault();
        handleClaimUsername();
      }}
    >
      <DialogCardTitle icon="user">{m.channels_username_title()}</DialogCardTitle>
      <p class="form-hint">{m.channels_username_hint()}</p>
      <div class="add-form-inner">
        <div class="counted-input username-input">
          <input
            value={usernameDraft}
            placeholder={m.channels_username_placeholder()}
            maxlength={CHANNEL_USERNAME_MAX}
            spellcheck="false"
            autocomplete="username"
            autocapitalize="off"
            aria-label={m.channels_username_aria()}
            use:autoFocus
            oninput={(e) => {
              usernameDraft = sanitizeChannelUsernameInput(e.currentTarget.value);
            }}
          />
          <span class="name-count" aria-hidden="true">{[...usernameDraft].length}/{CHANNEL_USERNAME_MAX}</span>
        </div>
        <button type="submit" disabled={!isValidChannelUsername(usernameDraft) || claimingUsername}>
          {claimingUsername ? m.channels_saving() : m.channels_username_save()}
        </button>
      </div>
    </form>
  {:else if composeMode === 'create'}
    <form
      class="add-form"
      onsubmit={(e) => {
        e.preventDefault();
        handleCreate();
      }}
    >
      <DialogCardTitle icon="hash">{m.channels_create_title()}</DialogCardTitle>
      <div class="create-fields">
        <div class="field name-field">
          <label class="field-label" for="create-channel-name">{m.channels_name_placeholder()}</label>
          <div class="counted-input">
            <input
              id="create-channel-name"
              bind:value={createName}
              maxlength={CHANNEL_NAME_MAX}
              autocomplete="off"
              aria-invalid={createNameTooLong || undefined}
              aria-describedby={createNameTooLong ? 'create-name-too-long' : undefined}
              use:autoFocus
            />
            <!-- The field simply stops accepting input at the cap, which reads as
                 a broken key without a count in it. `maxlength` already tells a
                 screen reader the limit, so this is for the eye only. -->
            <span class="name-count" class:over={createNameTooLong} aria-hidden="true">{[...createName].length}/{CHANNEL_NAME_MAX}</span>
          </div>
        </div>
        <div class="field">
          <span class="field-label" id="create-visibility-label">{m.channels_visibility_label()}</span>
          <div class="visibility-choice" role="radiogroup" aria-labelledby="create-visibility-label" aria-describedby="create-visibility-note">
            <label class:chosen={!createPrivate}>
              <input type="radio" name="create-visibility" value={false} bind:group={createPrivate} />
              {@render publicGlyph()}
              {m.channels_public_badge()}
            </label>
            <label class:chosen={createPrivate}>
              <input type="radio" name="create-visibility" value={true} bind:group={createPrivate} />
              {@render privateGlyph()}
              {m.channels_private_label()}
            </label>
          </div>
        </div>
        <div class="field">
          <label class="field-label" for="create-channel-language">{m.channels_language_label()}</label>
          <ChannelLanguagePicker id="create-channel-language" bind:value={createLanguage} disabled={creating} />
        </div>
        <button type="submit" class="primary" disabled={!createName.trim() || createNameTooLong || creating}>{creating ? m.channels_creating() : m.channels_create()}</button>
      </div>
      {#if createNameTooLong}
        <p class="form-hint name-too-long" id="create-name-too-long" role="status">{m.channels_name_too_long_bytes()}</p>
      {/if}
      <!-- Said at the moment the choice is made, not buried in a panel. A
           public room's content key is derived from the address in its
           public listing, so discovering the room is the same as being able
           to read it — which changes what people put in one. -->
      <p class="visibility-note" class:public={!createPrivate} id="create-visibility-note" aria-live="polite">
        {#if createPrivate}{@render privateGlyph()}{:else}{@render publicGlyph()}{/if}
        <span>{createPrivate ? m.channels_private_readable() : m.channels_public_readable()}</span>
      </p>
    </form>
  {:else if composeMode === 'join'}
    <form
      class="add-form"
      onsubmit={(e) => {
        e.preventDefault();
        handleJoin();
      }}
    >
      <DialogCardTitle icon="link">{m.channels_join_title()}</DialogCardTitle>
      <div class="add-form-inner">
        <input
          class="join-input"
          bind:value={joinUri}
          placeholder={m.channels_join_placeholder()}
          aria-label={m.channels_join_title()}
          spellcheck="false"
          autocomplete="off"
          use:autoFocus
        />
        <button type="submit" disabled={!joinUri.trim() || joiningForm}>{joiningForm ? m.channels_joining() : m.channels_join()}</button>
      </div>
    </form>
  {/if}

  {#if directoryList.length === 0 && !channelsLoaded}
    <!-- Nothing on screen and no successful load yet: still working, or it
         failed. Either way this is not an empty directory, and offering the
         "create your first room" pitch to someone whose rooms simply have
         not arrived tells them their rooms are gone. -->
    <div class="empty-state">
      {#if error}
        <p class="empty-title">{m.channels_load_failed()}</p>
        <button class="empty-action" onclick={() => void loadChannels()} disabled={loading}>
          {loading ? m.common_loading() : m.common_retry()}
        </button>
      {:else}
        <div class="spinner lg"></div>
        <p>{m.common_loading()}</p>
      {/if}
    </div>
  {:else if directoryList.length === 0 && ((gatherInFlight && !directorySearched) || discovering)}
    <div class="empty-state" role="status">
      <div class="spinner lg"></div>
      <p>{m.channels_looking_for_rooms()}</p>
    </div>
  {:else if directoryList.length === 0}
    <div class="empty-state">
      <div class="empty-icon">
        <svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M8 14h32v22H8z"/>
          <path d="M8 14l16 10 16-10"/>
          <circle cx="36" cy="12" r="4"/>
        </svg>
      </div>
      <p class="empty-title">{m.channels_empty_title()}</p>
      <p class="empty-sub">{m.channels_empty()}</p>
      <!--
        Same gate as the header buttons, and for the same reason: while a
        username is still required the form below is the username form, so
        setting `composeMode` here changed nothing on screen and the click
        read as broken — then produced a create/join form out of nowhere
        once a name was finally saved. Routed through `toggleCompose` so
        there is one place that decides what these do.
      -->
      <div class="empty-actions">
        <button
          class="empty-action"
          onclick={() => toggleCompose('create')}
          disabled={needsUsername}
          title={needsUsername ? m.channels_username_required() : undefined}
        >{m.channels_create()}</button>
        <button
          class="empty-action ghost"
          onclick={() => toggleCompose('join')}
          disabled={needsUsername}
          title={needsUsername ? m.channels_username_required() : undefined}
        >{m.channels_join_title()}</button>
        <button class="empty-action ghost" onclick={handleDiscover} disabled={discovering}>{m.channels_discover()}</button>
      </div>
    </div>
  {:else}
    <div
      class="workspace"
      bind:this={workspaceEl}
      style:--list-width="{listWidth}px"
      class:list-snapping={listWidthSnapping}
      class:has-members={!!selected}
      class:members-open={membersOpen && !!selected}
      class:list-collapsed={listCollapsed && !!selected}
    >
      <aside
        class="list-pane"
        class:hidden-when-chat={!!selected}
        inert={listCollapsed && !!selected}
      >
        {#if directoryList.length > 0}
          <div class="list-search-header">
          <div class="search-wrap">
            <span class="search-icon" aria-hidden="true">
              <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
                <circle cx="8.5" cy="8.5" r="5.5"/><line x1="12.5" y1="12.5" x2="17" y2="17"/>
              </svg>
            </span>
            <input
              type="text"
              class="search-input"
              bind:value={listQuery}
              bind:this={listSearchEl}
              placeholder={m.channels_list_search_placeholder()}
              aria-label={m.channels_list_search_placeholder()}
              aria-keyshortcuts={`${shortcutModAria()}+K`}
              oninput={() => (listHighlightId = null)}
              onblur={() => (listHighlightId = null)}
              onkeydown={onListSearchKeydown}
            />
            {#if !listQuery}
              <span class="search-kbd" aria-hidden="true"><kbd>{shortcutModSymbol()}</kbd><kbd>K</kbd></span>
            {/if}
            {#if listQuery}
              <button type="button" class="search-clear" onclick={() => (listQuery = '')} title={m.search_bar_clear()} aria-label={m.search_bar_clear()}><IconX size={12} /></button>
            {/if}
            <!-- The arrow keys move a highlight the search box cannot
                 describe on its own, so the room under it is read out. -->
            <span class="sr-only" aria-live="polite">{highlightedRow?.name ?? ''}</span>
          </div>
          </div>
        {/if}
        <div class="list-scroll" bind:this={listScrollEl}>
          {#snippet markAllReadAction()}
            {#if unreadJoinedIds.length > 0}
              <button
                type="button"
                class="list-section-action"
                title={m.channels_mark_all_read_title()}
                disabled={markingAllRead}
                aria-busy={markingAllRead ? 'true' : undefined}
                onclick={markAllRead}
              >{markingAllRead ? m.channels_marking_all_read() : m.channels_mark_all_read()}</button>
            {/if}
          {/snippet}
          <!-- "Mark all rooms as read" rides on the first of your sections.
               While a search hides every joined room, a plain "Your rooms"
               header keeps it, so it does not come and go with the query. -->
          {#if roomSections.yoursPublic.length > 0}
            <div class="list-section">
              <h3 class="list-section-label" id="rooms-section-yours-public">
                {m.channels_section_yours_public()}<span class="list-section-count" aria-hidden="true">{roomSections.yoursPublic.length}</span>
              </h3>
              {@render markAllReadAction()}
            </div>
            <div role="list" aria-labelledby="rooms-section-yours-public">
              {#each roomSections.yoursPublic as ch (ch.channel_id)}
                {@render roomRow(ch)}
              {/each}
            </div>
          {/if}
          {#if roomSections.yoursPrivate.length > 0}
            <div class="list-section">
              <h3 class="list-section-label" id="rooms-section-yours-private">
                {m.channels_section_yours_private()}<span class="list-section-count" aria-hidden="true">{roomSections.yoursPrivate.length}</span>
              </h3>
              {#if roomSections.yoursPublic.length === 0}{@render markAllReadAction()}{/if}
            </div>
            <div role="list" aria-labelledby="rooms-section-yours-private">
              {#each roomSections.yoursPrivate as ch (ch.channel_id)}
                {@render roomRow(ch)}
              {/each}
            </div>
          {/if}
          {#if roomSections.yours.length === 0 && unreadJoinedIds.length > 0}
            <div class="list-section">
              <h3 class="list-section-label">{m.channels_section_yours()}</h3>
              {@render markAllReadAction()}
            </div>
          {/if}
          {#if roomSections.discover.length > 0}
            <div class="list-section discover-section" class:after-yours={roomSections.yours.length > 0}>
              <h3 class="list-section-label" id="rooms-section-discover">
                {m.channels_section_discover()}<span class="list-section-count" aria-hidden="true">{discoverShown.length}</span>
              </h3>
            </div>
            <div role="list" aria-labelledby="rooms-section-discover">
              {#each discoverShown as ch (ch.channel_id)}
                {@render roomRow(ch)}
              {/each}
            </div>
            {#if likelySpam.length > 0}
              <div class="likely-spam-row">
                <span class="muted">{showLikelySpam
                  ? m.channels_likely_spam_shown()
                  : plural(likelySpam.length, {
                      one: () => m.channels_likely_spam_hidden_one({ count: likelySpam.length }),
                      oneShowsCount: true,
                      other: () => m.channels_likely_spam_hidden_other({ count: likelySpam.length }),
                    })}</span>
                <button
                  type="button"
                  class="ghost"
                  aria-expanded={showLikelySpam}
                  onclick={() => (showLikelySpam = !showLikelySpam)}
                >{showLikelySpam ? m.channels_likely_spam_hide() : m.channels_likely_spam_show()}</button>
              </div>
            {/if}
          {/if}
          {#if visibleChannels.length === 0}
            <p class="muted list-empty">{m.channels_no_matches()}</p>
          {/if}
        </div>
      </aside>

      {#snippet roomRow(ch: ChannelInfo)}
              {@const memberCount = directoryMemberCount(ch)}
              <!-- A room whose ownership moved is dimmed and badged; opening
                   it shows the successor banner that explains it. -->
              <div
                class="chan-row"
                role="listitem"
                class:active={ch.in_room && ch.channel_id === selectedId}
                class:discover={!ch.in_room}
                class:highlighted={highlightedRow?.channel_id === ch.channel_id}
                class:joining={joiningIds.includes(ch.channel_id)}
                class:just-joined={ch.in_room && ch.channel_id === justJoinedId}
                class:fresh-listing={!ch.in_room && freshListings.includes(ch.channel_id)}
                class:moved={!!ch.successor_id}
                class:likely-spam={likelySpamIds.has(ch.channel_id)}
                class:has-unread={ch.in_room
                  && ch.unread > 0
                  && unreadBadgeTone(
                    notifyLevelOf($effectiveNotifyLevels, ch.channel_id),
                    $channelUnreadMentions.includes(ch.channel_id),
                  ) === 'loud'}
                data-room-id={ch.channel_id}
                title={ch.successor_id
                  ? m.channels_transferred_badge()
                  : likelySpamIds.has(ch.channel_id)
                    ? m.channels_likely_spam_title()
                    : undefined}
                oncontextmenu={ch.in_room ? openCardMenu : undefined}
              >
                <button
                  type="button"
                  class="chan-row-main"
                  aria-current={ch.in_room && ch.channel_id === selectedId ? 'true' : undefined}
                  aria-haspopup={ch.in_room ? undefined : 'dialog'}
                  aria-busy={!ch.in_room && joiningIds.includes(ch.channel_id) ? 'true' : undefined}
                  disabled={!ch.in_room && (joiningIds.includes(ch.channel_id) || !!ch.deleted_by_owner)}
                  onclick={() => {
                    if (ch.in_room) void selectChannel(ch.channel_id);
                    else if (!ch.deleted_by_owner) previewId = ch.channel_id;
                  }}
                >
                  <div
                    class="chan-avatar"
                    class:private={ch.visibility === 'private'}
                    aria-hidden="true"
                  >
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                      <path d="M8.5 3.5L7 20.5M17 3.5l-1.5 17M3.5 9h17M3 15h17"/>
                    </svg>
                    {#if ch.visibility === 'private'}
                      <span class="lock-dot">
                        <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
                          <rect x="2.5" y="5.5" width="7" height="5" rx="1"/>
                          <path d="M4 5.5V4a2 2 0 014 0v1.5"/>
                        </svg>
                      </span>
                    {/if}
                  </div>
                  <!-- Name, member count, action. Topic and the
                       Public/Private badge are gone: the room is identified
                       by its name, and everything else about it is one click
                       away inside. -->
                  <span class="chan-title">
                    <span class="chan-name"><bdi dir="auto">{ch.name}</bdi></span>
                    {#if isChannelLanguage(ch.language)}
                      {@const languageName = channelLanguageName(ch.language)}
                      <img
                        class="chan-flag"
                        src={channelLanguageFlagSrc(ch.language)}
                        alt={m.channels_language_flag_title({ language: languageName })}
                        title={m.channels_language_flag_title({ language: languageName })}
                      />
                    {/if}
                    <!-- Said, not only dimmed: a faded row with its reason in a
                         tooltip read as broken to anyone not hovering it. -->
                    {#if ch.successor_id}
                      <span class="badge sm tone-muted chan-moved-badge">{m.channels_transferred_badge()}</span>
                    {/if}
                    {#if !ch.in_room && ch.deleted_by_owner}
                      <span class="badge sm tone-muted chan-moved-badge" title={m.channels_deleted_by_owner_title()}>{m.channels_deleted_by_owner_badge()}</span>
                    {/if}
                  </span>
                  {#if ch.in_room && favouriteSet.has(ch.channel_id)}
                    <span class="chan-fav" role="img" title={m.channels_favourite_badge()} aria-label={m.channels_favourite_badge()}>
                      <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
                        <path d="M8 1.8l1.85 3.75 4.15.6-3 2.92.7 4.13L8 11.25 4.3 13.2l.7-4.13-3-2.92 4.15-.6z"/>
                      </svg>
                    </span>
                  {/if}
                  {#if ch.in_room && ch.channel_id in $channelSnoozes}
                    {@const snoozeLabel = m.channels_snoozed_until({ time: snoozeEndLabel($channelSnoozes[ch.channel_id]) })}
                    <span class="chan-snooze" role="img" title={snoozeLabel} aria-label={snoozeLabel}>
                      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <path d="M13 9.6A5.5 5.5 0 016.4 3a5.5 5.5 0 106.6 6.6z"/>
                      </svg>
                    </span>
                  {/if}
                  {#if memberCount !== null}
                    {@const count = memberCount}
                    <!-- Joined rooms show who is here now but rank on the
                         whole roster, so the label names both; otherwise a
                         3 sitting above a 5 reads as a broken sort. -->
                    {@const countLabel = ch.in_room
                      ? m.channels_members_here_of_total({ present: count, total: Math.max(ch.roster_count, count) })
                      : plural(count, {
                          one: () => m.channels_members_one({ count }),
                          oneShowsCount: true,
                          few: () => m.channels_members_few({ count }),
                          other: () => m.channels_members_n({ count }),
                        })}
                    <span class="chan-members" title={countLabel} aria-label={countLabel}>
                      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <circle cx="6" cy="6" r="2.2"/>
                        <path d="M2 13c0-2.2 1.8-4 4-4s4 1.8 4 4"/>
                        <circle cx="11.5" cy="6.5" r="1.7"/>
                        <path d="M11.2 13c.9-.7 1.5-1.8 1.5-3"/>
                      </svg>
                      {count}
                    </span>
                  {/if}
                  {#if ch.in_room && ch.unread > 0}
                    {@const mentioned = $channelUnreadMentions.includes(ch.channel_id)}
                    <!-- A bare number beside a room name says nothing on its
                         own to a screen reader. Grey when the room's level
                         would not interrupt for what it holds; see
                         `unreadBadgeTone`. -->
                    <!-- Redrawn per count, so a climb plays the bump; see `badgesLive`. -->
                    {#key ch.unread}
                    <span
                      class="count-pill unread"
                      class:bump={badgesLive}
                      class:silenced={unreadBadgeTone(notifyLevelOf($effectiveNotifyLevels, ch.channel_id), mentioned) === 'quiet'}
                      aria-label={mentioned
                        ? m.channels_unread_mention_aria({ count: ch.unread })
                        : plural(ch.unread, {
                            one: () => m.channels_unread_title_one({ count: ch.unread }),
                            oneShowsCount: true,
                            few: () => m.channels_unread_title_few({ count: ch.unread }),
                            other: () => m.channels_unread_title_other({ count: ch.unread }),
                          })}
                    >{#if mentioned}<span class="unread-at" aria-hidden="true">@</span>{/if}{ch.unread > 99 ? '99+' : ch.unread}</span>
                    {/key}
                  {/if}
                </button>
                <div class="chan-door-col">
                  {#if ch.in_room}
                    {@const rowLevel = notifyLevelOf($channelNotifyLevels, ch.channel_id)}
                    {@const rowFavourite = favouriteSet.has(ch.channel_id)}
                    <details class="card-more row-more" ontoggle={placeRowMenu}>
                      <summary
                        class="card-more-btn"
                        title={m.channels_room_options({ name: ch.name })}
                        aria-haspopup="menu"
                        aria-label={m.channels_room_options({ name: ch.name })}
                      >
                        <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
                          <circle cx="3.5" cy="8" r="1.4"/>
                          <circle cx="8" cy="8" r="1.4"/>
                          <circle cx="12.5" cy="8" r="1.4"/>
                        </svg>
                      </summary>
                      <div class="card-more-menu" role="menu">
                        <button
                          type="button"
                          role="menuitem"
                          tabindex="-1"
                          onclick={(e) => { closeCardMenu(e.currentTarget); toggleChannelFavourite(ch.channel_id); }}
                        >{rowFavourite ? m.channels_favourite_remove() : m.channels_favourite_add()}</button>
                        <div class="menu-sep" role="separator"></div>
                        {@render notifyChoices(ch.channel_id, rowLevel)}
                        <!-- Last and on its own: a red button on every row made
                             walking out the loudest thing in the list. It still
                             asks before it goes. -->
                        <div class="menu-sep" role="separator"></div>
                        <button
                          type="button"
                          role="menuitem"
                          tabindex="-1"
                          class="menu-item-danger"
                          disabled={joiningIds.includes(ch.channel_id)}
                          onclick={(e) => { closeCardMenu(e.currentTarget); requestLeave(ch.channel_id); }}
                        >{m.channels_leave()}</button>
                      </div>
                    </details>
                  {:else if ch.deleted_by_owner}
                    <!-- Nothing to join: its owner deleted it. Removing it is
                         what is left to do here. -->
                    <button
                      type="button"
                      class="chan-forget"
                      title={m.channels_forget()}
                      aria-label={m.channels_forget_aria({ name: ch.name })}
                      disabled={forgettingIds.includes(ch.channel_id)}
                      onclick={() => requestForget(ch.channel_id)}
                    >
                      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <path d="M2.5 4.5h11"/>
                        <path d="M6.5 4.5V3a1 1 0 011-1h1a1 1 0 011 1v1.5"/>
                        <path d="M4 4.5l.7 8.1a1 1 0 001 .9h4.6a1 1 0 001-.9l.7-8.1"/>
                      </svg>
                    </button>
                  {:else}
                    {#if !ch.is_owner}
                      {@const stored = storedChannelIds.has(ch.channel_id)}
                      <button
                        type="button"
                        class="chan-forget"
                        class:hide-listing={!stored}
                        title={stored ? m.channels_forget() : m.channels_hide_listing()}
                        aria-label={stored
                          ? m.channels_forget_aria({ name: ch.name })
                          : m.channels_hide_listing_aria({ name: ch.name })}
                        disabled={forgettingIds.includes(ch.channel_id)
                          || joiningIds.includes(ch.channel_id)}
                        onclick={() => requestForget(ch.channel_id)}
                      >
                        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                          {#if stored}
                            <path d="M2.5 4.5h11"/>
                            <path d="M6.5 4.5V3a1 1 0 011-1h1a1 1 0 011 1v1.5"/>
                            <path d="M4 4.5l.7 8.1a1 1 0 001 .9h4.6a1 1 0 001-.9l.7-8.1"/>
                          {:else}
                            <path d="M1.8 8S4 3.8 8 3.8 14.2 8 14.2 8 12 12.2 8 12.2 1.8 8 1.8 8z"/>
                            <circle cx="8" cy="8" r="1.9"/>
                            <path d="M2.5 2.5l11 11"/>
                          {/if}
                        </svg>
                      </button>
                    {/if}
                    <button
                      type="button"
                      class="chan-door chan-join"
                      disabled={joiningIds.includes(ch.channel_id) || needsUsername}
                      title={needsUsername ? m.channels_username_required() : undefined}
                      aria-label={joiningIds.includes(ch.channel_id) ? undefined : m.channels_join_room_aria({ name: ch.name })}
                      onclick={() => joinCard(ch)}
                    >{joiningIds.includes(ch.channel_id)
                      ? m.channels_joining()
                      : m.channels_join()}</button>
                  {/if}
                </div>
              </div>
      {/snippet}

      {#snippet notifyChoices(channelId: string, current: ChannelNotifyLevel)}
        <div role="group" aria-label={m.channels_notify_heading()}>
          <span class="menu-heading" aria-hidden="true">{m.channels_notify_heading()}</span>
          {#each NOTIFY_CHOICES as choice (choice.level)}
            <button
              type="button"
              role="menuitemradio"
              tabindex="-1"
              class="menu-radio"
              aria-checked={current === choice.level}
              onclick={(e) => {
                closeCardMenu(e.currentTarget);
                setChannelNotifyLevel(channelId, choice.level);
                // Picking a level is asking to hear the room that way now.
                endChannelSnooze(channelId);
              }}
            >
              <svg class="menu-check" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                {#if current === choice.level}<path d="M3.5 8.5l3 3 6-7"/>{/if}
              </svg>
              {choice.label()}
            </button>
          {/each}
        </div>
        {@const until = snoozedUntil($channelSnoozes, channelId)}
        <!-- A room already set to Nothing has no alerts left to hold back. -->
        {#if until !== null || current !== 'none'}
          {@const snoozeHeading = until !== null
            ? m.channels_snoozed_until({ time: snoozeEndLabel(until) })
            : m.channels_snooze_heading()}
          <div class="menu-sep" role="separator"></div>
          <div role="group" aria-label={snoozeHeading}>
            <span class="menu-heading" aria-hidden="true">{snoozeHeading}</span>
            {#if until !== null}
              <button
                type="button"
                role="menuitem"
                tabindex="-1"
                onclick={(e) => { closeCardMenu(e.currentTarget); endChannelSnooze(channelId); }}
              >{m.channels_snooze_end()}</button>
            {/if}
            {#each SNOOZE_CHOICES as option (option.choice)}
              <button
                type="button"
                role="menuitem"
                tabindex="-1"
                onclick={(e) => { closeCardMenu(e.currentTarget); snoozeChannel(channelId, option.choice); }}
              >{option.label()}</button>
            {/each}
          </div>
        {/if}
        <!-- These levels govern toasts; a desktop notification also needs
             the room-message switch in Settings, which is off by default,
             so "Mentions only" otherwise reads as a promise it cannot keep. -->
        {#if roomDesktopAlertsOff && current !== 'none'}
          <div class="menu-sep" role="separator"></div>
          <button
            type="button"
            role="menuitem"
            tabindex="-1"
            class="menu-note"
            onclick={(e) => {
              closeCardMenu(e.currentTarget);
              void goto('/settings?section=notifications').catch((err) => console.warn('Failed to open settings:', err));
            }}
          >
            <span>{m.channels_notify_desktop_off()}</span>
            <span class="menu-note-action">{m.channels_notify_desktop_off_action({ setting: m.settings_notify_channel_message() })}</span>
          </button>
        {/if}
      {/snippet}

      <section class="conversation-pane" class:hidden-when-list={!selected} bind:this={conversationEl}>
        {#if !selected}
          <div class="empty-state compact">
            <div class="empty-icon">
              <svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                <path d="M8 14h32v22H8z"/>
                <path d="M8 14l16 10 16-10"/>
              </svg>
            </div>
            <p class="empty-title">{m.channels_select_title()}</p>
            <p class="empty-sub">{m.channels_no_selection()}</p>
            <!-- The keys that move between rooms, said where nobody has
                 opened one yet: otherwise they are only in the ? sheet. -->
            {#if joinedInOrder.length > 0}
              <dl class="room-shortcuts" aria-label={m.shortcuts_section_channels()}>
                {#each roomShortcutHints as hint (hint.keys.join('+'))}
                  <div class="room-shortcut">
                    <dt>
                      {#each hint.keys as key, i (i)}{#if i > 0}<span class="kbd-plus" aria-hidden="true">+</span>{/if}<kbd>{key}</kbd>{/each}
                    </dt>
                    <dd>{hint.label()}</dd>
                  </div>
                {/each}
              </dl>
              <p class="room-shortcuts-more"><kbd>?</kbd> {m.shortcuts_show_shortcuts()}</p>
            {/if}
          </div>
        {:else}
          <header class="conv-header" data-toast-below>
            <button class="back-btn" onclick={clearSelection} aria-label={m.common_back()}>
              <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">
                <path d="M10 3L5 8l5 5"/>
              </svg>
            </button>
            <button
              class="icon-btn list-toggle"
              class:on={!listCollapsed}
              onclick={() => (listCollapsed = !listCollapsed)}
              title={listCollapsed ? m.channels_show_list() : m.channels_hide_list()}
              aria-pressed={!listCollapsed}
              aria-label={listCollapsed ? m.channels_show_list() : m.channels_hide_list()}
            >
              <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                <rect x="2" y="3" width="12" height="10" rx="1.5"/>
                <path d="M6.5 3v10"/>
              </svg>
            </button>
            <div
              class="chan-avatar sm"
              class:private={selected.visibility === 'private'}
              aria-hidden="true"
            >
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M8.5 3.5L7 20.5M17 3.5l-1.5 17M3.5 9h17M3 15h17"/>
              </svg>
              {#if selected.visibility === 'private'}
                <span class="lock-dot">
                  <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
                    <rect x="2.5" y="5.5" width="7" height="5" rx="1"/>
                    <path d="M4 5.5V4a2 2 0 014 0v1.5"/>
                  </svg>
                </span>
              {/if}
            </div>
            <div class="conv-heading">
              <div class="conv-title">
                <h3><bdi dir="auto">{selected.name}</bdi></h3>
                {#if isChannelLanguage(selected.language)}
                  {@const languageName = channelLanguageName(selected.language)}
                  <img
                    class="conv-flag"
                    src={channelLanguageFlagSrc(selected.language)}
                    alt={m.channels_language_flag_title({ language: languageName })}
                    title={m.channels_language_flag_title({ language: languageName })}
                  />
                {/if}
                <!-- Facts about the room, beside its name: kept apart from the
                     buttons on the right so nothing here reads as pressable.
                     Shown to everyone: an owner or moderator still needs to
                     know that nobody else can answer here. -->
                <span class="conv-status">
                  {#if selected.announce_only}
                    <span
                      class="enc-lock"
                      role="img"
                      title={m.channels_announce_badge_title()}
                      aria-label={m.channels_announce_badge_title()}
                    >
                      <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <path d="M2.5 6.5v3h2l4.5 3V3.5l-4.5 3z"/>
                        <path d="M11.5 5.5a3.5 3.5 0 0 1 0 5"/>
                      </svg>
                    </span>
                  {/if}
                  <span class="enc-lock" role="img" title={selectedEncTitle} aria-label={selectedEncTitle}>
                    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <rect x="3.5" y="7" width="9" height="6.5" rx="1.5"/>
                      <path d="M5.5 7V5.5a2.5 2.5 0 0 1 5 0V7"/>
                    </svg>
                  </span>
                </span>
              </div>
              {#if selected.topic.trim()}
                <p class="topic has-topic" title={selected.topic}>
                  <span class="topic-mark" aria-hidden="true">#</span>
                  <bdi dir="auto">{selected.topic}</bdi>
                </p>
              {:else}
                <p class="topic">{selected.visibility === 'private' ? m.channels_private_badge() : m.channels_public_badge()}</p>
              {/if}
            </div>
            <div class="conv-actions">
              {#if selectedPrivate}
                <button
                  class="icon-btn library-btn"
                  class:on={librarySettingsOpen}
                  class:shared={ownLibraryOpen[selectedChannelId] === true}
                  onclick={() => openLibrarySettings(selectedChannelId)}
                  title={ownLibraryOpen[selectedChannelId] ? m.channels_library_button_open() : m.channels_library()}
                  aria-haspopup="dialog"
                  aria-expanded={librarySettingsOpen}
                  aria-label={ownLibraryOpen[selectedChannelId] ? m.channels_library_button_open() : m.channels_library()}
                >
                  <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M4 4.5h4v15H4zM10 4.5h4v15h-4z" />
                    <path d="m16 5.2 3.8-1 3.4 14.4-3.8 1z" />
                  </svg>
                  {#if ownLibraryOpen[selectedChannelId]}
                    <span class="library-dot" aria-hidden="true"></span>
                  {/if}
                </button>
              {/if}
              {#if selected.is_owner}
                <button
                  class="icon-btn"
                  class:on={roomInfoOpen}
                  onclick={() => (roomInfoOpen = true)}
                  title={m.channels_room_settings()}
                  aria-haspopup="dialog"
                  aria-expanded={roomInfoOpen}
                  aria-label={m.channels_room_settings()}
                >
                  <IconGear size={18} />
                </button>
              {/if}
              <button
                class="icon-btn members-toggle"
                class:on={membersOpen}
                bind:this={membersToggleEl}
                onclick={() => void setMembersOpen(!membersOpen)}
                title={membersToggleLabel}
                aria-pressed={membersOpen}
                aria-label={membersToggleLabel}
              >
                <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <circle cx="6" cy="6" r="2.2"/>
                  <path d="M2 13c0-2.2 1.8-4 4-4s4 1.8 4 4"/>
                  <circle cx="11.5" cy="6.5" r="1.7"/>
                  <path d="M11.2 13c.9-.7 1.5-1.8 1.5-3"/>
                </svg>
                {#if !membersOpen && roomOffersWaiting > 0}
                  <span class="toggle-badge" aria-hidden="true">{roomOffersWaiting}</span>
                {/if}
              </button>
              {#if selected.welcome.trim()}
                <!-- Present whether the welcome is shown or hidden, so the
                     icons beside it never shift under the pointer. -->
                <button
                  class="icon-btn"
                  class:on={!selectedWelcomeHidden}
                  onclick={() => toggleWelcomeFold(selected.channel_id, selected.welcome)}
                  title={selectedWelcomeHidden ? m.channels_welcome_show() : m.channels_welcome_hide()}
                  aria-pressed={!selectedWelcomeHidden}
                  aria-label={m.channels_welcome_show()}
                >
                  <!-- A note rather than a megaphone: the megaphone beside the
                       room's name says the room is announcement-only. -->
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M2.5 3.5h11v7.5H7l-3 2.5V11H2.5z"/>
                    <path d="M5 6.2h6M5 8.6h4"/>
                  </svg>
                </button>
              {/if}
              <button
                class="icon-btn"
                class:on={searchOpen}
                onclick={() => {
                  searchOpen = !searchOpen;
                  if (!searchOpen) resetSearch();
                }}
                title={m.channels_search_room()}
                aria-pressed={searchOpen}
                aria-label={m.channels_search_room()}
              >
                <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <circle cx="8.5" cy="8.5" r="5.5"/><line x1="12.5" y1="12.5" x2="17" y2="17"/>
                </svg>
              </button>
              <details class="card-more notify-more">
                <summary
                  class="icon-btn"
                  class:on={selectedNotifyLevel !== 'all' || selectedSnoozedUntil !== null}
                  title={bellTitle}
                  aria-haspopup="menu"
                  aria-label={bellTitle}
                >
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                    <path d="M6.2 12.2a1.9 1.9 0 003.6 0"/>
                    <path d="M3.6 12.2h8.8l-1.1-1.6V7.4a3.3 3.3 0 00-6.6 0v3.2z"/>
                    {#if selectedSnoozedUntil !== null}
                      <path d="M11.2 1.6h3.2l-3.2 3.6h3.2"/>
                    {:else if selectedNotifyLevel === 'none'}
                      <path d="M2.6 2.6l10.8 10.8"/>
                    {:else if selectedNotifyLevel === 'mentions'}
                      <circle cx="12.6" cy="3.4" r="1.9" fill="currentColor" stroke="none"/>
                    {/if}
                  </svg>
                </summary>
                <div class="card-more-menu" role="menu">
                  {@render notifyChoices(selectedChannelId, selectedNotifyLevel)}
                </div>
              </details>
              <!-- Splits the four view toggles from the two actions that
                   actually change something. -->
              <span class="conv-actions-sep" aria-hidden="true"></span>
              <!-- Unavailable with the reason rather than failing after the
                   click: the backend refuses non-owners here. -->
              <button
                class="ghost conv-action"
                disabled={copyingInvite}
                aria-disabled={invitesClosed ? 'true' : undefined}
                aria-describedby={invitesClosed ? 'copy-invite-why' : undefined}
                title={invitesClosed ? m.error_channels_invites_owner_only() : undefined}
                onclick={() => {
                  if (invitesClosed) toast(m.error_channels_invites_owner_only());
                  else void handleCopyInvite();
                }}
              >{copyingInvite ? m.channels_copying_invite() : m.channels_invite()}</button>
              {#if invitesClosed}
                <span class="sr-only" id="copy-invite-why">{m.error_channels_invites_owner_only()}</span>
              {/if}
              <!-- Delete room used to sit here, identical red text one gap
                   away from Leave. Only one of the two can be undone, so it
                   moved in beside the owner's other room settings. -->
              <span class="conv-actions-sep before-leave" aria-hidden="true"></span>
              <button class="conv-action conv-leave" onclick={() => requestLeave(selected.channel_id)}>{m.channels_leave()}</button>
            </div>
          </header>
          {#if selected.welcome.trim() && !selectedWelcomeHidden}
            <div class="welcome-banner" role="note" in:slide={{ duration: revealMs }}>
              <p><bdi dir="auto">{selected.welcome}</bdi></p>
              <button
                type="button"
                class="welcome-toggle"
                title={m.channels_welcome_hide()}
                aria-label={m.channels_welcome_hide()}
                onclick={() => toggleWelcomeFold(selected.channel_id, selected.welcome)}
              >
                <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true">
                  <path d="M4.5 4.5l7 7M11.5 4.5l-7 7"/>
                </svg>
              </button>
            </div>
          {/if}
          {#if selected.successor_id}
            <div class="successor-banner" role="status" in:slide={{ duration: revealMs }}>
              <span>{m.channels_successor_banner()}</span>
              <button
                class="ghost"
                onclick={openSuccessor}
                disabled={openingSuccessor}
                aria-busy={openingSuccessor ? 'true' : undefined}
              >{openingSuccessor ? m.channels_opening_successor() : m.channels_open_successor()}</button>
            </div>
          {:else if transferPendingTo}
            <div class="successor-banner" role="status" in:slide={{ duration: revealMs }}>
              <span>{m.channels_transfer_started()}</span>
            </div>
          {/if}
          {#if selected.newer_key}
            <div class="key-behind-banner newer-banner" role="status" in:slide={{ duration: revealMs }}>
              <div class="newer-text">
                <strong>{m.channels_newer_key()}</strong>
                <span>{m.channels_newer_key_body()}</span>
              </div>
              <span class="newer-actions">{@render updateAction()}</span>
            </div>
          {:else if selected.key_behind}
            <div class="key-behind-banner" role="status" in:slide={{ duration: revealMs }}>
              <strong>{m.channels_key_behind()}</strong>
              <span>{m.channels_key_behind_body()}</span>
            </div>
          {/if}
          {#if selected.newer_lines > 0 || selected.newer_envelope}
            <div class="successor-banner" role="status" in:slide={{ duration: revealMs }}>
              <span>
                {#if selected.newer_lines > 0}{newerLinesLabel}{/if}
                {#if selected.newer_envelope}{m.channels_newer_envelope()}{/if}
              </span>
              <span class="newer-actions">
                <!-- One update button per room: the key banner above has it. -->
                {#if !selected.newer_key}
                  {@render updateAction()}
                {/if}
                <button
                  type="button"
                  class="ghost"
                  disabled={dismissingNewer}
                  onclick={() => void dismissNewer(selected.channel_id)}
                >{m.common_dismiss()}</button>
              </span>
            </div>
          {/if}
          <!-- Accept and Deny live in the members pane's transfer drawer. An
               arriving offer opens it on wide windows; where it stays shut
               (narrow, or closed by the user) this says a file is waiting. -->
          {#if roomOffersWaiting > 0 && !membersOpen}
            <div class="offers-banner" role="status" in:slide={{ duration: revealMs }}>
              <span>{roomOffersLabel}</span>
              <button type="button" class="ghost" onclick={reviewRoomOffers}>{m.channels_offers_review()}</button>
            </div>
          {/if}
          {#if successorPromptShown}
            <div class="successor-banner successor-prompt" role="status" in:slide={{ duration: revealMs }}>
              <span>{m.channels_successor_prompt()}</span>
              <span class="newer-actions">
                <button type="button" class="ghost" onclick={() => openRoomSettings('succession')}>
                  {m.channels_successor_prompt_choose()}
                </button>
                <button type="button" class="ghost" onclick={() => dismissSuccessorPrompt(selected.channel_id)}>
                  {m.channels_successor_prompt_later()}
                </button>
              </span>
            </div>
          {/if}
          {#if !selected.is_owner && !selected.successor_id && nomineeNotice}
            <div class="successor-banner" role="status" in:slide={{ duration: revealMs }}>
              <span>{nomineeNotice}</span>
              {#if selected.can_claim}
                <button class="ghost" disabled={claiming} onclick={requestClaim}>
                  {claiming ? m.channels_taking_over() : m.channels_claim_ownership()}
                </button>
              {/if}
            </div>
          {/if}
          <!-- Everyone sees the room's rule, not just the owner who set it:
               a wait nobody announced reads as the app dropping messages.
               Owners and moderators are exempt, so it says so rather than
               implying a limit they will never hit. -->
          {#if selected.slow_mode_secs > 0}
            <p class="room-notice" role="status" in:slide={{ duration: revealMs }}>
              {selected.is_owner || selected.you_are_moderator
                ? m.channels_slow_mode_notice_exempt({
                    wait: slowModeLabel(selected.slow_mode_secs),
                  })
                : m.channels_slow_mode_notice({
                    wait: slowModeLabel(selected.slow_mode_secs),
                  })}
            </p>
          {/if}
          {#if searchOpen}
            <form
              class="room-search"
              in:slide={{ duration: revealMs }}
              onsubmit={(e) => {
                e.preventDefault();
                runSearch();
              }}
            >
              <input
                bind:value={searchQuery}
                bind:this={roomSearchEl}
                placeholder={m.channels_search_placeholder()}
                aria-label={m.channels_search_room()}
                use:autoFocus
                oninput={() => {
                  if (!searchQuery.trim()) clearSearchResults();
                }}
                onkeydown={closeSearchOnEscape}
              />
              <button type="submit" disabled={!searchQuery.trim() || searching}>
                {searching ? m.channels_searching() : m.common_search()}
              </button>
              <button
                type="button"
                class="room-search-close"
                onclick={resetSearch}
                title={m.common_close()}
                aria-label={m.common_close()}
              ><IconX size={14} /></button>
            </form>
            {#if searchRan}
              <!-- svelte-ignore a11y_no_static_element_interactions -->
              <div class="search-results" aria-live="polite" onkeydown={closeSearchOnEscape} in:slide={{ duration: revealMs }}>
                {#if searchError}
                  <p class="muted list-empty">{searchError}</p>
                {:else if visibleSearchHits.length === 0}
                  <p class="muted list-empty">{m.channels_search_none()}</p>
                {:else}
                  {#each visibleSearchHits as hit (hit.id)}
                    {@const parts = hitParts(hit.message)}
                    <button
                      type="button"
                      class="search-hit"
                      title={m.channels_search_open_hit()}
                      onclick={() => focusHit(hit.id)}
                    >
                      <span class="search-hit-who">
                        <bdi dir="auto">{memberNames[hit.sender_pubkey] || shortId(hit.sender_pubkey)}</bdi>
                      </span>
                      <span class="search-hit-text"><bdi dir="auto">{#if parts}{parts.before}<mark class="search-hit-mark">{parts.match}</mark>{parts.after}{:else}{hit.message}{/if}</bdi></span>
                      <span class="search-hit-when">{formatRelativeTime(hit.timestamp, presenceNow)}</span>
                    </button>
                  {/each}
                {/if}
              </div>
            {/if}
          {/if}
          <div class="transcript">
            {#if joinWelcome && joinWelcome.id === selected.channel_id}
              <!-- Floats over the top of the transcript and lets every click
                   through, so it never stands between the reader and the room.
                   Local, so leaving the room takes it at once rather than
                   holding the pane open for its exit. -->
              <div class="join-welcome-wrap" aria-hidden="true">
                <div
                  class="join-welcome"
                  out:fly={{ y: -10, duration: prefersReducedMotion.current ? 0 : 280 }}
                >
                  <div class="join-welcome-badge">
                    <span class="join-welcome-ring"></span>
                    {#each JOIN_SPARKS as spark, i (i)}
                      <span
                        class="join-spark"
                        class:alt={i % 2 === 1}
                        style:--spark-angle="{spark.angle}deg"
                        style:--spark-delay="{spark.delay}ms"
                      ></span>
                    {/each}
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                      <path d="M8.5 3.5L7 20.5M17 3.5l-1.5 17M3.5 9h17M3 15h17"/>
                    </svg>
                  </div>
                  <div class="join-welcome-text">
                    <strong>
                      <bdi dir="auto">{m.channels_joined_title({ room: joinWelcome?.name ?? '' })}</bdi>
                      {#if joinWelcome && isChannelLanguage(joinWelcome.language)}
                        <img class="join-welcome-flag" src={channelLanguageFlagSrc(joinWelcome.language)} alt="" />
                      {/if}
                    </strong>
                    <span>{m.channels_joined_body()}</span>
                  </div>
                </div>
              </div>
            {/if}
            <ChatConversation
              friendHash=""
              friendName={selectedName}
              channelId={selectedChannelId}
              youAreBanned={selectedBanned}
              youAreKeyBehind={selectedKeyBehind}
              slowModeSecs={selectedSlowMode}
              announceOnly={selectedAnnounceBlocked}
              pinnedMsgIds={selected?.pinned_msg_ids ?? []}
              canPin={selected?.is_owner ?? false}
              onchannelupdate={replaceChannel}
              memberNames={memberNames}
              ignoredSenders={roomIgnoredKeys}
              mentionName={$appSettings?.channel_username || $appSettings?.nickname || ''}
              mentionCandidates={mentionCandidates}
              focusRequest={transcriptFocus}
              onfocusmissing={() => toast(m.channels_search_unavailable())}
              historyStartNote={selectedHistoryNote}
            />
          </div>
        {/if}
      </section>

      {#if selected}
        <div class="members-slot" bind:this={membersSlotEl}>
        <button
          class="members-backdrop"
          type="button"
          onclick={() => void setMembersOpen(false)}
          aria-label={m.channels_hide_members()}
          tabindex={membersOpen ? 0 : -1}
          inert={!membersOpen}
        ></button>
        <aside class="members-pane" aria-hidden={!membersOpen} inert={!membersOpen}>
          <div class="members-header">
            <span class="members-label">{m.channels_members()}</span>
            <!-- Only once the roster is in hand. Falling back to the stored
                 count put a stale number beside a body that said Loading. -->
            {#if members.length > 0}
              {#key memberCountBump}
                <span class="members-count" class:bump={memberCountBump > 0}>{members.length}</span>
              {/key}
            {/if}
            <button
              class="icon-btn members-close"
              bind:this={membersCloseEl}
              onclick={() => void setMembersOpen(false)}
              aria-label={m.channels_hide_members()}
            >
              <IconX size={14} />
            </button>
          </div>
          {#if membersLoading && members.length === 0}
            {@render memberSkeleton()}
          {:else if membersError && members.length === 0}
            <div class="members-empty">
              <p class="muted list-empty">{m.channels_members_failed()}</p>
              <button type="button" class="ghost" onclick={() => void refreshMembers(selected.channel_id)}>
                {m.common_retry()}
              </button>
            </div>
          {:else if members.length === 0 && membersFor !== selectedId}
            {@render memberSkeleton()}
          {:else if members.length === 0}
            <p class="muted list-empty">{m.channels_members_empty()}</p>
          {:else}
            {#if members.length >= MEMBER_FILTER_FROM || memberQuery}
              <div class="search-wrap member-filter">
                <span class="search-icon" aria-hidden="true">
                  <svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="13" height="13">
                    <circle cx="8.5" cy="8.5" r="5.5"/><line x1="12.5" y1="12.5" x2="17" y2="17"/>
                  </svg>
                </span>
                <input
                  type="text"
                  class="search-input"
                  bind:value={memberQuery}
                  placeholder={m.channels_members_filter()}
                  aria-label={m.channels_members_filter()}
                  spellcheck="false"
                  autocomplete="off"
                  onkeydown={(e) => {
                    if (e.key !== 'Escape' || !memberQuery) return;
                    e.preventDefault();
                    e.stopPropagation();
                    memberQuery = '';
                  }}
                />
                {#if memberQuery}
                  <button type="button" class="search-clear" onclick={() => (memberQuery = '')} title={m.search_bar_clear()} aria-label={m.search_bar_clear()}><IconX size={12} /></button>
                {/if}
              </div>
            {/if}
            {#if shownMembers.length === 0}
              <p class="muted list-empty">{m.channels_members_no_match()}</p>
            {/if}
            <ul class="member-list">
              {#each shownMembers as mem (mem.member_pubkey)}
                {@const presence = presenceOf(mem, presenceNow)}
                {@const presenceLabel =
                  presence === 'online' ? m.channels_member_online() : m.channels_member_away()}
                {@const friendRelation = memberFriendRelation(mem)}
                {@const ignoreScope = ignoreScopeFor($ignoredMembers, mem.member_pubkey, selectedId)}
                {@const arriving = arrivedMembers.includes(mem.member_pubkey)}
                <li
                  class:banned={mem.banned}
                  class:arrived={arriving}
                  in:memberArrive={{ arriving }}
                  oncontextmenu={memberHasMenu(mem) ? openCardMenu : undefined}
                >
                  <div
                    class="member-avatar"
                    class:present={presence === 'online'}
                    class:away={presence === 'away'}
                  >
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <circle cx="12" cy="8" r="4"/>
                      <path d="M4 21c0-4.418 3.582-8 8-8s8 3.582 8 8"/>
                    </svg>
                    <!-- Pops in when someone comes online while the list is
                         open; drawn still as the list itself first appears. -->
                    {#if presence !== 'offline'}
                      <span
                        class="present-dot"
                        class:away={presence === 'away'}
                        role="img"
                        title={presenceLabel}
                        aria-label={presenceLabel}
                        in:scale={{ start: 0, duration: membersSettled && !prefersReducedMotion.current ? 320 : 0, easing: backOut }}
                      ></span>
                    {/if}
                  </div>
                  <div class="member-identity">
                    <span class="member-name-row">
                      <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
                      <span
                        class="member-name"
                        class:opens-menu={memberHasMenu(mem)}
                        title={roomMemberLabel(mem)}
                        onclick={memberHasMenu(mem) ? openMemberMenuFromName : undefined}
                      >
                        <bdi dir="auto">{roomMemberLabel(mem)}</bdi>
                      </span>
                      {#if isChannelLanguage(mem.language)}
                        {#each [mem.language, ...(isChannelLanguage(mem.language2) && mem.language2 !== mem.language ? [mem.language2] : [])] as code (code)}
                          {@const languageName = channelLanguageName(code)}
                          <img
                            class="member-flag"
                            src={channelLanguageFlagSrc(code)}
                            alt={m.channels_member_language({ language: languageName })}
                            title={m.channels_member_language({ language: languageName })}
                          />
                        {/each}
                      {/if}
                    </span>
                    <span class="member-badges">
                      {#if isChannelOwner(mem)}
                        <span class="badge owner">{m.channels_owner()}</span>
                      {:else if mem.moderator}
                        <span class="badge">{m.channels_moderator_badge()}</span>
                      {/if}
                      {#if mem.banned}
                        <span class="badge banned">{m.channels_banned_badge()}</span>
                      {/if}
                      {#if ignoreScope !== 'none'}
                        <span class="badge">{ignoreScope === 'room'
                          ? m.channels_ignored_room_badge()
                          : m.channels_ignored_badge()}</span>
                      {/if}
                      {#if presence !== 'online' && mem.last_seen > 0}
                        <span class="member-seen">
                          {m.channels_member_last_seen({
                            when: formatRelativeTime(mem.last_seen, presenceNow),
                          })}
                        </span>
                      {/if}
                    </span>
                  </div>
                  {#if memberHasMenu(mem)}
                    {@const sendFileBlocked = selectedBanned
                      ? m.channels_you_are_banned()
                      : mem.banned
                        ? m.channels_send_file_member_banned()
                        : sendingTo.includes(mem.member_pubkey)
                          ? m.channels_send_file_busy()
                          : null}
                    {@const dmBlocked = selectedBanned
                      ? m.channels_you_are_banned()
                      : mem.banned
                        ? m.channels_dm_member_banned()
                        : friendRelation === 'mutual'
                          ? m.channels_dm_is_friend()
                          : ignoreScope !== 'none'
                            ? m.channels_dm_ignored()
                            : $appSettings?.room_dm_policy === 'off'
                              ? m.channels_dm_policy_off()
                              : null}
                    {@const browseBlocked = selectedBanned
                      ? m.channels_you_are_banned()
                      : mem.banned
                        ? m.channels_send_file_member_banned()
                        : !selectedLibraryMembers.has(mem.member_pubkey.toLowerCase())
                          ? m.channels_library_member_closed()
                          : null}
                    {@const banBlocked = canChangeBan(selected, mem, isChannelOwner(mem))
                      ? null
                      : m.error_channels_ban_protected()}
                    <details class="card-more">
                      <summary class="card-more-btn" title={m.common_more()} aria-haspopup="menu" aria-label={m.common_more()}>
                        <svg viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
                          <circle cx="3.5" cy="8" r="1.4"/>
                          <circle cx="8" cy="8" r="1.4"/>
                          <circle cx="12.5" cy="8" r="1.4"/>
                        </svg>
                      </summary>
                      <!-- Unavailable items stay in the arrow-key walk with
                           their reason said beside them, not only on hover. -->
                      <div class="card-more-menu" role="menu">
                        <button
                          type="button"
                          role="menuitem"
                          tabindex="-1"
                          aria-disabled={sendFileBlocked ? 'true' : undefined}
                          aria-describedby={sendFileBlocked ? `member-file-why-${mem.member_pubkey}` : undefined}
                          onclick={(e) => { if (sendFileBlocked) return; closeCardMenu(e.currentTarget); handleSendFile(mem); }}
                        >{m.channels_send_file()}{#if sendFileBlocked}<span class="menu-reason" id="member-file-why-{mem.member_pubkey}" aria-hidden="true">{sendFileBlocked}</span>{/if}</button>
                        {#if selectedPrivate}
                          <button
                            type="button"
                            role="menuitem"
                            tabindex="-1"
                            aria-disabled={browseBlocked ? 'true' : undefined}
                            aria-describedby={browseBlocked ? `member-library-why-${mem.member_pubkey}` : undefined}
                            onclick={(e) => { if (browseBlocked) return; closeCardMenu(e.currentTarget); openLibraryBrowser(mem); }}
                          >{m.channels_library_browse()}{#if browseBlocked}<span class="menu-reason" id="member-library-why-{mem.member_pubkey}" aria-hidden="true">{browseBlocked}</span>{/if}</button>
                        {/if}
                        <button
                          type="button"
                          role="menuitem"
                          tabindex="-1"
                          aria-disabled={dmBlocked ? 'true' : undefined}
                          aria-describedby={dmBlocked ? `member-dm-why-${mem.member_pubkey}` : undefined}
                          onclick={(e) => { if (dmBlocked) return; closeCardMenu(e.currentTarget); openPrivateChat(mem.member_pubkey, mem.nickname || roomMemberLabel(mem)); }}
                        >{m.channels_dm_message_privately()}{#if dmBlocked}<span class="menu-reason" id="member-dm-why-{mem.member_pubkey}" aria-hidden="true">{dmBlocked}</span>{/if}</button>
                        <button
                          type="button"
                          role="menuitem"
                          tabindex="-1"
                          disabled={addingFriend.includes(mem.member_pubkey) || friendRelation !== 'none'}
                          onclick={(e) => { closeCardMenu(e.currentTarget); handleAddFriend(mem); }}
                        >{friendRelation === 'mutual'
                          ? m.channels_friend_action_already()
                          : friendRelation === 'listed'
                            ? m.channels_friend_action_pending()
                            : friendRelation === 'incoming'
                              ? m.channels_friend_action_incoming()
                              : m.channels_add_friend()}</button>
                        <div class="menu-sep" role="separator"></div>
                        <!-- Two scopes, because the same person can be
                             tiresome in one room and worth reading in
                             another. A global ignore hides the per-room
                             item: narrowing it there would read as
                             "un-ignore", which is what the entry below is
                             for. -->
                        {#if ignoreScope !== 'global'}
                          <button
                            type="button"
                            role="menuitem"
                            tabindex="-1"
                            disabled={!selectedId}
                            onclick={(e) => { closeCardMenu(e.currentTarget); if (selectedId) toggleMemberIgnoreInChannel(mem.member_pubkey, selectedId, mem.nickname); }}
                          >{ignoreScope === 'room'
                            ? m.channels_unignore_room()
                            : m.channels_ignore_room()}</button>
                        {/if}
                        <button
                          type="button"
                          role="menuitem"
                          tabindex="-1"
                          onclick={(e) => {
                            closeCardMenu(e.currentTarget);
                            if (ignoreScope === 'global') toggleMemberIgnore(mem.member_pubkey, mem.nickname);
                            else void ignoreEverywhereSilently(mem.member_pubkey, mem.nickname);
                          }}
                        >{ignoreScope === 'global'
                          ? m.channels_unignore()
                          : m.channels_ignore_everywhere()}</button>
                        {#if (canModerate && (mem.banned || !isChannelOwner(mem))) || (selected.is_owner && !mem.banned && !selected.successor_id)}
                          <div class="menu-sep" role="separator"></div>
                        {/if}
                        {#if canModerate}
                          {#if mem.banned}
                            <button
                              type="button"
                              role="menuitem"
                              tabindex="-1"
                              disabled={moderationBusy}
                              aria-disabled={banBlocked ? 'true' : undefined}
                              aria-describedby={banBlocked ? `member-ban-why-${mem.member_pubkey}` : undefined}
                              onclick={(e) => { if (banBlocked) return; closeCardMenu(e.currentTarget); void handleUnban(selected.channel_id, mem.member_pubkey); }}
                            >{m.channels_unban()}{#if banBlocked}<span class="menu-reason" id="member-ban-why-{mem.member_pubkey}" aria-hidden="true">{banBlocked}</span>{/if}</button>
                          {:else if !isChannelOwner(mem)}
                            <button
                              type="button"
                              role="menuitem"
                              tabindex="-1"
                              class:menu-item-danger={!banBlocked}
                              disabled={moderationBusy}
                              aria-disabled={banBlocked ? 'true' : undefined}
                              aria-describedby={banBlocked ? `member-ban-why-${mem.member_pubkey}` : undefined}
                              onclick={(e) => { if (banBlocked) return; closeCardMenu(e.currentTarget); requestBan(mem); }}
                            >{m.channels_ban()}{#if banBlocked}<span class="menu-reason" id="member-ban-why-{mem.member_pubkey}" aria-hidden="true">{banBlocked}</span>{/if}</button>
                          {/if}
                        {/if}
                        {#if selected.is_owner && !mem.banned && !selected.successor_id}
                          {#if mem.moderator}
                            <button
                              type="button"
                              role="menuitem"
                              tabindex="-1"
                              disabled={moderationBusy}
                              onclick={(e) => { closeCardMenu(e.currentTarget); requestRemoveModerator(mem); }}
                            >{m.channels_remove_moderator()}</button>
                          {:else}
                            <button
                              type="button"
                              role="menuitem"
                              tabindex="-1"
                              disabled={moderationBusy}
                              onclick={(e) => { closeCardMenu(e.currentTarget); void handleAddModerator(selected.channel_id, mem.member_pubkey); }}
                            >{m.channels_add_moderator()}</button>
                          {/if}
                          {#if !transferPendingTo || transferPendingTo === mem.member_pubkey}
                            <button
                              type="button"
                              role="menuitem"
                              tabindex="-1"
                              class="menu-item-danger"
                              disabled={moderationBusy}
                              onclick={(e) => { closeCardMenu(e.currentTarget); requestTransfer(mem); }}
                            >{m.channels_transfer_ownership()}</button>
                          {/if}
                        {/if}
                      </div>
                    </details>
                  {/if}
                </li>
              {/each}
            </ul>
          {/if}
          {#if roomTransfers.length > 0}
            <section
              class="xfer-drawer"
              aria-label={m.channels_xfer_panel_title()}
              transition:fly={{ y: 24, duration: prefersReducedMotion.current ? 0 : 180 }}
            >
              <button
                type="button"
                class="xfer-drawer-head"
                aria-expanded={!xferCollapsed}
                aria-controls={xferCollapsed ? undefined : 'xfer-drawer-body'}
                title={xferCollapsed ? m.channels_xfer_show_panel() : m.channels_xfer_hide_panel()}
                onclick={() => (xferCollapsed = !xferCollapsed)}
              >
                <svg class="xfer-drawer-icon" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M5 13V3M2.5 5.5 5 3l2.5 2.5"/>
                  <path d="M11 3v10M8.5 10.5 11 13l2.5-2.5"/>
                </svg>
                <span class="members-label">{m.channels_xfer_panel_title()}</span>
                <span class="xfer-drawer-count">{roomTransfers.length}</span>
                {#if roomXferRate > 0}
                  <span class="xfer-drawer-rate">{formatLiveSpeed(roomXferRate)}</span>
                {/if}
                <svg class="xfer-drawer-chevron" class:flipped={xferCollapsed} viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="m4 6 4 4 4-4"/>
                </svg>
              </button>
              {#if !xferCollapsed}
                <!-- Polite, not assertive: an arriving offer is worth announcing
                     but must not cut across whatever is being read. The
                     per-second numbers are hidden from it; the progress bar
                     carries the figure for anyone who asks. -->
                <div id="xfer-drawer-body" class="xfer-drawer-body" aria-live="polite" transition:slide={{ duration: prefersReducedMotion.current ? 0 : 180 }}>
                  {#each roomTransfers as t (t.xfer_id)}
                    {@const tone = xferTone(t)}
                    {@const pct = xferPct(t)}
                    {@const rate = t.status === 'active' ? xferRate(xferSamples, t.xfer_id, xferNow) : 0}
                    {@const left = xferSecondsLeft(t.size, t.transferred, rate)}
                    {@const busy = respondingTo.includes(t.xfer_id)}
                    <article class="xfer-card tone-{tone}" transition:slide={{ duration: prefersReducedMotion.current ? 0 : 180 }}>
                      <div class="xfer-card-top">
                        <span class="xfer-dir" class:send={t.direction === 'send'} aria-hidden="true">
                          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                            {#if t.direction === 'send'}
                              <path d="M8 12.5v-9M4.5 7 8 3.5 11.5 7"/>
                            {:else}
                              <path d="M8 3.5v9M4.5 9 8 12.5 11.5 9"/>
                            {/if}
                          </svg>
                        </span>
                        <div class="xfer-text">
                          <span class="xfer-name" title={t.name}><bdi dir="auto">{t.name}</bdi></span>
                          <span class="xfer-meta">
                            {#if tone === 'moving' && t.transferred > 0}
                              {formatBytes(t.transferred)} / {formatBytes(t.size)}
                            {:else}
                              {formatBytes(t.size)}
                            {/if}
                          </span>
                        </div>
                      </div>
                      {#if t.direction === 'receive' && t.risky}
                        <p class="file-risk" role="note">
                          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                            <path d="M8 1.8 14.6 13.5H1.4z"/>
                            <path d="M8 6.2v3.4M8 11.6v.1"/>
                          </svg>
                          <span>{m.common_risky_file()}</span>
                        </p>
                      {/if}
                      <p class="xfer-status">{transferLabel(t)}</p>
                      {#if t.status === 'accepted' || t.status === 'active'}
                        <div
                          class="xfer-progress"
                          class:indeterminate={t.transferred === 0}
                          role="progressbar"
                          aria-label={t.name}
                          aria-valuemin="0"
                          aria-valuemax={t.size}
                          aria-valuenow={Math.min(t.transferred, t.size)}
                          aria-valuetext="{pct}%"
                        >
                          <div class="xfer-progress-fill" style="width: {pct}%"></div>
                        </div>
                        <div class="xfer-stats" aria-hidden="true">
                          {#if t.transferred === 0}
                            <span>{m.channels_xfer_starting()}</span>
                          {:else}
                            <span class="xfer-pct">{pct}%</span>
                            {#if rate > 0}
                              <span class="xfer-speed">{formatLiveSpeed(rate)}</span>
                            {/if}
                            {#if left !== null}
                              <span class="xfer-left">
                                {m.channels_xfer_time_left({ time: formatTimeLeft(left) })}
                              </span>
                            {/if}
                          {/if}
                        </div>
                      {/if}
                      {#if t.status === 'awaiting'}
                        <!-- Accepting while banned pulls room traffic we have no
                             business receiving, and the backend refuses it.
                             Denying stays open: that is how the offer clears. -->
                        <div class="xfer-actions two">
                          <button
                            type="button"
                            class="primary"
                            disabled={busy || selectedBanned}
                            onclick={() => handleRespondTransfer(t.xfer_id, true)}
                          >
                            {m.channels_xfer_accept()}
                          </button>
                          <button
                            type="button"
                            class="secondary"
                            disabled={busy}
                            onclick={() => handleRespondTransfer(t.xfer_id, false)}
                          >
                            {m.channels_xfer_decline()}
                          </button>
                        </div>
                      {:else if tone === 'moving'}
                        <div class="xfer-actions">
                          <button
                            type="button"
                            class="ghost xfer-cancel"
                            disabled={busy}
                            onclick={() => handleCancelTransfer(t.xfer_id)}
                          >
                            {m.common_cancel()}
                          </button>
                        </div>
                      {:else if t.status === 'complete' && t.direction === 'receive' && !isServer}
                        <div class="xfer-actions">
                          <button
                            type="button"
                            class="secondary"
                            onclick={() =>
                              void openChannelFilesFolder().catch((e) => toastError(translateError(e)))}
                          >
                            {m.chat_attach_show()}
                          </button>
                        </div>
                      {:else if t.status === 'complete' && t.direction === 'receive'}
                        <!-- Listed until dismissed: this is the only way to the file
                             from here. Dismissing leaves it on the server. -->
                        <div class="xfer-actions two">
                          <button
                            type="button"
                            class="secondary"
                            onclick={() =>
                              void saveChannelTransfer(t.xfer_id).catch((e) => toastError(translateError(e)))}
                          >
                            {m.server_save_to_computer()}
                          </button>
                          <button
                            type="button"
                            class="ghost"
                            onclick={() =>
                              void dismissChannelTransfer(t.xfer_id)
                                .then(() => channelTransferDismissed(t.xfer_id))
                                .catch((e) => toastError(translateError(e)))}
                          >
                            {m.common_dismiss()}
                          </button>
                        </div>
                      {/if}
                    </article>
                  {/each}
                </div>
              {/if}
            </section>
          {/if}
        </aside>
        </div>
      {/if}
    </div>
  {/if}
</div>

{#if previewRoom}
  {@const ch = previewRoom}
  {@const memberCount = directoryMemberCount(ch)}
  {@const listing = discoveredById.get(ch.channel_id)}
  {@const friendsHere = listing?.friends_present ?? 0}
  {@const joining = joiningIds.includes(ch.channel_id)}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="modal-overlay"
    bind:this={previewOverlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="room-preview-title"
    aria-describedby="room-preview-hint"
    tabindex="-1"
    onpointerdown={(e) => (previewBackdropPress = e.target === e.currentTarget)}
    onclick={(e) => {
      if (previewBackdropPress && e.target === e.currentTarget) previewId = null;
    }}
    onkeydown={onPreviewKey}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
  >
    <div
      class="modal-content room-preview"
      bind:this={previewEl}
      tabindex="-1"
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="modal-header dlg-header">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="hash" size={18} /></span>
        <div class="dlg-heading">
          <span id="room-preview-title" class="dlg-title room-preview-name"><bdi dir="auto">{ch.name}</bdi></span>
          <span class="dlg-subtitle">
            <span class="dlg-chip" class:success={ch.visibility !== 'private'}>{ch.visibility === 'private' ? m.channels_private_badge() : m.channels_public_badge()}</span>
          </span>
        </div>
        <button type="button" class="icon-close" onclick={() => (previewId = null)} title={m.common_close()} aria-label={m.common_close()}>
          <IconX size={15} />
        </button>
      </div>
      <div class="modal-body room-preview-body">
        {#if ch.topic.trim()}
          <p class="room-preview-topic"><bdi dir="auto">{ch.topic}</bdi></p>
        {/if}
        <ul class="room-preview-facts">
          {#if memberCount !== null}
            <li>{plural(memberCount, {
              one: () => m.channels_members_one({ count: memberCount }),
              oneShowsCount: true,
              few: () => m.channels_members_few({ count: memberCount }),
              other: () => m.channels_members_n({ count: memberCount }),
            })}</li>
          {:else}
            <li class="room-preview-unknown">{m.channels_preview_size_unknown()}</li>
          {/if}
          {#if friendsHere > 0}
            <li class="room-preview-friends">{plural(friendsHere, {
              one: () => m.channels_preview_friends_one({ count: friendsHere }),
              oneShowsCount: true,
              other: () => m.channels_preview_friends_other({ count: friendsHere }),
            })}</li>
          {/if}
          {#if listing?.listed_since}
            <li>{m.channels_preview_first_seen({ when: formatRelativeTime(listing.listed_since, presenceNow) })}</li>
          {/if}
          {#if isChannelLanguage(ch.language)}
            {@const languageName = channelLanguageName(ch.language)}
            <li class="room-preview-language">
              <img class="chan-flag" src={channelLanguageFlagSrc(ch.language)} alt="" />
              {m.channels_language_flag_title({ language: languageName })}
            </li>
          {/if}
          {#if ch.successor_id}
            <li>{m.channels_transferred_badge()}</li>
          {/if}
          {#if likelySpamIds.has(ch.channel_id)}
            <li class="room-preview-warn">{m.channels_likely_spam_title()}</li>
          {/if}
        </ul>
        <p class="room-preview-hint" id="room-preview-hint">{m.channels_preview_hint()}</p>
        {#if needsUsername}
          <p class="form-hint" id="room-preview-why">{m.channels_username_required()}</p>
        {/if}
      </div>
      <div class="room-preview-actions">
        <button type="button" class="ghost" onclick={() => (previewId = null)}>{m.common_close()}</button>
        <button
          type="button"
          class="primary room-preview-join"
          disabled={joining}
          aria-disabled={needsUsername ? 'true' : undefined}
          aria-describedby={needsUsername ? 'room-preview-why' : undefined}
          onclick={() => {
            if (!needsUsername) joinFromPreview(ch);
          }}
        >{joining ? m.channels_joining() : m.channels_join()}</button>
      </div>
    </div>
  </div>
{/if}

{#snippet rsTitle(icon: 'name' | 'topic' | 'language' | 'invite' | 'announce' | 'slow' | 'key' | 'succession' | 'delete', text: string)}
  <DialogCardTitle icon={RS_TITLE_ICONS[icon]} danger={icon === 'delete'}>{text}</DialogCardTitle>
{/snippet}

{#if selected?.is_owner && roomInfoOpen}
  <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
  <div
    class="modal-overlay"
    bind:this={roomSettingsOverlayEl}
    role="dialog"
    aria-modal="true"
    aria-labelledby="room-settings-title"
    tabindex="-1"
    onpointerdown={(e) => (roomSettingsBackdropPress = e.target === e.currentTarget)}
    onclick={(e) => {
      if (roomSettingsBackdropPress && e.target === e.currentTarget) requestCloseRoomSettings();
    }}
    onkeydown={onRoomSettingsKey}
    transition:fade={{ duration: prefersReducedMotion.current ? 0 : 150 }}
  >
    <div
      class="modal-content room-settings"
      bind:this={roomSettingsEl}
      tabindex="-1"
      transition:scale={{ start: 0.96, opacity: 0, duration: prefersReducedMotion.current ? 0 : 200 }}
    >
      <div class="modal-header dlg-header">
        <span class="dlg-avatar" aria-hidden="true"><DialogIcon name="hash" size={18} /></span>
        <div class="dlg-heading">
          <span id="room-settings-title" class="dlg-title">{m.channels_room_settings()}</span>
          <span class="dlg-subtitle">
            <span class="dlg-subtitle-text" title={selected.name}><bdi dir="auto">{selected.name}</bdi></span>
            <span class="dlg-chip" class:success={selected.visibility !== 'private'}>
              {selected.visibility === 'private' ? m.channels_private_badge() : m.channels_public_badge()}
            </span>
          </span>
        </div>
        <button type="button" class="icon-close" onclick={requestCloseRoomSettings} title={m.common_close()} aria-label={m.common_close()}>
          <IconX size={15} />
        </button>
      </div>
      <!-- Two columns, the room on the left and its rules on the right, with
           succession and deleting it across the foot: all of it on screen at
           once rather than a column long enough to scroll. -->
      <div class="modal-body room-settings-body">
        <div class="rs-col">
        {#if !selected.successor_id}
          <form
            class="succession-form"
            onsubmit={(e) => {
              e.preventDefault();
              void handleRename();
            }}
          >
            {@render rsTitle('name', m.channels_rename_title())}
            <p class="succession-hint">{m.channels_rename_hint()}</p>
            <div class="rename-row">
              <input
                bind:value={renameDraft}
                maxlength={CHANNEL_NAME_MAX}
                placeholder={m.channels_name_placeholder()}
                aria-label={m.channels_rename_title()}
                disabled={renaming}
              />
              <span class="name-count" class:over={renameTooLong} aria-hidden="true">{[...renameDraft].length}/{CHANNEL_NAME_MAX}</span>
              <button
                type="submit"
                disabled={renaming || renameTooLong || !renameDraft.trim() || renameDraft.trim() === selected.name}
              >{renaming ? m.channels_renaming() : m.channels_rename_save()}</button>
            </div>
            {#if renameTooLong}
              <p class="form-hint name-too-long" role="status">{m.channels_name_too_long_bytes()}</p>
            {/if}
          </form>
        {/if}
        <form
          class="moderation-form rs-fill"
          onsubmit={(e) => {
            e.preventDefault();
            handleSaveModeration();
          }}
        >
          {@render rsTitle('topic', m.channels_edit_moderation())}
          <!-- Labelled above, not only by a placeholder that goes once the
               field has text; counted like the name, against the same caps. -->
          <label class="succession-field">
            <span class="field-head">
              <span>{m.channels_topic_placeholder()}</span>
              <span class="name-count" aria-hidden="true">{[...editTopic].length}/64</span>
            </span>
            <input
              bind:value={editTopic}
              maxlength="64"
              oninput={() => (editingModeration = true)}
            />
          </label>
          <!-- Matches CHANNEL_WELCOME_MAX. The backend truncates past it
               rather than refusing, so a larger box silently ate half a
               long welcome. Bytes there, characters here, so non-ASCII
               can still be trimmed — but not by 2x. -->
          <label class="succession-field rs-grow">
            <span class="field-head">
              <span>{m.channels_welcome_placeholder()}</span>
              <span class="name-count" aria-hidden="true">{[...editWelcome].length}/256</span>
            </span>
            <textarea
              bind:value={editWelcome}
              maxlength="256"
              rows="3"
              oninput={() => (editingModeration = true)}
            ></textarea>
          </label>
          <button
            type="submit"
            class="moderation-save"
            disabled={moderationBusy || (editTopic === selected.topic && editWelcome === selected.welcome)}
          >
            {savingModeration ? m.channels_saving() : m.channels_save_moderation()}
          </button>
        </form>
        </div>
        <div class="rs-col">
        <div class="succession-form">
          {@render rsTitle('language', m.channels_language_label())}
          <p class="succession-hint" id="room-language-hint">{m.channels_language_hint()}</p>
          <ChannelLanguagePicker
            bind:value={roomLanguage}
            disabled={savingLanguage}
            describedby="room-language-hint"
            onchange={(v) => void handleLanguage(v)}
          />
        </div>
        <!-- The room's rules, one card of rows rather than a card each. -->
        <div class="succession-form rs-rules">
        <div class="rs-rule">
          {@render rsTitle('invite', m.channels_invite_policy_title())}
          <p class="succession-hint">{m.channels_invite_policy_hint()}</p>
          <ToggleSwitch
            bind:checked={inviteOwnerOnly}
            label={m.channels_invite_policy_label()}
            disabled={savingInvitePolicy}
            onchange={(v) => void handleInvitePolicy(v)}
          />
        </div>
        <div class="rs-rule">
          {@render rsTitle('announce', m.channels_announce_title())}
          <p class="succession-hint">{m.channels_announce_hint()}</p>
          <ToggleSwitch
            bind:checked={announceOnly}
            label={m.channels_announce_label()}
            disabled={savingAnnounce}
            onchange={(v) => void handleAnnounceOnly(v)}
          />
        </div>
        <div class="rs-rule">
          {@render rsTitle('slow', m.channels_slow_mode_title())}
          <p class="succession-hint">{m.channels_slow_mode_hint()}</p>
          <select
            class="rs-select"
            aria-label={m.channels_slow_mode_title()}
            disabled={savingSlowMode}
            value={String(selected.slow_mode_secs)}
            onchange={(e) => {
              const el = e.currentTarget;
              void handleSlowMode(Number(el.value)).then((saved) => {
                if (!saved && selected) restoreSelect(el, String(selected.slow_mode_secs));
              });
            }}
          >
            {#each SLOW_MODE_CHOICES as choice (choice)}
              <option value={String(choice)}>{slowModeLabel(choice)}</option>
            {/each}
          </select>
        </div>
        <!-- Only private rooms have a key worth rotating: a public
             room's comes from its address, so there is nothing to
             change it to. -->
        {#if selected.visibility === 'private'}
          <div class="rs-rule">
            {@render rsTitle('key', m.channels_rotate_title())}
            <p class="succession-hint">{m.channels_rotate_hint()}</p>
            <!-- `aria-disabled`, not `disabled`: the confirm hands focus back
                 here while the rotation it started is running, and a
                 disabled button would drop it to <body>. -->
            <button
              type="button"
              class="ghost danger"
              aria-disabled={rotatingKey || moderationBusy}
              onclick={() => {
                if (!rotatingKey && !moderationBusy) requestRotate();
              }}
            >
              {rotatingKey ? m.channels_rotating() : m.channels_rotate_btn()}
            </button>
          </div>
        {/if}
        </div>
        </div>
        <div class="rs-foot">
        <div class="succession-form" bind:this={successionEl}>
          {@render rsTitle('succession', m.channels_succession())}
          <p class="succession-hint">{m.channels_succession_hint()}</p>
          <label class="succession-field">
            <span>{m.channels_succession_who()}</span>
            <select
              disabled={moderationBusy}
              value={selected.successor_nominee}
              onchange={(e) => {
                const el = e.currentTarget;
                void handleNominee(el.value).then((saved) => {
                  if (!saved && selected) restoreSelect(el, selected.successor_nominee);
                });
              }}
            >
              <option value="">{m.channels_succession_none()}</option>
              {#each sortedMembers as mem (mem.member_pubkey)}
                {#if !mem.is_self && !mem.banned}
                  <option value={mem.member_pubkey}>
                    {roomMemberLabel(mem)}
                  </option>
                {/if}
              {/each}
            </select>
          </label>
          {#if selected.successor_nominee}
            <label class="succession-field">
              <span>{m.channels_succession_wait()}</span>
              <select
                aria-label={m.channels_succession_wait()}
                disabled={moderationBusy}
                value={String(selected.claim_after_days)}
                onchange={(e) => {
                  const el = e.currentTarget;
                  void handleNominee(selected.successor_nominee, Number(el.value)).then((saved) => {
                    if (!saved && selected) restoreSelect(el, String(selected.claim_after_days));
                  });
                }}
              >
                {#each CLAIM_WINDOWS as days (days)}
                  <option value={String(days)}>{m.channels_succession_days({ days })}</option>
                {/each}
              </select>
            </label>
          {/if}
        </div>
        <!-- Last, and the only irreversible control in the window. In the
             header it was one gap from Leave in the same red text. -->
        <div class="succession-form danger-zone">
          {@render rsTitle('delete', m.channels_delete())}
          <p class="succession-hint">{m.channels_delete_confirm_body({ name: selected.name })}</p>
          <button
            type="button"
            class="conv-action conv-delete"
            aria-disabled={deletingOwned}
            onclick={() => {
              if (!deletingOwned) requestDelete();
            }}
          >
            {deletingOwned ? m.channels_deleting() : m.channels_delete()}
          </button>
        </div>
        </div>
      </div>
    </div>
  </div>
{/if}

<ConfirmDialog
  bind:open={discardSettingsOpen}
  title={m.common_discard_title()}
  message={m.common_discard_message()}
  confirmLabel={m.common_discard()}
  cancelLabel={m.common_keep_editing()}
  danger
  onconfirm={closeRoomSettings}
/>

<ConfirmDialog
  bind:open={leaveOpen}
  title={m.channels_leave_confirm()}
  message={m.channels_leave_confirm_body({ name: leaveTarget?.name ?? '' })}
  confirmLabel={m.channels_leave()}
  danger
  onconfirm={handleLeave}
/>

<ConfirmDialog
  bind:open={transferOpen}
  title={m.channels_transfer_confirm()}
  message={aboutRoom(transferTarget, m.channels_transfer_confirm_body({ name: transferTarget?.label ?? '' }))}
  confirmLabel={m.channels_transfer_ownership()}
  danger
  onconfirm={handleTransfer}
/>

<ConfirmDialog
  bind:open={banOpen}
  title={m.channels_ban_confirm({ name: banTarget?.label ?? '' })}
  message={aboutRoom(
    banTarget,
    banTarget?.rotates ? m.channels_ban_confirm_body_rotates() : m.channels_ban_confirm_body(),
  )}
  confirmLabel={m.channels_ban()}
  danger
  onconfirm={confirmBan}
/>

<ConfirmDialog
  bind:open={demoteOpen}
  title={m.channels_remove_moderator_confirm({ name: demoteTarget?.label ?? '' })}
  message={aboutRoom(demoteTarget, m.channels_remove_moderator_confirm_body())}
  confirmLabel={m.channels_remove_moderator()}
  danger
  onconfirm={confirmRemoveModerator}
/>

<ConfirmDialog
  bind:open={claimOpen}
  title={m.channels_claim_confirm()}
  message={aboutRoom(claimTarget, m.channels_claim_confirm_body())}
  confirmLabel={m.channels_claim_ownership()}
  danger
  onconfirm={handleClaim}
/>

<ConfirmDialog
  bind:open={rotateOpen}
  title={m.channels_rotate_confirm()}
  message={aboutRoom(rotateTarget, m.channels_rotate_confirm_body())}
  confirmLabel={m.channels_rotate_btn()}
  danger
  onconfirm={handleRotateKey}
/>

<ConfirmDialog
  bind:open={forgetOpen}
  title={forgetTarget?.stored ? m.channels_forget_confirm() : m.channels_hide_listing_confirm()}
  message={forgetTarget?.stored
    ? m.channels_forget_confirm_body({ name: forgetTarget.name })
    : m.channels_hide_listing_confirm_body({ name: forgetTarget?.name ?? '' })}
  confirmLabel={forgetTarget?.stored ? m.channels_forget() : m.channels_hide_listing()}
  danger
  onconfirm={handleForget}
/>

<ConfirmDialog
  bind:open={deleteOpen}
  title={m.channels_delete_confirm()}
  message={m.channels_delete_confirm_body({ name: deleteTarget?.name ?? '' })}
  confirmLabel={m.channels_delete()}
  danger
  onconfirm={handleDeleteOwned}
/>

{#if librarySettingsRoom}
  <!-- One per room: a folder still being added, or a switch still being saved,
       must not draw its room's library in another's window. -->
  {#key librarySettingsRoom}
    <RoomLibrarySettingsDialog
      bind:open={librarySettingsOpen}
      channelId={librarySettingsRoom}
      onchange={(channelId, info) => (ownLibraryOpen = { ...ownLibraryOpen, [channelId]: info.open })}
    />
  {/key}
{/if}
{#if libraryBrowseMember}
  <RoomLibraryBrowser
    bind:open={libraryBrowseOpen}
    channelId={libraryBrowseMember.channelId}
    memberPubkey={libraryBrowseMember.pubkey}
    memberName={libraryBrowseMember.name}
  />
{/if}

<ConfirmDialog
  bind:open={removeElsewhereOpen}
  title={m.channels_deleted_elsewhere_confirm()}
  message={m.channels_deleted_elsewhere_confirm_body({ name: removeElsewhereTarget?.name ?? '' })}
  confirmLabel={m.channels_deleted_elsewhere_delete()}
  danger
  onconfirm={() => {
    if (removeElsewhereTarget) void answerDeletedElsewhere(removeElsewhereTarget.channel_id, true);
  }}
/>

<style>
  .page-header {
    flex-wrap: wrap;
    gap: 10px;
  }

  .header-title {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }

  .header-title h2 {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    margin: 0;
  }

  .header-count {
    font-size: var(--font-size-sm);
    font-weight: 500;
    color: var(--text-muted);
    white-space: nowrap;
  }

  /* Stretched: the spinner Discover holds makes it a hair taller. */
  .header-actions {
    display: flex;
    align-items: stretch;
    gap: 8px;
    flex-wrap: wrap;
    justify-content: flex-end;
  }

  .header-actions svg {
    flex-shrink: 0;
    width: 13px;
    height: 13px;
  }

  .label-stack {
    display: inline-grid;
  }

  /* Hidden by `visibility` so the unshown label still sizes the cell and
     stays out of the button's accessible name. */
  .label-alt {
    grid-area: 1 / 1;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    visibility: hidden;
  }

  .label-alt.shown {
    visibility: visible;
  }

  .header-actions .ghost.active-toggle {
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    color: var(--accent);
  }

  .channels-page {
    flex: 1;
    min-height: 0;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    padding: 12px 16px 16px;
    gap: 10px;
    --scroll-cover: var(--bg-primary);
  }

  .how-panel {
    flex-shrink: 0;
    background: var(--raised-bg);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
    padding: 0 16px;
  }

  .how-title {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: var(--font-size-sm);
    font-weight: 600;
    color: var(--text-primary);
    cursor: pointer;
    padding: 10px 0;
    list-style: none;
  }

  .how-title::-webkit-details-marker { display: none; }

  .how-title::after {
    content: '';
    width: 6px;
    height: 6px;
    border-right: 1.5px solid var(--text-muted);
    border-bottom: 1.5px solid var(--text-muted);
    transform: rotate(-45deg);
    transition: transform var(--transition-fast);
    flex-shrink: 0;
  }

  details[open] > .how-title::after {
    transform: rotate(45deg);
  }

  .how-lede,
  .how-limits {
    margin: 0 0 10px;
    font-size: var(--font-size-sm);
    line-height: 1.5;
    color: var(--text-muted);
    max-width: 52rem;
  }

  .how-lede { color: var(--text-secondary); }

  .how-more > summary svg { width: 16px; height: 16px; }

  /* Opens under the title it sits beside, so it grows toward the page rather
     than off the window's left edge. */
  .how-pop {
    position: absolute;
    top: calc(100% + 6px);
    inset-inline-start: 0;
    z-index: 20;
    width: 380px;
    max-width: calc(100vw - 32px);
    padding: 12px 14px 4px;
    background: var(--ctx-surface);
    border: 1px solid var(--ctx-border);
    border-radius: var(--radius-md);
    box-shadow: var(--ctx-shadow);
    animation: ctx-menu-in 0.12s ease-out;
  }

  .how-pop-title {
    margin: 0 0 6px;
    font-size: var(--font-size-sm);
    font-weight: 600;
    color: var(--text-primary);
  }

  .banner-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    flex-shrink: 0;
  }

  .dm-request-preview {
    display: block;
    margin-top: 2px;
    color: var(--text-muted);
    overflow-wrap: anywhere;
  }

  .banner-actions .dm-request-ignore {
    color: var(--text-muted);
  }

  .banner-actions .dm-request-ignore:hover:not(:disabled) {
    color: var(--danger);
  }

  .banner.dm-request-group {
    flex-direction: column;
    align-items: stretch;
    gap: 8px;
  }

  .dm-request-group-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }

  .dm-request-list {
    display: flex;
    flex-direction: column;
  }

  .dm-request-item {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px 12px;
    padding: 8px 0;
    border-top: 1px solid var(--border);
  }

  .banner {
    flex-shrink: 0;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 14px;
    border-radius: var(--radius-md);
    background: var(--bg-surface);
    border: 1px solid var(--border);
    font-size: var(--font-size-md);
  }

  .error-banner {
    border-color: color-mix(in srgb, var(--danger) 45%, var(--border));
    color: var(--badge-danger-text);
    background: color-mix(in srgb, var(--danger) 9%, var(--bg-secondary));
  }

  .add-form {
    flex-shrink: 0;
    background: var(--raised-bg);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
    padding: 14px 16px;
  }

  .add-form > :global(.dlg-card-title) {
    margin-bottom: 10px;
  }

  .add-form-inner {
    display: flex;
    gap: 10px;
    align-items: stretch;
    flex-wrap: wrap;
  }

  .add-form-inner input,
  .moderation-form input,
  .moderation-form textarea {
    flex: 1;
    min-width: 180px;
  }

  .join-input {
    font-family: var(--font-mono);
    letter-spacing: 0.2px;
  }

  /* One line of labelled fields, each as wide as what goes in it, that wraps
     where there is no room. All one height, whatever each is made of. */
  .create-fields {
    --field-height: 34px;
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 12px 14px;
  }

  .field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }

  .name-field {
    flex: 0 1 320px;
    min-width: 220px;
  }

  .field-label {
    font-size: var(--font-size-sm);
    font-weight: 500;
    color: var(--text-secondary);
  }

  .create-fields input:not([type='radio']),
  .create-fields > button,
  .create-fields :global(.lang-trigger),
  .visibility-choice {
    box-sizing: border-box;
    height: var(--field-height);
  }

  /* The count sits inside the box it counts. */
  .counted-input {
    position: relative;
    display: flex;
    min-width: 0;
  }

  .counted-input input {
    flex: 1;
    min-width: 0;
    padding-right: 52px;
  }

  .counted-input .name-count {
    position: absolute;
    top: 50%;
    right: 10px;
    transform: translateY(-50%);
    pointer-events: none;
  }

  .username-input {
    flex: 0 1 240px;
  }

  /* As the switch on the Feeds page looks. */
  .visibility-choice {
    display: inline-flex;
    gap: 2px;
    padding: 2px;
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: var(--bg-tertiary);
  }

  .visibility-choice label {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 0 12px;
    border-radius: calc(var(--radius-md) - 2px);
    color: var(--text-secondary);
    font-size: var(--font-size-sm);
    font-weight: 500;
    white-space: nowrap;
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast), box-shadow var(--transition-fast);
  }

  .visibility-choice label:hover {
    color: var(--text-primary);
  }

  .visibility-choice label.chosen {
    background: var(--bg-secondary);
    color: var(--text-primary);
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.18), inset 0 1px 0 var(--surface-highlight);
  }

  .visibility-choice label:has(input:focus-visible) {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  /* There for the keyboard and screen readers; the label is what is seen. */
  .visibility-choice input {
    position: absolute;
    inset: 0;
    margin: 0;
    opacity: 0;
    cursor: pointer;
  }

  .visibility-choice svg,
  .visibility-note svg {
    flex-shrink: 0;
    width: 14px;
    height: 14px;
  }

  .visibility-note {
    display: flex;
    gap: 8px;
    margin: 12px 0 0;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .visibility-note svg {
    margin-top: 1px;
    color: var(--text-muted);
  }

  .visibility-note.public svg {
    color: var(--warning);
  }

  .create-fields + .name-too-long {
    margin: 8px 0 0;
  }

  .name-count {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
    flex-shrink: 0;
  }

  .name-count.over,
  .form-hint.name-too-long {
    color: var(--danger);
  }

  /* Plain-length track widths rather than minmax() or clamp(): collapsing the
     list animates `grid-template-columns`, and browsers only interpolate that
     reliably when the track values are plain lengths. With minmax() the
     sidebar would jump.

     `--list-width` is measured from the workspace (see `listWidth`): 360px in
     a small window, growing with it to 440px. Names cap at 32 characters; at
     360px the name gets some 190px once the avatar, language flag, member
     count and door button have taken theirs, and at 440px a full name fits on
     one line. A name that does not fit wraps (see `.chan-title`) rather than
     being cut off. Sized to the window rather than to the rooms:
     a column that resized itself would do so repeatedly while Discover streams
     rooms in. The narrower members-open track is gone for the same reason — a
     name should not shorten because a roster opened beside it. */
  .workspace {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: var(--list-width, 360px) minmax(0, 1fr);
    gap: 10px;
    position: relative;
    transition: grid-template-columns var(--transition-slow) ease;
  }

  .workspace.list-snapping {
    transition: none;
  }

  /* Keep a zero-width members track while a room is open so the roster can
     ease in and out instead of popping. The list keeps its width either way. */
  .workspace.has-members {
    grid-template-columns: var(--list-width, 360px) minmax(0, 1fr) 0;
  }

  .workspace.members-open {
    grid-template-columns: var(--list-width, 360px) minmax(0, 1fr) 228px;
  }

  .workspace.list-collapsed {
    grid-template-columns: 0 minmax(0, 1fr);
  }

  .workspace.list-collapsed.has-members {
    grid-template-columns: 0 minmax(0, 1fr) 0;
  }

  .workspace.list-collapsed.members-open {
    grid-template-columns: 0 minmax(0, 1fr) 228px;
  }

  /* The column goes to zero but the grid gap does not, so pull the conversation
     back over it — otherwise the chat sits 10px right of everything above it. */
  .workspace.list-collapsed > .conversation-pane {
    margin-left: -10px;
  }

  .workspace.has-members:not(.members-open) > .conversation-pane {
    margin-right: -10px;
  }

  .conversation-pane {
    transition:
      margin-left var(--transition-slow) ease,
      margin-right var(--transition-slow) ease;
  }

  .list-pane {
    transition:
      opacity var(--transition-normal) ease,
      border-color var(--transition-normal) ease;
  }

  .workspace.list-collapsed > .list-pane {
    opacity: 0;
    border-color: transparent;
    pointer-events: none;
  }

  .list-pane,
  .conversation-pane,
  .members-pane {
    background: var(--bg-secondary);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    box-shadow: var(--raised-shadow);
    min-height: 0;
    min-width: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }

  .members-pane {
    transition:
      opacity var(--transition-slow) ease,
      border-color var(--transition-slow) ease;
  }

  .workspace.has-members:not(.members-open) .members-pane {
    opacity: 0;
    border-color: transparent;
    pointer-events: none;
  }

  .members-slot {
    min-width: 0;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
    position: relative;
  }

  .members-slot > .members-pane {
    flex: 1;
    min-height: 0;
  }

  /* The room is a nested well, not a third white card. List and members stay
     `--bg-secondary`; the transcript uses `--bg-tertiary` so white bubbles
     and the composer have a gray field to sit on. */
  .conversation-pane { background: var(--bg-tertiary); }

  :global([data-theme="dark"]) .conversation-pane { background: var(--bg-secondary); }

  .list-pane { padding: 0; }

  .list-search-header {
    padding: 10px 10px 9px;
    border-bottom: 1px solid var(--border);
    background: color-mix(in srgb, var(--bg-primary) 55%, var(--bg-secondary));
    flex-shrink: 0;
  }

  .list-search-header .search-wrap {
    margin: 0;
  }

  .list-search-header .search-input {
    padding: 7px 28px 7px 31px;
    border-radius: var(--radius-md);
    background: var(--bg-secondary);
    box-shadow: var(--shadow-sm);
  }

  :global([data-theme="dark"]) .list-search-header .search-input {
    background: var(--bg-input);
    box-shadow: none;
  }

  .list-search-header .search-input:focus {
    border-color: var(--accent);
    box-shadow: 0 0 0 2px var(--accent-halo);
  }

  .search-wrap {
    position: relative;
    margin: 2px 4px 8px;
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
    padding: 6px 26px 6px 30px;
    border: 1px solid var(--input-border);
    border-radius: var(--radius-pill);
    background: var(--bg-input);
    color: var(--text-primary);
    font-size: var(--font-size-sm);
    transition:
      border-color var(--transition-fast) ease,
      box-shadow var(--transition-fast) ease;
  }

  .search-input:placeholder-shown { padding-right: 58px; }

  /* The shortcut, said where it is used. Gone once the box has focus, which
     is all the shortcut does. */
  .search-kbd {
    position: absolute;
    right: 8px;
    top: 50%;
    transform: translateY(-50%);
    display: inline-flex;
    gap: 3px;
    pointer-events: none;
    transition: opacity var(--transition-fast) ease;
  }

  .search-kbd kbd {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 18px;
    height: 18px;
    padding: 0 4px;
    border: 1px solid var(--border);
    border-bottom-width: 2px;
    border-radius: var(--radius-sm);
    background: var(--bg-surface);
    color: var(--text-muted);
    font-family: inherit;
    font-size: 10px;
    font-weight: 600;
    line-height: 1;
  }

  .search-input:focus ~ .search-kbd { opacity: 0; }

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

  .search-clear:hover,
  .search-clear:focus-visible {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* The padding keeps a row scrolled into view (arrow keys, Tab, a join) clear
     of the sticky section header; sized to the tallest, Discover below Yours. */
  .list-scroll {
    flex: 1;
    min-height: 0;
    overflow: auto;
    padding: 6px 8px 10px;
    scroll-padding-top: 40px;
  }

  .list-scroll [role="list"] {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .list-empty { padding: 16px 10px; text-align: center; font-size: var(--font-size-sm); }

  /* Sized like the dock switcher's section labels, so the two lists read as
     one family. A fixed height keeps the header from growing when its action
     appears and disappears. */
  /* Sticky, so a long list still says which part of it is on screen. The
     pane's own colour hides the rows passing under it. */
  .list-section {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    min-height: 24px;
    margin: 6px 0 4px;
    padding: 4px 6px 4px 8px;
    position: sticky;
    top: 0;
    z-index: 1;
    background: var(--bg-secondary);
  }

  .list-section:first-child { margin-top: 0; }

  .list-section-label {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin: 0;
    font-size: var(--font-size-xs);
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--text-muted);
  }

  .list-section-count {
    min-width: 16px;
    padding: 1px 5px;
    border-radius: var(--radius-pill);
    background: var(--bg-tertiary);
    color: var(--text-secondary);
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0;
    line-height: 1.4;
    text-align: center;
    font-variant-numeric: tabular-nums;
  }

  /* Rooms you are in, then rooms you could join: a rule between the two kinds
     of list rather than one more header in the same run. */
  .discover-section.after-yours {
    margin-top: 12px;
    padding-top: 10px;
    border-top: 1px solid var(--border);
  }

  .list-section-action {
    font-size: var(--font-size-xs);
    font-family: inherit;
    padding: 2px 6px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-accent);
    cursor: pointer;
    white-space: nowrap;
  }

  .list-section-action:hover:not(:disabled),
  .list-section-action:focus-visible { background: var(--bg-hover); }

  .list-section-action:disabled { opacity: 0.5; cursor: wait; }

  .form-hint {
    margin: 0 0 10px;
    font-size: var(--font-size-md);
    color: var(--text-secondary);
  }

  .chan-row {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    text-align: left;
    padding: 2px 6px 2px 9px;
    border: 0;
    background: transparent;
    color: inherit;
    border-radius: var(--radius-md);
    /* Anchors the joining sweep below. */
    position: relative;
    transition: background-color var(--transition-fast) ease, box-shadow var(--transition-fast) ease;
  }

  .chan-row-main {
    display: flex;
    align-items: center;
    gap: 10px;
    flex: 1;
    min-width: 0;
    text-align: left;
    padding: 5px 2px;
    border: 0;
    background: transparent;
    color: inherit;
    cursor: pointer;
    transition: transform var(--transition-fast) ease;
  }

  /* Presses register before the network answers, so the row gives way under
     the pointer rather than looking inert until the join comes back. */
  .chan-row-main:active:not(:disabled) {
    transform: scale(0.985);
  }

  .chan-row-main:disabled {
    cursor: wait;
    /* Light: the sweep already says the row is busy, and dimming it further
       only makes the name harder to read while waiting. */
    opacity: 0.9;
  }

  /* A join waits on the network, so the row itself carries the wait. A sweep
     rather than a spinner, because a spinner needs room and would resize the
     button under the pointer that just clicked it. */
  .chan-row.joining {
    overflow: hidden;
  }

  .chan-row.joining::after {
    content: '';
    position: absolute;
    inset: 0;
    pointer-events: none;
    background: linear-gradient(
      90deg,
      transparent,
      color-mix(in srgb, var(--accent) 20%, transparent),
      transparent
    );
    animation: chan-joining-sweep 1.1s ease-in-out infinite;
  }

  @keyframes chan-joining-sweep {
    from { transform: translateX(-100%); }
    to   { transform: translateX(100%); }
  }

  /* Left as a still tint rather than nothing at all, so the row still reads
     as busy without moving. */
  @media (prefers-reduced-motion: reduce) {
    .chan-row.joining::after { animation: none; }
  }

  /* Joined: the room settles into Your rooms with a small drop and a wash of
     accent that fades into the selected row's own tint (the keyframes name only
     a start, so they end on whatever the row's background is). The avatar
     answers with a nudge and one ring, and the selection bar draws in. Under a
     second and a half end to end, and once: the class is gone by the next join. */
  .chan-row.just-joined {
    animation:
      chan-row-arrive 420ms cubic-bezier(0.2, 0.9, 0.3, 1.12) both,
      chan-row-wash 1.5s ease-out;
  }

  .chan-row.just-joined .chan-avatar {
    animation: chan-avatar-pop 560ms cubic-bezier(0.34, 1.5, 0.5, 1) 80ms both;
  }

  .chan-row.just-joined .chan-avatar::after {
    content: '';
    position: absolute;
    inset: -1px;
    border-radius: inherit;
    pointer-events: none;
    animation: chan-avatar-ring 900ms ease-out 180ms both;
  }

  .chan-row.just-joined.active::before {
    transform-origin: center;
    animation: chan-bar-draw 380ms cubic-bezier(0.2, 0.9, 0.3, 1) 140ms both;
  }

  @keyframes chan-row-arrive {
    from { opacity: 0; transform: translateY(-6px) scale(0.985); }
    to   { opacity: 1; transform: none; }
  }

  @keyframes chan-row-wash {
    from { background-color: color-mix(in srgb, var(--accent) 26%, transparent); }
  }

  @keyframes chan-avatar-pop {
    0%   { transform: scale(0.82); }
    100% { transform: scale(1); }
  }

  @keyframes chan-avatar-ring {
    from { box-shadow: 0 0 0 0 color-mix(in srgb, var(--accent) 55%, transparent); }
    to   { box-shadow: 0 0 0 9px color-mix(in srgb, var(--accent) 0%, transparent); }
  }

  @keyframes chan-bar-draw {
    from { transform: scaleY(0); }
    to   { transform: scaleY(1); }
  }

  /* Nothing moves; the wash alone still says which row is new. */
  @media (prefers-reduced-motion: reduce) {
    .chan-row.just-joined { animation: chan-row-wash 1.5s ease-out; }
    .chan-row.just-joined .chan-avatar,
    .chan-row.just-joined .chan-avatar::after,
    .chan-row.just-joined.active::before { animation: none; }
  }

  /* One control, centred. The member count used to sit stacked above it, which
     made the column two pills tall and left the row taller than its content. */
  .chan-door-col {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  /* Kept out of the way until the row is reached. Tidying the list is a rare
     errand next to joining, and a second permanent button in every row undoes
     the point of trimming the card down to a name and one action. It stays
     focusable so the keyboard can reach it, which is also what reveals it. */
  .chan-forget {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 26px;
    height: 26px;
    padding: 0;
    border-radius: var(--radius-pill);
    background: transparent;
    border: 1px solid transparent;
    color: var(--text-muted);
    opacity: 0;
    transition:
      opacity var(--transition-fast) ease,
      background-color var(--transition-fast) ease,
      border-color var(--transition-fast) ease,
      color var(--transition-fast) ease;
  }

  .chan-row:hover .chan-forget,
  .chan-row:focus-within .chan-forget {
    opacity: 1;
  }

  .chan-forget:hover:not(:disabled) {
    background: color-mix(in srgb, var(--danger) 12%, transparent);
    border-color: color-mix(in srgb, var(--danger) 35%, transparent);
    color: var(--danger);
  }

  .chan-forget.hide-listing:hover:not(:disabled) {
    background: var(--bg-hover);
    border-color: var(--border);
    color: var(--text-primary);
  }

  .chan-forget:focus-visible { opacity: 1; }

  .chan-forget svg {
    width: 14px;
    height: 14px;
  }

  .chan-forget:active:not(:disabled) { transform: scale(0.92); }

  @media (prefers-reduced-motion: reduce) {
    .chan-forget { transition: none; }
  }

  .chan-door {
    font-size: var(--font-size-xs);
    padding: 4px 11px;
    min-width: 54px;
    text-align: center;
    border-radius: var(--radius-sm);
    transition: transform var(--transition-fast) ease;
  }

  /* Raised crisp button at rest so Discover matches the rest of the app,
     filling solid accent once the row is reached where the click is headed. */
  .chan-join {
    background: var(--btn-bg);
    color: var(--text-accent);
    border: 1px solid color-mix(in srgb, var(--accent) 32%, var(--btn-border));
    box-shadow: var(--btn-shadow);
    font-weight: 600;
    transition:
      background-color var(--transition-fast) ease,
      border-color var(--transition-fast) ease,
      color var(--transition-fast) ease,
      box-shadow var(--transition-fast) ease,
      transform var(--transition-fast) ease;
  }

  .chan-row:hover .chan-join:not(:disabled),
  .chan-row.highlighted .chan-join:not(:disabled),
  .chan-join:focus-visible:not(:disabled) {
    background: var(--accent);
    border-color: var(--accent);
    color: var(--on-accent);
    box-shadow: 0 1px 3px color-mix(in srgb, var(--accent) 28%, transparent);
  }

  .chan-join:hover:not(:disabled) { background: var(--accent-hover); border-color: var(--accent-hover); }

  @media (hover: none) {
    .chan-join:not(:disabled) {
      background: var(--accent);
      border-color: var(--accent);
      color: var(--on-accent);
    }
  }

  .chan-door:active:not(:disabled) { transform: scale(0.94); }

  /* Plain text, not a chip. Bordered and filled it competed with the action
     button for the eye; the room's name should win that. */
  .chan-members {
    display: inline-flex;
    align-items: center;
    justify-content: flex-end;
    gap: 3px;
    min-width: 24px;
    flex-shrink: 0;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
    line-height: 1;
    transition: color var(--transition-fast) ease;
  }

  .chan-row:hover .chan-members,
  .chan-row.active .chan-members {
    color: var(--text-secondary);
  }

  .chan-members svg {
    width: 11px;
    height: 11px;
    flex-shrink: 0;
    opacity: 0.85;
  }

  .chan-row.moved .chan-name,
  .chan-row.moved .chan-avatar { opacity: 0.55; }
  .chan-row.likely-spam .chan-name,
  .chan-row.likely-spam .chan-avatar { opacity: 0.55; }

  /* Folded spam is a line under Discover, not a row: it is never a room. */
  .likely-spam-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 12px;
    font-size: var(--font-size-sm);
  }

  .chan-row:hover,
  .chan-row.highlighted { background: var(--bg-hover); }

  /* The search box keeps focus while its arrows steer, so the row carries the
     ring focus would otherwise have drawn. */
  .chan-row.highlighted { box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--accent) 55%, transparent); }

  /* Tabbing to a room rings the whole row, the shape that is picked, rather
     than the button inside it, whose outline the list's edge clipped. */
  .chan-row-main:focus-visible { outline: none; }

  .chan-row:has(> .chan-row-main:focus-visible) {
    background: var(--bg-hover);
    box-shadow: inset 0 0 0 2px var(--accent);
  }

  .row-more > summary:focus-visible {
    opacity: 1;
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  .chan-fav {
    display: inline-flex;
    flex-shrink: 0;
    margin-inline-start: -4px;
    color: var(--warning);
  }

  .chan-fav svg { width: 11px; height: 11px; }

  .chan-snooze {
    display: inline-flex;
    flex-shrink: 0;
    margin-inline-start: -4px;
    color: var(--text-muted);
  }

  .chan-snooze svg { width: 12px; height: 12px; }

  /* Hidden until the row is reached, softly visible on the active row so the
     options menu is discoverable without cluttering inactive rooms. */
  .row-more > summary {
    width: 24px;
    height: 24px;
    opacity: 0;
    transition:
      opacity var(--transition-fast) ease,
      background-color var(--transition-fast) ease;
  }

  .chan-row.active .row-more > summary { opacity: 0.55; }

  .chan-row:hover .row-more > summary,
  .chan-row:focus-within .row-more > summary,
  .row-more[open] > summary { opacity: 1; }

  /* With Leave inside it, the menu is the only way out of a room from the
     list, and a touch screen has no hover to reveal it. */
  @media (hover: none) {
    .row-more > summary,
    .chan-forget { opacity: 1; }
  }

  .chan-row.active {
    background: color-mix(in srgb, var(--accent) 11%, var(--bg-hover));
    box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--accent) 24%, transparent);
  }

  .chan-row.active::before {
    content: '';
    position: absolute;
    inset-block: 7px;
    inset-inline-start: 3px;
    width: 3px;
    border-radius: var(--radius-pill);
    background: var(--accent);
  }

  .chan-row.active .chan-name {
    color: var(--text-accent);
    font-weight: 600;
  }

  /* Filled accent with a white hash in the conversation header; in the list,
     three quiet tiers separate the active room, your other rooms, and Discover. */
  .chan-avatar {
    width: var(--avatar-size);
    height: var(--avatar-size);
    flex-shrink: 0;
    border-radius: var(--radius-sm);
    background: var(--accent);
    color: var(--on-accent);
    border: 1px solid color-mix(in srgb, var(--accent) 72%, var(--border));
    display: flex;
    align-items: center;
    justify-content: center;
    position: relative;
    transition:
      background-color var(--transition-fast) ease,
      border-color var(--transition-fast) ease,
      color var(--transition-fast) ease,
      box-shadow var(--transition-fast) ease;
  }

  .chan-avatar svg { width: 14px; height: 15px; }

  .chan-row .chan-avatar {
    width: var(--avatar-size-compact);
    height: var(--avatar-size-compact);
    border-radius: 7px;
    background: color-mix(in srgb, var(--accent) 12%, var(--bg-secondary));
    color: var(--text-accent);
    border-color: color-mix(in srgb, var(--accent) 24%, transparent);
  }

  .chan-row .chan-avatar svg { width: 13px; height: 14px; }

  .chan-row:not(.discover):hover .chan-avatar {
    background: color-mix(in srgb, var(--accent) 18%, var(--bg-secondary));
    border-color: color-mix(in srgb, var(--accent) 36%, transparent);
  }

  .chan-row.active .chan-avatar,
  .chan-row.active:hover .chan-avatar {
    background: var(--accent);
    border-color: color-mix(in srgb, var(--accent) 75%, var(--border));
    color: var(--on-accent);
    box-shadow: 0 1px 3px color-mix(in srgb, var(--accent) 28%, transparent);
  }

  /* Not joined yet: a calm neutral mark so your rooms and the ones on offer
     read apart before any heading is read, warming to accent on hover. */
  .chan-row.discover .chan-avatar {
    background: var(--bg-tertiary);
    color: var(--text-secondary);
    border-color: var(--border);
  }

  .chan-row.discover:hover .chan-avatar,
  .chan-row.discover.highlighted .chan-avatar {
    background: color-mix(in srgb, var(--accent) 14%, var(--bg-secondary));
    border-color: color-mix(in srgb, var(--accent) 36%, transparent);
    color: var(--text-accent);
  }

  .chan-avatar.sm { width: var(--avatar-size-compact); height: var(--avatar-size-compact); }
  .chan-avatar.sm svg { width: 13px; height: 14px; }

  /* The only thing on the row that says a room is private, now that the badge
     under the name is gone. */
  .lock-dot {
    position: absolute;
    bottom: -2px;
    right: -2px;
    width: 13px;
    height: 13px;
    border-radius: 50%;
    background: var(--bg-secondary);
    color: var(--text-secondary);
    display: grid;
    place-items: center;
    box-shadow: 0 0 0 1px var(--border);
  }

  .lock-dot svg { width: 8px; height: 8px; }

  /* The name is the only thing that gives way when the row is tight, and it
     gives way by wrapping rather than being cut off: a room is picked by its
     name, and two rooms sharing a long prefix were indistinguishable once
     ellipsised. Names cap at 32 characters, so even the narrowest list takes
     two lines. The count is two glyphs, and hiding it would make a busy room
     look empty. */
  .chan-title {
    flex: 1;
    min-width: 0;
    line-height: 1.3;
  }

  /* Regular until something is waiting, so the rooms worth opening stand out
     by shape as well as by their pill. A quiet room's backlog stays regular,
     matching its grey pill. */
  .chan-name {
    font-weight: 500;
    overflow-wrap: anywhere;
  }

  .chan-row.has-unread .chan-name {
    font-weight: 700;
  }

  /* Inline after the last word, so it follows the name onto a second line. */
  .chan-flag {
    display: inline-block;
    width: 14px;
    height: 14px;
    margin-inline-start: 6px;
    vertical-align: -2px;
    border-radius: 50%;
    box-shadow: 0 0 0 1px color-mix(in srgb, var(--text-primary) 14%, transparent);
  }

  .chan-row.moved .chan-flag { opacity: 0.55; }

  .chan-moved-badge {
    margin-inline-start: 6px;
    vertical-align: 1px;
  }

  /* Something new in the room: the badge pops on its first message and gives
     a small bounce on each one after, so the list says where the conversation
     moved without anything flashing. */
  .unread.bump {
    animation: unread-bump 460ms cubic-bezier(0.34, 1.6, 0.5, 1);
  }

  @keyframes unread-bump {
    0%   { transform: scale(0.7); }
    100% { transform: scale(1); }
  }

  /* Found by the walk still running: it eases into Discover. */
  .chan-row.fresh-listing {
    animation: chan-listing-in 360ms ease-out;
  }

  @keyframes chan-listing-in {
    from { opacity: 0; transform: translateY(4px); }
  }

  @media (prefers-reduced-motion: reduce) {
    .unread.bump { animation: none; }
    .chan-row.fresh-listing { animation: chan-listing-fade 360ms ease-out; }
  }

  @keyframes chan-listing-fade {
    from { opacity: 0; }
  }

  /* A silenced room still counts its unread, it just stops shouting about it. */
  .unread.silenced {
    background: var(--bg-tertiary);
    color: var(--text-secondary);
  }

  .unread-at {
    margin-inline-end: 1px;
    font-weight: 800;
  }

  /* A room arrives as a movement rather than in a single frame. That matters
     most with the list collapsed, where walking into a room slides the columns
     as well: without this the room lands instantly while they are still moving,
     which reads as a flash. Timed to the column transition so the two settle
     together.

     On the children, not the pane: the pane itself never unmounts, so an
     animation there would only ever run once. Everything a room draws mounts
     together, so the set arrives as one movement — and the same rule carries
     the way back out, plus any banner or panel that turns up mid-session. */
  @keyframes room-in {
    from { opacity: 0; transform: translateY(6px); }
    to   { opacity: 1; transform: none; }
  }

  .conversation-pane > * {
    animation: room-in var(--transition-slow) ease both;
  }

  /* A midpoint between the white panel and the deeper transcript well. It
     remains distinct in both themes without returning to a white slab. */
  .conv-header {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
    box-shadow: var(--shadow-sm);
    position: relative;
    z-index: 1;
    flex-shrink: 0;
    flex-wrap: wrap;
  }

  .conv-heading {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 4px;
    flex: 1;
    min-width: 0;
  }
  .conv-title {
    display: flex;
    align-items: center;
    gap: 7px;
    max-width: 100%;
    min-width: 0;
  }

  /* Wraps like the list's names rather than being cut off. */
  .conv-heading h3 {
    margin: 0;
    min-width: 0;
    font-size: var(--font-size-base);
    font-weight: 650;
    line-height: 1.2;
    overflow-wrap: anywhere;
  }

  .conv-flag {
    flex-shrink: 0;
    width: 15px;
    height: 15px;
    border-radius: 50%;
    box-shadow: 0 0 0 1px color-mix(in srgb, var(--text-primary) 14%, transparent);
  }

  .topic {
    margin: 0;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .topic.has-topic {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 100%;
    min-width: 0;
    padding: 3px 9px 3px 8px;
    border-radius: var(--radius-pill);
    background: var(--bg-tertiary);
    border: 1px solid var(--border);
    color: var(--text-secondary);
  }

  .topic.has-topic bdi {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .topic-mark {
    color: var(--accent);
    font-weight: 700;
    font-size: var(--font-size-sm);
    line-height: 1;
    flex-shrink: 0;
  }

  .conv-actions {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
    flex-wrap: wrap;
    margin-left: auto;
  }

  /* Status lights, not controls: by the room's name, at the name's size, and
     with no hover or pointer, so they cannot be mistaken for the buttons. */
  .conv-status {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    flex-shrink: 0;
  }

  .enc-lock {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    color: var(--text-muted);
    cursor: default;
    flex-shrink: 0;
  }

  .enc-lock svg { width: 15px; height: 15px; }

  .conv-actions-sep {
    width: 1px;
    align-self: center;
    height: 18px;
    margin: 0 3px;
    background: var(--border);
    flex-shrink: 0;
  }

  .conv-action {
    padding: 5px 12px;
    font-size: var(--font-size-sm);
    border-radius: var(--radius-pill);
  }

  button.conv-action:not(.conv-delete) {
    background: var(--btn-bg);
    color: var(--text-primary);
    border: 1px solid var(--btn-border);
    box-shadow: var(--btn-shadow);
  }

  button.conv-action:not(.conv-delete):hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
    border-color: color-mix(in srgb, var(--btn-border) 72%, var(--text-muted));
  }

  .conv-action[aria-disabled='true'] {
    opacity: 0.5;
    cursor: not-allowed;
  }

  /* Plain at rest: tinted red beside Copy invite, it was the loudest thing in
     the header for the action least often wanted. Red once the pointer or
     focus is on it, and it still asks before it goes. */
  button.conv-action.conv-leave {
    color: var(--text-secondary);
    font-weight: 500;
  }

  button.conv-action.conv-leave:hover:not(:disabled),
  button.conv-action.conv-leave:focus-visible {
    background: color-mix(in srgb, var(--danger) 10%, var(--btn-bg));
    border-color: color-mix(in srgb, var(--danger) 40%, var(--btn-border));
    color: var(--danger);
  }

  .conv-delete {
    background: var(--danger);
    border-color: var(--danger);
    color: var(--on-danger);
    font-weight: 600;
    align-self: flex-start;
  }

  .conv-delete:hover:not(:disabled) { background: var(--danger-hover); }

  /* Room settings window, laid out like the Library's Share Folders one. */
  .modal-overlay {
    position: fixed;
    inset: 0;
    z-index: 10000;
    background: var(--overlay-bg);
    display: flex;
    align-items: center;
    justify-content: center;
  }

  .modal-content {
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: inset 0 1px 0 var(--surface-highlight), var(--shadow-lg);
    display: flex;
    flex-direction: column;
    max-height: 85vh;
  }

  .modal-content:focus {
    outline: none;
  }

  .room-settings {
    width: min(980px, calc(100vw - 2rem));
    max-height: calc(100vh - 3rem);
  }

  .room-preview {
    width: min(420px, calc(100vw - 2rem));
  }

  .room-preview-name {
    overflow-wrap: anywhere;
  }

  .room-preview-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 16px;
    overflow-y: auto;
  }

  .room-preview-topic {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .room-preview-facts {
    display: flex;
    flex-direction: column;
    gap: 4px;
    margin: 0;
    padding: 0;
    list-style: none;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .room-preview-facts:empty { display: none; }

  .room-preview-language .chan-flag {
    margin-inline: 0 6px;
  }

  .room-preview-warn { color: var(--warning); }
  .room-preview-unknown { color: var(--text-muted); }
  .room-preview-friends { color: var(--accent); font-weight: 500; }

  .room-preview-hint {
    margin: 0;
    font-size: var(--font-size-sm);
    color: var(--text-muted);
  }

  .room-preview-body .form-hint { margin: 0; }

  .room-preview-actions {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 12px 16px;
    border-top: 1px solid var(--border);
  }

  .room-preview-actions button[aria-disabled='true'] {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
  }

  .modal-title {
    font-weight: 600;
    font-size: var(--font-size-lg);
  }

  /* Still scrolls in a window too short for it, but a usual one shows it all. */
  .room-settings-body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    align-content: start;
    gap: 12px;
    padding: 16px;
    background: var(--bg-primary);
  }

  .rs-col {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
  }

  /* The topic card takes what height the left column has spare, and gives it
     to the welcome box, so the two columns end level whatever the right one
     holds (a private room's key row, say). */
  .room-settings-body .rs-fill {
    flex: 1 1 auto;
  }

  .rs-fill .rs-grow {
    flex: 1 1 auto;
  }

  .rs-fill .rs-grow textarea {
    flex: 1 1 auto;
    min-height: 4.5em;
  }

  .room-settings-body .rs-rules {
    gap: 0;
    padding: 0;
  }

  .rs-rule {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 14px 14px;
  }

  .rs-rule + .rs-rule {
    border-top: 1px solid var(--border);
  }

  .rs-select {
    align-self: flex-start;
    min-width: 12rem;
  }

  .rs-foot {
    grid-column: 1 / -1;
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
    align-items: start;
  }

  @media (max-width: 760px) {
    .room-settings-body,
    .rs-foot {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  /* Cards rather than the full-width ruled bands these forms draw by default. */
  .room-settings-body :is(.succession-form, .moderation-form) {
    flex-shrink: 0;
    background: var(--raised-bg);
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-md);
    box-shadow: var(--raised-shadow);
  }

  .room-settings-body .moderation-form {
    padding: 12px 14px 14px;
    gap: 10px;
  }

  .room-settings-body .danger-zone {
    border-color: color-mix(in srgb, var(--danger) 30%, var(--border));
  }

  /* Busy rather than `disabled`, so focus can come back to them; this is the
     look `disabled` would have given. */
  .room-settings-body button[aria-disabled='true'] {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .back-btn { display: none; }

  .icon-btn {
    width: 32px;
    height: 32px;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 0;
    transition:
      background-color var(--transition-fast) ease,
      color var(--transition-fast) ease,
      transform var(--transition-fast) ease;
  }

  .icon-btn:hover,
  .icon-btn:focus-visible {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .icon-btn.on {
    background: color-mix(in srgb, var(--accent) 12%, transparent);
    color: var(--accent);
  }

  .icon-btn:active { transform: scale(0.94); }

  .icon-btn svg { width: 18px; height: 18px; }

  .successor-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 14px;
    border-bottom: 1px solid color-mix(in srgb, var(--warning) 40%, var(--border));
    background: color-mix(in srgb, var(--warning) 12%, transparent);
    font-size: var(--font-size-md);
    color: var(--badge-warning-text);
    flex-shrink: 0;
  }

  /* A suggestion, not a warning. */
  .successor-banner.successor-prompt {
    border-bottom-color: color-mix(in srgb, var(--accent) 35%, var(--border));
    background: color-mix(in srgb, var(--accent) 9%, transparent);
    color: var(--text-primary);
  }

  /* News, not a warning: the accent wash the successor suggestion uses. */
  .offers-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 14px;
    border-bottom: 1px solid color-mix(in srgb, var(--accent) 35%, var(--border));
    background: color-mix(in srgb, var(--accent) 9%, transparent);
    font-size: var(--font-size-md);
    color: var(--text-primary);
    flex-shrink: 0;
  }

  .key-behind-banner {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 8px 14px;
    border-bottom: 1px solid color-mix(in srgb, var(--danger) 40%, var(--border));
    background: color-mix(in srgb, var(--danger) 10%, transparent);
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
    flex-shrink: 0;
  }

  .key-behind-banner strong {
    font-size: var(--font-size-md);
    color: var(--text-primary);
  }

  .key-behind-banner.newer-banner {
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }

  .newer-text {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .newer-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .newer-result {
    font-size: var(--font-size-sm);
    color: var(--text-muted);
  }

  /* Transfers live at the foot of the members pane, beside the people they
     are with. `margin-top: auto` keeps it there when the roster above is a
     one-line placeholder rather than the list that would push it down. */
  .xfer-drawer {
    margin-top: auto;
    flex-shrink: 0;
    display: flex;
    flex-direction: column;
    max-height: 62%;
    min-height: 0;
    border-top: 1px solid var(--border);
    background: var(--bg-surface);
    box-shadow: var(--shadow-up-sm);
  }

  .xfer-drawer-head {
    display: flex;
    align-items: center;
    gap: 6px;
    width: 100%;
    padding: 9px 12px;
    border: 0;
    border-radius: 0;
    background: transparent;
    color: var(--text-muted);
    text-align: start;
    flex-shrink: 0;
  }

  .xfer-drawer-head:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .xfer-drawer-head:focus-visible { outline-offset: -2px; }

  .xfer-drawer-icon {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
  }

  .xfer-drawer-count {
    margin-right: auto;
    min-width: 18px;
    height: 18px;
    padding: 0 5px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--text-muted) 16%, transparent);
    color: var(--text-secondary);
    font-size: var(--font-size-xs);
    font-weight: 600;
    line-height: 18px;
    text-align: center;
    font-variant-numeric: tabular-nums;
  }

  .xfer-drawer-rate {
    font-size: var(--font-size-xs);
    font-weight: 600;
    color: var(--accent);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .xfer-drawer-chevron {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
    transition: transform var(--transition-slow) ease;
  }

  .xfer-drawer-chevron.flipped { transform: rotate(180deg); }

  .xfer-drawer-body {
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px;
    background: var(--bg-primary);
  }

  /* Same card as a friend chat's file attachment: corners, padding, lift. */
  .xfer-card {
    display: flex;
    flex-direction: column;
    gap: 7px;
    padding: 12px;
    border: 1px solid var(--raised-border);
    border-radius: var(--radius-lg);
    background: var(--raised-bg);
    box-shadow: var(--raised-shadow);
    flex-shrink: 0;
  }

  /* An offer waiting on the user is the only card that needs to be noticed;
     the rest are progress the user already knows about. */
  .xfer-card.tone-awaiting {
    border-color: color-mix(in srgb, var(--accent) 45%, var(--border));
    background: color-mix(in srgb, var(--accent) 7%, var(--bg-secondary));
    box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 10%, transparent);
  }

  .xfer-card.tone-ended { opacity: 0.75; }

  .xfer-card-top {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
  }

  .xfer-dir {
    flex-shrink: 0;
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    display: grid;
    place-items: center;
    background: color-mix(in srgb, var(--success) 14%, transparent);
    color: var(--success);
  }

  .xfer-dir.send {
    background: color-mix(in srgb, var(--accent) 14%, transparent);
    color: var(--accent);
  }

  .xfer-card.tone-failed .xfer-dir {
    background: color-mix(in srgb, var(--danger) 12%, transparent);
    color: var(--danger);
  }

  .xfer-dir svg {
    width: 15px;
    height: 15px;
  }

  .xfer-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
    flex: 1;
  }

  .xfer-name {
    font-size: var(--font-size-md);
    font-weight: 600;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .xfer-meta {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }

  .xfer-status {
    margin: 0;
    font-size: var(--font-size-sm);
    line-height: 1.35;
    color: var(--text-secondary);
    overflow-wrap: anywhere;
  }

  .xfer-card.tone-done .xfer-status { color: var(--success); }
  .xfer-card.tone-failed .xfer-status { color: var(--danger); }

  .xfer-progress {
    position: relative;
    height: 6px;
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--text-muted) 22%, transparent);
    overflow: hidden;
  }

  /* Reports arrive about once a second; easing over most of that makes the
     bar glide instead of stepping. */
  .xfer-progress-fill {
    height: 100%;
    border-radius: inherit;
    background: linear-gradient(90deg, var(--accent), color-mix(in srgb, var(--accent) 65%, #fff));
    transition: width 900ms linear;
  }

  /* Accepted but nothing through yet: movement says it is working without
     claiming a figure. */
  .xfer-progress.indeterminate .xfer-progress-fill { display: none; }

  .xfer-progress.indeterminate::after {
    content: '';
    position: absolute;
    inset: 0 auto 0 0;
    width: 35%;
    border-radius: inherit;
    background: var(--accent);
    opacity: 0.7;
    animation: xfer-indeterminate 1.3s ease-in-out infinite;
  }

  @keyframes xfer-indeterminate {
    from { transform: translateX(-100%); }
    to { transform: translateX(290%); }
  }

  .xfer-stats {
    display: flex;
    align-items: baseline;
    gap: 8px;
    margin-top: -2px;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .xfer-pct {
    font-weight: 600;
    color: var(--text-primary);
  }

  .xfer-speed {
    font-weight: 600;
    color: var(--accent);
  }

  .xfer-left {
    margin-left: auto;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .xfer-actions {
    display: flex;
    gap: 6px;
  }

  .xfer-actions button {
    flex: 1;
    min-width: 0;
    padding: 5px 10px;
    font-size: var(--font-size-sm);
    font-weight: 600;
  }

  .xfer-actions button.xfer-cancel {
    border-color: color-mix(in srgb, var(--danger) 35%, var(--border));
    color: var(--danger);
  }

  .xfer-actions button.xfer-cancel:hover:not(:disabled) {
    background: color-mix(in srgb, var(--danger) 10%, transparent);
    color: var(--danger);
  }

  .members-toggle { position: relative; }

  .library-btn { position: relative; }
  .library-btn.shared { color: var(--accent); }
  .library-dot {
    position: absolute;
    top: 4px;
    right: 4px;
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--success);
    box-shadow: 0 0 0 2px var(--bg-tertiary);
    pointer-events: none;
  }

  .toggle-badge {
    position: absolute;
    top: 1px;
    right: 1px;
    min-width: 15px;
    height: 15px;
    padding: 0 4px;
    border-radius: var(--radius-pill);
    background: var(--accent);
    color: var(--on-accent);
    font-size: var(--font-size-2xs);
    font-weight: 700;
    line-height: 15px;
    text-align: center;
    box-shadow: 0 0 0 2px var(--bg-tertiary);
    pointer-events: none;
  }

  .succession-form {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px 14px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
  }

  .rename-row {
    display: flex;
    align-items: center;
    gap: 8px;
  }

  .rename-row input {
    flex: 1;
    min-width: 0;
  }

  .succession-title {
    margin: 0;
    font-size: var(--font-size-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .succession-hint {
    margin: -4px 0 0;
    font-size: var(--font-size-sm);
    line-height: 1.45;
    color: var(--text-secondary);
  }

  .succession-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: var(--font-size-sm);
    font-weight: 500;
    color: var(--text-secondary);
  }

  .succession-field select {
    font-weight: 400;
    color: var(--text-primary);
  }

  .field-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
  }

  .succession-field :is(input, textarea) {
    font-weight: 400;
    color: var(--text-primary);
  }

  .succession-field textarea {
    resize: vertical;
  }

  .moderation-save {
    align-self: flex-start;
  }

  .welcome-banner {
    padding: 8px 14px;
    border-bottom: 1px solid color-mix(in srgb, var(--accent) 18%, var(--border));
    background: color-mix(in srgb, var(--accent) 8%, var(--bg-tertiary));
    font-size: var(--font-size-sm);
    color: var(--text-primary);
    line-height: 1.45;
    flex-shrink: 0;
    max-height: 4.8em;
    overflow: auto;
  }

  .welcome-banner {
    display: flex;
    align-items: flex-start;
    gap: 8px;
  }

  .welcome-banner p {
    flex: 1;
    min-width: 0;
    margin: 0;
  }

  .welcome-toggle {
    flex-shrink: 0;
    width: 22px;
    height: 22px;
    padding: 0;
    border: none;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-secondary);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
  }

  .welcome-toggle:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .welcome-toggle:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  .welcome-toggle svg { width: 14px; height: 14px; }

  :global([data-theme="dark"]) .welcome-banner {
    background: color-mix(in srgb, var(--accent) 8%, var(--bg-secondary));
  }

  .moderation-form {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
    flex-shrink: 0;
  }

  .room-notice {
    margin: 0;
    padding: 8px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--font-size-sm);
    line-height: 1.45;
    flex-shrink: 0;
  }

  .room-search {
    display: flex;
    gap: 8px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
    flex-shrink: 0;
  }

  .room-search input { flex: 1; min-width: 0; }

  .room-search-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    width: 30px;
    padding: 0;
    border: 1px solid transparent;
    background: transparent;
    color: var(--text-muted);
  }

  .room-search-close:hover {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  /* Capped rather than flexible: the transcript below stays the main event, and
     a long hit list scrolls within its own band. */
  .search-results {
    flex-shrink: 0;
    max-height: 33%;
    overflow: auto;
    border-bottom: 1px solid var(--border);
    background: var(--bg-secondary);
  }

  .search-hit {
    display: flex;
    align-items: baseline;
    gap: 8px;
    padding: 7px 14px;
    font-size: var(--font-size-sm);
    width: 100%;
    text-align: left;
    border: 0;
    background: transparent;
    color: inherit;
    font-family: inherit;
    cursor: pointer;
  }

  .search-hit:hover,
  .search-hit:focus-visible {
    background: var(--bg-hover);
  }

  .search-hit + .search-hit {
    border-top: 1px solid color-mix(in srgb, var(--border) 50%, transparent);
  }

  .search-hit-who {
    font-weight: 600;
    color: var(--text-secondary);
    flex-shrink: 0;
    max-width: 30%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .search-hit-text {
    flex: 1;
    min-width: 0;
    color: var(--text-primary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .search-hit-mark {
    background: color-mix(in srgb, var(--accent) 22%, transparent);
    color: inherit;
    border-radius: 2px;
    padding: 0 1px;
    font-weight: 600;
  }

  .search-hit-when {
    color: var(--text-muted);
    flex-shrink: 0;
    font-size: var(--font-size-xs);
  }

  .transcript {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    /* Anchors the welcome card. */
    position: relative;
  }

  /* The welcome on joining a room: a card that rises in a beat after the room
     has drawn, its badge answering with a ring and a few sparks, then lifts
     away on its own (`JOIN_WELCOME_MS`). Above the transcript, never in it, and
     letting every click through. */
  .join-welcome-wrap {
    position: absolute;
    inset-inline: 0;
    top: 14px;
    z-index: 5;
    display: flex;
    justify-content: center;
    padding: 0 16px;
    pointer-events: none;
  }

  .join-welcome {
    display: flex;
    align-items: center;
    gap: 12px;
    max-width: min(440px, 100%);
    padding: 10px 18px 10px 10px;
    border: 1px solid color-mix(in srgb, var(--accent) 30%, var(--border));
    border-radius: var(--radius-pill);
    background: color-mix(in srgb, var(--accent) 6%, var(--bg-surface));
    box-shadow: var(--shadow-lg);
    animation: join-welcome-in 520ms cubic-bezier(0.2, 0.9, 0.3, 1.15) 260ms backwards;
  }

  .join-welcome-badge {
    position: relative;
    flex-shrink: 0;
    width: 36px;
    height: 36px;
    border-radius: 50%;
    background: var(--accent);
    color: var(--on-accent);
    display: flex;
    align-items: center;
    justify-content: center;
    animation: join-badge-pop 600ms cubic-bezier(0.34, 1.5, 0.5, 1) 380ms backwards;
  }

  .join-welcome-badge svg {
    width: 17px;
    height: 17px;
  }

  .join-welcome-ring {
    position: absolute;
    inset: 0;
    border-radius: 50%;
    pointer-events: none;
    animation: join-ring 1s ease-out 520ms both;
  }

  /* Six small sparks thrown out from the badge's centre. Each is turned to its
     angle, then carried outward along it while it shrinks and fades. */
  .join-spark {
    position: absolute;
    top: 50%;
    left: 50%;
    width: 5px;
    height: 5px;
    margin: -2.5px 0 0 -2.5px;
    border-radius: 50%;
    background: var(--accent);
    opacity: 0;
    animation: join-spark 760ms cubic-bezier(0.2, 0.7, 0.3, 1) calc(520ms + var(--spark-delay)) both;
  }

  .join-spark.alt {
    background: color-mix(in srgb, var(--accent) 45%, var(--warning));
  }

  .join-welcome-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .join-welcome-text strong {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    font-size: var(--font-size-md);
    font-weight: 600;
    color: var(--text-primary);
  }

  .join-welcome-text strong bdi {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .join-welcome-text > span {
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .join-welcome-flag {
    flex-shrink: 0;
    width: 14px;
    height: 14px;
    border-radius: 50%;
    box-shadow: 0 0 0 1px color-mix(in srgb, var(--text-primary) 14%, transparent);
  }

  @keyframes join-welcome-in {
    from { opacity: 0; transform: translateY(-10px) scale(0.96); }
    to   { opacity: 1; transform: none; }
  }

  @keyframes join-badge-pop {
    from { transform: scale(0.6); }
    to   { transform: scale(1); }
  }

  @keyframes join-ring {
    from { box-shadow: 0 0 0 0 color-mix(in srgb, var(--accent) 50%, transparent); }
    to   { box-shadow: 0 0 0 12px color-mix(in srgb, var(--accent) 0%, transparent); }
  }

  @keyframes join-spark {
    0%   { opacity: 0; transform: rotate(var(--spark-angle)) translateX(6px) scale(1); }
    20%  { opacity: 1; }
    100% { opacity: 0; transform: rotate(var(--spark-angle)) translateX(30px) scale(0.3); }
  }

  /* The card still comes and goes, as a fade; the badge stays put and throws
     nothing. */
  @media (prefers-reduced-motion: reduce) {
    .join-welcome { animation: join-welcome-fade 300ms ease 260ms backwards; }
    .join-welcome-badge,
    .join-welcome-ring { animation: none; }
    .join-spark { display: none; }
  }

  @keyframes join-welcome-fade {
    from { opacity: 0; }
  }

  .members-backdrop {
    display: none;
  }

  .members-header {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-surface);
    flex-shrink: 0;
  }

  .members-label {
    font-size: var(--font-size-xs);
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
  }

  .members-count {
    display: inline-block;
    font-size: var(--font-size-xs);
    color: var(--text-muted);
    font-variant-numeric: tabular-nums;
  }

  /* Someone came or went: the number nudges and briefly takes the accent. */
  .members-count.bump {
    animation: count-bump 520ms cubic-bezier(0.34, 1.5, 0.5, 1);
  }

  @keyframes count-bump {
    0%   { transform: scale(1); color: var(--text-muted); }
    35%  { transform: scale(1.3); color: var(--accent); }
    100% { transform: scale(1); color: var(--text-muted); }
  }

  .members-empty {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
    padding: 8px 10px 16px;
  }

  .members-close { margin-left: auto; }

  .member-filter {
    flex-shrink: 0;
    margin: 8px 8px 2px;
  }

  /* ── Members in outline while the roster loads ── */
  .member-skeleton {
    padding: 6px;
    animation: skel-fade-in 0.2s ease 0.15s both;
  }

  .member-skel-row {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 8px;
  }

  .skel {
    position: relative;
    display: block;
    overflow: hidden;
    border-radius: var(--radius-sm);
    background: color-mix(in srgb, var(--text-muted) 14%, transparent);
  }

  .skel::after {
    content: '';
    position: absolute;
    inset: 0;
    transform: translateX(-100%);
    background: linear-gradient(
      90deg,
      transparent,
      color-mix(in srgb, var(--text-primary) 7%, transparent),
      transparent
    );
    animation: skel-shimmer 1.4s ease-in-out infinite;
  }

  .skel-avatar {
    flex-shrink: 0;
    width: var(--avatar-size-compact);
    height: var(--avatar-size-compact);
    border-radius: 50%;
  }

  .skel-lines {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .skel-line { height: 8px; }
  .skel-line.short { width: 34%; }

  @keyframes skel-fade-in {
    from { opacity: 0; }
    to { opacity: 1; }
  }

  @keyframes skel-shimmer {
    to { transform: translateX(100%); }
  }

  @media (prefers-reduced-motion: reduce) {
    .member-skeleton { animation: none; }
    .skel::after { animation: none; display: none; }
  }

  .member-list {
    list-style: none;
    margin: 0;
    padding: 6px;
    overflow: auto;
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
    /* Rebuilt for each room, so it arrives with that room's messages. */
    animation: member-list-in 200ms ease-out;
  }

  @keyframes member-list-in {
    from { opacity: 0; }
  }

  @media (prefers-reduced-motion: reduce) {
    .member-list { animation: none; }
  }

  .member-list li {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 8px;
    border-radius: var(--radius-md);
    transition: background-color var(--transition-fast) ease;
  }

  .member-list li:hover {
    background: var(--bg-hover);
  }

  .member-list li:focus-within {
    background: var(--bg-hover);
  }

  /* Someone just joined: their row opens into the list (`memberArrive`), then
     holds a wash of accent that fades out, and their presence dot lands with a
     small pop. The same wash the room row gets on a join, so the two read as
     one gesture. */
  .member-list li.arrived {
    animation: member-wash 1.6s ease-out 200ms backwards;
  }

  .member-list li.arrived .present-dot {
    animation: member-dot-pop 420ms cubic-bezier(0.34, 1.6, 0.5, 1) 260ms both;
  }

  @keyframes member-wash {
    from { background-color: color-mix(in srgb, var(--accent) 18%, transparent); }
  }

  @keyframes member-dot-pop {
    from { transform: scale(0); }
    to   { transform: scale(1); }
  }

  @media (prefers-reduced-motion: reduce) {
    .member-list li.arrived .present-dot { animation: none; }
  }

  .member-list li.banned { opacity: 0.65; }

  .member-avatar {
    width: var(--avatar-size-compact);
    height: var(--avatar-size-compact);
    flex-shrink: 0;
    border-radius: 50%;
    background: var(--accent-dim);
    color: var(--accent);
    display: flex;
    align-items: center;
    justify-content: center;
    position: relative;
    /* Online, away and offline shade into each other rather than switching. */
    transition:
      background-color var(--transition-normal) ease,
      color var(--transition-normal) ease;
  }

  .member-avatar svg { width: 14px; height: 14px; }

  .member-avatar.present {
    color: var(--success);
    background: color-mix(in srgb, var(--success) 16%, transparent);
  }

  /* Seen this quarter hour, but not confirmed on the live mesh. Muted rather
     than a second saturated colour: the distinction is worth showing and is not
     worth competing with the online dot for attention. */
  .member-avatar.away {
    color: var(--text-secondary);
    background: color-mix(in srgb, var(--text-muted) 14%, transparent);
  }

  .present-dot {
    position: absolute;
    right: -2px;
    bottom: -2px;
    width: 11px;
    height: 11px;
    border-radius: 50%;
    background: var(--success);
    box-shadow: 0 0 0 2px var(--bg-secondary);
    transition:
      background-color var(--transition-normal) ease,
      border-color var(--transition-normal) ease;
  }

  /* Hollow, so the two states stay apart for anyone who cannot separate them
     by colour. */
  .present-dot.away {
    background: var(--bg-secondary);
    border: 2px solid var(--text-muted);
  }

  /* The ring is cut from the row's own colour, so a hovered row does not
     leave a halo of the panel's around the dot. */
  .member-list li:hover .present-dot,
  .member-list li:focus-within .present-dot {
    box-shadow: 0 0 0 2px var(--bg-hover);
  }

  .member-list li:hover .present-dot.away,
  .member-list li:focus-within .present-dot.away {
    background: var(--bg-hover);
  }

  /* One per row was a column of identical dots down the panel. Revealed the
     way the room list's are; right-click on the row opens it too. */
  .member-list .card-more > summary {
    opacity: 0;
    transition:
      opacity var(--transition-fast) ease,
      background-color var(--transition-fast) ease;
  }

  .member-list li:hover .card-more > summary,
  .member-list li:focus-within .card-more > summary,
  .member-list .card-more[open] > summary { opacity: 1; }

  @media (hover: none) {
    .member-list .card-more > summary { opacity: 1; }
  }

  .member-seen {
    font-size: var(--font-size-2xs);
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .member-identity {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .member-name-row {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .member-name {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: var(--font-size-md);
    font-weight: 500;
  }

  .member-name.opens-menu {
    cursor: pointer;
  }

  .member-name.opens-menu:hover {
    text-decoration: underline;
  }

  /* Matches the room list's flag, so a member's reads as the same kind of
     mark as the room's. */
  .member-flag {
    flex-shrink: 0;
    width: 14px;
    height: 14px;
    border-radius: 50%;
    box-shadow: 0 0 0 1px color-mix(in srgb, var(--text-primary) 14%, transparent);
  }

  .member-flag + .member-flag {
    margin-left: -3px;
  }

  .member-badges { display: flex; flex-wrap: wrap; gap: 4px; }

  .badge {
    font-size: var(--font-size-2xs);
    font-weight: 600;
    color: var(--text-secondary);
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    padding: 0 6px;
    line-height: 16px;
    text-transform: none;
    letter-spacing: 0;
    background: transparent;
  }

  .badge.owner {
    color: var(--badge-accent-text);
    border-color: color-mix(in srgb, var(--accent) 40%, var(--border));
  }

  .badge.banned {
    color: var(--badge-danger-text);
    border-color: color-mix(in srgb, var(--danger) 45%, var(--border));
  }

  .card-more { position: relative; flex-shrink: 0; }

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
  }

  .card-more > summary::-webkit-details-marker { display: none; }

  .card-more > summary:hover,
  .card-more[open] > summary {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .card-more > summary:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 1px;
  }

  .card-more-menu {
    position: absolute;
    right: 0;
    top: calc(100% + 4px);
    z-index: 20;
    min-width: 180px;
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

  .card-more-menu button:hover:not(:disabled, [aria-disabled='true']) { background: var(--bg-hover); }
  .card-more-menu button:disabled { opacity: 0.4; cursor: not-allowed; }
  .card-more-menu button[aria-disabled='true'] { color: var(--text-muted); cursor: not-allowed; }

  .menu-reason {
    display: block;
    max-width: 30ch;
    margin-top: 1px;
    font-size: var(--font-size-xs);
    color: var(--text-secondary);
    white-space: normal;
  }
  .menu-item-danger:hover:not(:disabled) { color: var(--danger); }

  /* Set from `placeRowMenu`, out of the compiler's sight. */
  .card-more-menu:global([data-up]) {
    top: auto;
    bottom: calc(100% + 4px);
  }

  .card-more-menu [role='group'] {
    display: flex;
    flex-direction: column;
  }

  .menu-sep {
    height: 1px;
    margin: 4px 2px;
    background: var(--ctx-border);
  }

  .menu-heading {
    padding: 4px 10px 2px;
    font-size: var(--font-size-xs);
    font-weight: 700;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--text-muted);
  }

  .card-more-menu .menu-radio {
    display: flex;
    align-items: center;
    gap: 6px;
    padding-inline-start: 6px;
  }

  .menu-check {
    width: 14px;
    height: 14px;
    flex-shrink: 0;
    color: var(--accent);
  }

  .card-more-menu .menu-note {
    display: flex;
    flex-direction: column;
    gap: 2px;
    max-width: 220px;
    white-space: normal;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .menu-note-action { color: var(--text-accent); }

  /* The header's bell is an `icon-btn` that happens to open a menu, so it
     keeps that size rather than the row menus' smaller trigger. */
  .notify-more > summary {
    width: 32px;
    height: 32px;
    color: var(--text-secondary);
  }

  .empty-state {
    text-align: center;
    padding: 56px 24px;
    color: var(--text-muted);
    margin: auto;
  }

  .empty-state.compact { padding: 40px 24px; }

  /* The room keys, under "Pick a room". */
  .room-shortcuts {
    display: grid;
    grid-template-columns: auto auto;
    justify-content: center;
    gap: 8px 14px;
    margin: 18px 0 0;
    font-size: var(--font-size-sm);
    color: var(--text-secondary);
  }

  .room-shortcut {
    display: contents;
  }

  .room-shortcut dt {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 3px;
  }

  .room-shortcut dd {
    margin: 0;
    text-align: start;
    align-self: center;
  }

  .room-shortcuts kbd,
  .room-shortcuts-more kbd {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 20px;
    height: 20px;
    padding: 0 6px;
    background: var(--bg-surface);
    border: 1px solid var(--border);
    border-bottom-width: 2px;
    border-radius: var(--radius-sm);
    font-family: var(--font-mono);
    font-size: var(--font-size-2xs, 11px);
    font-weight: 600;
    color: var(--text-primary);
  }

  :global([data-theme="dark"]) .room-shortcuts kbd,
  :global([data-theme="dark"]) .room-shortcuts-more kbd {
    background: var(--bg-tertiary);
  }

  .kbd-plus {
    font-size: var(--font-size-xs);
    color: var(--text-muted);
  }

  .room-shortcuts-more {
    margin: 14px 0 0;
    font-size: var(--font-size-xs);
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

  .empty-icon svg { width: 32px; height: 32px; }

  .empty-sub {
    max-width: 360px;
    margin: 0 auto;
  }

  .muted { color: var(--text-secondary); }
  .danger { color: var(--danger); }

  @media (max-width: 1200px) {
    .workspace,
    .workspace.has-members,
    .workspace.members-open {
      grid-template-columns: var(--list-width, 360px) minmax(0, 1fr);
    }

    /* The members pane floats over the chat at this width, so a collapsed list
       leaves just the conversation. */
    .workspace.list-collapsed,
    .workspace.list-collapsed.has-members,
    .workspace.list-collapsed.members-open {
      grid-template-columns: 0 minmax(0, 1fr);
    }

    .workspace.has-members:not(.members-open) > .conversation-pane {
      margin-right: 0;
    }

    .members-slot {
      position: absolute;
      inset: 0;
      z-index: 4;
      overflow: visible;
      pointer-events: none;
      grid-column: 1 / -1;
      grid-row: 1;
    }

    .members-backdrop {
      display: block;
      position: absolute;
      inset: 0;
      z-index: 4;
      border: 0;
      padding: 0;
      background: var(--overlay-bg);
      cursor: pointer;
      opacity: 0;
      pointer-events: none;
      transition: opacity var(--transition-slow) ease;
    }

    .workspace.members-open .members-backdrop {
      opacity: 1;
      pointer-events: auto;
    }

    .members-pane {
      position: absolute;
      top: 0;
      right: 0;
      bottom: 0;
      width: min(280px, 90%);
      z-index: 5;
      box-shadow: var(--shadow-panel-left);
      transform: translateX(12px);
      opacity: 0;
      pointer-events: none;
      transition:
        transform var(--transition-slow) ease,
        opacity var(--transition-slow) ease,
        border-color var(--transition-slow) ease;
    }

    .workspace.members-open .members-pane {
      transform: none;
      opacity: 1;
      pointer-events: auto;
    }
  }

  @media (max-width: 980px) {
    .workspace,
    .workspace.has-members,
    .workspace.members-open,
    .workspace.list-collapsed,
    .workspace.list-collapsed.has-members,
    .workspace.list-collapsed.members-open {
      grid-template-columns: 1fr;
    }

    /* One pane at a time here, swapped by `hidden-when-chat`, so the collapse
       has nothing to do and its offset would only misalign the chat. */
    .workspace.list-collapsed > .conversation-pane { margin-left: 0; }
    .workspace.has-members:not(.members-open) > .conversation-pane { margin-right: 0; }
    .list-toggle { display: none; }
    /* The one before Leave stays: without it Leave sits flush against Copy
       invite, the action people reach for most. */
    .conv-actions-sep:not(.before-leave) { display: none; }

    .back-btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 30px;
      height: 30px;
      border: none;
      border-radius: var(--radius-sm);
      background: transparent;
      color: var(--text-primary);
      cursor: pointer;
      padding: 0;
      flex-shrink: 0;
    }

    .back-btn:hover,
    .back-btn:focus-visible { background: var(--bg-hover); }
    .back-btn svg { width: 16px; height: 16px; }

    .list-pane.hidden-when-chat { display: none; }
    .conversation-pane.hidden-when-list { display: none; }

    .conv-actions .ghost,
    .conv-actions .conv-action { padding: 5px 9px; font-size: var(--font-size-sm); }
  }

  @media (max-width: 760px) {
    .channels-page { padding: 8px 10px 12px; }
  }
</style>
