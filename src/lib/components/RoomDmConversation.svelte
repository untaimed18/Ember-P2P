<script lang="ts">
  /*
   * A private conversation with a room member, in the chat dock.
   *
   * Messages travel through a room both are in, sealed to the recipient
   * (`network::ember::room_dm`). There is no history to catch up on: a
   * message reaches someone online while it is being sent, and the sender
   * hears back with a receipt or marks it not delivered.
   *
   * The dock remounts this for each member (`{#key}`), so nothing here —
   * the draft above all — can carry over to someone else.
   */
  import { onMount, tick, untrack } from 'svelte';
  import { get } from 'svelte/store';
  import { goto } from '$app/navigation';
  import FeedLinkCard from '$lib/components/FeedLinkCard.svelte';
  import { feedLinksIn } from '$lib/feedLinks';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import { CHAT_DISAPPEAR_CHOICES, disappearLabel, disappearsIn } from '$lib/chatDisappear';
  import {
    answerRoomDmRequest,
    getRoomDmDisappear,
    getRoomDmMessages,
    markRoomDmRead,
    retryRoomDm,
    sendRoomDm,
    setRoomDmDisappear,
    ROOM_DM_MESSAGE_EVENT,
    ROOM_DM_STATUS_EVENT,
    ROOM_DM_THREAD_EVENT,
    type RoomDmMessage,
    type RoomDmMessageEvent,
    type RoomDmStatusEvent,
  } from '$lib/api/roomDm';
  import {
    cancelHeldDmAnswer,
    declineDmRequest,
    dmAnswersHeld,
    dmMemberIgnored,
    dmTabKey,
    dmThreads,
    keepDmTab,
    refreshDmThreads,
    viewingDm,
  } from '$lib/stores/roomDm';
  import { ignoredMembers } from '$lib/stores/channels';
  import { activeChatHash, friendRequests, friendsList } from '$lib/stores/friends';
  import { clearDraft, getDraft, registerDraftFlusher, setDraft } from '$lib/stores/chatTabs';
  import { addFriendInMainWindow, friendsAddPath, showInMainWindow } from '$lib/chatPopout';
  import { friendHashFromCode } from '$lib/friendCode';
  import { isChatWindow } from '$lib/windowRole';
  import { appSettings } from '$lib/stores/settings';
  import { toastError } from '$lib/stores/toast';
  import { translateError } from '$lib/i18n';
  import { formatCalendarDate, formatClockTime } from '$lib/utils';
  import * as m from '$lib/paraglide/messages';

  interface Props {
    member: string;
    name: string;
  }
  let { member, name }: Props = $props();

  /** Mirrors `DM_TEXT_MAX_BYTES` in `network/ember/room_dm.rs`: what one
   *  datagram carries, relay envelope and all, once the room's envelope is
   *  counted. */
  const DM_TEXT_MAX_BYTES = 3651;
  const encoder = new TextEncoder();
  const TOO_LONG_ID = `dm-too-long-${Math.random().toString(36).slice(2)}`;

  // Fixed for this instance: the dock remounts for another member.
  const who = untrack(() => member.toLowerCase());
  const tabKey = dmTabKey(who);

  let messages = $state<RoomDmMessage[]>([]);
  let loading = $state(true);
  /** Kept in the dock's draft map under the tab key, as a friend's is, so a
   *  switch, Escape or pop-out does not lose it. */
  let draft = $state(getDraft(tabKey));
  let sending = $state(false);
  let mounted = true;

  function saveDraft() {
    setDraft(tabKey, draft);
  }
  let answering = $state(false);
  let listEl: HTMLDivElement | undefined = $state();

  let thread = $derived($dmThreads.find((t) => t.member_pubkey === who) ?? null);
  let shownName = $derived(name.trim() || thread?.name || m.channels_dm_someone());
  let draftBytes = $derived(encoder.encode(draft).length);
  let tooLong = $derived(draftBytes > DM_TEXT_MAX_BYTES);
  let policyOff = $derived($appSettings?.room_dm_policy === 'off');
  /** The user declined this request while it was on screen. Opened later,
   *  a declined conversation offers to write: doing so lifts the refusal. */
  let declinedHere = $state(false);
  let justDeclined = $derived(declinedHere && thread?.state === 'declined');
  /** A Decline or Ignore of this request waiting out its Undo, here or in
   *  another window: answered as far as this view goes. */
  let heldAnswer = $derived(thread?.state === 'request' ? ($dmAnswersHeld.get(who) ?? null) : null);

  /** Where they stand as a friend, for a conversation no room carries: only
   *  friend chat can take it on. */
  let friendHash = $derived(thread?.friend_code ? friendHashFromCode(thread.friend_code) : null);
  let friendRelation = $derived.by((): 'mutual' | 'listed' | 'incoming' | 'none' => {
    if (!friendHash) return 'none';
    const row = $friendsList.find((f) => f.user_hash.toLowerCase() === friendHash);
    if (row) return row.mutual ? 'mutual' : 'listed';
    if ($friendRequests.some((r) => r.sender_hash.toLowerCase() === friendHash)) return 'incoming';
    return 'none';
  });

  /** Why nothing can be written here, or null when something can, and what
   *  it offers instead. */
  let blockedBy = $derived.by((): { text: string; offers?: 'befriend' | 'friends_page' } | null => {
    const say = (text: string) => ({ text });
    if (heldAnswer === 'decline') return say(m.channels_dm_you_declined({ name: shownName }));
    if (heldAnswer === 'ignore') return say(m.channels_dm_ignoring_toast({ name: shownName }));
    if (thread?.state === 'request') return null;
    if (justDeclined) return say(m.channels_dm_you_declined({ name: shownName }));
    if (thread?.is_friend || friendRelation === 'mutual') return say(m.channels_dm_is_friend());
    if (dmMemberIgnored($ignoredMembers, who, thread)) return say(m.channels_dm_ignored());
    if (policyOff) return say(m.channels_dm_policy_off());
    if (thread?.peer_state === 'declined') return say(m.channels_dm_peer_declined({ name: shownName }));
    if (thread && !thread.can_send) {
      if (friendRelation === 'listed') return say(m.channels_dm_friend_listed({ name: shownName }));
      if (friendRelation === 'incoming') {
        return { text: m.channels_friend_they_asked({ name: shownName }), offers: 'friends_page' };
      }
      return { text: m.channels_dm_no_shared_room(), offers: thread.friend_code ? 'befriend' : undefined };
    }
    return null;
  });
  let blocked = $derived(blockedBy?.text ?? null);

  /** The Friends page with their code in its Add form; the add is the user's
   *  click there, in the main window. */
  function addAsFriend() {
    const code = thread?.friend_code;
    if (!code) return;
    const theirName = name.trim() || thread?.name || '';
    if (isChatWindow()) addFriendInMainWindow(code, theirName);
    else void goto(friendsAddPath(code, theirName)).catch((e) => console.warn('Failed to open Friends page:', e));
  }

  function openFriendsPage() {
    if (isChatWindow()) showInMainWindow('/friends');
    else void goto('/friends').catch((e) => console.warn('Failed to open Friends page:', e));
  }

  function rowKey(row: RoomDmMessage): string {
    return `${row.direction}:${row.message_id}`;
  }

  /** The timer what is sent from now on goes with; 0 for none. */
  let disappearSecs = $state(0);
  /** Moves on each half-minute, for the time a timed message has left. */
  let nowMs = $state(Date.now());

  async function chooseDisappear(secs: number) {
    const before = disappearSecs;
    disappearSecs = secs;
    try {
      await setRoomDmDisappear(who, secs);
    } catch (e) {
      disappearSecs = before;
      toastError(translateError(e, m.error_operation_failed()));
    }
  }

  /** What a timed message's clock says: how long it has left, or the timer
   *  it will run once delivered (ours) or read (theirs). */
  function timerText(row: RoomDmMessage): string | null {
    if (row.expires_at > 0) return disappearsIn(row.expires_at, nowMs);
    if (row.ttl_secs <= 0) return null;
    const time = disappearLabel(row.ttl_secs);
    return row.direction === 'out'
      ? m.channels_dm_disappear_after_delivery({ time })
      : m.channels_dm_disappear_after_read({ time });
  }

  /** Rows from storage, with any that arrived or were sent while they were
   *  read: a load must not drop those, nor hold one twice. */
  function merged(stored: RoomDmMessage[], live: RoomDmMessage[]): RoomDmMessage[] {
    const keys = new Set(stored.map(rowKey));
    return [...stored, ...live.filter((row) => !keys.has(rowKey(row)))].sort((a, b) => a.timestamp - b.timestamp);
  }

  function atBottom(): boolean {
    return !listEl || listEl.scrollHeight - listEl.scrollTop - listEl.clientHeight < 48;
  }

  async function scrollToEnd(force = false) {
    const stick = force || atBottom();
    await tick();
    if (listEl && stick) listEl.scrollTop = listEl.scrollHeight;
  }

  /** Messages one read brings: the newest at first, then each older page. */
  const PAGE_SIZE = 100;
  /** Storage holds messages older than the oldest shown, as far as is known. */
  let hasOlder = $state(false);
  /** An older page found nothing new: the conversation's start is shown. */
  let reachedStart = false;
  let loadingOlder = $state(false);
  let olderError = $state(false);

  let loadSeq = 0;
  /** Read the conversation from storage. `replace` when what is stored may
   *  have lost rows (declined, deleted): only rows that arrived during the
   *  read are kept from the screen. */
  async function load(replace = false) {
    const seq = ++loadSeq;
    const shownBefore = new Set(messages.map(rowKey));
    loading = true;
    try {
      const rows = await getRoomDmMessages(who, undefined, PAGE_SIZE);
      if (seq !== loadSeq) return;
      messages = merged(rows, replace ? messages.filter((row) => !shownBefore.has(rowKey(row))) : messages);
      if (replace) reachedStart = false;
      hasOlder = !reachedStart && rows.length >= PAGE_SIZE;
      await scrollToEnd(true);
    } catch (e) {
      if (seq === loadSeq) toastError(translateError(e, m.error_operation_failed()));
    } finally {
      if (seq === loadSeq) loading = false;
    }
  }

  /** Rows put on screen from events or a send, so a refresh that read the
   *  newest page before one was stored does not drop it. */
  let shownLive = 0;

  /** Read the newest page again for what it now says of the rows shown:
   *  timers started on reading or delivery, and messages a timer deleted.
   *  Rows older than that page and the scroll position stay as they are. */
  async function refreshShown() {
    const seq = loadSeq;
    const live = shownLive;
    try {
      const rows = await getRoomDmMessages(who, undefined, PAGE_SIZE);
      if (seq !== loadSeq) return;
      if (live !== shownLive) {
        void refreshShown();
        return;
      }
      const fresh = new Set(rows.map(rowKey));
      const pageStart = rows.length >= PAGE_SIZE ? Math.min(...rows.map((row) => row.timestamp)) : -Infinity;
      messages = merged(rows, messages.filter((row) => !fresh.has(rowKey(row)) && row.timestamp < pageStart));
    } catch {
      // The next change tries again.
    }
  }

  /** Read the page before the oldest message shown, keeping the view where it
   *  was. Paged by that message's timestamp and stored row, since timestamps
   *  can repeat. One not read back from storage has no
   *  row, so the page then takes its timestamp in and the merge drops what is
   *  shown already. */
  async function loadOlder() {
    if (loadingOlder || !hasOlder || messages.length === 0) return;
    const seq = loadSeq;
    loadingOlder = true;
    olderError = false;
    try {
      const oldest = messages[0];
      const rows =
        oldest.seq > 0
          ? await getRoomDmMessages(who, oldest.timestamp, PAGE_SIZE, oldest.seq)
          : await getRoomDmMessages(who, oldest.timestamp + 1, PAGE_SIZE);
      if (seq !== loadSeq) return;
      const shown = new Set(messages.map(rowKey));
      const fresh = rows.filter((row) => !shown.has(rowKey(row)));
      if (fresh.length === 0 || rows.length < PAGE_SIZE) reachedStart = true;
      hasOlder = !reachedStart;
      if (fresh.length === 0) return;
      const height = listEl?.scrollHeight ?? 0;
      const top = listEl?.scrollTop ?? 0;
      // The older page first: the sort is stable and by timestamp alone, so
      // among messages sharing one it keeps them ahead of those shown, and the
      // next page's cursor is the oldest row.
      messages = merged(fresh, messages);
      await tick();
      if (listEl) listEl.scrollTop = top + (listEl.scrollHeight - height);
    } catch {
      olderError = true;
    } finally {
      loadingOlder = false;
    }
  }

  let marking = false;
  /** Mark the conversation read while something in it is unread and it is
   *  on screen: on arrival, on accept, on coming back to the window. */
  async function markReadIfSeen() {
    const current = get(dmThreads).find((t) => t.member_pubkey === who);
    if (marking || !current || current.state !== 'open' || current.unread === 0 || !viewingDm(who)) return;
    marking = true;
    try {
      await markRoomDmRead(who);
      // Reading starts the timers of what came in.
      void refreshShown();
      await refreshDmThreads();
    } catch (e) {
      console.warn('roomDm: could not mark read', e);
    } finally {
      marking = false;
    }
  }

  $effect(() => {
    // Re-run on the counts and the state, not on every refresh.
    void thread?.unread;
    void thread?.state;
    untrack(() => void markReadIfSeen());
  });

  // The conversation changed under us (answered, declined, deleted): read it
  // again. Keyed on the state, so a refresh that changes nothing is not a load.
  let stateKey = $derived(`${thread?.state ?? ''}|${thread?.peer_state ?? ''}`);
  let seenStateKey: string | null = null;
  $effect(() => {
    const key = stateKey;
    if (seenStateKey !== null && key !== seenStateKey) {
      // Declined from the Channels page counts as declined here too.
      if (seenStateKey.startsWith('request|') && key.startsWith('declined|')) declinedHere = true;
      untrack(() => void load(true));
    }
    seenStateKey = key;
  });

  onMount(() => {
    void load();
    getRoomDmDisappear(who)
      .then((secs) => { if (mounted) disappearSecs = secs; })
      .catch(() => {});
    // An open conversation drops a message at its time; the sweep deletes it.
    const clock = setInterval(() => {
      nowMs = Date.now();
      const now = Math.floor(nowMs / 1000);
      if (messages.some((row) => row.expires_at > 0 && row.expires_at <= now)) {
        messages = messages.filter((row) => !(row.expires_at > 0 && row.expires_at <= now));
      }
    }, 30_000);
    // Tells the chat window's presence report, and through it the main
    // window, which conversation is on screen.
    activeChatHash.set(tabKey);
    const unregisterFlusher = registerDraftFlusher(saveDraft);
    const onSeen = () => void markReadIfSeen();
    document.addEventListener('visibilitychange', onSeen);
    window.addEventListener('focus', onSeen);
    const unlisten: UnlistenFn[] = [];
    let alive = true;
    const register = async (setup: Promise<UnlistenFn>) => {
      const fn = await setup;
      if (!alive) {
        fn();
        return false;
      }
      unlisten.push(fn);
      return true;
    };
    void (async () => {
      try {
        if (
          !(await register(
            listen<RoomDmMessageEvent>(ROOM_DM_MESSAGE_EVENT, (event) => {
              const msg = event.payload;
              if (msg.member_pubkey !== who) return;
              const row: RoomDmMessage = {
                message_id: msg.message_id,
                member_pubkey: msg.member_pubkey,
                direction: 'in',
                text: msg.text,
                timestamp: msg.timestamp,
                status: 'received',
                seq: 0,
                ttl_secs: 0,
                expires_at: 0,
                mailboxed: false,
              };
              shownLive += 1;
              messages = merged(messages, [row]);
              void scrollToEnd();
            }),
          ))
        ) return;
        if (
          !(await register(
            listen<RoomDmStatusEvent>(ROOM_DM_STATUS_EVENT, (event) => {
              const update = event.payload;
              if (update.member_pubkey !== who) return;
              messages = messages.map((row) =>
                row.direction === 'out'
                && row.message_id === update.message_id
                // Said late: what has arrived is not being sent.
                && !(row.status === 'delivered' && update.status === 'sending')
                  ? { ...row, status: update.status, mailboxed: update.mailboxed ?? row.mailboxed }
                  : row,
              );
              if (update.status === 'failed') void announceFailed();
              // Delivery starts the timer of one of ours.
              if (update.status === 'delivered') void refreshShown();
            }),
          ))
        ) return;
        // A timer deleted messages, or the conversation changed.
        await register(
          listen<{ member_pubkey: string }>(ROOM_DM_THREAD_EVENT, (event) => {
            if (event.payload.member_pubkey === who) void refreshShown();
          }),
        );
      } catch (e) {
        console.warn('RoomDmConversation: failed to register event listeners:', e);
        unlisten.splice(0).forEach((fn) => fn());
      }
    })();
    return () => {
      alive = false;
      mounted = false;
      clearInterval(clock);
      unlisten.forEach((fn) => fn());
      document.removeEventListener('visibilitychange', onSeen);
      window.removeEventListener('focus', onSeen);
      unregisterFlusher();
      saveDraft();
      if (get(activeChatHash) === tabKey) activeChatHash.set(null);
    };
  });

  async function send() {
    const raw = draft;
    const text = raw.trim();
    if (!text || tooLong || sending || blocked) return;
    sending = true;
    // Emptied now, so what is typed while it is on its way is a new message
    // rather than added to the one already sent.
    draft = '';
    clearDraft(tabKey);
    let sent: RoomDmMessage;
    try {
      sent = await sendRoomDm(who, text);
    } catch (e) {
      // Not sent: back ahead of what was typed since. Closed meanwhile, it is
      // kept as the draft for when the conversation is opened again.
      const since = mounted ? draft : getDraft(tabKey);
      const restored = since ? `${raw}\n${since}` : raw;
      if (mounted) draft = restored;
      else setDraft(tabKey, restored);
      toastError(translateError(e, m.error_operation_failed()));
      return;
    } finally {
      sending = false;
    }
    shownLive += 1;
    messages = merged(messages, [sent]);
    void refreshDmThreads();
    await scrollToEnd(true);
  }

  /** Behind an Undo, as from the Channels banner: what they wrote goes with
   *  it. Once sent, the state change marks it declined here. */
  function decline() {
    if (answering) return;
    declineDmRequest(who, shownName);
  }

  async function accept() {
    if (answering) return;
    answering = true;
    cancelHeldDmAnswer(who);
    try {
      await answerRoomDmRequest(who, true);
      keepDmTab(who, shownName);
      await refreshDmThreads();
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    } finally {
      answering = false;
    }
  }

  /** Whether nothing we wrote has reached them and they have said nothing: only
   *  a member we already talk with collects from the mailbox, so a first
   *  message needs them online. */
  let firstContact = $derived(
    !hasOlder
      && thread?.peer_state !== 'accepted'
      && !messages.some((row) => row.direction !== 'out' || row.status === 'delivered'),
  );
  function failedText(): string {
    return firstContact ? m.channels_dm_status_failed_first() : m.channels_dm_status_failed();
  }

  /** Said aloud when one of ours fails; cleared first so a second failure in
   *  a row is announced again. */
  let failedAnnouncement = $state('');
  async function announceFailed() {
    failedAnnouncement = '';
    await tick();
    failedAnnouncement = failedText();
  }

  async function retry(row: RoomDmMessage) {
    try {
      await retryRoomDm(who, row.message_id);
      messages = messages.map((each) =>
        rowKey(each) === rowKey(row) ? { ...each, status: 'sending' } : each,
      );
    } catch (e) {
      toastError(translateError(e, m.error_operation_failed()));
    }
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      void send();
    }
  }

  /** A message's time, with its date when it was not today. */
  function timeOf(ts: number): string {
    const clock = formatClockTime(ts, { hour: 'numeric', minute: '2-digit' });
    const sameDay = new Date(ts * 1000).toDateString() === new Date().toDateString();
    return sameDay ? clock : `${formatCalendarDate(ts)} ${clock}`;
  }

  function statusLabel(row: RoomDmMessage): string {
    if (row.status === 'sending' && row.mailboxed) return m.channels_dm_status_mailbox();
    if (row.status === 'sending') return m.channels_dm_status_sending();
    if (row.status === 'delivered') return m.channels_dm_status_delivered();
    if (row.status === 'failed') return failedText();
    return '';
  }
</script>

<div class="dm">
  {#if thread?.state === 'request' && !heldAnswer}
    <div class="dm-banner" role="region" aria-label={m.channels_dm_request_banner({ name: shownName })}>
      <span>{m.channels_dm_request_banner({ name: shownName })}</span>
      <div class="dm-banner-actions">
        <button type="button" class="primary" disabled={answering} onclick={() => void accept()}>
          {m.channels_dm_accept()}
        </button>
        <button type="button" class="ghost" disabled={answering} onclick={decline}>
          {m.channels_dm_decline()}
        </button>
      </div>
    </div>
  {/if}

  <div
    class="dm-list"
    bind:this={listEl}
    role="log"
    aria-relevant="additions"
    aria-busy={loading}
    aria-label={m.channels_dm_tab_label({ name: shownName })}
  >
    {#if loading && messages.length === 0}
      <p class="dm-empty">{m.chat_loading_messages()}</p>
    {:else if messages.length === 0 && !justDeclined}
      <p class="dm-empty">{m.channels_dm_empty_hint()}</p>
    {/if}
    {#if hasOlder && messages.length > 0}
      <div class="dm-load-older">
        <button class="dm-load-older-btn" type="button" onclick={() => void loadOlder()} disabled={loadingOlder}>
          {loadingOlder ? m.chat_loading_short() : (olderError ? m.common_retry() : m.chat_load_older())}
        </button>
        {#if olderError}
          <span class="dm-load-older-error" role="alert">{m.chat_load_older_failed()}</span>
        {/if}
      </div>
    {/if}
    {#each messages as row (rowKey(row))}
      {@const failed = row.direction === 'out' && row.status === 'failed'}
      {@const timer = timerText(row)}
      <div class="dm-row" class:out={row.direction === 'out'}>
        <div class="dm-bubble" class:failed>
          <p class="dm-text"><bdi dir="auto">{row.text}</bdi></p>
          {#each feedLinksIn(row.text) as link (link)}
            <FeedLinkCard {link} />
          {/each}
          <span class="dm-meta">
            {timeOf(row.timestamp)}
            {#if row.direction === 'out' && row.status !== 'received' && !failed}
              · <span>{statusLabel(row)}</span>
            {/if}
            {#if timer}
              <span class="dm-timer" role="img" title={timer} aria-label={timer}>
                <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" width="10" height="10" aria-hidden="true">
                  <circle cx="8" cy="9" r="5.5"/>
                  <path d="M8 6.2V9l1.8 1.2M6.5 1.8h3"/>
                </svg>
              </span>
            {/if}
          </span>
          {#if failed}
            <span class="dm-failed">
              <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <circle cx="8" cy="8" r="6.2"/>
                <path d="M8 4.8v3.6"/>
                <path d="M8 11.1v.1"/>
              </svg>
              {statusLabel(row)}
            </span>
          {/if}
          {#if row.status === 'failed' && !blocked}
            <button
              type="button"
              class="dm-retry"
              aria-label={m.channels_dm_retry_aria({ text: row.text.slice(0, 40) })}
              onclick={() => void retry(row)}
            >{m.channels_dm_retry()}</button>
          {/if}
        </div>
      </div>
    {/each}
  </div>
  <span class="sr-only" role="alert">{failedAnnouncement}</span>

  {#if blocked}
    <p class="dm-blocked" role="status">{blocked}</p>
    {#if blockedBy?.offers === 'befriend'}
      <div class="dm-blocked-actions">
        <button type="button" class="primary" onclick={addAsFriend}>{m.channels_add_friend()}</button>
      </div>
    {:else if blockedBy?.offers === 'friends_page'}
      <div class="dm-blocked-actions">
        <button type="button" class="secondary" onclick={openFriendsPage}>{m.chat_dock_empty_cta()}</button>
      </div>
    {/if}
  {:else if thread?.state !== 'request'}
    <div class="dm-compose">
      <textarea
        bind:value={draft}
        rows="2"
        placeholder={m.channels_dm_placeholder({ name: shownName })}
        aria-label={m.channels_dm_placeholder({ name: shownName })}
        aria-invalid={tooLong}
        aria-describedby={tooLong ? TOO_LONG_ID : undefined}
        onkeydown={onKeydown}
      ></textarea>
      <button type="button" class="primary" disabled={sending || tooLong || !draft.trim()} onclick={() => void send()}>
        {m.channels_dm_send()}
      </button>
    </div>
    {#if tooLong}
      <p class="dm-too-long" id={TOO_LONG_ID} role="alert">{m.channels_dm_too_long()}</p>
    {/if}
    <label class="dm-disappear" title={m.channels_dm_disappear_title()}>
      <span>{m.channels_dm_disappear_label()}</span>
      <select
        value={disappearSecs}
        onchange={(e) => void chooseDisappear(Number(e.currentTarget.value))}
      >
        <option value={0}>{m.chat_disappear_off()}</option>
        {#each CHAT_DISAPPEAR_CHOICES as secs (secs)}
          <option value={secs}>{disappearLabel(secs)}</option>
        {/each}
      </select>
    </label>
  {/if}
  <p class="dm-privacy">{m.channels_dm_privacy_hint()}</p>
</div>

<style>
  .dm {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 0;
  }

  .dm-banner {
    display: flex;
    flex-direction: column;
    gap: 8px;
    margin: 8px 12px 0;
    padding: 10px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    background: var(--bg-secondary);
    font-size: var(--font-size-sm);
  }

  .dm-banner-actions {
    display: flex;
    gap: 8px;
  }

  .dm-list {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .dm-empty {
    margin: auto;
    max-width: 30ch;
    text-align: center;
    color: var(--text-muted);
    font-size: var(--font-size-sm);
  }

  .dm-load-older {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 4px;
    margin-bottom: 8px;
  }

  .dm-load-older-btn {
    padding: 6px 12px;
    border-radius: var(--radius-pill);
    border: 1px solid var(--border);
    background: var(--bg-surface);
    color: var(--text-secondary);
    font-size: var(--font-size-sm);
    cursor: pointer;
    transition: background var(--transition-fast), color var(--transition-fast);
  }

  .dm-load-older-btn:hover:not(:disabled) {
    background: var(--bg-hover);
    color: var(--text-primary);
  }

  .dm-load-older-error {
    font-size: var(--font-size-xs);
    color: var(--danger);
  }

  .dm-row {
    display: flex;
  }

  .dm-row.out {
    justify-content: flex-end;
  }

  .dm-bubble {
    max-width: 80%;
    padding: 6px 10px;
    border-radius: var(--bubble-radius, var(--radius-md));
    background: var(--bg-tertiary);
  }

  .dm-row.out .dm-bubble {
    background: var(--accent);
    color: var(--on-accent);
  }

  .dm-text {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .dm-meta {
    display: block;
    margin-top: 2px;
    font-size: var(--font-size-2xs);
    opacity: 0.75;
  }

  /* Off the accent fill, so the error colour reads against the bubble. */
  .dm-row.out .dm-bubble.failed {
    background: var(--bg-tertiary);
    color: var(--text-primary);
    border: 1px solid var(--danger);
  }

  .dm-failed {
    display: flex;
    align-items: flex-start;
    gap: 4px;
    margin-top: 4px;
    color: var(--danger);
    font-size: var(--font-size-xs);
    font-weight: 600;
  }

  .dm-failed svg {
    flex-shrink: 0;
    width: 13px;
    height: 13px;
    margin-top: 1px;
  }

  .dm-retry {
    margin-top: 4px;
    padding: 2px 8px;
    font-size: var(--font-size-xs);
  }

  .dm-compose {
    display: flex;
    gap: 8px;
    padding: 8px 12px 0;
    align-items: flex-end;
  }

  .dm-compose textarea {
    flex: 1;
    resize: none;
    min-height: 2.5em;
    background: var(--bg-input);
    border: 1px solid var(--input-border);
    border-radius: var(--radius-md);
    color: var(--text-primary);
    padding: 6px 8px;
    font: inherit;
  }

  .dm-too-long {
    margin: 4px 12px 0;
    color: var(--danger);
    font-size: var(--font-size-xs);
  }

  .dm-blocked {
    margin: 8px 12px 0;
    color: var(--text-secondary);
    font-size: var(--font-size-sm);
  }

  .dm-blocked-actions {
    display: flex;
    gap: 8px;
    margin: 8px 12px 0;
  }

  .dm-privacy {
    margin: 6px 12px 10px;
    color: var(--text-muted);
    font-size: var(--font-size-2xs);
  }

  .dm-timer {
    display: inline-flex;
    margin-left: 4px;
    vertical-align: -1px;
  }

  .dm-disappear {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 4px 12px 0;
    color: var(--text-muted);
    font-size: var(--font-size-xs);
  }

  .dm-disappear select {
    font: inherit;
    font-size: var(--font-size-xs);
  }
</style>
