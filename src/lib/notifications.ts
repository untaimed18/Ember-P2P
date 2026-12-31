/**
 * Desktop notifications, or on emberd the browser's: one place that decides
 * whether an event is worth interrupting the user for.
 *
 * The events themselves are already handled — a finished download updates the
 * Transfers list, a chat message bumps an unread badge, a room message raises a
 * toast. All of that is invisible the moment the window is hidden to the tray,
 * which is exactly when a P2P client is most useful and least watched. This
 * module is the bridge from those existing listeners to the OS.
 *
 * ## Why the policy lives here and not in the backend
 *
 * The backend performs the OS call ({@link showNotification}) but cannot decide
 * whether to make it: whether the user is looking at the window, which
 * conversation is open, whether a room is muted, and what the sentence reads
 * like in the active locale are all facts the renderer owns. So the renderer
 * decides and composes; the backend sanitizes, re-checks the master switch, and
 * rate-limits.
 *
 * ## What is deliberately suppressed
 *
 * - Anything while Ember is the focused window, unless the user opted out of
 *   that (`notifications_only_when_unfocused`). Being told about something you
 *   are looking at is noise.
 * - Repeats of the same notification inside {@link DEDUPE_WINDOW_MS}. The
 *   backend can emit an event twice — the upload- and download-side session
 *   loops both surface a chat message — and the stores already dedupe for their
 *   own badges, but not every caller does.
 * - Bursts past {@link MAX_PER_WINDOW}. Fifty finished downloads at once is a
 *   queue draining, not fifty things to read.
 */

import { get } from 'svelte/store';
import { showNotification } from '$lib/api/system';
import { appSettings } from '$lib/stores/settings';
import type { AppSettings } from '$lib/types';
import { chatWindowFocused, isChatWindow } from '$lib/windowRole';
import { friendNotifies } from '$lib/friendSettings';
import { isServer } from '$lib/runtime';

/** The categories a user can switch off independently, keyed to their setting. */
export type NotifyCategory =
  | 'download_complete'
  | 'download_failed'
  | 'friend_online'
  | 'friend_message'
  | 'friend_request'
  | 'shares_browsed'
  | 'channel_message'
  | 'silent_update'
  | 'finish_action'
  | 'disk_space'
  | 'feed_update';

const CATEGORY_SETTING: Record<NotifyCategory, keyof AppSettings> = {
  download_complete: 'notify_download_complete',
  download_failed: 'notify_download_failed',
  friend_online: 'notify_friend_online',
  // Chat messages and file offers share one switch: both are "a friend is
  // trying to reach you", and splitting them would be a setting nobody wants to
  // reason about.
  friend_message: 'notify_friend_message',
  friend_request: 'notify_friend_request',
  shares_browsed: 'notify_shares_browsed',
  channel_message: 'notify_channel_message',
  // The one-minute warning before a silent update has no switch of its own:
  // the user turned silent updates on, and the warning is how they get to
  // cancel one. Only the master switch silences it.
  silent_update: 'notifications_enabled',
  // Likewise the warning before "when downloads finish" exits or sleeps.
  finish_action: 'notifications_enabled',
  // Has its own switch, the threshold in Settings ("Never warn"), so only the
  // master switch silences it here.
  disk_space: 'notifications_enabled',
  feed_update: 'notify_feed_update',
};

/** Identical notifications inside this window collapse into one. */
const DEDUPE_WINDOW_MS = 5_000;
/** Rolling burst ceiling, well under the backend's own limiter. */
const MAX_PER_WINDOW = 4;
const RATE_WINDOW_MS = 10_000;

const recentSignatures = new Map<string, number>();
let recentSends: number[] = [];

/**
 * Set once the OS has refused to show a notification, so a machine with
 * notifications disabled at the system level stops paying for an IPC round trip
 * per event. Lasts for the rest of the session; restarting Ember is how a
 * user who later allows notifications at the OS level gets another try.
 */
let deliveryUnavailable = false;

/**
 * Whether Ember is the window the user is currently looking at.
 *
 * Both halves matter. `visibilityState` covers hidden-to-tray and minimized;
 * `hasFocus` covers the far more common case of the window being on screen
 * behind whatever the user is actually working in. Treating a background but
 * visible window as "being watched" is what made the first cut of this silent
 * on a second monitor.
 *
 * This is the only place that question is answered for a notification. The
 * store handlers have their own, looser "is the user looking at this
 * conversation" test for the unread badge and the in-app toast, and gating the
 * notification on *that* put the second-monitor case straight back — the
 * handler returned before this check was ever consulted.
 *
 * The silent-update and finish-action countdowns are drawn in the main window
 * only, so for their warnings the chat window having focus is not the user
 * having seen them.
 */
function emberIsFocused(category: NotifyCategory): boolean {
  if (typeof document === 'undefined') return false;
  if (category !== 'silent_update' && category !== 'finish_action' && chatWindowFocused()) return true;
  if (pageIsFocused()) return true;
  return isServer && anotherTabIsFocused();
}

function pageIsFocused(): boolean {
  return document.visibilityState === 'visible' && document.hasFocus();
}

/**
 * emberd: which of its tabs the user is looking at, written down for the
 * others. Every tab hears every event and has only its own focus to go on, so
 * one in the background announced what the one in front was showing. Kept
 * fresh while it has focus, so a tab that closed without saying so stops
 * counting.
 */
const FOCUSED_TAB_KEY = 'ember.focused-tab';
const FOCUSED_TAB_FRESH_MS = 15_000;
const thisTab = Math.random().toString(36).slice(2);

function focusedTab(): { id: string; at: number } | null {
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(FOCUSED_TAB_KEY) ?? 'null');
    if (!parsed || typeof parsed !== 'object') return null;
    const { id, at } = parsed as { id?: unknown; at?: unknown };
    return typeof id === 'string' && typeof at === 'number' ? { id, at } : null;
  } catch {
    return null;
  }
}

function anotherTabIsFocused(now = Date.now()): boolean {
  const tab = focusedTab();
  return !!tab && tab.id !== thisTab && now - tab.at < FOCUSED_TAB_FRESH_MS;
}

/** Keep the note of the focused tab while this page is open; returns the
 *  cleanup. Called once by the layout, on emberd only. */
export function trackTabFocus(): () => void {
  const note = () => {
    try {
      if (pageIsFocused()) {
        localStorage.setItem(FOCUSED_TAB_KEY, JSON.stringify({ id: thisTab, at: Date.now() }));
      } else if (focusedTab()?.id === thisTab) {
        localStorage.removeItem(FOCUSED_TAB_KEY);
      }
    } catch {
      // No storage: each tab answers for itself, as before.
    }
  };
  const leave = () => {
    try {
      if (focusedTab()?.id === thisTab) localStorage.removeItem(FOCUSED_TAB_KEY);
    } catch {
      // As above.
    }
  };
  note();
  const timer = setInterval(note, FOCUSED_TAB_FRESH_MS / 3);
  window.addEventListener('focus', note);
  window.addEventListener('blur', note);
  document.addEventListener('visibilitychange', note);
  window.addEventListener('pagehide', leave);
  return () => {
    clearInterval(timer);
    window.removeEventListener('focus', note);
    window.removeEventListener('blur', note);
    document.removeEventListener('visibilitychange', note);
    window.removeEventListener('pagehide', leave);
    leave();
  };
}

function withinRateLimit(now: number): boolean {
  recentSends = recentSends.filter((at) => now - at < RATE_WINDOW_MS);
  if (recentSends.length >= MAX_PER_WINDOW) return false;
  recentSends.push(now);
  return true;
}

/**
 * Whether this exact notification was already shown inside the dedupe window.
 *
 * A pure query. Recording is {@link recordSignature}'s job and deliberately
 * separate, because this used to record as a side effect and was called before
 * the burst ceiling — so a flurry past the ceiling registered dedupe entries
 * for notifications that were never shown, and a genuine re-emission of one of
 * them within the next five seconds was swallowed as a duplicate of something
 * the user never saw. The backend re-emits a chat message from both session
 * loops, which is the duplication this exists for, so that was not theoretical.
 */
function isDuplicate(signature: string, now: number): boolean {
  for (const [key, expiry] of recentSignatures) {
    if (expiry <= now) recentSignatures.delete(key);
  }
  return recentSignatures.has(signature);
}

/** Remember a notification that actually reached the shell. */
function recordSignature(signature: string, now: number): void {
  recentSignatures.set(signature, now + DEDUPE_WINDOW_MS);
}

/**
 * Whether a notification of this category should be shown right now.
 *
 * Exported so callers with expensive bodies to build — resolving a friend's
 * nickname, formatting a size — can bail before doing the work.
 *
 * `friendHash` names the friend a friend notification is about, so that
 * friend's own setting can stand in for the category's. The master switch is
 * never overridden: it is the one place a user turns everything off.
 */
export function shouldNotify(category: NotifyCategory, friendHash?: string): boolean {
  if (deliveryUnavailable) return false;
  // The chat window hears every event the main window does. The main window
  // alone speaks, or each message would be announced twice.
  if (isChatWindow()) return false;
  const settings = get(appSettings);
  // Unknown settings means the app has not finished booting. Staying silent is
  // the conservative reading: a missed notification during the first second is
  // nothing, an unwanted one is a broken promise.
  if (!settings) return false;
  if (!settings.notifications_enabled) return false;
  if (friendHash && (category === 'friend_online' || category === 'friend_message')) {
    if (!friendNotifies(settings, friendHash, category === 'friend_online' ? 'online' : 'messages')) {
      return false;
    }
  } else if (!settings[CATEGORY_SETTING[category]]) {
    return false;
  }
  if (settings.notifications_only_when_unfocused && emberIsFocused(category)) return false;
  return true;
}

/**
 * Show a desktop notification, subject to {@link shouldNotify}, deduplication
 * and the burst ceiling.
 *
 * Never throws and never rejects: every caller is an event listener whose real
 * job is updating a store, and a failed notification must not take that down.
 */
export async function notify(
  category: NotifyCategory,
  title: string,
  body = '',
  friendHash?: string,
): Promise<void> {
  // emberd's computer has nobody at it: the browser shows them, while the
  // page is open and the browser allows it.
  if (isServer && browserNotificationState() !== 'granted') return;
  if (!shouldNotify(category, friendHash)) return;
  const trimmedTitle = title.trim();
  if (!trimmedTitle) return;

  const now = Date.now();
  const signature = `${category}|${trimmedTitle}|${body}`;
  if (isDuplicate(signature, now)) return;
  // Recorded only once this notification has cleared the burst ceiling and is
  // actually going to the shell. Recording before the ceiling let a suppressed
  // notification silence its own genuine re-emission for the next five seconds.
  if (!withinRateLimit(now)) return;
  recordSignature(signature, now);

  if (isServer) {
    showInBrowser(trimmedTitle, body, signature);
    return;
  }
  try {
    await showNotification(trimmedTitle, body);
  } catch (error) {
    // Only a refusal by the shell may latch the "give up" flag, because only
    // that will keep happening until something changes. The two codes below are
    // facts about *this* message: the backend's own ceiling doing its job, and
    // a title that sanitized away to nothing. Latching on either would be
    // wrong in principle, and there is no longer any way back from it —
    // `resetNotificationAvailability` was removed once the Settings test button
    // went — so one bad message would silently cost the whole feature for the
    // rest of the session.
    const aboutThisMessage =
      isCodedError(error, 'notification_rate_limited')
      || isCodedError(error, 'notification_empty_title');
    if (!aboutThisMessage) {
      deliveryUnavailable = true;
      console.warn('Desktop notifications unavailable; suppressing further attempts:', error);
    }
  }
}

/** Whether this browser shows emberd's notifications: `unsupported` where a
 *  page may not, which is any not served over HTTPS or from localhost, and
 *  `unavailable` in a browser that has none for an open page. */
export type BrowserNotificationState = 'granted' | 'denied' | 'default' | 'unsupported' | 'unavailable';

/** Chrome on Android, and those made from it, ask for permission and then
 *  refuse to show one. */
function refusesPageNotifications(): boolean {
  const agent = typeof navigator === 'undefined' ? '' : (navigator.userAgent ?? '');
  return /Android/i.test(agent) && /Chrome\//i.test(agent);
}

export function browserNotificationState(): BrowserNotificationState {
  if (typeof window === 'undefined' || !window.isSecureContext) return 'unsupported';
  if (typeof Notification === 'undefined' || refusesPageNotifications()) return 'unavailable';
  return Notification.permission;
}

/** Ask the browser to allow them. Call it from a click: browsers ask for
 *  nothing else. */
export async function askForBrowserNotifications(): Promise<BrowserNotificationState> {
  const state = browserNotificationState();
  if (state === 'unsupported' || state === 'unavailable') return state;
  try {
    return await Notification.requestPermission();
  } catch {
    return browserNotificationState();
  }
}

/** The browser's notification, cut to lengths a notification can show, as
 *  the desktop's backend cuts them. Clicking it brings the page forward.
 *  Tagged with `signature`: every open tab gets the same event, and the
 *  browser shows one notification per tag rather than one per tab. */
function showInBrowser(title: string, body: string, signature: string): void {
  try {
    const shown = new Notification(title.slice(0, 120), {
      body: body.slice(0, 300),
      icon: '/icon.png',
      tag: signature.slice(0, 512),
    });
    shown.onclick = () => {
      window.focus();
      shown.close();
    };
  } catch (error) {
    console.warn('The browser did not show a notification:', error);
  }
}

function isCodedError(error: unknown, code: string): boolean {
  if (typeof error !== 'string') return false;
  try {
    const parsed: unknown = JSON.parse(error);
    return (
      !!parsed
      && typeof parsed === 'object'
      && (parsed as { __coded?: unknown }).__coded === true
      && (parsed as { code?: unknown }).code === code
    );
  } catch {
    return false;
  }
}

/** Test seam: drop the dedupe and burst state between cases. */
export function resetNotificationThrottleForTest(): void {
  recentSignatures.clear();
  recentSends = [];
  deliveryUnavailable = false;
}
