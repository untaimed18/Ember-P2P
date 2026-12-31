/*
 * `@tauri-apps/api/event` for the browser build. The backend's events come
 * over one WebSocket to `emberd` (`/api/events`), in the shape Tauri hands
 * listeners; `emit` stays within this page, as the frontend only ever emits
 * to its own windows.
 */

import { writable } from 'svelte/store';
import { keepForReload, markReloading, reloadHeld } from '../reloading';
import { loggedOut, onNewSession, onSignedIn, readSession } from './session';

export interface Event<T> {
  event: string;
  id: number;
  payload: T;
}

export type EventCallback<T> = (event: Event<T>) => void;
export type UnlistenFn = () => void;

/** The close code `emberd` uses for a page that fell behind its events, and
 *  the one for a session that ended. */
const CLOSE_BEHIND = 4000;
const CLOSE_LOGGED_OUT = 4001;
/** A restart or an upgrade takes seconds, and a session check costs the
 *  server nothing, so the page is back soon after emberd is. */
const MAX_RETRY_MS = 5_000;

/** A page whose first try at the stream failed reloads once it opens, but not
 *  again this soon: a first try that fails on every load would never let the
 *  page settle. */
const FIRST_RELOAD_EVERY_MS = 60_000;
const FIRST_RELOAD_KEY = 'emberd-events-reloaded';

/** `emberd` says it is there every 25 seconds (`emberd:alive`). One not heard
 *  for this long is a connection that died without a word, as a sleep or a
 *  change of network leaves behind. */
const SILENT_MS = 60_000;
const LISTEN_EVERY_MS = 10_000;
/** What arrived during a sleep is handed over only after it, so a stream that
 *  seems dead is given this long to show otherwise. */
const SECOND_LOOK_MS = 3_000;

/** Tries at the stream that fail one after another, each just after `emberd`
 *  let the session in, before something in between must be blocking it. */
const BLOCKED_AFTER = 3;

/** How long a page that is starting waits for the stream before it goes on
 *  reading its state without. */
const FIRST_OPEN_MS = 3_000;

/** How long a try at the stream, or the question whether this browser is still
 *  signed in, may hang before it counts as failed: a change of network leaves
 *  one that is never answered. */
const GIVE_UP_MS = 20_000;

/** How often a reload that was put off looks whether it may go ahead. */
const HELD_EVERY_MS = 2_000;

/** Heard on this page alone, once the stream is back and the page did not
 *  reload: what was asked or closed meanwhile is to be read again. */
export const RECONNECTED_EVENT = 'emberd:reconnected';

/** Whether the event stream is up. False only once it has dropped or failed
 *  to open: the layout says so while it is reconnecting. */
export const eventsConnected = writable(true);
/** Whether `emberd` answers but the stream never opens. */
export const eventsBlocked = writable(false);
/** Whether the page is to reload for what it missed, once nothing would be
 *  lost by it. */
export const reloadWaiting = writable(false);

const handlers = new Map<string, Set<EventCallback<unknown>>>();
let socket: WebSocket | null = null;
let opened = false;
let lost = false;
let retryMs = 1_000;
let nextId = 1;
let failedOpens = 0;
let heardAt = 0;
let suspectedAt = 0;
let heldTimer: ReturnType<typeof setInterval> | undefined;
let retryTimer: ReturnType<typeof setTimeout> | undefined;
let openTimer: ReturnType<typeof setTimeout> | undefined;
/** The page's first try at the stream, until it opened, failed or took too
 *  long. */
let firstTry: Promise<void> | null = null;
let firstTried: () => void = () => {};

function dispatch(event: string, payload: unknown) {
  const listeners = handlers.get(event);
  if (!listeners) return;
  const message = { event, id: nextId++, payload };
  for (const listener of [...listeners]) {
    try {
      listener(message);
    } catch (error) {
      console.error(`Listener for ${event} failed:`, error);
    }
  }
}

/** Whether a page that never had the stream may reload now, noting that it
 *  does. Without storage to note it in, it may not. */
function mayReloadFirst(): boolean {
  try {
    const last = Number(sessionStorage.getItem(FIRST_RELOAD_KEY));
    if (last && Math.abs(Date.now() - last) < FIRST_RELOAD_EVERY_MS) return false;
    sessionStorage.setItem(FIRST_RELOAD_KEY, String(Date.now()));
    return true;
  } catch {
    return false;
  }
}

function openStream(): WebSocket {
  const scheme = location.protocol === 'https:' ? 'wss' : 'ws';
  return new WebSocket(`${scheme}://${location.host}/api/events`);
}

/** The stream was let in by a session that is gone, and `emberd` would close
 *  it as signed out within the minute. Open one for the new session, and let
 *  the old one go once it is up, so no event is missed in between. If it does
 *  not come up, the old one's closing reloads the page, still signed in. */
function moveStream() {
  const before = socket;
  // One that is reconnecting does so with the new session anyway.
  if (!before || !opened || lost) return;
  const ws = openStream();
  ws.onopen = () => {
    if (socket !== before) {
      ws.close();
      return;
    }
    before.onmessage = null;
    before.onclose = null;
    socket = ws;
    attach(ws);
    heardAt = Date.now();
    before.close();
  };
}

onNewSession(moveStream);

/** Reload for the events that were missed, keeping what can be kept. */
export function reloadForMissed(): void {
  markReloading();
  keepForReload();
  location.reload();
}

/** Reload as soon as nothing would be lost by it. Until then the page goes on
 *  with the stream it has. */
function reloadWhenFree() {
  if (!reloadHeld()) {
    reloadForMissed();
    return;
  }
  reloadWaiting.set(true);
  heldTimer ??= setInterval(() => {
    // Not while the stream is down again: the page would not come back.
    if (socket && !lost && !reloadHeld()) {
      clearInterval(heldTimer);
      reloadForMissed();
    }
  }, HELD_EVERY_MS);
  dispatch(RECONNECTED_EVENT, null);
}

function connect() {
  if (socket || typeof window === 'undefined') return;
  const ws = openStream();
  socket = ws;
  if (!firstTry) {
    firstTry = new Promise((resolve) => (firstTried = resolve));
    setTimeout(() => {
      // What the page reads now may be out of date once it does open.
      if (!opened) lost = true;
      firstTried();
    }, FIRST_OPEN_MS);
    setInterval(listenForLife, LISTEN_EVERY_MS);
    window.addEventListener?.('online', listenForLife);
    if (typeof document !== 'undefined') document.addEventListener?.('visibilitychange', listenForLife);
  }
  clearTimeout(openTimer);
  openTimer = setTimeout(() => {
    if (socket !== ws || heardAt) return;
    letGo(ws);
    openFailed();
    streamLost();
  }, GIVE_UP_MS);
  ws.onopen = () => {
    clearTimeout(openTimer);
    retryMs = 1_000;
    failedOpens = 0;
    heardAt = Date.now();
    eventsBlocked.set(false);
    // Events sent while the stream was down are gone; the page reads its
    // state afresh rather than show what it missed.
    const missed = lost && (opened || mayReloadFirst());
    lost = false;
    opened = true;
    eventsConnected.set(true);
    firstTried();
    if (missed) reloadWhenFree();
  };
  attach(ws);
}

/** Drop a stream that has gone silent, rather than wait for the browser to
 *  notice, which takes minutes. */
function listenForLife() {
  const ws = socket;
  if (!ws || !heardAt || Date.now() - heardAt <= SILENT_MS) {
    suspectedAt = 0;
    return;
  }
  if (!suspectedAt) {
    suspectedAt = Date.now();
    setTimeout(listenForLife, SECOND_LOOK_MS);
    return;
  }
  if (Date.now() - suspectedAt < SECOND_LOOK_MS) return;
  suspectedAt = 0;
  letGo(ws);
  streamLost();
}

/** Close `ws` and hear no more of it: its own end could take minutes. */
function letGo(ws: WebSocket) {
  ws.onopen = null;
  ws.onmessage = null;
  ws.onclose = null;
  ws.close();
}

/** A try that did not open. A restart is not counted, as the session check
 *  before each further try fails for as long as it takes. */
function openFailed() {
  firstTried();
  if (++failedOpens >= BLOCKED_AFTER) eventsBlocked.set(true);
}

/** The stream is gone: ask for another. */
function streamLost() {
  socket = null;
  heardAt = 0;
  lost = true;
  eventsConnected.set(false);
  retryLater();
}

/** One try is ever waiting, whatever asked for it. */
function retryLater() {
  clearTimeout(retryTimer);
  retryTimer = setTimeout(retry, retryMs);
  retryMs = Math.min(retryMs * 2, MAX_RETRY_MS);
}

/** Take events from `ws`, and notice when it ends. */
function attach(ws: WebSocket) {
  heardAt = 0;
  ws.onmessage = (message) => {
    heardAt = Date.now();
    try {
      const data = JSON.parse(String(message.data)) as { event: string; payload: unknown };
      dispatch(data.event, data.payload);
    } catch (error) {
      console.warn('Unreadable event from emberd:', error);
    }
  };
  ws.onclose = (close) => {
    if (close.code === CLOSE_LOGGED_OUT) {
      // Another tab may have changed the password, and this browser is still
      // signed in: then the page reloads as after any lost stream, keeping
      // what was typed.
      streamLost();
      retry();
      return;
    }
    if (!heardAt) openFailed();
    // A first try that failed counts too: what the page read before the
    // stream opens may be out of date by then. A page that fell behind had
    // the stream, so it always reloads.
    if (close.code === CLOSE_BEHIND) opened = true;
    streamLost();
  };
}

/** A session that ended while the stream was down refuses the upgrade with
 *  no close code to say so: ask before trying again. */
function retry() {
  clearTimeout(retryTimer);
  // Not `AbortSignal.timeout`, which Safari has only since 16: before that it
  // threw here, and the page never tried again.
  const asking = new AbortController();
  const giveUp = setTimeout(() => asking.abort(), GIVE_UP_MS);
  readSession(asking.signal)
    .finally(() => clearTimeout(giveUp))
    .then((session) => {
      if (session.authenticated) {
        connect();
        return;
      }
      // Asks for itself, and reloads the page for the sign-in. Should it find
      // otherwise, or a password change be under way, this asks again.
      loggedOut();
      retryLater();
    })
    .catch(retryLater);
}

export async function listen<T>(event: string, handler: EventCallback<T>): Promise<UnlistenFn> {
  // The first alone: from then on it is asked for again by `retry`, which
  // looks first whether emberd is there.
  if (!firstTry) onSignedIn(connect);
  let listeners = handlers.get(event);
  if (!listeners) {
    listeners = new Set();
    handlers.set(event, listeners);
  }
  const callback = handler as EventCallback<unknown>;
  listeners.add(callback);
  // Whoever listens reads the state next, as the desktop app's pages do once
  // listening. An event sent before the stream is up reaches nobody. Not
  // waited for before the sign-in, when there is none to come.
  if (firstTry) await firstTry;
  return () => {
    listeners?.delete(callback);
  };
}

export async function once<T>(event: string, handler: EventCallback<T>): Promise<UnlistenFn> {
  const unlisten = await listen<T>(event, (message) => {
    unlisten();
    handler(message);
  });
  return unlisten;
}

/** To the listeners on this page, as Tauri's reaches the app's own windows. */
export async function emit(event: string, payload?: unknown): Promise<void> {
  dispatch(event, payload);
}
