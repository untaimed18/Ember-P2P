/*
 * `@tauri-apps/api/event` for the browser build. The backend's events come
 * over one WebSocket to `emberd` (`/api/events`), in the shape Tauri hands
 * listeners; `emit` stays within this page, as the frontend only ever emits
 * to its own windows.
 */

import { writable } from 'svelte/store';
import { keepForReload, markReloading } from '../reloading';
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

/** Whether the event stream is up. False only once it has dropped or failed
 *  to open: the layout says so while it is reconnecting. */
export const eventsConnected = writable(true);

const handlers = new Map<string, Set<EventCallback<unknown>>>();
let socket: WebSocket | null = null;
let opened = false;
let lost = false;
let retryMs = 1_000;
let nextId = 1;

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
    before.close();
  };
}

onNewSession(moveStream);

function connect() {
  if (socket || typeof window === 'undefined') return;
  const ws = openStream();
  socket = ws;
  ws.onopen = () => {
    retryMs = 1_000;
    if (lost && (opened || mayReloadFirst())) {
      // Events sent while the stream was down are gone; the page reads its
      // state afresh rather than show what it missed.
      markReloading();
      keepForReload();
      location.reload();
      return;
    }
    lost = false;
    opened = true;
    eventsConnected.set(true);
  };
  attach(ws);
}

/** Take events from `ws`, and notice when it ends. */
function attach(ws: WebSocket) {
  ws.onmessage = (message) => {
    try {
      const data = JSON.parse(String(message.data)) as { event: string; payload: unknown };
      dispatch(data.event, data.payload);
    } catch (error) {
      console.warn('Unreadable event from emberd:', error);
    }
  };
  ws.onclose = (close) => {
    socket = null;
    if (close.code === CLOSE_LOGGED_OUT) {
      // Another tab may have changed the password, and this browser is still
      // signed in: then the page reloads as after any lost stream, keeping
      // what was typed.
      lost = true;
      retry();
      return;
    }
    // A first try that failed counts too: what the page read before the
    // stream opens may be out of date by then. A page that fell behind had
    // the stream, so it always reloads.
    if (close.code === CLOSE_BEHIND) opened = true;
    lost = true;
    eventsConnected.set(false);
    setTimeout(retry, retryMs);
    retryMs = Math.min(retryMs * 2, MAX_RETRY_MS);
  };
}

/** A session that ended while the stream was down refuses the upgrade with
 *  no close code to say so: ask before trying again. */
function retry() {
  readSession()
    .then((session) => {
      if (session.authenticated) connect();
      else loggedOut();
    })
    .catch(() => {
      setTimeout(retry, retryMs);
      retryMs = Math.min(retryMs * 2, MAX_RETRY_MS);
    });
}

export async function listen<T>(event: string, handler: EventCallback<T>): Promise<UnlistenFn> {
  onSignedIn(connect);
  let listeners = handlers.get(event);
  if (!listeners) {
    listeners = new Set();
    handlers.set(event, listeners);
  }
  const callback = handler as EventCallback<unknown>;
  listeners.add(callback);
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
