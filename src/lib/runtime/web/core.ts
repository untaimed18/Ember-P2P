/*
 * `@tauri-apps/api/core` for the browser build: what `emberd` serves to a web
 * browser. `invoke` posts the same command and arguments to the server, which
 * runs the same command the desktop app's IPC would.
 */

import * as m from '$lib/paraglide/messages';
import { loggedOut, REQUEST_HEADER } from './session';

export type InvokeArgs = Record<string, unknown>;

/** Set from `pagehide`, ahead of the layout's own listener, which sends what
 *  Undo toasts held back: a request the page makes as it goes is cancelled
 *  with it unless it is `keepalive`. */
let leaving = false;
if (typeof window !== 'undefined') {
  window.addEventListener('pagehide', () => { leaving = true; });
  window.addEventListener('pageshow', () => { leaving = false; });
}

export async function invoke<T>(cmd: string, args?: InvokeArgs): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/invoke/${encodeURIComponent(cmd)}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json', [REQUEST_HEADER]: '1' },
      body: JSON.stringify(args ?? {}),
      keepalive: leaving,
    });
  } catch {
    // The browser's own words for it ("Failed to fetch") are English and
    // name nothing to do.
    throw m.web_runtime_unreachable();
  }
  if (response.status === 401) {
    loggedOut();
  }
  let body: { ok?: unknown; error?: unknown };
  try {
    body = await response.json();
  } catch {
    throw m.web_runtime_bad_status({ status: response.status });
  }
  if ('error' in body) throw body.error;
  return body.ok as T;
}

/** Only the desktop updater streams over a channel, and `emberd` has none. */
export class Channel<T> {
  onmessage: (message: T) => void = () => {};
}

/** A library file for the browser's player, served with the same checks as
 *  the desktop's `ember-media` protocol. */
export function convertFileSrc(path: string, _protocol?: string): string {
  return `/api/media?path=${encodeURIComponent(path)}`;
}
