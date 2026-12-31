/*
 * The web interface's login: whether this browser is signed in to `emberd`,
 * and the calls that sign it in and out.
 */

import { markReloading } from '../reloading';

/** The header `emberd` requires on every request that changes something, so
 *  a form on another site cannot make one. */
export const REQUEST_HEADER = 'x-ember-request';

export interface ServerSession {
  authenticated: boolean;
  /** No password is set yet: the first visit chooses one, with the code
   *  `emberd` printed to its log. */
  setup_required: boolean;
  min_password_chars: number;
  version: string;
}

/** Whether what this page sends can be read on the way. Only the browser knows:
 *  with a reverse proxy, or Docker, in between, emberd sees another connection
 *  than the browser's. One to this same computer counts as safe. */
export function connectionUnencrypted(): boolean {
  return typeof window !== 'undefined' && !window.isSecureContext;
}

export async function readSession(signal?: AbortSignal): Promise<ServerSession> {
  const response = await fetch('/api/session', { credentials: 'same-origin', cache: 'no-store', signal });
  if (!response.ok) {
    // Loaded only here: everything in the web runtime imports this module,
    // and the message catalog is too heavy to load for the one failure.
    const m = await import('$lib/paraglide/messages');
    throw new Error(m.web_runtime_bad_status({ status: response.status }));
  }
  return response.json();
}

/** What a refused login says: the coded error the backend sends. */
async function post(path: string, body: unknown): Promise<void> {
  let response: Response;
  try {
    response = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'content-type': 'application/json', [REQUEST_HEADER]: '1' },
      body: JSON.stringify(body),
    });
  } catch {
    // The browser's own words for it are English and name nothing to do.
    const m = await import('$lib/paraglide/messages');
    throw m.web_runtime_unreachable();
  }
  if (response.ok) return;
  let error: unknown = null;
  try {
    const reply = await response.json();
    if (reply && 'error' in reply) error = reply.error;
  } catch {
    // The status is all there is.
  }
  if (error === null) {
    const m = await import('$lib/paraglide/messages');
    error = m.web_runtime_bad_status({ status: response.status });
  }
  throw error;
}

export function logIn(password: string): Promise<void> {
  return post('/api/login', { password });
}

export function setUp(code: string, password: string): Promise<void> {
  return post('/api/setup', { code, password });
}

/** Ends every session and starts a new one for this browser, which the open
 *  event stream then has to move to: see {@link onNewSession}. */
export async function changePassword(current: string, next: string): Promise<void> {
  changingPassword = true;
  try {
    await post('/api/password', { current, new: next });
  } finally {
    changingPassword = false;
  }
  moveToNewSession?.();
}

/** The old session is gone before the answer with the new one arrives: a
 *  request refused in between says nothing, and reloading would drop it. */
let changingPassword = false;

let moveToNewSession: (() => void) | null = null;

/** Run `run` when this browser's session was replaced by a new one. */
export function onNewSession(run: () => void): void {
  moveToNewSession = run;
}

const SIGNED_OUT_KEY = 'emberd-signed-out';

/** Whether someone signed out in this browser, in any tab, since the last
 *  sign-in. A session that only ran out is not that. */
export function signedOutHere(): boolean {
  try {
    return localStorage.getItem(SIGNED_OUT_KEY) === '1';
  } catch {
    return false;
  }
}

export function noteSignedOut(out: boolean): void {
  try {
    if (out) localStorage.setItem(SIGNED_OUT_KEY, '1');
    else localStorage.removeItem(SIGNED_OUT_KEY);
  } catch {
    // Without storage nothing was kept to clear.
  }
}

export async function logOut(): Promise<void> {
  // First: another tab may reach the sign-in page before this one.
  noteSignedOut(true);
  try {
    await post('/api/logout', {});
  } catch (error) {
    noteSignedOut(false);
    throw error;
  }
  location.reload();
}

let signedIn = false;
let reloading = false;
const whenSignedIn: Array<() => void> = [];

/** The layout found this browser signed in: requests may now count on it, and
 *  the event stream may open. */
export function markSignedIn(): void {
  if (signedIn) return;
  signedIn = true;
  for (const run of whenSignedIn.splice(0)) run();
}

/** Run `run` once signed in (now, if already). */
export function onSignedIn(run: () => void): void {
  if (signedIn) run();
  else whenSignedIn.push(run);
}

/** A request was refused for want of a session (logged out elsewhere, the
 *  password changed, or it expired): the page goes back to the login. Asked
 *  again first, as a refusal can arrive after this browser was given a new
 *  one. Before the page knew it was signed in a refusal is expected, and
 *  reloading would only loop. */
export function loggedOut(): void {
  if (!signedIn || reloading || changingPassword) return;
  reloading = true;
  readSession()
    .then((session) => {
      if (session.authenticated) {
        reloading = false;
        return;
      }
      markReloading();
      location.reload();
    })
    .catch(() => {
      // Not reachable: the event stream asks again until it is.
      reloading = false;
    });
}
