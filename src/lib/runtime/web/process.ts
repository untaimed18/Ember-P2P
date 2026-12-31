/*
 * `@tauri-apps/plugin-process` for the browser build. `relaunch` restarts
 * `emberd` (which saves everything first and starts again in place), waits
 * for it to answer, and reloads the page.
 */

import * as m from '$lib/paraglide/messages';
import { REQUEST_HEADER } from './session';

const POLL_MS = 1_000;
/** Long enough for a clean stop, which can take most of a minute. */
const GIVE_UP_MS = 180_000;

/** How emberd answers. `stopped` is one without a network: the old one on its way
 *  out, or a new one that could not start it, a port still being taken say, and
 *  has a page to show that on. A proxy's own word for an emberd that is gone is
 *  `gone`. */
async function health(): Promise<'up' | 'stopped' | 'gone'> {
  try {
    const response = await fetch('/api/health', { cache: 'no-store' });
    if (response.ok) return 'up';
    return response.status === 503 && (await response.text()) === 'the network has stopped' ? 'stopped' : 'gone';
  } catch {
    return 'gone';
  }
}

export async function relaunch(): Promise<void> {
  let response: Response;
  try {
    response = await fetch('/api/restart', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { [REQUEST_HEADER]: '1' },
    });
  } catch {
    throw new Error(m.web_runtime_unreachable());
  }
  if (!response.ok) throw new Error(m.web_runtime_bad_status({ status: response.status }));
  const started = Date.now();
  // First the old process going away, then the new one answering.
  let down = false;
  while (Date.now() - started < GIVE_UP_MS) {
    await new Promise((resolve) => setTimeout(resolve, POLL_MS));
    const now = await health();
    if (now === 'gone') down = true;
    // The gap between the two can be too short to be seen.
    else if (down || Date.now() - started > (now === 'up' ? 10_000 : 60_000)) {
      location.reload();
      return;
    }
  }
  throw new Error(m.web_runtime_restart_lost());
}

export async function exit(_code?: number): Promise<void> {}
