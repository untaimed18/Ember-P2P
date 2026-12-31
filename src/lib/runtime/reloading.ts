/*
 * Whether Ember is reloading its own page, as the browser build does once its
 * event stream is back, or its session has ended. A page that asks before it is closed over unsaved
 * edits, and keeps them across a reload, has nothing to ask then.
 */

let reloading = false;

export function markReloading(): void {
  reloading = true;
}

export const isReloading = (): boolean => reloading;

const beforeReload = new Set<() => void>();

/** Run `keep` before the page reloads itself with the same person signed in,
 *  to keep what a reload would lose. Not run when the session has ended. */
export function onReloading(keep: () => void): () => void {
  beforeReload.add(keep);
  return () => {
    beforeReload.delete(keep);
  };
}

export function keepForReload(): void {
  for (const keep of beforeReload) {
    try {
      keep();
    } catch (error) {
      console.warn('Could not keep something across the reload:', error);
    }
  }
}

const holds = new Set<() => boolean>();

/** Put off a reload the page would make by itself for as long as `busy` says
 *  that something would be lost by it: an upload, edits not saved. */
export function holdReload(busy: () => boolean): () => void {
  holds.add(busy);
  return () => {
    holds.delete(busy);
  };
}

const TYPED = 'input:not([type]), input[type="text"], input[type="search"], input[type="password"], input[type="number"], input[type="url"], textarea, [contenteditable="true"]';

/** Whether something is typed where the cursor is, other than a draft that is
 *  kept across a reload (`data-keeps-draft`). */
function typing(): boolean {
  const at = document.activeElement;
  if (!at?.matches(TYPED) || at.closest('[data-keeps-draft]')) return false;
  return 'value' in at ? !!at.value : !!at.textContent;
}

/** A window open over the page, but for emberd's own question, which it asks
 *  again after a reload. */
function windowOpen(): boolean {
  return [...document.querySelectorAll('[aria-modal="true"]')].some((el) => !el.closest('.server-question'));
}

/** Whether a reload now would lose what someone is in the middle of. */
export function reloadHeld(): boolean {
  for (const busy of holds) {
    try {
      if (busy()) return true;
    } catch (error) {
      console.warn('Could not ask whether a reload may go ahead:', error);
    }
  }
  return typeof document !== 'undefined' && typeof document.querySelectorAll === 'function' && (windowOpen() || typing());
}
