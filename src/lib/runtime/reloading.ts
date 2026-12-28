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
