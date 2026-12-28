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
