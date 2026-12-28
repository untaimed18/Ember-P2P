/**
 * When to ask someone to support Ember.
 *
 * The rules, all per install (none of these keys are in a backup):
 *  - Nobody is asked in their first two weeks, before they know if they like it.
 *  - Shown, it then waits 30 days, whatever is done with it.
 *  - Opening the support page, from here or from any of the buttons for it,
 *    puts it off for half a year: whether someone then gave cannot be known,
 *    and one who did should not be asked again a month later.
 *  - "Don't show again" is for good.
 *  - Never within a day of the backup reminder: one request at a time.
 */
import { backupReminderShownAt, firstSeenAt } from '$lib/backupReminder';

type StorageLike = Pick<Storage, 'getItem' | 'setItem'>;

const DAY_MS = 24 * 60 * 60 * 1000;

const FIRST_SEEN_KEY = 'ember.support.firstSeenAt';
const QUIET_UNTIL_KEY = 'ember.support.quietUntil';
const NEVER_KEY = 'ember.support.never';

export const FIRST_ASK_AFTER_MS = 14 * DAY_MS;
export const ASK_AGAIN_AFTER_MS = 30 * DAY_MS;
export const AFTER_SUPPORT_MS = 182 * DAY_MS;

function readTime(storage: StorageLike, key: string): number | null {
  const raw = storage.getItem(key);
  const value = raw === null ? NaN : Number(raw);
  return Number.isFinite(value) && value > 0 ? value : null;
}

function writeTime(storage: StorageLike, key: string, at: number): void {
  storage.setItem(key, String(Math.floor(at)));
}

/** Whether to ask now. The first call on an install starts its clock. */
export function supportPromptDue(storage: StorageLike, now: number): boolean {
  if (storage.getItem(NEVER_KEY) !== null) return false;
  let since = readTime(storage, FIRST_SEEN_KEY);
  if (since === null || since > now) {
    since = now;
    writeTime(storage, FIRST_SEEN_KEY, now);
  }
  // The backup reminder has counted for longer, on an install older than this.
  const seenBefore = firstSeenAt(storage);
  if (seenBefore !== null && seenBefore < since) since = seenBefore;
  if (now - since < FIRST_ASK_AFTER_MS) return false;

  const quietUntil = readTime(storage, QUIET_UNTIL_KEY);
  // Further off than it is ever put was set while the clock ran ahead.
  if (quietUntil !== null && quietUntil > now && quietUntil <= now + AFTER_SUPPORT_MS) return false;

  const reminded = backupReminderShownAt(storage);
  return reminded === null || Math.abs(now - reminded) >= DAY_MS;
}

/** It was shown: whatever is done with it, wait 30 days. */
export function noteSupportPromptShown(storage: StorageLike, now: number): void {
  writeTime(storage, QUIET_UNTIL_KEY, now + ASK_AGAIN_AFTER_MS);
}

/** The support page was opened. */
export function noteSupportPageOpened(storage: StorageLike, now: number): void {
  writeTime(storage, QUIET_UNTIL_KEY, now + AFTER_SUPPORT_MS);
}

/** "Don't show again". */
export function neverAskForSupport(storage: StorageLike): void {
  storage.setItem(NEVER_KEY, '1');
}
