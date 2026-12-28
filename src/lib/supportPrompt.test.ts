import { describe, expect, it } from 'vitest';
import { backupReminderDue, noteBackupReminderShown } from './backupReminder';
import {
  AFTER_SUPPORT_MS,
  ASK_AGAIN_AFTER_MS,
  FIRST_ASK_AFTER_MS,
  neverAskForSupport,
  noteSupportPageOpened,
  noteSupportPromptShown,
  supportPromptDue,
} from './supportPrompt';

const START = Date.UTC(2026, 0, 1);
const DAY = 24 * 60 * 60 * 1000;

function memory() {
  const held = new Map<string, string>();
  return {
    getItem: (key: string) => held.get(key) ?? null,
    setItem: (key: string, value: string) => void held.set(key, value),
  };
}

/** An install that has been there long enough to be asked. */
function settled() {
  const storage = memory();
  supportPromptDue(storage, START - FIRST_ASK_AFTER_MS);
  return storage;
}

describe('support prompt', () => {
  it('leaves a new install alone for two weeks', () => {
    const storage = memory();
    expect(supportPromptDue(storage, START)).toBe(false);
    expect(supportPromptDue(storage, START + FIRST_ASK_AFTER_MS - 1)).toBe(false);
    expect(supportPromptDue(storage, START + FIRST_ASK_AFTER_MS)).toBe(true);
  });

  it('counts the time an install was there before this was', () => {
    const storage = memory();
    backupReminderDue(storage, START - FIRST_ASK_AFTER_MS);
    expect(supportPromptDue(storage, START)).toBe(true);
  });

  it('asks again only after 30 days', () => {
    const storage = settled();
    noteSupportPromptShown(storage, START);
    expect(supportPromptDue(storage, START + ASK_AGAIN_AFTER_MS - 1)).toBe(false);
    expect(supportPromptDue(storage, START + ASK_AGAIN_AFTER_MS)).toBe(true);
  });

  it('waits half a year once the support page was opened', () => {
    const storage = settled();
    noteSupportPromptShown(storage, START);
    noteSupportPageOpened(storage, START);
    expect(supportPromptDue(storage, START + ASK_AGAIN_AFTER_MS)).toBe(false);
    expect(supportPromptDue(storage, START + AFTER_SUPPORT_MS)).toBe(true);
  });

  it('never asks again once told not to', () => {
    const storage = settled();
    expect(supportPromptDue(storage, START)).toBe(true);
    neverAskForSupport(storage);
    expect(supportPromptDue(storage, START + 3650 * DAY)).toBe(false);
  });

  it('keeps a day clear of the backup reminder', () => {
    const storage = settled();
    noteBackupReminderShown(storage, START);
    expect(supportPromptDue(storage, START + DAY - 1)).toBe(false);
    expect(supportPromptDue(storage, START + DAY)).toBe(true);
  });

  it('is not held back for years by a clock that ran ahead', () => {
    const storage = settled();
    noteSupportPromptShown(storage, START + 3650 * DAY);
    expect(supportPromptDue(storage, START)).toBe(true);
  });
});
