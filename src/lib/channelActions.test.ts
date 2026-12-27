import { describe, expect, it } from 'vitest';
import { afterJoin, canChangeBan } from './channelActions';

describe('canChangeBan', () => {
  const owner = { is_owner: true, you_are_moderator: false };
  const moderator = { is_owner: false, you_are_moderator: true };
  const member = { is_owner: false, you_are_moderator: false };
  const plain = { banned: false, moderator: false };

  it('leaves everything to the owner', () => {
    expect(canChangeBan(owner, plain, false)).toBe(true);
    expect(canChangeBan(owner, { banned: false, moderator: true }, false)).toBe(true);
    expect(canChangeBan(owner, { banned: true, moderator: false, banned_by_owner: true }, false)).toBe(true);
  });

  it('lets a moderator act on members, and on what moderators banned', () => {
    expect(canChangeBan(moderator, plain, false)).toBe(true);
    expect(canChangeBan(moderator, { banned: true, moderator: false, banned_by_owner: false }, false)).toBe(true);
    // An older backend does not say whose ban it is; it refuses if it has to.
    expect(canChangeBan(moderator, { banned: true, moderator: false }, false)).toBe(true);
  });

  it('keeps a moderator from the owner, other moderators and the owner’s bans', () => {
    expect(canChangeBan(moderator, plain, true)).toBe(false);
    expect(canChangeBan(moderator, { banned: false, moderator: true }, false)).toBe(false);
    expect(canChangeBan(moderator, { banned: true, moderator: false, banned_by_owner: true }, false)).toBe(false);
  });

  it('gives a plain member nothing', () => {
    expect(canChangeBan(member, plain, false)).toBe(false);
  });
});

describe('afterJoin', () => {
  const base = {
    pageGone: false,
    selectedId: null as string | null,
    openedFrom: null as string | null,
    settingsDirty: false,
    inRoom: true,
    joinedId: 'new',
  };

  it('opens the room when nothing has changed since', () => {
    expect(afterJoin(base)).toBe('open');
    expect(afterJoin({ ...base, selectedId: 'a', openedFrom: 'a' })).toBe('open');
  });

  it('says so instead when another room was opened, or settings are unsaved', () => {
    expect(afterJoin({ ...base, selectedId: 'b' })).toBe('toast');
    expect(afterJoin({ ...base, settingsDirty: true })).toBe('toast');
    expect(afterJoin({ ...base, selectedId: 'new', openedFrom: 'a' })).toBe('none');
  });

  it('never opens a room once the page is gone', () => {
    // The page's own selection stays as it was when the page went.
    expect(afterJoin({ ...base, pageGone: true })).toBe('toast');
    expect(afterJoin({ ...base, pageGone: true, inRoom: false })).toBe('none');
  });
});
