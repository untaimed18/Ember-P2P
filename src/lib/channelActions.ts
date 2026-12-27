/*
 * Decisions the Channels page takes about a room or a member, apart from the
 * page so they can be tested.
 */

/**
 * Whether we may ban this member, or lift the ban on them. Mirrors
 * `refuse_protected_ban_target` in `commands/channels.rs`: a moderator may not
 * act on the owner, on another moderator, or on a ban the owner set.
 */
export function canChangeBan(
  room: { is_owner: boolean; you_are_moderator: boolean },
  member: { banned: boolean; moderator: boolean; banned_by_owner?: boolean },
  memberIsOwner: boolean,
): boolean {
  if (room.is_owner) return true;
  if (!room.you_are_moderator || memberIsOwner || member.moderator) return false;
  return !(member.banned && member.banned_by_owner);
}

/**
 * What to do with a room just joined or created: open it, say it was joined,
 * or nothing.
 *
 * It opens unless the user has since left the page, opened or closed another
 * room (`openedFrom` is the one open when it began), or has unsaved settings
 * in the open one. Opened from a page that is gone, it would be taken for the
 * room on screen, and its badge and pop-ups kept quiet, with nobody looking.
 */
export function afterJoin(now: {
  pageGone: boolean;
  selectedId: string | null;
  openedFrom: string | null;
  settingsDirty: boolean;
  inRoom: boolean;
  joinedId: string;
}): 'open' | 'toast' | 'none' {
  if (now.pageGone) return now.inRoom ? 'toast' : 'none';
  if (now.selectedId === now.openedFrom && !now.settingsDirty) return 'open';
  return now.inRoom && now.selectedId !== now.joinedId ? 'toast' : 'none';
}
