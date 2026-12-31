import { invoke } from '@tauri-apps/api/core';
import { saveOffered } from '$lib/runtime/web/files';

/** One file in a feed. */
export interface FeedItem {
  ed2k: string;
  name: string;
  size: number;
  aich: string;
  blake3: string;
  note: string;
}

/** A feed this identity publishes. */
export interface OwnFeed {
  salt: string;
  title: string;
  description: string;
  /** 0 before the first publish. */
  sequence: number;
  list_ed2k: string;
  list_blake3: string;
  list_size: number;
  item_count: number;
  created_at: number;
  published_at: number;
  /** Details or items edited since the last publish. */
  changed: boolean;
  /** Listed in the public index, for anyone to find in Discover, as well as
   *  by its link. */
  listed: boolean;
  /** This identity's key: with the salt, what followers know the feed by. */
  publisher: string;
  link: string;
  items: FeedItem[];
  /** Followers online in the last few hours, as last counted on the network;
   *  null until a count is in. `at_least`: there may be more, which is always
   *  so, as only followers who share the feed's files can be seen.
   *  `checked_at` is in seconds. */
  followers: { count: number; at_least: boolean; checked_at: number } | null;
  /** Followers who downloaded each file from this identity, by eD2K hash. */
  downloads: Record<string, number>;
  /** How followers can fetch it now: through source records (`direct`),
   *  only through Ember's server (`server`), or not at all (`none`). */
  reach: 'unknown' | 'direct' | 'server' | 'none';
  /** A newer version of it is on the network, from another device or from
   *  after a restored backup. Ember sends nothing of this one until it is
   *  published over that. */
  newer: NewerVersion | null;
  /** Published, but its list is gone from this computer: nobody can fetch it
   *  from here until it is published again. */
  offline: boolean;
  /** It has been listed in Discover, so others have its link for good. */
  was_listed: boolean;
}

export interface NewerVersion {
  sequence: number;
  /** The feed was deleted there. */
  deleted: boolean;
}

/** What publishing a feed now would take out or replace, to ask about first. */
export interface PublishCheck {
  /** Files no longer shared with everyone. */
  unshared: { ed2k: string; name: string }[];
  /** Files the Library doesn't have now: gone, or waiting on their folder,
   *  their drive or the hashing. */
  missing: { ed2k: string; name: string }[];
  /** Files of a type that is never shared: not published, but kept in the
   *  feed. */
  never_shared: { ed2k: string; name: string }[];
  newer: NewerVersion | null;
  /** The network did not answer in time whether there is a newer version. */
  unverified: boolean;
}

/** A feed this identity follows. */
export interface FollowedFeed {
  publisher: string;
  salt: string;
  title: string;
  description: string;
  sequence: number;
  item_count: number;
  /** Bytes of every file its newest head names; 0 when not known. */
  total_size: number;
  /** Its publisher deleted it: it stays followed, with its files and what
   *  was downloaded, but nothing new comes and nothing downloads by itself. */
  deleted: boolean;
  /** `waiting`: no list yet. `fetching`: a newer one on its way. `broken`:
   *  the list did not match its head. */
  state: 'waiting' | 'ok' | 'fetching' | 'broken';
  list_sequence: number;
  unread: number;
  followed_at: number;
  checked_at: number;
  auto_download: boolean;
  /** "Share files from this feed": its downloads are offered to others as
   *  any shared file is. Off by default. */
  share_files: boolean;
  auto_max_item_mib: number;
  auto_max_day_mib: number;
  /** The file types auto-download takes, as eD2K type terms (`Video`,
   *  `Audio`, `Image`, `Doc`, `Arc`) joined by commas; empty for every type. */
  auto_types: string;
  /** When auto-download was last turned on; it takes files first seen since. */
  auto_since: number;
  /** When a head of the feed was last found on the network, newer or not;
   *  0 before the first. */
  seen_at: number;
  /** The folder in Feeds its files finish in; empty before the first. */
  folder: string;
  link: string;
  /** What its lookups and fetches are doing now. */
  activity: FeedActivity;
  /** Set by a follow of a feed already followed. */
  already_following: boolean;
}

export interface FeedActivity {
  looking: boolean;
  /** Its last lookup reached no node. */
  unreachable: boolean;
  /** Its newest head names a list larger than Ember takes. */
  too_large: boolean;
  /** Its publisher's newest head is of a version only a newer Ember reads. */
  needs_newer: boolean;
  /** A fetch of its list running: seconds, bytes so far, sources. */
  fetching: { secs: number; bytes: number; sources: number } | null;
  /** When the next fetch may start after one gave up, in seconds; 0 if none did. */
  retry_at: number;
  /** Its last fetch found no one holding its list, its publisher included,
   *  and none has since. */
  unsourced: boolean;
  /** Its publisher is being reached directly for its list. */
  reaching: boolean;
}

/** What a lookup of a followed feed came to; `deleted`, its tombstone found;
 *  `needs_newer`, a head only a newer Ember reads. */
export type LookupOutcome =
  | 'updated'
  | 'unchanged'
  | 'not_found'
  | 'unreachable'
  | 'too_large'
  | 'busy'
  | 'deleted'
  | 'needs_newer';

/** What the download of a feed's file is doing. */
export type FeedItemStatus =
  | 'none'
  | 'queued'
  | 'downloading'
  | 'paused'
  | 'failed'
  | 'done'
  | 'in_library'
  | 'missing'
  | 'cancelled'
  /** Not in this feed's folder, but in another followed feed's. */
  | 'elsewhere';

export interface FollowedItem extends FeedItem {
  first_seen: number;
  is_new: boolean;
  removed: boolean;
  /** Downloaded or started from the feed at some point. */
  downloaded: boolean;
  /** Its download was cancelled from the feed since. Still `downloaded`, so
   *  auto-download does not start it again. */
  cancelled: boolean;
  /** A type that can run code or change settings: asked about before it is
   *  downloaded, and never downloaded automatically. */
  risky: boolean;
  /** The spam filter takes it for spam: never downloaded automatically. */
  spam: boolean;
  /** Not known yet whether the Library has it: it is loading, or being
   *  scanned. Its Download waits until it is. */
  unsure: boolean;
  status: FeedItemStatus;
  /** 0 to 100, for one on its way. */
  progress: number;
  /** Why auto-download has not started it. */
  held: 'risky' | 'type' | 'too_large' | 'day_limit' | 'queue' | 'disk' | 'spam' | null;
  /** Its download, while it is in the transfer list. */
  transfer: FeedItemTransfer | null;
  /** For one held in another followed feed's folder: that feed's title. */
  elsewhere: string | null;
}

/** The download of a feed's file, for the controls the Feeds page gives it. */
export interface FeedItemTransfer {
  id: string;
  /** Bytes per second. */
  speed: number;
  sources: number;
  active_sources: number;
  /** Bytes of the file held so far. */
  done: number;
  /** Still asked of the publisher alone, before the rest of the network. */
  from_publisher: boolean;
  /** The user's own download, started outside the feed: on the Transfers
   *  page, and controlled there. */
  in_transfers: boolean;
  /** Another followed feed's download of the same file, controlled there. */
  other_feed: boolean;
  /** Why it failed, for one that did. */
  failure_reason: string | null;
  failure_code: string | null;
}

/** A feed listed in the public index. */
export interface DiscoveredFeed {
  publisher: string;
  salt: string;
  title: string;
  description: string;
  item_count: number;
  list_size: number;
  /** Bytes of every file it lists; 0 when not known. */
  total_size: number;
  /** The publisher's clock, in milliseconds, at its last publish. */
  sequence: number;
  /** When the publisher last signed its listing, in seconds. */
  listed_at: number;
  first_seen: number;
  link: string;
  /** Its publisher signed the listing in the last few hours: running. */
  active: boolean;
  /** Its listing says its files can't be fetched right now. */
  cannot_share: boolean;
  following: boolean;
  own: boolean;
}

export const FEEDS_CHANGED_EVENT = 'ember:feeds-changed';
export const FEEDS_FOUND_EVENT = 'ember:feeds-found';

export interface FeedsChangedEvent {
  publisher?: string;
  salt?: string;
  added?: number;
  title?: string;
}

/** One shard of a Discover walk: feeds it found or changed, and those it
 *  found withdrawn, as of `listed_at`: a listing signed later stands. */
export interface FeedsFoundEvent {
  walk: string;
  feeds: DiscoveredFeed[];
  gone: { publisher: string; salt: string; listed_at: number }[];
  /** Feeds the walk has heard listed so far only by a newer Ember. */
  later: number;
}

export const listMyFeeds = (): Promise<OwnFeed[]> => invoke('list_my_feeds');
export const createFeed = (title: string, description: string, listed: boolean): Promise<OwnFeed> =>
  invoke('create_feed', { title, description, listed });
/** Make one of the user's feeds again under a new link, as a draft that is not
 *  listed: one ever listed can't be made private. */
export const copyFeed = (salt: string): Promise<OwnFeed> => invoke('copy_feed', { salt });
/** The title and description as saved: cleaned and cut to length. */
export const setFeedDetails = (
  salt: string,
  title: string,
  description: string,
): Promise<{ title: string; description: string }> => invoke('set_feed_details', { salt, title, description });
export const setFeedListed = (salt: string, listed: boolean): Promise<OwnFeed> =>
  invoke('set_feed_listed', { salt, listed });
/** `items`: the files saved, in order, as saved. `dropped`: the names of
 *  files left out because they are no longer shared with everyone. `missing`:
 *  the names of files kept although the Library doesn't have them now.
 *  `never_shared`: those kept although their type is never shared. */
export const setFeedItems = (
  salt: string,
  items: { ed2k: string; note: string }[],
): Promise<{ items: FeedItem[]; dropped: string[]; missing: string[]; never_shared: string[] }> =>
  invoke('set_feed_items', { salt, items });
/** Add Library files to the end of a feed, saved as an edit to publish.
 *  `already`: files it lists. `dropped`: names of files not shared with
 *  everyone, or without an Ember digest yet. */
export const addFeedItems = (
  salt: string,
  ed2ks: string[],
): Promise<{ added: number; already: number; dropped: string[] }> => invoke('add_feed_items', { salt, ed2ks });
/** What {@link publishFeed} would need the user's word for. Looks the feed up
 *  on the network, unless that was done lately, so it can take a while. */
export const checkFeedPublish = (salt: string): Promise<PublishCheck> => invoke('check_feed_publish', { salt });
/** Publish a feed as saved. Refused if it would leave out a file not in
 *  `leaveOut` (eD2K hashes), or replace a version newer than `replaceNewer`,
 *  a sequence: ask first, by {@link checkFeedPublish}. */
export const publishFeed = (
  salt: string,
  leaveOut: string[] = [],
  replaceNewer: number | null = null,
): Promise<OwnFeed> =>
  invoke('publish_feed', { salt, leaveOut, replaceNewer });
export const deleteFeed = (salt: string): Promise<void> => invoke('delete_feed', { salt });

/** Each friend whose key this device holds, by friend hash: their key, which
 *  Discover filters a publisher by, and how many of their feeds are known
 *  here, followed or found by Discover. */
export const friendsFeeds = (): Promise<Record<string, { publisher: string; known: number }>> =>
  invoke('friends_feeds');
export const listFollowedFeeds = (): Promise<FollowedFeed[]> => invoke('list_followed_feeds');
export const followFeed = (link: string): Promise<FollowedFeed> => invoke('follow_feed', { link });
/** Look again now, and fetch its list now if owed one. */
export const refreshFeed = (publisher: string, salt: string): Promise<LookupOutcome> =>
  invoke('refresh_feed', { publisher, salt });
export const getFeedItems = (publisher: string, salt: string): Promise<FollowedItem[]> =>
  invoke('get_feed_items', { publisher, salt });
/** With `shown`, when the newest file on screen was first seen, only files
 *  no newer are marked. */
export const markFeedRead = (publisher: string, salt: string, shown: number | null = null): Promise<void> =>
  invoke('mark_feed_read', { publisher, salt, shown });
/** `types` limits it to those eD2K type terms; empty takes every type. */
export const setFeedAutoDownload = (
  publisher: string,
  salt: string,
  enabled: boolean,
  maxItemMib: number,
  maxDayMib: number,
  types: string[],
): Promise<FollowedFeed> =>
  invoke('set_feed_auto_download', { publisher, salt, enabled, maxItemMib, maxDayMib, types });
/** Share a followed feed's files, partial and finished, from its folder, or
 *  keep them private again. */
export const setFeedShareFiles = (publisher: string, salt: string, share: boolean): Promise<FollowedFeed> =>
  invoke('set_feed_share_files', { publisher, salt, share });
/** Start downloads of a feed's files. Rejects only when none could start;
 *  `error` is why the first of `failed` could not. */
export const downloadFeedItems = (
  publisher: string,
  salt: string,
  ed2ks: string[],
): Promise<{ started: number; failed: number; paused: boolean; error: string | null }> =>
  invoke('download_feed_items', { publisher, salt, ed2ks });
/** Cancel the feed's download of a file: what has arrived is deleted. */
export const cancelFeedDownload = (publisher: string, salt: string, ed2k: string): Promise<void> =>
  invoke('cancel_feed_download', { publisher, salt, ed2k });
/** What unfollowing did with the feed's files when asked to delete them:
 *  `kept`, those found and not deleted. */
export interface UnfollowResult {
  deleted: number;
  kept: number;
}
/** Stop following a feed; with `deleteFiles`, the files in its folder go too,
 *  as the Library deletes files. */
export const unfollowFeed = (publisher: string, salt: string, deleteFiles = false): Promise<UnfollowResult> =>
  invoke('unfollow_feed', { publisher, salt, deleteFiles });
/** Open the folder in Feeds a followed feed's files finish in. */
export const openFeedFolder = (publisher: string, salt: string): Promise<void> =>
  invoke('open_feed_folder', { publisher, salt });
/** Open `Feeds`, where every followed feed's folder is. It is not shared,
 *  unlike `Downloads`. */
export const openFeedFilesFolder = (): Promise<void> => invoke('open_feed_files_folder');
/** Open a followed feed's downloaded file, one `done` or `in_library`;
 *  `feeds_item_not_on_disk` if it has gone since. */
export const openFeedItem = (publisher: string, salt: string, ed2k: string): Promise<void> =>
  invoke('open_feed_item', { publisher, salt, ed2k });
/** Show a followed feed's downloaded file in the file manager, as {@link openFeedItem}. */
export const showFeedItem = (publisher: string, salt: string, ed2k: string): Promise<void> =>
  invoke('show_feed_item', { publisher, salt, ed2k });
/** emberd: save a followed feed's downloaded file to this browser's computer,
 *  found as {@link openFeedItem} finds it. */
export const saveFeedItem = async (publisher: string, salt: string, ed2k: string): Promise<void> =>
  saveOffered(await invoke<string>('save_feed_item', { publisher, salt, ed2k }));

/** Walk the public feed index. Shards arrive on {@link FEEDS_FOUND_EVENT}
 *  tagged `walk` as they land; the result is the whole set, with how many
 *  feeds only a newer Ember shows, and whether part of the index was not
 *  read. */
export const discoverFeeds = (
  walk: string,
): Promise<{ feeds: DiscoveredFeed[]; later: number; incomplete: boolean }> =>
  invoke('discover_feeds', { walk });
/** What the last walk found, without the network. */
export const cachedDiscoveredFeeds = (): Promise<DiscoveredFeed[]> => invoke('cached_discovered_feeds');
/** Hide a feed from Discover, or with no `salt` all of its publisher's. */
export const setDiscoveredFeedHidden = (publisher: string, salt: string | null, hidden: boolean): Promise<void> =>
  invoke('set_discovered_feed_hidden', { publisher, salt, hidden });
export const hiddenDiscoveredFeedCount = (): Promise<number> => invoke('hidden_discovered_feed_count');
export const clearHiddenDiscoveredFeeds = (): Promise<void> => invoke('clear_hidden_discovered_feeds');
