import { writable } from 'svelte/store';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import { describeFeedLink, type FeedLinkInfo } from '$lib/api/feedLinks';

/** `FEEDS_CHANGED_EVENT`, named here too: the popped-out chat draws feed
 *  cards and may not load the module that follows feeds. */
const FEEDS_CHANGED = 'ember:feeds-changed';

/** Upper bound on cached feed-link descriptions so busy channels with unique
 *  or spam feed links cannot grow memory without limit. */
const MAX_DESCRIBED_CACHE = 256;

/** A feed link as Ember writes one, or the website's address for it: the
 *  publisher's key and the salt, 48 bytes in unpadded base32. */
const FEED_LINK_RE = /(?:ember-feed:|https:\/\/(?:www\.)?emberp2p\.org\/feed\/)[a-z2-7]{77}(?![a-z2-7])/gi;

/** Cards drawn under one message at most: a list of links is a list, not a
 *  wall of cards. */
const MAX_CARDS = 3;

/** The feed links in a message, each once, in the order they appear. */
export function feedLinksIn(text: string): string[] {
  if (!text.includes('feed')) return [];
  const seen = new Set<string>();
  for (const match of text.matchAll(FEED_LINK_RE)) {
    const body = match[0].slice(match[0].length - 77).toLowerCase();
    seen.add(`ember-feed:${body}`);
    if (seen.size === MAX_CARDS) break;
  }
  return [...seen];
}

/** Asked once per link while the app runs: every message holding it draws
 *  the same card. A failed ask is forgotten, so a later card asks again. */
const described = new Map<string, Promise<FeedLinkInfo>>();

/** Moves on whenever a feed is followed, unfollowed or changed, so cards ask
 *  again rather than go on offering to follow one already followed. */
export const feedDescriptionsVersion = writable(0);
let listening = false;
let unlistenFeedsChanged: UnlistenFn | null = null;
let listenEpoch = 0;

/** Tear down the module-level `FEEDS_CHANGED` listener and drop cached cards. */
export function cleanupFeedLinks(): void {
  listenEpoch += 1;
  listening = false;
  if (unlistenFeedsChanged) {
    unlistenFeedsChanged();
    unlistenFeedsChanged = null;
  }
  described.clear();
}

export function describeFeed(link: string): Promise<FeedLinkInfo> {
  if (!listening) {
    listening = true;
    const epoch = listenEpoch;
    void listen(FEEDS_CHANGED, () => {
      described.clear();
      feedDescriptionsVersion.update((n) => n + 1);
    })
      .then((fn) => {
        if (epoch !== listenEpoch) {
          fn();
        } else {
          unlistenFeedsChanged = fn;
        }
      })
      .catch(() => {
        if (epoch === listenEpoch) listening = false;
      });
  }
  let pending = described.get(link);
  if (pending) {
    // Refresh LRU order.
    described.delete(link);
    described.set(link, pending);
  } else {
    pending = describeFeedLink(link);
    described.set(link, pending);
    while (described.size > MAX_DESCRIBED_CACHE) {
      const oldest = described.keys().next().value;
      if (oldest === undefined) break;
      described.delete(oldest);
    }
    pending.catch(() => {
      if (described.get(link) === pending) described.delete(link);
    });
  }
  return pending;
}