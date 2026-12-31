import { activeChatTab, chatTabs } from '$lib/stores/chatTabs';
import { forgetSearches } from '$lib/stores/search';

/** What the pages keep in a browser about whoever used Ember in it: names of
 *  people and files, and where they looked. Not here: choices nothing but this
 *  browser holds, such as muted, favourite and hidden channels, and what says
 *  nothing about anyone, such as the theme and which columns are shown. */
const ABOUT_THE_PERSON = [
  'ember.chatTabs.v1',
  // emberd holds the list, and the next sign-in brings it back.
  'ember.channels.ignored.v1',
  'ember.feeds.followedSelected',
  'library-downloads-share-dismissed',
  'library-filters-v1',
  'share-browser-last-path',
  'transfers-category-filter',
  'transfers-filter',
];

/**
 * emberd: clear that away once someone signed out, for whoever uses the
 * browser next. On the sign-in page, not before leaving: a page writes some of
 * it as it goes, and so each open tab clears its own as it gets there.
 */
export function forgetPerson(): void {
  forgetSearches();
  chatTabs.set([]);
  activeChatTab.set(null);
  try {
    for (const key of ABOUT_THE_PERSON) localStorage.removeItem(key);
    // A tab's own: search results, drafts, answers held back.
    sessionStorage.clear();
  } catch (error) {
    console.warn('Could not clear what this browser kept:', error);
  }
}
