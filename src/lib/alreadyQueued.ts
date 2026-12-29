import * as m from '$lib/paraglide/messages';
import { plural } from '$lib/plural';
import type { StartDownloadResponse } from '$lib/types';

/** What to say of a download just added: one added paused is not on its way. */
export function addedText(res: Pick<StartDownloadResponse, 'paused'>, name?: string): string {
  if (res.paused) return name ? m.search_added_paused_name({ name }) : m.search_added_paused();
  return name ? m.search_queued_name({ name }) : m.search_download_queued();
}

/** The same of several, `count` as shown. */
export function addedManyText(added: number, paused: boolean, count: string): string {
  return plural(added, {
    one: () => (paused ? m.search_bulk_added_paused_one({ count }) : m.search_bulk_queued_one({ count })),
    oneShowsCount: true,
    other: () => (paused ? m.search_bulk_added_paused_other({ count }) : m.search_bulk_queued_other({ count })),
  });
}

/** What to say of a download that was already in the list: where it is. A
 *  feed's is on the Feeds page, not in Transfers. */
export function alreadyQueuedText(res: Pick<StartDownloadResponse, 'in_feed'>, name?: string): string {
  if (res.in_feed) return name ? m.feeds_already_downloading_name({ name }) : m.feeds_already_downloading();
  return name ? m.search_already_queued_name({ name }) : m.search_already_in_queue();
}
