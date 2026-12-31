import type { FileInfo } from '$lib/types';

type ShareState = Pick<FileInfo, 'hash' | 'shared' | 'never_shared' | 'chosen_shared'>;

/** Whether the user chose to share `f`, which is not whether it is offered:
 *  a file of a type that is never shared keeps its choice, which counts again
 *  once the type is off the list. Stop sharing and Friends only go by this,
 *  so they are not skipped for a file only its type holds back. */
export function isShareChosen(f: ShareState): boolean {
  return f.shared || !!f.chosen_shared;
}

/** Whether Share would do anything for `f`: not while it is still being
 *  hashed, nor for a type that is never shared. */
export function canShare(f: ShareState): boolean {
  return !!f.hash && !f.shared && !f.never_shared;
}
