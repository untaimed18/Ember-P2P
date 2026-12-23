import type { EmuleImportSelection, EmulePreview } from '$lib/api/emuleImport';

/** What is ticked in a preview's lists, by position in them. */
export interface EmuleListChoices {
  folders: boolean[];
  /** Shared as eMule shared it, without its subfolders. */
  flat: boolean[];
  downloads: boolean[];
}

type Lists = Pick<EmulePreview, 'shared_folders' | 'downloads'>;

/** What a freshly read folder starts with. A whole drive is left for the user
 *  to tick, knowing what it means. */
export function defaultChoices(preview: Lists): EmuleListChoices {
  return {
    folders: preview.shared_folders.map((f) => f.status === 'ready'),
    flat: preview.shared_folders.map(() => false),
    downloads: preview.downloads.map((d) => d.status === 'ready'),
  };
}

/**
 * `choices` made on `before`, on the same eMule folder read again as `after`,
 * whose lists can be in another order or hold other things. What was not
 * listed before starts as `defaultChoices` has it. What can no longer be
 * imported is unticked; what could not be before and now can was never the
 * user's to untick, so it starts afresh too.
 */
export function carryChoices(before: Lists, choices: EmuleListChoices, after: Lists): EmuleListChoices {
  const fresh = defaultChoices(after);
  const importable = (status: string) => status === 'ready' || status === 'drive_root';
  const folderAt = new Map(before.shared_folders.map((f, i) => [f.path, i]));
  const key = (d: Lists['downloads'][number]) => `${d.size}:${d.name}`;
  const downloadAt = new Map(before.downloads.map((d, i) => [key(d), i]));

  const folders = after.shared_folders.map((folder, i) => {
    const at = folderAt.get(folder.path);
    if (at === undefined || !importable(before.shared_folders[at].status)) return fresh.folders[i];
    return importable(folder.status) && choices.folders[at];
  });
  const flat = after.shared_folders.map((folder) => {
    const at = folderAt.get(folder.path);
    return at !== undefined && choices.flat[at];
  });
  const downloads = after.downloads.map((download, i) => {
    const at = downloadAt.get(key(download));
    if (at === undefined || before.downloads[at].status !== 'ready') return fresh.downloads[i];
    return download.status === 'ready' && choices.downloads[at];
  });
  return { folders, flat, downloads };
}

/** What a staged import was made from: staging another one is needed only when
 *  this changes. The folder is where its downloads were put. */
export function stagedKey(selection: EmuleImportSelection, downloadFolder: string): string {
  return JSON.stringify([selection, downloadFolder]);
}
