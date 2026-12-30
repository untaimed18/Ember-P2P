/**
 * A download category's folder inside Downloads, cleaned exactly as the
 * backend cleans it (`storage::category_folders::normalize_folder`), so the
 * Categories dialog can show the folder a download will really land in
 * before anything is saved.
 */

/** Most folder levels below Downloads. */
export const CATEGORY_FOLDER_MAX_DEPTH = 3;
/** Longest folder name at each level, in characters. */
export const CATEGORY_FOLDER_MAX_CHARS = 64;

// What `sanitize_filename` turns into `_`: characters Windows refuses in a
// name, control characters, and the invisible and bidi formatters
// `is_invisible_or_bidi_control` lists.
const UNSAFE_CHAR =
  /[\\/:*?"<>|\p{Cc}\u061C\u180E\u200B-\u200F\u202A-\u202E\u2028\u2029\u2060-\u2064\u2066-\u2069\uFEFF\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu;

const RESERVED_DEVICE = /^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])$/;

/** Windows' DOS device test, as `is_reserved_windows_device_name` applies it. */
function isReservedDeviceName(name: string): boolean {
  const stem = name.split('.')[0]
    .replace(/\u00B9/g, '1')
    .replace(/\u00B2/g, '2')
    .replace(/\u00B3/g, '3')
    .toUpperCase()
    .replace(/[. ]+$/, '');
  return RESERVED_DEVICE.test(stem);
}

/** `sanitize_filename`'s cap, in UTF-8 bytes: the limit Linux puts on one name. */
const MAX_NAME_BYTES = 255;
const utf8 = new TextEncoder();

function sanitizeSegment(segment: string): string {
  let safe = segment.replace(UNSAFE_CHAR, '_');
  if (utf8.encode(safe).length > MAX_NAME_BYTES) {
    const chars = Array.from(safe);
    while (utf8.encode(chars.join('')).length > MAX_NAME_BYTES) chars.pop();
    safe = chars.join('').replace(/[. ]+$/, '');
  }
  return isReservedDeviceName(safe) ? `_${safe}` : safe;
}

/** The folder's names, outermost first; none means Downloads itself. */
export function categoryFolderSegments(value: string): string[] {
  const out: string[] = [];
  for (const raw of value.split(/[\\/]/)) {
    if (out.length === CATEGORY_FOLDER_MAX_DEPTH) break;
    const segment = raw.trim();
    if (!segment || segment === '.' || segment === '..') continue;
    const cut = Array.from(segment).slice(0, CATEGORY_FOLDER_MAX_CHARS).join('');
    const trimmed = cut.replace(/[. ]+$/, '');
    if (trimmed) out.push(sanitizeSegment(trimmed));
  }
  return out;
}

/** The folder as it will be saved, `/`-separated, or `null` for Downloads itself. */
export function normalizeCategoryFolder(value: string): string | null {
  const segments = categoryFolderSegments(value);
  return segments.length > 0 ? segments.join('/') : null;
}

/** `path`'s folders, outermost first, without Windows' extended-length prefix
 *  (`\\?\C:\…`), which a finished download is recorded with. */
function pathSegments(path: string): string[] {
  return path
    .replace(/^[\\/]{2}\?[\\/]UNC[\\/]/i, '\\\\')
    .replace(/^[\\/]{2}\?[\\/]/, '')
    .split(/[\\/]/)
    .filter(Boolean);
}

function sameSegments(a: string[], b: string[], caseInsensitive: boolean): boolean {
  if (a.length !== b.length) return false;
  return a.every((segment, i) =>
    caseInsensitive ? segment.toLowerCase() === b[i].toLowerCase() : segment === b[i],
  );
}

/** Most folders below Downloads a file can be moved from: its category's, then
 *  its collection's. `MAX_DEPTH` in `storage/category_folders.rs`. */
const MOVABLE_MAX_DEPTH = CATEGORY_FOLDER_MAX_DEPTH + 5;

/** `name` inside `folder`, joined with the folder's own separator so a Windows
 *  path does not end in a forward slash. */
export function insideFolder(folder: string, name: string): string {
  const sep = folder.includes('\\') && !folder.includes('/') ? '\\' : '/';
  return `${folder.replace(/[\\/]+$/, '')}${sep}${name}`;
}

/** The folders finished downloads go to and went to, the one in use first:
 *  those chosen for them, and the download folder's own Downloads.
 *  `DownloadFolders::current_finished_places` on the backend. */
export function finishedFolders(settings: {
  download_folder: string;
  completed_folder?: string;
  previous_completed_folders?: readonly string[];
} | null | undefined): string[] {
  if (!settings?.download_folder) return [];
  return [
    settings.completed_folder ?? '',
    ...(settings.completed_folder ? [] : [insideFolder(settings.download_folder, 'Downloads')]),
    ...(settings.previous_completed_folders ?? []),
    ...(settings.completed_folder ? [insideFolder(settings.download_folder, 'Downloads')] : []),
  ].filter(Boolean);
}

/**
 * The folders between the file at `filePath` and the one of `finishedIn` it is
 * in, outermost first — `[]` directly in it — or `null` when it is in none, or
 * deeper than a finished download can be, which are the files a category cannot
 * move. The innermost counts: a chosen folder can hold the download folder.
 */
export function downloadsSubdirOf(
  filePath: string,
  finishedIn: readonly string[],
  caseInsensitive: boolean,
): string[] | null {
  const dirs = pathSegments(filePath);
  dirs.pop();
  let below: string[] | null = null;
  for (const folder of finishedIn) {
    const base = pathSegments(folder);
    if (base.length === 0 || dirs.length < base.length) continue;
    if (!sameSegments(dirs.slice(0, base.length), base, caseInsensitive)) continue;
    const rest = dirs.slice(base.length);
    if (!below || rest.length < below.length) below = rest;
  }
  return below && below.length <= MOVABLE_MAX_DEPTH ? below : null;
}

/** The folders below Downloads that `category` files its downloads in: `[]`
 *  for one with no folder, which is Downloads itself. */
export function categorySubdir(category: string, folders: Record<string, string>): string[] {
  const folder = folders[category];
  return folder ? categoryFolderSegments(folder) : [];
}

/** The categories whose folder is `subdir`. None for `[]`: Downloads itself is
 *  where every category without a folder goes, so it is no one's folder. */
export function categoriesWithFolder(
  subdir: string[],
  folders: Record<string, string>,
  caseInsensitive: boolean,
): string[] {
  if (subdir.length === 0) return [];
  return Object.keys(folders).filter((category) =>
    sameSegments(categorySubdir(category, folders), subdir, caseInsensitive),
  );
}

/** Whether `a` and `b` name the same place below Downloads. */
export function sameCategorySubdir(a: string[], b: string[], caseInsensitive: boolean): boolean {
  return sameSegments(a, b, caseInsensitive);
}

/** Where a category files its downloads, as shown: `Downloads/<folder>`, or
 *  under the name of `finishedIn`, the folder finished downloads go to. */
export function categoryDestinationLabel(subdir: string[], finishedIn = ''): string {
  return [pathSegments(finishedIn).pop() ?? 'Downloads', ...subdir].join('/');
}
