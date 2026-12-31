/** Nested folder tree for the Library sidebar, built from share roots + indexed files. */

export type LibraryFolderNode = {
  path: string;
  name: string;
  /** Where a share is, when another one has the same name. */
  parent?: string;
  count: number;
  size: number;
  /** Of `count`, the files that are listed but not shared. */
  unshared: number;
  /** Of `unshared`, those of a type that is never shared, which sharing the
   *  folder whole again would not change. */
  neverShared: number;
  isShare: boolean;
  children: LibraryFolderNode[];
};

export type LibraryFolderRow = {
  path: string;
  name: string;
  parent?: string;
  count: number;
  size: number;
  unshared: number;
  neverShared: number;
  isShare: boolean;
  hasChildren: boolean;
  expanded: boolean;
  depth: number;
};

/** `path` without Windows' extended-length prefix (`\\?\C:\…`, `\\?\UNC\…`),
 *  which a finished download is recorded with: split as it stood, its `?`
 *  counted as a folder and pushed every folder under the share down a level. */
function withoutVerbatimPrefix(path: string): string {
  return path.replace(/^[\\/]{2}\?[\\/]UNC[\\/]/i, '\\\\').replace(/^[\\/]{2}\?[\\/]/, '');
}

function lastSegment(path: string): string {
  return path.split(/[\\/]/).filter(Boolean).pop() || path;
}

/** `path` as it is shown: whole, without Windows' extended-length prefix. */
export function shownFolderPath(path: string): string {
  return withoutVerbatimPrefix(path);
}

/** For each path whose last folder name another one shares, what tells it
 *  apart: the folder or drive it is in, or all of the way there when that is
 *  the same name too. */
export function sameNameParents(
  paths: string[],
  normalize: (path: string) => string,
): Map<string, string> {
  const byName = new Map<string, string[]>();
  for (const path of paths) {
    const name = normalize(lastSegment(path));
    byName.set(name, [...(byName.get(name) ?? []), path]);
  }
  const parents = new Map<string, string>();
  for (const group of byName.values()) {
    if (group.length < 2) continue;
    const full = group.map((path) =>
      withoutVerbatimPrefix(path).replace(/[\\/]+$/, '').replace(/[\\/]?[^\\/]*$/, '') || withoutVerbatimPrefix(path),
    );
    const short = full.map(lastSegment);
    const distinct = new Set(short.map(normalize)).size === short.length;
    group.forEach((path, i) => parents.set(path, distinct ? short[i] : full[i]));
  }
  return parents;
}

function joinUnder(base: string, segment: string): string {
  const sep = base.includes('\\') && !base.includes('/') ? '\\' : '/';
  return `${base.replace(/[\\/]+$/, '')}${sep}${segment}`;
}

type MutableNode = {
  path: string;
  name: string;
  count: number;
  size: number;
  unshared: number;
  neverShared: number;
  isShare: boolean;
  children: Map<string, MutableNode>;
};

function childKey(segment: string, caseInsensitive: boolean): string {
  return caseInsensitive ? segment.toLowerCase() : segment;
}

function freeze(node: MutableNode): LibraryFolderNode {
  const children = [...node.children.values()]
    .map(freeze)
    .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  return {
    path: node.path,
    name: node.name,
    count: node.count,
    size: node.size,
    unshared: node.unshared,
    neverShared: node.neverShared,
    isShare: node.isShare,
    children,
  };
}

function emptyNode(path: string, name: string, isShare: boolean): MutableNode {
  return { path, name, count: 0, size: 0, unshared: 0, neverShared: 0, isShare, children: new Map() };
}

/**
 * Build one tree per shared folder. Each file is attributed to the deepest
 * matching share (same rule as the Library's per-folder counts), then walked
 * into nested directory nodes. Counts include descendants, matching the
 * existing "all files under this folder" filter.
 */
export function buildLibraryFolderTree(
  shares: string[],
  /** `shared` left out counts as shared. */
  files: { path: string; size: number; shared?: boolean; never_shared?: string }[],
  normalize: (path: string) => string,
  /** Folders to show even with nothing in them yet, such as download category
   *  folders set up before anything finished there. Only those inside a
   *  share appear, as any folder does. */
  emptyFolders: string[] = [],
): LibraryFolderNode[] {
  const shareNodes: MutableNode[] = shares.map((path) => emptyNode(path, lastSegment(path), true));
  const normalizedShares = shareNodes.map((node) => ({
    node,
    norm: normalize(node.path),
  }));
  normalizedShares.sort((a, b) => b.norm.length - a.norm.length);
  // Probe the caller's own rule rather than inspecting the share paths: a
  // Windows library whose shares all happened to be stored lowercase would
  // otherwise be treated as case-sensitive, and `Albums` / `albums` under it
  // would split into two nodes.
  const caseInsensitive = normalize('A') !== 'A';

  for (const file of files) {
    const fileNorm = normalize(file.path);
    const match = normalizedShares.find(
      ({ norm }) => fileNorm === norm || fileNorm.startsWith(`${norm}/`),
    );
    if (!match) continue;
    const { node } = match;
    const unshared = file.shared === false ? 1 : 0;
    const neverShared = file.never_shared ? 1 : 0;
    node.count += 1;
    node.size += file.size;
    node.unshared += unshared;
    node.neverShared += neverShared;

    const fileDirs = withoutVerbatimPrefix(file.path).split(/[\\/]/).filter(Boolean);
    fileDirs.pop();
    const shareDirs = withoutVerbatimPrefix(node.path).split(/[\\/]/).filter(Boolean);
    if (fileDirs.length <= shareDirs.length) continue;
    const segments = fileDirs.slice(shareDirs.length);

    let cursor = node;
    let cursorPath = node.path;
    for (const segment of segments) {
      cursorPath = joinUnder(cursorPath, segment);
      const key = childKey(segment, caseInsensitive);
      let child = cursor.children.get(key);
      if (!child) {
        child = emptyNode(cursorPath, segment, false);
        cursor.children.set(key, child);
      }
      child.count += 1;
      child.size += file.size;
      child.unshared += unshared;
      child.neverShared += neverShared;
      cursor = child;
    }
  }

  for (const folder of emptyFolders) {
    const folderNorm = normalize(folder);
    const match = normalizedShares.find(
      ({ norm }) => folderNorm === norm || folderNorm.startsWith(`${norm}/`),
    );
    if (!match) continue;
    const { node } = match;
    const folderDirs = withoutVerbatimPrefix(folder).split(/[\\/]/).filter(Boolean);
    const shareDirs = withoutVerbatimPrefix(node.path).split(/[\\/]/).filter(Boolean);
    let cursor = node;
    let cursorPath = node.path;
    for (const segment of folderDirs.slice(shareDirs.length)) {
      cursorPath = joinUnder(cursorPath, segment);
      const key = childKey(segment, caseInsensitive);
      let child = cursor.children.get(key);
      if (!child) {
        child = emptyNode(cursorPath, segment, false);
        cursor.children.set(key, child);
      }
      cursor = child;
    }
  }

  const parents = sameNameParents(shares, normalize);
  return shareNodes.map((node) => {
    const parent = parents.get(node.path);
    return parent === undefined ? freeze(node) : { ...freeze(node), parent };
  });
}

export function flattenLibraryFolderTree(
  nodes: LibraryFolderNode[],
  expanded: ReadonlySet<string>,
  depth = 0,
): LibraryFolderRow[] {
  const rows: LibraryFolderRow[] = [];
  for (const node of nodes) {
    const hasChildren = node.children.length > 0;
    const isExpanded = hasChildren && expanded.has(node.path);
    rows.push({
      path: node.path,
      name: node.name,
      ...(node.parent === undefined ? {} : { parent: node.parent }),
      count: node.count,
      size: node.size,
      unshared: node.unshared,
      neverShared: node.neverShared,
      isShare: node.isShare,
      hasChildren,
      expanded: isExpanded,
      depth,
    });
    if (isExpanded) {
      rows.push(...flattenLibraryFolderTree(node.children, expanded, depth + 1));
    }
  }
  return rows;
}

/** Share roots and nested folders that must be expanded so `filterPath` is visible. */
export function ancestorFolderPaths(
  nodes: LibraryFolderNode[],
  filterPath: string,
  normalize: (path: string) => string,
): string[] {
  const target = normalize(filterPath);
  const found: string[] = [];

  function walk(list: LibraryFolderNode[], trail: string[]): boolean {
    for (const node of list) {
      const nextTrail = [...trail, node.path];
      if (normalize(node.path) === target) {
        found.push(...trail);
        return true;
      }
      if (walk(node.children, nextTrail)) return true;
    }
    return false;
  }

  walk(nodes, []);
  return found;
}
