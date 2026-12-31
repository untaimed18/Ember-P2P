import { describe, expect, it } from 'vitest';
import {
  ancestorFolderPaths,
  buildLibraryFolderTree,
  flattenLibraryFolderTree,
  sameNameParents,
} from './libraryFolderTree';

function win(path: string): string {
  return path.replace(/\\/g, '/').toLowerCase();
}

describe('sameNameParents', () => {
  it('tells shares of one name apart by the folder or drive they are in', () => {
    const parents = sameNameParents(['C:\\Movies', 'D:\\Backup\\movies', 'E:\\Music'], win);
    expect([...parents]).toEqual([['C:\\Movies', 'C:'], ['D:\\Backup\\movies', 'Backup']]);
  });

  it('gives the whole way there when the parents share a name too', () => {
    const parents = sameNameParents(['C:\\Media\\Movies', '\\\\?\\D:\\Media\\Movies\\'], win);
    expect([...parents.values()]).toEqual(['C:\\Media', 'D:\\Media']);
  });

  it('reaches the rows, and only of the shares that need it', () => {
    const rows = flattenLibraryFolderTree(
      buildLibraryFolderTree(['/a/Films', '/b/Films', '/b/Books'], [], (path) => path),
      new Set(),
    );
    expect(rows.map((row) => row.parent)).toEqual(['a', 'b', undefined]);
  });
});

describe('buildLibraryFolderTree', () => {
  it('nests subfolders of a share and counts descendants', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Music'],
      [
        { path: 'C:\\Music\\a.mp3', size: 10 },
        { path: 'C:\\Music\\Albums\\one.mp3', size: 20 },
        { path: 'C:\\Music\\Albums\\Live\\two.mp3', size: 40 },
      ],
      win,
    );

    expect(tree).toHaveLength(1);
    expect(tree[0].name).toBe('Music');
    expect(tree[0].isShare).toBe(true);
    expect(tree[0].count).toBe(3);
    expect(tree[0].size).toBe(70);
    expect(tree[0].children).toHaveLength(1);
    expect(tree[0].children[0].name).toBe('Albums');
    expect(tree[0].children[0].isShare).toBe(false);
    expect(tree[0].children[0].count).toBe(2);
    expect(tree[0].children[0].children[0].name).toBe('Live');
    expect(tree[0].children[0].children[0].count).toBe(1);
  });

  it('tells the unshared files its type holds back from those to share again', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Music'],
      [
        { path: 'C:\\Music\\Live\\a.nfo', size: 1, shared: false, never_shared: 'nfo' },
        { path: 'C:\\Music\\b.mp3', size: 1, shared: false },
      ],
      win,
    );
    const rows = flattenLibraryFolderTree(tree, new Set([tree[0].path]));
    expect(rows.map((r) => [r.count, r.unshared, r.neverShared])).toEqual([[2, 2, 1], [1, 1, 1]]);
  });

  it('counts the unshared files under each folder', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Music'],
      [
        { path: 'C:\\Music\\a.mp3', size: 10, shared: false },
        { path: 'C:\\Music\\Albums\\one.mp3', size: 20, shared: true },
        { path: 'C:\\Music\\Albums\\Live\\two.mp3', size: 40, shared: false },
        { path: 'C:\\Music\\Albums\\Live\\three.mp3', size: 5 },
      ],
      win,
    );
    expect(tree[0].unshared).toBe(2);
    expect(tree[0].children[0].unshared).toBe(1);
    expect(tree[0].children[0].children[0].unshared).toBe(1);
    const rows = flattenLibraryFolderTree(tree, new Set(['C:\\Music']));
    expect(rows.map((r) => r.unshared)).toEqual([2, 1]);
  });

  it('files a finished download recorded in the extended form under its plain share', () => {
    const plain = (path: string) =>
      win(path).replace(/^\/\/\?\/unc\//, '//').replace(/^\/\/\?\//, '');
    const tree = buildLibraryFolderTree(
      ['C:\\Users\\me\\Ember\\Downloads'],
      [
        { path: '\\\\?\\C:\\Users\\me\\Ember\\Downloads\\TV Series\\Drama\\ep1.mkv', size: 7 },
        { path: 'C:\\Users\\me\\Ember\\Downloads\\Video\\clip.mp4', size: 3 },
      ],
      plain,
    );
    expect(tree[0].count).toBe(2);
    expect(tree[0].children.map((n) => n.name)).toEqual(['TV Series', 'Video']);
    expect(tree[0].children[0].children[0].name).toBe('Drama');
  });

  it('shows a folder set up before anything is in it, inside its share only', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Ember\\Downloads'],
      [{ path: 'C:\\Ember\\Downloads\\Video\\clip.mp4', size: 3 }],
      win,
      ['C:\\Ember\\Downloads\\Video', 'C:\\Ember\\Downloads\\TV Series\\Drama', 'D:\\Elsewhere\\Music'],
    );
    const [video, tv] = [tree[0].children[1], tree[0].children[0]];
    expect(video.name).toBe('Video');
    expect(video.count).toBe(1);
    expect(tv.name).toBe('TV Series');
    expect(tv.count).toBe(0);
    expect(tv.children[0].name).toBe('Drama');
    expect(tree[0].count).toBe(1);
    expect(tree).toHaveLength(1);
  });

  it('attributes a file to the deepest overlapping share', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Media', 'C:\\Media\\Music'],
      [
        { path: 'C:\\Media\\clip.mp4', size: 5 },
        { path: 'C:\\Media\\Music\\song.mp3', size: 9 },
      ],
      win,
    );
    const media = tree.find((n) => n.name === 'Media')!;
    const music = tree.find((n) => n.name === 'Music')!;
    expect(media.count).toBe(1);
    expect(music.count).toBe(1);
    expect(media.children).toHaveLength(0);
  });

  it('keeps an empty share visible', () => {
    const tree = buildLibraryFolderTree(['/home/user/Empty'], [], (p) => p);
    expect(tree[0].count).toBe(0);
    expect(tree[0].children).toHaveLength(0);
  });

  it('folds case variants of one folder together on Windows', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Music'],
      [
        { path: 'C:\\Music\\Albums\\a.mp3', size: 1 },
        { path: 'C:\\Music\\albums\\b.mp3', size: 2 },
      ],
      win,
    );
    expect(tree[0].children).toHaveLength(1);
    expect(tree[0].children[0].count).toBe(2);
  });

  it('keeps case variants apart where paths are case-sensitive', () => {
    const tree = buildLibraryFolderTree(
      ['/srv/Music'],
      [
        { path: '/srv/Music/Albums/a.mp3', size: 1 },
        { path: '/srv/Music/albums/b.mp3', size: 2 },
      ],
      (p) => p,
    );
    expect(tree[0].children).toHaveLength(2);
  });

  it('does not walk a file that only shares a name prefix with the share', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Music'],
      [{ path: 'C:\\MusicVideos\\a.mp4', size: 7 }],
      win,
    );
    expect(tree[0].count).toBe(0);
  });
});

describe('flattenLibraryFolderTree', () => {
  it('hides children until the parent is expanded', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Music'],
      [{ path: 'C:\\Music\\Albums\\a.mp3', size: 1 }],
      win,
    );
    const collapsed = flattenLibraryFolderTree(tree, new Set());
    expect(collapsed.map((r) => r.name)).toEqual(['Music']);
    const expanded = flattenLibraryFolderTree(tree, new Set(['C:\\Music']));
    expect(expanded.map((r) => r.name)).toEqual(['Music', 'Albums']);
    expect(expanded[1].depth).toBe(1);
    expect(expanded[1].isShare).toBe(false);
  });
});

describe('ancestorFolderPaths', () => {
  it('returns the share and nested parents of the filtered folder', () => {
    const tree = buildLibraryFolderTree(
      ['C:\\Music'],
      [{ path: 'C:\\Music\\Albums\\Live\\a.mp3', size: 1 }],
      win,
    );
    const live = tree[0].children[0].children[0].path;
    expect(ancestorFolderPaths(tree, live, win)).toEqual([
      'C:\\Music',
      tree[0].children[0].path,
    ]);
  });
});
