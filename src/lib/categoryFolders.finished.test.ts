import { describe, expect, it } from 'vitest';

import { categoryDestinationLabel, downloadsSubdirOf, finishedFolders, insideFolder } from './categoryFolders';

describe('finishedFolders', () => {
  const base = { download_folder: 'C:\\Users\\me\\Downloads\\Ember' };

  it('is the Downloads in the download folder unless another is chosen', () => {
    expect(finishedFolders(base)).toEqual(['C:\\Users\\me\\Downloads\\Ember\\Downloads']);
    expect(finishedFolders({ ...base, completed_folder: '' })).toEqual(finishedFolders(base));
    expect(finishedFolders({ download_folder: '' })).toEqual([]);
    expect(finishedFolders(null)).toEqual([]);
  });

  it('puts the folder in use first and keeps the earlier ones', () => {
    expect(
      finishedFolders({ ...base, completed_folder: 'D:\\Films', previous_completed_folders: ['E:\\Old'] }),
    ).toEqual(['D:\\Films', 'E:\\Old', 'C:\\Users\\me\\Downloads\\Ember\\Downloads']);
    expect(finishedFolders({ ...base, completed_folder: '', previous_completed_folders: ['E:\\Old'] })[0]).toBe(
      'C:\\Users\\me\\Downloads\\Ember\\Downloads',
    );
  });
});

describe('a chosen folder around the download folder', () => {
  const places = finishedFolders({
    download_folder: 'C:\\Users\\me\\Downloads\\Ember',
    completed_folder: 'C:\\Users\\me\\Downloads',
  });

  it('counts a file in the innermost of the two', () => {
    expect(downloadsSubdirOf('C:\\Users\\me\\Downloads\\Video\\a.mkv', places, true)).toEqual(['Video']);
    expect(downloadsSubdirOf('C:\\Users\\me\\Downloads\\Ember\\Downloads\\Video\\a.mkv', places, true)).toEqual([
      'Video',
    ]);
  });

  it('is named by its own name', () => {
    expect(categoryDestinationLabel(['Video'], 'D:\\Films')).toBe('Films/Video');
    expect(categoryDestinationLabel(['Video'])).toBe('Downloads/Video');
  });
});

describe('insideFolder', () => {
  it("joins with the folder's own separator", () => {
    expect(insideFolder('D:\\Parts\\', 'Temp')).toBe('D:\\Parts\\Temp');
    expect(insideFolder('/srv/parts', 'Temp')).toBe('/srv/parts/Temp');
  });
});
