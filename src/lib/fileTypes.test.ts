import { describe, expect, it } from 'vitest';
import { FILE_TYPE_FILTERS, extensionFromPath, fileTypeKey, plausibleExtension } from './fileTypes';

describe('plausibleExtension', () => {
  it.each(['xyz', 'MKV', 'torrent', 'r00', '001', '7z', '3ds'])('shows %j', (ext) => {
    expect(plausibleExtension(ext)).toBe(ext);
  });

  it.each([
    ' Strange full movie',
    'mkv ',
    '2019',
    '1080p',
    '04',
    'x264-GROUP',
    'averylongword',
    '(2019)',
    'серия',
    '',
    undefined,
  ])('leaves out %j', (ext) => {
    expect(plausibleExtension(ext)).toBe('');
  });
});

describe('extensionFromPath', () => {
  it('takes the extension of the last segment on either separator', () => {
    expect(extensionFromPath('song.mp3')).toBe('mp3');
    expect(extensionFromPath('C:\\Music\\a.b\\song.FLAC')).toBe('FLAC');
    expect(extensionFromPath('/srv/archive.tar.gz')).toBe('gz');
  });

  it('returns nothing for no extension, a dotfile or a trailing dot', () => {
    expect(extensionFromPath('README')).toBe('');
    expect(extensionFromPath('.nfo')).toBe('');
    expect(extensionFromPath('name.')).toBe('');
    expect(extensionFromPath('dir.v2/README')).toBe('');
  });
});

describe('fileTypeKey', () => {
  it('buckets each category case-insensitively', () => {
    expect(fileTypeKey('MP3')).toBe('Audio');
    expect(fileTypeKey('mkv')).toBe('Video');
    expect(fileTypeKey('jpg')).toBe('Image');
    expect(fileTypeKey('7z')).toBe('Archive');
    expect(fileTypeKey('pdf')).toBe('Document');
    expect(fileTypeKey('EXE')).toBe('Program');
    expect(fileTypeKey('iso')).toBe('CD/DVD');
    expect(fileTypeKey('emulecollection')).toBe('Collection');
  });

  it('leaves unknown extensions uncategorised', () => {
    expect(fileTypeKey('dat')).toBe('');
    expect(fileTypeKey('')).toBe('');
  });

  it('only ever returns a real filter option', () => {
    const options = new Set<string>(FILE_TYPE_FILTERS);
    for (const ext of ['mp3', 'mp4', 'png', 'zip', 'txt', 'exe', 'bin', 'emulecollection']) {
      expect(options.has(fileTypeKey(ext))).toBe(true);
    }
  });
});
