import { describe, expect, it } from 'vitest';
import type { EmuleDownload, EmuleImportSelection, EmuleSharedFolder } from '$lib/api/emuleImport';
import { carryChoices, defaultChoices, stagedKey } from './emuleImportChoices';

const folder = (path: string, status: EmuleSharedFolder['status'] = 'ready'): EmuleSharedFolder => ({
  path,
  status,
  newly_shared_subfolders: 0,
  subfolder_count_capped: false,
});
const download = (name: string, status: EmuleDownload['status'] = 'ready'): EmuleDownload => ({
  name,
  size: 10,
  done: 5,
  paused: false,
  status,
  part_bytes: 10,
  same_volume_as_download_folder: true,
  same_volume_as_incoming: true,
});

describe('choices carried to the same folder read again', () => {
  it('follow what they were made on, not its place in the list', () => {
    const before = {
      shared_folders: [folder('A'), folder('B'), folder('D:\\', 'drive_root')],
      downloads: [download('one'), download('two')],
    };
    const choices = { folders: [false, true, true], flat: [false, true, false], downloads: [false, true] };
    const after = {
      shared_folders: [folder('D:\\', 'drive_root'), folder('B'), folder('A')],
      downloads: [download('two'), download('one')],
    };
    expect(carryChoices(before, choices, after)).toEqual({
      folders: [true, true, false],
      flat: [false, true, false],
      downloads: [true, false],
    });
  });

  it('start afresh for what is new or could not be chosen, and drop what no longer can be', () => {
    const before = {
      shared_folders: [folder('A'), folder('gone', 'missing')],
      downloads: [download('one'), download('busy', 'in_use')],
    };
    const choices = { folders: [true, false], flat: [false, false], downloads: [true, false] };
    const after = {
      shared_folders: [folder('A', 'missing'), folder('gone'), folder('new'), folder('E:\\', 'drive_root')],
      downloads: [download('one', 'missing_data'), download('busy'), download('returned')],
    };
    expect(carryChoices(before, choices, after)).toEqual({
      folders: [false, true, true, false],
      flat: [false, false, false, false],
      downloads: [false, true, true],
    });
    expect(defaultChoices(after).downloads).toEqual([false, true, true]);
  });
});

describe('what a staged import was made from', () => {
  const selection: EmuleImportSelection = {
    token: 1,
    preferences: false,
    incoming_as_download_folder: false,
    library: true,
    shared_folders: [0],
    shared_folders_flat: [],
    identity: false,
    credits: true,
    downloads: [0, 1],
    servers: true,
    nodes: true,
    ipfilter: false,
  };

  it('changes with the choices and with the download folder, and with nothing else', () => {
    const staged = stagedKey(selection, 'C:\\Downloads');
    expect(stagedKey({ ...selection }, 'C:\\Downloads')).toBe(staged);
    expect(stagedKey({ ...selection, downloads: [0] }, 'C:\\Downloads')).not.toBe(staged);
    expect(stagedKey(selection, 'D:\\Downloads')).not.toBe(staged);
  });
});
