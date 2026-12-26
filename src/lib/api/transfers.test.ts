import { beforeEach, describe, expect, it, vi } from 'vitest';

const invoke = vi.hoisted(() => vi.fn());
vi.mock('@tauri-apps/api/core', () => ({ invoke }));

import { deleteFinishedDownloads, setTransfersCategory, type CategoryChanges } from './transfers';

const ids = (count: number) => Array.from({ length: count }, (_, i) => `t${i}`);
const sizes = () => invoke.mock.calls.map(([, args]) => (args as { transferIds: string[] }).transferIds.length);
const changes = (over: Partial<CategoryChanges>): CategoryChanges => ({
  changed: [], error: null, moved: 0, moved_into: null, move_failed: [], move_warnings: [], ...over,
});

beforeEach(() => { invoke.mockReset(); });

// The backend refuses more than 500 ids in one request.
describe('setTransfersCategory', () => {
  it('sends a large selection in chunks and adds up the answers', async () => {
    invoke.mockImplementation(async (_c: string, args: { transferIds: string[] }) =>
      changes({ changed: args.transferIds, moved: 2, moved_into: 'Films' }));
    const all = await setTransfersCategory(ids(1201), 'Films');
    expect(sizes()).toEqual([500, 500, 201]);
    expect(all.changed).toHaveLength(1201);
    expect(all).toMatchObject({ moved: 6, moved_into: 'Films', error: null });
  });

  it('names no folder when the files went to different ones', async () => {
    for (const moved_into of ['Films', 'Films/Set', 'Films']) invoke.mockResolvedValueOnce(changes({ moved: 1, moved_into }));
    expect((await setTransfersCategory(ids(1500), 'Films')).moved_into).toBeNull();
  });

  it('keeps what earlier chunks changed when a later one fails', async () => {
    invoke.mockResolvedValueOnce(changes({ changed: ['t0'] })).mockRejectedValueOnce('boom');
    expect(await setTransfersCategory(ids(1500), 'Films')).toMatchObject({ changed: ['t0'], error: 'boom' });
    expect(invoke).toHaveBeenCalledTimes(2);
    invoke.mockReset().mockRejectedValueOnce('boom');
    await expect(setTransfersCategory(ids(3), 'Films')).rejects.toBe('boom');
  });
});

describe('deleteFinishedDownloads', () => {
  it('deletes a large selection in chunks', async () => {
    invoke.mockImplementation(async (_c: string, args: { transferIds: string[] }) => ({ removed: args.transferIds, failed: [] }));
    expect((await deleteFinishedDownloads(ids(501))).removed).toHaveLength(501);
    expect(sizes()).toEqual([500, 1]);
  });

  it('asks for no more once the user has chosen to keep a file', async () => {
    invoke.mockResolvedValueOnce({ removed: ids(3), failed: ['declined'] });
    expect(await deleteFinishedDownloads(ids(900))).toEqual({ removed: ids(3), failed: ['declined'] });
    expect(invoke).toHaveBeenCalledTimes(1);
  });
});
