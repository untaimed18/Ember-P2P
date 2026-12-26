import { describe, expect, it } from 'vitest';
import { downloadStatusRank } from './downloadStatus';

type Row = Parameters<typeof downloadStatusRank>[0];
const row = (over: Partial<Row>): Row => ({
  status: 'active',
  health: 'healthy',
  sources: 3,
  queued_sources: 0,
  total_size: 1000,
  completed_size: 100,
  ...over,
});

describe('downloadStatusRank', () => {
  it('orders downloads by what the Status column says', () => {
    const inOrder: [string, Row][] = [
      ['Downloading', row({})],
      ['Downloading (idle)', row({ health: 'degraded' })],
      ['Finishing', row({ completed_size: 1000, health: 'stalled' })],
      ['Stalled', row({ health: 'stalled' })],
      ['Queued', row({ status: 'queued', queued_sources: 1 })],
      ['Waiting', row({ status: 'queued' })],
      ['Searching, with sources', row({ status: 'searching' })],
      ['Searching', row({ status: 'searching', sources: 0 })],
      ['Searching (delayed)', row({ status: 'searching', health: 'degraded', health_reason: 'still searching' })],
      ['Paused', row({ status: 'paused' })],
      ['Stopped', row({ status: 'stopped' })],
      ['Insufficient disk space', row({ status: 'insufficient' })],
      ['Failed', row({ status: 'failed' })],
      ['Complete', row({ status: 'completed', completed_size: 1000 })],
    ];
    const ranks = inOrder.map(([, t]) => downloadStatusRank(t));
    expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
    expect(new Set(ranks).size).toBe(ranks.length);
  });

  it('puts a queued download with no source among the searching ones, as it reads', () => {
    expect(downloadStatusRank(row({ status: 'queued', sources: 0, health: 'degraded' })))
      .toBe(downloadStatusRank(row({ status: 'searching', sources: 0 })));
  });
});
