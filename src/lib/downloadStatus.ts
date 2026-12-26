import type { Transfer } from '$lib/types';

type StatusFields = Pick<
  Transfer,
  'status' | 'health' | 'health_reason' | 'sources' | 'queued_sources' | 'total_size' | 'completed_size'
>;

/** True when every byte is on disk, including the 1-byte hold
 *  `progress_bytes` uses until part MD4 / whole-file hash. That hold is
 *  what made a finished-looking bar sit next to "Downloading (Idle)".
 *  A 1-byte file's hold is 0, so "one byte remaining" is only treated as
 *  complete on files larger than that. */
export function downloadCoverageComplete(t: Pick<Transfer, 'total_size' | 'completed_size'>): boolean {
  const completed = t.completed_size ?? 0;
  if (t.total_size <= 0) return false;
  if (completed >= t.total_size) return true;
  return t.total_size > 1 && completed + 1 >= t.total_size;
}

/** Where a download goes when the list is sorted by status: those receiving
 *  data first, then the ones closest to it, then the ones that need the user.
 *
 *  Follows what the Status column says, not `status` alone. "Downloading" and
 *  "Stalled" are both `active`, so by `status` they tied and were mixed
 *  together by name. */
export function downloadStatusRank(t: StatusFields): number {
  switch (t.status) {
    case 'active':
      if (downloadCoverageComplete(t)) return 2;
      if (t.health === 'stalled') return 6;
      return t.health === 'degraded' ? 1 : 0;
    case 'verifying': return 3;
    case 'completing': return 4;
    case 'hashing': return 5;
    case 'queued':
      // Reads "Searching" while it has no source.
      if (t.sources === 0) return 10;
      return (t.queued_sources || 0) > 0 ? 7 : 8;
    case 'searching':
      if (t.health === 'degraded' && t.health_reason) return 11;
      return t.sources > 0 ? 9 : 10;
    case 'paused': return 12;
    case 'stopped': return 13;
    case 'noneneeded': return 14;
    case 'insufficient': return 15;
    case 'failed': return 16;
    case 'completed': return 17;
    default: return 18;
  }
}
