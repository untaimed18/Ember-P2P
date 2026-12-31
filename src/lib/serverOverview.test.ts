import { describe, expect, it } from 'vitest';
import { firstNoticeOf } from './serverOverview';

describe('the notice of a new emberd', () => {
  it('is given once for each version', () => {
    const kept = new Map<string, string>();
    const storage = {
      getItem: (key: string) => kept.get(key) ?? null,
      setItem: (key: string, value: string) => void kept.set(key, value),
    };
    expect(firstNoticeOf('1.9.6', storage)).toBe(true);
    expect(firstNoticeOf('1.9.6', storage)).toBe(false);
    expect(firstNoticeOf('1.9.7', storage)).toBe(true);
  });

  it('is given where nothing can be kept', () => {
    const refuses = {
      getItem: () => { throw new Error('blocked'); },
      setItem: () => { throw new Error('blocked'); },
    };
    expect(firstNoticeOf('1.9.6', refuses)).toBe(true);
    expect(firstNoticeOf('1.9.6', null)).toBe(true);
  });
});
