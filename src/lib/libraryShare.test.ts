import { describe, expect, it } from 'vitest';
import { canShare, isShareChosen } from './libraryShare';

const hash = 'ab'.repeat(16);

describe('what the share actions of the Library act on', () => {
  it('shares what is not shared and may be', () => {
    expect(canShare({ hash, shared: false })).toBe(true);
    expect(canShare({ hash, shared: true })).toBe(false);
    expect(canShare({ hash: '', shared: false })).toBe(false);
  });

  it('offers no Share for a type that is never shared', () => {
    expect(canShare({ hash, shared: false, never_shared: 'nfo' })).toBe(false);
    expect(canShare({ hash, shared: false, never_shared: 'nfo', chosen_shared: true })).toBe(false);
  });

  it('can still unshare or restrict a file only its type holds back', () => {
    expect(isShareChosen({ hash, shared: false, never_shared: 'nfo', chosen_shared: true })).toBe(true);
    expect(isShareChosen({ hash, shared: false, never_shared: 'nfo' })).toBe(false);
    expect(isShareChosen({ hash, shared: true })).toBe(true);
    expect(isShareChosen({ hash, shared: false })).toBe(false);
  });
});
