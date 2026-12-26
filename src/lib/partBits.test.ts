import { describe, expect, it } from 'vitest';
import { countPartBits, partsPercent } from './partBits';

describe('countPartBits', () => {
  it('counts lowest bit first and ignores bits past the last part', () => {
    expect(countPartBits('ff01', 9)).toBe(9);
    expect(countPartBits('ffff', 9)).toBe(9);
    expect(countPartBits('0580', 16)).toBe(3);
  });

  it('counts nothing in an empty or short bitmap', () => {
    expect(countPartBits('', 20)).toBe(0);
    expect(countPartBits('ff', 20)).toBe(8);
  });
});

describe('partsPercent', () => {
  it('says 100 only when every part is held, and 0 only when none is', () => {
    expect(partsPercent(999, 1000)).toBe(99);
    expect(partsPercent(1000, 1000)).toBe(100);
    expect(partsPercent(1, 1000)).toBe(1);
    expect(partsPercent(0, 1000)).toBe(0);
    expect(partsPercent(87, 100)).toBe(87);
    expect(partsPercent(0, 0)).toBe(0);
  });
});
