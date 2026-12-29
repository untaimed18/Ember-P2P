import { describe, expect, it } from 'vitest';
import { rateScale, sampleTime, smoothRates, type RateSample } from './rateGraph';

describe('smoothRates', () => {
  it('keeps a steady rate as it is, from the first sample on', () => {
    const steady: RateSample[] = Array.from({ length: 12 }, () => [300, 40]);
    expect(smoothRates(steady, 5)).toEqual(steady);
  });

  it('spreads one spike instead of letting it set the scale', () => {
    const samples: RateSample[] = Array.from({ length: 20 }, () => [100, 0]);
    samples[10] = [5_100, 0];
    const smooth = smoothRates(samples, 5);
    expect(Math.max(...smooth.map(([down]) => down))).toBe(1_100);
    expect(smooth[9][0]).toBe(100);
    expect(smooth[15][0]).toBe(100);
  });

  it('spreads a spike in the oldest second too', () => {
    const samples: RateSample[] = Array.from({ length: 20 }, () => [100, 0]);
    samples[0] = [5_100, 0];
    expect(Math.max(...smoothRates(samples, 5).map(([down]) => down))).toBe(1_100);
    expect(smoothRates([[90, 0], [30, 6]], 5)).toEqual([[60, 3], [60, 3]]);
  });

  it('has nothing to say about nothing', () => {
    expect(smoothRates([], 5)).toEqual([]);
  });
});

describe('rateScale', () => {
  it('is a round number at or above the peak', () => {
    expect(rateScale(0)).toBe(1024);
    expect(rateScale(1024)).toBe(1024);
    expect(rateScale(57 * 1024)).toBe(60 * 1024);
    expect(rateScale(9.2 * 1024 ** 2)).toBe(10 * 1024 ** 2);
    expect(rateScale(1000 * 1024)).toBe(1024 ** 2);
    expect(rateScale(1.2 * 1024 ** 3)).toBe(1.5 * 1024 ** 3);
  });

  it('never cuts the line off', () => {
    for (let peak = 1; peak < 1e13; peak *= 1.37) expect(rateScale(peak)).toBeGreaterThanOrEqual(peak);
  });
});

describe('sampleTime', () => {
  it('counts back from the newest second', () => {
    expect(sampleTime('recent', 1_000, 300, 299)).toBe(1_000);
    expect(sampleTime('recent', 1_000, 300, 0)).toBe(701);
  });

  it('names minutes by their start, the last being under way', () => {
    expect(sampleTime('hour', 6_030, 3, 2)).toBe(6_000);
    expect(sampleTime('hour', 6_030, 3, 0)).toBe(5_880);
  });
});
