import { describe, expect, it, vi } from 'vitest';

/**
 * `utils.ts` builds its formatters once, from the locale active at import, so
 * each case re-imports it under a forced locale.
 */
const state = vi.hoisted(() => ({ locale: 'en' }));

// Only `getLocale` is needed; the real module would reload the whole compiled
// message catalog on every re-import.
vi.mock('$lib/i18n', () => ({ getLocale: () => state.locale }));

async function utilsIn(locale: string) {
  state.locale = locale;
  vi.resetModules();
  return import('./utils');
}

describe('durations in the app language', () => {
  it('keeps the compact English column format', async () => {
    const { formatDurationSecs, formatElapsed, formatRemaining } = await utilsIn('en');
    expect(formatDurationSecs(0)).toBe('0s');
    expect(formatDurationSecs(45)).toBe('45s');
    expect(formatDurationSecs(15 * 60 + 30)).toBe('15m');
    expect(formatDurationSecs(2 * 3600 + 15 * 60)).toBe('2h 15m');
    expect(formatDurationSecs(3 * 86400 + 4 * 3600)).toBe('3d 4h');
    expect(formatElapsed(3600 + 5 * 60 + 9)).toBe('1h 05m 09s');
    expect(formatElapsed(65)).toBe('1m 05s');
    expect(formatElapsed(86399)).toBe('23h 59m 59s');
    expect(formatElapsed(86400)).toBe('1d 00h 00m');
    expect(formatElapsed(30 * 86400 + 4 * 3600 + 5 * 60 + 9)).toBe('30d 04h 05m');
    expect(formatElapsed(0)).toBe('0s');
    expect(formatRemaining(2048, 1024, 1024)).toBe('1s (1 KB)');
  });

  it('stops counting at 999 days left', async () => {
    const { formatDurationSecs, formatRemaining, formatTimeLeft } = await utilsIn('en');
    const day = 86400;
    expect(formatTimeLeft(3 * day + 4 * 3600)).toBe('3d 4h');
    expect(formatTimeLeft(1000 * day - 1)).toBe('999d 23h');
    expect(formatTimeLeft(1000 * day)).toBe('+999d');
    expect(formatTimeLeft(Number.POSITIVE_INFINITY)).toBe('+999d');
    expect(formatTimeLeft(Number.NaN)).toBe('\u2014');
    // The 3,738,708 days a user was shown.
    expect(formatRemaining(1.3 * 1024 ** 3, 848.2 * 1024 ** 2, 0.0016)).toMatch(/^\+999d \(/);
    // Time that has passed is not an estimate, and is shown whole.
    expect(formatDurationSecs(1200 * day)).toMatch(/^1,?200d 0h$/);
    const fr = await utilsIn('fr');
    expect(fr.formatTimeLeft(5000 * day)).toBe('+999j');
  });

  it('uses the locale’s own unit abbreviations', async () => {
    const fr = await utilsIn('fr');
    expect(fr.formatDurationSecs(3 * 86400 + 4 * 3600)).toBe('3j 4h');
    const ru = await utilsIn('ru');
    expect(ru.formatDurationSecs(2 * 3600 + 15 * 60)).toBe('2 ч 15 мин');
    const zh = await utilsIn('zh-CN');
    expect(zh.formatDurationSecs(2 * 3600 + 15 * 60)).toBe('2小时15分钟');
    const pl = await utilsIn('pl');
    expect(pl.formatDurationSecs(2 * 3600 + 15 * 60)).toBe('2 h 15 min');
    expect(pl.formatElapsed(3600 + 5 * 60 + 9)).toBe('1 h 05 min 09 s');
  });

  it('never falls back to English letters for a non-English locale', async () => {
    const de = await utilsIn('de');
    const text = de.formatDurationSecs(2 * 3600 + 15 * 60);
    expect(text).not.toBe('2h 15m');
    expect(text).toContain('Min');
  });

  it('joins parts compactly rather than as a list', async () => {
    // `Intl.ListFormat` gave "2h, 15 Min." and, on the ticking timer,
    // "1h, 05 Min. und 09 Sek.".
    const de = await utilsIn('de');
    for (const text of [de.formatDurationSecs(2 * 3600 + 15 * 60), de.formatElapsed(3600 + 5 * 60 + 9)]) {
      expect(text).not.toMatch(/,|\bund\b/);
    }
    expect(de.formatElapsed(3600 + 5 * 60 + 9)).toMatch(/^1\s?h 05 Min\. 09 Sek\.$/);
  });

  it('sets Chinese units solid unless the locale spaces them itself', async () => {
    const zhCN = await utilsIn('zh-CN');
    expect(zhCN.formatElapsed(3600 + 5 * 60 + 9)).toBe('1小时05分钟09秒');
    // zh-TW's narrow units are "2 小時", so gluing parts together gave "2 小時15 分鐘".
    const zhTW = await utilsIn('zh-TW');
    expect(zhTW.formatDurationSecs(2 * 3600 + 15 * 60)).toBe('2 小時 15 分鐘');
  });

  it('still reports nonsense as unknown', async () => {
    const { formatDurationSecs, formatRemaining } = await utilsIn('ru');
    expect(formatDurationSecs(-1)).toBe('\u2014');
    expect(formatDurationSecs(Number.NaN)).toBe('\u2014');
    expect(formatRemaining(10, 10, 5)).toBe('\u2014');
  });
});

describe('sizes in the app language', () => {
  it('keeps KB/MB and a full stop in English', async () => {
    const { formatBytes, formatSpeed } = await utilsIn('en');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(1023)).toBe('1023 B');
    expect(formatSpeed(1024 * 1024)).toBe('1 MB/s');
  });

  it('writes French octets and a decimal comma', async () => {
    const { formatBytes, formatSpeed } = await utilsIn('fr');
    expect(formatBytes(1536)).toBe('1,5 Ko');
    expect(formatBytes(0)).toBe('0 o');
    expect(formatSpeed(3 * 1024 * 1024)).toBe('3 Mo/s');
  });

  it('writes Cyrillic units in Russian', async () => {
    const { formatBytes } = await utilsIn('ru');
    expect(formatBytes(1.5 * 1024 ** 3)).toBe('1,5 ГБ');
  });

  it('keeps a speed in one script', async () => {
    const ru = await utilsIn('ru');
    expect(ru.formatSpeed(1.5 * 1024 * 1024)).toBe('1,5 МБ/\u0441');
    expect(ru.formatSpeed(1.5 * 1024 * 1024)).not.toMatch(/[a-z]/i);
    expect(ru.speedUnitLabel(1)).toBe('КБ/\u0441');
    const fr = await utilsIn('fr');
    expect(fr.speedUnitLabel(2)).toBe('Mo/s');
  });

  it('labels unit pickers with the same units the tables print', async () => {
    const en = await utilsIn('en');
    expect([0, 1, 2].map(en.speedUnitLabel)).toEqual(['B/s', 'KB/s', 'MB/s']);
    expect(en.sizeUnitLabel(3)).toBe('GB');
    const fr = await utilsIn('fr');
    expect([0, 1, 2, 3].map(fr.sizeUnitLabel)).toEqual(['o', 'Ko', 'Mo', 'Go']);
  });

  it('keeps a live speed at one decimal so its width holds as it changes', async () => {
    const en = await utilsIn('en');
    expect(en.formatLiveSpeed(2 * 1024 * 1024)).toBe('2.0 MB/s');
    expect(en.formatLiveSpeed(2.06 * 1024 * 1024)).toBe('2.1 MB/s');
    expect(en.formatLiveSpeed(512)).toBe('512 B/s');
    expect(en.formatLiveSpeed(1024 * 1024 - 1)).toBe('1.0 MB/s');
    expect(en.formatLiveSpeed(1023.6)).toBe('1.0 KB/s');
    expect(en.formatLiveSpeed(0)).toBe('0 B/s');
    const fr = await utilsIn('fr');
    expect(fr.formatLiveSpeed(3 * 1024 * 1024)).toBe('3,0 Mo/s');
  });

  it('keeps the shared units with a decimal comma in Polish', async () => {
    const { formatBytes, formatSpeed } = await utilsIn('pl');
    expect(formatBytes(1536)).toBe('1,5 KB');
    expect(formatSpeed(3 * 1024 * 1024)).toBe('3 MB/s');
  });

  it('does not group the digits of a sub-kilobyte count', async () => {
    const { formatBytes } = await utilsIn('de');
    expect(formatBytes(1023)).toBe('1023 B');
  });
});
