import { describe, expect, it } from 'vitest';
import { settingsTextMatcher } from './settingsFilter';

describe('settingsTextMatcher', () => {
  it('matches a typed word only where a word starts', () => {
    const hit = settingsTextMatcher('port', 'en');
    expect(hit('TCP port')).toBe(true);
    expect(hit('UPnP port forwarding')).toBe(true);
    expect(hit('Ports and reachability')).toBe(true);
    expect(hit('Import from webservices.dat…')).toBe(false);
    expect(hit('Report a problem')).toBe(false);
    expect(hit('support')).toBe(false);
  });

  it('counts punctuation as a word break', () => {
    expect(settingsTextMatcher('dat', 'en')(' webservices.dat')).toBe(true);
    expect(settingsTextMatcher('fi', 'en')('Wi-Fi')).toBe(true);
  });

  it('needs every typed word, in any order', () => {
    const hit = settingsTextMatcher('forward upnp', 'en');
    expect(hit('UPnP port forwarding')).toBe(true);
    expect(hit('UPnP')).toBe(false);
  });

  it('ignores case, including outside ASCII', () => {
    expect(settingsTextMatcher('ПОРТ', 'ru')('TCP порт')).toBe(true);
    expect(settingsTextMatcher('éq', 'fr')('Équilibrage')).toBe(true);
  });

  it('matches anywhere in scripts without spaces between words', () => {
    expect(settingsTextMatcher('端口', 'zh-CN')('TCP端口')).toBe(true);
  });

  it('matches inside compounds in a language that writes them as one word', () => {
    expect(settingsTextMatcher('ordner', 'de')('Downloadordner')).toBe(true);
    expect(settingsTextMatcher('geschwindigkeit', 'de')('Max. Uploadgeschwindigkeit')).toBe(true);
    expect(settingsTextMatcher('ordner', 'en')('Downloadordner')).toBe(false);
  });

  it('treats regex characters as text', () => {
    expect(settingsTextMatcher('(', 'en')('Max (KB/s)')).toBe(true);
    expect(settingsTextMatcher('.*', 'en')('anything')).toBe(false);
  });

  it('matches nothing for a blank query', () => {
    expect(settingsTextMatcher('   ', 'en')('anything')).toBe(false);
  });
});
