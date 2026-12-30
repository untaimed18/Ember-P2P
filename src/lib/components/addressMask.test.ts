import { describe, expect, it } from 'vitest';
import { maskAddress } from './addressMask';

describe('an address in a pasted report', () => {
  it.each([
    ['203.0.113.42', '203.0.113.x'],
    ['2001:db8:1234:5678:9abc:def0:1234:5678', '2001:db8:x'],
    ['2001:db8::42', '2001:db8:x'],
    ['fe80::1c2d:3e4f:5a6b:7c8d', 'fe80:x'],
    ['::1', 'x'],
    ['::ffff:203.0.113.42', '203.0.113.x'],
    ['203.0.113.42:4672', '203.0.113.x:4672'],
    ['[2001:db8:1234::42]:4672', '2001:db8:x:4672'],
    ['—', '—'],
  ])('hides the end of %s', (address, masked) => {
    expect(maskAddress(address)).toBe(masked);
  });
});
