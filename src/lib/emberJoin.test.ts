import { describe, expect, it } from 'vitest';
import { emberDhtStatus } from './emberJoin';

describe('the Ember light in the status bar', () => {
  it('is connected while contacts answer', () => {
    expect(emberDhtStatus({ ember_dht_verified_contacts: 3 }, true)).toBe('connected');
  });

  it('looks for peers, and says so once that takes too long', () => {
    expect(emberDhtStatus({ ember_dht_verified_contacts: 0 }, false)).toBe('connecting');
    expect(emberDhtStatus({}, true)).toBe('no_peers');
  });

  it('does not trust the last count once the network has stopped answering', () => {
    expect(emberDhtStatus({ ember_dht_verified_contacts: 3, stale: true }, false)).toBe('disconnected');
  });
});
