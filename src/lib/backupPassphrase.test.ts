import { describe, expect, it } from 'vitest';
import { checkBackupPassphrase } from './backupPassphrase';

// The passphrases of `short_passphrases_are_refused` and
// `predictable_passphrases_are_refused` in `commands/backup.rs`: the checklist
// must agree with what Export does.
describe('checkBackupPassphrase', () => {
  it('refuses short passphrases', () => {
    expect(checkBackupPassphrase('short').longEnough).toBe(false);
    expect(checkBackupPassphrase('tenletters').longEnough).toBe(false);
    expect(checkBackupPassphrase('long enough passphrase').ok).toBe(true);
  });

  it('refuses repeated and sequential patterns', () => {
    for (const p of ['aaaaaaaaaaaaaaaa', '123456789012', 'abcdefghijklmnop', 'abcxyzabcxyzabcxyz']) {
      const check = checkBackupPassphrase(p);
      expect(check.ok, p).toBe(false);
      expect(check.reason, p).toBe('pattern');
    }
  });

  it('refuses passphrases built on a common word or a year', () => {
    for (const p of [
      'Password1234', 'Password2026', 'Password1234!', 'P@ssw0rd2026', 'Qwerty123456!',
      'Welcome2024!', 'iloveyou1990', 'Ember2026Ember2026', 'passwordpassword',
    ]) {
      const check = checkBackupPassphrase(p);
      expect(check.ok, p).toBe(false);
      expect(check.reason, p).toBe('common');
    }
  });

  it('accepts what the backend accepts', () => {
    for (const p of ['correct horse battery staple', 'MyEmberBackup2026', 'qhzvtmkwpxrb', '我的备份口令是今晚的月亮很圆']) {
      const check = checkBackupPassphrase(p);
      expect(check, p).toEqual({ longEnough: true, hardToGuess: true, reason: null, ok: true });
    }
  });

  it('counts characters, not UTF-16 units, toward the minimum', () => {
    expect(checkBackupPassphrase('😀'.repeat(11)).longEnough).toBe(false);
    expect(checkBackupPassphrase('😀'.repeat(12)).longEnough).toBe(true);
  });

  it('refuses a passphrase past the byte cap', () => {
    expect(checkBackupPassphrase('é'.repeat(513))).toMatchObject({ ok: false, reason: 'too_long' });
  });
});
