/**
 * The backup passphrase rules, as `commands/backup.rs` applies them
 * (`validate_passphrase`, `passphrase_strength_bits`), so Settings can show
 * them as the user types instead of only refusing on Export.
 *
 * The backend stays the authority: this is a copy for display, and every rule
 * and constant here has to change with its Rust original. The tests replay the
 * Rust tests' passphrases.
 */

/** `MIN_PASSPHRASE_LEN`, in characters. */
export const MIN_PASSPHRASE_LEN = 12;
/** `MIN_PASSPHRASE_BITS`. */
const MIN_PASSPHRASE_BITS = 48;
/** `MAX_PASSPHRASE_LEN`, in UTF-8 bytes. */
const MAX_PASSPHRASE_BYTES = 1024;
/** `COMMON_PASSPHRASE_WORDS`: longest first, so the longer of two overlapping words wins. */
const COMMON_PASSPHRASE_WORDS = [
  'motdepasse', 'contrasena', 'qwertyuiop', 'asdfghjkl', 'iloveyou', 'password',
  'passwort', 'football', 'princess', 'sunshine', 'welcome', 'letmein', 'zxcvbnm',
  'dragon', 'monkey', 'master', 'shadow', 'qwerty', 'qwertz', 'azerty', 'passwd',
  'parola', 'secret', 'admin', 'ember', 'haslo', 'senha',
].map((word) => Array.from(word));
const COMMON_WORD_BITS = 10;
const YEAR_BITS = 7.64;

const isAsciiDigit = (c: string | undefined) => c !== undefined && c >= '0' && c <= '9';
const isAsciiLower = (c: string) => c >= 'a' && c <= 'z';
const isAsciiUpper = (c: string) => c >= 'A' && c <= 'Z';
const isAsciiAlphanumeric = (c: string) => isAsciiDigit(c) || isAsciiLower(c) || isAsciiUpper(c);

/** The stand-ins `passphrase_strength_bits` reads a common word through. */
function plainChar(c: string): string {
  const lower = isAsciiUpper(c) ? c.toLowerCase() : c;
  switch (lower) {
    case '@': case '4': return 'a';
    case '3': return 'e';
    case '1': case '!': return 'i';
    case '0': return 'o';
    case '$': case '5': return 's';
    case '7': return 't';
    default: return lower;
  }
}

/** `passphrase_strength_bits`: bits, and whether a common word or a year was in it. */
export function passphraseStrengthBits(passphrase: string): { bits: number; common: boolean } {
  const chars = Array.from(passphrase);
  const plain = chars.map(plainChar);
  let pool = 0;
  if (chars.some(isAsciiLower)) pool += 26;
  if (chars.some(isAsciiUpper)) pool += 26;
  if (chars.some(isAsciiDigit)) pool += 10;
  if (chars.some((c) => !isAsciiAlphanumeric(c))) pool += 33;
  if (pool === 0) return { bits: 0, common: false };
  const perChar = Math.log2(pool);
  const code = (c: string) => c.codePointAt(0) ?? 0;
  let bits = 0;
  let common = false;
  let i = 0;
  while (i < chars.length) {
    const word = COMMON_PASSPHRASE_WORDS.find(
      (w) => w.length <= plain.length - i && w.every((ch, k) => ch === plain[i + k]),
    );
    if (word) {
      bits += COMMON_WORD_BITS;
      common = true;
      i += word.length;
      continue;
    }
    const isYear =
      (i === 0 || !isAsciiDigit(chars[i - 1])) &&
      [0, 1, 2, 3].every((k) => isAsciiDigit(chars[i + k])) &&
      !isAsciiDigit(chars[i + 4]) &&
      ((chars[i] === '1' && chars[i + 1] === '9') || (chars[i] === '2' && chars[i + 1] === '0'));
    if (isYear) {
      bits += YEAR_BITS;
      common = true;
      i += 4;
      continue;
    }
    const stepsFromPrevious = i > 0 && Math.abs(code(chars[i]) - code(chars[i - 1])) <= 1;
    let repeatsARun = false;
    if (i >= 2) {
      const [a, b, c] = [chars[i - 2], chars[i - 1], chars[i]];
      for (let j = 0; j + 2 < i && !repeatsARun; j++) {
        repeatsARun = chars[j] === a && chars[j + 1] === b && chars[j + 2] === c;
      }
    }
    if (!stepsFromPrevious && !repeatsARun) bits += perChar;
    i += 1;
  }
  return { bits, common };
}

export interface PassphraseCheck {
  /** At least `MIN_PASSPHRASE_LEN` characters. */
  longEnough: boolean;
  /** Reaches the strength floor and fits the size cap. */
  hardToGuess: boolean;
  /** Why it is not hard to guess, matching the error Export would give. */
  reason: 'common' | 'pattern' | 'too_long' | null;
  /** What Export would accept. */
  ok: boolean;
}

/** `validate_passphrase`, as rows for a checklist. */
export function checkBackupPassphrase(passphrase: string): PassphraseCheck {
  const longEnough = Array.from(passphrase).length >= MIN_PASSPHRASE_LEN;
  if (new TextEncoder().encode(passphrase).length > MAX_PASSPHRASE_BYTES) {
    return { longEnough, hardToGuess: false, reason: 'too_long', ok: false };
  }
  const { bits, common } = passphraseStrengthBits(passphrase);
  const hardToGuess = bits >= MIN_PASSPHRASE_BITS;
  const reason = hardToGuess ? null : common ? 'common' : 'pattern';
  return { longEnough, hardToGuess, reason, ok: longEnough && hardToGuess };
}
