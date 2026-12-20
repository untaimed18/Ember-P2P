/**
 * The Settings filter's test for "does this text match what was typed".
 *
 * Every typed word has to start a word in the text, so "port" finds the TCP
 * port and UPnP port forwarding but not "support", "import" or "report".
 * That needs words to begin where a reader sees them begin, which two kinds
 * of text break, and there a typed word is matched anywhere instead:
 * scripts written without spaces between words (Chinese, Japanese, Thai…),
 * and languages that run words together into compounds, where "ordner" has
 * to find "Downloadordner".
 */
export function settingsTextMatcher(query: string, locale: string): (text: string) => boolean {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (words.length === 0) return () => false;
  const compounds = COMPOUNDING_LANGUAGES.has(locale.split('-')[0].toLowerCase());
  const tests = words.map((w): ((t: string) => boolean) => {
    if (compounds || UNSPACED_SCRIPT.test(w)) return (t) => t.includes(w);
    const re = new RegExp(`(?:^|[^\\p{L}\\p{N}])${escapeRegExp(w)}`, 'u');
    return (t) => re.test(t);
  });
  return (text) => {
    const t = text.toLowerCase();
    return tests.every((test) => test(t));
  };
}

/** Languages that write compounds as one word; German is the one shipped today. */
const COMPOUNDING_LANGUAGES = new Set(['de', 'nl', 'sv', 'da', 'nb', 'no', 'fi', 'is']);

const UNSPACED_SCRIPT = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}]/u;

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
