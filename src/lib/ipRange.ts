/** An IPv4 address as typed or copied from a list file, where `001.002.003.004`
 *  is decimal, as its number; null when it is none. */
function parseIpv4(text: string): number | null {
  const parts = text.trim().split('.');
  if (parts.length !== 4 || !parts.every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)) return null;
  return parts.reduce((sum, part) => sum * 256 + Number(part), 0);
}

function formatIpv4(address: number): string {
  return [24, 16, 8, 0].map((shift) => Math.floor(address / 2 ** shift) % 256).join('.');
}

/** The range meant by the two fields of the Security page's form. The first
 *  may hold all of it: one address, `1.2.3.0/24`, or both ends with a dash
 *  between them, as a range is copied from the list. Null when it is none. */
export function parseIpRange(startText: string, endText: string): { start: string; end: string } | null {
  let from = startText.trim();
  let to = endText.trim();
  if (!to) {
    const [address, bits, ...rest] = from.split('/');
    if (bits !== undefined) {
      const first = parseIpv4(address);
      if (first === null || rest.length > 0 || !/^\d{1,2}$/.test(bits.trim()) || Number(bits) > 32) return null;
      const size = 2 ** (32 - Number(bits));
      const start = Math.floor(first / size) * size;
      return { start: formatIpv4(start), end: formatIpv4(start + size - 1) };
    }
    const ends = from.split(/[-\u2013\u2014\u2192]/);
    if (ends.length > 2) return null;
    from = ends[0];
    to = ends[1] ?? ends[0];
  }
  const start = parseIpv4(from);
  const end = parseIpv4(to);
  if (start === null || end === null) return null;
  return { start: formatIpv4(start), end: formatIpv4(end) };
}
