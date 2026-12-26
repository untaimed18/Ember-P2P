/** Count the set bits among the first `parts` of a part bitmap, in the packing
 *  `PartsBar` decodes: hex, one byte per eight parts, lowest bit first. */
export function countPartBits(hex: string, parts: number): number {
  let total = 0;
  for (let i = 0; i < parts; i++) {
    const off = (i >> 3) * 2;
    const byte = Number.parseInt(hex.slice(off, off + 2), 16);
    if (!Number.isNaN(byte) && (byte & (1 << (i & 7))) !== 0) total += 1;
  }
  return total;
}

/** `held` of `parts` as a whole percentage that says 100 only when all of them
 *  are held, and 0 only when none is. */
export function partsPercent(held: number, parts: number): number {
  if (parts <= 0 || held <= 0) return 0;
  if (held >= parts) return 100;
  return Math.min(99, Math.max(1, Math.round((held / parts) * 100)));
}
