/**
 * An IP address with the part that points at one home hidden, for a report
 * that gets pasted into a support thread.
 *
 * IPv4 loses its last number. IPv6 keeps at most its first two groups, which
 * name the provider: a home is handed anything from a /48 to a /64, so the
 * third group can already be its own. Groups after a `::` are never kept,
 * since they are the end of the address. A port after it is kept.
 */
export function maskAddress(address: string): string {
  const endpoint = /^(?:\[(.+)\]|([^:]+)):(\d+)$/.exec(address);
  if (endpoint) return `${maskAddress(endpoint[1] ?? endpoint[2])}:${endpoint[3]}`;
  if (!address.includes(':')) return address.replace(/\d+$/, 'x');
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.)\d+$/i.exec(address);
  if (mapped) return `${mapped[1]}x`;
  const head = address.split('::')[0].split(':').filter(Boolean).slice(0, 2);
  return [...head, 'x'].join(':');
}
