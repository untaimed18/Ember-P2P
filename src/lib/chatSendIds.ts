/**
 * The id a message to a friend goes under, kept from one try at sending it to
 * the next. When Ember is very busy a send can be reported as failed and still
 * go out; pressed again with the same text, it goes under the same id, by which
 * Ember knows it has it already.
 */
interface Pending {
  text: string;
  replyTo: string | null;
  id: string;
  /** When it was last tried. */
  at: number;
}

/** After this long the same words are a new message, not another try. */
const KEPT_MS = 2 * 60_000;

const pending = new Map<string, Pending>();

function newId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

/** The id for sending `text` in conversation `key`: the one the last try had,
 *  if it was the same message and did not go. */
export function sendIdFor(key: string, text: string, replyTo: string | null): string {
  const last = pending.get(key);
  const now = Date.now();
  const again = last && last.text === text && last.replyTo === replyTo && now - last.at < KEPT_MS;
  const id = again ? last.id : newId();
  pending.set(key, { text, replyTo, id, at: now });
  return id;
}

/** It went, or was given up on: the next message is another, whatever it says. */
export function settleSend(key: string) {
  pending.delete(key);
}

/** Message `id` went out. What it said, when that is the one whose last try was
 *  reported as failed, which is then settled. */
export function wentAfterAll(
  key: string,
  id: string | null | undefined,
): { text: string; replyTo: string | null } | null {
  const last = pending.get(key);
  if (!last || !id || last.id !== id) return null;
  pending.delete(key);
  return { text: last.text, replyTo: last.replyTo };
}
