//! What was handed to a friend's session and is not yet known to have reached
//! them.
//!
//! A message counts as delivered once the session's queue takes it, and nothing
//! a friend sends confirms it. A connection that died without a word (a
//! computer asleep, a changed network) takes messages for minutes before it is
//! given up. So each is noted here as it is handed over, and forgotten once the
//! friend is heard from on that session long enough after it that the
//! connection had carried it. What is left as the session ends, or as another
//! takes over from it, goes back in the queue (see `chat::requeue_unconfirmed`),
//! under the message id it had, by which a friend who did receive it shows it
//! once.
//!
//! In memory only: what our own Ember was closed on stays as it was marked.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long before the friend was last heard from something must have been sent
/// to count as received. What they sent just before our message, still on its
/// way as it went out, says nothing of it.
const SETTLES_AFTER: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Sent {
    /// The row of a chat message.
    Message(i64),
    /// An edit of or reaction to the message of that row, by its extension type.
    Signal { kind: u8, message_id: i64 },
}

struct Held {
    friend: [u8; 16],
    sent: Vec<(Instant, Sent)>,
}

type Unconfirmed = HashMap<u64, Held>;

fn unconfirmed() -> &'static parking_lot::Mutex<Unconfirmed> {
    static UNCONFIRMED: std::sync::OnceLock<parking_lot::Mutex<Unconfirmed>> = std::sync::OnceLock::new();
    UNCONFIRMED.get_or_init(Default::default)
}

/// `sent` was handed to session `session_id` with `friend`.
pub(crate) fn note(friend: [u8; 16], session_id: u64, sent: Sent) {
    unconfirmed()
        .lock()
        .entry(session_id)
        .or_insert_with(|| Held { friend, sent: Vec::new() })
        .sent
        .push((Instant::now(), sent));
}

/// Past any real session's id, so nothing heard on one confirms what is held under it.
const HELD_OVER: std::ops::Range<u64> = 1 << 63..(1 << 63) + (1 << 62);

/// `sent`, taken from a session of `friend`, could not be queued again: held for
/// [`take_held_over`] to hand back before long, or [`take_from_others`] as their
/// next session starts.
pub(crate) fn hold_over(friend: [u8; 16], sent: Vec<Sent>) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(HELD_OVER.start);
    let held = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    for sent in sent {
        note(friend, held, sent);
    }
}

/// All that [`hold_over`] was given, to be tried again.
pub(crate) fn take_held_over() -> Vec<([u8; 16], Vec<Sent>)> {
    let mut unconfirmed = unconfirmed().lock();
    let held: Vec<u64> = unconfirmed.keys().copied().filter(|id| HELD_OVER.contains(id)).collect();
    held.into_iter()
        .filter_map(|id| unconfirmed.remove(&id))
        .map(|held| (held.friend, held.sent.into_iter().map(|(_, sent)| sent).collect()))
        .collect()
}

/// The friend was heard from on session `session_id`.
pub(crate) fn heard(session_id: u64) {
    heard_at(session_id, Instant::now());
}

fn heard_at(session_id: u64, now: Instant) {
    let mut unconfirmed = unconfirmed().lock();
    let Some(held) = unconfirmed.get_mut(&session_id) else {
        return;
    };
    held.sent.retain(|(at, _)| now.saturating_duration_since(*at) < SETTLES_AFTER);
    if held.sent.is_empty() {
        unconfirmed.remove(&session_id);
    }
}

/// Session `session_id` is over: what was handed to it and never confirmed.
pub(crate) fn take(session_id: u64) -> Vec<Sent> {
    let held = unconfirmed().lock().remove(&session_id);
    held.into_iter().flat_map(|held| held.sent).map(|(_, sent)| sent).collect()
}

/// `friend` is reached over session `routed` now: what any other of theirs was
/// handed and never confirmed. The one taken over from may be dead, and would
/// hold it for minutes yet.
pub(crate) fn take_from_others(friend: [u8; 16], routed: u64) -> Vec<Sent> {
    let mut unconfirmed = unconfirmed().lock();
    let others: Vec<u64> = unconfirmed
        .iter()
        .filter(|(id, held)| **id != routed && held.friend == friend)
        .map(|(id, _)| *id)
        .collect();
    others
        .into_iter()
        .filter_map(|id| unconfirmed.remove(&id))
        .flat_map(|held| held.sent)
        .map(|(_, sent)| sent)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_session_took_is_confirmed_by_hearing_from_it_well_after() {
        let (friend, session) = ([0xD1; 16], u64::MAX - 1);
        note(friend, session, Sent::Message(1));
        note(friend, session, Sent::Signal { kind: 0x19, message_id: 7 });
        let sent = Instant::now();
        heard_at(session, sent + Duration::from_secs(2));
        assert_eq!(unconfirmed().lock()[&session].sent.len(), 2, "what they said may have crossed it");
        heard_at(session, sent + SETTLES_AFTER + Duration::from_secs(1));
        assert!(take(session).is_empty());

        note(friend, session, Sent::Message(2));
        heard(session + 1);
        assert_eq!(take(session), vec![Sent::Message(2)], "never heard from again");
        assert!(take(session).is_empty(), "handed back once");
    }

    #[test]
    fn a_session_taken_over_from_hands_back_what_it_holds_at_once() {
        let (friend, other) = ([0xD2; 16], [0xD3; 16]);
        let (old, new, theirs) = (u64::MAX - 10, u64::MAX - 11, u64::MAX - 12);
        note(friend, old, Sent::Message(1));
        note(friend, new, Sent::Message(2));
        note(other, theirs, Sent::Message(3));
        assert_eq!(take_from_others(friend, new), vec![Sent::Message(1)]);
        assert!(take_from_others(friend, new).is_empty() && take(old).is_empty());
        hold_over(friend, vec![Sent::Message(1)]);
        assert_eq!(take_from_others(friend, new), vec![Sent::Message(1)], "tried again the next time");
        hold_over(friend, vec![Sent::Message(4)]);
        assert_eq!(take_held_over(), vec![(friend, vec![Sent::Message(4)])], "or before it");
        assert_eq!((take(new), take(theirs)), (vec![Sent::Message(2)], vec![Sent::Message(3)]));
    }
}
