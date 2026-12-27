//! Who is in a room right now: what the live mesh has told us of each member,
//! and the one rule that turns it into online, recently active or offline.
//!
//! The roster table keeps one time per member, `last_seen`, whatever it came
//! from. That is not enough to tell a member who fell silent from one we only
//! ever knew from the DHT, nor to remember that somebody closed Ember, so
//! those facts are kept here, beside the table. In memory only: a sign-off is
//! told again by the digests of whoever else is in the room, and a session
//! that has heard nobody yet must not judge anyone by their silence.
//!
//! The one mistake to avoid is calling somebody gone who is there. Wherever
//! silence could be ours as well as theirs, they keep the longer window.
//!
//! Shared by the network loop and the commands behind one lock, held for map
//! lookups only and never across an `await`.

use std::collections::HashMap;

use super::ember::channel::{
    beacon_flood_allow, CHANNEL_MEMBERS_MAX, PRESENCE_BEACON_FLOOD_MIN_SECS, PRESENCE_BEACON_PROVEN_BATCH_MAX,
    PRESENCE_FRESH_SECS, PRESENCE_LIVE_MAX_AGE_SECS, PRESENCE_MESH_FRESH_SECS, PRESENCE_SILENT_SECS,
};

/// Most other members a room may have for silence to mean anything in it.
///
/// Presence travels one hop per beat, in digests that hold their sender and
/// the few members it heard last. Up to this many others, a digest leaves out
/// one member at most, and not the same one from every sender, so everybody is
/// heard all the time. Beyond it most members are heard only now and then, and
/// five minutes without one of them is ordinary.
///
/// A neighbour who beats to us directly is no exception we could make: whom
/// they beat to is their choice, and it changes with their roster and with
/// every link that breaks, neither of which we would hear of.
const SILENCE_MEANS_GONE_UP_TO: usize = PRESENCE_BEACON_PROVEN_BATCH_MAX;

/// Beats of an arrival that go out as floods. One is not acknowledged, and a
/// receiver that passed on a beacon of ours moments before our restart holds
/// the first one back; the next comes a beat later, past that limit.
const ARRIVAL_FLOODS: u8 = 2;

/// How a member is shown. The page draws the same three from the same facts
/// (`src/lib/channelPresence.ts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberPresence {
    /// Heard from within a few beats.
    Online,
    /// Seen lately, with nothing to say they have gone.
    Away,
    Offline,
}

/// What the mesh has told us of one member this session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct MemberMark {
    /// When they were last heard live: the time of a frame they signed that
    /// was recent when it reached us. 0 for a member known only from the DHT.
    pub(crate) live_seen: i64,
    /// Their own stamp on the sign-off in force, 0 while there is none.
    pub(crate) signed_off_at: i64,
    /// Newest stamp of anything they signed. Compared only with other stamps
    /// of theirs, so a clock that runs fast or slow does not matter.
    newest_signed: i64,
    /// The latest time, on our clock, that a frame of theirs heard this session
    /// moved their roster row to.
    row_at: i64,
    /// When we last passed a sign-off of theirs on as a flood.
    sign_off_flooded_at: i64,
}

/// The unbroken stretch over which every member who was there would have been
/// heard, on our clock. Silence means something only while the room is
/// audible, so it starts over when we have heard nobody for a while, and never
/// gets going in a room too large to hear everybody in
/// ([`SILENCE_MEANS_GONE_UP_TO`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RoomHeard {
    pub(crate) since: i64,
    pub(crate) at: i64,
}

impl RoomHeard {
    fn note(&mut self, now: i64) {
        // A gap longer than a few beats is our own loss, not theirs: the
        // stretch starts over, and everyone gets the full window again.
        if now < self.at || now - self.at > PRESENCE_MESH_FRESH_SECS {
            self.since = now;
        }
        self.at = now;
    }
}

/// The rule. Mirrored by `presenceOf` in `src/lib/channelPresence.ts`; a change
/// here belongs there too, or the room list and an open room disagree.
///
/// Somebody who signed off is offline until something newer of theirs arrives.
/// Somebody heard live and then silent for [`PRESENCE_SILENT_SECS`] while the
/// room went on without them is offline as well. Everybody else keeps the wide
/// [`PRESENCE_FRESH_SECS`] window: members known only from the DHT, rooms too
/// large to hear everybody in or that we have lost touch with, and members a
/// DHT record shows alive well after we last heard them, where it is the way to
/// us that is broken and not them.
pub(crate) fn member_presence(last_seen: i64, mark: MemberMark, heard: RoomHeard, now: i64) -> MemberPresence {
    if mark.signed_off_at > 0 {
        return MemberPresence::Offline;
    }
    // The table is written every few seconds, the mark at once.
    let last_seen = last_seen.max(mark.live_seen);
    if last_seen <= 0 {
        return MemberPresence::Offline;
    }
    let age = now.saturating_sub(last_seen);
    if age <= PRESENCE_MESH_FRESH_SECS {
        return MemberPresence::Online;
    }
    if age > PRESENCE_FRESH_SECS {
        return MemberPresence::Offline;
    }
    let was_live = mark.live_seen > 0 && last_seen - mark.live_seen <= PRESENCE_SILENT_SECS;
    if was_live && heard.at - last_seen.max(heard.since) > PRESENCE_SILENT_SECS {
        return MemberPresence::Offline;
    }
    MemberPresence::Away
}

/// Whether a member may still be there, for a decision that must not take
/// somebody for gone who is not: anyone seen within [`PRESENCE_FRESH_SECS`]
/// who has not signed off, however long they have been silent.
pub(crate) fn may_be_there(last_seen: i64, mark: MemberMark, now: i64) -> bool {
    let last_seen = last_seen.max(mark.live_seen);
    mark.signed_off_at == 0 && last_seen > 0 && now.saturating_sub(last_seen) <= PRESENCE_FRESH_SECS
}

/// What became of a sign-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignOff {
    Applied,
    /// A copy of the one in force.
    Known,
    /// Too old, or something newer of theirs is known. Not to be kept or
    /// passed on.
    Refused,
}

/// What a frame from a member changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Heard {
    /// From before a sign-off, or carrying no stamp to say otherwise. It says
    /// nothing about them now.
    Stale,
    Noted,
    /// Newer than their sign-off: they are back.
    Returned,
}

/// One room's marks. A copy is what the commands judge a roster by.
#[derive(Debug, Clone, Default)]
pub(crate) struct RoomMarks {
    pub(crate) heard: RoomHeard,
    members: HashMap<[u8; 32], MemberMark>,
    /// Whether the room is small enough for silence to mean anything, as of
    /// our last beat there. Not until one has looked.
    small: bool,
    /// Floods of our arrival that reached somebody, and when the last did.
    arrivals: u8,
    arrived_at: i64,
    /// Stamp of the last sign-off under our own key that was answered.
    own_sign_off_at: i64,
    /// Whether anyone signed off or came back since the last presence event.
    standing_changed: bool,
}

impl RoomMarks {
    pub(crate) fn mark(&self, member: &[u8; 32]) -> MemberMark {
        self.members.get(member).copied().unwrap_or_default()
    }

    /// [`Self::mark`] by the key as the roster table holds it.
    pub(crate) fn mark_hex(&self, member_hex: &str) -> MemberMark {
        let mut member = [0u8; 32];
        match hex::decode_to_slice(member_hex, &mut member) {
            Ok(()) => self.mark(&member),
            Err(_) => MemberMark::default(),
        }
    }

    pub(crate) fn presence_hex(&self, member_hex: &str, last_seen: i64, now: i64) -> MemberPresence {
        member_presence(last_seen, self.mark_hex(member_hex), self.heard, now)
    }

    /// `members` without those who have signed off, or all of them when that
    /// leaves nobody but `local`: a room whose others have all closed Ember is
    /// treated as it was before sign-offs, so a line sent there is still tried.
    pub(crate) fn awake(&self, members: &[[u8; 32]], local: &[u8; 32]) -> Vec<[u8; 32]> {
        let awake: Vec<[u8; 32]> = members
            .iter()
            .filter(|pk| self.mark(pk).signed_off_at == 0)
            .copied()
            .collect();
        if awake.iter().any(|pk| pk != local) {
            awake
        } else {
            members.to_vec()
        }
    }

    /// The member's mark, made if the room has space for one. Bounded like the
    /// roster: marks too old to change what is shown go first, and a member
    /// there is still no room for is judged by `last_seen` alone.
    fn mark_mut(&mut self, member: &[u8; 32], now: i64) -> Option<&mut MemberMark> {
        if self.members.len() >= CHANNEL_MEMBERS_MAX && !self.members.contains_key(member) {
            let cutoff = now.saturating_sub(PRESENCE_FRESH_SECS);
            self.members
                .retain(|_, mark| mark.live_seen.max(mark.signed_off_at) >= cutoff);
            if self.members.len() >= CHANNEL_MEMBERS_MAX {
                return None;
            }
        }
        Some(self.members.entry(*member).or_default())
    }
}

/// How long a leave is remembered: the longest an earlier presence record of
/// theirs can still be stored and found, its life and the epoch it is under.
const DEPARTURE_KEPT_SECS: i64 = 60 * 60;

/// When a member left: their own stamp on it, and when we heard.
#[derive(Debug, Clone, Copy)]
struct Departure {
    signed_at: i64,
    noted_at: i64,
}

/// The marks of every room this device is in.
#[derive(Debug, Default)]
pub(crate) struct PresenceMarks {
    rooms: HashMap<[u8; 16], RoomMarks>,
    /// Members who left, by room. Apart from `rooms`, whose marks go with the
    /// member and are copied for every roster drawn.
    departures: HashMap<[u8; 16], HashMap<[u8; 32], Departure>>,
}

impl PresenceMarks {
    /// `member` left, by a notice of their own stamped `signed_at`.
    ///
    /// Their row goes at once, but the record they had published before stays on
    /// the network for most of an hour, and the next walk that found it without
    /// the notice put them back.
    pub(crate) fn note_departure(&mut self, channel_id: [u8; 16], member: &[u8; 32], signed_at: i64, now: i64) {
        let room = self.departures.entry(channel_id).or_default();
        room.retain(|_, left| (0..DEPARTURE_KEPT_SECS).contains(&now.saturating_sub(left.noted_at)));
        if room.len() >= CHANNEL_MEMBERS_MAX && !room.contains_key(member) {
            if let Some(oldest) = room.iter().min_by_key(|(_, left)| left.noted_at).map(|(pk, _)| *pk) {
                room.remove(&oldest);
            }
        }
        let left = room.entry(*member).or_insert(Departure { signed_at, noted_at: now });
        left.signed_at = left.signed_at.max(signed_at);
        left.noted_at = now;
    }

    /// What time a leave signed at `signed_at`, `at` on our clock, takes a
    /// roster row up to.
    ///
    /// The row holds when we last saw them, by our clock for some frames, so a
    /// leave from a clock running slow was older than it and did nothing. While
    /// nothing newer of theirs is known, by their own stamps, it also takes what
    /// they did before it here. No further: a row from an earlier session can be
    /// of a return this one has not heard of.
    pub(crate) fn leave_reaches(&self, channel_id: &[u8; 16], member: &[u8; 32], signed_at: i64, at: i64) -> i64 {
        let mark = self.rooms.get(channel_id).map(|room| room.mark(member)).unwrap_or_default();
        if mark.newest_signed > 0 && signed_at >= mark.newest_signed {
            at.max(mark.row_at)
        } else {
            at
        }
    }

    /// Whether `member` has left since they signed something at `stamp`.
    pub(crate) fn left_since(&self, channel_id: &[u8; 16], member: &[u8; 32], stamp: i64) -> bool {
        self.departures
            .get(channel_id)
            .and_then(|room| room.get(member))
            .is_some_and(|left| stamp <= left.signed_at)
    }

    /// They signed something newer than their leave: they are back.
    fn returned(&mut self, channel_id: &[u8; 16], member: &[u8; 32], stamp: i64) {
        if let Some(room) = self.departures.get_mut(channel_id) {
            if room.get(member).is_some_and(|left| stamp > left.signed_at) {
                room.remove(member);
            }
        }
    }

    /// A frame from `member` that proves itself. `at` is when it says they were
    /// here, on our clock and never ahead of it; `signed_at` their own stamp on
    /// it, or 0 where the proof does not cover one.
    pub(crate) fn heard(
        &mut self,
        channel_id: [u8; 16],
        member: &[u8; 32],
        at: i64,
        signed_at: i64,
        now: i64,
    ) -> Heard {
        self.returned(&channel_id, member, signed_at);
        let room = self.rooms.entry(channel_id).or_default();
        let Some(mark) = room.mark_mut(member, now) else {
            return Heard::Noted;
        };
        let returned = mark.signed_off_at > 0;
        if returned {
            if signed_at <= mark.signed_off_at {
                return Heard::Stale;
            }
            mark.signed_off_at = 0;
        }
        mark.newest_signed = mark.newest_signed.max(signed_at);
        // Only beside a stamp of theirs, which is what a leave is held to.
        if mark.newest_signed > 0 {
            mark.row_at = mark.row_at.max(at);
        }
        // Old when it got here, a late relay or a slow clock: they were around,
        // but it does not show we are hearing them. Counting it as live would
        // hold the short window against somebody whose clock is minutes behind.
        let dated = if signed_at > 0 { at.min(signed_at) } else { at };
        let age = now.saturating_sub(dated);
        if age <= PRESENCE_LIVE_MAX_AGE_SECS {
            mark.live_seen = mark.live_seen.max(dated);
        }
        // The room is audible all the same.
        if age <= PRESENCE_MESH_FRESH_SECS {
            room.heard.note(now);
            if !room.small {
                room.heard.since = room.heard.at;
            }
        }
        if returned {
            room.standing_changed = true;
            Heard::Returned
        } else {
            Heard::Noted
        }
    }

    /// Look the room over, at each beat of ours: `roster` is everyone the table
    /// has as seen lately, us included, with when. Returns whether the stretch
    /// it is heard over moved, which the page has to be told.
    ///
    /// Settles whether the room is small enough for silence to mean anything.
    /// Those who signed off are known not to beat, and do not count.
    ///
    /// With one other member there, nobody is left to be heard once they fall
    /// silent, and a crash looked like losing the room. Then `last_inbound`,
    /// when any Ember peer last reached us, stands in: we are online, so the
    /// silence is theirs. Its own time is taken rather than ours, so that a
    /// lost connection or a sleeping laptop leaves the gap that starts the
    /// stretch over. When they were the only Ember peer we had, nothing comes
    /// in either, and they keep the wide window.
    pub(crate) fn survey(
        &mut self,
        channel_id: [u8; 16],
        roster: &[([u8; 32], i64)],
        local: &[u8; 32],
        last_inbound: Option<i64>,
        now: i64,
    ) -> bool {
        let room = self.rooms.entry(channel_id).or_default();
        let before = room.heard;
        let others: Vec<(MemberMark, i64)> = roster
            .iter()
            .filter(|(member, _)| member != local)
            .map(|(member, last_seen)| (room.mark(member), *last_seen))
            .collect();
        let beating = others.iter().filter(|(mark, _)| mark.signed_off_at == 0).count();
        room.small = beating <= SILENCE_MEANS_GONE_UP_TO;
        if !room.small {
            room.heard.since = room.heard.at;
            return room.heard != before;
        }
        let there = others
            .iter()
            .filter(|(mark, last_seen)| {
                member_presence(*last_seen, *mark, room.heard, now) != MemberPresence::Offline
            })
            .count();
        // Also with nobody left, so that one who fell silent stays offline when
        // the next arrives rather than getting the whole window again.
        if there <= 1 {
            if let Some(at) = last_inbound.filter(|at| *at > room.heard.at && *at <= now) {
                room.heard.note(at);
            }
        }
        room.heard != before
    }

    /// `member`, whom the roster holds and last saw at `row_seen`, signed off
    /// at `signed_at`.
    ///
    /// Anybody can keep a sign-off and play it again later. One older than the
    /// window it could matter in is refused, and so is one from before
    /// something newer of theirs. A session that has just started knows no
    /// stamp of theirs yet, and goes by the row.
    pub(crate) fn sign_off(
        &mut self,
        channel_id: [u8; 16],
        member: &[u8; 32],
        signed_at: i64,
        row_seen: i64,
        now: i64,
    ) -> SignOff {
        if signed_at <= 0 || now.saturating_sub(signed_at) > PRESENCE_FRESH_SECS {
            return SignOff::Refused;
        }
        let room = self.rooms.entry(channel_id).or_default();
        let Some(mark) = room.mark_mut(member, now) else {
            return SignOff::Refused;
        };
        if mark.signed_off_at == signed_at {
            return SignOff::Known;
        }
        let newest = if mark.newest_signed > 0 { mark.newest_signed } else { row_seen };
        if signed_at < newest {
            return SignOff::Refused;
        }
        mark.newest_signed = signed_at;
        mark.signed_off_at = signed_at;
        room.standing_changed = true;
        SignOff::Applied
    }

    /// A DHT presence record of `member` dated `stamp`. Newer than their
    /// sign-off it brings them back, from this device's restart or another of
    /// theirs; older or of the same second it is only what they had published
    /// before closing. Its stamp is kept either way, so that a sign-off from
    /// before it is known for old, but it is no sign that we hear them.
    pub(crate) fn record_seen(&mut self, channel_id: &[u8; 16], member: &[u8; 32], stamp: i64, now: i64) {
        self.returned(channel_id, member, stamp);
        let room = self.rooms.entry(*channel_id).or_default();
        let Some(mark) = room.mark_mut(member, now) else {
            return;
        };
        mark.newest_signed = mark.newest_signed.max(stamp);
        if mark.signed_off_at > 0 && stamp > mark.signed_off_at {
            mark.signed_off_at = 0;
            room.standing_changed = true;
        }
    }

    /// Whether a sign-off of this member may be flooded onward by us. Its own
    /// stamp, so it neither spends nor waits for the one an arrival is held to.
    pub(crate) fn sign_off_flood_ok(&mut self, channel_id: &[u8; 16], member: &[u8; 32], now: i64) -> bool {
        let Some(mark) = self
            .rooms
            .get_mut(channel_id)
            .and_then(|room| room.members.get_mut(member))
        else {
            return false;
        };
        if !beacon_flood_allow(mark.sign_off_flooded_at, now) {
            return false;
        }
        mark.sign_off_flooded_at = now;
        true
    }

    /// The member left the room. Coming back they start afresh.
    pub(crate) fn forget_member(&mut self, channel_id: &[u8; 16], member: &[u8; 32]) {
        if let Some(room) = self.rooms.get_mut(channel_id) {
            room.members.remove(member);
        }
    }

    /// We left the room.
    pub(crate) fn forget_room(&mut self, channel_id: &[u8; 16]) {
        self.rooms.remove(channel_id);
        self.departures.remove(channel_id);
    }

    pub(crate) fn room(&self, channel_id: &[u8; 16]) -> RoomMarks {
        self.rooms.get(channel_id).cloned().unwrap_or_default()
    }

    /// Whether our beats in this room are still an arrival, and flood.
    pub(crate) fn arriving(&self, channel_id: &[u8; 16]) -> bool {
        self.rooms
            .get(channel_id)
            .is_none_or(|room| room.arrivals < ARRIVAL_FLOODS)
    }

    /// A flood of our arrival reached somebody. One close behind the last is
    /// not counted: whoever passed that one on holds this one back.
    pub(crate) fn note_arrival(&mut self, channel_id: [u8; 16], now: i64) {
        let room = self.rooms.entry(channel_id).or_default();
        if room.arrivals == 0 || beacon_flood_allow(room.arrived_at, now) {
            room.arrivals = room.arrivals.saturating_add(1);
            room.arrived_at = now;
        }
    }

    /// Another device under our own identity signed off at `signed_at`, which
    /// puts this one out as well. `our_newest` is the stamp of our own last
    /// beacon, 0 for none. Returns when to say that we are still here, as an
    /// arrival, or `None` when the sign-off is older than that beacon or was
    /// answered before.
    ///
    /// Not in the second it was signed, where the sign-off would stand, nor
    /// sooner after our last flood than the room passes another on. Answered
    /// once, so a device whose clock runs ahead cannot keep us flooding.
    pub(crate) fn own_sign_off(
        &mut self,
        channel_id: [u8; 16],
        signed_at: i64,
        our_newest: i64,
        now: i64,
    ) -> Option<i64> {
        let room = self.rooms.entry(channel_id).or_default();
        if signed_at < our_newest || signed_at <= room.own_sign_off_at {
            return None;
        }
        room.own_sign_off_at = signed_at;
        room.arrivals = 0;
        let allowed = room.arrived_at.min(now) + PRESENCE_BEACON_FLOOD_MIN_SECS;
        Some(allowed.max(now + 2))
    }

    /// Whether anyone signed off or came back since this was last asked.
    pub(crate) fn take_standing_changed(&mut self, channel_id: &[u8; 16]) -> bool {
        self.rooms
            .get_mut(channel_id)
            .is_some_and(|room| std::mem::take(&mut room.standing_changed))
    }
}

pub(crate) fn marks() -> &'static parking_lot::Mutex<PresenceMarks> {
    static MARKS: std::sync::OnceLock<parking_lot::Mutex<PresenceMarks>> = std::sync::OnceLock::new();
    MARKS.get_or_init(Default::default)
}

/// [`RoomMarks::awake`] for one room, from the shared marks. What gossip
/// neighbours are chosen from, so chat does not go to closed apps.
pub(crate) fn awake_members(channel_id: &[u8; 16], members: &[[u8; 32]], local: &[u8; 32]) -> Vec<[u8; 32]> {
    match marks().lock().rooms.get(channel_id) {
        Some(room) => room.awake(members, local),
        None => members.to_vec(),
    }
}

/// `members` without those who have signed off, whoever that leaves: for
/// passing something on through one, which a closed app never does.
pub(crate) fn not_signed_off(channel_id: &[u8; 16], members: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let marks = marks().lock();
    let room = marks.rooms.get(channel_id);
    members
        .iter()
        .filter(|pk| room.is_none_or(|room| room.mark(pk).signed_off_at == 0))
        .copied()
        .collect()
}

/// How many of a roster are in the room: `(member key in hex, last_seen)` of
/// everyone not banned, ourselves among them if we have a row. We are there
/// whatever our row says, since it moves only with our own announcements.
/// `presentCount` on the page counts the same.
pub(crate) fn present_count<'a>(
    rows: impl IntoIterator<Item = (&'a str, i64)>,
    marks: &RoomMarks,
    local_hex: &str,
    now: i64,
) -> i64 {
    rows.into_iter()
        .filter(|(member, last_seen)| {
            member.eq_ignore_ascii_case(local_hex)
                || marks.presence_hex(member, *last_seen, now) != MemberPresence::Offline
        })
        .count() as i64
}

#[cfg(test)]
mod tests {
    use super::super::ember::channel::PRESENCE_BEAT_SECS;
    use super::*;

    /// A leave outlasts the record published before it, however late a walk
    /// finds that, and yields to anything they signed since.
    #[test]
    fn a_member_who_left_is_brought_back_only_by_something_newer() {
        let mut marks = PresenceMarks::default();
        let (room, ann, bob, now) = ([1u8; 16], [2u8; 32], [3u8; 32], 1_800_000_000);
        marks.note_departure(room, &ann, 500, now);
        marks.forget_member(&room, &ann);
        assert!(marks.left_since(&room, &ann, 400) && marks.left_since(&room, &ann, 500));
        assert!(!marks.left_since(&room, &ann, 501), "back since");
        assert!(!marks.left_since(&room, &bob, 400) && !marks.left_since(&[9; 16], &ann, 400));
        marks.note_departure(room, &ann, 450, now);
        assert!(marks.left_since(&room, &ann, 500), "an older copy of it changes nothing");

        marks.heard(room, &ann, now, 500, now);
        assert!(marks.left_since(&room, &ann, 500), "signed before they left");
        marks.heard(room, &ann, now, 600, now);
        assert!(!marks.left_since(&room, &ann, 400), "forgotten once they return");
        marks.note_departure(room, &bob, 500, now);
        marks.record_seen(&room, &bob, 501, now);
        assert!(!marks.left_since(&room, &bob, 400));

        marks.note_departure(room, &ann, 700, now);
        marks.note_departure(room, &bob, 700, now + DEPARTURE_KEPT_SECS);
        assert!(!marks.left_since(&room, &ann, 700), "past the life of their last record");
        for n in 0..CHANNEL_MEMBERS_MAX as u32 {
            let mut member = [0xEEu8; 32];
            member[..4].copy_from_slice(&n.to_le_bytes());
            marks.note_departure(room, &member, 700, now + DEPARTURE_KEPT_SECS + 1);
        }
        assert_eq!(marks.departures[&room].len(), CHANNEL_MEMBERS_MAX);
        assert!(!marks.left_since(&room, &bob, 700), "the oldest gives way");
        marks.forget_room(&room);
        assert!(marks.departures.is_empty());
    }

    const ROOM: [u8; 16] = [7; 16];
    const ANN: [u8; 32] = [1; 32];
    const BEN: [u8; 32] = [2; 32];
    const US: [u8; 32] = [9; 32];
    const T: i64 = 1_700_000_000;

    /// Marks for a room our first beat found to be small.
    fn small_room() -> PresenceMarks {
        let mut marks = PresenceMarks::default();
        marks.survey(ROOM, &[(ANN, T), (BEN, T), (US, T)], &US, None, T);
        marks
    }

    /// `count` others last seen at `at`, none of them named above.
    fn others(count: u8, at: i64) -> Vec<([u8; 32], i64)> {
        (0..count).map(|n| ([100 + n; 32], at)).collect()
    }

    fn sign_off(marks: &mut PresenceMarks, member: &[u8; 32], signed_at: i64, now: i64) -> bool {
        marks.sign_off(ROOM, member, signed_at, 0, now) == SignOff::Applied
    }

    fn presence(marks: &PresenceMarks, member: &[u8; 32], last_seen: i64, now: i64) -> MemberPresence {
        let room = marks.room(&ROOM);
        member_presence(last_seen, room.mark(member), room.heard, now)
    }

    /// `member` beats at every interval in `from..=to`.
    fn beats(marks: &mut PresenceMarks, member: &[u8; 32], from: i64, to: i64) {
        let mut at = from;
        while at <= to {
            marks.heard(ROOM, member, at, at, at);
            at += PRESENCE_BEAT_SECS;
        }
    }

    #[test]
    fn a_sign_off_is_offline_at_once_for_that_member_alone() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, T);
        assert!(sign_off(&mut marks, &ANN, T + 5, T + 5));
        assert_eq!(presence(&marks, &ANN, T + 5, T + 5), MemberPresence::Offline);
        assert_eq!(presence(&marks, &BEN, T, T + 5), MemberPresence::Online);
        assert!(marks.take_standing_changed(&ROOM));
        assert!(!marks.take_standing_changed(&ROOM), "told once");
        assert!(!sign_off(&mut marks, &ANN, T + 5, T + 9), "another copy changes nothing");
    }

    #[test]
    fn only_something_newer_undoes_a_sign_off() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        sign_off(&mut marks, &ANN, T + 5, T + 5);

        // The last beacon an older build keeps passing round, one of the same
        // second, and a frame whose proof covers no time.
        for stamp in [T, T + 5, 0] {
            assert_eq!(marks.heard(ROOM, &ANN, T + 20, stamp, T + 20), Heard::Stale);
            assert_eq!(presence(&marks, &ANN, T + 20, T + 20), MemberPresence::Offline);
        }
        // Their DHT record from before, or from the second they closed.
        for stamp in [T - 60, T + 5] {
            marks.record_seen(&ROOM, &ANN, stamp, T + 20);
            assert_eq!(presence(&marks, &ANN, stamp, T + 20), MemberPresence::Offline);
        }

        assert_eq!(marks.heard(ROOM, &ANN, T + 30, T + 30, T + 30), Heard::Returned);
        assert_eq!(presence(&marks, &ANN, T, T + 30), MemberPresence::Online, "before the table is written");
        assert!(!sign_off(&mut marks, &ANN, T + 5, T + 31), "a late copy of the sign-off is history");
        assert_eq!(presence(&marks, &ANN, T + 30, T + 31), MemberPresence::Online);

        sign_off(&mut marks, &ANN, T + 40, T + 40);
        marks.record_seen(&ROOM, &ANN, T + 41, T + 45);
        assert_eq!(presence(&marks, &ANN, T + 41, T + 45), MemberPresence::Online, "a newer record will do");
    }

    /// Ten minutes slow, they leave: the row was moved to our time by what they
    /// did here, and the leave still takes it. One from before something newer
    /// of theirs does not, nor one that only something older still is known
    /// beside, as when old frames are played again after a start.
    #[test]
    fn a_leave_from_a_slow_clock_reaches_the_row() {
        let mut marks = PresenceMarks::default();
        let slow = 600;
        assert_eq!(marks.leave_reaches(&ROOM, &ANN, T - slow, T - slow), T - slow, "nothing to go by");
        marks.heard(ROOM, &ANN, T, T - slow, T);
        assert_eq!(marks.leave_reaches(&ROOM, &ANN, T + 5 - slow, T + 5 - slow), T);
        assert_eq!(marks.leave_reaches(&ROOM, &ANN, T - 60 - slow, T - 60 - slow), T - 60 - slow);

        marks.heard(ROOM, &BEN, T - 150, T - 150, T);
        assert_eq!(marks.leave_reaches(&ROOM, &BEN, T - 100, T - 100), T - 100, "his return since is on the row");
    }

    #[test]
    fn those_who_signed_off_pass_nothing_on() {
        let room = [0x5Au8; 16];
        assert_eq!(not_signed_off(&room, &[ANN, BEN]), [ANN, BEN], "nothing known of the room");
        sign_off_in(room, &ANN);
        assert_eq!(not_signed_off(&room, &[ANN, BEN]), [BEN]);
        sign_off_in(room, &BEN);
        assert!(not_signed_off(&room, &[ANN, BEN]).is_empty(), "nobody, rather than all of them");
        marks().lock().forget_room(&room);
    }

    fn sign_off_in(room: [u8; 16], member: &[u8; 32]) {
        assert_eq!(marks().lock().sign_off(room, member, T, T, T), SignOff::Applied);
    }

    /// Their stamps are compared with each other, never with our clock.
    #[test]
    fn a_fast_clock_can_sign_off_and_return() {
        let mut marks = PresenceMarks::default();
        let fast = 600;
        marks.heard(ROOM, &ANN, T, T + fast, T);
        assert!(sign_off(&mut marks, &ANN, T + 5 + fast, T + 5));
        marks.record_seen(&ROOM, &ANN, T + 30, T + 30);
        assert_eq!(presence(&marks, &ANN, T + 30, T + 30), MemberPresence::Offline);
        assert_eq!(marks.heard(ROOM, &ANN, T + 40, T + 40 + fast, T + 40), Heard::Returned);
        assert_eq!(presence(&marks, &ANN, T + 40, T + 40), MemberPresence::Online);
    }

    #[test]
    fn a_member_heard_live_then_silent_is_offline_after_the_short_window() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, T + PRESENCE_SILENT_SECS);
        let now = T + PRESENCE_SILENT_SECS;
        assert_eq!(presence(&marks, &ANN, T, now), MemberPresence::Away, "six beats are allowed to go missing");
        beats(&mut marks, &BEN, now + 1, now + 1);
        assert_eq!(presence(&marks, &ANN, T, now + 1), MemberPresence::Offline);
        assert_eq!(presence(&marks, &BEN, now + 1, now + 1), MemberPresence::Online);
    }

    #[test]
    fn a_member_known_only_from_the_dht_keeps_the_wide_window() {
        let mut marks = small_room();
        beats(&mut marks, &BEN, T, T + PRESENCE_FRESH_SECS);
        let now = T + PRESENCE_FRESH_SECS;
        assert_eq!(presence(&marks, &ANN, T, now), MemberPresence::Away);
        assert_eq!(presence(&marks, &ANN, T, now + 1), MemberPresence::Offline);
        assert_eq!(presence(&marks, &ANN, 0, now), MemberPresence::Offline, "never seen at all");
    }

    /// Our own connection going, or a laptop waking up, says nothing about
    /// anybody else.
    #[test]
    fn losing_the_room_does_not_turn_everybody_offline() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, T);
        let later = T + PRESENCE_SILENT_SECS * 3;
        assert_eq!(presence(&marks, &ANN, T, later), MemberPresence::Away);
        assert_eq!(presence(&marks, &BEN, T, later), MemberPresence::Away);

        // Ben is heard first when we are back. Ann gets the whole window.
        beats(&mut marks, &BEN, later, later);
        assert_eq!(presence(&marks, &ANN, T, later), MemberPresence::Away);

        // One who had already fallen silent stays offline when we lose the room.
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, T + PRESENCE_SILENT_SECS + PRESENCE_BEAT_SECS);
        let lost = T + PRESENCE_SILENT_SECS * 2;
        assert_eq!(presence(&marks, &ANN, T, lost), MemberPresence::Offline);
    }

    /// Alive by their own record long after we last heard them: it is the mesh
    /// between us that is broken.
    #[test]
    fn a_member_the_mesh_lost_falls_back_to_the_wide_window() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, T + 1_300);
        let record = T + PRESENCE_SILENT_SECS + 60;
        marks.record_seen(&ROOM, &ANN, record, record);
        assert_eq!(presence(&marks, &ANN, record, record + PRESENCE_SILENT_SECS + 60), MemberPresence::Away);
    }

    /// A clock minutes behind makes every beacon old on arrival. Such a member
    /// is held to the wide window, as before, rather than to the short one.
    #[test]
    fn a_slow_clock_is_not_held_to_the_short_window() {
        let mut marks = small_room();
        let slow = PRESENCE_SILENT_SECS * 2;
        for beat in 0..20 {
            let now = T + beat * PRESENCE_BEAT_SECS;
            marks.heard(ROOM, &ANN, now - slow, now - slow, now);
            marks.heard(ROOM, &BEN, now, now, now);
            assert_eq!(presence(&marks, &ANN, now - slow, now), MemberPresence::Away);
        }
        assert_eq!(marks.room(&ROOM).mark(&ANN).live_seen, 0);
    }

    #[test]
    fn gossip_goes_round_those_who_signed_off_while_others_are_there() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, T);
        let roster = [ANN, BEN, US];
        sign_off(&mut marks, &ANN, T + 1, T + 1);
        assert_eq!(marks.room(&ROOM).awake(&roster, &US), vec![BEN, US]);
        sign_off(&mut marks, &BEN, T + 2, T + 2);
        assert_eq!(marks.room(&ROOM).awake(&roster, &US), roster.to_vec(), "nobody else is left to ask");
        marks.heard(ROOM, &ANN, T + 9, T + 9, T + 9);
        assert_eq!(marks.room(&ROOM).awake(&roster, &US), vec![ANN, US]);
    }

    #[test]
    fn the_count_is_of_those_not_offline_and_ourselves() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, T);
        let (ann, ben, us) = (hex::encode(ANN), hex::encode(BEN), hex::encode(US));
        let quiet = hex::encode([3u8; 32]);
        let rows = [
            (ann.as_str(), T),
            (ben.as_str(), T),
            (quiet.as_str(), T - 600),
            (us.as_str(), T - 90_000),
        ];
        assert_eq!(present_count(rows, &marks.room(&ROOM), &us, T + 1), 4);
        sign_off(&mut marks, &ANN, T + 1, T + 1);
        assert_eq!(present_count(rows, &marks.room(&ROOM), &us, T + 1), 3);
        assert_eq!(present_count(rows, &RoomMarks::default(), &us, T + 1), 4, "a room not heard yet");
    }

    /// Restarting Ember inside the flood gap: the closing must not have spent
    /// what the return is relayed on, and neither can be repeated at will.
    #[test]
    fn sign_offs_are_flood_limited_on_their_own_stamp() {
        let mut marks = PresenceMarks::default();
        assert!(!marks.sign_off_flood_ok(&ROOM, &ANN, T), "nobody we hold");
        sign_off(&mut marks, &ANN, T, T);
        assert!(marks.sign_off_flood_ok(&ROOM, &ANN, T));
        marks.heard(ROOM, &ANN, T + 5, T + 5, T + 5);
        sign_off(&mut marks, &ANN, T + 9, T + 9);
        assert!(!marks.sign_off_flood_ok(&ROOM, &ANN, T + 9));
        assert!(marks.sign_off_flood_ok(&ROOM, &ANN, T + PRESENCE_BEACON_FLOOD_MIN_SECS));
    }

    #[test]
    fn a_room_keeps_no_more_marks_than_its_roster_holds() {
        let mut marks = PresenceMarks::default();
        let member = |n: usize| {
            let mut pk = [0u8; 32];
            pk[..8].copy_from_slice(&(n as u64).to_le_bytes());
            pk
        };
        for n in 0..CHANNEL_MEMBERS_MAX + 40 {
            marks.heard(ROOM, &member(n), T, T, T);
        }
        assert_eq!(marks.room(&ROOM).members.len(), CHANNEL_MEMBERS_MAX);
        assert!(!sign_off(&mut marks, &member(CHANNEL_MEMBERS_MAX + 5), T, T));
        // Once the old ones can no longer change what is shown, they give way.
        let later = T + PRESENCE_FRESH_SECS + 1;
        marks.heard(ROOM, &ANN, later, later, later);
        assert_eq!(marks.room(&ROOM).members.len(), 1);
    }

    #[test]
    fn leaving_forgets_the_room_and_a_departure_the_member() {
        let mut marks = PresenceMarks::default();
        marks.note_arrival(ROOM, T);
        marks.note_arrival(ROOM, T + PRESENCE_BEAT_SECS);
        sign_off(&mut marks, &ANN, T, T);
        assert!(!marks.arriving(&ROOM));
        marks.forget_member(&ROOM, &ANN);
        assert_eq!(marks.room(&ROOM).mark(&ANN), MemberMark::default());
        marks.forget_room(&ROOM);
        assert!(marks.arriving(&ROOM), "walking back in is an arrival again");
    }

    /// Above the size a digest covers, most members are heard only now and
    /// then, and one heard once must not be offline five minutes later.
    #[test]
    fn silence_says_nothing_in_a_room_too_large_to_hear_everybody_in() {
        let most = SILENCE_MEANS_GONE_UP_TO as u8;
        let end = T + PRESENCE_SILENT_SECS * 2;
        for (count, expected) in [(most, MemberPresence::Offline), (most + 1, MemberPresence::Away)] {
            let mut marks = PresenceMarks::default();
            let roster = others(count, T);
            marks.survey(ROOM, &roster, &US, None, T);
            beats(&mut marks, &roster[0].0, T, T);
            beats(&mut marks, &roster[1].0, T, end);
            assert_eq!(presence(&marks, &roster[0].0, T, end), expected, "{count} others");
        }

        // Nor before a beat has looked at how many there are.
        let mut marks = PresenceMarks::default();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, end);
        assert_eq!(presence(&marks, &ANN, T, end), MemberPresence::Away);
    }

    #[test]
    fn a_room_that_grows_or_shrinks_past_the_size_changes_rule() {
        let most = SILENCE_MEANS_GONE_UP_TO as u8;
        let mut marks = PresenceMarks::default();
        let mut roster = others(most + 1, T);
        marks.survey(ROOM, &roster, &US, None, T);
        let (quiet, heard, left) = (roster[0].0, roster[1].0, roster[2].0);
        beats(&mut marks, &quiet, T, T);
        beats(&mut marks, &heard, T, T);

        // One signs off: the rest fit a digest, and the stretch starts there.
        assert!(sign_off(&mut marks, &left, T + 1, T + 1));
        marks.survey(ROOM, &roster, &US, None, T + 1);
        let end = T + PRESENCE_SILENT_SECS * 2;
        beats(&mut marks, &heard, T + PRESENCE_BEAT_SECS, end);
        assert_eq!(presence(&marks, &quiet, T, end), MemberPresence::Offline);

        // Another arrives, and silence stops meaning anything.
        roster.push((ANN, end));
        assert!(marks.survey(ROOM, &roster, &US, None, end), "the page is told");
        assert_eq!(presence(&marks, &quiet, T, end), MemberPresence::Away);
    }

    /// With two in a room, other Ember peers tell the other one's crash from
    /// the loss of our own connection.
    #[test]
    fn a_crash_shows_in_a_room_of_two_while_we_are_online() {
        let pair = [(ANN, T), (US, T)];
        // `inbound(now)` is when any peer last reached us, as of `now`.
        let after = |inbound: &dyn Fn(i64) -> Option<i64>, until: i64| {
            let mut marks = PresenceMarks::default();
            let mut now = T;
            marks.survey(ROOM, &pair, &US, inbound(now), now);
            beats(&mut marks, &ANN, T, T);
            while now < until {
                now += PRESENCE_BEAT_SECS;
                marks.survey(ROOM, &pair, &US, inbound(now), now);
            }
            presence(&marks, &ANN, T, now)
        };
        let gone_by = T + PRESENCE_SILENT_SECS + PRESENCE_BEAT_SECS;

        let online = |now: i64| Some(now - 5);
        assert_eq!(after(&online, gone_by), MemberPresence::Offline);
        assert_eq!(after(&online, T + PRESENCE_SILENT_SECS - 40), MemberPresence::Away);
        // Our own connection went with them, or they were the only peer.
        assert_eq!(after(&|_: i64| Some(T), gone_by), MemberPresence::Away);
        assert_eq!(after(&|_: i64| None::<i64>, gone_by), MemberPresence::Away);
        // It came back after a while, as when a laptop wakes: the whole window
        // again from there.
        let back = T + PRESENCE_SILENT_SECS;
        let lost = |now: i64| Some(if now < back { T } else { now });
        assert_eq!(after(&lost, back + PRESENCE_SILENT_SECS - 40), MemberPresence::Away);
        assert_eq!(after(&lost, back + PRESENCE_SILENT_SECS + 2 * PRESENCE_BEAT_SECS), MemberPresence::Offline);
    }

    /// With more there, all of them falling silent together is as likely to be
    /// us losing the room.
    #[test]
    fn other_peers_do_not_speak_for_a_room_of_three() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        beats(&mut marks, &BEN, T, T);
        let roster = [(ANN, T), (BEN, T), (US, T)];
        let mut now = T;
        while now < T + PRESENCE_SILENT_SECS * 2 {
            now += PRESENCE_BEAT_SECS;
            assert!(!marks.survey(ROOM, &roster, &US, Some(now), now));
        }
        assert_eq!(presence(&marks, &ANN, T, now), MemberPresence::Away);

        // Unless the third is known to have gone.
        sign_off(&mut marks, &BEN, now, now);
        marks.survey(ROOM, &roster, &US, Some(now), now);
        while now < T + PRESENCE_SILENT_SECS * 3 + PRESENCE_BEAT_SECS * 2 {
            now += PRESENCE_BEAT_SECS;
            marks.survey(ROOM, &roster, &US, Some(now), now);
        }
        assert_eq!(presence(&marks, &ANN, T, now), MemberPresence::Offline);
    }

    /// Silence is counted from the member's own stamp, so a clock that is
    /// behind ends the window early. By a beat at most, and one further behind
    /// is not held to it.
    #[test]
    fn a_clock_a_little_behind_does_not_shorten_the_window_by_much() {
        for behind in [0, PRESENCE_LIVE_MAX_AGE_SECS, PRESENCE_LIVE_MAX_AGE_SECS + 1, 140] {
            let mut marks = small_room();
            // The room has been heard for a while, so the silence is all that counts.
            beats(&mut marks, &BEN, T - PRESENCE_BEAT_SECS * 7, T);
            marks.heard(ROOM, &ANN, T - behind, T - behind, T);
            let five_beats = T + PRESENCE_BEAT_SECS * 5;
            beats(&mut marks, &BEN, T + PRESENCE_BEAT_SECS, five_beats);
            assert_eq!(
                presence(&marks, &ANN, T - behind, five_beats),
                MemberPresence::Away,
                "{behind} s behind"
            );
        }
        let mut marks = small_room();
        marks.heard(ROOM, &ANN, T - 140, T - 140, T);
        assert_eq!(marks.room(&ROOM).mark(&ANN).live_seen, 0);
        assert_eq!(marks.room(&ROOM).heard.at, T, "the room was audible all the same");
    }

    /// A device that has just started knows nothing newer of anybody, which is
    /// when an old sign-off could be played to it.
    #[test]
    fn an_old_sign_off_played_again_is_refused() {
        let now = T + PRESENCE_FRESH_SECS;
        let mut marks = PresenceMarks::default();
        assert_eq!(marks.sign_off(ROOM, &ANN, T - 1, 0, now), SignOff::Refused, "past any use");
        assert_eq!(marks.sign_off(ROOM, &ANN, T, T + 1, now), SignOff::Refused, "the row is newer");
        assert_eq!(marks.room(&ROOM).mark(&ANN).signed_off_at, 0);
        assert_eq!(marks.sign_off(ROOM, &ANN, T, T, now), SignOff::Applied, "the row is of that moment");
        assert_eq!(marks.sign_off(ROOM, &ANN, T, T, now), SignOff::Known);

        // Their record from the DHT is enough to know it for old.
        marks.record_seen(&ROOM, &BEN, T + 60, now);
        assert_eq!(marks.sign_off(ROOM, &BEN, T + 30, 0, now), SignOff::Refused);
    }

    /// One flood is unacknowledged, and may fall inside the limit of whoever
    /// receives it.
    #[test]
    fn an_arrival_floods_until_two_beats_apart_have_reached_somebody() {
        let mut marks = PresenceMarks::default();
        assert!(marks.arriving(&ROOM));
        marks.note_arrival(ROOM, T);
        assert!(marks.arriving(&ROOM));
        marks.note_arrival(ROOM, T + PRESENCE_BEACON_FLOOD_MIN_SECS - 1);
        assert!(marks.arriving(&ROOM), "the room holds one so close back, so it does not count");
        marks.note_arrival(ROOM, T + PRESENCE_BEAT_SECS);
        assert!(!marks.arriving(&ROOM));
    }

    /// Two devices under one identity: closing one must not leave the other
    /// shown as offline.
    #[test]
    fn a_sign_off_under_our_own_key_is_answered_once() {
        let mut marks = PresenceMarks::default();
        marks.note_arrival(ROOM, T);
        marks.note_arrival(ROOM, T + PRESENCE_BEAT_SECS);
        let now = T + 500;

        assert_eq!(marks.own_sign_off(ROOM, now - 21, now - 20, now), None, "older than our last beat");
        assert!(!marks.arriving(&ROOM));

        let due = marks.own_sign_off(ROOM, now, now - 20, now).expect("we are still here");
        assert!(due > now, "in its own second the sign-off would stand");
        assert!(due <= now + 2);
        assert!(marks.arriving(&ROOM));
        assert_eq!(marks.own_sign_off(ROOM, now, now - 20, now + 1), None, "every other copy");

        // Closed again at once: not sooner than the room passes another on.
        marks.note_arrival(ROOM, due);
        let again = marks.own_sign_off(ROOM, due + 3, due, due + 3);
        assert_eq!(again, Some(due + PRESENCE_BEACON_FLOOD_MIN_SECS));
    }

    /// For the moderator's ban: however quiet the owner, only a sign-off or the
    /// whole window says they are not there.
    #[test]
    fn silence_alone_never_says_somebody_may_not_be_there() {
        let mut marks = small_room();
        beats(&mut marks, &ANN, T, T);
        let end = T + PRESENCE_SILENT_SECS * 2;
        beats(&mut marks, &BEN, T, end);
        assert_eq!(presence(&marks, &ANN, T, end), MemberPresence::Offline);
        let mark = |marks: &PresenceMarks| marks.room(&ROOM).mark(&ANN);
        assert!(may_be_there(T, mark(&marks), end));
        assert!(may_be_there(T, mark(&marks), T + PRESENCE_FRESH_SECS));
        assert!(!may_be_there(T, mark(&marks), T + PRESENCE_FRESH_SECS + 1));
        assert!(!may_be_there(0, MemberMark::default(), end));
        sign_off(&mut marks, &ANN, T + 5, T + 5);
        assert!(!may_be_there(T + 5, mark(&marks), T + 6));
    }
}
