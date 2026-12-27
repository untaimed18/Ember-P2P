//! Private messages between room members: what arrives, and the frames this
//! device sends. The codec is `ember::room_dm`; storage is `room_dm_*` in the
//! database; choosing the room, the send command and resends are in
//! `commands::room_dm`.
//!
//! Shares the parent module's namespace through `use super::*`.

use super::*;
use crate::network::ember::room_dm::{DmPayload, PairwiseBase};
use crate::storage::database::DmIncoming;
use crate::types::IgnoredMember;

/// Oldest private-message frame acted on: the relay window, inside which a
/// frame is also charged to its author's rate. Resends go out under fresh
/// envelopes, so nothing honest is older.
pub(crate) const DM_MAX_AGE_SECS: i64 = ember::channel::CHANNEL_GOSSIP_RELAY_FRESH_SECS;

/// Emitted for a message that arrived and was kept: `{ member_pubkey, name,
/// message_id, text, timestamp, request, new_thread }`.
pub(crate) const DM_MESSAGE_EVENT: &str = "ember:dm-message";
/// Emitted when one of ours changes state: `{ member_pubkey, message_id,
/// status }`.
pub(crate) const DM_STATUS_EVENT: &str = "ember:dm-status";
/// Emitted when a conversation changed in a way a list shows: `{
/// member_pubkey }`.
pub(crate) const DM_THREAD_EVENT: &str = "ember:dm-thread";

/// Who may write, and who is ignored, as settings last said. Read on the
/// network loop for every message that arrives, so a change applies at once.
struct DmPolicy {
    policy: String,
    ignored: Vec<IgnoredMember>,
}

fn dm_policy() -> &'static parking_lot::RwLock<DmPolicy> {
    static POLICY: std::sync::OnceLock<parking_lot::RwLock<DmPolicy>> = std::sync::OnceLock::new();
    POLICY.get_or_init(|| {
        parking_lot::RwLock::new(DmPolicy {
            policy: crate::types::ROOM_DM_POLICY_ASK.to_string(),
            ignored: Vec::new(),
        })
    })
}

/// Take up what settings say: at startup and whenever they change.
pub(crate) fn set_dm_policy(policy: &str, ignored: Option<&[IgnoredMember]>) {
    let mut current = dm_policy().write();
    current.policy = policy.to_string();
    current.ignored = ignored.map(<[IgnoredMember]>::to_vec).unwrap_or_default();
}

/// Whether this device collects room mail: the chat mailbox setting, as
/// settings last said.
static COLLECTS_ROOM_MAIL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub(crate) fn set_collects_room_mail(collects: bool) {
    COLLECTS_ROOM_MAIL.store(collects, std::sync::atomic::Ordering::Relaxed);
}

/// How long before a sender is told again that we collect room mail. Nothing
/// answers it, so one lost on the way was not made up for until the next start.
const COLLECTS_AGAIN: std::time::Duration = std::time::Duration::from_secs(60 * 60);

type CollectsTold = HashMap<[u8; 32], std::time::Instant>;

/// Whether `peer` is to hear now that we collect room mail, marking it told.
/// Said with a receipt, at most once an hour: a sender keeps what it heard for
/// a while, and it costs a frame of ours in the room.
fn owe_collects(peer: &[u8; 32]) -> bool {
    static TOLD: std::sync::OnceLock<std::sync::Mutex<CollectsTold>> = std::sync::OnceLock::new();
    if !COLLECTS_ROOM_MAIL.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let mut told = TOLD.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    collects_due(&mut told, peer, std::time::Instant::now())
}

fn collects_due(told: &mut CollectsTold, peer: &[u8; 32], now: std::time::Instant) -> bool {
    const MAX_TOLD: usize = 4096;
    if told.get(peer).is_some_and(|at| now.saturating_duration_since(*at) < COLLECTS_AGAIN) {
        return false;
    }
    if told.len() >= MAX_TOLD {
        told.clear();
    }
    told.insert(*peer, now);
    true
}

/// Whether `payload` from a member we ignore is dropped unread. All but a
/// receipt: it is about a message of ours, keeps nothing of theirs and tells
/// them nothing, and without it what they have read shows as not delivered.
/// Receipts from the mailbox are taken from them too.
fn dropped_when_ignored(payload: &DmPayload) -> bool {
    !matches!(payload, DmPayload::Receipt { .. })
}

pub(crate) fn dm_ignored(member_hex: &str, channel_hex: &str) -> bool {
    ignored_in(&dm_policy().read().ignored, member_hex, channel_hex)
}

/// Who may write, as settings last said.
pub(super) fn dm_policy_now() -> String {
    dm_policy().read().policy.clone()
}

fn ignored_in(list: &[IgnoredMember], member_hex: &str, channel_hex: &str) -> bool {
    list.iter()
        .any(|entry| entry.pubkey.eq_ignore_ascii_case(member_hex) && entry.covers(channel_hex))
}

/// Replies (receipts, declines) one member can draw from us in
/// [`DM_REPLY_WINDOW`]. Each is a frame of ours in the room, charged to our
/// own rate at every member it passes, so a member writing as fast as relays
/// allow must not be able to spend that rate for us and crowd out our chat.
const DM_REPLIES_PER_WINDOW: usize = 30;
const DM_REPLY_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);
/// Declines one member draws from us in [`DM_REPLY_WINDOW`]: one says it.
const DM_DECLINES_PER_WINDOW: usize = 1;

/// Whether a reply of `kind` to `peer` is within its allowance now, taking
/// it if so.
fn dm_reply_allowed(peer: &[u8; 32], decline: bool) -> bool {
    type Sent = HashMap<([u8; 32], bool), std::collections::VecDeque<std::time::Instant>>;
    static SENT: std::sync::OnceLock<std::sync::Mutex<Sent>> = std::sync::OnceLock::new();
    const MAX_PEERS: usize = 4096;
    let mut sent = SENT.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    if sent.len() >= MAX_PEERS {
        sent.retain(|_, times| times.back().is_some_and(|at| now.saturating_duration_since(*at) < DM_REPLY_WINDOW));
    }
    let limit = if decline { DM_DECLINES_PER_WINDOW } else { DM_REPLIES_PER_WINDOW };
    let times = sent.entry((*peer, decline)).or_default();
    ember::channel::rate_window_allow(times, now, DM_REPLY_WINDOW, limit)
}

/// Pairwise secrets with the members whose private-message frames we check
/// or send, per room: each costs an X25519 exchange to derive, and every
/// frame of kind 66 in a room has to be checked against its sender's. The
/// least recently used half goes when it fills, so a crowd of senders costs
/// a derivation each rather than flushing the members already known.
fn pairwise_base(seed: &[u8; 32], channel_id: &[u8; 16], peer: &[u8; 32]) -> Option<Arc<PairwiseBase>> {
    type Bases = HashMap<([u8; 16], [u8; 32]), (Arc<PairwiseBase>, std::time::Instant)>;
    static BASES: std::sync::OnceLock<std::sync::Mutex<Bases>> = std::sync::OnceLock::new();
    const MAX_BASES: usize = 1024;
    let mut bases = BASES.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    if let Some((base, used)) = bases.get_mut(&(*channel_id, *peer)) {
        *used = now;
        return Some(base.clone());
    }
    let base = Arc::new(PairwiseBase::derive(seed, peer, channel_id)?);
    if bases.len() >= MAX_BASES {
        let mut ages: Vec<std::time::Instant> = bases.values().map(|(_, used)| *used).collect();
        ages.sort_unstable();
        let cutoff = ages[ages.len() / 2];
        bases.retain(|_, (_, used)| *used > cutoff);
    }
    bases.insert((*channel_id, *peer), (base.clone(), now));
    Some(base)
}

/// Replies waiting to go out: `(due, room, peer, payload)`.
type PendingReplies = Vec<(std::time::Instant, [u8; 16], [u8; 32], DmPayload)>;

fn pending_replies() -> &'static std::sync::Mutex<PendingReplies> {
    static PENDING: std::sync::OnceLock<std::sync::Mutex<PendingReplies>> = std::sync::OnceLock::new();
    PENDING.get_or_init(Default::default)
}

/// The most replies held back at once.
const MAX_PENDING_REPLIES: usize = 512;
/// A reply waits this long, give or take, before it goes out.
const DM_REPLY_DELAY_SECS: std::ops::RangeInclusive<u64> = 10..=90;
/// And this long for one still owed from the last run: the rooms are given
/// time to connect, and all of them going as Ember opens would say as much.
const DM_OWED_DELAY_SECS: std::ops::RangeInclusive<u64> = 30..=180;
/// Receipts owed from the last run taken up at a start.
const DM_OWED_AT_START: usize = 200;
/// Replies sent per tick of the loop's one-second timer, from every member
/// together.
const DM_REPLIES_PER_TICK: usize = 2;

/// Hold a reply back a random while before it goes out. Every member sees
/// who sent each frame of kind 66, so a receipt that followed a message at
/// once would say whom the message was for.
fn queue_reply(channel_id: [u8; 16], peer: [u8; 32], payload: DmPayload) {
    queue_reply_within(DM_REPLY_DELAY_SECS, channel_id, peer, payload);
}

fn queue_reply_within(
    delay_secs: std::ops::RangeInclusive<u64>,
    channel_id: [u8; 16],
    peer: [u8; 32],
    payload: DmPayload,
) {
    let delay = rand::Rng::gen_range(&mut rand::thread_rng(), delay_secs);
    let due = std::time::Instant::now() + std::time::Duration::from_secs(delay);
    let mut pending = pending_replies().lock().unwrap_or_else(|e| e.into_inner());
    hold_reply(&mut pending, (due, channel_id, peer, payload));
}

/// Add a reply to those held back, unless there is no room or the same one
/// already waits: a resend drew it again.
fn hold_reply(pending: &mut PendingReplies, reply: (std::time::Instant, [u8; 16], [u8; 32], DmPayload)) {
    let (_, room, peer, payload) = &reply;
    let waits = pending.iter().any(|(_, r, p, held)| r == room && p == peer && held == payload);
    if !waits && pending.len() < MAX_PENDING_REPLIES {
        pending.push(reply);
    }
}

/// Whether the receipts owed from before were taken up since Ember started,
/// or was turned back on.
static OWED_TAKEN_UP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Queue the receipts the last run owed and did not send.
async fn take_up_owed_receipts(db: &Arc<Database>) {
    if OWED_TAKEN_UP.swap(true, std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    let task_db = db.clone();
    let now = chrono::Utc::now().timestamp();
    let owed = tokio::task::spawn_blocking(move || task_db.dm_receipts_owed(now, DM_OWED_AT_START))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    for (channel, member, message_id) in owed {
        let (mut room, mut peer, mut id) = ([0u8; 16], [0u8; 32], [0u8; 16]);
        if hex::decode_to_slice(&channel, &mut room).is_err()
            || hex::decode_to_slice(&member, &mut peer).is_err()
            || hex::decode_to_slice(&message_id, &mut id).is_err()
            || !dm_reply_allowed(&peer, false)
        {
            continue;
        }
        queue_reply_within(DM_OWED_DELAY_SECS, room, peer, DmPayload::Receipt { id });
        if owe_collects(&peer) {
            queue_reply_within(DM_OWED_DELAY_SECS, room, peer, DmPayload::Collects);
        }
    }
}

/// The receipt `frame` is, as it is kept while owed.
fn receipt_of(frame: &PacedFrame) -> Option<(String, String)> {
    match &frame.payload {
        DmPayload::Receipt { id } => Some((hex::encode(frame.peer), hex::encode(id))),
        _ => None,
    }
}

/// Frames of kind 66 this device sends into one room in any
/// [`DM_PACE_WINDOW`], of every type together: new messages, resends and
/// replies. Relays admit
/// `CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC` frames a second from one author in a
/// room, chat lines included, so this leaves the rest to chat; a frame over
/// it waits its turn rather than going out to be dropped.
const DM_FRAMES_PER_ROOM_PER_SEC: usize = 2;
const _: () = assert!(DM_FRAMES_PER_ROOM_PER_SEC < ember::channel::CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC);
/// Frames waiting on their room's pace at once. Past this a receipt, decline
/// or message is dropped: a message goes again with its next resend, and a
/// resend of theirs can draw its receipt or decline again. The user's
/// answers are never dropped to make room: one takes the place of the oldest
/// frame that is not an answer.
const MAX_PACED_FRAMES: usize = 256;
/// What a room's slots are counted over. Relays count an author's frames over
/// a second, one exactly a second old still inside, and see them arrive with
/// some jitter: no window they can draw may hold more than
/// [`DM_FRAMES_PER_ROOM_PER_SEC`] of ours, so this is a second and a margin.
/// The drain takes one frame a room each tick, so a backlogged room still
/// sends one a second: the previous tick's stamp is inside the window, the
/// one before it never is.
const DM_PACE_WINDOW: std::time::Duration = std::time::Duration::from_millis(1_200);
const _: () = assert!(DM_PACE_WINDOW.as_millis() >= 1_200 && DM_PACE_WINDOW.as_millis() < 1_800);
/// The longest a frame waits on its room's pace. Older, it is dropped at the
/// drain rather than sent late: a message goes again with its next resend.
const DM_PACED_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Why a frame of kind 66 goes out, which decides what is checked again
/// before one that waited goes, and what gives way when the queue is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DmFrameKind {
    /// One of our messages, new or resent.
    Message,
    /// A receipt or decline drawn by something that arrived.
    Reply,
    /// The user's Accept or Decline of a request.
    Answer,
}

#[derive(Debug, Clone)]
struct PacedFrame {
    room: [u8; 16],
    peer: [u8; 32],
    payload: DmPayload,
    kind: DmFrameKind,
    queued_at: std::time::Instant,
}

/// What has gone into each room lately, and the frames waiting for room
/// there. A room's answers go before its other frames; otherwise oldest
/// first.
#[derive(Default)]
struct DmPace {
    sent: HashMap<[u8; 16], std::collections::VecDeque<std::time::Instant>>,
    waiting: std::collections::VecDeque<PacedFrame>,
}

impl DmPace {
    fn take_slot(&mut self, room: [u8; 16], now: std::time::Instant) -> bool {
        let times = self.sent.entry(room).or_default();
        ember::channel::rate_window_allow(times, now, DM_PACE_WINDOW, DM_FRAMES_PER_ROOM_PER_SEC)
    }

    /// Whether a frame for `room` may go out now. If not, it waits behind
    /// those already waiting there that go before it, so a room's frames
    /// keep their order.
    fn offer(
        &mut self,
        room: [u8; 16],
        peer: [u8; 32],
        payload: &DmPayload,
        kind: DmFrameKind,
        now: std::time::Instant,
    ) -> bool {
        let ahead = |w: &PacedFrame| w.room == room && (kind != DmFrameKind::Answer || w.kind == DmFrameKind::Answer);
        if !self.waiting.iter().any(ahead) && self.take_slot(room, now) {
            return true;
        }
        if self.waiting.len() >= MAX_PACED_FRAMES {
            if kind != DmFrameKind::Answer {
                return false;
            }
            if let Some(at) = self.waiting.iter().position(|w| w.kind != DmFrameKind::Answer) {
                self.waiting.remove(at);
            }
        }
        self.waiting.push_back(PacedFrame { room, peer, payload: payload.clone(), kind, queued_at: now });
        false
    }

    /// The waiting frames whose room has a slot now, one a room, taking
    /// their slots. Those that waited past [`DM_PACED_MAX_WAIT`] are dropped.
    fn due(&mut self, now: std::time::Instant) -> Vec<PacedFrame> {
        let (answers, rest): (std::collections::VecDeque<_>, std::collections::VecDeque<_>) = std::mem::take(&mut self.waiting)
            .into_iter()
            .filter(|frame| now.saturating_duration_since(frame.queued_at) <= DM_PACED_MAX_WAIT)
            .partition(|frame| frame.kind == DmFrameKind::Answer);
        let mut out: Vec<PacedFrame> = Vec::new();
        for frame in answers.into_iter().chain(rest) {
            if !out.iter().any(|taken| taken.room == frame.room) && self.take_slot(frame.room, now) {
                out.push(frame);
            } else {
                self.waiting.push_back(frame);
            }
        }
        // Rooms quiet for a window keep nothing.
        self.sent
            .retain(|_, times| times.back().is_some_and(|at| now.saturating_duration_since(*at) <= DM_PACE_WINDOW));
        out
    }

    /// Move the room's newest slot up to `at`, when the frame [`Self::due`]
    /// took it for went out after the tick: the window counts from when a
    /// frame left.
    fn went_at(&mut self, room: [u8; 16], at: std::time::Instant) {
        if let Some(last) = self.sent.get_mut(&room).and_then(|times| times.back_mut()) {
            *last = (*last).max(at);
        }
    }
}

fn dm_pace() -> &'static std::sync::Mutex<DmPace> {
    static PACE: std::sync::OnceLock<std::sync::Mutex<DmPace>> = std::sync::OnceLock::new();
    PACE.get_or_init(Default::default)
}

/// A frame something that arrived drew, or the user's answer to a request:
/// anything but our own messages and the timers that follow them.
fn is_reply(payload: &DmPayload) -> bool {
    !matches!(payload, DmPayload::Message { .. } | DmPayload::Expire { .. })
}

/// Drop every reply and answer still waiting to go to `peer`, delayed or
/// paced: their request was removed without a word, and a receipt or
/// decline arriving after would tell them it was seen.
pub(crate) fn drop_replies_to(peer: &[u8; 32]) {
    pending_replies()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(_, _, to, payload)| to != peer || !is_reply(payload));
    dm_pace()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .waiting
        .retain(|frame| frame.peer != *peer || frame.kind == DmFrameKind::Message);
}

/// Drop everything waiting to go out, delayed or paced: Ember is off or chat
/// is locked, and what waited would go out late, on terms that may no longer
/// hold, once it is back. Messages go again with their next resend.
pub(super) fn forget_queued_frames() {
    // Receipts are still owed, and are taken up again once it is back.
    OWED_TAKEN_UP.store(false, std::sync::atomic::Ordering::Relaxed);
    pending_replies().lock().unwrap_or_else(|e| e.into_inner()).clear();
    dm_pace().lock().unwrap_or_else(|e| e.into_inner()).waiting.clear();
}

/// Whether a reply queued a while ago still says what is true when its time
/// comes. Nothing to a member ignored or banned since (`reachable` false).
/// A decline only while it would still be the answer: the policy is off, or
/// the user's refusal of them holds; accepting them, writing to them or a
/// change of policy since makes it false.
fn reply_still_true(payload: &DmPayload, reachable: bool, policy_off: bool, refused: impl FnOnce() -> bool) -> bool {
    if !reachable {
        return false;
    }
    *payload != DmPayload::Decline || policy_off || refused()
}

fn dm_policy_off() -> bool {
    dm_policy().read().policy == crate::types::ROOM_DM_POLICY_OFF
}

/// What the frames going out on one tick are checked against.
#[derive(Default)]
struct DmChecks {
    /// The roster of each of their rooms.
    rosters: HashMap<[u8; 16], Arc<ChannelRosterSnapshot>>,
    /// Our messages still being sent: `(member, message id)`.
    sending: std::collections::HashSet<([u8; 32], [u8; 16])>,
    /// Members our refusal still answers.
    refused: std::collections::HashSet<[u8; 32]>,
}

impl DmChecks {
    /// Whether `peer` may still be answered in a room: not ignored there, and
    /// on its roster unbanned.
    fn reachable(&self, room: [u8; 16], peer: &[u8; 32]) -> bool {
        !dm_ignored(&hex::encode(peer), &hex::encode(room))
            && self.rosters.get(&room).is_some_and(|roster| roster.status(peer) == Some(false))
    }

    /// Whether a frame that waited still holds: a reply as
    /// [`reply_still_true`] says, an answer while its member is reachable,
    /// and a message while private messages are on and it is still being
    /// sent, not stopped by their decline or given up on meanwhile.
    fn goes(&self, frame: &PacedFrame, policy_off: bool) -> bool {
        match (frame.kind, &frame.payload) {
            (DmFrameKind::Message, DmPayload::Message { id, .. }) => {
                !policy_off && self.sending.contains(&(frame.peer, *id))
            }
            // A timer is owed while its member can still be reached, delivered
            // or not: one that waited past the receipt still tells them.
            (DmFrameKind::Message, DmPayload::Expire { .. }) => {
                !policy_off && self.reachable(frame.room, &frame.peer)
            }
            (DmFrameKind::Message, _) => false,
            (DmFrameKind::Answer, _) => self.reachable(frame.room, &frame.peer),
            (DmFrameKind::Reply, payload) => {
                let reachable = self.reachable(frame.room, &frame.peer);
                reply_still_true(payload, reachable, policy_off, || self.refused.contains(&frame.peer))
            }
        }
    }
}

/// Read what `frames` are checked against in one blocking task: whether
/// each message is still being sent, whether each decline still answers,
/// and the roster of every room whose held snapshot is no longer exact. The
/// loop reads none of it. Rosters read are kept for the room's next callers.
/// If the task fails, nothing checked by it goes.
async fn read_dm_checks(state: &mut NetworkState, db: &Arc<Database>, frames: &[PacedFrame], policy_off: bool) -> DmChecks {
    let mut checks = DmChecks::default();
    let mut stale = Vec::new();
    let mut messages = Vec::new();
    let mut declines = std::collections::HashSet::new();
    for frame in frames {
        if !checks.rosters.contains_key(&frame.room) && !stale.contains(&frame.room) {
            match channel_roster_held(state, db, frame.room) {
                Some(roster) => {
                    checks.rosters.insert(frame.room, roster);
                }
                None => stale.push(frame.room),
            }
        }
        match (frame.kind, &frame.payload) {
            (DmFrameKind::Message, DmPayload::Message { id, .. }) if !policy_off => messages.push((frame.peer, *id)),
            (DmFrameKind::Reply, DmPayload::Decline) if !policy_off => {
                declines.insert(frame.peer);
            }
            _ => {}
        }
    }
    if stale.is_empty() && messages.is_empty() && declines.is_empty() {
        return checks;
    }
    let task_db = db.clone();
    let now = chrono::Utc::now().timestamp();
    let read = tokio::task::spawn_blocking(move || {
        let rosters: Vec<([u8; 16], Arc<ChannelRosterSnapshot>)> =
            stale.into_iter().map(|room| (room, Arc::new(read_channel_roster(&task_db, room)))).collect();
        let sending = messages
            .into_iter()
            .filter(|(member, id)| task_db.dm_still_sending(&hex::encode(member), &hex::encode(id)).unwrap_or(false))
            .collect();
        let refused = declines
            .into_iter()
            .filter(|member| task_db.dm_declines(&hex::encode(member), now).unwrap_or(false))
            .collect();
        (rosters, sending, refused)
    })
    .await;
    if let Ok((rosters, sending, refused)) = read {
        for (room, roster) in rosters {
            hold_channel_roster(state, room, &roster);
            checks.rosters.insert(room, roster);
        }
        checks.sending = sending;
        checks.refused = refused;
    }
    checks
}

/// Send the frames waiting on their room's pace, then the replies whose time
/// has come, a few at a time, each only while it still holds
/// ([`DmChecks::goes`]). From the network loop's one-second timer.
pub(super) async fn send_due_replies(socket: &UdpSocket, state: &mut NetworkState, db: &Arc<Database>) {
    take_up_owed_receipts(db).await;
    let now = std::time::Instant::now();
    let paced = dm_pace().lock().unwrap_or_else(|e| e.into_inner()).due(now);
    let replies: Vec<PacedFrame> = {
        let mut pending = pending_replies().lock().unwrap_or_else(|e| e.into_inner());
        let mut taken = Vec::new();
        pending.retain(|(at, room, peer, payload)| {
            if *at <= now && taken.len() < DM_REPLIES_PER_TICK {
                taken.push(PacedFrame {
                    room: *room,
                    peer: *peer,
                    payload: payload.clone(),
                    kind: DmFrameKind::Reply,
                    queued_at: now,
                });
                false
            } else {
                true
            }
        });
        taken
    };
    if paced.is_empty() && replies.is_empty() {
        return;
    }
    let policy_off = dm_policy_off();
    let checks = read_dm_checks(state, db, &[paced.as_slice(), replies.as_slice()].concat(), policy_off).await;
    // Receipts that went, or that nobody is to get any more. One left waiting
    // on its room's pace stays owed until it goes.
    let mut settled = Vec::new();
    for frame in paced {
        if !checks.goes(&frame, policy_off) {
            settled.extend(receipt_of(&frame));
        } else if seal_and_send(socket, state, db, frame.room, frame.peer, &frame.payload).await {
            dm_pace().lock().unwrap_or_else(|e| e.into_inner()).went_at(frame.room, std::time::Instant::now());
            settled.extend(receipt_of(&frame));
        }
    }
    for frame in replies {
        if !checks.goes(&frame, policy_off)
            || send_paced(socket, state, db, frame.room, frame.peer, &frame.payload, DmFrameKind::Reply).await
        {
            settled.extend(receipt_of(&frame));
        }
    }
    if !settled.is_empty() {
        let task_db = db.clone();
        let _ = tokio::task::spawn_blocking(move || task_db.dm_receipts_settled(&settled)).await;
    }
}

/// Whether a frame's envelope time is recent enough to act on.
fn dm_fresh(timestamp: i64, now: i64) -> bool {
    timestamp >= now.saturating_sub(DM_MAX_AGE_SECS)
        && timestamp <= now.saturating_add(ember::channel::CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS)
}

/// A frame of kind 66 that met every rule a relay holds it to, and was passed
/// on. If it is to us, read it and do what it says.
///
/// Only under the room's current key: a frame opened under a retired one may
/// be from someone evicted, who is owed no answer.
pub(super) async fn on_private_message(
    state: &mut NetworkState,
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    gossip: &ember::channel::ChannelGossip,
    channel_id_hex: &str,
    ext: &ember::channel::ChannelExtFrame,
    opened: ember::channel::OpenedUnder,
) {
    let now = chrono::Utc::now().timestamp();
    // `flags` is 0 on every frame of this kind: one marked displayable would
    // have older builds tell the whole room a private message passed.
    if ext.sender == state.local_ed25519_pubkey
        || ext.flags != 0
        || opened != ember::channel::OpenedUnder::Current
        || !dm_fresh(gossip.timestamp, now)
    {
        return;
    }
    // Nothing is derived for a sender the roster does not hold: a crowd of
    // made-up identities would otherwise cost an exchange each.
    if !channel_member_on_roster(state, db, gossip.channel_id, &ext.sender) {
        return;
    }
    let Some(base) = pairwise_base(&state.local_ed25519_seed, &gossip.channel_id, &ext.sender) else {
        return;
    };
    let Some(payload) = base.open(&gossip.channel_id, &gossip.msg_id, gossip.timestamp, &ext.sender, &ext.body) else {
        return;
    };
    let member = hex::encode(ext.sender);
    // Before anything is kept or answered: an ignored member learns nothing,
    // not even that the message arrived.
    if dropped_when_ignored(&payload) && dm_ignored(&member, channel_id_hex) {
        return;
    }
    match payload {
        DmPayload::Message { id, text } => {
            let message_id = hex::encode(id);
            let policy = dm_policy().read().policy.clone();
            let task_db = db.clone();
            let (channel, from, mid, body, at) =
                (channel_id_hex.to_string(), member.clone(), message_id.clone(), text.clone(), gossip.timestamp);
            let sender = ext.sender;
            let outcome = tokio::task::spawn_blocking(move || {
                // Only a member the room's roster holds: their name comes from
                // there, and a stranger has no standing to ask.
                let name = task_db.dm_member_in_room(&channel, &from).ok().flatten()?;
                let kept = task_db.dm_record_incoming(&from, &name, &channel, &mid, &body, at, &policy, now);
                // Noted with the message, so that closing Ember before the
                // receipt goes does not lose it.
                let receipt = matches!(kept, Ok(DmIncoming::Stored { .. } | DmIncoming::Duplicate))
                    && dm_reply_allowed(&sender, false);
                if receipt {
                    if let Err(e) = task_db.dm_owe_receipt(&channel, &from, &mid, now) {
                        debug!("Room private message: could not note a receipt owed: {e}");
                    }
                }
                Some((name, kept, receipt))
            })
            .await
            .ok()
            .flatten();
            let Some((name, kept, receipt)) = outcome else {
                return;
            };
            match kept {
                Ok(DmIncoming::Stored { request, new_thread }) => {
                    if receipt {
                        queue_reply(gossip.channel_id, ext.sender, DmPayload::Receipt { id });
                        if owe_collects(&ext.sender) {
                            queue_reply(gossip.channel_id, ext.sender, DmPayload::Collects);
                        }
                    }
                    let _ = app_handle.emit(
                        DM_MESSAGE_EVENT,
                        serde_json::json!({
                            "member_pubkey": member,
                            "name": name,
                            "message_id": message_id,
                            "text": text,
                            "timestamp": now,
                            "request": request,
                            "new_thread": new_thread,
                        }),
                    );
                }
                Ok(DmIncoming::Duplicate) => {
                    if receipt {
                        queue_reply(gossip.channel_id, ext.sender, DmPayload::Receipt { id });
                    }
                }
                Ok(DmIncoming::Declined) => {
                    if dm_reply_allowed(&ext.sender, true) {
                        queue_reply(gossip.channel_id, ext.sender, DmPayload::Decline);
                    }
                }
                // Dropped unanswered: an answer would only invite more.
                Ok(DmIncoming::Capped) => {
                    debug!("Room private message: request cap reached in {channel_id_hex}");
                }
                Ok(DmIncoming::Full) => {
                    debug!("Room private message: a sender's allowance is used up in {channel_id_hex}");
                }
                Err(e) => debug!("Room private message: could not keep one: {e}"),
            }
        }
        DmPayload::Receipt { id } => {
            let message_id = hex::encode(id);
            let task_db = db.clone();
            let (from, mid) = (member.clone(), message_id.clone());
            // A timer of ours runs from delivery, as friend chat's does.
            let (moved, timer) = tokio::task::spawn_blocking(move || {
                let moved = task_db.dm_mark_delivered(&from, &mid)?;
                let timer = if moved { task_db.dm_start_sent_timer(&from, &mid, now)? } else { None };
                anyhow::Ok((moved, timer))
            })
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
            // The timer that went with the message once more, now that it is
            // kept there: the first copy was dropped unread if it was lost,
            // paced out, or overtook the message. Held back as a reply is, or
            // it would follow the receipt at once and say whose it was.
            if let Some(ttl_secs) = timer.filter(|ttl| *ttl > 0) {
                let ttl_secs = u32::try_from(ttl_secs).unwrap_or(u32::MAX);
                queue_reply(gossip.channel_id, ext.sender, DmPayload::Expire { id, ttl_secs });
            }
            if moved {
                let _ = app_handle.emit(
                    DM_STATUS_EVENT,
                    serde_json::json!({ "member_pubkey": member, "message_id": message_id, "status": "delivered" }),
                );
            }
        }
        DmPayload::Accept | DmPayload::Decline => {
            // By the envelope's time: a replayed old answer cannot undo a
            // later one.
            note_peer_answer(db, app_handle, &member, payload == DmPayload::Accept, gossip.timestamp).await;
        }
        DmPayload::Collects => {
            let task_db = db.clone();
            let from = member.clone();
            let _ = tokio::task::spawn_blocking(move || task_db.dm_note_collects(&from, now)).await;
        }
        DmPayload::Expire { id, ttl_secs } => {
            // Held to what friend chat takes from a friend's timer, so a
            // sender cannot set one shorter than a glance or longer than a
            // timer means.
            let ttl = i64::from(
                ttl_secs.clamp(crate::types::CHAT_DISAPPEAR_PEER_MIN_SECS, crate::types::CHAT_DISAPPEAR_PEER_MAX_SECS),
            );
            let task_db = db.clone();
            let (from, mid) = (member.clone(), hex::encode(id));
            let set = tokio::task::spawn_blocking(move || task_db.dm_set_received_timer(&from, &mid, ttl, now))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(false);
            if set {
                let _ = app_handle.emit(DM_THREAD_EVENT, serde_json::json!({ "member_pubkey": member }));
            }
        }
    }
}

/// A member's Accept or Decline of what we send them, as of `answered_at`.
/// Recorded only in a conversation open on our side, and only if newer than
/// the answer already held (see `dm_note_peer_answer`); what a decline
/// stopped shows as failed.
pub(super) async fn note_peer_answer(
    db: &Arc<Database>,
    app_handle: &crate::host::AppHandle,
    member: &str,
    accepted: bool,
    answered_at: i64,
) {
    let task_db = db.clone();
    let from = member.to_string();
    let (moved, stopped) = tokio::task::spawn_blocking(move || {
        task_db.dm_note_peer_answer(&from, accepted, answered_at).unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    for message_id in stopped {
        let _ = app_handle.emit(
            DM_STATUS_EVENT,
            serde_json::json!({ "member_pubkey": member, "message_id": message_id, "status": "failed" }),
        );
    }
    if moved {
        let _ = app_handle.emit(DM_THREAD_EVENT, serde_json::json!({ "member_pubkey": member }));
    }
}

/// Delete the private messages whose timers ran out, and tell each of their
/// conversations. From the loop's cleanup tick, beside friend chat's.
pub(super) async fn expire_private_messages(db: &Arc<Database>, app_handle: &crate::host::AppHandle) {
    let task_db = db.clone();
    let now = chrono::Utc::now().timestamp();
    let members = tokio::task::spawn_blocking(move || task_db.dm_expire_due(now))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    for member in members {
        let _ = app_handle.emit(DM_THREAD_EVENT, serde_json::json!({ "member_pubkey": member }));
    }
}

/// Send a frame the user's commands produced to `peer` in a room: a message
/// of ours, or the user's answer to a request. Returns whether it went out
/// now.
pub(super) async fn send_private_frame(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    peer: [u8; 32],
    payload: &DmPayload,
) -> bool {
    let kind = if is_reply(payload) { DmFrameKind::Answer } else { DmFrameKind::Message };
    send_paced(socket, state, db, channel_id, peer, payload, kind).await
}

/// Send `payload` to `peer` in a room: now if the room's pace allows, else
/// once it does. Every frame of kind 66 this device sends comes through here.
/// Returns whether it went out now.
async fn send_paced(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    peer: [u8; 32],
    payload: &DmPayload,
    kind: DmFrameKind,
) -> bool {
    let now = std::time::Instant::now();
    if !dm_pace().lock().unwrap_or_else(|e| e.into_inner()).offer(channel_id, peer, payload, kind, now) {
        return false;
    }
    seal_and_send(socket, state, db, channel_id, peer, payload).await
}

/// Seal `payload` to `peer` and send it into the room under its current key.
/// Nothing when the room is not one this device is in.
async fn seal_and_send(
    socket: &UdpSocket,
    state: &mut NetworkState,
    db: &Arc<Database>,
    channel_id: [u8; 16],
    peer: [u8; 32],
    payload: &DmPayload,
) -> bool {
    let Some(key) = cached_channel_view(state, db, channel_id)
        .filter(|view| view.row.in_room_now())
        .and_then(|view| view.content_keys.first().copied())
    else {
        return false;
    };
    let seed = state.local_ed25519_seed;
    let Some(base) = pairwise_base(&seed, &channel_id, &peer) else {
        return false;
    };
    let our_pk = state.local_ed25519_pubkey;
    let mut msg_id = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut msg_id);
    let ts = chrono::Utc::now().timestamp();
    let Some(body) = base.seal(&channel_id, &msg_id, ts, &our_pk, payload) else {
        return false;
    };
    let kind = ember::channel::EXT_KIND_PRIVATE_MESSAGE;
    let signing = ember::crypto::signing_key_from_bytes(&seed);
    let signature = ember::channel::ext_author_signature(&signing, &channel_id, &msg_id, ts, kind, 0, &body);
    let frame = ember::channel::encode_channel_ext_frame_presigned(kind, 0, &our_pk, &signature, &body);
    let gossip = ember::channel::ChannelGossip::sealed(
        channel_id,
        msg_id,
        &key,
        ts.max(0) as u64,
        &frame,
        ember::channel::CHANNEL_MSG_TTL_DEFAULT,
        ts,
    );
    remember_originated_gossip(state, &gossip);
    fanout_channel_gossip_body(socket, state, db, gossip.encode(), None).await;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sender_is_told_again_now_and_then_that_we_collect_room_mail() {
        let mut told = CollectsTold::default();
        let now = std::time::Instant::now();
        assert!(collects_due(&mut told, &[1; 32], now));
        assert!(!collects_due(&mut told, &[1; 32], now + COLLECTS_AGAIN / 2));
        assert!(collects_due(&mut told, &[2; 32], now + COLLECTS_AGAIN / 2));
        assert!(collects_due(&mut told, &[1; 32], now + COLLECTS_AGAIN));
        assert!(!collects_due(&mut told, &[1; 32], now + COLLECTS_AGAIN));
    }

    #[test]
    fn an_ignored_member_is_dropped_everywhere_or_in_the_rooms_named() {
        let list = [
            IgnoredMember { pubkey: "AA".into(), name: String::new(), rooms: None },
            IgnoredMember { pubkey: "bb".into(), name: String::new(), rooms: Some(vec!["r1".into()]) },
        ];
        assert!(ignored_in(&list, "aa", "anywhere"));
        assert!(ignored_in(&list, "bb", "R1"));
        assert!(!ignored_in(&list, "bb", "r2"));
        assert!(!ignored_in(&list, "cc", "r1"));
        assert!(!ignored_in(&[], "aa", "anywhere"));
    }

    #[test]
    fn a_member_draws_only_so_many_replies_and_one_decline() {
        let peer = [0x77u8; 32];
        assert!(dm_reply_allowed(&peer, true));
        assert!(!dm_reply_allowed(&peer, true), "one decline says it");
        let other = [0x78u8; 32];
        for _ in 0..DM_REPLIES_PER_WINDOW {
            assert!(dm_reply_allowed(&other, false));
        }
        assert!(!dm_reply_allowed(&other, false));
        assert!(dm_reply_allowed(&[0x79u8; 32], false), "per member");
    }

    #[test]
    fn only_a_receipt_is_taken_from_someone_ignored() {
        let id = [1u8; 16];
        assert!(!dropped_when_ignored(&DmPayload::Receipt { id }));
        for payload in [
            DmPayload::Message { id, text: "hi".into() },
            DmPayload::Accept,
            DmPayload::Decline,
            DmPayload::Collects,
            DmPayload::Expire { id, ttl_secs: 300 },
        ] {
            assert!(dropped_when_ignored(&payload), "{payload:?}");
        }
    }

    #[test]
    fn a_reply_already_waiting_is_not_held_twice() {
        let mut pending = PendingReplies::new();
        let now = std::time::Instant::now();
        let (room, other, peer) = ([1u8; 16], [2u8; 16], [9u8; 32]);
        hold_reply(&mut pending, (now, room, peer, receipt(1)));
        hold_reply(&mut pending, (now + std::time::Duration::from_secs(5), room, peer, receipt(1)));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].0, now, "the first keeps its time");
        hold_reply(&mut pending, (now, room, peer, receipt(2)));
        hold_reply(&mut pending, (now, other, peer, receipt(1)));
        assert_eq!(pending.len(), 3);
        for n in 0..MAX_PENDING_REPLIES {
            hold_reply(&mut pending, (now, other, [(n / 256) as u8; 32], receipt(n as u8)));
        }
        assert_eq!(pending.len(), MAX_PENDING_REPLIES);
    }

    fn receipt(n: u8) -> DmPayload {
        DmPayload::Receipt { id: [n; 16] }
    }

    #[test]
    fn a_backlogged_room_gets_a_frame_every_tick_in_order() {
        let mut pace = DmPace::default();
        let (room, other, peer) = ([1u8; 16], [2u8; 16], [9u8; 32]);
        let t0 = std::time::Instant::now();
        let sent_now: Vec<bool> =
            (0..32).map(|n| pace.offer(room, peer, &receipt(n), DmFrameKind::Reply, t0)).collect();
        assert_eq!(sent_now.iter().filter(|now| **now).count(), DM_FRAMES_PER_ROOM_PER_SEC);
        assert!(pace.offer(other, peer, &receipt(99), DmFrameKind::Reply, t0), "per room");
        assert!(pace.due(t0).is_empty(), "nothing more this tick");
        assert!(pace.due(t0 + std::time::Duration::from_secs(1)).is_empty(), "the burst is still in the window");

        let mut order = Vec::new();
        for tick in 2..=31u64 {
            let due = pace.due(t0 + std::time::Duration::from_millis(1_000 * tick));
            assert_eq!(due.len(), 1, "tick {tick}");
            order.extend(due.into_iter().map(|frame| frame.payload));
        }
        assert_eq!(order, (2..32).map(receipt).collect::<Vec<_>>(), "all of them, oldest first");

        let later = t0 + std::time::Duration::from_secs(90);
        assert!(pace.offer(room, peer, &receipt(1), DmFrameKind::Reply, later), "a quiet room sends at once");
        assert!(pace.sent.len() <= 2);
    }

    /// Ticks that come early and late, frames sent the moment they are
    /// offered between them, and a slot whose frame left after its tick: no
    /// window of [`DM_PACE_WINDOW`] holds more than the room's share, and a
    /// tick that drains nothing gave its slot to an answer or came early.
    #[test]
    fn no_window_holds_more_than_a_rooms_share() {
        let mut pace = DmPace::default();
        let (room, peer) = ([6u8; 16], [9u8; 32]);
        let t0 = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;
        let mut sent = Vec::new();
        for n in 0..60u8 {
            if pace.offer(room, peer, &receipt(n), DmFrameKind::Reply, t0) {
                sent.push(t0);
            }
        }
        let gaps = [1_000u64, 920, 1_090, 870, 1_130, 1_000, 950, 1_200, 40, 1_000];
        let mut at = t0;
        let (mut idle_ticks, mut early_ticks, mut answers) = (0, 0, 0);
        for tick in 0..50usize {
            let gap = gaps[tick % gaps.len()];
            at += ms(gap);
            let next = gaps[(tick + 1) % gaps.len()];
            let due = pace.due(at);
            assert!(due.len() <= 1, "one a tick");
            if gap < 500 {
                early_ticks += 1;
            }
            if due.is_empty() {
                idle_ticks += 1;
            } else {
                let left = at + ms(if tick % 4 == 0 { next / 8 } else { 1 });
                pace.went_at(room, left);
                sent.push(left);
            }
            let between = at + ms(next / 2);
            if tick % 3 == 1 && pace.offer(room, peer, &DmPayload::Accept, DmFrameKind::Answer, between) {
                answers += 1;
                sent.push(between);
            }
        }
        sent.sort();
        for (i, three) in sent.windows(DM_FRAMES_PER_ROOM_PER_SEC + 1).enumerate() {
            let span = three[DM_FRAMES_PER_ROOM_PER_SEC].duration_since(three[0]);
            assert!(span > ms(1_200), "frames {i}.. span only {span:?}");
        }
        assert!(answers > 0);
        assert!(
            idle_ticks <= answers + early_ticks,
            "{idle_ticks} ticks drained nothing, for {answers} answers and {early_ticks} early ticks"
        );
    }

    #[test]
    fn a_frame_waits_behind_its_rooms_queue_and_the_queue_is_bounded() {
        let mut pace = DmPace::default();
        let (room, peer) = ([3u8; 16], [9u8; 32]);
        let t0 = std::time::Instant::now();
        for n in 0..=DM_FRAMES_PER_ROOM_PER_SEC as u8 {
            pace.offer(room, peer, &receipt(n), DmFrameKind::Reply, t0);
        }
        let t1 = t0 + std::time::Duration::from_millis(1_500);
        assert!(!pace.offer(room, peer, &DmPayload::Decline, DmFrameKind::Reply, t1), "not ahead of the one waiting");
        let due = pace.due(t1);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].payload, receipt(DM_FRAMES_PER_ROOM_PER_SEC as u8));
        for n in 0..MAX_PACED_FRAMES + 10 {
            pace.offer(room, peer, &receipt(n as u8), DmFrameKind::Reply, t1);
        }
        assert_eq!(pace.waiting.len(), MAX_PACED_FRAMES);
    }

    /// A full queue gives way to the user's answers, and a room's answers go
    /// before the receipts and resends waiting there.
    #[test]
    fn an_answer_is_never_dropped_for_room_and_goes_first() {
        let mut pace = DmPace::default();
        let (room, peer) = ([4u8; 16], [9u8; 32]);
        let t0 = std::time::Instant::now();
        for n in 0..MAX_PACED_FRAMES + DM_FRAMES_PER_ROOM_PER_SEC {
            pace.offer(room, peer, &receipt(n as u8), DmFrameKind::Reply, t0);
        }
        assert_eq!(pace.waiting.len(), MAX_PACED_FRAMES);
        let oldest = pace.waiting.front().map(|frame| frame.payload.clone());
        assert!(!pace.offer(room, peer, &DmPayload::Accept, DmFrameKind::Answer, t0));
        assert_eq!(pace.waiting.len(), MAX_PACED_FRAMES);
        assert!(pace.waiting.iter().any(|frame| frame.kind == DmFrameKind::Answer));
        assert_ne!(pace.waiting.front().map(|frame| frame.payload.clone()), oldest, "the oldest receipt gave way");

        let due = pace.due(t0 + std::time::Duration::from_secs(2));
        assert_eq!(due[0].payload, DmPayload::Accept);
        assert_eq!(due[0].kind, DmFrameKind::Answer);
    }

    #[test]
    fn a_frame_that_waited_too_long_is_dropped_at_the_drain() {
        let mut pace = DmPace::default();
        let (room, peer) = ([5u8; 16], [9u8; 32]);
        let t0 = std::time::Instant::now();
        for n in 0..DM_FRAMES_PER_ROOM_PER_SEC as u8 + 3 {
            pace.offer(room, peer, &receipt(n), DmFrameKind::Reply, t0);
        }
        let late = t0 + DM_PACED_MAX_WAIT + std::time::Duration::from_secs(1);
        assert!(pace.due(late).is_empty());
        assert!(pace.waiting.is_empty());
    }

    /// Frames for several rooms, of every kind, offered at random between
    /// ticks that come early and late, with bursts that fill the queue: no
    /// window holds more than a room's share, a room's answers and its other
    /// frames each leave in the order they came, nothing leaves twice or
    /// after waiting its limit, an answer is never refused, and only answers
    /// take the queue past its bound.
    #[test]
    fn dm_pacing_invariants_hold() {
        use rand::Rng;
        let ms = std::time::Duration::from_millis;
        let mut rng = crate::fuzz::rng(0xD3_FACE);
        for round in 0..crate::fuzz::rounds(20) {
            let mut pace = DmPace::default();
            let t0 = std::time::Instant::now();
            let mut now = t0;
            let mut next_tick = t0 + ms(1_000);
            let mut next_id = 0u32;
            // id → (room, kind, offered at); and each id's departure.
            let mut offered: HashMap<u32, ([u8; 16], DmFrameKind, std::time::Instant)> = HashMap::new();
            let mut sent: Vec<(u32, std::time::Instant)> = Vec::new();
            let id_of = |peer: &[u8; 32]| u32::from_le_bytes(peer[..4].try_into().unwrap());
            for step in 0..600 {
                now += ms(rng.gen_range(50..400));
                let offers = if rng.gen_bool(0.01) { rng.gen_range(100..300) } else { rng.gen_range(0..4) };
                for _ in 0..offers {
                    let room = [rng.gen_range(1..=3u8); 16];
                    let kind = match rng.gen_range(0..10) {
                        0..=4 => DmFrameKind::Reply,
                        5..=7 => DmFrameKind::Message,
                        _ => DmFrameKind::Answer,
                    };
                    let mut peer = [0u8; 32];
                    peer[..4].copy_from_slice(&next_id.to_le_bytes());
                    offered.insert(next_id, (room, kind, now));
                    if pace.offer(room, peer, &receipt(1), kind, now) {
                        sent.push((next_id, now));
                    } else if kind == DmFrameKind::Answer {
                        assert!(pace.waiting.iter().any(|w| id_of(&w.peer) == next_id), "round {round}: an answer was refused");
                    }
                    next_id += 1;
                }
                if now >= next_tick {
                    for frame in pace.due(now) {
                        let left = if rng.gen_bool(0.2) { now + ms(rng.gen_range(1..150)) } else { now };
                        pace.went_at(frame.room, left);
                        sent.push((id_of(&frame.peer), left));
                    }
                    next_tick = now + ms(rng.gen_range(870..1_130));
                }
                let others = pace.waiting.iter().filter(|w| w.kind != DmFrameKind::Answer).count();
                assert!(others <= MAX_PACED_FRAMES, "round {round}, step {step}: {others} waiting");
            }

            let mut seen = HashSet::new();
            for (id, at) in &sent {
                assert!(seen.insert(*id), "round {round}: frame {id} left twice");
                let (_, _, offered_at) = offered[id];
                assert!(at.saturating_duration_since(offered_at) <= DM_PACED_MAX_WAIT + ms(150), "round {round}: frame {id} left late");
            }
            for room in 1..=3u8 {
                let room = [room; 16];
                let mut times: Vec<_> = sent.iter().filter(|(id, _)| offered[id].0 == room).map(|(_, at)| *at).collect();
                times.sort();
                for three in times.windows(DM_FRAMES_PER_ROOM_PER_SEC + 1) {
                    let span = three[DM_FRAMES_PER_ROOM_PER_SEC].duration_since(three[0]);
                    assert!(span > DM_PACE_WINDOW, "round {round}: three frames in {span:?}");
                }
                for answers in [true, false] {
                    let order: Vec<u32> = sent
                        .iter()
                        .map(|(id, _)| *id)
                        .filter(|id| offered[id].0 == room && (offered[id].1 == DmFrameKind::Answer) == answers)
                        .collect();
                    assert!(order.windows(2).all(|w| w[0] < w[1]), "round {round}: a room's frames left out of order");
                }
            }
        }
    }

    #[test]
    fn a_queued_reply_goes_only_while_it_is_still_true() {
        let receipt = DmPayload::Receipt { id: [1; 16] };
        assert!(reply_still_true(&receipt, true, false, || false));
        assert!(!reply_still_true(&receipt, false, false, || true), "ignored or banned since");
        assert!(!reply_still_true(&DmPayload::Decline, false, true, || true), "ignored or banned since");
        assert!(reply_still_true(&DmPayload::Decline, true, true, || false), "the policy is off");
        assert!(reply_still_true(&DmPayload::Decline, true, false, || true), "our refusal holds");
        assert!(
            !reply_still_true(&DmPayload::Decline, true, false, || false),
            "accepted, written to, or the policy back on since"
        );
    }

    #[test]
    fn a_waiting_frame_goes_only_on_what_the_ticks_read_found() {
        let (room, peer, banned) = ([0x6au8; 16], [0x71u8; 32], [0x72u8; 32]);
        let row = |member: &[u8; 32], banned: bool| crate::storage::database::StoredChannelMember {
            member_pubkey: hex::encode(member),
            nickname: String::new(),
            last_seen: 0,
            banned,
            moderator: false,
            language: String::new(),
            language2: String::new(),
        };
        let frame = |peer: [u8; 32], payload: DmPayload, kind: DmFrameKind| PacedFrame {
            room,
            peer,
            payload,
            kind,
            queued_at: std::time::Instant::now(),
        };
        let message = DmPayload::Message { id: [3; 16], text: "hi".into() };
        let mut checks = DmChecks::default();
        assert!(!checks.goes(&frame(peer, receipt(1), DmFrameKind::Reply), false), "no roster read, nobody reachable");

        let roster = ChannelRosterSnapshot::from_rows(vec![row(&peer, false), row(&banned, true)], 0, std::time::Instant::now());
        checks.rosters.insert(room, Arc::new(roster));
        assert!(checks.goes(&frame(peer, receipt(1), DmFrameKind::Reply), false));
        assert!(checks.goes(&frame(peer, DmPayload::Accept, DmFrameKind::Answer), false));
        assert!(!checks.goes(&frame(banned, DmPayload::Accept, DmFrameKind::Answer), false), "banned");
        assert!(!checks.goes(&frame(peer, DmPayload::Decline, DmFrameKind::Reply), false), "not refused");
        assert!(checks.goes(&frame(peer, DmPayload::Decline, DmFrameKind::Reply), true), "the policy is off");
        assert!(!checks.goes(&frame(peer, message.clone(), DmFrameKind::Message), false), "not still sending");

        checks.refused.insert(peer);
        checks.sending.insert((peer, [3; 16]));
        assert!(checks.goes(&frame(peer, DmPayload::Decline, DmFrameKind::Reply), false));
        assert!(checks.goes(&frame(peer, message.clone(), DmFrameKind::Message), false));
        assert!(!checks.goes(&frame(peer, message, DmFrameKind::Message), true), "private messages are off");
    }

    /// Removing a request silently leaves nothing waiting to tell its sender:
    /// no receipt or decline, delayed or paced. Others' replies stay.
    #[test]
    fn dropping_a_request_sends_its_sender_nothing() {
        let (room, gone, other) = ([0x5au8; 16], [0x61u8; 32], [0x62u8; 32]);
        queue_reply(room, gone, DmPayload::Receipt { id: [1; 16] });
        queue_reply(room, gone, DmPayload::Decline);
        queue_reply(room, other, DmPayload::Receipt { id: [2; 16] });
        let paced = |peer: [u8; 32], n: u8| PacedFrame {
            room,
            peer,
            payload: receipt(n),
            kind: DmFrameKind::Reply,
            queued_at: std::time::Instant::now(),
        };
        {
            let mut pace = dm_pace().lock().unwrap();
            pace.waiting.push_back(paced(gone, 3));
            pace.waiting.push_back(paced(other, 4));
        }
        drop_replies_to(&gone);
        let pending = pending_replies().lock().unwrap();
        assert!(pending.iter().all(|(_, _, to, _)| *to != gone), "nothing delayed for them");
        assert!(pending.iter().any(|(_, _, to, _)| *to == other));
        let pace = dm_pace().lock().unwrap();
        assert!(pace.waiting.iter().all(|frame| frame.peer != gone), "nothing paced for them");
        assert!(pace.waiting.iter().any(|frame| frame.peer == other));
    }

    #[test]
    fn only_a_recent_frame_is_acted_on() {
        let now = 1_900_000_000;
        assert!(dm_fresh(now - DM_MAX_AGE_SECS, now));
        assert!(!dm_fresh(now - DM_MAX_AGE_SECS - 1, now));
        assert!(!dm_fresh(now + 3_600, now));
    }

    /// One member of a room and what a device does with each frame: who it is
    /// and what it keeps.
    struct Device {
        seed: [u8; 32],
        pubkey: [u8; 32],
        db: Database,
        path: std::path::PathBuf,
    }

    impl Device {
        fn new(byte: u8, tag: &str) -> Self {
            let seed = [byte; 32];
            let pubkey = ember::crypto::signing_key_from_bytes(&seed).verifying_key().to_bytes();
            let path = std::env::temp_dir().join(format!(
                "ember-dm-e2e-{tag}-{}-{}.db",
                std::process::id(),
                rand::random::<u64>()
            ));
            Device { seed, pubkey, db: Database::open_at(&path).expect("open db"), path }
        }

        /// A frame of kind 66 to `peer`, as `seal_and_send` puts it on the wire.
        fn send(&self, room: &[u8; 16], key: &[u8; 32], peer: &[u8; 32], payload: &DmPayload, ts: i64) -> Vec<u8> {
            let base = PairwiseBase::derive(&self.seed, peer, room).unwrap();
            let msg_id: [u8; 16] = rand::random();
            let body = base.seal(room, &msg_id, ts, &self.pubkey, payload).unwrap();
            let kind = ember::channel::EXT_KIND_PRIVATE_MESSAGE;
            let signing = ember::crypto::signing_key_from_bytes(&self.seed);
            let signature = ember::channel::ext_author_signature(&signing, room, &msg_id, ts, kind, 0, &body);
            let frame = ember::channel::encode_channel_ext_frame_presigned(kind, 0, &self.pubkey, &signature, &body);
            ember::channel::ChannelGossip::sealed(
                *room,
                msg_id,
                key,
                ts as u64,
                &frame,
                ember::channel::CHANNEL_MSG_TTL_DEFAULT,
                ts,
            )
            .encode()
        }

        /// What `on_private_message` reads from a datagram: the envelope under
        /// the room key, the signed frame, the checks it holds the frame to,
        /// and the body opened under the pairwise secret with its sender.
        fn receive(&self, room: &[u8; 16], key: &[u8; 32], wire: &[u8], now: i64) -> Option<([u8; 32], DmPayload)> {
            let gossip = ember::channel::ChannelGossip::decode(wire)?;
            let plain = gossip.decrypt(key)?;
            let ext = ember::channel::decode_channel_ext_frame(&plain, room, &gossip.msg_id, gossip.timestamp)?;
            if ext.kind != ember::channel::EXT_KIND_PRIVATE_MESSAGE
                || ext.flags != 0
                || ext.sender == self.pubkey
                || !dm_fresh(gossip.timestamp, now)
            {
                return None;
            }
            let base = PairwiseBase::derive(&self.seed, &ext.sender, room)?;
            let payload = base.open(room, &gossip.msg_id, gossip.timestamp, &ext.sender, &ext.body)?;
            Some((ext.sender, payload))
        }
    }

    impl Drop for Device {
        fn drop(&mut self) {
            for suffix in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(format!("{}{suffix}", self.path.display()));
            }
        }
    }

    /// A message from one member to another and back, through every step a
    /// datagram takes between them short of the network loop's routing: sealed,
    /// signed and enveloped on one side; opened, checked, kept and answered on
    /// the other; its receipt and timer back the same way. A member of the
    /// room relaying it cannot open it, and a frame moved to another room or
    /// replayed late is nothing. Then the same message through room mail.
    #[test]
    fn a_private_message_goes_end_to_end_between_two_members() {
        use crate::network::ember::crypto::{
            chat_mailbox_day, derive_room_dm_mailbox_box, open_mailbox_payload, seal_mailbox_payload,
            MailboxPayload,
        };
        let (ann, bob, cat) = (Device::new(0x61, "ann"), Device::new(0x62, "bob"), Device::new(0x63, "cat"));
        let room = [0x5A; 16];
        let key = [0x33; 32];
        let (ann_hex, bob_hex, room_hex) = (hex::encode(ann.pubkey), hex::encode(bob.pubkey), hex::encode(room));
        let now = 1_900_000_000;
        let policy = crate::types::ROOM_DM_POLICY_ANYONE;

        // Ann writes, with a five-minute timer.
        let id = [0x01; 16];
        let mid = hex::encode(id);
        ann.db.dm_record_outgoing(&bob_hex, "Bob", &room_hex, &mid, "meet at noon", now, now + 120, now + 1_200).unwrap();
        ann.db.dm_set_sent_timer(&bob_hex, &mid, 300).unwrap();
        let message = ann.send(&room, &key, &bob.pubkey, &DmPayload::Message { id, text: "meet at noon".into() }, now);
        let timer = ann.send(&room, &key, &bob.pubkey, &DmPayload::Expire { id, ttl_secs: 300 }, now);

        // A third member relays both and reads neither; nor in another room,
        // nor once the relay window has passed.
        assert!(cat.receive(&room, &key, &message, now).is_none());
        assert!(bob.receive(&[0x5B; 16], &key, &message, now).is_none());
        assert!(bob.receive(&room, &key, &message, now + DM_MAX_AGE_SECS + 1).is_none());

        // The timer overtakes the message, and is nothing without it.
        let (_, payload) = bob.receive(&room, &key, &timer, now + 1).unwrap();
        assert_eq!(payload, DmPayload::Expire { id, ttl_secs: 300 });
        assert!(!bob.db.dm_set_received_timer(&ann_hex, &mid, 300, now + 1).unwrap());

        // Bob keeps the message, and reads it.
        let (from, payload) = bob.receive(&room, &key, &message, now + 2).unwrap();
        assert_eq!(from, ann.pubkey);
        let DmPayload::Message { id: got, text } = payload else { panic!("a message") };
        assert_eq!((got, text.as_str()), (id, "meet at noon"));
        let kept = bob.db.dm_record_incoming(&ann_hex, "Ann", &room_hex, &mid, &text, now, policy, now + 2).unwrap();
        assert_eq!(kept, DmIncoming::Stored { request: false, new_thread: true });
        bob.db.dm_mark_read(&ann_hex).unwrap();
        bob.db.dm_start_read_timers(&ann_hex, now + 10).unwrap();

        // Its receipt, and that he collects room mail, go back to Ann.
        let receipt = bob.send(&room, &key, &ann.pubkey, &DmPayload::Receipt { id }, now + 40);
        let collects = bob.send(&room, &key, &ann.pubkey, &DmPayload::Collects, now + 40);
        assert!(cat.receive(&room, &key, &receipt, now + 41).is_none());
        let (_, payload) = ann.receive(&room, &key, &receipt, now + 41).unwrap();
        assert_eq!(payload, DmPayload::Receipt { id });
        assert!(ann.db.dm_mark_delivered(&bob_hex, &mid).unwrap());
        assert_eq!(ann.db.dm_start_sent_timer(&bob_hex, &mid, now + 41).unwrap(), Some(300));
        assert_eq!(ann.db.dm_start_sent_timer(&bob_hex, &mid, now + 42).unwrap(), None);
        assert_eq!(ann.receive(&room, &key, &collects, now + 41).map(|(_, p)| p), Some(DmPayload::Collects));
        ann.db.dm_note_collects(&bob_hex, now + 41).unwrap();
        let sent = ann.db.dm_messages(&bob_hex, 10, None, None).unwrap();
        assert_eq!((sent[0].status.as_str(), sent[0].expires_at), ("delivered", now + 341));

        // The timer again after the receipt finds the message kept, and runs
        // from then, the conversation having been read.
        let timer = ann.send(&room, &key, &bob.pubkey, &DmPayload::Expire { id, ttl_secs: 300 }, now + 70);
        let (_, payload) = bob.receive(&room, &key, &timer, now + 71).unwrap();
        assert_eq!(payload, DmPayload::Expire { id, ttl_secs: 300 });
        assert!(bob.db.dm_set_received_timer(&ann_hex, &mid, 300, now + 71).unwrap());
        assert!(!bob.db.dm_set_received_timer(&ann_hex, &mid, 300, now + 72).unwrap());
        assert_eq!(bob.db.dm_messages(&ann_hex, 10, None, None).unwrap()[0].expires_at, now + 371);

        // Later Bob is away: Ann's next message, unanswered, goes to room mail.
        let later = now + 3_600;
        let id2 = [0x02; 16];
        let mid2 = hex::encode(id2);
        ann.db.dm_record_outgoing(&bob_hex, "Bob", &room_hex, &mid2, "are you there?", later, later + 120, later + 1_200).unwrap();
        let due = ann.db.dm_mail_due(later + 130, 120, 86_400).unwrap();
        assert_eq!(due.iter().map(|d| d.message_id.as_str()).collect::<Vec<_>>(), vec![mid2.as_str()]);
        let day = chat_mailbox_day(later + 130);
        let to_bob = derive_room_dm_mailbox_box(&ann.seed, &bob.pubkey, &bob.pubkey, day).unwrap();
        let blob = seal_mailbox_payload(
            &ann.seed,
            &bob.pubkey,
            &to_bob,
            &MailboxPayload::Message { msg_id: id2, ttl_secs: 0, reply_to: None, text: due[0].text.clone() },
        )
        .unwrap();
        ann.db.dm_note_mailed(&bob_hex, &mid2, &hex::encode(to_bob), "00", later + 130, later + 7 * 86_400).unwrap();

        // Bob finds the box from his side, and nobody else could have.
        assert_eq!(derive_room_dm_mailbox_box(&bob.seed, &ann.pubkey, &bob.pubkey, day), Some(to_bob));
        assert_ne!(derive_room_dm_mailbox_box(&cat.seed, &ann.pubkey, &cat.pubkey, day), Some(to_bob));
        let Some(MailboxPayload::Message { msg_id, text, .. }) = open_mailbox_payload(&bob.seed, &ann.pubkey, &to_bob, &blob)
        else {
            panic!("a message from the mailbox")
        };
        assert_eq!(msg_id, id2);
        let at = later + 7_200;
        let kept = bob.db.dm_record_incoming(&ann_hex, "Ann", &room_hex, &mid2, &text, at, policy, at).unwrap();
        assert_eq!(kept, DmIncoming::Stored { request: false, new_thread: false });

        // His receipt comes back through the mailbox, and Ann's copy is stale.
        let to_ann = derive_room_dm_mailbox_box(&bob.seed, &ann.pubkey, &ann.pubkey, day).unwrap();
        let receipt = seal_mailbox_payload(&bob.seed, &ann.pubkey, &to_ann, &MailboxPayload::Receipt { msg_ids: vec![id2] })
            .unwrap();
        assert_eq!(derive_room_dm_mailbox_box(&ann.seed, &bob.pubkey, &ann.pubkey, day), Some(to_ann));
        let Some(MailboxPayload::Receipt { msg_ids }) = open_mailbox_payload(&ann.seed, &bob.pubkey, &to_ann, &receipt) else {
            panic!("a receipt from the mailbox")
        };
        assert_eq!(msg_ids, vec![id2]);
        assert!(ann.db.dm_mark_delivered(&bob_hex, &mid2).unwrap());
        assert_eq!(ann.db.dm_mail_stale().unwrap().len(), 1, "its copy is taken back next round");
        let texts: Vec<String> = bob.db.dm_messages(&ann_hex, 10, None, None).unwrap().into_iter().map(|m| m.text).collect();
        assert_eq!(texts, vec!["meet at noon", "are you there?"]);

        // Bob turns private messages off. What she leaves after draws a
        // decline through the mailbox, and stops there as a live one would.
        let mid3 = hex::encode([0x03; 16]);
        let last = later + 8_000;
        ann.db.dm_record_outgoing(&bob_hex, "Bob", &room_hex, &mid3, "hello?", last, last + 120, last + 1_200).unwrap();
        ann.db.dm_note_mailed(&bob_hex, &mid3, &hex::encode(to_bob), "01", last + 130, last + 7 * 86_400).unwrap();
        let off = crate::types::ROOM_DM_POLICY_OFF;
        let kept = bob.db.dm_record_incoming(&ann_hex, "Ann", &room_hex, &mid3, "hello?", last + 200, off, last + 200).unwrap();
        assert_eq!(kept, DmIncoming::Declined);
        let decline = seal_mailbox_payload(&bob.seed, &ann.pubkey, &to_ann, &MailboxPayload::Decline { at: last + 200 }).unwrap();
        let Some(MailboxPayload::Decline { at }) = open_mailbox_payload(&ann.seed, &bob.pubkey, &to_ann, &decline) else {
            panic!("a decline from the mailbox")
        };
        assert_eq!(ann.db.dm_note_peer_answer(&bob_hex, false, at).unwrap(), (true, vec![mid3.clone()]));
        assert!(ann.db.dm_mail_stale().unwrap().iter().any(|(_, message, ..)| *message == mid3), "its copy is taken back too");
    }
}
