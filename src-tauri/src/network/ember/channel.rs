//! Ember Channels: identities, DHT keys, invite URIs, and gossip bodies.
//!
//! A channel is an Ed25519 keypair minted at creation. Its stable address is
//! `channel_id = BLAKE3(channel_pubkey)[..16]`, the same derivation used for
//! Ember node IDs. Display names are a Rendezvous directory property
//! (unique handles); the DHT identity remains the channel keypair.
//!
//! Index / presence / moderation records are published as
//! [`super::dht::publish::RECORD_TYPE_CHANNEL`] signed records. Member IPs
//! never appear in those records; two members resolve each other only when
//! they become gossip neighbors, via a pairwise rendezvous capability.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key as ChaChaKey, XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use super::crypto;
use super::dht::EmberNodeId;

/// BLAKE3 `derive_key` context for the channel content key. Must stay at or
/// under 64 bytes; changing it would rotate every channel's message key.
const CONTENT_KEY_CONTEXT: &str = "ember-channel-content-v1";
const INDEX_KEY_PREFIX: &[u8] = b"ember:channels:index:v1:";
const PRESENCE_KEY_PREFIX: &[u8] = b"ember:channel:presence:v1";
const MODERATION_KEY_PREFIX: &[u8] = b"ember:channel:mod:v1";
const HANDOFF_KEY_PREFIX: &[u8] = b"ember:channel:handoff:v1";
const EPOCH_KEY_PREFIX: &[u8] = b"ember:channel:epoch:v1";
const EPOCH_KEY_V2_PREFIX: &[u8] = b"ember:channel:epoch:v2";
/// Pairwise purpose, before the channel id, of the owner–member secret a v2
/// key-epoch record is blinded from. Not the envelope's `ch-epoch-v1`.
const EPOCH_BLIND_PURPOSE: &[u8] = b"ch-epoch-blind-v2";
/// BLAKE3 `derive_key` context for the blind one member's v2 key-epoch records
/// in a room derive from. Changing it would hide every v2 epoch record.
const EPOCH_BLIND_CONTEXT: &str = "ember channel epoch blind v2";
/// BLAKE3 `derive_key` context for the blinded member id in a v2 epoch record.
const EPOCH_MEMBER_CONTEXT: &str = "ember channel epoch member v2";
/// BLAKE3 `derive_key` context for a member's per-room presence pseudonym.
const PRESENCE_PSEUDONYM_CONTEXT: &str = "ember channel presence pseudonym v1";
/// BLAKE3 `derive_key` context for the room-blind key a v2 presence record
/// carries in place of the channel pubkey.
const PRESENCE_ROOM_BLIND_CONTEXT: &str = "ember channel presence room v1";
const CLAIM_KEY_PREFIX: &[u8] = b"ember:channel:claim:v1";
const SETTINGS_KEY_PREFIX: &[u8] = b"ember:channel:settings:v1";
/// BLAKE3 `derive_key` context for an owner's commitment to one epoch's
/// content key. Changing it would make every published commitment unmatchable.
const KEY_COMMITMENT_CONTEXT: &str = "ember channel key commitment v1";
const EPOCH_AAD_DOMAIN: &[u8] = b"ember-channel-key-epoch-v1\0";
pub const EPOCH_ENVELOPE_VERSION: u8 = 1;
/// `version(1) + nonce + key(32) + tag`.
pub const EPOCH_ENVELOPE_LEN: usize = 1 + GOSSIP_NONCE_LEN + 32 + GOSSIP_TAG_LEN;
const HANDOFF_OFFER_DOMAIN: &[u8] = b"ember-channel-handoff-offer-v1\0";
const GOSSIP_AAD_DOMAIN: &[u8] = b"ember-channel-gossip-v1\0";
const CHAT_SIG_DOMAIN: &[u8] = b"ember-channel-chat-author-v1\0";

/// How many public-index shards Gather walks. Sized so each shard stays under
/// the 300-records-per-key FIND_VALUE cap for longer.
pub const INDEX_SHARD_COUNT: u8 = 16;
/// Presence DHT keys rotate on this interval so departed members age out.
pub const PRESENCE_EPOCH_SECS: i64 = 15 * 60;
/// Members re-announce presence this often (inside one epoch).
pub const PRESENCE_REPUBLISH_SECS: i64 = 10 * 60;
/// How soon to try presence again after a publish that stored nowhere.
///
/// The republish stamp used to be written when the publish *started*, so a pass
/// that placed the record on no node still bought ten minutes of silence.
/// [`PRESENCE_FRESH_SECS`] is two intervals, so two such passes were enough to
/// age a member out of every roster they were sitting in — they went on
/// chatting while everyone else stopped seeing them and stopped picking them as
/// a gossip neighbor.
pub const PRESENCE_RETRY_SECS: i64 = 60;

/// Whether a wall-clock schedule is due.
///
/// Every periodic channel task compares `i64` wall-clock seconds, and
/// `saturating_sub` on `i64` saturates toward `i64::MIN` rather than zero — so
/// a stamp *ahead* of the clock yielded a negative age, which is below every
/// interval, and the task simply stopped running until real time caught up. An
/// NTP correction on a fast clock, a VM resume, or someone editing the system
/// date could stall presence republish for as long as the skew lasted, which is
/// the same ghost-member failure by a different route.
///
/// A stamp in the future is not information, so it is treated as due: at worst
/// that costs one extra run, and the stamp written afterwards uses the
/// corrected clock.
pub fn schedule_due(stamp: i64, now: i64, interval_secs: i64) -> bool {
    stamp > now || now.saturating_sub(stamp) >= interval_secs
}
/// How often a member walks the presence DHT keys for rooms they have joined.
pub const PRESENCE_FETCH_SECS: i64 = 5 * 60;
/// The same walk for a room we are alone in.
///
/// Five minutes keeps a roster we already have fresh, but it is the wrong
/// number for the case the user is actually watching: a room with nobody else
/// in it yet is either one they have just joined or one somebody is about to
/// arrive in, and until presence names a second member there is no one to
/// gossip to, so chat cannot move either. Costs two walks every twenty seconds
/// per empty room, so it slows down once a room stays empty (see
/// [`presence_fetch_empty_secs`]).
pub const PRESENCE_FETCH_EMPTY_SECS: i64 = 20;

/// The wait after `empty_looks` looks in a row that found nobody else: doubling
/// up to the interval of a settled room. Some thirty empty rooms asked about
/// every twenty seconds took most of the room there is for lookups the user did
/// not start, which downloads and publishing need too. Members still announce
/// themselves as often, so two who both slowed down find each other within the
/// longest wait.
pub fn presence_fetch_empty_secs(empty_looks: u32) -> i64 {
    let doublings = empty_looks.saturating_sub(1).min(4);
    (PRESENCE_FETCH_EMPTY_SECS << doublings).min(PRESENCE_FETCH_SECS)
}
/// A member is treated as present — and eligible as a gossip neighbor —
/// if their last announcement is this recent. Two republish intervals so one
/// missed announce does not drop them, matching the roster presence dot.
pub const PRESENCE_FRESH_SECS: i64 = PRESENCE_REPUBLISH_SECS * 2;

/// The presence walk for the one room the user is currently looking at.
///
/// [`PRESENCE_FETCH_SECS`] is the right number for the rooms nobody is reading:
/// it keeps a roster warm for the cost of one walk per room per five minutes.
/// It is the wrong number for the room on screen, where the five minutes is
/// simply how long a person who just joined stays invisible. The empty-room
/// case already pays this rate for the same reason — nobody is watching a room
/// harder than the one they have open — and only one room is ever focused, so
/// the cost is bounded no matter how many the user has joined.
pub const PRESENCE_FETCH_FOCUSED_SECS: i64 = 20;

/// How often an in-room member announces itself on the live gossip mesh.
///
/// The DHT presence walk is a backstop, not a signal a person would recognise
/// as presence. A member re-announces only every [`PRESENCE_REPUBLISH_SECS`],
/// their roster row carries the *publisher's* timestamp rather than the moment
/// we learned it, and the walk that collects it runs every
/// [`PRESENCE_FETCH_SECS`]. Subtract the two and the slack before somebody
/// crosses [`PRESENCE_FRESH_SECS`] is 600 seconds — two walks. A single
/// unanswered FIND_VALUE over UDP, or a STORE whose holders churned out, spends
/// one of them, so a member sitting in a room went dark on every other device
/// while still reading it. Chat hid this for anyone talking, which is why it
/// was the quiet ones who looked offline.
///
/// The mesh already carries authenticated frames between these same members.
/// Beating on it costs one small frame per neighbor and puts presence back in
/// the range a person would call live.
pub const PRESENCE_BEAT_SECS: i64 = 45;

/// Mesh-confirmed presence window: three missed beats plus a little slack.
///
/// Far tighter than [`PRESENCE_FRESH_SECS`], and deliberately so. That window
/// has to survive a ten-minute republish and a lossy walk, so the strongest
/// claim it can support is "seen this quarter hour" — which is also why a
/// member who left kept a green dot for twenty minutes after going. A beacon is
/// evidence straight from the member, seconds old, so it carries the stronger
/// claim and the DHT window becomes what it always was: recently seen.
pub const PRESENCE_MESH_FRESH_SECS: i64 = PRESENCE_BEAT_SECS * 3 + 15;

/// How long a member who was being heard on the mesh may stay silent, while
/// the rest of the room is still heard, before they are taken for gone.
///
/// [`PRESENCE_FRESH_SECS`] has to be generous because all a DHT record says is
/// that its author was there within the last ten minutes. Somebody we were
/// hearing every [`PRESENCE_BEAT_SECS`] is another matter: six beats missed in
/// a room that is otherwise audible is an app that closed without a word, a
/// crash or a pulled plug. Only in rooms small enough that every member is
/// heard all the time; see `channel_presence::member_presence`.
pub const PRESENCE_SILENT_SECS: i64 = PRESENCE_BEAT_SECS * 6 + 30;

/// Oldest a frame may be, by its author's stamp, to count as hearing them
/// live: one beat waiting in a neighbor's digest, and a little slack.
///
/// The silence that follows is counted from that stamp, so this is also how
/// early [`PRESENCE_SILENT_SECS`] can end for somebody whose clock is behind:
/// never before five beats have gone missing. A clock further behind than this
/// is never held to the short window at all.
pub const PRESENCE_LIVE_MAX_AGE_SECS: i64 = PRESENCE_BEAT_SECS + 15;

/// How soon an arrival that reached nobody is announced again. At startup the
/// first beat runs before any session is up, and waiting out a whole
/// [`PRESENCE_BEAT_SECS`] kept a member who had just restarted offline.
pub const PRESENCE_ARRIVAL_RETRY_SECS: i64 = 10;

/// Beacons carried in one digest frame. See
/// `a_full_presence_digest_fits_one_unfragmented_datagram`.
pub const PRESENCE_BEACON_BATCH_MAX: usize = 10;
/// Beacons carried in one digest frame that also carries key proofs.
///
/// One fewer than [`PRESENCE_BEACON_BATCH_MAX`]: the proof trailer does not fit
/// beside a full batch inside one unfragmented datagram. Decoding still admits
/// the larger count, which is what builds without proofs send.
pub const PRESENCE_BEACON_PROVEN_BATCH_MAX: usize = PRESENCE_BEACON_BATCH_MAX - 1;

/// Smallest gap between two *flooded* announcements from one member.
///
/// A beacon that arrives on the periodic digest costs one hop. One that is
/// flooded on join or leave costs the room roughly `members × degree` sends, so
/// it is the only presence frame worth abusing: a member toggling in and out
/// would otherwise turn a click into a room-wide flood every time. Ingest is
/// not gated on this — refusing to *record* a valid signed beacon would be
/// letting the flood budget decide who looks online — only the decision to
/// pass it on. Well above the honest path: an arrival is flooded twice, a
/// [`PRESENCE_BEAT_SECS`] apart, and a leave once.
///
/// A sign-off is timed on a stamp of its own, so that somebody who restarts
/// Ember inside the gap is not left offline because their closing spent it:
/// a member costs the room at most one flood of each kind per gap.
pub const PRESENCE_BEACON_FLOOD_MIN_SECS: i64 = 30;
/// Hard cap on `channel_members` rows per room. Public rooms used to grow
/// without bound from chat ingest; gossip neighbors are the XOR-closest of
/// that table, so an unbounded roster is an eclipse. Past this we only drop
/// stale rows (`last_seen` older than [`PRESENCE_FRESH_SECS`]), never the
/// local user, and never a still-fresh peer — a flood of newcomers is
/// refused rather than admitted as identity 257.
pub const CHANNEL_MEMBERS_MAX: usize = 256;
/// How often members re-fetch the owner-signed moderation record.
pub const MODERATION_FETCH_SECS: i64 = 5 * 60;
/// Owners re-publish moderation so the 24h record TTL cannot age out.
pub const MODERATION_REPUBLISH_SECS: i64 = 6 * 60 * 60;
/// How often an in-room member re-claims their username so Rendezvous
/// does not free it after a year of silence.
pub const USERNAME_REFRESH_SECS: i64 = 24 * 60 * 60;
/// Cap on rooms whose XOR-neighbors we register at rendezvous per heartbeat.
///
/// A wire budget, not a comfort setting. Each selected room registers
/// [`CHANNEL_NEIGHBOR_COUNT`] capabilities as one HTTP POST apiece, on top of
/// the intro and one per friend, and the server admits 60 requests a minute
/// from an address. Four rooms is already 32 of those in a burst; raising it
/// is how a user with a normal friend list starts being rate-limited off
/// presence entirely.
pub const CHANNEL_RENDEZVOUS_MAX_CHANNELS: usize = 4;
/// How many heartbeats a registration outlives, and so how far the room
/// selection may rotate without letting an entry lapse.
///
/// The server expires presence after 300s and we heartbeat every 120s, so an
/// entry written on this beat is still live on the next one and gone before
/// the one after. Rotating the non-focused slots across two beats therefore
/// keeps twice as many rooms reachable for the same number of POSTs — which
/// is the only way to widen coverage, since the cap above is fixed by a limit
/// on the other end. The walk spans the *rotating* slots times this depth, so
/// a room on screen narrows it rather than stretching each revisit past expiry.
pub const CHANNEL_RENDEZVOUS_ROTATION_DEPTH: usize = 2;
/// Deterministic gossip degree: XOR-closest members to self.
pub const CHANNEL_NEIGHBOR_COUNT: usize = 8;
/// Default hop budget for a gossip flood.
pub const CHANNEL_MSG_TTL_DEFAULT: u8 = 8;
/// In-session cap on flood-dedup keys. Each admitted frame spends two — its id
/// and its body key ([`admit_gossip`]) — so this is twice the frame window.
pub const CHANNEL_GOSSIP_SEEN_CAP: usize = 8192;
/// `CHANNEL_MSG` frames we will relay for the mesh per second.
///
/// Counted in frames, not lines: a member on 1.7.5 to 1.7.8 sends each chat
/// line or revision as two frames, so this and the per-hop allowances derived
/// from it carry half as many of their lines.
pub const CHANNEL_GOSSIP_OUT_PER_SEC: usize = 16;
/// `CHANNEL_MSG` frames this user may originate per second.
///
/// Held apart from the relay allowance above. Sharing one budget meant a room
/// busy enough to fill it dropped the sender's own next line. Origination is
/// retried for a few minutes, but a shared budget would still starve the
/// queue whenever the mesh was busy. Well above any human typing rate, and
/// still a ceiling, so a send loop cannot become an unbounded flood.
pub const CHANNEL_GOSSIP_LOCAL_PER_SEC: usize = 32;
/// Inbound `CHANNEL_MSG` frames admitted from one DHT hop per second, before
/// anything here knows what they are.
///
/// A work bound rather than a policy. All this can do is cap how much
/// decryption one hop makes us attempt; the limits that actually govern a room
/// sit past the decrypt and are keyed on the *signed author* instead —
/// [`author_gossip_allow`] for chat, moderator actions and transfer offers,
/// [`history_sync_allow`] for catch-up. A hop is not an identity, and a real
/// flood arrives spread across every neighbor at once, so a tight per-hop
/// number buys the room nothing and costs it the honest traffic.
///
/// Derived from what one well-behaved peer can legitimately have in flight
/// toward us: everything they will relay for the mesh, plus a full catch-up
/// reply landing in the same second. Sized below that, this limit punished the
/// protocol's own behaviour — half of every history-sync reply was refused,
/// and the neighbor that answered was scored for it.
pub const CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC: usize =
    CHANNEL_GOSSIP_OUT_PER_SEC + CHANNEL_HISTORY_SYNC_MAX;
/// Extra inbound allowance for a hop we have an Ember Transfer running with,
/// on top of [`CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC`].
///
/// Granted only while a transfer with that peer is actually live, so a hop
/// that has not been invited to send us anything bulky keeps the tight budget.
/// It has to cover what the far end is allowed to emit: the receiver leaves a
/// whole [`XFER_WINDOW_BLOCKS`] window outstanding and the sender answers the
/// lot in one pass at [`XFER_BLOCKS_OUT_PER_SEC`], so a smaller number here
/// refuses blocks this node asked for by name.
pub const CHANNEL_XFER_IN_PER_PEER_PER_SEC: usize = XFER_BLOCKS_OUT_PER_SEC;

// The receiver's window, the sender's rate, and this admission bucket are
// three halves of one agreement, and they were not in agreement: the inbound
// cap sat at 8/sec while a single window is 64 blocks answered at 192/sec, so
// the opening burst of every transfer was ~87% refused — and each refusal was
// scored against the sender as a protocol violation, which banned them for a
// day before the file had moved a hundred kilobytes.
const _: () = assert!(
    CHANNEL_XFER_IN_PER_PEER_PER_SEC >= XFER_WINDOW_BLOCKS,
    "a transfer peer must be admitted at least a full outstanding window"
);
const _: () = assert!(
    CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC >= CHANNEL_HISTORY_SYNC_MAX,
    "a catch-up reply must fit the inbound allowance without being shed"
);

/// Cap on distinct hops tracked in the inbound gossip rate map.
pub const CHANNEL_GOSSIP_IN_PEER_CAP: usize = 512;
/// Chat messages accepted from one room member per second, counted against the
/// signed author rather than the hop that handed them over.
///
/// The per-hop limit above bounds what any single neighbor can push at us, but
/// a flood spreads across the mesh and arrives via many hops at once, so it
/// buys the room nothing on its own: one member could saturate every peer and
/// each would dutifully relay. Four a second is far above human typing and far
/// below what makes a room unreadable.
pub const CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC: usize = 4;

// Refusing to send what the far end would have accepted is the one way these
// two can be wrong together: our own ceiling has to sit above what a receiving
// peer allows one author, or a burst is lost here rather than there, where at
// least it is a deliberate flood defence.
const _: () = assert!(
    CHANNEL_GOSSIP_LOCAL_PER_SEC > CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC,
    "originating must not be capped below what a peer accepts from one author"
);

/// Cap on distinct (room, author) pairs tracked for the limit above.
pub const CHANNEL_GOSSIP_AUTHOR_CAP: usize = 1024;
/// Recent local messages offered to a neighbor that asks for catch-up.
/// Frames one catch-up reply may send, across lines and reactions together.
///
/// Under [`CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC`] so a reply is not partly shed by
/// its own recipient, with room left for the ordinary relay traffic sharing that
/// hop's allowance. Lines are served first and reactions take what is left, so a
/// room becomes readable before it becomes fully annotated.
pub const CHANNEL_HISTORY_SYNC_FRAME_MAX: usize = 40;

pub const CHANNEL_HISTORY_SYNC_MAX: usize = 32;

// A reply arrives from one peer, so the whole thing is charged to that hop's
// bucket. Exceeding it sheds the tail — recoverable, since the requester's
// watermark does not advance past what it stored, but it costs a round trip and
// looks to the reader like history arriving in pieces. Compile-time rather than a
// test: raising either number past the other is a mistake that should not build.
const _: () = assert!(
    CHANNEL_HISTORY_SYNC_FRAME_MAX < CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC,
    "a catch-up reply must fit inside what one hop may send us in a second"
);
// And lines alone must not be able to spend the whole budget, or a busy room
// would never carry its reactions across.
const _: () = assert!(
    CHANNEL_HISTORY_SYNC_MAX < CHANNEL_HISTORY_SYNC_FRAME_MAX,
    "the frame budget must leave room for reactions after the lines"
);
/// Catch-up requests answered for one member of one room per minute.
///
/// Far tighter than the chat budget because a sync request is the one frame
/// that costs the receiver more than the sender: a single 105-byte request is
/// answered with up to [`CHANNEL_HISTORY_SYNC_MAX`] separately sealed unicast
/// frames, so at the chat allowance one peer could turn four packets a second
/// into a hundred and twenty-eight. A member asks once per
/// [`CHANNEL_HISTORY_SYNC_SECS`] (five minutes), so two a minute is already
/// far more headroom than the honest path uses.
pub const CHANNEL_HISTORY_SYNC_PER_MIN: usize = 2;
/// How often we ask one neighbor for missed history.
pub const CHANNEL_HISTORY_SYNC_SECS: u64 = 5 * 60;
/// How soon a neighbor that is still feeding us backlog may be asked again.
///
/// A catch-up reply carries at most [`CHANNEL_HISTORY_SYNC_MAX`] lines, so a
/// gap wider than that takes several rounds to walk. Waiting out
/// [`CHANNEL_HISTORY_SYNC_SECS`] between rounds meant a room that had been
/// quiet for a day filled in half an hour at best, which reads as a room where
/// nobody ever spoke. Only applied while the watermark is actually advancing —
/// a neighbor with nothing to add falls back to the idle interval — and kept
/// above the responder's own [`CHANNEL_HISTORY_SYNC_PER_MIN`] window so the
/// faster walk still fits inside the budget it admits.
pub const CHANNEL_HISTORY_WALK_SECS: u64 = 31;
// The walk is the fastest we ever ask one neighbor, and a responder admits
// `CHANNEL_HISTORY_SYNC_PER_MIN` per minute for one room. Asking faster than
// its share of that window would spend the allowance on refusals and stall the
// very backlog the walk exists to drain.
const _: () = assert!(
    CHANNEL_HISTORY_WALK_SECS * (CHANNEL_HISTORY_SYNC_PER_MIN as u64) > 60,
    "the walk interval must stay inside the budget a responder admits"
);

/// Whether a newly stored line arrived the way a catch-up reply sends it.
///
/// Replies go out as TTL-1 unicasts that nobody floods on, while a live line
/// reaches us with most of [`CHANNEL_MSG_TTL_DEFAULT`] left. Only these may
/// put a room on [`CHANNEL_HISTORY_WALK_SECS`]: ordinary chat moves the
/// room's watermark too, and counting it had every busy room asking all its
/// neighbors ten times as often for backlog that did not exist.
pub fn gossip_is_catch_up_shaped(ttl: u8) -> bool {
    ttl <= 1
}

/// Whether a neighbor is mid-walk: catch-up lines have landed in the room
/// since we asked them. `mark` is the room's catch-up count at that ask.
pub fn history_sync_walking(mark: Option<i64>, ingested: i64) -> bool {
    mark.is_some_and(|mark| ingested > mark)
}
/// Catch-up requests one tick may attempt, sent or not.
///
/// Counted per attempt rather than per success, so a tick whose neighbors are
/// all unreachable still stops after this many instead of walking every
/// room's roster.
pub const CHANNEL_HISTORY_SYNC_ATTEMPTS_PER_TICK: usize = 4;
/// First retry after a catch-up request found no path to its neighbor.
pub const CHANNEL_HISTORY_SYNC_RETRY_BASE_SECS: u64 = 5;
/// How long to wait before asking a neighbor again after `failures` attempts
/// in a row found no way to reach them.
///
/// Doubles per failure and stops at [`CHANNEL_HISTORY_SYNC_SECS`], so a
/// neighbor that is simply offline costs no more than an idle one does. Zero
/// failures has no backoff of its own; the caller's ordinary gate applies.
pub fn history_sync_retry_secs(failures: u32) -> u64 {
    if failures == 0 {
        return 0;
    }
    let shift = (failures - 1).min(16);
    CHANNEL_HISTORY_SYNC_RETRY_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(CHANNEL_HISTORY_SYNC_SECS)
}
/// How soon opening a room may re-ask for its history ahead of that gate.
///
/// Focusing a room drops its catch-up stamps so the next tick asks straight
/// away rather than waiting out the five minutes while the transcript looks
/// empty. Dropping them on *every* focus change would be self-defeating:
/// `maybe_sync_channel_history` runs on the one-second tick, so clicking
/// between two rooms would re-ask the same neighbors every switch, and a
/// responder admits only [`CHANNEL_HISTORY_SYNC_PER_MIN`] requests a minute
/// for one room — the redundant asks would spend that allowance and get a
/// later, genuine catch-up refused. Stamps younger than this stay.
pub const CHANNEL_HISTORY_FOCUS_RESYNC_SECS: u64 = 60;
/// How a catch-up reply is ordered, which decides whether a gap can close.
///
/// A requester's watermark is the newest timestamp it holds, so a reply served
/// newest-first advances that watermark past everything still missing behind
/// it: the same [`CHANNEL_HISTORY_SYNC_MAX`] lines come back every round and a
/// wider gap never closes. Serving oldest-first walks the gap forward, one
/// batch per round, and makes the shed-tail note above true — the watermark
/// stops at the last line actually stored.
///
/// A cold room (watermark 0) is the exception: there is no gap to walk, and the
/// useful 32 lines are the newest ones rather than the room's oldest history.
pub fn channel_sync_serves_oldest_first(since_ts: i64) -> bool {
    since_ts > 0
}
/// Gossip timestamps further ahead of local time than this are refused.
///
/// The envelope timestamp is authenticated under the room key, so a member
/// (or anyone who can compute a public room's key) can still *choose* it.
/// Without a ceiling, `i64::MAX` poisons `last_active`, the history-sync
/// watermark, and `ban_revised_at` — an owner snapshot can never catch up.
pub const CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS: i64 = 5 * 60;
/// Originated frames waiting for a neighbor to appear, or for the local
/// send budget to roll over. Sized to a couple of bursts, not a send loop.
pub const CHANNEL_ORIGIN_RETRY_CAP: usize = 64;
/// Give up retrying an origination that has sat this long.
pub const CHANNEL_ORIGIN_RETRY_SECS: u64 = 10 * 60;
/// Retry rendezvous lookup sooner when a neighbor still has no UDP session.
pub const CHANNEL_NEIGHBOR_LOOKUP_RETRY_SECS: u64 = 30;
/// How often members walk the owner-signed handoff key.
pub const HANDOFF_FETCH_SECS: i64 = 5 * 60;
/// How long an unanswered ownership offer blocks a different one.
///
/// The offer is a single gossip flood, retried for at most
/// [`CHANNEL_ORIGIN_RETRY_SECS`], so a nominee who never comes online in that
/// window will not answer at all. Nothing cleared the pending mark, and no
/// command exposed a way to: an owner who offered the room to someone offline
/// was told "a transfer to another member is already waiting to be accepted"
/// for every later attempt, forever, with deleting the room as the only way
/// out. Comfortably past the retry window so a live handoff is never cut
/// short, and short enough that a lapsed one stops being a life sentence.
/// Re-offering to the *same* member stays allowed at any age.
pub const HANDOFF_PENDING_TTL_SECS: i64 = 60 * 60;

/// Whether an ownership offer is still inside [`HANDOFF_PENDING_TTL_SECS`].
///
/// The offer's version is its own wall-clock second, so it doubles as its
/// age. A negative age means the clock moved backwards, and counts as lapsed
/// so it cannot wedge the room either.
pub fn handoff_offer_live(version: u64, now: i64) -> bool {
    let offered_at = i64::try_from(version).unwrap_or(i64::MAX);
    (0..HANDOFF_PENDING_TTL_SECS).contains(&now.saturating_sub(offered_at))
}

/// [`handoff_offer_live`] as the nominee applies it, on a clock that is not
/// the owner's.
///
/// The version was stamped by the owner, so a nominee running a little slow
/// sees a fresh offer dated in its future — which the owner-side rule rightly
/// treats as lapsed, and which would refuse an honest offer here. The same
/// skew the gossip envelope is allowed is allowed here; the window closes that
/// much earlier on the nominee's side as a result, never later.
pub fn handoff_offer_live_at_target(version: u64, now: i64) -> bool {
    handoff_offer_live(version, now.saturating_add(CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS))
}

/// Most rooms whose live ownership offer a node keeps in mind at once. Only an
/// owner can sign an offer, so an honest room has one at a time and this is
/// far above what a device's joined rooms will ever need.
pub const HANDOFF_OFFERS_SEEN_CAP: usize = 64;

/// The live ownership offer this node last saw in each room: whom it names,
/// and at which version.
///
/// What a member relaying a ready checks it against. A ready is signed by the
/// member it names, not by the room, so anyone holding the content key can mint
/// one naming themselves; only one from the member the owner's signed offer
/// named, for that offer, is worth carrying across the room.
#[derive(Debug, Default)]
pub struct HandoffOffersSeen {
    offers: HashMap<[u8; 16], ([u8; 32], u64)>,
}

impl HandoffOffersSeen {
    /// Remember a verified, live offer. A later version replaces an earlier
    /// one; lapsed offers are dropped first, and at the cap the oldest goes.
    pub fn note(&mut self, channel_id: [u8; 16], target: [u8; 32], version: u64, now: i64) {
        self.offers
            .retain(|_, (_, held)| handoff_offer_live_at_target(*held, now));
        if let Some((_, held)) = self.offers.get(&channel_id) {
            if *held > version {
                return;
            }
        } else if self.offers.len() >= HANDOFF_OFFERS_SEEN_CAP {
            if let Some(oldest) = self
                .offers
                .iter()
                .min_by_key(|(_, (_, held))| *held)
                .map(|(id, _)| *id)
            {
                self.offers.remove(&oldest);
            }
        }
        self.offers.insert(channel_id, (target, version));
    }

    /// Whether the offer seen in `channel_id` named `member` at `version`.
    pub fn names(&self, channel_id: &[u8; 16], member: &[u8; 32], version: u64) -> bool {
        self.offers
            .get(channel_id)
            .is_some_and(|(target, held)| target == member && *held == version)
    }
}

/// Whether a verified ready may be passed on to the rest of the room, before
/// the sender's rate budget is spent on it.
///
/// From a member who is not banned, for an offer still live and known to this
/// node as naming that member. Anything else is at best useless to the room
/// and at worst a flood: the owner acts only on its own pending offer, so no
/// other ready can move the room, and every copy relayed costs each member a
/// signature check. The key that sealed it is not asked about: the owner's
/// signed offer already names the sender, and a nominee still on the epoch
/// before a ban's rotation is exactly who has to be able to answer.
pub fn handoff_ready_may_relay(
    sender_banned: bool,
    offer_known: bool,
    version: u64,
    now: i64,
) -> bool {
    !sender_banned && offer_known && handoff_offer_live_at_target(version, now)
}

/// Least gap between two publishes of a committed handoff record.
pub const HANDOFF_REPUBLISH_SECS: i64 = 60;
/// How long after a handoff is committed (or re-driven) its record keeps
/// being published before the owner is told it did not land. Ten attempts at
/// [`HANDOFF_REPUBLISH_SECS`].
pub const HANDOFF_REPUBLISH_WINDOW_SECS: i64 = 10 * 60;

/// What the owner should do about a handoff it has committed to but has not
/// seen stored anywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffRepublish {
    Publish,
    Wait,
    /// Out of attempts, or the offer it answers has lapsed. The commitment
    /// stands — the record may yet be found stored — but nothing more is sent
    /// until the owner re-drives it.
    GiveUp,
}

pub fn handoff_republish_due(
    version: u64,
    committed_at: i64,
    last_attempt: i64,
    now: i64,
) -> HandoffRepublish {
    if !handoff_offer_live(version, now)
        || now.saturating_sub(committed_at) >= HANDOFF_REPUBLISH_WINDOW_SECS
        || committed_at > now
    {
        return HandoffRepublish::GiveUp;
    }
    if last_attempt > 0 && now.saturating_sub(last_attempt) < HANDOFF_REPUBLISH_SECS {
        return HandoffRepublish::Wait;
    }
    HandoffRepublish::Publish
}

/// How often the signer of a finished move republishes its record. A quarter
/// of the day older storers keep it for, as the owner does for moderation.
pub const HANDOFF_RETIRED_REPUBLISH_SECS: i64 = 6 * 3600;
/// How long after a move its signer keeps republishing. A member away longer
/// than this, plus the record's own life on storers that keep it a month,
/// finds the old room silent.
pub const HANDOFF_RETIRED_KEEP_SECS: i64 = 90 * 86_400;
/// Least gap between publishes of a handoff an owner committed to on finding
/// its nominee's claim. Not bounded by an offer's window, because there was
/// no offer: the members are already following the claim, and the record is
/// what brings the rest of them along.
pub const HANDOFF_CLAIMED_REPUBLISH_SECS: i64 = 5 * 60;
/// How long after coming back from a claimable silence an owner still takes a
/// claim it finds as one the silence allowed: a dozen of its handoff fetches.
///
/// Past that, finding a claim shows only that the claimant has one out now.
/// They re-sign it every few hours and choose the time they sign it with, so
/// neither its date nor the stamp it cites can show it was made before we came
/// back; a claim first published since then is a race against our return.
pub const OWNER_RETURN_CLAIM_WINDOW_SECS: i64 = 12 * HANDOFF_FETCH_SECS;
/// Longest an owner back from a claimable silence holds its first snapshot
/// while no claim lookup has answered: two handoff fetches, the second the
/// retry of a first that reached nobody. Past it, the owner signs and judges
/// what it finds after against the silence it then records, as before.
pub const OWNER_RETURN_LOOK_MAX_SECS: i64 = 2 * HANDOFF_FETCH_SECS;

/// Whether an owner back from a silence its nominee could have claimed the
/// room in still holds its first snapshot: no claim lookup has answered since
/// the silence became claimable (`claimable_at`), and it has held for less than
/// [`OWNER_RETURN_LOOK_MAX_SECS`] (since `held_since`).
///
/// The claimant re-signs its claim every few hours with the time of signing,
/// and the owner takes only a copy signed before it came back, its first stamp.
/// Looking first means the copy it finds predates that stamp, so a re-sign
/// landing between the stamp and the owner's first look cannot hide a claim
/// the members followed.
pub fn owner_return_waits_for_claims(
    claimable_at: i64,
    answered_at: Option<i64>,
    held_since: i64,
    now: i64,
) -> bool {
    answered_at.is_none_or(|at| at < claimable_at)
        && now.saturating_sub(held_since) < OWNER_RETURN_LOOK_MAX_SECS
}

/// The `held_since` for [`owner_return_waits_for_claims`], from the hold start
/// recorded for the room (`held`). One from before the silence became
/// claimable was for an earlier silence, ended by a stamp the owner pass did
/// not make (an owner edit), so this hold starts `now`.
pub fn owner_return_hold_start(held: Option<i64>, claimable_at: i64, now: i64) -> i64 {
    held.filter(|&at| at >= claimable_at).unwrap_or(now)
}

/// Whether a succession claim citing `witnessed_ts` is one the members could
/// rightly have honoured while we, the owner, were silent from `silent_from`
/// (our last stamp before going quiet) until `silent_until` (the first after).
///
/// It has to cite that last stamp or something newer — the members it was
/// shown to held at least that — and its window has to have run out before we
/// came back, or the claimant raced our return rather than our absence.
pub fn claim_fits_owner_silence(
    witnessed_ts: i64,
    silent_from: i64,
    silent_until: i64,
    claim_after_days: i64,
) -> bool {
    claim_after_days > 0
        && witnessed_ts >= silent_from
        && witnessed_ts.saturating_add(claim_after_days.saturating_mul(86_400)) <= silent_until
}
// --- Ember Transfer -------------------------------------------------------
//
// One member hands a file to one other member. Nothing is broadcast: the
// offer, the reply, and every block are addressed to a single peer, and the
// recipient has to accept before any bytes move.
//
// This is the first version of the Ember transfer system, so it deliberately
// runs on what the room already has — the authenticated Noise/UDP session
// between members, with the channel relay as a fallback. The framing keeps
// the file identified by its BLAKE3 root, so a later QUIC or multi-source
// implementation can carry the same offers without a new handshake.

/// Largest file one member may offer another. The same ceiling as a chat
/// attachment, whose stream carries it when both ends can reach each other.
///
/// Builds before 1.7.0 capped this at 100 MB and decode a larger offer as
/// malformed, dropping it without an answer, so such an offer to them simply
/// expires. The UI says as much when one does.
pub const XFER_MAX_BYTES: u64 = super::attach::ATTACH_MAX_BYTES;
/// Payload bytes per block. Chosen so a data frame plus its plaintext header,
/// authenticator, gossip envelope, and a relay wrapper still fit one
/// unfragmented datagram. `xfer_block_frame_fits_one_unfragmented_datagram`
/// pins the arithmetic; a fragmented block is one plenty of consumer NATs
/// simply drop, which would show up as a transfer that never finishes.
pub const XFER_BLOCK_SIZE: usize = 1008;
/// Truncated BLAKE3 authenticator on every transfer frame. See
/// [`derive_xfer_key`].
pub const XFER_MAC_LEN: usize = 16;
/// Longest file name carried on the wire.
pub const XFER_NAME_MAX: usize = 160;
/// Blocks the receiver leaves outstanding at once. This is the flow control:
/// the sender only ever answers requests, so it cannot outrun the receiver.
pub const XFER_WINDOW_BLOCKS: usize = 64;
/// Re-request a block that has not landed within this long.
pub const XFER_BLOCK_TIMEOUT_MS: u64 = 4_000;
/// Abandon a transfer that has made no progress at all for this long.
pub const XFER_STALL_SECS: u64 = 90;
/// Data frames one node emits per second.
///
/// Deliberately its own budget rather than the chat one. Sharing
/// `CHANNEL_GOSSIP_OUT_PER_SEC` is what made the old attachment path stall a
/// few kilobytes in: a transfer would spend the room's entire gossip
/// allowance and then abandon itself.
pub const XFER_BLOCKS_OUT_PER_SEC: usize = 192;
/// Concurrent transfers, counted per direction.
pub const XFER_MAX_ACTIVE: usize = 4;
/// How long an offer waits for an answer before it lapses.
pub const XFER_OFFER_TTL_SECS: i64 = 300;

/// The first bytes of a transfer id that carries the time its offer was made:
/// `XFER_ID_STAMP_MARK || seconds(5, LE) || random(7)`, from 1.8.0.
///
/// The id rides every transfer frame's header, under the pairwise tag, and is
/// opaque to every earlier build, so the time travels with no frame changed.
/// It is what lets a recipient refuse an offer replayed by a member it was
/// forwarded through once the transfer has been forgotten: a stamped offer
/// older than [`xfer_offer_fresh`] allows is dropped. An unstamped id is from
/// a sender before 1.8.0 and is taken as before; one of those in 2^32 begins
/// with the mark by chance, and its "time" is almost surely far from now.
const XFER_ID_STAMP_MARK: [u8; 4] = [0xE7, 0x5B, 0x0F, 0xFE];

/// A fresh transfer id stamped with `now` (see [`XFER_ID_STAMP_MARK`]).
pub fn mint_xfer_id(now: i64) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..4].copy_from_slice(&XFER_ID_STAMP_MARK);
    id[4..9].copy_from_slice(&(now.max(0) as u64).to_le_bytes()[..5]);
    OsRng.fill_bytes(&mut id[9..]);
    id
}

/// The time a stamped transfer id was minted at, `None` for an unstamped one.
pub fn xfer_id_stamp(id: &[u8; 16]) -> Option<i64> {
    if id[..4] != XFER_ID_STAMP_MARK {
        return None;
    }
    let mut secs = [0u8; 8];
    secs[..5].copy_from_slice(&id[4..9]);
    Some(u64::from_le_bytes(secs) as i64)
}

/// Whether an offer under `id` may still be prompted for at `now`: unstamped,
/// or stamped within the time an honest sender holds an offer open
/// ([`XFER_OFFER_TTL_SECS`]), give or take the clock skew rooms allow.
pub fn xfer_offer_fresh(id: &[u8; 16], now: i64) -> bool {
    xfer_id_stamp(id).is_none_or(|at| {
        at >= now.saturating_sub(XFER_OFFER_TTL_SECS + CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS)
            && at <= now.saturating_add(CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS)
    })
}
/// Private rooms keep the existing join secret across ownership transfer.
pub const HANDOFF_FLAG_KEEP_JOIN_SECRET: u8 = 0x01;
pub const CHANNEL_MSG_VERSION: u8 = 1;
const GOSSIP_NONCE_LEN: usize = 24;
const GOSSIP_TAG_LEN: usize = 16;
/// `version(1) + nonce + tag` around the plaintext.
pub const GOSSIP_ENVELOPE_OVERHEAD: usize = 1 + GOSSIP_NONCE_LEN + GOSSIP_TAG_LEN;
/// Fixed prefix of a gossip body before the ciphertext:
/// version(1) + channel_id(16) + msg_id(16) + ttl(1) + timestamp(8) + counter(8).
pub const GOSSIP_HEADER_LEN: usize = 1 + 16 + 16 + 1 + 8 + 8;

pub const CHANNEL_KIND_PUBLIC: &str = "public";
pub const CHANNEL_KIND_PRIVATE: &str = "private";

const URI_SCHEME: &str = "ember-channel:";

/// A newly minted channel identity.
#[derive(Clone)]
pub struct ChannelIdentity {
    pub signing_key: SigningKey,
    pub pubkey: [u8; 32],
    pub channel_id: [u8; 16],
}

impl ChannelIdentity {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::from_signing_key(signing_key)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self::from_signing_key(SigningKey::from_bytes(seed))
    }

    fn from_signing_key(signing_key: SigningKey) -> Self {
        let pubkey = signing_key.verifying_key().to_bytes();
        let channel_id = channel_id_from_pubkey(&pubkey);
        Self {
            signing_key,
            pubkey,
            channel_id,
        }
    }

    pub fn seed(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }
}

/// `channel_id = BLAKE3(channel_pubkey)[..16]`.
pub fn channel_id_from_pubkey(pubkey: &[u8; 32]) -> [u8; 16] {
    crypto::node_id_from_ed25519_bytes(pubkey).unwrap_or_else(|| {
        // A 32-byte value that is not a valid Ed25519 point cannot be a
        // channel pubkey we would ever mint or accept on the wire. The
        // fallback keeps the function total for hashing already-checked keys.
        let hash = blake3::hash(pubkey);
        let mut id = [0u8; 16];
        id.copy_from_slice(&hash.as_bytes()[..16]);
        id
    })
}

/// Public channels use the channel pubkey as the join secret. Private
/// channels carry an extra 32-byte secret in the invite.
pub fn public_join_secret(channel_pubkey: &[u8; 32]) -> [u8; 32] {
    *channel_pubkey
}

/// BLAKE3 `derive_key` context for a room seed this identity owns.
const OWNED_ROOM_SEED_CONTEXT: &str = "ember-channel-owned-room-seed-v1";
/// BLAKE3 `derive_key` context for a private room's first content key, from
/// its owner seed.
const OWNED_JOIN_SECRET_CONTEXT: &str = "ember-channel-owned-join-secret-v1";
/// BLAKE3 `derive_key` context for a content key the owner's rotation pass
/// mints, from the owner seed and the epoch.
const OWNED_EPOCH_SECRET_CONTEXT: &str = "ember-channel-owned-epoch-secret-v1";

/// Prefix of the DHT key an identity files its owned-rooms list under.
const OWNED_ROOMS_KEY_PREFIX: &[u8] = b"ember:identity:owned-rooms:v1";

/// Random part of a room seed this identity owns; see
/// [`derive_owned_room_seed`].
pub type OwnedRoomSalt = [u8; 16];

/// The seed of the room this identity owns under `salt`.
///
/// A random seed per room made every room a secret of its own: a backup taken
/// before it was created could not bring it back, so losing the device lost the
/// room. Derived from the identity instead, the room comes back from the
/// identity and the salt, and the salts travel in a list the identity signs and
/// keeps on the network ([`owned_rooms_key`]), so one backup of the identity is
/// enough for every room it will ever own.
///
/// The salt is random rather than a count, on purpose. A count would have to
/// be proved unused before it was handed out again, and nothing on the network
/// can prove that — a record can lapse or be withheld — so a wrong guess would
/// give a second room the keys of a first. A random salt makes the worst a
/// lost list can do losing the room, never sharing its keys.
///
/// One-way and domain-separated: a salt says nothing without the identity's
/// secret, so the list does not reveal which rooms are this identity's.
pub fn derive_owned_room_seed(identity_seed: &[u8; 32], salt: &OwnedRoomSalt) -> [u8; 32] {
    let mut material = [0u8; 48];
    material[..32].copy_from_slice(identity_seed);
    material[32..].copy_from_slice(salt);
    let seed = blake3::derive_key(OWNED_ROOM_SEED_CONTEXT, &material);
    zeroize::Zeroize::zeroize(&mut material);
    seed
}

/// A fresh salt for a room this identity is about to own.
pub fn generate_owned_room_salt() -> OwnedRoomSalt {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Context of the salts that pad an owned-rooms list; see
/// [`pad_owned_rooms_list`].
const OWNED_ROOMS_PAD_CONTEXT: &str = "ember-identity-owned-rooms-pad-v1";

/// Whether the owned-rooms list this identity publishes is padded. On from
/// 1.8.0; off before it because a 1.7.4 device on the same identity cannot
/// tell a pad from a room, carries every pad as a room it cannot find and
/// publishes them back. Lists read are stripped of pads either way, which
/// every build from 1.7.5 does.
pub const PAD_OWNED_ROOMS_LIST: bool = true;

/// Sizes an owned-rooms list is padded to, smallest first. The last is
/// `OWNED_ROOMS_MAX`, the most one list carries.
const OWNED_ROOMS_PAD_SIZES: [usize; 4] = [8, 16, 32, 48];

/// The `index`th salt that pads this identity's owned-rooms list. Derived
/// from the identity's secret, so they read like any other salt to everyone
/// else and the identity can tell them apart without a lookup.
fn owned_rooms_pad_salt(identity_seed: &[u8; 32], index: u8) -> OwnedRoomSalt {
    let mut material = [0u8; 33];
    material[..32].copy_from_slice(identity_seed);
    material[32] = index;
    let derived = blake3::derive_key(OWNED_ROOMS_PAD_CONTEXT, &material);
    zeroize::Zeroize::zeroize(&mut material);
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&derived[..16]);
    salt
}

/// `salts` padded to the next of a few fixed sizes and put in byte order, so
/// the published list says neither how many rooms the identity owns nor which
/// of them were carried. Past the last size it is left as it is, for the
/// signer to refuse.
pub fn pad_owned_rooms_list(salts: &[OwnedRoomSalt], identity_seed: &[u8; 32]) -> Vec<OwnedRoomSalt> {
    let mut padded = salts.to_vec();
    if let Some(&size) = OWNED_ROOMS_PAD_SIZES.iter().find(|&&size| size >= salts.len()) {
        let mut index = 0u8;
        while padded.len() < size {
            let pad = owned_rooms_pad_salt(identity_seed, index);
            if !padded.contains(&pad) {
                padded.push(pad);
            }
            index = index.wrapping_add(1);
        }
    }
    padded.sort_unstable();
    padded
}

/// Whether `salt` is one of this identity's pads, which name no room. A list
/// never needs more pads than its largest size holds; a few more cover the
/// odd pad skipped for matching a real salt.
pub fn is_owned_rooms_pad(salt: &OwnedRoomSalt, identity_seed: &[u8; 32]) -> bool {
    let tried = OWNED_ROOMS_PAD_SIZES[OWNED_ROOMS_PAD_SIZES.len() - 1] as u8 + 8;
    (0..tried).any(|index| owned_rooms_pad_salt(identity_seed, index) == *salt)
}

/// DHT key of the list of rooms `identity_pubkey` owns.
pub fn owned_rooms_key(identity_pubkey: &[u8; 32]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(OWNED_ROOMS_KEY_PREFIX);
    hasher.update(identity_pubkey);
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// The first content key of a private room whose seed is `owner_seed`, so the
/// owner can rebuild it from the seed. Later keys are
/// [`derive_owned_epoch_secret`]'s from 1.8.0 on, and were drawn at random
/// before; either way a restored device reads them back from the owner's own
/// sealed copy.
pub fn derive_owned_join_secret(owner_seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(OWNED_JOIN_SECRET_CONTEXT, owner_seed)
}

/// The content key an owner's rotation mints for `epoch` of the private room
/// whose seed is `owner_seed`, from the owner pass or the owner's own ban.
///
/// Derived rather than drawn so that an identity owning the room on two
/// devices, each making the same rotation from the same epoch (the cut-over's,
/// or one a moderator's ban is owed), mints the same key on both. Random keys
/// would split the room between them, each member holding whichever reached
/// it first and refusing the other. Only the room's owners hold the seed.
///
/// The same epoch always gets the same key, so a rotation that is undone must
/// not have let its key out, and a device that rotates from behind must not
/// mint an epoch another device already sealed: each rotation starts past the
/// newest epoch the room has announced, and a ban made on one device that the
/// other's current key may have reached rotates again there.
pub fn derive_owned_epoch_secret(owner_seed: &[u8; 32], epoch: i64) -> [u8; 32] {
    let mut material = [0u8; 32 + 8];
    material[..32].copy_from_slice(owner_seed);
    material[32..].copy_from_slice(&epoch.to_le_bytes());
    let secret = blake3::derive_key(OWNED_EPOCH_SECRET_CONTEXT, &material);
    zeroize::Zeroize::zeroize(&mut material);
    secret
}

pub fn generate_private_join_secret() -> [u8; 32] {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// Symmetric key for channel message bodies and private metadata.
pub fn content_key(join_secret: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(CONTENT_KEY_CONTEXT, join_secret)
}

pub fn index_shard(channel_id: &[u8; 16]) -> u8 {
    channel_id[0] % INDEX_SHARD_COUNT
}

/// DHT key for one public-index shard.
pub fn index_key(shard: u8) -> [u8; 16] {
    let shard = shard % INDEX_SHARD_COUNT;
    let mut hasher = blake3::Hasher::new();
    hasher.update(INDEX_KEY_PREFIX);
    hasher.update(&[shard]);
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

pub fn index_key_for_channel(channel_id: &[u8; 16]) -> [u8; 16] {
    index_key(index_shard(channel_id))
}

/// All 16 public-index keys, in shard order, for Gather.
pub fn all_index_keys() -> [[u8; 16]; INDEX_SHARD_COUNT as usize] {
    let mut keys = [[0u8; 16]; INDEX_SHARD_COUNT as usize];
    for (i, key) in keys.iter_mut().enumerate() {
        *key = index_key(i as u8);
    }
    keys
}

/// Whether `key` is one of the public-index shard keys.
pub fn is_index_key(key: &[u8; 16]) -> bool {
    static KEYS: std::sync::OnceLock<[[u8; 16]; INDEX_SHARD_COUNT as usize]> = std::sync::OnceLock::new();
    KEYS.get_or_init(all_index_keys).contains(key)
}

pub fn presence_epoch(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(PRESENCE_EPOCH_SECS)
}

/// Presence DHT key. Private channels fold `join_secret` in so non-members
/// cannot enumerate the room.
pub fn presence_key(channel_id: &[u8; 16], join_secret: &[u8; 32], epoch: i64) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PRESENCE_KEY_PREFIX);
    hasher.update(channel_id);
    hasher.update(join_secret);
    hasher.update(&epoch.to_le_bytes());
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// The name the v1 membership cut-over is recorded under, so each owned room
/// is rotated for it once however often Ember starts.
///
/// From 1.7.5 to 1.7.8 a private room's membership records went out in their
/// v1 forms too (the presence record that names the room and the member in
/// its header, and the key-epoch record filed under [`epoch_key`]), so that
/// members and storers on 1.7.4, which keep neither v2 form, still found them.
/// 1.8.0 publishes the v2 forms alone, but for the owner's own key-epoch copy
/// (`SignedRecord::channel_key_epoch_forms`), and still reads v1, which
/// members on 1.7.4 publish.
///
/// During the transition a member's v1 and v2 presence copies sat under one
/// presence key with the same stamp and flags, so a storer keeping a table
/// links the pseudonym and room-blind key to the member and the room. Both
/// change only with the join secret, so without a rotation the v2 records
/// after the cut-over would carry the ids the transition already linked. Each
/// owned private room is owed the rotation once
/// (`Database::take_channel_cut_over_rotations`, under this name), and the
/// owner loop makes it as it makes a moderator ban's. The owner then watches
/// for members still on 1.7.x, and rotates once more when they stop
/// ([`V1_RELINK_QUIET_SECS`]).
pub const V1_CUT_OVER: &str = "v1-membership-records";

/// How long an owner's presence walks must have watched a private room's
/// current epoch without a v1 copy from a roster member, after one was seen
/// there, before it rotates the room once more.
///
/// The cut-over's rotation unlinks only members already past 1.7.8: one still
/// on 1.7.5 to 1.7.8 takes the new key and goes on publishing both forms under
/// it, so storers link its new ids at once, and they stay linked after it
/// updates. The owner reads those copies in its own presence walks
/// (`Database::note_channel_v1_walk`), and once they stop the room rotates a
/// second and last time (`Database::take_channel_relink_rotation`). Only time
/// the walks covered counts, so an owner who was offline or out of the room
/// does not take the silence for an update; [`V1_RELINK_GRACE_SECS`] bounds
/// the wait. A rotation in between carries the sightings into its epoch. A week covers a member who is online now and then; one away
/// longer and still on 1.7.x is linked again however long this waits.
pub const V1_RELINK_QUIET_SECS: i64 = 7 * 24 * 3600;

/// How long after a private room's first v1 sighting it rotates the second
/// time even while v1 copies keep coming: the members who updated meanwhile
/// are unlinked by it, and those who never do would be linked again by any
/// rotation.
pub const V1_RELINK_GRACE_SECS: i64 = 30 * 24 * 3600;

/// The key a member signs its v2 presence records in one room with, while the
/// room seals under `join_secret`.
///
/// Per room and per join secret, so the record alone does not link a member's
/// presence across rooms or across a rotation, and derived from the member's
/// seed, so nobody else can sign as it. The transport still names the member:
/// the record goes to storers in a STORE signed under the member's long-term
/// DHT identity. Stable across presence epochs: a tombstone has to replace the
/// live record under the same store key, which is per publisher.
pub fn presence_pseudonym(
    member_seed: &[u8; 32],
    channel_id: &[u8; 16],
    join_secret: &[u8; 32],
) -> SigningKey {
    let mut material = [0u8; 32 + 16 + 32];
    material[..32].copy_from_slice(member_seed);
    material[32..48].copy_from_slice(channel_id);
    material[48..].copy_from_slice(join_secret);
    let mut seed = blake3::derive_key(PRESENCE_PSEUDONYM_CONTEXT, &material);
    zeroize::Zeroize::zeroize(&mut material);
    let key = SigningKey::from_bytes(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    key
}

/// `(file_hash, ember_file_hash)` for a v2 presence record: an Ed25519 key only
/// the room's members can derive, and its node id.
///
/// Stands where the channel id and pubkey stand in every other channel record,
/// so the storer rule every kind shares (`file_hash` is `BLAKE3` of a valid
/// `ember_file_hash`) still holds, and the record names neither the room nor,
/// with [`presence_pseudonym`], the member.
pub fn presence_room_blind(channel_id: &[u8; 16], join_secret: &[u8; 32]) -> ([u8; 16], [u8; 32]) {
    let mut material = [0u8; 16 + 32];
    material[..16].copy_from_slice(channel_id);
    material[16..].copy_from_slice(join_secret);
    let mut seed = blake3::derive_key(PRESENCE_ROOM_BLIND_CONTEXT, &material);
    zeroize::Zeroize::zeroize(&mut material);
    let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    zeroize::Zeroize::zeroize(&mut seed);
    (channel_id_from_pubkey(&pubkey), pubkey)
}

pub fn moderation_key(channel_id: &[u8; 16]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MODERATION_KEY_PREFIX);
    hasher.update(channel_id);
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// DHT key for a room's owner-signed settings record.
///
/// Not [`moderation_key`]: the two share a publisher (the channel key) and a
/// `file_hash` (the channel id), and a storer keeps one record per key,
/// publisher and `file_hash`, so filed together one would replace the other.
pub fn settings_key(channel_id: &[u8; 16]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SETTINGS_KEY_PREFIX);
    hasher.update(channel_id);
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// The owner's commitment to `content_key` as the key of `epoch` in this room.
///
/// What lets a member behind the room's key take one from an invite: the
/// invite is unauthenticated, the commitment rides a record only the room key
/// can sign. It reveals nothing of the key, which derives from 32 random bytes.
pub fn key_commitment(channel_id: &[u8; 16], epoch: i64, content_key: &[u8; 32]) -> [u8; 32] {
    let mut material = [0u8; 16 + 8 + 32];
    material[..16].copy_from_slice(channel_id);
    material[16..24].copy_from_slice(&epoch.to_le_bytes());
    material[24..].copy_from_slice(content_key);
    let commitment = blake3::derive_key(KEY_COMMITMENT_CONTEXT, &material);
    zeroize::Zeroize::zeroize(&mut material);
    commitment
}

/// DHT key for an owner-signed successor record. `file_hash` on that record
/// is the **old** `channel_id`, so it never shares a STORE slot with
/// moderation (same publisher + file_hash would replace).
pub fn handoff_key(channel_id: &[u8; 16]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HANDOFF_KEY_PREFIX);
    hasher.update(channel_id);
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// DHT key holding one member's copy of one content-key epoch.
///
/// Per member rather than one record listing everybody: a room of 32 would not
/// fit a single record, and this way each member fetches only their own slot.
/// An evicted member can still fetch someone else's blob — they simply cannot
/// open it, which is the whole point.
pub fn epoch_key(channel_id: &[u8; 16], member_pubkey: &[u8; 32], epoch: i64) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(EPOCH_KEY_PREFIX);
    hasher.update(channel_id);
    hasher.update(member_pubkey);
    hasher.update(&epoch.to_le_bytes());
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// The blind one member's v2 key-epoch records in one room derive from, which
/// only the owner and that member can compute.
///
/// The static DH behind [`derive_channel_epoch_secret`], under a purpose of its
/// own and with the epoch fixed at 0, so it does not change with the epoch: a
/// member computes its record's key for any epoch directly, whatever it holds
/// or missed. The owner passes its identity seed and the member's key, the
/// member its own seed and the owner's. [`epoch_key`] is built from public
/// values, so anyone who knew the room id could test whether a key was a
/// member; this one needs the member's pairwise secret, which no other member,
/// former ones included, holds. From 1.7.5 to 1.7.8 each record went out
/// beside a v1 copy of it, whose key could still be tested; from 1.8.0 a
/// member's copy goes out in v2 alone ([`V1_CUT_OVER`]).
pub fn epoch_blind(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
) -> Option<[u8; 32]> {
    // Pairwise purpose is capped at 64 bytes; this is 33.
    let mut purpose = Vec::with_capacity(EPOCH_BLIND_PURPOSE.len() + 16);
    purpose.extend_from_slice(EPOCH_BLIND_PURPOSE);
    purpose.extend_from_slice(channel_id);
    let mut pairwise =
        crypto::derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, 0)?;
    let blind = blake3::derive_key(EPOCH_BLIND_CONTEXT, &pairwise);
    zeroize::Zeroize::zeroize(&mut pairwise);
    Some(blind)
}

/// The member id a v2 key-epoch record carries in place of the member's key.
///
/// A different one in every epoch, so the records one member is sealed across
/// rotations cannot be told apart from different members' by a storer that
/// keeps them all. From 1.7.5 to 1.7.8 each v2 record went out beside a v1
/// copy stamped the same second with the same envelope, which names the
/// member, so a storer holding both could link them; the ids being per epoch,
/// the first rotation after the cut-over ([`V1_CUT_OVER`]) starts unlinked.
/// The storer needs no more than the record gives it: the id and the epoch are
/// both in the extra it recomputes the key from.
pub fn epoch_member_id(blind: &[u8; 32], epoch: i64) -> [u8; 32] {
    let mut input = [0u8; 32 + 8];
    input[..32].copy_from_slice(blind);
    input[32..].copy_from_slice(&epoch.to_le_bytes());
    blake3::derive_key(EPOCH_MEMBER_CONTEXT, &input)
}

/// DHT key of one member's v2 copy of one content-key epoch.
///
/// Built only from what the record carries (its `file_hash` and the member id
/// and epoch in its extra), so a storer recomputes it as it does [`epoch_key`]
/// and refuses a record filed anywhere else. Nobody without the member's
/// [`epoch_blind`] can compute the member id to look one up by.
pub fn epoch_key_v2(channel_id: &[u8; 16], member_id: &[u8; 32], epoch: i64) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(EPOCH_KEY_V2_PREFIX);
    hasher.update(channel_id);
    hasher.update(member_id);
    hasher.update(&epoch.to_le_bytes());
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// Whether a room's owner-silence is something we have observed rather than
/// assumed.
///
/// `moderation_checked_at` is when a search for the owner's record last came
/// back. Without this, a client that had been offline past the claim window
/// would treat its own stale snapshot as proof the owner had gone — the two are
/// indistinguishable locally. Both the member honouring a claim and the nominee
/// making one ask this, so neither can act on an unverified silence.
///
/// Three fetch intervals tolerates a couple of missed passes.
pub fn owner_silence_is_confirmed(moderation_checked_at: i64) -> bool {
    if moderation_checked_at <= 0 {
        return false;
    }
    let age = chrono::Utc::now()
        .timestamp()
        .saturating_sub(moderation_checked_at);
    age <= MODERATION_FETCH_SECS * 3
}

/// Default silence before an owner's nomination may be claimed.
pub const CLAIM_AFTER_DAYS_DEFAULT: u16 = 14;
/// Bounds on that window. A room whose owner is merely on holiday must not
/// change hands, and one nobody can ever inherit is the problem being solved.
pub const CLAIM_AFTER_DAYS_MIN: u16 = 7;
pub const CLAIM_AFTER_DAYS_MAX: u16 = 365;

/// DHT key for a nominee's succession claim.
///
/// Separate from [`handoff_key`] because the two are signed by different keys:
/// a handoff is the owner acting, a claim is a nominee acting in their absence.
/// Sharing a slot would let one overwrite the other.
pub fn claim_key(channel_id: &[u8; 16]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CLAIM_KEY_PREFIX);
    hasher.update(channel_id);
    let hash = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// `successor_pubkey(32) || witnessed_moderation_ts(8)`.
///
/// The timestamp is the newest owner-signed moderation record the claimant
/// could find. Members check it against their own copy, so a claimant cannot
/// pretend the owner has been quiet longer than they have.
pub fn encode_claim_extra(successor_pubkey: &[u8; 32], witnessed_moderation_ts: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(successor_pubkey);
    out.extend_from_slice(&witnessed_moderation_ts.to_le_bytes());
    out
}

pub fn decode_claim_extra(extra: &[u8]) -> Option<([u8; 32], [u8; 16], i64)> {
    if extra.len() != 40 {
        return None;
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&extra[..32]);
    // Must be a real point, or the successor id derived from it is meaningless.
    crypto::verifying_key_from_bytes(&pk)?;
    let ts = i64::from_le_bytes(extra[32..].try_into().ok()?);
    Some((pk, channel_id_from_pubkey(&pk), ts))
}

/// Wrapping key for one member's copy of one epoch.
///
/// Symmetric static DH, so the owner computes it from their own seed plus the
/// member's identity and the member computes the identical value from their
/// seed plus the owner's — which they know because the owner signs it into the
/// moderation record. Nobody else can derive it, so nobody else can read the
/// room key out of the DHT.
pub fn derive_channel_epoch_secret(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
    epoch: i64,
) -> Option<[u8; 32]> {
    // Pairwise purpose is capped at 64 bytes; this is 26.
    let mut purpose = Vec::with_capacity(10 + 16);
    purpose.extend_from_slice(b"ch-epoch-v1");
    purpose.extend_from_slice(channel_id);
    crypto::derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, epoch)
}

/// Seal a rotated content key for one member.
///
/// The epoch and room are bound as AAD, so a blob lifted from one room or one
/// epoch cannot be replayed into another even by a member who legitimately
/// holds the wrapping key for both.
pub fn seal_channel_key_epoch(
    wrap_key: &[u8; 32],
    channel_id: &[u8; 16],
    epoch: i64,
    room_key: &[u8; 32],
) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(wrap_key));
    let mut nonce = [0u8; GOSSIP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: room_key,
                aad: &epoch_aad(channel_id, epoch),
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail for a 32-byte key");
    let mut out = Vec::with_capacity(1 + GOSSIP_NONCE_LEN + encrypted.len());
    out.push(EPOCH_ENVELOPE_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&encrypted);
    out
}

pub fn open_channel_key_epoch(
    wrap_key: &[u8; 32],
    channel_id: &[u8; 16],
    epoch: i64,
    envelope: &[u8],
) -> Option<[u8; 32]> {
    if envelope.len() != EPOCH_ENVELOPE_LEN || envelope[0] != EPOCH_ENVELOPE_VERSION {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(wrap_key));
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&envelope[1..1 + GOSSIP_NONCE_LEN]),
            Payload {
                msg: &envelope[1 + GOSSIP_NONCE_LEN..],
                aad: &epoch_aad(channel_id, epoch),
            },
        )
        .ok()?;
    <[u8; 32]>::try_from(plain).ok()
}

fn epoch_aad(channel_id: &[u8; 16], epoch: i64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(EPOCH_AAD_DOMAIN.len() + 16 + 8);
    aad.extend_from_slice(EPOCH_AAD_DOMAIN);
    aad.extend_from_slice(channel_id);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad
}

/// Storers cannot open an epoch blob, so they check only that it is the right
/// shape — a truncated or padded one is dropped rather than stored to mislead.
///
/// The shape is only known for the version this build seals. A later version
/// is stored on its leading byte alone, within the record size every store
/// already enforces: refusing it would mean a later key scheme could not be
/// published until every node on the network had updated, when only the room's
/// own members need to read it. Version 0 was never written and is refused.
///
/// A storer keeps one record per publisher under a key, so a later version
/// sealed under [`epoch_key`] replaces this one rather than sitting beside it.
/// A build that wants members still on this version to keep reading has to
/// file the later one under a key of its own.
pub fn epoch_envelope_store_ok(extra: &[u8]) -> bool {
    match extra.first() {
        Some(&EPOCH_ENVELOPE_VERSION) => extra.len() == EPOCH_ENVELOPE_LEN,
        Some(&version) => version > EPOCH_ENVELOPE_VERSION && extra.len() > 1,
        None => false,
    }
}

/// Whether this build can open an epoch envelope's version. A sealed key in a
/// version it cannot is a room that has moved to a newer Ember, not a key that
/// has yet to arrive.
pub fn epoch_envelope_version_supported(version: u8) -> bool {
    version == EPOCH_ENVELOPE_VERSION
}

/// Rendezvous capability two channel members compute for each other.
///
/// Distinct from friend presence: the purpose binds the channel and the
/// presence-slot owner, so a channel neighbor cannot reuse the capability
/// to look up a friend slot, and Alice's entry cannot overwrite Bob's.
pub fn derive_channel_presence_capability(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    owner_ed25519_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
    epoch: i64,
) -> Option<[u8; 32]> {
    // Pairwise purpose is capped at 64 bytes. Truncate the owner to the
    // same 16-byte ID used everywhere else so the tuple still fits.
    let owner_id = channel_id_from_pubkey(owner_ed25519_pubkey);
    let mut purpose = Vec::with_capacity(10 + 16 + 16);
    purpose.extend_from_slice(b"ch-pres-v1");
    purpose.extend_from_slice(channel_id);
    purpose.extend_from_slice(&owner_id);
    crypto::derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, epoch)
}

/// Whether a signature-valid chat line may insert its author into the
/// gossip roster.
///
/// Presence is the voucher for a public room: anyone who can compute the
/// public content key can mint a chat line, so treating every author as a
/// mesh neighbor is how a public room gets eclipsed. Private rooms fold a
/// secret into the content key, so a chat line is already evidence of
/// membership — but only under the key the room seals with *now*, and only
/// when the seal is the author's own. A retired epoch is still held by whoever
/// a rotation evicted, so a line under one is evidence of nothing but having
/// once been here.
///
/// The seal is the author's for a live line: relays pass the original body on
/// with only its TTL lowered. It is not for a catch-up re-serve, which the
/// responder seals afresh under *its* current key around a line it may have
/// stored while it was the one lagging — so a line the evicted member wrote
/// under the old epoch would reach us looking current. Those go out at TTL 1
/// ([`gossip_is_catch_up_shaped`]), and a TTL-1 frame is never taken as
/// evidence, which costs only a live line on its final hop that presence will
/// vouch for anyway. Chat display can still show the author either way.
///
/// The TTL is outside the seal, so a relay could raise it on a re-serve. The
/// line must also be live by its signed time ([`gossip_fresh_for_relay`]),
/// which re-serves of anything older are not. That still leaves a recent line
/// re-served with its TTL raised, so a room whose owner states
/// [`RosterAdmission::KeyProven`] closes this path altogether, and newcomers
/// are admitted only on proof of the current key. Under
/// [`RosterAdmission::Open`] it remains for builds that send no key-proven
/// beacons.
pub fn chat_author_joins_gossip_roster(
    private: bool,
    admission: RosterAdmission,
    opened: OpenedUnder,
    ttl: u8,
    timestamp: i64,
    now: i64,
) -> bool {
    private
        && admission == RosterAdmission::Open
        && opened == OpenedUnder::Current
        && !gossip_is_catch_up_shaped(ttl)
        && gossip_fresh_for_relay(timestamp, now)
}

/// How a private room admits a member its roster does not hold, as the owner's
/// settings record states it (kind 8, tag 2).
///
/// Only the chat path reads it. A beacon from a newcomer is held to its
/// author's proof of the current key whatever this says
/// ([`beacon_admits_newcomer`]), and so is a DHT presence record, which admits
/// only when it opens under the current key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RosterAdmission {
    /// No settings record held, or one without tag 2 or with 0 in it: a live
    /// chat line under the current key admits its author too, as before 1.7.5.
    #[default]
    Open,
    /// Only proof of the current content key admits. Members already on the
    /// roster stay, and a line from one still refreshes them.
    KeyProven,
}

impl RosterAdmission {
    /// The value an owner on this build writes as tag 2 for every private room.
    pub const OWNED_PRIVATE_ROOM: Self = Self::KeyProven;

    /// Read tag 2's value. Any value but 0 is [`Self::KeyProven`], so a value
    /// above 1 can only ever name a rule at least as strict as 1: builds from
    /// 1.7.5 on apply 1 to it.
    pub fn from_setting(value: u8) -> Self {
        if value == 0 {
            Self::Open
        } else {
            Self::KeyProven
        }
    }

    /// Tag 2's value for this rule; 0 is written by leaving the tag out.
    pub fn setting(self) -> u8 {
        match self {
            Self::Open => 0,
            Self::KeyProven => 1,
        }
    }
}

/// Whether a signature-valid beacon from a member the roster does not hold may
/// add them.
///
/// `admission_key` is a private room's current content key; with one, only the
/// author's own proof of it will do ([`PresenceBeacon::proves_key`]). A public
/// room passes none, since its key proves nothing.
pub fn beacon_admits_newcomer(
    beacon: &PresenceBeacon,
    channel_id: &[u8; 16],
    admission_key: Option<&[u8; 32]>,
) -> bool {
    admission_key.is_none_or(|key| beacon.proves_key(channel_id, key))
}

/// Which of a room's content keys opened a frame.
///
/// [`OpenedUnder::Retired`] is every key but the head of the list: an older
/// epoch, or the original invite secret once a room has rotated. Those stay
/// readable so in-flight traffic and lagging members are not lost, but they
/// are also exactly what an evicted member still holds, so a frame opened
/// under one is read-only — it may be displayed, and may refresh a member the
/// roster already has, but it must not admit anyone or change anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenedUnder {
    Current,
    Retired,
}

/// Try `keys` in order and report which one `open` succeeded under.
///
/// `keys` is newest-first, as `channel_content_keys` builds it, so the head is
/// the key this device seals new traffic with and is the only one that counts
/// as current.
pub fn open_with_content_keys<T>(
    keys: &[[u8; 32]],
    mut open: impl FnMut(&[u8; 32]) -> Option<T>,
) -> Option<(T, OpenedUnder)> {
    keys.iter().enumerate().find_map(|(index, key)| {
        open(key).map(|value| {
            let opened = if index == 0 {
                OpenedUnder::Current
            } else {
                OpenedUnder::Retired
            };
            (value, opened)
        })
    })
}

/// Presence timestamps more than this far ahead of wall clock are dropped.
/// The DHT store's general `CLOCK_SKEW_TOLERANCE_SECS` (3600), looser than
/// the 1350 seconds (half the 45-minute TTL) a storer admits a presence
/// record under: a record that sat in the store can still carry a lying
/// `last_seen`, and that is what roster eviction sorts on.
pub const PRESENCE_MAX_FUTURE_SKEW_SECS: i64 = 3600;

/// Drop a signed presence timestamp that is unusable as `last_seen`, and
/// clamp a slightly-ahead clock so it cannot sort past honest peers.
pub fn clamp_presence_timestamp(timestamp: i64, now: i64) -> Option<i64> {
    if timestamp <= 0 || timestamp > now.saturating_add(PRESENCE_MAX_FUTURE_SKEW_SECS) {
        return None;
    }
    Some(timestamp.min(now))
}

/// A leave tombstone for our own key is ignored while we are still in
/// the room: the previous epoch's departure would otherwise delete us
/// after we re-announced under the current one.
pub fn presence_departure_applies(
    publisher: &[u8; 32],
    our_pubkey: &[u8; 32],
    in_room: bool,
) -> bool {
    !(publisher == our_pubkey && in_room)
}

/// Direct DHT unicast only with a live Noise session. A routing-table
/// contact (including HandshakeStarted / replacement cache) is not
/// delivery; those neighbors still go through overlay and the WebSocket
/// outbox.
pub fn channel_fanout_uses_direct_session(has_live_session: bool) -> bool {
    has_live_session
}

/// Inbound `CHANNEL_RELAY` may be forwarded only when this node is in the
/// named room, a live Noise session already exists for the target (never a
/// replacement-cache lead we would handshake to), and — when we have a
/// roster — the target is on it.
///
/// The previous hop is a DHT overlay contact, not necessarily a member, so
/// it is not roster-checked. Relays stay off the handshake-initiating path:
/// `has_live_session` is what makes `prepare_outgoing` take the established
/// fast path instead of starting Noise_IK and re-sealing the attacker's body
/// under our identity.
pub fn inbound_channel_relay_may_forward(
    in_room: bool,
    target_on_roster: Option<bool>,
    has_live_session: bool,
) -> bool {
    if !in_room || !has_live_session {
        return false;
    }
    target_on_roster.unwrap_or(true)
}

/// XOR-closest `k` member pubkeys to `self_pub`, excluding self.
///
/// Distance is on the 16-byte IDs (`BLAKE3(pubkey)[..16]`), matching DHT
/// node IDs, so both sides independently compute the same pairing.
pub fn xor_closest_neighbors(self_pub: &[u8; 32], members: &[[u8; 32]], k: usize) -> Vec<[u8; 32]> {
    let self_id = EmberNodeId(channel_id_from_pubkey(self_pub));
    let mut ranked: Vec<([u8; 32], EmberNodeId)> = members
        .iter()
        .filter(|pk| *pk != self_pub)
        .map(|pk| {
            let id = EmberNodeId(channel_id_from_pubkey(pk));
            (*pk, self_id.distance(&id))
        })
        .collect();
    ranked.sort_by_key(|a| a.1 .0);
    ranked.truncate(k);
    ranked.into_iter().map(|(pk, _)| pk).collect()
}

/// Members either side of us in ring order that always get a gossip slot.
///
/// Two each way rather than one: a single successor and predecessor is enough
/// for connectivity on paper, but it makes the cycle depend on both of those
/// two being reachable, and it spends fewer slots on the long-range links than
/// the rest of the budget can afford. Three each way starts costing reach —
/// at 256 members it leaves too few buckets covered to cross the id space
/// inside [`CHANNEL_MSG_TTL_DEFAULT`].
pub const RING_NEIGHBORS_EACH_WAY: usize = 2;

/// Length of the common prefix of two ids, i.e. the index of the first bit
/// where they differ. 128 when they are equal.
fn xor_bucket(distance: &[u8; 16]) -> u32 {
    for (i, byte) in distance.iter().enumerate() {
        if *byte != 0 {
            return i as u32 * 8 + byte.leading_zeros();
        }
    }
    128
}

fn xor_distance(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (slot, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *slot = x ^ y;
    }
    out
}

/// Deterministic gossip neighbors: ring links for connectivity, long-range
/// links for reach.
///
/// [`xor_closest_neighbors`] cannot do this job alone, and the reason is
/// structural rather than a matter of tuning. XOR-closest-`k` is
/// *prefix-closed*: for any set of members sharing an id prefix, every member
/// of that set is nearer to each other than to any outsider, so once such a
/// set holds more than `k` members every one of their slots is spent inside it
/// and no edge ever leaves. Rooms therefore split at the top bits of the id
/// space — a 256-member room settled into roughly eighteen islands that never
/// exchanged a line — and nothing repaired it, because the fanout retry only
/// widens when fewer than `k` neighbors resolve and catch-up draws its
/// partners from the same closed set.
///
/// Two link types fix it, and both are needed:
///
/// * **Ring** — the [`RING_NEIGHBORS_EACH_WAY`] members either side of us in
///   id order, wrapping at the ends. These form a cycle through the whole
///   roster, so the graph is connected however the ids cluster. They are also
///   the only links guaranteed to be mutual — our successor's predecessor is
///   us — which matters because the rendezvous presence capability is
///   pairwise: an edge the far end does not also choose has nobody publishing
///   an address under the capability we would look up.
/// * **Long-range** — the nearest member in each XOR distance bucket,
///   shallowest bucket (furthest half of the space) first, so every slot past
///   the ring reaches a different scale. A ring on its own is connected but
///   has diameter `N / 2r`, which at 256 members is several times
///   [`CHANNEL_MSG_TTL_DEFAULT`]; these collapse it to a few hops.
///
/// Any slots still spare fall back to XOR-closest, which is what small rooms
/// use for most of their degree.
///
/// Derived only from the roster, so a member computes the same set for
/// themselves that their neighbors compute for them —
/// [`rendezvous_neighbor_targets`] relies on that to register the capability
/// the other end will look up. Callers leave out members who have signed off
/// (`channel_presence::awake_members`), which an end that has not heard of it
/// does not; the slot that differs is one that reached a closed app.
pub fn gossip_neighbors(self_pub: &[u8; 32], members: &[[u8; 32]], k: usize) -> Vec<[u8; 32]> {
    if k == 0 {
        return Vec::new();
    }
    let self_id = channel_id_from_pubkey(self_pub);
    // Sorted by id, which is the ring order. Deduped so a roster that lists a
    // member twice cannot hand the same peer two slots.
    let mut ring: Vec<([u8; 16], [u8; 32])> = members
        .iter()
        .filter(|pk| *pk != self_pub)
        .map(|pk| (channel_id_from_pubkey(pk), *pk))
        .collect();
    ring.sort_unstable();
    ring.dedup();
    let n = ring.len();
    if n == 0 {
        return Vec::new();
    }

    let mut out: Vec<[u8; 32]> = Vec::with_capacity(k);
    // Where our own id would sit: everything from here on is a successor,
    // everything before it a predecessor, both wrapping.
    let pos = ring.partition_point(|(id, _)| *id < self_id);
    for step in 0..RING_NEIGHBORS_EACH_WAY {
        for index in [(pos + step) % n, (pos + n - 1 - (step % n)) % n] {
            let pk = ring[index].1;
            if out.len() < k && !out.contains(&pk) {
                out.push(pk);
            }
        }
    }

    // One per bucket, furthest scale first, so the slots left after the ring
    // are spent crossing the id space rather than crowding around us.
    if out.len() < k {
        let mut spread: Vec<(u32, [u8; 16], [u8; 32])> = ring
            .iter()
            .map(|(id, pk)| {
                let distance = xor_distance(&self_id, id);
                (xor_bucket(&distance), distance, *pk)
            })
            .collect();
        spread.sort_unstable();
        let mut last_bucket = None;
        for (bucket, _, pk) in spread {
            if last_bucket == Some(bucket) {
                continue;
            }
            last_bucket = Some(bucket);
            if !out.contains(&pk) {
                out.push(pk);
                if out.len() == k {
                    break;
                }
            }
        }
    }

    if out.len() < k {
        for pk in xor_closest_neighbors(self_pub, members, k) {
            if !out.contains(&pk) {
                out.push(pk);
                if out.len() == k {
                    break;
                }
            }
        }
    }
    out
}

/// Gossip neighbors across joined rooms, for rendezvous capability
/// registration. Caps both the number of rooms and the degree so a large join
/// list cannot explode the heartbeat HTTP fan-out.
pub fn rendezvous_neighbor_targets(
    our_pubkey: &[u8; 32],
    members_by_channel: &[([u8; 16], Vec<[u8; 32]>)],
    max_channels: usize,
    neighbor_count: usize,
) -> Vec<([u8; 16], [u8; 32])> {
    let mut out = Vec::new();
    for (channel_id, members) in members_by_channel.iter().take(max_channels) {
        for pk in gossip_neighbors(our_pubkey, members, neighbor_count) {
            out.push((*channel_id, pk));
        }
    }
    out
}

/// Parsed `ember-channel:` invite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInvite {
    pub channel_id: [u8; 16],
    pub pubkey: [u8; 32],
    pub name: String,
    pub join_secret: [u8; 32],
    pub private: bool,
    /// Which content-key epoch `join_secret` belongs to. 0 means the invite does
    /// not say, which is true of a room that never rotated and of any invite
    /// minted before this field existed.
    ///
    /// Without it a joiner cannot tell a working invite from a stale one: their
    /// secret is current, but the room reports an epoch they have no record of,
    /// so they would be told their invite was out of date and would chase a key
    /// that was never minted for them.
    pub key_epoch: u64,
}

impl ChannelInvite {
    pub fn format(&self) -> String {
        let mut uri = format!(
            "{URI_SCHEME}{}?pk={}",
            hex::encode(self.channel_id),
            hex::encode(self.pubkey)
        );
        if !self.name.is_empty() {
            uri.push_str("&name=");
            uri.push_str(&percent_encode(&self.name));
        }
        if self.private {
            uri.push_str("&k=");
            uri.push_str(&hex::encode(self.join_secret));
            // Omitted at epoch 0 so an unrotated room's invite is unchanged.
            if self.key_epoch > 0 {
                uri.push_str("&e=");
                uri.push_str(&self.key_epoch.to_string());
            }
        }
        uri
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let rest = trimmed.strip_prefix(URI_SCHEME)?;
        let (id_hex, query) = rest.split_once('?').unwrap_or((rest, ""));
        if id_hex.len() != 32 {
            return None;
        }
        let channel_id = hex_16(id_hex)?;
        let mut pubkey = None;
        let mut name = String::new();
        let mut join_secret = None;
        let mut key_epoch = 0u64;
        let mut seen_pk = false;
        let mut seen_k = false;
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key {
                // Each at most once: a second copy would decide which room, or
                // whether it is private, by whichever came last.
                "pk" if seen_pk => return None,
                "k" if seen_k => return None,
                "pk" => {
                    seen_pk = true;
                    pubkey = hex_32(value);
                }
                // Bounded before decoding, not after. The name is the one
                // variable-length field in an invite, `percent_decode` sizes its
                // buffer from the input, and this runs on a string the user
                // pasted or an `ember-channel:` deep link handed us — so without
                // a cap the parse allocates whatever arrived, before the pubkey
                // below has established the invite is even real. Three times
                // `CHANNEL_NAME_MAX` leaves room for a fully percent-encoded name
                // (`%XX` per byte) and refuses anything that could not be one.
                "name" if value.len() <= super::dht::publish::CHANNEL_NAME_MAX * 3 => {
                    name = percent_decode(value)?
                }
                "name" => return None,
                // A secret that is there but does not parse is refused, not
                // dropped: dropping it would join a private room as public,
                // announcing the user's membership to anyone and never repaired.
                "k" => {
                    seen_k = true;
                    join_secret = Some(hex_32(value)?);
                }
                // Unparseable is the same as absent: an invite is user-pasted,
                // so a mangled epoch must not throw the whole thing away when
                // the secret itself is intact. So is an implausible one, which
                // would pin this member's epoch above every real rotation.
                "e" => {
                    key_epoch = value
                        .parse()
                        .ok()
                        .filter(|epoch| *epoch <= INVITE_KEY_EPOCH_MAX)
                        .unwrap_or(0)
                }
                _ => {}
            }
        }
        let pubkey = pubkey?;
        if channel_id_from_pubkey(&pubkey) != channel_id {
            return None;
        }
        let private = join_secret.is_some();
        let join_secret = join_secret.unwrap_or_else(|| public_join_secret(&pubkey));
        // A public room's key is derived, never rotated, so an epoch on one is
        // meaningless and is dropped rather than recorded.
        let key_epoch = if private { key_epoch } else { 0 };
        Some(Self {
            channel_id,
            pubkey,
            name,
            join_secret,
            private,
            key_epoch,
        })
    }
}

/// Highest key epoch an invite may name. A room rotates its key once per ban
/// of a member, so this is far beyond any real room.
const INVITE_KEY_EPOCH_MAX: u64 = 1_000_000;

fn hex_16(s: &str) -> Option<[u8; 16]> {
    let bytes = hex::decode(s).ok()?;
    <[u8; 16]>::try_from(bytes).ok()
}

fn hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(s).ok()?;
    <[u8; 32]>::try_from(bytes).ok()
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = from_hex_digit(bytes[i + 1])?;
                let lo = from_hex_digit(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Authenticated gossip payload carried inside [`super::dht::messages::MSG_CHANNEL_MSG`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelGossip {
    pub channel_id: [u8; 16],
    pub msg_id: [u8; 16],
    pub ttl: u8,
    pub timestamp: i64,
    pub sender_counter: u64,
    pub ciphertext: Vec<u8>,
}

// 1 was chat before it carried the author's signature. A peer still sending it
// cannot prove who wrote the line, which is exactly what the new frame exists
// to establish, so the number is retired rather than accepted alongside: were
// it still read, an impersonator would just send the old frame and the
// signature would buy nothing.
const CHAT_PLAIN_VERSION: u8 = 15;

/// Whether an opened frame is a chat line by its leading byte, without the
/// signature check `decode_channel_chat_plain` does.
pub fn is_chat_plain(bytes: &[u8]) -> bool {
    bytes.first() == Some(&CHAT_PLAIN_VERSION)
}
// 2 was unsigned moderator gossip. Same hole chat closed: the content key
// proves membership, not who sent the frame. Retired rather than accepted
// alongside, or an impersonator would just send the old frame.
const MOD_ACTION_PLAIN_VERSION: u8 = 16;
// 3 was an unsigned sync request. Retired for the same reason: a banned
// member could name someone else and be answered under an old epoch key.
const SYNC_REQUEST_PLAIN_VERSION: u8 = 18;
// 4, 5, and 8 belonged to the withdrawn broadcast-attachment path. Builds
// still running it are on the network, so the numbers stay retired rather
// than being recycled into something a stale peer would misread.
const HANDOFF_OFFER_PLAIN_VERSION: u8 = 6;
// 7 was unsigned handoff-ready. The offer is signed by the channel key; Ready
// was not, so any content-key holder who saw the flooded offer could race the
// nominee and point the DHT handoff at a successor they own.
const HANDOFF_READY_PLAIN_VERSION: u8 = 17;
/// A ready that also carries the successor key's signature over the same
/// preimage, proving the nominee holds the key it names. A new number rather
/// than a longer 17, because every build so far decodes 17 at exactly 137
/// bytes and would drop a longer one; nominees send this beside the legacy
/// frame, which is what owners on those builds still act on.
const HANDOFF_READY_PROVEN_PLAIN_VERSION: u8 = 29;
const MOD_SIG_DOMAIN: &[u8] = b"ember-channel-mod-author-v1\0";
const SYNC_SIG_DOMAIN: &[u8] = b"ember-channel-sync-author-v1\0";
const HANDOFF_READY_DOMAIN: &[u8] = b"ember-channel-handoff-ready-v1\0";
/// Revision of a line the author already sent. Signed by the same key the
/// original was, so "only the author may edit" is something every receiver
/// checks rather than something the sending client is trusted about.
const CHAT_EDIT_PLAIN_VERSION: u8 = 19;
/// One or more reactions to lines in this room. Always a batch — a live
/// reaction is a batch of one — so catch-up can carry a room's worth of
/// reactions in a frame or two instead of one datagram each.
const REACTION_PLAIN_VERSION: u8 = 20;
const EDIT_SIG_DOMAIN: &[u8] = b"ember-channel-edit-author-v1\0";
const REACTION_SIG_DOMAIN: &[u8] = b"ember-channel-reaction-author-v1\0";
const XFER_OFFER_PLAIN_VERSION: u8 = 9;
const XFER_REPLY_PLAIN_VERSION: u8 = 10;
const XFER_BLOCK_REQUEST_PLAIN_VERSION: u8 = 11;
// 12 was a block whose payload travelled in the clear, authenticated pairwise
// but encrypted only by the gossip envelope around it -- which is sealed with
// the *room's* content key. Retired rather than reused: a build still sending
// them must be refused, not misread.
const XFER_CANCEL_PLAIN_VERSION: u8 = 13;
const XFER_DONE_PLAIN_VERSION: u8 = 14;
/// A block whose payload is encrypted to the recipient alone.
const XFER_BLOCK_DATA_SEALED_VERSION: u8 = 21;
/// One or more signed presence beacons. Always a batch — a join announcement is
/// a batch of one — so the periodic digest can carry a slice of the roster in a
/// single frame rather than a datagram per member.
const PRESENCE_BEACON_PLAIN_VERSION: u8 = 22;
/// A member is (or has stopped) composing a line. Ephemeral: sent one hop to
/// members we hold a live session with, never relayed, stored, or re-served.
///
/// A new number rather than a flag on anything older because v1.6.x routes
/// by this byte alone and drops a number it does not know without scoring
/// the hop — every one of its decoders checks the byte first and the chat
/// fallthrough ends in a `debug!`. See
/// `a_typing_frame_falls_through_the_v1_6_7_dispatch_untouched`.
const TYPING_PLAIN_VERSION: u8 = 23;
// 24 was the stream frame with its ports and address in the clear, sealed only
// by the gossip envelope — the room's content key, which every member a frame
// is forwarded through holds. It never shipped in a release; retired rather
// than reused so a pre-release build's frame is dropped, not misread.
/// A transfer's QUIC port, encrypted to the other end alone. The sender sends
/// one right after its offer, and a recipient that accepts answers with its own
/// so the sender can punch toward it. A new number for the reason typing has
/// one: v1.6.x drops it without scoring the hop, keeps using the block
/// protocol, and never dials.
const XFER_STREAM_SEALED_VERSION: u8 = 25;
/// An offer encrypted to the recipient alone. v1.6.x drops the number like the
/// two above; senders from 1.7.1 to 1.7.8 that heard nothing back asked their
/// user whether to send the plain offer too ([`XFER_SEEN_PLAIN_VERSION`]).
const XFER_OFFER_SEALED_VERSION: u8 = 26;
/// A friend request from one member to another, for a recipient the friend
/// rendezvous cannot find: a current build publishes presence only to its
/// friends and to holders of its v3 friend code, and a room shows members
/// neither. Flooded, because the sender cannot tell which members reach the
/// recipient, and addressed by a tag only the two of them can compute, so the
/// members carrying it learn who is asking but not whom. A new number for the
/// reason typing has one: v1.6.x drops it without scoring the hop, and never
/// relays it.
const ROOM_FRIEND_REQUEST_PLAIN_VERSION: u8 = 27;
/// "Your sealed offer arrived and I can read it", sent the moment one does —
/// apart from Accept and Deny, which wait on a person. Still sent for senders
/// on 1.7.1 to 1.7.8: one that had not heard it (or anything else about the
/// transfer) within ten seconds asks its user whether to send the plain offer,
/// which is all v1.6.x reads and which every member it is forwarded through
/// can read too. 1.8.0 sends no plain offer, so it reads this and does nothing
/// with it; the first offer under a transfer id wins, so a recipient that read
/// both sees one prompt. v1.6.x and 1.7.0 drop the number.
const XFER_SEEN_PLAIN_VERSION: u8 = 28;
/// A request from one member of a private room to another's room library: a
/// page of a folder, a search, or a file. See [`super::room_library`].
/// Addressed and sealed to the two of them as transfer frames are, and never
/// relayed on, which is why it is not an extension frame: one of those is
/// passed on to the whole room under the chat rate. Builds before it drop the
/// number, as they drop [`TYPING_PLAIN_VERSION`].
pub const LIBRARY_REQUEST_PLAIN_VERSION: u8 = 30;
/// The answer to a [`LIBRARY_REQUEST_PLAIN_VERSION`].
pub const LIBRARY_ANSWER_PLAIN_VERSION: u8 = 31;

/// Lowest leading byte of an extension frame. Every kind from here up is laid
/// out as [`ChannelExtFrame`]: `kind || flags || sender || signature || body`.
///
/// Every kind below this was given a layout of its own, which only a build
/// that knows it can parse. One this build has never heard of fell through to
/// the chat decoder and was dropped without being passed on, so in a room of
/// mostly older members a new kind of frame reached only the newer members a
/// newer member happened to be connected to. Builds that know this layout check
/// an extension frame's author and pass it on whatever its kind, under the same
/// rules a chat line meets, so a kind added later travels through them as far
/// as chat does. Kinds 32 to 63 stay unassigned; 30 and 31 are the room
/// library's addressed frames, which nobody passes on.
pub const EXT_KIND_MIN: u8 = 64;
/// Set on an extension frame a person would have seen: a reader that does not
/// know the kind tells its user something here needs a newer Ember, rather
/// than leaving a gap they cannot see. Unset for anything with nothing to show.
pub const EXT_FLAG_DISPLAY: u8 = 0x01;
const EXT_SIG_DOMAIN: &[u8] = b"ember-channel-ext-author-v1\0";
/// `kind(1) + flags(1) + sender(32) + signature(64)`.
const EXT_HEADER_LEN: usize = 1 + 1 + 32 + 64;

/// An extension frame, its author checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelExtFrame {
    pub kind: u8,
    pub flags: u8,
    pub sender: [u8; 32],
    pub signature: [u8; 64],
    pub body: Vec<u8>,
}

impl ChannelExtFrame {
    pub fn displayable(&self) -> bool {
        self.flags & EXT_FLAG_DISPLAY != 0
    }
}

/// A chat line, version 2: an extension frame whose body is a tagged field
/// list ([`decode_chat_v2_body`]). Sent alone from 1.8.0, and beside
/// [`CHAT_PLAIN_VERSION`] from 1.7.5 to 1.7.8.
pub const EXT_KIND_CHAT_LINE: u8 = 64;
/// A revision of a line, version 2, beside [`CHAT_EDIT_PLAIN_VERSION`].
pub const EXT_KIND_CHAT_EDIT: u8 = 65;
/// A private message between two members, sealed to the recipient: see
/// [`super::room_dm`]. Never displayable: an older build has nothing to show
/// for one, and saying a line needs a newer Ember would tell every member
/// that a private message passed.
pub const EXT_KIND_PRIVATE_MESSAGE: u8 = 66;
/// A member's room library opening to a private room or closing: see
/// [`super::room_library::encode_status`]. Never displayable: there is
/// nothing to show for one, and an older build passes it on.
pub const EXT_KIND_ROOM_LIBRARY: u8 = 67;

/// Extension kinds this build reads. A kind is added here by the build that
/// first gives it a meaning, and every build before that passes it on and, if
/// it is displayable, says so.
const UNDERSTOOD_EXT_KINDS: &[u8] = &[
    EXT_KIND_CHAT_LINE,
    EXT_KIND_CHAT_EDIT,
    EXT_KIND_PRIVATE_MESSAGE,
    EXT_KIND_ROOM_LIBRARY,
];

/// The most an extension frame's body can hold and still go out in one
/// datagram, inside a gossip envelope, wrapped for an overlay relay hop too:
/// a firewalled member is reached only that way.
pub const EXT_BODY_MAX_BYTES: usize = super::dht::messages::MAX_DELIVERABLE_PAYLOAD
    - CHANNEL_RELAY_ENVELOPE_HEADER
    - GOSSIP_HEADER_LEN
    - GOSSIP_ENVELOPE_OVERHEAD
    - EXT_HEADER_LEN;

pub fn ext_kind_understood(kind: u8) -> bool {
    UNDERSTOOD_EXT_KINDS.contains(&kind)
}

/// What an extension frame's author signs: the same room, id and time binding
/// a chat line's signature has, and the kind and flags too, so neither can be
/// changed by a member passing the frame on.
fn ext_sig_preimage(
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    kind: u8,
    flags: u8,
    sender: &[u8; 32],
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(EXT_SIG_DOMAIN.len() + 16 + 16 + 8 + 2 + 32 + body.len());
    out.extend_from_slice(EXT_SIG_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(sender);
    out.extend_from_slice(body);
    out
}

/// Build an extension frame. `None` for a kind below [`EXT_KIND_MIN`], which
/// belongs to a layout of its own.
#[cfg(test)]
pub fn encode_channel_ext_frame(
    signing_key: &SigningKey,
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    kind: u8,
    flags: u8,
    body: &[u8],
) -> Option<Vec<u8>> {
    if kind < EXT_KIND_MIN {
        return None;
    }
    let sender = signing_key.verifying_key().to_bytes();
    let signature = ext_author_signature(signing_key, channel_id, msg_id, timestamp, kind, flags, body);
    Some(encode_channel_ext_frame_presigned(kind, flags, &sender, &signature, body))
}

/// The author's signature over an extension frame, made apart from the frame
/// so it can be kept with the stored copy and replayed on a catch-up.
pub fn ext_author_signature(
    signing_key: &SigningKey,
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    kind: u8,
    flags: u8,
    body: &[u8],
) -> [u8; 64] {
    let sender = signing_key.verifying_key().to_bytes();
    crypto::sign(
        signing_key,
        &ext_sig_preimage(channel_id, msg_id, timestamp, kind, flags, &sender, body),
    )
}

/// Rebuild an extension frame around a signature its author already made.
/// The caller keeps `kind` at [`EXT_KIND_MIN`] or above.
pub fn encode_channel_ext_frame_presigned(
    kind: u8,
    flags: u8,
    sender: &[u8; 32],
    signature: &[u8; 64],
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(EXT_HEADER_LEN + body.len());
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(sender);
    out.extend_from_slice(signature);
    out.extend_from_slice(body);
    out
}

/// Read an extension frame, or nothing if it is not one or its author cannot
/// be proved. Unknown flag bits are kept, not refused: they are signed, and a
/// later build may give them a meaning.
pub fn decode_channel_ext_frame(
    bytes: &[u8],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
) -> Option<ChannelExtFrame> {
    if bytes.len() < EXT_HEADER_LEN || bytes[0] < EXT_KIND_MIN {
        return None;
    }
    let kind = bytes[0];
    let flags = bytes[1];
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[2..34]);
    let mut signature = [0u8; 64];
    signature.copy_from_slice(&bytes[34..98]);
    let body = &bytes[EXT_HEADER_LEN..];
    let author = crypto::verifying_key_from_bytes(&sender)?;
    if !crypto::verify(
        &author,
        &ext_sig_preimage(channel_id, msg_id, timestamp, kind, flags, &sender, body),
        &signature,
    ) {
        return None;
    }
    Some(ChannelExtFrame {
        kind,
        flags,
        sender,
        signature,
        body: body.to_vec(),
    })
}

/// Flags on every v2 chat frame this build sends. Displayable, since the frame
/// goes out alone: builds from 1.7.2 to 1.7.4, which cannot read the kind,
/// count it as a line needing a newer Ember. 1.7.5 to 1.7.8 sent it unflagged,
/// beside a chat line ([`CHAT_PLAIN_VERSION`], 15) or edit
/// ([`CHAT_EDIT_PLAIN_VERSION`], 19) that showed it there; 15 and 19 are still
/// read from members on those builds.
pub const CHAT_V2_FLAGS: u8 = EXT_FLAG_DISPLAY;

/// Version of a v2 chat body. A later version keeps the framing, so a reader
/// that knows only this one reads its fields the same way.
pub const CHAT_V2_BODY_VERSION: u8 = 1;
/// The line's id: for a line, its `msg_id`, which a legacy twin travels under
/// and, from 1.8.0, the frame itself; for a revision, the line revised. 16
/// bytes.
const CHAT_V2_TAG_LINE: u8 = 1;
/// The text, UTF-8, without any reply trailer. Emoji joiners are kept.
const CHAT_V2_TAG_TEXT: u8 = 2;
/// The id of the line this one replies to, 16 bytes; absent for a line that
/// is not a reply. Stands in for the tag-character trailer the legacy text
/// carries ([`with_reply_trailer`]).
const CHAT_V2_TAG_REPLY: u8 = 3;

/// What being a reply adds to a v2 chat frame: the reply field, `tag(1) ||
/// len(2) || parent(16)`. The legacy frame carried the parent as a trailer
/// of [`REPLY_TRAILER_BYTES`] instead, which is why a reply left far less room
/// while that frame went out. Held by the frontend as `REPLY_REFERENCE_BYTES`
/// in `src/lib/api/channels.ts`, which the line limit test checks.
#[cfg(test)]
pub const CHAT_V2_REPLY_BYTES: usize = 3 + 16;
/// A revision's original send time, `i64`. The revision's own time is the
/// envelope's, which the frame's signature binds.
const CHAT_V2_TAG_ORIGINAL_TS: u8 = 4;

/// Most bytes a line's text may take as stored, reply trailer included: what
/// every receiver, older builds too, holds a chat line to.
pub const CHAT_TEXT_MAX_BYTES: usize = 4096;

/// The `(tag, value)` fields of `version(1) || (tag(1) || len(2) || value)*`,
/// or `None` unless they fill `bytes` exactly, in ascending tag order without
/// repeats, behind a version that is not 0.
///
/// The framing of the room settings record's `extra`, shared so the two cannot
/// drift apart. Checking each known tag's value is left to the caller; an
/// unknown tag comes back for the caller to skip.
pub fn tagged_fields(bytes: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let (&version, mut rest) = bytes.split_first()?;
    if version == 0 {
        return None;
    }
    let mut fields: Vec<(u8, &[u8])> = Vec::new();
    while !rest.is_empty() {
        let header = rest.get(..3)?;
        let tag = header[0];
        let len = u16::from_le_bytes([header[1], header[2]]) as usize;
        let value = rest.get(3..3 + len)?;
        if fields.last().is_some_and(|(prev, _)| tag <= *prev) {
            return None;
        }
        fields.push((tag, value));
        rest = &rest[3 + len..];
    }
    Some(fields)
}

fn push_tagged_field(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Option<()> {
    out.push(tag);
    out.extend_from_slice(&u16::try_from(value.len()).ok()?.to_le_bytes());
    out.extend_from_slice(value);
    Some(())
}

/// What a v2 chat body says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatV2Body {
    pub line_id: [u8; 16],
    pub text: String,
    pub reply_to: Option<[u8; 16]>,
    /// Revisions only.
    pub original_timestamp: Option<i64>,
}

impl ChatV2Body {
    /// The text as a line is stored and as a legacy twin is signed: the body,
    /// then the reply trailer when there is a parent.
    pub fn stored_text(&self) -> String {
        with_reply_trailer(&self.text, self.reply_to.as_ref())
    }
}

/// A v2 line or revision body, tags ascending. `None` for a text too long for
/// its length field, which no caller sends.
pub fn encode_chat_v2_body(body: &ChatV2Body) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(1 + 3 + 16 + 3 + body.text.len() + 3 + 16 + 3 + 8);
    out.push(CHAT_V2_BODY_VERSION);
    push_tagged_field(&mut out, CHAT_V2_TAG_LINE, &body.line_id)?;
    push_tagged_field(&mut out, CHAT_V2_TAG_TEXT, body.text.as_bytes())?;
    if let Some(parent) = body.reply_to {
        push_tagged_field(&mut out, CHAT_V2_TAG_REPLY, &parent)?;
    }
    if let Some(original) = body.original_timestamp {
        push_tagged_field(&mut out, CHAT_V2_TAG_ORIGINAL_TS, &original.to_le_bytes())?;
    }
    Some(out)
}

/// Read a v2 chat body of `kind`, or nothing if it is malformed: framing that
/// does not fill it exactly, a known tag whose value is not its layout, a
/// field the kind needs missing, a text that itself ends in a reply trailer,
/// which would read as a reply once stored, or a text and parent that do not
/// read alike in both forms ([`chat_v2_text_reads_alike`]). Unknown tags are
/// skipped.
///
/// A known tag is held to its layout in every version and in both kinds, as
/// the settings record's tags are; a later build that needs another layout
/// takes another tag.
pub fn decode_chat_v2_body(kind: u8, body: &[u8]) -> Option<ChatV2Body> {
    let (mut line_id, mut text, mut reply_to, mut original_timestamp) = (None, None, None, None);
    for (tag, value) in tagged_fields(body)? {
        match tag {
            CHAT_V2_TAG_LINE => line_id = Some(<[u8; 16]>::try_from(value).ok()?),
            CHAT_V2_TAG_TEXT => text = Some(std::str::from_utf8(value).ok()?.to_string()),
            CHAT_V2_TAG_REPLY => reply_to = Some(<[u8; 16]>::try_from(value).ok()?),
            CHAT_V2_TAG_ORIGINAL_TS => {
                original_timestamp = Some(i64::from_le_bytes(<[u8; 8]>::try_from(value).ok()?));
            }
            _ => {}
        }
    }
    let text = text?;
    if split_reply_trailer(&text).1.is_some() || !chat_v2_text_reads_alike(&text, reply_to.as_ref()) {
        return None;
    }
    let original_timestamp = match kind {
        EXT_KIND_CHAT_LINE => None,
        EXT_KIND_CHAT_EDIT => Some(original_timestamp?),
        _ => return None,
    };
    Some(ChatV2Body {
        line_id: line_id?,
        text,
        reply_to,
        original_timestamp,
    })
}

/// A v2 chat frame as kept beside the line it carries, so a catch-up can put
/// the author's bytes back on the wire: its own envelope id and signed time,
/// which its signature binds, and everything the frame carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatV2Frame {
    pub kind: u8,
    pub flags: u8,
    pub frame_id: [u8; 16],
    pub signed_at: i64,
    pub signature: [u8; 64],
    pub body: Vec<u8>,
}

impl ChatV2Frame {
    /// The plaintext to seal, for its author `sender`.
    pub fn plain(&self, sender: &[u8; 32]) -> Vec<u8> {
        encode_channel_ext_frame_presigned(self.kind, self.flags, sender, &self.signature, &self.body)
    }
}

/// The text a legacy twin (15 or 19) carries for a line stored as `stored`
/// from a v2 frame: the same body and trailer with the emoji joiners taken out,
/// which is what 1.7.5 to 1.7.8 senders signed theirs over.
///
/// Receivers hold the pair to it, whichever arrives first: a v2 frame replaces
/// the stored text of its legacy twin only when this gives back the twin's
/// text, and a legacy twin's signature is kept beside a v2 row only then too.
/// So a row never holds two forms that say different things, and its legacy
/// text is always this.
pub fn chat_legacy_text(stored: &str) -> String {
    let (body, parent) = split_reply_trailer(stored);
    with_reply_trailer(
        &crate::security::without_message_text_joiners(body),
        parent.as_ref(),
    )
}

/// Whether a v2 text and its parent (tag 3) read alike in both forms: stored
/// ([`ChatV2Body::stored_text`]) and as the legacy twin carries it
/// ([`chat_legacy_text`]), each names `reply_to` as its parent, or none, and
/// leaves a body that is not empty.
///
/// An emoji joiner after a reply trailer hides it from the v2 reader alone,
/// and a body of joiners alone leaves the legacy twin a bare trailer, which
/// builds before this one read as no reply. Tag characters are not refused as
/// such: subdivision flags are spelled with them.
pub fn chat_v2_text_reads_alike(text: &str, reply_to: Option<&[u8; 16]>) -> bool {
    let stored = with_reply_trailer(text, reply_to);
    let legacy = chat_legacy_text(&stored);
    let (body, parent) = split_reply_trailer(&stored);
    let (legacy_body, legacy_parent) = split_reply_trailer(&legacy);
    !body.is_empty()
        && !legacy_body.is_empty()
        && parent.as_ref() == reply_to
        && legacy_parent.as_ref() == reply_to
}

/// The body a line or revision goes out as in its v2 frame: what was typed,
/// sanitised as a receiver would ([`crate::security::sanitize_message_text`],
/// which keeps emoji joiners) with any pasted trailer dropped. `legacy_body`
/// is the body a legacy frame would carry, from
/// [`crate::security::sanitize_outgoing_message_text`].
///
/// `legacy_body` itself when the kept text would not pair with it
/// ([`chat_legacy_text`]), would not read alike in both forms
/// ([`chat_v2_text_reads_alike`]) or would not fit [`CHAT_TEXT_MAX_BYTES`];
/// that costs only the joiners. Every v2 reader drops a frame that does not
/// read alike, and pairing keeps the row this build stores like one a 1.7.x
/// author sent in both forms. `legacy_body` is not empty, joiner-free and has
/// its trailers stripped, so it reads alike itself.
pub fn chat_v2_outgoing_text(typed: &str, legacy_body: &str, parent: Option<&[u8; 16]>) -> String {
    let legacy = with_reply_trailer(legacy_body, parent);
    crate::security::sanitize_message_text(typed)
        .map(|kept| strip_reply_trailers(&kept).to_string())
        .filter(|kept| {
            let stored = with_reply_trailer(kept, parent);
            chat_v2_text_reads_alike(kept, parent)
                && stored.len() <= CHAT_TEXT_MAX_BYTES
                && chat_legacy_text(&stored) == legacy
        })
        .unwrap_or_else(|| legacy_body.to_string())
}

/// One line or revision as this device sends and stores it: its v2 frame.
#[derive(Debug, Clone)]
pub struct OutgoingChat {
    pub v2: ChatV2Frame,
    /// The text to store: the v2 body with its reply trailer.
    pub stored_text: String,
}

/// The v2 frame of a line the local user sends, under the line's own id, so a
/// line's delivery is settled by the one frame that carries it.
///
/// `v2_text` is the body from [`chat_v2_outgoing_text`]. `None` for a text too
/// long for the body's length field, which the callers' own cap rules out.
pub fn outgoing_chat_line(
    signing_key: &SigningKey,
    channel_id: &[u8; 16],
    line_id: &[u8; 16],
    timestamp: i64,
    v2_text: &str,
    parent: Option<&[u8; 16]>,
) -> Option<OutgoingChat> {
    sign_chat_v2_frame(
        signing_key,
        channel_id,
        *line_id,
        timestamp,
        CHAT_V2_FLAGS,
        ChatV2Body {
            line_id: *line_id,
            text: v2_text.to_string(),
            reply_to: parent.copied(),
            original_timestamp: None,
        },
    )
}

/// The v2 frame of a revision the local user makes of `target`, sent at
/// `original_timestamp`, under an envelope id of its own: a revision has no
/// id of its own to share.
pub fn outgoing_chat_edit(
    signing_key: &SigningKey,
    channel_id: &[u8; 16],
    target: &[u8; 16],
    original_timestamp: i64,
    edited_at: i64,
    v2_text: &str,
    parent: Option<&[u8; 16]>,
) -> Option<OutgoingChat> {
    let mut frame_id = [0u8; 16];
    OsRng.fill_bytes(&mut frame_id);
    sign_chat_v2_frame(
        signing_key,
        channel_id,
        frame_id,
        edited_at,
        CHAT_V2_FLAGS,
        ChatV2Body {
            line_id: *target,
            text: v2_text.to_string(),
            reply_to: parent.copied(),
            original_timestamp: Some(original_timestamp),
        },
    )
}

/// `body` as a v2 frame of its kind (a line, or a revision when it carries an
/// original time), signed under `frame_id` at `signed_at`.
fn sign_chat_v2_frame(
    signing_key: &SigningKey,
    channel_id: &[u8; 16],
    frame_id: [u8; 16],
    signed_at: i64,
    flags: u8,
    body: ChatV2Body,
) -> Option<OutgoingChat> {
    let kind = if body.original_timestamp.is_some() {
        EXT_KIND_CHAT_EDIT
    } else {
        EXT_KIND_CHAT_LINE
    };
    let stored_text = body.stored_text();
    let body = encode_chat_v2_body(&body)?;
    let signature = ext_author_signature(signing_key, channel_id, &frame_id, signed_at, kind, flags, &body);
    Some(OutgoingChat {
        v2: ChatV2Frame {
            kind,
            flags,
            frame_id,
            signed_at,
            signature,
            body,
        },
        stored_text,
    })
}

/// A line or revision as 1.7.5 to 1.7.8 send it, for tests of reading what a
/// member on one of them still sends: the legacy frame (15 or 19), its
/// plaintext with the author's signature in it, and beside it the v2 frame,
/// unflagged so builds from 1.7.2 to 1.7.4 did not count a line their legacy
/// twin already showed, and under an envelope id of its own. Every build drops
/// a frame whose `msg_id` it has seen, so a build before 1.7.5 that met a v2
/// frame under the line's id first would have dropped the legacy line as a
/// duplicate; the line's id rides inside the signed body instead.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct OutgoingChat17 {
    pub legacy: (Vec<u8>, [u8; 64]),
    pub v2: ChatV2Frame,
    pub stored_text: String,
}

/// A line as 1.7.5 to 1.7.8 send it ([`OutgoingChat17`]). `legacy_text` is
/// the legacy frame's text, trailer included.
#[cfg(test)]
pub fn outgoing_chat_line_1_7(
    signing_key: &SigningKey,
    channel_id: &[u8; 16],
    line_id: &[u8; 16],
    timestamp: i64,
    legacy_text: &str,
    v2_text: &str,
    parent: Option<&[u8; 16]>,
) -> Option<OutgoingChat17> {
    let sender = signing_key.verifying_key().to_bytes();
    let sig = chat_author_signature(signing_key, &sender, channel_id, line_id, timestamp, legacy_text);
    let mut frame_id = [0u8; 16];
    OsRng.fill_bytes(&mut frame_id);
    let chat = sign_chat_v2_frame(
        signing_key,
        channel_id,
        frame_id,
        timestamp,
        0,
        ChatV2Body {
            line_id: *line_id,
            text: v2_text.to_string(),
            reply_to: parent.copied(),
            original_timestamp: None,
        },
    )?;
    Some(OutgoingChat17 {
        legacy: (encode_channel_chat_plain_presigned(&sender, &sig, legacy_text), sig),
        v2: chat.v2,
        stored_text: chat.stored_text,
    })
}

/// A revision as 1.7.5 to 1.7.8 send it; see [`outgoing_chat_line_1_7`].
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn outgoing_chat_edit_1_7(
    signing_key: &SigningKey,
    channel_id: &[u8; 16],
    target: &[u8; 16],
    original_timestamp: i64,
    edited_at: i64,
    legacy_text: &str,
    v2_text: &str,
    parent: Option<&[u8; 16]>,
) -> Option<OutgoingChat17> {
    let sender = signing_key.verifying_key().to_bytes();
    let sig = edit_author_signature(
        signing_key,
        &sender,
        channel_id,
        target,
        original_timestamp,
        edited_at,
        legacy_text,
    );
    let mut frame_id = [0u8; 16];
    OsRng.fill_bytes(&mut frame_id);
    let chat = sign_chat_v2_frame(
        signing_key,
        channel_id,
        frame_id,
        edited_at,
        0,
        ChatV2Body {
            line_id: *target,
            text: v2_text.to_string(),
            reply_to: parent.copied(),
            original_timestamp: Some(original_timestamp),
        },
    )?;
    Some(OutgoingChat17 {
        legacy: (
            encode_channel_chat_edit_presigned(&sender, target, original_timestamp, edited_at, &sig, legacy_text),
            sig,
        ),
        v2: chat.v2,
        stored_text: chat.stored_text,
    })
}

/// Which of a line's two frames a receiver is charging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatForm {
    /// Chat line 15 or edit 19.
    Legacy,
    /// Kind 64 or 65.
    V2,
}

/// Most lines remembered as paid for by one form, waiting on the other.
pub const CHAT_TWIN_CREDITS_CAP: usize = 4096;

/// How long one form's credit waits for the other. A sender hands both
/// frames to the network together and every hop passes them on in that
/// order, so honest twins arrive back to back; a credit left longer could
/// only be banked and spent in a burst.
pub const CHAT_TWIN_CREDIT_TTL: Duration = Duration::from_secs(5);

/// Lines whose author has paid for one form, so the other rides free.
///
/// One credit per line and revision, keyed by the time both forms sign, spent
/// by the other form only and only within [`CHAT_TWIN_CREDIT_TTL`]: a third
/// frame naming the same line is charged like any other, so an author cannot
/// turn one line into a stream of v2 frames under fresh envelope ids.
#[derive(Debug, Default)]
pub struct ChatTwinCredits {
    paid: HashMap<[u8; 16], (ChatForm, Instant)>,
    order: VecDeque<([u8; 16], Instant)>,
}

impl ChatTwinCredits {
    /// A line or revision by its author: `revision` is 0 for the line itself
    /// and the revision's time for an edit, and `signed_at` the time both
    /// forms sign, the line's send time (the legacy envelope's, the v2
    /// frame's) or the revision's `edited_at`.
    pub fn key(
        channel_id: &[u8; 16],
        author: &[u8; 32],
        line_id: &[u8; 16],
        revision: i64,
        signed_at: i64,
    ) -> [u8; 16] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ember-channel-chat-twin\0");
        hasher.update(channel_id);
        hasher.update(author);
        hasher.update(line_id);
        hasher.update(&revision.to_le_bytes());
        hasher.update(&signed_at.to_le_bytes());
        let mut key = [0u8; 16];
        key.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
        key
    }

    /// Spend the credit the other form left, if there is one and it is not
    /// stale.
    fn take(&mut self, key: &[u8; 16], form: ChatForm, now: Instant) -> bool {
        match self.paid.get(key) {
            Some(&(paid, at)) if paid != form => {
                self.paid.remove(key);
                now.saturating_duration_since(at) <= CHAT_TWIN_CREDIT_TTL
            }
            _ => false,
        }
    }

    fn note_paid(&mut self, key: [u8; 16], form: ChatForm, now: Instant) {
        self.paid.insert(key, (form, now));
        self.order.push_back((key, now));
        while let Some(&(oldest, at)) = self.order.front() {
            if self.order.len() <= CHAT_TWIN_CREDITS_CAP
                && now.saturating_duration_since(at) <= CHAT_TWIN_CREDIT_TTL
            {
                break;
            }
            self.order.pop_front();
            if self.paid.get(&oldest).is_some_and(|&(_, paid_at)| paid_at == at) {
                self.paid.remove(&oldest);
            }
        }
    }
}

/// [`author_gossip_allow`] for one form of a line or revision: the two forms
/// of it count once against the author, whichever arrives first, when they
/// sign the same time `signed_at` (see [`ChatTwinCredits::key`]) and arrive
/// within [`CHAT_TWIN_CREDIT_TTL`] of each other.
///
/// A line's legacy frame may travel under any `msg_id`, so a line leaves or
/// spends a credit only when its id binds its author at `signed_at`
/// ([`chat_msg_id_binds`]), as every id minted beside a v2 frame does. Any
/// other line is charged on its own.
#[allow(clippy::too_many_arguments)]
pub fn chat_author_allow(
    seen: &mut HashMap<([u8; 16], [u8; 32]), VecDeque<Instant>>,
    credits: &mut ChatTwinCredits,
    channel_id: [u8; 16],
    author: &[u8; 32],
    line_id: &[u8; 16],
    revision: i64,
    signed_at: i64,
    form: ChatForm,
    now: Instant,
) -> bool {
    let twinned = revision != 0 || chat_msg_id_binds(&channel_id, line_id, author, signed_at);
    if !twinned {
        return author_gossip_allow(seen, channel_id, author, now);
    }
    let key = ChatTwinCredits::key(&channel_id, author, line_id, revision, signed_at);
    if credits.take(&key, form, now) {
        return true;
    }
    if !author_gossip_allow(seen, channel_id, author, now) {
        return false;
    }
    credits.note_paid(key, form, now);
    true
}
/// Lines and revisions one room takes from senders not on its roster, all of
/// them together, in [`STRANGER_LINES_WINDOW`].
///
/// The limit per author stops nobody who mints a key a line, which costs
/// nothing in a public room. Two a second leaves a newcomer whose arrival has
/// not reached us, and a room past its roster's cap, enough to talk.
pub const STRANGER_LINES_PER_WINDOW: usize = 20;
pub const STRANGER_LINES_WINDOW: Duration = Duration::from_secs(10);

/// Whether a line or revision from a sender not on the roster is within its
/// room's budget, charging it if so. `credits` is apart from the ones
/// [`chat_author_allow`] keeps; the two forms of a line count once here too.
#[allow(clippy::too_many_arguments)]
pub fn stranger_line_allow(
    times: &mut VecDeque<Instant>,
    credits: &mut ChatTwinCredits,
    channel_id: [u8; 16],
    author: &[u8; 32],
    line_id: &[u8; 16],
    revision: i64,
    signed_at: i64,
    form: ChatForm,
    now: Instant,
) -> bool {
    let twinned = revision != 0 || chat_msg_id_binds(&channel_id, line_id, author, signed_at);
    let key = ChatTwinCredits::key(&channel_id, author, line_id, revision, signed_at);
    if twinned && credits.take(&key, form, now) {
        return true;
    }
    if !rate_window_allow(times, now, STRANGER_LINES_WINDOW, STRANGER_LINES_PER_WINDOW) {
        return false;
    }
    if twinned {
        credits.note_paid(key, form, now);
    }
    true
}
const TYPING_SIG_DOMAIN: &[u8] = b"ember-channel-typing-author-v1\0";
const PRESENCE_BEACON_SIG_DOMAIN: &[u8] = b"ember-channel-presence-beacon-v1\0";
const MOD_ACTION_BAN: u8 = 1;
const MOD_ACTION_UNBAN: u8 = 0;
const PRESENCE_EXTRA_ENC_VERSION: u8 = 1;
const PRESENCE_NICK_PAD: usize = 64;
/// Where a sealed presence carries its member's language wire id: the last
/// byte of the nickname pad. Builds before it zero-fill the pad and read only
/// `nick_len` bytes of it, so they write "none" here and ignore what we write.
/// Unused when a nickname fills the whole pad; a Channel username never does.
const PRESENCE_LANGUAGE_AT: usize = 33 + PRESENCE_NICK_PAD - 1;
/// The member's second language, in the pad byte before the first, which
/// builds before it zero-fill and never read, as they do the first's.
const PRESENCE_LANGUAGE2_AT: usize = PRESENCE_LANGUAGE_AT - 1;
const PRESENCE_EXTRA_AAD: &[u8] = b"ember-channel-presence-extra-v1\0";
/// Encrypted private extra: version + nonce + tag + noise + nick_len + pad.
pub const PRESENCE_EXTRA_ENC_LEN: usize =
    1 + GOSSIP_NONCE_LEN + GOSSIP_TAG_LEN + 32 + 1 + PRESENCE_NICK_PAD;
/// A private presence extra signed by the member's per-room pseudonym
/// ([`presence_pseudonym`]), carrying the member's own key and its binding.
pub const PRESENCE_EXTRA_V2_VERSION: u8 = 2;
const PRESENCE_EXTRA_V2_AAD: &[u8] = b"ember-channel-presence-extra-v2\0";
const PRESENCE_BINDING_DOMAIN: &[u8] = b"ember-channel-presence-binding-v2\0";
/// v1's plaintext, then `member_pubkey(32) || binding_signature(64)`.
const PRESENCE_V2_PLAIN_LEN: usize = 32 + 1 + PRESENCE_NICK_PAD + 32 + 64;
/// `version + nonce + tag + plaintext`: 234 bytes.
pub const PRESENCE_EXTRA_V2_LEN: usize =
    1 + GOSSIP_NONCE_LEN + GOSSIP_TAG_LEN + PRESENCE_V2_PLAIN_LEN;

/// What the author's signature covers.
///
/// The room binding is the point. Every member holds the content key, so the
/// AEAD proves only that a line came from *somebody* in the room, and the
/// `sender` beside it was until now an unauthenticated claim any member could
/// fill in with another member's key. Signing the text alone would fix the
/// author and leave the context forgeable: the same signed line could be
/// replayed into a different room, or re-dated, or re-wrapped under a fresh
/// `msg_id` to slip past the duplicate filter and repeat somebody's words back
/// at the room. All four are therefore inside the preimage.
fn chat_sig_preimage(
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    sender_pubkey: &[u8; 32],
    text: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHAT_SIG_DOMAIN.len() + 16 + 16 + 8 + 32 + text.len());
    out.extend_from_slice(CHAT_SIG_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(sender_pubkey);
    out.extend_from_slice(text.as_bytes());
    out
}

/// The author's signature over a chat line.
///
/// A signature rather than the pairwise MAC transfers use, because chat is
/// one-to-many and every member has to verify the same bytes. The 64 bytes are
/// affordable here for the reason they were not on a transfer block: a chat
/// line is nowhere near the unfragmented datagram budget.
///
/// Produced separately from the frame so a 1.7.x sender could keep it with its
/// stored copy of the message, which is what lets the row be re-served on a
/// catch-up. This build sends no legacy frame, so only tests sign one.
#[cfg(test)]
pub fn chat_author_signature(
    signing_key: &SigningKey,
    sender_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    text: &str,
) -> [u8; 64] {
    crypto::sign(
        signing_key,
        &chat_sig_preimage(channel_id, msg_id, timestamp, sender_pubkey, text),
    )
}

/// Rebuild a chat frame around a signature its author already made.
///
/// History catch-up re-serves lines somebody else wrote, and only they could
/// have signed one. Replaying the original is what makes a re-serve worth
/// trusting; minting a fresh signature here would be precisely the
/// impersonation the frame exists to rule out.
pub fn encode_channel_chat_plain_presigned(
    sender_pubkey: &[u8; 32],
    signature: &[u8; 64],
    text: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 64 + text.len());
    out.push(CHAT_PLAIN_VERSION);
    out.extend_from_slice(sender_pubkey);
    out.extend_from_slice(signature);
    out.extend_from_slice(text.as_bytes());
    out
}

/// Recover the author of a chat line, or nothing if it cannot be proved.
///
/// Returns `None` for an unsigned line as well as a badly signed one. Accepting
/// unsigned chat would leave the forgery it exists to close wide open, since an
/// impersonator would simply send the older frame; the version byte moved for
/// the same reason, so a build that cannot sign is not silently trusted.
///
/// The signature comes back with the text so a receiver can keep it and re-serve
/// the line later without being able to author one.
pub fn decode_channel_chat_plain(
    bytes: &[u8],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
) -> Option<([u8; 32], String, [u8; 64])> {
    if bytes.len() < 1 + 32 + 64 || bytes[0] != CHAT_PLAIN_VERSION {
        return None;
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&bytes[1..33]);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&bytes[33..97]);
    let text = std::str::from_utf8(&bytes[97..]).ok()?.to_string();
    let author = crypto::verifying_key_from_bytes(&pk)?;
    if !crypto::verify(
        &author,
        &chat_sig_preimage(channel_id, msg_id, timestamp, &pk, &text),
        &sig,
    ) {
        return None;
    }
    Some((pk, text, sig))
}

/// Opens the reply trailer: U+E0001 LANGUAGE TAG.
///
/// Deprecated since Unicode 5.1 and never part of an emoji tag sequence, so no
/// text a person types — including a subdivision flag, whose tags run
/// U+E0020..U+E007F — can end in this by accident.
const REPLY_TRAILER_LEAD: char = '\u{E0001}';
/// U+E0072 TAG LATIN SMALL LETTER R. Names the one trailer there is, and leaves
/// the other tag letters free for a later signed field to use the same way.
const REPLY_TRAILER_KIND: char = '\u{E0072}';
/// Tag characters mirror printable ASCII at this offset: U+E0030 is tag `0`.
const TAG_BASE: u32 = 0xE0000;
/// Lead, kind, and the parent's 16-byte id as 32 lowercase hex digits.
pub const REPLY_TRAILER_CHARS: usize = 2 + 32;
/// Every tag character is four bytes of UTF-8, and the byte count is what the
/// 4096-byte message cap measures — so a reply leaves this much less room.
pub const REPLY_TRAILER_BYTES: usize = REPLY_TRAILER_CHARS * 4;

/// The chat text a reply is signed and sent as: `body` followed, when this is a
/// reply, by the parent's id written in Unicode tag characters.
///
/// Why the reference rides inside the text rather than beside it. The chat
/// frame is `version || sender || signature || text`, with the text running to
/// the end of the frame and the signature covering all of it
/// ([`chat_sig_preimage`]); the edit frame is built the same way. There is no
/// spare field, no flags byte, and no room after the text — anything appended
/// *is* text to every build that exists. That leaves three ways to carry a
/// signed reference, and this is the only one that keeps both properties asked
/// of it:
///
/// * a new frame version would be signed, but every v1.6 build drops frames it
///   does not know ([`decode_channel_chat_plain`] refuses any other version
///   byte), so a reply would simply never appear for them;
/// * a separate annotation frame beside an ordinary line would keep the line
///   readable, but a relay could drop the annotation on its own, catch-up would
///   have to carry a second kind of row, and every reply would spend two frames
///   of its author's rate allowance;
/// * inside the signed text, the reference is covered by the same signature as
///   the words, cannot be stripped or retargeted without breaking it, and is
///   re-served byte-for-byte by every member, old or new, who stores the line.
///
/// Tag characters make the third one invisible to builds that know nothing of
/// it. They are default-ignorable code points — rendered as nothing, not as a
/// missing-glyph box — with neutral bidi class, and none of them is removed by
/// [`crate::security::sanitize_chat_text`] on either side of the wire, which
/// matters because a line whose text changes under sanitising loses its
/// signature on receipt. A v1.6 build therefore verifies the line, stores it,
/// re-serves it, and draws exactly the body. What it cannot help is that the
/// invisible characters come along if someone copies the line out of it.
pub fn with_reply_trailer(body: &str, parent: Option<&[u8; 16]>) -> String {
    let Some(parent) = parent else {
        return body.to_string();
    };
    let mut out = String::with_capacity(body.len() + REPLY_TRAILER_BYTES);
    out.push_str(body);
    out.push(REPLY_TRAILER_LEAD);
    out.push(REPLY_TRAILER_KIND);
    for digit in hex::encode(parent).bytes() {
        out.push(tag_char(digit));
    }
    out
}

fn tag_char(ascii: u8) -> char {
    char::from_u32(TAG_BASE + u32::from(ascii)).unwrap_or(REPLY_TRAILER_LEAD)
}

/// `text` without its reply trailer, and the parent it named.
///
/// Strict on purpose: exactly one trailer, at the very end, in lowercase hex,
/// after a non-empty body. That is the form [`with_reply_trailer`] writes, so a
/// parsed reference always re-encodes to the bytes it came from, and anything
/// looser — upper-case digits, a trailer mid-text, a bare trailer with nothing
/// to reply with — is left as the ordinary (invisible) text it would be to an
/// older build.
pub fn split_reply_trailer(text: &str) -> (&str, Option<[u8; 16]>) {
    let mut tail = text.char_indices().rev().take(REPLY_TRAILER_CHARS);
    let mut digits = [0u8; 32];
    for slot in digits.iter_mut().rev() {
        let Some((_, c)) = tail.next() else {
            return (text, None);
        };
        let ascii = (c as u32).wrapping_sub(TAG_BASE);
        match u8::try_from(ascii) {
            Ok(b @ (b'0'..=b'9' | b'a'..=b'f')) => *slot = b,
            _ => return (text, None),
        }
    }
    let (Some((_, kind)), Some((start, lead))) = (tail.next(), tail.next()) else {
        return (text, None);
    };
    if kind != REPLY_TRAILER_KIND || lead != REPLY_TRAILER_LEAD || start == 0 {
        return (text, None);
    }
    let mut parent = [0u8; 16];
    if hex::decode_to_slice(digits, &mut parent).is_err() {
        return (text, None);
    }
    (&text[..start], Some(parent))
}

/// What a member sees of a stored or received line: the body, trailer removed.
pub fn chat_display_text(text: &str) -> &str {
    split_reply_trailer(text).0
}

/// Drop every reply trailer from the end of text the local user typed.
///
/// A line copied out of a build that shows the trailer as nothing carries it
/// along invisibly, and pasting that back in would otherwise send a reply to
/// whatever the copied line was answering — or, with a reply of our own on top,
/// two trailers of which receivers would honour only the outer one.
pub fn strip_reply_trailers(text: &str) -> &str {
    let mut body = text;
    loop {
        match split_reply_trailer(body) {
            (rest, Some(_)) => body = rest,
            (rest, None) => return rest,
        }
    }
}

/// The parent a stored line replies to, as the database keeps it.
///
/// `None` for a line that names itself: a signed self-reference is harmless but
/// means nothing, and storing it would give the transcript a quote that points
/// at its own bubble. `own_msg_id` is the stored hex id, which for a handoff
/// copy is not hex at all — that case can never equal a real parent id.
pub fn chat_reply_parent_hex(text: &str, own_msg_id: &str) -> Option<String> {
    let parent = hex::encode(split_reply_trailer(text).1?);
    (!parent.eq_ignore_ascii_case(own_msg_id)).then_some(parent)
}

const CHAT_MSG_ID_DOMAIN: &[u8] = b"ember-channel-chat-msg-id-v1\0";
const CHAT_MSG_ID_NONCE_LEN: usize = 6;

fn chat_msg_id_from_nonce(
    channel_id: &[u8; 16],
    author: &[u8; 32],
    timestamp: i64,
    nonce: &[u8; CHAT_MSG_ID_NONCE_LEN],
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CHAT_MSG_ID_DOMAIN);
    hasher.update(channel_id);
    hasher.update(author);
    hasher.update(&timestamp.to_le_bytes());
    hasher.update(nonce);
    let tag = hasher.finalize();
    let mut id = [0u8; 16];
    id[..CHAT_MSG_ID_NONCE_LEN].copy_from_slice(nonce);
    id[CHAT_MSG_ID_NONCE_LEN..].copy_from_slice(&tag.as_bytes()[..16 - CHAT_MSG_ID_NONCE_LEN]);
    id
}

/// A fresh chat `msg_id` that proves who wrote the line and when.
///
/// `nonce(6) || BLAKE3(domain, room, author, timestamp, nonce)[..10]`. Still
/// opaque to every older peer, which only ever compares ids, but it lets a
/// member who never held the line check an *edit* of it: the edit frame names
/// its signer, target and original timestamp, and nothing else ties the target
/// to anyone. Without the binding an edit arriving ahead of (or instead of) its
/// line had to be taken on trust, which is how one member could claim another's
/// id and have the genuine line dropped as a duplicate.
///
/// `timestamp` must be the one the line is signed and sealed with.
pub fn new_chat_msg_id(channel_id: &[u8; 16], author: &[u8; 32], timestamp: i64) -> [u8; 16] {
    let mut nonce = [0u8; CHAT_MSG_ID_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    chat_msg_id_from_nonce(channel_id, author, timestamp, &nonce)
}

/// Whether `msg_id` was minted by [`new_chat_msg_id`] for this author and time.
///
/// False for every id a build before the binding minted: those are uniformly
/// random, and match with probability 2^-80.
pub fn chat_msg_id_binds(
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    author: &[u8; 32],
    timestamp: i64,
) -> bool {
    let mut nonce = [0u8; CHAT_MSG_ID_NONCE_LEN];
    nonce.copy_from_slice(&msg_id[..CHAT_MSG_ID_NONCE_LEN]);
    chat_msg_id_from_nonce(channel_id, author, timestamp, &nonce) == *msg_id
}

/// [`chat_msg_id_binds`] over the hex the database stores. Anything that does
/// not decode — a handoff copy's synthetic id, say — binds to nobody.
pub fn chat_msg_id_binds_hex(
    channel_id_hex: &str,
    msg_id_hex: &str,
    author_hex: &str,
    timestamp: i64,
) -> bool {
    fn decode<const N: usize>(s: &str) -> Option<[u8; N]> {
        hex::decode(s).ok()?.try_into().ok()
    }
    match (
        decode::<16>(channel_id_hex),
        decode::<16>(msg_id_hex),
        decode::<32>(author_hex),
    ) {
        (Some(channel_id), Some(msg_id), Some(author)) => {
            chat_msg_id_binds(&channel_id, &msg_id, &author, timestamp)
        }
        _ => false,
    }
}

/// What a member says of themselves in a beacon.
///
/// Inside the signature, which is the whole point. A room where a peer could
/// change this on a beacon in transit would be a room where any member can
/// evict any other, or put their light out, silently, with a frame everyone
/// downstream treats as authentic. Going quiet is the only *other* way to
/// leave, and that one nobody has to be trusted about.
///
/// In the order that settles two beacons of the same second: the later
/// variant stands. A member who beat and then closed Ember inside one second
/// is gone, and one who closed it and left the room has left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BeaconState {
    /// Here now.
    Here,
    /// This device has closed. Still a member of the room.
    SignedOff,
    /// Leaving the room.
    Departed,
}

impl BeaconState {
    /// The byte a beacon's signature and key proof end in.
    ///
    /// 0 and 1 are the departure bit every build has signed. A build from
    /// before the sign-off never signs or checks a 2: it reads only the
    /// departure bit of the flags, rebuilds the preimage with a 0, and drops
    /// that one entry for its signature, keeping the rest of the frame.
    fn signed_byte(self) -> u8 {
        match self {
            Self::Here => 0,
            Self::Departed => 1,
            Self::SignedOff => 2,
        }
    }

    fn flags(self) -> u8 {
        match self {
            Self::Here => 0,
            Self::Departed => PRESENCE_BEACON_FLAG_DEPARTED,
            Self::SignedOff => PRESENCE_BEACON_FLAG_SIGNED_OFF,
        }
    }

    /// The departure bit is read first, as by every earlier build, so the two
    /// never disagree about a departure whatever else is set beside it.
    fn from_flags(flags: u8) -> Self {
        if flags & PRESENCE_BEACON_FLAG_DEPARTED != 0 {
            Self::Departed
        } else if flags & PRESENCE_BEACON_FLAG_SIGNED_OFF != 0 {
            Self::SignedOff
        } else {
            Self::Here
        }
    }
}

/// A member's own signed assertion that they were in a room at an instant.
///
/// The unit of the live presence layer, and deliberately the same shape of
/// claim the DHT presence record makes: self-signed, address-free, and
/// verifiable by whoever ends up holding it. That is what lets a beacon be
/// passed along by peers who are not its author without any of them being
/// trusted — a relayed beacon is checked by its recipient exactly as a
/// first-hand one is, so a member forwarding the room's presence cannot invent,
/// re-date, or suppress-and-substitute anybody in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresenceBeacon {
    pub member: [u8; 32],
    /// As signed by the member. Kept verbatim rather than clamped so a beacon
    /// can be passed on byte-identically; [`PresenceBeacon::last_seen_at`] is
    /// what a roster row should be written from.
    pub timestamp: i64,
    /// The member saying whether they are here, closing or leaving, not
    /// somebody saying it about them.
    pub state: BeaconState,
    pub signature: [u8; 64],
    /// The author's proof that they hold the content key they sealed their
    /// own beacon under. See [`PresenceBeacon::proves_key`].
    ///
    /// Carried verbatim by relays, like the signature. It is the only part of a
    /// beacon that says anything about the room's key: the signed epoch is a
    /// number the author picks, and the frame's own seal belongs to whoever
    /// assembled the digest — a member who may have picked the beacon up while
    /// still on an epoch its author was later evicted from.
    pub key_proof: Option<[u8; PRESENCE_BEACON_PROOF_LEN]>,
}

/// `flags(1) || pubkey(32) || timestamp(8) || signature(64)`.
pub const PRESENCE_BEACON_ENTRY_LEN: usize = 1 + 32 + 8 + 64;
/// Bytes of key proof per beacon, in a trailer after the entries.
///
/// Short because it only has to resist online guessing — checking one needs
/// the key it proves — and a full digest has to stay one datagram.
pub const PRESENCE_BEACON_PROOF_LEN: usize = 8;
const PRESENCE_BEACON_PROOF_DOMAIN: &[u8] = b"ember-channel-presence-key-proof-v1\0";
/// `flags` bit 0: this is a leave rather than an announcement.
const PRESENCE_BEACON_FLAG_DEPARTED: u8 = 0x01;
/// `flags` bit 1: the member's device closed; they are still in the room.
const PRESENCE_BEACON_FLAG_SIGNED_OFF: u8 = 0x02;

/// What a beacon's signature covers.
///
/// Room and epoch are both in here, and neither is decoration. Without the
/// room, a beacon captured in a public channel anyone may join replays into
/// every *other* room its author belongs to, so watching one room would let an
/// observer keep a member lit up in rooms they had long since closed. Without
/// the epoch, a beacon minted under a retired content key still verifies, which
/// is the case that matters after a private room rotates to evict somebody: the
/// ban check is the primary defence, but a member who no longer holds the
/// room's current key should not be able to assert anything about it at all.
///
/// The timestamp is signed for the obvious reason and one less obvious one: it
/// is the only thing distinguishing two beacons from the same member, so
/// leaving it out would make every beacon they ever sent interchangeable and a
/// single captured frame would assert presence forever.
fn presence_beacon_preimage(
    channel_id: &[u8; 16],
    key_epoch: i64,
    member: &[u8; 32],
    timestamp: i64,
    state: BeaconState,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PRESENCE_BEACON_SIG_DOMAIN.len() + 16 + 8 + 32 + 8 + 1);
    out.extend_from_slice(PRESENCE_BEACON_SIG_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(&key_epoch.to_le_bytes());
    out.extend_from_slice(member);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.push(state.signed_byte());
    out
}

/// Mint a beacon for ourselves. Only ever called with our own key.
pub fn sign_presence_beacon(
    signing_key: &SigningKey,
    member: &[u8; 32],
    channel_id: &[u8; 16],
    key_epoch: i64,
    timestamp: i64,
    state: BeaconState,
) -> PresenceBeacon {
    PresenceBeacon {
        member: *member,
        timestamp,
        state,
        signature: crypto::sign(
            signing_key,
            &presence_beacon_preimage(channel_id, key_epoch, member, timestamp, state),
        ),
        key_proof: None,
    }
}

fn presence_beacon_key_proof(
    content_key: &[u8; 32],
    channel_id: &[u8; 16],
    member: &[u8; 32],
    timestamp: i64,
    state: BeaconState,
) -> [u8; PRESENCE_BEACON_PROOF_LEN] {
    let mut input = Vec::with_capacity(PRESENCE_BEACON_PROOF_DOMAIN.len() + 16 + 32 + 8 + 1);
    input.extend_from_slice(PRESENCE_BEACON_PROOF_DOMAIN);
    input.extend_from_slice(channel_id);
    input.extend_from_slice(member);
    input.extend_from_slice(&timestamp.to_le_bytes());
    input.push(state.signed_byte());
    let full = blake3::keyed_hash(content_key, &input);
    let mut out = [0u8; PRESENCE_BEACON_PROOF_LEN];
    out.copy_from_slice(&full.as_bytes()[..PRESENCE_BEACON_PROOF_LEN]);
    out
}

impl PresenceBeacon {
    /// Attach the author's proof of `content_key`. Only ever called on our own
    /// beacon, with the key we seal new traffic under.
    pub fn with_key_proof(mut self, channel_id: &[u8; 16], content_key: &[u8; 32]) -> Self {
        self.key_proof = Some(presence_beacon_key_proof(
            content_key,
            channel_id,
            &self.member,
            self.timestamp,
            self.state,
        ));
        self
    }

    /// Whether this beacon's author held `content_key` when they minted it.
    ///
    /// Bound to the member, timestamp and state, so a proof cannot be
    /// lifted onto another beacon. It is not inside the signature — builds
    /// that predate it still verify beacons that carry one — which costs
    /// nothing: anyone able to mint a valid proof holds the key already, and
    /// could as easily have handed it to whoever they meant to vouch for.
    pub fn proves_key(&self, channel_id: &[u8; 16], content_key: &[u8; 32]) -> bool {
        self.key_proof.is_some_and(|proof| {
            let expected = presence_beacon_key_proof(
                content_key,
                channel_id,
                &self.member,
                self.timestamp,
                self.state,
            );
            proof
                .iter()
                .zip(expected.iter())
                .fold(0u8, |diff, (a, b)| diff | (a ^ b))
                == 0
        })
    }
    /// The roster `last_seen` this beacon supports, or nothing if its clock is
    /// unusable. Clamped by [`clamp_presence_timestamp`] so a member running
    /// slightly fast cannot sort ahead of honest peers, and one running wildly
    /// fast cannot pin themselves online past when they leave.
    pub fn last_seen_at(&self, now: i64) -> Option<i64> {
        clamp_presence_timestamp(self.timestamp, now)
    }
}

/// Pack beacons for the wire. A join announcement is a batch of one.
///
/// Key proofs ride in a trailer of one fixed-size slot per entry, zeroed for a
/// beacon that has none, after entries laid out exactly as before. Builds that
/// predate the trailer only check the frame is *at least* as long as its
/// entries, so they read the batch and ignore it.
pub fn encode_channel_presence_beacons(beacons: &[PresenceBeacon]) -> Vec<u8> {
    let proven = beacons
        .iter()
        .take(PRESENCE_BEACON_PROVEN_BATCH_MAX)
        .any(|b| b.key_proof.is_some());
    let cap = if proven {
        PRESENCE_BEACON_PROVEN_BATCH_MAX
    } else {
        PRESENCE_BEACON_BATCH_MAX
    };
    let count = beacons.len().min(cap);
    let trailer = if proven { count * PRESENCE_BEACON_PROOF_LEN } else { 0 };
    let mut out = Vec::with_capacity(2 + count * PRESENCE_BEACON_ENTRY_LEN + trailer);
    out.push(PRESENCE_BEACON_PLAIN_VERSION);
    out.push(count as u8);
    for beacon in beacons.iter().take(count) {
        out.push(beacon.state.flags());
        out.extend_from_slice(&beacon.member);
        out.extend_from_slice(&beacon.timestamp.to_le_bytes());
        out.extend_from_slice(&beacon.signature);
    }
    if proven {
        for beacon in beacons.iter().take(count) {
            out.extend_from_slice(&beacon.key_proof.unwrap_or([0u8; PRESENCE_BEACON_PROOF_LEN]));
        }
    }
    out
}

/// Recover the beacons in a frame, keeping only those that prove themselves.
///
/// `None` means this is not a beacon frame and the caller should keep matching.
/// `Some` of an empty batch means it was one and nothing in it survived, which
/// is a different thing and must not fall through to the chat decoder.
///
/// Entries are checked independently and a bad one is dropped rather than
/// condemning the frame. A digest is assembled by whichever peer sent it out of
/// beacons it collected from all over the room; one stale or corrupt entry in it
/// says nothing about the other nine, and refusing the batch would let any
/// member censor a room's presence by appending garbage to an honest digest.
///
/// `key_epoch - 1` is accepted alongside the current one. Rotation is not
/// simultaneous — the owner publishes a new epoch and members pick it up over
/// the following minutes — so during that window the two ends disagree about
/// which number to sign, and refusing on that alone would blind a room's
/// presence at exactly the moment its membership just changed. One epoch of
/// tolerance, not unlimited: a key two rotations old proves nothing.
pub fn decode_channel_presence_beacons(
    bytes: &[u8],
    channel_id: &[u8; 16],
    key_epoch: i64,
    now: i64,
) -> Option<Vec<PresenceBeacon>> {
    if bytes.len() < 2 || bytes[0] != PRESENCE_BEACON_PLAIN_VERSION {
        return None;
    }
    let count = bytes[1] as usize;
    if count > PRESENCE_BEACON_BATCH_MAX || bytes.len() < 2 + count * PRESENCE_BEACON_ENTRY_LEN {
        return Some(Vec::new());
    }
    let proofs_at = 2 + count * PRESENCE_BEACON_ENTRY_LEN;
    let has_proofs = bytes.len() == proofs_at + count * PRESENCE_BEACON_PROOF_LEN && count > 0;
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let at = 2 + index * PRESENCE_BEACON_ENTRY_LEN;
        let state = BeaconState::from_flags(bytes[at]);
        let mut member = [0u8; 32];
        member.copy_from_slice(&bytes[at + 1..at + 33]);
        let mut stamp = [0u8; 8];
        stamp.copy_from_slice(&bytes[at + 33..at + 41]);
        let timestamp = i64::from_le_bytes(stamp);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[at + 41..at + PRESENCE_BEACON_ENTRY_LEN]);
        let key_proof = if has_proofs {
            let slot = proofs_at + index * PRESENCE_BEACON_PROOF_LEN;
            let mut proof = [0u8; PRESENCE_BEACON_PROOF_LEN];
            proof.copy_from_slice(&bytes[slot..slot + PRESENCE_BEACON_PROOF_LEN]);
            (proof != [0u8; PRESENCE_BEACON_PROOF_LEN]).then_some(proof)
        } else {
            None
        };
        let beacon = PresenceBeacon {
            member,
            timestamp,
            state,
            signature,
            key_proof,
        };
        if beacon.last_seen_at(now).is_none() {
            continue;
        }
        let Some(author) = crypto::verifying_key_from_bytes(&member) else {
            continue;
        };
        let signed_under_any = [key_epoch, key_epoch - 1]
            .into_iter()
            .filter(|epoch| *epoch >= 0)
            .any(|epoch| {
                crypto::verify(
                    &author,
                    &presence_beacon_preimage(channel_id, epoch, &member, timestamp, state),
                    &signature,
                )
            });
        if signed_under_any {
            out.push(beacon);
        }
    }
    Some(out)
}

/// New members one room's roster may gain from beacons per [`PRESENCE_BEAT_SECS`].
///
/// Membership is what gossip neighbors are chosen from, so the rate a roster
/// can be grown is the rate an eclipse can be built. The DHT presence walk
/// already admits strangers to a public room — its key comes from a secret
/// anyone can derive for a room anyone may join — and [`CHANNEL_MEMBERS_MAX`]
/// with its eviction rules is what bounds that. A beacon is the same class of
/// claim arriving by a cheaper route, so it gets a budget the DHT path does
/// not need: this makes beacons the *tightest* way onto a roster rather than a
/// cheaper way around the loosest. Far above what real arrivals look like, and
/// anything shed here is picked up by the next presence walk regardless.
pub const BEACON_INSERTS_PER_BEAT: usize = 8;

/// Whether a room may admit one more member from a beacon this window.
///
/// `slot` is the room's `(window start, count)`, advanced in place.
pub fn beacon_insert_allow(slot: &mut (i64, usize), now: i64) -> bool {
    if schedule_due(slot.0, now, PRESENCE_BEAT_SECS) {
        *slot = (now, 0);
    } else if slot.1 >= BEACON_INSERTS_PER_BEAT {
        return false;
    }
    slot.1 += 1;
    true
}

/// Whether a beacon from this member may be flooded onward by us.
///
/// Only the decision to relay is limited, never the decision to believe.
/// Refusing to *record* a valid signed beacon would put the flood budget in
/// charge of who looks online, which is the failure this whole layer exists to
/// undo. Declining to amplify one only means not spending the room's bandwidth
/// on somebody arriving and leaving faster than anyone could read it.
pub fn beacon_flood_allow(last: i64, now: i64) -> bool {
    schedule_due(last, now, PRESENCE_BEACON_FLOOD_MIN_SECS)
}

/// Whether something already held about this member outranks an arriving
/// beacon, so the arriving one should be ignored rather than applied.
///
/// Newest wins, and a same-second tie goes to the departure — matching
/// [`super::dht::publish::keep_latest_presence_member`]. A member who beat and
/// then left inside one second is gone, and resolving that tie the other way
/// would let a captured announcement outlive the leave that followed it. A
/// sign-off beats an announcement of its second for the same reason, and
/// gives way to a departure ([`BeaconState`]'s order).
///
/// This is what stops a member flickering back after they go. A departure
/// reaches the room as a flood while every peer is still holding that member's
/// last ordinary beacon in its own digest; without this check the next digest
/// from any of them re-inserts the member whose leave we just applied, and they
/// sit in the roster looking online until the copy finally ages out. Checked
/// against what we hold rather than against the roster row, because the row is
/// deleted by the leave and so remembers nothing.
pub fn beacon_superseded(held: Option<&PresenceBeacon>, incoming: &PresenceBeacon) -> bool {
    match held {
        Some(prev) if prev.timestamp > incoming.timestamp => true,
        Some(prev) => prev.timestamp == incoming.timestamp && prev.state > incoming.state,
        None => false,
    }
}

/// Newest-wins when the same member turns up more than once in a digest round.
///
/// Beacons reach us from several neighbors at once and by different routes, so
/// duplicates are the normal case rather than an anomaly. Keeping the newest is
/// what makes the layer converge instead of flapping between whichever copy
/// happened to be processed last.
///
/// A copy of the same beacon that has lost its key proof — re-packed by a
/// build that predates the trailer — does not displace one that still has it.
pub fn keep_latest_beacon(latest: &mut HashMap<[u8; 32], PresenceBeacon>, beacon: PresenceBeacon) {
    let held = latest.get(&beacon.member);
    let loses_proof = held.is_some_and(|prev| {
        prev.timestamp == beacon.timestamp
            && prev.state == beacon.state
            && prev.key_proof.is_some()
            && beacon.key_proof.is_none()
    });
    if !loses_proof && !beacon_superseded(held, &beacon) {
        latest.insert(beacon.member, beacon);
    }
}

/// Whether a gossip envelope timestamp is usable as wall-clock state.
///
/// Old timestamps are allowed: history catch-up replays them, and a delayed
/// flood can be minutes behind. Far-future values are not — they are how a
/// member used to stick a ban or freeze catch-up for everyone who stored it.
pub fn gossip_timestamp_ok(timestamp: i64, now: i64) -> bool {
    timestamp > 0 && timestamp <= now.saturating_add(CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS)
}

/// How old a signed frame may be and still be relayed, or charged to its
/// author's send budget.
///
/// Timestamps have no other age limit, and the seen-set forgets ids within
/// hours, so without this anyone holding old traffic could replay it: each
/// copy would spend the real author's per-second allowance on every node it
/// reached and silence them. Catch-up serves old lines one hop at a time, so
/// nothing honest needs an old frame passed on.
pub const CHANNEL_GOSSIP_RELAY_FRESH_SECS: i64 = 10 * 60;

/// Whether a frame dated `timestamp` is recent enough to relay; see
/// [`CHANNEL_GOSSIP_RELAY_FRESH_SECS`].
pub fn gossip_fresh_for_relay(timestamp: i64, now: i64) -> bool {
    now.saturating_sub(timestamp) <= CHANNEL_GOSSIP_RELAY_FRESH_SECS
}

/// How long after sending a line its author may still revise it.
///
/// Long enough to catch the typo you notice a moment after pressing Enter,
/// short enough that nobody rewrites what a conversation was replying to. Both
/// ends of a room enforce it: see [`edit_within_window`] for why the check needs
/// two clocks rather than one.
pub const CHANNEL_EDIT_WINDOW_SECS: i64 = 15 * 60;

/// Whether an edit may still be applied to the line it names.
///
/// Two clocks, because neither alone is sufficient. `original_timestamp` and
/// `edited_at` are both author-supplied, so on their own a member could date a
/// line now, wait a day, and send an "edit" dated a minute after it —
/// [`gossip_timestamp_ok`] deliberately allows old timestamps, because history
/// catch-up replays them. `first_seen_at` is this device's own clock when it
/// first stored the original, which the author cannot influence at all.
///
/// Requiring both means a late rewrite fails even when the author lies about
/// when it happened. The cost is that members can legitimately disagree: one who
/// was offline and receives the line and its edit together accepts the edit,
/// while one who has had the line on screen for an hour refuses it. That is
/// inherent to a room with no arbiter of time, and refusing is the safe side to
/// err on — a member who rejects an edit keeps showing exactly the words that
/// were signed to them.
///
/// `first_seen_at` of 0 means the row predates the column, so only the
/// author-claimed gap is checked; a pre-existing row is not worth refusing an
/// otherwise valid edit over.
pub fn edit_within_window(
    original_timestamp: i64,
    edited_at: i64,
    first_seen_at: i64,
    now: i64,
) -> bool {
    if edited_at < original_timestamp {
        return false;
    }
    if edited_at.saturating_sub(original_timestamp) > CHANNEL_EDIT_WINDOW_SECS {
        return false;
    }
    if first_seen_at > 0 && now.saturating_sub(first_seen_at) > CHANNEL_EDIT_WINDOW_SECS {
        return false;
    }
    true
}

/// What an edit's signature covers.
///
/// Same reasoning as [`chat_sig_preimage`], with the target in place of the
/// line's own id: the room stops the edit being replayed into another room, the
/// target stops it being pointed at another line, the two timestamps stop it
/// being re-dated past the window, and the author key stops anyone else
/// claiming it.
///
/// `original_timestamp` is carried so the frame stands on its own. A member who
/// was away can be handed one edit frame instead of the original line followed
/// by its revision, which halves what a catch-up costs — and, more importantly,
/// means an edited line does not have to keep its pre-edit text on every
/// member's disk just so it can be replayed. Editing out something you regret
/// would be worth very little if the first version were archived everywhere.
///
/// Deliberately *not* bound to the edit frame's own envelope `msg_id`, unlike
/// chat. A re-serve on catch-up has to mint a fresh envelope id for the
/// receiver's duplicate filter, and binding one would make the stored signature
/// unusable for that — while buying nothing, because the only replay this
/// permits is a byte-identical edit, and applying the same revision twice is a
/// no-op under the newer-wins rule.
fn edit_sig_preimage(
    channel_id: &[u8; 16],
    target_msg_id: &[u8; 16],
    original_timestamp: i64,
    edited_at: i64,
    sender_pubkey: &[u8; 32],
    text: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(EDIT_SIG_DOMAIN.len() + 16 + 16 + 8 + 8 + 32 + text.len());
    out.extend_from_slice(EDIT_SIG_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(target_msg_id);
    out.extend_from_slice(&original_timestamp.to_le_bytes());
    out.extend_from_slice(&edited_at.to_le_bytes());
    out.extend_from_slice(sender_pubkey);
    out.extend_from_slice(text.as_bytes());
    out
}

/// The author's signature over a revision of their own line.
///
/// Kept beside the stored row for the same reason [`chat_author_signature`] is:
/// a catch-up has to put byte-identical bytes back on the wire, and only the
/// author could have produced them. Signed only by tests, likewise.
#[cfg(test)]
pub fn edit_author_signature(
    signing_key: &SigningKey,
    sender_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
    target_msg_id: &[u8; 16],
    original_timestamp: i64,
    edited_at: i64,
    text: &str,
) -> [u8; 64] {
    crypto::sign(
        signing_key,
        &edit_sig_preimage(
            channel_id,
            target_msg_id,
            original_timestamp,
            edited_at,
            sender_pubkey,
            text,
        ),
    )
}

/// `version || sender(32) || target(16) || original_ts(8) || edited_at(8) || signature(64) || text`.
///
/// Both timestamps ride in the payload rather than being read from the envelope,
/// so a catch-up can replay the revision under a fresh envelope timestamp
/// without invalidating the signature — the same reason the signature does not
/// bind the envelope id.
pub fn encode_channel_chat_edit_presigned(
    sender_pubkey: &[u8; 32],
    target_msg_id: &[u8; 16],
    original_timestamp: i64,
    edited_at: i64,
    signature: &[u8; 64],
    text: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 16 + 8 + 8 + 64 + text.len());
    out.push(CHAT_EDIT_PLAIN_VERSION);
    out.extend_from_slice(sender_pubkey);
    out.extend_from_slice(target_msg_id);
    out.extend_from_slice(&original_timestamp.to_le_bytes());
    out.extend_from_slice(&edited_at.to_le_bytes());
    out.extend_from_slice(signature);
    out.extend_from_slice(text.as_bytes());
    out
}

/// A revision and who signed it, or nothing if the signature does not hold.
///
/// The caller still has to check that the author matches the *original* line's
/// author and that the window has not closed — this proves only that whoever
/// holds `sender_pubkey` asked for this text on this line at this time.
pub fn decode_channel_chat_edit(bytes: &[u8], channel_id: &[u8; 16]) -> Option<ChannelChatEdit> {
    const HEAD: usize = 1 + 32 + 16 + 8 + 8 + 64;
    if bytes.len() < HEAD || bytes[0] != CHAT_EDIT_PLAIN_VERSION {
        return None;
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[1..33]);
    let mut target = [0u8; 16];
    target.copy_from_slice(&bytes[33..49]);
    let original_timestamp = i64::from_le_bytes(bytes[49..57].try_into().ok()?);
    let edited_at = i64::from_le_bytes(bytes[57..65].try_into().ok()?);
    let sig: [u8; 64] = bytes[65..HEAD].try_into().ok()?;
    let text = std::str::from_utf8(&bytes[HEAD..]).ok()?.to_string();
    let author = crypto::verifying_key_from_bytes(&sender)?;
    if !crypto::verify(
        &author,
        &edit_sig_preimage(
            channel_id,
            &target,
            original_timestamp,
            edited_at,
            &sender,
            &text,
        ),
        &sig,
    ) {
        return None;
    }
    Some(ChannelChatEdit {
        sender,
        target_msg_id: target,
        original_timestamp,
        edited_at,
        text,
        signature: sig,
    })
}

/// A verified revision of a chat line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelChatEdit {
    pub sender: [u8; 32],
    pub target_msg_id: [u8; 16],
    /// When the line being revised was originally sent. Carried so the frame can
    /// stand in for a line the receiver never saw.
    pub original_timestamp: i64,
    pub edited_at: i64,
    pub text: String,
    pub signature: [u8; 64],
}

/// Reaction values carried on the wire.
///
/// A number rather than a flag pair so a later build can add reactions without
/// another frame version. An unrecognised value is stored and re-served rather
/// than dropped, so a room running a newer build does not lose its reactions
/// every time they pass through this one — this build simply does not draw them.
///
/// Codes are an index into a curated emoji table the UI owns
/// (`src/lib/channelReactions.ts`), never a code point: one byte on the wire, no
/// glyph a receiver cannot draw, and a tally that every build computes the same
/// way. A code is permanent once shipped. v1.6.x draws 1–3 and counts every
/// other value nowhere, so reusing a number for a different emoji would show
/// on those builds as the old mark — append, never renumber.
pub const REACTION_NONE: u8 = 0;
pub const REACTION_UP: u8 = 1;
pub const REACTION_DOWN: u8 = 2;
pub const REACTION_HEART: u8 = 3;
/// Highest code this build lets a member send and counts in a tally. 4–20 are
/// the curated set after the original three (😂 😮 😢 😡 🎉 🙏 🔥 👀 ✅ ❌ 💯 🤔
/// 👏 🚀 ⭐ 😊 👋, in that order). Anything above is a later build's and is kept
/// and re-served like any other value, just not counted.
pub const REACTION_CURATED_MAX: u8 = 20;

// The three codes v1.6.x draws. Moving any of them would make those builds
// show a member's new reaction as a different mark than the one they picked.
const _: () = assert!(REACTION_UP == 1 && REACTION_DOWN == 2 && REACTION_HEART == 3);

/// Whether this build draws `reaction`. [`REACTION_NONE`] is a withdrawal, not
/// a reaction, so it is not one of them.
pub fn reaction_is_curated(reaction: u8) -> bool {
    (REACTION_UP..=REACTION_CURATED_MAX).contains(&reaction)
}

/// Reactions one frame may carry. 121 bytes each, so a full batch is under 4 KiB
/// and stays inside the budget a chat line already occupies.
pub const CHANNEL_REACTION_MAX_PER_FRAME: usize = 32;

/// One member's reaction to one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelReaction {
    pub target_msg_id: [u8; 16],
    pub member: [u8; 32],
    pub reaction: u8,
    pub reacted_at: i64,
    pub signature: [u8; 64],
}

/// What a reaction's signature covers.
///
/// `reacted_at` is in the preimage and in each entry rather than being taken
/// from the envelope, because a batch carries reactions made at different times
/// under one envelope timestamp. It is also what orders competing reactions from
/// the same member, so it has to be something they signed.
fn reaction_sig_preimage(
    channel_id: &[u8; 16],
    target_msg_id: &[u8; 16],
    reacted_at: i64,
    member: &[u8; 32],
    reaction: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(REACTION_SIG_DOMAIN.len() + 16 + 16 + 8 + 32 + 1);
    out.extend_from_slice(REACTION_SIG_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(target_msg_id);
    out.extend_from_slice(&reacted_at.to_le_bytes());
    out.extend_from_slice(member);
    out.push(reaction);
    out
}

pub fn reaction_signature(
    signing_key: &SigningKey,
    member: &[u8; 32],
    channel_id: &[u8; 16],
    target_msg_id: &[u8; 16],
    reacted_at: i64,
    reaction: u8,
) -> [u8; 64] {
    crypto::sign(
        signing_key,
        &reaction_sig_preimage(channel_id, target_msg_id, reacted_at, member, reaction),
    )
}

/// `version || count(1) || [target(16) || member(32) || reaction(1) || reacted_at(8) || sig(64)]*`.
///
/// Entries past [`CHANNEL_REACTION_MAX_PER_FRAME`] are dropped rather than
/// splitting here: the caller decides how to page a large room's backlog, and a
/// silently oversized frame would be refused by every receiver.
pub fn encode_channel_reactions(entries: &[ChannelReaction]) -> Vec<u8> {
    let take = entries.len().min(CHANNEL_REACTION_MAX_PER_FRAME);
    let mut out = Vec::with_capacity(2 + take * REACTION_ENTRY_LEN);
    out.push(REACTION_PLAIN_VERSION);
    out.push(take as u8);
    for entry in &entries[..take] {
        out.extend_from_slice(&entry.target_msg_id);
        out.extend_from_slice(&entry.member);
        out.push(entry.reaction);
        out.extend_from_slice(&entry.reacted_at.to_le_bytes());
        out.extend_from_slice(&entry.signature);
    }
    out
}

const REACTION_ENTRY_LEN: usize = 16 + 32 + 1 + 8 + 64;

/// Every entry in a reaction frame whose signature holds.
///
/// Entries are verified one at a time and a bad one is skipped rather than
/// failing the frame: a batch is an aggregate of independent claims by different
/// members, so one member's forged entry must not discard everyone else's real
/// ones. Returns `None` only when the frame itself is malformed.
pub fn decode_channel_reactions(
    bytes: &[u8],
    channel_id: &[u8; 16],
) -> Option<Vec<ChannelReaction>> {
    if bytes.len() < 2 || bytes[0] != REACTION_PLAIN_VERSION {
        return None;
    }
    let count = bytes[1] as usize;
    if count == 0 || count > CHANNEL_REACTION_MAX_PER_FRAME {
        return None;
    }
    if bytes.len() != 2 + count * REACTION_ENTRY_LEN {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = 2 + i * REACTION_ENTRY_LEN;
        let mut target = [0u8; 16];
        target.copy_from_slice(&bytes[at..at + 16]);
        let mut member = [0u8; 32];
        member.copy_from_slice(&bytes[at + 16..at + 48]);
        let reaction = bytes[at + 48];
        let Ok(ts_bytes) = bytes[at + 49..at + 57].try_into() else {
            continue;
        };
        let reacted_at = i64::from_le_bytes(ts_bytes);
        let Ok(sig) = <[u8; 64]>::try_from(&bytes[at + 57..at + REACTION_ENTRY_LEN]) else {
            continue;
        };
        let Some(author) = crypto::verifying_key_from_bytes(&member) else {
            continue;
        };
        if !crypto::verify(
            &author,
            &reaction_sig_preimage(channel_id, &target, reacted_at, &member, reaction),
            &sig,
        ) {
            continue;
        }
        out.push(ChannelReaction {
            target_msg_id: target,
            member,
            reaction,
            reacted_at,
            signature: sig,
        });
    }
    Some(out)
}

/// How often a composing member's client refreshes its typing signal, and the
/// window both ends meter typing frames over.
pub const CHANNEL_TYPING_REFRESH_SECS: u64 = 4;
/// Typing frames one device may originate into one room per refresh window:
/// a refresh, a stop, and a fresh start after a message is sent.
pub const CHANNEL_TYPING_SEND_PER_WINDOW: usize = 3;
/// Typing frames accepted from one member of one room per refresh window.
/// Above what an honest sender is allowed, so the sender's own ceiling is the
/// one that bites and this only ever refuses a client that ignores it.
pub const CHANNEL_TYPING_RECV_PER_WINDOW: usize = 4;
const _: () = assert!(
    CHANNEL_TYPING_RECV_PER_WINDOW > CHANNEL_TYPING_SEND_PER_WINDOW,
    "a receiver must admit everything an honest sender is allowed to send"
);
/// A typing frame older than this is dropped. The indicator it would raise
/// lasts about six seconds, so anything older describes a moment already over,
/// and a replay of a captured frame buys at most this much false "typing".
pub const CHANNEL_TYPING_MAX_AGE_SECS: i64 = 10;
/// A typing frame dated further ahead than this is dropped. Symmetric with the
/// age bound: a clock that far off would otherwise hold an indicator open.
pub const CHANNEL_TYPING_MAX_FUTURE_SECS: i64 = 10;
/// Present members above which this device stops sending typing signals.
///
/// Sending is one datagram per reachable member, so its cost grows with the
/// room while its value shrinks: in a room this size "several people are
/// typing" is the most the line could say. Receiving is unaffected — a member
/// of a smaller view of the room still shows what reaches it.
pub const CHANNEL_TYPING_MAX_ROOM: usize = 50;
/// Hop budget written on a typing envelope. One, so even a path that decrements
/// and forwards (a moderator action's, say) gets `None` from
/// [`ChannelGossip::decremented_ttl`] and stops here.
pub const CHANNEL_TYPING_TTL: u8 = 1;
/// `version || member(32) || state(1) || sig(64)`.
const TYPING_FRAME_LEN: usize = 1 + 32 + 1 + 64;

/// What a typing signal's signature covers.
///
/// The room, envelope id and envelope time are inside for the same reasons as
/// chat's: the content key proves only that a frame came from somebody in the
/// room, so without them any member could relabel a captured signal as another
/// member's, move it into another room, or re-date it past the staleness check.
fn typing_sig_preimage(
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    member: &[u8; 32],
    typing: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(TYPING_SIG_DOMAIN.len() + 16 + 16 + 8 + 32 + 1);
    out.extend_from_slice(TYPING_SIG_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(member);
    out.push(u8::from(typing));
    out
}

pub fn encode_channel_typing(
    signing_key: &SigningKey,
    member: &[u8; 32],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    typing: bool,
) -> Vec<u8> {
    let sig = crypto::sign(
        signing_key,
        &typing_sig_preimage(channel_id, msg_id, timestamp, member, typing),
    );
    let mut out = Vec::with_capacity(TYPING_FRAME_LEN);
    out.push(TYPING_PLAIN_VERSION);
    out.extend_from_slice(member);
    out.push(u8::from(typing));
    out.extend_from_slice(&sig);
    out
}

/// The member a typing signal names and whether they are composing, or nothing
/// if it is malformed or not signed by that member for this envelope.
pub fn decode_channel_typing(
    bytes: &[u8],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
) -> Option<([u8; 32], bool)> {
    if bytes.len() != TYPING_FRAME_LEN || bytes[0] != TYPING_PLAIN_VERSION {
        return None;
    }
    let typing = match bytes[33] {
        0 => false,
        1 => true,
        _ => return None,
    };
    let member: [u8; 32] = bytes[1..33].try_into().ok()?;
    let sig: [u8; 64] = bytes[34..].try_into().ok()?;
    let author = crypto::verifying_key_from_bytes(&member)?;
    if !crypto::verify(
        &author,
        &typing_sig_preimage(channel_id, msg_id, timestamp, &member, typing),
        &sig,
    ) {
        return None;
    }
    Some((member, typing))
}

const ROOM_FRIEND_REQUEST_DOMAIN: &[u8] = b"ember-channel-friend-request-v1\0";
/// `version || sender(32) || recipient tag(16) || sig(64)`.
const ROOM_FRIEND_REQUEST_LEN: usize = 1 + 32 + 16 + 64;
/// Oldest room friend request acted on or passed on. Past the sender's own
/// ten-minute origin retry, and short enough that a member replaying one it
/// carried has only this window to do it in — inside which the recipient
/// remembers a refusal (`Database::add_room_friend_request`), so a declined
/// request cannot be put back in front of them.
pub const ROOM_FRIEND_REQUEST_MAX_AGE_SECS: i64 = 15 * 60;

/// The tag that tells `recipient` a room friend request is theirs.
///
/// Pairwise, so the sender and the recipient derive the same value and nobody
/// else can, and bound to the envelope's id so no two requests carry the same
/// tag: the members relaying them cannot tell whether two are to one person.
pub fn room_friend_request_tag(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
) -> Option<[u8; 16]> {
    let mut purpose = Vec::with_capacity(12 + 16 + 16);
    purpose.extend_from_slice(b"ch-friend-v1");
    purpose.extend_from_slice(channel_id);
    purpose.extend_from_slice(msg_id);
    let key =
        crypto::derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, 0)?;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&key[..16]);
    Some(tag)
}

/// Whether a room friend request from `sender` carrying `tag` is addressed to
/// the holder of `our_ed25519_seed`.
pub fn room_friend_request_is_for(
    our_ed25519_seed: &[u8; 32],
    sender: &[u8; 32],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    tag: &[u8; 16],
) -> bool {
    let Some(expected) = room_friend_request_tag(our_ed25519_seed, sender, channel_id, msg_id)
    else {
        return false;
    };
    expected.iter().zip(tag.iter()).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

fn room_friend_request_preimage(
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    sender: &[u8; 32],
    tag: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ROOM_FRIEND_REQUEST_DOMAIN.len() + 16 + 16 + 8 + 32 + 16);
    out.extend_from_slice(ROOM_FRIEND_REQUEST_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(sender);
    out.extend_from_slice(tag);
    out
}

/// Signed by the sender's user key, so every member it passes through can
/// hold it to the sender's ban and rate like chat, and cannot pin it on
/// anyone else.
pub fn encode_room_friend_request(
    signing_key: &SigningKey,
    sender: &[u8; 32],
    tag: &[u8; 16],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
) -> Vec<u8> {
    let sig = crypto::sign(
        signing_key,
        &room_friend_request_preimage(channel_id, msg_id, timestamp, sender, tag),
    );
    let mut out = Vec::with_capacity(ROOM_FRIEND_REQUEST_LEN);
    out.push(ROOM_FRIEND_REQUEST_PLAIN_VERSION);
    out.extend_from_slice(sender);
    out.extend_from_slice(tag);
    out.extend_from_slice(&sig);
    out
}

/// The sender and recipient tag of a room friend request, or nothing if it is
/// malformed or not signed by the member it names for this envelope.
pub fn decode_room_friend_request(
    bytes: &[u8],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
) -> Option<([u8; 32], [u8; 16])> {
    if bytes.len() != ROOM_FRIEND_REQUEST_LEN || bytes[0] != ROOM_FRIEND_REQUEST_PLAIN_VERSION {
        return None;
    }
    let sender: [u8; 32] = bytes[1..33].try_into().ok()?;
    let tag: [u8; 16] = bytes[33..49].try_into().ok()?;
    let sig: [u8; 64] = bytes[49..].try_into().ok()?;
    let author = crypto::verifying_key_from_bytes(&sender)?;
    if !crypto::verify(
        &author,
        &room_friend_request_preimage(channel_id, msg_id, timestamp, &sender, &tag),
        &sig,
    ) {
        return None;
    }
    Some((sender, tag))
}

/// Whether a room friend request's envelope time is recent enough to act on.
pub fn room_friend_request_fresh(timestamp: i64, now: i64) -> bool {
    timestamp >= now.saturating_sub(ROOM_FRIEND_REQUEST_MAX_AGE_SECS)
        && timestamp <= now.saturating_add(CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS)
}

/// Whether a typing envelope's time is close enough to now to mean anything.
///
/// Far tighter than [`gossip_timestamp_ok`], which has to let catch-up replay
/// lines from days ago. A typing signal is only ever live.
pub fn typing_timestamp_fresh(timestamp: i64, now: i64) -> bool {
    timestamp >= now.saturating_sub(CHANNEL_TYPING_MAX_AGE_SECS)
        && timestamp <= now.saturating_add(CHANNEL_TYPING_MAX_FUTURE_SECS)
}

/// Admit one outbound typing frame for `channel_id`, or refuse it.
///
/// The frontend already paces itself; this is the ceiling that holds whatever
/// it does, since each admitted frame is a datagram to every reachable member.
pub fn typing_send_allow(
    sent: &mut HashMap<[u8; 16], VecDeque<Instant>>,
    channel_id: [u8; 16],
    now: Instant,
) -> bool {
    rate_window_allow(
        sent.entry(channel_id).or_default(),
        now,
        Duration::from_secs(CHANNEL_TYPING_REFRESH_SECS),
        CHANNEL_TYPING_SEND_PER_WINDOW,
    )
}

/// Admit one inbound typing frame from `author` in `channel_id`, or refuse it.
///
/// Its own map rather than the chat budget's: sharing it would let a member's
/// typing spend the allowance their next line needs. Bounded the same way as
/// [`author_gossip_allow`].
pub fn typing_recv_allow(
    seen: &mut HashMap<([u8; 16], [u8; 32]), VecDeque<Instant>>,
    channel_id: [u8; 16],
    author: &[u8; 32],
    now: Instant,
) -> bool {
    let key = (channel_id, *author);
    make_room_in_rate_map(seen, &key, CHANNEL_GOSSIP_AUTHOR_CAP);
    rate_window_allow(
        seen.entry(key).or_default(),
        now,
        Duration::from_secs(CHANNEL_TYPING_REFRESH_SECS),
        CHANNEL_TYPING_RECV_PER_WINDOW,
    )
}

/// Why an authenticated typing frame was not shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypingRefusal {
    /// Our own signal, echoed back by a peer.
    Own,
    Stale,
    /// The author is banned, or not on the roster at all. A signal introduces
    /// nobody: a member who has not yet announced themselves has nothing to
    /// be shown typing in.
    NotAMember,
    RateLimited,
}

/// Decide whether a verified typing frame from `member` is shown.
///
/// `roster_status` is `Database::channel_member_status`'s answer: `Some(false)`
/// on the roster and unbanned, `Some(true)` banned, `None` unknown. The rate
/// check runs last and only for a frame that passed everything else, so a
/// refused frame is not charged to the member it names.
pub fn admit_channel_typing(
    member: &[u8; 32],
    local: &[u8; 32],
    roster_status: Option<bool>,
    timestamp: i64,
    now: i64,
    rate_ok: impl FnOnce() -> bool,
) -> Result<(), TypingRefusal> {
    if member == local {
        return Err(TypingRefusal::Own);
    }
    if !typing_timestamp_fresh(timestamp, now) {
        return Err(TypingRefusal::Stale);
    }
    if roster_status != Some(false) {
        return Err(TypingRefusal::NotAMember);
    }
    if !rate_ok() {
        return Err(TypingRefusal::RateLimited);
    }
    Ok(())
}

/// The members a typing signal goes to: every present member but us that
/// `reachable` says we hold a live session with. `None` when the room is over
/// [`CHANNEL_TYPING_MAX_ROOM`], which is the caller's cue to send nothing.
///
/// Live sessions only, and deliberately so. The overlay and the rendezvous
/// tunnel both exist to make a line arrive eventually, which a typing signal
/// has no use for, and the tunnel's outbox is bounded: filling it with typing
/// would refuse the chat line queued behind it.
pub fn typing_recipients(
    local: &[u8; 32],
    present: &[[u8; 32]],
    mut reachable: impl FnMut(&[u8; 32]) -> bool,
) -> Option<Vec<[u8; 32]>> {
    if present.len() > CHANNEL_TYPING_MAX_ROOM {
        return None;
    }
    Some(
        present
            .iter()
            .filter(|pk| *pk != local && reachable(pk))
            .copied()
            .collect(),
    )
}

fn mod_action_preimage(
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    sender_pubkey: &[u8; 32],
    target_pubkey: &[u8; 32],
    banned: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(MOD_SIG_DOMAIN.len() + 16 + 16 + 8 + 32 + 1 + 32);
    out.extend_from_slice(MOD_SIG_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(sender_pubkey);
    out.push(if banned {
        MOD_ACTION_BAN
    } else {
        MOD_ACTION_UNBAN
    });
    out.extend_from_slice(target_pubkey);
    out
}

/// Moderator gossip: `version || sender || action || target || signature`.
///
/// Signed by the sender's user key and bound to the room, id, and time, for
/// the same reason chat is: every member holds the content key.
pub fn encode_channel_mod_action(
    signing_key: &SigningKey,
    sender_pubkey: &[u8; 32],
    target_pubkey: &[u8; 32],
    banned: bool,
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 1 + 32 + 64);
    out.push(MOD_ACTION_PLAIN_VERSION);
    out.extend_from_slice(sender_pubkey);
    out.push(if banned {
        MOD_ACTION_BAN
    } else {
        MOD_ACTION_UNBAN
    });
    out.extend_from_slice(target_pubkey);
    let sig = crypto::sign(
        signing_key,
        &mod_action_preimage(
            channel_id,
            msg_id,
            timestamp,
            sender_pubkey,
            target_pubkey,
            banned,
        ),
    );
    out.extend_from_slice(&sig);
    out
}

pub fn decode_channel_mod_action(
    bytes: &[u8],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
) -> Option<([u8; 32], [u8; 32], bool)> {
    if bytes.len() != 130 || bytes[0] != MOD_ACTION_PLAIN_VERSION {
        return None;
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[1..33]);
    let banned = match bytes[33] {
        MOD_ACTION_BAN => true,
        MOD_ACTION_UNBAN => false,
        _ => return None,
    };
    let mut target = [0u8; 32];
    target.copy_from_slice(&bytes[34..66]);
    let sig: [u8; 64] = bytes[66..130].try_into().ok()?;
    let author = crypto::verifying_key_from_bytes(&sender)?;
    if !crypto::verify(
        &author,
        &mod_action_preimage(channel_id, msg_id, timestamp, &sender, &target, banned),
        &sig,
    ) {
        return None;
    }
    Some((sender, target, banned))
}

fn sync_request_preimage(
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    sender_pubkey: &[u8; 32],
    since_ts: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SYNC_SIG_DOMAIN.len() + 16 + 16 + 8 + 32 + 8);
    out.extend_from_slice(SYNC_SIG_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(msg_id);
    out.extend_from_slice(&timestamp.to_le_bytes());
    out.extend_from_slice(sender_pubkey);
    out.extend_from_slice(&since_ts.to_le_bytes());
    out
}

pub fn encode_channel_sync_request(
    signing_key: &SigningKey,
    sender_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
    since_ts: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 8 + 64);
    out.push(SYNC_REQUEST_PLAIN_VERSION);
    out.extend_from_slice(sender_pubkey);
    out.extend_from_slice(&since_ts.to_le_bytes());
    let sig = crypto::sign(
        signing_key,
        &sync_request_preimage(channel_id, msg_id, timestamp, sender_pubkey, since_ts),
    );
    out.extend_from_slice(&sig);
    out
}

pub fn decode_channel_sync_request(
    bytes: &[u8],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    timestamp: i64,
) -> Option<([u8; 32], i64)> {
    if bytes.len() != 105 || bytes[0] != SYNC_REQUEST_PLAIN_VERSION {
        return None;
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[1..33]);
    let since_ts = i64::from_le_bytes(bytes[33..41].try_into().ok()?);
    let sig: [u8; 64] = bytes[41..105].try_into().ok()?;
    let author = crypto::verifying_key_from_bytes(&sender)?;
    if !crypto::verify(
        &author,
        &sync_request_preimage(channel_id, msg_id, timestamp, &sender, since_ts),
        &sig,
    ) {
        return None;
    }
    Some((sender, since_ts))
}

/// Why a transfer offer was refused, or that it was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XferReply {
    Accept,
    Decline,
    /// The recipient already has as many transfers running as it will take.
    Busy,
    /// Over [`XFER_MAX_BYTES`], or over whatever the recipient will accept.
    TooLarge,
    /// Refused by the recipient's "who may offer me files" setting.
    NotAllowed,
}

impl XferReply {
    fn code(self) -> u8 {
        match self {
            Self::Accept => 0,
            Self::Decline => 1,
            Self::Busy => 2,
            Self::TooLarge => 3,
            Self::NotAllowed => 4,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Accept,
            1 => Self::Decline,
            2 => Self::Busy,
            3 => Self::TooLarge,
            4 => Self::NotAllowed,
            _ => return None,
        })
    }

    /// The status the UI shows for this answer. Kept in step with the
    /// `ChannelTransferStatus` union in `src/lib/api/channels.ts`; a value
    /// that has no case there renders as a bare "failed".
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accepted",
            Self::Decline => "declined",
            Self::Busy => "busy",
            Self::TooLarge => "too_large",
            Self::NotAllowed => "not_allowed",
        }
    }
}

/// Why a transfer stopped early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XferCancel {
    /// Either side pressed cancel.
    User,
    /// The sender can no longer read the file it offered.
    SourceGone,
    /// No progress for [`XFER_STALL_SECS`].
    Stalled,
}

impl XferCancel {
    fn code(self) -> u8 {
        match self {
            Self::User => 0,
            Self::SourceGone => 1,
            Self::Stalled => 2,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::User,
            1 => Self::SourceGone,
            2 => Self::Stalled,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "cancelled",
            Self::SourceGone => "source_gone",
            Self::Stalled => "stalled",
        }
    }
}

/// Every transfer frame names both ends: `sender(32) || target(32) ||
/// xfer_id(16)` after the version byte.
///
/// The target is on the wire even though these are unicast, because the
/// channel relay can hand a frame to a member it merely forwards for. A
/// member that is not the target drops the frame instead of acting on it.
///
/// `sender` is backed by the authenticator every frame carries — see
/// [`derive_xfer_key`]. A room member cannot put another member's name on a
/// transfer frame, which is a stronger guarantee than the chat sharing the
/// room gets.
const XFER_HEADER_LEN: usize = 1 + 32 + 32 + 16;

/// Key authenticating every transfer frame between one pair of members.
///
/// The room's content key is held by *every* member, so on its own it proves
/// only that a frame came from someone in the room — any of them could put
/// another member's key in the `sender` field, exactly as they can forge the
/// author of a chat line. That is tolerable for chat and not for transfers: a
/// forged offer would put a trusted member's name on a prompt for a file they
/// never sent.
///
/// So each frame also carries a tag under a key only the two ends can compute:
/// static X25519 Diffie-Hellman between their Ed25519 identities, which the
/// room's presence records already publish. `derive_pairwise_capability` sorts
/// the two public keys, so both sides arrive at the same value without any
/// handshake, and the purpose binds the room and the transfer so a frame
/// cannot be lifted into a different one. The `target` field is inside the
/// authenticated bytes, so a frame cannot be reflected back at its sender
/// either.
///
/// Symmetric rather than a signature because it is a quarter the size, and
/// the 64 bytes an Ed25519 signature costs would push a block frame past the
/// unfragmented datagram budget. Nothing here needs to be provable to a third
/// party — only unforgeable by one.
pub fn derive_xfer_key(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
    xfer_id: &[u8; 16],
) -> Option<[u8; 32]> {
    // Pairwise purpose is capped at 64 bytes; this is 42.
    let mut purpose = Vec::with_capacity(10 + 16 + 16);
    purpose.extend_from_slice(b"ch-xfer-v1");
    purpose.extend_from_slice(channel_id);
    purpose.extend_from_slice(xfer_id);
    // Epoch 0: a transfer is short-lived and already bound to its own id, so
    // it wants a key stable for its lifetime rather than one that rotates
    // underneath it mid-file.
    crypto::derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, 0)
}

const XFER_BLOCK_STREAM_DOMAIN: &[u8] = b"ember-channel-xfer-block-v1\0";

/// XOR a block's payload with a keystream only the two ends can produce.
///
/// Symmetric, so one function both seals and opens. Keyed BLAKE3 in XOF mode is
/// a PRF, so `(xfer_id, offset)` selects an independent stream per block with no
/// nonce on the wire — which is what lets a sealed frame be exactly the size the
/// cleartext one was, and keeps the unfragmented-datagram budget as it was.
///
/// A retransmitted block reuses its stream, which is harmless: it carries the
/// same file bytes. The case that is not harmless is a file edited underneath a
/// transfer already in flight, where the same offset would carry two different
/// plaintexts under one stream and an observer holding both frames learns their
/// XOR. Such a transfer already fails the root hash it was offered under, and
/// the alternative — a per-block nonce — costs headroom this frame does not
/// have.
fn xfer_block_stream_xor(key: &[u8; 32], xfer_id: &[u8; 16], offset: u64, data: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(XFER_BLOCK_STREAM_DOMAIN);
    hasher.update(xfer_id);
    hasher.update(&offset.to_le_bytes());
    let mut stream = [0u8; XFER_BLOCK_SIZE];
    let stream = &mut stream[..data.len().min(XFER_BLOCK_SIZE)];
    hasher.finalize_xof().fill(stream);
    for (byte, pad) in data.iter_mut().zip(stream.iter()) {
        *byte ^= *pad;
    }
}

fn xfer_tag(key: &[u8; 32], body: &[u8]) -> [u8; XFER_MAC_LEN] {
    let full = blake3::keyed_hash(key, body);
    let mut tag = [0u8; XFER_MAC_LEN];
    tag.copy_from_slice(&full.as_bytes()[..XFER_MAC_LEN]);
    tag
}

fn append_xfer_tag(key: &[u8; 32], out: &mut Vec<u8>) {
    let tag = xfer_tag(key, out);
    out.extend_from_slice(&tag);
}

/// Read a transfer frame's header without checking it.
///
/// Deliberately unauthenticated: the key needed to verify the frame is derived
/// from the very fields this returns. Callers use it to work out *which* key
/// to derive and must then call [`xfer_verify`] before believing any of it.
pub fn xfer_frame_peek(bytes: &[u8]) -> Option<([u8; 32], [u8; 32], [u8; 16])> {
    if bytes.len() < XFER_HEADER_LEN + XFER_MAC_LEN {
        return None;
    }
    if !matches!(
        bytes[0],
        XFER_OFFER_PLAIN_VERSION
            | XFER_REPLY_PLAIN_VERSION
            | XFER_BLOCK_REQUEST_PLAIN_VERSION
            | XFER_BLOCK_DATA_SEALED_VERSION
            | XFER_CANCEL_PLAIN_VERSION
            | XFER_DONE_PLAIN_VERSION
            | XFER_STREAM_SEALED_VERSION
            | XFER_OFFER_SEALED_VERSION
            | XFER_SEEN_PLAIN_VERSION
    ) {
        return None;
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[1..33]);
    let mut target = [0u8; 32];
    target.copy_from_slice(&bytes[33..65]);
    let mut xfer_id = [0u8; 16];
    xfer_id.copy_from_slice(&bytes[65..81]);
    Some((sender, target, xfer_id))
}

/// Check the authenticator and hand back the frame body without it.
pub fn xfer_verify<'a>(key: &[u8; 32], bytes: &'a [u8]) -> Option<&'a [u8]> {
    if bytes.len() < XFER_HEADER_LEN + XFER_MAC_LEN {
        return None;
    }
    let (body, tag) = bytes.split_at(bytes.len() - XFER_MAC_LEN);
    let expected = xfer_tag(key, body);
    // Constant-time: a byte-at-a-time compare would leak how much of a guess
    // was right, which is the one thing that turns forging a 128-bit tag from
    // hopeless into merely expensive.
    let mut diff = 0u8;
    for (a, b) in tag.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Some(body)
    } else {
        None
    }
}

fn put_xfer_header(out: &mut Vec<u8>, version: u8, sender: &[u8; 32], target: &[u8; 32], xfer_id: &[u8; 16]) {
    out.push(version);
    out.extend_from_slice(sender);
    out.extend_from_slice(target);
    out.extend_from_slice(xfer_id);
}

fn take_xfer_header(bytes: &[u8], version: u8) -> Option<([u8; 32], [u8; 32], [u8; 16])> {
    if bytes.len() < XFER_HEADER_LEN || bytes[0] != version {
        return None;
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[1..33]);
    let mut target = [0u8; 32];
    target.copy_from_slice(&bytes[33..65]);
    let mut xfer_id = [0u8; 16];
    xfer_id.copy_from_slice(&bytes[65..81]);
    Some((sender, target, xfer_id))
}

/// What one member proposes to send another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XferOffer {
    pub sender: [u8; 32],
    pub target: [u8; 32],
    pub xfer_id: [u8; 16],
    pub size: u64,
    /// `HashTree` root over the file, which is also the Ember file hash.
    pub root: [u8; 32],
    pub name: String,
}

/// `hdr || size(8) || root(32) || name || tag(16)`: the plain offer, all 1.6.x
/// reads, which senders from 1.7.1 to 1.7.8 still sent on their user's say for
/// a recipient that had not answered the sealed one. Read still; this build
/// sends only [`encode_xfer_offer_sealed`].
#[cfg(test)]
pub fn encode_xfer_offer(key: &[u8; 32], offer: &XferOffer) -> Vec<u8> {
    let name = truncate_utf8_owned(&offer.name, XFER_NAME_MAX);
    let mut out = Vec::with_capacity(XFER_HEADER_LEN + 8 + 32 + name.len() + XFER_MAC_LEN);
    put_xfer_header(
        &mut out,
        XFER_OFFER_PLAIN_VERSION,
        &offer.sender,
        &offer.target,
        &offer.xfer_id,
    );
    out.extend_from_slice(&offer.size.to_le_bytes());
    out.extend_from_slice(&offer.root);
    out.extend_from_slice(name.as_bytes());
    append_xfer_tag(key, &mut out);
    out
}

pub fn decode_xfer_offer(bytes: &[u8]) -> Option<XferOffer> {
    let (sender, target, xfer_id) = take_xfer_header(bytes, XFER_OFFER_PLAIN_VERSION)?;
    parse_xfer_offer_body(sender, target, xfer_id, bytes.get(XFER_HEADER_LEN..)?)
}

/// `hdr || nonce(12) || sealed(size(8) || root(32) || name || NUL padding) || tag(16)`.
///
/// The plain offer's body, encrypted to the recipient alone, so a member the
/// offer is forwarded through learns neither the file's name nor its size.
/// The only offer this build sends.
///
/// The name is padded with NULs to [`XFER_NAME_MAX`] so every sealed offer is
/// the same length and a forwarder cannot tell how long the name is. 1.7.0
/// reads the padding as part of the name and strips it with the rest of what
/// `sanitize_filename` removes, so its prompt shows the same name.
pub fn encode_xfer_offer_sealed(key: &[u8; 32], offer: &XferOffer) -> Vec<u8> {
    let name = truncate_utf8_owned(&offer.name, XFER_NAME_MAX);
    let mut out = Vec::with_capacity(
        XFER_HEADER_LEN + XFER_SEAL_NONCE_LEN + 8 + 32 + XFER_NAME_MAX + XFER_MAC_LEN,
    );
    put_xfer_header(
        &mut out,
        XFER_OFFER_SEALED_VERSION,
        &offer.sender,
        &offer.target,
        &offer.xfer_id,
    );
    let mut nonce = [0u8; XFER_SEAL_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    out.extend_from_slice(&nonce);
    let body = out.len();
    out.extend_from_slice(&offer.size.to_le_bytes());
    out.extend_from_slice(&offer.root);
    out.extend_from_slice(name.as_bytes());
    out.resize(body + 8 + 32 + XFER_NAME_MAX, 0);
    xfer_seal_xor(key, XFER_OFFER_SEAL_DOMAIN, &offer.xfer_id, &nonce, &mut out[body..]);
    append_xfer_tag(key, &mut out);
    out
}

/// Open a sealed offer. Call only on a frame [`xfer_verify`] has already
/// accepted — decrypting first would be decrypting whatever a stranger sent.
pub fn decode_xfer_offer_sealed(key: &[u8; 32], bytes: &[u8]) -> Option<XferOffer> {
    let (sender, target, xfer_id) = take_xfer_header(bytes, XFER_OFFER_SEALED_VERSION)?;
    let sealed = bytes.get(XFER_HEADER_LEN..)?;
    if sealed.len() < XFER_SEAL_NONCE_LEN {
        return None;
    }
    let (nonce, body) = sealed.split_at(XFER_SEAL_NONCE_LEN);
    let mut rest = body.to_vec();
    xfer_seal_xor(key, XFER_OFFER_SEAL_DOMAIN, &xfer_id, nonce, &mut rest);
    // The padding, and only from the name: size and root may end in zeros.
    if rest.len() > 8 + 32 {
        let name_end = rest[8 + 32..].iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        rest.truncate(8 + 32 + name_end);
    }
    parse_xfer_offer_body(sender, target, xfer_id, &rest)
}

fn parse_xfer_offer_body(
    sender: [u8; 32],
    target: [u8; 32],
    xfer_id: [u8; 16],
    rest: &[u8],
) -> Option<XferOffer> {
    if rest.len() < 8 + 32 {
        return None;
    }
    let size = u64::from_le_bytes(rest[..8].try_into().ok()?);
    if size == 0 || size > XFER_MAX_BYTES {
        return None;
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&rest[8..40]);
    let name_bytes = &rest[40..];
    if name_bytes.is_empty() || name_bytes.len() > XFER_NAME_MAX {
        return None;
    }
    let name = std::str::from_utf8(name_bytes).ok()?.to_string();
    Some(XferOffer {
        sender,
        target,
        xfer_id,
        size,
        root,
        name,
    })
}

/// `hdr || tag(16)`: the recipient read a sealed offer.
pub fn encode_xfer_seen(
    key: &[u8; 32],
    sender: &[u8; 32],
    target: &[u8; 32],
    xfer_id: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(XFER_HEADER_LEN + XFER_MAC_LEN);
    put_xfer_header(&mut out, XFER_SEEN_PLAIN_VERSION, sender, target, xfer_id);
    append_xfer_tag(key, &mut out);
    out
}

pub fn decode_xfer_seen(bytes: &[u8]) -> Option<([u8; 32], [u8; 32], [u8; 16])> {
    let header = take_xfer_header(bytes, XFER_SEEN_PLAIN_VERSION)?;
    (bytes.len() == XFER_HEADER_LEN).then_some(header)
}

/// `hdr || status(1) || tag(16)`.
pub fn encode_xfer_reply(
    key: &[u8; 32],
    sender: &[u8; 32],
    target: &[u8; 32],
    xfer_id: &[u8; 16],
    reply: XferReply,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(XFER_HEADER_LEN + 1 + XFER_MAC_LEN);
    put_xfer_header(&mut out, XFER_REPLY_PLAIN_VERSION, sender, target, xfer_id);
    out.push(reply.code());
    append_xfer_tag(key, &mut out);
    out
}

pub fn decode_xfer_reply(bytes: &[u8]) -> Option<([u8; 32], [u8; 32], [u8; 16], XferReply)> {
    let (sender, target, xfer_id) = take_xfer_header(bytes, XFER_REPLY_PLAIN_VERSION)?;
    if bytes.len() != XFER_HEADER_LEN + 1 {
        return None;
    }
    let reply = XferReply::from_code(bytes[XFER_HEADER_LEN])?;
    Some((sender, target, xfer_id, reply))
}

/// `hdr || offset(8) || count(2)` — `count` consecutive blocks from `offset`.
///
/// Receiver-driven on purpose. The sender only ever answers a request, so it
/// cannot run ahead of what the other side can absorb, and a block that goes
/// missing is simply asked for again rather than lost for good.
pub fn encode_xfer_block_request(
    key: &[u8; 32],
    sender: &[u8; 32],
    target: &[u8; 32],
    xfer_id: &[u8; 16],
    offset: u64,
    count: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(XFER_HEADER_LEN + 8 + 2 + XFER_MAC_LEN);
    put_xfer_header(
        &mut out,
        XFER_BLOCK_REQUEST_PLAIN_VERSION,
        sender,
        target,
        xfer_id,
    );
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    append_xfer_tag(key, &mut out);
    out
}

pub fn decode_xfer_block_request(
    bytes: &[u8],
) -> Option<([u8; 32], [u8; 32], [u8; 16], u64, u16)> {
    let (sender, target, xfer_id) =
        take_xfer_header(bytes, XFER_BLOCK_REQUEST_PLAIN_VERSION)?;
    if bytes.len() != XFER_HEADER_LEN + 8 + 2 {
        return None;
    }
    let offset = u64::from_le_bytes(bytes[XFER_HEADER_LEN..XFER_HEADER_LEN + 8].try_into().ok()?);
    let count = u16::from_le_bytes(
        bytes[XFER_HEADER_LEN + 8..XFER_HEADER_LEN + 10]
            .try_into()
            .ok()?,
    );
    if count == 0 || count as usize > XFER_WINDOW_BLOCKS {
        return None;
    }
    Some((sender, target, xfer_id, offset, count))
}

/// `hdr || offset(8) || sealed(data) || tag(16)`.
///
/// The payload is encrypted to the recipient, not merely authenticated to them.
/// The gossip envelope carrying it is sealed with the *room's* content key,
/// which every member holds — and which, for a public room, is derived straight
/// from the channel pubkey that sits in the public index and in every invite. So
/// a block "sent to one member" was readable by every member of a private room,
/// and by any stranger who could find a public one, while the UI presented it as
/// a file going to one person.
///
/// Same length on the wire as the cleartext frame it replaces, so the
/// unfragmented-datagram budget is unchanged.
///
/// Block data is authenticated like everything else rather than leaning on
/// the whole-file hash at the end. That check would catch injected bytes, but
/// only after the last block, and the answer would be to discard the entire
/// file — so an unauthenticated stream hands any room member a cheap way to
/// make every transfer fail.
pub fn encode_xfer_block_data(
    key: &[u8; 32],
    sender: &[u8; 32],
    target: &[u8; 32],
    xfer_id: &[u8; 16],
    offset: u64,
    data: &[u8],
) -> Option<Vec<u8>> {
    if data.is_empty() || data.len() > XFER_BLOCK_SIZE {
        return None;
    }
    let mut out = Vec::with_capacity(XFER_HEADER_LEN + 8 + data.len() + XFER_MAC_LEN);
    put_xfer_header(
        &mut out,
        XFER_BLOCK_DATA_SEALED_VERSION,
        sender,
        target,
        xfer_id,
    );
    out.extend_from_slice(&offset.to_le_bytes());
    let payload = out.len();
    out.extend_from_slice(data);
    xfer_block_stream_xor(key, xfer_id, offset, &mut out[payload..]);
    // Encrypt then MAC: the tag still covers the header, the offset and now the
    // ciphertext, so sender, target, transfer and position stay bound exactly as
    // they were.
    append_xfer_tag(key, &mut out);
    Some(out)
}

/// Open a block. Call only on a frame [`xfer_verify`] has already accepted —
/// decrypting first would be decrypting whatever a stranger sent.
pub fn decode_xfer_block_data(
    key: &[u8; 32],
    bytes: &[u8],
) -> Option<([u8; 32], [u8; 32], [u8; 16], u64, Vec<u8>)> {
    let (sender, target, xfer_id) = take_xfer_header(bytes, XFER_BLOCK_DATA_SEALED_VERSION)?;
    let rest = bytes.get(XFER_HEADER_LEN..)?;
    if rest.len() < 8 + 1 {
        return None;
    }
    let offset = u64::from_le_bytes(rest[..8].try_into().ok()?);
    if rest.len() - 8 > XFER_BLOCK_SIZE {
        return None;
    }
    let mut data = rest[8..].to_vec();
    xfer_block_stream_xor(key, &xfer_id, offset, &mut data);
    Some((sender, target, xfer_id, offset, data))
}

/// `hdr || reason(1) || tag(16)`.
pub fn encode_xfer_cancel(
    key: &[u8; 32],
    sender: &[u8; 32],
    target: &[u8; 32],
    xfer_id: &[u8; 16],
    reason: XferCancel,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(XFER_HEADER_LEN + 1 + XFER_MAC_LEN);
    put_xfer_header(&mut out, XFER_CANCEL_PLAIN_VERSION, sender, target, xfer_id);
    out.push(reason.code());
    append_xfer_tag(key, &mut out);
    out
}

pub fn decode_xfer_cancel(bytes: &[u8]) -> Option<([u8; 32], [u8; 32], [u8; 16], XferCancel)> {
    let (sender, target, xfer_id) = take_xfer_header(bytes, XFER_CANCEL_PLAIN_VERSION)?;
    if bytes.len() != XFER_HEADER_LEN + 1 {
        return None;
    }
    let reason = XferCancel::from_code(bytes[XFER_HEADER_LEN])?;
    Some((sender, target, xfer_id, reason))
}

/// `hdr` only — "I have the whole file, and it matched."
///
/// Without this the sender has no way to learn it is finished: it answers
/// requests and never hears anything again, so its own stall timer would
/// eventually fire and report a successful transfer as a failure.
pub fn encode_xfer_done(
    key: &[u8; 32],
    sender: &[u8; 32],
    target: &[u8; 32],
    xfer_id: &[u8; 16],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(XFER_HEADER_LEN + XFER_MAC_LEN);
    put_xfer_header(&mut out, XFER_DONE_PLAIN_VERSION, sender, target, xfer_id);
    append_xfer_tag(key, &mut out);
    out
}

pub fn decode_xfer_done(bytes: &[u8]) -> Option<([u8; 32], [u8; 32], [u8; 16])> {
    let parsed = take_xfer_header(bytes, XFER_DONE_PLAIN_VERSION)?;
    if bytes.len() != XFER_HEADER_LEN {
        return None;
    }
    Some(parsed)
}

/// Which end of a transfer a stream frame comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XferStreamRole {
    /// The sender: fetch this transfer from my QUIC endpoint at the port given.
    Serve,
    /// The recipient: I am dialling you, and the port given is mine, for your
    /// punch toward it.
    Fetch,
}

impl XferStreamRole {
    fn code(self) -> u8 {
        match self {
            Self::Serve => 1,
            Self::Fetch => 2,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Serve),
            2 => Some(Self::Fetch),
            _ => None,
        }
    }
}

/// A decoded stream frame's ports, and the address they are on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XferStreamPorts {
    pub quic: u16,
    /// The sender's upload listener, for a recipient whose QUIC dial cannot
    /// get through. `None` when the frame did not carry one.
    pub tcp: Option<u16>,
    /// The frame sender's public IPv4 as STUN reports it, when the two ends
    /// hold no direct session — the ordinary case in a room, where most
    /// members are reached through the relay. On a Serve frame it is where the
    /// recipient dials; on a Fetch frame, where the sender punches back. A
    /// claim, but one the pairwise tag binds to the frame's sender, and every
    /// connection made to it demands that sender's key, so a wrong one fails
    /// rather than reaching anyone else's service.
    pub public_ip: Option<std::net::Ipv4Addr>,
}

const XFER_SEAL_NONCE_LEN: usize = 12;
const XFER_STREAM_SEAL_DOMAIN: &[u8] = b"ember-channel-xfer-stream-v1\0";
const XFER_OFFER_SEAL_DOMAIN: &[u8] = b"ember-channel-xfer-offer-v1\0";

/// XOR a sealed control frame's body with a keystream only the two ends can
/// produce, separated per frame kind by `domain`.
///
/// Both ends hold the same pairwise key and each can send frames for one
/// transfer, so unlike a block — whose offset already picks a stream only one
/// plaintext ever uses — these take a random nonce from the wire. Without it
/// the sender's stream frame and the recipient's would share a keystream, and
/// anyone holding both would learn the XOR of their ports and addresses.
fn xfer_seal_xor(key: &[u8; 32], domain: &[u8], xfer_id: &[u8; 16], nonce: &[u8], data: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(domain);
    hasher.update(xfer_id);
    hasher.update(nonce);
    let mut reader = hasher.finalize_xof();
    let mut pad = [0u8; 64];
    for chunk in data.chunks_mut(pad.len()) {
        let pad = &mut pad[..chunk.len()];
        reader.fill(pad);
        for (byte, p) in chunk.iter_mut().zip(pad.iter()) {
            *byte ^= *p;
        }
    }
}

/// `hdr || nonce(12) || sealed(role(1) || quic_port(2 LE) || [tcp_port(2 LE)
/// || [ipv4(4)]]) || tag(16)`. A frame carrying an address but no TCP port
/// writes the port as zero.
///
/// Sealed because the frame may be forwarded through other members, and every
/// one of them can open the gossip envelope: what they would read is where each
/// end can be reached — its public address, when the two share no session.
/// Encrypt then MAC, as for blocks, so the tag covers the ciphertext and still
/// binds sender, target and transfer.
pub fn encode_xfer_stream(
    key: &[u8; 32],
    sender: &[u8; 32],
    target: &[u8; 32],
    xfer_id: &[u8; 16],
    role: XferStreamRole,
    ports: XferStreamPorts,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(XFER_HEADER_LEN + XFER_SEAL_NONCE_LEN + 9 + XFER_MAC_LEN);
    put_xfer_header(&mut out, XFER_STREAM_SEALED_VERSION, sender, target, xfer_id);
    let mut nonce = [0u8; XFER_SEAL_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    out.extend_from_slice(&nonce);
    let body = out.len();
    out.push(role.code());
    out.extend_from_slice(&ports.quic.to_le_bytes());
    let tcp = ports.tcp.filter(|p| *p != 0);
    let public_ip = ports.public_ip.filter(|ip| !ip.is_unspecified());
    if tcp.is_some() || public_ip.is_some() {
        out.extend_from_slice(&tcp.unwrap_or(0).to_le_bytes());
    }
    if let Some(ip) = public_ip {
        out.extend_from_slice(&ip.octets());
    }
    xfer_seal_xor(key, XFER_STREAM_SEAL_DOMAIN, xfer_id, &nonce, &mut out[body..]);
    append_xfer_tag(key, &mut out);
    out
}

/// Open a stream frame. Call only on a frame [`xfer_verify`] has already
/// accepted — decrypting first would be decrypting whatever a stranger sent.
///
/// Bytes past the ports are ignored, so a later build can append candidate
/// addresses without taking another frame number.
pub fn decode_xfer_stream(
    key: &[u8; 32],
    bytes: &[u8],
) -> Option<([u8; 32], [u8; 32], [u8; 16], XferStreamRole, XferStreamPorts)> {
    let (sender, target, xfer_id) = take_xfer_header(bytes, XFER_STREAM_SEALED_VERSION)?;
    let sealed = bytes.get(XFER_HEADER_LEN..)?;
    if sealed.len() < XFER_SEAL_NONCE_LEN + 3 {
        return None;
    }
    let (nonce, body) = sealed.split_at(XFER_SEAL_NONCE_LEN);
    let mut rest = body.to_vec();
    xfer_seal_xor(key, XFER_STREAM_SEAL_DOMAIN, &xfer_id, nonce, &mut rest);
    let role = XferStreamRole::from_code(rest[0])?;
    let quic = u16::from_le_bytes([rest[1], rest[2]]);
    if quic == 0 {
        return None;
    }
    let tcp = rest
        .get(3..5)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .filter(|p| *p != 0);
    let public_ip = rest
        .get(5..9)
        .map(|b| std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]))
        .filter(|ip| !ip.is_unspecified());
    Some((sender, target, xfer_id, role, XferStreamPorts { quic, tcp, public_ip }))
}

/// Capability behind a transfer's QUIC stream request.
///
/// Pairwise like [`derive_xfer_key`], under its own purpose so the stream tag
/// and the frame authenticator never share a key.
pub fn derive_xfer_stream_capability(
    our_ed25519_seed: &[u8; 32],
    peer_ed25519_pubkey: &[u8; 32],
    channel_id: &[u8; 16],
    xfer_id: &[u8; 16],
) -> Option<[u8; 32]> {
    // Pairwise purpose is capped at 64 bytes; this is 49.
    let mut purpose = Vec::with_capacity(17 + 16 + 16);
    purpose.extend_from_slice(b"ch-xfer-stream-v1");
    purpose.extend_from_slice(channel_id);
    purpose.extend_from_slice(xfer_id);
    crypto::derive_pairwise_capability(our_ed25519_seed, peer_ed25519_pubkey, &purpose, 0)
}

/// Total blocks a file of `size` bytes is cut into.
pub fn xfer_block_count(size: u64) -> u64 {
    size.div_ceil(XFER_BLOCK_SIZE as u64)
}

/// Offer signed by the **old channel key**, not the owner's user key.
/// Members share the content key, so an unsigned inner sender field is not
/// proof of ownership.
pub fn encode_channel_handoff_offer(
    channel_id: &[u8; 16],
    signing_key: &SigningKey,
    sender_pubkey: &[u8; 32],
    target_pubkey: &[u8; 32],
    version: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 32 + 8 + 64);
    out.push(HANDOFF_OFFER_PLAIN_VERSION);
    out.extend_from_slice(sender_pubkey);
    out.extend_from_slice(target_pubkey);
    out.extend_from_slice(&version.to_le_bytes());
    let sig = crypto::sign(
        signing_key,
        &handoff_offer_preimage(channel_id, sender_pubkey, target_pubkey, version),
    );
    out.extend_from_slice(&sig);
    out
}

pub fn decode_channel_handoff_offer(
    bytes: &[u8],
    channel_id: &[u8; 16],
    channel_pubkey: &[u8; 32],
) -> Option<([u8; 32], [u8; 32], u64)> {
    if bytes.len() != 137 || bytes[0] != HANDOFF_OFFER_PLAIN_VERSION {
        return None;
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[1..33]);
    let mut target = [0u8; 32];
    target.copy_from_slice(&bytes[33..65]);
    let version = u64::from_le_bytes(bytes[65..73].try_into().ok()?);
    let sig: [u8; 64] = bytes[73..137].try_into().ok()?;
    let vk = crypto::verifying_key_from_bytes(channel_pubkey)?;
    if !crypto::verify(
        &vk,
        &handoff_offer_preimage(channel_id, &sender, &target, version),
        &sig,
    ) {
        return None;
    }
    Some((sender, target, version))
}

fn handoff_offer_preimage(
    channel_id: &[u8; 16],
    sender_pubkey: &[u8; 32],
    target_pubkey: &[u8; 32],
    version: u64,
) -> Vec<u8> {
    let mut pre = Vec::with_capacity(HANDOFF_OFFER_DOMAIN.len() + 16 + 32 + 32 + 8);
    pre.extend_from_slice(HANDOFF_OFFER_DOMAIN);
    pre.extend_from_slice(channel_id);
    pre.extend_from_slice(sender_pubkey);
    pre.extend_from_slice(target_pubkey);
    pre.extend_from_slice(&version.to_le_bytes());
    pre
}

fn handoff_ready_preimage(
    channel_id: &[u8; 16],
    sender_pubkey: &[u8; 32],
    successor_pubkey: &[u8; 32],
    version: u64,
) -> Vec<u8> {
    let mut pre = Vec::with_capacity(HANDOFF_READY_DOMAIN.len() + 16 + 32 + 32 + 8);
    pre.extend_from_slice(HANDOFF_READY_DOMAIN);
    pre.extend_from_slice(channel_id);
    pre.extend_from_slice(sender_pubkey);
    pre.extend_from_slice(successor_pubkey);
    pre.extend_from_slice(&version.to_le_bytes());
    pre
}

/// Ready signed by the **nominee's user key**, bound to this room and version.
///
/// The matching offer is signed by the channel key. Ready was unsigned, so
/// anyone who saw the flooded offer could impersonate the nominee and name
/// their own successor. The owner checks this signature against the pending
/// target before publishing a DHT handoff.
pub fn encode_channel_handoff_ready(
    signing_key: &SigningKey,
    channel_id: &[u8; 16],
    sender_pubkey: &[u8; 32],
    successor_pubkey: &[u8; 32],
    version: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + 32 + 8 + 64);
    out.push(HANDOFF_READY_PLAIN_VERSION);
    out.extend_from_slice(sender_pubkey);
    out.extend_from_slice(successor_pubkey);
    out.extend_from_slice(&version.to_le_bytes());
    let sig = crypto::sign(
        signing_key,
        &handoff_ready_preimage(channel_id, sender_pubkey, successor_pubkey, version),
    );
    out.extend_from_slice(&sig);
    out
}

pub fn decode_channel_handoff_ready(
    bytes: &[u8],
    channel_id: &[u8; 16],
) -> Option<([u8; 32], [u8; 32], u64)> {
    if bytes.len() != 137 || bytes[0] != HANDOFF_READY_PLAIN_VERSION {
        return None;
    }
    let mut sender = [0u8; 32];
    sender.copy_from_slice(&bytes[1..33]);
    let mut successor = [0u8; 32];
    successor.copy_from_slice(&bytes[33..65]);
    let version = u64::from_le_bytes(bytes[65..73].try_into().ok()?);
    let sig: [u8; 64] = bytes[73..137].try_into().ok()?;
    let vk = crypto::verifying_key_from_bytes(&sender)?;
    if !crypto::verify(
        &vk,
        &handoff_ready_preimage(channel_id, &sender, &successor, version),
        &sig,
    ) {
        return None;
    }
    Some((sender, successor, version))
}

/// [`encode_channel_handoff_ready`] with the successor key's own signature
/// over the same preimage appended.
pub fn encode_channel_handoff_ready_proven(
    signing_key: &SigningKey,
    successor_signing_key: &SigningKey,
    channel_id: &[u8; 16],
    sender_pubkey: &[u8; 32],
    version: u64,
) -> Vec<u8> {
    let successor_pubkey = successor_signing_key.verifying_key().to_bytes();
    let mut out = encode_channel_handoff_ready(
        signing_key,
        channel_id,
        sender_pubkey,
        &successor_pubkey,
        version,
    );
    out[0] = HANDOFF_READY_PROVEN_PLAIN_VERSION;
    let proof = crypto::sign(
        successor_signing_key,
        &handoff_ready_preimage(channel_id, sender_pubkey, &successor_pubkey, version),
    );
    out.extend_from_slice(&proof);
    out
}

/// Decode a ready that proves its successor key. Both signatures must verify:
/// a frame claiming the proof and failing it is refused outright rather than
/// read as the legacy ready it starts with.
pub fn decode_channel_handoff_ready_proven(
    bytes: &[u8],
    channel_id: &[u8; 16],
) -> Option<([u8; 32], [u8; 32], u64)> {
    if bytes.len() != 137 + 64 || bytes[0] != HANDOFF_READY_PROVEN_PLAIN_VERSION {
        return None;
    }
    let mut legacy = bytes[..137].to_vec();
    legacy[0] = HANDOFF_READY_PLAIN_VERSION;
    let (sender, successor, version) = decode_channel_handoff_ready(&legacy, channel_id)?;
    let proof: [u8; 64] = bytes[137..].try_into().ok()?;
    let vk = crypto::verifying_key_from_bytes(&successor)?;
    if !crypto::verify(
        &vk,
        &handoff_ready_preimage(channel_id, &sender, &successor, version),
        &proof,
    ) {
        return None;
    }
    Some((sender, successor, version))
}

/// Whether a successor key named for `channel_id` could be a room at all: a
/// real Ed25519 point, and not the room it is meant to replace. Checked on
/// every ready, proven or not, because an owner still has to act on legacy
/// readies and those prove nothing about the key.
pub fn handoff_successor_fits(channel_id: &[u8; 16], successor_pubkey: &[u8; 32]) -> bool {
    crypto::verifying_key_from_bytes(successor_pubkey).is_some()
        && channel_id_from_pubkey(successor_pubkey) != *channel_id
}

/// Extra blob for a DHT handoff record: version, successor pubkey/id, flags.
pub fn encode_handoff_extra(
    version: u64,
    successor_pubkey: &[u8; 32],
    flags: u8,
) -> Vec<u8> {
    let successor_id = channel_id_from_pubkey(successor_pubkey);
    let mut extra = Vec::with_capacity(8 + 32 + 16 + 1);
    extra.extend_from_slice(&version.to_le_bytes());
    extra.extend_from_slice(successor_pubkey);
    extra.extend_from_slice(&successor_id);
    extra.push(flags);
    extra
}

pub fn decode_handoff_extra(extra: &[u8]) -> Option<(u64, [u8; 32], [u8; 16], u8)> {
    if extra.len() != 8 + 32 + 16 + 1 {
        return None;
    }
    let version = u64::from_le_bytes(extra[0..8].try_into().ok()?);
    let mut successor_pubkey = [0u8; 32];
    successor_pubkey.copy_from_slice(&extra[8..40]);
    let mut successor_id = [0u8; 16];
    successor_id.copy_from_slice(&extra[40..56]);
    if channel_id_from_pubkey(&successor_pubkey) != successor_id {
        return None;
    }
    Some((version, successor_pubkey, successor_id, extra[56]))
}

fn truncate_utf8_owned(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

const CHANNEL_RELAY_ENVELOPE_VERSION: u8 = 1;

/// Whether this build reads a gossip envelope ([`CHANNEL_MSG_VERSION`]) of
/// `version`, outer header or sealed body alike.
pub fn gossip_envelope_version_supported(version: u8) -> bool {
    version == CHANNEL_MSG_VERSION
}

/// Whether this build reads an overlay relay envelope of `version`.
pub fn relay_envelope_version_supported(version: u8) -> bool {
    version == CHANNEL_RELAY_ENVELOPE_VERSION
}

/// The room a frame names when its envelope version is one this build does
/// not read: the first byte is the version and the next sixteen the room id,
/// in both envelopes. A later version that moved the room id would only go
/// unreported. `None` for a version this build reads, or too short a frame.
pub fn unread_envelope_room(bytes: &[u8], supported: fn(u8) -> bool) -> Option<(u8, [u8; 16])> {
    let (&version, rest) = bytes.split_first()?;
    if supported(version) || rest.len() < 16 {
        return None;
    }
    let mut channel_id = [0u8; 16];
    channel_id.copy_from_slice(&rest[..16]);
    Some((version, channel_id))
}
/// `version(1) + channel_id(16) + target_id(16)` before the inner gossip body.
pub const CHANNEL_RELAY_ENVELOPE_HEADER: usize = 1 + 16 + 16;

/// The most an encoded gossip frame can be and still go out in one datagram
/// wrapped for an overlay relay hop, which is the only way a firewalled member
/// is reached. A frame between this and `MAX_DELIVERABLE_PAYLOAD` reaches every
/// member but those, and fails for them without a word.
pub const RELAYABLE_GOSSIP_MAX_BYTES: usize =
    super::dht::messages::MAX_DELIVERABLE_PAYLOAD - CHANNEL_RELAY_ENVELOPE_HEADER;

/// Overlay-buddy relay envelope. The hop cannot decrypt `inner` (AEAD).
pub fn encode_channel_relay_envelope(
    channel_id: &[u8; 16],
    target_id: &[u8; 16],
    inner: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHANNEL_RELAY_ENVELOPE_HEADER + inner.len());
    out.push(CHANNEL_RELAY_ENVELOPE_VERSION);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(target_id);
    out.extend_from_slice(inner);
    out
}

pub fn decode_channel_relay_envelope(bytes: &[u8]) -> Option<([u8; 16], [u8; 16], &[u8])> {
    if bytes.len() <= CHANNEL_RELAY_ENVELOPE_HEADER || bytes[0] != CHANNEL_RELAY_ENVELOPE_VERSION {
        return None;
    }
    let mut channel_id = [0u8; 16];
    channel_id.copy_from_slice(&bytes[1..17]);
    let mut target_id = [0u8; 16];
    target_id.copy_from_slice(&bytes[17..33]);
    Some((channel_id, target_id, &bytes[33..]))
}

/// Sliding-window admit: true if `now` can be recorded without exceeding
/// `limit` events in `window`.
pub fn rate_window_allow(
    times: &mut VecDeque<Instant>,
    now: Instant,
    window: Duration,
    limit: usize,
) -> bool {
    while times
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) > window)
    {
        times.pop_front();
    }
    if times.len() >= limit {
        return false;
    }
    times.push_back(now);
    true
}

/// Make a slot for `key` in a full per-author rate map by dropping the pair
/// heard from longest ago.
///
/// The map is shared by every room, and it used to refuse anyone new once it
/// was full. Throwaway keys cost nothing to make, so a handful of frames
/// naming a few hundred of them shut every member this device was not already
/// tracking out of every room, private ones included, for as long as the
/// stream kept up. Dropping the stalest entry keeps the same bound on size and
/// costs its owner only the rest of a short window; the newcomer is tracked
/// from here on, so nothing is admitted untracked.
pub fn make_room_in_rate_map<K: Eq + std::hash::Hash + Copy>(
    seen: &mut HashMap<K, VecDeque<Instant>>,
    key: &K,
    cap: usize,
) {
    if seen.len() < cap || seen.contains_key(key) {
        return;
    }
    // An empty window sorts first, being the one with nothing left to lose.
    let stalest = seen
        .iter()
        .min_by_key(|(_, times)| times.back().copied())
        .map(|(k, _)| *k);
    if let Some(stalest) = stalest {
        seen.remove(&stalest);
    }
}

/// Admit one chat message from `author` in `channel_id`, or refuse it as a
/// flood. Keyed on the room as well as the author so a member who is noisy in
/// one room is not throttled in another. Bounded at
/// `CHANNEL_GOSSIP_AUTHOR_CAP` pairs; see [`make_room_in_rate_map`].
pub fn author_gossip_allow(
    seen: &mut HashMap<([u8; 16], [u8; 32]), VecDeque<Instant>>,
    channel_id: [u8; 16],
    author: &[u8; 32],
    now: Instant,
) -> bool {
    let key = (channel_id, *author);
    make_room_in_rate_map(seen, &key, CHANNEL_GOSSIP_AUTHOR_CAP);
    let times = seen.entry(key).or_default();
    rate_window_allow(
        times,
        now,
        Duration::from_secs(1),
        CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC,
    )
}

/// Admit one history-sync request from `author` in `channel_id`, or refuse it.
///
/// Deliberately its own budget rather than sharing the chat one. Answering a
/// catch-up is the most expensive thing an unproven peer can ask us to do, and
/// the honest rate is one request per room every few minutes, so the two are
/// nowhere near each other. Shares the cap and the way a full map makes room
/// with [`author_gossip_allow`].
pub fn history_sync_allow(
    seen: &mut HashMap<([u8; 16], [u8; 32]), VecDeque<Instant>>,
    channel_id: [u8; 16],
    author: &[u8; 32],
    now: Instant,
) -> bool {
    let key = (channel_id, *author);
    make_room_in_rate_map(seen, &key, CHANNEL_GOSSIP_AUTHOR_CAP);
    let times = seen.entry(key).or_default();
    rate_window_allow(
        times,
        now,
        Duration::from_secs(60),
        CHANNEL_HISTORY_SYNC_PER_MIN,
    )
}

/// Drop rate-window tracking for keys with no activity inside `window`, so a
/// long session does not hold a slot for everyone who ever spoke.
///
/// Generic over the key because all three inbound budgets need it and each is
/// keyed differently — chat and catch-up by `(room, author)`, hop admission by
/// node id. The hop map is the one that most needs sweeping: it refuses any
/// newcomer once [`CHANNEL_GOSSIP_IN_PEER_CAP`] slots are taken, so without a
/// sweep a long session eventually stops accepting channel traffic from anyone
/// it has not already spoken to.
pub fn prune_rate_windows<K: Eq + std::hash::Hash>(
    seen: &mut HashMap<K, VecDeque<Instant>>,
    now: Instant,
    window: Duration,
) {
    seen.retain(|_, times| {
        times
            .back()
            .is_some_and(|t| now.saturating_duration_since(*t) <= window)
    });
}

/// Storers cannot decrypt a private extra; they only check the length so a
/// truncated or obviously-junk blob is dropped. Builds before 1.7.5 know only
/// the first two shapes, so they refuse a v2 record.
pub fn presence_extra_store_ok(extra: &[u8]) -> bool {
    extra.len() == 32
        || (extra.first() == Some(&PRESENCE_EXTRA_ENC_VERSION)
            && extra.len() == PRESENCE_EXTRA_ENC_LEN)
        || (extra.first() == Some(&PRESENCE_EXTRA_V2_VERSION)
            && extra.len() == PRESENCE_EXTRA_V2_LEN)
}

/// What the member's long-term key signs inside a v2 presence seal: that the
/// record signed by `pseudonym_pubkey` in this room, for this presence epoch,
/// live or departed, at this time, is theirs.
///
/// The pseudonym signs the record, so a storer holding someone's record cannot
/// re-sign it, and this ties the pseudonym to the member: a seal copied into a
/// record another key signs fails its AAD, and one re-sealed for that key by
/// someone holding the content key still carries this signature over the
/// member's own pseudonym.
fn presence_binding_preimage(
    channel_id: &[u8; 16],
    pseudonym_pubkey: &[u8; 32],
    presence_epoch: i64,
    departed: bool,
    timestamp: i64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(PRESENCE_BINDING_DOMAIN.len() + 16 + 32 + 8 + 1 + 8);
    out.extend_from_slice(PRESENCE_BINDING_DOMAIN);
    out.extend_from_slice(channel_id);
    out.extend_from_slice(pseudonym_pubkey);
    out.extend_from_slice(&presence_epoch.to_le_bytes());
    out.push(u8::from(departed));
    out.extend_from_slice(&timestamp.to_le_bytes());
    out
}

fn presence_extra_v2_aad(channel_id: &[u8; 16], pseudonym_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PRESENCE_EXTRA_V2_AAD.len() + 16 + 32);
    aad.extend_from_slice(PRESENCE_EXTRA_V2_AAD);
    aad.extend_from_slice(channel_id);
    aad.extend_from_slice(pseudonym_pubkey);
    aad
}

/// A private room's v2 presence extra: v1's noise key and padded nickname,
/// then the member's long-term key and its signature over
/// [`presence_binding_preimage`], all sealed under the content key with the
/// room and the pseudonym as AAD. The record's name stays empty.
#[allow(clippy::too_many_arguments)]
pub fn encode_presence_extra_v2(
    content_key: &[u8; 32],
    channel_id: &[u8; 16],
    pseudonym_pubkey: &[u8; 32],
    noise_pub: &[u8; 32],
    nickname: &str,
    language: u8,
    language2: u8,
    member: &SigningKey,
    presence_epoch: i64,
    departed: bool,
    timestamp: i64,
) -> Vec<u8> {
    let mut plain = vec![0u8; PRESENCE_V2_PLAIN_LEN];
    write_presence_identity(&mut plain, noise_pub, nickname, language, language2);
    let at = 33 + PRESENCE_NICK_PAD;
    plain[at..at + 32].copy_from_slice(&member.verifying_key().to_bytes());
    let binding = crypto::sign(
        member,
        &presence_binding_preimage(channel_id, pseudonym_pubkey, presence_epoch, departed, timestamp),
    );
    plain[at + 32..].copy_from_slice(&binding);
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(content_key));
    let mut nonce = [0u8; GOSSIP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &presence_extra_v2_aad(channel_id, pseudonym_pubkey),
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail for presence extra");
    let mut out = Vec::with_capacity(PRESENCE_EXTRA_V2_LEN);
    out.push(PRESENCE_EXTRA_V2_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&encrypted);
    out
}

/// A member's v2 presence opened: their long-term key, Noise key, nickname,
/// and the wire ids of their first and second languages (0 for none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresenceV2Member {
    pub member_pubkey: [u8; 32],
    pub noise_pub: [u8; 32],
    pub nickname: String,
    pub language: u8,
    pub language2: u8,
}

/// Open a v2 presence extra and check the member's binding to the record that
/// carried it. `None` for anything that does not open, is malformed, or whose
/// binding does not verify for exactly this pseudonym, epoch, flag and time.
pub fn decode_presence_extra_v2(
    content_key: &[u8; 32],
    channel_id: &[u8; 16],
    pseudonym_pubkey: &[u8; 32],
    extra: &[u8],
    presence_epoch: i64,
    departed: bool,
    timestamp: i64,
) -> Option<PresenceV2Member> {
    if extra.len() != PRESENCE_EXTRA_V2_LEN || extra[0] != PRESENCE_EXTRA_V2_VERSION {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(content_key));
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&extra[1..1 + GOSSIP_NONCE_LEN]),
            Payload {
                msg: &extra[1 + GOSSIP_NONCE_LEN..],
                aad: &presence_extra_v2_aad(channel_id, pseudonym_pubkey),
            },
        )
        .ok()?;
    if plain.len() != PRESENCE_V2_PLAIN_LEN {
        return None;
    }
    let (nickname, language, language2) = read_presence_identity(&plain)?;
    let at = 33 + PRESENCE_NICK_PAD;
    let member_pubkey: [u8; 32] = plain[at..at + 32].try_into().ok()?;
    let binding: [u8; 64] = plain[at + 32..].try_into().ok()?;
    let member = crypto::verifying_key_from_bytes(&member_pubkey)?;
    if !crypto::verify(
        &member,
        &presence_binding_preimage(channel_id, pseudonym_pubkey, presence_epoch, departed, timestamp),
        &binding,
    ) {
        return None;
    }
    let mut noise_pub = [0u8; 32];
    noise_pub.copy_from_slice(&plain[..32]);
    Some(PresenceV2Member {
        member_pubkey,
        noise_pub,
        nickname,
        language,
        language2,
    })
}

/// What anyone holding the content key can do with a member's v2 seal: open
/// it under the pseudonym it was made for and seal the same plaintext again
/// for another, binding and all. `None` if it does not open under `from`.
#[cfg(test)]
pub fn reseal_presence_extra_v2(
    content_key: &[u8; 32],
    channel_id: &[u8; 16],
    from_pseudonym: &[u8; 32],
    to_pseudonym: &[u8; 32],
    extra: &[u8],
) -> Option<Vec<u8>> {
    if extra.len() != PRESENCE_EXTRA_V2_LEN || extra[0] != PRESENCE_EXTRA_V2_VERSION {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(content_key));
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&extra[1..1 + GOSSIP_NONCE_LEN]),
            Payload {
                msg: &extra[1 + GOSSIP_NONCE_LEN..],
                aad: &presence_extra_v2_aad(channel_id, from_pseudonym),
            },
        )
        .ok()?;
    let mut nonce = [0u8; GOSSIP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &presence_extra_v2_aad(channel_id, to_pseudonym),
            },
        )
        .ok()?;
    let mut out = Vec::with_capacity(PRESENCE_EXTRA_V2_LEN);
    out.push(PRESENCE_EXTRA_V2_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&encrypted);
    Some(out)
}

/// Public rooms keep nickname in `file_name` and Noise pub as 32 raw extra
/// bytes (legacy). Private rooms leave `file_name` empty and seal both under
/// the content key so a storer cannot read membership metadata.
///
/// `language` and `language2` are wire ids, 0 for none, and are sealed only
/// in a private room: a public room's record carries them in its header (see
/// `dht::publish::channel_language_from_file_size`).
pub fn encode_presence_extra(
    private: bool,
    content_key: &[u8; 32],
    channel_id: &[u8; 16],
    noise_pub: &[u8; 32],
    nickname: &str,
    language: u8,
    language2: u8,
) -> (String, Vec<u8>) {
    if !private {
        return (truncate_nickname(nickname), noise_pub.to_vec());
    }
    let mut plain = vec![0u8; 32 + 1 + PRESENCE_NICK_PAD];
    write_presence_identity(&mut plain, noise_pub, nickname, language, language2);
    (
        String::new(),
        seal_presence_extra(content_key, channel_id, &plain),
    )
}

/// Noise key, nickname, and — for a sealed extra only — the wire ids of the
/// first and second languages it carries. `None` there means the legacy
/// public shape, whose languages live in the record header.
pub fn decode_presence_extra(
    content_key: Option<&[u8; 32]>,
    channel_id: &[u8; 16],
    extra: &[u8],
    file_name: &str,
) -> Option<([u8; 32], String, Option<(u8, u8)>)> {
    if extra.len() == 32 {
        let mut noise = [0u8; 32];
        noise.copy_from_slice(extra);
        return Some((noise, file_name.to_string(), None));
    }
    let key = content_key?;
    let plain = open_presence_extra(key, channel_id, extra)?;
    if plain.len() != 32 + 1 + PRESENCE_NICK_PAD {
        return None;
    }
    let mut noise = [0u8; 32];
    noise.copy_from_slice(&plain[..32]);
    let (nick, language, language2) = read_presence_identity(&plain)?;
    Some((noise, nick, Some((language, language2))))
}

/// The `noise_pub || nick_len || nick pad` head both sealed shapes share,
/// with the languages in the pad's last two bytes when the nickname leaves
/// them free.
fn write_presence_identity(
    plain: &mut [u8],
    noise_pub: &[u8; 32],
    nickname: &str,
    language: u8,
    language2: u8,
) {
    let nick = truncate_nickname(nickname);
    let nick_bytes = nick.as_bytes();
    plain[..32].copy_from_slice(noise_pub);
    plain[32] = nick_bytes.len() as u8;
    plain[33..33 + nick_bytes.len()].copy_from_slice(nick_bytes);
    if 33 + nick_bytes.len() <= PRESENCE_LANGUAGE_AT {
        plain[PRESENCE_LANGUAGE_AT] = language;
    }
    if 33 + nick_bytes.len() <= PRESENCE_LANGUAGE2_AT {
        plain[PRESENCE_LANGUAGE2_AT] = language2;
    }
}

fn read_presence_identity(plain: &[u8]) -> Option<(String, u8, u8)> {
    let nick_len = plain[32] as usize;
    if nick_len > PRESENCE_NICK_PAD {
        return None;
    }
    let nick = std::str::from_utf8(&plain[33..33 + nick_len])
        .ok()?
        .to_string();
    let language = if 33 + nick_len <= PRESENCE_LANGUAGE_AT {
        plain[PRESENCE_LANGUAGE_AT]
    } else {
        0
    };
    let language2 = if 33 + nick_len <= PRESENCE_LANGUAGE2_AT {
        plain[PRESENCE_LANGUAGE2_AT]
    } else {
        0
    };
    Some((nick, language, language2))
}

fn truncate_nickname(s: &str) -> String {
    if s.len() <= PRESENCE_NICK_PAD {
        return s.to_string();
    }
    let mut end = PRESENCE_NICK_PAD;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn presence_extra_aad(channel_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PRESENCE_EXTRA_AAD.len() + 16);
    aad.extend_from_slice(PRESENCE_EXTRA_AAD);
    aad.extend_from_slice(channel_id);
    aad
}

fn seal_presence_extra(key: &[u8; 32], channel_id: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(key));
    let mut nonce = [0u8; GOSSIP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &presence_extra_aad(channel_id),
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail for presence extra");
    let mut out = Vec::with_capacity(1 + GOSSIP_NONCE_LEN + encrypted.len());
    out.push(PRESENCE_EXTRA_ENC_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&encrypted);
    out
}

fn open_presence_extra(key: &[u8; 32], channel_id: &[u8; 16], extra: &[u8]) -> Option<Vec<u8>> {
    if extra.len() != PRESENCE_EXTRA_ENC_LEN || extra[0] != PRESENCE_EXTRA_ENC_VERSION {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(&extra[1..1 + GOSSIP_NONCE_LEN]),
            Payload {
                msg: &extra[1 + GOSSIP_NONCE_LEN..],
                aad: &presence_extra_aad(channel_id),
            },
        )
        .ok()
}

/// Record `msg_id` in the flood seen-set. Returns `true` the first time
/// this id is observed; later copies are dropped so a cycle cannot loop.
pub fn remember_gossip_id(
    seen: &mut HashMap<[u8; 16], Instant>,
    order: &mut VecDeque<[u8; 16]>,
    cap: usize,
    msg_id: [u8; 16],
    now: Instant,
) -> bool {
    if seen.contains_key(&msg_id) {
        return false;
    }
    while order.len() >= cap {
        if let Some(old) = order.pop_front() {
            seen.remove(&old);
        } else {
            break;
        }
    }
    seen.insert(msg_id, now);
    order.push_back(msg_id);
    true
}

const GOSSIP_BODY_KEY_DOMAIN: &[u8] = b"ember-channel-gossip-body-v1\0";

/// Dedup key for one exact sealed frame, as opposed to its id.
///
/// Kept in the same seen-set as ids; the domain keeps the two from colliding.
pub fn gossip_body_key(gossip: &ChannelGossip) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(GOSSIP_BODY_KEY_DOMAIN);
    hasher.update(&gossip.channel_id);
    hasher.update(&gossip.msg_id);
    hasher.update(&gossip.timestamp.to_le_bytes());
    hasher.update(&gossip.sender_counter.to_le_bytes());
    hasher.update(&gossip.ciphertext);
    let mut key = [0u8; 16];
    key.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    key
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipAdmission {
    /// First frame under this id.
    Fresh,
    /// The id was seen, but with a different body. A chat line's id is chosen
    /// by whoever sends first, so a member can sign their own line under
    /// somebody else's id and race it out; were the id alone the dedup key, the
    /// genuine line would be dropped here before storage could tell the two
    /// apart. Callers must treat these as chat-only and must not relay one
    /// they already hold, or the originator's own echo floods again.
    Variant,
    /// This exact frame was seen.
    Duplicate,
}

/// Flood dedup on id first, exact body second.
///
/// A fresh id also records its body key, so a byte-identical replay is a
/// [`GossipAdmission::Duplicate`] rather than a variant. [`forget_gossip_id`]
/// on the id alone still re-admits a retransmit: a fresh id never consults
/// the body key.
pub fn admit_gossip(
    seen: &mut HashMap<[u8; 16], Instant>,
    order: &mut VecDeque<[u8; 16]>,
    cap: usize,
    msg_id: [u8; 16],
    body_key: [u8; 16],
    now: Instant,
) -> GossipAdmission {
    if remember_gossip_id(seen, order, cap, msg_id, now) {
        let _ = remember_gossip_id(seen, order, cap, body_key, now);
        GossipAdmission::Fresh
    } else if remember_gossip_id(seen, order, cap, body_key, now) {
        GossipAdmission::Variant
    } else {
        GossipAdmission::Duplicate
    }
}

/// Undo a [`remember_gossip_id`] for a message refused on grounds that may not
/// hold next time — a rate limit rather than a validity failure.
///
/// Dedup runs before the body can even be decrypted, so a message refused
/// later in the pipeline has already spent its id. Left spent, every retransmit
/// is mistaken for a flood cycle and the message is lost on this node for good;
/// a legitimate burst is exactly the case that produces one.
pub fn forget_gossip_id(
    seen: &mut HashMap<[u8; 16], Instant>,
    order: &mut VecDeque<[u8; 16]>,
    msg_id: &[u8; 16],
) {
    if seen.remove(msg_id).is_none() {
        return;
    }
    if let Some(pos) = order.iter().rposition(|id| id == msg_id) {
        order.remove(pos);
    }
}

impl ChannelGossip {
    pub fn new_plaintext(
        channel_id: [u8; 16],
        content_key: &[u8; 32],
        sender_counter: u64,
        plaintext: &[u8],
        ttl: u8,
    ) -> Self {
        let mut msg_id = [0u8; 16];
        OsRng.fill_bytes(&mut msg_id);
        Self::sealed(
            channel_id,
            msg_id,
            content_key,
            sender_counter,
            plaintext,
            ttl,
            chrono::Utc::now().timestamp(),
        )
    }

    pub fn sealed(
        channel_id: [u8; 16],
        msg_id: [u8; 16],
        content_key: &[u8; 32],
        sender_counter: u64,
        plaintext: &[u8],
        ttl: u8,
        timestamp: i64,
    ) -> Self {
        let ciphertext = encrypt_gossip_body(
            content_key,
            &channel_id,
            &msg_id,
            sender_counter,
            timestamp,
            plaintext,
        );
        Self {
            channel_id,
            msg_id,
            ttl,
            timestamp,
            sender_counter,
            ciphertext,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(GOSSIP_HEADER_LEN + self.ciphertext.len());
        buf.push(CHANNEL_MSG_VERSION);
        buf.extend_from_slice(&self.channel_id);
        buf.extend_from_slice(&self.msg_id);
        buf.push(self.ttl);
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf.extend_from_slice(&self.sender_counter.to_le_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < GOSSIP_HEADER_LEN + GOSSIP_TAG_LEN {
            return None;
        }
        if bytes[0] != CHANNEL_MSG_VERSION {
            return None;
        }
        let mut channel_id = [0u8; 16];
        channel_id.copy_from_slice(&bytes[1..17]);
        let mut msg_id = [0u8; 16];
        msg_id.copy_from_slice(&bytes[17..33]);
        // Clamped, not trusted. The hop count has to mutate as a frame travels,
        // so it cannot live under the AEAD like the rest of the header — which
        // leaves the originator free to write 255 and have the mesh carry the
        // frame two hundred hops instead of eight. Dedup still stops loops and
        // holds each node to one relay, so the cost is reach rather than
        // runaway, but reach is the whole point of a hop budget.
        let ttl = bytes[33].min(CHANNEL_MSG_TTL_DEFAULT);
        let timestamp = i64::from_le_bytes(bytes[34..42].try_into().ok()?);
        let sender_counter = u64::from_le_bytes(bytes[42..50].try_into().ok()?);
        Some(Self {
            channel_id,
            msg_id,
            ttl,
            timestamp,
            sender_counter,
            ciphertext: bytes[50..].to_vec(),
        })
    }

    pub fn decrypt(&self, content_key: &[u8; 32]) -> Option<Vec<u8>> {
        decrypt_gossip_body(
            content_key,
            &self.channel_id,
            &self.msg_id,
            self.sender_counter,
            self.timestamp,
            &self.ciphertext,
        )
    }

    pub fn decremented_ttl(&self) -> Option<Self> {
        let ttl = self.ttl.checked_sub(1)?;
        if ttl == 0 {
            return None;
        }
        let mut next = self.clone();
        next.ttl = ttl;
        Some(next)
    }
}

fn gossip_aad(
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    sender_counter: u64,
    timestamp: i64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(GOSSIP_AAD_DOMAIN.len() + 16 + 16 + 8 + 8);
    aad.extend_from_slice(GOSSIP_AAD_DOMAIN);
    aad.extend_from_slice(channel_id);
    aad.extend_from_slice(msg_id);
    aad.extend_from_slice(&sender_counter.to_le_bytes());
    aad.extend_from_slice(&timestamp.to_le_bytes());
    aad
}

fn encrypt_gossip_body(
    key: &[u8; 32],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    sender_counter: u64,
    timestamp: i64,
    plaintext: &[u8],
) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(key));
    let mut nonce = [0u8; GOSSIP_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let aad = gossip_aad(channel_id, msg_id, sender_counter, timestamp);
    let encrypted = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail for channel-sized plaintext");
    let mut out = Vec::with_capacity(1 + GOSSIP_NONCE_LEN + encrypted.len());
    out.push(CHANNEL_MSG_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&encrypted);
    out
}

fn decrypt_gossip_body(
    key: &[u8; 32],
    channel_id: &[u8; 16],
    msg_id: &[u8; 16],
    sender_counter: u64,
    timestamp: i64,
    envelope: &[u8],
) -> Option<Vec<u8>> {
    if envelope.len() < GOSSIP_ENVELOPE_OVERHEAD || envelope[0] != CHANNEL_MSG_VERSION {
        return None;
    }
    let aad = gossip_aad(channel_id, msg_id, sender_counter, timestamp);
    let cipher = XChaCha20Poly1305::new(ChaChaKey::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(&envelope[1..1 + GOSSIP_NONCE_LEN]),
            Payload {
                msg: &envelope[1 + GOSSIP_NONCE_LEN..],
                aad: &aad,
            },
        )
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn an_unread_envelope_names_its_room_and_a_read_one_does_not() {
        let room = [0x42u8; 16];
        let gossip = ChannelGossip::new_plaintext(room, &[7u8; 32], 1, b"hi", 4).encode();
        assert_eq!(unread_envelope_room(&gossip, gossip_envelope_version_supported), None);

        let mut newer = gossip.clone();
        newer[0] = CHANNEL_MSG_VERSION + 1;
        assert_eq!(
            unread_envelope_room(&newer, gossip_envelope_version_supported),
            Some((CHANNEL_MSG_VERSION + 1, room))
        );
        assert!(ChannelGossip::decode(&newer).is_none());

        let relay = encode_channel_relay_envelope(&room, &[2u8; 16], &gossip);
        assert_eq!(unread_envelope_room(&relay, relay_envelope_version_supported), None);
        let mut newer_relay = relay;
        newer_relay[0] = CHANNEL_RELAY_ENVELOPE_VERSION + 1;
        assert_eq!(
            unread_envelope_room(&newer_relay, relay_envelope_version_supported),
            Some((CHANNEL_RELAY_ENVELOPE_VERSION + 1, room))
        );

        // Too short to carry a room id at all.
        assert_eq!(unread_envelope_room(&[9u8; 10], gossip_envelope_version_supported), None);
    }

    // One fixed room / message / time for the chat frames below. A signature
    // only verifies against the context it was made for, so both ends of a
    // test have to name the same one.
    const CHAT_CHANNEL: [u8; 16] = [3u8; 16];
    const CHAT_MSG_ID: [u8; 16] = [4u8; 16];
    const CHAT_TS: i64 = 1_700_000_000;

    /// A chat line signed by `sk` and bound to the fixed context above.
    fn chat_frame(sk: &SigningKey, text: &str) -> Vec<u8> {
        let pk = sk.verifying_key().to_bytes();
        let sig = chat_author_signature(sk, &pk, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS, text);
        encode_channel_chat_plain_presigned(&pk, &sig, text)
    }

    /// A revision of `CHAT_MSG_ID` signed by `sk`, dated `edited_at`.
    fn edit_frame(sk: &SigningKey, text: &str, edited_at: i64) -> Vec<u8> {
        let pk = sk.verifying_key().to_bytes();
        let sig = edit_author_signature(
            sk,
            &pk,
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS,
            edited_at,
            text,
        );
        encode_channel_chat_edit_presigned(&pk, &CHAT_MSG_ID, CHAT_TS, edited_at, &sig, text)
    }

    fn reaction_entry(sk: &SigningKey, target: [u8; 16], reaction: u8, at: i64) -> ChannelReaction {
        let pk = sk.verifying_key().to_bytes();
        let signature = reaction_signature(sk, &pk, &CHAT_CHANNEL, &target, at, reaction);
        ChannelReaction {
            target_msg_id: target,
            member: pk,
            reaction,
            reacted_at: at,
            signature,
        }
    }

    #[test]
    fn a_different_body_under_a_seen_channel_id_is_admitted_once_as_a_variant() {
        let key = [7u8; 32];
        let id = new_chat_msg_id(&CHAT_CHANNEL, &[0xA1u8; 32], CHAT_TS);
        let squat = ChannelGossip::sealed(CHAT_CHANNEL, id, &key, 1, b"mallory", 4, CHAT_TS);
        let genuine = ChannelGossip::sealed(CHAT_CHANNEL, id, &key, 1, b"alice", 4, CHAT_TS);
        let mut seen: HashMap<[u8; 16], Instant> = HashMap::new();
        let mut order: VecDeque<[u8; 16]> = VecDeque::new();
        let now = Instant::now();
        let admit = |g: &ChannelGossip,
                     seen: &mut HashMap<[u8; 16], Instant>,
                     order: &mut VecDeque<[u8; 16]>| {
            admit_gossip(seen, order, 64, g.msg_id, gossip_body_key(g), now)
        };

        assert_eq!(admit(&squat, &mut seen, &mut order), GossipAdmission::Fresh);
        // A relayed copy differs only in its hop count, which is outside the key.
        let relayed = squat.decremented_ttl().unwrap();
        assert_eq!(admit(&relayed, &mut seen, &mut order), GossipAdmission::Duplicate);
        assert_eq!(
            admit(&genuine, &mut seen, &mut order),
            GossipAdmission::Variant,
            "the genuine line must reach storage even when a squatter's frame came first"
        );
        assert_eq!(admit(&genuine, &mut seen, &mut order), GossipAdmission::Duplicate);

        // Forgetting the id alone still re-admits a retransmit of the original.
        forget_gossip_id(&mut seen, &mut order, &id);
        assert_eq!(admit(&squat, &mut seen, &mut order), GossipAdmission::Fresh);
    }

    #[test]
    fn a_chat_msg_id_binds_only_its_author_room_and_timestamp() {
        let alice = [0xA1u8; 32];
        let mallory = [0x3Cu8; 32];
        let id = new_chat_msg_id(&CHAT_CHANNEL, &alice, CHAT_TS);
        assert!(chat_msg_id_binds(&CHAT_CHANNEL, &id, &alice, CHAT_TS));
        assert!(
            !chat_msg_id_binds(&CHAT_CHANNEL, &id, &mallory, CHAT_TS),
            "an edit signed by someone else must not be able to claim the line"
        );
        assert!(!chat_msg_id_binds(&[9u8; 16], &id, &alice, CHAT_TS));
        assert!(
            !chat_msg_id_binds(&CHAT_CHANNEL, &id, &alice, CHAT_TS + 60),
            "a re-dated original would reopen the edit window"
        );
        // Ids minted before the binding are random and bind to nobody.
        assert!(!chat_msg_id_binds(&CHAT_CHANNEL, &CHAT_MSG_ID, &alice, CHAT_TS));

        assert!(chat_msg_id_binds_hex(
            &hex::encode(CHAT_CHANNEL),
            &hex::encode(id),
            &hex::encode(alice).to_ascii_uppercase(),
            CHAT_TS,
        ));
        assert!(!chat_msg_id_binds_hex(
            &hex::encode(CHAT_CHANNEL),
            "handoff-x-1",
            &hex::encode(alice),
            CHAT_TS,
        ));

        // Same author, same second: still distinct lines.
        let ids: HashSet<[u8; 16]> = (0..256)
            .map(|_| new_chat_msg_id(&CHAT_CHANNEL, &alice, CHAT_TS))
            .collect();
        assert_eq!(ids.len(), 256);
    }

    #[test]
    fn an_edit_round_trips_and_is_bound_to_its_author_room_and_target() {
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let bob = SigningKey::generate(&mut rand::rngs::OsRng);
        let alice_pk = alice.verifying_key().to_bytes();

        let frame = edit_frame(&alice, "fixed the typo", CHAT_TS + 30);
        let edit = decode_channel_chat_edit(&frame, &CHAT_CHANNEL).unwrap();
        assert_eq!(edit.sender, alice_pk);
        assert_eq!(edit.target_msg_id, CHAT_MSG_ID);
        assert_eq!(edit.original_timestamp, CHAT_TS);
        assert_eq!(edit.edited_at, CHAT_TS + 30);
        assert_eq!(edit.text, "fixed the typo");

        // Re-serving on a catch-up rebuilds the same bytes from the stored
        // parts, so a member can pass on somebody else's revision without being
        // able to author one.
        let replayed = encode_channel_chat_edit_presigned(
            &edit.sender,
            &edit.target_msg_id,
            edit.original_timestamp,
            edit.edited_at,
            &edit.signature,
            &edit.text,
        );
        assert_eq!(replayed, frame);

        // Wrong room, and a body claiming an author who did not sign it.
        assert!(decode_channel_chat_edit(&frame, &[9u8; 16]).is_none());
        let mut forged = frame.clone();
        forged[1..33].copy_from_slice(&bob.verifying_key().to_bytes());
        assert!(
            decode_channel_chat_edit(&forged, &CHAT_CHANNEL).is_none(),
            "an edit naming another member must not be attributed to them"
        );

        // Every signed field is load-bearing: flipping the target, either
        // timestamp, or the text must all invalidate it.
        for byte in [33usize, 49, 57, frame.len() - 1] {
            let mut tampered = frame.clone();
            tampered[byte] ^= 0xFF;
            assert!(
                decode_channel_chat_edit(&tampered, &CHAT_CHANNEL).is_none(),
                "byte {byte} is inside the signed preimage and must not be malleable"
            );
        }
    }

    const PARENT: [u8; 16] = [
        0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8,
        0xf9,
    ];

    #[test]
    fn a_reply_trailer_round_trips_and_a_plain_line_is_untouched() {
        assert_eq!(with_reply_trailer("hello", None), "hello");
        assert_eq!(split_reply_trailer("hello"), ("hello", None));

        let wire = with_reply_trailer("hello\nworld", Some(&PARENT));
        assert_eq!(wire.chars().count(), "hello\nworld".chars().count() + REPLY_TRAILER_CHARS);
        assert_eq!(wire.len(), "hello\nworld".len() + REPLY_TRAILER_BYTES);
        assert_eq!(split_reply_trailer(&wire), ("hello\nworld", Some(PARENT)));
        assert_eq!(chat_display_text(&wire), "hello\nworld");
        // Every character added is a default-ignorable tag character, which is
        // what makes the trailer draw as nothing on a build that ignores it.
        assert!(wire[..].strip_prefix("hello\nworld").unwrap().chars().all(|c| {
            ('\u{E0000}'..='\u{E0FFF}').contains(&c)
        }));

        assert_eq!(
            chat_reply_parent_hex(&wire, &hex::encode(CHAT_MSG_ID)),
            Some(hex::encode(PARENT))
        );
        assert_eq!(
            chat_reply_parent_hex(&wire, &hex::encode(PARENT).to_ascii_uppercase()),
            None,
            "a line naming itself as its parent is not a reply"
        );
        assert_eq!(chat_reply_parent_hex("hello", "00"), None);
    }

    #[test]
    fn only_the_exact_trailer_form_is_read_as_a_reply() {
        let wire = with_reply_trailer("hi", Some(&PARENT));

        // Nothing to reply with: left alone, as the invisible text it is.
        let bare = with_reply_trailer("", Some(&PARENT));
        assert_eq!(split_reply_trailer(&bare), (bare.as_str(), None));

        // Upper-case tag digits would not re-encode to the same bytes.
        let upper: String = wire
            .chars()
            .map(|c| match c as u32 {
                x @ 0xE0061..=0xE0066 => char::from_u32(x - 0x20).unwrap(),
                _ => c,
            })
            .collect();
        assert_ne!(upper, wire);
        assert_eq!(split_reply_trailer(&upper).1, None);

        // One digit short, a trailer mid-text, and a flag's tag sequence.
        let mut short = wire.clone();
        short.pop();
        assert_eq!(split_reply_trailer(&short).1, None);
        let buried = format!("{wire} and more");
        assert_eq!(split_reply_trailer(&buried).1, None);
        let flag = "go \u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}";
        assert_eq!(split_reply_trailer(flag), (flag, None));
        let flag_reply = with_reply_trailer(flag, Some(&PARENT));
        assert_eq!(split_reply_trailer(&flag_reply), (flag, Some(PARENT)));

        // Pasted trailers go, however many; the body before them stays.
        let doubled = with_reply_trailer(&wire, Some(&[7u8; 16]));
        assert_eq!(split_reply_trailer(&doubled), (wire.as_str(), Some([7u8; 16])));
        assert_eq!(strip_reply_trailers(&doubled), "hi");
        assert_eq!(strip_reply_trailers("plain"), "plain");
    }

    /// The compatibility claim, checked against the decoder a v1.6 build runs.
    ///
    /// `decode_channel_chat_plain` and `sanitize_chat_text` are byte-for-byte
    /// what v1.6.0 through v1.6.7 shipped, so this is the old receive path, not a
    /// model of it: the line verifies, sanitising leaves it unchanged (so the
    /// signature is kept and the line is re-served), it fits the 4096-byte cap
    /// the old receiver checks, and the text it hands on is the body plus
    /// characters that draw as nothing.
    #[test]
    fn a_reply_verifies_and_survives_the_v1_6_receive_path_unchanged() {
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let body = "x".repeat(4096 - REPLY_TRAILER_BYTES);
        let wire = with_reply_trailer(&body, Some(&PARENT));
        assert_eq!(wire.len(), 4096, "the longest reply a sender allows fits the old cap");

        let frame = chat_frame(&alice, &wire);
        let (pk, text, _sig) =
            decode_channel_chat_plain(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS)
                .expect("an old build must accept a reply as an ordinary signed line");
        assert_eq!(pk, alice.verifying_key().to_bytes());
        assert_eq!(text, wire);
        let cleaned = crate::security::sanitize_chat_text(&text);
        assert_eq!(cleaned, text, "sanitising must not touch the trailer, or the signature is dropped");
        assert!(!cleaned.is_empty() && cleaned.len() <= 4096);
        assert_eq!(split_reply_trailer(&text), (body.as_str(), Some(PARENT)));
    }

    #[test]
    fn the_authors_signature_covers_the_reply_reference() {
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let wire = with_reply_trailer("agreed", Some(&PARENT));
        let frame = chat_frame(&alice, &wire);
        assert!(decode_channel_chat_plain(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_some());

        // Retargeted at another line, and stripped back to a plain line, by a
        // relay that holds the room key but not the author's signing key.
        let sig: [u8; 64] = frame[33..97].try_into().unwrap();
        let pk = alice.verifying_key().to_bytes();
        let retargeted = encode_channel_chat_plain_presigned(
            &pk,
            &sig,
            &with_reply_trailer("agreed", Some(&[0xEEu8; 16])),
        );
        let stripped = encode_channel_chat_plain_presigned(&pk, &sig, "agreed");
        for forged in [retargeted, stripped] {
            assert!(
                decode_channel_chat_plain(&forged, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none(),
                "the parent a line answers is part of what its author signed"
            );
        }
        // Any single byte of the trailer.
        for at in (frame.len() - REPLY_TRAILER_BYTES)..frame.len() {
            let mut tampered = frame.clone();
            tampered[at] ^= 0x01;
            assert!(
                decode_channel_chat_plain(&tampered, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS)
                    .is_none(),
                "trailer byte {at} must not be malleable"
            );
        }
    }

    #[test]
    fn an_edit_of_a_reply_carries_the_same_signed_reference() {
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let revised = with_reply_trailer("agreed, mostly", Some(&PARENT));
        let frame = edit_frame(&alice, &revised, CHAT_TS + 30);
        let edit = decode_channel_chat_edit(&frame, &CHAT_CHANNEL).unwrap();
        assert_eq!(split_reply_trailer(&edit.text), ("agreed, mostly", Some(PARENT)));
        assert_eq!(crate::security::sanitize_chat_text(&edit.text), edit.text);

        let pk = alice.verifying_key().to_bytes();
        let stripped = encode_channel_chat_edit_presigned(
            &pk,
            &CHAT_MSG_ID,
            CHAT_TS,
            CHAT_TS + 30,
            &edit.signature,
            "agreed, mostly",
        );
        assert!(
            decode_channel_chat_edit(&stripped, &CHAT_CHANNEL).is_none(),
            "an edit's reference is signed too, so a relay cannot detach the quote"
        );
    }

    #[test]
    fn the_edit_window_needs_both_the_authors_clock_and_our_own() {
        let sent = 1_000_000i64;
        let seen = 2_000_000i64;

        // Inside the window on both clocks.
        assert!(edit_within_window(sent, sent + 60, seen, seen + 60));
        // The author claims a gap wider than the window.
        assert!(!edit_within_window(
            sent,
            sent + CHANNEL_EDIT_WINDOW_SECS + 1,
            seen,
            seen + 60
        ));
        // The author claims a tight gap, but we have held the line for a day —
        // this is the backdating case the second clock exists to refuse.
        assert!(!edit_within_window(sent, sent + 60, seen, seen + 86_400));
        // An edit dated before the line it revises is nonsense.
        assert!(!edit_within_window(sent, sent - 1, seen, seen + 60));
        // A row from before `first_seen_at` existed is judged on the author's
        // clock alone rather than refused outright.
        assert!(edit_within_window(sent, sent + 60, 0, seen + 86_400));
    }

    #[test]
    fn a_reaction_batch_verifies_each_entry_independently() {
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let bob = SigningKey::generate(&mut rand::rngs::OsRng);
        let other_target = [7u8; 16];

        let entries = vec![
            reaction_entry(&alice, CHAT_MSG_ID, REACTION_UP, CHAT_TS + 1),
            reaction_entry(&bob, CHAT_MSG_ID, REACTION_DOWN, CHAT_TS + 2),
            // One batch may span several lines, which is what makes a catch-up
            // affordable.
            reaction_entry(&alice, other_target, REACTION_UP, CHAT_TS + 3),
        ];
        let frame = encode_channel_reactions(&entries);
        let decoded = decode_channel_reactions(&frame, &CHAT_CHANNEL).unwrap();
        assert_eq!(decoded, entries);

        // A forged entry is dropped on its own; the genuine ones beside it
        // survive, because a batch is a bundle of independent claims.
        let mut tampered = frame.clone();
        let second = 2 + REACTION_ENTRY_LEN;
        tampered[second + 48] = REACTION_UP;
        let decoded = decode_channel_reactions(&tampered, &CHAT_CHANNEL).unwrap();
        assert_eq!(decoded.len(), 2, "only the edited entry should be discarded");
        assert!(decoded.iter().all(|e| e.member != bob.verifying_key().to_bytes()));

        // Wrong room invalidates the whole batch, entry by entry.
        assert!(decode_channel_reactions(&frame, &[9u8; 16])
            .unwrap()
            .is_empty());

        // A malformed frame is refused rather than partially read.
        assert!(decode_channel_reactions(&frame[..frame.len() - 1], &CHAT_CHANNEL).is_none());
        assert!(decode_channel_reactions(&[REACTION_PLAIN_VERSION, 0], &CHAT_CHANNEL).is_none());
    }

    #[test]
    fn a_reaction_value_this_build_does_not_draw_still_survives_a_round_trip() {
        // Forward compatibility: a newer build's reaction has to reach the rest
        // of the room through this one, or a mixed-version room loses reactions
        // every time one passes through an older peer.
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let future = reaction_entry(&alice, CHAT_MSG_ID, 200, CHAT_TS + 1);
        let frame = encode_channel_reactions(std::slice::from_ref(&future));
        let decoded = decode_channel_reactions(&frame, &CHAT_CHANNEL).unwrap();
        assert_eq!(decoded, vec![future]);
    }

    #[test]
    fn every_curated_reaction_round_trips_in_the_frame_v1_6_parses() {
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let entries: Vec<ChannelReaction> = (REACTION_UP..=REACTION_CURATED_MAX)
            .map(|code| {
                let mut target = CHAT_MSG_ID;
                target[0] = code;
                reaction_entry(&alice, target, code, CHAT_TS + i64::from(code))
            })
            .collect();
        assert!(entries.len() <= CHANNEL_REACTION_MAX_PER_FRAME);
        let frame = encode_channel_reactions(&entries);
        // The layout v1.6.x decodes: same version byte, same 121-byte entry,
        // the code a single byte in the same place. A richer set that needed a
        // wider field would have been a new frame those builds drop whole.
        assert_eq!(frame[0], 20);
        assert_eq!(REACTION_ENTRY_LEN, 121);
        assert_eq!(frame.len(), 2 + entries.len() * 121);
        for (i, entry) in entries.iter().enumerate() {
            assert_eq!(frame[2 + i * REACTION_ENTRY_LEN + 48], entry.reaction);
        }
        let decoded = decode_channel_reactions(&frame, &CHAT_CHANNEL).unwrap();
        assert_eq!(decoded, entries);
    }

    #[test]
    fn a_curated_code_is_bound_by_the_signature() {
        // Relabelling 🎉 as 👍 in transit must not survive: the code is what
        // old builds count, so a hop rewriting it would put words in a
        // member's mouth on exactly the builds that cannot see the original.
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let entry = reaction_entry(&alice, CHAT_MSG_ID, 8, CHAT_TS + 1);
        let mut frame = encode_channel_reactions(std::slice::from_ref(&entry));
        frame[2 + 48] = REACTION_UP;
        assert_eq!(decode_channel_reactions(&frame, &CHAT_CHANNEL), Some(Vec::new()));
    }

    #[test]
    fn the_curated_range_starts_after_none_and_stops_at_the_last_shipped_code() {
        assert!(!reaction_is_curated(REACTION_NONE));
        for code in [REACTION_UP, REACTION_DOWN, REACTION_HEART] {
            assert!(reaction_is_curated(code), "{code} must keep its v1.6 meaning");
        }
        assert!(reaction_is_curated(REACTION_CURATED_MAX));
        assert!(!reaction_is_curated(REACTION_CURATED_MAX + 1));
        assert!(!reaction_is_curated(u8::MAX));
    }

    #[test]
    fn a_reaction_batch_refuses_more_than_one_frame_holds() {
        let alice = SigningKey::generate(&mut rand::rngs::OsRng);
        let entries: Vec<ChannelReaction> = (0..CHANNEL_REACTION_MAX_PER_FRAME + 5)
            .map(|i| {
                let mut target = [0u8; 16];
                target[0] = i as u8;
                reaction_entry(&alice, target, REACTION_UP, CHAT_TS + i as i64)
            })
            .collect();
        let frame = encode_channel_reactions(&entries);
        let decoded = decode_channel_reactions(&frame, &CHAT_CHANNEL).unwrap();
        assert_eq!(
            decoded.len(),
            CHANNEL_REACTION_MAX_PER_FRAME,
            "the encoder must clamp rather than emit a frame no receiver accepts"
        );
    }

    #[test]
    fn channel_id_matches_ember_node_id_derivation() {
        let ident = ChannelIdentity::generate();
        let vk = crypto::verifying_key_from_bytes(&ident.pubkey).unwrap();
        assert_eq!(ident.channel_id, crypto::node_id_from_public_key(&vk));
        assert_eq!(ident.channel_id, channel_id_from_pubkey(&ident.pubkey));
    }

    #[test]
    fn public_and_private_content_keys_differ() {
        let ident = ChannelIdentity::generate();
        let public = content_key(&public_join_secret(&ident.pubkey));
        let private = content_key(&generate_private_join_secret());
        assert_ne!(public, private);
        assert_eq!(
            content_key(&public_join_secret(&ident.pubkey)),
            public,
            "content key must be deterministic"
        );
    }

    #[test]
    fn index_keys_are_sharded_and_stable() {
        let keys = all_index_keys();
        let unique: std::collections::HashSet<_> = keys.iter().copied().collect();
        assert_eq!(unique.len(), INDEX_SHARD_COUNT as usize);
        assert_eq!(index_key(0), index_key(INDEX_SHARD_COUNT));
        let id = [0x11u8; 16];
        assert_eq!(index_key_for_channel(&id), index_key(index_shard(&id)));
        assert!(keys.iter().all(is_index_key));
        assert!(!is_index_key(&[0x11u8; 16]));
    }

    #[test]
    fn presence_key_rotates_with_epoch_and_secret() {
        let id = [0xAAu8; 16];
        let secret = [0xBBu8; 32];
        let e0 = presence_key(&id, &secret, 0);
        let e1 = presence_key(&id, &secret, 1);
        let other = presence_key(&id, &[0xCCu8; 32], 0);
        assert_ne!(e0, e1);
        assert_ne!(e0, other);
        assert_eq!(presence_epoch(PRESENCE_EPOCH_SECS - 1), 0);
        assert_eq!(presence_epoch(PRESENCE_EPOCH_SECS), 1);
    }

    /// The room-blind key stands where the channel pubkey stands and meets the
    /// rule every storer applies to that pair, names neither the room nor its
    /// key, and changes with the join secret.
    #[test]
    fn the_room_blind_key_satisfies_the_storer_rule_and_hides_the_room() {
        let ident = ChannelIdentity::generate();
        let secret = [0x5Au8; 32];
        let (blind_id, blind_pub) = presence_room_blind(&ident.channel_id, &secret);
        assert!(crypto::verifying_key_from_bytes(&blind_pub).is_some());
        assert_eq!(crypto::node_id_from_ed25519_bytes(&blind_pub), Some(blind_id));
        assert_ne!(blind_id, ident.channel_id);
        assert_ne!(blind_pub, ident.pubkey);
        assert_eq!(presence_room_blind(&ident.channel_id, &secret), (blind_id, blind_pub));
        assert_ne!(presence_room_blind(&ident.channel_id, &[0x5Bu8; 32]).0, blind_id);
        assert_ne!(presence_room_blind(&[0x01; 16], &secret).0, blind_id);

        let member = [0x11u8; 32];
        let a = presence_pseudonym(&member, &ident.channel_id, &secret).verifying_key();
        assert_eq!(a, presence_pseudonym(&member, &ident.channel_id, &secret).verifying_key());
        assert_ne!(a, presence_pseudonym(&member, &ident.channel_id, &[0x5Bu8; 32]).verifying_key());
        assert_ne!(a, presence_pseudonym(&member, &[0x01; 16], &secret).verifying_key());
        assert_ne!(a, presence_pseudonym(&[0x12u8; 32], &ident.channel_id, &secret).verifying_key());
        assert_ne!(a.to_bytes(), SigningKey::from_bytes(&member).verifying_key().to_bytes());
    }

    /// The owner and the member derive the same blind from their own seeds,
    /// nobody else does, and it does not depend on the epoch; the v2 key is
    /// built from the room, the member id and the epoch alone, so a storer can
    /// recompute it, and it is never the v1 key.
    #[test]
    fn the_v2_epoch_blind_is_pairwise_and_the_key_is_recomputable_from_the_record() {
        let channel_id = [0x31u8; 16];
        let owner = [0x0Au8; 32];
        let member = [0x0Bu8; 32];
        let former = [0x0Cu8; 32];
        let public = |seed: &[u8; 32]| SigningKey::from_bytes(seed).verifying_key().to_bytes();
        let blind = epoch_blind(&owner, &public(&member), &channel_id).unwrap();
        assert_eq!(epoch_blind(&member, &public(&owner), &channel_id), Some(blind));
        // A former member holds its own pairwise secret with the owner, not
        // this one, so it cannot test whether this key was resealed to.
        assert_ne!(epoch_blind(&former, &public(&owner), &channel_id), Some(blind));
        assert_ne!(epoch_blind(&owner, &public(&former), &channel_id), Some(blind));
        assert_ne!(epoch_blind(&owner, &public(&member), &[0x32u8; 16]), Some(blind));
        // Not the envelope's wrapping key at any epoch.
        for epoch in 0..3 {
            assert_ne!(
                derive_channel_epoch_secret(&owner, &public(&member), &channel_id, epoch),
                Some(blind)
            );
        }

        let id = epoch_member_id(&blind, 4);
        assert_ne!(id, public(&member));
        assert_ne!(id, blind);
        // One member's records in two epochs carry ids a storer cannot link.
        assert_ne!(id, epoch_member_id(&blind, 5));
        let v2 = epoch_key_v2(&channel_id, &id, 4);
        assert_ne!(v2, epoch_key(&channel_id, &public(&member), 4));
        assert_ne!(v2, epoch_key(&channel_id, &id, 4));
        assert_ne!(v2, epoch_key_v2(&channel_id, &id, 5));
        assert_ne!(v2, epoch_key_v2(&[0x32u8; 16], &id, 4));
        let other = epoch_member_id(&epoch_blind(&owner, &public(&former), &channel_id).unwrap(), 4);
        assert_ne!(v2, epoch_key_v2(&channel_id, &other, 4));
    }

    #[test]
    fn public_invite_round_trip_binds_id_to_pubkey() {
        let ident = ChannelIdentity::generate();
        let invite = ChannelInvite {
            channel_id: ident.channel_id,
            pubkey: ident.pubkey,
            name: "General chat".into(),
            join_secret: public_join_secret(&ident.pubkey),
            private: false,
            key_epoch: 0,
        };
        let parsed = ChannelInvite::parse(&invite.format()).unwrap();
        assert_eq!(parsed, invite);
        assert!(!parsed.format().contains("&k="));
    }

    #[test]
    fn private_invite_carries_join_secret() {
        let ident = ChannelIdentity::generate();
        let secret = generate_private_join_secret();
        let invite = ChannelInvite {
            channel_id: ident.channel_id,
            pubkey: ident.pubkey,
            name: "café ☕".into(),
            join_secret: secret,
            private: true,
            key_epoch: 5,
        };
        let parsed = ChannelInvite::parse(&invite.format()).unwrap();
        assert_eq!(parsed.join_secret, secret);
        assert!(parsed.private);
        assert_eq!(parsed.name, "café ☕");
        assert_eq!(parsed.key_epoch, 5, "the invite states which epoch it is for");

        // An invite from before this field existed, or from a room that never
        // rotated, reads as epoch 0 rather than failing to parse — the secret is
        // what matters and it is still intact.
        let older = invite.format().replace("&e=5", "");
        let parsed = ChannelInvite::parse(&older).expect("older invites still parse");
        assert_eq!(parsed.join_secret, secret);
        assert_eq!(parsed.key_epoch, 0);

        // A mangled epoch is treated the same way, for the same reason: these
        // are pasted by hand.
        let mangled = invite.format().replace("&e=5", "&e=notanumber");
        let parsed = ChannelInvite::parse(&mangled).expect("a bad epoch is not fatal");
        assert_eq!(parsed.join_secret, secret);
        assert_eq!(parsed.key_epoch, 0);

        // A public invite never carries one: its key is derived, not rotated.
        let public = ChannelInvite {
            channel_id: ident.channel_id,
            pubkey: ident.pubkey,
            name: String::new(),
            join_secret: public_join_secret(&ident.pubkey),
            private: false,
            key_epoch: 9,
        };
        assert!(!public.format().contains("&e="));
        assert_eq!(ChannelInvite::parse(&public.format()).unwrap().key_epoch, 0);
    }

    /// A private invite whose secret is mangled must not join the room as
    /// public, and a second copy of a field must not decide which room it is.
    #[test]
    fn a_mangled_or_doubled_private_invite_is_refused() {
        let ident = ChannelIdentity::generate();
        let secret = generate_private_join_secret();
        let invite = ChannelInvite {
            channel_id: ident.channel_id,
            pubkey: ident.pubkey,
            name: "Secret".into(),
            join_secret: secret,
            private: true,
            key_epoch: 3,
        };
        let uri = invite.format();
        let k = format!("&k={}", hex::encode(secret));
        assert!(ChannelInvite::parse(&uri.replace(&k, "&k=zz")).is_none(), "a bad secret");
        assert!(ChannelInvite::parse(&format!("{uri}{k}")).is_none(), "a second secret");
        assert!(
            ChannelInvite::parse(&format!("{uri}&pk={}", hex::encode(ident.pubkey))).is_none(),
            "a second pubkey"
        );
        let huge = uri.replace("&e=3", &format!("&e={}", u64::MAX));
        assert_eq!(
            ChannelInvite::parse(&huge).expect("the secret is intact").key_epoch,
            0,
            "an implausible epoch is read as absent"
        );
    }

    #[test]
    fn invite_with_mismatched_id_is_rejected() {
        let ident = ChannelIdentity::generate();
        let mut uri = format!(
            "{URI_SCHEME}{}?pk={}",
            hex::encode([0u8; 16]),
            hex::encode(ident.pubkey)
        );
        assert!(ChannelInvite::parse(&uri).is_none());
        uri = format!(
            "{URI_SCHEME}{}?pk={}",
            hex::encode(ident.channel_id),
            hex::encode([1u8; 32])
        );
        assert!(ChannelInvite::parse(&uri).is_none());
    }

    #[test]
    fn xor_neighbors_are_deterministic_and_exclude_self() {
        let self_pk = [1u8; 32];
        let mut members = vec![self_pk];
        for i in 2u8..=20 {
            members.push([i; 32]);
        }
        let a = xor_closest_neighbors(&self_pk, &members, CHANNEL_NEIGHBOR_COUNT);
        let b = xor_closest_neighbors(&self_pk, &members, CHANNEL_NEIGHBOR_COUNT);
        assert_eq!(a, b);
        assert_eq!(a.len(), CHANNEL_NEIGHBOR_COUNT);
        assert!(!a.contains(&self_pk));
    }

    #[test]
    fn presence_departure_is_skipped_for_us_while_in_the_room() {
        let us = [1u8; 32];
        let them = [2u8; 32];
        assert!(
            !presence_departure_applies(&us, &us, true),
            "our own leave tombstone must not drop us while we are still in the room"
        );
        assert!(presence_departure_applies(&them, &us, true));
        assert!(
            presence_departure_applies(&us, &us, false),
            "after we walk out, a tombstone for us is still applied"
        );
    }

    #[test]
    fn clamp_presence_timestamp_rejects_far_future_and_pins_to_now() {
        let now = 1_700_000_000;
        assert_eq!(clamp_presence_timestamp(now, now), Some(now));
        assert_eq!(clamp_presence_timestamp(now - 60, now), Some(now - 60));
        assert_eq!(
            clamp_presence_timestamp(now + 30, now),
            Some(now),
            "a slightly-ahead clock must not sort past honest last_seen"
        );
        assert!(clamp_presence_timestamp(now + PRESENCE_MAX_FUTURE_SKEW_SECS + 1, now).is_none());
        assert!(clamp_presence_timestamp(0, now).is_none());
    }

    #[test]
    fn chat_fanout_direct_rung_requires_a_live_session() {
        assert!(channel_fanout_uses_direct_session(true));
        assert!(
            !channel_fanout_uses_direct_session(false),
            "a routing-table hit is not delivery — overlay and WS must still run"
        );
    }

    #[test]
    fn a_line_under_a_retired_key_is_read_but_admits_nobody() {
        let channel_id = [0x42u8; 16];
        let current = content_key(&[0x01u8; 32]);
        let retired = content_key(&[0x02u8; 32]);
        let legacy = content_key(&[0x03u8; 32]);
        let keys = [current, retired, legacy];
        let open = |sealed_with: &[u8; 32]| {
            let gossip = ChannelGossip::new_plaintext(channel_id, sealed_with, 1, b"hi", 1);
            open_with_content_keys(&keys, |candidate| gossip.decrypt(candidate))
        };

        let (plain, opened) = open(&current).expect("current key opens");
        assert_eq!(plain, b"hi");
        assert_eq!(opened, OpenedUnder::Current);
        for old in [retired, legacy] {
            let (plain, opened) = open(&old).expect(
                "a retired key still reads, or in-flight traffic is lost across a rotation",
            );
            assert_eq!(plain, b"hi");
            assert_eq!(opened, OpenedUnder::Retired);
            assert!(
                !chat_author_joins_gossip_roster(
                    true,
                    RosterAdmission::Open,
                    opened,
                    CHANNEL_MSG_TTL_DEFAULT,
                    1_000,
                    1_000
                ),
                "an evicted member holds every retired key; a line under one \
                 must not put a fresh identity on the roster"
            );
        }
        assert!(
            !chat_author_joins_gossip_roster(true, RosterAdmission::Open, OpenedUnder::Current, 1, 1_000, 1_000),
            "a catch-up re-serve is sealed by the responder, not the author, so \
             its current-key seal says nothing about who wrote the line"
        );
        assert!(
            !chat_author_joins_gossip_roster(
                true,
                RosterAdmission::Open,
                OpenedUnder::Current,
                CHANNEL_MSG_TTL_DEFAULT,
                1_000,
                1_000 + CHANNEL_GOSSIP_RELAY_FRESH_SECS + 1,
            ),
            "the TTL is unauthenticated, so an old line re-served with it raised \
             must not admit its author either"
        );
        assert!(open(&content_key(&[0x04u8; 32])).is_none());
        assert!(open_with_content_keys::<()>(&[], |_| Some(())).is_none());
    }

    #[test]
    fn a_nominee_tolerates_owner_clock_skew_but_not_a_stale_offer() {
        let now = 1_800_000_000i64;
        assert!(handoff_offer_live_at_target(now as u64, now));
        assert!(
            handoff_offer_live_at_target((now + 60) as u64, now),
            "an owner a minute fast still gets an answer"
        );
        assert!(!handoff_offer_live_at_target(
            (now + CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS + 1) as u64,
            now
        ));
        assert!(!handoff_offer_live_at_target(
            (now - HANDOFF_PENDING_TTL_SECS) as u64,
            now
        ));
        assert!(
            !handoff_offer_live_at_target(
                (now - HANDOFF_PENDING_TTL_SECS + CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS) as u64,
                now
            ),
            "the nominee's window closes early by the skew, never late"
        );
        assert!(!handoff_offer_live_at_target(u64::MAX, now));
        assert!(!handoff_offer_live_at_target(1, now));
    }

    #[test]
    fn unreachable_catch_up_neighbors_back_off_to_the_idle_interval() {
        assert_eq!(history_sync_retry_secs(0), 0);
        assert_eq!(history_sync_retry_secs(1), CHANNEL_HISTORY_SYNC_RETRY_BASE_SECS);
        assert_eq!(history_sync_retry_secs(2), CHANNEL_HISTORY_SYNC_RETRY_BASE_SECS * 2);
        assert_eq!(history_sync_retry_secs(3), CHANNEL_HISTORY_SYNC_RETRY_BASE_SECS * 4);
        let mut last = 0;
        for failures in 1..64 {
            let wait = history_sync_retry_secs(failures);
            assert!(wait >= last, "backoff never shrinks while failures grow");
            assert!(wait <= CHANNEL_HISTORY_SYNC_SECS);
            last = wait;
        }
        assert_eq!(history_sync_retry_secs(u32::MAX), CHANNEL_HISTORY_SYNC_SECS);
    }

    #[test]
    fn a_public_chat_line_does_not_insert_a_stranger_into_the_neighbor_set() {
        let now = 1_800_000_000;
        assert!(
            !chat_author_joins_gossip_roster(
                false,
                RosterAdmission::Open,
                OpenedUnder::Current,
                CHANNEL_MSG_TTL_DEFAULT,
                now,
                now
            ),
            "public rooms take neighbors from presence, not from chat authors"
        );
        assert!(
            chat_author_joins_gossip_roster(
                true,
                RosterAdmission::Open,
                OpenedUnder::Current,
                CHANNEL_MSG_TTL_DEFAULT,
                now,
                now
            ),
            "a live private chat line is already evidence of membership"
        );

        let self_pk = [1u8; 32];
        let stranger = [9u8; 32];
        // The gossip roster is presence-vouched members. A chat line must not
        // have added `stranger`, so XOR-closest of the real roster does not
        // include them.
        let neighbors = xor_closest_neighbors(&self_pk, &[self_pk], CHANNEL_NEIGHBOR_COUNT);
        assert!(
            !neighbors.contains(&stranger),
            "a stranger who only spoke must not become a mesh neighbor"
        );
        assert!(neighbors.is_empty());
    }

    /// Item 8: under a room's key-proven rule the line that used to admit its
    /// author, live, under the current key and at a full TTL, admits nobody,
    /// since a re-serve with its TTL raised looks exactly like it. The author's
    /// own key-proven beacon still does.
    #[test]
    fn under_key_proven_admission_only_a_proven_beacon_admits_a_newcomer() {
        let room = [0x5Au8; 16];
        let now = 1_800_000_000;
        let current = content_key(&[0x01u8; 32]);
        let retired = content_key(&[0x02u8; 32]);
        let live_line = |admission| {
            chat_author_joins_gossip_roster(
                true,
                admission,
                OpenedUnder::Current,
                CHANNEL_MSG_TTL_DEFAULT,
                now,
                now,
            )
        };
        assert!(live_line(RosterAdmission::Open), "no rule held: as before");
        assert!(
            !live_line(RosterAdmission::KeyProven),
            "a fresh line under the current key at a full TTL is what a raised \
             re-serve looks like, so it cannot admit under the strict rule"
        );

        let (_, beacon) = test_beacon(7, &room, 3, now);
        let proven = beacon.with_key_proof(&room, &current);
        assert!(beacon_admits_newcomer(&proven, &room, Some(&current)));
        assert!(
            !beacon_admits_newcomer(&beacon.with_key_proof(&room, &retired), &room, Some(&current)),
            "a proof of a retired key is what an evicted member can still make"
        );
        assert!(!beacon_admits_newcomer(&beacon, &room, Some(&current)), "no proof, no entry");
        assert!(
            beacon_admits_newcomer(&beacon, &room, None),
            "a public room has no key worth proving"
        );
    }

    #[test]
    fn tag_2_reads_every_value_but_0_as_key_proven() {
        assert_eq!(RosterAdmission::default(), RosterAdmission::Open);
        assert_eq!(RosterAdmission::from_setting(0), RosterAdmission::Open);
        for value in 1..=u8::MAX {
            assert_eq!(
                RosterAdmission::from_setting(value),
                RosterAdmission::KeyProven,
                "value {value}: one this build does not know reads as the strict rule"
            );
        }
        for rule in [RosterAdmission::Open, RosterAdmission::KeyProven] {
            assert_eq!(RosterAdmission::from_setting(rule.setting()), rule);
        }
        assert_eq!(RosterAdmission::OWNED_PRIVATE_ROOM.setting(), 1);
    }

    #[test]
    fn inbound_relay_forwards_only_with_a_live_session_in_a_room_we_are_in() {
        assert!(inbound_channel_relay_may_forward(true, Some(true), true));
        assert!(
            inbound_channel_relay_may_forward(true, None, true),
            "no roster yet is not a hard refuse"
        );
        assert!(!inbound_channel_relay_may_forward(false, Some(true), true));
        assert!(!inbound_channel_relay_may_forward(true, Some(true), false));
        assert!(!inbound_channel_relay_may_forward(true, Some(false), true));
    }

    #[test]
    fn gossip_round_trip_and_aad_bind() {
        let key = content_key(&[7u8; 32]);
        let channel_id = [3u8; 16];
        let msg = ChannelGossip::new_plaintext(channel_id, &key, 42, b"hello room", 4);
        let decoded = ChannelGossip::decode(&msg.encode()).unwrap();
        assert_eq!(
            decoded.decrypt(&key).as_deref(),
            Some(b"hello room".as_slice())
        );
        let author = SigningKey::generate(&mut OsRng);
        let (pk, text, _sig) = decode_channel_chat_plain(
            &chat_frame(&author, "hi"),
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS,
        )
        .unwrap();
        assert_eq!(pk, author.verifying_key().to_bytes());
        assert_eq!(text, "hi");
        assert!(decoded.decrypt(&[8u8; 32]).is_none());
        let mut tampered = decoded.clone();
        tampered.sender_counter = 43;
        assert!(tampered.decrypt(&key).is_none());
        assert_eq!(decoded.decremented_ttl().unwrap().ttl, 3);
        assert!(ChannelGossip { ttl: 1, ..decoded }
            .decremented_ttl()
            .is_none());
        let author = SigningKey::generate(&mut OsRng);
        let author_pk = author.verifying_key().to_bytes();
        let target = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        let (sender, decoded_target, banned) = decode_channel_mod_action(
            &encode_channel_mod_action(
                &author,
                &author_pk,
                &target,
                true,
                &CHAT_CHANNEL,
                &CHAT_MSG_ID,
                CHAT_TS,
            ),
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS,
        )
        .unwrap();
        assert_eq!(sender, author_pk);
        assert_eq!(decoded_target, target);
        assert!(banned);
        assert!(decode_channel_mod_action(
            &chat_frame(&author, "x"),
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS
        )
        .is_none());
    }

    /// The forgery the signature exists to stop, and the three replays that
    /// signing the text alone would have left open.
    ///
    /// Every member holds the room's content key, so Mallory can seal a line
    /// that names Alice in its sender field and it will decrypt for everyone.
    /// What she cannot do is produce Alice's signature over it.
    #[test]
    fn a_member_cannot_put_another_members_name_on_a_chat_line() {
        let alice = SigningKey::generate(&mut OsRng);
        let mallory = SigningKey::generate(&mut OsRng);
        let alice_pk = alice.verifying_key().to_bytes();

        // Mallory signs with her own key and writes Alice's into the sender
        // field — everything an impersonating member can actually do.
        let mallory_sig = chat_author_signature(
            &mallory,
            &alice_pk,
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS,
            "I vouch for this download",
        );
        let forged = encode_channel_chat_plain_presigned(
            &alice_pk,
            &mallory_sig,
            "I vouch for this download",
        );
        assert!(
            decode_channel_chat_plain(&forged, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none(),
            "a line signed by one member but naming another must not be attributed"
        );

        let genuine = chat_frame(&alice, "I vouch for this download");
        let (pk, text, sig) =
            decode_channel_chat_plain(&genuine, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).unwrap();
        assert_eq!(pk, alice_pk);
        assert_eq!(text, "I vouch for this download");

        // The signature comes back out so a receiver can re-serve the line on a
        // catch-up. Rebuilt from those parts alone it still verifies, which is
        // what makes history sync possible without anyone signing for Alice.
        let reserved = encode_channel_chat_plain_presigned(&pk, &sig, &text);
        assert_eq!(reserved, genuine);

        // The context is inside the preimage, so a genuine line cannot be
        // lifted into another room, re-wrapped under a fresh id to get past the
        // duplicate filter, or re-dated.
        assert!(decode_channel_chat_plain(&genuine, &[9u8; 16], &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_channel_chat_plain(&genuine, &CHAT_CHANNEL, &[9u8; 16], CHAT_TS).is_none());
        assert!(
            decode_channel_chat_plain(&genuine, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS + 1).is_none()
        );

        let mut tampered = genuine.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(
            decode_channel_chat_plain(&tampered, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none()
        );

        // The unsigned frame this replaced is refused outright. Reading it would
        // hand an impersonator the whole forgery back for the cost of one byte.
        let mut legacy = vec![1u8];
        legacy.extend_from_slice(&alice_pk);
        legacy.extend_from_slice(b"I vouch for this download");
        assert!(
            decode_channel_chat_plain(&legacy, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none(),
            "the retired unsigned chat frame must not be trusted"
        );
    }

    #[test]
    fn channel_presence_capability_is_pairwise_and_channel_bound() {
        let alice = SigningKey::generate(&mut OsRng);
        let bob = SigningKey::generate(&mut OsRng);
        let channel_id = [0x11u8; 16];
        let epoch = 9;
        let alice_to_bob = derive_channel_presence_capability(
            &alice.to_bytes(),
            &bob.verifying_key().to_bytes(),
            &bob.verifying_key().to_bytes(),
            &channel_id,
            epoch,
        )
        .unwrap();
        let bob_to_alice = derive_channel_presence_capability(
            &bob.to_bytes(),
            &alice.verifying_key().to_bytes(),
            &bob.verifying_key().to_bytes(),
            &channel_id,
            epoch,
        )
        .unwrap();
        assert_eq!(alice_to_bob, bob_to_alice);
        let other_channel = derive_channel_presence_capability(
            &alice.to_bytes(),
            &bob.verifying_key().to_bytes(),
            &bob.verifying_key().to_bytes(),
            &[0x22u8; 16],
            epoch,
        )
        .unwrap();
        assert_ne!(alice_to_bob, other_channel);
        let friend_cap = crypto::derive_pairwise_presence_capability(
            &alice.to_bytes(),
            &bob.verifying_key().to_bytes(),
            &bob.verifying_key().to_bytes(),
            epoch,
        )
        .unwrap();
        assert_ne!(
            alice_to_bob, friend_cap,
            "channel capability must not collide with friend presence"
        );
    }

    #[test]
    /// Registration has to name exactly the peers the fanout will dial, or we
    /// publish an address under a capability nobody looks up and look up one
    /// nobody published under.
    fn rendezvous_neighbor_targets_match_the_gossip_set_and_skip_self() {
        let self_pk = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        let a = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        let b = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        let channel_id = [0xab; 16];
        let roster = vec![self_pk, a, b];
        let picked = gossip_neighbors(&self_pk, &roster, 1);
        assert_eq!(picked.len(), 1);
        assert_ne!(picked[0], self_pk);
        let targets = rendezvous_neighbor_targets(
            &self_pk,
            &[(channel_id, roster)],
            CHANNEL_RENDEZVOUS_MAX_CHANNELS,
            1,
        );
        assert_eq!(targets, vec![(channel_id, picked[0])]);
    }

    #[test]
    fn gossip_seen_set_dedups_and_evicts_oldest() {
        let mut seen = HashMap::new();
        let mut order = VecDeque::new();
        let now = Instant::now();
        let cap = 4;
        let ids: Vec<[u8; 16]> = (0u8..6)
            .map(|i| {
                let mut id = [0u8; 16];
                id[0] = i;
                id
            })
            .collect();
        for id in &ids[..4] {
            assert!(remember_gossip_id(&mut seen, &mut order, cap, *id, now));
        }
        assert!(!remember_gossip_id(&mut seen, &mut order, cap, ids[0], now));
        assert!(remember_gossip_id(&mut seen, &mut order, cap, ids[4], now));
        assert!(!seen.contains_key(&ids[0]));
        assert!(remember_gossip_id(&mut seen, &mut order, cap, ids[5], now));
        assert!(!seen.contains_key(&ids[1]));
        assert_eq!(seen.len(), cap);
        assert_eq!(order.len(), cap);
        assert!(seen.contains_key(&ids[2]));
        assert!(seen.contains_key(&ids[5]));
    }

    #[test]
    fn gossip_seen_set_respects_session_cap() {
        let mut seen = HashMap::new();
        let mut order = VecDeque::new();
        let now = Instant::now();
        let cap = CHANNEL_GOSSIP_SEEN_CAP;
        for i in 0..(cap + 10) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(remember_gossip_id(&mut seen, &mut order, cap, id, now));
        }
        assert_eq!(seen.len(), cap);
        assert_eq!(order.len(), cap);
        let mut evicted = [0u8; 16];
        evicted[..8].copy_from_slice(&0u64.to_le_bytes());
        assert!(!seen.contains_key(&evicted));
        let mut kept = [0u8; 16];
        kept[..8].copy_from_slice(&10u64.to_le_bytes());
        assert!(seen.contains_key(&kept));
        assert!(!remember_gossip_id(&mut seen, &mut order, cap, kept, now));
    }

    #[test]
    fn gossip_decode_fuzz_never_panics() {
        use rand::Rng;
        let mut rng = crate::fuzz::rng(0xC8A1_7E11);
        let key = content_key(&[7u8; 32]);
        let channel_id = CHAT_CHANNEL;
        let author = SigningKey::generate(&mut OsRng);
        let chat_plain = chat_frame(&author, "fuzz");
        // Sealed rather than `new_plaintext` so the envelope carries the same
        // room, id and time the signature inside it was made over.
        let well_chat =
            ChannelGossip::sealed(channel_id, CHAT_MSG_ID, &key, 1, &chat_plain, 4, CHAT_TS)
                .encode();
        let mod_plain = encode_channel_mod_action(
            &author,
            &author.verifying_key().to_bytes(),
            &SigningKey::generate(&mut OsRng).verifying_key().to_bytes(),
            true,
            &channel_id,
            &CHAT_MSG_ID,
            CHAT_TS,
        );
        let well_mod =
            ChannelGossip::sealed(channel_id, CHAT_MSG_ID, &key, 2, &mod_plain, 4, CHAT_TS)
                .encode();
        let mut decoded_ok = 0usize;
        for i in 0..crate::fuzz::rounds(2_000) {
            let buf = match i {
                0 => well_chat.clone(),
                1 => well_mod.clone(),
                _ => {
                    let len = rng.gen_range(0..=512);
                    let mut buf = vec![0u8; len];
                    rng.fill(&mut buf[..]);
                    if i % 17 == 0 {
                        buf = well_chat.clone();
                        let at = rng.gen_range(0..buf.len());
                        buf[at] ^= rng.gen_range(1u8..=255);
                    }
                    buf
                }
            };
            if let Some(decoded) = ChannelGossip::decode(&buf) {
                decoded_ok += 1;
                let _ = decoded.decremented_ttl();
                if let Some(plain) = decoded.decrypt(&key) {
                    let _ = decode_channel_chat_plain(
                        &plain,
                        &decoded.channel_id,
                        &decoded.msg_id,
                        decoded.timestamp,
                    );
                    let _ = decode_channel_mod_action(
                        &plain,
                        &decoded.channel_id,
                        &decoded.msg_id,
                        decoded.timestamp,
                    );
                }
            }
            let _ = decode_channel_chat_plain(&buf, &channel_id, &CHAT_MSG_ID, CHAT_TS);
            let _ = decode_channel_mod_action(&buf, &channel_id, &CHAT_MSG_ID, CHAT_TS);
            let _ = decode_channel_sync_request(&buf, &channel_id, &CHAT_MSG_ID, CHAT_TS);
            let _ = decode_presence_extra(Some(&key), &channel_id, &buf, "");
        }
        let chat = ChannelGossip::decode(&well_chat).unwrap();
        let (pk, text, _sig) = decode_channel_chat_plain(
            &chat.decrypt(&key).unwrap(),
            &chat.channel_id,
            &chat.msg_id,
            chat.timestamp,
        )
        .unwrap();
        assert_eq!(pk, author.verifying_key().to_bytes());
        assert_eq!(text, "fuzz");
        let mod_g = ChannelGossip::decode(&well_mod).unwrap();
        let (sender, target, banned) = decode_channel_mod_action(
            &mod_g.decrypt(&key).unwrap(),
            &mod_g.channel_id,
            &mod_g.msg_id,
            mod_g.timestamp,
        )
        .unwrap();
        assert_eq!(sender, author.verifying_key().to_bytes());
        assert_eq!(target.len(), 32);
        assert!(banned);
        assert!(
            decoded_ok > 0,
            "the fuzz never produced a buffer that reached ChannelGossip::decode"
        );
    }

    /// Deliberately past the size where XOR-closest alone comes apart. At 12 —
    /// what this used to run — a prefix-closed cluster cannot yet reach the
    /// `CHANNEL_NEIGHBOR_COUNT + 1` members it takes to seal itself off, so the
    /// old graph passed and the partition went unnoticed until a real room grew.
    #[test]
    fn gossip_mesh_soak_delivers_once_within_ttl() {
        const N: usize = 64;
        let members: Vec<[u8; 32]> = (0..N)
            .map(|i| {
                let mut pk = [0u8; 32];
                pk[0] = i as u8;
                pk[1] = 0xC8;
                pk[2] = 0xA1;
                pk
            })
            .collect();
        let neighbors: Vec<Vec<usize>> = members
            .iter()
            .map(|self_pk| {
                gossip_neighbors(self_pk, &members, CHANNEL_NEIGHBOR_COUNT)
                    .into_iter()
                    .filter_map(|pk| members.iter().position(|m| *m == pk))
                    .collect()
            })
            .collect();
        let key = content_key(&[9u8; 32]);
        let channel_id = [0x42u8; 16];
        let now = Instant::now();
        let mut seen: Vec<(HashMap<[u8; 16], Instant>, VecDeque<[u8; 16]>)> =
            (0..N).map(|_| (HashMap::new(), VecDeque::new())).collect();

        for origin in 0..N {
            let reachable = directed_reach(&neighbors, origin, CHANNEL_MSG_TTL_DEFAULT);
            assert_eq!(
                reachable.len(),
                N,
                "degree-{CHANNEL_NEIGHBOR_COUNT} gossip graph on {N} members should be fully \
                 reachable from {origin} within TTL"
            );
            let expected = format!("soak-{origin}");
            let gossip = ChannelGossip::new_plaintext(
                channel_id,
                &key,
                origin as u64 + 1,
                expected.as_bytes(),
                CHANNEL_MSG_TTL_DEFAULT,
            );
            let mut delivered = [0u8; N];
            let mut q = VecDeque::new();
            {
                let (map, order) = &mut seen[origin];
                assert!(remember_gossip_id(
                    map,
                    order,
                    CHANNEL_GOSSIP_SEEN_CAP,
                    gossip.msg_id,
                    now,
                ));
            }
            delivered[origin] = 1;
            for &nbr in &neighbors[origin] {
                q.push_back((nbr, gossip.clone()));
            }
            while let Some((node, pkt)) = q.pop_front() {
                let first_seen = {
                    let (map, order) = &mut seen[node];
                    remember_gossip_id(map, order, CHANNEL_GOSSIP_SEEN_CAP, pkt.msg_id, now)
                };
                if !first_seen {
                    continue;
                }
                assert_eq!(pkt.decrypt(&key).as_deref(), Some(expected.as_bytes()));
                delivered[node] += 1;
                let Some(next) = pkt.decremented_ttl() else {
                    continue;
                };
                for &nbr in &neighbors[node] {
                    q.push_back((nbr, next.clone()));
                }
            }
            for node in 0..N {
                assert_eq!(
                    delivered[node], 1,
                    "node {node} should receive origin {origin}'s message exactly once"
                );
                let (map, order) = &mut seen[node];
                assert!(!remember_gossip_id(
                    map,
                    order,
                    CHANNEL_GOSSIP_SEEN_CAP,
                    gossip.msg_id,
                    now,
                ));
            }
        }
        for (map, order) in &seen {
            assert_eq!(map.len(), N);
            assert_eq!(order.len(), N);
            assert!(map.len() <= CHANNEL_GOSSIP_SEEN_CAP);
        }
    }

    #[test]
    fn presence_extra_private_hides_nickname_and_noise() {
        let key = content_key(&[3u8; 32]);
        let channel_id = [0x11u8; 16];
        let noise = [0x42u8; 32];
        let (public_name, public_extra) =
            encode_presence_extra(false, &key, &channel_id, &noise, "Ada", 9, 4);
        assert_eq!(public_name, "Ada");
        assert_eq!(public_extra, noise, "a public extra has no room for a language");
        assert!(presence_extra_store_ok(&public_extra));
        let (n, nick, language) =
            decode_presence_extra(None, &channel_id, &public_extra, "Ada").unwrap();
        assert_eq!(n, noise);
        assert_eq!(nick, "Ada");
        assert_eq!(language, None, "the header carries a public room's language");

        let (private_name, private_extra) =
            encode_presence_extra(true, &key, &channel_id, &noise, "Ada", 9, 4);
        assert!(private_name.is_empty());
        assert_ne!(private_extra, noise);
        assert_eq!(private_extra.len(), PRESENCE_EXTRA_ENC_LEN);
        assert!(presence_extra_store_ok(&private_extra));
        assert!(decode_presence_extra(None, &channel_id, &private_extra, "").is_none());
        let (n, nick, language) =
            decode_presence_extra(Some(&key), &channel_id, &private_extra, "").unwrap();
        assert_eq!(n, noise);
        assert_eq!(nick, "Ada");
        assert_eq!(language, Some((9, 4)));
        assert!(
            decode_presence_extra(Some(&key), &[0x22u8; 16], &private_extra, "").is_none(),
            "presence extra must bind the channel id"
        );
    }

    /// What builds before the language byte sealed: the nickname, zeros after.
    /// They have to read as "no language", and what we seal has to read the
    /// same to them as it did before.
    #[test]
    fn a_sealed_presence_language_is_invisible_to_older_readers() {
        let key = content_key(&[3u8; 32]);
        let channel_id = [0x11u8; 16];
        let noise = [0x42u8; 32];
        let mut legacy = vec![0u8; 32 + 1 + PRESENCE_NICK_PAD];
        legacy[..32].copy_from_slice(&noise);
        legacy[32] = 3;
        legacy[33..36].copy_from_slice(b"Ada");
        let sealed = seal_presence_extra(&key, &channel_id, &legacy);
        let (_, nick, language) = decode_presence_extra(Some(&key), &channel_id, &sealed, "").unwrap();
        assert_eq!((nick.as_str(), language), ("Ada", Some((0, 0))));

        let (_, ours) = encode_presence_extra(true, &key, &channel_id, &noise, "Ada", 9, 4);
        let plain = open_presence_extra(&key, &channel_id, &ours).unwrap();
        let nick_len = plain[32] as usize;
        assert_eq!(&plain[33..33 + nick_len], b"Ada", "the old reader's view is unchanged");
        // A build before the second language reads the last byte alone.
        assert_eq!(plain[PRESENCE_LANGUAGE_AT], 9, "and still finds the first language there");

        // A nickname that fills the pad leaves no byte free, so none is read;
        // one a byte shorter leaves room for the first language only.
        let long = "x".repeat(PRESENCE_NICK_PAD);
        let (_, full) = encode_presence_extra(true, &key, &channel_id, &noise, &long, 9, 4);
        let (_, nick, language) = decode_presence_extra(Some(&key), &channel_id, &full, "").unwrap();
        assert_eq!((nick, language), (long, Some((0, 0))));
        let nearly = "x".repeat(PRESENCE_NICK_PAD - 1);
        let (_, one) = encode_presence_extra(true, &key, &channel_id, &noise, &nearly, 9, 4);
        let (_, nick, language) = decode_presence_extra(Some(&key), &channel_id, &one, "").unwrap();
        assert_eq!((nick, language), (nearly, Some((9, 0))));
    }

    #[test]
    fn sync_request_round_trip_and_rate_window() {
        let author = SigningKey::generate(&mut OsRng);
        let pk = author.verifying_key().to_bytes();
        let plain = encode_channel_sync_request(
            &author,
            &pk,
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS,
            1_700_000_000,
        );
        let (decoded_pk, since) =
            decode_channel_sync_request(&plain, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).unwrap();
        assert_eq!(decoded_pk, pk);
        assert_eq!(since, 1_700_000_000);
        assert!(decode_channel_sync_request(
            &chat_frame(&author, "x"),
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS
        )
        .is_none());

        let mut times = VecDeque::new();
        let t0 = Instant::now();
        let window = Duration::from_secs(1);
        for _ in 0..3 {
            assert!(rate_window_allow(&mut times, t0, window, 3));
        }
        assert!(!rate_window_allow(&mut times, t0, window, 3));
        assert!(rate_window_allow(
            &mut times,
            t0 + Duration::from_millis(1_001),
            window,
            3
        ));
    }

    /// The per-hop limit cannot bound a flood that arrives spread across the
    /// mesh, so the author limit is what actually protects a room — and it has
    /// to stay per-room, refuse unknown authors once full, and free slots again
    /// as members go quiet.
    #[test]
    fn author_flood_control_is_per_room_and_reclaims_quiet_slots() {
        let mut seen = HashMap::new();
        let room = [0x01u8; 16];
        let other_room = [0x02u8; 16];
        let alice = [0xAAu8; 32];
        let bob = [0xBBu8; 32];
        let start = Instant::now();

        for i in 0..CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC {
            assert!(
                author_gossip_allow(&mut seen, room, &alice, start),
                "message {i} is inside the per-second budget"
            );
        }
        assert!(
            !author_gossip_allow(&mut seen, room, &alice, start),
            "one past the budget is a flood"
        );
        assert!(
            author_gossip_allow(&mut seen, room, &bob, start),
            "another member is unaffected by Alice's budget"
        );
        assert!(
            author_gossip_allow(&mut seen, other_room, &alice, start),
            "and Alice still has a full budget in a different room"
        );

        // A second later her window has rolled off.
        let later = start + Duration::from_secs(2);
        assert!(author_gossip_allow(&mut seen, room, &alice, later));

        // Slots are only reclaimed for authors who have actually gone quiet.
        prune_rate_windows(&mut seen, later, Duration::from_secs(1));
        assert!(
            seen.contains_key(&(room, alice)),
            "Alice just spoke, so she keeps her slot"
        );
        assert!(
            !seen.contains_key(&(room, bob)),
            "Bob has been silent past the window"
        );
    }

    /// Answering a catch-up is the one exchange that costs the receiver more
    /// than the sender, so it gets a budget of its own rather than sharing the
    /// chat one — and that budget has to be far below what chat allows.
    #[test]
    fn history_sync_has_a_tighter_budget_than_chat_and_is_per_room() {
        const {
            assert!(
                CHANNEL_HISTORY_SYNC_PER_MIN < CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC,
                "a request answered with CHANNEL_HISTORY_SYNC_MAX sealed frames must not be \
                 admitted at the per-second rate plain chat is"
            );
        }

        let mut seen = HashMap::new();
        let room = [0x01u8; 16];
        let other_room = [0x02u8; 16];
        let alice = [0xAAu8; 32];
        let bob = [0xBBu8; 32];
        let start = Instant::now();

        for i in 0..CHANNEL_HISTORY_SYNC_PER_MIN {
            assert!(
                history_sync_allow(&mut seen, room, &alice, start),
                "request {i} is inside the budget"
            );
        }
        assert!(
            !history_sync_allow(&mut seen, room, &alice, start),
            "one past the budget is refused"
        );
        assert!(
            history_sync_allow(&mut seen, room, &bob, start),
            "another member has their own allowance"
        );
        assert!(
            history_sync_allow(&mut seen, other_room, &alice, start),
            "and Alice still has a full one in a different room"
        );
        // A minute on, the window has rolled off and the honest five-minute
        // catch-up is admitted again.
        assert!(history_sync_allow(
            &mut seen,
            room,
            &alice,
            start + Duration::from_secs(61)
        ));
    }

    /// The hop count cannot travel under the AEAD, because every relay has to
    /// change it. Clamping on the way in is what stops an originator writing
    /// 255 and having the mesh carry one frame two hundred hops.
    #[test]
    fn an_inflated_hop_budget_is_clamped_on_ingest() {
        let key = [0x33u8; 32];
        let channel_id = [0x44u8; 16];
        let mut wire = ChannelGossip::new_plaintext(channel_id, &key, 1, b"hello", 255).encode();
        assert_eq!(wire[33], 255, "the sender put an inflated hop count on it");

        let decoded = ChannelGossip::decode(&wire).expect("still a well-formed frame");
        assert_eq!(decoded.ttl, CHANNEL_MSG_TTL_DEFAULT);
        assert_eq!(
            decoded.decrypt(&key).as_deref(),
            Some(b"hello".as_slice()),
            "clamping the hop count must not disturb the sealed body"
        );

        // A budget under the ceiling is honoured as sent, not raised to it.
        wire[33] = 3;
        assert_eq!(ChannelGossip::decode(&wire).unwrap().ttl, 3);
    }

    /// Dedup spends a message's id before the body can be decrypted, so a
    /// rate-limited message must hand its id back or every retransmit reads as
    /// a flood cycle and the message is lost on this node permanently.
    #[test]
    fn a_forgotten_gossip_id_can_be_admitted_again() {
        let mut seen = HashMap::new();
        let mut order = VecDeque::new();
        let msg = [0x5Au8; 16];
        let other = [0x11u8; 16];
        let now = Instant::now();

        assert!(remember_gossip_id(&mut seen, &mut order, 8, msg, now));
        assert!(remember_gossip_id(&mut seen, &mut order, 8, other, now));
        assert!(
            !remember_gossip_id(&mut seen, &mut order, 8, msg, now),
            "a second copy is a cycle while the id is still held"
        );

        forget_gossip_id(&mut seen, &mut order, &msg);
        assert_eq!(order.len(), 1, "only the forgotten id leaves the order queue");
        assert!(
            remember_gossip_id(&mut seen, &mut order, 8, msg, now),
            "and the retransmit is admitted"
        );
        assert!(
            !remember_gossip_id(&mut seen, &mut order, 8, other, now),
            "unrelated ids are untouched"
        );

        // Forgetting something never remembered is a no-op, not a corruption.
        let before = order.len();
        forget_gossip_id(&mut seen, &mut order, &[0xEEu8; 16]);
        assert_eq!(order.len(), before);
    }

    /// A map full of invented authors must not shut a real one out, and must
    /// not grow past its cap or let the newcomer through untracked.
    #[test]
    fn a_full_author_map_makes_room_by_dropping_the_stalest() {
        let mut seen = HashMap::new();
        let room = [0x07u8; 16];
        let t0 = Instant::now();
        for i in 0..CHANNEL_GOSSIP_AUTHOR_CAP {
            let mut author = [0u8; 32];
            author[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(author_gossip_allow(&mut seen, room, &author, t0 + Duration::from_millis(i as u64)));
        }
        assert_eq!(seen.len(), CHANNEL_GOSSIP_AUTHOR_CAP);
        let later = t0 + Duration::from_secs(5);
        let real = [0xFFu8; 32];
        assert!(
            author_gossip_allow(&mut seen, room, &real, later),
            "a newcomer is admitted even with the map full"
        );
        assert_eq!(seen.len(), CHANNEL_GOSSIP_AUTHOR_CAP, "without the map growing");
        assert!(seen.contains_key(&(room, real)), "and is tracked from then on");
        assert!(!seen.contains_key(&(room, [0u8; 32])), "the oldest entry gave up its slot");
        for _ in 1..CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC {
            assert!(author_gossip_allow(&mut seen, room, &real, later));
        }
        assert!(
            !author_gossip_allow(&mut seen, room, &real, later),
            "and is held to the same rate as anyone"
        );
    }

    /// The per-hop budget has to sit above what our own protocol tells the far
    /// end to send, or it punishes the traffic it asked for. It used to sit at
    /// 8/sec while a receiver leaves a 64-block window outstanding and the
    /// sender answers the lot at `XFER_BLOCKS_OUT_PER_SEC`, so the opening
    /// burst of every transfer was mostly refused — and each refusal was
    /// scored as a protocol violation, banning the sender for a day well
    /// before the file had moved.
    #[test]
    fn a_transfer_window_fits_the_inbound_allowance_for_that_hop() {
        let limit = CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC + CHANNEL_XFER_IN_PER_PEER_PER_SEC;
        assert!(
            limit >= XFER_BLOCKS_OUT_PER_SEC,
            "a hop mid-transfer must be admitted at the rate it is allowed to send"
        );
        let mut times = VecDeque::new();
        let now = Instant::now();
        for i in 0..XFER_WINDOW_BLOCKS {
            assert!(
                rate_window_allow(&mut times, now, Duration::from_secs(1), limit),
                "block {i} of one outstanding window must be admitted"
            );
        }
    }

    /// A neighbor answering a catch-up sends up to `CHANNEL_HISTORY_SYNC_MAX`
    /// sealed frames back to back, and does so without any transfer running.
    /// Shedding part of that reply is what left a new joiner with a
    /// hole-ridden scrollback and a five-minute wait before the next attempt.
    #[test]
    fn a_full_catch_up_reply_fits_the_base_inbound_allowance() {
        let mut times = VecDeque::new();
        let now = Instant::now();
        for i in 0..CHANNEL_HISTORY_SYNC_MAX {
            assert!(
                rate_window_allow(
                    &mut times,
                    now,
                    Duration::from_secs(1),
                    CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC,
                ),
                "line {i} of one catch-up reply must land without a transfer running"
            );
        }
    }

    /// A full room has to stay one mesh. This is the property XOR-closest
    /// could not hold: it is prefix-closed, so any cluster of more than
    /// `CHANNEL_NEIGHBOR_COUNT` members spends every slot inside itself and
    /// seals off. The second half of the assertion is the reason
    /// [`gossip_neighbors`] exists at all — if someone ever simplifies it back
    /// to plain XOR-closest, this fails rather than shipping a room where two
    /// members cannot hear each other.
    #[test]
    fn a_full_room_stays_one_mesh_where_xor_closest_alone_shatters() {
        const N: usize = CHANNEL_MEMBERS_MAX;
        let members: Vec<[u8; 32]> = (0..N)
            .map(|i| {
                let mut pk = [0u8; 32];
                pk[..2].copy_from_slice(&(i as u16).to_le_bytes());
                pk[2] = 0x5E;
                pk
            })
            .collect();

        let index_of = |graph: &mut Vec<Vec<usize>>, picks: Vec<[u8; 32]>| {
            graph.push(
                picks
                    .into_iter()
                    .filter_map(|pk| members.iter().position(|m| *m == pk))
                    .collect(),
            );
        };
        let mut mesh: Vec<Vec<usize>> = Vec::with_capacity(N);
        let mut closest_only: Vec<Vec<usize>> = Vec::with_capacity(N);
        for pk in &members {
            index_of(
                &mut mesh,
                gossip_neighbors(pk, &members, CHANNEL_NEIGHBOR_COUNT),
            );
            index_of(
                &mut closest_only,
                xor_closest_neighbors(pk, &members, CHANNEL_NEIGHBOR_COUNT),
            );
        }

        for origin in 0..N {
            assert_eq!(
                directed_reach(&mesh, origin, CHANNEL_MSG_TTL_DEFAULT).len(),
                N,
                "member {origin} must reach the whole room within TTL"
            );
        }
        let stranded = directed_reach(&closest_only, 0, CHANNEL_MSG_TTL_DEFAULT).len();
        assert!(
            stranded < N,
            "XOR-closest alone is expected to strand most of a {N}-member room \
             (reached {stranded}); if that is no longer true the ring links can be revisited"
        );
    }

    /// Ring links are the half of the degree that has to be mutual: the
    /// rendezvous presence capability is pairwise, so an edge the far end does
    /// not also choose has nobody publishing an address under it.
    #[test]
    fn ring_links_are_mutual_and_survive_a_duplicated_roster() {
        let members: Vec<[u8; 32]> = (0..40u8)
            .map(|i| {
                let mut pk = [0u8; 32];
                pk[0] = i;
                pk[1] = 0x7C;
                pk
            })
            .collect();
        let mut mutual = 0usize;
        for pk in &members {
            for peer in gossip_neighbors(pk, &members, CHANNEL_NEIGHBOR_COUNT) {
                if gossip_neighbors(&peer, &members, CHANNEL_NEIGHBOR_COUNT).contains(pk) {
                    mutual += 1;
                }
            }
        }
        // Every node contributes at least its two ring links back.
        assert!(
            mutual >= members.len() * 2 * RING_NEIGHBORS_EACH_WAY,
            "ring links should always pair up, saw {mutual} mutual edges"
        );

        // A roster that names someone twice must not hand them two slots.
        let mut doubled = members.clone();
        doubled.extend_from_slice(&members);
        let picks = gossip_neighbors(&members[0], &doubled, CHANNEL_NEIGHBOR_COUNT);
        let mut unique = picks.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(picks.len(), unique.len(), "a duplicated roster duplicated a slot");
        assert!(!picks.contains(&members[0]), "never picks self");
        assert_eq!(
            picks,
            gossip_neighbors(&members[0], &members, CHANNEL_NEIGHBOR_COUNT),
            "selection must not depend on how many times the roster lists someone"
        );
    }

    /// Rooms below the degree still have to work, including the two- and
    /// three-member cases where the ring wraps onto itself.
    #[test]
    fn tiny_rooms_pick_everyone_exactly_once() {
        for size in 1..=CHANNEL_NEIGHBOR_COUNT {
            let members: Vec<[u8; 32]> = (0..size as u8)
                .map(|i| {
                    let mut pk = [0u8; 32];
                    pk[0] = i;
                    pk[1] = 0x3B;
                    pk
                })
                .collect();
            let picks = gossip_neighbors(&members[0], &members, CHANNEL_NEIGHBOR_COUNT);
            let mut unique = picks.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(picks.len(), unique.len(), "size {size} repeated a member");
            assert_eq!(
                picks.len(),
                size - 1,
                "size {size} should pick every other member and no more"
            );
            assert!(!picks.contains(&members[0]), "size {size} picked self");
        }
    }

    /// Every periodic channel task compares wall-clock seconds, and a stamp
    /// ahead of the clock used to read as a negative age — below every
    /// interval, so the task stopped running until real time caught up. On the
    /// presence republish that meant a member sitting in the room aged out of
    /// everyone else's roster for the length of the skew.
    #[test]
    fn a_backwards_clock_jump_does_not_wedge_a_schedule() {
        let now = 1_700_000_000i64;
        let interval = 600i64;

        assert!(!schedule_due(now, now, interval), "just ran");
        assert!(!schedule_due(now - interval + 1, now, interval), "not yet");
        assert!(schedule_due(now - interval, now, interval), "exactly due");
        assert!(schedule_due(0, now, interval), "never run is due");
        assert!(
            schedule_due(now + 1, now, interval),
            "a stamp one second ahead is a clock correction, not a recent run"
        );
        assert!(
            schedule_due(now + 86_400, now, interval),
            "and a day ahead must not stall the task for a day"
        );
    }

    /// The hop map refuses unseen hops once full, so it is the budget that
    /// most needs sweeping. Leaving it out of the sweep turned a long session
    /// deaf to every peer it had not already spoken to, until a restart.
    #[test]
    fn pruning_reclaims_hop_slots_so_a_full_map_admits_newcomers_again() {
        let mut hops: HashMap<[u8; 16], VecDeque<Instant>> = HashMap::new();
        let start = Instant::now();
        for i in 0..CHANNEL_GOSSIP_IN_PEER_CAP {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            hops.entry(id).or_default().push_back(start);
        }
        assert_eq!(
            hops.len(),
            CHANNEL_GOSSIP_IN_PEER_CAP,
            "the map is full, which is where an unseen hop starts being refused"
        );

        // One hop is still talking to us; the rest went quiet two minutes ago.
        let later = start + Duration::from_secs(120);
        let mut busy = [0u8; 16];
        busy[..8].copy_from_slice(&0u64.to_le_bytes());
        hops.entry(busy).or_default().push_back(later);

        prune_rate_windows(&mut hops, later, Duration::from_secs(60));
        assert_eq!(hops.len(), 1, "only the hop still sending keeps its slot");
        assert!(hops.contains_key(&busy));
    }

    /// Rotation is only an eviction if the member who was removed cannot open
    /// the new key. That rests entirely on the wrapping key being pairwise, so
    /// this pins both directions: the two parties agree, and nobody else can
    /// reach it.
    #[test]
    fn an_epoch_key_is_readable_by_its_recipient_and_nobody_else() {
        let owner = SigningKey::generate(&mut OsRng);
        let member = SigningKey::generate(&mut OsRng);
        let evicted = SigningKey::generate(&mut OsRng);
        let owner_pub = owner.verifying_key().to_bytes();
        let member_pub = member.verifying_key().to_bytes();
        let channel_id = [0x31u8; 16];
        let room_key = [0x5Eu8; 32];
        let epoch = 7i64;

        // Owner seals to the member; the member derives the same wrapping key
        // from their own seed and the owner's identity.
        let owner_side =
            derive_channel_epoch_secret(&owner.to_bytes(), &member_pub, &channel_id, epoch)
                .expect("owner derives");
        let member_side =
            derive_channel_epoch_secret(&member.to_bytes(), &owner_pub, &channel_id, epoch)
                .expect("member derives");
        assert_eq!(owner_side, member_side, "static DH has to be symmetric");

        let sealed = seal_channel_key_epoch(&owner_side, &channel_id, epoch, &room_key);
        assert!(epoch_envelope_store_ok(&sealed));
        assert_eq!(
            open_channel_key_epoch(&member_side, &channel_id, epoch, &sealed),
            Some(room_key)
        );

        // The evicted member holds the room's old key and every pubkey in it,
        // and still cannot derive this wrapping key.
        let evicted_side =
            derive_channel_epoch_secret(&evicted.to_bytes(), &owner_pub, &channel_id, epoch)
                .expect("derives, just not the right one");
        assert_ne!(evicted_side, owner_side);
        assert_eq!(
            open_channel_key_epoch(&evicted_side, &channel_id, epoch, &sealed),
            None,
            "an evicted member must not be able to open the epoch that removed them"
        );

        // Room and epoch are bound, so a blob cannot be replayed across either.
        assert_eq!(
            open_channel_key_epoch(&member_side, &[0x32u8; 16], epoch, &sealed),
            None
        );
        assert_eq!(
            open_channel_key_epoch(&member_side, &channel_id, epoch + 1, &sealed),
            None
        );

        // And the DHT slot is per member, per epoch, per room.
        assert_ne!(
            epoch_key(&channel_id, &member_pub, epoch),
            epoch_key(&channel_id, &member_pub, epoch + 1)
        );
        assert_ne!(
            epoch_key(&channel_id, &member_pub, epoch),
            epoch_key(&channel_id, &owner_pub, epoch)
        );
        assert_ne!(
            epoch_key(&channel_id, &member_pub, epoch),
            epoch_key(&[0x32u8; 16], &member_pub, epoch)
        );

        // Malformed envelopes are refused rather than mistaken for a key.
        let mut truncated = sealed.clone();
        truncated.pop();
        assert!(!epoch_envelope_store_ok(&truncated));
        assert_eq!(
            open_channel_key_epoch(&member_side, &channel_id, epoch, &truncated),
            None
        );
        let mut tampered = sealed.clone();
        tampered[EPOCH_ENVELOPE_LEN - 1] ^= 0xFF;
        assert_eq!(
            open_channel_key_epoch(&member_side, &channel_id, epoch, &tampered),
            None
        );
    }

    #[test]
    fn handoff_key_differs_from_moderation_and_binds_id() {
        let a = [0x11u8; 16];
        let b = [0x22u8; 16];
        assert_ne!(handoff_key(&a), moderation_key(&a));
        assert_ne!(handoff_key(&a), handoff_key(&b));
        assert_eq!(handoff_key(&a), handoff_key(&a));
    }

    #[test]
    fn handoff_offer_requires_old_channel_key() {
        let channel = ChannelIdentity::generate();
        let sender = [0x11u8; 32];
        let target = [0x22u8; 32];
        let bytes = encode_channel_handoff_offer(
            &channel.channel_id,
            &channel.signing_key,
            &sender,
            &target,
            9,
        );
        assert_eq!(
            decode_channel_handoff_offer(&bytes, &channel.channel_id, &channel.pubkey),
            Some((sender, target, 9))
        );
        let other = ChannelIdentity::generate();
        assert!(decode_channel_handoff_offer(&bytes, &channel.channel_id, &other.pubkey).is_none());
        assert!(decode_channel_handoff_offer(&bytes, &[0u8; 16], &channel.pubkey).is_none());
    }

    #[test]
    fn a_handoff_offer_is_live_only_inside_its_window() {
        let offered = 1_700_000_000u64;
        let at = offered as i64;
        assert!(handoff_offer_live(offered, at));
        assert!(handoff_offer_live(offered, at + HANDOFF_PENDING_TTL_SECS - 1));
        assert!(!handoff_offer_live(offered, at + HANDOFF_PENDING_TTL_SECS));
        // A clock that ran backwards must not keep an offer open forever.
        assert!(!handoff_offer_live(offered, at - 1));
        assert!(!handoff_offer_live(u64::MAX, at));
    }

    /// A ready is carried across the room only for the offer the owner signed,
    /// from the member it named, while it lives — under whichever key.
    #[test]
    fn only_a_ready_answering_a_known_live_offer_is_relayed() {
        let room = [0x31u8; 16];
        let (nominee, other) = ([0xA1u8; 32], [0xB2u8; 32]);
        let offered = 1_700_000_000u64;
        let now = offered as i64 + 10;
        let mut seen = HandoffOffersSeen::default();
        assert!(!seen.names(&room, &nominee, offered), "nothing seen yet");
        seen.note(room, nominee, offered, now);
        assert!(seen.names(&room, &nominee, offered));
        assert!(!seen.names(&room, &other, offered), "a ready naming itself");
        assert!(!seen.names(&room, &nominee, offered + 1), "for an offer never made");
        assert!(!seen.names(&[0x32; 16], &nominee, offered), "in another room");

        // A later offer replaces it; an older one arriving late does not.
        seen.note(room, other, offered + 5, now);
        seen.note(room, nominee, offered, now);
        assert!(seen.names(&room, &other, offered + 5));
        assert!(!seen.names(&room, &nominee, offered));

        assert!(handoff_ready_may_relay(false, true, offered, now));
        assert!(!handoff_ready_may_relay(true, true, offered, now), "banned sender");
        assert!(!handoff_ready_may_relay(false, false, offered, now), "unknown offer");
        assert!(
            !handoff_ready_may_relay(false, true, offered, now + HANDOFF_PENDING_TTL_SECS),
            "lapsed offer"
        );
    }

    #[test]
    fn remembered_handoff_offers_are_bounded_and_forget_lapsed_ones() {
        let offered = 1_700_000_000u64;
        let now = offered as i64;
        let mut seen = HandoffOffersSeen::default();
        for i in 0..HANDOFF_OFFERS_SEEN_CAP + 8 {
            let mut room = [0u8; 16];
            room[..8].copy_from_slice(&(i as u64).to_le_bytes());
            seen.note(room, [1; 32], offered + i as u64, now);
        }
        assert_eq!(seen.offers.len(), HANDOFF_OFFERS_SEEN_CAP);
        assert!(!seen.names(&[0u8; 16], &[1; 32], offered), "the oldest made way");
        seen.note([0xEE; 16], [2; 32], offered, now + HANDOFF_PENDING_TTL_SECS * 2);
        assert_eq!(seen.offers.len(), 1, "lapsed offers are dropped");
    }

    /// Only the member a room friend request was made out to recognises it,
    /// and no two requests carry a tag the relaying members could match up.
    #[test]
    fn a_room_friend_request_is_recognised_only_by_its_recipient() {
        let alice = SigningKey::generate(&mut OsRng);
        let bob = SigningKey::generate(&mut OsRng);
        let carol = SigningKey::generate(&mut OsRng);
        let alice_pk = alice.verifying_key().to_bytes();
        let bob_pk = bob.verifying_key().to_bytes();
        let room = [0x44u8; 16];
        let (msg, other_msg) = ([1u8; 16], [2u8; 16]);
        let tag = room_friend_request_tag(&alice.to_bytes(), &bob_pk, &room, &msg).unwrap();

        assert!(room_friend_request_is_for(&bob.to_bytes(), &alice_pk, &room, &msg, &tag));
        assert!(!room_friend_request_is_for(&carol.to_bytes(), &alice_pk, &room, &msg, &tag));
        assert!(!room_friend_request_is_for(&alice.to_bytes(), &alice_pk, &room, &msg, &tag));
        assert!(!room_friend_request_is_for(&bob.to_bytes(), &alice_pk, &[0x45; 16], &msg, &tag));
        assert_ne!(
            room_friend_request_tag(&alice.to_bytes(), &bob_pk, &room, &other_msg).unwrap(),
            tag,
            "a second request to the same member carries a different tag"
        );
    }

    #[test]
    fn a_room_friend_request_is_signed_by_its_sender_for_its_envelope() {
        let alice = SigningKey::generate(&mut OsRng);
        let alice_pk = alice.verifying_key().to_bytes();
        let tag = [9u8; 16];
        let (room, msg) = (CHAT_CHANNEL, CHAT_MSG_ID);
        let frame = encode_room_friend_request(&alice, &alice_pk, &tag, &room, &msg, CHAT_TS);
        let decode = |bytes: &[u8], channel: &[u8; 16], msg: &[u8; 16], ts: i64| {
            decode_room_friend_request(bytes, channel, msg, ts)
        };
        assert_eq!(decode(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS), Some((alice_pk, tag)));
        assert!(decode(&frame, &[0u8; 16], &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode(&frame, &CHAT_CHANNEL, &[0u8; 16], CHAT_TS).is_none());
        assert!(decode(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS + 1).is_none());

        let mut impostor = frame.clone();
        let stranger = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        impostor[1..33].copy_from_slice(&stranger);
        assert!(decode(&impostor, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        let mut retargeted = frame.clone();
        retargeted[33] ^= 1;
        assert!(decode(&retargeted, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());

        // No other decoder in the dispatch reads it as its own.
        assert!(xfer_frame_peek(&frame).is_none());
        assert!(decode_channel_typing(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_channel_chat_plain(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_channel_handoff_ready(&frame, &CHAT_CHANNEL).is_none());

        let now = CHAT_TS;
        assert!(room_friend_request_fresh(now, now));
        assert!(room_friend_request_fresh(now - ROOM_FRIEND_REQUEST_MAX_AGE_SECS, now));
        assert!(!room_friend_request_fresh(now - ROOM_FRIEND_REQUEST_MAX_AGE_SECS - 1, now));
        assert!(!room_friend_request_fresh(now + CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS + 1, now));
    }

    #[test]
    fn only_catch_up_shaped_lines_put_a_room_on_the_walk_interval() {
        assert!(gossip_is_catch_up_shaped(1));
        assert!(gossip_is_catch_up_shaped(0));
        assert!(!gossip_is_catch_up_shaped(CHANNEL_MSG_TTL_DEFAULT));
        assert!(!gossip_is_catch_up_shaped(2));

        assert!(!history_sync_walking(None, 10), "no ask recorded means no walk");
        assert!(!history_sync_walking(Some(4), 4), "nothing landed since the ask");
        assert!(history_sync_walking(Some(4), 5));
    }

    #[test]
    fn handoff_ready_requires_the_nominees_user_key() {
        let nominee = SigningKey::generate(&mut OsRng);
        let nominee_pk = nominee.verifying_key().to_bytes();
        let successor = ChannelIdentity::generate();
        let room = [0x11u8; 16];
        let bytes = encode_channel_handoff_ready(
            &nominee,
            &room,
            &nominee_pk,
            &successor.pubkey,
            9,
        );
        assert_eq!(
            decode_channel_handoff_ready(&bytes, &room),
            Some((nominee_pk, successor.pubkey, 9))
        );
        let mallory = SigningKey::generate(&mut OsRng);
        let forged = encode_channel_handoff_ready(
            &mallory,
            &room,
            &nominee_pk,
            &successor.pubkey,
            9,
        );
        assert!(
            decode_channel_handoff_ready(&forged, &room).is_none(),
            "a Ready naming the nominee must be signed by the nominee"
        );
        assert!(decode_channel_handoff_ready(&bytes, &[0u8; 16]).is_none());
        let mut legacy = bytes[..73].to_vec();
        legacy[0] = 7;
        assert!(
            decode_channel_handoff_ready(&legacy, &room).is_none(),
            "unsigned Ready frames are refused"
        );
    }

    /// The proof has to be made by the key the ready names, and the frame has
    /// to stay invisible to the legacy decoder so owners on older builds act
    /// only on the legacy ready sent beside it.
    #[test]
    fn a_proven_handoff_ready_requires_the_successor_key_and_hides_from_legacy_decoders() {
        let nominee = SigningKey::generate(&mut OsRng);
        let nominee_pk = nominee.verifying_key().to_bytes();
        let successor = ChannelIdentity::generate();
        let room = [0x22u8; 16];
        let proven = encode_channel_handoff_ready_proven(
            &nominee,
            &successor.signing_key,
            &room,
            &nominee_pk,
            11,
        );
        assert_eq!(
            decode_channel_handoff_ready_proven(&proven, &room),
            Some((nominee_pk, successor.pubkey, 11))
        );
        assert!(
            decode_channel_handoff_ready(&proven, &room).is_none(),
            "a build that knows only the legacy ready must not read this one"
        );
        assert!(decode_channel_handoff_ready_proven(&proven, &[0u8; 16]).is_none());

        let legacy = encode_channel_handoff_ready(&nominee, &room, &nominee_pk, &successor.pubkey, 11);
        assert!(
            decode_channel_handoff_ready_proven(&legacy, &room).is_none(),
            "a legacy ready proves nothing about the successor key"
        );

        // The nominee naming a key someone else holds, with a proof made by a
        // key the ready does not name.
        let stranger = ChannelIdentity::generate();
        let mut borrowed = legacy.clone();
        borrowed[0] = HANDOFF_READY_PROVEN_PLAIN_VERSION;
        borrowed.extend_from_slice(&crypto::sign(
            &stranger.signing_key,
            &handoff_ready_preimage(&room, &nominee_pk, &successor.pubkey, 11),
        ));
        assert!(
            decode_channel_handoff_ready_proven(&borrowed, &room).is_none(),
            "the proof must come from the successor key the ready names"
        );
    }

    #[test]
    fn a_successor_key_that_is_the_room_itself_does_not_fit() {
        let room = ChannelIdentity::generate();
        let successor = ChannelIdentity::generate();
        assert!(handoff_successor_fits(&room.channel_id, &successor.pubkey));
        assert!(
            !handoff_successor_fits(&room.channel_id, &room.pubkey),
            "a handoff naming the room it moves loops the room into itself"
        );
        let not_a_point = (0u8..=255)
            .map(|b| [b; 32])
            .find(|pk| crypto::verifying_key_from_bytes(pk).is_none())
            .expect("some constant fill is not a curve point");
        assert!(
            !handoff_successor_fits(&room.channel_id, &not_a_point),
            "a key that is not a point cannot be a room"
        );
    }

    #[test]
    fn an_owner_honours_only_a_claim_its_own_silence_allowed() {
        let day = 86_400;
        let from = 1_000 * day;
        let until = from + 20 * day;
        assert!(claim_fits_owner_silence(from, from, until, 14));
        assert!(
            claim_fits_owner_silence(from + day, from, until, 14),
            "a claim citing a later stamp than ours still ran out before we came back"
        );
        assert!(
            !claim_fits_owner_silence(from - day, from, until, 14),
            "members held our last stamp, so a claim citing an older one was refused"
        );
        assert!(
            !claim_fits_owner_silence(from + 7 * day, from, until, 14),
            "its window had not run out when we came back"
        );
        assert!(!claim_fits_owner_silence(from, from, until, 0), "no window, no succession");
    }

    /// An owner back from a claimable silence signs nothing until a claim
    /// lookup has answered since the silence became claimable, and no longer
    /// than its cap whatever the network does.
    #[test]
    fn an_owner_back_looks_for_claims_before_signing_but_not_forever() {
        let claimable_at = 1_000_000;
        let back = claimable_at + 86_400;
        assert!(owner_return_waits_for_claims(claimable_at, None, back, back), "nothing looked yet");
        assert!(
            owner_return_waits_for_claims(claimable_at, Some(claimable_at - 1), back, back + 60),
            "a look from before the silence could be claimed says nothing about it"
        );
        assert!(!owner_return_waits_for_claims(claimable_at, Some(back + 30), back, back + 60), "looked");
        assert!(
            !owner_return_waits_for_claims(claimable_at, None, back, back + OWNER_RETURN_LOOK_MAX_SECS),
            "a network nobody answers holds it only so long"
        );
    }

    /// A hold the owner pass recorded for an earlier silence, ended by a stamp
    /// it did not make, is not this silence's: this one is held in full.
    #[test]
    fn a_hold_left_from_an_earlier_silence_does_not_shorten_the_next() {
        let claimable_at = 5_000_000;
        let back = claimable_at + 86_400;
        assert_eq!(owner_return_hold_start(None, claimable_at, back), back);
        assert_eq!(owner_return_hold_start(Some(back - 60), claimable_at, back), back - 60, "this silence's");
        let stale = claimable_at - 30 * 86_400;
        let held_since = owner_return_hold_start(Some(stale), claimable_at, back);
        assert_eq!(held_since, back);
        assert!(owner_return_waits_for_claims(claimable_at, None, held_since, back));
    }

    #[test]
    fn a_member_cannot_put_a_moderators_name_on_a_ban() {
        let moderator = SigningKey::generate(&mut OsRng);
        let mallory = SigningKey::generate(&mut OsRng);
        let moderator_pk = moderator.verifying_key().to_bytes();
        let target = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        let mallory_frame = encode_channel_mod_action(
            &mallory,
            &moderator_pk,
            &target,
            true,
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS,
        );
        assert!(
            decode_channel_mod_action(&mallory_frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS)
                .is_none()
        );
        let genuine = encode_channel_mod_action(
            &moderator,
            &moderator_pk,
            &target,
            true,
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS,
        );
        assert!(
            decode_channel_mod_action(&genuine, &[9u8; 16], &CHAT_MSG_ID, CHAT_TS).is_none()
        );
        let mut unsigned = vec![2u8];
        unsigned.extend_from_slice(&moderator_pk);
        unsigned.push(1);
        unsigned.extend_from_slice(&target);
        assert!(
            decode_channel_mod_action(&unsigned, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none(),
            "unsigned mod frames are refused"
        );
    }

    #[test]
    fn strangers_share_one_budget_a_room_and_a_lines_two_forms_count_once() {
        let now = Instant::now();
        let mut times = VecDeque::new();
        let mut credits = ChatTwinCredits::default();
        let mut allow = |author: u8, line: &[u8; 16], signed_at: i64, form: ChatForm, at: Instant| {
            stranger_line_allow(&mut times, &mut credits, CHAT_CHANNEL, &[author; 32], line, 7, signed_at, form, at)
        };
        for n in 0..STRANGER_LINES_PER_WINDOW as u8 {
            assert!(allow(n, &[n; 16], 100, ChatForm::Legacy, now), "a key a line");
        }
        assert!(!allow(99, &[99; 16], 100, ChatForm::Legacy, now));
        assert!(allow(0, &[0; 16], 100, ChatForm::V2, now), "the other form of one paid for");
        assert!(!allow(0, &[0; 16], 100, ChatForm::V2, now), "once");
        let later = now + STRANGER_LINES_WINDOW + Duration::from_millis(1);
        assert!(allow(99, &[99; 16], 100, ChatForm::Legacy, later));
    }

    #[test]
    fn gossip_timestamp_rejects_the_far_future() {
        let now = 1_700_000_000;
        assert!(gossip_timestamp_ok(now, now));
        assert!(gossip_timestamp_ok(now + CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS, now));
        assert!(!gossip_timestamp_ok(
            now + CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS + 1,
            now
        ));
        assert!(!gossip_timestamp_ok(0, now));
        assert!(!gossip_timestamp_ok(i64::MAX, now));
        assert!(gossip_timestamp_ok(1, now), "old timestamps stay admissible for catch-up");
    }

    #[test]
    fn handoff_extra_round_trip_binds_successor_id() {
        let successor = ChannelIdentity::generate();
        let extra = encode_handoff_extra(7, &successor.pubkey, HANDOFF_FLAG_KEEP_JOIN_SECRET);
        let (version, pk, id, flags) = decode_handoff_extra(&extra).unwrap();
        assert_eq!(version, 7);
        assert_eq!(pk, successor.pubkey);
        assert_eq!(id, successor.channel_id);
        assert_eq!(flags, HANDOFF_FLAG_KEEP_JOIN_SECRET);
        let mut broken = extra;
        broken[40] ^= 0xFF;
        assert!(decode_handoff_extra(&broken).is_none());
    }

    const K: [u8; 32] = [0x5Au8; 32];

    /// Verify with `K` and hand back the body, as the dispatcher does.
    fn opened(bytes: &[u8]) -> Vec<u8> {
        xfer_verify(&K, bytes).expect("frame must verify under its own key").to_vec()
    }

    fn sample_offer() -> XferOffer {
        XferOffer {
            sender: [0xAAu8; 32],
            target: [0xBBu8; 32],
            xfer_id: [7u8; 16],
            size: 5,
            root: *blake3::hash(b"hello").as_bytes(),
            name: "note.txt".into(),
        }
    }

    /// A stamped id carries its offer's time through every frame unchanged;
    /// a replay outside the window is refused, and a 1.7 sender's random id
    /// is taken as before.
    #[test]
    fn a_stamped_transfer_id_dates_its_offer() {
        let now = 1_800_000_000;
        let id = mint_xfer_id(now);
        assert_eq!(xfer_id_stamp(&id), Some(now));
        assert_ne!(mint_xfer_id(now), id, "random past the stamp");
        assert!(xfer_offer_fresh(&id, now));
        assert!(xfer_offer_fresh(&id, now + XFER_OFFER_TTL_SECS));
        assert!(!xfer_offer_fresh(
            &id,
            now + XFER_OFFER_TTL_SECS + CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS + 1
        ));
        assert!(!xfer_offer_fresh(&id, now - CHANNEL_GOSSIP_MAX_FUTURE_SKEW_SECS - 1));

        let unstamped = sample_offer().xfer_id;
        assert_eq!(xfer_id_stamp(&unstamped), None);
        assert!(xfer_offer_fresh(&unstamped, now));

        // The stamp is in the header, so the pairwise tag covers it: changing
        // it to dodge the window breaks the frame.
        let offer = XferOffer { xfer_id: id, ..sample_offer() };
        let mut frame = encode_xfer_offer_sealed(&K, &offer);
        assert_eq!(xfer_frame_peek(&frame).map(|(_, _, x)| x), Some(id));
        frame[65 + 4] ^= 1;
        assert!(xfer_verify(&K, &frame).is_none());
    }

    fn quic_only(quic: u16) -> XferStreamPorts {
        XferStreamPorts { quic, tcp: None, public_ip: None }
    }

    #[test]
    fn xfer_stream_frame_round_trips_and_is_routed_as_a_transfer() {
        let (s, t, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
        let both = XferStreamPorts { quic: 4662, tcp: Some(4661), public_ip: None };
        let addressed = XferStreamPorts {
            quic: 4662,
            tcp: Some(4661),
            public_ip: Some(std::net::Ipv4Addr::new(203, 0, 113, 7)),
        };
        let address_only = XferStreamPorts {
            quic: 4662,
            tcp: None,
            public_ip: Some(std::net::Ipv4Addr::new(203, 0, 113, 8)),
        };
        for role in [XferStreamRole::Serve, XferStreamRole::Fetch] {
            for ports in [quic_only(4662), both, addressed, address_only] {
                let frame = encode_xfer_stream(&K, &s, &t, &id, role, ports);
                assert_eq!(xfer_frame_peek(&frame), Some((s, t, id)));
                assert_eq!(decode_xfer_stream(&K, &opened(&frame)), Some((s, t, id, role, ports)));
            }
        }
        // Fields past the address are a later build's business, not a refusal.
        let mut body =
            opened(&encode_xfer_stream(&K, &s, &t, &id, XferStreamRole::Serve, addressed));
        body.extend_from_slice(&[0xEE; 12]);
        assert_eq!(
            decode_xfer_stream(&K, &body),
            Some((s, t, id, XferStreamRole::Serve, addressed))
        );
        // A zero TCP port is no port, on either side of the wire.
        let zero_tcp = XferStreamPorts { quic: 9, tcp: Some(0), public_ip: None };
        let body = opened(&encode_xfer_stream(&K, &s, &t, &id, XferStreamRole::Serve, zero_tcp));
        assert_eq!(decode_xfer_stream(&K, &body).map(|f| f.4), Some(quic_only(9)));
    }

    #[test]
    fn xfer_stream_frame_refuses_a_zero_port_an_unknown_role_or_a_short_body() {
        let (s, t, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
        let zero = opened(&encode_xfer_stream(&K, &s, &t, &id, XferStreamRole::Fetch, quic_only(0)));
        assert!(decode_xfer_stream(&K, &zero).is_none());
        // The role sits under the keystream; flipping Fetch (2) to 3 there.
        let mut role =
            opened(&encode_xfer_stream(&K, &s, &t, &id, XferStreamRole::Fetch, quic_only(80)));
        role[XFER_HEADER_LEN + XFER_SEAL_NONCE_LEN] ^= 2 ^ 3;
        assert!(decode_xfer_stream(&K, &role).is_none());
        let full = opened(&encode_xfer_stream(&K, &s, &t, &id, XferStreamRole::Fetch, quic_only(80)));
        assert!(decode_xfer_stream(&K, &full[..full.len() - 1]).is_none());
        // Nor is any other transfer frame read as one.
        let reply = opened(&encode_xfer_reply(&K, &s, &t, &id, XferReply::Accept));
        assert!(decode_xfer_stream(&K, &reply).is_none());
    }

    /// A member the frame is forwarded through can open the gossip envelope,
    /// and must find neither the ports nor the address under it — nor tell two
    /// frames with the same content apart as the same.
    #[test]
    fn xfer_stream_frame_hides_its_ports_and_address() {
        let (s, t, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
        let ports = XferStreamPorts {
            quic: 0xBEEF,
            tcp: Some(0xCAFE),
            public_ip: Some(std::net::Ipv4Addr::new(198, 51, 100, 77)),
        };
        let a = encode_xfer_stream(&K, &s, &t, &id, XferStreamRole::Serve, ports);
        let b = encode_xfer_stream(&K, &s, &t, &id, XferStreamRole::Serve, ports);
        assert_ne!(a, b, "a fresh nonce each time");
        let clear = [1, 0xEF, 0xBE, 0xFE, 0xCA, 198, 51, 100, 77];
        for frame in [&a, &b] {
            let body = &frame[XFER_HEADER_LEN..frame.len() - XFER_MAC_LEN];
            assert!(!body.windows(4).any(|w| w == [198, 51, 100, 77]));
            assert_ne!(&body[XFER_SEAL_NONCE_LEN..], &clear[..]);
        }
        // Someone without the pairwise key reads nothing sensible either.
        let other = [0x99u8; 32];
        assert_ne!(decode_xfer_stream(&other, &opened(&a)).map(|f| f.4), Some(ports));
    }

    #[test]
    fn the_stream_capability_is_pairwise_and_not_the_frame_key() {
        let a = ChannelIdentity::generate();
        let b = ChannelIdentity::generate();
        let (room, xfer) = ([0x41u8; 16], [0x42u8; 16]);
        let a_seed = a.signing_key.to_bytes();
        let b_seed = b.signing_key.to_bytes();
        let from_a = derive_xfer_stream_capability(&a_seed, &b.pubkey, &room, &xfer).unwrap();
        let from_b = derive_xfer_stream_capability(&b_seed, &a.pubkey, &room, &xfer).unwrap();
        assert_eq!(from_a, from_b);
        assert_ne!(from_a, derive_xfer_key(&a_seed, &b.pubkey, &room, &xfer).unwrap());
        assert_ne!(
            from_a,
            derive_xfer_stream_capability(&a_seed, &b.pubkey, &room, &[0x43u8; 16]).unwrap()
        );
    }

    #[test]
    fn an_offer_seen_frame_round_trips_and_is_nothing_else() {
        let offer = sample_offer();
        let frame = encode_xfer_seen(&K, &offer.target, &offer.sender, &offer.xfer_id);
        assert_eq!(xfer_frame_peek(&frame), Some((offer.target, offer.sender, offer.xfer_id)));
        assert!(xfer_verify(&[0x99u8; 32], &frame).is_none());
        let body = xfer_verify(&K, &frame).expect("authenticated");
        assert_eq!(decode_xfer_seen(body), Some((offer.target, offer.sender, offer.xfer_id)));
        assert!(decode_xfer_reply(body).is_none());
        assert!(decode_xfer_done(body).is_none());
        assert!(decode_xfer_offer(body).is_none());
        let reply = encode_xfer_reply(&K, &offer.target, &offer.sender, &offer.xfer_id, XferReply::Accept);
        assert!(decode_xfer_seen(xfer_verify(&K, &reply).unwrap()).is_none());
    }

    /// A sealed offer reads back as the same offer, passes the same bounds,
    /// hides the name and size from anyone without the pairwise key, and is
    /// never mistaken for a plain one or the reverse.
    #[test]
    fn a_sealed_offer_round_trips_and_hides_its_name_and_size() {
        let offer = XferOffer { name: "holiday-photos.zip".into(), size: 123_456_789, ..sample_offer() };
        let frame = encode_xfer_offer_sealed(&K, &offer);
        assert_eq!(xfer_frame_peek(&frame), Some((offer.sender, offer.target, offer.xfer_id)));
        assert_eq!(decode_xfer_offer_sealed(&K, &opened(&frame)), Some(offer.clone()));
        assert_ne!(frame, encode_xfer_offer_sealed(&K, &offer), "a fresh nonce each time");

        let body = &frame[XFER_HEADER_LEN..frame.len() - XFER_MAC_LEN];
        assert!(!body.windows(offer.name.len()).any(|w| w == offer.name.as_bytes()));
        assert!(!body.windows(8).any(|w| w == offer.size.to_le_bytes()));
        assert!(!body.windows(32).any(|w| w == offer.root));

        assert!(decode_xfer_offer_sealed(&[0x99u8; 32], &opened(&frame)).is_none_or(|o| o != offer));
        assert!(decode_xfer_offer(&opened(&frame)).is_none());
        assert!(decode_xfer_offer_sealed(&K, &opened(&encode_xfer_offer(&K, &offer))).is_none());

        let too_big = XferOffer { size: XFER_MAX_BYTES + 1, ..sample_offer() };
        assert!(decode_xfer_offer_sealed(&K, &opened(&encode_xfer_offer_sealed(&K, &too_big))).is_none());
        let empty = XferOffer { name: String::new(), ..sample_offer() };
        assert!(decode_xfer_offer_sealed(&K, &opened(&encode_xfer_offer_sealed(&K, &empty))).is_none());
    }

    /// 1.7.0's sealed-offer decoder, which knows nothing of the padding.
    fn v1_7_0_decode_xfer_offer_sealed(key: &[u8; 32], bytes: &[u8]) -> Option<XferOffer> {
        let (sender, target, xfer_id) = take_xfer_header(bytes, XFER_OFFER_SEALED_VERSION)?;
        let sealed = bytes.get(XFER_HEADER_LEN..)?;
        if sealed.len() < XFER_SEAL_NONCE_LEN {
            return None;
        }
        let (nonce, body) = sealed.split_at(XFER_SEAL_NONCE_LEN);
        let mut rest = body.to_vec();
        xfer_seal_xor(key, XFER_OFFER_SEAL_DOMAIN, &xfer_id, nonce, &mut rest);
        parse_xfer_offer_body(sender, target, xfer_id, &rest)
    }

    /// Every sealed offer is the same length whatever its name, so the members
    /// it is forwarded through cannot tell how long the name is; the padding
    /// comes off again here, and 1.7.0 shows the same name once it sanitizes.
    #[test]
    fn a_sealed_offer_hides_the_length_of_its_name() {
        let mut root = [0x11u8; 32];
        root[31] = 0;
        let names = ["a".to_string(), "holiday-photos.zip".to_string(), "é".repeat(XFER_NAME_MAX)];
        let lengths: Vec<usize> = names
            .iter()
            .map(|name| {
                let offer = XferOffer { name: name.clone(), root, ..sample_offer() };
                let frame = encode_xfer_offer_sealed(&K, &offer);
                let decoded = decode_xfer_offer_sealed(&K, &opened(&frame)).expect("reads back");
                assert!(offer.name.starts_with(&decoded.name) && !decoded.name.is_empty());
                assert!(!decoded.name.contains('\0'));
                assert_eq!(decoded.root, root, "a root ending in zero is not padding");

                let old = v1_7_0_decode_xfer_offer_sealed(&K, &opened(&frame)).expect("1.7.0 accepts it");
                assert_eq!(
                    crate::security::sanitize_filename(&old.name),
                    crate::security::sanitize_filename(&decoded.name)
                );
                assert_eq!((old.size, old.root), (decoded.size, decoded.root));
                frame.len()
            })
            .collect();
        assert!(lengths.windows(2).all(|pair| pair[0] == pair[1]), "{lengths:?}");
        assert_eq!(
            lengths[0],
            XFER_HEADER_LEN + XFER_SEAL_NONCE_LEN + 8 + 32 + XFER_NAME_MAX + XFER_MAC_LEN
        );
    }

    #[test]
    fn xfer_offer_round_trip_and_bounds() {
        let offer = sample_offer();
        assert_eq!(
            decode_xfer_offer(&opened(&encode_xfer_offer(&K, &offer))),
            Some(offer.clone())
        );

        let too_big = XferOffer {
            size: XFER_MAX_BYTES + 1,
            ..offer.clone()
        };
        assert!(decode_xfer_offer(&opened(&encode_xfer_offer(&K, &too_big))).is_none());

        let empty = XferOffer {
            size: 0,
            ..offer.clone()
        };
        assert!(decode_xfer_offer(&opened(&encode_xfer_offer(&K, &empty))).is_none());

        // A long name is truncated on a char boundary rather than refused.
        let long = XferOffer {
            name: "é".repeat(XFER_NAME_MAX),
            ..offer
        };
        let decoded = decode_xfer_offer(&opened(&encode_xfer_offer(&K, &long))).unwrap();
        assert!(decoded.name.len() <= XFER_NAME_MAX);
        assert!(long.name.starts_with(&decoded.name));
    }

    #[test]
    fn xfer_reply_and_cancel_round_trip() {
        let (s, t, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
        for reply in [
            XferReply::Accept,
            XferReply::Decline,
            XferReply::Busy,
            XferReply::TooLarge,
            XferReply::NotAllowed,
        ] {
            let bytes = encode_xfer_reply(&K, &s, &t, &id, reply);
            assert_eq!(decode_xfer_reply(&opened(&bytes)), Some((s, t, id, reply)));
        }
        for reason in [XferCancel::User, XferCancel::SourceGone, XferCancel::Stalled] {
            let bytes = encode_xfer_cancel(&K, &s, &t, &id, reason);
            assert_eq!(decode_xfer_cancel(&opened(&bytes)), Some((s, t, id, reason)));
        }
    }

    #[test]
    fn xfer_block_frames_round_trip() {
        let (s, t, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
        let req = encode_xfer_block_request(&K, &s, &t, &id, 4096, 8);
        assert_eq!(
            decode_xfer_block_request(&opened(&req)),
            Some((s, t, id, 4096, 8))
        );

        // A window-busting or empty run is refused rather than clamped: it can
        // only come from a peer that is not playing by the same rules.
        let greedy = encode_xfer_block_request(&K, &s, &t, &id, 0, XFER_WINDOW_BLOCKS as u16 + 1);
        assert!(decode_xfer_block_request(&opened(&greedy)).is_none());
        assert!(decode_xfer_block_request(&opened(&encode_xfer_block_request(
            &K, &s, &t, &id, 0, 0
        )))
        .is_none());

        let data = vec![9u8; XFER_BLOCK_SIZE];
        let frame = encode_xfer_block_data(&K, &s, &t, &id, 1024, &data).unwrap();
        let body = opened(&frame);
        let (gs, gt, gid, offset, got) = decode_xfer_block_data(&K, &body).unwrap();
        assert_eq!((gs, gt, gid, offset), (s, t, id, 1024));
        assert_eq!(got, data);

        // The payload has to be unreadable to anyone but the recipient. Only the
        // gossip envelope used to cover it, and that is sealed with the room's
        // content key -- which every member holds, and which a public room
        // derives from a pubkey anyone can look up.
        let on_wire = &body[XFER_HEADER_LEN + 8..body.len()];
        assert_ne!(
            on_wire, &data[..],
            "a block's bytes must not travel in the clear inside the room envelope"
        );
        assert_eq!(
            frame.len(),
            XFER_HEADER_LEN + 8 + data.len() + XFER_MAC_LEN,
            "sealing must not grow the frame, or the unfragmented budget moves"
        );

        // Somebody else's pairwise key opens nothing, even though the room key
        // got them this far.
        let (_, _, _, _, wrong) = decode_xfer_block_data(&[0xAAu8; 32], &body).unwrap();
        assert_ne!(wrong, data);

        // Per offset, so two blocks of identical bytes do not share a keystream.
        let other = encode_xfer_block_data(&K, &s, &t, &id, 2048, &data).unwrap();
        assert_ne!(opened(&other), body);

        assert!(encode_xfer_block_data(&K, &s, &t, &id, 0, &[]).is_none());
        assert!(
            encode_xfer_block_data(&K, &s, &t, &id, 0, &vec![0u8; XFER_BLOCK_SIZE + 1]).is_none()
        );
    }

    #[test]
    fn xfer_done_round_trips() {
        let (s, t, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
        let bytes = encode_xfer_done(&K, &s, &t, &id);
        assert_eq!(decode_xfer_done(&opened(&bytes)), Some((s, t, id)));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(xfer_verify(&K, &trailing).is_none());
    }

    /// The property the whole authenticator exists for: a room member holding
    /// the shared content key still cannot put another member's name on a
    /// transfer frame, because it cannot compute their pairwise key.
    #[test]
    fn a_frame_forged_under_another_key_does_not_verify() {
        let (s, t, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
        let forger = [0x99u8; 32];
        let frame = encode_xfer_reply(&forger, &s, &t, &id, XferReply::Accept);
        // The header still reads as a well-formed frame naming `s`...
        assert_eq!(xfer_frame_peek(&frame), Some((s, t, id)));
        // ...and that is exactly as far as it gets.
        assert!(xfer_verify(&K, &frame).is_none());
    }

    #[test]
    fn tampering_with_any_authenticated_byte_is_caught() {
        let offer = sample_offer();
        let frame = encode_xfer_offer(&K, &offer);
        for i in 0..frame.len() {
            let mut broken = frame.clone();
            broken[i] ^= 0x01;
            assert!(
                xfer_verify(&K, &broken).is_none(),
                "flipping byte {i} went unnoticed"
            );
        }
    }

    /// The key binds the room and the transfer, so a frame cannot be lifted
    /// out of one and replayed into another.
    #[test]
    fn the_transfer_key_binds_the_room_and_the_transfer() {
        let a = ChannelIdentity::generate();
        let b = ChannelIdentity::generate();
        let room = [0x31u8; 16];
        let other_room = [0x32u8; 16];
        let xfer = [7u8; 16];
        let other_xfer = [8u8; 16];

        let a_seed = a.signing_key.to_bytes();
        let b_seed = b.signing_key.to_bytes();

        // Both ends derive the same key without exchanging anything.
        let from_a = derive_xfer_key(&a_seed, &b.pubkey, &room, &xfer).unwrap();
        let from_b = derive_xfer_key(&b_seed, &a.pubkey, &room, &xfer).unwrap();
        assert_eq!(from_a, from_b);

        assert_ne!(
            from_a,
            derive_xfer_key(&a_seed, &b.pubkey, &other_room, &xfer).unwrap()
        );
        assert_ne!(
            from_a,
            derive_xfer_key(&a_seed, &b.pubkey, &room, &other_xfer).unwrap()
        );

        // A third member of the same room derives something else entirely.
        let c = ChannelIdentity::generate();
        assert_ne!(
            from_a,
            derive_xfer_key(&c.signing_key.to_bytes(), &b.pubkey, &room, &xfer).unwrap()
        );
    }

    /// Every answer has to name a status the UI knows, or a peer declining
    /// shows up as a bare "failed". These strings are the contract with
    /// `ChannelTransferStatus` on the TypeScript side.
    #[test]
    fn xfer_reply_statuses_are_the_ones_the_ui_renders() {
        assert_eq!(XferReply::Accept.as_str(), "accepted");
        assert_eq!(XferReply::Decline.as_str(), "declined");
        assert_eq!(XferReply::Busy.as_str(), "busy");
        assert_eq!(XferReply::TooLarge.as_str(), "too_large");
        assert_eq!(XferReply::NotAllowed.as_str(), "not_allowed");
        assert_eq!(XferCancel::User.as_str(), "cancelled");
        assert_eq!(XferCancel::SourceGone.as_str(), "source_gone");
        assert_eq!(XferCancel::Stalled.as_str(), "stalled");
    }

    #[test]
    fn xfer_frames_do_not_decode_as_each_other() {
        let (s, t, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
        let body = opened(&encode_xfer_reply(&K, &s, &t, &id, XferReply::Accept));
        assert!(decode_xfer_cancel(&body).is_none());
        assert!(decode_xfer_offer(&body).is_none());
        assert!(decode_xfer_block_request(&body).is_none());
        assert!(decode_xfer_block_data(&K, &body).is_none());
        assert!(decode_xfer_done(&body).is_none());
        // And the retired attachment versions are not mistaken for transfers,
        // nor picked up by the dispatcher's peek.
        for retired in [4u8, 5, 8] {
            let mut bytes = body.clone();
            bytes[0] = retired;
            assert!(decode_xfer_reply(&bytes).is_none());
            assert!(xfer_frame_peek(&bytes).is_none());
        }
        // Chat and handoff frames are not mistaken for transfer frames either.
        let author = SigningKey::generate(&mut OsRng);
        assert!(xfer_frame_peek(&chat_frame(&author, "hello there")).is_none());
        let sync = encode_channel_sync_request(
            &author,
            &author.verifying_key().to_bytes(),
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS,
            1,
        );
        assert!(xfer_frame_peek(&sync).is_none());
    }

    #[test]
    fn xfer_block_count_covers_the_tail() {
        assert_eq!(xfer_block_count(0), 0);
        assert_eq!(xfer_block_count(1), 1);
        assert_eq!(xfer_block_count(XFER_BLOCK_SIZE as u64), 1);
        assert_eq!(xfer_block_count(XFER_BLOCK_SIZE as u64 + 1), 2);
    }

    /// A block plus every wrapper has to fit one unfragmented datagram.
    ///
    /// Fragmented UDP is dropped outright by plenty of consumer NATs, so an
    /// oversized block would not be slow — it would never arrive, and the
    /// receiver would re-request it forever. The relay header is included
    /// because the firewalled path is the one that needs this most.
    #[test]
    fn xfer_block_frame_fits_one_unfragmented_datagram() {
        let budget = crate::network::ember::dht::messages::MAX_UNFRAGMENTED_PAYLOAD;
        let framed = XFER_HEADER_LEN
            + 8
            + XFER_BLOCK_SIZE
            + XFER_MAC_LEN
            + GOSSIP_HEADER_LEN
            + GOSSIP_ENVELOPE_OVERHEAD
            + CHANNEL_RELAY_ENVELOPE_HEADER;
        assert!(
            framed <= budget,
            "a block frame is {framed} bytes, over the {budget}-byte unfragmented budget — \
             lower XFER_BLOCK_SIZE rather than letting blocks fragment"
        );
    }

    /// Same reasoning as the block test above, for the presence digest.
    ///
    /// A digest is sent to every gossip neighbor on a timer, so an oversized one
    /// fragments repeatedly and forever. The failure would be quiet in the worst
    /// way: presence would simply never converge on the NATs that drop
    /// fragments, and the roster would look exactly as stale as it did before
    /// any of this existed.
    #[test]
    fn a_full_presence_digest_fits_one_unfragmented_datagram() {
        let budget = crate::network::ember::dht::messages::MAX_UNFRAGMENTED_PAYLOAD;
        let around = GOSSIP_HEADER_LEN + GOSSIP_ENVELOPE_OVERHEAD + CHANNEL_RELAY_ENVELOPE_HEADER;
        let framed = 2 + PRESENCE_BEACON_BATCH_MAX * PRESENCE_BEACON_ENTRY_LEN + around;
        assert!(
            framed <= budget,
            "a full digest is {framed} bytes, over the {budget}-byte unfragmented budget — \
             lower PRESENCE_BEACON_BATCH_MAX rather than letting digests fragment"
        );
        let proven = 2
            + PRESENCE_BEACON_PROVEN_BATCH_MAX
                * (PRESENCE_BEACON_ENTRY_LEN + PRESENCE_BEACON_PROOF_LEN)
            + around;
        assert!(
            proven <= budget,
            "a full digest with key proofs is {proven} bytes, over the {budget}-byte budget — \
             lower PRESENCE_BEACON_PROVEN_BATCH_MAX"
        );

        let room = [0x11u8; 16];
        let key = content_key(&[0x33u8; 32]);
        let many: Vec<PresenceBeacon> = (0..PRESENCE_BEACON_BATCH_MAX as u8)
            .map(|seed| test_beacon(seed + 1, &room, 0, 1_700_000_000).1.with_key_proof(&room, &key))
            .collect();
        assert_eq!(
            encode_channel_presence_beacons(&many).len(),
            proven - around,
            "the encoder must hold a proven digest to the smaller batch"
        );
    }

    /// The eviction bypass this closes: a member who picked up an evicted
    /// member's fresh identity while still on the old epoch later relays it
    /// inside a digest sealed under the new one. The frame's seal is theirs;
    /// only the proof speaks for the author.
    #[test]
    fn only_the_authors_own_proof_of_the_current_key_vouches_for_a_beacon() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let retired = content_key(&[0x01u8; 32]);
        let current = content_key(&[0x02u8; 32]);

        let (_, evicted) = test_beacon(7, &room, 3, now);
        let evicted = evicted.with_key_proof(&room, &retired);
        let (_, honest) = test_beacon(8, &room, 4, now);
        let honest = honest.with_key_proof(&room, &current);
        let (_, legacy) = test_beacon(9, &room, 4, now);

        let frame = encode_channel_presence_beacons(&[honest, evicted, legacy]);
        let got = decode_channel_presence_beacons(&frame, &room, 4, now).expect("a beacon frame");
        assert_eq!(got, vec![honest, evicted, legacy], "proofs survive the round trip");
        assert!(got[0].proves_key(&room, &current));
        assert!(
            !got[1].proves_key(&room, &current),
            "a proof under a retired key is no proof of the current one"
        );
        assert!(!got[2].proves_key(&room, &current), "no proof proves nothing");

        let lifted = PresenceBeacon {
            member: evicted.member,
            timestamp: evicted.timestamp,
            state: evicted.state,
            signature: evicted.signature,
            key_proof: honest.key_proof,
        };
        assert!(
            !lifted.proves_key(&room, &current),
            "a proof is bound to its own beacon and cannot be moved onto another"
        );
        let redated = PresenceBeacon {
            timestamp: now - 1,
            ..honest
        };
        assert!(!redated.proves_key(&room, &current));
        assert!(!honest.proves_key(&[0x22u8; 16], &current));
    }

    /// A build that predates the trailer must still read a proven digest, and
    /// this build must still read theirs.
    #[test]
    fn the_key_proof_trailer_is_invisible_to_older_builds() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let key = content_key(&[0x02u8; 32]);
        let (_, a) = test_beacon(1, &room, 0, now);
        let (_, b) = test_beacon(2, &room, 0, now);
        let proven = encode_channel_presence_beacons(&[a.with_key_proof(&room, &key), b]);
        let legacy = encode_channel_presence_beacons(&[a, b]);
        assert_eq!(
            &proven[..legacy.len()],
            legacy.as_slice(),
            "the entries are laid out exactly as before; only a trailer follows"
        );
        let got = decode_channel_presence_beacons(&legacy, &room, 0, now).expect("a beacon frame");
        assert_eq!(got, vec![a, b]);
        assert!(got.iter().all(|beacon| beacon.key_proof.is_none()));

        let mut odd = proven.clone();
        odd.push(0);
        let got = decode_channel_presence_beacons(&odd, &room, 0, now).expect("a beacon frame");
        assert_eq!(got.len(), 2, "a trailer of the wrong size is ignored, not fatal");
        assert!(got.iter().all(|beacon| beacon.key_proof.is_none()));
    }

    #[test]
    fn a_relayed_copy_without_its_proof_does_not_displace_the_proven_one() {
        let room = [0x11u8; 16];
        let key = content_key(&[0x02u8; 32]);
        let (pk, plain) = test_beacon(1, &room, 0, 1_700_000_000);
        let proven = plain.with_key_proof(&room, &key);
        let mut latest = HashMap::new();
        keep_latest_beacon(&mut latest, proven);
        keep_latest_beacon(&mut latest, plain);
        assert_eq!(latest.get(&pk), Some(&proven));
        let (_, newer) = test_beacon(1, &room, 0, 1_700_000_001);
        keep_latest_beacon(&mut latest, newer);
        assert_eq!(latest.get(&pk), Some(&newer), "a newer beacon still wins");
    }

    #[test]
    fn a_committed_handoff_is_republished_on_a_bounded_schedule() {
        let offered = 1_800_000_000i64;
        let committed = offered + 30;
        let version = offered as u64;
        assert_eq!(
            handoff_republish_due(version, committed, 0, committed),
            HandoffRepublish::Publish
        );
        assert_eq!(
            handoff_republish_due(version, committed, committed, committed + 10),
            HandoffRepublish::Wait
        );
        assert_eq!(
            handoff_republish_due(
                version,
                committed,
                committed,
                committed + HANDOFF_REPUBLISH_SECS
            ),
            HandoffRepublish::Publish
        );
        assert_eq!(
            handoff_republish_due(
                version,
                committed,
                0,
                committed + HANDOFF_REPUBLISH_WINDOW_SECS
            ),
            HandoffRepublish::GiveUp,
            "attempts are bounded by the window"
        );
        assert_eq!(
            handoff_republish_due(version, offered + HANDOFF_PENDING_TTL_SECS - 1, 0, offered + HANDOFF_PENDING_TTL_SECS),
            HandoffRepublish::GiveUp,
            "a re-driven commit still stops when the offer it answers lapses"
        );
        assert_eq!(
            handoff_republish_due(version, committed + 100, 0, committed),
            HandoffRepublish::GiveUp,
            "a clock that moved backwards cannot keep a commit publishing forever"
        );
    }

    fn test_beacon(seed: u8, room: &[u8; 16], epoch: i64, at: i64) -> ([u8; 32], PresenceBeacon) {
        let id = ChannelIdentity::from_seed(&[seed; 32]);
        let beacon = sign_presence_beacon(&id.signing_key, &id.pubkey, room, epoch, at, BeaconState::Here);
        (id.pubkey, beacon)
    }

    fn beacon_saying(seed: u8, room: &[u8; 16], at: i64, state: BeaconState) -> PresenceBeacon {
        let id = ChannelIdentity::from_seed(&[seed; 32]);
        sign_presence_beacon(&id.signing_key, &id.pubkey, room, 0, at, state)
    }

    /// The beacon decoder of 1.7.7 to 1.9.1, reduced to what it decides: only
    /// bit 0 of the flags is read, and the preimage ends in that bit.
    fn decode_before_the_sign_off(bytes: &[u8], room: &[u8; 16], key_epoch: i64) -> Vec<([u8; 32], bool)> {
        assert_eq!(bytes[0], PRESENCE_BEACON_PLAIN_VERSION);
        let count = bytes[1] as usize;
        assert!(count <= PRESENCE_BEACON_BATCH_MAX);
        assert!(bytes.len() >= 2 + count * PRESENCE_BEACON_ENTRY_LEN);
        (0..count)
            .filter_map(|index| {
                let entry = &bytes[2 + index * PRESENCE_BEACON_ENTRY_LEN..][..PRESENCE_BEACON_ENTRY_LEN];
                let departed = entry[0] & 0x01 != 0;
                let member: [u8; 32] = entry[1..33].try_into().unwrap();
                let signature: [u8; 64] = entry[41..].try_into().unwrap();
                let mut preimage = b"ember-channel-presence-beacon-v1\0".to_vec();
                preimage.extend_from_slice(room);
                preimage.extend_from_slice(&key_epoch.to_le_bytes());
                preimage.extend_from_slice(&member);
                preimage.extend_from_slice(&entry[33..41]);
                preimage.push(u8::from(departed));
                let author = crypto::verifying_key_from_bytes(&member)?;
                crypto::verify(&author, &preimage, &signature).then_some((member, departed))
            })
            .collect()
    }

    /// Interop with 1.7.7 to 1.9.1: a sign-off is one entry they cannot
    /// verify, and nothing more. What rides beside it still reaches them, and
    /// what they send still reads here.
    #[test]
    fn an_older_build_drops_only_the_sign_off_from_a_digest() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let key = content_key(&[0x02u8; 32]);
        let here = beacon_saying(1, &room, now, BeaconState::Here).with_key_proof(&room, &key);
        let closed = beacon_saying(2, &room, now, BeaconState::SignedOff).with_key_proof(&room, &key);
        let left = beacon_saying(3, &room, now, BeaconState::Departed).with_key_proof(&room, &key);
        let frame = encode_channel_presence_beacons(&[here, closed, left]);

        assert_eq!(
            decode_before_the_sign_off(&frame, &room, 0),
            vec![(here.member, false), (left.member, true)]
        );
        assert_eq!(
            decode_channel_presence_beacons(&frame, &room, 0, now).expect("a beacon frame"),
            vec![here, closed, left]
        );
        assert!(closed.proves_key(&room, &key), "the proof covers the state it was made for");

        // The bytes of the two states every build knows have not moved.
        let known = encode_channel_presence_beacons(&[here, left]);
        assert_eq!(known[2], 0);
        assert_eq!(known[2 + PRESENCE_BEACON_ENTRY_LEN], 1);
        assert_eq!(frame[2 + PRESENCE_BEACON_ENTRY_LEN], 2);
    }

    /// No relay can turn one state into another, whichever way it goes and
    /// whichever bits it sets.
    #[test]
    fn nobody_can_change_what_a_beacon_says() {
        use BeaconState::{Departed, Here, SignedOff};
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        for said in [Here, SignedOff, Departed] {
            let beacon = beacon_saying(1, &room, now, said);
            for flags in 0u8..=7 {
                let mut frame = encode_channel_presence_beacons(&[beacon]);
                frame[2] = flags;
                let got = decode_channel_presence_beacons(&frame, &room, 0, now).expect("a beacon frame");
                assert!(
                    got.iter().all(|read| read.state == said),
                    "{said:?} read as another state under flags {flags}"
                );
            }
            for claimed in [Here, SignedOff, Departed] {
                let frame = encode_channel_presence_beacons(&[PresenceBeacon { state: claimed, ..beacon }]);
                let got = decode_channel_presence_beacons(&frame, &room, 0, now).expect("a beacon frame");
                assert_eq!(got.len(), usize::from(claimed == said), "{said:?} claimed as {claimed:?}");
            }
        }
    }

    /// Older builds go on passing round the last ordinary beacon of a member
    /// who has closed Ember, and it must not bring them back.
    #[test]
    fn a_sign_off_outranks_everything_up_to_its_own_second() {
        use BeaconState::{Departed, Here, SignedOff};
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let closed = beacon_saying(1, &room, now, SignedOff);
        let last_beat = beacon_saying(1, &room, now - 10, Here);
        let same_second = beacon_saying(1, &room, now, Here);
        let back = beacon_saying(1, &room, now + 1, Here);
        let left = beacon_saying(1, &room, now, Departed);

        assert!(!beacon_superseded(Some(&last_beat), &closed));
        assert!(!beacon_superseded(Some(&same_second), &closed));
        assert!(beacon_superseded(Some(&closed), &last_beat));
        assert!(beacon_superseded(Some(&closed), &same_second));
        assert!(!beacon_superseded(Some(&closed), &back), "a newer beacon brings them back");
        assert!(beacon_superseded(Some(&back), &closed), "and a late copy of the sign-off does not undo it");
        assert!(!beacon_superseded(Some(&closed), &left), "leaving in the same second is leaving");
        assert!(beacon_superseded(Some(&left), &closed));

        for order in [[same_second, closed], [closed, same_second]] {
            let mut latest = HashMap::new();
            for beacon in order {
                keep_latest_beacon(&mut latest, beacon);
            }
            assert_eq!(latest.get(&closed.member), Some(&closed), "arrival order must not decide");
        }
    }

    /// The whole point of the layer: presence a peer relays is still the
    /// author's word, not the relay's.
    #[test]
    fn a_beacon_only_verifies_for_the_member_that_signed_it() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let (pubkey, beacon) = test_beacon(1, &room, 0, now);
        let frame = encode_channel_presence_beacons(&[beacon]);
        let got = decode_channel_presence_beacons(&frame, &room, 0, now).expect("a beacon frame");
        assert_eq!(got, vec![beacon]);
        assert_eq!(got[0].member, pubkey);

        // Somebody else's key in the same envelope proves nothing.
        let impostor = PresenceBeacon {
            member: ChannelIdentity::from_seed(&[2; 32]).pubkey,
            ..beacon
        };
        let forged = encode_channel_presence_beacons(&[impostor]);
        assert!(
            decode_channel_presence_beacons(&forged, &room, 0, now)
                .expect("still a beacon frame")
                .is_empty(),
            "a beacon naming a member it was not signed by must not be admitted"
        );
    }

    /// The invariant the whole layer rests on: no member may say another member
    /// has gone. Flipping the departure bit on a beacon in transit would be
    /// exactly that — a silent eviction everybody downstream treats as
    /// authentic — so the bit is inside the signature and moving it destroys
    /// the frame.
    #[test]
    fn nobody_can_flip_another_members_beacon_into_a_departure() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let id = ChannelIdentity::from_seed(&[1; 32]);
        let here = sign_presence_beacon(&id.signing_key, &id.pubkey, &room, 0, now, BeaconState::Here);

        let tampered = PresenceBeacon {
            state: BeaconState::Departed,
            ..here
        };
        let frame = encode_channel_presence_beacons(&[tampered]);
        assert!(
            decode_channel_presence_beacons(&frame, &room, 0, now)
                .expect("still a beacon frame")
                .is_empty(),
            "a relay must not be able to evict the member whose beacon it carries"
        );

        // The member's own leave, by contrast, verifies and says so.
        let leaving = sign_presence_beacon(&id.signing_key, &id.pubkey, &room, 0, now, BeaconState::Departed);
        let frame = encode_channel_presence_beacons(&[leaving]);
        let got = decode_channel_presence_beacons(&frame, &room, 0, now).expect("a beacon frame");
        assert_eq!(got, vec![leaving]);
        assert_eq!(got[0].state, BeaconState::Departed);
    }

    /// A leave and an announcement dated the same second: the leave stands.
    #[test]
    fn a_same_second_leave_is_not_undone_by_the_beat_it_raced() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let id = ChannelIdentity::from_seed(&[1; 32]);
        let here = sign_presence_beacon(&id.signing_key, &id.pubkey, &room, 0, now, BeaconState::Here);
        let gone = sign_presence_beacon(&id.signing_key, &id.pubkey, &room, 0, now, BeaconState::Departed);

        for order in [[here, gone], [gone, here]] {
            let mut latest = HashMap::new();
            for beacon in order {
                keep_latest_beacon(&mut latest, beacon);
            }
            assert!(
                latest.get(&id.pubkey).is_some_and(|b| b.state == BeaconState::Departed),
                "arrival order must not decide whether a member is still here"
            );
        }
    }

    #[test]
    fn a_beacon_does_not_replay_into_another_room() {
        let room = [0x11u8; 16];
        let elsewhere = [0x22u8; 16];
        let now = 1_700_000_000;
        let (_, beacon) = test_beacon(1, &room, 0, now);
        let frame = encode_channel_presence_beacons(&[beacon]);
        assert!(
            decode_channel_presence_beacons(&frame, &elsewhere, 0, now)
                .expect("still a beacon frame")
                .is_empty(),
            "a beacon captured in one room must not light its author up in another"
        );
    }

    /// One epoch of tolerance for a rotation in flight, and not a second one.
    #[test]
    fn a_beacon_survives_one_rotation_of_skew_and_no_more() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let (_, beacon) = test_beacon(1, &room, 4, now);
        let frame = encode_channel_presence_beacons(&[beacon]);
        for epoch in [4, 5] {
            assert_eq!(
                decode_channel_presence_beacons(&frame, &room, epoch, now).expect("a beacon frame"),
                vec![beacon],
                "epoch {epoch} is the signing epoch or one past it and must be accepted"
            );
        }
        assert!(
            decode_channel_presence_beacons(&frame, &room, 6, now)
                .expect("still a beacon frame")
                .is_empty(),
            "a key two rotations old proves nothing about the room's present membership"
        );
    }

    /// A member cannot date themselves into the future to stay lit after
    /// leaving. The near-future case is clamped rather than refused, because a
    /// slightly fast clock is ordinary and dropping it would blink honest
    /// members offline.
    #[test]
    fn a_future_dated_beacon_cannot_pin_a_member_online() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;

        let (_, ahead) = test_beacon(1, &room, 0, now + 30);
        assert_eq!(
            ahead.last_seen_at(now),
            Some(now),
            "a slightly fast clock is clamped, not refused"
        );

        let (_, far) = test_beacon(1, &room, 0, now + PRESENCE_MAX_FUTURE_SKEW_SECS + 1);
        assert_eq!(far.last_seen_at(now), None);
        let frame = encode_channel_presence_beacons(&[far]);
        assert!(
            decode_channel_presence_beacons(&frame, &room, 0, now)
                .expect("still a beacon frame")
                .is_empty(),
            "a beacon dated past the skew cap would outlive its author's visit"
        );
    }

    /// A digest is assembled by a peer out of other people's beacons, so
    /// appending junk to one must not be a way to censor the rest.
    #[test]
    fn a_corrupt_entry_does_not_condemn_the_rest_of_a_digest() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let (_, first) = test_beacon(1, &room, 0, now - 5);
        let (_, second) = test_beacon(2, &room, 0, now - 5);
        let junk = PresenceBeacon {
            member: [0xAAu8; 32],
            timestamp: now,
            state: BeaconState::Here,
            signature: [0xBBu8; 64],
            key_proof: None,
        };
        let frame = encode_channel_presence_beacons(&[first, junk, second]);
        let got = decode_channel_presence_beacons(&frame, &room, 0, now).expect("a beacon frame");
        assert_eq!(
            got,
            vec![first, second],
            "the honest beacons either side of a bad one must still land"
        );
    }

    /// A frame that is a beacon batch and yields nothing is not a chat line.
    /// Returning `None` here would fall through to the decoders after it.
    #[test]
    fn an_empty_beacon_batch_is_still_recognised_as_one() {
        let room = [0x11u8; 16];
        let frame = encode_channel_presence_beacons(&[]);
        assert_eq!(
            decode_channel_presence_beacons(&frame, &room, 0, 1_700_000_000),
            Some(Vec::new())
        );
        assert_eq!(
            decode_channel_presence_beacons(&[CHAT_PLAIN_VERSION, 0], &room, 0, 1_700_000_000),
            None,
            "another frame type must not be swallowed by the beacon decoder"
        );
    }

    #[test]
    fn a_digest_never_carries_more_than_a_frame_holds() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let many: Vec<PresenceBeacon> = (0..40)
            .map(|seed| test_beacon(seed as u8 + 1, &room, 0, now).1)
            .collect();
        let frame = encode_channel_presence_beacons(&many);
        assert_eq!(
            decode_channel_presence_beacons(&frame, &room, 0, now)
                .expect("a beacon frame")
                .len(),
            PRESENCE_BEACON_BATCH_MAX
        );
    }

    /// A leave floods the room while every peer is still holding that member's
    /// last ordinary beacon. The digests that follow must not put them back.
    #[test]
    fn a_stale_digest_cannot_resurrect_a_member_who_has_left() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let id = ChannelIdentity::from_seed(&[1; 32]);
        let beat = sign_presence_beacon(&id.signing_key, &id.pubkey, &room, 0, now - 10, BeaconState::Here);
        let gone = sign_presence_beacon(&id.signing_key, &id.pubkey, &room, 0, now, BeaconState::Departed);

        assert!(
            !beacon_superseded(Some(&beat), &gone),
            "the leave is newer than the beat it followed and has to apply"
        );
        assert!(
            beacon_superseded(Some(&gone), &beat),
            "a copy of the beat they sent before leaving must not undo the leave"
        );

        // And the member coming back is not blocked by their own tombstone.
        let back = sign_presence_beacon(&id.signing_key, &id.pubkey, &room, 0, now + 5, BeaconState::Here);
        assert!(!beacon_superseded(Some(&gone), &back));
    }

    #[test]
    fn keep_latest_beacon_prefers_the_newest_copy() {
        let room = [0x11u8; 16];
        let now = 1_700_000_000;
        let (pubkey, old) = test_beacon(1, &room, 0, now - 120);
        let (_, new) = test_beacon(1, &room, 0, now);
        let mut latest = HashMap::new();
        keep_latest_beacon(&mut latest, new);
        keep_latest_beacon(&mut latest, old);
        assert_eq!(
            latest.get(&pubkey).map(|b| b.timestamp),
            Some(now),
            "a stale copy arriving second must not undo a fresh one"
        );
    }

    /// The rate a roster grows from beacons is the rate an eclipse can be
    /// built, so it is bounded and the bound resets on a window rather than
    /// leaking upward.
    #[test]
    fn beacons_cannot_grow_a_roster_faster_than_the_budget() {
        let now = 1_700_000_000;
        let mut slot = (0i64, 0usize);
        for index in 0..BEACON_INSERTS_PER_BEAT {
            assert!(
                beacon_insert_allow(&mut slot, now),
                "arrival {index} is inside the budget"
            );
        }
        assert!(
            !beacon_insert_allow(&mut slot, now),
            "a flood of invented identities must be refused, not admitted as 257"
        );
        // Still refused a moment later: the window is what reopens it, not the
        // next call.
        assert!(!beacon_insert_allow(&mut slot, now + PRESENCE_BEAT_SECS - 1));
        assert!(beacon_insert_allow(&mut slot, now + PRESENCE_BEAT_SECS));
    }

    /// A beat is one unicast per neighbor, charged to the same allowance the
    /// mesh forwards on. Over it, part of every beat is shed — and the shed
    /// part is presence, which is what the roster is drawn from.
    #[test]
    fn a_beat_fits_the_relay_allowance_for_a_second() {
        const {
            assert!(
                CHANNEL_NEIGHBOR_COUNT <= CHANNEL_GOSSIP_OUT_PER_SEC,
                "one room's digest must fit a second of relay budget, or beats arrive in pieces"
            );
        }
    }

    /// A member toggling in and out must not turn each click into a room-wide
    /// flood, and a clock that jumps backwards must not stall the gate shut.
    #[test]
    fn a_member_cannot_flood_a_room_by_rejoining_repeatedly() {
        let now = 1_700_000_000;
        assert!(beacon_flood_allow(0, now), "a first announcement always goes");
        assert!(!beacon_flood_allow(now, now));
        assert!(!beacon_flood_allow(
            now,
            now + PRESENCE_BEACON_FLOOD_MIN_SECS - 1
        ));
        assert!(beacon_flood_allow(now, now + PRESENCE_BEACON_FLOOD_MIN_SECS));
        assert!(
            beacon_flood_allow(now + 600, now),
            "a stamp ahead of the clock is not information and must not stall the gate"
        );
    }

    /// The mesh window is the whole reason a member who left stops showing a
    /// green dot in seconds rather than in a quarter of an hour. If it ever
    /// grew past the DHT window it would be claiming less than the backstop it
    /// sits in front of, and the two-tier roster would be pointless.
    #[test]
    fn mesh_presence_is_sharper_than_the_dht_backstop() {
        const {
            assert!(PRESENCE_MESH_FRESH_SECS < PRESENCE_FRESH_SECS);
            assert!(
                PRESENCE_MESH_FRESH_SECS > PRESENCE_BEAT_SECS * 2,
                "a member must survive a missed beat without blinking offline"
            );
            assert!(
                PRESENCE_SILENT_SECS >= PRESENCE_BEAT_SECS * 6,
                "a lossy mesh drops a beat or two; six in a row is silence"
            );
            assert!(PRESENCE_MESH_FRESH_SECS < PRESENCE_SILENT_SECS && PRESENCE_SILENT_SECS < PRESENCE_FRESH_SECS);
            assert!(
                PRESENCE_SILENT_SECS - PRESENCE_LIVE_MAX_AGE_SECS > PRESENCE_BEAT_SECS * 5,
                "a clock that is behind must not cost a member more than one of the six beats"
            );
            assert!(
                PRESENCE_BEAT_SECS > PRESENCE_BEACON_FLOOD_MIN_SECS,
                "the second flood of an arrival has to clear the limit the first one set"
            );
            assert!(
                PRESENCE_FETCH_FOCUSED_SECS < PRESENCE_FETCH_SECS,
                "the room on screen is the one worth walking more often"
            );
        }
    }

    fn typing_frame(sk: &SigningKey, typing: bool) -> Vec<u8> {
        let pk = sk.verifying_key().to_bytes();
        encode_channel_typing(sk, &pk, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS, typing)
    }

    #[test]
    fn a_typing_frame_round_trips_and_names_only_the_member_who_signed_it() {
        let alice = SigningKey::generate(&mut OsRng);
        let alice_pk = alice.verifying_key().to_bytes();
        for typing in [true, false] {
            let frame = typing_frame(&alice, typing);
            assert_eq!(frame.len(), TYPING_FRAME_LEN);
            assert_eq!(
                decode_channel_typing(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS),
                Some((alice_pk, typing))
            );
        }

        let frame = typing_frame(&alice, true);
        // Moved into another room, onto another envelope, or re-dated.
        assert!(decode_channel_typing(&frame, &[9u8; 16], &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_channel_typing(&frame, &CHAT_CHANNEL, &[9u8; 16], CHAT_TS).is_none());
        assert!(decode_channel_typing(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS + 1).is_none());
        // Relabelled as somebody else's, by a member who holds the room key but
        // not that member's signing key.
        let bob = SigningKey::generate(&mut OsRng);
        let mut relabelled = frame.clone();
        relabelled[1..33].copy_from_slice(&bob.verifying_key().to_bytes());
        assert!(decode_channel_typing(&relabelled, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        let forged = encode_channel_typing(&bob, &alice_pk, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS, true);
        assert!(decode_channel_typing(&forged, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        // "Stopped" turned into "typing", and a state byte that is neither.
        let mut flipped = typing_frame(&alice, false);
        flipped[33] = 1;
        assert!(decode_channel_typing(&flipped, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        let mut odd = frame.clone();
        odd[33] = 2;
        assert!(decode_channel_typing(&odd, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        // Truncated or padded.
        assert!(decode_channel_typing(&frame[..frame.len() - 1], &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        let mut padded = frame.clone();
        padded.push(0);
        assert!(decode_channel_typing(&padded, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
    }

    #[test]
    fn a_typing_frame_survives_the_room_envelope() {
        let alice = SigningKey::generate(&mut OsRng);
        let key = [5u8; 32];
        let plain = typing_frame(&alice, true);
        let sealed = ChannelGossip::sealed(
            CHAT_CHANNEL,
            CHAT_MSG_ID,
            &key,
            CHAT_TS as u64,
            &plain,
            CHANNEL_TYPING_TTL,
            CHAT_TS,
        );
        let wire = sealed.encode();
        let back = ChannelGossip::decode(&wire).expect("the ordinary envelope");
        assert_eq!(back.decrypt(&key).as_deref(), Some(plain.as_slice()));
        assert!(back.decrypt(&[6u8; 32]).is_none(), "only room members can read it");
        assert_eq!(
            decode_channel_typing(&plain, &back.channel_id, &back.msg_id, back.timestamp),
            Some((alice.verifying_key().to_bytes(), true))
        );
    }

    #[test]
    fn typing_is_only_believed_for_a_few_seconds_either_side_of_now() {
        let now = 1_700_000_000;
        assert!(typing_timestamp_fresh(now, now));
        assert!(typing_timestamp_fresh(now - CHANNEL_TYPING_MAX_AGE_SECS, now));
        assert!(!typing_timestamp_fresh(now - CHANNEL_TYPING_MAX_AGE_SECS - 1, now));
        assert!(typing_timestamp_fresh(now + CHANNEL_TYPING_MAX_FUTURE_SECS, now));
        assert!(!typing_timestamp_fresh(now + CHANNEL_TYPING_MAX_FUTURE_SECS + 1, now));
        // Old enough that `gossip_timestamp_ok` would still take it for catch-up.
        assert!(gossip_timestamp_ok(now - 3600, now));
        assert!(!typing_timestamp_fresh(now - 3600, now));
        assert!(!typing_timestamp_fresh(i64::MIN, now));
        assert!(!typing_timestamp_fresh(i64::MAX, now));
    }

    #[test]
    fn a_typing_signal_is_shown_only_for_a_fresh_unbanned_member_under_budget() {
        let local = [1u8; 32];
        let ada = [2u8; 32];
        let now = 1_700_000_000;
        let charged = std::cell::Cell::new(0);
        let rate = |ok: bool| {
            let charged = &charged;
            move || {
                charged.set(charged.get() + 1);
                ok
            }
        };

        assert_eq!(admit_channel_typing(&ada, &local, Some(false), now, now, rate(true)), Ok(()));
        assert_eq!(charged.get(), 1);
        assert_eq!(
            admit_channel_typing(&ada, &local, Some(false), now, now, rate(false)),
            Err(TypingRefusal::RateLimited)
        );
        assert_eq!(charged.get(), 2);

        // Refused before the budget is touched, so none of these is charged to
        // the member they name.
        charged.set(0);
        assert_eq!(
            admit_channel_typing(&local, &local, Some(false), now, now, rate(true)),
            Err(TypingRefusal::Own)
        );
        assert_eq!(
            admit_channel_typing(&ada, &local, Some(false), now - 60, now, rate(true)),
            Err(TypingRefusal::Stale)
        );
        assert_eq!(
            admit_channel_typing(&ada, &local, Some(false), now + 60, now, rate(true)),
            Err(TypingRefusal::Stale)
        );
        assert_eq!(
            admit_channel_typing(&ada, &local, Some(true), now, now, rate(true)),
            Err(TypingRefusal::NotAMember),
            "a banned member is not shown typing"
        );
        assert_eq!(
            admit_channel_typing(&ada, &local, None, now, now, rate(true)),
            Err(TypingRefusal::NotAMember),
            "a signal introduces nobody"
        );
        assert_eq!(charged.get(), 0);
    }

    #[test]
    fn typing_is_rate_limited_per_member_per_room_on_its_own_budget() {
        let room = [1u8; 16];
        let ada = [2u8; 32];
        let bo = [3u8; 32];
        let t0 = Instant::now();
        let mut seen = HashMap::new();
        for _ in 0..CHANNEL_TYPING_RECV_PER_WINDOW {
            assert!(typing_recv_allow(&mut seen, room, &ada, t0));
        }
        assert!(!typing_recv_allow(&mut seen, room, &ada, t0));
        // Somebody else, or the same member elsewhere, is not held back.
        assert!(typing_recv_allow(&mut seen, room, &bo, t0));
        assert!(typing_recv_allow(&mut seen, [9u8; 16], &ada, t0));
        // Once the window has rolled past, Ada is admitted again.
        let later = t0 + Duration::from_millis(CHANNEL_TYPING_REFRESH_SECS * 1000 + 1);
        assert!(typing_recv_allow(&mut seen, room, &ada, later));

        // Apart from chat: typing at the full allowance leaves the author's
        // chat budget untouched.
        let mut chat = HashMap::new();
        for _ in 0..CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC {
            assert!(author_gossip_allow(&mut chat, room, &ada, t0));
        }

        // A full map makes room for a newcomer rather than growing.
        let mut full: HashMap<([u8; 16], [u8; 32]), VecDeque<Instant>> = HashMap::new();
        for i in 0..CHANNEL_GOSSIP_AUTHOR_CAP {
            let mut author = [0u8; 32];
            author[..8].copy_from_slice(&(i as u64).to_le_bytes());
            assert!(typing_recv_allow(&mut full, room, &author, t0));
        }
        assert!(typing_recv_allow(&mut full, room, &[0xFFu8; 32], t0));
        assert_eq!(full.len(), CHANNEL_GOSSIP_AUTHOR_CAP);
        prune_rate_windows(&mut full, later + Duration::from_secs(60), Duration::from_secs(60));
        assert!(full.is_empty());
        assert!(typing_recv_allow(&mut full, room, &[0xFFu8; 32], later));
    }

    #[test]
    fn this_device_sends_at_most_a_few_typing_frames_per_room_per_window() {
        let room = [1u8; 16];
        let t0 = Instant::now();
        let mut sent = HashMap::new();
        for _ in 0..CHANNEL_TYPING_SEND_PER_WINDOW {
            assert!(typing_send_allow(&mut sent, room, t0));
        }
        assert!(!typing_send_allow(&mut sent, room, t0 + Duration::from_secs(1)));
        assert!(typing_send_allow(&mut sent, [2u8; 16], t0), "per room");
        let later = t0 + Duration::from_millis(CHANNEL_TYPING_REFRESH_SECS * 1000 + 1);
        assert!(typing_send_allow(&mut sent, room, later));
    }

    #[test]
    fn typing_goes_one_hop_to_reachable_members_and_not_at_all_in_a_large_room() {
        let local = [0u8; 32];
        let member = |i: u8| [i; 32];
        let present: Vec<[u8; 32]> = (0..=5).map(member).collect();
        // Us excluded, and only members with a live session.
        assert_eq!(
            typing_recipients(&local, &present, |pk| pk[0] % 2 == 1),
            Some(vec![member(1), member(3), member(5)])
        );
        assert_eq!(typing_recipients(&local, &present, |_| false), Some(Vec::new()));

        let at_limit: Vec<[u8; 32]> = (0..CHANNEL_TYPING_MAX_ROOM as u8).map(member).collect();
        assert_eq!(
            typing_recipients(&local, &at_limit, |_| true).map(|r| r.len()),
            Some(CHANNEL_TYPING_MAX_ROOM - 1)
        );
        let over: Vec<[u8; 32]> = (0..=CHANNEL_TYPING_MAX_ROOM as u8).map(member).collect();
        assert_eq!(typing_recipients(&local, &over, |_| true), None);

        // Nobody passes it on: the hop budget written on it is already spent.
        let sealed = ChannelGossip::sealed(
            CHAT_CHANNEL,
            CHAT_MSG_ID,
            &[5u8; 32],
            1,
            b"x",
            CHANNEL_TYPING_TTL,
            CHAT_TS,
        );
        assert!(sealed.decremented_ttl().is_none());
    }

    /// Typing never reaches anything that stores or re-serves.
    ///
    /// Catch-up serves what the database holds — chat lines, edits folded into
    /// them, and reactions — and those enter only through the decoders below,
    /// every one of which refuses a typing frame. The typing branch itself
    /// writes nothing (`apply_channel_typing`), so there is nothing for a
    /// catch-up to find.
    #[test]
    fn a_typing_frame_is_refused_by_every_decoder_that_stores_or_acts() {
        let alice = SigningKey::generate(&mut OsRng);
        for typing in [true, false] {
            let plain = typing_frame(&alice, typing);
            assert!(decode_channel_chat_plain(&plain, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
            assert!(decode_channel_chat_edit(&plain, &CHAT_CHANNEL).is_none());
            assert!(decode_channel_reactions(&plain, &CHAT_CHANNEL).is_none());
            assert!(decode_channel_mod_action(&plain, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
            assert!(decode_channel_sync_request(&plain, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
            assert!(decode_channel_presence_beacons(&plain, &CHAT_CHANNEL, 0, CHAT_TS).is_none());
            assert!(decode_channel_handoff_offer(&plain, &CHAT_CHANNEL, &[7u8; 32]).is_none());
            assert!(decode_channel_handoff_ready(&plain, &CHAT_CHANNEL).is_none());
            assert!(xfer_frame_peek(&plain).is_none());
        }
        // And the other way round: no stored kind reads as typing.
        let chat = chat_frame(&alice, "hello");
        assert!(decode_channel_typing(&chat, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        let reactions =
            encode_channel_reactions(&[reaction_entry(&alice, CHAT_MSG_ID, REACTION_UP, CHAT_TS)]);
        assert!(decode_channel_typing(&reactions, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
    }

    /// Where a decrypted plaintext goes in v1.6.7's `handle_inbound_channel_gossip`
    /// (`git show v1.6.7:src-tauri/src/network/mod.rs`, the function at line
    /// 18659).
    ///
    /// Copied from that build rather than read from this one, whose constants
    /// are free to move. Every v1.6.7 decoder opens with `bytes[0] != ITS_VERSION`
    /// (`git show v1.6.7:src-tauri/src/network/ember/channel.rs`), so the first
    /// byte and the order below are the whole of its routing; the length checks
    /// after it can only refuse more. A plaintext no branch claims reaches the
    /// chat decoder's `else`, which is `debug!(..); return;` — no reputation
    /// event, no relay, no write, and the hop was already admitted by
    /// `channel_gossip_inbound_ok`, which v1.6.7 documents and implements as
    /// unscored.
    #[derive(Debug, PartialEq, Eq)]
    enum V167Branch {
        Transfer,
        Presence,
        HandoffOffer,
        HandoffReady,
        SyncRequest,
        ModAction,
        Edit,
        Reactions,
        Chat,
        DroppedWithDebugLog,
    }

    fn v1_6_7_branch(plain: &[u8]) -> V167Branch {
        // XFER_OFFER, _REPLY, _BLOCK_REQUEST, _BLOCK_DATA_SEALED, _CANCEL, _DONE.
        const V167_XFER: [u8; 6] = [9, 10, 11, 21, 13, 14];
        let Some(&first) = plain.first() else {
            return V167Branch::DroppedWithDebugLog;
        };
        match first {
            b if V167_XFER.contains(&b) => V167Branch::Transfer,
            22 => V167Branch::Presence,
            6 => V167Branch::HandoffOffer,
            17 => V167Branch::HandoffReady,
            18 => V167Branch::SyncRequest,
            16 => V167Branch::ModAction,
            19 => V167Branch::Edit,
            20 => V167Branch::Reactions,
            15 => V167Branch::Chat,
            _ => V167Branch::DroppedWithDebugLog,
        }
    }

    /// A room this identity owns is found again from the identity and its
    /// salt alone, so the derivation has to be stable, and distinct per salt
    /// and per identity.
    #[test]
    fn an_owned_rooms_list_is_padded_to_a_few_sizes_only_its_identity_can_see_through() {
        let me = [0x11u8; 32];
        let other = [0x22u8; 32];
        let real: Vec<OwnedRoomSalt> = (1..=3u8).map(|i| [i; 16]).collect();
        let padded = pad_owned_rooms_list(&real, &me);
        assert_eq!(padded.len(), 8, "three rooms read as eight");
        assert!(padded.windows(2).all(|w| w[0] < w[1]), "in byte order, so carried ones do not show");
        assert!(real.iter().all(|salt| padded.contains(salt)));
        let pads: Vec<_> = padded.iter().filter(|salt| !real.contains(salt)).collect();
        assert!(pads.iter().all(|salt| is_owned_rooms_pad(salt, &me)));
        assert!(pads.iter().all(|salt| !is_owned_rooms_pad(salt, &other)), "nobody else can tell");
        assert!(real.iter().all(|salt| !is_owned_rooms_pad(salt, &me)));
        assert_eq!(pad_owned_rooms_list(&real, &me), padded, "the same list every time");

        assert_eq!(pad_owned_rooms_list(&[], &me).len(), 8, "no rooms reads like a few");
        let nine: Vec<OwnedRoomSalt> = (1..=9u8).map(|i| [i; 16]).collect();
        assert_eq!(pad_owned_rooms_list(&nine, &me).len(), 16);
        let full: Vec<OwnedRoomSalt> = (1..=48u8).map(|i| [i; 16]).collect();
        assert_eq!(pad_owned_rooms_list(&full, &me).len(), 48, "a full list gains nothing");
    }

    #[test]
    fn an_owned_room_seed_comes_from_the_identity_and_its_salt() {
        let identity = [0x11u8; 32];
        let other = [0x12u8; 32];
        let (a, b) = ([0xA0u8; 16], [0xB0u8; 16]);
        let first = derive_owned_room_seed(&identity, &a);
        assert_eq!(first, derive_owned_room_seed(&identity, &a), "the same every time");
        assert_ne!(first, derive_owned_room_seed(&identity, &b));
        assert_ne!(first, derive_owned_room_seed(&other, &a));
        assert_ne!(first, identity, "never the identity itself");
        let room = ChannelIdentity::from_seed(&first);
        assert_ne!(
            room.channel_id,
            ChannelIdentity::from_seed(&derive_owned_room_seed(&identity, &b)).channel_id
        );
        let join = derive_owned_join_secret(&first);
        assert_eq!(join, derive_owned_join_secret(&first));
        assert_ne!(join, first, "the room key is not the signing seed");
        assert_ne!(join, derive_owned_join_secret(&derive_owned_room_seed(&identity, &b)));
        assert_ne!(generate_owned_room_salt(), generate_owned_room_salt());
        assert_ne!(owned_rooms_key(&[1u8; 32]), owned_rooms_key(&[2u8; 32]));
        // Pinned, so a change to the derivation cannot slip by: every room a
        // user made would stop being found.
        assert_eq!(
            hex::encode(derive_owned_room_seed(&[0u8; 32], &[0u8; 16])),
            "f982f4676919993879dc656983b99bf64c3d13b8971b668c5feb11e54f726ada"
        );
        assert_eq!(
            hex::encode(derive_owned_join_secret(&[0u8; 32])),
            "27ec5a96727b86e57ea4af798bb24b4516251798a9f2e88d20f57817b50388d8"
        );
        assert_eq!(hex::encode(owned_rooms_key(&[0u8; 32])), "3de512871cd4704d180ce03fb2c45054");
    }

    /// Two devices owning a room mint the same key for the same rotation, and
    /// every epoch, room and first key differ from one another.
    #[test]
    fn an_owner_rotation_key_is_the_same_on_every_device_and_per_epoch() {
        let seed = [0x5au8; 32];
        let other = [0x5bu8; 32];
        let key = derive_owned_epoch_secret(&seed, 1);
        assert_eq!(key, derive_owned_epoch_secret(&seed, 1));
        assert_ne!(key, derive_owned_epoch_secret(&seed, 2));
        assert_ne!(key, derive_owned_epoch_secret(&other, 1));
        assert_ne!(key, derive_owned_join_secret(&seed));
        assert_ne!(key, seed, "the room key is not the signing seed");
        // Pinned, so a change cannot slip by: two devices on builds that
        // disagree would split a room at its next rotation.
        assert_eq!(
            hex::encode(derive_owned_epoch_secret(&[0u8; 32], 1)),
            "81429efa415f42a374a7ab89ef7a19696de4a747bb2ac2e4f57181a3e0fcac26"
        );
    }

    /// The owner's own sealed copy of a rotated key is what a restored device
    /// reads the key back from: sealed to itself, opened by itself.
    #[test]
    fn an_owner_can_seal_a_room_key_to_itself_and_open_it_again() {
        let owner = SigningKey::from_bytes(&[0x33; 32]);
        let owner_pub = owner.verifying_key().to_bytes();
        let channel_id = [0x44u8; 16];
        let wrap = derive_channel_epoch_secret(&owner.to_bytes(), &owner_pub, &channel_id, 3)
            .expect("an identity can derive with itself");
        let sealed = seal_channel_key_epoch(&wrap, &channel_id, 3, &[0x55; 32]);
        let reopened = derive_channel_epoch_secret(&owner.to_bytes(), &owner_pub, &channel_id, 3)
            .expect("derives again");
        assert_eq!(open_channel_key_epoch(&reopened, &channel_id, 3, &sealed), Some([0x55; 32]));
        let member = SigningKey::from_bytes(&[0x66; 32]);
        let member_side =
            derive_channel_epoch_secret(&member.to_bytes(), &owner_pub, &channel_id, 3).unwrap();
        assert_eq!(
            open_channel_key_epoch(&member_side, &channel_id, 3, &sealed),
            None,
            "nobody else opens the owner's own copy"
        );
    }

    fn ext_frame(signer: &SigningKey, kind: u8, flags: u8, body: &[u8]) -> Vec<u8> {
        encode_channel_ext_frame(signer, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS, kind, flags, body)
            .expect("an extension kind")
    }

    /// The author, kind and flags of an extension frame are what lets a build
    /// that has never heard of its kind check it and pass it on, so all of them
    /// have to be bound to the room, the id and the time.
    #[test]
    fn an_extension_frame_proves_its_author_kind_and_flags() {
        let alice = SigningKey::generate(&mut OsRng);
        let frame = ext_frame(&alice, 200, EXT_FLAG_DISPLAY | 0x80, b"later");
        let read = decode_channel_ext_frame(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS)
            .expect("a well-formed frame reads");
        assert_eq!(read.kind, 200);
        assert_eq!(read.sender, alice.verifying_key().to_bytes());
        assert_eq!(read.body, b"later");
        assert!(read.displayable());
        assert_eq!(read.flags, EXT_FLAG_DISPLAY | 0x80, "unknown flag bits are kept");

        // An empty body is a frame too.
        assert!(decode_channel_ext_frame(
            &ext_frame(&alice, EXT_KIND_MIN, 0, b""),
            &CHAT_CHANNEL,
            &CHAT_MSG_ID,
            CHAT_TS
        )
        .is_some_and(|f| !f.displayable() && f.body.is_empty()));

        // Any byte changed in transit, header or body, breaks it.
        for at in [0usize, 1, 2, 40, frame.len() - 1] {
            let mut bent = frame.clone();
            bent[at] ^= if at == 0 { 0x01 } else { 0xFF };
            assert!(
                decode_channel_ext_frame(&bent, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none(),
                "byte {at} is covered"
            );
        }
        // So does lifting it into another room, under another id, or re-dating it.
        assert!(decode_channel_ext_frame(&frame, &[0x77; 16], &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_channel_ext_frame(&frame, &CHAT_CHANNEL, &[0x77; 16], CHAT_TS).is_none());
        assert!(decode_channel_ext_frame(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS + 1).is_none());
        // And a truncated header is not a frame.
        assert!(decode_channel_ext_frame(&frame[..97], &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
    }

    #[test]
    fn extension_kinds_start_above_every_layout_of_their_own() {
        let alice = SigningKey::generate(&mut OsRng);
        assert!(encode_channel_ext_frame(&alice, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS, EXT_KIND_MIN - 1, 0, b"")
            .is_none());
        // A frame of a fixed layout is not read as an extension frame.
        assert!(decode_channel_ext_frame(&chat_frame(&alice, "hi"), &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS)
            .is_none());
        for version in [
            CHAT_PLAIN_VERSION,
            MOD_ACTION_PLAIN_VERSION,
            SYNC_REQUEST_PLAIN_VERSION,
            HANDOFF_OFFER_PLAIN_VERSION,
            HANDOFF_READY_PLAIN_VERSION,
            HANDOFF_READY_PROVEN_PLAIN_VERSION,
            CHAT_EDIT_PLAIN_VERSION,
            REACTION_PLAIN_VERSION,
            XFER_OFFER_PLAIN_VERSION,
            XFER_REPLY_PLAIN_VERSION,
            XFER_BLOCK_REQUEST_PLAIN_VERSION,
            XFER_CANCEL_PLAIN_VERSION,
            XFER_DONE_PLAIN_VERSION,
            XFER_BLOCK_DATA_SEALED_VERSION,
            PRESENCE_BEACON_PLAIN_VERSION,
            TYPING_PLAIN_VERSION,
            XFER_STREAM_SEALED_VERSION,
            XFER_OFFER_SEALED_VERSION,
            ROOM_FRIEND_REQUEST_PLAIN_VERSION,
            XFER_SEEN_PLAIN_VERSION,
            LIBRARY_REQUEST_PLAIN_VERSION,
            LIBRARY_ANSWER_PLAIN_VERSION,
        ] {
            assert!(version < EXT_KIND_MIN, "{version} would be read as an extension frame");
        }
        assert_eq!(EXT_KIND_CHAT_LINE, EXT_KIND_MIN, "the first extension kind is the v2 line");
        assert!(ext_kind_understood(EXT_KIND_CHAT_LINE));
        assert!(ext_kind_understood(EXT_KIND_CHAT_EDIT));
        assert!(ext_kind_understood(EXT_KIND_PRIVATE_MESSAGE));
        assert!(ext_kind_understood(EXT_KIND_ROOM_LIBRARY));
        assert!(!ext_kind_understood(EXT_KIND_ROOM_LIBRARY + 1));
        assert!(!ext_kind_understood(u8::MAX));
    }

    const V2_PARENT: [u8; 16] = [0x5Au8; 16];

    fn v2_line_body(text: &str, parent: Option<[u8; 16]>) -> ChatV2Body {
        ChatV2Body {
            line_id: CHAT_MSG_ID,
            text: text.to_string(),
            reply_to: parent,
            original_timestamp: None,
        }
    }

    /// A body built by hand, field by field, so a test can put in what no
    /// writer here would.
    fn tagged(version: u8, fields: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = vec![version];
        for (tag, value) in fields {
            out.push(*tag);
            out.extend_from_slice(&(value.len() as u16).to_le_bytes());
            out.extend_from_slice(value);
        }
        out
    }

    #[test]
    fn a_v2_chat_body_round_trips_and_skips_unknown_fields() {
        let line = v2_line_body("hi \u{2764}\u{FE0F}", Some(V2_PARENT));
        let bytes = encode_chat_v2_body(&line).unwrap();
        assert_eq!(bytes[0], CHAT_V2_BODY_VERSION);
        assert_eq!(decode_chat_v2_body(EXT_KIND_CHAT_LINE, &bytes), Some(line.clone()));
        assert_eq!(line.stored_text(), with_reply_trailer("hi \u{2764}\u{FE0F}", Some(&V2_PARENT)));

        let edit = ChatV2Body {
            original_timestamp: Some(CHAT_TS - 30),
            ..v2_line_body("revised", None)
        };
        let edit_bytes = encode_chat_v2_body(&edit).unwrap();
        assert_eq!(decode_chat_v2_body(EXT_KIND_CHAT_EDIT, &edit_bytes), Some(edit));
        assert_eq!(
            decode_chat_v2_body(EXT_KIND_CHAT_EDIT, &bytes),
            None,
            "a revision needs its original time"
        );
        assert_eq!(decode_chat_v2_body(EXT_KIND_CHAT_EDIT + 1, &bytes), None);

        // A later build's fields, before, between and after the known ones,
        // and a later version framed the same way, read as the fields known.
        let text = "hi".as_bytes();
        for later in [
            tagged(1, &[(1, &CHAT_MSG_ID), (2, text), (5, b"later"), (200, b"")]),
            tagged(2, &[(1, &CHAT_MSG_ID), (2, text), (9, &[0u8; 300])]),
        ] {
            assert_eq!(
                decode_chat_v2_body(EXT_KIND_CHAT_LINE, &later),
                Some(v2_line_body("hi", None)),
                "unknown tags are skipped"
            );
        }

        // Framing that does not fill the body exactly, fields out of order or
        // repeated, a known field off its layout, or a missing one: dropped.
        let mut trailing = tagged(1, &[(1, &CHAT_MSG_ID), (2, text)]);
        trailing.push(0);
        let mut short = tagged(1, &[(1, &CHAT_MSG_ID), (2, text)]);
        short.pop();
        for malformed in [
            Vec::new(),
            tagged(0, &[(1, &CHAT_MSG_ID), (2, text)]),
            trailing,
            short,
            tagged(1, &[(2, text), (1, &CHAT_MSG_ID)]),
            tagged(1, &[(1, &CHAT_MSG_ID), (2, text), (2, text)]),
            tagged(1, &[(1, &[0u8; 15]), (2, text)]),
            tagged(1, &[(1, &CHAT_MSG_ID), (2, &[0xFF, 0xFE])]),
            tagged(1, &[(1, &CHAT_MSG_ID), (2, text), (3, &[0u8; 17])]),
            tagged(1, &[(1, &CHAT_MSG_ID), (2, text), (4, &[0u8; 7])]),
            tagged(1, &[(1, &CHAT_MSG_ID)]),
            tagged(1, &[(2, text)]),
            tagged(1, &[(1, &CHAT_MSG_ID), (2, b"")]),
            tagged(1, &[(1, &CHAT_MSG_ID), (2, with_reply_trailer("hi", Some(&V2_PARENT)).as_bytes())]),
        ] {
            assert_eq!(decode_chat_v2_body(EXT_KIND_CHAT_LINE, &malformed), None, "{malformed:?}");
        }
    }

    /// Past the cut-over a line is its v2 frame alone, under the line's own
    /// id, so its delivery is settled by the one frame that carries it, and a
    /// revision under an id of its own. Both carry the display flag.
    #[test]
    fn a_line_is_one_frame_under_its_own_id_past_the_cut_over() {
        let alice = SigningKey::generate(&mut OsRng);
        let alice_pk = alice.verifying_key().to_bytes();
        let line_id = new_chat_msg_id(&CHAT_CHANNEL, &alice_pk, CHAT_TS);
        let line = outgoing_chat_line(&alice, &CHAT_CHANNEL, &line_id, CHAT_TS, "hi", None).unwrap();
        assert_eq!(line.v2.frame_id, line_id);
        let ext = decode_channel_ext_frame(&line.v2.plain(&alice_pk), &CHAT_CHANNEL, &line_id, CHAT_TS)
            .expect("signed under the line's id");
        assert!(ext.displayable());
        assert_eq!(decode_chat_v2_body(ext.kind, &ext.body).unwrap().line_id, line_id);

        let mut frame_ids = HashSet::new();
        for _ in 0..8 {
            let edit = outgoing_chat_edit(&alice, &CHAT_CHANNEL, &line_id, CHAT_TS, CHAT_TS + 9, "ho", None).unwrap();
            assert_ne!(edit.v2.frame_id, line_id, "a revision has no id of its own to share");
            assert!(frame_ids.insert(edit.v2.frame_id), "a fresh id every time");
            assert_ne!(edit.v2.flags & EXT_FLAG_DISPLAY, 0);
            assert_eq!(edit.v2.signed_at, CHAT_TS + 9, "a revision's time is its envelope's");
        }
    }

    /// A build that knows only chat line 15 no longer sees lines from 1.8.0,
    /// and is told so: 1.7.2 to 1.7.4 prove the frame and count it as a line
    /// needing a newer Ember, and builds before them drop it.
    #[test]
    fn a_reader_that_knows_only_the_legacy_line_is_told_it_needs_a_newer_ember() {
        let alice = SigningKey::generate(&mut OsRng);
        let alice_pk = alice.verifying_key().to_bytes();
        let line_id = new_chat_msg_id(&CHAT_CHANNEL, &alice_pk, CHAT_TS);
        let line = outgoing_chat_line(&alice, &CHAT_CHANNEL, &line_id, CHAT_TS, "hello", None).unwrap();
        let v2_plain = line.v2.plain(&alice_pk);
        assert_eq!(v1_6_7_branch(&v2_plain), V167Branch::DroppedWithDebugLog);
        let ext = decode_channel_ext_frame(&v2_plain, &CHAT_CHANNEL, &line_id, CHAT_TS).unwrap();
        assert!(ext.displayable());
        assert!(decode_channel_chat_plain(&v2_plain, &CHAT_CHANNEL, &line_id, CHAT_TS).is_none());
    }

    #[test]
    fn every_field_of_a_v2_frame_is_under_its_authors_signature() {
        let alice = SigningKey::generate(&mut OsRng);
        let alice_pk = alice.verifying_key().to_bytes();
        let line_id = new_chat_msg_id(&CHAT_CHANNEL, &alice_pk, CHAT_TS);
        for chat in [
            outgoing_chat_line(&alice, &CHAT_CHANNEL, &line_id, CHAT_TS, "hi", Some(&V2_PARENT)).unwrap(),
            outgoing_chat_edit(&alice, &CHAT_CHANNEL, &line_id, CHAT_TS, CHAT_TS + 5, "ho", Some(&V2_PARENT)).unwrap(),
        ] {
            let frame = chat.v2.plain(&alice_pk);
            let (id, at) = (chat.v2.frame_id, chat.v2.signed_at);
            assert!(decode_channel_ext_frame(&frame, &CHAT_CHANNEL, &id, at).is_some());
            // Kind, flags, sender, signature, and each byte of the body: line
            // id, text, reply parent and original time alike.
            for at_byte in 0..frame.len() {
                let mut bent = frame.clone();
                bent[at_byte] ^= if at_byte == 0 { 0x01 } else { 0x80 };
                assert!(
                    decode_channel_ext_frame(&bent, &CHAT_CHANNEL, &id, at).is_none(),
                    "byte {at_byte} is covered"
                );
            }
            // An unknown field added later breaks it too.
            let mut extended = frame.clone();
            extended.extend_from_slice(&[9, 0, 0]);
            assert!(decode_channel_ext_frame(&extended, &CHAT_CHANNEL, &id, at).is_none());
            assert!(decode_channel_ext_frame(&frame, &CHAT_CHANNEL, &[0x77; 16], at).is_none());
            assert!(decode_channel_ext_frame(&frame, &CHAT_CHANNEL, &id, at + 1).is_none());
            assert!(decode_channel_ext_frame(&frame, &[0x77; 16], &id, at).is_none());
        }
    }

    #[test]
    fn emoji_joiners_ride_the_v2_frame_and_the_two_texts_pair() {
        let typed = "\u{2764}\u{FE0F} hi \u{1F468}\u{200D}\u{1F469}";
        let legacy_body = crate::security::sanitize_outgoing_message_text(typed).unwrap();
        assert_eq!(legacy_body, "\u{2764} hi \u{1F468}\u{1F469}");
        for parent in [None, Some(V2_PARENT)] {
            let v2 = chat_v2_outgoing_text(typed, &legacy_body, parent.as_ref());
            assert_eq!(v2, typed, "the joiners are kept");
            let stored = with_reply_trailer(&v2, parent.as_ref());
            assert_eq!(chat_legacy_text(&stored), with_reply_trailer(&legacy_body, parent.as_ref()));
            assert_eq!(split_reply_trailer(&stored).1, parent);
        }
        // Text the legacy body cannot be paired with goes out as the legacy body.
        let pasted = format!("x{}\u{200D}", with_reply_trailer("", Some(&V2_PARENT)));
        let legacy_body = strip_reply_trailers(&crate::security::sanitize_outgoing_message_text(&pasted).unwrap())
            .to_string();
        assert_eq!(chat_v2_outgoing_text(&pasted, &legacy_body, None), legacy_body);
        let long = "\u{2764}\u{FE0F}".repeat(700);
        let legacy_long = crate::security::sanitize_outgoing_message_text(&long).unwrap();
        assert_eq!(
            chat_v2_outgoing_text(&long, &legacy_long, None),
            legacy_long,
            "over the byte cap with its joiners, it goes without them"
        );
    }

    /// Lines `author` sent at `sent`, under ids bound to them as 1.7.5 mints.
    fn bound_lines(author: &[u8; 32], sent: i64, count: usize) -> Vec<[u8; 16]> {
        (0..count).map(|_| new_chat_msg_id(&CHAT_CHANNEL, author, sent)).collect()
    }

    #[test]
    fn the_two_forms_of_a_line_count_once_against_its_author() {
        let mut seen = HashMap::new();
        let mut credits = ChatTwinCredits::default();
        let author = [0xA1u8; 32];
        let now = Instant::now();
        let lines = bound_lines(&author, CHAT_TS, CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC);
        let mut allow = |line: &[u8; 16], revision: i64, form: ChatForm| {
            let signed_at = if revision == 0 { CHAT_TS } else { revision };
            chat_author_allow(&mut seen, &mut credits, CHAT_CHANNEL, &author, line, revision, signed_at, form, now)
        };
        // Either order, every line twice, inside the one second.
        for (n, line) in lines.iter().enumerate() {
            let (first, second) = if n % 2 == 0 {
                (ChatForm::Legacy, ChatForm::V2)
            } else {
                (ChatForm::V2, ChatForm::Legacy)
            };
            assert!(allow(line, 0, first), "line {n}");
            assert!(allow(line, 0, second), "line {n}'s twin rides free");
        }
        let next = bound_lines(&author, CHAT_TS, 1)[0];
        assert!(!allow(&next, 0, ChatForm::Legacy), "the next line is over the rate");
        assert!(!allow(&lines[0], 0, ChatForm::V2), "a third frame for a line is charged");
    }

    /// With budget left and the line's own credit banked, a revision's form
    /// is still charged, and leaves the line's credit where it was.
    #[test]
    fn a_revision_does_not_spend_the_credit_of_the_line_it_revises() {
        let mut seen = HashMap::new();
        let mut credits = ChatTwinCredits::default();
        let author = [0xA2u8; 32];
        let now = Instant::now();
        let line = bound_lines(&author, CHAT_TS, 1)[0];
        let mut allow = |line: &[u8; 16], revision: i64, form: ChatForm| {
            let signed_at = if revision == 0 { CHAT_TS } else { revision };
            chat_author_allow(&mut seen, &mut credits, CHAT_CHANNEL, &author, line, revision, signed_at, form, now)
        };
        assert!(allow(&line, 0, ChatForm::Legacy), "the line pays, and banks its twin's credit");
        let edited_at = CHAT_TS + 7;
        assert!(allow(&line, edited_at, ChatForm::V2), "budget is left, so the revision passes");
        // It was charged: what is left of the second takes only this many more.
        for n in 2..CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC {
            assert!(allow(&bound_lines(&author, CHAT_TS, 1)[0], 0, ChatForm::Legacy), "line {n}");
        }
        assert!(
            !allow(&bound_lines(&author, CHAT_TS, 1)[0], 0, ChatForm::Legacy),
            "the revision took a slot"
        );
        assert!(allow(&line, 0, ChatForm::V2), "and the line's own twin still rides free");
        assert!(allow(&line, edited_at, ChatForm::Legacy), "as does the revision's");
    }

    /// A credit is only for the other form of the same line at the same
    /// signed time, under an id bound to it, and only for a few seconds: one
    /// form sent alone cannot bank a free frame for later, or for another
    /// time under its id.
    #[test]
    fn a_twin_credit_is_bound_to_its_lines_time_and_expires() {
        let author = [0xA3u8; 32];
        let start = Instant::now();
        let budget = CHANNEL_GOSSIP_PER_AUTHOR_PER_SEC;
        let mut seen = HashMap::new();
        let mut credits = ChatTwinCredits::default();
        let mut allow = |line: &[u8; 16], signed_at: i64, form: ChatForm, now: Instant| {
            chat_author_allow(&mut seen, &mut credits, CHAT_CHANNEL, &author, line, 0, signed_at, form, now)
        };

        // Banking: v2 lines alone, for a whole second's budget.
        let banked = bound_lines(&author, CHAT_TS, budget);
        for line in &banked {
            assert!(allow(line, CHAT_TS, ChatForm::V2, start));
        }
        // Legacy lines under those ids at another time, a second on and
        // inside the credits' life: charged, not free, so they fill the new
        // second's budget themselves.
        let later = start + Duration::from_millis(1100);
        for (n, line) in banked.iter().enumerate() {
            assert!(allow(line, CHAT_TS + 30, ChatForm::Legacy, later), "redated line {n} is charged");
        }
        assert!(
            !allow(&bound_lines(&author, CHAT_TS, 1)[0], CHAT_TS, ChatForm::Legacy, later),
            "the redated lines spent the budget"
        );
        assert!(
            allow(&banked[0], CHAT_TS, ChatForm::Legacy, later),
            "the true twin, at the line's own time, still rides free"
        );

        // Past the credit's life the twin is charged like any line.
        let stale = start + CHAT_TWIN_CREDIT_TTL + Duration::from_secs(2);
        for n in 0..budget {
            assert!(allow(&bound_lines(&author, CHAT_TS, 1)[0], CHAT_TS, ChatForm::Legacy, stale), "line {n}");
        }
        assert!(
            !allow(&banked[1], CHAT_TS, ChatForm::Legacy, stale),
            "a credit left past its life is gone"
        );

        // A legacy line under an id not bound to its author and time leaves
        // no credit, so a v2 frame naming that id is charged.
        let fresh = stale + Duration::from_secs(2);
        let unbound = [0x77u8; 16];
        assert!(!chat_msg_id_binds(&CHAT_CHANNEL, &unbound, &author, CHAT_TS));
        for n in 1..budget {
            assert!(allow(&bound_lines(&author, CHAT_TS, 1)[0], CHAT_TS, ChatForm::Legacy, fresh), "line {n}");
        }
        assert!(allow(&unbound, CHAT_TS, ChatForm::Legacy, fresh), "the last slot");
        assert!(!allow(&unbound, CHAT_TS, ChatForm::V2, fresh), "no credit was left under it");
    }

    /// The two forms of a line must agree about being a reply: a trailer
    /// hidden behind a joiner, or a body of joiners alone, would read one way
    /// in the v2 form and another in the legacy text. Tag characters as such
    /// are fine.
    #[test]
    fn a_v2_body_is_refused_unless_both_forms_read_the_same_reply() {
        const SCOTLAND: &str = "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}";
        let hidden = format!("x{}\u{200D}", with_reply_trailer("", Some(&[0x51; 16])));
        let line = |text: &str, parent: Option<&[u8; 16]>| {
            let mut fields: Vec<(u8, &[u8])> = vec![(1, &CHAT_MSG_ID), (2, text.as_bytes())];
            if let Some(parent) = parent {
                fields.push((3, parent));
            }
            decode_chat_v2_body(EXT_KIND_CHAT_LINE, &tagged(1, &fields))
        };
        for (text, parent) in [
            (hidden.as_str(), None),
            ("\u{200D}", Some(&V2_PARENT)),
            ("\u{200D}", None),
            ("\u{FE0F}\u{200C}", None),
        ] {
            assert_eq!(line(text, parent), None, "{text:?} with {parent:?}");
            assert!(!chat_v2_text_reads_alike(text, parent));
        }
        for parent in [None, Some(&V2_PARENT)] {
            for text in [SCOTLAND, "\u{1F468}\u{200D}\u{1F469}", "hi"] {
                let body = line(text, parent).unwrap_or_else(|| panic!("{text:?} with {parent:?}"));
                let stored = body.stored_text();
                assert_eq!(split_reply_trailer(&stored).1.as_ref(), parent);
                assert_eq!(split_reply_trailer(&chat_legacy_text(&stored)).1.as_ref(), parent);
            }
        }
        // A trailer behind a joiner, with a parent of its own, still names
        // that parent in both forms.
        assert!(line(&hidden, Some(&V2_PARENT)).is_some());

        // Whatever is typed, the sender's v2 body is one receivers read.
        let alice = SigningKey::generate(&mut OsRng);
        let alice_pk = alice.verifying_key().to_bytes();
        let line_id = new_chat_msg_id(&CHAT_CHANNEL, &alice_pk, CHAT_TS);
        for typed in [hidden.as_str(), "\u{200D}x", "x\u{200D}", SCOTLAND, JOINER_TYPED] {
            let legacy_body =
                strip_reply_trailers(&crate::security::sanitize_outgoing_message_text(typed).unwrap()).to_string();
            for parent in [None, Some(&V2_PARENT)] {
                let v2_text = chat_v2_outgoing_text(typed, &legacy_body, parent);
                let legacy = with_reply_trailer(&legacy_body, parent);
                let chat = outgoing_chat_line(&alice, &CHAT_CHANNEL, &line_id, CHAT_TS, &v2_text, parent).unwrap();
                let body = decode_chat_v2_body(EXT_KIND_CHAT_LINE, &chat.v2.body)
                    .unwrap_or_else(|| panic!("{typed:?} with {parent:?}"));
                assert_eq!(chat_legacy_text(&body.stored_text()), legacy);
            }
        }
    }

    const JOINER_TYPED: &str = "\u{2764}\u{FE0F} hi \u{1F468}\u{200D}\u{1F469}";

    /// None of the decoders the dispatch tries ahead of extension frames may
    /// claim one, or a later kind would be misread as an older one.
    #[test]
    fn no_fixed_layout_decoder_claims_an_extension_frame() {
        let alice = SigningKey::generate(&mut OsRng);
        let frame = ext_frame(&alice, 90, EXT_FLAG_DISPLAY, &[0u8; 300]);
        assert!(xfer_frame_peek(&frame).is_none());
        assert!(decode_channel_presence_beacons(&frame, &CHAT_CHANNEL, 0, CHAT_TS).is_none());
        assert!(
            decode_channel_handoff_offer(&frame, &CHAT_CHANNEL, &alice.verifying_key().to_bytes())
                .is_none()
        );
        assert!(decode_channel_typing(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_room_friend_request(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_channel_handoff_ready(&frame, &CHAT_CHANNEL).is_none());
        assert!(decode_channel_handoff_ready_proven(&frame, &CHAT_CHANNEL).is_none());
        assert!(decode_channel_sync_request(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_channel_mod_action(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        assert!(decode_channel_chat_edit(&frame, &CHAT_CHANNEL).is_none());
        assert!(decode_channel_reactions(&frame, &CHAT_CHANNEL).is_none());
        assert!(decode_channel_chat_plain(&frame, &CHAT_CHANNEL, &CHAT_MSG_ID, CHAT_TS).is_none());
        // And builds before this one route it to their drop-with-a-log branch,
        // which is all they can do with it.
        assert_eq!(v1_6_7_branch(&frame), V167Branch::DroppedWithDebugLog);
    }

    #[test]
    fn a_later_key_envelope_is_stored_but_only_this_version_is_opened() {
        let owner = SigningKey::generate(&mut OsRng);
        let member = SigningKey::generate(&mut OsRng);
        let channel_id = [0x31u8; 16];
        let epoch = 4;
        let wrap = derive_channel_epoch_secret(
            &owner.to_bytes(),
            &member.verifying_key().to_bytes(),
            &channel_id,
            epoch,
        )
        .expect("derives");
        let sealed = seal_channel_key_epoch(&wrap, &channel_id, epoch, &[0x42; 32]);
        assert!(epoch_envelope_store_ok(&sealed));
        assert!(epoch_envelope_version_supported(sealed[0]));

        // A later version is stored at whatever length it needs, short or long,
        // since storers cannot read it and only the members can.
        for len in [2usize, 40, EPOCH_ENVELOPE_LEN, 600] {
            let mut later = vec![0xEEu8; len];
            later[0] = EPOCH_ENVELOPE_VERSION + 1;
            assert!(epoch_envelope_store_ok(&later), "length {len}");
            assert!(open_channel_key_epoch(&wrap, &channel_id, epoch, &later).is_none());
        }
        assert!(!epoch_envelope_version_supported(EPOCH_ENVELOPE_VERSION + 1));

        // Never-written shapes stay refused: nothing, a bare version byte, version 0.
        assert!(!epoch_envelope_store_ok(&[]));
        assert!(!epoch_envelope_store_ok(&[EPOCH_ENVELOPE_VERSION + 1]));
        let mut zero = sealed.clone();
        zero[0] = 0;
        assert!(!epoch_envelope_store_ok(&zero));
        // This version keeps its exact shape.
        let mut padded = sealed.clone();
        padded.push(0);
        assert!(!epoch_envelope_store_ok(&padded));
    }

    #[test]
    fn a_typing_frame_falls_through_the_v1_6_7_dispatch_untouched() {
        let alice = SigningKey::generate(&mut OsRng);
        // The model routes what this build sends the way v1.6.7 did.
        assert_eq!(v1_6_7_branch(&chat_frame(&alice, "hi")), V167Branch::Chat);
        assert_eq!(v1_6_7_branch(&edit_frame(&alice, "hi", CHAT_TS + 1)), V167Branch::Edit);
        assert_eq!(
            v1_6_7_branch(&encode_channel_reactions(&[reaction_entry(
                &alice,
                CHAT_MSG_ID,
                REACTION_UP,
                CHAT_TS
            )])),
            V167Branch::Reactions
        );
        for typing in [true, false] {
            assert_eq!(
                v1_6_7_branch(&typing_frame(&alice, typing)),
                V167Branch::DroppedWithDebugLog
            );
        }
        // The number is not one v1.6.7 ever used or retired, so no old peer
        // reads it as something else.
        const V167_ASSIGNED_OR_RETIRED: [u8; 22] =
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22];
        assert!(!V167_ASSIGNED_OR_RETIRED.contains(&TYPING_PLAIN_VERSION));
        // The transfer's QUIC port frame rides the same fall-through: v1.6.7
        // never learns the port, so it never dials and keeps to the block
        // protocol.
        assert!(!V167_ASSIGNED_OR_RETIRED.contains(&XFER_STREAM_SEALED_VERSION));
        assert!(!V167_ASSIGNED_OR_RETIRED.contains(&XFER_OFFER_SEALED_VERSION));
        assert!(!V167_ASSIGNED_OR_RETIRED.contains(&XFER_SEEN_PLAIN_VERSION));
        // A room friend request too: v1.6.7 neither reads nor relays it.
        assert!(!V167_ASSIGNED_OR_RETIRED.contains(&ROOM_FRIEND_REQUEST_PLAIN_VERSION));
        assert_eq!(
            v1_6_7_branch(&encode_room_friend_request(
                &alice,
                &alice.verifying_key().to_bytes(),
                &[4u8; 16],
                &CHAT_CHANNEL,
                &CHAT_MSG_ID,
                CHAT_TS,
            )),
            V167Branch::DroppedWithDebugLog
        );
        assert_eq!(
            v1_6_7_branch(&encode_xfer_offer_sealed(&[0x5Au8; 32], &sample_offer())),
            V167Branch::DroppedWithDebugLog
        );
        // A room library frame too: addressed, and dropped by v1.6.7 unread.
        assert!(!V167_ASSIGNED_OR_RETIRED.contains(&LIBRARY_REQUEST_PLAIN_VERSION));
        assert!(!V167_ASSIGNED_OR_RETIRED.contains(&LIBRARY_ANSWER_PLAIN_VERSION));
        let bob = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        let library_key =
            super::super::room_library::LibraryKey::derive(&alice.to_bytes(), &bob, &CHAT_CHANNEL).unwrap();
        let library_frame = super::super::room_library::seal_request(
            &library_key,
            &CHAT_CHANNEL,
            &alice.verifying_key().to_bytes(),
            &bob,
            &[1u8; 16],
            &super::super::room_library::LibraryRequest::Fetch { file: [2u8; 8], size: 3 },
        )
        .unwrap();
        assert_eq!(v1_6_7_branch(&library_frame), V167Branch::DroppedWithDebugLog);
        let stream = encode_xfer_stream(
            &[0x5Au8; 32],
            &[1u8; 32],
            &[2u8; 32],
            &[3u8; 16],
            XferStreamRole::Serve,
            XferStreamPorts { quic: 4662, tcp: Some(4661), public_ip: None },
        );
        assert_eq!(v1_6_7_branch(&stream), V167Branch::DroppedWithDebugLog);
        // It reaches that dispatch at all only through the envelope v1.6.7 also
        // speaks: outer version 1, the same header, and a hop budget it would
        // not forward on even if it knew the frame.
        let wire = ChannelGossip::sealed(
            CHAT_CHANNEL,
            CHAT_MSG_ID,
            &[5u8; 32],
            1,
            &typing_frame(&alice, true),
            CHANNEL_TYPING_TTL,
            CHAT_TS,
        )
        .encode();
        assert_eq!(wire[0], 1);
        assert_eq!(wire[33], CHANNEL_TYPING_TTL);
    }

    fn directed_reach(neighbors: &[Vec<usize>], origin: usize, ttl: u8) -> HashSet<usize> {
        let mut reach = HashSet::from([origin]);
        let mut q = VecDeque::from([(origin, 0u8)]);
        while let Some((node, depth)) = q.pop_front() {
            if depth >= ttl {
                continue;
            }
            for &nbr in &neighbors[node] {
                if reach.insert(nbr) {
                    q.push_back((nbr, depth + 1));
                }
            }
        }
        reach
    }
}
