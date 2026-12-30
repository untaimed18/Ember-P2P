//! Ember DHT record publishing: batch queueing, pacing and ack accounting.
//!
//! What belongs here: the types describing *what* is being published (record
//! references, publish kinds, per-file backoff), the destination-grouped
//! `EmberBatchPublisher` and its bookkeeping, and the tuning constants that
//! pace it against what a storer will accept. All of it is self-contained —
//! it never touches `NetworkState`, so it can be reasoned about and unit
//! tested on its own.
//!
//! What does not belong here: anything that reads or advances the publish
//! *schedule* on `NetworkState` (`EmberPublishSchedule`,
//! `fail_ember_record_pending`, `confirm_ember_record_placed`), and the
//! socket-facing passes (`flush_ember_batch_publish`,
//! `maybe_publish_ember_sources`). Those need the live state and stay in the
//! parent module.

use std::collections::{HashMap, HashSet, VecDeque};

use super::ember;
use super::EMBER_SEARCH_QUEUED_QUERY_TIMEOUT;

/// Which per-file republish schedule a queued record belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum EmberPublishKind {
    Keyword,
    Source,
    /// Storer-side replication of a record someone else published. There is
    /// no local schedule to advance, so a confirmation is bookkeeping only.
    Replication,
}

/// Identifies one published record: which file and schedule it belongs to,
/// and the DHT key it lives under.
///
/// A file contributes one record per keyword, each to a different key and so
/// a different set of storers. The key is carried because a file counts as
/// published only once *every* one of its records has landed somewhere —
/// retiring it when the first one lands would leave its other keywords
/// unsearchable for a full republish interval.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) struct EmberRecordRef {
    pub(crate) file_hash: [u8; 16],
    pub(crate) kind: EmberPublishKind,
    pub(crate) key: [u8; 16],
}

/// Backoff state for one file's records of a given kind.
///
/// `last_charged` exists so that the `K_EMBER_REPLICAS` batches carrying one
/// round all count as the single round they are. See
/// [`super::charge_ember_publish_round`].
pub(crate) struct EmberPublishAttempts {
    pub(crate) rounds_failed: u32,
    pub(crate) last_charged: std::time::Instant,
}

/// A record waiting to be sent to one destination.
pub(crate) struct EmberQueuedRecord {
    pub(crate) reference: EmberRecordRef,
    pub(crate) record: ember::dht::messages::BatchedRecord,
    /// When the record entered the queue. Carry-over keeps it, so this is its
    /// age across every flush that held it over. See [`EMBER_QUEUED_RECORD_TTL`].
    pub(crate) queued_at: std::time::Instant,
}

/// What one publish pass picked up and what its flush achieved.
///
/// Reported by the publish heartbeat so `due` versus `selected` shows whether
/// the budget or the library is the limit, and `flush` shows whether the
/// selected work actually left the host.
#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct EmberPublishPassStats {
    /// Files past their republish interval and not already awaiting placement.
    pub(crate) due: usize,
    /// How many of those the per-tick budget took.
    pub(crate) selected: usize,
    /// Selected files held back for a target lookup; see
    /// `ember_publish_awaits_lookup`.
    pub(crate) awaiting_lookup: usize,
    /// Source records this tick queued, each one record to each replica, so
    /// the keyword pass that follows budgets from what is left.
    pub(crate) source_records: usize,
    /// Due files passed over because the library is larger than the network
    /// keeps and they fall outside the set kept published.
    pub(crate) left_out: usize,
    /// Files, and keywords of files, that every storer had said it has no room
    /// for, so nothing was sent.
    pub(crate) refused_full: usize,
    /// Batches a storer acked or let go unanswered, by what they carried: only
    /// our own records, replicated records sent whole to a storer that does not
    /// answer offers, or replicated records a storer asked for after an offer.
    /// Apart, because replication raising the unanswered share could be any of
    /// the three, and each calls for something different.
    pub(crate) own_batches: EmberAnswerCount,
    pub(crate) replicated_whole: EmberAnswerCount,
    pub(crate) replicated_asked: EmberAnswerCount,
    /// `STORE_OFFER` frames acked or let go unanswered.
    pub(crate) offers: EmberAnswerCount,
    /// Replicated records offered to storers instead of sent, and of those,
    /// the ones a storer asked for.
    pub(crate) offered: usize,
    pub(crate) offer_wanted: usize,
    /// What storers did with each copy they answered for, our own records apart
    /// from the ones we replicate: a refusal of somebody else's stale record
    /// says nothing about how our own publishing goes.
    pub(crate) own_stores: EmberStoreTally,
    pub(crate) replicated_stores: EmberStoreTally,
    /// Room and feed records, sent one to a `STORE_RECORD`. A storer that
    /// refuses one says nothing, so a refusal and a lost frame look alike.
    pub(crate) single_stores: EmberAnswerCount,
    pub(crate) flush: EmberFlushStats,
}

/// Copies of records storers answered for, by what they did with them.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EmberStoreTally {
    pub(crate) placed: usize,
    /// Refused because the storer knows closer nodes, which is a target set
    /// that missed rather than a storer without room.
    pub(crate) not_closest: usize,
    /// Refused for any other reason, or for one the storer did not give.
    pub(crate) refused: usize,
}

impl EmberStoreTally {
    pub(crate) fn note_refusal(&mut self, refusal: Option<ember::dht::messages::StoreRefusal>) {
        if refusal == Some(ember::dht::messages::StoreRefusal::NotResponsible) {
            self.not_closest += 1;
        } else {
            self.refused += 1;
        }
    }

    fn failed(&self) -> usize {
        self.not_closest + self.refused
    }
}

impl std::fmt::Display for EmberStoreTally {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} placed, {} not closest, {} refused", self.placed, self.not_closest, self.refused)
    }
}

impl EmberPublishPassStats {
    /// The tally a copy of a record of `kind` counts in.
    pub(crate) fn stores_of(&mut self, kind: EmberPublishKind) -> &mut EmberStoreTally {
        match kind {
            EmberPublishKind::Keyword | EmberPublishKind::Source => &mut self.own_stores,
            EmberPublishKind::Replication => &mut self.replicated_stores,
        }
    }

    /// Of `failed` copies, those in batches no storer answered: what is left
    /// once the refusals and the single stores are taken out.
    pub(crate) fn lost_in_batches(&self, failed: usize) -> usize {
        failed.saturating_sub(self.own_stores.failed() + self.replicated_stores.failed() + self.single_stores.unanswered)
    }

    /// Count a batch, carrying a record `replicated` for someone else or not,
    /// that a storer which does or does not answer offers acked or let go.
    pub(crate) fn note_batch(&mut self, replicated: bool, takes_offers: bool, answered: bool) {
        match (replicated, takes_offers) {
            (false, _) => self.own_batches.note(answered),
            (true, false) => self.replicated_whole.note(answered),
            (true, true) => self.replicated_asked.note(answered),
        }
    }

    pub(crate) fn batches(&self) -> EmberAnswerCount {
        [self.own_batches, self.replicated_whole, self.replicated_asked]
            .into_iter()
            .fold(EmberAnswerCount::default(), |sum, c| EmberAnswerCount {
                answered: sum.answered + c.answered,
                unanswered: sum.unanswered + c.unanswered,
            })
    }
}

/// Frames a storer answered, and frames whose answer never came.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EmberAnswerCount {
    pub(crate) answered: usize,
    pub(crate) unanswered: usize,
}

impl EmberAnswerCount {
    pub(crate) fn note(&mut self, answered: bool) {
        if answered {
            self.answered += 1;
        } else {
            self.unanswered += 1;
        }
    }
}

impl std::fmt::Display for EmberAnswerCount {
    /// Unanswered of all sent, as the heartbeat reads it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.unanswered, self.answered + self.unanswered)
    }
}

/// The storer's session counters as of the previous store heartbeat, so that
/// line can report what each minute brought beside the session total, as the
/// publish heartbeat does for acks. Refusals are grouped by what they say
/// about the network rather than listed one counter each.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EmberStoreBeat {
    /// Records taken into the store, counted per record as acks are.
    pub(crate) accepted: u64,
    /// `FIND_VALUE` queries answered, and of those, the ones we held records for.
    pub(crate) lookups: u64,
    pub(crate) hits: u64,
    pub(crate) republished: u64,
    /// Refused because closer nodes to the key are known.
    pub(crate) refused_not_closest: u64,
    /// Refused because the key, or the whole store, was full.
    pub(crate) refused_full: u64,
    /// Refused by a per-publisher or per-address share.
    pub(crate) refused_share: u64,
    /// Refused because we hold a newer copy from the same publisher, which is
    /// a storer that missed a republish replicating what it has.
    pub(crate) refused_older: u64,
    /// Refused as unparseable, badly signed, out of date, or naming an
    /// address that is not the sender's.
    pub(crate) refused_invalid: u64,
}

impl EmberStoreBeat {
    pub(crate) fn delta(self, since: EmberStoreBeat) -> EmberStoreBeat {
        EmberStoreBeat {
            accepted: self.accepted.saturating_sub(since.accepted),
            lookups: self.lookups.saturating_sub(since.lookups),
            hits: self.hits.saturating_sub(since.hits),
            republished: self.republished.saturating_sub(since.republished),
            refused_not_closest: self.refused_not_closest.saturating_sub(since.refused_not_closest),
            refused_full: self.refused_full.saturating_sub(since.refused_full),
            refused_share: self.refused_share.saturating_sub(since.refused_share),
            refused_older: self.refused_older.saturating_sub(since.refused_older),
            refused_invalid: self.refused_invalid.saturating_sub(since.refused_invalid),
        }
    }

    pub(crate) fn refused(self) -> u64 {
        self.refused_not_closest
            .saturating_add(self.refused_full)
            .saturating_add(self.refused_share)
            .saturating_add(self.refused_older)
            .saturating_add(self.refused_invalid)
    }
}

/// What one `flush_ember_batch_publish` pass actually managed to do.
///
/// Reported by the publish heartbeat: without it there is no way to tell a
/// tick that delivered everything from one that dropped most of it, and the
/// terminal's only publish lines come from KAD.
#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct EmberFlushStats {
    pub(crate) frames_sent: usize,
    pub(crate) records_sent: usize,
    /// Frames handed to the transport while a Noise handshake was still in
    /// progress. They are committed and will go out when it completes, but no
    /// bytes have left yet, so they are counted apart from `frames_sent`
    /// rather than folded in — otherwise a heartbeat reporting `sent=0` while
    /// a dozen batches sit in `in_flight` looks like an accounting error.
    pub(crate) frames_behind_handshake: usize,
    pub(crate) records_behind_handshake: usize,
    pub(crate) records_carried: usize,
    pub(crate) records_dropped: usize,
    /// Replication records the flush could not carry and put back on the
    /// republish schedule. Counted apart from `records_dropped` so that number
    /// stays what it says it is: work thrown away.
    pub(crate) records_rearmed: usize,
}

/// One `STORE_BATCH` awaiting its ack, in the order its records were packed
/// so the ack bitmap lines up.
pub(crate) struct EmberBatchInFlight {
    pub(crate) node_id: ember::dht::EmberNodeId,
    /// When it was sent, if no ack means the storer never read it. `None` for a
    /// storer that had not stated its budget: it may have read the batch and
    /// dropped it for being over.
    pub(crate) silence_from: Option<std::time::Instant>,
    pub(crate) records: Vec<EmberRecordRef>,
    pub(crate) deadline: std::time::Instant,
    /// Positions in `records` whose copy went stale after it was sent, as a
    /// bitmap like the ack's. Their ack or expiry settles nothing: the round
    /// they belonged to is gone, and a new round for the same file shares their
    /// reference. Kept in place rather than removed so the positions still line
    /// up with the ack bitmap.
    pub(crate) voided: u64,
}

impl EmberBatchInFlight {
    pub(crate) fn carries_replication(&self) -> bool {
        self.records.iter().any(|r| r.kind == EmberPublishKind::Replication)
    }

    fn live_records(&self) -> impl Iterator<Item = (usize, EmberRecordRef)> + '_ {
        self.records
            .iter()
            .copied()
            .enumerate()
            .filter(|(i, _)| self.voided & (1u64 << i) == 0)
    }
}

/// Groups a publish tick's records by destination so each peer receives one
/// datagram instead of one per record.
///
/// Publishing a large library record-by-record puts the frame count in
/// proportion to (records x replicas), which both saturates the uplink and
/// trips the receiver's per-peer STORE rate limit — so a big library could
/// never finish a republish cycle inside the record TTL. Grouping by
/// destination puts the frame count in proportion to peers instead.
#[derive(Default)]
pub(crate) struct EmberBatchPublisher {
    pub(crate) queued:
        HashMap<ember::dht::EmberNodeId, (ember::dht::EmberContact, Vec<EmberQueuedRecord>)>,
    /// Running total across `queued`. A tick enqueues one entry per
    /// (record x replica) — thousands for a large library — so the cap check
    /// cannot afford to re-sum every destination on each call.
    pub(crate) queued_count: usize,
    pub(crate) in_flight: HashMap<u32, EmberBatchInFlight>,
    /// Records sent to each peer recently, so the flush can run often without
    /// exceeding what a storer will accept. See
    /// [`EMBER_STORE_RECORDS_PER_PEER_PER_MIN`] and [`SentWindow`].
    pub(crate) sent_window: HashMap<ember::dht::EmberNodeId, SentWindow>,
    /// The part of `sent_window` that carried other publishers' records we
    /// fanned out as their buddy. See [`EMBER_FORWARDED_RECORDS_PER_PEER_PER_MIN`].
    pub(crate) forwarded_window: HashMap<ember::dht::EmberNodeId, SentWindow>,
    /// Peers with a batch [`Self::expire`] gave up on since
    /// [`Self::take_unanswered_peers`] last emptied it.
    pub(crate) unanswered_peers: HashSet<ember::dht::EmberNodeId>,
    /// Nodes that have stopped answering, as the batches we sent them and the
    /// routing table's evictions tell it. See [`Self::gone_since`].
    pub(crate) gone: HashMap<ember::dht::EmberNodeId, EmberGonePeer>,
    /// Unix second any node was last heard from. Silence says something about
    /// one node only while others are not silent too: a connection of our own
    /// that dropped for two rounds had every storer we had sent to taken for
    /// gone, and their target sets let go.
    pub(crate) last_heard: Option<i64>,
}

/// What is known against a node that may have left.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EmberGonePeer {
    /// Sweeps in a row in which a batch to it had gone unanswered.
    misses: u8,
    /// Unix seconds: it has not answered anything of ours sent since.
    since: i64,
}

/// Sweeps in a row that must find a batch unanswered before its node is taken
/// to have left. One is as often a lost frame as a lost node: about one batch
/// in twenty goes unanswered on an overlay where nobody is leaving.
const EMBER_GONE_AFTER_MISSES: u8 = 2;

/// Sender-side mirror of the storer's rate window.
///
/// This has to use the same model as the receiver or the pacing is fiction.
/// The storer's [`crate::network::kad`]-style gate
/// (`ember::dht::protection::WindowCounter`) keeps the previous half-window's
/// count and weights it by how far into the current half we are, enforcing the
/// limit over a *trailing* span. This used to be a single counter reset
/// wholesale at 60 s — a fixed window anchored on the first send of each
/// minute — so the two only agreed when our minute happened to hold one burst.
/// A queue that filled unevenly reached our reset believing the whole budget
/// was free while the storer still carried most of the preceding half and
/// admitted a fraction of it.
///
/// That mattered more than a normal overshoot because the storer's gate is
/// all-or-nothing per frame and refuses *before* `handle_message`, so no
/// `STORE_BATCH_ACK` is built: a single refusal silently discards up to
/// `MAX_STORE_BATCH_RECORDS` records, they age out of `in_flight` as a failed
/// round, and after `EMBER_PUBLISH_MAX_ATTEMPTS` their files wait out a whole
/// republish interval. Sources kept flowing so files stayed downloadable by
/// hash, while their keyword records lapsed and they left DHT search.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SentWindow {
    /// Charged in the current half-window.
    count: u32,
    /// Charged in the half-window before it.
    previous: u32,
    /// Start of the current half-window.
    start: std::time::Instant,
}

/// Span the per-peer record budget is measured over.
const SENT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

impl SentWindow {
    fn new(now: std::time::Instant) -> Self {
        Self {
            count: 0,
            previous: 0,
            start: now,
        }
    }

    /// Roll the buckets forward. One half-window elapsed ages `count` into
    /// `previous`; a full window of silence starts clean.
    fn age(&mut self, now: std::time::Instant) {
        let half = SENT_WINDOW / 2;
        let since = now.saturating_duration_since(self.start);
        if since < half {
            return;
        }
        if since < SENT_WINDOW {
            self.previous = self.count;
            self.count = 0;
            self.start += half;
        } else {
            self.previous = 0;
            self.count = 0;
            self.start = now;
        }
    }

    /// Weighted charge against the trailing window, matching the storer.
    fn effective(&self, now: std::time::Instant) -> f64 {
        let half = SENT_WINDOW / 2;
        let elapsed = now.saturating_duration_since(self.start).min(half);
        let carry = 1.0 - (elapsed.as_secs_f64() / half.as_secs_f64().max(f64::EPSILON));
        self.count as f64 + self.previous as f64 * carry
    }

    fn started_at(&self) -> std::time::Instant {
        self.start
    }
}

/// How one storer's `STORE_BATCH_ACK` resolved the records it was sent.
#[derive(Default)]
pub(crate) struct EmberBatchAckOutcome {
    /// Records this storer took. One acceptance anywhere places the record.
    pub(crate) placed: Vec<EmberRecordRef>,
    /// Records this storer turned away — full, too distant, over a cap. Another
    /// replica may still take them, so this is a failed *attempt*, not a lost
    /// record; it is charged the same way an unanswered batch is.
    pub(crate) refused: Vec<EmberRecordRef>,
    /// Why, position for position with `refused`, when the storer said.
    pub(crate) refusals: Vec<Option<ember::dht::messages::StoreRefusal>>,
}

/// Records the queue may hold before it starts refusing work, so a tick that
/// cannot flush (transport down) cannot grow without bound.
pub(crate) const EMBER_BATCH_QUEUE_MAX: usize = 8192;

/// Consecutive publish rounds a file may leave unconfirmed before it is made
/// to wait out a full republish interval.
///
/// Selection is staleness-ranked and a never-confirmed file sits at maximum
/// staleness forever, so a file that no peer will store — rejected on
/// proximity, or over a storer's capacity — would be re-picked at the top of
/// the ranking on every tick. Once enough such files exist to fill the
/// per-tick budget, nothing else in the library is ever published again.
pub(crate) const EMBER_PUBLISH_MAX_ATTEMPTS: u32 = 3;

/// `STORE_BATCH` frames we will send one peer in a single flush.
///
/// A receiver drops everything past `MAX_MSGS_PER_WINDOW` frames per second,
/// so a burst larger than that is simply thrown away — and discarded frames
/// are never acked, so the files they carried are republished from scratch on
/// the next tick, forever. This sits well under that allowance to leave room
/// for the searches, pings and gossip that share it. Whatever does not fit is
/// held over by [`super::flush_ember_batch_publish`] for the next flush.
///
/// The case that makes this matter is a *small* table: `find_closest` returns
/// every peer it knows for every key, so each destination's queue holds the
/// entire tick's output rather than a twentieth of it.
pub(crate) const EMBER_MAX_BATCH_FRAMES_PER_PEER: usize = 12;

/// Records we will send one peer per minute.
///
/// The binding limit is the *receiver's*, not ours:
/// [`scale::NetworkScale::max_stores_per_minute`] charges a storer's budget per
/// record and refuses the rest, and a refused record is never acked, so
/// overshooting means republishing it forever. A storer with a healthy table
/// enforces the strictest tier and we cannot see which tier a given peer is in,
/// so pace to that rather than to the more generous bootstrap figure.
///
/// Deliberately *below* that strictest tier (120) rather than equal to it. Even
/// with [`SentWindow`] mirroring the storer's model, the two windows are
/// anchored at different instants — ours on our first send to that peer, theirs
/// on their first receipt from us — so their weighted view of a given burst can
/// exceed ours by part of a half-window. Pacing to the exact figure left no
/// margin for that, and being over by one record costs a whole frame: the
/// storer's gate is per-frame and refuses without acking, so up to
/// `MAX_STORE_BATCH_RECORDS` records are discarded silently. The headroom is
/// cheap — it only slows a peer already at 96 records a minute.
pub(crate) const EMBER_STORE_RECORDS_PER_PEER_PER_MIN: u32 = 96;

/// Most records we send one peer a minute, whatever budget it advertises:
/// four-fifths of the loosest tier any build enforces, so a peer claiming more
/// than it could mean buys nothing past what an honest one gets.
pub(crate) const EMBER_STORE_RECORDS_PER_PEER_PER_MIN_MAX: u32 = 240;

/// The STORE budget a node holding `verified` contacts advertises: that of the
/// tier it would be in with a third more, and never the bootstrap tier's.
///
/// Ahead of the tier it enforces, because a budget that tightens under a
/// publisher is the one case advertising cannot see coming. The publisher is
/// pacing to the looser figure, the storer has taken most of that minute's
/// worth, and the frames past the tighter figure are refused without an ack —
/// the simulation in `ember_sim` lost most of a flush per storer to it. A tier
/// only tightens as the table grows, so advertising the next one early means
/// publishers have slowed before it is enforced. The bootstrap tier is left
/// a node within minutes of joining, so it is never advertised at all.
///
/// Never more than the gate enforces: the advertised tier is computed from at
/// least as many contacts, and tiers only tighten as contacts grow.
pub(crate) fn ember_advertised_store_budget(verified: usize) -> Option<u16> {
    use ember::dht::scale::NetworkScale;
    let ahead = NetworkScale::from_contacts(verified.saturating_add(verified / 3));
    u16::try_from(ahead.max(NetworkScale::Small).max_stores_per_minute()).ok()
}

/// Records a minute to send a peer that advertised `budget`.
///
/// Four-fifths of it, the same margin [`EMBER_STORE_RECORDS_PER_PEER_PER_MIN`]
/// keeps under the strictest tier and for the same reason: our window and the
/// storer's are anchored at different instants. A peer that advertises nothing
/// — a build predating the field, or one we stopped believing after a batch
/// went unanswered — is paced as though it enforced the strictest tier.
pub(crate) fn ember_store_pace(budget: Option<u16>) -> u32 {
    match budget {
        Some(budget) => (u32::from(budget) * 4 / 5).clamp(1, EMBER_STORE_RECORDS_PER_PEER_PER_MIN_MAX),
        None => EMBER_STORE_RECORDS_PER_PEER_PER_MIN,
    }
}

/// Of [`EMBER_STORE_RECORDS_PER_PEER_PER_MIN`], how many a minute one storer
/// may be sent of records we fan out for the publishers we are buddy to.
///
/// The storer charges every record we send to the one budget it keeps for us,
/// whoever signed it, so forwards still count in the shared window. What this
/// bounds is how much of that budget strangers can take: a source key is the
/// hash of a file hash a publisher picks freely, so forwards can be aimed at
/// whichever storer it likes, and without a share of their own they could use
/// up our allowance there and leave our own records refused.
pub(crate) const EMBER_FORWARDED_RECORDS_PER_PEER_PER_MIN: u32 = EMBER_STORE_RECORDS_PER_PEER_PER_MIN / 4;

/// How often the queued records are drained.
///
/// Publishing used to flush only on the 60-second publish tick, so whatever a
/// destination's frame budget could not carry waited a whole minute even on an
/// idle link — and before carry-over existed it was simply discarded. Draining
/// on a short cadence clears a backlog in minutes instead of tens of minutes,
/// while [`EMBER_STORE_RECORDS_PER_PEER_PER_MIN`] still holds the average to
/// what a storer will accept and [`EMBER_MAX_BATCH_FRAMES_PER_PEER`] keeps any
/// single flush well under the receiver's per-second frame limit.
pub(crate) const EMBER_FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(6);

/// Records one destination may hold over to later flushes.
///
/// Carry-over exists so that work already selected is not silently lost, not
/// as an unbounded spool. Without a per-peer bound, one peer that never drains
/// would fill [`EMBER_BATCH_QUEUE_MAX`] on its own and `enqueue` would then
/// refuse work for every other destination too. Past this the excess is
/// dropped and its files are returned to the due pool, which is the honest
/// outcome: it is the selection budget that should come down, and
/// [`super::ember_keyword_files_per_tick`] and
/// [`super::ember_source_files_per_tick`] size themselves so this is not
/// reached in the steady state.
pub(crate) const EMBER_MAX_CARRY_OVER_PER_PEER: usize = 256;

/// How long a record may wait in the queue before it is given up on.
///
/// A destination whose sends keep failing holds its records over on every
/// flush, and while any copy of a record is still queued, the other replicas'
/// refusals and timeouts cannot settle its file — so without an age limit one
/// such destination would keep files marked pending, and out of selection, for
/// the rest of the session. A destination that is merely busy drains
/// [`EMBER_MAX_CARRY_OVER_PER_PEER`] records at
/// [`EMBER_STORE_RECORDS_PER_PEER_PER_MIN`] in under three minutes, well inside
/// this.
pub(crate) const EMBER_QUEUED_RECORD_TTL: std::time::Duration =
    std::time::Duration::from_secs(10 * 60);
/// How many nodes each record is replicated to. Kademlia's k, and the same
/// value `PublishManager` uses for the single-record path.
pub(crate) const K_EMBER_REPLICAS: usize = ember::dht::K_BUCKET_SIZE;
/// How long to wait for a `STORE_BATCH_ACK` before giving up on it. The file
/// simply stays due, so the next tick retries it.
pub(crate) const EMBER_BATCH_ACK_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(30);

/// When a batch is queued behind Noise, wait out the handshake budget on top
/// of the ordinary ack window. Single-record publish already does this
/// (`EMBER_SEARCH_QUEUED_QUERY_TIMEOUT` instead of 5s); batches used a flat
/// 30s from stamp time, so a handshake that had not flushed still occupied
/// `in_flight` and an ACK after the session completed could miss the entry.
pub(crate) fn ember_batch_ack_deadline(
    now: std::time::Instant,
    behind_handshake: bool,
) -> std::time::Instant {
    let budget = if behind_handshake {
        EMBER_BATCH_ACK_TIMEOUT + EMBER_SEARCH_QUEUED_QUERY_TIMEOUT
    } else {
        EMBER_BATCH_ACK_TIMEOUT
    };
    now + budget
}

impl EmberBatchPublisher {
    /// Queue `record` for every target. Returns whether it was accepted (the
    /// cap can refuse it), so the caller knows whether to expect an ack.
    pub(crate) fn enqueue(
        &mut self,
        targets: &[ember::dht::EmberContact],
        reference: EmberRecordRef,
        record: ember::dht::messages::BatchedRecord,
    ) -> bool {
        // Counted against the whole fan-out, not just the first replica: the
        // check used to run once and the loop then added one entry per target,
        // so the documented ceiling could be overshot by `K_EMBER_REPLICAS - 1`.
        if targets.is_empty()
            || self.queued_count.saturating_add(targets.len()) > EMBER_BATCH_QUEUE_MAX
        {
            return false;
        }
        let queued_at = std::time::Instant::now();
        for contact in targets {
            let entry = self
                .queued
                .entry(contact.node_id)
                .or_insert_with(|| (contact.clone(), Vec::new()));
            entry.1.push(EmberQueuedRecord {
                reference,
                record: record.clone(),
                queued_at,
            });
            self.queued_count += 1;
        }
        true
    }

    /// Apply a `STORE_BATCH_ACK`, splitting the batch into what the storer took
    /// and what it turned away.
    ///
    /// `accepted` is a bitmap over the batch's record positions. Acceptance is
    /// decided per record by the storer, so treating a partial batch as wholly
    /// successful would retire files that were never stored anywhere — and
    /// discarding the rejected half was just as wrong in the other direction:
    /// those records stayed marked as awaiting placement with nothing left to
    /// resolve them, because only an ack *timeout* charged a failed round. An
    /// ack that accepted nothing took neither path, and the file was locked out
    /// of selection for the rest of the session.
    ///
    /// `reasons` are the per-record refusal codes the ack carried, if any, and
    /// come back position for position in [`EmberBatchAckOutcome::refusals`].
    pub(crate) fn note_ack_with_reasons(
        &mut self,
        request_id: u32,
        accepted: u64,
        reasons: &[u8],
        from: ember::dht::EmberNodeId,
    ) -> EmberBatchAckOutcome {
        let Some(batch) = self.in_flight.get(&request_id) else {
            return EmberBatchAckOutcome::default();
        };
        // Bind the ack to the node the batch went to, like the single-record
        // STORE_ACK path: request ids are a plain counter.
        if batch.node_id != from {
            return EmberBatchAckOutcome::default();
        }
        let batch = self.in_flight.remove(&request_id).expect("just checked");
        self.gone.remove(&from);
        let mut outcome = EmberBatchAckOutcome::default();
        for (i, reference) in batch.live_records() {
            if accepted & (1u64 << i) != 0 {
                outcome.placed.push(reference);
            } else {
                outcome.refused.push(reference);
                outcome
                    .refusals
                    .push(ember::dht::messages::store_refusal_at(reasons, i));
            }
        }
        outcome
    }

    /// [`Self::note_ack_with_reasons`] for an ack that carried no reasons.
    #[cfg(test)]
    pub(crate) fn note_ack(
        &mut self,
        request_id: u32,
        accepted: u64,
        from: ember::dht::EmberNodeId,
    ) -> EmberBatchAckOutcome {
        self.note_ack_with_reasons(request_id, accepted, &[], from)
    }

    /// Whether batch `request_id` went to `from` and is still waiting for its
    /// ack — what [`Self::note_ack_with_reasons`] would honour.
    pub(crate) fn awaits_ack(&self, request_id: u32, from: ember::dht::EmberNodeId) -> bool {
        self.in_flight
            .get(&request_id)
            .is_some_and(|batch| batch.node_id == from)
    }

    /// Whether in-flight batch `request_id` carries a record replicated for
    /// someone else.
    pub(crate) fn carries_replication(&self, request_id: u32) -> bool {
        self.in_flight
            .get(&request_id)
            .is_some_and(EmberBatchInFlight::carries_replication)
    }

    /// The storers whose batches have run out of time at `now`, with when each
    /// batch was sent: silence to hold against the session it went out on. Not
    /// those it says nothing about; see [`EmberBatchInFlight::silence_from`].
    /// To be asked before [`Self::expire`] forgets them.
    pub(crate) fn unheard(&self, now: std::time::Instant) -> Vec<(ember::dht::EmberNodeId, std::time::Instant)> {
        self.in_flight
            .values()
            .filter(|batch| now >= batch.deadline)
            .filter_map(|batch| Some((batch.node_id, batch.silence_from?)))
            .collect()
    }

    /// Drop batches whose ack never came, returning the records they carried.
    ///
    /// The references are returned rather than merely counted because these are
    /// the only publishes known to have reached the wire and failed, which is
    /// what [`super::charge_ember_publish_round`] is allowed to hold against
    /// a file.
    pub(crate) fn expire(&mut self, now: std::time::Instant) -> Vec<EmberRecordRef> {
        let mut abandoned = Vec::new();
        let mut silent: HashMap<ember::dht::EmberNodeId, i64> = HashMap::new();
        let now_unix = chrono::Utc::now().timestamp();
        self.in_flight.retain(|_, b| {
            let live = now < b.deadline;
            if !live {
                abandoned.extend(b.live_records().map(|(_, reference)| reference));
                // Read from the deadline, as `silence_from` is not kept for a
                // storer whose budget we do not know, which is every one that
                // has just let a batch go. One that waited behind a handshake
                // reads as sent a little later than it was.
                let sent = b.deadline.checked_sub(EMBER_BATCH_ACK_TIMEOUT).unwrap_or(b.deadline);
                let sent = now_unix - now.saturating_duration_since(sent).as_secs() as i64;
                let latest = silent.entry(b.node_id).or_insert(sent);
                *latest = (*latest).max(sent);
            }
            live
        });
        // Once a sweep however many batches it lapsed with: they went out in
        // one burst, and one lost burst is one miss.
        for (node_id, sent) in silent {
            self.unanswered_peers.insert(node_id);
            if !self.heard_since(sent) {
                // Nobody has answered anything since, so it is as likely our
                // connection. A miss from before that is no longer one of two
                // in a row either.
                if self.gone_since(&node_id).is_none() {
                    self.gone.remove(&node_id);
                }
                continue;
            }
            let peer = self.gone.entry(node_id).or_insert(EmberGonePeer { misses: 0, since: sent });
            peer.misses = peer.misses.saturating_add(1);
            peer.since = sent;
        }
        abandoned
    }

    /// Note that some node was heard from at Unix second `at`.
    pub(crate) fn note_heard(&mut self, at: i64) {
        self.last_heard = Some(at);
    }

    fn heard_since(&self, at: i64) -> bool {
        self.last_heard.is_some_and(|heard| heard >= at)
    }

    /// Whether nobody at all has been heard for an ack's time before Unix second
    /// `now`: batches that lapse then say nothing about their files.
    pub(crate) fn nobody_heard(&self, now: i64) -> bool {
        !self.heard_since(now - EMBER_BATCH_ACK_TIMEOUT.as_secs() as i64)
    }

    /// Note that the routing table gave `node_id` up for dead at Unix second
    /// `at`. Not taken as such when nobody else has been heard from within an
    /// ack's time either: the table evicts in our own outages too.
    pub(crate) fn note_gone(&mut self, node_id: ember::dht::EmberNodeId, at: i64) {
        if !self.heard_since(at - EMBER_BATCH_ACK_TIMEOUT.as_secs() as i64) {
            return;
        }
        self.gone
            .insert(node_id, EmberGonePeer { misses: EMBER_GONE_AFTER_MISSES, since: at });
    }

    /// Since when `node_id` is known to have stopped answering, in Unix
    /// seconds, or `None` when nothing says it has.
    ///
    /// For the target sets lookups found, whose nodes the table mostly does not
    /// hold and so keeps no watch on. An ack clears it; a caller holding later
    /// word from the node goes by that.
    pub(crate) fn gone_since(&self, node_id: &ember::dht::EmberNodeId) -> Option<i64> {
        self.gone
            .get(node_id)
            .filter(|peer| peer.misses >= EMBER_GONE_AFTER_MISSES)
            .map(|peer| peer.since)
    }

    /// Forget nodes last known gone before Unix second `before`: no target set
    /// that old is still in use.
    pub(crate) fn prune_gone(&mut self, before: i64) {
        self.gone.retain(|_, peer| peer.since >= before);
    }

    pub(crate) fn any_gone(&self) -> bool {
        !self.gone.is_empty()
    }

    /// Peers that let a batch go unanswered since the last call.
    pub(crate) fn take_unanswered_peers(&mut self) -> HashSet<ember::dht::EmberNodeId> {
        std::mem::take(&mut self.unanswered_peers)
    }

    /// Void every in-flight record of `kind`, so a late ack or timeout for a
    /// copy sent before its content went stale cannot settle a newer round.
    pub(crate) fn void_in_flight_kind(&mut self, kind: EmberPublishKind) {
        for batch in self.in_flight.values_mut() {
            for (i, reference) in batch.records.iter().enumerate() {
                if reference.kind == kind {
                    batch.voided |= 1u64 << i;
                }
            }
        }
    }

    /// Whether `reference` still sits in a queued or in-flight batch, so a
    /// refusal or timeout from one replica must not retire it yet.
    pub(crate) fn record_still_outstanding(&self, reference: EmberRecordRef) -> bool {
        self.in_flight
            .values()
            .any(|b| b.live_records().any(|(_, r)| r == reference))
            || self
                .queued
                .values()
                .any(|(_, recs)| recs.iter().any(|q| q.reference == reference))
    }

    /// Every record still in a queued or in-flight batch: what
    /// [`Self::record_still_outstanding`] asks of one, for many at once.
    pub(crate) fn outstanding_records(&self) -> std::collections::HashSet<EmberRecordRef> {
        self.in_flight
            .values()
            .flat_map(|b| b.live_records().map(|(_, r)| r))
            .chain(self.queued.values().flat_map(|(_, recs)| recs.iter().map(|q| q.reference)))
            .collect()
    }

    /// Put records the flush could not send back under their destination,
    /// newest work behind them, returning the ones that had to be dropped because
    /// the destination is already holding its limit.
    ///
    /// Whole records rather than bare references, because the caller has to be
    /// able to re-arm a dropped *replication* record, and that needs the signature
    /// the reference does not carry.
    pub(crate) fn carry_over(
        &mut self,
        node_id: ember::dht::EmberNodeId,
        contact: &ember::dht::EmberContact,
        mut tail: Vec<EmberQueuedRecord>,
    ) -> Vec<EmberQueuedRecord> {
        let entry = self
            .queued
            .entry(node_id)
            .or_insert_with(|| (contact.clone(), Vec::new()));
        let room = EMBER_MAX_CARRY_OVER_PER_PEER.saturating_sub(entry.1.len());
        let dropped: Vec<EmberQueuedRecord> = tail.split_off(tail.len().min(room));
        self.queued_count += tail.len();
        // Ahead of anything queued since, so the oldest work still goes first.
        let held = std::mem::replace(&mut entry.1, tail);
        entry.1.extend(held);
        if entry.1.is_empty() {
            self.queued.remove(&node_id);
        }
        dropped
    }

    /// Drop queued records for any of `file_hashes`, returning how many were
    /// removed.
    ///
    /// A file retracted between selection and flush would otherwise still be
    /// published: the tick that picked it up has already signed its records, and
    /// the flush re-checks nothing about the file. Batches already handed to the
    /// transport are past recall and are left alone — their acks resolve against
    /// a schedule the retraction has cleared, so they place nothing.
    ///
    /// Set-at-a-time for the same reason as
    /// [`ember::dht::store::DhtStore::drop_publisher_files`]: the callers are
    /// bulk unshare and folder removal, and this walks every queued record.
    pub(crate) fn drop_files(&mut self, file_hashes: &HashSet<[u8; 16]>) -> usize {
        if file_hashes.is_empty() {
            return 0;
        }
        let mut dropped = 0usize;
        self.queued.retain(|_, (_, records)| {
            let before = records.len();
            records.retain(|queued| !file_hashes.contains(&queued.reference.file_hash));
            dropped += before - records.len();
            !records.is_empty()
        });
        self.queued_count = self.queued_count.saturating_sub(dropped);
        dropped
    }

    /// Drop every queued record of `kind`, returning how many were removed.
    ///
    /// For a class of record whose content goes stale all at once: a source
    /// record names our address, so an address change voids every copy still
    /// waiting, and a storer would refuse each one.
    pub(crate) fn drop_kind(&mut self, kind: EmberPublishKind) -> usize {
        let mut dropped = 0usize;
        self.queued.retain(|_, (_, records)| {
            let before = records.len();
            records.retain(|queued| queued.reference.kind != kind);
            dropped += before - records.len();
            !records.is_empty()
        });
        self.queued_count = self.queued_count.saturating_sub(dropped);
        dropped
    }

    /// Remove records that have waited longer than [`EMBER_QUEUED_RECORD_TTL`],
    /// returning them so the caller can release their files.
    pub(crate) fn expire_queued(&mut self, now: std::time::Instant) -> Vec<EmberQueuedRecord> {
        let mut expired = Vec::new();
        self.queued.retain(|_, (_, records)| {
            let is_stale =
                |q: &EmberQueuedRecord| now.saturating_duration_since(q.queued_at) >= EMBER_QUEUED_RECORD_TTL;
            if records.iter().any(is_stale) {
                let (stale, live): (Vec<_>, Vec<_>) =
                    std::mem::take(records).into_iter().partition(is_stale);
                *records = live;
                expired.extend(stale);
            }
            !records.is_empty()
        });
        self.queued_count = self.queued_count.saturating_sub(expired.len());
        expired
    }

    /// Remove every queued destination `refused` rejects, returning the records
    /// it held so the caller can hand them back to the schedule. Batches already
    /// in flight are left to resolve or expire as usual.
    pub(crate) fn drop_destinations(
        &mut self,
        mut refused: impl FnMut(&ember::dht::EmberContact) -> bool,
    ) -> Vec<EmberQueuedRecord> {
        let doomed: Vec<ember::dht::EmberNodeId> = self
            .queued
            .iter()
            .filter(|(_, (contact, _))| refused(contact))
            .map(|(node_id, _)| *node_id)
            .collect();
        let mut dropped = Vec::new();
        for node_id in doomed {
            if let Some((_, records)) = self.queued.remove(&node_id) {
                dropped.extend(records);
            }
        }
        self.queued_count = self.queued_count.saturating_sub(dropped.len());
        dropped
    }

    /// Records a minute to send `node_id`, which last advertised `budget`.
    ///
    /// The advertised budget is trusted only while the peer keeps answering:
    /// a batch still unacked a flush after it went out paces the peer at the
    /// default. A peer's budget can tighten under us — its tier moves as its
    /// table grows — and a frame over the new one is refused without an ack,
    /// so a missing ack is the first sign there is. Waiting for the batch to
    /// expire instead kept sending at the looser pace for the whole ack timeout,
    /// every frame of it refused.
    pub(crate) fn pace_for(
        &self,
        node_id: ember::dht::EmberNodeId,
        budget: Option<u16>,
        now: std::time::Instant,
    ) -> u32 {
        let overdue = self.in_flight.values().any(|batch| {
            // A batch queued behind a handshake has a later deadline, so it is
            // read as sent later and is not overdue while the handshake runs.
            let sent = batch.deadline.checked_sub(EMBER_BATCH_ACK_TIMEOUT).unwrap_or(batch.deadline);
            batch.node_id == node_id && now.saturating_duration_since(sent) >= EMBER_FLUSH_INTERVAL
        });
        ember_store_pace(if overdue { None } else { budget })
    }

    /// Records this peer may still be sent this minute, paced at `per_minute`
    /// (see [`Self::pace_for`]).
    pub(crate) fn record_allowance(
        &mut self,
        node_id: ember::dht::EmberNodeId,
        now: std::time::Instant,
        per_minute: u32,
    ) -> usize {
        match self.sent_window.get_mut(&node_id) {
            Some(window) => {
                window.age(now);
                let used = window.effective(now).ceil();
                (f64::from(per_minute) - used).max(0.0) as usize
            }
            None => per_minute as usize,
        }
    }

    pub(crate) fn note_records_sent(
        &mut self,
        node_id: ember::dht::EmberNodeId,
        now: std::time::Instant,
        records: usize,
    ) {
        if records == 0 {
            return;
        }
        let window = self
            .sent_window
            .entry(node_id)
            .or_insert_with(|| SentWindow::new(now));
        window.age(now);
        window.count = window.count.saturating_add(records as u32);
    }

    /// Records we may still forward to this peer this minute for publishers we
    /// are buddy to: what is left of their own share, and never more than the
    /// shared window has room for.
    pub(crate) fn forwarded_allowance(
        &mut self,
        node_id: ember::dht::EmberNodeId,
        now: std::time::Instant,
        per_minute: u32,
    ) -> usize {
        let shared = self.record_allowance(node_id, now, per_minute);
        let own = match self.forwarded_window.get_mut(&node_id) {
            Some(window) => {
                window.age(now);
                let used = window.effective(now).ceil();
                (f64::from(EMBER_FORWARDED_RECORDS_PER_PEER_PER_MIN) - used).max(0.0) as usize
            }
            None => EMBER_FORWARDED_RECORDS_PER_PEER_PER_MIN as usize,
        };
        own.min(shared)
    }

    /// Charge one forwarded record to `node_id`'s forwarding share. The shared
    /// window is charged when it is sent, as for any record.
    pub(crate) fn note_forwarded(&mut self, node_id: ember::dht::EmberNodeId, now: std::time::Instant) {
        let window = self
            .forwarded_window
            .entry(node_id)
            .or_insert_with(|| SentWindow::new(now));
        window.age(now);
        window.count = window.count.saturating_add(1);
    }

    /// Forget pacing state for peers we have not sent to in a while, so a long
    /// session's churn cannot grow the map without bound.
    pub(crate) fn prune_sent_window(&mut self, now: std::time::Instant) {
        let live = |window: &mut SentWindow| {
            now.saturating_duration_since(window.started_at())
                < std::time::Duration::from_secs(300)
        };
        self.sent_window.retain(|_, window| live(window));
        self.forwarded_window.retain(|_, window| live(window));
    }
}

/// Replicated records waiting to be offered to storers that answer
/// `STORE_OFFER`, and offers waiting for their acks.
///
/// A storer replicating what it holds re-sends each record to the k closest
/// nodes to its key, and on a stable overlay nearly all of them hold that very
/// copy already: the simulation's storers held 85% of what replication sent
/// them. Offering first sends 24 bytes for each record instead of the record
/// and its signature, and the record itself only where it is missing.
#[derive(Default)]
pub(crate) struct EmberOfferQueue {
    queued: HashMap<ember::dht::EmberNodeId, (ember::dht::EmberContact, Vec<EmberQueuedRecord>)>,
    queued_count: usize,
    in_flight: HashMap<u32, EmberOfferInFlight>,
    /// Storers with an offer [`Self::expire`] gave up on since
    /// [`Self::take_unanswered_peers`] last emptied it, each with the Unix
    /// second its earliest such offer went out.
    unanswered_peers: HashMap<ember::dht::EmberNodeId, i64>,
}

struct EmberOfferInFlight {
    node_id: ember::dht::EmberNodeId,
    contact: ember::dht::EmberContact,
    records: Vec<EmberQueuedRecord>,
    deadline: std::time::Instant,
    /// Unix seconds, to compare with when we last heard from the storer.
    sent_unix: i64,
}

/// `STORE_OFFER` frames one storer is sent in a flush. A storer charges each
/// to the budget it keeps for lookups, which it shares with our searches.
pub(crate) const EMBER_MAX_OFFER_FRAMES_PER_PEER: usize = 2;

/// Stop offering records to each storer in `unanswered` that let an offer go
/// unanswered yet has been heard from since it went out: one alive and
/// ignoring offers, as a node gone back to a build that predates them does.
/// It is sent records whole until its next `PING` or `PONG` says otherwise.
///
/// Only those. A storer heard from not at all since may simply be gone, and
/// offering it costs 24 bytes a record where sending whole would cost the
/// record; the routing table's liveness checks see to it as before.
pub(crate) fn ember_forget_offers_ignored(
    dht: &mut ember::dht::engine::EmberDht,
    unanswered: HashMap<ember::dht::EmberNodeId, i64>,
) {
    for (node_id, sent_unix) in unanswered {
        let heard_since = dht
            .routing()
            .get_contact(&node_id)
            .is_some_and(|contact| contact.last_seen > sent_unix);
        if heard_since {
            dht.forget_peer_store_offers(&node_id);
        }
    }
}

/// The offer entry naming `record`.
pub(crate) fn ember_offer_entry(record: &ember::dht::messages::BatchedRecord) -> ember::dht::messages::OfferEntry {
    let mut signature_prefix = [0u8; 8];
    signature_prefix.copy_from_slice(&record.record_signature[..8]);
    ember::dht::messages::OfferEntry {
        key: record.key,
        signature_prefix,
    }
}

impl EmberOfferQueue {
    /// Queue `record` to be offered to `contact`. Refused past the same cap as
    /// the batch queue, so the caller can re-arm it.
    pub(crate) fn enqueue(&mut self, contact: &ember::dht::EmberContact, record: EmberQueuedRecord) -> bool {
        if self.queued_count >= EMBER_BATCH_QUEUE_MAX {
            return false;
        }
        self.queued
            .entry(contact.node_id)
            .or_insert_with(|| (contact.clone(), Vec::new()))
            .1
            .push(record);
        self.queued_count += 1;
        true
    }

    pub(crate) fn destinations(&self) -> Vec<ember::dht::EmberNodeId> {
        self.queued.keys().copied().collect()
    }

    /// Take everything queued for `node_id`, to offer or hand back.
    pub(crate) fn take(
        &mut self,
        node_id: &ember::dht::EmberNodeId,
    ) -> Option<(ember::dht::EmberContact, Vec<EmberQueuedRecord>)> {
        let taken = self.queued.remove(node_id)?;
        self.queued_count -= taken.1.len();
        Some(taken)
    }

    /// Put what a flush did not offer back ahead of anything queued since,
    /// returning what [`EMBER_MAX_CARRY_OVER_PER_PEER`] leaves no room for.
    pub(crate) fn carry_over(
        &mut self,
        contact: &ember::dht::EmberContact,
        mut tail: Vec<EmberQueuedRecord>,
    ) -> Vec<EmberQueuedRecord> {
        let entry = self
            .queued
            .entry(contact.node_id)
            .or_insert_with(|| (contact.clone(), Vec::new()));
        let room = EMBER_MAX_CARRY_OVER_PER_PEER.saturating_sub(entry.1.len());
        let dropped = tail.split_off(tail.len().min(room));
        self.queued_count += tail.len();
        let since = std::mem::replace(&mut entry.1, tail);
        entry.1.extend(since);
        if entry.1.is_empty() {
            self.queued.remove(&contact.node_id);
        }
        dropped
    }

    /// An offer of `records` went out to `contact` as `request_id`, at Unix
    /// second `sent_unix`.
    pub(crate) fn note_sent(
        &mut self,
        request_id: u32,
        contact: &ember::dht::EmberContact,
        records: Vec<EmberQueuedRecord>,
        deadline: std::time::Instant,
        sent_unix: i64,
    ) {
        self.in_flight.insert(
            request_id,
            EmberOfferInFlight {
                node_id: contact.node_id,
                contact: contact.clone(),
                records,
                deadline,
                sent_unix,
            },
        );
    }

    /// Apply a `STORE_OFFER_ACK` from `from`: the records it wants, with the
    /// contact to send them to. `None` for an ack that answers nothing of ours,
    /// or comes from another node than the offer went to.
    pub(crate) fn note_ack(
        &mut self,
        request_id: u32,
        wanted: u64,
        from: ember::dht::EmberNodeId,
    ) -> Option<(ember::dht::EmberContact, Vec<EmberQueuedRecord>, usize)> {
        if self.in_flight.get(&request_id)?.node_id != from {
            return None;
        }
        let offer = self.in_flight.remove(&request_id)?;
        let offered = offer.records.len();
        let wanted: Vec<EmberQueuedRecord> = offer
            .records
            .into_iter()
            .enumerate()
            .filter(|(i, _)| *i < 64 && wanted & (1u64 << i) != 0)
            .map(|(_, record)| record)
            .collect();
        Some((offer.contact, wanted, offered))
    }

    /// Offers [`Self::expire`] would give up on at `now`.
    pub(crate) fn unanswered_count(&self, now: std::time::Instant) -> usize {
        self.in_flight.values().filter(|offer| now >= offer.deadline).count()
    }

    /// Drop offers whose ack never came, returning their records so the caller
    /// can make them due again: a lost offer costs one cycle, never the record.
    pub(crate) fn expire(&mut self, now: std::time::Instant) -> Vec<EmberQueuedRecord> {
        let mut expired = Vec::new();
        let unanswered = &mut self.unanswered_peers;
        self.in_flight.retain(|_, offer| {
            let live = now < offer.deadline;
            if !live {
                expired.append(&mut offer.records);
                let sent = unanswered.entry(offer.node_id).or_insert(offer.sent_unix);
                *sent = (*sent).min(offer.sent_unix);
            }
            live
        });
        expired
    }

    /// Storers that let an offer go unanswered since the last call, with when
    /// the earliest such offer went out. See [`ember_forget_offers_ignored`].
    pub(crate) fn take_unanswered_peers(&mut self) -> HashMap<ember::dht::EmberNodeId, i64> {
        std::mem::take(&mut self.unanswered_peers)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queued_count == 0 && self.in_flight.is_empty()
    }
}

/// What a storer has said it will take no more of from us, until when.
///
/// A storer that is full, or holds our share under a key, refuses every new
/// record of ours there and keeps refusing until records lapse, so sending it
/// those records again spends its per-minute allowance — and our upload — on
/// refusals. Never per storer: a full store still takes a refresh of a key it
/// already holds, so muting the whole storer would let our records on it lapse.
///
/// Keyed on (storer, key, file). The file is `None` for a refusal that covers
/// the whole key — a full store refuses only keys it holds nothing under, so no
/// record of ours there is held back with it. A full key, or our share of one,
/// refuses only records it does not already hold, and the store replaces a held
/// one before either cap is counted, so those are held for the one file: our
/// other files' records under the same word still need refreshing there.
#[derive(Default)]
pub(crate) struct EmberStorerRefusals {
    until: HashMap<EmberRefusalScope, std::time::Instant>,
    /// Insertion order, for evicting the oldest at the cap. An entry noted again
    /// appears twice; only the copy whose deadline still matches the map's
    /// removes it.
    order: VecDeque<(EmberRefusalScope, std::time::Instant)>,
}

/// What one refusal covers: see [`EmberStorerRefusals`].
pub(crate) type EmberRefusalScope = (ember::dht::EmberNodeId, [u8; 16], Option<[u8; 16]>);

/// Refusals [`EmberStorerRefusals`] holds at once.
pub(crate) const EMBER_STORER_REFUSALS_MAX: usize = 65_536;

impl EmberStorerRefusals {
    /// A refusal covering `scope`, holding until `until`.
    pub(crate) fn note(&mut self, scope: EmberRefusalScope, until: std::time::Instant) {
        while self.until.len() >= EMBER_STORER_REFUSALS_MAX && !self.until.contains_key(&scope) {
            let Some((old, old_until)) = self.order.pop_front() else {
                break;
            };
            if self.until.get(&old) == Some(&old_until) {
                self.until.remove(&old);
            }
        }
        self.until.insert(scope, until);
        self.order.push_back((scope, until));
    }

    /// Whether `node` is still known to refuse `file`'s record under `key`.
    pub(crate) fn refuses(
        &self,
        node: &ember::dht::EmberNodeId,
        key: &[u8; 16],
        file: &[u8; 16],
        now: std::time::Instant,
    ) -> bool {
        let live = |scope: EmberRefusalScope| self.until.get(&scope).is_some_and(|until| now < *until);
        live((*node, *key, None)) || live((*node, *key, Some(*file)))
    }

    /// Forget refusals that have run out.
    pub(crate) fn prune(&mut self, now: std::time::Instant) {
        self.until.retain(|_, until| now < *until);
        let until = &self.until;
        self.order.retain(|(scope, at)| until.get(scope) == Some(at));
    }

    pub(crate) fn len(&self) -> usize {
        self.until.len()
    }
}

/// What a storer's refusal of `reference` covers and how long it holds, or
/// `None` for a refusal worth sending that storer again on the next round.
///
/// Only the refusals that say the storer has no room for us there, and only
/// for our own records. Held for the life of the record refused: the storer
/// makes room as records lapse, and a key is republished well inside that, so
/// a shorter hold would expire before the next round could use it.
pub(crate) fn ember_full_refusal(
    node: ember::dht::EmberNodeId,
    reference: EmberRecordRef,
    refusal: Option<ember::dht::messages::StoreRefusal>,
    source_ttl: std::time::Duration,
    keyword_ttl: std::time::Duration,
) -> Option<(EmberRefusalScope, std::time::Duration)> {
    use ember::dht::messages::StoreRefusal;
    let hold = match reference.kind {
        EmberPublishKind::Source => source_ttl,
        EmberPublishKind::Keyword => keyword_ttl,
        EmberPublishKind::Replication => return None,
    };
    // A source key is one file's, so the whole key and the file are the same.
    let file = match refusal? {
        StoreRefusal::StoreFull => None,
        StoreRefusal::KeyFull | StoreRefusal::PublisherFull if reference.kind == EmberPublishKind::Source => None,
        StoreRefusal::KeyFull | StoreRefusal::PublisherFull => Some(reference.file_hash),
        _ => return None,
    };
    Some(((node, reference.key, file), hold))
}

/// Rounds of `PROXY_STORE` asks a buddy may let expire in a row, with nothing
/// heard from it since they were sent, before a firewalled publisher stops
/// naming it.
pub(crate) const EMBER_BUDDY_SILENT_ROUNDS_BEFORE_SKIP: u32 = 3;

/// Asks sent this close together are one round. A publish tick sends its whole
/// burst at once and ticks are a full [`ember::dht::engine::PROXY_FORWARD_WINDOW`]
/// apart, so a burst lost with one handshake counts once rather than once per
/// ask in it.
const EMBER_BUDDY_ASK_ROUND: std::time::Duration =
    std::time::Duration::from_secs(ember::dht::engine::PROXY_FORWARD_WINDOW.as_secs() / 2);

/// How long a buddy that stopped answering is passed over for another
/// endorsed one.
pub(crate) const EMBER_BUDDY_SKIP: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Least time between re-asks of a buddy whose endorsement we stopped naming.
///
/// An answered ask frees the engine's own pacing at once, so a buddy whose
/// fresh endorsement is as unusable as the last — its self-view of its address
/// differs from where we reach it — would otherwise be asked again on every
/// publish tick. The same interval the engine waits on an unanswered one.
pub(crate) const EMBER_BUDDY_REASK: std::time::Duration = std::time::Duration::from_secs(300);

/// What became of a `PROXY_STORE` ask that expired without an ack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EmberProxyAskExpiry {
    /// The buddy acked something sent no earlier, so it is alive and turned
    /// this one down: a cap on the record's file or /24, a missing token, or
    /// its own allowance. A fault of the file's, and charged to it.
    Refused,
    /// Nothing heard from the buddy since; the buddy's fault, not the file's.
    Silent,
    /// As `Silent`, and it was the round that has the buddy skipped from now.
    Skipped,
}

/// A firewalled publisher's view of each buddy it proxies through: how much of
/// the buddy's per-sender allowance it has used, and whether the buddy is still
/// answering.
///
/// The allowance mirrors the buddy's own gate
/// (`EmberDht::can_accept_proxy_forward`), which admits
/// [`ember::dht::engine::MAX_PROXY_FORWARDS_PER_SENDER`] forwards per
/// [`ember::dht::engine::PROXY_FORWARD_WINDOW`] and silently refuses the rest.
/// An ask it has already acked still counts: the buddy charges an accepted
/// forward for the whole window. Firewalled selection is capped at what is left,
/// because every ask past it is refused without an ack and its file only comes
/// back as due once the ask expires, having cost a signature for nothing.
///
/// It also holds the endorsements we have stopped naming. The engine keeps an
/// endorsement for its whole six-hour life, and a buddy that has since changed
/// its address or Noise key, or stopped answering, refuses every `PROXY_STORE`
/// naming it without an ack. Naming it anyway stalled firewalled publishing
/// for hours while the page read "relayed". A dropped endorsement stays dropped
/// until the buddy signs a new one.
#[derive(Default)]
pub(crate) struct EmberProxyBuddyPacer {
    buddies: HashMap<ember::dht::EmberNodeId, ProxyBuddyHealth>,
    /// Signature and expiry of each endorsement dropped, by buddy.
    dropped: HashMap<ember::dht::EmberNodeId, ([u8; 64], i64)>,
}

#[derive(Default)]
struct ProxyBuddyHealth {
    /// When each ask still inside the buddy's window went out.
    asked: VecDeque<std::time::Instant>,
    last_ack: Option<std::time::Instant>,
    /// Rounds whose asks expired with nothing heard from the buddy since.
    silent_rounds: u32,
    /// When the asks of the last round counted in `silent_rounds` went out.
    last_silent_round: Option<std::time::Instant>,
    skip_until: Option<std::time::Instant>,
    /// When we last asked for an endorsement to replace a dropped one.
    reasked_at: Option<std::time::Instant>,
}

impl ProxyBuddyHealth {
    fn age(&mut self, now: std::time::Instant) {
        while self.asked.front().is_some_and(|at| {
            now.saturating_duration_since(*at) >= ember::dht::engine::PROXY_FORWARD_WINDOW
        }) {
            self.asked.pop_front();
        }
    }
}

impl EmberProxyBuddyPacer {
    /// Asks `buddy` will still accept from us in its current window.
    pub(crate) fn allowance(&mut self, buddy: ember::dht::EmberNodeId, now: std::time::Instant) -> usize {
        let Some(health) = self.buddies.get_mut(&buddy) else {
            return ember::dht::engine::MAX_PROXY_FORWARDS_PER_SENDER;
        };
        health.age(now);
        ember::dht::engine::MAX_PROXY_FORWARDS_PER_SENDER.saturating_sub(health.asked.len())
    }

    pub(crate) fn note_asked(&mut self, buddy: ember::dht::EmberNodeId, now: std::time::Instant) {
        let health = self.buddies.entry(buddy).or_default();
        health.age(now);
        health.asked.push_back(now);
    }

    pub(crate) fn note_acked(&mut self, buddy: ember::dht::EmberNodeId, now: std::time::Instant) {
        let health = self.buddies.entry(buddy).or_default();
        health.last_ack = Some(now);
        health.silent_rounds = 0;
        health.last_silent_round = None;
        health.skip_until = None;
    }

    /// An ask sent at `asked_at` expired without an ack.
    ///
    /// Held against the buddy only if it has not acked anything since: a buddy
    /// that answered later asks is alive and merely refused this one (its
    /// global in-flight cap, or a window boundary), which is no reason to leave
    /// it. Every ask of a tick goes out before any ack is read, so one ack from
    /// that tick clears the whole batch. Asks of one round expire together and
    /// count as a single silent round.
    pub(crate) fn note_expired(
        &mut self,
        buddy: ember::dht::EmberNodeId,
        asked_at: std::time::Instant,
        now: std::time::Instant,
    ) -> EmberProxyAskExpiry {
        let health = self.buddies.entry(buddy).or_default();
        if health.last_ack.is_some_and(|ack| ack >= asked_at) {
            return EmberProxyAskExpiry::Refused;
        }
        let same_round = health.last_silent_round.is_some_and(|round| {
            round.max(asked_at).saturating_duration_since(round.min(asked_at)) < EMBER_BUDDY_ASK_ROUND
        });
        if same_round {
            return EmberProxyAskExpiry::Silent;
        }
        health.last_silent_round = Some(asked_at);
        health.silent_rounds += 1;
        if health.silent_rounds >= EMBER_BUDDY_SILENT_ROUNDS_BEFORE_SKIP {
            health.silent_rounds = 0;
            health.skip_until = Some(now + EMBER_BUDDY_SKIP);
            return EmberProxyAskExpiry::Skipped;
        }
        EmberProxyAskExpiry::Silent
    }

    /// Stop naming the endorsement `buddy` signed as `signature`, expiring at
    /// `expires_at`.
    pub(crate) fn drop_endorsement(
        &mut self,
        buddy: ember::dht::EmberNodeId,
        signature: [u8; 64],
        expires_at: i64,
    ) {
        self.dropped.insert(buddy, (signature, expires_at));
    }

    /// Whether the endorsement `buddy` signed as `signature` has been dropped.
    pub(crate) fn endorsement_dropped(&self, buddy: &ember::dht::EmberNodeId, signature: &[u8; 64]) -> bool {
        self.dropped
            .get(buddy)
            .is_some_and(|(dropped, _)| dropped == signature)
    }

    /// Whether `buddy` holds an endorsement we have dropped and not seen
    /// replaced.
    pub(crate) fn has_dropped_endorsement(&self, buddy: &ember::dht::EmberNodeId) -> bool {
        self.dropped.contains_key(buddy)
    }

    /// Forget dropped endorsements that have lapsed, or that `current` (the
    /// signature of the endorsement now held from that buddy) says were
    /// replaced.
    pub(crate) fn forget_replaced_endorsements(
        &mut self,
        now_unix: i64,
        current: impl Fn(&ember::dht::EmberNodeId) -> Option<[u8; 64]>,
    ) {
        self.dropped.retain(|buddy, (signature, expires_at)| {
            *expires_at > now_unix && current(buddy).is_some_and(|held| held == *signature)
        });
    }

    /// Whether `buddy` may be asked again for an endorsement to replace one we
    /// dropped; see [`EMBER_BUDDY_REASK`].
    pub(crate) fn may_reask(&self, buddy: &ember::dht::EmberNodeId, now: std::time::Instant) -> bool {
        self.buddies
            .get(buddy)
            .and_then(|health| health.reasked_at)
            .is_none_or(|at| now.saturating_duration_since(at) >= EMBER_BUDDY_REASK)
    }

    pub(crate) fn note_reasked(&mut self, buddy: ember::dht::EmberNodeId, now: std::time::Instant) {
        self.buddies.entry(buddy).or_default().reasked_at = Some(now);
    }

    /// Whether `buddy` has stopped answering recently enough to be passed over.
    pub(crate) fn is_skipped(&self, buddy: &ember::dht::EmberNodeId, now: std::time::Instant) -> bool {
        self.buddies
            .get(buddy)
            .and_then(|health| health.skip_until)
            .is_some_and(|until| now < until)
    }

    /// Forget buddies with nothing left to remember.
    pub(crate) fn prune(&mut self, now: std::time::Instant) {
        self.buddies.retain(|_, health| {
            health.age(now);
            !health.asked.is_empty()
                || health.silent_rounds > 0
                || health.skip_until.is_some_and(|until| now < until)
                || health
                    .last_ack
                    .is_some_and(|ack| now.saturating_duration_since(ack) < EMBER_BUDDY_SKIP)
                || health
                    .reasked_at
                    .is_some_and(|at| now.saturating_duration_since(at) < EMBER_BUDDY_REASK)
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A batch is counted by what it carried and to whom, and the classes add
    /// up to the totals the heartbeat has always shown.
    #[test]
    fn batches_are_counted_by_what_they_carried_and_to_whom() {
        let mut pass = EmberPublishPassStats::default();
        pass.note_batch(false, false, true);
        pass.note_batch(false, true, false);
        pass.note_batch(true, false, false);
        pass.note_batch(true, false, true);
        pass.note_batch(true, true, true);
        assert_eq!(pass.own_batches, EmberAnswerCount { answered: 1, unanswered: 1 });
        assert_eq!(pass.replicated_whole, EmberAnswerCount { answered: 1, unanswered: 1 });
        assert_eq!(pass.replicated_asked, EmberAnswerCount { answered: 1, unanswered: 0 });
        assert_eq!(pass.batches(), EmberAnswerCount { answered: 3, unanswered: 2 });
        assert_eq!(pass.replicated_whole.to_string(), "1/2", "unanswered of sent");
    }

    #[test]
    fn store_beat_reports_the_minute_and_never_goes_negative() {
        let before = EmberStoreBeat {
            accepted: 10,
            lookups: 4,
            hits: 1,
            republished: 2,
            refused_not_closest: 3,
            refused_full: 0,
            refused_share: 1,
            refused_older: 2,
            refused_invalid: 0,
        };
        let now = EmberStoreBeat {
            accepted: 25,
            lookups: 9,
            hits: 3,
            republished: 2,
            refused_not_closest: 5,
            refused_full: 1,
            refused_share: 1,
            refused_older: 5,
            refused_invalid: 4,
        };
        let beat = now.delta(before);
        assert_eq!((beat.accepted, beat.lookups, beat.hits, beat.republished), (15, 5, 2, 0));
        assert_eq!((beat.refused_older, beat.refused_invalid), (3, 4), "an older copy is not a bad record");
        assert_eq!(beat.refused(), 2 + 1 + 3 + 4);
        assert_eq!(now.refused(), 16);
        // A counter that went backwards (a store rebuilt mid-session) reads as
        // nothing new, not as a huge wrapped number.
        assert_eq!(before.delta(now), EmberStoreBeat::default());
    }

    fn contact(id: u8) -> ember::dht::EmberContact {
        let ip = std::net::Ipv4Addr::new(10, 0, 0, id);
        ember::dht::EmberContact {
            node_id: ember::dht::EmberNodeId([id; 16]),
            addr: std::net::SocketAddr::from((ip, 4672u16)),
            noise_pub: [id; 32],
            ed25519_pub: [id; 32],
            last_seen: 1,
            failed_queries: 0,
        }
    }

    fn reference(file: u8, kind: EmberPublishKind, key: u8) -> EmberRecordRef {
        EmberRecordRef {
            file_hash: [file; 16],
            kind,
            key: [key; 16],
        }
    }

    fn record(key: u8) -> ember::dht::messages::BatchedRecord {
        ember::dht::messages::BatchedRecord {
            key: [key; 16],
            record: vec![0x01; 64],
            record_signature: [0u8; 64],
        }
    }

    #[test]
    fn drop_file_removes_only_that_file_and_keeps_the_count_honest() {
        let mut publisher = EmberBatchPublisher::default();
        let targets = [contact(1), contact(2)];
        assert!(publisher.enqueue(
            &targets,
            reference(0xAA, EmberPublishKind::Keyword, 0x11),
            record(0x11)
        ));
        assert!(publisher.enqueue(
            &targets,
            reference(0xAA, EmberPublishKind::Source, 0x22),
            record(0x22)
        ));
        assert!(publisher.enqueue(
            &targets,
            reference(0xBB, EmberPublishKind::Keyword, 0x33),
            record(0x33)
        ));
        assert_eq!(publisher.queued_count, 6);

        // Both kinds go, across every destination the fan-out reached.
        assert_eq!(publisher.drop_files(&HashSet::from([[0xAA; 16]])), 4);
        assert_eq!(publisher.queued_count, 2);
        assert!(publisher
            .queued
            .values()
            .flat_map(|(_, records)| records)
            .all(|queued| queued.reference.file_hash == [0xBB; 16]));

        // The surviving file is still outstanding, so a refusal from one replica
        // must not retire it.
        assert!(publisher.record_still_outstanding(reference(
            0xBB,
            EmberPublishKind::Keyword,
            0x33
        )));
        assert!(!publisher.record_still_outstanding(reference(
            0xAA,
            EmberPublishKind::Keyword,
            0x11
        )));
    }

    #[test]
    fn drop_files_prunes_destinations_left_empty() {
        let mut publisher = EmberBatchPublisher::default();
        assert!(publisher.enqueue(
            &[contact(7)],
            reference(0xCC, EmberPublishKind::Source, 0x44),
            record(0x44)
        ));
        assert_eq!(publisher.drop_files(&HashSet::from([[0xCC; 16]])), 1);
        assert!(
            publisher.queued.is_empty(),
            "a destination holding nothing must not stay in the map"
        );
        assert_eq!(publisher.queued_count, 0);
        // Retracting a file we never queued is a no-op, not an underflow.
        assert_eq!(publisher.drop_files(&HashSet::from([[0xCC; 16]])), 0);
        assert_eq!(publisher.queued_count, 0);
        assert_eq!(publisher.drop_files(&HashSet::new()), 0);
    }

    #[test]
    fn drop_files_clears_a_whole_bulk_unshare_in_one_pass() {
        let mut publisher = EmberBatchPublisher::default();
        let targets = [contact(3), contact(4)];
        for file in 0u8..8 {
            assert!(publisher.enqueue(
                &targets,
                reference(file, EmberPublishKind::Keyword, file),
                record(file)
            ));
        }
        assert_eq!(publisher.queued_count, 16);

        let gone: HashSet<[u8; 16]> = (0u8..6).map(|file| [file; 16]).collect();
        assert_eq!(publisher.drop_files(&gone), 12);
        assert_eq!(publisher.queued_count, 4);
        assert!(publisher
            .queued
            .values()
            .flat_map(|(_, records)| records)
            .all(|queued| !gone.contains(&queued.reference.file_hash)));
    }

    /// An address change voids every queued source record at once, and nothing
    /// else: keyword and replication records carry no address.
    #[test]
    fn drop_kind_removes_only_that_kind_and_keeps_the_count_honest() {
        let mut publisher = EmberBatchPublisher::default();
        let targets = [contact(1), contact(2)];
        assert!(publisher.enqueue(&targets, reference(0xA1, EmberPublishKind::Source, 0xA1), record(0xA1)));
        assert!(publisher.enqueue(&targets, reference(0xA1, EmberPublishKind::Keyword, 0x11), record(0x11)));
        assert!(publisher.enqueue(&[contact(3)], reference(0xB2, EmberPublishKind::Source, 0xB2), record(0xB2)));
        assert!(publisher.enqueue(&targets, reference(0xC3, EmberPublishKind::Replication, 0x33), record(0x33)));
        assert_eq!(publisher.queued_count, 7);

        assert_eq!(publisher.drop_kind(EmberPublishKind::Source), 3);
        assert_eq!(publisher.queued_count, 4);
        assert!(
            !publisher.queued.contains_key(&contact(3).node_id),
            "a destination left holding nothing leaves the map"
        );
        assert!(publisher
            .queued
            .values()
            .flat_map(|(_, records)| records)
            .all(|queued| queued.reference.kind != EmberPublishKind::Source));
    }

    /// A destination that can never be sent to must not hold its records, and
    /// with them their files' pending markers, for ever.
    #[test]
    fn queued_records_age_out_across_carry_over() {
        let mut publisher = EmberBatchPublisher::default();
        let stuck = reference(0xD4, EmberPublishKind::Keyword, 0x44);
        assert!(publisher.enqueue(&[contact(4), contact(5)], stuck, record(0x44)));
        let queued_at = publisher.queued[&contact(4).node_id].1[0].queued_at;

        // Every flush to one of them fails, so its copy is held over each time.
        let node = contact(4).node_id;
        let (held_contact, held) = publisher.queued.remove(&node).expect("queued");
        publisher.queued_count -= held.len();
        assert!(publisher.carry_over(node, &held_contact, held).is_empty());
        assert_eq!(
            publisher.queued[&node].1[0].queued_at, queued_at,
            "carry-over keeps the original age"
        );

        assert!(publisher
            .expire_queued(queued_at + EMBER_QUEUED_RECORD_TTL - std::time::Duration::from_secs(1))
            .is_empty());
        let expired = publisher.expire_queued(queued_at + EMBER_QUEUED_RECORD_TTL);
        assert_eq!(expired.len(), 2, "both copies were queued at once");
        assert!(expired.iter().all(|q| q.reference == stuck));
        assert_eq!(publisher.queued_count, 0);
        assert!(publisher.queued.is_empty());
        assert!(!publisher.record_still_outstanding(stuck));
    }

    fn buddy(id: u8) -> ember::dht::EmberNodeId {
        ember::dht::EmberNodeId([id; 16])
    }

    /// The buddy charges every forward it accepts for its whole window, acked or
    /// not, so our view of the allowance has to count the same way.
    #[test]
    fn the_proxy_allowance_mirrors_the_buddys_window() {
        let per_sender = ember::dht::engine::MAX_PROXY_FORWARDS_PER_SENDER;
        let window = ember::dht::engine::PROXY_FORWARD_WINDOW;
        let mut pacer = EmberProxyBuddyPacer::default();
        let start = std::time::Instant::now();
        assert_eq!(pacer.allowance(buddy(1), start), per_sender);

        for _ in 0..per_sender - 4 {
            pacer.note_asked(buddy(1), start);
        }
        pacer.note_acked(buddy(1), start + std::time::Duration::from_secs(1));
        assert_eq!(pacer.allowance(buddy(1), start + std::time::Duration::from_secs(2)), 4);
        assert_eq!(
            pacer.allowance(buddy(2), start),
            per_sender,
            "each buddy has an allowance of its own"
        );
        assert_eq!(pacer.allowance(buddy(1), start + window), per_sender);
    }

    /// A buddy that stops answering is passed over, but one that merely refused
    /// some asks while acking others is not.
    #[test]
    fn a_buddy_that_lets_asks_expire_unanswered_is_skipped_for_a_while() {
        let mut pacer = EmberProxyBuddyPacer::default();
        let start = std::time::Instant::now();
        let later = start + std::time::Duration::from_secs(90);

        let window = ember::dht::engine::PROXY_FORWARD_WINDOW;

        // Refused, not lost: the buddy acked something sent at the same time.
        pacer.note_asked(buddy(1), start);
        pacer.note_acked(buddy(1), start + std::time::Duration::from_secs(1));
        for _ in 0..EMBER_BUDDY_SILENT_ROUNDS_BEFORE_SKIP * 2 {
            pacer.note_expired(buddy(1), start, later);
        }
        assert!(!pacer.is_skipped(&buddy(1), later));

        // Silent: nothing heard since the asks of each round went out.
        let round = |n: u32| start + window * n;
        for n in 0..EMBER_BUDDY_SILENT_ROUNDS_BEFORE_SKIP - 1 {
            pacer.note_expired(buddy(2), round(n), later);
        }
        assert!(!pacer.is_skipped(&buddy(2), later));
        pacer.note_expired(buddy(2), round(EMBER_BUDDY_SILENT_ROUNDS_BEFORE_SKIP - 1), later);
        assert!(pacer.is_skipped(&buddy(2), later));
        assert!(
            !pacer.is_skipped(&buddy(2), later + EMBER_BUDDY_SKIP),
            "it gets another chance once the skip runs out"
        );

        // An ack is proof of life and ends the skip early.
        pacer.note_acked(buddy(2), later);
        assert!(!pacer.is_skipped(&buddy(2), later));

        pacer.prune(later + EMBER_BUDDY_SKIP * 2);
        assert!(pacer.buddies.is_empty(), "nothing left worth remembering");
    }

    /// A source copy sent under an address we have since left names the wrong
    /// endpoint, and its reference is the one the republish round tracks, so
    /// neither its ack nor its timeout may settle anything. Other records in
    /// the same batch still resolve by their own bits.
    #[test]
    fn voided_in_flight_copies_settle_nothing_while_the_rest_of_the_batch_does() {
        let now = std::time::Instant::now();
        let source = reference(0xAA, EmberPublishKind::Source, 0xAA);
        let keyword = reference(0xAA, EmberPublishKind::Keyword, 0x11);
        let node = contact(1).node_id;
        let batch = |deadline| EmberBatchInFlight {
            node_id: node,
            records: vec![source, keyword],
            deadline,
            silence_from: None,
            voided: 0,
        };
        let mut publisher = EmberBatchPublisher::default();
        publisher.in_flight.insert(1, batch(now + EMBER_BATCH_ACK_TIMEOUT));
        publisher.in_flight.insert(2, batch(now));

        publisher.void_in_flight_kind(EmberPublishKind::Source);
        assert!(!publisher.record_still_outstanding(source));
        assert!(publisher.record_still_outstanding(keyword));

        let outcome = publisher.note_ack(1, 0b11, node);
        assert_eq!(outcome.placed, vec![keyword]);
        assert!(outcome.refused.is_empty());
        assert_eq!(publisher.expire(now + EMBER_BATCH_ACK_TIMEOUT), vec![keyword]);
    }

    /// Only the node a batch went to answers it, and only while it is open:
    /// what lets an ack count as that node having answered us.
    #[test]
    fn a_batch_awaits_its_ack_from_the_node_it_went_to() {
        let node = contact(1).node_id;
        let mut publisher = EmberBatchPublisher::default();
        publisher.in_flight.insert(
            7,
            EmberBatchInFlight {
                node_id: node,
                records: vec![reference(0xAA, EmberPublishKind::Keyword, 0x11)],
                deadline: std::time::Instant::now() + EMBER_BATCH_ACK_TIMEOUT,
                silence_from: None,
                voided: 0,
            },
        );
        assert!(publisher.awaits_ack(7, node));
        assert!(!publisher.awaits_ack(7, contact(2).node_id), "another node");
        assert!(!publisher.awaits_ack(8, node), "another batch");
        publisher.note_ack(7, 1, node);
        assert!(!publisher.awaits_ack(7, node), "answered already");
    }

    /// A whole tick's burst lost at once — one failed handshake — is one bad
    /// round, not a full allowance of them.
    #[test]
    fn one_lost_burst_of_asks_does_not_skip_the_buddy() {
        let mut pacer = EmberProxyBuddyPacer::default();
        let start = std::time::Instant::now();
        let later = start + std::time::Duration::from_secs(90);
        for i in 0..ember::dht::engine::MAX_PROXY_FORWARDS_PER_SENDER as u64 {
            pacer.note_expired(buddy(3), start + std::time::Duration::from_micros(i), later);
        }
        assert!(!pacer.is_skipped(&buddy(3), later));
    }

    /// What an expired ask is held to be decides whether its file is charged:
    /// refused by a buddy that answers, or lost to one that does not.
    #[test]
    fn an_expired_ask_says_whether_the_buddy_refused_it_or_went_quiet() {
        let mut pacer = EmberProxyBuddyPacer::default();
        let start = std::time::Instant::now();
        let later = start + std::time::Duration::from_secs(90);
        let window = ember::dht::engine::PROXY_FORWARD_WINDOW;

        pacer.note_asked(buddy(1), start);
        pacer.note_acked(buddy(1), start + std::time::Duration::from_secs(1));
        assert_eq!(pacer.note_expired(buddy(1), start, later), EmberProxyAskExpiry::Refused);

        let round = |n: u32| start + window * n;
        for n in 0..EMBER_BUDDY_SILENT_ROUNDS_BEFORE_SKIP - 1 {
            assert_eq!(pacer.note_expired(buddy(2), round(n), later), EmberProxyAskExpiry::Silent);
            assert_eq!(
                pacer.note_expired(buddy(2), round(n), later),
                EmberProxyAskExpiry::Silent,
                "the rest of a round's asks"
            );
        }
        assert_eq!(
            pacer.note_expired(buddy(2), round(EMBER_BUDDY_SILENT_ROUNDS_BEFORE_SKIP - 1), later),
            EmberProxyAskExpiry::Skipped,
            "said once, by the round that has it skipped"
        );
    }

    /// A dropped endorsement stays dropped until the buddy signs another, and
    /// asks for that one are paced even though each is answered.
    #[test]
    fn a_dropped_endorsement_stays_dropped_until_replaced() {
        let mut pacer = EmberProxyBuddyPacer::default();
        let now = std::time::Instant::now();
        let (old, new) = ([1u8; 64], [2u8; 64]);
        pacer.drop_endorsement(buddy(1), old, 1_000);
        assert!(pacer.endorsement_dropped(&buddy(1), &old));
        assert!(!pacer.endorsement_dropped(&buddy(1), &new));
        assert!(!pacer.endorsement_dropped(&buddy(2), &old));

        pacer.forget_replaced_endorsements(500, |_| Some(old));
        assert!(pacer.has_dropped_endorsement(&buddy(1)), "still the one held");
        pacer.forget_replaced_endorsements(500, |_| Some(new));
        assert!(!pacer.has_dropped_endorsement(&buddy(1)), "replaced");
        pacer.drop_endorsement(buddy(1), old, 1_000);
        pacer.forget_replaced_endorsements(1_000, |_| Some(old));
        assert!(!pacer.has_dropped_endorsement(&buddy(1)), "lapsed");

        assert!(pacer.may_reask(&buddy(1), now));
        pacer.note_reasked(buddy(1), now);
        assert!(!pacer.may_reask(&buddy(1), now + EMBER_BUDDY_REASK / 2));
        assert!(pacer.may_reask(&buddy(1), now + EMBER_BUDDY_REASK));
        pacer.prune(now + EMBER_BUDDY_REASK / 2);
        assert!(!pacer.may_reask(&buddy(1), now + EMBER_BUDDY_REASK / 2), "kept while it paces");
    }

    /// Forwards for other publishers stop at their own share of a storer's
    /// budget, leaving the rest to our records, and never exceed what the
    /// shared window still has.
    #[test]
    fn forwards_have_a_share_of_their_own_at_each_storer() {
        let mut publisher = EmberBatchPublisher::default();
        let now = std::time::Instant::now();
        let storer = contact(1).node_id;
        let share = EMBER_FORWARDED_RECORDS_PER_PEER_PER_MIN as usize;
        let pace = EMBER_STORE_RECORDS_PER_PEER_PER_MIN;
        assert_eq!(publisher.forwarded_allowance(storer, now, pace), share);
        for _ in 0..share {
            publisher.note_forwarded(storer, now);
            publisher.note_records_sent(storer, now, 1);
        }
        assert_eq!(publisher.forwarded_allowance(storer, now, pace), 0);
        assert_eq!(
            publisher.record_allowance(storer, now, pace),
            pace as usize - share,
            "our own records keep the rest"
        );
        assert_eq!(publisher.forwarded_allowance(contact(2).node_id, now, pace), share);

        let busy = contact(3).node_id;
        publisher.note_records_sent(busy, now, pace as usize - 2);
        assert_eq!(publisher.forwarded_allowance(busy, now, pace), 2, "bounded by the shared window");

        publisher.prune_sent_window(now + std::time::Duration::from_secs(300));
        assert!(publisher.forwarded_window.is_empty());
    }

    /// A peer is paced at four-fifths of what it advertises, the strictest
    /// tier's pace when it advertises nothing, and never past the ceiling.
    #[test]
    fn a_peer_is_paced_under_the_budget_it_advertises() {
        use ember::dht::scale::NetworkScale;
        assert_eq!(ember_store_pace(None), EMBER_STORE_RECORDS_PER_PEER_PER_MIN);
        assert_eq!(
            ember_store_pace(Some(NetworkScale::Established.max_stores_per_minute() as u16)),
            EMBER_STORE_RECORDS_PER_PEER_PER_MIN,
            "the default is exactly the strictest tier's pace"
        );
        assert_eq!(ember_store_pace(Some(NetworkScale::Small.max_stores_per_minute() as u16)), 160);
        assert_eq!(
            ember_store_pace(Some(NetworkScale::Bootstrap.max_stores_per_minute() as u16)),
            EMBER_STORE_RECORDS_PER_PEER_PER_MIN_MAX
        );
        assert_eq!(ember_store_pace(Some(u16::MAX)), EMBER_STORE_RECORDS_PER_PEER_PER_MIN_MAX);
        assert_eq!(ember_store_pace(Some(1)), 1, "a tighter budget is honoured");
        for scale in [NetworkScale::Bootstrap, NetworkScale::Small, NetworkScale::Established] {
            assert!(ember_store_pace(Some(scale.max_stores_per_minute() as u16)) < scale.max_stores_per_minute());
        }

        let mut publisher = EmberBatchPublisher::default();
        let now = std::time::Instant::now();
        let node = contact(1).node_id;
        publisher.note_records_sent(node, now, 100);
        assert_eq!(publisher.record_allowance(node, now, EMBER_STORE_RECORDS_PER_PEER_PER_MIN), 0);
        assert_eq!(publisher.record_allowance(node, now, 160), 60);
    }

    /// A node never advertises more than its gate enforces, and advertises the
    /// tighter tier a third of the way ahead of enforcing it.
    #[test]
    fn a_node_advertises_no_more_than_it_enforces_and_tightens_early() {
        use ember::dht::scale::NetworkScale;
        for verified in 0..400 {
            let enforced = NetworkScale::from_contacts(verified).max_stores_per_minute();
            let advertised = u32::from(ember_advertised_store_budget(verified).expect("fits a u16"));
            assert!(advertised <= enforced, "{verified} contacts: {advertised} advertised, {enforced} enforced");
        }
        let small = NetworkScale::Small.max_stores_per_minute() as u16;
        let established = NetworkScale::Established.max_stores_per_minute() as u16;
        assert_eq!(ember_advertised_store_budget(0), Some(small), "never the bootstrap tier");
        assert_eq!(ember_advertised_store_budget(30), Some(small));
        assert_eq!(ember_advertised_store_budget(59), Some(small));
        assert_eq!(ember_advertised_store_budget(60), Some(established), "ahead of the tier at 80");
        assert_eq!(ember_advertised_store_budget(79), Some(established));
    }

    /// A peer's advertised budget is trusted while it answers: one batch left
    /// unacked a flush after it went out drops the peer to the default pace at
    /// once, without waiting for the batch to expire.
    #[test]
    fn a_peer_with_an_overdue_batch_is_paced_at_the_default() {
        let now = std::time::Instant::now();
        let node = contact(1).node_id;
        let mut publisher = EmberBatchPublisher::default();
        assert_eq!(publisher.pace_for(node, Some(200), now), 160);
        assert_eq!(publisher.pace_for(node, None, now), EMBER_STORE_RECORDS_PER_PEER_PER_MIN);

        publisher.in_flight.insert(
            1,
            EmberBatchInFlight {
                node_id: node,
                records: vec![reference(1, EmberPublishKind::Keyword, 1)],
                deadline: ember_batch_ack_deadline(now, false),
                silence_from: None,
                voided: 0,
            },
        );
        assert_eq!(publisher.pace_for(node, Some(200), now), 160, "just sent");
        let later = now + EMBER_FLUSH_INTERVAL;
        assert_eq!(publisher.pace_for(node, Some(200), later), EMBER_STORE_RECORDS_PER_PEER_PER_MIN);
        assert_eq!(publisher.pace_for(contact(2).node_id, Some(200), later), 160, "only that peer");

        // Behind a handshake the same wait is not yet a missing ack.
        publisher.in_flight.get_mut(&1).unwrap().deadline = ember_batch_ack_deadline(now, true);
        assert_eq!(publisher.pace_for(node, Some(200), later), 160);
    }

    /// An offer's ack is honoured only from the node it went to, hands back
    /// exactly the entries it asked for, and an offer never answered returns
    /// its records rather than losing them.
    #[test]
    fn an_offer_hands_back_what_its_storer_wants() {
        let now = std::time::Instant::now();
        let queued = |key: u8| EmberQueuedRecord {
            reference: reference(key, EmberPublishKind::Replication, key),
            record: record(key),
            queued_at: now,
        };
        let storer = contact(1);
        let mut offers = EmberOfferQueue::default();
        for key in 0..4 {
            assert!(offers.enqueue(&storer, queued(key)));
        }
        assert_eq!(offers.destinations(), vec![storer.node_id]);
        let (to, records) = offers.take(&storer.node_id).expect("queued");
        assert_eq!(records.len(), 4);
        assert!(offers.is_empty());
        assert_eq!(ember_offer_entry(&records[2].record).key, [2; 16]);

        offers.note_sent(9, &to, records, now + EMBER_BATCH_ACK_TIMEOUT, 100);
        assert!(offers.note_ack(9, 0b1010, contact(2).node_id).is_none(), "another node");
        assert!(offers.note_ack(8, 0b1010, storer.node_id).is_none(), "another offer");
        let (back_to, wanted, offered) = offers.note_ack(9, 0b1010, storer.node_id).expect("answered");
        assert_eq!(back_to.node_id, storer.node_id);
        assert_eq!(offered, 4);
        assert_eq!(wanted.iter().map(|q| q.reference.key[0]).collect::<Vec<_>>(), vec![1, 3]);
        assert!(offers.note_ack(9, 0b1010, storer.node_id).is_none(), "answered once");

        let (_, mut again) = {
            offers.enqueue(&storer, queued(7));
            offers.take(&storer.node_id).unwrap()
        };
        offers.note_sent(10, &storer, std::mem::take(&mut again), now, 200);
        assert_eq!(offers.expire(now).len(), 1, "a lost offer returns its records");
        assert!(offers.is_empty());
        assert_eq!(
            offers.take_unanswered_peers(),
            HashMap::from([(storer.node_id, 200)]),
            "and names its storer, with when it went out"
        );
        assert!(offers.take_unanswered_peers().is_empty(), "once");

        let tail: Vec<_> = (0..EMBER_MAX_CARRY_OVER_PER_PEER + 3).map(|i| queued(i as u8)).collect();
        assert_eq!(offers.carry_over(&storer, tail).len(), 3);
    }

    /// A batch that times out names its peer once, so the caller can stop
    /// trusting the budget that peer advertised.
    #[test]
    fn an_expired_batch_names_the_peer_that_left_it_unanswered() {
        let now = std::time::Instant::now();
        let mut publisher = EmberBatchPublisher::default();
        for (rid, id, deadline) in [(1, 1, now), (2, 1, now), (3, 2, now + EMBER_BATCH_ACK_TIMEOUT)] {
            publisher.in_flight.insert(
                rid,
                EmberBatchInFlight {
                    node_id: contact(id).node_id,
                    records: vec![reference(id, EmberPublishKind::Keyword, id)],
                    deadline,
                    silence_from: None,
                    voided: 0,
                },
            );
        }
        assert_eq!(publisher.expire(now).len(), 2);
        assert_eq!(publisher.take_unanswered_peers(), HashSet::from([contact(1).node_id]));
        assert!(publisher.take_unanswered_peers().is_empty(), "taken once");
    }

    /// A batch no ack came for counts against the session from when it was
    /// sent, however long it was given for a handshake. One to a storer that had
    /// not stated its budget does not count: it may have been dropped as over.
    #[test]
    fn only_a_batch_within_a_stated_budget_is_silence() {
        let sent = std::time::Instant::now();
        let deadline = ember_batch_ack_deadline(sent, true);
        let mut publisher = EmberBatchPublisher::default();
        for (rid, id, silence_from) in [(1, 1, Some(sent)), (2, 2, None)] {
            publisher.in_flight.insert(
                rid,
                EmberBatchInFlight {
                    node_id: contact(id).node_id,
                    silence_from,
                    records: vec![reference(id, EmberPublishKind::Keyword, id)],
                    deadline,
                    voided: 0,
                },
            );
        }
        assert!(publisher.unheard(sent + EMBER_BATCH_ACK_TIMEOUT).is_empty(), "both still have time");
        assert_eq!(publisher.unheard(deadline), vec![(contact(1).node_id, sent)]);
        assert_eq!(publisher.expire(deadline).len(), 2, "the records of both are given up all the same");
    }

    /// One lapsed burst may be a lost frame, two in a row with no ack between
    /// them mean the node has left, and so does an eviction at once. Any ack
    /// clears it.
    #[test]
    fn a_node_is_gone_after_two_unanswered_rounds_or_an_eviction() {
        let now = std::time::Instant::now();
        let mut publisher = EmberBatchPublisher::default();
        publisher.note_heard(chrono::Utc::now().timestamp());
        let node = contact(1).node_id;
        let send = |publisher: &mut EmberBatchPublisher, rid: u32| {
            publisher.in_flight.insert(
                rid,
                EmberBatchInFlight {
                    node_id: node,
                    records: vec![reference(1, EmberPublishKind::Source, 1)],
                    deadline: now,
                    silence_from: None,
                    voided: 0,
                },
            );
        };
        send(&mut publisher, 1);
        send(&mut publisher, 2);
        publisher.expire(now);
        assert_eq!(publisher.gone_since(&node), None, "two batches of one round are one miss");

        send(&mut publisher, 3);
        publisher.note_ack(3, 0b1, node);
        send(&mut publisher, 4);
        publisher.expire(now);
        assert_eq!(publisher.gone_since(&node), None, "it answered in between");

        send(&mut publisher, 5);
        publisher.expire(now);
        let since = publisher.gone_since(&node).expect("a second round unanswered");
        assert!(since <= chrono::Utc::now().timestamp() - EMBER_BATCH_ACK_TIMEOUT.as_secs() as i64);
        send(&mut publisher, 6);
        publisher.note_ack(6, 0b0, node);
        assert_eq!(publisher.gone_since(&node), None, "refusing a record is still answering");

        publisher.note_gone(node, 1_000);
        assert_eq!(publisher.gone_since(&node), Some(1_000));
        publisher.prune_gone(1_001);
        assert!(!publisher.any_gone());
    }

    /// While nobody at all is heard from, silence is our own connection's: it
    /// counts against no storer, an eviction does not either, and a miss from
    /// before it does not add up with one from after.
    #[test]
    fn our_own_outage_takes_no_storer_for_gone() {
        let now = std::time::Instant::now();
        let unix = chrono::Utc::now().timestamp();
        let mut publisher = EmberBatchPublisher::default();
        let node = contact(1).node_id;
        let mut rid = 0;
        let mut lapse = |publisher: &mut EmberBatchPublisher| {
            rid += 1;
            publisher.in_flight.insert(
                rid,
                EmberBatchInFlight {
                    node_id: node,
                    silence_from: None,
                    records: vec![reference(1, EmberPublishKind::Source, 1)],
                    deadline: now,
                    voided: 0,
                },
            );
            assert_eq!(publisher.expire(now).len(), 1, "the record is given back either way");
        };
        let before_the_batch = unix - 2 * EMBER_BATCH_ACK_TIMEOUT.as_secs() as i64;

        publisher.note_heard(before_the_batch);
        assert!(publisher.nobody_heard(unix), "nor is it held against a file");
        for _ in 0..3 {
            lapse(&mut publisher);
        }
        publisher.note_gone(contact(2).node_id, unix);
        assert!(!publisher.any_gone());

        publisher.note_heard(unix);
        assert!(!publisher.nobody_heard(unix));
        lapse(&mut publisher);
        publisher.note_heard(before_the_batch);
        lapse(&mut publisher);
        publisher.note_heard(unix);
        lapse(&mut publisher);
        assert_eq!(publisher.gone_since(&node), None, "the outage came between the two");
        lapse(&mut publisher);
        assert!(publisher.gone_since(&node).is_some(), "two in a row while others answer");

        // Known gone from before an outage, it stays so.
        publisher.note_heard(before_the_batch);
        lapse(&mut publisher);
        assert!(publisher.gone_since(&node).is_some());
    }

    /// The heartbeat's failures are told apart: our records from replicated
    /// ones, a target set that missed from a storer with no room, and what is
    /// left over is what no storer answered.
    #[test]
    fn failed_stores_are_split_by_whose_record_and_why() {
        use ember::dht::messages::StoreRefusal;
        let mut pass = EmberPublishPassStats::default();
        pass.stores_of(EmberPublishKind::Source).placed += 1;
        pass.stores_of(EmberPublishKind::Keyword).note_refusal(Some(StoreRefusal::NotResponsible));
        pass.stores_of(EmberPublishKind::Keyword).note_refusal(None);
        pass.stores_of(EmberPublishKind::Replication).note_refusal(Some(StoreRefusal::Stale));
        pass.single_stores.unanswered = 3;
        assert_eq!(pass.own_stores, EmberStoreTally { placed: 1, not_closest: 1, refused: 1 });
        assert_eq!(pass.replicated_stores, EmberStoreTally { placed: 0, not_closest: 0, refused: 1 });
        assert_eq!(pass.own_stores.to_string(), "1 placed, 1 not closest, 1 refused");
        assert_eq!(pass.lost_in_batches(10), 4);
        assert_eq!(pass.lost_in_batches(0), 0, "never negative");
    }

    /// A full refusal is remembered per storer and key — per file too, where
    /// the storer still takes refreshes of the records it holds under that
    /// key — for as long as it was given for, and the memory is bounded however
    /// many arrive.
    #[test]
    fn full_refusals_are_remembered_per_storer_and_key() {
        use ember::dht::messages::StoreRefusal;
        let hour = std::time::Duration::from_secs(3600);
        let (source_ttl, keyword_ttl) = (hour * 6, hour * 24);
        let (a, b) = (contact(1).node_id, contact(2).node_id);
        let source = reference(0xAA, EmberPublishKind::Source, 0x11);
        let keyword = reference(0xAA, EmberPublishKind::Keyword, 0x22);
        let full = |reference, refusal| ember_full_refusal(a, reference, refusal, source_ttl, keyword_ttl);
        assert_eq!(full(source, Some(StoreRefusal::StoreFull)), Some(((a, [0x11; 16], None), source_ttl)));
        assert_eq!(full(source, Some(StoreRefusal::KeyFull)), Some(((a, [0x11; 16], None), source_ttl)));
        assert_eq!(full(keyword, Some(StoreRefusal::StoreFull)), Some(((a, [0x22; 16], None), keyword_ttl)));
        assert_eq!(
            full(keyword, Some(StoreRefusal::PublisherFull)),
            Some(((a, [0x22; 16], Some([0xAA; 16])), keyword_ttl)),
            "our other files under that word are still refreshed there"
        );
        assert_eq!(full(keyword, Some(StoreRefusal::KeyFull)).map(|(scope, _)| scope.2), Some(Some([0xAA; 16])));
        assert_eq!(full(keyword, Some(StoreRefusal::NotResponsible)), None);
        assert_eq!(full(keyword, Some(StoreRefusal::Stale)), None);
        assert_eq!(full(keyword, None), None, "a timeout says nothing about room");
        let replicated = reference(0xAA, EmberPublishKind::Replication, 0x22);
        assert_eq!(full(replicated, Some(StoreRefusal::StoreFull)), None);

        let now = std::time::Instant::now();
        let (file, other) = ([0xAA; 16], [0xBB; 16]);
        let mut refusals = EmberStorerRefusals::default();
        refusals.note((a, [7; 16], None), now + hour);
        assert!(refusals.refuses(&a, &[7; 16], &file, now));
        assert!(refusals.refuses(&a, &[7; 16], &other, now), "the whole key");
        assert!(!refusals.refuses(&b, &[7; 16], &file, now), "another storer may have room");
        assert!(!refusals.refuses(&a, &[8; 16], &file, now), "and this one may hold another key");
        assert!(!refusals.refuses(&a, &[7; 16], &file, now + hour), "it lapses");

        refusals.note((a, [9; 16], Some(file)), now + hour);
        assert!(refusals.refuses(&a, &[9; 16], &file, now));
        assert!(!refusals.refuses(&a, &[9; 16], &other, now), "only the file refused");

        refusals.note((a, [7; 16], None), now + hour * 2);
        refusals.prune(now + hour);
        assert!(refusals.refuses(&a, &[7; 16], &file, now + hour), "noted again, held again");
        assert_eq!(refusals.len(), 1);
        refusals.prune(now + hour * 2);
        assert_eq!(refusals.len(), 0);

        for i in 0..EMBER_STORER_REFUSALS_MAX as u32 + 10 {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&i.to_le_bytes());
            refusals.note((a, key, None), now + hour);
        }
        assert_eq!(refusals.len(), EMBER_STORER_REFUSALS_MAX);
        assert!(!refusals.refuses(&a, &[0; 16], &file, now), "the oldest made room");
        let mut newest = [0u8; 16];
        newest[..4].copy_from_slice(&(EMBER_STORER_REFUSALS_MAX as u32 + 9).to_le_bytes());
        assert!(refusals.refuses(&a, &newest, &file, now));
    }

    #[test]
    fn drop_destinations_returns_the_refused_peers_records_and_keeps_the_rest() {
        let mut publisher = EmberBatchPublisher::default();
        let targets = [contact(1), contact(2), contact(3)];
        for key in 0u8..2 {
            assert!(publisher.enqueue(
                &targets,
                reference(0xAA, EmberPublishKind::Keyword, key),
                record(key)
            ));
        }
        assert_eq!(publisher.queued_count, 6);

        let blocked = contact(2).addr;
        let dropped = publisher.drop_destinations(|c| c.addr == blocked);
        assert_eq!(dropped.len(), 2);
        assert!(dropped
            .iter()
            .all(|q| q.reference.file_hash == [0xAA; 16]));
        assert_eq!(publisher.queued_count, 4);
        assert!(!publisher.queued.contains_key(&contact(2).node_id));
        // The other replicas still carry the record, which is what tells the
        // caller not to hand it back to the schedule yet.
        assert!(publisher.record_still_outstanding(reference(0xAA, EmberPublishKind::Keyword, 0)));

        assert!(publisher.drop_destinations(|_| false).is_empty());
        assert_eq!(publisher.queued_count, 4);
    }

    /// The batch publisher against a plain model of it, through any sequence
    /// of what a tick, a flush, acks and timeouts do: each destination holds
    /// exactly the records the model says, in its order; the running count is
    /// the sum; nothing is left queued empty; and what is outstanding is the
    /// queued records with the live ones in flight. Flushes are done the way
    /// `flush_ember_batch_publish` does them, on the same fields.
    #[test]
    fn batch_publisher_invariants_hold() {
        use rand::Rng;
        type Model = HashMap<ember::dht::EmberNodeId, Vec<EmberRecordRef>>;
        const KINDS: [EmberPublishKind; 3] =
            [EmberPublishKind::Keyword, EmberPublishKind::Source, EmberPublishKind::Replication];
        let mut rng = crate::fuzz::rng(0xBA7C_4ED0);
        let pick_ref = |rng: &mut rand::rngs::StdRng| {
            reference(rng.gen_range(0..6), KINDS[rng.gen_range(0..3)], rng.gen_range(0..4))
        };
        for round in 0..crate::fuzz::rounds(40) {
            let start = std::time::Instant::now();
            let mut publisher = EmberBatchPublisher::default();
            let mut queued: Model = HashMap::new();
            let mut in_flight: HashMap<u32, (ember::dht::EmberNodeId, Vec<EmberRecordRef>, u64, std::time::Instant)> =
                HashMap::new();
            let mut next_request = 0u32;
            let live = |records: &[EmberRecordRef], voided: u64| {
                records
                    .iter()
                    .enumerate()
                    .filter(move |(i, _)| voided & (1u64 << i) == 0)
                    .map(|(_, r)| *r)
                    .collect::<Vec<_>>()
            };
            for step in 0..300 {
                match rng.gen_range(0..10) {
                    0..=3 => {
                        let mut ids: Vec<u8> = (1..=6).collect();
                        ids.retain(|_| rng.gen_bool(0.4));
                        let targets: Vec<_> = ids.iter().map(|id| contact(*id)).collect();
                        let r = pick_ref(&mut rng);
                        let fits = !targets.is_empty()
                            && queued.values().map(Vec::len).sum::<usize>() + targets.len() <= EMBER_BATCH_QUEUE_MAX;
                        assert_eq!(publisher.enqueue(&targets, r, record(r.key[0])), fits);
                        if fits {
                            for t in &targets {
                                queued.entry(t.node_id).or_default().push(r);
                            }
                        }
                    }
                    4 => {
                        let Some(node) = queued.keys().nth(rng.gen_range(0..queued.len().max(1))).copied() else {
                            continue;
                        };
                        let (held_contact, mut held) = publisher.queued.remove(&node).expect("queued");
                        publisher.queued_count -= held.len();
                        let model = queued.remove(&node).unwrap();
                        let sent = rng.gen_range(0..=held.len().min(64));
                        let tail = held.split_off(sent);
                        if !held.is_empty() {
                            let records: Vec<_> = held.iter().map(|q| q.reference).collect();
                            let deadline = start + std::time::Duration::from_secs(rng.gen_range(1..90));
                            publisher.in_flight.insert(
                                next_request,
                                EmberBatchInFlight {
                                    node_id: node,
                                    silence_from: None,
                                    records: records.clone(),
                                    deadline,
                                    voided: 0,
                                },
                            );
                            in_flight.insert(next_request, (node, records, 0, deadline));
                            next_request += 1;
                        }
                        // Work queued for it while the flush held its records.
                        for _ in 0..rng.gen_range(0..3) {
                            let r = pick_ref(&mut rng);
                            assert!(publisher.enqueue(std::slice::from_ref(&held_contact), r, record(r.key[0])));
                            queued.entry(node).or_default().push(r);
                        }
                        let since = queued.remove(&node).unwrap_or_default();
                        let room = EMBER_MAX_CARRY_OVER_PER_PEER.saturating_sub(since.len());
                        let mut kept = model[sent..].to_vec();
                        let expect_dropped = kept.split_off(kept.len().min(room));
                        let dropped = publisher.carry_over(node, &held_contact, tail);
                        assert_eq!(dropped.iter().map(|q| q.reference).collect::<Vec<_>>(), expect_dropped);
                        kept.extend(since);
                        if !kept.is_empty() {
                            queued.insert(node, kept);
                        }
                    }
                    5 => {
                        let request = rng.gen_range(0..next_request.max(1));
                        let accepted: u64 = rng.r#gen();
                        let truthful = rng.gen_bool(0.8);
                        let from = match in_flight.get(&request) {
                            Some((node, ..)) if truthful => *node,
                            _ => contact(rng.gen_range(1..=6)).node_id,
                        };
                        let outcome = publisher.note_ack(request, accepted, from);
                        let (mut placed, mut refused) = (Vec::new(), Vec::new());
                        if in_flight.get(&request).is_some_and(|(node, ..)| *node == from) {
                            let (_, records, voided, _) = in_flight.remove(&request).unwrap();
                            for (i, r) in records.iter().enumerate() {
                                if voided & (1u64 << i) != 0 {
                                    continue;
                                }
                                if accepted & (1u64 << i) != 0 { placed.push(*r) } else { refused.push(*r) }
                            }
                        }
                        assert_eq!((outcome.placed, outcome.refused.clone()), (placed, refused.clone()));
                        assert_eq!(outcome.refusals.len(), refused.len());
                    }
                    6 => {
                        let now = start + std::time::Duration::from_secs(rng.gen_range(0..100));
                        let mut abandoned = publisher.expire(now);
                        let mut expected = Vec::new();
                        in_flight.retain(|_, (_, records, voided, deadline)| {
                            let keep = now < *deadline;
                            if !keep {
                                expected.extend(live(records, *voided));
                            }
                            keep
                        });
                        abandoned.sort_by_key(|r| (r.file_hash, r.key, r.kind as u8));
                        expected.sort_by_key(|r| (r.file_hash, r.key, r.kind as u8));
                        assert_eq!(abandoned, expected);
                    }
                    7 => {
                        let kind = KINDS[rng.gen_range(0..3)];
                        if rng.gen_bool(0.5) {
                            publisher.void_in_flight_kind(kind);
                            for (_, records, voided, _) in in_flight.values_mut() {
                                for (i, r) in records.iter().enumerate() {
                                    if r.kind == kind {
                                        *voided |= 1u64 << i;
                                    }
                                }
                            }
                        } else {
                            let before: usize = queued.values().map(Vec::len).sum();
                            queued.values_mut().for_each(|records| records.retain(|r| r.kind != kind));
                            queued.retain(|_, records| !records.is_empty());
                            let after: usize = queued.values().map(Vec::len).sum();
                            assert_eq!(publisher.drop_kind(kind), before - after);
                        }
                    }
                    8 => {
                        let files: HashSet<[u8; 16]> = (0..rng.gen_range(0..3)).map(|_| [rng.gen_range(0..6u8); 16]).collect();
                        let before: usize = queued.values().map(Vec::len).sum();
                        queued.values_mut().for_each(|records| records.retain(|r| !files.contains(&r.file_hash)));
                        queued.retain(|_, records| !records.is_empty());
                        let after: usize = queued.values().map(Vec::len).sum();
                        assert_eq!(publisher.drop_files(&files), before - after);
                    }
                    _ => {
                        if rng.gen_bool(0.5) {
                            let blocked: HashSet<u8> = (0..rng.gen_range(0..3)).map(|_| rng.gen_range(1..=6)).collect();
                            let mut dropped: Vec<_> = publisher
                                .drop_destinations(|c| blocked.iter().any(|id| c.node_id == contact(*id).node_id))
                                .into_iter()
                                .map(|q| q.reference)
                                .collect();
                            let mut expected: Vec<_> = blocked
                                .iter()
                                .filter_map(|id| queued.remove(&contact(*id).node_id))
                                .flatten()
                                .collect();
                            dropped.sort_by_key(|r| (r.file_hash, r.key, r.kind as u8));
                            expected.sort_by_key(|r| (r.file_hash, r.key, r.kind as u8));
                            assert_eq!(dropped, expected);
                        } else if rng.gen_bool(0.2) {
                            let all: usize = queued.values().map(Vec::len).sum();
                            let gone = publisher.expire_queued(std::time::Instant::now() + EMBER_QUEUED_RECORD_TTL);
                            assert_eq!(gone.len(), all, "everything queued is a whole TTL old by then");
                            queued.clear();
                        } else {
                            assert!(publisher.expire_queued(std::time::Instant::now()).is_empty());
                        }
                    }
                }

                let at = |what: &str| format!("round {round}, step {step}: {what}");
                assert_eq!(publisher.queued_count, queued.values().map(Vec::len).sum::<usize>(), "{}", at("count"));
                assert!(publisher.queued.values().all(|(_, records)| !records.is_empty()), "{}", at("an empty destination"));
                let held: Model = publisher
                    .queued
                    .iter()
                    .map(|(node, (_, records))| (*node, records.iter().map(|q| q.reference).collect()))
                    .collect();
                assert_eq!(held, queued, "{}", at("what each destination holds"));
                let flying: HashMap<u32, Vec<EmberRecordRef>> =
                    publisher.in_flight.iter().map(|(id, b)| (*id, live(&b.records, b.voided))).collect();
                let modelled: HashMap<u32, Vec<EmberRecordRef>> =
                    in_flight.iter().map(|(id, (_, records, voided, _))| (*id, live(records, *voided))).collect();
                assert_eq!(flying, modelled, "{}", at("what is in flight"));
                let outstanding: HashSet<EmberRecordRef> =
                    queued.values().flatten().copied().chain(modelled.values().flatten().copied()).collect();
                assert_eq!(publisher.outstanding_records(), outstanding, "{}", at("what is outstanding"));
                for _ in 0..4 {
                    let r = pick_ref(&mut rng);
                    assert_eq!(publisher.record_still_outstanding(r), outstanding.contains(&r), "{}", at("one record"));
                }
            }
        }
    }
}
