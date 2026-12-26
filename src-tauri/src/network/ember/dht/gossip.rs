//! Whether a peer's introductions are worth spending a probe on.
//!
//! Gossip is the overlay's main source of contacts and the one input nothing
//! prices. The routing table's diversity caps are keyed on address and /24, so
//! a keypair buys no bucket share on its own — but *naming* a contact is free
//! and unscored, so a peer can hand out addresses that never answer, forever,
//! at the cost of one frame. Each name costs us a probe: a datagram, usually a
//! Noise handshake behind it, and a slot in the in-flight ping map that a real
//! lead then cannot have. One `FOUND_NODE` carries up to
//! [`MAX_CONTACTS_PER_RESPONSE`](super::MAX_CONTACTS_PER_RESPONSE) of them.
//!
//! This tracks, per introducer, how many of the leads we actually probed went
//! on to answer, and trickles the probes for one whose leads almost never do.
//!
//! An introducer is the /24 (IPv6 /48) its frames come from, not its node id.
//! A keypair is free, so a record kept per key was wiped by the next one and a
//! rationed peer was back to fully funded at the cost of a key generation. The
//! address is what the table's own caps charge, and the one thing a peer
//! cannot mint.
//!
//! Three properties are deliberate, because each is a way this could do more
//! harm than the problem it addresses:
//!
//! - **An introducer with no record is trusted.** The first contacts a node
//!   ever hears about arrive this way, so a scheme that has to earn trust
//!   before it grants any closes the only door in.
//! - **It never refuses a contact.** Only probing is rationed. The table's own
//!   caps decide what may hold a slot, and a lead that answers is worth having
//!   however it arrived — this only declines to keep paying to find out.
//! - **A rationed introducer still gets sampled.** One lead in
//!   [`NOISY_SAMPLE_EVERY`] is probed regardless, so a peer whose contacts went
//!   dark during a netsplit recovers on its own instead of being written off
//!   for the life of the process. Counting tallies also decay, so old
//!   behaviour cannot pin the verdict.
//!
//! The caller decides *when* to consult this at all, and must not while its
//! own table is starved: a node with nothing has to try everything, since
//! probing junk costs only bandwidth while failing to join costs the overlay.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use super::{subnet_key_of, EmberNodeId};

/// Probed leads an introducer must have resolved before its record decides
/// anything. Below this, one unlucky netsplit — or a single peer that went
/// offline between being named and being probed — would be the whole sample.
const MIN_SAMPLE: u32 = 8;

/// The answered share an introducer has to beat, as a reciprocal: one lead in
/// `ANSWER_RATE_FLOOR` answering is enough to stay funded.
///
/// Deliberately far below what an honest peer achieves. Gossip is *expected*
/// to be lossy — contacts churn, and a peer's table is a snapshot of who
/// answered *it* minutes ago — so the floor is set to catch an introducer whose
/// leads are essentially never real, not to grade table freshness.
const ANSWER_RATE_FLOOR: u32 = 8;

/// While an introducer is below the floor, one lead in this many is still
/// probed. This is what makes the verdict recoverable: at the floor's own
/// ratio, a reformed introducer is back to fully funded within a handful of
/// leads.
const NOISY_SAMPLE_EVERY: u32 = 8;

/// Resolved leads after which both tallies are halved, so a record reflects
/// recent behaviour rather than the whole session. Halving keeps the ratio
/// while letting new outcomes move it.
const DECAY_AFTER: u32 = 64;

/// Introducers tracked at once. Past this the least recently heard from are
/// dropped, which only forgives them.
const MAX_INTRODUCERS: usize = 512;

/// Leads awaiting an outcome. A probe resolves in seconds, so this is far
/// above steady state; it exists so a peer naming contacts faster than we
/// probe them cannot grow the map.
const MAX_PENDING_LEADS: usize = 1024;

/// How long a probed lead may sit unresolved before it is forgotten rather
/// than counted either way. The ping sweep resolves these within its own
/// timeout; this is the backstop for a probe that never reached the sweep at
/// all, and forgetting is the neutral outcome.
const PENDING_TTL: Duration = Duration::from_secs(300);

/// How long a lead that let a probe go unanswered is not probed again on a
/// further mention at the same address.
///
/// A node that has gone is still named by every peer that has not yet noticed,
/// for about as long as this. The liveness pass still tries it meanwhile if the
/// table kept it, so one lost datagram costs a real node a minute, not this.
const SILENT_LEAD_REST: Duration = Duration::from_secs(600);

/// How long an introducer's record outlives its last lead.
const INTRODUCER_TTL: Duration = Duration::from_secs(3600);

/// The least time between two `ANNOUNCE_PEER`s from one network whose leads
/// are probed on arrival.
///
/// An announce is unsolicited, so nothing else bounds how often a peer sends
/// one, and each carries a full contact list of addresses it chose. Honest
/// peers announce to us at most once per 60-second maintenance cycle, so this
/// still lets three of them share a /24. Leads from an announce past the limit
/// are kept all the same and wait for the next liveness tick.
const ANNOUNCE_PROBE_INTERVAL: Duration = Duration::from_secs(20);

/// One introducer's record.
#[derive(Debug, Clone, Copy)]
struct Introducer {
    /// Leads it named that we probed and that answered.
    answered: u32,
    /// Leads it named that we probed and that never answered.
    silent: u32,
    /// Leads skipped since it was last allowed one, driving
    /// [`NOISY_SAMPLE_EVERY`].
    skipped: u32,
    /// Last time one of its leads was probed, for eviction.
    seen: Instant,
}

impl Introducer {
    fn new(now: Instant) -> Self {
        Self {
            answered: 0,
            silent: 0,
            skipped: 0,
            seen: now,
        }
    }

    fn resolved(&self) -> u32 {
        self.answered.saturating_add(self.silent)
    }

    /// Whether its leads have earned a full probe budget. `true` while the
    /// sample is too small to say, which is what keeps a cold join open.
    fn funded(&self) -> bool {
        let resolved = self.resolved();
        resolved < MIN_SAMPLE || self.answered.saturating_mul(ANSWER_RATE_FLOOR) >= resolved
    }

    fn decay(&mut self) {
        if self.resolved() >= DECAY_AFTER {
            self.answered /= 2;
            self.silent /= 2;
        }
    }
}

/// A probed lead, waiting to answer or time out.
#[derive(Debug, Clone, Copy)]
struct PendingLead {
    introducer: u64,
    /// The address the introducer named and the probe went to. The claim is
    /// that *this* address is the node, so only a frame from it settles the
    /// lead in the introducer's favour — the same ID speaking from elsewhere
    /// says nothing about the address it was named at.
    addr: SocketAddr,
    probed_at: Instant,
}

/// Per-introducer gossip reputation. See the module docs.
#[derive(Debug, Default)]
pub struct GossipReputation {
    /// Keyed on [`subnet_key_of`] the introducer's address.
    introducers: HashMap<u64, Introducer>,
    /// When each network last had an `ANNOUNCE_PEER`'s leads probed on
    /// arrival. See [`Self::take_announce_probes`].
    announces: HashMap<u64, Instant>,
    /// Leads probed on someone's word, keyed by the lead so an answer can find
    /// its introducer. At most one probe per lead is ever in flight — the
    /// caller skips a lead it is already pinging — so one entry per lead is
    /// enough.
    pending: HashMap<EmberNodeId, PendingLead>,
    /// Every `pending` entry with its probe time, ordered by that time, so the
    /// oldest is found from the front. A pair whose time `pending` no longer
    /// holds for that lead is a resolved or re-probed lead, and is skipped.
    pending_order: VecDeque<(EmberNodeId, Instant)>,
    /// Leads whose last probe went unanswered: the address it went to and when.
    /// See [`Self::recently_silent`]. Held under [`MAX_PENDING_LEADS`].
    silent_leads: HashMap<EmberNodeId, (SocketAddr, Instant)>,
}

impl GossipReputation {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether to spend a probe on a lead named in a frame from `introducer`.
    ///
    /// Mutates: refusing is what advances the sampling counter that later lets
    /// one through, so this must be called once per lead actually considered.
    pub fn should_probe(&mut self, introducer: IpAddr) -> bool {
        let Some(record) = self.introducers.get_mut(&subnet_key_of(introducer)) else {
            return true;
        };
        if record.funded() {
            record.skipped = 0;
            return true;
        }
        record.skipped = record.skipped.saturating_add(1);
        if record.skipped >= NOISY_SAMPLE_EVERY {
            record.skipped = 0;
            return true;
        }
        false
    }

    /// Give back the sample [`Self::should_probe`] just granted, because the
    /// probe it was granted for never reached the wire.
    ///
    /// `should_probe` commits its decision as it makes it, so a rationed
    /// introducer whose sampled lead then failed to send — `prepare_outgoing`
    /// returned `Error`, or the datagram did not leave the socket — had its
    /// counter restarted at zero and had to name another `NOISY_SAMPLE_EVERY`
    /// leads before getting a further chance. `Introducer::seen` is only
    /// advanced by `note_probe`, so on that path it never refreshed either, and
    /// the documented recovery property — a reformed introducer is fully funded
    /// again within a handful of leads — did not hold for it.
    ///
    /// Restores the exact prior state: `should_probe` grants a sample only by
    /// incrementing `skipped` to `NOISY_SAMPLE_EVERY` and resetting it, so one
    /// short of the bar is where it was. A funded introducer consumed no
    /// sample and is left alone.
    pub fn refund_probe(&mut self, introducer: IpAddr) {
        let Some(record) = self.introducers.get_mut(&subnet_key_of(introducer)) else {
            return;
        };
        if !record.funded() {
            record.skipped = NOISY_SAMPLE_EVERY.saturating_sub(1);
        }
    }

    /// Note that we have just probed `lead` at `addr` on `introducer`'s word.
    ///
    /// Attribution starts at the probe, not at the naming: a lead we never
    /// probed can never answer, so counting it would charge an introducer for
    /// our own budget running out.
    pub fn note_probe(
        &mut self,
        introducer: IpAddr,
        lead: EmberNodeId,
        addr: SocketAddr,
        now: Instant,
    ) {
        let introducer = subnet_key_of(introducer);
        self.introducers
            .entry(introducer)
            .or_insert_with(|| Introducer::new(now))
            .seen = now;
        // A full map used to mean the newest probe went unattributed, which is
        // the wrong end to shed: attribution is only ever settled by
        // `note_answered` or `note_silent`, so an entry that has been waiting
        // longest is the one closest to being swept out unresolved anyway,
        // while the probe we are recording now is the one whose answer is
        // still to come. Dropping the newest also handed a free pass to
        // whoever filled the map — its later leads escaped being charged.
        if self.pending.len() >= MAX_PENDING_LEADS && !self.pending.contains_key(&lead) {
            while let Some((oldest, at)) = self.pending_order.pop_front() {
                if self.pending.get(&oldest).is_some_and(|p| p.probed_at == at) {
                    self.pending.remove(&oldest);
                    break;
                }
            }
        }
        let replaced = self.pending.insert(
            lead,
            PendingLead {
                introducer,
                addr,
                probed_at: now,
            },
        );
        if replaced.is_none_or(|p| p.probed_at != now) {
            let pos = self.pending_order.partition_point(|(_, at)| *at <= now);
            self.pending_order.insert(pos, (lead, now));
        }
        // Resolved leads leave their pair behind; past twice the cap most of
        // the queue is such pairs, so dropping them keeps this amortised O(1).
        if self.pending_order.len() > 2 * MAX_PENDING_LEADS {
            self.compact_pending_order();
        }
    }

    fn compact_pending_order(&mut self) {
        let pending = &self.pending;
        self.pending_order
            .retain(|(lead, at)| pending.get(lead).is_some_and(|p| p.probed_at == *at));
    }

    /// `lead` spoke to us from `from`. Credits whoever named it, if anyone
    /// still has a claim and `from` is the address the lead was named at.
    ///
    /// A frame from any other address leaves the claim pending, so the probe
    /// still resolves on its own timeout: otherwise an introducer could name
    /// real, active IDs at addresses that go nowhere and be credited whenever
    /// those nodes happened to talk to us.
    pub fn note_answered(&mut self, lead: &EmberNodeId, from: SocketAddr) {
        if self.silent_leads.get(lead).is_some_and(|(addr, _)| *addr == from) {
            self.silent_leads.remove(lead);
        }
        let Some(entry) = self.pending.get(lead).copied().filter(|p| p.addr == from) else {
            return;
        };
        self.pending.remove(lead);
        if let Some(record) = self.introducers.get_mut(&entry.introducer) {
            record.answered = record.answered.saturating_add(1);
            record.decay();
        }
    }

    /// A probed lead never answered from the address it was named at. A no-op
    /// for a lead with no claim pending, so it is safe to call for every
    /// expired probe.
    pub fn note_silent(&mut self, lead: &EmberNodeId) {
        let Some(entry) = self.pending.remove(lead) else {
            return;
        };
        if self.silent_leads.len() >= MAX_PENDING_LEADS && !self.silent_leads.contains_key(lead) {
            let oldest = self.silent_leads.iter().min_by_key(|(_, (_, at))| *at).map(|(id, _)| *id);
            if let Some(oldest) = oldest {
                self.silent_leads.remove(&oldest);
            }
        }
        self.silent_leads.insert(*lead, (entry.addr, entry.probed_at));
        if let Some(record) = self.introducers.get_mut(&entry.introducer) {
            record.silent = record.silent.saturating_add(1);
            record.decay();
        }
    }

    /// Whether a probe of `lead` at `addr` went unanswered within
    /// [`SILENT_LEAD_REST`]. Another address for the same id is a new claim,
    /// which this says nothing about.
    pub fn recently_silent(&self, lead: &EmberNodeId, addr: SocketAddr, now: Instant) -> bool {
        self.silent_leads
            .get(lead)
            .is_some_and(|(at_addr, at)| *at_addr == addr && now.saturating_duration_since(*at) < SILENT_LEAD_REST)
    }

    /// Whether the leads of an `ANNOUNCE_PEER` from `from` are probed on
    /// arrival: once per [`ANNOUNCE_PROBE_INTERVAL`] for each network.
    ///
    /// Mutates: a grant starts the network's interval.
    pub fn take_announce_probes(&mut self, from: IpAddr, now: Instant) -> bool {
        let net = subnet_key_of(from);
        if self
            .announces
            .get(&net)
            .is_some_and(|at| now.saturating_duration_since(*at) < ANNOUNCE_PROBE_INTERVAL)
        {
            return false;
        }
        if self.announces.len() >= MAX_INTRODUCERS && !self.announces.contains_key(&net) {
            self.announces
                .retain(|_, at| now.saturating_duration_since(*at) < ANNOUNCE_PROBE_INTERVAL);
            // Every entry is inside its interval, so the oldest is the
            // nearest to expiring and forgetting it grants one early at most.
            if self.announces.len() >= MAX_INTRODUCERS {
                let oldest = self.announces.iter().min_by_key(|(_, at)| **at).map(|(n, _)| *n);
                if let Some(oldest) = oldest {
                    self.announces.remove(&oldest);
                }
            }
        }
        self.announces.insert(net, now);
        true
    }

    /// Introducers whose leads are currently rationed — a gauge worth showing,
    /// because it separates "the table will not grow because nobody is talking
    /// to us" from "it will not grow because what we are being told is junk".
    pub fn rationed_len(&self) -> usize {
        self.introducers.values().filter(|r| !r.funded()).count()
    }

    /// Drop stale entries and hold both maps under their caps.
    pub fn prune(&mut self, now: Instant) {
        self.pending
            .retain(|_, lead| now.saturating_duration_since(lead.probed_at) < PENDING_TTL);
        self.introducers
            .retain(|_, record| now.saturating_duration_since(record.seen) < INTRODUCER_TTL);
        self.announces
            .retain(|_, at| now.saturating_duration_since(*at) < ANNOUNCE_PROBE_INTERVAL);
        self.silent_leads
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < SILENT_LEAD_REST);

        // Over the cap, the least recently heard from go first: an introducer
        // that has stopped talking to us cannot be spending our probes, so
        // forgetting it costs nothing.
        if self.introducers.len() > MAX_INTRODUCERS {
            let mut by_age: Vec<(u64, Instant)> = self
                .introducers
                .iter()
                .map(|(id, record)| (*id, record.seen))
                .collect();
            by_age.sort_by_key(|(_, seen)| *seen);
            let excess = self.introducers.len() - MAX_INTRODUCERS;
            for (id, _) in by_age.into_iter().take(excess) {
                self.introducers.remove(&id);
            }
        }
        if self.pending.len() > MAX_PENDING_LEADS {
            let mut by_age: Vec<(EmberNodeId, Instant)> = self
                .pending
                .iter()
                .map(|(id, lead)| (*id, lead.probed_at))
                .collect();
            by_age.sort_by_key(|(_, probed_at)| *probed_at);
            let excess = self.pending.len() - MAX_PENDING_LEADS;
            for (id, _) in by_age.into_iter().take(excess) {
                self.pending.remove(&id);
            }
        }
        self.compact_pending_order();
    }

    #[cfg(test)]
    fn pending_len(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> EmberNodeId {
        EmberNodeId([n; 16])
    }

    /// The address lead `n` is named and probed at.
    fn addr(n: u8) -> SocketAddr {
        SocketAddr::from(([198, 51, 100, n], 4000))
    }

    /// A host in introducer network `n`.
    fn intro(n: u8) -> IpAddr {
        IpAddr::from([203, 0, n, 7])
    }

    /// The key introducer network `n` is recorded under.
    fn net(n: u8) -> u64 {
        subnet_key_of(intro(n))
    }

    /// Resolve `count` leads from one introducer, `answered` of them by
    /// answering. Every lead is distinct, since the pending map is keyed on it.
    fn resolve_batch(
        rep: &mut GossipReputation,
        introducer: IpAddr,
        count: u32,
        answered: u32,
        first_lead: u8,
    ) {
        let now = Instant::now();
        for i in 0..count {
            let n = first_lead.wrapping_add(i as u8);
            let lead = id(n);
            rep.note_probe(introducer, lead, addr(n), now);
            if i < answered {
                rep.note_answered(&lead, addr(n));
            } else {
                rep.note_silent(&lead);
            }
        }
    }

    /// The first peer to talk to a cold node has no record, and refusing it
    /// would close the only route in.
    #[test]
    fn an_introducer_we_know_nothing_about_is_funded() {
        let mut rep = GossipReputation::new();
        for _ in 0..100 {
            assert!(rep.should_probe(intro(1)));
        }
        assert_eq!(rep.rationed_len(), 0);
    }

    /// Gossip is lossy by nature, so a sample too small to distinguish a
    /// netsplit from a liar must not decide anything.
    #[test]
    fn a_short_record_of_silence_is_not_enough_to_ration() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), MIN_SAMPLE - 1, 0, 10);
        assert!(
            rep.should_probe(intro(1)),
            "under {MIN_SAMPLE} resolved leads there is no verdict to act on"
        );
        assert_eq!(rep.rationed_len(), 0);
    }

    /// The case this exists for: a peer naming addresses that never answer.
    #[test]
    fn an_introducer_whose_leads_never_answer_is_rationed() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), MIN_SAMPLE, 0, 10);
        assert_eq!(rep.rationed_len(), 1);

        // Still sampled, so the verdict can be revisited — but only one lead in
        // `NOISY_SAMPLE_EVERY`.
        let allowed = (0..NOISY_SAMPLE_EVERY * 4)
            .filter(|_| rep.should_probe(intro(1)))
            .count();
        assert_eq!(
            allowed, 4,
            "one lead in {NOISY_SAMPLE_EVERY} still gets through"
        );
    }

    /// A sample the caller could not spend must come back, or our own send
    /// failures ration an introducer that did nothing wrong.
    #[test]
    fn a_sample_is_returned_when_the_probe_never_leaves() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), MIN_SAMPLE, 0, 10);
        assert_eq!(rep.rationed_len(), 1);

        // Walk up to the sampled lead, then fail to send it.
        for _ in 0..NOISY_SAMPLE_EVERY - 1 {
            assert!(!rep.should_probe(intro(1)));
        }
        assert!(rep.should_probe(intro(1)), "the sampled lead comes through");
        rep.refund_probe(intro(1));

        // The very next lead gets it instead of another full wait.
        assert!(
            rep.should_probe(intro(1)),
            "a refunded sample is available immediately"
        );
        // And it is one sample, not an unlimited pass.
        assert!(!rep.should_probe(intro(1)));
    }

    /// Refunding for a funded introducer would be a counter it never spent.
    #[test]
    fn refunding_a_funded_introducer_changes_nothing() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), ANSWER_RATE_FLOOR, 1, 10);
        assert_eq!(rep.rationed_len(), 0);
        rep.refund_probe(intro(1));
        // Still funded, so every lead passes on its own merit.
        for _ in 0..NOISY_SAMPLE_EVERY * 2 {
            assert!(rep.should_probe(intro(1)));
        }
    }

    /// A peer whose table is merely stale is not the target. One answer in
    /// `ANSWER_RATE_FLOOR` keeps it fully funded.
    #[test]
    fn a_lossy_but_honest_introducer_stays_funded() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), ANSWER_RATE_FLOOR, 1, 10);
        assert!(rep.should_probe(intro(1)));
        assert_eq!(rep.rationed_len(), 0);
    }

    /// Being written off must not be permanent, or a netsplit would cost a
    /// peer for the life of the process.
    #[test]
    fn a_rationed_introducer_earns_its_budget_back() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), MIN_SAMPLE, 0, 10);
        assert_eq!(rep.rationed_len(), 1);

        // The sampled leads start answering.
        resolve_batch(&mut rep, intro(1), 2, 2, 40);
        assert_eq!(
            rep.rationed_len(),
            0,
            "2 answered of 10 resolved beats a one-in-{ANSWER_RATE_FLOOR} floor"
        );
        assert!(rep.should_probe(intro(1)));
    }

    /// One peer's behaviour must not be readable as another's, or naming a
    /// contact would be a way to discredit whoever else named it.
    #[test]
    fn a_bad_introducer_does_not_taint_a_good_one() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), MIN_SAMPLE * 2, 0, 10);
        resolve_batch(&mut rep, intro(2), MIN_SAMPLE * 2, MIN_SAMPLE * 2, 60);

        assert!(!rep.should_probe(intro(1)));
        assert!(rep.should_probe(intro(2)));
        assert_eq!(rep.rationed_len(), 1);
    }

    /// Attribution starts at the probe. A lead the budget never reached says
    /// nothing about whoever named it.
    #[test]
    fn a_lead_we_never_probed_is_charged_to_nobody() {
        let mut rep = GossipReputation::new();
        rep.note_answered(&id(99), addr(99));
        rep.note_silent(&id(98));
        assert_eq!(rep.rationed_len(), 0);
        assert!(rep.should_probe(intro(1)));
    }

    /// Naming a real, active node at an address that goes nowhere must not
    /// earn credit when that node talks to us from where it actually is.
    #[test]
    fn an_answer_from_another_address_does_not_credit_the_introducer() {
        let mut rep = GossipReputation::new();
        let now = Instant::now();
        rep.note_probe(intro(1), id(50), addr(50), now);

        rep.note_answered(&id(50), addr(51));
        assert_eq!(rep.introducers[&net(1)].answered, 0);
        assert_eq!(
            rep.pending_len(),
            1,
            "the claim stays open for the probe's own timeout to settle"
        );

        rep.note_silent(&id(50));
        let record = rep.introducers[&net(1)];
        assert_eq!((record.answered, record.silent), (0, 1));
    }

    /// The honest case the address check must not break.
    #[test]
    fn an_answer_from_the_named_address_credits_the_introducer() {
        let mut rep = GossipReputation::new();
        let now = Instant::now();
        rep.note_probe(intro(1), id(50), addr(50), now);
        rep.note_answered(&id(50), addr(50));
        let record = rep.introducers[&net(1)];
        assert_eq!((record.answered, record.silent), (1, 0));
        assert_eq!(rep.pending_len(), 0);
    }

    /// An outcome consumes its claim, so one probe cannot be counted twice.
    #[test]
    fn an_outcome_is_counted_once() {
        let mut rep = GossipReputation::new();
        let now = Instant::now();
        rep.note_probe(intro(1), id(50), addr(50), now);
        assert_eq!(rep.pending_len(), 1);
        rep.note_silent(&id(50));
        rep.note_silent(&id(50));
        rep.note_silent(&id(50));
        assert_eq!(rep.pending_len(), 0);

        // One silent lead of one resolved is below the floor but under the
        // minimum sample, so it still decides nothing.
        assert!(rep.should_probe(intro(1)));
    }

    /// A lead that ignored a probe is not probed again each time another peer
    /// names it, until it speaks, is named somewhere else, or time has passed.
    #[test]
    fn a_lead_that_ignored_a_probe_rests_at_that_address() {
        let mut rep = GossipReputation::new();
        let now = Instant::now();
        rep.note_probe(intro(1), id(50), addr(50), now);
        assert!(!rep.recently_silent(&id(50), addr(50), now), "no verdict yet");
        rep.note_silent(&id(50));
        assert!(rep.recently_silent(&id(50), addr(50), now));
        assert!(!rep.recently_silent(&id(50), addr(51), now), "another address is a new claim");
        assert!(!rep.recently_silent(&id(50), addr(50), now + SILENT_LEAD_REST));

        rep.note_answered(&id(50), addr(51));
        assert!(rep.recently_silent(&id(50), addr(50), now), "not an answer from there");
        rep.note_answered(&id(50), addr(50));
        assert!(!rep.recently_silent(&id(50), addr(50), now));

        for i in 0..(MAX_PENDING_LEADS + 10) {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
            rep.note_probe(intro(1), EmberNodeId(raw), addr(1), now);
            rep.note_silent(&EmberNodeId(raw));
        }
        assert_eq!(rep.silent_leads.len(), MAX_PENDING_LEADS);
        rep.prune(now + SILENT_LEAD_REST);
        assert!(rep.silent_leads.is_empty());
    }

    /// A peer naming contacts faster than we resolve them must not grow the
    /// map without bound.
    #[test]
    fn pending_leads_stay_bounded() {
        let mut rep = GossipReputation::new();
        let now = Instant::now();
        for i in 0..(MAX_PENDING_LEADS * 2) {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
            rep.note_probe(intro(1), EmberNodeId(raw), addr(1), now);
        }
        assert!(rep.pending_len() <= MAX_PENDING_LEADS);
    }

    /// Which probe gets shed when the map is full decides whether a flood pays
    /// for itself. Refusing the *newest* meant a peer that filled the map
    /// bought anonymity for every lead it named afterwards: the probe went out,
    /// no claim was recorded, and the silence it produced was charged to
    /// nobody.
    #[test]
    fn a_full_pending_map_still_charges_the_newest_probe() {
        let mut rep = GossipReputation::new();
        let start = Instant::now();

        // A flood from one peer takes the map to its cap.
        for i in 0..MAX_PENDING_LEADS {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
            rep.note_probe(intro(1), EmberNodeId(raw), addr(1), start);
        }
        assert_eq!(rep.pending_len(), MAX_PENDING_LEADS);

        // The next lead it names is probed a moment later and goes silent.
        let later = start + Duration::from_secs(1);
        rep.note_probe(intro(1), id(99), addr(99), later);
        rep.note_silent(&id(99));

        let record = rep.introducers[&net(1)];
        assert_eq!(
            record.silent, 1,
            "the lead we probed most recently must still be attributable"
        );
        assert!(
            rep.pending_len() <= MAX_PENDING_LEADS,
            "and taking the newest in must not raise the cap"
        );
    }

    /// A probe that never reaches the ping sweep is forgotten rather than
    /// counted, because forgetting is the outcome that assumes nothing.
    #[test]
    fn an_unresolved_probe_expires_without_a_verdict() {
        let mut rep = GossipReputation::new();
        let probed = Instant::now();
        rep.note_probe(intro(1), id(50), addr(50), probed);
        rep.prune(probed + PENDING_TTL + Duration::from_secs(1));
        assert_eq!(rep.pending_len(), 0);

        // And the late answer finds no claim to credit.
        rep.note_answered(&id(50), addr(50));
        assert!(rep.should_probe(intro(1)));
    }

    /// Old behaviour must not outweigh current behaviour forever.
    #[test]
    fn tallies_decay_so_a_verdict_tracks_recent_behaviour() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), DECAY_AFTER, 0, 100);
        let record = rep.introducers[&net(1)];
        assert!(
            record.resolved() < DECAY_AFTER,
            "a record past {DECAY_AFTER} resolved leads is halved, not kept whole"
        );
        assert!(!record.funded(), "halving preserves the ratio");
    }

    /// An introducer that stopped talking to us cannot be spending probes, so
    /// its record is not worth memory.
    #[test]
    fn a_silent_introducers_record_is_forgotten() {
        let mut rep = GossipReputation::new();
        let then = Instant::now();
        rep.note_probe(intro(1), id(50), addr(50), then);
        rep.note_silent(&id(50));
        rep.prune(then + INTRODUCER_TTL + Duration::from_secs(1));
        assert_eq!(rep.rationed_len(), 0);
        assert!(rep.introducers.is_empty());
    }

    /// A full pending map sheds its oldest probe from a time-ordered queue
    /// rather than by scanning. Driven through probes, re-probes, answers,
    /// silences and prunes, the map has to hold exactly what scanning for the
    /// minimum would have left — and the queue has to stay bounded.
    #[test]
    fn a_full_pending_map_sheds_what_a_scan_for_the_oldest_would() {
        let mut rep = GossipReputation::new();
        let mut model: HashMap<EmberNodeId, (u64, SocketAddr, Instant)> = HashMap::new();
        let t0 = Instant::now();
        let mut seed = 0xE703_7ED1_A0B4_28DBu64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let lead = |n: u64| {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&n.to_le_bytes());
            EmberNodeId(raw)
        };
        // Distinct probe times, since a scan breaks ties arbitrarily. Mostly
        // rising, now and then earlier than the last.
        let mut used = std::collections::HashSet::new();
        let mut clock_us = 0u64;
        let mut shed = 0;

        for step in 0..20_000u64 {
            let r = next();
            let n = next() % 3_000;
            let from = addr((n % 200) as u8);
            match r % 20 {
                0..=13 => {
                    clock_us += 1_000;
                    let mut us = if r.is_multiple_of(7) {
                        clock_us.saturating_sub((r >> 8) % 2_000_000)
                    } else {
                        clock_us
                    };
                    while !used.insert(us) {
                        us += 1;
                    }
                    let now = t0 + Duration::from_micros(us);
                    let introducer = (r >> 32) as u8 % 5;
                    rep.note_probe(intro(introducer), lead(n), from, now);
                    if model.len() >= MAX_PENDING_LEADS && !model.contains_key(&lead(n)) {
                        let oldest = *model.iter().min_by_key(|(_, p)| p.2).unwrap().0;
                        model.remove(&oldest);
                        shed += 1;
                    }
                    model.insert(lead(n), (net(introducer), from, now));
                }
                14..=16 => {
                    let from = if (r >> 16).is_multiple_of(3) {
                        addr(((n + 1) % 200) as u8)
                    } else {
                        from
                    };
                    rep.note_answered(&lead(n), from);
                    if model.get(&lead(n)).is_some_and(|p| p.1 == from) {
                        model.remove(&lead(n));
                    }
                }
                17..=18 => {
                    rep.note_silent(&lead(n));
                    model.remove(&lead(n));
                }
                _ => {
                    if r % 50 == 19 {
                        let now = t0 + PENDING_TTL + Duration::from_micros(clock_us / 2);
                        rep.prune(now);
                        model.retain(|_, p| now.saturating_duration_since(p.2) < PENDING_TTL);
                    }
                }
            }

            assert_eq!(rep.pending.len(), model.len(), "step {step}");
            if step.is_multiple_of(100) {
                for (id, p) in &model {
                    let held = rep.pending.get(id).expect("the same leads pending");
                    assert_eq!((held.introducer, held.addr, held.probed_at), *p, "step {step}");
                }
            }
            assert!(rep.pending_order.len() <= 2 * MAX_PENDING_LEADS);
        }
        assert!(shed > 1_000, "the cap has to bind, and often: {shed}");
    }

    /// A rationed peer used to walk back to a clean record by signing its next
    /// frame with a fresh key. The record follows the network instead, and
    /// another host on the same /24 inherits it.
    #[test]
    fn a_fresh_host_on_a_rationed_network_inherits_its_record() {
        let mut rep = GossipReputation::new();
        resolve_batch(&mut rep, intro(1), MIN_SAMPLE, 0, 10);
        assert!(!rep.should_probe(intro(1)));
        assert!(
            !rep.should_probe(IpAddr::from([203, 0, 1, 200])),
            "the same /24 is the same introducer"
        );
        assert!(rep.should_probe(intro(2)), "the next /24 over is not");
    }

    /// IPv6 introducers are charged a /48, the unit the routing table uses.
    #[test]
    fn ipv6_introducers_are_charged_a_48() {
        let mut rep = GossipReputation::new();
        let host: IpAddr = "2001:db8:1::1".parse().unwrap();
        resolve_batch(&mut rep, host, MIN_SAMPLE, 0, 10);
        assert!(!rep.should_probe("2001:db8:1:ffff::2".parse().unwrap()));
        assert!(rep.should_probe("2001:db8:2::1".parse().unwrap()));
    }

    /// An `ANNOUNCE_PEER` always counts as asked for, so its leads are probed
    /// at once; how often that happens is held per network instead.
    #[test]
    fn announce_probes_are_granted_once_per_interval_per_network() {
        let mut rep = GossipReputation::new();
        let t0 = Instant::now();
        assert!(rep.take_announce_probes(intro(1), t0));
        assert!(!rep.take_announce_probes(intro(1), t0 + Duration::from_secs(1)));
        assert!(
            !rep.take_announce_probes(IpAddr::from([203, 0, 1, 99]), t0),
            "another host on the /24 shares the interval"
        );
        assert!(rep.take_announce_probes(intro(2), t0), "other networks are untouched");
        assert!(rep.take_announce_probes(intro(1), t0 + ANNOUNCE_PROBE_INTERVAL));
    }

    /// Networks announcing faster than their intervals expire must not grow
    /// the map, and expired grants are swept.
    #[test]
    fn announce_grants_stay_bounded() {
        let mut rep = GossipReputation::new();
        let t0 = Instant::now();
        for i in 0..(MAX_INTRODUCERS as u32 * 2) {
            let ip = IpAddr::from([10 + (i >> 16) as u8, (i >> 8) as u8, i as u8, 1]);
            assert!(rep.take_announce_probes(ip, t0));
        }
        assert!(rep.announces.len() <= MAX_INTRODUCERS);
        rep.prune(t0 + ANNOUNCE_PROBE_INTERVAL);
        assert!(rep.announces.is_empty());
    }
}
