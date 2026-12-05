//! Rate limits for the Ember DHT.
//!
//! Transport-layer AEAD already rejects verbatim UDP replays; STORE
//! signature replay collapse lives in [super::engine::EmberDht]. This module
//! caps per-address frame rates and per-peer STORE rates once a Noise session
//! is up. STORE budgets are keyed on the peer's verified node ID where one is
//! known, so peers sharing a NAT do not throttle each other.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::messages::{
    MSG_ANNOUNCE_PEER, MSG_BUDDY_ENDORSE_REQ, MSG_CALLBACK_REQ, MSG_FIND_NODE, MSG_FIND_VALUE,
    MSG_PROXY_STORE, MSG_STORE_BATCH, MSG_STORE_OFFER, MSG_STORE_RECORD,
};

/// Sliding window for per-IP message counts.
const MSG_WINDOW: Duration = Duration::from_secs(1);
/// Max DHT frames accepted from one IP per [MSG_WINDOW].
///
/// The sustained rate this permits is about twice the number, because
/// [`WindowCounter`] measures over a trailing half window — see
/// [`MAX_LOOKUPS_PER_WINDOW`], which explains the arithmetic. Every limit in this
/// file reads the same way.
const MAX_MSGS_PER_WINDOW: u32 = 40;

/// Channel frames (`CHANNEL_MSG` / `CHANNEL_RELAY`) accepted from one address
/// per [`MSG_WINDOW`], counted apart from [`MAX_MSGS_PER_WINDOW`].
///
/// Every room-transfer block rides one of these, and the sender answers a
/// whole outstanding window of them at once, so under the DHT cap a transfer
/// lost most of each window. The channel layer meters them per hop after the
/// decrypt; this bounds only the work before it, at what that layer admits
/// from one peer.
const MAX_CHANNEL_FRAMES_PER_WINDOW: u32 = (super::super::channel::CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC
    + super::super::channel::CHANNEL_XFER_IN_PER_PEER_PER_SEC) as u32;

/// Sliding window for lookup queries (`FIND_NODE` / `FIND_VALUE` / `CALLBACK_REQ`).
const LOOKUP_WINDOW: Duration = Duration::from_secs(10);
/// Lookup queries accepted from one address per [`LOOKUP_WINDOW`].
///
/// The frame cap above is one number for every message type, and answering a
/// lookup is far from the cheapest thing a frame can ask for: a `FIND_VALUE`
/// costs a store lookup, and both kinds cost a signature over a reply that can
/// be a hundred times the size of the question. At the flat cap one peer could ask
/// eighty times a second indefinitely — forty by the constant, doubled by the
/// half-window rule below. KAD, which has no session to hide
/// behind, holds keyword searches to five per fifteen seconds; Ember can afford
/// to be looser because a query only counts once its sender has completed a
/// Noise handshake, so its source address cannot be forged.
///
/// Two things about the effective rate, both easy to get wrong from the numbers
/// alone. [`WindowCounter`] enforces its limit over a trailing *half* window, so
/// this admits roughly twelve a second sustained rather than six. And the budget
/// is keyed on the address, not the peer's identity: the caller only resolves an
/// identity for STORE frames, because doing it for every datagram would put a
/// routing-table scan in front of the gate that exists to make junk cheap to
/// reject. Peers behind one NAT therefore share this allowance, which is
/// tolerable for a query but would not be for a STORE — hence the split.
const MAX_LOOKUPS_PER_WINDOW: u32 = 60;
/// Sliding window for STORE floods. The per-peer budget within it is adaptive
/// — see [`super::scale::NetworkScale::max_stores_per_minute`], and read it as
/// roughly double per minute sustained, for the half-window reason in
/// [`MAX_LOOKUPS_PER_WINDOW`].
const STORE_WINDOW: Duration = Duration::from_secs(60);

/// How many full per-node STORE budgets one address may spend in total.
///
/// The per-node budget is keyed on a node ID, which costs an attacker a keypair,
/// so without an address ceiling identity rotation buys an unbounded store rate
/// from a single host. This is what makes the split defensible rather than a
/// hole: peers behind one NAT still get their own allowances, up to eight of
/// them publishing flat out.
///
/// Eight, not two or three, because the honest case this protects is a NAT or a
/// seedbox host running several instances, each republishing its own library on
/// the same two-hour cadence — and refusing an honest publisher's STOREs is
/// worse than admitting a slow flood, which the operator can see and filter.
const MAX_STORE_IDENTITIES_PER_ADDR: u32 = 8;

const MAX_IP_ENTRIES: usize = 10_000;

/// How often a counter map past half of [`MAX_IP_ENTRIES`] is swept for idle
/// entries.
///
/// An idle entry has been idle for at least a full window of its own, so the
/// next frame from its address resets it to exactly the state a fresh entry
/// starts in: keeping it a while longer changes nothing but the map's size.
const TRIM_INTERVAL: Duration = Duration::from_secs(1);

/// From this size a map is swept on every frame, whatever the interval says.
///
/// A frame adds at most two keys to a map before the next sweep (a STORE's
/// node and address budgets), so sweeping from two short of the cap means the
/// capacity refusals always see the map a per-frame sweep would have left.
const TRIM_EVERY_FRAME_AT: usize = MAX_IP_ENTRIES - 2;

/// A two-bucket approximation of a sliding window.
///
/// A single counter that resets wholesale is a *fixed* window, which lets a
/// sender straddle the boundary and spend twice the limit in quick
/// succession. Keeping the previous half-window's count and weighting it by
/// how far into the current half we are removes that burst while staying O(1)
/// in both time and space.
#[derive(Debug, Default)]
struct WindowCounter {
    /// Requests counted in the current half-window.
    count: u32,
    /// Requests counted in the half-window before it.
    previous: u32,
    /// Start of the current half-window.
    window_start: Option<Instant>,
}

impl WindowCounter {
    fn allow(&mut self, now: Instant, window: Duration, limit: u32) -> bool {
        self.allow_n(now, window, limit, 1)
    }

    /// Charge `cost` units against the window at once, for a frame whose work
    /// is proportional to something other than the frame itself.
    fn allow_n(&mut self, now: Instant, window: Duration, limit: u32, cost: u32) -> bool {
        if !self.would_allow_n(now, window, limit, cost) {
            return false;
        }
        self.commit_n(cost);
        true
    }

    /// [`Self::allow_n`] split in two, for a caller that has to consult a
    /// second window before either may be spent. The buckets still age here —
    /// a refused frame ages them today as well — but nothing is charged until
    /// [`Self::commit_n`].
    fn would_allow_n(&mut self, now: Instant, window: Duration, limit: u32, cost: u32) -> bool {
        let half = window / 2;
        match self.window_start {
            Some(start) if now.saturating_duration_since(start) < half => {}
            Some(start) if now.saturating_duration_since(start) < window => {
                // One half-window has elapsed: age the buckets.
                self.previous = self.count;
                self.count = 0;
                self.window_start = Some(start + half);
            }
            _ => {
                // Idle for a full window or longer: start clean.
                self.previous = 0;
                self.count = 0;
                self.window_start = Some(now);
            }
        }

        // Every arm above sets it, so the fallback is unreachable — but this
        // runs on the packet path, where a future regression that left it unset
        // would panic the network task on every rate-limit check rather than
        // mis-count one window.
        let start = self.window_start.unwrap_or(now);
        let elapsed = now.saturating_duration_since(start).min(half);
        // Weight the previous half by how much of it still overlaps the
        // trailing `window` we are approximating.
        let carry_fraction = 1.0 - (elapsed.as_secs_f64() / half.as_secs_f64().max(f64::EPSILON));
        let effective = self.count as f64 + self.previous as f64 * carry_fraction;

        effective + cost as f64 <= limit as f64
    }

    /// Spend `cost` on a counter [`Self::would_allow_n`] has just agreed to.
    fn commit_n(&mut self, cost: u32) {
        self.count = self.count.saturating_add(cost);
    }

    /// Hand back a `cost` that [`Self::commit_n`] spent on work that then did
    /// not happen.
    ///
    /// Exact only while the charge and the refund fall in the same half-window,
    /// because that is the only bucket this can subtract from. Both callers are
    /// a few microseconds apart inside one datagram's handling, so the window
    /// cannot have aged between them; a refund that did somehow straddle an
    /// ageing would under-refund, never over-refund.
    fn refund_n(&mut self, cost: u32) {
        self.count = self.count.saturating_sub(cost);
    }

    /// When this counter last saw traffic, for the idle-entry sweep.
    fn last_activity(&self) -> Option<Instant> {
        self.window_start
    }
}

/// Who a STORE budget belongs to.
///
/// Preferring the cryptographic node ID over the address is something KAD
/// cannot do, and it matters: peers behind one NAT would otherwise share a
/// budget and throttle each other, while an attacker with many addresses got
/// a fresh budget per address. The IP is used only until a peer's identity is
/// known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StoreBudgetKey {
    Node([u8; 16]),
    Addr(IpAddr),
}

/// Flood gate consulted before EmberDht::handle_message.
pub struct DhtProtection {
    msg_counters: HashMap<IpAddr, WindowCounter>,
    channel_counters: HashMap<IpAddr, WindowCounter>,
    store_counters: HashMap<StoreBudgetKey, WindowCounter>,
    /// Lookup budgets. Shares `StoreBudgetKey` so an identity can be used if a
    /// caller ever supplies one, but in practice this is address-keyed — see
    /// [`MAX_LOOKUPS_PER_WINDOW`].
    lookup_counters: HashMap<StoreBudgetKey, WindowCounter>,
    dropped_rate: u64,
    /// Frames refused by the aggregate per-address STORE ceiling alone, split
    /// out of [`Self::dropped_rate`] because that lumps five unrelated causes
    /// together and this is the only one that means anything on its own.
    ///
    /// It is the tripwire for the one Sybil pressure the store's own caps cannot
    /// price. `MAX_RECORDS_PER_PUBLISHER_PER_KEY` and its siblings are keyed on
    /// `publisher_key`, so a flood spending a fresh keypair per record is never
    /// over its share and that rule never engages; this ceiling is keyed on the
    /// address, so it is the only place such a flood shows up as a refusal
    /// rather than as ordinary traffic. Zero is the evidence that the
    /// proof-of-work note in `docs/ember-dht.md` is still hypothetical, and a
    /// number that climbs is what would justify paying for it.
    dropped_store_addr_ceiling: u64,
    /// STORE frames allowed per peer per [`STORE_WINDOW`], refreshed from the
    /// routing table's view of network size.
    max_stores: u32,
    /// When the counter maps were last swept on the interval.
    trimmed_at: Option<Instant>,
    /// [`TRIM_INTERVAL`], as a field so a test can sweep on every frame.
    trim_interval: Duration,
}

impl Default for DhtProtection {
    fn default() -> Self {
        Self::new()
    }
}

impl DhtProtection {
    pub fn new() -> Self {
        Self {
            msg_counters: HashMap::new(),
            channel_counters: HashMap::new(),
            store_counters: HashMap::new(),
            lookup_counters: HashMap::new(),
            dropped_rate: 0,
            dropped_store_addr_ceiling: 0,
            max_stores: super::scale::NetworkScale::Bootstrap.max_stores_per_minute(),
            trimmed_at: None,
            trim_interval: TRIM_INTERVAL,
        }
    }

    /// Track how permissive the STORE budget should currently be.
    pub fn set_scale(&mut self, scale: super::scale::NetworkScale) {
        self.max_stores = scale.max_stores_per_minute();
    }

    /// Set the STORE budget directly.
    ///
    /// Every real budget is larger than the per-second frame cap, which would
    /// otherwise fire first and mask the behaviour under test.
    #[cfg(test)]
    fn set_max_stores_for_test(&mut self, max: u32) {
        self.max_stores = max;
    }

    /// Count of frames refused by the rate limiter, for any of its reasons: a
    /// full address table, the per-address frame window, the per-node STORE
    /// budget, the aggregate per-address STORE ceiling, or the lookup window.
    ///
    /// Deliberately lumped, and only useful as a denominator. Read it beside
    /// [`Self::dropped_store_addr_ceiling`], which is the one cause worth
    /// reading alone — a total that climbs while that stays flat is ordinary
    /// pacing, and the two climbing together is a flood from one address.
    pub fn dropped_rate_limited(&self) -> u64 {
        self.dropped_rate
    }

    /// Frames refused by the aggregate per-address STORE ceiling. See the field.
    pub fn dropped_store_addr_ceiling(&self) -> u64 {
        self.dropped_store_addr_ceiling
    }

    /// Both halves, in the order production runs them.
    ///
    /// Test-only: the packet path calls [`Self::allow_frame`] first and only
    /// then does the work needed to describe the frame, so combining them
    /// there would reinstate the table scan the split exists to move behind
    /// the gate.
    #[cfg(test)]
    fn allow_message(
        &mut self,
        ip: IpAddr,
        msg_type: u8,
        sender_id: Option<[u8; 16]>,
        store_records: u32,
    ) -> bool {
        self.allow_frame(ip) && self.allow_typed(ip, msg_type, sender_id, store_records)
    }

    /// The flat per-address frame gate on its own.
    ///
    /// Split out of [`Self::allow_message`] so a caller that has to do real
    /// work to *describe* a frame can refuse an address already over its rate
    /// before paying for it. Resolving the STORE budget's sender identity walks
    /// the whole routing table, which put a full scan in front of the gate that
    /// exists to make junk cheap to reject — so a peer holding one session
    /// could buy a table scan per datagram right up to the cap, and then the
    /// scan happened again for the frame the cap refused.
    ///
    /// Charges on success, so a caller must call this exactly once per frame
    /// and pass only frames it admitted to [`Self::allow_typed`].
    pub fn allow_frame(&mut self, ip: IpAddr) -> bool {
        self.allow_frame_at(ip, Instant::now())
    }

    fn allow_frame_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.maybe_trim(now);

        if self.msg_counters.len() >= MAX_IP_ENTRIES && !self.msg_counters.contains_key(&ip) {
            self.dropped_rate = self.dropped_rate.saturating_add(1);
            return false;
        }

        let msg_ok =
            self.msg_counters
                .entry(ip)
                .or_default()
                .allow(now, MSG_WINDOW, MAX_MSGS_PER_WINDOW);
        if !msg_ok {
            self.dropped_rate = self.dropped_rate.saturating_add(1);
            return false;
        }
        true
    }

    /// [`Self::allow_frame`] for channel frames, on their own budget (see
    /// [`MAX_CHANNEL_FRAMES_PER_WINDOW`]). Charges on success, like it.
    pub fn allow_channel_frame(&mut self, ip: IpAddr) -> bool {
        self.allow_channel_frame_at(ip, Instant::now())
    }

    fn allow_channel_frame_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.maybe_trim(now);

        if self.channel_counters.len() >= MAX_IP_ENTRIES && !self.channel_counters.contains_key(&ip)
        {
            self.dropped_rate = self.dropped_rate.saturating_add(1);
            return false;
        }
        let ok = self.channel_counters.entry(ip).or_default().allow(
            now,
            MSG_WINDOW,
            MAX_CHANNEL_FRAMES_PER_WINDOW,
        );
        if !ok {
            self.dropped_rate = self.dropped_rate.saturating_add(1);
        }
        ok
    }

    /// The per-type budgets — STORE and lookup — for a frame that has already
    /// passed [`Self::allow_frame`]. Returns true when it should be processed.
    ///
    /// `sender_id` is the peer's verified node ID when one is already known
    /// for this address; the STORE budget is keyed on it in preference to the
    /// address.
    /// `store_records` is how many records the frame carries — one for a
    /// single `STORE_RECORD`, the batch count for a `STORE_BATCH`. The store
    /// budget is charged per record because that is what the work scales
    /// with: every record costs two Ed25519 verifications regardless of how
    /// many share a datagram. Charging per frame let a batch packed with the
    /// smallest legal records buy roughly twenty times the admitted work of a
    /// well-behaved publisher.
    pub fn allow_typed(
        &mut self,
        ip: IpAddr,
        msg_type: u8,
        sender_id: Option<[u8; 16]>,
        store_records: u32,
    ) -> bool {
        self.allow_typed_at(ip, msg_type, sender_id, store_records, Instant::now())
    }

    /// [`Self::allow_typed`] for a `STORE_BATCH`, at an instant the caller
    /// chooses, so a simulation can run minutes of traffic in a moment.
    #[cfg(test)]
    pub(crate) fn allow_store_batch_at(
        &mut self,
        ip: IpAddr,
        sender_id: Option<[u8; 16]>,
        store_records: u32,
        now: Instant,
    ) -> bool {
        self.allow_typed_at(ip, MSG_STORE_BATCH, sender_id, store_records, now)
    }

    fn allow_typed_at(
        &mut self,
        ip: IpAddr,
        msg_type: u8,
        sender_id: Option<[u8; 16]>,
        store_records: u32,
        now: Instant,
    ) -> bool {
        if matches!(
            msg_type,
            MSG_STORE_RECORD | MSG_PROXY_STORE | MSG_STORE_BATCH
        ) {
            let budget_key = match sender_id {
                Some(id) => StoreBudgetKey::Node(id),
                None => StoreBudgetKey::Addr(ip),
            };
            if self.store_counters.len() >= MAX_IP_ENTRIES
                && !self.store_counters.contains_key(&budget_key)
            {
                self.dropped_rate = self.dropped_rate.saturating_add(1);
                return false;
            }
            // Peeked, not charged. Both windows have to agree before either is
            // spent: charging this one first and only then asking the address
            // gate meant a frame the address gate refused had already cost the
            // node its allowance, and a refused `STORE_BATCH` is never acked, so
            // the sender pays for the whole batch as well. That lands on exactly
            // the population the split exists for — several honest instances
            // behind one NAT, each double-charged once their shared ceiling
            // saturates.
            let cost = store_records.max(1);
            let store_ok = self
                .store_counters
                .entry(budget_key)
                .or_default()
                .would_allow_n(now, STORE_WINDOW, self.max_stores, cost);
            if !store_ok {
                self.dropped_rate = self.dropped_rate.saturating_add(1);
                return false;
            }

            // Then an aggregate ceiling on the *address*, because the budget
            // above is keyed on a node ID and a node ID is a free keypair.
            //
            // Rotating identities bought a fresh per-node budget each time, and
            // `STORE_BATCH` charges per record while the per-IP frame cap above
            // charges per frame — so one host could place records at
            // `MAX_MSGS_PER_WINDOW * MAX_STORE_BATCH_RECORDS` per second and
            // fill a 50,000-key store in well under a minute. That is the
            // supply side of the store's per-publisher share problem: the share
            // is keyed on a keypair too, so a Sybil spending one identity per
            // record is never "over share" and eviction falls back to pure XOR
            // distance from our node ID, which an attacker can grind toward.
            //
            // This does not solve that — bounding it properly still needs
            // something scarcer than a keypair — but it prices it, turning
            // "under a minute from one host" into a sustained flood that a rate
            // graph and an IP filter can act on.
            //
            // Only reached when the sender has a verified identity; without one
            // `budget_key` is already this address, and charging it twice would
            // halve the budget of the peers with the least to prove.
            let addr_key = sender_id.map(|_| StoreBudgetKey::Addr(ip));
            if let Some(addr_key) = addr_key {
                if self.store_counters.len() >= MAX_IP_ENTRIES
                    && !self.store_counters.contains_key(&addr_key)
                {
                    self.dropped_rate = self.dropped_rate.saturating_add(1);
                    return false;
                }
                let addr_ok = self
                    .store_counters
                    .entry(addr_key)
                    .or_default()
                    .would_allow_n(
                        now,
                        STORE_WINDOW,
                        self.max_stores
                            .saturating_mul(MAX_STORE_IDENTITIES_PER_ADDR),
                        cost,
                    );
                if !addr_ok {
                    self.dropped_rate = self.dropped_rate.saturating_add(1);
                    self.dropped_store_addr_ceiling =
                        self.dropped_store_addr_ceiling.saturating_add(1);
                    return false;
                }
            }

            self.charge_store(budget_key, cost);
            if let Some(addr_key) = addr_key {
                self.charge_store(addr_key, cost);
            }
        }

        // `BUDDY_ENDORSE_REQ` shares this budget because answering one costs a
        // signature, the same order of work as serving a lookup. `ANNOUNCE_PEER`
        // is a lookup in all but name — it is answered with the same signed
        // contact list as `FIND_NODE` — and costs more besides, since every
        // contact it carries is offered to the routing table. `STORE_OFFER`
        // costs a store lookup per entry and a signed reply, with no record
        // verified, which is a lookup's work rather than a STORE's.
        if matches!(
            msg_type,
            MSG_FIND_NODE
                | MSG_FIND_VALUE
                | MSG_CALLBACK_REQ
                | MSG_BUDDY_ENDORSE_REQ
                | MSG_ANNOUNCE_PEER
                | MSG_STORE_OFFER
        ) {
            let budget_key = match sender_id {
                Some(id) => StoreBudgetKey::Node(id),
                None => StoreBudgetKey::Addr(ip),
            };
            if self.lookup_counters.len() >= MAX_IP_ENTRIES
                && !self.lookup_counters.contains_key(&budget_key)
            {
                self.dropped_rate = self.dropped_rate.saturating_add(1);
                return false;
            }
            let lookup_ok = self.lookup_counters.entry(budget_key).or_default().allow(
                now,
                LOOKUP_WINDOW,
                MAX_LOOKUPS_PER_WINDOW,
            );
            if !lookup_ok {
                self.dropped_rate = self.dropped_rate.saturating_add(1);
                return false;
            }
        }

        true
    }

    /// Spend an already-peeked STORE budget. The entry exists — `allow_message`
    /// created it to peek — so a miss here is unreachable rather than tolerated.
    fn charge_store(&mut self, key: StoreBudgetKey, cost: u32) {
        if let Some(counter) = self.store_counters.get_mut(&key) {
            counter.commit_n(cost);
        }
    }

    /// Return the STORE budget [`Self::allow_typed`] charged for a frame that
    /// then failed to authenticate. Arguments must be the ones it was called
    /// with, or this refunds the wrong budget.
    ///
    /// The gate runs before the signature check on purpose — the point of a
    /// cheap gate is to reject junk before paying for crypto — but the charge
    /// outliving the frame is not part of that bargain. A record's cost is the
    /// two Ed25519 verifications the store pays for it, and a frame whose own
    /// signature does not verify never reaches them: the whole datagram costs
    /// one verification, which is what [`Self::allow_frame`] already rations.
    ///
    /// Left charged, the minute's publish allowance could be spent entirely on
    /// frames that were thrown away. That mattered most where the budget is
    /// shared: a verified peer's cost also lands on its address ceiling, so
    /// junk from one instance behind a NAT was refusing its neighbours' real
    /// publishes.
    pub fn refund_store(
        &mut self,
        ip: IpAddr,
        msg_type: u8,
        sender_id: Option<[u8; 16]>,
        store_records: u32,
    ) {
        if !matches!(
            msg_type,
            MSG_STORE_RECORD | MSG_PROXY_STORE | MSG_STORE_BATCH
        ) {
            return;
        }
        let cost = store_records.max(1);
        let budget_key = match sender_id {
            Some(id) => StoreBudgetKey::Node(id),
            None => StoreBudgetKey::Addr(ip),
        };
        if let Some(counter) = self.store_counters.get_mut(&budget_key) {
            counter.refund_n(cost);
        }
        // Mirrors the charge: the address ceiling is only spent alongside a
        // node budget, never on its own.
        if sender_id.is_some() {
            if let Some(counter) = self.store_counters.get_mut(&StoreBudgetKey::Addr(ip)) {
                counter.refund_n(cost);
            }
        }
    }

    fn maybe_trim(&mut self, now: Instant) {
        let due = self
            .trimmed_at
            .is_none_or(|at| now.saturating_duration_since(at) >= self.trim_interval);
        let wants = |len: usize| len > MAX_IP_ENTRIES / 2 && (due || len >= TRIM_EVERY_FRAME_AT);
        let (msg, channel, store, lookup) = (
            wants(self.msg_counters.len()),
            wants(self.channel_counters.len()),
            wants(self.store_counters.len()),
            wants(self.lookup_counters.len()),
        );
        if due && (msg || channel || store || lookup) {
            self.trimmed_at = Some(now);
        }
        if msg {
            self.msg_counters.retain(|_, c| {
                c.last_activity()
                    .map(|s| now.saturating_duration_since(s) < MSG_WINDOW * 4)
                    .unwrap_or(false)
            });
        }
        if channel {
            self.channel_counters.retain(|_, c| {
                c.last_activity()
                    .map(|s| now.saturating_duration_since(s) < MSG_WINDOW * 4)
                    .unwrap_or(false)
            });
        }
        if store {
            self.store_counters.retain(|_, c| {
                c.last_activity()
                    .map(|s| now.saturating_duration_since(s) < STORE_WINDOW * 2)
                    .unwrap_or(false)
            });
        }
        if lookup {
            self.lookup_counters.retain(|_, c| {
                c.last_activity()
                    .map(|s| now.saturating_duration_since(s) < LOOKUP_WINDOW * 2)
                    .unwrap_or(false)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::messages::MSG_PING;
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn a_transfer_window_fits_the_channel_budget_without_spending_the_dht_one() {
        let mut p = DhtProtection::new();
        let addr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let now = Instant::now();
        for _ in 0..super::super::super::channel::XFER_WINDOW_BLOCKS {
            assert!(p.allow_channel_frame_at(addr, now));
        }
        for _ in 0..MAX_MSGS_PER_WINDOW {
            assert!(p.allow_frame_at(addr, now));
        }
        assert!(!p.allow_frame_at(addr, now));
    }

    #[test]
    fn rate_limits_messages_per_ip() {
        let mut p = DhtProtection::new();
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        for _ in 0..MAX_MSGS_PER_WINDOW {
            assert!(p.allow_message(ip, MSG_PING, None, 1));
        }
        assert!(!p.allow_message(ip, MSG_PING, None, 1));
        assert_eq!(p.dropped_rate_limited(), 1);
    }

    /// The gate runs before the signature check, so the charge has to be
    /// reversible. A frame that never authenticated cost one Ed25519
    /// verification — which `allow_frame` rations — not the two-per-record the
    /// store budget is denominated in, and leaving it charged let junk spend a
    /// publisher's whole minute. Worst where the cost is shared: a verified
    /// peer's charge also lands on its address ceiling, so one instance behind a
    /// NAT was refusing its neighbours' real publishes.
    #[test]
    fn a_store_that_never_authenticated_costs_nothing() {
        let mut p = DhtProtection::new();
        p.set_max_stores_for_test(5);
        let ip = IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7));
        let sender = Some([3u8; 16]);

        // Far more than either window would admit — the node budget is 5 and the
        // address ceiling 5 * MAX_STORE_IDENTITIES_PER_ADDR — all of it on frames
        // that then fail to verify.
        for _ in 0..40 {
            assert!(
                p.allow_typed(ip, MSG_STORE_BATCH, sender, 5),
                "a refunded charge must not accumulate"
            );
            p.refund_store(ip, MSG_STORE_BATCH, sender, 5);
        }

        assert!(
            p.allow_typed(ip, MSG_STORE_BATCH, sender, 5),
            "the allowance has to survive for the peer's genuine publishes"
        );
        // And it is a refund, not an exemption: the charge that stuck is still
        // charged, so the budget past it still refuses.
        assert!(!p.allow_typed(ip, MSG_STORE_BATCH, sender, 5));
    }

    #[test]
    fn store_budget_independent_window() {
        let mut p = DhtProtection::new();
        p.set_max_stores_for_test(5);
        let ip = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        for _ in 0..5 {
            assert!(p.allow_message(ip, MSG_STORE_RECORD, None, 1));
        }
        assert!(!p.allow_message(ip, MSG_STORE_RECORD, None, 1));
        // A batch counts against the same budget as a single store.
        assert!(!p.allow_message(ip, MSG_STORE_BATCH, None, 1));
        // Non-store traffic from the same peer is unaffected.
        assert!(p.allow_message(ip, MSG_PING, None, 1));
    }

    /// One flat frame cap treated a `FIND_VALUE` — a store lookup plus a signed
    /// reply many times the size of the question — as costing the same as a
    /// `PING`, so one peer could ask forty times a second indefinitely.
    ///
    /// Note what this deliberately does *not* claim. An earlier version of this
    /// test passed an identity and asserted that moving address bought nothing,
    /// which production never does: the caller resolves an identity for STORE
    /// frames only, so lookups are address-keyed. Asserting the stronger property
    /// made the test certify a guarantee the code does not provide, which is
    /// worse than having no test at all.
    #[test]
    fn lookups_get_a_tighter_budget_than_the_flat_frame_rate() {
        // The relationship the cap exists for: over one window, far fewer
        // lookups than the flat frame cap would allow.
        assert!(
            MAX_LOOKUPS_PER_WINDOW < MAX_MSGS_PER_WINDOW * LOOKUP_WINDOW.as_secs().max(1) as u32,
            "the lookup cap has to be tighter than the flat frame cap to mean anything"
        );

        // Driven against the counter with an injected clock, because the lookup cap
        // cannot be reached through `allow_message` in real time: the 40-per-second
        // frame cap refuses first, so a tight loop only ever demonstrates *that*
        // limit. An earlier version of this test did exactly that and would have
        // stayed green with the whole lookup budget deleted.
        let mut counter = WindowCounter::default();
        let t0 = Instant::now();
        let mut allowed = 0u32;
        // Ten seconds of steady lookups, paced so the frame cap is irrelevant.
        for tick in 0..LOOKUP_WINDOW.as_secs() * 20 {
            let now = t0 + Duration::from_millis(tick * 50);
            if counter.allow(now, LOOKUP_WINDOW, MAX_LOOKUPS_PER_WINDOW) {
                allowed += 1;
            }
        }
        assert!(
            allowed < MAX_LOOKUPS_PER_WINDOW * 2,
            "the window must refuse a sustained flood: {allowed} admitted"
        );
        assert!(
            allowed >= MAX_LOOKUPS_PER_WINDOW,
            "and must not refuse an honest burst either: only {allowed} admitted"
        );

        // Then the wiring: a lookup frame is charged to this budget, both kinds
        // share it, and it is address-keyed because the caller supplies no identity.
        let mut p = DhtProtection::new();
        let noisy = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let quiet = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert!(p.allow_message(noisy, MSG_FIND_VALUE, None, 1));
        assert!(p.allow_message(noisy, MSG_FIND_NODE, None, 1));
        assert_eq!(
            p.lookup_counters.len(),
            1,
            "both lookup kinds draw on one budget per address"
        );
        assert!(p.allow_message(quiet, MSG_FIND_NODE, None, 1));
        assert_eq!(
            p.lookup_counters.len(),
            2,
            "and a different address gets its own"
        );
        // A cheap frame is not charged to it at all.
        assert!(p.allow_message(quiet, MSG_PING, None, 1));
        assert_eq!(p.lookup_counters.len(), 2);
    }

    /// `ANNOUNCE_PEER` is answered with the same signed contact list as
    /// `FIND_NODE`, and every contact it carries is offered to the routing
    /// table, so it cannot be the one lookup that escapes the lookup budget.
    #[test]
    fn announce_peer_draws_on_the_lookup_budget() {
        let mut p = DhtProtection::new();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let now = Instant::now();
        let counter = p.lookup_counters.entry(StoreBudgetKey::Addr(ip)).or_default();
        for _ in 0..MAX_LOOKUPS_PER_WINDOW {
            assert!(counter.allow(now, LOOKUP_WINDOW, MAX_LOOKUPS_PER_WINDOW));
        }
        assert!(
            !p.allow_typed(ip, MSG_ANNOUNCE_PEER, None, 1),
            "a spent lookup budget must refuse ANNOUNCE_PEER too"
        );
        assert!(
            p.allow_typed(ip, MSG_PING, None, 1),
            "while frames that cost nothing to answer still pass"
        );
    }

    /// Two instances behind one NAT must not eat each other's STORE budget.
    /// Ember can tell them apart because their node IDs are bound to distinct
    /// keypairs, which is a distinction KAD cannot make.
    #[test]
    fn peers_sharing_an_address_get_separate_store_budgets() {
        let mut p = DhtProtection::new();
        p.set_max_stores_for_test(5);
        let ip = IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7));

        for _ in 0..5 {
            assert!(p.allow_message(ip, MSG_STORE_RECORD, Some([1u8; 16]), 1));
        }
        assert!(
            !p.allow_message(ip, MSG_STORE_RECORD, Some([1u8; 16]), 1),
            "the first peer has spent its budget"
        );
        assert!(
            p.allow_message(ip, MSG_STORE_RECORD, Some([2u8; 16]), 1),
            "a different identity at the same address keeps its own budget"
        );
    }

    /// The per-node STORE budget is keyed on a node ID, and a node ID costs a
    /// keypair. Without an address ceiling, rotating identities bought a fresh
    /// budget per identity — and since a batch charges per record while the
    /// per-IP frame cap charges per frame, one host could fill a 50,000-key
    /// store in under a minute.
    #[test]
    fn rotating_node_ids_cannot_buy_unlimited_store_budget_from_one_address() {
        let mut p = DhtProtection::new();
        p.set_max_stores_for_test(50);
        let ip = IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6));

        // Eight identities may each spend a full per-node budget.
        for id in 0..MAX_STORE_IDENTITIES_PER_ADDR as u8 {
            assert!(
                p.allow_message(ip, MSG_STORE_BATCH, Some([id; 16]), 50),
                "identity {id} is within the address ceiling"
            );
        }
        // The ninth has an untouched per-node budget and is refused anyway.
        assert!(
            !p.allow_message(ip, MSG_STORE_BATCH, Some([0xFF; 16]), 1),
            "a fresh identity must not reset the address's aggregate budget"
        );
        // A different host is unaffected: the ceiling is per address. It needs a
        // fresh identity to show that, because the per-node budget is keyed on
        // the node ID and follows a peer across addresses.
        assert!(p.allow_message(
            IpAddr::V4(Ipv4Addr::new(6, 6, 6, 7)),
            MSG_STORE_BATCH,
            Some([0xFE; 16]),
            50
        ));
    }

    /// The ceiling is the only refusal in this module that says something on its
    /// own, so it has to be countable on its own. Everything else lands in the
    /// lumped total, and a flood from one address rotating identities is
    /// invisible in that total against ordinary pacing.
    #[test]
    fn the_address_ceiling_is_counted_apart_from_every_other_refusal() {
        let mut p = DhtProtection::new();
        p.set_max_stores_for_test(50);
        let ip = IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7));

        for id in 0..MAX_STORE_IDENTITIES_PER_ADDR as u8 {
            assert!(p.allow_message(ip, MSG_STORE_BATCH, Some([id; 16]), 50));
        }
        assert_eq!(
            p.dropped_store_addr_ceiling(),
            0,
            "nothing has hit the ceiling yet"
        );

        // A fresh identity with an untouched per-node budget: the ceiling is the
        // only thing that can refuse it.
        assert!(!p.allow_message(ip, MSG_STORE_BATCH, Some([0xFF; 16]), 1));
        assert_eq!(p.dropped_store_addr_ceiling(), 1);
        assert_eq!(
            p.dropped_rate_limited(),
            1,
            "and it is counted in the total as well, so the two can be read as a ratio"
        );

        // A refusal from a different cause moves the total and leaves the
        // ceiling alone — the property that makes the split worth having.
        let mut q = DhtProtection::new();
        q.set_max_stores_for_test(1);
        let solo = IpAddr::V4(Ipv4Addr::new(7, 7, 7, 8));
        let one = Some([0x11; 16]);
        assert!(q.allow_message(solo, MSG_STORE_RECORD, one, 1));
        assert!(
            !q.allow_message(solo, MSG_STORE_RECORD, one, 1),
            "the per-node budget is spent"
        );
        assert_eq!(q.dropped_rate_limited(), 1);
        assert_eq!(
            q.dropped_store_addr_ceiling(),
            0,
            "one identity over its own budget is pacing, not a rotating flood"
        );
    }

    /// Both STORE windows are consulted before either is charged. Charging the
    /// per-node budget first and only then asking the address gate spent an
    /// honest peer's allowance on a frame that was never processed — and since
    /// a refused `STORE_BATCH` is never acked, the sender had already paid for
    /// the whole batch. The victims are the case the split exists for: several
    /// instances behind one NAT, double-charged from the moment their shared
    /// ceiling saturates.
    #[test]
    fn a_frame_the_address_gate_refuses_leaves_the_node_budget_unspent() {
        let mut p = DhtProtection::new();
        p.set_max_stores_for_test(5);
        let crowded = IpAddr::V4(Ipv4Addr::new(4, 4, 4, 4));

        // Saturate the address ceiling with other identities.
        for id in 0..MAX_STORE_IDENTITIES_PER_ADDR as u8 {
            assert!(p.allow_message(crowded, MSG_STORE_BATCH, Some([id; 16]), 5));
        }

        let honest = Some([0xAA; 16]);
        assert!(
            !p.allow_message(crowded, MSG_STORE_RECORD, honest, 1),
            "the shared address ceiling is spent"
        );

        // The per-node budget follows the identity, so an address with room
        // shows whether the refusal above cost it anything. All five must
        // still be there.
        let quiet = IpAddr::V4(Ipv4Addr::new(4, 4, 4, 5));
        for i in 0..5 {
            assert!(
                p.allow_message(quiet, MSG_STORE_RECORD, honest, 1),
                "store {i} of an untouched per-node budget"
            );
        }
        assert!(
            !p.allow_message(quiet, MSG_STORE_RECORD, honest, 1),
            "and no more than five, or the budget is not being charged at all"
        );
    }

    /// A batch does N records' worth of signature verification for one frame,
    /// so charging it as one frame let a densely packed batch buy many times
    /// the admitted work of a well-behaved publisher.
    #[test]
    fn a_batch_is_charged_for_the_records_it_carries() {
        let mut p = DhtProtection::new();
        p.set_max_stores_for_test(10);
        let ip = IpAddr::V4(Ipv4Addr::new(5, 5, 5, 5));

        // One batch of eight spends eight units, not one.
        assert!(p.allow_message(ip, MSG_STORE_BATCH, None, 8));
        // Only two units remain, so a batch of three does not fit.
        assert!(!p.allow_message(ip, MSG_STORE_BATCH, None, 3));
        // But two single stores do.
        assert!(p.allow_message(ip, MSG_STORE_RECORD, None, 1));
        assert!(p.allow_message(ip, MSG_STORE_RECORD, None, 1));
        assert!(!p.allow_message(ip, MSG_STORE_RECORD, None, 1));
    }

    /// A fixed window lets a sender spend twice the limit across a boundary.
    #[test]
    fn the_window_does_not_allow_a_double_burst_at_the_boundary() {
        let mut c = WindowCounter::default();
        let window = Duration::from_secs(60);
        let limit = 10u32;
        let t0 = Instant::now();

        // Spend the whole budget late in the first window.
        for _ in 0..limit {
            assert!(c.allow(t0, window, limit));
        }
        assert!(!c.allow(t0, window, limit));

        // Just past the halfway roll, most of the previous half still counts,
        // so a fresh full burst must not be allowed.
        let t1 = t0 + window / 2 + Duration::from_millis(10);
        let mut allowed_after_roll = 0;
        for _ in 0..limit {
            if c.allow(t1, window, limit) {
                allowed_after_roll += 1;
            }
        }
        assert!(
            allowed_after_roll < limit,
            "a fixed window would have allowed a second full burst ({allowed_after_roll})"
        );

        // A full window of silence resets cleanly.
        let t2 = t1 + window * 2;
        assert!(c.allow(t2, window, limit));
    }

    /// The idle-entry sweep runs on an interval rather than on every frame once
    /// a map is past half full. Every admission decision and every counter has
    /// to come out exactly as a sweep on every frame would leave them — in
    /// particular the capacity refusals, which are the only place the entries
    /// the interval leaves behind could show.
    #[test]
    fn sweeping_on_an_interval_decides_exactly_as_sweeping_every_frame() {
        let mut every_frame = DhtProtection::new();
        every_frame.trim_interval = Duration::ZERO;
        let mut interval = DhtProtection::new();

        let ip = |n: u32| IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + n));
        let t0 = Instant::now();
        // Idle in every map from the first frame on.
        let idle_since = t0;
        let mut now = t0 + STORE_WINDOW * 3;
        let counter = |start: Instant| WindowCounter {
            count: 3,
            previous: 2,
            window_start: Some(start),
        };
        let fill = |p: &mut DhtProtection, first: u32, n: u32, start: Instant| {
            for i in first..first + n {
                p.msg_counters.insert(ip(i), counter(start));
                p.store_counters
                    .insert(StoreBudgetKey::Addr(ip(i)), counter(start));
                p.lookup_counters
                    .insert(StoreBudgetKey::Addr(ip(i)), counter(start));
            }
        };
        // Busy addresses just short of the cap under a layer of idle ones that
        // leaves each map short of sweeping on every frame, so new addresses
        // soon hit the capacity refusals.
        const BUSY: u32 = MAX_IP_ENTRIES as u32 - 30;
        for p in [&mut every_frame, &mut interval] {
            fill(p, 0, BUSY, now);
            fill(p, BUSY, 20, idle_since);
        }

        let mut seed = 0xA076_1D64_78BD_642Fu64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let types = [MSG_PING, MSG_STORE_RECORD, MSG_STORE_BATCH, MSG_FIND_NODE, MSG_FIND_VALUE];
        let mut skipped_a_sweep = false;
        for frame in 0..3_000u32 {
            now += Duration::from_millis(30);
            match frame {
                // Idle entries enough to pass half the cap: only the interval
                // sweeps them.
                1_000 => {
                    for p in [&mut every_frame, &mut interval] {
                        fill(p, 20_000, 6_000, idle_since);
                    }
                }
                // And the cap again, from a fresh set of busy addresses.
                2_000 => {
                    for p in [&mut every_frame, &mut interval] {
                        fill(p, 40_000, BUSY, now);
                        fill(p, 40_000 + BUSY, 20, idle_since);
                    }
                }
                _ => {}
            }
            let r = next();
            let busy_base = if frame < 2_000 { 0 } else { 40_000 };
            let from = if r.is_multiple_of(3) {
                ip(busy_base + (r >> 8) as u32 % BUSY)
            } else {
                ip(60_000 + (r >> 8) as u32 % 300)
            };
            let msg_type = types[(r >> 40) as usize % types.len()];
            let sender = match (r >> 48) % 4 {
                0 => None,
                n => Some([n as u8 ^ (r >> 56) as u8; 16]),
            };
            let records = 1 + (r >> 20) as u32 % 4;

            let a = every_frame.allow_frame_at(from, now)
                && every_frame.allow_typed_at(from, msg_type, sender, records, now);
            let b = interval.allow_frame_at(from, now)
                && interval.allow_typed_at(from, msg_type, sender, records, now);
            assert_eq!(a, b, "frame {frame}");
            assert_eq!(
                every_frame.dropped_rate_limited(),
                interval.dropped_rate_limited(),
                "frame {frame}"
            );
            assert_eq!(
                every_frame.dropped_store_addr_ceiling(),
                interval.dropped_store_addr_ceiling(),
                "frame {frame}"
            );
            skipped_a_sweep |= interval.msg_counters.len() > every_frame.msg_counters.len();
            // What the interval leaves behind never takes a map past the cap.
            for (held, swept) in [
                (interval.msg_counters.len(), every_frame.msg_counters.len()),
                (interval.store_counters.len(), every_frame.store_counters.len()),
                (interval.lookup_counters.len(), every_frame.lookup_counters.len()),
            ] {
                assert!(held <= swept.max(MAX_IP_ENTRIES), "frame {frame}: {held} vs {swept}");
            }
        }
        assert!(skipped_a_sweep, "the interval has to have left idle entries in place");
        assert!(
            every_frame.dropped_rate_limited() > 0,
            "the maps have to reach their cap for the comparison to mean anything"
        );
    }
}
