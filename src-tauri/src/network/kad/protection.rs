use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// eMule PacketTracking.cpp: per-opcode limits within a 15-second window.
/// Global per-IP caps remain as a second layer of defense.
const OPCODE_WINDOW_SECS: u64 = 15;
const DEFAULT_OPCODE_LIMIT: u32 = 5;
/// Matches eMule's `SEC2MS(180)` outgoing-request expiry. We were using 30s,
/// which silently expired slow publish/search acks (KAD peers routinely take
/// several seconds to ack, and a full search cycle can sit in the `Lookup`
/// phase for >60s before the matching response arrives).
const TRACKER_EXPIRY_SECS: u64 = 180;
const MAX_OUTGOING_PER_IP_PER_SEC: u32 = 30;
/// Maximum `KADEMLIA2_SEARCH_RES` batches accepted for one outgoing
/// SearchKey/Source/Notes request. eMule may split results across multiple
/// packets, so one response per request is too strict; leaving the request as
/// an unlimited pass until the 180s expiry is too loose.
///
/// Sized to carry a whole eMule answer. eMule returns up to 300 results per
/// request (`Indexed.cpp`) and fragments them at `UDP_KAD_MAXFRAGMENT` (1420
/// bytes) of uncompressed data; keyword entries with publisher, AICH and
/// media tags run 150-250 bytes, so a full answer is 35-60 datagrams. The
/// previous 20 kept well under half of a popular keyword's results.
const SEARCH_RES_BUDGET_PER_REQUEST: u32 = 64;

/// Per-IP global cap (second-level, matching eMule's "massive flood" detection).
const MAX_PACKETS_PER_SEC_UNKNOWN: u32 = 20;
const MAX_PACKETS_PER_SEC_KNOWN: u32 = 40;

/// The same caps, counted separately for Ember-native traffic.
///
/// Ember rides the shared KAD UDP socket, so both protocols arrive from the
/// same address and used to draw on one counter. A peer running both is the
/// normal case, and an ordinary KAD exchange with it — search results, publish
/// acks, packed responses — could then spend the allowance Ember needed to
/// finish a Noise handshake, so the DHT contact was never established. The
/// budget per protocol is unchanged; only the accounting is split, and a
/// spoofed flood still has to beat both windows.
const MAX_EMBER_PACKETS_PER_SEC_UNKNOWN: u32 = 20;
const MAX_EMBER_PACKETS_PER_SEC_KNOWN: u32 = 40;
/// Ember datagrams a second from one address, of those that come from a socket
/// address holding a session it has proven it receives at.
///
/// A room file transfer answers a whole window of blocks at once over such a
/// session, and at the known-peer cap most of each window was dropped here,
/// before the budget the decrypted room frames have of their own was asked
/// (`ember::dht::protection`). This is that budget on top of the known-peer
/// one, which the DHT frames beside a transfer still have.
const MAX_EMBER_PACKETS_PER_SEC_SESSION: u32 = MAX_EMBER_PACKETS_PER_SEC_KNOWN
    + (crate::network::ember::channel::CHANNEL_GOSSIP_IN_PER_PEER_PER_SEC
        + crate::network::ember::channel::CHANNEL_XFER_IN_PER_PEER_PER_SEC) as u32;

/// Datagrams past each per-IP cap that one of our Search*Req buys its node.
/// eMule sends a whole answer as one burst, and that burst is the only
/// traffic that may exceed the caps; bounding it per request keeps a node
/// we queried from buying unlimited decrypt and unpack work with packets
/// that never turn out to be results.
const SEARCH_BURST_PER_REQUEST: u32 = SEARCH_RES_BUDGET_PER_REQUEST;

const MAX_IP_ENTRIES: usize = 10_000;
const MAX_OPCODE_ENTRIES: usize = 50_000;

/// Requests of our own awaiting an answer, by (peer, opcode), and the peers
/// they went to. Both live for `TRACKER_EXPIRY_SECS` and are filled only by
/// what we chose to send, so these sit far above a busy publish cycle.
const MAX_TRACKED_REQUESTS: usize = 20_000;
const MAX_RECENT_IPS: usize = 20_000;
/// The same for what we send a source that has not proven its address (see
/// [`FloodProtection::track_unproven_reply`]). Spoofing fills these, so they
/// are tables of their own: a flood pushes out only its own kind. The oldest
/// goes first, and an honest peer answers within a round trip, so even
/// thousands of forged HELLOs a second leave its entry in place long enough.
const MAX_UNPROVEN_REPLIES: usize = 8_192;
const MAX_REPLIED_IPS: usize = 16_384;

/// How many keys one eviction attempt inspects before giving up.
const EVICTION_PROBES: usize = 8;

/// A token bucket on the monotonic clock: `per_sec` a second, at most
/// `capacity` held.
#[derive(Debug, Clone, Copy)]
pub(super) struct RefillBucket {
    tokens: f64,
    capacity: f64,
    per_sec: f64,
    refilled_at: Instant,
}

impl RefillBucket {
    pub(super) fn full(capacity: f64, per_sec: f64, now: Instant) -> Self {
        RefillBucket {
            tokens: capacity,
            capacity,
            per_sec,
            refilled_at: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let earned = now.saturating_duration_since(self.refilled_at).as_secs_f64() * self.per_sec;
        self.tokens = (self.tokens + earned).min(self.capacity);
        // Never backwards, or the same stretch of time would be earned twice.
        self.refilled_at = self.refilled_at.max(now);
    }

    pub(super) fn has(&mut self, amount: f64, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= amount
    }

    /// Spend `amount` if it is there; spends nothing otherwise.
    pub(super) fn try_take(&mut self, amount: f64, now: Instant) -> bool {
        if !self.has(amount, now) {
            return false;
        }
        self.tokens -= amount;
        true
    }

    /// Earn what `by` would have, without waiting for it.
    #[cfg(test)]
    pub(super) fn advance_for_test(&mut self, by: Duration) {
        self.tokens = (self.tokens + by.as_secs_f64() * self.per_sec).min(self.capacity);
    }
}

/// What vouches for the source address of a search request, weakest first.
///
/// A UDP source address is whatever the sender wrote down, and one small
/// Search*Req draws up to 300 results, so how much we send back depends on it.
/// The UDP key a packet *carries* is no evidence: the sender picks it, for us
/// to echo. The key that is evidence is our own coming back, since it is
/// derived from a secret of ours and the address, and is only ever sent there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SearchRequester {
    /// Nothing does.
    Unproven,
    /// A live contact at this address answered a challenge or echoed our key
    /// before, but this packet did not, so it may still be forged in its name.
    VerifiedContact,
    /// This packet echoed the key we gave out at this address.
    Keyed,
}

/// What a search request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchAnswer {
    Keyword,
    Source,
    Note,
}

impl SearchRequester {
    /// Datagrams one request may draw.
    ///
    /// An ordinary page is about 18 and a keyword page with long tags up to 60,
    /// so a proven requester is held only by the byte budgets. An unproven one
    /// gets less: stock eMule often searches a node it has just learned of
    /// with no key to echo, and asks several nodes, so a short answer from
    /// each still serves it. Four datagrams hold some 80 sources. Keyword
    /// results run 150-250 bytes, so four held only 20-35 of up to 300, and
    /// they get twelve, some 60-100.
    ///
    /// Twelve full datagrams are 17 KB for a request of 20 bytes, about 850
    /// times what a forger spends (360 times counting IP and UDP headers).
    /// eMule sends the whole page to anybody, 35-60 datagrams. What bounds
    /// reflection here is not that ratio but the budgets below: a victim gets
    /// 34 KB and then 3 KB a second however many requests are forged in its
    /// name, and all victims together 1 MB and then 128 KB a second.
    pub fn max_datagrams(self, answer: SearchAnswer) -> usize {
        match (self, answer) {
            (SearchRequester::Unproven, SearchAnswer::Keyword) => 12,
            (SearchRequester::Unproven, SearchAnswer::Source | SearchAnswer::Note) => 4,
            (SearchRequester::VerifiedContact | SearchRequester::Keyed, _) => usize::MAX,
        }
    }

    /// Reply bytes one address may draw: the burst, and what refills it a
    /// second. Proven, three of the largest pages (60 full datagrams, 85 KB)
    /// at once and an ordinary one (25 KB) every second and a half after.
    /// Unproven, two capped keyword answers at once and one every six seconds.
    fn per_ip_budget(self) -> (f64, f64) {
        match self {
            SearchRequester::Unproven => (34.0 * 1024.0, 3.0 * 1024.0),
            SearchRequester::VerifiedContact | SearchRequester::Keyed => {
                (256.0 * 1024.0, 16.0 * 1024.0)
            }
        }
    }

    /// The same across every address. A class has its own, so forged requests
    /// spend nothing that a better-proven requester draws on.
    ///
    /// The unproven one is what a flood of forged requests can cost our own
    /// uplink, about 1 Mbit/s, and answers seven full keyword searches a
    /// second. Raised less than the per-address budget for that reason.
    fn global_budget(self) -> (f64, f64) {
        match self {
            SearchRequester::Unproven => (1024.0 * 1024.0, 128.0 * 1024.0),
            SearchRequester::VerifiedContact => (1024.0 * 1024.0, 128.0 * 1024.0),
            SearchRequester::Keyed => (2048.0 * 1024.0, 256.0 * 1024.0),
        }
    }
}

/// Bytes of search answers we may still send, per address and in total.
struct SearchReplyBudgets {
    per_ip: HashMap<(IpAddr, SearchRequester), RefillBucket>,
    order: VecDeque<(IpAddr, SearchRequester)>,
    unproven: RefillBucket,
    verified_contact: RefillBucket,
    keyed: RefillBucket,
}

impl SearchReplyBudgets {
    fn new(now: Instant) -> Self {
        let global = |requester: SearchRequester| {
            let (burst, per_sec) = requester.global_budget();
            RefillBucket::full(burst, per_sec, now)
        };
        SearchReplyBudgets {
            per_ip: HashMap::new(),
            order: VecDeque::new(),
            unproven: global(SearchRequester::Unproven),
            verified_contact: global(SearchRequester::VerifiedContact),
            keyed: global(SearchRequester::Keyed),
        }
    }

    fn allow(&mut self, ip: IpAddr, requester: SearchRequester, bytes: usize, now: Instant) -> bool {
        let bytes = bytes as f64;
        let global = match requester {
            SearchRequester::Unproven => &mut self.unproven,
            SearchRequester::VerifiedContact => &mut self.verified_contact,
            SearchRequester::Keyed => &mut self.keyed,
        };
        // Asked before an address is given a slot, so the total also bounds
        // how fast spoofed addresses can fill the table.
        if !global.has(bytes, now) {
            return false;
        }
        let key = (ip, requester);
        let (burst, per_sec) = requester.per_ip_budget();
        // A bucket that has refilled is the same as no bucket.
        let has_slot = self.per_ip.contains_key(&key)
            || self.per_ip.len() < MAX_IP_ENTRIES
            || evict_idle(&mut self.per_ip, &mut self.order, |bucket| {
                let mut probe = *bucket;
                probe.has(bucket.capacity, now)
            });
        if !has_slot {
            // A proven requester is still held by the total.
            return requester != SearchRequester::Unproven && global.try_take(bytes, now);
        }
        let order = &mut self.order;
        let bucket = self.per_ip.entry(key).or_insert_with(|| {
            order.push_back(key);
            RefillBucket::full(burst, per_sec, now)
        });
        bucket.try_take(bytes, now) && global.try_take(bytes, now)
    }

    fn cleanup(&mut self, now: Instant) {
        self.per_ip
            .retain(|_, bucket| !bucket.has(bucket.capacity, now));
        let per_ip = &self.per_ip;
        self.order.retain(|key| per_ip.contains_key(key));
    }
}

/// Make room in `map` for one more key at `cap`, removing the longest untouched
/// entry `order` can find in a bounded number of steps and returning its key.
///
/// `order` holds a row per insertion with the time it was made. A row whose
/// entry has been refreshed since goes to the back, up to `EVICTION_PROBES`
/// times; one whose entry is gone is dropped. `cleanup()` rebuilds the queue.
fn evict_oldest_at_cap<K, V>(
    map: &mut HashMap<K, V>,
    order: &mut VecDeque<(K, Instant)>,
    cap: usize,
    touched: impl Fn(&V) -> Instant,
) -> Option<K>
where
    K: Copy + Eq + std::hash::Hash,
{
    if map.len() < cap {
        return None;
    }
    let mut refreshed = 0;
    while let Some((key, queued)) = order.pop_front() {
        let Some(at) = map.get(&key).map(&touched) else {
            continue;
        };
        if at != queued && refreshed < EVICTION_PROBES {
            refreshed += 1;
            order.push_back((key, at));
            continue;
        }
        map.remove(&key);
        return Some(key);
    }
    None
}

/// The eviction order for exactly what `map` holds, oldest first.
fn rebuilt_order<K: Copy, V>(
    map: &HashMap<K, V>,
    touched: impl Fn(&V) -> Instant,
) -> VecDeque<(K, Instant)> {
    let mut rows: Vec<(K, Instant)> = map.iter().map(|(key, value)| (*key, touched(value))).collect();
    rows.sort_by_key(|(_, at)| *at);
    rows.into()
}

/// Bounded-work eviction for the fixed-capacity counter tables.
///
/// Probes at most `EVICTION_PROBES` keys from the front of `order` and
/// removes the first one whose rate-limit window has already elapsed — such
/// an entry's counter resets to 1 on its very next packet anyway, so
/// reclaiming its slot loses no enforcement state. Entries still inside
/// their window are rotated to the back (CLOCK-style) and never evicted;
/// when nothing idle turns up the caller must drop the packet.
///
/// This replaces a `min_by_key(window_start)` full-map scan that had two
/// distinct problems. It was O(n) on the single `select!` arm that services
/// all inbound KAD UDP — with both tables full that is ~60,000 hash-map
/// iterations per packet from a fresh source IP, ahead of any real work,
/// and UDP source addresses are unauthenticated so filling them is cheap.
/// And because the sort key is the *window start* — refreshed only on
/// window rollover — the victim was systematically the entry that had been
/// accumulating the longest, i.e. the peer with the highest current count:
/// an attacker interleaving spoofed-source filler with its own traffic got
/// its own counter evicted and restarted at 1, defeating the per-opcode
/// limit entirely.
fn evict_idle<K, V>(
    map: &mut HashMap<K, V>,
    order: &mut VecDeque<K>,
    is_idle: impl Fn(&V) -> bool,
) -> bool
where
    K: Copy + Eq + std::hash::Hash,
{
    for _ in 0..EVICTION_PROBES {
        let Some(key) = order.pop_front() else {
            return false;
        };
        match map.get(&key) {
            Some(value) if is_idle(value) => {
                map.remove(&key);
                return true;
            }
            Some(_) => order.push_back(key),
            // Dropped by `cleanup()`, which rebuilds the order queues, so
            // this is only reachable transiently. Discard the stale key and
            // keep probing.
            None => {}
        }
    }
    false
}

/// Shared counters used when a per-key table is full and `evict_idle` found
/// nothing to reclaim.
///
/// Refusing every source that does not already hold a slot is a denial of
/// service we inflict on ourselves. These tables are filled purely by
/// *inbound* traffic and UDP source addresses are unauthenticated, so a few
/// thousand spoofed addresses sending one packet a second own every slot for
/// as long as they keep it up — and the layers in front of these tables carry
/// KAD, eD2K client UDP and Ember-native UDP alike, including the responses to
/// our own searches and publishes. Sharing a small fixed set of counters keeps
/// the work O(1) and still bounds a real flood: many sources spend one budget,
/// so a shard is exhausted faster than an individual counter, never slower.
const FALLBACK_SHARDS: usize = 64;

/// How many overflow sources one shard is sized to carry, applied as a
/// multiplier on the per-source limit that would otherwise have applied. Small
/// enough that a single source flooding through the fallback still hits a
/// ceiling within the same window it would have hit its own.
const FALLBACK_SOURCES_PER_SHARD: u32 = 4;

/// Shard for `ip`, FNV-1a over the address bytes. IPv4 is mapped into v6 so
/// both families run through the same fold.
fn fallback_shard(ip: IpAddr) -> usize {
    let octets = match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    };
    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in octets {
        acc ^= u64::from(byte);
        acc = acc.wrapping_mul(0x0000_0100_0000_01B3);
    }
    (acc % FALLBACK_SHARDS as u64) as usize
}

/// Fixed-size shared windows; see [`FALLBACK_SHARDS`].
struct FallbackCounters {
    windows: [(u32, Instant); FALLBACK_SHARDS],
}

impl FallbackCounters {
    fn new() -> Self {
        FallbackCounters {
            windows: [(0, Instant::now()); FALLBACK_SHARDS],
        }
    }

    /// Charge one packet from `ip` to its shard and report whether the shard
    /// is now over `limit` for the current `window`.
    fn over_budget(&mut self, ip: IpAddr, now: Instant, window: Duration, limit: u32) -> bool {
        let slot = &mut self.windows[fallback_shard(ip)];
        if now.saturating_duration_since(slot.1) >= window {
            slot.0 = 1;
            slot.1 = now;
            false
        } else {
            slot.0 = slot.0.saturating_add(1);
            slot.0 > limit
        }
    }
}

fn opcode_limit(opcode: u8) -> u32 {
    match opcode {
        0x01 => 2,  // BootstrapReq
        0x11 => 3,  // HelloReq
        0x21 => 10, // KadReq (searches generate bursts)
        0x33 => 5,  // SearchKeyReq
        0x34 => 5,  // SearchSourceReq
        0x35 => 5,  // SearchNotesReq
        0x43 => 8,  // PublishKeyReq
        0x44 => 8,  // PublishSourceReq
        0x45 => 8,  // PublishNotesReq
        0x50 => 3,  // FirewalledReq
        0x51 => 5,  // FindBuddyReq — was falling through to the 5-request
        // default anyway, but named explicitly so this stays a
        // deliberate choice (buddy discovery can retry a few
        // times per search) rather than an accidental gap.
        0x52 => 3, // CallbackReq — keep below the per-session relay budget
        // so a single UDP source cannot burn the full buddy relay
        // allowance in one flood window. eMule still allows a few
        // retries per firewalled source.
        0x53 => 3, // Firewalled2Req
        0x60 => 3, // Ping
        _ => DEFAULT_OPCODE_LIMIT,
    }
}

/// Mirrors eMule's `InTrackListIsAllowedPacket` switch — only **request**
/// opcodes are flood-checked; responses fall through to `default: return 0`.
/// Using this gate on the incoming path was the missing piece that made
/// `PublishRes` (0x4B, or 0xFF for obfuscated-unknown) get rate-limited away
/// before ever reaching `decode_packet`, which is why `publish_confirmed`
/// stayed at 0 despite 100+ outstanding pending acks.
fn is_request_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        0x01 // KADEMLIA2_BOOTSTRAP_REQ
        | 0x11 // KADEMLIA2_HELLO_REQ
        | 0x21 // KADEMLIA2_REQ
        | 0x33 // KADEMLIA2_SEARCH_KEY_REQ
        | 0x34 // KADEMLIA2_SEARCH_SOURCE_REQ
        | 0x35 // KADEMLIA2_SEARCH_NOTES_REQ
        | 0x43 // KADEMLIA2_PUBLISH_KEY_REQ
        | 0x44 // KADEMLIA2_PUBLISH_SOURCE_REQ
        | 0x45 // KADEMLIA2_PUBLISH_NOTES_REQ
        | 0x50 // KADEMLIA_FIREWALLED_REQ
        | 0x51 // KADEMLIA_FINDBUDDY_REQ
        | 0x52 // KADEMLIA_CALLBACK_REQ
        | 0x53 // KADEMLIA_FIREWALLED2_REQ
        | 0x60 // KADEMLIA2_PING
    )
}

pub struct FloodProtection {
    ip_counters: HashMap<IpAddr, (u32, Instant)>,
    /// Per-IP window for Ember-native UDP, kept apart from `ip_counters` so
    /// the two protocols sharing one socket cannot starve each other. See
    /// [`MAX_EMBER_PACKETS_PER_SEC_KNOWN`].
    ember_ip_counters: HashMap<IpAddr, (u32, Instant)>,
    /// The same for datagrams on proven sessions. Apart, so a transfer with one
    /// peer does not spend what strangers behind its address are allowed.
    ember_session_counters: HashMap<IpAddr, (u32, Instant)>,
    /// Per-(IP, opcode) tracking within OPCODE_WINDOW_SECS
    opcode_counters: HashMap<(IpAddr, u8), (u32, Instant)>,
    /// Count of *outstanding* outgoing requests per (peer_ip, opcode).
    /// Previously a `HashSet`, which meant that if we sent e.g. five
    /// PublishSourceReqs to the same peer in a burst (common during a
    /// publish cycle that picks the same top-K closest peers for
    /// multiple files), only the first ack validated — every
    /// subsequent ack was rejected as "unsolicited" because the set
    /// entry was already consumed. With a counter we decrement per ack,
    /// so N requests can be matched by N acks in any order.
    ///
    /// Keyed by `IpAddr` (not `SocketAddr`) to match eMule's
    /// `AddTrackedOutPacket(uint32 dwIP, uint8 byOpcode)` — peers behind
    /// NAT sometimes reply from a different source port than we sent to,
    /// and eMule allows that.
    outgoing_requests: HashMap<(IpAddr, u8), u32>,
    /// Bounded SearchRes batches per outstanding Search* request. SearchRes is
    /// the one response type that is legitimately multi-packet per request.
    search_response_budgets: HashMap<(IpAddr, u8), u32>,
    /// What is left of [`SEARCH_BURST_PER_REQUEST`] per queried IP: datagrams
    /// past the per-IP packet cap, and packed datagrams past the per-IP
    /// decompression cap.
    search_bursts: HashMap<IpAddr, (u32, u32)>,
    request_times: HashMap<(IpAddr, u8), Instant>,
    outgoing_counters: HashMap<IpAddr, (u32, Instant)>,
    recent_ips: HashMap<IpAddr, Instant>,
    /// Eviction order for `request_times` and `recent_ips`; see
    /// `evict_oldest_at_cap`.
    request_order: VecDeque<((IpAddr, u8), Instant)>,
    recent_order: VecDeque<(IpAddr, Instant)>,
    /// What we sent sources that have not proven their address, as (count,
    /// last sent), and the addresses it went to. See
    /// [`Self::track_unproven_reply`].
    unproven_replies: HashMap<(IpAddr, u8), (u32, Instant)>,
    unproven_order: VecDeque<((IpAddr, u8), Instant)>,
    replied_ips: HashMap<IpAddr, Instant>,
    replied_order: VecDeque<(IpAddr, Instant)>,
    /// See [`SearchRequester`].
    search_replies: SearchReplyBudgets,
    /// K21: per-IP compressed-packet counter within a 1-second window so
    /// we can decline to decompress over-quota traffic. Tracks
    /// (packet_count, compressed_wire_bytes, window_start).
    compressed_counters: HashMap<IpAddr, (u32, usize, Instant)>,
    /// K21: same budget applied across *all* sources. The per-IP window is
    /// charged once per source address, so a spoofed-source flood never
    /// trips it; this bounds aggregate decompression work regardless of how
    /// many addresses the traffic claims to come from.
    /// (packet_count, compressed_wire_bytes, window_start).
    global_compressed: (u32, usize, Instant),
    /// Probe order for the four fixed-capacity counter tables above. Kept
    /// alongside each map so a full table can be evicted from in O(1)
    /// instead of scanning every entry — see `evict_idle`.
    ip_order: VecDeque<IpAddr>,
    ember_ip_order: VecDeque<IpAddr>,
    ember_session_order: VecDeque<IpAddr>,
    opcode_order: VecDeque<(IpAddr, u8)>,
    outgoing_order: VecDeque<IpAddr>,
    compressed_order: VecDeque<IpAddr>,
    /// Degradation path for the two tables that have no aggregate counter of
    /// their own to fall back on — see [`FallbackCounters`]. The compressed
    /// table needs no shards: `global_compressed` is already its aggregate.
    ip_fallback: FallbackCounters,
    ember_ip_fallback: FallbackCounters,
    opcode_fallback: FallbackCounters,
}

/// Charge one packet to a per-IP one-second window and report whether the
/// source is now over `max_packets`.
///
/// Shared by the KAD and Ember windows so the two stay identical in behaviour
/// — including the saturated-table degradation, where a source we already have
/// a relationship with falls back to a shared shard rather than being refused
/// outright. Dropping those would discard the very responses we asked for.
fn over_per_ip_budget(
    counters: &mut HashMap<IpAddr, (u32, Instant)>,
    order: &mut VecDeque<IpAddr>,
    fallback: &mut FallbackCounters,
    ip: IpAddr,
    max_packets: u32,
    has_relationship: bool,
    now: Instant,
) -> bool {
    if !counters.contains_key(&ip) {
        if counters.len() >= MAX_IP_ENTRIES
            && !evict_idle(counters, order, |(_, t)| {
                now.saturating_duration_since(*t).as_secs() >= 1
            })
        {
            if !has_relationship {
                return true;
            }
            return fallback.over_budget(
                ip,
                now,
                Duration::from_secs(1),
                max_packets.saturating_mul(FALLBACK_SOURCES_PER_SHARD),
            );
        }
        order.push_back(ip);
    }
    let entry = counters.entry(ip).or_insert((0, now));
    if now.saturating_duration_since(entry.1).as_secs() >= 1 {
        entry.0 = 1;
        entry.1 = now;
        false
    } else {
        entry.0 += 1;
        entry.0 > max_packets
    }
}

/// Whether `sent` has `ip` inside `TRACKER_EXPIRY_SECS`.
fn sent_recently(sent: &HashMap<IpAddr, Instant>, ip: IpAddr) -> bool {
    sent.get(&ip)
        .is_some_and(|at| Instant::now().saturating_duration_since(*at).as_secs() < TRACKER_EXPIRY_SECS)
}

impl FloodProtection {
    pub fn new() -> Self {
        FloodProtection {
            ip_counters: HashMap::new(),
            ember_ip_counters: HashMap::new(),
            ember_session_counters: HashMap::new(),
            opcode_counters: HashMap::new(),
            outgoing_requests: HashMap::new(),
            search_response_budgets: HashMap::new(),
            search_bursts: HashMap::new(),
            request_times: HashMap::new(),
            outgoing_counters: HashMap::new(),
            recent_ips: HashMap::new(),
            request_order: VecDeque::new(),
            recent_order: VecDeque::new(),
            unproven_replies: HashMap::new(),
            unproven_order: VecDeque::new(),
            replied_ips: HashMap::new(),
            replied_order: VecDeque::new(),
            search_replies: SearchReplyBudgets::new(Instant::now()),
            compressed_counters: HashMap::new(),
            global_compressed: (0, 0, Instant::now()),
            ip_order: VecDeque::new(),
            ember_ip_order: VecDeque::new(),
            ember_session_order: VecDeque::new(),
            opcode_order: VecDeque::new(),
            outgoing_order: VecDeque::new(),
            compressed_order: VecDeque::new(),
            ip_fallback: FallbackCounters::new(),
            ember_ip_fallback: FallbackCounters::new(),
            opcode_fallback: FallbackCounters::new(),
        }
    }

    /// Per-IP rate limit for Ember-native UDP, on its own window.
    ///
    /// There is no opcode layer: those limits are KAD-specific and a Noise
    /// frame is opaque until it is decrypted. The Ember DHT applies its own
    /// per-message budget after decryption.
    pub fn check_ember_rate_limit(&mut self, ip: IpAddr, known_peer: bool) -> bool {
        let now = Instant::now();
        let max_packets = if known_peer {
            MAX_EMBER_PACKETS_PER_SEC_KNOWN
        } else {
            MAX_EMBER_PACKETS_PER_SEC_UNKNOWN
        };
        let has_relationship = self.has_relationship(ip, known_peer);
        over_per_ip_budget(
            &mut self.ember_ip_counters,
            &mut self.ember_ip_order,
            &mut self.ember_ip_fallback,
            ip,
            max_packets,
            has_relationship,
            now,
        )
    }

    /// [`Self::check_ember_rate_limit`] for a datagram from a socket address
    /// that holds a proven session, on the wider cap such a session has.
    ///
    /// The transport holds fewer sessions than the table has rows, so nothing a
    /// stranger sends can fill it and the fallback is never reached in practice.
    pub fn check_ember_session_rate_limit(&mut self, ip: IpAddr) -> bool {
        over_per_ip_budget(
            &mut self.ember_session_counters,
            &mut self.ember_session_order,
            &mut self.ember_ip_fallback,
            ip,
            MAX_EMBER_PACKETS_PER_SEC_SESSION,
            true,
            Instant::now(),
        )
    }

    /// True when we have a prior relationship with `ip`: the caller vouches for
    /// it (`known_peer`, a contact that proved its address), or we sent it a
    /// request inside `TRACKER_EXPIRY_SECS` and it may well be answering us. Used to decide who may degrade onto the shared
    /// fallback counters when a table is saturated — a spoofed source has
    /// neither property, so a flood cannot admit itself this way.
    fn has_relationship(&self, ip: IpAddr, known_peer: bool) -> bool {
        known_peer || self.has_recent_request(ip)
    }

    /// Whether a search answer datagram of `bytes` may go to `ip` now, and
    /// charges it to the budgets of `requester` if so.
    pub fn allow_search_reply(&mut self, ip: IpAddr, requester: SearchRequester, bytes: usize) -> bool {
        self.search_replies.allow(ip, requester, bytes, Instant::now())
    }

    /// K21: returns true when `ip` has exceeded its compressed-packet
    /// decompression budget for the current 1-second window. Callers
    /// should drop the packet (skip decompression) when this is true.
    ///
    /// `opcode` is the packed packet's second byte, which zlib does not cover.
    pub fn over_compressed_budget(&mut self, ip: IpAddr, opcode: u8, wire_bytes: usize) -> bool {
        const MAX_COMPRESSED_PER_SEC: u32 = 10;
        const MAX_COMPRESSED_BYTES_PER_SEC: usize = 64 * 1024;
        const MAX_COMPRESSED_ENTRIES: usize = 10_000;
        // Aggregate ceiling across every source: the per-IP window is charged
        // once per address, so a spoofed-source flood never trips it.
        //
        // Both halves have to stay live. At the old 200 packets the two caps
        // crossed at 5.2 KB — above the 1420-byte fragment ceiling — so the
        // byte budget could never bind and 200 packets was the whole control,
        // reachable by ~20 spoofed addresses at ~290 kbit/s, which then
        // blackholed every packed KAD packet (chiefly the inbound
        // `KADEMLIA2_SEARCH_RES` our own searches depend on) for the rest of
        // the second. 200/s is also below plausible honest load: unsolicited
        // packed traffic is mostly `PublishKeyReq` intake on a popular
        // storage node. At 1,000 the caps cross at ~1 KB, inside the range a
        // packed datagram actually occupies, so small packets are bounded by
        // the packet cap and large ones by the byte cap.
        const MAX_GLOBAL_COMPRESSED_PER_SEC: u32 = 1_000;
        const MAX_GLOBAL_COMPRESSED_BYTES_PER_SEC: usize = 1024 * 1024;
        let now = Instant::now();

        // A peer answering a request we actually sent must never be starved by
        // unsolicited traffic from elsewhere: the aggregate budget exists to
        // bound decompression work from strangers, not to drop the search
        // results we asked for. Only the reply type the request asked for
        // counts, so a node we queried gets no exemption for anything else.
        //
        // Established before the per-IP table is consulted because table
        // pressure must not deny it either: the table holds one row per source
        // address and nothing authenticates those, so
        // `MAX_COMPRESSED_ENTRIES` spoofed addresses at a packet a second
        // otherwise blackhole every packed `KADEMLIA2_SEARCH_RES` we are
        // waiting on.
        let solicited = self.answers_outstanding_request(ip, opcode);

        let has_slot = if self.compressed_counters.contains_key(&ip) {
            true
        } else if self.compressed_counters.len() < MAX_COMPRESSED_ENTRIES
            || evict_idle(
                &mut self.compressed_counters,
                &mut self.compressed_order,
                |(_, _, t)| now.saturating_duration_since(*t).as_secs() >= 1,
            )
        {
            self.compressed_order.push_back(ip);
            true
        } else {
            // No slot and nothing idle to reclaim. Skip the per-source layer
            // rather than denying: the aggregate counters below bound the
            // decompression work this control exists to bound, and they do it
            // without a per-source table for a flood to saturate.
            false
        };

        if has_slot {
            let entry = self.compressed_counters.entry(ip).or_insert((0, 0, now));
            if now.saturating_duration_since(entry.2).as_secs() >= 1 {
                entry.0 = 1;
                entry.1 = wire_bytes;
                entry.2 = now;
            } else {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = entry.1.saturating_add(wire_bytes);
            }
            let over_source_budget =
                entry.0 > MAX_COMPRESSED_PER_SEC || entry.1 > MAX_COMPRESSED_BYTES_PER_SEC;
            // Return before charging the aggregate counter. Charging it
            // first meant a source already over its own allowance still
            // spent budget it was never going to be permitted to use,
            // which is what let a handful of spoofed addresses buy a
            // global denial for free.
            //
            // A search answer is exempt, up to its burst allowance: eMule
            // sends a whole one as a burst of packed datagrams, well past
            // ten a second.
            if over_source_budget && !(opcode == 0x3B && self.take_search_burst(ip, true)) {
                return true;
            }
        }

        if now
            .saturating_duration_since(self.global_compressed.2)
            .as_secs()
            >= 1
        {
            self.global_compressed = (1, wire_bytes, now);
        } else {
            self.global_compressed.0 = self.global_compressed.0.saturating_add(1);
            self.global_compressed.1 = self.global_compressed.1.saturating_add(wire_bytes);
        }
        if self.global_compressed.0 <= MAX_GLOBAL_COMPRESSED_PER_SEC
            && self.global_compressed.1 <= MAX_GLOBAL_COMPRESSED_BYTES_PER_SEC
        {
            return false;
        }

        !solicited
    }

    /// Layer 1 only: per-(IP, opcode) request-flood check within
    /// `OPCODE_WINDOW_SECS`. Returns `true` if the packet should be
    /// dropped. Split out of `check_rate_limit_with_opcode` so
    /// `recheck_opcode_limit_post_decrypt` can apply it standalone without
    /// double-counting Layer 2 (the global per-IP cap), which the caller
    /// already charged once for this packet before decryption was even
    /// attempted.
    fn check_opcode_limit(&mut self, ip: IpAddr, known_peer: bool, opcode: u8) -> bool {
        if !is_request_opcode(opcode) {
            return false;
        }
        let now = Instant::now();
        let op_key = (ip, opcode);
        if !self.opcode_counters.contains_key(&op_key) {
            // K19: a full table must not reject every new peer outright —
            // one-shot spam would then lock legit peers out. Reclaim a slot
            // whose 15-second window has already lapsed instead. When every
            // probed slot is still live we never free space by evicting a
            // counter that is actively holding a peer under its limit: that
            // would hand the attacker a permanent bypass of the per-opcode
            // cap, since `OPCODE_WINDOW_SECS` bounds how long any one entry
            // stays live, not how long the table stays saturated — an
            // attacker refreshing it at ~3,333 packets/sec holds it open
            // indefinitely.
            if self.opcode_counters.len() >= MAX_OPCODE_ENTRIES
                && !evict_idle(
                    &mut self.opcode_counters,
                    &mut self.opcode_order,
                    |(_, t)| now.saturating_duration_since(*t).as_secs() >= OPCODE_WINDOW_SECS,
                )
            {
                // Nothing idle to reclaim, and evicting a live counter is off
                // the table for the reason above. A stranger is still refused
                // — that is what stops a flood buying itself admission — but
                // refusing *everyone* hands the attacker the whole table as a
                // lockout, so a peer we already deal with degrades onto a
                // shared counter instead of being dropped outright.
                if !self.has_relationship(ip, known_peer) {
                    return true;
                }
                let limit = opcode_limit(opcode);
                let effective = if known_peer { limit * 2 } else { limit };
                return self.opcode_fallback.over_budget(
                    ip,
                    now,
                    Duration::from_secs(OPCODE_WINDOW_SECS),
                    effective.saturating_mul(FALLBACK_SOURCES_PER_SHARD),
                );
            }
            self.opcode_order.push_back(op_key);
        }
        let op_entry = self.opcode_counters.entry(op_key).or_insert((0, now));
        if now.saturating_duration_since(op_entry.1).as_secs() >= OPCODE_WINDOW_SECS {
            op_entry.0 = 1;
            op_entry.1 = now;
            false
        } else {
            op_entry.0 += 1;
            let limit = opcode_limit(opcode);
            let effective = if known_peer { limit * 2 } else { limit };
            op_entry.0 > effective
        }
    }

    /// Re-applies the Layer 1 per-opcode request-flood check for an
    /// obfuscated packet now that decryption + `decode_packet` have
    /// revealed its real opcode. `check_rate_limit_with_opcode` necessarily
    /// skips Layer 1 for every obfuscated packet (opcode is unknown as
    /// `0xFF` pre-decrypt); without this follow-up call, obfuscated
    /// requests would only ever face the much looser Layer 2 global-per-IP
    /// cap (20-40 packets/sec) instead of the tight per-opcode limits
    /// (e.g. `SearchKeyReq`'s 5-per-15s), which exist specifically to bound
    /// `SearchRes` UDP reflection/amplification. Only call this for
    /// obfuscated packets — plain packets already got the accurate opcode
    /// on the pre-decrypt call, so re-running this for them would
    /// double-count Layer 1 too.
    ///
    /// `real_opcode` should come from `messages::request_wire_opcode`,
    /// which returns `None` for non-request messages (responses/acks) —
    /// those never reach this call in the first place.
    pub fn recheck_opcode_limit_post_decrypt(
        &mut self,
        ip: IpAddr,
        known_peer: bool,
        real_opcode: u8,
    ) -> bool {
        self.check_opcode_limit(ip, known_peer, real_opcode)
    }

    /// Rate-limit with opcode awareness matching eMule PacketTracking.cpp.
    ///
    /// `opcode` is the byte at `data[1]` for a plain 0xE4/0xE5 packet or
    /// `0xFF` when we can't peek inside (obfuscated envelope). It is *not*
    /// trustworthy for classifying responses — an obfuscated PublishRes
    /// looks identical to any other obfuscated packet until we decrypt it.
    pub fn check_rate_limit_with_opcode(
        &mut self,
        ip: IpAddr,
        known_peer: bool,
        opcode: u8,
    ) -> bool {
        // Layer 1: per-(IP, opcode) within OPCODE_WINDOW_SECS.
        //
        // Matches eMule `InTrackListIsAllowedPacket`'s `default: return 0;`
        // branch: responses bypass the flood check entirely. Applying it to
        // responses was dropping PublishRes/KadRes/SearchRes packets before
        // `decode_packet` could tell them apart, which manifested as
        // `publish_confirmed` stuck at 0 with `wire=0` in diagnostics.
        //
        // Obfuscated packets (opcode == 0xFF) also bypass Layer 1 here
        // because we can't tell a request from a response until after
        // decryption — `is_request_opcode(0xFF)` is false, so
        // `check_opcode_limit` naturally no-ops for them. See
        // `recheck_opcode_limit_post_decrypt`, which the caller re-runs
        // once the real opcode is known, so this isn't a permanent bypass,
        // just a deferral.
        if self.check_opcode_limit(ip, known_peer, opcode) {
            return true;
        }

        let now = Instant::now();
        let max_packets = if known_peer {
            MAX_PACKETS_PER_SEC_KNOWN
        } else {
            MAX_PACKETS_PER_SEC_UNKNOWN
        };

        // Layer 2: global per-IP per-second cap.
        //
        // Unlike Layer 1 this gate sees *responses* too, so denying every
        // source without a slot drops the SearchRes and PublishRes answering
        // our own requests — keyword search then silently returns nothing
        // while a spoofed flood holds the table. Sources we have a
        // relationship with degrade onto a shared counter; strangers are
        // still refused. `over_per_ip_budget` owns that rule.
        let has_relationship = self.has_relationship(ip, known_peer);
        let over = over_per_ip_budget(
            &mut self.ip_counters,
            &mut self.ip_order,
            &mut self.ip_fallback,
            ip,
            max_packets,
            has_relationship,
            now,
        );
        // A node answering one of our searches sends its results as a single
        // burst of datagrams, past the per-second cap. Each request buys it a
        // bounded overrun. Obfuscated packets (0xFF) cannot be told apart
        // until decrypted and draw on the same allowance.
        over && !(matches!(opcode, 0x3B | 0xFF) && self.take_search_burst(ip, false))
    }

    /// Returns true if a packet from port 53 should be dropped (unencrypted).
    pub fn is_dns_port(addr: &SocketAddr) -> bool {
        addr.port() == 53
    }

    /// Check if we should throttle an outgoing packet to this IP.
    /// Returns true if we've sent too many packets to this IP recently.
    pub fn check_outgoing_rate(&mut self, ip: IpAddr) -> bool {
        let now = Instant::now();
        if !self.outgoing_counters.contains_key(&ip) {
            // K19: reclaim a lapsed one-second window instead of
            // hard-failing, and throttle rather than evict a live counter.
            if self.outgoing_counters.len() >= MAX_IP_ENTRIES
                && !evict_idle(
                    &mut self.outgoing_counters,
                    &mut self.outgoing_order,
                    |(_, t)| now.saturating_duration_since(*t).as_secs() >= 1,
                )
            {
                return true;
            }
            self.outgoing_order.push_back(ip);
        }
        let entry = self.outgoing_counters.entry(ip).or_insert((0, now));

        if now.saturating_duration_since(entry.1).as_secs() >= 1 {
            entry.0 = 1;
            entry.1 = now;
            false
        } else {
            entry.0 += 1;
            entry.0 > MAX_OUTGOING_PER_IP_PER_SEC
        }
    }

    /// Record an outgoing request so we can validate incoming responses.
    /// Counter-based: sending N requests to the same (ip, opcode) leaves
    /// N entries to be matched by N replies. Any ordering is acceptable.
    ///
    /// Keyed by IP only — not (IP, port) — to match eMule
    /// `AddTrackedOutPacket(dwIP, byOpcode)`. Some NATs rewrite the source
    /// port on reply, so an SocketAddr-keyed table silently dropped those
    /// acks.
    pub fn track_request(&mut self, addr: SocketAddr, opcode: u8) {
        let now = Instant::now();
        let key = (addr.ip(), opcode);
        if !self.request_times.contains_key(&key) {
            if let Some(oldest) = evict_oldest_at_cap(
                &mut self.request_times,
                &mut self.request_order,
                MAX_TRACKED_REQUESTS,
                |at| *at,
            ) {
                self.forget_request(&oldest);
            }
            self.request_order.push_back((key, now));
        }
        let count = self.outgoing_requests.entry(key).or_insert(0);
        *count = count.saturating_add(1);
        if matches!(opcode, 0x33..=0x35) {
            let budget = self.search_response_budgets.entry(key).or_insert(0);
            *budget = budget.saturating_add(SEARCH_RES_BUDGET_PER_REQUEST);
            let burst = self.search_bursts.entry(addr.ip()).or_insert((0, 0));
            burst.0 = burst.0.saturating_add(SEARCH_BURST_PER_REQUEST);
            burst.1 = burst.1.saturating_add(SEARCH_BURST_PER_REQUEST);
        }
        // `request_times` is dual-purpose:
        //   1. `cleanup()` expires (ip, opcode) entries whose most
        //      recent send is older than `TRACKER_EXPIRY_SECS` — this
        //      requires the **latest** timestamp, otherwise a
        //      continuously-active key would be expired out from
        //      under live requests.
        //   2. The `validate_response` ambiguous-PublishRes path picks
        //      the earliest (ip, opcode) among {0x43, 0x44, 0x45} —
        //      this would prefer the **oldest** timestamp.
        //
        // These two requirements are in tension with a single field.
        // We favour correctness of (1) (never drop a live key) over
        // precision of (2) (whose comment already admits it's a
        // best-effort heuristic — the authoritative confirmation
        // count is kept at the higher layer by `publish_pending`).
        // The relative ordering within a burst still holds roughly
        // because three concurrent publishes almost always get their
        // first `track_request` in quick succession, and each
        // subsequent send bumps all three keys' timestamps by
        // similar amounts.
        self.request_times.insert(key, now);
        let ip = addr.ip();
        if !self.recent_ips.contains_key(&ip) {
            evict_oldest_at_cap(
                &mut self.recent_ips,
                &mut self.recent_order,
                MAX_RECENT_IPS,
                |at| *at,
            );
            self.recent_order.push_back((ip, now));
        }
        self.recent_ips.insert(ip, now);
    }

    /// [`Self::track_request`] for what we send back to a source that has not
    /// proven its address: the HELLO_RES to an unverified HELLO_REQ, and the
    /// challenge after it.
    ///
    /// The answer still validates, but the peer does not become one we have a
    /// relationship with. We sent only because a packet named that address, and
    /// a forged one could otherwise buy it the known-peer limits, and fill the
    /// tables that hold our own requests.
    pub fn track_unproven_reply(&mut self, addr: SocketAddr, opcode: u8) {
        let now = Instant::now();
        let key = (addr.ip(), opcode);
        if !self.unproven_replies.contains_key(&key) {
            evict_oldest_at_cap(
                &mut self.unproven_replies,
                &mut self.unproven_order,
                MAX_UNPROVEN_REPLIES,
                |(_, at)| *at,
            );
            self.unproven_order.push_back((key, now));
        }
        let entry = self.unproven_replies.entry(key).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now;
        let ip = addr.ip();
        if !self.replied_ips.contains_key(&ip) {
            evict_oldest_at_cap(
                &mut self.replied_ips,
                &mut self.replied_order,
                MAX_REPLIED_IPS,
                |at| *at,
            );
            self.replied_order.push_back((ip, now));
        }
        self.replied_ips.insert(ip, now);
    }

    /// Drop everything kept for one tracked request.
    fn forget_request(&mut self, key: &(IpAddr, u8)) {
        self.outgoing_requests.remove(key);
        self.request_times.remove(key);
        // Only a search holds a burst allowance, and it is no use without one.
        if self.search_response_budgets.remove(key).is_some() && !self.awaiting_search_results(key.0)
        {
            self.search_bursts.remove(&key.0);
        }
    }

    /// Helper: decrement the counter for `key` and return whether an
    /// entry was consumed. The entry is removed entirely (along with
    /// `request_times`) when the count reaches zero. A request of our own is
    /// matched before a reply sent to an unproven source.
    fn consume_outgoing(&mut self, key: &(IpAddr, u8)) -> bool {
        if let Some(count) = self.outgoing_requests.get_mut(key) {
            if *count > 0 {
                *count -= 1;
                if *count == 0 {
                    self.forget_request(key);
                }
                return true;
            }
        }
        if let Some((count, _)) = self.unproven_replies.get_mut(key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.unproven_replies.remove(key);
            }
            return true;
        }
        false
    }

    /// Check if we have a matching outgoing request for this response.
    /// Returns true if valid (we sent a request), false if unsolicited.
    pub fn validate_response(&mut self, addr: SocketAddr, response_opcode: u8) -> bool {
        let ip = addr.ip();
        let request_opcode = match response_opcode {
            0x09 => Some(0x01u8), // BootstrapRes -> BootstrapReq
            0x19 => Some(0x11),   // HelloRes -> HelloReq
            0x22 => Some(0x19),   // HelloResAck -> HelloRes
            0x29 => Some(0x21),   // KadRes -> KadReq
            0x3B => Some(0x33),   // SearchRes -> SearchKeyReq (or 0x34, 0x35)
            0x4B => Some(0x43),   // PublishRes -> PublishKeyReq (or 0x44, 0x45)
            0x4C => Some(0x4B),   // PublishResAck -> PublishRes
            0x5A => Some(0x51),   // FindBuddyRes -> FindBuddyReq
            0x61 => Some(0x60),   // Pong -> Ping
            0x58 => Some(0x50),   // FirewalledRes -> FirewalledReq or Firewalled2Req
            _ => None,
        };

        if let Some(req_op) = request_opcode {
            if response_opcode == 0x3B {
                // KAD peers send multiple SearchRes packets per Search*Req
                // (result batches). Consume a bounded per-request budget so
                // legitimate multi-packet replies still pass while unsolicited
                // floods do not get a 180-second unlimited window.
                for cand in [req_op, 0x34, 0x35] {
                    let key = (ip, cand);
                    if let Some(budget) = self.search_response_budgets.get_mut(&key) {
                        if *budget > 0 {
                            *budget -= 1;
                            if *budget == 0 {
                                self.forget_request(&key);
                            }
                            return true;
                        }
                    }
                }
                return false;
            }
            // PublishRes (0x4B) is ambiguous: it could ack any of
            // {0x43 PublishKeyReq, 0x44 PublishSourceReq, 0x45
            // PublishNotesReq}. The protection layer can't see the
            // target hash inside the response payload, so it can't
            // know which specific publish is being acked. To avoid
            // systematically biasing 0x43 (which leaves the other
            // counters elevated until expiry), consume the *oldest*
            // pending publish across the three — peers typically
            // respond in roughly send order. The actual confirmation
            // count is tracked at the higher layer via
            // `publish_pending` keyed by `(target_hash, addr)`, which
            // is the source of truth for user-visible counts.
            if response_opcode == 0x4B {
                let mut oldest_op: Option<u8> = None;
                let mut oldest_t: Option<Instant> = None;
                for cand in [req_op, 0x44, 0x45] {
                    if let Some(&t) = self.request_times.get(&(ip, cand)) {
                        if oldest_t.is_none_or(|ot| t < ot) {
                            oldest_t = Some(t);
                            oldest_op = Some(cand);
                        }
                    }
                }
                if let Some(op) = oldest_op {
                    if self.consume_outgoing(&(ip, op)) {
                        return true;
                    }
                }
            } else if self.consume_outgoing(&(ip, req_op)) {
                return true;
            }
            // For FirewalledRes, also check Firewalled2Req (0x53)
            if response_opcode == 0x58 && self.consume_outgoing(&(ip, 0x53)) {
                return true;
            }
        }
        false
    }

    /// Whether `ip` still has `KADEMLIA2_SEARCH_RES` budget from one of our
    /// Search*Req.
    fn awaiting_search_results(&self, ip: IpAddr) -> bool {
        [0x33u8, 0x34, 0x35].iter().any(|opcode| {
            self.search_response_budgets
                .get(&(ip, *opcode))
                .is_some_and(|budget| *budget > 0)
        })
    }

    /// Whether a packet with `opcode` from `ip` is the reply to a request we
    /// have outstanding there.
    fn answers_outstanding_request(&self, ip: IpAddr, opcode: u8) -> bool {
        match opcode {
            0x09 => self.outgoing_requests.contains_key(&(ip, 0x01)),
            0x29 => self.outgoing_requests.contains_key(&(ip, 0x21)),
            0x3B => self.awaiting_search_results(ip),
            _ => false,
        }
    }

    /// Spend one datagram of `ip`'s search burst allowance: past the packet
    /// cap, or past the decompression cap when `packed`. False when it is
    /// used up or no search there still expects results.
    fn take_search_burst(&mut self, ip: IpAddr, packed: bool) -> bool {
        if !self.awaiting_search_results(ip) {
            return false;
        }
        let Some(burst) = self.search_bursts.get_mut(&ip) else {
            return false;
        };
        let left = if packed { &mut burst.1 } else { &mut burst.0 };
        if *left == 0 {
            return false;
        }
        *left -= 1;
        true
    }

    /// O(1) check if we've sent this IP a tracked packet recently, whoever
    /// prompted it: whether a NAT mapping of ours toward it may be open. For
    /// whether the peer has earned anything, see [`Self::has_recent_request`].
    pub fn has_recent_ip(&self, ip: IpAddr) -> bool {
        self.has_recent_request(ip) || sent_recently(&self.replied_ips, ip)
    }

    /// O(1) check if we recently sent this IP something of our own choosing,
    /// which a spoofed packet cannot make us do.
    pub fn has_recent_request(&self, ip: IpAddr) -> bool {
        sent_recently(&self.recent_ips, ip)
    }

    /// Clean up stale tracking entries.
    pub fn cleanup(&mut self) {
        let now = Instant::now();

        self.ip_counters
            .retain(|_, (_, last)| now.saturating_duration_since(*last).as_secs() < 60);

        self.ember_ip_counters
            .retain(|_, (_, last)| now.saturating_duration_since(*last).as_secs() < 60);
        self.ember_session_counters
            .retain(|_, (_, last)| now.saturating_duration_since(*last).as_secs() < 60);

        self.opcode_counters.retain(|_, (_, last)| {
            now.saturating_duration_since(*last).as_secs() < OPCODE_WINDOW_SECS * 2
        });

        self.outgoing_counters
            .retain(|_, (_, last)| now.saturating_duration_since(*last).as_secs() < 60);

        let stale: Vec<(IpAddr, u8)> = self
            .request_times
            .iter()
            .filter(|(_, time)| {
                now.saturating_duration_since(**time).as_secs() > TRACKER_EXPIRY_SECS
            })
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            self.forget_request(&key);
        }
        self.request_order = rebuilt_order(&self.request_times, |at| *at);
        self.unproven_replies.retain(|_, (_, last)| {
            now.saturating_duration_since(*last).as_secs() <= TRACKER_EXPIRY_SECS
        });
        self.unproven_order = rebuilt_order(&self.unproven_replies, |(_, at)| *at);
        self.search_bursts.retain(|ip, _| {
            [0x33u8, 0x34, 0x35]
                .iter()
                .any(|opcode| self.search_response_budgets.contains_key(&(*ip, *opcode)))
        });

        self.recent_ips
            .retain(|_, last| now.saturating_duration_since(*last).as_secs() < TRACKER_EXPIRY_SECS);
        self.recent_order = rebuilt_order(&self.recent_ips, |at| *at);
        self.replied_ips
            .retain(|_, last| now.saturating_duration_since(*last).as_secs() < TRACKER_EXPIRY_SECS);
        self.replied_order = rebuilt_order(&self.replied_ips, |at| *at);
        self.search_replies.cleanup(now);
        // K21: compressed-packet budget table follows the same 60s cleanup.
        self.compressed_counters
            .retain(|_, (_, _, last)| now.saturating_duration_since(*last).as_secs() < 60);

        // Drop the order-queue records for everything just retained away,
        // so `evict_idle` never wastes probes on keys that no longer exist.
        let ip_counters = &self.ip_counters;
        self.ip_order.retain(|ip| ip_counters.contains_key(ip));
        let ember_ip_counters = &self.ember_ip_counters;
        self.ember_ip_order
            .retain(|ip| ember_ip_counters.contains_key(ip));
        let ember_session_counters = &self.ember_session_counters;
        self.ember_session_order
            .retain(|ip| ember_session_counters.contains_key(ip));
        let opcode_counters = &self.opcode_counters;
        self.opcode_order
            .retain(|key| opcode_counters.contains_key(key));
        let outgoing_counters = &self.outgoing_counters;
        self.outgoing_order
            .retain(|ip| outgoing_counters.contains_key(ip));
        let compressed_counters = &self.compressed_counters;
        self.compressed_order
            .retain(|ip| compressed_counters.contains_key(ip));
    }

    /// Test-only: rewind every rate-limit window start by `by`, so eviction
    /// behaviour against idle vs. live counters can be exercised without
    /// sleeping through a 15-second opcode window.
    #[cfg(test)]
    fn age_counters(&mut self, by: std::time::Duration) {
        fn rewind(at: &mut Instant, by: std::time::Duration) {
            if let Some(earlier) = at.checked_sub(by) {
                *at = earlier;
            }
        }
        for (_, at) in self.ip_counters.values_mut() {
            rewind(at, by);
        }
        for (_, at) in self.ember_ip_counters.values_mut() {
            rewind(at, by);
        }
        for (_, at) in self.opcode_counters.values_mut() {
            rewind(at, by);
        }
        for (_, at) in self.outgoing_counters.values_mut() {
            rewind(at, by);
        }
        for (_, _, at) in self.compressed_counters.values_mut() {
            rewind(at, by);
        }
    }
}

#[cfg(test)]
mod kad_protection_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn filler_ip(i: usize) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(
            ((i >> 24) & 0xFF) as u8,
            ((i >> 16) & 0xFF) as u8,
            ((i >> 8) & 0xFF) as u8,
            (i & 0xFF) as u8,
        ))
    }

    /// K19: once every window in a full opcode table has lapsed, those
    /// counters would reset on their next packet anyway, so their slots are
    /// free for the taking and a fresh peer must not be locked out.
    #[test]
    fn full_opcode_table_reclaims_idle_slots() {
        let mut fp = FloodProtection::new();
        for i in 0..MAX_OPCODE_ENTRIES {
            let _ = fp.check_rate_limit_with_opcode(filler_ip(i), false, 0x21);
        }
        assert_eq!(fp.opcode_counters.len(), MAX_OPCODE_ENTRIES);

        fp.age_counters(Duration::from_secs(OPCODE_WINDOW_SECS + 1));
        let new_ip = IpAddr::V4(Ipv4Addr::new(255, 255, 255, 254));
        assert!(
            !fp.check_rate_limit_with_opcode(new_ip, false, 0x21),
            "an elapsed window is a free slot; a fresh peer must be admitted"
        );
        assert_eq!(
            fp.opcode_counters.len(),
            MAX_OPCODE_ENTRIES,
            "admitting the new peer must reclaim a slot, not grow the table"
        );
    }

    /// The eviction victim used to be `min_by_key(window_start)`, and the
    /// window start is only refreshed on rollover — so the entry picked was
    /// always the one that had been accumulating longest, i.e. the peer with
    /// the *highest* count. An attacker interleaving its own requests with
    /// spoofed-source filler therefore got its own counter evicted and
    /// restarted at 1. A full table must now drop the incoming packet
    /// instead of freeing a slot at a live counter's expense.
    #[test]
    fn full_opcode_table_never_evicts_a_live_counter() {
        let mut fp = FloodProtection::new();
        let victim = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        // KadReq (0x21) allows 10 per window for an unknown peer.
        for i in 0..10 {
            assert!(
                !fp.check_opcode_limit(victim, false, 0x21),
                "KadReq #{} is still inside the per-opcode budget",
                i + 1
            );
        }
        // Spoofed-source filler, inserted after the victim so the victim is
        // the oldest entry and hence the old code's eviction target.
        for i in 0..(MAX_OPCODE_ENTRIES - 1) {
            let _ = fp.check_opcode_limit(filler_ip(i), false, 0x21);
        }
        assert_eq!(fp.opcode_counters.len(), MAX_OPCODE_ENTRIES);

        let fresh = IpAddr::V4(Ipv4Addr::new(255, 255, 255, 254));
        assert!(
            fp.check_opcode_limit(fresh, false, 0x21),
            "with no idle slot the packet must be dropped, not admitted by \
             evicting somebody's live counter"
        );
        assert!(
            fp.check_opcode_limit(victim, false, 0x21),
            "the victim's 11th KadReq must still be refused — its counter \
             must survive a table-full admission attempt"
        );
    }

    /// The flip side of the test above. Refusing every source that has no
    /// slot is a lockout an attacker can hold open indefinitely, and these
    /// tables are filled purely by inbound traffic from unauthenticated UDP
    /// source addresses. A peer we already deal with must keep getting
    /// through; a stranger must not.
    #[test]
    fn full_opcode_table_degrades_instead_of_locking_everyone_out() {
        let mut fp = FloodProtection::new();
        for i in 0..MAX_OPCODE_ENTRIES {
            let _ = fp.check_opcode_limit(filler_ip(i), false, 0x21);
        }
        assert_eq!(fp.opcode_counters.len(), MAX_OPCODE_ENTRIES);

        let known = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
        assert!(
            !fp.check_opcode_limit(known, true, 0x21),
            "a routing-table peer must not be locked out by a saturated table"
        );
        assert!(
            fp.check_opcode_limit(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), false, 0x21),
            "a stranger is still refused, so the fallback cannot be used to \
             bypass a full table"
        );
        assert_eq!(
            fp.opcode_counters.len(),
            MAX_OPCODE_ENTRIES,
            "the fallback shares counters; it must not grow the table"
        );
    }

    /// Layer 2 sees responses as well as requests, so a full `ip_counters`
    /// table used to blackhole the `SearchRes`/`PublishRes` answering our own
    /// requests — keyword search then returns nothing at all. Roughly
    /// `MAX_IP_ENTRIES` spoofed addresses at a packet a second is enough to
    /// hold every slot.
    #[test]
    fn full_ip_table_still_admits_a_peer_we_queried() {
        let mut fp = FloodProtection::new();
        let peer: SocketAddr = "198.51.100.10:4672".parse().unwrap();
        fp.track_request(peer, 0x33);

        // 0x4B (PublishRes) is not a request opcode, so this exercises Layer 2
        // alone.
        for i in 0..MAX_IP_ENTRIES {
            let _ = fp.check_rate_limit_with_opcode(filler_ip(i), false, 0x4B);
        }
        assert_eq!(fp.ip_counters.len(), MAX_IP_ENTRIES);

        assert!(
            fp.check_rate_limit_with_opcode(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200)), false, 0x4B),
            "a stranger arriving at a saturated table is still refused"
        );
        assert!(
            !fp.check_rate_limit_with_opcode(peer.ip(), false, 0x4B),
            "the response from a peer we queried must survive a table held \
             open by spoofed sources"
        );
    }

    /// The fallback is shared, so it still bounds a flood: one source that
    /// degrades onto a shard cannot send without limit just because the table
    /// was full when it arrived.
    #[test]
    fn fallback_counter_still_limits_a_flooding_source() {
        let mut fp = FloodProtection::new();
        let peer: SocketAddr = "198.51.100.11:4672".parse().unwrap();
        fp.track_request(peer, 0x33);
        for i in 0..MAX_IP_ENTRIES {
            let _ = fp.check_rate_limit_with_opcode(filler_ip(i), false, 0x4B);
        }

        let budget = MAX_PACKETS_PER_SEC_UNKNOWN * FALLBACK_SOURCES_PER_SHARD;
        for i in 0..budget {
            assert!(
                !fp.check_rate_limit_with_opcode(peer.ip(), false, 0x4B),
                "packet {} is inside the shared fallback budget",
                i + 1
            );
        }
        assert!(
            fp.check_rate_limit_with_opcode(peer.ip(), false, 0x4B),
            "the shared fallback must still cut off a flood"
        );
    }

    /// Regression guard for the obfuscation amplification bypass: the
    /// pre-decrypt call always sees opcode 0xFF and so must never trip
    /// Layer 1, but once the real opcode is known post-decrypt,
    /// `recheck_opcode_limit_post_decrypt` must enforce the *same*
    /// per-opcode limit a plaintext packet of that type would have hit —
    /// otherwise obfuscated SearchKeyReq floods only face the much looser
    /// Layer 2 global cap, giving an attacker an amplification-friendly
    /// bypass of the SearchRes-bounding limit.
    #[test]
    fn obfuscated_packet_gets_opcode_limit_enforced_post_decrypt() {
        let mut fp = FloodProtection::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20));

        // Pre-decrypt call with the 0xFF hint must never rate-limit on
        // opcode grounds alone (Layer 1 is a no-op for 0xFF). Stay well
        // under Layer 2's global per-IP cap so this only exercises Layer 1.
        for _ in 0..5 {
            assert!(
                !fp.check_rate_limit_with_opcode(ip, false, 0xFF),
                "pre-decrypt obfuscated hint (0xFF) must not trip Layer 1"
            );
        }

        // A fresh IP's post-decrypt SearchKeyReq (0x33) opcode limit is 5
        // per OPCODE_WINDOW_SECS for an unknown peer — the same limit a
        // plaintext SearchKeyReq flood would face.
        for i in 0..5 {
            assert!(
                !fp.recheck_opcode_limit_post_decrypt(ip, false, 0x33),
                "SearchKeyReq #{} should still be within the per-opcode budget",
                i + 1
            );
        }
        assert!(
            fp.recheck_opcode_limit_post_decrypt(ip, false, 0x33),
            "6th obfuscated SearchKeyReq within the window must be rate-limited, \
             matching the plaintext per-opcode cap instead of only the looser \
             Layer 2 global cap"
        );
    }

    /// K21: 11th compressed packet from same IP in 1s should be declined.
    /// Ember rides the KAD socket, so both protocols arrive from one address.
    /// While they shared a counter, an ordinary KAD exchange with a dual-stack
    /// peer could spend the allowance Ember needed to finish its Noise
    /// handshake with that same peer, and the DHT contact never formed.
    #[test]
    fn kad_traffic_does_not_spend_the_ember_budget() {
        let mut fp = FloodProtection::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30));

        for i in 0..MAX_PACKETS_PER_SEC_UNKNOWN {
            assert!(
                !fp.check_rate_limit_with_opcode(ip, false, 0xFF),
                "KAD packet {} is inside its own budget",
                i + 1
            );
        }
        assert!(
            fp.check_rate_limit_with_opcode(ip, false, 0xFF),
            "the KAD window is spent"
        );

        assert!(
            !fp.check_ember_rate_limit(ip, false),
            "Ember must still be able to hand shake with the same peer"
        );
    }

    /// Splitting the counters must not hand out a free pass: the Ember window
    /// enforces its own cap, and spending it leaves KAD unaffected.
    #[test]
    fn the_ember_budget_caps_a_flood_without_touching_kad() {
        let mut fp = FloodProtection::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 31));

        for i in 0..MAX_EMBER_PACKETS_PER_SEC_UNKNOWN {
            assert!(
                !fp.check_ember_rate_limit(ip, false),
                "Ember packet {} is inside the budget",
                i + 1
            );
        }
        assert!(
            fp.check_ember_rate_limit(ip, false),
            "an Ember flood is still capped"
        );
        assert!(
            !fp.check_rate_limit_with_opcode(ip, false, 0xFF),
            "and KAD is independent in the other direction too"
        );
    }

    #[test]
    fn compressed_budget_enforced() {
        let mut fp = FloodProtection::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        for _ in 0..10 {
            assert!(!fp.over_compressed_budget(ip, 0x43, 1400));
        }
        assert!(
            fp.over_compressed_budget(ip, 0x43, 1400),
            "11th compressed packet must trip the budget"
        );
    }

    #[test]
    fn compressed_byte_budget_is_independent_of_packet_count() {
        let mut fp = FloodProtection::new();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8));
        assert!(!fp.over_compressed_budget(ip, 0x43, 32 * 1024));
        assert!(fp.over_compressed_budget(ip, 0x43, 32 * 1024 + 1));
    }

    /// K21: the per-IP window is charged once per source address, so a
    /// spoofed-source flood never trips it. The aggregate budget must.
    #[test]
    fn global_compressed_budget_bounds_spoofed_sources() {
        let mut fp = FloodProtection::new();
        for i in 0..16 {
            assert!(
                !fp.over_compressed_budget(filler_ip(i), 0x43, 64 * 1024),
                "packet {i} from a distinct source is within both budgets"
            );
        }
        assert!(
            fp.over_compressed_budget(filler_ip(16), 0x43, 64 * 1024),
            "a fresh source address must not buy more aggregate \
             decompression once the global byte budget is spent"
        );
    }

    /// The aggregate counter used to be charged before (and independently of)
    /// the per-IP decision, so packets we were already refusing still spent
    /// global budget. ~20 spoofed addresses at 20 packets each then blackholed
    /// every packed KAD packet for the rest of the second.
    #[test]
    fn packets_the_per_ip_budget_refuses_do_not_spend_global_budget() {
        let mut fp = FloodProtection::new();
        // 60 addresses x 20 packets is 1,200 charges if every packet counts
        // against the aggregate, but only 600 once each address's 10-packet
        // per-IP allowance stops paying — either side of the packet cap.
        for i in 0..60 {
            for _ in 0..20 {
                fp.over_compressed_budget(filler_ip(i), 0x43, 400);
            }
        }
        assert!(
            !fp.over_compressed_budget(filler_ip(1000), 0x43, 400),
            "a flood that is already being refused per-IP must not deny \
             service to everyone else"
        );
    }

    /// A peer answering a request we sent must not be starved by unsolicited
    /// compressed traffic — losing `KADEMLIA2_SEARCH_RES` this way stops
    /// keyword search returning results at all.
    #[test]
    fn solicited_sources_survive_an_exhausted_global_budget() {
        let mut fp = FloodProtection::new();
        let peer: SocketAddr = "203.0.113.20:4672".parse().unwrap();
        fp.track_request(peer, 0x33);

        // Spend the whole aggregate byte budget from other sources, staying
        // inside each one's per-IP allowance so it is genuinely charged.
        for i in 0..17 {
            fp.over_compressed_budget(filler_ip(i), 0x43, 64 * 1024);
        }
        assert!(
            fp.over_compressed_budget(filler_ip(100), 0x3B, 1400),
            "an unsolicited source must be refused once the aggregate budget is spent"
        );
        assert!(
            fp.over_compressed_budget(peer.ip(), 0x43, 1400),
            "nor does a peer we queried get past it with anything but the answer"
        );
        assert!(
            !fp.over_compressed_budget(peer.ip(), 0x3B, 1400),
            "a SearchRes from a peer we queried must still be decoded"
        );
    }

    /// eMule sends a whole search answer as one burst of packed datagrams;
    /// the node we queried gets all of it past the per-IP caps, a stranger
    /// sending the same burst does not.
    #[test]
    fn a_solicited_search_answer_burst_is_admitted() {
        let mut fp = FloodProtection::new();
        let peer: SocketAddr = "203.0.113.21:4672".parse().unwrap();
        fp.track_request(peer, 0x34);
        for i in 0..60 {
            assert!(
                !fp.check_rate_limit_with_opcode(peer.ip(), true, 0x3B),
                "datagram {i} must pass the per-IP packet cap"
            );
            assert!(
                !fp.over_compressed_budget(peer.ip(), 0x3B, 900),
                "datagram {i} must pass the per-IP compressed cap"
            );
        }
        let stranger = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 22));
        assert!(
            (0..60).any(|_| fp.check_rate_limit_with_opcode(stranger, true, 0x3B)),
            "an unsolicited burst is still capped"
        );
    }

    /// What a queried node may send past the per-IP caps is one bounded burst
    /// per request, and only as search answers: packets that never turn out to
    /// be results cannot buy unlimited decrypt and unpack work.
    #[test]
    fn a_queried_node_gets_one_bounded_burst_per_request() {
        let mut fp = FloodProtection::new();
        let peer: SocketAddr = "203.0.113.23:4672".parse().unwrap();
        fp.track_request(peer, 0x34);

        let other = (0..30)
            .filter(|_| !fp.over_compressed_budget(peer.ip(), 0x29, 400))
            .count();
        assert_eq!(other, 10, "packed traffic other than the answer gets the plain cap");
        let answers = (0..200)
            .filter(|_| !fp.over_compressed_budget(peer.ip(), 0x3B, 400))
            .count();
        assert_eq!(answers, SEARCH_BURST_PER_REQUEST as usize);

        let refused = (0..200)
            .filter(|_| fp.check_rate_limit_with_opcode(peer.ip(), true, 0xFF))
            .count();
        assert_eq!(
            refused,
            200 - MAX_PACKETS_PER_SEC_KNOWN as usize - SEARCH_BURST_PER_REQUEST as usize,
            "obfuscated datagrams past the cap draw on the same bounded allowance"
        );
    }

    /// outgoing_requests is multiset: sending N requests to the same
    /// (addr, opcode) pair must validate N replies in any order, not
    /// just the first. This was the root cause of `publish_confirmed`
    /// being stuck at 0 — the old `HashSet` collapsed duplicates so only
    /// the first ack per peer ever validated.
    #[test]
    fn outgoing_requests_multiset_counts_each_ack() {
        let mut fp = FloodProtection::new();
        let addr: SocketAddr = "203.0.113.9:4672".parse().unwrap();
        // Track five PublishSourceReq sends to the same peer.
        for _ in 0..5 {
            fp.track_request(addr, 0x44);
        }
        // Each incoming PublishRes should validate against one of
        // those entries until all are consumed.
        for i in 0..5 {
            assert!(
                fp.validate_response(addr, 0x4B),
                "PublishRes #{} must match a tracked request",
                i + 1
            );
        }
        // The sixth PublishRes has no backing request and must be
        // rejected as unsolicited.
        assert!(
            !fp.validate_response(addr, 0x4B),
            "6th PublishRes must be rejected once all 5 tracked requests are consumed"
        );
    }

    /// eMule matches acks by IP only (`AddTrackedOutPacket(dwIP, …)`).
    /// A peer behind NAT may reply from a different source port than we
    /// sent to; the old SocketAddr-keyed table dropped those acks as
    /// unsolicited, which was a second cause of `publish_confirmed=0`.
    #[test]
    fn validate_response_matches_across_source_ports() {
        let mut fp = FloodProtection::new();
        let sent_to: SocketAddr = "203.0.113.9:4672".parse().unwrap();
        let reply_from: SocketAddr = "203.0.113.9:54321".parse().unwrap();
        fp.track_request(sent_to, 0x44);
        assert!(
            fp.validate_response(reply_from, 0x4B),
            "reply from a different source port on the same IP must still validate"
        );
    }

    /// Answering a HELLO_REQ we cannot vouch for must not make its source a
    /// known peer, yet the HELLO_RES_ACK it asks for still has to validate.
    #[test]
    fn a_reply_to_an_unproven_source_validates_its_answer_without_a_relationship() {
        let mut fp = FloodProtection::new();
        let addr: SocketAddr = "203.0.113.50:4672".parse().unwrap();
        fp.track_unproven_reply(addr, 0x19);
        assert!(!fp.has_recent_request(addr.ip()));
        assert!(!fp.has_relationship(addr.ip(), false));
        assert!(fp.has_recent_ip(addr.ip()), "we did open a NAT mapping toward it");
        assert!(fp.validate_response(addr, 0x22));
        assert!(!fp.validate_response(addr, 0x22), "one reply buys one answer");

        fp.track_request(addr, 0x11);
        assert!(fp.has_recent_request(addr.ip()));
    }

    /// A HELLO_REQ flood from spoofed sources fills only its own tables: a
    /// request of ours sent before it still has its answer accepted.
    #[test]
    fn unproven_replies_are_capped_and_never_evict_our_requests() {
        let mut fp = FloodProtection::new();
        let ours: SocketAddr = "203.0.113.51:4672".parse().unwrap();
        fp.track_request(ours, 0x21);
        for i in 0..MAX_REPLIED_IPS + 100 {
            fp.track_unproven_reply(SocketAddr::new(filler_ip(i), 4672), 0x19);
        }
        assert_eq!(fp.unproven_replies.len(), MAX_UNPROVEN_REPLIES);
        assert_eq!(fp.replied_ips.len(), MAX_REPLIED_IPS);
        let newest = SocketAddr::new(filler_ip(MAX_REPLIED_IPS + 99), 4672);
        assert!(fp.validate_response(newest, 0x22), "the oldest goes first");
        assert!(fp.has_recent_request(ours.ip()));
        assert!(fp.validate_response(ours, 0x29));
    }

    /// Our own requests are capped too. The longest unused goes, with all that
    /// is kept for it, and one we have since repeated is kept.
    #[test]
    fn tracked_requests_are_capped_and_a_repeated_one_is_kept() {
        let mut fp = FloodProtection::new();
        let repeated = SocketAddr::new(filler_ip(0), 4672);
        let stale = SocketAddr::new(filler_ip(1), 4672);
        fp.track_request(repeated, 0x33);
        fp.track_request(stale, 0x33);
        // The clock may be coarse, and a repeat has to be later to count.
        std::thread::sleep(Duration::from_millis(30));
        fp.track_request(repeated, 0x33);
        for i in 2..MAX_TRACKED_REQUESTS + 1 {
            fp.track_request(SocketAddr::new(filler_ip(i), 4672), 0x33);
        }
        assert_eq!(fp.request_times.len(), MAX_TRACKED_REQUESTS);
        assert_eq!(fp.outgoing_requests.len(), MAX_TRACKED_REQUESTS);
        assert_eq!(fp.search_response_budgets.len(), MAX_TRACKED_REQUESTS);
        assert_eq!(fp.search_bursts.len(), MAX_TRACKED_REQUESTS);
        assert!(fp.recent_ips.len() <= MAX_RECENT_IPS);
        assert!(!fp.validate_response(stale, 0x3B));
        assert!(fp.validate_response(repeated, 0x3B));
        fp.cleanup();
        assert_eq!(fp.request_order.len(), fp.request_times.len());
    }

    /// The largest page passes for a requester that proved its address, and a
    /// next one after it; an unproven one runs out within two short answers.
    #[test]
    fn search_reply_budgets_fit_a_page_and_hold_an_unproven_source() {
        let now = Instant::now();
        let mut budgets = SearchReplyBudgets::new(now);
        let ip = filler_ip(7);
        let sent = |budgets: &mut SearchReplyBudgets, requester, at| {
            (0..1000)
                .take_while(|_| budgets.allow(ip, requester, 1420, at))
                .count()
        };
        let unproven = sent(&mut budgets, SearchRequester::Unproven, now);
        let capped = SearchRequester::Unproven.max_datagrams(SearchAnswer::Keyword);
        assert!(unproven >= capped);
        assert!(unproven <= 2 * capped);
        for requester in [SearchRequester::VerifiedContact, SearchRequester::Keyed] {
            let burst = sent(&mut budgets, requester, now);
            assert!(burst >= 2 * 60, "forged requests spent none of it: {burst}");
            assert!(burst < 200, "but it is bounded: {burst}");
        }
        let later = now + Duration::from_secs(2);
        assert!(
            sent(&mut budgets, SearchRequester::Keyed, later) >= 18,
            "and refills by an ordinary page"
        );
    }

    /// Keyword results are larger than sources, so only they get the longer
    /// answer, and a proven requester is told everything either way.
    #[test]
    fn only_keyword_answers_get_the_longer_unproven_allowance() {
        let unproven = |answer| SearchRequester::Unproven.max_datagrams(answer);
        assert_eq!(unproven(SearchAnswer::Keyword), 12);
        assert_eq!(unproven(SearchAnswer::Source), 4);
        assert_eq!(unproven(SearchAnswer::Note), 4);
        for answer in [SearchAnswer::Keyword, SearchAnswer::Source, SearchAnswer::Note] {
            assert_eq!(SearchRequester::VerifiedContact.max_datagrams(answer), usize::MAX);
            assert_eq!(SearchRequester::Keyed.max_datagrams(answer), usize::MAX);
        }
    }

    /// Many forged sources share one total, which leaves the proven ones theirs.
    #[test]
    fn search_replies_to_unproven_sources_are_bounded_in_total() {
        let now = Instant::now();
        let mut budgets = SearchReplyBudgets::new(now);
        let sent = (0..5_000)
            .filter(|i| budgets.allow(filler_ip(*i), SearchRequester::Unproven, 1420, now))
            .count();
        let (burst, _) = SearchRequester::Unproven.global_budget();
        assert_eq!(sent, (burst / 1420.0) as usize);
        assert_eq!(budgets.per_ip.len(), sent, "a refused source takes no slot");
        assert!(budgets.allow(filler_ip(1), SearchRequester::Keyed, 1420, now));

        budgets.cleanup(now + Duration::from_secs(3600));
        assert!(budgets.per_ip.is_empty() && budgets.order.is_empty());
    }

    /// SearchRes is legitimately multi-packet per one Search* request, but the
    /// tracker must not leave an unlimited 180-second response window open.
    #[test]
    fn search_response_budget_allows_batches_but_caps_floods() {
        let mut fp = FloodProtection::new();
        let addr: SocketAddr = "203.0.113.11:4672".parse().unwrap();
        fp.track_request(addr, 0x34);

        for i in 0..SEARCH_RES_BUDGET_PER_REQUEST {
            assert!(
                fp.validate_response(addr, 0x3B),
                "SearchRes batch {} should consume the request budget",
                i + 1
            );
        }
        assert!(
            !fp.validate_response(addr, 0x3B),
            "SearchRes beyond the per-request budget must be rejected"
        );
    }

    /// Regression test for the `publish_confirmed=0, wire=0` symptom: an
    /// obfuscated PublishRes presents as `opcode_hint=0xFF` before
    /// decryption, and eMule's `InTrackListIsAllowedPacket` falls through
    /// to `default: return 0;` for anything that isn't a tracked request
    /// opcode. So responses — encrypted or not — must never be
    /// rate-limited by the opcode layer.
    #[test]
    fn responses_bypass_per_opcode_rate_limit() {
        let mut fp = FloodProtection::new();
        let res_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        // Plain PublishRes (0x4B): 15 in a row from a known peer must
        // all pass the opcode layer. Under the old rules we'd stop at
        // DEFAULT_OPCODE_LIMIT*2 = 10 per 15s. Cap at 15 so Layer 2's
        // 40-pkt/s known-peer ceiling doesn't confuse the signal.
        for i in 0..15 {
            assert!(
                !fp.check_rate_limit_with_opcode(res_ip, true, 0x4B),
                "PublishRes #{} must not be rate-limited by opcode layer",
                i + 1
            );
        }
        // Obfuscated envelope: opcode_hint=0xFF. Must also fall through
        // the opcode layer because we can't classify it pre-decryption.
        let obf_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 43));
        for _ in 0..15 {
            assert!(!fp.check_rate_limit_with_opcode(obf_ip, true, 0xFF));
        }
        // Requests still get rate-limited. Bootstrap req limit is 2 per
        // 15s for unknown peers, so packet #3 must trip.
        let req_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44));
        assert!(!fp.check_rate_limit_with_opcode(req_ip, false, 0x01));
        assert!(!fp.check_rate_limit_with_opcode(req_ip, false, 0x01));
        assert!(
            fp.check_rate_limit_with_opcode(req_ip, false, 0x01),
            "3rd BootstrapReq from unknown peer must be rate-limited"
        );
    }
}
