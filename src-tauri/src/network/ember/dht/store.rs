use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use tracing::debug;

use crate::network::ember::{channel, crypto};

use super::publish::{
    channel_flags_from_data, channel_kind_from_data, CHANNEL_FLAG_DEPARTED, CHANNEL_FLAG_PRIVATE,
    CHANNEL_KIND_CLAIM, CHANNEL_KIND_EPOCH, CHANNEL_KIND_HANDOFF, CHANNEL_KIND_INDEX, CHANNEL_KIND_MODERATION,
    CHANNEL_KIND_OWNED_ROOMS, CHANNEL_KIND_PRESENCE, CHANNEL_KIND_SETTINGS, RECORD_TYPE_CHANNEL,
    RECORD_TYPE_FEED, RECORD_TYPE_FEED_LISTING, RECORD_TYPE_KEYWORD, RECORD_TYPE_SOURCE,
};
use super::{scale, EmberNodeId};

/// Maximum records per key (anti-spam).
///
/// KAD's equivalent is 1000 entries per keyword and this used to be 300, which
/// made Ember hold under a third of what the network it replaces serves for the
/// same word. The ratio against [`MAX_RECORDS_PER_PUBLISHER_PER_KEY`] was always
/// right; the absolute number was the part a user felt.
///
/// [`MAX_STORE_BYTES`] is deliberately left where it is, so this raises capacity
/// per *key* without raising what the process may resident-hold. The two degrade
/// differently: the byte budget sheds the records this node is least responsible
/// for, so it degrades by distance, while a key at this count refuses every
/// further record, which is by arrival order.
const MAX_RECORDS_PER_KEY: usize = 1000;
/// Maximum records one publisher may hold under a single key.
///
/// 15% of the key, matching both the ratio *and* the absolute allowance KAD
/// enforces (150 of 1000 entries per sender), so no single identity can crowd a
/// keyword out on its own.
///
/// The ratio alone was not enough. Every storer applies this same cap to the
/// same publisher key, so the ceiling is network-wide rather than per-node: at
/// 45 a user sharing 200 files with a word in common had 45 of them findable
/// under it *anywhere*, against KAD's 150. Reaching those records also needs
/// `FIND_VALUE` paging, since a datagram carries about five — raising this while
/// a peer could only ever serve its first window would have bought nothing but
/// replication traffic.
///
/// Enforced only by refusal. An earlier attempt at this displaced whichever
/// publisher held the most slots when a key was full, which reads as fairness
/// and is in fact an eviction primitive: publisher identity is a free keypair,
/// so an arrival with no slots always outranked an established publisher and
/// evicted one of its records. A few hundred keypairs stripped a healthy keyword
/// to one record per honest publisher, after which every holder had one, nobody
/// outranked anybody, and the key admitted no one ever again. Before that change
/// a full key merely refused newcomers, which at least left incumbents intact.
///
/// The lesson is worth keeping: while identity is free, a per-publisher rule can
/// only ever *withhold* capacity, never move it. Filling an empty key with seven
/// identities is still possible, here as in KAD; bounding that needs something
/// scarcer than a keypair, such as address diversity or proof of work.
///
/// Applies to our own records too, since `store_own_record` goes through the same
/// path: a user sharing more than 150 files under one word serves at most 150 of
/// them from their *own* store. That costs nothing in discoverability — every
/// record is still published to the nodes closest to the key, which is where
/// searchers look — and it is the same allowance we grant everyone else.
///
/// Public because publishers hold themselves to it: a record past it is refused
/// by every storer, so sending one buys nothing but the refusal.
pub const MAX_RECORDS_PER_PUBLISHER_PER_KEY: usize = 150;
/// [`MAX_RECORDS_PER_PUBLISHER_PER_KEY`] for feed listings, which share
/// sixteen index keys among every publisher. One identity keeps at most
/// `feed::FEEDS_PER_IDENTITY` feeds, so twice that leaves room for the
/// withdrawals of feeds it deleted, and a shard takes sixty identities, not
/// seven, to fill.
const MAX_FEED_LISTINGS_PER_PUBLISHER_PER_KEY: usize = 2 * crate::network::ember::feed::FEEDS_PER_IDENTITY;
/// Feed heads one publisher may hold across every key on this storer. Each
/// feed's head has a key of its own, so the per-key caps never bind: an
/// identity minting feeds without end would otherwise have each head kept
/// and replicated for 30 days. One identity keeps at most
/// `feed::FEEDS_PER_IDENTITY` feeds, and each it deletes leaves a tombstone
/// head for a month, so this is far past what a client publishes. A head
/// replacing one the publisher holds here is always taken.
const MAX_FEED_HEADS_PER_PUBLISHER: usize = 64;
/// Maximum total keys stored.
const MAX_KEYS: usize = 50_000;
/// Ceiling on resident record bytes.
///
/// Key and per-key counts alone left the total unbounded: 50,000 keys times
/// 1000 records is far more than a desktop application should ever hold, and
/// an attacker choosing keys can steer records at us deliberately. This is
/// the limit that actually protects memory; when it is reached the least
/// valuable records (furthest from our ID, then nearest expiry) are dropped,
/// so a full store still tracks the keys we are most responsible for. New keys
/// past where that trim reached are then refused rather than taken and dropped
/// again by the next one (see [`TrimMark`]).
const MAX_STORE_BYTES: usize = 48 * 1024 * 1024;

/// Part of the byte budget, one in this many, that records only a key's owner
/// can make ([`key_binding`] 0) may keep when the store trims by distance.
///
/// A room's governance or a feed's head is not one of many like it: when its
/// owner is away, the copies storers hold are all there is, and nobody else can
/// sign another. Bounded because anyone can mint a room or a feed and choose
/// where its records fall: past this share they go by distance like the rest,
/// so filling it costs honest keyword records no more than an eighth.
const OWNER_MADE_SHARE: usize = 8;

/// Distinct keys one publisher may hold before admission and eviction treat it
/// as crowding everyone else out.
///
/// Our node ID leads every frame we send, so a publisher can mint keys at any
/// XOR distance from it just by varying the low bytes — there is no hash to
/// grind — and both [`DhtStore::make_room_for_key`] and
/// [`DhtStore::enforce_byte_budget`] rank purely by that distance. Without a
/// share bound, one identity filling the map with keys a hair from our ID makes
/// every honest key look further away than everything held: the key cap then
/// refuses honest keys outright and the byte budget evicts honest records in
/// the flooder's favour.
///
/// An eighth of the map, which few honest remote publishers approach. A record
/// only lands here when we are among the k closest to its key, so one peer
/// holding 6,250 of our 50,000 keys means either a library the rest of the
/// network is far better placed to hold or a publisher steering keys at us.
/// A library of some ninety files per node of the overlay does reach the byte
/// share below, which is why a trim stops taking a publisher's keys first once
/// it is back under its share.
///
/// This can only ever *withhold* space, never move it — the same discipline
/// [`MAX_RECORDS_PER_PUBLISHER_PER_KEY`] records above, for the same reason.
/// Identity is a free keypair, so any rule that lets a publisher holding little
/// displace one holding much is an eviction primitive rather than fairness. It
/// follows that a Sybil spending one keypair per key is not bounded by this at
/// all; bounding that still needs something scarcer than a keypair.
const MAX_KEYS_PER_PUBLISHER: usize = MAX_KEYS / 8;

/// The same share of [`MAX_STORE_BYTES`], so the memory budget cannot be taken
/// with few keys and large records instead of many small ones.
const MAX_BYTES_PER_PUBLISHER: usize = MAX_STORE_BYTES / 8;

/// The shares while the overlay is no larger than one replica set (see
/// `engine::SELECTIVE_STORER_ON_CONTACTS`), so we are among the k closest to
/// every key and hold every record anyone publishes.
///
/// The eighth above rests on responsibility doing the filtering, and here
/// nothing does: on an overlay of a few nodes, each holding the whole network,
/// one honest library can be a quarter of everything. Held to an eighth, it is
/// refused new keys whatever their distance and evicted first — and since
/// every node reaches the same verdict, its records go from all of them at
/// once. Half still keeps one identity from taking the store.
const MAX_KEYS_PER_PUBLISHER_UNFILTERED: usize = MAX_KEYS / 2;
const MAX_BYTES_PER_PUBLISHER_UNFILTERED: usize = MAX_STORE_BYTES / 2;

/// What one resident record costs the budget.
///
/// Counting only `data.len()` understated the real figure badly: a `DhtRecord`
/// carries a 64-byte signature, a 32-byte publisher key, three `Instant`s and
/// the rest of its fields alongside the blob, so at the minimum record size the
/// struct outweighs its own payload and a "48 MB" store was holding closer to
/// 120 MB. Charging the fixed overhead as well makes the ceiling mean roughly
/// what it says. The map's own slots are still uncounted, and up to an eighth of
/// a key's record slots (see where one is added).
const fn record_cost(data_len: usize) -> usize {
    data_len + std::mem::size_of::<DhtRecord>()
}

/// Most records a store inside [`MAX_STORE_BYTES`] can hold, every one of them
/// the smallest it accepts.
pub const MAX_RESIDENT_RECORDS: usize =
    MAX_STORE_BYTES / record_cost(super::messages::MIN_STORE_RECORD_BYTES);

/// Least life a record must have left for a storer to replicate it onward.
///
/// A replicated record can wait in the sender's batch queue for up to ten
/// minutes, and the receiver ages it by its own clock. One with less left than
/// that dies on the way, and every storer it reaches refuses it as past its
/// TTL, under `timestamp`. And a copy that would live only minutes on its new
/// holder is not worth a replica set of frames: a publisher still sharing the
/// file re-signs it long before this, so one this close to lapsing is most
/// likely one whose publisher has left.
const MIN_REPLICATED_LIFE_SECS: i64 = 30 * 60;

/// Republish intervals for which other holders' copies and offers may stand in
/// for our own replication of a record.
///
/// Whoever offers us a copy, or sends it whole, resets the clock we replicate
/// it on, and nothing shows that they replicated it anywhere else. Records are
/// public, so one peer repeating itself every interval kept a record from ever
/// being replicated from here. Four intervals is eight hours, inside the 24 a
/// keyword record lives, so each holder takes its own turn at least once in
/// that life while one holder's pass still covers for the rest in between.
const MAX_DEFERRED_INTERVALS: u32 = 4;

/// Whether `record` is due for us to replicate: nobody has within `interval`,
/// or others have stood in for us for as long as they may.
fn replication_due(record: &DhtRecord, now: Instant, interval: Duration) -> bool {
    record.republish_due
        || now.duration_since(record.last_republished) >= interval
        || now.duration_since(record.own_turn_at) >= interval.saturating_mul(MAX_DEFERRED_INTERVALS)
}

/// Whether `record` has enough life left for a storer to replicate it.
fn worth_replicating(record: &DhtRecord, now_unix: i64) -> bool {
    record.expires_at_unix > now_unix.saturating_add(MIN_REPLICATED_LIFE_SECS)
}

/// Record TTL for everything that is not a source record.
const KEYWORD_RECORD_TTL: Duration = Duration::from_secs(24 * 3600);
/// Record TTL for source records.
///
/// A source record names an address to download from, so it stops being true
/// the moment that peer goes offline. A keyword record only says a file exists
/// under a word, which stays true whoever is online, so the two do not deserve
/// the same lifetime. Sharing one 24-hour TTL meant a peer that left kept being
/// handed to downloaders for the rest of the day, and nothing about the record
/// hinted that it was stale.
///
/// Publishers re-announce their own source records every two hours
/// (`EMBER_SOURCE_REPUBLISH` in `network::ember_publishing`), so six hours
/// survives one missed republish with two hours to spare — two in a row leave
/// it lapsing just as the third lands — while clearing a departed peer four
/// times sooner than before. KAD settles on five hours against a five-hour republish, which is a
/// tighter margin than this.
const SOURCE_RECORD_TTL: Duration = Duration::from_secs(6 * 3600);

/// Presence records are re-announced by members every 10 minutes; a 45-minute
/// TTL survives a few missed republishes without keeping a departed member
/// listed for a full day.
const CHANNEL_PRESENCE_TTL: Duration = Duration::from_secs(45 * 60);
/// Leave tombstones replace the live record under the same store key. Storers
/// that do not know `CHANNEL_FLAG_DEPARTED` keep applying the live TTL, which
/// is why ingest also drops the member.
///
/// It must be at least [`CHANNEL_PRESENCE_TTL`], not merely long enough to
/// outlive a republish interval. Expiry is absolute from `created_at`, so a
/// shorter tombstone lapses while the live record it displaced would still have
/// been valid — and presence records are public, held verbatim by every storer
/// and every searcher that received them. Once the sweep reclaims the
/// tombstone, re-storing a harvested live copy passes every check, because the
/// newer-copy guard has no resident left to compare against. The member is then
/// served as present, carrying its Noise key, so peers attempt rendezvous with
/// someone who left — repeatable at one datagram per key for as long as the
/// original record's own TTL had left to run.
const CHANNEL_PRESENCE_DEPARTED_TTL: Duration = CHANNEL_PRESENCE_TTL;

// Pinned for the same reason `CHANNEL_INDEX_TTL` is: a shorter value compiles,
// passes every test below, and quietly reopens the resurrection window.
const _: () = assert!(
    CHANNEL_PRESENCE_DEPARTED_TTL.as_secs() >= CHANNEL_PRESENCE_TTL.as_secs(),
    "a departure must outlive every live copy that could be replayed against it"
);

/// A room's public-index listing, which is what Discover walks.
///
/// Only the owner can refresh one: the record is signed by the *channel* key,
/// so no member can republish on the room's behalf, and a storer replicating it
/// re-sends the identical bytes that every node derives the same expiry from.
/// Under the 24-hour keyword default an established room therefore fell out of
/// Discover one day after its owner closed the app, while the members still
/// inside it carried on talking — the room had not died, it had only become
/// impossible to find. A week survives an ordinary absence.
///
/// The cost is the other direction: a room genuinely abandoned keeps its
/// listing for up to a week, so Discover can offer a room with nobody in it.
/// Presence records expire in 45 minutes and would show that room as empty, so
/// a stale listing is recoverable in the UI whereas a vanished one is not.
const CHANNEL_INDEX_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

// The whole point of the constant is that it outlasts the default it used to
// inherit. Equal values would compile, pass every test below, and quietly put
// rooms back to expiring a day after their owner leaves.
const _: () = assert!(
    CHANNEL_INDEX_TTL.as_secs() > KEYWORD_RECORD_TTL.as_secs(),
    "a room listing must outlive the generic keyword TTL"
);

/// A room's "this room has moved" record: an owner's handoff, or a nominee's
/// succession claim.
///
/// A member who was away when the room moved finds it here and nowhere else,
/// and the old room's owner gives its seed up once the handoff lands, so for a
/// day-long life the member who came back on day two was left in a room with
/// nobody in it. Its signer republishes it on a long, bounded cadence (see
/// `ember::channel::HANDOFF_RETIRED_REPUBLISH_SECS`), which is what keeps it on
/// storers running older builds that still drop it after a day.
const CHANNEL_HANDOFF_TTL: Duration = Duration::from_secs(30 * 24 * 3600);

// Same reasoning as the assertion above: equal to the keyword default, the
// constant would compile and quietly put stranded members back.
const _: () = assert!(
    CHANNEL_HANDOFF_TTL.as_secs() >= CHANNEL_INDEX_TTL.as_secs()
        && CHANNEL_HANDOFF_TTL.as_secs() > KEYWORD_RECORD_TTL.as_secs(),
    "a handoff must outlive a room listing and the generic keyword TTL"
);

/// A room's governance snapshot and its settings record, and each member's
/// sealed copy of its current content key, the owner's own among them.
///
/// Only the owner can refresh either, and does every few hours while its
/// device is up. The owner itself depends on them most when it is not: a
/// device restored from a backup rebuilds the rooms it owns from these — the
/// topic, bans, moderators and current key — and under the 24-hour keyword
/// default a device that had been off for a weekend came back to a room it
/// could sign for but not run. Newest still wins under the one store key, so
/// the length only decides how long the last snapshot outlives its owner.
const CHANNEL_GOVERNANCE_TTL: Duration = CHANNEL_HANDOFF_TTL;

const _: () = assert!(
    CHANNEL_GOVERNANCE_TTL.as_secs() == crate::network::ember::feed::FEED_HEAD_TTL_SECS as u64,
    "a feed head is kept as long as the publisher's tombstone schedule assumes"
);

const _: () = assert!(
    CHANNEL_GOVERNANCE_TTL.as_secs() > KEYWORD_RECORD_TTL.as_secs(),
    "a room's governance must outlive the generic keyword TTL"
);

/// How long a record of this type lives, from its leading type byte.
fn record_ttl(data: &[u8]) -> Duration {
    match data.first() {
        Some(&RECORD_TYPE_SOURCE) => SOURCE_RECORD_TTL,
        Some(&RECORD_TYPE_CHANNEL) => match channel_kind_from_data(data) {
            Some(CHANNEL_KIND_PRESENCE) => {
                if channel_flags_from_data(data)
                    .is_some_and(|f| f & CHANNEL_FLAG_DEPARTED != 0)
                {
                    CHANNEL_PRESENCE_DEPARTED_TTL
                } else {
                    CHANNEL_PRESENCE_TTL
                }
            }
            Some(CHANNEL_KIND_INDEX) => CHANNEL_INDEX_TTL,
            Some(CHANNEL_KIND_HANDOFF | CHANNEL_KIND_CLAIM) => CHANNEL_HANDOFF_TTL,
            Some(
                CHANNEL_KIND_MODERATION
                | CHANNEL_KIND_EPOCH
                | CHANNEL_KIND_OWNED_ROOMS
                | CHANNEL_KIND_SETTINGS,
            ) => CHANNEL_GOVERNANCE_TTL,
            _ => KEYWORD_RECORD_TTL,
        },
        // As long as a room's governance: a feed's publisher may be away for
        // days, and the head is the only way its followers find the list.
        Some(&RECORD_TYPE_FEED) => CHANNEL_GOVERNANCE_TTL,
        Some(&RECORD_TYPE_FEED_LISTING) => FEED_LISTING_TTL,
        _ => KEYWORD_RECORD_TTL,
    }
}

/// A feed's listing in the public index, and a withdrawal of one. A week: its
/// publisher signs it anew every hour it runs, so a listing outlives a
/// publisher's week away, while junk that fills a shard lapses within it
/// unless its signers keep re-signing it. A withdrawal lives as long, and so
/// outlives every listing it displaces.
const FEED_LISTING_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

const _: () = assert!(
    FEED_LISTING_TTL.as_secs() as i64 == crate::network::ember::feed::FEED_LISTING_TTL_SECS
        && FEED_LISTING_TTL.as_secs() > KEYWORD_RECORD_TTL.as_secs(),
    "publishers resend withdrawals for as long as storers keep listings"
);

use crate::network::ember::feed::FEED_LISTING_RESIGN_SECS;
/// How often a room's owner signs its listing anew, on the cadence of the
/// room's governance snapshot.
const ROOM_LISTING_RESIGN_SECS: i64 = crate::network::ember::channel::MODERATION_REPUBLISH_SECS;

/// How long a listing in a public index may go unsigned before a full shard
/// may drop it for another: two of its publisher's re-signs, and the skew
/// tolerance for a publisher whose clock is slow. `None` for anything that is
/// not a listing.
fn listing_stale_after(data: &[u8]) -> Option<i64> {
    if data.first() == Some(&RECORD_TYPE_FEED_LISTING) {
        Some(2 * FEED_LISTING_RESIGN_SECS + CLOCK_SKEW_TOLERANCE_SECS)
    } else if is_room_listing(data) {
        Some(2 * ROOM_LISTING_RESIGN_SECS + CLOCK_SKEW_TOLERANCE_SECS)
    } else {
        None
    }
}

// Both well inside the listings' week, or a full shard could never drop one.
const _: () = assert!(
    2 * ROOM_LISTING_RESIGN_SECS + CLOCK_SKEW_TOLERANCE_SECS < CHANNEL_INDEX_TTL.as_secs() as i64
        && 2 * FEED_LISTING_RESIGN_SECS + CLOCK_SKEW_TOLERANCE_SECS < FEED_LISTING_TTL.as_secs() as i64
);

/// Whether a record body is a room's listing in the public index, the only
/// thing a room index shard key holds.
pub(super) fn is_room_listing(data: &[u8]) -> bool {
    channel_kind_from_data(data) == Some(CHANNEL_KIND_INDEX)
}

fn is_presence_departure(data: &[u8]) -> bool {
    channel_kind_from_data(data) == Some(CHANNEL_KIND_PRESENCE)
        && channel_flags_from_data(data).is_some_and(|f| f & CHANNEL_FLAG_DEPARTED != 0)
}

/// How far a record's signed creation timestamp may sit in the future before
/// we treat it as bogus (clock-skew tolerance between peers).
const CLOCK_SKEW_TOLERANCE_SECS: i64 = 3600;

/// The skew tolerance for a record that lives `ttl_secs`.
///
/// An hour is a fraction of a keyword's day but more than a presence record's
/// whole 45-minute life, so a flat hour let a future-dated presence outlive
/// its TTL and beat the tombstone that should have replaced it.
fn skew_tolerance_secs(ttl_secs: i64) -> i64 {
    CLOCK_SKEW_TOLERANCE_SECS.min(ttl_secs / 2)
}

/// Whether a record body a search was offered is within its life: the rule a
/// storer admits it under, with the skew tolerance granted once more in each
/// direction for the searcher's own clock. The storer's bounds alone stacked
/// that clock's error on the publisher's, so a searcher half an hour slow
/// refused most presence records and one over an hour slow refused fresh
/// records of every type. Unsigned fields only, so check the signature
/// separately. `false` for a body too short to carry a timestamp.
pub(crate) fn record_is_current(data: &[u8], now_unix: i64) -> bool {
    let Some(created_at) = data.get(105..113).and_then(|b| b.try_into().ok()).map(i64::from_le_bytes)
    else {
        return false;
    };
    let ttl_secs = record_ttl(data).as_secs() as i64;
    let skew = skew_tolerance_secs(ttl_secs);
    created_at <= now_unix + 2 * skew && now_unix.saturating_sub(created_at) < ttl_secs + skew
}

/// One record on its way to or from disk.
///
/// Only `data` and `signature` are load-bearing on the way back in. Everything
/// else is written for the older builds that read this file and is re-derived
/// from the signed body by [`DhtStore::restore`] — the key it is filed under, the
/// publisher, and the creation time its expiry is computed from — because none of
/// these fields is covered by the signature, so believing them would let anything
/// that can write here file a genuine record under the wrong key or with a life
/// it was never granted. A record already past its TTL is refused, so the file
/// cleans itself up.
#[derive(Debug, Clone)]
pub struct PersistedRecord {
    pub key: [u8; 16],
    pub data: Vec<u8>,
    pub signature: [u8; 64],
    pub publisher_key: [u8; 32],
    pub created_at: i64,
    pub attributed_ip: Option<std::net::Ipv4Addr>,
}

/// One live key in the local store, for the diagnostic UI (slice 16).
#[derive(Debug, Clone)]
pub struct DhtStoreEntry {
    pub key: [u8; 16],
    pub record_count: u32,
    pub keyword_records: u32,
    pub source_records: u32,
}

/// Whether a record from the same publisher for the same file, created at
/// `created_at` and signed `signature`, may replace `resident`.
///
/// Older never replaces newer. Two different records stamped the same second
/// settle on the larger signature, as members do (see
/// `publish::moderation_supersedes`), so the copy a key serves does not depend
/// on which one reached this node last. Re-storing the identical record still
/// replaces it, which is how a republish refreshes it.
///
/// A feed's heads go by their sequence first, as followers rank them: one
/// device's republish of an older head, signed later, or a head published
/// after the clock went back, would otherwise be ranked by its stamp alone.
fn resident_gives_way(resident: &DhtRecord, data: &[u8], created_at: i64, signature: &[u8; 64]) -> bool {
    let sequences = (
        super::publish::SignedRecord::feed_head_sequence_of(&resident.data),
        super::publish::SignedRecord::feed_head_sequence_of(data),
    );
    if let (Some(held), Some(incoming)) = sequences {
        if held != incoming {
            return incoming > held;
        }
    }
    match created_at.cmp(&resident.created_at) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => *signature >= resident.signature,
    }
}

/// Cumulative store refusals, broken down by the cap or check that fired.
#[derive(Debug, Clone, Copy, Default)]
pub struct StoreRejectStats {
    pub signature: u64,
    pub timestamp: u64,
    /// Of `timestamp`, the copies refused because the key already holds a
    /// newer one from the same publisher, which says nothing about anyone's
    /// clock: a storer that missed a republish replicates what it has.
    pub older_copy: u64,
    pub key_cap: u64,
    /// New keys refused past where a full store last trimmed to.
    pub no_room: u64,
    pub source_ip_cap: u64,
    pub publisher_cap: u64,
    pub per_key_cap: u64,
    pub unparseable: u64,
}

/// A signed record stored in the DHT.
#[derive(Debug, Clone)]
pub struct DhtRecord {
    /// The raw record data (application-specific encoding).
    pub data: Vec<u8>,
    /// Ed25519 signature over the record data from the publisher.
    pub signature: [u8; 64],
    /// Ed25519 public key of the publisher.
    pub publisher_key: [u8; 32],
    /// When this record was stored locally. Retained for diagnostics and
    /// `Debug` output; expiry and replication are driven by `expires_at_unix`
    /// and `last_republished` rather than by store time.
    #[allow(dead_code)]
    pub stored_at: Instant,
    /// The publisher's signed creation time, kept so a replayed older copy
    /// cannot replace a newer one.
    pub created_at: i64,
    /// Address the per-address cap counts this record against, when it should
    /// not be the one the record declares. A public room's member declares
    /// none, and is counted against the peer they announced from.
    ///
    /// A firewalled source record is exempt from the anti-reflection IP bind,
    /// so its declared address is unverified and an attacker can invent a new
    /// one per record — each getting a fresh quota. Those are attributed to
    /// the peer we actually received them from instead.
    pub attributed_ip: Option<std::net::Ipv4Addr>,
    /// Whether `attributed_ip` is the buddy the record's own signed trailer
    /// names, which is what earns the relayed allowance (see
    /// [`source_ip_class`]).
    pub attributed_to_buddy: bool,
    /// When this record expires, as a unix timestamp.
    ///
    /// Wall clock, not [`Instant`], because this is not a local schedule: it is
    /// `created_at + `[`record_ttl`], both read from the publisher's signed body,
    /// so it is the same death time every other holder of these bytes computes.
    /// A body dated ahead of our clock is the exception, aged from our clock
    /// instead, so tolerated skew cannot lengthen its life.
    /// The neighbouring `last_republished` and `stored_at` are the opposite case
    /// — purely local intervals — and stay monotonic.
    ///
    /// It was an `Instant` derived from the remaining lifetime at admission, and
    /// that split the one fact across two clocks. A forward step of the wall
    /// clock (NTP correcting a drifted machine) or a suspend that the monotonic
    /// clock does not count left the signed TTL over while `expires_at` was
    /// still in the future, so this node went on serving the record on
    /// `FIND_VALUE` and republishing it to the k-closest, where everyone
    /// recomputed the age from the same signed bytes and refused it. A zombie
    /// for the length of the skew, and invisible: locally it looked live.
    ///
    /// Going backwards is not symmetrical and does not need guarding here: it
    /// extends the record's local life to exactly what its signed body claims,
    /// which is what the rest of the network is enforcing anyway. Admission
    /// tolerates [`CLOCK_SKEW_TOLERANCE_SECS`] of it on the creation side.
    pub expires_at_unix: i64,
    /// When we last (re)published this record to the closest nodes. Used by
    /// the maintenance loop to replicate records on a schedule so they
    /// survive node churn. Initialised to the store time so a freshly
    /// stored record isn't immediately republished.
    pub last_republished: Instant,
    /// When we last replicated this exact copy ourselves, or first stored it.
    /// Unlike `last_republished`, no other holder can move it. See
    /// [`MAX_DEFERRED_INTERVALS`].
    pub own_turn_at: Instant,
    /// Set when a republish was handed out but never made it onto the wire,
    /// so the next pass picks the record up regardless of the clock.
    ///
    /// A flag rather than an old `last_republished`: `Instant` counts from
    /// boot, so `Instant::now() - 24h` is not representable on a machine that
    /// has been up for less than a day and the saturating fallback stamped the
    /// record as *just* republished — the exact opposite of due, and silently,
    /// on what is the common desktop case.
    pub republish_due: bool,
    /// The keys the words of the record's name hash to, at most
    /// [`MAX_NAME_KEYS_PER_RECORD`] of them, kept from the moment the record
    /// is stored and charged to the byte budget with it (see
    /// [`resident_cost`]). Filled on the way in rather than on the first
    /// multi-keyword `FIND_VALUE`, because a charge that grew after admission
    /// would no longer match what is discharged when the record leaves.
    ///
    /// Kept only for the types filed under whatever key their signer chose
    /// ([`key_binding`] 2 and 3), which are what sits under a keyword's key
    /// for such a query to intersect; the rest live under keys derived from
    /// their own body and work theirs out if ever asked. Never persisted: it
    /// is derived from `data` alone.
    pub name_keys: Option<Box<[[u8; 16]]>>,
}

/// Name keys a stored record keeps (see [`DhtRecord::name_keys`]).
///
/// A name long enough to fill its record has a few hundred words, in up to
/// three spellings, and every key held is charged to the budget. The earliest
/// words are kept: a record whose name carries a query's other words past them
/// is still served, after the records known to carry them.
pub const MAX_NAME_KEYS_PER_RECORD: usize = 64;

/// The name keys of record body `data` (see [`DhtRecord::name_keys`]).
fn name_keys_of(data: &[u8]) -> Box<[[u8; 16]]> {
    super::publish::name_bytes_from_record_data(data)
        .map(|name| {
            let mut keys = super::search::name_word_key_list(&String::from_utf8_lossy(name));
            keys.truncate(MAX_NAME_KEYS_PER_RECORD);
            keys.into_boxed_slice()
        })
        .unwrap_or_default()
}

impl DhtRecord {
    /// [`Self::name_keys`], or for a record that keeps none, worked out now.
    pub fn name_keys(&self) -> std::borrow::Cow<'_, [[u8; 16]]> {
        match &self.name_keys {
            Some(keys) => std::borrow::Cow::Borrowed(keys),
            None => std::borrow::Cow::Owned(name_keys_of(&self.data).into_vec()),
        }
    }
}

/// What a resident record costs the budget: [`record_cost`] and the name keys
/// it keeps. Fixed for the record's life, so a charge and its discharge agree.
fn resident_cost(record: &DhtRecord) -> usize {
    record_cost(record.data.len()) + record.name_keys.as_ref().map_or(0, |keys| std::mem::size_of_val(&**keys))
}

/// What a resident record charges its publisher's share: the record alone.
/// The name keys are ours, worked out for lookups, and charging them to the
/// publisher tipped a large honest library over its share on a small network,
/// where it is evicted first everywhere at once.
fn share_cost(record: &DhtRecord) -> usize {
    record_cost(record.data.len())
}

/// What one publisher currently occupies.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct PublisherLoad {
    /// Distinct keys it holds at least one record under.
    keys: usize,
    /// Resident bytes, charged exactly as the store-wide total is.
    bytes: usize,
    /// Feed heads it holds, across every key. See
    /// [`MAX_FEED_HEADS_PER_PUBLISHER`].
    feed_heads: usize,
}

/// Whether a record body is a feed head, which [`PublisherLoad::feed_heads`]
/// counts.
fn is_feed_head(data: &[u8]) -> bool {
    data.first() == Some(&RECORD_TYPE_FEED)
}

/// How firmly a record is bound to the key it is filed under, lowest first:
///
/// - `0`: only the key's owner can make it — a room's moderation, handoff,
///   settings or key-epoch record, an owned-rooms list, a feed head;
/// - `1`: its key follows from its own body, though anyone may make one — a
///   source, a room's listing or claim, a feed listing, a member's presence in
///   a public room;
/// - `2`: filed under whatever key its signer chose — a keyword record, or
///   presence whose key we cannot work out: a private room's, whose secret we
///   do not have, or one filed where it does not belong;
/// - `3`: a type this build does not know.
///
/// A key is served lowest first, and a full key makes room for a `0` or `1` by
/// dropping a `2` or `3` not filed under a word of its own name: otherwise records anyone can file anywhere buried or
/// shut out the ones a room, feed or file depends on, under keys anyone can
/// derive.
pub(super) fn key_binding(data: &[u8]) -> u8 {
    match data.first().copied() {
        Some(RECORD_TYPE_FEED) => 0,
        Some(RECORD_TYPE_CHANNEL) => match channel_kind_from_data(data) {
            Some(
                CHANNEL_KIND_MODERATION
                | CHANNEL_KIND_HANDOFF
                | CHANNEL_KIND_SETTINGS
                | CHANNEL_KIND_EPOCH
                | CHANNEL_KIND_OWNED_ROOMS,
            ) => 0,
            Some(CHANNEL_KIND_PRESENCE) => {
                if is_presence_under_its_own_key(data) {
                    1
                } else {
                    2
                }
            }
            _ => 1,
        },
        Some(RECORD_TYPE_SOURCE | RECORD_TYPE_FEED_LISTING) => 1,
        Some(RECORD_TYPE_KEYWORD) => 2,
        _ => 3,
    }
}

/// Whether `data` is a member's presence in a public room, under the key that
/// room's presence has at the time it was signed.
///
/// A public room's key folds in only its id and pubkey, both in the record, and
/// the epoch. The one before counts too: a release that took the epoch and the
/// time apart could sign just past the turn of one.
fn is_presence_under_its_own_key(data: &[u8]) -> bool {
    if channel_kind_from_data(data) != Some(CHANNEL_KIND_PRESENCE)
        || channel_flags_from_data(data).is_none_or(|flags| flags & CHANNEL_FLAG_PRIVATE != 0)
    {
        return false;
    }
    let Some((key, _, signed_at)) = signed_identity_from_record_data(data) else {
        return false;
    };
    let room = file_hash_from_record_data(data);
    let secret = channel::public_join_secret(&ember_digest_from_record_data(data));
    let epoch = channel::presence_epoch(signed_at);
    [epoch, epoch.saturating_sub(1)].into_iter().any(|epoch| channel::presence_key(&room, &secret, epoch) == key)
}

/// The address `record`'s place in its key is counted against, of a peer at
/// `from`: a member's own, as nobody passes presence on. `None` for any other
/// record.
pub(super) fn presence_sender(data: &[u8], from: std::net::IpAddr) -> Option<std::net::Ipv4Addr> {
    match from.to_canonical() {
        std::net::IpAddr::V4(ip) if is_presence_under_its_own_key(data) => Some(ip),
        _ => None,
    }
}

/// Whether the key holding `records` may be given up to make room for a key
/// we do not hold yet.
///
/// Not when more than one publisher holds records there, nor when any is one
/// only the key's owner can make ([`key_binding`] 0). The incoming key is one
/// its sender was free to choose, keyword keys outright and feed-head locators
/// for a little grinding, and a feed head lives a month; a key several
/// publishers found worth filing under, or one a room or feed depends on, is
/// not worth less than that. A key one identity alone holds is what a flood
/// could have planted, and what it may displace.
fn key_is_displaceable(records: &[DhtRecord]) -> bool {
    let Some(first) = records.first() else {
        return true;
    };
    records
        .iter()
        .all(|r| r.publisher_key == first.publisher_key && key_binding(&r.data) != 0)
}

/// Per-publisher occupancy of the store, kept so [`MAX_KEYS_PER_PUBLISHER`] and
/// [`MAX_BYTES_PER_PUBLISHER`] can be answered without scanning 50,000 keys on
/// the store hot path.
///
/// Every path that inserts, replaces, evicts, expires or drops a record goes
/// through [`Self::charge`] / [`Self::discharge`], and nothing else may touch
/// the map. That single rule is the whole safety argument: admission depends on
/// these counts, so drift is permanent in either direction — too high refuses an
/// honest publisher for the life of the process, too low retires the bound
/// silently.
///
/// Deliberately not `Default`: a zero share reads as "everyone is over their
/// share", which is the one value that must never be reachable by accident.
struct PublisherIndex {
    load: HashMap<[u8; 32], PublisherLoad>,
    /// How many publishers are currently past a share, so "is anyone crowding
    /// the store?" stays O(1) on the refusal path.
    over_share: usize,
    key_share: usize,
    byte_share: usize,
    /// Our own publisher key, never counted as crowding. The shares exist to
    /// stop one *remote* identity taking the store, and `store_own_record`
    /// files our own records through this same path, so counting them would
    /// make a large local library refuse itself — and our own search reads our
    /// own store first.
    local: Option<[u8; 32]>,
    /// Set by a scan that found no key held solely by over-share publishers,
    /// cleared by any charge or discharge. Without it, a flood arriving while
    /// one publisher sits over its share buys a full scan per refused record —
    /// exactly what `furthest_key_distance` exists to prevent for distance.
    no_crowding_victim: bool,
}

impl PublisherIndex {
    fn new(key_share: usize, byte_share: usize) -> Self {
        Self {
            load: HashMap::new(),
            over_share: 0,
            key_share,
            byte_share,
            local: None,
            no_crowding_victim: false,
        }
    }

    /// Whether `publisher` is holding more of the store than its share.
    fn over_share(&self, publisher: &[u8; 32]) -> bool {
        if self.local.as_ref() == Some(publisher) {
            return false;
        }
        self.load
            .get(publisher)
            .is_some_and(|l| l.keys >= self.key_share || l.bytes >= self.byte_share)
    }

    /// Whether anyone at all is. O(1), so the refusal path can ask per record.
    fn anyone_over_share(&self) -> bool {
        self.over_share > 0
    }

    /// Whether `publisher` holds as many feed heads as it may. Never for our
    /// own key, for the reason [`Self::local`] gives.
    fn feed_heads_full(&self, publisher: &[u8; 32]) -> bool {
        self.local.as_ref() != Some(publisher)
            && self.load.get(publisher).is_some_and(|l| l.feed_heads >= MAX_FEED_HEADS_PER_PUBLISHER)
    }

    /// Note a record entering the store. `first_under_key` is whether this
    /// publisher held nothing else under that key; `feed_head` whether the
    /// record is one ([`is_feed_head`]).
    fn charge(&mut self, publisher: &[u8; 32], bytes: usize, first_under_key: bool, feed_head: bool) {
        self.no_crowding_victim = false;
        let counted = self.local.as_ref() != Some(publisher);
        let (key_share, byte_share) = (self.key_share, self.byte_share);
        let load = self.load.entry(*publisher).or_default();
        let was = counted && (load.keys >= key_share || load.bytes >= byte_share);
        load.bytes = load.bytes.saturating_add(bytes);
        if first_under_key {
            load.keys = load.keys.saturating_add(1);
        }
        if feed_head {
            load.feed_heads = load.feed_heads.saturating_add(1);
        }
        let now = counted && (load.keys >= key_share || load.bytes >= byte_share);
        if now && !was {
            self.over_share = self.over_share.saturating_add(1);
        }
    }

    /// Note a record leaving it. `last_under_key` is whether that was this
    /// publisher's last record under that key.
    fn discharge(&mut self, publisher: &[u8; 32], bytes: usize, last_under_key: bool, feed_head: bool) {
        self.no_crowding_victim = false;
        let counted = self.local.as_ref() != Some(publisher);
        let (key_share, byte_share) = (self.key_share, self.byte_share);
        let Some(load) = self.load.get_mut(publisher) else {
            return;
        };
        let was = counted && (load.keys >= key_share || load.bytes >= byte_share);
        load.bytes = load.bytes.saturating_sub(bytes);
        if last_under_key {
            load.keys = load.keys.saturating_sub(1);
        }
        if feed_head {
            load.feed_heads = load.feed_heads.saturating_sub(1);
        }
        let now = counted && (load.keys >= key_share || load.bytes >= byte_share);
        if was && !now {
            self.over_share = self.over_share.saturating_sub(1);
        }
        // Dropping spent entries is what bounds the map by the resident record
        // set rather than by every publisher ever seen.
        if load.keys == 0 && load.bytes == 0 {
            self.load.remove(publisher);
        }
    }

    fn set_local(&mut self, publisher: [u8; 32]) {
        self.local = Some(publisher);
        self.recount();
    }

    fn set_shares(&mut self, key_share: usize, byte_share: usize) {
        self.no_crowding_victim = false;
        self.key_share = key_share;
        self.byte_share = byte_share;
        self.recount();
    }

    /// Re-derive `over_share` after a change to what "over share" means.
    fn recount(&mut self) {
        let local = self.local;
        let (key_share, byte_share) = (self.key_share, self.byte_share);
        self.over_share = self
            .load
            .iter()
            .filter(|(publisher, load)| {
                local.as_ref() != Some(*publisher)
                    && (load.keys >= key_share || load.bytes >= byte_share)
            })
            .count();
    }
}

/// Where the last trim by distance reached, and so where the next would start.
///
/// A trim used to leave no trace: the keys it gave up were offered back by the
/// nodes still holding them, taken, checked, acked and given up again by the
/// next trim, for as long as the store stayed full. Now a key we do not hold is
/// refused while it lies at or past `boundary`, and the storers nearer to it
/// keep it (see [`DhtStore::refuse_for_room`]).
///
/// It counts only while the store holds at least what a trim leaves. Below that
/// there is room, and any key we are responsible for may have it, so a refusal
/// never leaves the store emptier than the trim it saves would. The boundary
/// itself says nothing about room: anyone can file records next to our public
/// ID until it lies next to us too, and it would still be there once they had
/// lapsed. Each trim sets it anew, and a restart starts without one.
#[derive(Debug, Clone, Copy)]
struct TrimMark {
    /// XOR distance from our ID of the nearest key the trim took records from.
    boundary: [u8; 16],
    /// Whether owner-made records had filled the share kept for them
    /// ([`OWNER_MADE_SHARE`]), so that one more past the boundary would only
    /// be trimmed.
    owner_share_full: bool,
}

/// One key as a trim ranks it.
struct TrimCandidate {
    key: [u8; 16],
    /// XOR distance from our ID.
    distance: [u8; 16],
    /// Held only by publishers past their share.
    crowding: bool,
    /// What its records only its owner can make cost ([`key_binding`] 0).
    owner_made: usize,
}

/// Local DHT key-value store for Ember DHT.
///
/// Stores signed records indexed by 16-byte keys (BLAKE3 hashes of keywords,
/// file hashes, etc.). Each key can have multiple records (e.g., multiple
/// sources for the same file).
pub struct DhtStore {
    entries: HashMap<[u8; 16], Vec<DhtRecord>>,
    /// Who holds how much of `entries`. See [`PublisherIndex`].
    publisher_index: PublisherIndex,
    /// Whether records reach us only for keys we are among the k closest to,
    /// which is what the per-publisher shares are sized for. See
    /// [`MAX_KEYS_PER_PUBLISHER_UNFILTERED`].
    responsibility_filtered: bool,
    /// Current permissiveness of the abuse limits, refreshed from the routing
    /// table. Defaults to the most permissive tier so a store used before the
    /// scale is known never rejects a legitimate record.
    scale: scale::NetworkScale,
    /// Where the next republish scan resumes: the key to start at and how
    /// many of its records the previous pass already took. `None` starts a
    /// fresh pass. Keyed rather than positional, because the map's iteration
    /// order reshuffles on every mutation.
    republish_cursor: Option<([u8; 16], usize)>,
    /// Running total of record body bytes, so the byte budget can be checked
    /// without walking every key.
    bytes: usize,
    /// Our node ID, used to decide which records are least worth keeping when
    /// the budget is reached. `None` until set, in which case eviction falls
    /// back to expiry order alone.
    local_id: Option<EmberNodeId>,
    /// Resident-byte ceiling. A field rather than a constant so tests can
    /// exercise eviction without signing tens of thousands of records.
    byte_budget: usize,
    /// Distinct-key ceiling. A field for the same reason as `byte_budget`:
    /// filling 50,000 keys for real would mean 50,000 signature verifications.
    key_budget: usize,
    /// Records refused for want of a free key slot, after eviction was tried.
    key_cap_rejections: u64,
    /// Signature did not verify against the claimed publisher key.
    ///
    /// Checked after the creation-date window, so a body that is both forged
    /// and out of date is counted under `timestamp_rejections` instead.
    signature_rejections: u64,
    /// Creation timestamp too far in the future, already past TTL, or older
    /// than the copy held. Includes bodies whose signature was never checked
    /// because this refused them first, here or in the inbound path's
    /// [`DhtStore::created_at_admissible`] pre-check.
    timestamp_rejections: u64,
    /// Per-IP source-record cap (`max_sources_per_ip`).
    source_ip_cap_rejections: u64,
    /// One publisher already holds `MAX_RECORDS_PER_PUBLISHER_PER_KEY` here.
    publisher_cap_rejections: u64,
    /// The key already holds `MAX_RECORDS_PER_KEY` live records.
    per_key_cap_rejections: u64,
    /// Body that no reader would accept: too short to carry a record header,
    /// truncated before the signed identity fields, or naming a different key
    /// in its signed body than the one it was filed under.
    unparseable_rejections: u64,
    /// Upper bound on the XOR distance of the furthest key the key cap may
    /// give up ([`key_is_displaceable`]), or `None` when unknown.
    ///
    /// Exists to keep the *refusal* path O(1) once the key map is full. Without
    /// it, every record of a flood aimed at random distant keys would drive a
    /// full scan looking for a victim — turning a cap meant to bound memory
    /// into a way to burn CPU.
    ///
    /// Only ever an over-estimate: it is set from a real scan, a new key raises
    /// it to cover the newcomer, and removing a whole key can only bring the
    /// true value closer. Removing *records* is the exception, since a key
    /// several publishers held can be left to one, so every path that removes
    /// records from a key it keeps clears this. Over-estimating costs an extra
    /// scan; under-estimating would refuse a key we should have taken, so the
    /// direction matters.
    furthest_key_distance: Option<[u8; 16]>,
    /// Where the last trim by distance reached. See [`TrimMark`].
    trim_mark: Option<TrimMark>,
    /// New keys refused past that mark.
    no_room_rejections: u64,
    /// Of `timestamp_rejections`, copies older than the one held.
    older_copy_rejections: u64,
    /// Ed25519 checks `store_record` has made, so a test can see a caller's
    /// proof spare one.
    #[cfg(test)]
    pub(super) signature_checks: u64,
    /// The instant replication reads in place of the real one, so `ember_sim`
    /// can run its interval on a simulated clock.
    #[cfg(test)]
    clock: Option<Instant>,
    /// Whether a declined offer of a copy we hold stamps it as replicated.
    /// Off reproduces 1.8.3, which did not.
    #[cfg(test)]
    stamp_offered_copies: bool,
}

/// XOR distance between two 128-bit ids.
fn xor_distance(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut d = [0u8; 16];
    for i in 0..16 {
        d[i] = a[i] ^ b[i];
    }
    d
}

impl DhtStore {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            publisher_index: PublisherIndex::new(MAX_KEYS_PER_PUBLISHER, MAX_BYTES_PER_PUBLISHER),
            responsibility_filtered: true,
            scale: scale::NetworkScale::Bootstrap,
            republish_cursor: None,
            bytes: 0,
            local_id: None,
            byte_budget: MAX_STORE_BYTES,
            key_budget: MAX_KEYS,
            key_cap_rejections: 0,
            signature_rejections: 0,
            timestamp_rejections: 0,
            source_ip_cap_rejections: 0,
            publisher_cap_rejections: 0,
            per_key_cap_rejections: 0,
            unparseable_rejections: 0,
            furthest_key_distance: None,
            trim_mark: None,
            no_room_rejections: 0,
            older_copy_rejections: 0,
            #[cfg(test)]
            signature_checks: 0,
            #[cfg(test)]
            clock: None,
            #[cfg(test)]
            stamp_offered_copies: true,
        }
    }

    /// The instant replication stamps and intervals are read against, and
    /// the engine's window for collapsing a re-sent copy.
    pub(super) fn instant_now(&self) -> Instant {
        #[cfg(test)]
        if let Some(at) = self.clock {
            return at;
        }
        Instant::now()
    }

    /// Read `at` as the current instant for replication. See `ember_sim`.
    #[cfg(test)]
    pub(crate) fn set_clock_for_test(&mut self, at: Instant) {
        self.clock = Some(at);
    }

    #[cfg(test)]
    pub(crate) fn set_stamp_offered_copies_for_test(&mut self, on: bool) {
        self.stamp_offered_copies = on;
    }

    /// Whether a live record under `key` carries a signature starting with
    /// `signature_prefix`: whether we already hold that exact copy.
    ///
    /// A signature is over the whole record, so eight bytes of it name one
    /// copy among the records a key holds as surely as a digest of the bytes
    /// would, without hashing anything we hold to answer.
    #[cfg(test)]
    pub fn holds_copy(&self, key: &[u8; 16], signature_prefix: &[u8; 8]) -> bool {
        let now_unix = chrono::Utc::now().timestamp();
        self.entries.get(key).is_some_and(|records| {
            records
                .iter()
                .any(|r| r.expires_at_unix > now_unix && r.signature[..8] == signature_prefix[..])
        })
    }

    /// A peer is replicating the copy under `key` whose signature starts with
    /// `signature_prefix` and offered it to us. If we hold it, stamp it as just
    /// replicated, as the same copy sent whole is when it replaces ours, and say
    /// so.
    ///
    /// Without the stamp, every holder of a record replicated it every
    /// interval: a copy sent whole reset the others' clocks, and an offer they
    /// declined reset nothing. The stamp only stands in for our own turn for
    /// [`MAX_DEFERRED_INTERVALS`], as anyone can name a copy we hold.
    pub fn note_copy_offered(&mut self, key: &[u8; 16], signature_prefix: &[u8; 8]) -> bool {
        #[cfg(test)]
        if !self.stamp_offered_copies {
            return self.holds_copy(key, signature_prefix);
        }
        let now = self.instant_now();
        let now_unix = chrono::Utc::now().timestamp();
        let Some(record) = self.entries.get_mut(key).and_then(|records| {
            records
                .iter_mut()
                .find(|r| r.expires_at_unix > now_unix && r.signature[..8] == signature_prefix[..])
        }) else {
            return false;
        };
        record.last_republished = now;
        record.republish_due = false;
        true
    }

    /// Bytes the store's records are charged, and the most it may hold.
    pub fn byte_usage(&self) -> (usize, usize) {
        (self.bytes, self.byte_budget)
    }

    /// Cumulative store refusals broken down by cause.
    pub fn reject_stats(&self) -> StoreRejectStats {
        StoreRejectStats {
            signature: self.signature_rejections,
            timestamp: self.timestamp_rejections,
            older_copy: self.older_copy_rejections,
            key_cap: self.key_cap_rejections,
            no_room: self.no_room_rejections,
            source_ip_cap: self.source_ip_cap_rejections,
            publisher_cap: self.publisher_cap_rejections,
            per_key_cap: self.per_key_cap_rejections,
            unparseable: self.unparseable_rejections,
        }
    }

    /// Track how permissive the abuse limits should currently be.
    pub fn set_scale(&mut self, scale: scale::NetworkScale) {
        self.scale = scale;
    }

    /// Tell the store whether the proximity gate is filtering what reaches it,
    /// which sets how large a share one publisher may hold.
    pub fn set_responsibility_filtered(&mut self, filtered: bool) {
        if self.responsibility_filtered == filtered {
            return;
        }
        self.responsibility_filtered = filtered;
        if filtered {
            self.publisher_index
                .set_shares(MAX_KEYS_PER_PUBLISHER, MAX_BYTES_PER_PUBLISHER);
        } else {
            self.publisher_index.set_shares(
                MAX_KEYS_PER_PUBLISHER_UNFILTERED,
                MAX_BYTES_PER_PUBLISHER_UNFILTERED,
            );
        }
    }

    #[cfg(test)]
    pub(super) fn responsibility_filtered_for_test(&self) -> bool {
        self.responsibility_filtered
    }

    /// Tell the store our node ID so it can rank records by responsibility
    /// when the byte budget forces an eviction.
    pub fn set_local_id(&mut self, local_id: EmberNodeId) {
        self.local_id = Some(local_id);
    }

    /// Tell the store which publisher key is our own, so the per-publisher
    /// shares never apply to records we authored. See [`PublisherIndex::local`].
    pub fn set_local_publisher_key(&mut self, publisher_key: [u8; 32]) {
        self.publisher_index.set_local(publisher_key);
    }

    /// Resident record bytes. The observable side of the byte budget, for the
    /// tests that pin eviction.
    #[cfg(test)]
    pub fn byte_len(&self) -> usize {
        self.bytes
    }

    /// Shrink the byte ceiling so eviction can be exercised without signing
    /// tens of thousands of records (Ed25519 verification dominates in a
    /// debug build).
    #[cfg(test)]
    pub(super) fn set_byte_budget_for_test(&mut self, budget: usize) {
        self.byte_budget = budget;
    }

    /// Shrink the distinct-key ceiling so the cap and its eviction can be
    /// exercised without filling 50,000 keys.
    #[cfg(test)]
    fn set_key_budget_for_test(&mut self, budget: usize) {
        self.key_budget = budget;
    }

    /// Shrink the key ceiling alone, so a simulation can fill storers with a
    /// library small enough to sign. The per-publisher shares keep their
    /// production sizes, so a full store makes room by distance, as one
    /// holding many publishers' records does.
    #[cfg(test)]
    pub(crate) fn shrink_key_budget_for_test(&mut self, keys: usize) {
        self.key_budget = keys;
    }

    /// Shrink the per-publisher shares so the fairness bound can be exercised
    /// without minting thousands of keys. Left at the production values by the
    /// budget setters above on purpose: those shrink the *store*, and a share
    /// that shrank with it would make a lone publisher in a tiny test store
    /// look like it was crowding the network out.
    #[cfg(test)]
    fn set_publisher_shares_for_test(&mut self, keys: usize, bytes: usize) {
        self.publisher_index.set_shares(keys, bytes);
    }

    /// Drop a key and everything under it, keeping the byte total and the
    /// per-publisher index in step.
    fn drop_key(&mut self, key: &[u8; 16]) {
        if let Some(records) = self.entries.remove(key) {
            // One key slot per publisher, however many records it held here.
            let mut released: HashSet<[u8; 32]> = HashSet::new();
            for record in records {
                self.bytes = self.bytes.saturating_sub(resident_cost(&record));
                let last = released.insert(record.publisher_key);
                self.publisher_index
                    .discharge(&record.publisher_key, share_cost(&record), last, is_feed_head(&record.data));
            }
        }
    }

    /// Make room for a key we do not yet hold. Returns whether there is space.
    ///
    /// The byte budget evicts; this cap used to refuse outright, so once
    /// [`MAX_KEYS`] distinct keys were held every new key was turned away —
    /// including ones this node is the closest in the network to. A publisher
    /// spreading records over random keys could therefore fill the map and
    /// deny service for the keys that actually belong here.
    ///
    /// Expired keys go first, being free. Then a key held only by publishers
    /// past their share, since those slots were taken by crowding rather than
    /// by responsibility. Otherwise the furthest key from us that
    /// [`key_is_displaceable`] is given up, and only when the incoming key is
    /// closer than it. That ordering is what makes the eviction safe rather
    /// than a new lever: a flood of distant keys finds nothing it is allowed to
    /// displace, while a key we are genuinely responsible for finds room as long
    /// as some key held by one publisher alone lies further out.
    fn make_room_for_key(&mut self, incoming: &[u8; 16], publisher: &[u8; 32]) -> bool {
        if self.entries.len() < self.key_budget {
            return true;
        }
        // Without our own id there is no notion of responsibility, so there is
        // no principled victim to choose.
        let Some(local) = self.local_id else {
            return false;
        };
        // A publisher already holding its share of the map gets no further key
        // slot, whatever the distance says. Refusal only, never displacement —
        // see MAX_KEYS_PER_PUBLISHER.
        if self.publisher_index.over_share(publisher) {
            return false;
        }
        let incoming_distance = xor_distance(&local.0, incoming);

        // The O(1) refusal that keeps a flood cheap. Safe because the bound
        // over-estimates: anything it rejects, a full scan would reject too.
        //
        // Stood down only while someone is over their share and the last scan
        // did find a key we may take from them, because then distance is no
        // longer the only thing that decides. `no_crowding_victim` is what keeps
        // that from handing a flooder a full scan per refused record.
        if let Some(bound) = self.furthest_key_distance {
            if incoming_distance >= bound
                && (!self.publisher_index.anyone_over_share()
                    || self.publisher_index.no_crowding_victim)
            {
                return false;
            }
        }

        let now_unix = chrono::Utc::now().timestamp();
        let expired: Vec<[u8; 16]> = self
            .entries
            .iter()
            .filter(|(_, records)| records.iter().all(|r| r.expires_at_unix <= now_unix))
            .map(|(key, _)| *key)
            .collect();
        if !expired.is_empty() {
            for key in expired {
                self.drop_key(&key);
            }
            self.furthest_key_distance = None;
            if self.entries.len() < self.key_budget {
                return true;
            }
        }

        // Furthest displaceable key to evict, the next-furthest to seed the
        // bound with once it is gone, and the furthest key held *only* by
        // publishers past their share — all from a single pass. The per-record
        // test is skipped entirely when nobody is over share, which is the
        // normal case.
        let mut furthest: Option<([u8; 16], [u8; 16])> = None;
        let mut runner_up: Option<[u8; 16]> = None;
        let mut crowding: Option<([u8; 16], [u8; 16])> = None;
        let index = &self.publisher_index;
        let look_for_crowding = index.anyone_over_share();
        for (key, records) in self.entries.iter() {
            let distance = xor_distance(&local.0, key);
            if look_for_crowding
                && !records.is_empty()
                && crowding.is_none_or(|(_, held)| distance > held)
                && records.iter().all(|r| index.over_share(&r.publisher_key))
            {
                crowding = Some((*key, distance));
            }
            if !key_is_displaceable(records) {
                continue;
            }
            match furthest {
                Some((_, current)) if distance > current => {
                    runner_up = Some(current);
                    furthest = Some((*key, distance));
                }
                Some(_) => {
                    if runner_up.is_none_or(|r| distance > r) {
                        runner_up = Some(distance);
                    }
                }
                None => furthest = Some((*key, distance)),
            }
        }

        // Giving up a crowding publisher's key ahead of our own furthest is
        // what stops one identity that filled the map from locking every honest
        // key out: it holds those slots only because it chose keys next to our
        // ID, which is free to do. The incoming publisher is under its share
        // (checked above), so this can never be used to strip an incumbent.
        if let Some((victim, _)) = crowding {
            self.drop_key(&victim);
            debug!(
                "DHT store at the {}-key cap: gave up {} from a publisher over its share",
                self.key_budget,
                hex::encode(victim)
            );
            return true;
        }
        if look_for_crowding {
            self.publisher_index.no_crowding_victim = true;
        }

        let Some((furthest_key, furthest_distance)) = furthest else {
            // Nothing may be displaced, so nothing may be admitted until a
            // record leaves, which is when the bound is cleared.
            self.furthest_key_distance = Some([0u8; 16]);
            return false;
        };
        if incoming_distance >= furthest_distance {
            self.furthest_key_distance = Some(furthest_distance);
            return false;
        }

        self.drop_key(&furthest_key);
        debug!(
            "DHT store at the {}-key cap: gave up {} for a key closer to us",
            self.key_budget,
            hex::encode(furthest_key)
        );
        // The caller inserts `incoming` next, so the bound has to cover it.
        self.furthest_key_distance = Some(match runner_up {
            Some(r) if r >= incoming_distance => r,
            _ => incoming_distance,
        });
        true
    }

    /// Free space by dropping the records we are least responsible for.
    ///
    /// Ranking is by XOR distance from our own ID first — a record far from
    /// us is one many other nodes are better placed to serve — and by nearest
    /// expiry within that, so the drop costs the network as little as
    /// possible.
    /// `spare` is the key of a record we have just accepted; it is never
    /// chosen as a victim, so `store` cannot report success for a record that
    /// this call then throws away.
    fn enforce_byte_budget(&mut self, spare: &[u8; 16]) {
        if self.bytes <= self.byte_budget {
            return;
        }
        // Free down to a low-water mark rather than to exactly the budget.
        // Ranking the whole store is O(n log n), and trimming to the line
        // would re-run it on every subsequent insert; with headroom it runs
        // once per ~10% of capacity instead.
        let target = self.trim_target();
        let local = self.local_id;

        // Rank keys, not individual records: every record under a key shares
        // the key's distance, so the choice of which key to give up is the
        // only one distance can decide. Expiry then picks the order within a
        // key.
        let index = &self.publisher_index;
        let crowded = index.anyone_over_share();
        let mut ranked: Vec<TrimCandidate> = self
            .entries
            .iter()
            .filter(|(key, _)| *key != spare)
            .map(|(key, records)| {
                let distance = match local {
                    Some(id) => xor_distance(&id.0, key),
                    None => [0u8; 16],
                };
                // Keys held only by publishers past their share go first,
                // whatever the distance. Ranking on distance alone made the
                // budget an eviction primitive: our own ID is public, so a
                // flooder can mint keys nearer to us than any honest one and
                // have every honest record dropped in its favour.
                let crowding = crowded
                    && !records.is_empty()
                    && records.iter().all(|r| index.over_share(&r.publisher_key));
                // Nothing a publisher past its share made is kept apart, or
                // minting rooms would be a way round the share.
                let owner_made: usize = records
                    .iter()
                    .filter(|r| key_binding(&r.data) == 0 && !(crowded && index.over_share(&r.publisher_key)))
                    .map(resident_cost)
                    .sum();
                TrimCandidate { key: *key, distance, crowding, owner_made }
            })
            .collect();
        // Crowding first, then furthest from us: those are the keys other nodes
        // are best placed to serve.
        ranked.sort_by(|a, b| b.crowding.cmp(&a.crowding).then_with(|| b.distance.cmp(&a.distance)));

        // The owner-made records kept through this trim: the nearest, up to
        // their share.
        let mut owner_room = self.byte_budget / OWNER_MADE_SHARE;
        let mut owner_share_full = false;
        let mut kept: HashSet<[u8; 16]> = HashSet::new();
        for candidate in ranked.iter().rev().filter(|c| c.owner_made > 0) {
            if candidate.owner_made > owner_room {
                owner_share_full = true;
                break;
            }
            owner_room -= candidate.owner_made;
            kept.insert(candidate.key);
        }

        let mut dropped = 0usize;
        let mut by_distance = ranked.split_off(ranked.partition_point(|c| c.crowding));
        for candidate in ranked {
            // Asked again for each key, since every one given up may be what
            // brings its publisher back under its share. Settled once for the
            // whole trim, a library a little past an eighth of the store lost
            // most of what it had here in one go. What is left of it takes its
            // turn by distance with everyone else's.
            let index = &self.publisher_index;
            let still_crowding = self
                .entries
                .get(&candidate.key)
                .is_some_and(|records| records.iter().all(|r| index.over_share(&r.publisher_key)));
            if self.bytes > target && still_crowding {
                dropped += self.shed_key(&candidate.key, target, false);
            } else {
                by_distance.push(candidate);
            }
        }
        by_distance.sort_by_key(|c| std::cmp::Reverse(c.distance));

        let mut boundary = None;
        for candidate in &by_distance {
            if self.bytes <= target {
                break;
            }
            let shed = self.shed_key(&candidate.key, target, kept.contains(&candidate.key));
            if shed > 0 {
                dropped += shed;
                boundary = Some(candidate.distance);
            }
        }
        // The ceiling is what protects memory, so it comes before what was kept
        // apart. Only a store a record or two deep gets here: what is kept is an
        // eighth of the budget at most.
        for candidate in &by_distance {
            if self.bytes <= self.byte_budget {
                break;
            }
            dropped += self.shed_key(&candidate.key, self.byte_budget, false);
        }

        if let (Some(boundary), Some(_)) = (boundary, local) {
            self.trim_mark = Some(TrimMark { boundary, owner_share_full });
        }
        if dropped > 0 {
            self.furthest_key_distance = None;
            debug!(
                "DHT store over budget: dropped {dropped} record(s), now {} bytes",
                self.bytes
            );
        }
    }

    /// What a trim brings the store down to, a tenth under its budget.
    fn trim_target(&self) -> usize {
        self.byte_budget - self.byte_budget / 10
    }

    /// Give up records under `key`, those expiring soonest first as they are
    /// worth the least to the network, until the store is down to `target` or
    /// none is left to take; `keep_owner_made` leaves the ones only the key's
    /// owner can make. Returns how many went.
    fn shed_key(&mut self, key: &[u8; 16], target: usize, keep_owner_made: bool) -> usize {
        let Some(records) = self.entries.get_mut(key) else {
            return 0;
        };
        let mut dropped = 0usize;
        while self.bytes > target {
            let Some(soonest) = records
                .iter()
                .enumerate()
                .filter(|(_, r)| !(keep_owner_made && key_binding(&r.data) == 0))
                .min_by_key(|(_, r)| r.expires_at_unix)
                .map(|(i, _)| i)
            else {
                break;
            };
            let victim = records.remove(soonest);
            self.bytes = self.bytes.saturating_sub(resident_cost(&victim));
            let last = !records.iter().any(|r| r.publisher_key == victim.publisher_key);
            self.publisher_index
                .discharge(&victim.publisher_key, share_cost(&victim), last, is_feed_head(&victim.data));
            dropped += 1;
        }
        if records.is_empty() {
            self.entries.remove(key);
        }
        dropped
    }

    /// Whether the store is full and `key` is one we do not hold, at or past
    /// where the last trim reached, so that a record under it would be the next
    /// to be given up. See [`TrimMark`].
    ///
    /// Asked of a copy a peer offers, which names no more than its key. The
    /// caller also asks whether the key is ours to hold all the same
    /// (`EmberDht::has_no_room_for`): how near other nodes are to us and to the
    /// key is not something the store knows.
    pub fn past_trim(&self, key: &[u8; 16]) -> bool {
        let (Some(mark), Some(local)) = (self.trim_mark, self.local_id) else {
            return false;
        };
        self.bytes >= self.trim_target()
            && xor_distance(&local.0, key) >= mark.boundary
            && !self.entries.contains_key(key)
    }

    /// Whether to refuse a record with body `data` under `key` for want of room
    /// (see [`Self::past_trim`]), counting it if so. A record under a key we
    /// hold is always let through: refreshing what we hold takes no room. So is
    /// one only the key's owner can make, while those have room of their own.
    pub fn refuse_for_room(&mut self, key: &[u8; 16], data: &[u8]) -> bool {
        let owner_share_full = self.trim_mark.is_some_and(|mark| mark.owner_share_full);
        if !self.past_trim(key) || (key_binding(data) == 0 && !owner_share_full) {
            return false;
        }
        self.no_room_rejections = self.no_room_rejections.saturating_add(1);
        true
    }

    /// Store a record under a key. Returns true if stored, false if rejected.
    ///
    /// Verifies the Ed25519 signature over `data` with the author `data` itself
    /// names before insert. Without this check, callers that forgot to
    /// verify on the wire path (or future call sites that bypass the
    /// signing step) would let arbitrary forged records into the DHT
    /// — a spam/poisoning vector. Verification failure logs at
    /// `debug!` and returns false; the caller decides how loud to be.
    ///
    /// Expiry is derived from the publisher's signed creation timestamp rather
    /// than from the moment we happen to receive it, so replaying an old (still
    /// validly signed) record cannot revive it with a fresh local TTL: it
    /// expires [`record_ttl`] after the publisher created it, full stop. A
    /// record dated past its TTL, or implausibly far in the future, is rejected
    /// outright.
    pub fn store(&mut self, key: [u8; 16], data: Vec<u8>, signature: [u8; 64]) -> bool {
        self.store_attributed(key, data, signature, None)
    }

    /// [`Self::store`], attributing the record to `attributed_ip` for the
    /// per-IP source cap instead of the address it declares.
    ///
    /// Used for firewalled source records, whose declared address is exempt
    /// from the anti-reflection bind and therefore unverified: without this
    /// one host can invent a fresh address per record and claim a whole key.
    pub fn store_attributed(
        &mut self,
        key: [u8; 16],
        data: Vec<u8>,
        signature: [u8; 64],
        attributed_ip: Option<std::net::Ipv4Addr>,
    ) -> bool {
        self.store_record(key, data, signature, attributed_ip, false)
    }

    /// [`Self::store_attributed`] for a record [`CheckedRecord::verify`] has
    /// already checked, which is not checked again.
    pub fn store_checked(
        &mut self,
        key: [u8; 16],
        record: CheckedRecord,
        attributed_ip: Option<std::net::Ipv4Addr>,
    ) -> bool {
        self.store_record(key, record.data, record.signature, attributed_ip, true)
    }

    /// [`Self::store_attributed`], skipping the signature check only when
    /// `signature_checked` — which only [`VerifiedRecords`] and
    /// [`CheckedRecord`] can vouch for.
    fn store_record(
        &mut self,
        key: [u8; 16],
        data: Vec<u8>,
        signature: [u8; 64],
        attributed_ip: Option<std::net::Ipv4Addr>,
        signature_checked: bool,
    ) -> bool {
        // A body that cannot pack into a FOUND_VALUE even as the only blob
        // would store-but-hide: live under the key, skipped by the packer,
        // and if every live record is oversized the peer answers FOUND_NODE
        // as if the key were empty. Decode already refuses these; this
        // covers store_own_record and restore, which never go through the wire.
        if data.len() > super::messages::MAX_STORE_RECORD_BYTES {
            debug!(
                "DHT store: rejecting {}-byte record for key {} (max {})",
                data.len(),
                hex::encode(key),
                super::messages::MAX_STORE_RECORD_BYTES
            );
            return false;
        }
        // The other end of the same argument: a body too short to hold a record
        // header parses nowhere, so it could only sit under the key being
        // counted as held while every reader refused it. Enforcing the floor
        // here rather than only at the framings that happen to parse first is
        // what lets the FOUND_VALUE packer stop scanning a key on
        // `MIN_FOUND_VALUE_RECORD_BYTES` — a floor it may only assume for as
        // long as the store holds to it.
        if data.len() < super::messages::MIN_STORE_RECORD_BYTES {
            self.unparseable_rejections = self.unparseable_rejections.saturating_add(1);
            debug!(
                "DHT store: rejecting {}-byte record for key {} (min {})",
                data.len(),
                hex::encode(key),
                super::messages::MIN_STORE_RECORD_BYTES
            );
            return false;
        }
        // All three of the facts that decide what happens to this record come out
        // of the body, because only the body is signed.
        //
        // `key` is the one that was always derived here. It decides XOR distance,
        // and distance is what both eviction rankers order victims by, so a
        // caller free to file a record anywhere would be a caller free to choose
        // which of our records it displaces.
        //
        // The author and the creation date used to be parameters, and that was
        // the wrong shape rather than a live bug. `verify_record_signature`
        // verified under the key the *caller* passed rather than the one at
        // `data[73..105]`, so a body naming a different author still verified
        // here while failing for every reader, since they all re-parse through
        // `SignedRecord::from_wire`; `created_at` went unchecked against
        // `data[105..113]` on the same terms, and it is what expiry, replay
        // rejection and the newer-copy rule below are all computed from. Never
        // reachable from the wire, because every caller already derived both from
        // the body it was passing — but that made it an invariant three callers
        // happened to keep, which the fourth had no way to know about. `restore`
        // bound all three from its own bytes; now every path does.
        let Some((signed_key, publisher_key, created_at)) =
            signed_identity_from_record_data(&data)
        else {
            self.unparseable_rejections = self.unparseable_rejections.saturating_add(1);
            return false;
        };
        if signed_key != key {
            // Counted, or a caller misfiling records systematically is
            // invisible in `reject_stats()` — which is the only place this
            // would ever show up, since it is unreachable from the wire.
            self.unparseable_rejections = self.unparseable_rejections.saturating_add(1);
            debug!(
                "DHT store: refusing record filed under {} whose signed body names {}",
                hex::encode(key),
                hex::encode(signed_key),
            );
            return false;
        }
        // Before the signature, because it needs only the body: an expired
        // persisted record at startup, or a stale one off the wire, is refused
        // without an Ed25519 check.
        let ttl_secs = record_ttl(&data).as_secs() as i64;
        let now_unix = chrono::Utc::now().timestamp();
        if !self.admit_created_at(&key, created_at, ttl_secs, now_unix) {
            return false;
        }
        #[cfg(test)]
        {
            self.signature_checks += u64::from(!signature_checked);
        }
        if !signature_checked && !verify_record_signature(&data, &signature, &publisher_key) {
            self.signature_rejections = self.signature_rejections.saturating_add(1);
            debug!(
                "DHT store: signature verification failed for key {} from publisher {}",
                hex::encode(key),
                hex::encode(publisher_key),
            );
            return false;
        }
        // Before a key is made room for, which could give one up for a head
        // refused here. Heads under other keys that lapsed and are not swept
        // yet still count, for the few minutes until `expire` runs.
        if is_feed_head(&data) && self.publisher_index.feed_heads_full(&publisher_key) {
            let incoming_file = file_hash_from_record_data(&data);
            // A head: another record of that file hash, replaced by a head,
            // would put one more head on the publisher's count.
            let replaces = self.entries.get(&key).is_some_and(|records| {
                records.iter().any(|r| {
                    r.publisher_key == publisher_key
                        && is_feed_head(&r.data)
                        && file_hash_from_record_data(&r.data) == incoming_file
                })
            });
            if !replaces {
                self.publisher_cap_rejections = self.publisher_cap_rejections.saturating_add(1);
                debug!(
                    "DHT store: publisher {} already holds {MAX_FEED_HEADS_PER_PUBLISHER} feed heads, rejecting another",
                    hex::encode(publisher_key),
                );
                return false;
            }
        }

        if !self.entries.contains_key(&key) {
            if !self.make_room_for_key(&key, &publisher_key) {
                self.key_cap_rejections = self.key_cap_rejections.saturating_add(1);
                debug!(
                    "DHT store full ({} keys) and holds nothing further away than {}; rejecting",
                    self.key_budget,
                    hex::encode(key)
                );
                return false;
            }
            // A new key can sit further out than the cached bound, and the
            // bound is only safe while it over-estimates, so it rises to cover
            // the newcomer. It used to be cleared, and at the key cap every
            // admitted key then cost the next arrival two full scans.
            let incoming = self.local_id.map(|local| xor_distance(&local.0, &key));
            self.furthest_key_distance = match (self.furthest_key_distance, incoming) {
                (Some(bound), Some(distance)) => Some(bound.max(distance)),
                _ => None,
            };
        }

        let now = self.instant_now();
        // From the signed body rather than from "now plus what is left", which
        // are the same instant only until a clock moves. `age < ttl_secs` was
        // checked above, so this is still in the future. A body dated ahead of
        // our clock is aged from now instead, so the skew we tolerate cannot
        // also lengthen its life past the TTL.
        //
        // Except a leave tombstone, which must outlive every live copy dated
        // before it (see `CHANNEL_PRESENCE_DEPARTED_TTL`). Those are admitted
        // until their own date plus the TTL, so from a fast clock a tombstone
        // aged from now lapsed first and a harvested live copy could be stored
        // again in its place.
        let aged_from = if is_presence_departure(&data) {
            created_at
        } else {
            created_at.min(now_unix)
        };
        let expires_at_unix = aged_from.saturating_add(ttl_secs);
        let incoming_ember = ember_digest_from_record_data(&data);
        let incoming_file = file_hash_from_record_data(&data);
        let attributed_to_buddy = attributed_ip
            .is_some_and(|ip| super::publish::source_buddy_ip_from_record_data(&data) == Some(ip));
        let name_keys = (key_binding(&data) >= 2).then(|| name_keys_of(&data));
        let mut record = DhtRecord {
            data,
            signature,
            publisher_key,
            stored_at: now,
            created_at,
            attributed_ip,
            attributed_to_buddy,
            expires_at_unix,
            last_republished: now,
            own_turn_at: now,
            republish_due: false,
            name_keys,
        };

        let records = self.entries.entry(key).or_default();

        // Deduplicate on (publisher, file), not on publisher alone. A keyword
        // key legitimately holds one record per file a publisher shares under
        // that word, so matching on the publisher would make each new file
        // overwrite the last and leave exactly one discoverable file per
        // keyword per peer. For a source key every record already describes
        // the same file, so adding the file hash changes nothing there.
        //
        // Prefer a non-zero ember_file_hash over a later all-zero republish so
        // pre-upgrade zero digests do not clobber a real content hash.
        if let Some(pos) = records.iter().position(|r| {
            r.publisher_key == publisher_key && file_hash_from_record_data(&r.data) == incoming_file
        }) {
            // Never let an older copy displace a newer one. Records are
            // public — anyone can harvest `data || signature` from a
            // FOUND_VALUE — so without this an attacker could keep re-storing
            // the oldest copy they had seen and pin a publisher's record to
            // that copy's (earlier) expiry, or roll back its metadata.
            // Not ACKed: the sender would otherwise count as placed a copy
            // this key does not hold.
            if !resident_gives_way(&records[pos], &record.data, created_at, &signature) {
                self.timestamp_rejections = self.timestamp_rejections.saturating_add(1);
                self.older_copy_rejections = self.older_copy_rejections.saturating_add(1);
                debug!(
                    "Key {} already holds a newer record from this publisher, refusing the older copy",
                    hex::encode(key)
                );
                return false;
            }

            let existing_ember = ember_digest_from_record_data(&records[pos].data);
            // Only while the resident is still live. Now that its expiry is no
            // longer advanced, it can be past its own — and it always expires
            // first, since its `created_at` is by construction at or before the
            // incoming one. Keeping a lapsed body and ACKing the live record
            // that would have replaced it leaves the key holding nothing
            // servable until the publisher's next republish, up to an hour
            // away. The reclaim pass that would have dropped it runs later, so
            // it cannot help here.
            // And only while it outlives the next republish (half a TTL is at
            // least one for every record type that carries a digest). Past
            // that, keeping it meant the following bare republish was dropped
            // too if it landed just before the resident lapsed, and the key
            // held nothing for a whole interval.
            // And only for a copy that differs in nothing else: one that also
            // moves a source to a new address, or renames or resizes the file,
            // is the publisher's current record, and keeping the old body
            // served the old address for as long as it had left to live.
            if existing_ember != [0u8; 32]
                && incoming_ember == [0u8; 32]
                && records[pos].expires_at_unix > now_unix + ttl_secs / 2
                && same_but_digest_and_date(&records[pos].data, &record.data)
            {
                // Keep the richer digest, but still treat this as the
                // republish it is: the publisher is alive and re-announcing,
                // so the record's life should be extended. Previously this
                // ACKed and did nothing, letting a publisher whose file has
                // left the local index watch its record expire on schedule
                // while every republish reported success.
                // Keep the resident body's own dates. Advancing them from the
                // record we are *discarding* gave this copy a life its
                // signature does not support: `take_republish_batch` re-sends
                // the older bytes, so every peer recomputes the shorter life
                // from the signed timestamp inside them, and only we believed
                // the longer one. Extending it here therefore bought nothing
                // the network agreed with — the record lapses elsewhere on
                // schedule regardless — while leaving our copy claiming an
                // expiry no reader could derive. Stamping `last_republished` is
                // the part that was actually wanted: it stops us re-sending
                // this record on the very next tick — which a re-armed record
                // would still do unless its flag is cleared with it.
                records[pos].last_republished = now;
                records[pos].republish_due = false;
                return true;
            }
            // A replacement that moves the record to another address takes a
            // slot of that address's per-IP quota, the same as an insert would.
            // Without this, storing from one address and replacing from another
            // freed the first address's slot each time, so two hosts could fill
            // every source slot of a key with one of them.
            if let Some(class) =
                source_ip_class(&record).filter(|class| source_ip_class(&records[pos]) != Some(*class))
            {
                let ip = class.0;
                let same_ip = records
                    .iter()
                    .enumerate()
                    .filter(|(i, r)| {
                        *i != pos && r.expires_at_unix > now_unix && source_ip_class(r) == Some(class)
                    })
                    .count();
                if same_ip >= source_ip_cap(&self.scale, class) {
                    self.source_ip_cap_rejections = self.source_ip_cap_rejections.saturating_add(1);
                    debug!(
                        "Key {} already has {same_ip} record(s) counted against {ip}, rejecting a replacement",
                        hex::encode(key)
                    );
                    return false;
                }
            }
            // The same copy sent again is another holder standing in for us, as
            // an offer of it is, so it does not restart our own turn.
            if records[pos].signature == record.signature {
                record.own_turn_at = records[pos].own_turn_at;
            }
            let old_len = resident_cost(&records[pos]);
            let new_len = resident_cost(&record);
            let (old_share, new_share) = (share_cost(&records[pos]), share_cost(&record));
            let (old_head, new_head) = (is_feed_head(&records[pos].data), is_feed_head(&record.data));
            if key_binding(&records[pos].data) == 0 && key_binding(&record.data) != 0 {
                self.furthest_key_distance = None;
            }
            records[pos] = record;
            debug_assert!(
                self.bytes >= old_len,
                "byte counter fell behind resident records"
            );
            self.bytes = self.bytes + new_len - old_len.min(self.bytes);
            // A replacement, so the publisher's key count is unchanged and only
            // the byte charge moves.
            self.publisher_index
                .discharge(&publisher_key, old_share, false, old_head);
            self.publisher_index.charge(&publisher_key, new_share, false, new_head);
            self.enforce_byte_budget(&key);
            return true;
        }

        // Note on publisher diversity: a per-sender cap on how many distinct
        // publisher identities may be introduced under one key is tempting,
        // but it would break replication. A storer legitimately re-publishes
        // many different publishers' records to the nodes closest to a key,
        // so "one sender introducing many publishers" is normal Kademlia
        // behaviour rather than an attack signature. What is bounded instead is
        // how much of a key any one *author* may hold
        // (MAX_RECORDS_PER_PUBLISHER_PER_KEY below), alongside
        // MAX_RECORDS_PER_KEY, the byte budget, the per-IP source cap below, and
        // the per-peer STORE rate limit.

        // Reclaim this key's lapsed records before any cap counts them. All three
        // caps below count what is resident, and a record past its expiry is
        // already invisible to `get_live` while still holding its slot until a
        // sweep removes it. The periodic sweep runs every five minutes
        // (`expire_records` on the cleanup timer), so without this a key at its
        // per-key cap — or a source key at its per-IP cap, which is as low as three
        // — refused genuine records for up to that long after the records blocking
        // them had died. Placed above the per-IP check for exactly that reason.
        //
        // Safe to run after the dedupe branch above rather than before it: a record
        // this one could dedupe against cannot itself be lapsed, because
        // `store_attributed` has already refused anything whose age exceeds its TTL.
        let mut reclaimed = 0usize;
        let mut lapsed: Vec<([u8; 32], usize, bool)> = Vec::new();
        records.retain(|r| {
            if r.expires_at_unix <= now_unix {
                reclaimed += resident_cost(r);
                lapsed.push((r.publisher_key, share_cost(r), is_feed_head(&r.data)));
                false
            } else {
                true
            }
        });
        self.bytes = self.bytes.saturating_sub(reclaimed);
        if !lapsed.is_empty() {
            self.furthest_key_distance = None;
        }
        // A publisher gives up its key slot once, however many of its records
        // under this key lapsed together.
        let mut released: HashSet<[u8; 32]> = HashSet::new();
        for (author, cost, feed_head) in lapsed {
            let last = !records.iter().any(|r| r.publisher_key == author) && released.insert(author);
            self.publisher_index.discharge(&author, cost, last, feed_head);
        }

        // Per-address cap on source records, mirroring KAD's
        // MAX_SOURCES_PER_IP, and on a public room's members.
        // A source record names an address to download from, so without this
        // one host can claim to hold every copy of a file and crowd the real
        // sources out of the answer.
        //
        // Counted against the attributed address where there is one, so a
        // firewalled source — whose declared address nothing verifies —
        // cannot buy a fresh quota per invented address. See
        // `source_ip_class` for why relayed and direct sources are counted
        // apart.
        if let Some(class) = source_ip_class(&record) {
            let ip = class.0;
            let max_per_ip = source_ip_cap(&self.scale, class);
            let same_ip = records
                .iter()
                .filter(|r| source_ip_class(r) == Some(class))
                .count();
            if same_ip >= max_per_ip {
                self.source_ip_cap_rejections = self.source_ip_cap_rejections.saturating_add(1);
                debug!(
                    "Key {} already has {same_ip} record(s) counted against {ip}, rejecting",
                    hex::encode(key)
                );
                return false;
            }
        }

        // What one publisher may hold under this key. Records dedupe on
        // (publisher, file), so without this a single identity takes every slot
        // under a popular word by varying the file hash and holds them by
        // republishing, leaving every other publisher's records for that word
        // unstorable and so undiscoverable.
        //
        // Charged to the record's signed *author*, not to the peer that sent it.
        // That distinction is what makes the cap safe for replication: a storer
        // relaying fifty publishers' records charges each to its own author, so
        // each stays under its own allowance, whereas a per-sender cap would
        // refuse honest replication outright.
        let mine = records
            .iter()
            .filter(|r| r.publisher_key == publisher_key)
            .count();
        let publisher_cap = if record.data.first() == Some(&RECORD_TYPE_FEED_LISTING) {
            MAX_FEED_LISTINGS_PER_PUBLISHER_PER_KEY
        } else {
            MAX_RECORDS_PER_PUBLISHER_PER_KEY
        };
        if mine >= publisher_cap {
            self.publisher_cap_rejections = self.publisher_cap_rejections.saturating_add(1);
            debug!(
                "Key {} already holds {mine} record(s) from publisher {}, rejecting",
                hex::encode(key),
                hex::encode(publisher_key),
            );
            return false;
        }

        // A full index shard, a feed's or a room's, makes room for a listing
        // by dropping the stalest one whose publisher has stopped re-signing
        // it (see `listing_stale_after`). Refusing newcomers outright let
        // throwaway identities shut every new listing out of Discover for a
        // listing's life. Dropping the stalest for anything fresher let junk
        // re-signed more often than the honest listings keep them out, each
        // present only briefly after its own re-sign. This way a listing is
        // lost only by its publisher going quiet, and junk keeps only what it
        // filled while there was room.
        //
        // Aged as its expiry is, from its stamp or from when it was stored,
        // whichever is earlier: by the stamp alone, junk stamped up to the
        // skew tolerance ahead of the clock looked fresher than it was.
        let stale_after = listing_stale_after(&record.data);
        if let Some(stale_after) = stale_after.filter(|_| records.len() >= MAX_RECORDS_PER_KEY) {
            let stalest = records
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    let signed = r.expires_at_unix.saturating_sub(record_ttl(&r.data).as_secs() as i64);
                    r.data.first() == record.data.first()
                        && listing_stale_after(&r.data) == Some(stale_after)
                        && now_unix.saturating_sub(signed) >= stale_after
                        && r.expires_at_unix < record.expires_at_unix
                })
                .min_by_key(|(_, r)| r.expires_at_unix)
                .map(|(at, _)| at);
            if let Some(at) = stalest {
                let dropped = records.remove(at);
                self.bytes = self.bytes.saturating_sub(resident_cost(&dropped));
                // The incoming record keeps its publisher on this key, so a
                // slot of theirs is not given up for it.
                let last = dropped.publisher_key != publisher_key
                    && !records.iter().any(|r| r.publisher_key == dropped.publisher_key);
                self.publisher_index.discharge(&dropped.publisher_key, share_cost(&dropped), last, is_feed_head(&dropped.data));
                debug!(
                    "Key {} is full; dropped its stalest listing, signed at {}, for one signed at {created_at}",
                    hex::encode(key),
                    dropped.created_at
                );
            }
        }

        // A full key makes room for a record that belongs there by dropping one
        // anyone could have filed there: the newest of whichever publisher
        // holds the most such records at the key, the likeliest to be flooding
        // it. Never one filed under a word of its own name. A word of sixteen
        // bytes is also a file hash anyone can claim to have, and that file's
        // source key is the word's own, so made-up sources would push honest
        // results out.
        let displaceable = |r: &DhtRecord| key_binding(&r.data) >= 2 && !r.name_keys().contains(&key);
        if records.len() >= MAX_RECORDS_PER_KEY && key_binding(&record.data) <= 1 {
            let mut loose: HashMap<[u8; 32], usize> = HashMap::new();
            for r in records.iter().filter(|r| displaceable(r)) {
                *loose.entry(r.publisher_key).or_default() += 1;
            }
            let heaviest = loose.into_iter().max_by_key(|(publisher, held)| (*held, *publisher)).map(|(p, _)| p);
            if let Some(at) = heaviest.and_then(|p| records.iter().rposition(|r| r.publisher_key == p && displaceable(r))) {
                let dropped = records.remove(at);
                self.bytes = self.bytes.saturating_sub(resident_cost(&dropped));
                let last = dropped.publisher_key != publisher_key
                    && !records.iter().any(|r| r.publisher_key == dropped.publisher_key);
                self.publisher_index.discharge(&dropped.publisher_key, share_cost(&dropped), last, is_feed_head(&dropped.data));
                debug!("Key {} is full; dropped a loosely filed record for one that belongs there", hex::encode(key));
            }
        }

        if records.len() >= MAX_RECORDS_PER_KEY {
            self.per_key_cap_rejections = self.per_key_cap_rejections.saturating_add(1);
            debug!(
                "Key {} has {MAX_RECORDS_PER_KEY} records, rejecting",
                hex::encode(key)
            );
            return false;
        }

        let share = share_cost(&record);
        let feed_head = is_feed_head(&record.data);
        self.bytes += resident_cost(&record);
        // `Vec` starts at room for four and doubles, and most keys hold a record
        // or two: grown by an eighth instead, little is held that is not charged.
        if records.len() == records.capacity() {
            records.reserve_exact((records.len() / 8).max(1));
        }
        records.push(record);
        // `mine` was counted a few lines up, before the push, so zero there
        // means this record is what puts the publisher on this key.
        self.publisher_index.charge(&publisher_key, share, mine == 0, feed_head);
        self.enforce_byte_budget(&key);
        true
    }

    /// Whether [`Self::store_attributed`] would admit a body of `data`'s type
    /// dated `created_at`: not implausibly far in the future and not already
    /// past its TTL. A refusal is counted under `timestamp`, as the store
    /// itself counts it.
    ///
    /// Needs only the body, so the inbound path asks it before paying for a
    /// signature check. `store_attributed` asks again rather than rely on it.
    pub fn created_at_admissible(&mut self, key: &[u8; 16], data: &[u8], created_at: i64) -> bool {
        let ttl_secs = record_ttl(data).as_secs() as i64;
        self.admit_created_at(key, created_at, ttl_secs, chrono::Utc::now().timestamp())
    }

    fn admit_created_at(&mut self, key: &[u8; 16], created_at: i64, ttl_secs: i64, now_unix: i64) -> bool {
        if created_at > now_unix + skew_tolerance_secs(ttl_secs) {
            self.timestamp_rejections = self.timestamp_rejections.saturating_add(1);
            debug!(
                "DHT store: rejecting record for key {} dated {}s in the future",
                hex::encode(key),
                created_at - now_unix,
            );
            return false;
        }
        let age = now_unix.saturating_sub(created_at).max(0);
        if age >= ttl_secs {
            self.timestamp_rejections = self.timestamp_rejections.saturating_add(1);
            debug!(
                "DHT store: rejecting record for key {} already past TTL (age {age}s)",
                hex::encode(key),
            );
            return false;
        }
        true
    }

    /// Retrieve all records for a key (including any that have lapsed but not
    /// yet been swept by [`Self::expire`]). Prefer [`Self::get_live`] on the
    /// serving path.
    ///
    /// Only this module's tests call it, precisely because they need to
    /// observe pre-sweep state that `get_live` deliberately hides.
    #[cfg(test)]
    pub fn get(&self, key: &[u8; 16]) -> Option<&Vec<DhtRecord>> {
        self.entries.get(key)
    }

    /// Make the `index`th record held under `key` lapse now, the way a record
    /// does between two `FIND_VALUE` pages.
    #[cfg(test)]
    pub fn lapse_for_test(&mut self, key: &[u8; 16], index: usize) {
        if let Some(record) = self.entries.get_mut(key).and_then(|records| records.get_mut(index)) {
            record.expires_at_unix = 0;
        }
    }

    /// Retrieve the **non-expired** records for a key. The FIND_VALUE responder
    /// uses this so a lookup never receives a record past its TTL even if the
    /// periodic `expire()` sweep hasn't run since it lapsed. Returns an empty
    /// vec when the key is absent or every record for it has expired.
    pub fn get_live(&self, key: &[u8; 16]) -> Vec<&DhtRecord> {
        self.live_records(key).collect()
    }

    /// [`Self::get_live`] without the intermediate `Vec`, for a caller that
    /// walks the key once and keeps nothing.
    ///
    /// Same records, same order, same expiry cutoff — taken when the iterator is
    /// built, so a long walk cannot see a record lapse midway and disagree with
    /// itself. A multi-keyword `FIND_VALUE` reads up to
    /// [`super::messages::MAX_FIND_VALUE_KEYS`] keys for nothing but the file
    /// hashes their records declare, and collecting each of those into a vector
    /// of up to [`MAX_RECORDS_PER_KEY`] references is an allocation per key on
    /// the single task that also drives eD2K, KAD and every UI event.
    pub fn live_records<'a>(&'a self, key: &[u8; 16]) -> impl Iterator<Item = &'a DhtRecord> + 'a {
        let now_unix = chrono::Utc::now().timestamp();
        self.entries
            .get(key)
            .into_iter()
            .flatten()
            .filter(move |r| r.expires_at_unix > now_unix)
    }

    /// Remove expired records. Returns how many were removed.
    pub fn expire(&mut self) -> usize {
        let now_unix = chrono::Utc::now().timestamp();
        let mut total_removed = 0;

        let mut freed = 0usize;
        // Collected rather than applied in place: the closure cannot reach the
        // index while `entries` is being retained.
        let mut released: Vec<([u8; 32], usize, bool, bool)> = Vec::new();
        self.entries.retain(|_, records| {
            let before = records.len();
            let mut lapsed: Vec<([u8; 32], usize, bool)> = Vec::new();
            records.retain(|r| {
                let live = r.expires_at_unix > now_unix;
                if !live {
                    freed += resident_cost(r);
                    lapsed.push((r.publisher_key, share_cost(r), is_feed_head(&r.data)));
                }
                live
            });
            total_removed += before - records.len();
            let mut gave_up_key: HashSet<[u8; 32]> = HashSet::new();
            for (author, cost, feed_head) in lapsed {
                let last = !records.iter().any(|r| r.publisher_key == author)
                    && gave_up_key.insert(author);
                released.push((author, cost, last, feed_head));
            }
            if records.capacity() > 2 * records.len() {
                records.shrink_to_fit();
            }
            !records.is_empty()
        });
        self.bytes = self.bytes.saturating_sub(freed);
        for (author, cost, last, feed_head) in released {
            self.publisher_index.discharge(&author, cost, last, feed_head);
        }
        if total_removed > 0 {
            self.furthest_key_distance = None;
            debug!("Expired {total_removed} DHT records");
        }
        total_removed
    }

    /// Remove records `publisher_key` published for any of `file_hashes`
    /// (keyword and source). Unsharing, deleting, or restricting a file to
    /// friends after a public publish drops our local copies immediately;
    /// remote replicas still expire on TTL.
    ///
    /// Takes a set rather than one hash because the callers are bulk operations
    /// — unsharing a folder, removing a shared root — and this walks every
    /// resident record. Per-hash calls made that walk O(files x store), which on
    /// a full store is tens of millions of iterations on the single task that
    /// also drives eD2K, KAD, transfers and UI events.
    pub fn drop_publisher_files(
        &mut self,
        publisher_key: &[u8; 32],
        file_hashes: &HashSet<[u8; 16]>,
    ) -> usize {
        if file_hashes.is_empty() {
            return 0;
        }
        let mut total_removed = 0;
        let mut freed = 0usize;
        let mut released: Vec<([u8; 32], usize, bool, bool)> = Vec::new();
        self.entries.retain(|_, records| {
            let before = records.len();
            let mut dropped: Vec<([u8; 32], usize, bool)> = Vec::new();
            records.retain(|r| {
                let ours = &r.publisher_key == publisher_key
                    && file_hashes.contains(&file_hash_from_record_data(&r.data));
                if ours {
                    freed += resident_cost(r);
                    dropped.push((r.publisher_key, share_cost(r), is_feed_head(&r.data)));
                }
                !ours
            });
            total_removed += before - records.len();
            let mut gave_up_key: HashSet<[u8; 32]> = HashSet::new();
            for (author, cost, feed_head) in dropped {
                let last = !records.iter().any(|r| r.publisher_key == author)
                    && gave_up_key.insert(author);
                released.push((author, cost, last, feed_head));
            }
            !records.is_empty()
        });
        self.bytes = self.bytes.saturating_sub(freed);
        for (author, cost, last, feed_head) in released {
            self.publisher_index.discharge(&author, cost, last, feed_head);
        }
        if total_removed > 0 {
            self.furthest_key_distance = None;
        }
        total_removed
    }

    /// Collect records due for republish — those not (re)published within
    /// `interval` (or all of them when `force`) — and mark the returned
    /// ones as republished now. `max` bounds the batch so one maintenance
    /// cycle can't fan out an unbounded number of publishes. Returns each
    /// record's `(data, signature)`; the caller reconstructs the
    /// `SignedRecord` and re-stores it on the current closest nodes.
    pub fn take_republish_batch(
        &mut self,
        interval: Duration,
        max: usize,
        force: bool,
    ) -> Vec<(Vec<u8>, [u8; 64])> {
        let now = self.instant_now();
        let now_unix = chrono::Utc::now().timestamp();
        let mut out = Vec::new();
        let ordered: Vec<[u8; 16]> = self.entries.keys().copied().collect();
        let key_count = ordered.len();
        if key_count == 0 {
            self.republish_cursor = None;
            return out;
        }

        // Resume at the key we stopped on, and at the record within it.
        // Restarting from the beginning every pass meant that once more
        // records were due than one batch could carry, the same prefix was
        // replicated over and over and the tail was never reached.
        //
        // The resume point is a key rather than a position: `entries` is a
        // HashMap whose iteration order reshuffles whenever it is mutated,
        // and inbound stores, expiry and budget eviction mutate it constantly
        // between ticks, so a saved index would point somewhere arbitrary.
        let (start, mut skip_records) = match self.republish_cursor {
            // The key may have shrunk or vanished since we noted it. If it is
            // gone — expiry or budget eviction between ticks — the record index
            // belongs to nothing, and carrying it over made the pass skip that
            // many records of whichever key now happens to sort first.
            Some((key, idx)) => match ordered.iter().position(|k| *k == key) {
                Some(at) => (at, idx),
                None => (0, 0),
            },
            None => (0, 0),
        };

        for offset in 0..key_count {
            let key = ordered[(start + offset) % key_count];
            let Some(records) = self.entries.get_mut(&key) else {
                skip_records = 0;
                continue;
            };
            for (idx, r) in records.iter_mut().enumerate() {
                // Only the key we resumed at has records already taken.
                if idx < skip_records {
                    continue;
                }
                if out.len() >= max {
                    // Note the exact record to resume at. Recording only the
                    // key would re-send this key's prefix on every call and,
                    // under `force` (where everything is always due), never
                    // reach the records past `max`.
                    self.republish_cursor = Some((key, idx));
                    return out;
                }
                // Source records are never relayed by a third party: their
                // signed payload binds an address to the original publisher, so
                // a re-STORE from us (a different IP) is correctly rejected by
                // the receiver's anti-reflection check. The original publisher
                // re-announces its own source records on its publish tick, so
                // they stay alive without storer-side replication. Only
                // address-free records (e.g. keyword) replicate here.
                if !storer_replicates(&r.data) {
                    continue;
                }
                // A lapsed record is not worth a replica set of frames. Expiry is
                // derived from the publisher's signed creation time and we re-send
                // the identical bytes, so every recipient computes the same death
                // time and refuses it. Records stay resident until the five-minute
                // sweep collects them, and the maintenance tick that republishes
                // runs on its own schedule, so one that dies between sweeps would
                // otherwise be fanned out once for nothing. `persistable` skips
                // them on the same reasoning. See [`MIN_REPLICATED_LIFE_SECS`] for
                // why one about to lapse is skipped too.
                if !worth_replicating(r, now_unix) {
                    continue;
                }
                if force || replication_due(r, now, interval) {
                    r.last_republished = now;
                    r.own_turn_at = now;
                    r.republish_due = false;
                    out.push((r.data.clone(), r.signature));
                }
            }
            skip_records = 0;
        }
        // The pass covered every key, so the next one starts fresh.
        self.republish_cursor = None;
        out
    }

    /// Records worth carrying across a restart, closest keys first.
    ///
    /// A restart drops every record this node was holding for other publishers.
    /// Storer replication refills them within a republish interval (two hours)
    /// and the original
    /// publishers re-announce on their own schedule, so nothing is lost
    /// permanently — but on a young network with few replicas per record, and
    /// especially when an update restarts many nodes at once, that leaves a
    /// window where content is simply missing. Carrying the store over closes it.
    ///
    /// Ordered by distance from our own ID so a truncated save keeps the keys we
    /// are most responsible for, matching how the byte budget chooses what to
    /// drop.
    pub fn persistable(&self, max: usize) -> Vec<PersistedRecord> {
        let now_unix = chrono::Utc::now().timestamp();
        let mut keys: Vec<[u8; 16]> = self.entries.keys().copied().collect();
        if let Some(local) = self.local_id {
            keys.sort_by_key(|key| xor_distance(&local.0, key));
        }

        let mut out = Vec::new();
        for key in keys {
            let Some(records) = self.entries.get(&key) else {
                continue;
            };
            for record in records {
                if out.len() >= max {
                    return out;
                }
                // No point writing something that expires before the next
                // launch reads it.
                if record.expires_at_unix <= now_unix {
                    continue;
                }
                // Source records are deliberately not carried over. Each one names
                // an address to download from, and the live path binds that claim
                // to the peer it arrived from — matching the sender's address for
                // a reachable source, or attributing the sending peer's address
                // for a firewalled one that cannot be checked directly. Neither
                // binding can be reproduced from a file, so persisting them would
                // mean restoring an address claim nothing vouches for. Their
                // publisher re-announces every two hours regardless, so the most
                // this costs is a short gap in our own copy.
                if record.data.first() == Some(&RECORD_TYPE_SOURCE) {
                    continue;
                }
                out.push(PersistedRecord {
                    key,
                    data: record.data.clone(),
                    signature: record.signature,
                    publisher_key: record.publisher_key,
                    created_at: record.created_at,
                    // Nothing reads it back, and beside a room member's identity
                    // it would keep on disk who was in which room from where.
                    attributed_ip: None,
                });
            }
        }
        out
    }

    /// Feed persisted records back in through the ordinary store path.
    ///
    /// Returns how many were accepted. The signature, the TTL derived from the
    /// signed creation time, the per-publisher and per-key caps and the byte and
    /// key budgets all apply exactly as they do to a record off the wire, and the
    /// key a record is filed under is re-derived from its own signed body rather
    /// than trusted from the file — so anything that can write to the data
    /// directory still cannot place a record under a key its publisher never
    /// signed for.
    ///
    /// Two checks from the live path do not apply here, for different reasons. The
    /// source-record address bind is handled by not persisting the records that
    /// need it (see [`Self::persistable`]). The proximity gate — are we among the
    /// closest to this key — is waived instead: having held the key last session is
    /// the answer, and at restore time no eviction pressure exists to abuse anyway,
    /// since it runs against an empty store with far fewer records than the key
    /// budget.
    ///
    /// The signatures were checked by [`VerifiedRecords::verify`], off the
    /// runtime, and are not checked again.
    pub fn restore_verified(&mut self, records: VerifiedRecords) -> usize {
        let mut accepted = 0usize;
        for record in records.0 {
            if record.data.first() == Some(&RECORD_TYPE_SOURCE) {
                continue;
            }
            // Take the key, the author and the creation time from the record's own
            // signed body, never from the fields beside it in the file. Nothing
            // signs those, so trusting them let anything able to write here file a
            // genuine record under an unrelated key, or hand it a life its
            // publisher never granted — and a raised creation time also pinned the
            // newer-copy guard above against that publisher's real republishes for
            // as long as the skew allowance.
            //
            // The file's own `created_at` column is ignored for the same reason:
            // it is not signed, so it is not evidence. Every record restores with
            // exactly the life its signed body supports, which is what every other
            // node in the network computes for it.
            let Some((key, _, created_at)) = signed_identity_from_record_data(&record.data) else {
                continue;
            };
            // Drop what lapsed while we were closed, here rather than four checks
            // later in `store_attributed`.
            //
            // It would be refused there anyway, but on the wrong terms and at the
            // wrong price. `ember_dht_store_reject_timestamp` says "STORE frames
            // refused because the signed creation time was too far in the future
            // or already past TTL" — it exists to show a peer sending nonsense
            // times — and a file full of records that simply aged out overnight
            // was inflating it, so a node closed for a day came back reporting
            // dozens of refusals that meant nothing was wrong. The price is that
            // `store_attributed` verifies the Ed25519 signature *before* it looks
            // at the clock, so every expired record cost a verification on the
            // synchronous startup path the persisted-record ceiling was sized
            // against, purely to be thrown away.
            let ttl_secs = record_ttl(&record.data).as_secs() as i64;
            if chrono::Utc::now()
                .timestamp()
                .saturating_sub(created_at)
                >= ttl_secs
            {
                continue;
            }
            // Channel records get the shard-key check the wire path applies at
            // `engine.rs`'s `accept_record`. The two waivers above — the
            // proximity gate and the source-address bind — are deliberate and
            // documented; this one was not. Anything able to write the data
            // directory could otherwise file a harvested, validly-signed channel
            // record under a key `accept_record` would have refused, and the
            // rest of the store would then serve it as ours.
            if record.data.first() == Some(&RECORD_TYPE_CHANNEL) {
                // `parse_unverified`, because `store_attributed` verifies the
                // signature moments later and `channel_store_ok` reads only
                // fields derived from the body. Going through `from_wire` would
                // cost a second Ed25519 check per channel record on the
                // synchronous startup path — the exact expense
                // `signed_identity_from_record_data` exists to avoid, against a
                // ceiling sized on one each.
                let ok =
                    super::publish::SignedRecord::parse_unverified(&record.data, record.signature)
                        .is_some_and(|parsed| parsed.channel_store_ok());
                if !ok {
                    continue;
                }
            }
            // A feed head and a feed listing get their key check too, for the
            // same reason.
            if record.data.first() == Some(&RECORD_TYPE_FEED) {
                let ok =
                    super::publish::SignedRecord::parse_unverified(&record.data, record.signature)
                        .is_some_and(|parsed| parsed.feed_store_ok());
                if !ok {
                    continue;
                }
            }
            if record.data.first() == Some(&RECORD_TYPE_FEED_LISTING) {
                let ok =
                    super::publish::SignedRecord::parse_unverified(&record.data, record.signature)
                        .is_some_and(|parsed| parsed.feed_listing_store_ok());
                if !ok {
                    continue;
                }
            } else if crate::network::ember::feed::is_feed_index_key(&key) {
                // Only listings under an index shard key, as `accept_record`.
                continue;
            }
            if crate::network::ember::channel::is_index_key(&key) && !is_room_listing(&record.data) {
                continue;
            }
            if self.store_record(key, record.data, record.signature, None, true) {
                accepted += 1;
            }
        }
        accepted
    }

    /// [`Self::restore_verified`], verifying on the spot.
    #[cfg(test)]
    pub fn restore(&mut self, records: Vec<PersistedRecord>) -> usize {
        self.restore_verified(VerifiedRecords::verify(records))
    }

    /// How many records are waiting to be replicated onward — those a
    /// [`Self::take_republish_batch`] pass would hand out right now.
    ///
    /// Purely a gauge, so a maintainer can see replication falling behind its
    /// per-cycle budget instead of inferring it from a flat republish counter.
    /// Records the batch never replicates are excluded for the same reason it
    /// skips them.
    pub fn republish_backlog(&self, interval: Duration) -> usize {
        let now = self.instant_now();
        let now_unix = chrono::Utc::now().timestamp();
        self.entries
            .values()
            .flat_map(|records| records.iter())
            .filter(|r| storer_replicates(&r.data))
            // Counted on the same terms the batch selects on, or the gauge
            // reports work that will never be done.
            .filter(|r| worth_replicating(r, now_unix))
            .filter(|r| replication_due(r, now, interval))
            .count()
    }

    /// Make a record due for republish again after its re-store was dropped
    /// before it reached the wire.
    ///
    /// `take_republish_batch` stamps every record it hands out, but the caller
    /// can still fail to queue one: `EmberBatchPublisher::enqueue` refuses
    /// when the target list is momentarily empty (an ipfilter reload, a
    /// staleness purge, a cold start) or when the queue cap would be
    /// overshot. Left stamped, the record sat unreplicated for a full two-hour
    /// republish interval against a 24-hour TTL — drifting out of the k-closest set during churn
    /// while the diagnostics counted a republish that never happened.
    pub fn mark_republish_due(&mut self, key: &[u8; 16], signature: &[u8; 64]) {
        let Some(records) = self.entries.get_mut(key) else {
            return;
        };
        let Some(record) = records.iter_mut().find(|r| r.signature == *signature) else {
            return;
        };
        record.republish_due = true;
    }

    /// Total number of records across all keys.
    pub fn total_records(&self) -> usize {
        self.entries.values().map(|v| v.len()).sum()
    }

    /// Number of distinct keys.
    pub fn key_count(&self) -> usize {
        self.entries.len()
    }

    /// Records this node holds that were **not** authored by
    /// `local_publisher_key` — genuinely stored on another publisher's
    /// behalf, as opposed to a record of this node's own that happens to
    /// have landed in its own store (this node can be one of the k-closest
    /// nodes to its own content). Expired records are excluded, matching
    /// [`Self::get_live`] rather than the raw [`Self::get`].
    ///
    /// Returns `(keys_with_at_least_one_foreign_record, foreign_record_count)`.
    pub fn foreign_stats(&self, local_publisher_key: &[u8; 32]) -> (usize, usize) {
        let now_unix = chrono::Utc::now().timestamp();
        let mut keys = 0usize;
        let mut records = 0usize;
        for recs in self.entries.values() {
            let mut any = false;
            for r in recs {
                if r.expires_at_unix > now_unix && &r.publisher_key != local_publisher_key {
                    records += 1;
                    any = true;
                }
            }
            if any {
                keys += 1;
            }
        }
        (keys, records)
    }

    /// [`Self::total_records`], [`Self::foreign_stats`] and
    /// [`Self::republish_backlog`] in one pass.
    pub fn totals(&self, local_publisher_key: &[u8; 32], interval: Duration) -> StoreTotals {
        let (now, now_unix) = (self.instant_now(), chrono::Utc::now().timestamp());
        let mut totals = StoreTotals {
            keys: self.entries.len(),
            ..Default::default()
        };
        for records in self.entries.values() {
            totals.records += records.len();
            let foreign = records
                .iter()
                .filter(|r| r.expires_at_unix > now_unix && r.publisher_key != *local_publisher_key)
                .count();
            totals.foreign_records += foreign;
            totals.foreign_keys += usize::from(foreign > 0);
            totals.republish_due += records
                .iter()
                .filter(|r| worth_replicating(r, now_unix) && replication_due(r, now, interval) && storer_replicates(&r.data))
                .count();
        }
        totals
    }

    /// Re-derive the per-publisher index from `entries` and assert it matches.
    ///
    /// The index is maintained incrementally on every mutation path, and
    /// admission depends on it, so a drift that goes unnoticed is permanent.
    /// This is the check that makes "audit every mutation site" verifiable
    /// rather than a claim.
    #[cfg(test)]
    fn assert_publisher_index_consistent(&self) {
        if let Some(wrong) = self.publisher_index_disagreement() {
            panic!("{wrong}");
        }
    }

    /// What [`Self::assert_publisher_index_consistent`] would fail on, for a
    /// caller that reports where in a sequence the index drifted.
    #[cfg(test)]
    fn publisher_index_disagreement(&self) -> Option<String> {
        let mut expected: HashMap<[u8; 32], PublisherLoad> = HashMap::new();
        for records in self.entries.values() {
            let mut counted: HashSet<[u8; 32]> = HashSet::new();
            for r in records {
                let load = expected.entry(r.publisher_key).or_default();
                load.bytes += share_cost(r);
                load.feed_heads += usize::from(is_feed_head(&r.data));
                if counted.insert(r.publisher_key) {
                    load.keys += 1;
                }
            }
        }
        if self.publisher_index.load.len() != expected.len() {
            return Some(format!(
                "the index tracks {} publishers, the store holds records from {}",
                self.publisher_index.load.len(),
                expected.len()
            ));
        }
        for (publisher, want) in &expected {
            let got = self.publisher_index.load.get(publisher).copied();
            if got != Some(*want) {
                return Some(format!(
                    "index drifted for publisher {}: {got:?}, recounted {want:?}",
                    hex::encode(publisher)
                ));
            }
        }
        let over = expected.keys().filter(|p| self.publisher_index.over_share(p)).count();
        if self.publisher_index.over_share != over {
            return Some(format!(
                "{} publishers counted over their share, {over} recounted",
                self.publisher_index.over_share
            ));
        }
        None
    }

    /// Snapshot of live keys for the diagnostic UI. Sorted by record count
    /// descending, capped at `max`.
    pub fn snapshot(&self, max: usize) -> Vec<DhtStoreEntry> {
        let now_unix = chrono::Utc::now().timestamp();
        let mut out: Vec<DhtStoreEntry> = self
            .entries
            .iter()
            .filter_map(|(key, records)| {
                let live: Vec<_> = records
                    .iter()
                    .filter(|r| r.expires_at_unix > now_unix)
                    .collect();
                if live.is_empty() {
                    return None;
                }
                let mut keyword_records = 0u32;
                let mut source_records = 0u32;
                for r in &live {
                    match r.data.first() {
                        Some(&RECORD_TYPE_SOURCE) => {
                            source_records = source_records.saturating_add(1);
                        }
                        Some(&RECORD_TYPE_KEYWORD) => {
                            keyword_records = keyword_records.saturating_add(1);
                        }
                        // A room's or a feed's: in `record_count` alone.
                        _ => {}
                    }
                }
                Some(DhtStoreEntry {
                    key: *key,
                    record_count: live.len() as u32,
                    keyword_records,
                    source_records,
                })
            })
            .collect();
        out.sort_by_key(|entry| std::cmp::Reverse(entry.record_count));
        out.truncate(max);
        out
    }
}

/// What [`DhtStore::totals`] counts in one pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreTotals {
    pub keys: usize,
    pub records: usize,
    pub foreign_keys: usize,
    pub foreign_records: usize,
    pub republish_due: usize,
}

/// Whether a storer re-STOREs this record on the replication pass.
///
/// Only the address-free types we know: keywords, and channel records other
/// than presence beats (which are only worth their short life). A source record
/// binds its publisher's address, so a copy from us is refused as reflection.
/// A type this build does not know is not relayed either: whether a copy from a
/// third party is valid, or useful past its publisher's own republish, is
/// exactly what we cannot tell, and relaying it would spend our uplink on
/// records that escape every rule tied to a known type.
fn storer_replicates(data: &[u8]) -> bool {
    match data.first() {
        Some(&RECORD_TYPE_KEYWORD | &RECORD_TYPE_FEED | &RECORD_TYPE_FEED_LISTING) => true,
        Some(&RECORD_TYPE_CHANNEL) => channel_kind_from_data(data) != Some(CHANNEL_KIND_PRESENCE),
        _ => false,
    }
}

/// How many times [`scale::NetworkScale::max_sources_per_ip`] a relay's address
/// may hold of firewalled sources under one key.
pub(super) const RELAYED_SOURCES_PER_IP_FACTOR: usize = 4;

/// The address a source record counts against for the per-IP cap, and whether
/// it is a firewalled source attributed to the peer that relayed it.
///
/// Counted apart because they are different things at one address. Every
/// firewalled source reaches storers through its buddy, so all of a buddy's
/// firewalled users who share a file were held to the cap of one host, and the
/// fourth on a large network was refused by every storer alike and never found
/// as a source for that file; the buddy's own source competed with them too.
/// The relayed allowance is larger, and it still bounds what one host can
/// claim, since what it relays is counted against it alone.
///
/// Only a record that came from the buddy its own trailer names is relayed.
/// Anyone may send a firewalled record, so one stored from any other address
/// is that address's own claim and takes its direct allowance; otherwise a
/// host storing firewalled records from its own address got the larger one.
fn source_ip_class(record: &DhtRecord) -> Option<(std::net::Ipv4Addr, AddressShare)> {
    // Attributed only under its own key (`presence_sender`).
    if channel_kind_from_data(&record.data) == Some(CHANNEL_KIND_PRESENCE) {
        return record.attributed_ip.map(|ip| (ip, AddressShare::Member));
    }
    match record.attributed_ip {
        Some(ip) if record.attributed_to_buddy => Some((ip, AddressShare::Relayed)),
        Some(ip) => Some((ip, AddressShare::Direct)),
        None => source_ip_from_record_data(&record.data).map(|ip| (ip, AddressShare::Direct)),
    }
}

/// What an address's records under one key are counted as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressShare {
    /// A source at that address.
    Direct,
    /// A firewalled source the address relayed.
    Relayed,
    /// A member of a public room.
    Member,
}

/// Members of one public room one address may announce. An identity costs
/// nothing, so without it one host could take a room's whole key with made-up
/// members. More than are likely to share an address in one room, and few enough
/// that a key takes over thirty addresses to fill.
const MAX_MEMBERS_PER_ADDRESS: usize = 32;

fn source_ip_cap(scale: &scale::NetworkScale, (_, share): (std::net::Ipv4Addr, AddressShare)) -> usize {
    match share {
        AddressShare::Direct => scale.max_sources_per_ip(),
        AddressShare::Relayed => scale.max_sources_per_ip() * RELAYED_SOURCES_PER_IP_FACTOR,
        AddressShare::Member => MAX_MEMBERS_PER_ADDRESS,
    }
}

/// The address a source record points at, or `None` for any other record
/// type or a truncated body.
///
/// The contact block sits after the variable-length file name, so the offset
/// has to be read out of the record rather than being a constant.
fn source_ip_from_record_data(data: &[u8]) -> Option<std::net::Ipv4Addr> {
    use super::publish::{RECORD_HEADER_LEN, SOURCE_CONTACT_WIRE_LEN};

    if data.first() != Some(&RECORD_TYPE_SOURCE) || data.len() < RECORD_HEADER_LEN {
        return None;
    }
    let name_len =
        u16::from_le_bytes([data[RECORD_HEADER_LEN - 2], data[RECORD_HEADER_LEN - 1]]) as usize;
    let off = RECORD_HEADER_LEN.checked_add(name_len)?;
    // The whole contact block, not just the four address bytes: a record
    // truncated mid-block is one `SignedRecord::from_wire` rejects outright,
    // and reading an address out of it here would disagree with that.
    if data.len() < off + SOURCE_CONTACT_WIRE_LEN {
        return None;
    }
    Some(std::net::Ipv4Addr::new(
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ))
}

/// The eD2K file hash embedded in a record body, at the fixed offset that
/// follows `record_type` and `keyword_hash`. Zero when the body is truncated.
fn file_hash_from_record_data(data: &[u8]) -> [u8; 16] {
    super::publish::file_hash_from_record_data(data).unwrap_or([0u8; 16])
}

fn ember_digest_from_record_data(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if data.len() >= 65 {
        out.copy_from_slice(&data[33..65]);
    }
    out
}

/// Whether two record bodies differ only in their ember digest
/// (`data[33..65]`) and creation time (`data[105..113]`).
fn same_but_digest_and_date(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.len() >= 113 && a[..33] == b[..33] && a[65..105] == b[65..105] && a[113..] == b[113..]
}

/// The key, author and creation time a record body declares, at the fixed
/// offsets `SignedRecord::from_wire` reads them from. `None` for a body too short
/// to be a record at all.
///
/// Deliberately does not verify, and does not need to: both callers
/// ([`DhtStore::restore`] and [`DhtStore::store_attributed`] itself) sit on the
/// same bytes `verify_record_signature` covers — so if these fields are wrong
/// the record is refused a moment later, and if it is accepted they were
/// signed. Going through `from_wire` for this instead cost a second Ed25519
/// verification per record on the synchronous startup path, doubling the work the
/// persisted-record ceiling was sized against.
///
/// This is the only way those three facts enter the store, which is what makes
/// "the store enforces them" true rather than a convention its callers keep.
fn signed_identity_from_record_data(data: &[u8]) -> Option<([u8; 16], [u8; 32], i64)> {
    // Both length checks `from_wire` applies, so a body it would call malformed is
    // not admitted here either. The second one is easy to leave out and matters:
    // without it a signed body claiming a longer name than it carries is stored,
    // costing a slot and a `FIND_VALUE` answer that every reader then rejects,
    // since they all re-parse through `from_wire`.
    if data.len() < 115 {
        return None;
    }
    let name_len = u16::from_le_bytes([data[113], data[114]]) as usize;
    if data.len() < 115 + name_len {
        return None;
    }
    let key: [u8; 16] = data[1..17].try_into().ok()?;
    let publisher_key: [u8; 32] = data[73..105].try_into().ok()?;
    let created_at = i64::from_le_bytes(data[105..113].try_into().ok()?);
    Some((key, publisher_key, created_at))
}

/// Persisted records whose signatures have been checked, under the author their
/// own body names.
///
/// Built only by [`Self::verify`], which is the point: a restore of a full
/// store used to spend an Ed25519 check per record on the async runtime, and
/// this lets the check run where the file is read while the store still cannot
/// be handed an unchecked record by mistake.
pub struct VerifiedRecords(Vec<PersistedRecord>);

/// Fewest records worth a thread of their own in [`VerifiedRecords::verify`].
const VERIFY_RECORDS_PER_THREAD_MIN: usize = 2048;

impl VerifiedRecords {
    /// Keep the records with a valid signature, in their order. Blocking: one
    /// verification each, spread over half the machine's cores, so call it off
    /// the runtime. Startup waits on it, and a full store is around a hundred
    /// thousand checks; every core made a desktop just starting up stall for
    /// those seconds (issue #182).
    pub fn verify(records: Vec<PersistedRecord>) -> Self {
        let now_unix = chrono::Utc::now().timestamp();
        let keep = |record: &PersistedRecord| {
            // What `restore_verified` drops anyway is not worth a check.
            record.data.first() != Some(&RECORD_TYPE_SOURCE)
                && signed_identity_from_record_data(&record.data).is_some_and(|(_, author, created_at)| {
                    let ttl_secs = record_ttl(&record.data).as_secs() as i64;
                    now_unix.saturating_sub(created_at) < ttl_secs
                        && verify_record_signature(&record.data, &record.signature, &author)
                })
        };
        let threads = std::thread::available_parallelism()
            .map_or(1, |n| n.get() / 2)
            .min(records.len().div_ceil(VERIFY_RECORDS_PER_THREAD_MIN))
            .max(1);
        if threads == 1 {
            return Self(records.into_iter().filter(|r| keep(r)).collect());
        }
        let chunk = records.len().div_ceil(threads);
        let kept: Vec<Vec<bool>> = std::thread::scope(|scope| {
            let workers: Vec<_> = records
                .chunks(chunk)
                .map(|part| (part.len(), scope.spawn(move || part.iter().map(keep).collect::<Vec<bool>>())))
                .collect();
            // A worker that panicked drops its own chunk, and only that.
            workers
                .into_iter()
                .map(|(len, worker)| worker.join().unwrap_or_else(|_| vec![false; len]))
                .collect()
        });
        let mut kept = kept.into_iter().flatten();
        Self(records.into_iter().filter(|_| kept.next().unwrap_or(false)).collect())
    }
}

/// A record whose signature has been checked under the author its own body
/// names: the check [`DhtStore::store_checked`] would otherwise make again.
///
/// Built only by [`Self::verify`], as [`VerifiedRecords`] is. The inbound
/// STORE path has to verify a record before the rules that read its signed
/// fields, and handing the store this rather than the bare bytes is what
/// spares a second Ed25519 check per record without letting an unchecked
/// one in.
pub struct CheckedRecord {
    data: Vec<u8>,
    signature: [u8; 64],
}

impl CheckedRecord {
    pub fn verify(data: Vec<u8>, signature: [u8; 64]) -> Option<Self> {
        let (_, author, _) = signed_identity_from_record_data(&data)?;
        verify_record_signature(&data, &signature, &author).then_some(Self { data, signature })
    }
}

/// Verify an Ed25519 signature over `data` with `publisher_key`.
/// Returns false on any failure (malformed key, malformed sig, or
/// signature mismatch). Uses the same strict verify as frame / record
/// parse paths so weak-key forgeries cannot sneak in via `store` alone.
fn verify_record_signature(data: &[u8], signature: &[u8; 64], publisher_key: &[u8; 32]) -> bool {
    let Some(vk) = crypto::verifying_key_from_bytes(publisher_key) else {
        return false;
    };
    crypto::verify(&vk, data, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    /// Generate a (publisher_key, sign_fn) pair for tests so the
    /// store's signature check accepts the inputs.
    fn keypair() -> (SigningKey, [u8; 32]) {
        let sk = SigningKey::generate(&mut OsRng);
        let pk = sk.verifying_key().to_bytes();
        (sk, pk)
    }

    fn sign(sk: &SigningKey, data: &[u8]) -> [u8; 64] {
        sk.sign(data).to_bytes()
    }

    /// "Now" as a unix timestamp — the common created_at for fresh test
    /// records.
    fn now_ts() -> i64 {
        chrono::Utc::now().timestamp()
    }

    /// Zero-pad a synthetic record body out to the shortest length the store
    /// accepts.
    ///
    /// Most tests below exercise capacity, eviction, attribution or replication
    /// and never parse the body, so they carry only the few leading bytes that
    /// tell their records apart — but the store refuses anything too short to
    /// hold a record header, so those bytes have to sit inside a body of at
    /// least that length. Padding with zeroes leaves the type byte, the file
    /// hash and the ember digest reading exactly as they did when the body was
    /// shorter than all three.
    fn padded(prefix: &[u8]) -> Vec<u8> {
        let mut data = prefix.to_vec();
        if data.len() < super::super::messages::MIN_STORE_RECORD_BYTES {
            data.resize(super::super::messages::MIN_STORE_RECORD_BYTES, 0);
        }
        data
    }

    /// [`padded`], with the key written where a real record header carries it.
    ///
    /// `store_attributed` re-derives the key from the signed body and refuses a
    /// body naming something other than what it is being filed under, so a
    /// fixture that leaves those bytes zeroed is not a record the store would
    /// ever have accepted. Everything else about these bodies stays synthetic:
    /// the leading bytes that tell records apart are still the caller's.
    /// A keyword body of exactly `len` bytes, naming `key`.
    ///
    /// The byte-budget tests want a known record size across many keys; one
    /// shared body — and one signature — cannot serve them now that the store
    /// checks a record against the key it is filed under, because a body names
    /// exactly one key.
    fn sized_for(key: [u8; 16], len: usize) -> Vec<u8> {
        // The fill byte lands in the name-length field at `data[113..115]` too,
        // so these bodies declare a 0x0101-byte name. `store_attributed`
        // refuses a body shorter than the name it claims, which would make a
        // small `len` silently unstorable and the calling test inscrutable.
        assert!(
            len >= 115 + 0x0101,
            "sized_for({len}) is shorter than the name its fill byte declares"
        );
        let mut data = vec![super::super::publish::RECORD_TYPE_KEYWORD; len];
        data[1..17].copy_from_slice(&key);
        data
    }

    /// Write the author and creation date a record body *declares* into it, at
    /// the offsets `SignedRecord::from_wire` reads them from.
    ///
    /// The store derives both from the body rather than accepting them beside
    /// it, so a synthetic body has to carry them or it cannot be stored at all:
    /// the signature is verified under `data[73..105]`, and expiry, replay
    /// rejection and the newer-copy rule are all computed from `data[105..113]`.
    /// A real record gets this from `SignedRecord`; the fixtures here build
    /// bodies by hand because most of them exercise capacity, eviction or
    /// attribution and never parse one.
    fn stamped(mut data: Vec<u8>, publisher_key: [u8; 32], created_at: i64) -> Vec<u8> {
        data[73..105].copy_from_slice(&publisher_key);
        data[105..113].copy_from_slice(&created_at.to_le_bytes());
        data
    }

    /// A synthetic body filed under `key`, declaring `sk` as its author and now
    /// as its creation date, and signed by `sk` — the shape every record that
    /// reaches the store off the wire arrives in.
    fn signed_body(key: [u8; 16], prefix: &[u8], sk: &SigningKey) -> (Vec<u8>, [u8; 64]) {
        signed_body_at(key, prefix, sk, now_ts())
    }

    /// [`signed_body`] for a record its publisher dated at `created_at`, which
    /// is the only thing the store's replay and expiry rules read.
    fn signed_body_at(
        key: [u8; 16],
        prefix: &[u8],
        sk: &SigningKey,
        created_at: i64,
    ) -> (Vec<u8>, [u8; 64]) {
        let data = stamped(
            padded_for(key, prefix),
            sk.verifying_key().to_bytes(),
            created_at,
        );
        let signature = sign(sk, &data);
        (data, signature)
    }

    /// A real record re-dated to `created_at` and re-signed by its own author.
    ///
    /// Setting `SignedRecord::timestamp` is not enough for the rules that read a
    /// creation date — replay rejection and expiry — because the store takes it
    /// from `data[105..113]`. It was enough while the date travelled beside the
    /// body as an argument, which is exactly the shape being retired: a record
    /// whose struct field and signed body disagreed could be stored here and
    /// would then fail for every reader.
    fn redated(
        rec: &super::super::publish::SignedRecord,
        sk: &SigningKey,
        created_at: i64,
    ) -> (Vec<u8>, [u8; 64]) {
        let mut data = rec.data.clone();
        data[105..113].copy_from_slice(&created_at.to_le_bytes());
        let signature = sign(sk, &data);
        (data, signature)
    }

    /// [`signed_body`] at an exact body length, for the byte-budget tests.
    fn signed_body_sized(key: [u8; 16], len: usize, sk: &SigningKey) -> (Vec<u8>, [u8; 64]) {
        let data = stamped(sized_for(key, len), sk.verifying_key().to_bytes(), now_ts());
        let signature = sign(sk, &data);
        (data, signature)
    }

    fn padded_for(key: [u8; 16], prefix: &[u8]) -> Vec<u8> {
        let mut data = padded(prefix);
        // Byte 0 is the record type and stays exactly as the caller wrote it.
        // The key goes where a real header carries it, and whatever else the
        // caller used to tell its records apart moves into the file-hash field
        // — writing the key over those bytes would make every record under one
        // key identical, which is not what any of these tests mean.
        let tail: Vec<u8> = prefix.iter().skip(1).copied().collect();
        data[1..17].copy_from_slice(&key);
        for (i, b) in tail.iter().enumerate() {
            if 17 + i < 33 {
                data[17 + i] = *b;
            }
        }
        data
    }

    /// A store filled to its key cap with keys at a fixed XOR distance from a
    /// local id of all-zeroes, so "closer" and "further" are just the leading
    /// byte. Returns the store, ready at capacity.
    fn store_at_key_cap(first_byte: u8, keys: usize) -> DhtStore {
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));
        store.set_key_budget_for_test(keys);
        for i in 0..keys {
            let mut key = [0u8; 16];
            key[0] = first_byte;
            key[1] = (i >> 8) as u8;
            key[2] = (i & 0xFF) as u8;
            let (sk, _) = keypair();
            let (data, sig) = signed_body(key, &[i as u8], &sk);
            assert!(store.store(key, data, sig));
        }
        assert_eq!(store.key_count(), keys);
        store
    }

    /// Offer `count` records for one keyword key from a single publisher, one
    /// per invented file hash — what a flooder does to claim a whole word.
    /// Returns the key they landed on. Refusals are expected once the
    /// per-publisher share is reached, so nothing here asserts admission.
    fn fill_keyword_key(store: &mut DhtStore, sk: &SigningKey, count: usize) -> [u8; 16] {
        use super::super::publish::SignedRecord;

        let mut key = [0u8; 16];
        for i in 0..count {
            let mut file = [0u8; 16];
            file[0] = (i >> 8) as u8;
            file[1] = (i & 0xFF) as u8;
            let rec = SignedRecord::keyword("ubuntu", file, [0u8; 32], 100, "spam.iso", sk);
            key = rec.keyword_hash;
            store.store(key, rec.data.clone(), rec.signature);
        }
        key
    }

    /// The cap used to refuse outright, so a publisher spreading records over
    /// random keys could fill the map and lock out the keys this node is the
    /// closest in the network to — the ones it exists to serve.
    #[test]
    fn a_closer_key_displaces_the_furthest_when_the_map_is_full() {
        let mut store = store_at_key_cap(0xF0, 8);

        let near = [0x01u8; 16];
        let (sk, _) = keypair();
        let (data, sig) = signed_body(near, &[0xAA], &sk);
        assert!(
            store.store(near, data, sig),
            "a key we are responsible for must find room"
        );

        assert_eq!(store.key_count(), 8, "the cap still holds");
        assert!(store.get(&near).is_some(), "and the close key is present");
        assert_eq!(
            store.reject_stats().key_cap,
            0,
            "displacing is not a rejection"
        );
    }

    /// The other half of the policy, and what keeps eviction from being a new
    /// lever: a distant key finds nothing it is allowed to push out.
    #[test]
    fn a_distant_key_cannot_displace_a_closer_one() {
        let mut store = store_at_key_cap(0x01, 8);

        let far = [0xFFu8; 16];
        let (sk, _) = keypair();
        let (data, sig) = signed_body(far, &[0xBB], &sk);
        assert!(
            !store.store(far, data, sig),
            "a key further out than everything held must be refused"
        );

        assert_eq!(store.key_count(), 8);
        assert!(store.get(&far).is_none());
        assert_eq!(store.reject_stats().key_cap, 1);
    }

    /// A key we do not hold is one its sender chose, so at the cap it displaces
    /// only a key one publisher alone holds with nothing there its owner made:
    /// it takes the furthest such key, or is refused when every such key is
    /// closer than it. A key held by several publishers, or holding a feed's
    /// head, stays, until it is down to one publisher's records again.
    #[test]
    fn an_unknown_key_displaces_only_a_key_one_publisher_alone_holds() {
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));
        store.set_key_budget_for_test(4);

        let shared = [0xF0u8; 16];
        let (first, _) = keypair();
        let (second, _) = keypair();
        let (data, sig) = signed_body(shared, &[RECORD_TYPE_KEYWORD, 0xA1], &first);
        assert!(store.store(shared, data, sig));
        let (data, sig) = signed_body(shared, &[RECORD_TYPE_KEYWORD, 0xA2], &second);
        assert!(store.store(shared, data, sig));
        let owned = [0xE0u8; 16];
        let (owner, _) = keypair();
        let (data, sig) = signed_body(owned, &[RECORD_TYPE_FEED, 0xB1], &owner);
        assert!(store.store(owned, data, sig));
        for key in [[0xD0u8; 16], [0x10u8; 16]] {
            let (sk, _) = keypair();
            let (data, sig) = signed_body(key, &[RECORD_TYPE_KEYWORD, 0xC1], &sk);
            assert!(store.store(key, data, sig));
        }
        assert_eq!(store.key_count(), 4);

        let arrive = |store: &mut DhtStore, key: [u8; 16]| {
            let (sk, _) = keypair();
            let (data, sig) = signed_body(key, &[RECORD_TYPE_KEYWORD, 0xD1], &sk);
            store.store(key, data, sig)
        };
        assert!(arrive(&mut store, [0x01u8; 16]));
        assert!(store.get(&[0xD0u8; 16]).is_none(), "the furthest key one publisher holds went");
        assert!(store.get(&shared).is_some() && store.get(&owned).is_some());
        assert!(arrive(&mut store, [0x02u8; 16]));
        assert!(store.get(&[0x10u8; 16]).is_none());
        assert!(!arrive(&mut store, [0x03u8; 16]), "only closer keys are left to give up");
        assert!(store.furthest_key_distance.is_some(), "the next refusal needs no scan");
        assert!(!arrive(&mut store, [0x04u8; 16]));
        assert_eq!(store.key_count(), 4);

        // One of the two publishers withdraws, which leaves the key to one.
        let mut file = [0u8; 16];
        file[0] = 0xA2;
        assert_eq!(store.drop_publisher_files(&second.verifying_key().to_bytes(), &HashSet::from([file])), 1);
        assert!(arrive(&mut store, [0x03u8; 16]), "a key down to one publisher is displaceable again");
        assert!(store.get(&shared).is_none());
        assert!(store.get(&owned).is_some(), "the feed's head is still not");
        assert_eq!(store.key_count(), 4);
        store.assert_publisher_index_consistent();
    }

    /// Our node ID leads every frame we send, so a publisher can mint keys a
    /// hair from it by varying the low bytes — no hash to grind — and the key
    /// cap ranks purely by that distance. Once the map is full those keys make
    /// every honest key look further away than everything held. A publisher
    /// already at its share gets no further slot, however close it aims.
    #[test]
    fn a_publisher_at_its_share_gets_no_more_key_slots() {
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));
        store.set_key_budget_for_test(8);
        store.set_publisher_shares_for_test(4, usize::MAX);

        let (hog, _) = keypair();
        // Half the map to one publisher, half spread across distinct ones, all
        // at the same distance so only the share can decide anything.
        for i in 0..8u8 {
            let mut key = [0x20u8; 16];
            key[15] = i;
            if i < 4 {
                let (data, sig) = signed_body(key, &[i], &hog);
                assert!(store.store(key, data, sig));
            } else {
                let (sk, _) = keypair();
                let (data, sig) = signed_body(key, &[i], &sk);
                assert!(store.store(key, data, sig));
            }
        }
        assert_eq!(store.key_count(), 8, "the map has to be full to be in play");

        // A key right against our ID — closer than everything held, so distance
        // alone would have displaced an honest key for it.
        let near = [0u8; 16];
        let (data, sig) = signed_body(near, &[0xAA], &hog);
        assert!(
            !store.store(near, data, sig),
            "a publisher over its share must be refused however close its key is"
        );
        assert_eq!(store.key_count(), 8, "and nothing may be displaced for it");
        assert_eq!(store.reject_stats().key_cap, 1);
        store.assert_publisher_index_consistent();
    }

    /// While the proximity gate is off every node holds every record, so an
    /// eighth of the store is a fair split among only a handful of publishers
    /// and an honest library crosses it. The share widens there and returns
    /// once records arrive only for keys we are responsible for.
    #[test]
    fn the_publisher_shares_widen_while_nothing_filters_by_responsibility() {
        let mut store = DhtStore::new();
        let (_, big) = keypair();
        store.publisher_index.charge(&big, 0, true, false);
        store.publisher_index.load.get_mut(&big).unwrap().keys = MAX_KEYS_PER_PUBLISHER;
        store.publisher_index.recount();
        assert!(store.publisher_index.anyone_over_share(), "an eighth is the filtered share");

        store.set_responsibility_filtered(false);
        assert!(
            !store.publisher_index.anyone_over_share(),
            "a quarter of a small overlay's records is an honest library, not crowding"
        );

        store.set_responsibility_filtered(true);
        assert!(store.publisher_index.anyone_over_share());
    }

    /// The other half of the same rule, and what makes it more than a refusal:
    /// a publisher that filled the map holds those slots only because choosing
    /// keys next to us is free, so when room is needed its keys go before an
    /// honest publisher's. Otherwise being closer stays a way to displace
    /// honest records, which is the whole trick.
    #[test]
    fn a_crowding_publisher_loses_a_key_before_an_honest_one() {
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));
        store.set_key_budget_for_test(8);
        store.set_publisher_shares_for_test(4, usize::MAX);

        let (hog, _) = keypair();
        let mut hog_keys = Vec::new();
        for i in 0..4u8 {
            let mut key = [0u8; 16];
            key[15] = i;
            hog_keys.push(key);
            let (data, sig) = signed_body(key, &[i], &hog);
            assert!(store.store(key, data, sig));
        }
        let mut honest_keys = Vec::new();
        for i in 4..8u8 {
            let mut key = [0x40u8; 16];
            key[15] = i;
            honest_keys.push(key);
            let (sk, _) = keypair();
            let (data, sig) = signed_body(key, &[i], &sk);
            assert!(store.store(key, data, sig));
        }

        // Further from us than everything held, so the distance rule alone
        // refuses it outright.
        let far = [0xFFu8; 16];
        let (newcomer, _) = keypair();
        let (data, sig) = signed_body(far, &[0xEE], &newcomer);
        assert!(
            store.store(far, data, sig),
            "a crowding publisher's key is the one to give up"
        );
        assert_eq!(store.key_count(), 8);
        for key in &honest_keys {
            assert!(
                store.get(key).is_some(),
                "no honest key may be displaced for it"
            );
        }
        assert_eq!(
            hog_keys.iter().filter(|k| store.get(k).is_some()).count(),
            3,
            "exactly one of the crowding publisher's keys should have gone"
        );
        store.assert_publisher_index_consistent();
    }

    /// The byte budget ranks the same way, so a fill from keys chosen next to
    /// our ID evicted honest records rather than the flooder's own.
    #[test]
    fn the_byte_budget_drops_a_crowding_publisher_before_an_honest_one() {
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));
        store.set_publisher_shares_for_test(4, usize::MAX);

        const BODY_LEN: usize = 1024;
        // What one of these bodies costs resident, name keys and all.
        let per_record = {
            let mut probe = DhtStore::new();
            let (sk, _) = keypair();
            let (body, sig) = signed_body_sized([0x55u8; 16], BODY_LEN, &sk);
            assert!(probe.store([0x55u8; 16], body, sig));
            probe.byte_len()
        };
        store.set_byte_budget_for_test(per_record * 8);

        let (hog, _) = keypair();
        let mut hog_keys = Vec::new();
        for i in 0..6u8 {
            let mut key = [0u8; 16];
            key[15] = i;
            hog_keys.push(key);
            let (body, sig) = signed_body_sized(key, BODY_LEN, &hog);
            assert!(store.store(key, body, sig));
        }
        let mut honest_keys = Vec::new();
        for i in 6..8u8 {
            let mut key = [0x40u8; 16];
            key[15] = i;
            honest_keys.push(key);
            let (sk, _) = keypair();
            let (body, sig) = signed_body_sized(key, BODY_LEN, &sk);
            assert!(store.store(key, body, sig));
        }

        // One more record takes the store over budget, so eviction has to pick
        // a victim.
        let (last, _) = keypair();
        let (body, sig) = signed_body_sized([0x7Fu8; 16], BODY_LEN, &last);
        assert!(store.store([0x7Fu8; 16], body, sig));

        for key in &honest_keys {
            assert!(
                store.get_live(key).len() == 1,
                "an honest publisher's record must survive a crowding publisher's"
            );
        }
        assert!(
            hog_keys.iter().filter(|k| !store.get_live(k).is_empty()).count() < 6,
            "the crowding publisher is what the budget should have come out of"
        );
        assert!(store.byte_len() <= store.byte_budget);
        store.assert_publisher_index_consistent();
    }

    /// A key at XOR distance `first`, `second`, 0… from an all-zero local ID.
    fn key_at(first: u8, second: u8) -> [u8; 16] {
        let mut key = [0u8; 16];
        key[0] = first;
        key[1] = second;
        key
    }

    /// Store one keyword record of a fixed size under `key`, from a publisher
    /// of its own.
    fn store_sized(store: &mut DhtStore, key: [u8; 16]) {
        let (sk, _) = keypair();
        let (body, sig) = signed_body_sized(key, 1024, &sk);
        assert!(store.store(key, body, sig));
    }

    /// A store at local ID zero with room for `records` of [`store_sized`].
    fn store_with_room_for(records: usize) -> DhtStore {
        let mut probe = DhtStore::new();
        store_sized(&mut probe, key_at(0x55, 0));
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));
        store.set_byte_budget_for_test(probe.byte_len() * records);
        store
    }

    /// A publisher a little past its share gives up what brings it back under,
    /// not everything the trim needs: the rest comes from the furthest keys,
    /// whoever holds them.
    #[test]
    fn a_trim_stops_taking_a_crowding_publishers_keys_once_it_is_under_its_share() {
        let mut store = store_with_room_for(10);
        store.set_publisher_shares_for_test(4, usize::MAX);
        let (library, _) = keypair();
        let library_keys: Vec<[u8; 16]> = (0..4).map(|i| key_at(0x01, i)).collect();
        for key in &library_keys {
            let (body, sig) = signed_body_sized(*key, 1024, &library);
            assert!(store.store(*key, body, sig));
        }
        for i in 0..6 {
            store_sized(&mut store, key_at(0x40, i));
        }

        // An eleventh, so two have to go.
        store_sized(&mut store, key_at(0x20, 0));
        assert_eq!(
            library_keys.iter().filter(|k| !store.get_live(k).is_empty()).count(),
            3,
            "one of them brings it under four keys"
        );
        assert!(store.get_live(&key_at(0x40, 5)).is_empty(), "and the furthest key goes next");
        assert_eq!(store.total_records(), 9);
        store.assert_publisher_index_consistent();
    }

    /// A trim is remembered: what lies past where it reached is refused rather
    /// than taken and given up again. Keys nearer than that, and any the store
    /// holds, are let through.
    #[test]
    fn a_trimmed_store_refuses_new_keys_past_where_it_trimmed() {
        let mut store = store_with_room_for(10);
        for i in 0..10 {
            store_sized(&mut store, key_at(0x10 + i, 0));
        }
        let keyword = [RECORD_TYPE_KEYWORD];
        assert!(!store.refuse_for_room(&key_at(0xFF, 0), &keyword), "nothing trimmed yet");

        store_sized(&mut store, key_at(0x01, 0));
        assert_eq!(store.total_records(), 9, "the two furthest went");
        assert!(store.refuse_for_room(&key_at(0x18, 0), &keyword), "the nearest of those two");
        assert!(store.refuse_for_room(&key_at(0xFF, 0), &keyword));
        assert_eq!(store.reject_stats().no_room, 2);
        assert!(!store.refuse_for_room(&key_at(0x17, 0), &keyword), "held");
        assert!(!store.refuse_for_room(&key_at(0x17, 1), &keyword), "nearer than the trim reached");
        assert_eq!(store.reject_stats().no_room, 2);

        // What we hold may be refreshed wherever it lies.
        let (sk, _) = keypair();
        store.trim_mark = store.trim_mark.map(|mark| TrimMark { boundary: [0; 16], ..mark });
        assert!(!store.refuse_for_room(&key_at(0x17, 0), &keyword));
        let (body, sig) = signed_body_sized(key_at(0x17, 0), 1024, &sk);
        assert!(store.store(key_at(0x17, 0), body, sig));
    }

    /// The boundary holds only while the store is as full as a trim leaves it:
    /// what lapses makes room for that much again, however far off its key.
    #[test]
    fn a_trimmed_store_takes_far_keys_again_as_far_as_it_has_room() {
        let mut store = store_with_room_for(10);
        for i in 0..10 {
            store_sized(&mut store, key_at(0x10 + i, 0));
        }
        store_sized(&mut store, key_at(0x01, 0));
        let far = |n: u8| key_at(0xF0, n);
        assert!(store.past_trim(&far(0)));

        for i in 0..2 {
            store.lapse_for_test(&key_at(0x10 + i, 0), 0);
        }
        store.expire();
        for n in 0..2 {
            assert!(!store.past_trim(&far(n)), "room for two");
            store_sized(&mut store, far(n));
        }
        assert!(store.past_trim(&far(2)), "and no more, or the next trim would only drop it");
        assert_eq!(store.total_records(), 9);
    }

    /// Records filed next to our ID push everyone else's out and the boundary
    /// in with them. That is no reason to turn others away once there is room
    /// again: a boundary worked out from its own last place stayed next to us
    /// until a restart.
    #[test]
    fn records_filed_next_to_us_do_not_keep_the_store_shut() {
        let mut store = store_with_room_for(10);
        for i in 0..10 {
            store_sized(&mut store, key_at(0x10 + i, 0));
        }
        let beside_us = |n: u8| {
            let mut key = [0u8; 16];
            key[15] = n;
            key
        };
        for n in 1..=11 {
            store_sized(&mut store, beside_us(n));
        }
        assert_eq!(store.total_records(), 9);
        assert!((0..10).all(|i| store.get_live(&key_at(0x10 + i, 0)).is_empty()), "nobody else's is left");
        let honest = key_at(0x10, 0);
        assert!(store.past_trim(&honest), "full, and further than all it holds");

        store.lapse_for_test(&beside_us(1), 0);
        store.expire();
        assert!(!store.past_trim(&honest), "the first to lapse makes room for it");
        assert!(!store.past_trim(&[0xFF; 16]));
    }

    /// The records only a key's owner can make stay when the store trims by
    /// distance, and are taken past the boundary while they have room of their
    /// own.
    #[test]
    fn a_trim_keeps_owner_made_records_over_nearer_keyword_records() {
        let mut store = store_with_room_for(10);
        let far = key_at(0xF0, 0);
        let (owner, _) = keypair();
        let (body, sig) = signed_body(far, &[RECORD_TYPE_FEED, 1], &owner);
        assert!(store.store(far, body, sig));
        // Filed beside it by someone else, and worth no more than elsewhere.
        store_sized(&mut store, far);
        for i in 0..9 {
            store_sized(&mut store, key_at(0x10 + i, 0));
        }

        let held = store.get_live(&far);
        assert_eq!(held.len(), 1, "the furthest key of all keeps what its owner made");
        assert_eq!(key_binding(&held[0].data), 0);
        assert!(store.get_live(&key_at(0x17, 0)).is_empty(), "and a nearer keyword record went");
        assert!(store.byte_len() <= store.byte_budget);
        store.assert_publisher_index_consistent();

        store_sized(&mut store, key_at(0x02, 0));
        let beyond = key_at(0xF1, 0);
        assert!(store.refuse_for_room(&beyond, &[RECORD_TYPE_KEYWORD]));
        assert!(!store.refuse_for_room(&beyond, &[RECORD_TYPE_FEED]));
    }

    /// Anyone can mint a room or a feed, so what is kept for their records is a
    /// share of the store. Past it they go by distance like anything else.
    #[test]
    fn owner_made_records_past_their_share_are_trimmed_by_distance() {
        let feed_at = |store: &mut DhtStore, key: [u8; 16]| {
            let (sk, _) = keypair();
            let (body, sig) = signed_body(key, &[RECORD_TYPE_FEED, 1], &sk);
            assert!(store.store(key, body, sig));
        };
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));
        let unit = record_cost(super::super::messages::MIN_STORE_RECORD_BYTES);
        store.set_byte_budget_for_test(unit * 20);
        for i in 0..20 {
            feed_at(&mut store, key_at(0x10 + i, 0));
        }
        feed_at(&mut store, key_at(0x01, 0));

        assert_eq!(store.total_records(), 18, "down to nine tenths, all of it owner-made");
        for i in 17..20 {
            assert!(store.get_live(&key_at(0x10 + i, 0)).is_empty(), "the furthest went");
        }
        assert!(
            store.refuse_for_room(&key_at(0xF0, 0), &[RECORD_TYPE_FEED]),
            "with their share full, one more past the boundary would only be trimmed"
        );
        store.assert_publisher_index_consistent();
    }

    /// Admission depends on the per-publisher index, so a drift in it is
    /// permanent: too high refuses an honest publisher for the life of the
    /// process, too low retires the bound silently. Churn a store through every
    /// path that moves a record and re-derive the index from scratch each time.
    #[test]
    fn the_publisher_index_survives_every_path_that_moves_a_record() {
        use super::super::publish::SignedRecord;

        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));

        // Several publishers, several files each, sharing keywords so keys hold
        // records from more than one author.
        for word in ["ubuntu", "debian", "fedora"] {
            for p in 0..4u8 {
                let sk = SigningKey::from_bytes(&[p + 1; 32]);
                for f in 0..3u8 {
                    let mut file = [0u8; 16];
                    file[0] = p;
                    file[1] = f;
                    let rec = SignedRecord::keyword(word, file, [0u8; 32], 100, "f.iso", &sk);
                    assert!(store.store(rec.keyword_hash, rec.data.clone(), rec.signature));
                }
            }
        }
        assert_eq!(store.total_records(), 36);
        store.assert_publisher_index_consistent();

        // A republish replaces in place: the byte charge moves, the key count
        // must not. Dated a second on, as a republish is, so the newer copy
        // takes the slot rather than whichever signature sorts higher.
        let sk = SigningKey::from_bytes(&[1u8; 32]);
        let again =
            SignedRecord::keyword("ubuntu", [0u8; 16], [0u8; 32], 100, "a-longer-name.iso", &sk);
        let (again_data, again_sig) = redated(&again, &sk, again.timestamp + 1);
        assert!(store.store(again.keyword_hash, again_data, again_sig));
        assert_eq!(store.total_records(), 36, "a republish is not a new record");
        store.assert_publisher_index_consistent();

        // Expiry, taking some of a publisher's records under a key but not all.
        for records in store.entries.values_mut() {
            for (i, r) in records.iter_mut().enumerate() {
                if i % 3 == 0 {
                    r.expires_at_unix = now_ts() - 1;
                }
            }
        }
        assert!(store.expire() > 0);
        store.assert_publisher_index_consistent();

        // Byte eviction, which takes records one at a time and drops a key once
        // it empties.
        store.set_byte_budget_for_test(store.byte_len() / 2);
        let (spare, _) = keypair();
        let (body, sig) = signed_body_sized([0x7Fu8; 16], 512, &spare);
        assert!(store.store([0x7Fu8; 16], body, sig));
        store.assert_publisher_index_consistent();

        // The key cap, which drops whole keys at once.
        assert!(store.key_count() > 0);
        store.set_key_budget_for_test(store.key_count());
        let (closest, _) = keypair();
        let (near, near_sig) = signed_body(
            [0u8; 16],
            &[super::super::publish::RECORD_TYPE_KEYWORD, 3],
            &closest,
        );
        assert!(store.store([0u8; 16], near, near_sig));
        store.assert_publisher_index_consistent();

        // And a restore, which files records back through this same path.
        let saved = store.persistable(1000);
        let mut restored = DhtStore::new();
        restored.set_local_id(EmberNodeId([0u8; 16]));
        assert!(restored.restore(saved) > 0);
        restored.assert_publisher_index_consistent();
    }

    /// A body that cannot pack into a FOUND_VALUE even as the only blob must
    /// not enter the store: that is the store-but-hide case, and store_own_record
    /// / restore never pass through wire decode.
    #[test]
    fn an_unservable_record_body_is_refused() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let data = vec![0xCCu8; super::super::messages::MAX_STORE_RECORD_BYTES + 1];
        let sig = sign(&sk, &data);
        assert!(
            !store.store([0x11; 16], data, sig),
            "a body past the FOUND_VALUE pack budget must not be stored"
        );
        assert_eq!(store.key_count(), 0);
    }

    /// The other end of the same range, and the floor the `FOUND_VALUE`
    /// packer's early stop is derived from: a body too short to carry a record
    /// header parses nowhere, so holding one would cost a key slot and an
    /// answer every reader discards. While the store could hold one, the packer
    /// could not assume a record was worth more than a length prefix and a
    /// signature — see `MIN_FOUND_VALUE_RECORD_BYTES`.
    #[test]
    fn a_body_too_short_to_parse_is_refused_and_counted() {
        use super::super::publish::SignedRecord;

        let min = super::super::messages::MIN_STORE_RECORD_BYTES;
        let mut store = DhtStore::new();
        let (sk, _) = keypair();

        // Signed over its own bytes, so the length is the only thing left that
        // can refuse it.
        let short = vec![super::super::publish::RECORD_TYPE_KEYWORD; min - 1];
        assert!(
            !store.store([0x11; 16], short.clone(), sign(&sk, &short)),
            "a body too short to carry a record header must not be stored"
        );
        assert_eq!(store.key_count(), 0);
        assert_eq!(store.reject_stats().unparseable, 1);
        assert_eq!(
            store.reject_stats().signature,
            0,
            "the length refused it, not the signature"
        );

        // The positive control is a real record at exactly the floor: an empty
        // file name leaves a keyword record's header and nothing after it.
        let exact = SignedRecord::keyword("ubuntu", [0x22; 16], [0u8; 32], 100, "", &sk);
        assert_eq!(
            exact.data.len(),
            min,
            "an empty name is the shortest a publisher can sign"
        );
        assert!(
            store.store(exact.keyword_hash, exact.data.clone(), exact.signature),
            "the shortest parseable body must still be accepted"
        );
        assert_eq!(
            store.reject_stats().unparseable,
            1,
            "a body at the floor is not one under it"
        );
    }

    /// The refusal above has to stay cheap. A flood aimed at distant keys is
    /// answered from the cached bound rather than a scan per record, so the
    /// cap cannot be turned from a memory bound into a CPU cost.
    #[test]
    fn repeated_distant_keys_are_refused_without_rescanning() {
        let mut store = store_at_key_cap(0x01, 8);

        for i in 0..64u8 {
            let mut far = [0xFFu8; 16];
            far[15] = i;
            let (sk, _) = keypair();
            let (data, sig) = signed_body(far, &[i], &sk);
            assert!(!store.store(far, data, sig));
        }

        assert_eq!(store.key_count(), 8, "nothing was displaced");
        assert_eq!(store.reject_stats().key_cap, 64);
        assert!(
            store.furthest_key_distance.is_some(),
            "the bound must be cached, or every refusal costs a full scan"
        );
    }

    /// Inserting a new key can put one further out than the cached bound, so
    /// the bound must rise to cover it rather than be left too small — a bound
    /// that under-estimates refuses keys the store should have taken — and
    /// kept rather than dropped, which cost a rescan per admitted key.
    #[test]
    fn a_new_key_raises_the_cached_bound() {
        let mut store = store_at_key_cap(0x01, 8);

        // Provoke a refusal so the bound is populated.
        let far = [0xFFu8; 16];
        let (sk, _) = keypair();
        let (data, sig) = signed_body(far, &[1], &sk);
        assert!(!store.store(far, data, sig));
        assert!(store.furthest_key_distance.is_some());

        // Room again, then a genuinely new key.
        store.set_key_budget_for_test(16);
        let fresh = [0x02u8; 16];
        let (sk2, _) = keypair();
        let (d2, d2_sig) = signed_body(fresh, &[2], &sk2);
        let before = store.furthest_key_distance.expect("cached");
        assert!(store.store(fresh, d2, d2_sig));
        let local = store.local_id.expect("store has a local id");
        let after = store.furthest_key_distance.expect("the bound survives an insert");
        assert!(after >= before && after >= xor_distance(&local.0, &fresh));
    }

    #[test]
    fn store_and_get() {
        let mut store = DhtStore::new();
        let key = [1u8; 16];
        let (sk, _) = keypair();
        let (data, sig) = signed_body(key, &[42], &sk);
        assert!(store.store(key, data.clone(), sig));
        assert_eq!(store.total_records(), 1);
        assert_eq!(store.key_count(), 1);
        assert_eq!(store.signature_checks, 1);

        let records = store.get(&key).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].data, data);
    }

    /// Only a record whose signature holds is a [`CheckedRecord`], and the
    /// store takes one without checking it again.
    #[test]
    fn a_checked_record_is_stored_without_a_second_check() {
        let mut store = DhtStore::new();
        let key = [1u8; 16];
        let (sk, _) = keypair();
        let (data, sig) = signed_body(key, &[42], &sk);
        let mut forged = sig;
        forged[0] ^= 1;
        assert!(CheckedRecord::verify(data.clone(), forged).is_none());
        let (other, _) = keypair();
        let mut misattributed = data.clone();
        misattributed[73..105].copy_from_slice(&other.verifying_key().to_bytes());
        assert!(
            CheckedRecord::verify(misattributed, sig).is_none(),
            "checked under the author the body names"
        );

        let checked = CheckedRecord::verify(data.clone(), sig).expect("a good signature");
        assert!(store.store_checked(key, checked, None));
        assert_eq!(store.signature_checks, 0);
        assert_eq!(store.get(&key).unwrap()[0].data, data);
    }

    #[test]
    fn deduplicates_by_publisher() {
        let mut store = DhtStore::new();
        let key = [1u8; 16];
        let (sk_a, _) = keypair();
        let (sk_b, _) = keypair();

        let (d1, s1) = signed_body(key, &[1], &sk_a);
        // A second on, as a republish is; two records from one second are
        // ordered by signature instead.
        let (d2, s2) = signed_body_at(key, &[2], &sk_a, now_ts() + 1);
        let (d3, s3) = signed_body(key, &[3], &sk_b);
        store.store(key, d1.clone(), s1);
        store.store(key, d2.clone(), s2); // same publisher
        store.store(key, d3.clone(), s3); // different publisher

        assert_eq!(store.total_records(), 2);
        let records = store.get(&key).unwrap();
        assert_eq!(records[0].data, d2); // updated
        assert_eq!(records[1].data, d3);
    }

    #[test]
    fn one_publisher_keeps_a_record_per_file_under_a_keyword() {
        // A keyword key holds one record per file sharing that word, so two
        // files from the same peer must both survive. Deduplicating on the
        // publisher alone left a peer with a single discoverable file per
        // keyword, whichever it published last.
        use super::super::publish::SignedRecord;

        let mut store = DhtStore::new();
        let sk = SigningKey::generate(&mut OsRng);

        let first =
            SignedRecord::keyword("ubuntu", [0xA1; 16], [0u8; 32], 100, "ubuntu-24.iso", &sk);
        let second =
            SignedRecord::keyword("ubuntu", [0xB2; 16], [0u8; 32], 200, "ubuntu-22.iso", &sk);
        assert_eq!(
            first.keyword_hash, second.keyword_hash,
            "both files live under the same keyword key"
        );
        assert_eq!(first.publisher_key, second.publisher_key);

        let key = first.keyword_hash;
        for rec in [&first, &second] {
            assert!(store.store(key, rec.data.clone(), rec.signature));
        }

        assert_eq!(store.total_records(), 2, "both files remain discoverable");

        // Republishing the first file still replaces its own record rather
        // than accumulating duplicates.
        let refreshed =
            SignedRecord::keyword("ubuntu", [0xA1; 16], [0u8; 32], 100, "ubuntu-24.iso", &sk);
        assert!(store.store(key, refreshed.data.clone(), refreshed.signature));
        assert_eq!(store.total_records(), 2, "a republish is not a new record");
    }

    /// Keyword capacity is a user-visible number, not just an anti-abuse knob:
    /// every storer applies the same per-publisher cap to the same key, so it is
    /// the network-wide ceiling on how many of one user's files are findable
    /// under one word. At 45 of 300 that was under a third of what KAD serves
    /// for the same word, on a network meant to replace it.
    ///
    /// Pinned at KAD's own numbers, and pinned together: the ratio is what stops
    /// one identity crowding a keyword out, and raising either alone breaks it.
    #[test]
    fn keyword_capacity_matches_kad() {
        assert_eq!(MAX_RECORDS_PER_KEY, 1000, "KAD's entries per keyword");
        assert_eq!(
            MAX_RECORDS_PER_PUBLISHER_PER_KEY, 150,
            "KAD's entries per sender"
        );
        assert_eq!(
            MAX_RECORDS_PER_KEY / MAX_RECORDS_PER_PUBLISHER_PER_KEY,
            6,
            "no identity may hold more than about a sixth of a key"
        );
    }

    /// Records dedupe on (publisher, file), so one identity can offer a record
    /// per invented file under a popular word. Without a per-publisher bound it
    /// took every slot and held them by republishing, leaving every other
    /// publisher's files for that word unstorable, which is to say
    /// undiscoverable.
    #[test]
    fn one_publisher_cannot_take_more_than_its_share_of_a_keyword() {
        use super::super::publish::SignedRecord;

        let mut store = DhtStore::new();
        let spammer = SigningKey::generate(&mut OsRng);
        // Offer a record for the whole key; only the share may be admitted.
        let key = fill_keyword_key(&mut store, &spammer, MAX_RECORDS_PER_KEY);
        assert_eq!(
            store.get(&key).map(|r| r.len()),
            Some(MAX_RECORDS_PER_PUBLISHER_PER_KEY),
            "one identity is held to its share however many files it offers"
        );
        assert!(
            store.reject_stats().publisher_cap > 0,
            "refusals past the publisher share must be counted, not only logged"
        );

        let honest = SigningKey::generate(&mut OsRng);
        let good =
            SignedRecord::keyword("ubuntu", [0xEE; 16], [0u8; 32], 4096, "real.iso", &honest);
        assert!(
            store.store(key, good.data.clone(), good.signature),
            "the rest of the key stays available to everybody else"
        );
    }

    /// A record past its TTL is already invisible to `get_live`, but it keeps its
    /// slot until a sweep removes it — and the sweep only runs every five minutes.
    /// Every cap counts resident records, so a key holding nothing but dead records
    /// used to refuse genuine ones for the rest of that interval. The per-IP source
    /// cap is the sharpest case, at three.
    #[test]
    fn a_key_full_of_dead_records_still_admits_a_live_one() {
        use super::super::publish::{source_key, SignedRecord, SourceContact};
        use std::net::Ipv4Addr;

        let mut store = DhtStore::new();
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let contact = SourceContact {
            ip,
            tcp_port: 4662,
            udp_port: 4672,
            flags: 0,
            noise_pub: [7u8; 32],
            ..Default::default()
        };
        let file = [0xD1u8; 16];
        let key = source_key(&file);

        // Fill the address's whole source allowance, from distinct publishers so
        // only the per-IP cap is in play. Attributed to an address no trailer
        // names as a buddy, so its direct allowance.
        let max_per_ip = source_ip_cap(&store.scale, (ip, AddressShare::Direct));
        for p in 0..max_per_ip {
            let sk = SigningKey::from_bytes(&[p as u8 + 1; 32]);
            let rec = SignedRecord::source(file, [0u8; 32], 100, "iso", contact, &sk);
            assert!(store.store_attributed(key, rec.data.clone(), rec.signature, Some(ip)));
        }
        let newcomer = SigningKey::from_bytes(&[0xF0; 32]);
        let blocked = SignedRecord::source(file, [0u8; 32], 100, "iso", contact, &newcomer);
        assert!(
            !store.store_attributed(key, blocked.data.clone(), blocked.signature, Some(ip)),
            "the allowance really is spent while those records are alive"
        );

        // Kill them all, without sweeping — exactly the state the store is in
        // between periodic sweeps.
        let bytes_before = store.byte_len();
        for record in store.entries.get_mut(&key).expect("the key").iter_mut() {
            record.expires_at_unix = now_ts() - 1;
        }
        assert!(
            store.get_live(&key).is_empty(),
            "they are already invisible to readers"
        );

        assert!(
            store.store_attributed(key, blocked.data.clone(), blocked.signature, Some(ip)),
            "a dead record must not keep a live one out until the next sweep"
        );
        assert_eq!(
            store.get_live(&key).len(),
            1,
            "and the dead ones are gone rather than merely hidden"
        );
        assert!(
            store.byte_len() < bytes_before,
            "reclaiming them has to give their bytes back too"
        );
    }

    /// The regression this replaced: the share used to be enforced by
    /// displacing whichever publisher held the most slots, which is an eviction
    /// primitive rather than fairness. Publisher identity is a free keypair, so
    /// an arrival holding nothing always outranked an established publisher and
    /// took one of its records; a few hundred keypairs stripped a healthy
    /// keyword bare and then locked it, because once every holder had one slot
    /// nobody outranked anybody and the key admitted no one. A full key must
    /// refuse, never displace.
    /// One identity holds few listings in a feed index shard, but may still
    /// replace those it holds, as a withdrawal does.
    #[test]
    fn a_publisher_holds_few_listings_in_a_feed_index_shard() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::feed::{feed_index_shard, FeedHead};

        let mut store = DhtStore::new();
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let publisher = sk.verifying_key().to_bytes();
        let head = FeedHead {
            sequence: 1,
            list_ed2k_hash: [1; 16],
            list_size: 10,
            list_blake3: [2; 32],
            item_count: 1,
            total_size: 0,
            title: "T".into(),
            description: String::new(),
            deleted: false,
        };
        let salts: Vec<[u8; 16]> = (0..=u16::MAX)
            .map(|n| {
                let mut salt = [0u8; 16];
                salt[..2].copy_from_slice(&n.to_le_bytes());
                salt
            })
            .filter(|salt| feed_index_shard(&publisher, salt) == 0)
            .take(MAX_FEED_LISTINGS_PER_PUBLISHER_PER_KEY + 1)
            .collect();
        let now = chrono::Utc::now().timestamp();
        let listing = |salt: &[u8; 16], withdrawn: bool, at: i64| {
            SignedRecord::feed_listing_record(salt, &head, withdrawn, &sk, at).unwrap()
        };
        for salt in &salts[..MAX_FEED_LISTINGS_PER_PUBLISHER_PER_KEY] {
            let rec = listing(salt, false, now);
            assert!(store.store(rec.keyword_hash, rec.data, rec.signature));
        }
        let over = listing(&salts[MAX_FEED_LISTINGS_PER_PUBLISHER_PER_KEY], false, now);
        assert!(!store.store(over.keyword_hash, over.data, over.signature), "past the cap");
        let withdrawal = listing(&salts[0], true, now + 1);
        assert!(store.store(withdrawal.keyword_hash, withdrawal.data, withdrawal.signature), "a replacement");
        assert_eq!(store.get(&withdrawal.keyword_hash).map(|r| r.len()), Some(MAX_FEED_LISTINGS_PER_PUBLISHER_PER_KEY));
    }

    /// A feed's heads go by their sequence, as followers rank them, and only
    /// then by their stamp: a stale device's later-signed head, or a newer
    /// one signed after the clock went back, is ranked by what it says.
    #[test]
    fn a_feeds_heads_go_by_sequence_before_stamp() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::feed::FeedHead;

        let mut store = DhtStore::new();
        let sk = SigningKey::from_bytes(&[8u8; 32]);
        let salt = [4u8; 16];
        let now = chrono::Utc::now().timestamp();
        let head = |sequence: u64, at: i64| {
            let head = FeedHead {
                sequence,
                list_ed2k_hash: [1; 16],
                list_size: 10,
                list_blake3: [2; 32],
                item_count: 1,
                total_size: 0,
                title: "T".into(),
                description: String::new(),
                deleted: false,
            };
            SignedRecord::feed_head_record(&salt, &head, &sk, at).unwrap()
        };
        let stored = |store: &mut DhtStore, rec: SignedRecord| store.store(rec.keyword_hash, rec.data, rec.signature);
        assert!(stored(&mut store, head(100, now - 60)));
        assert!(!stored(&mut store, head(90, now)), "an older head signed later");
        assert!(stored(&mut store, head(110, now - 120)), "a newer head signed after the clock went back");
        assert!(stored(&mut store, head(110, now - 30)), "the same head signed again");
        assert!(!stored(&mut store, head(110, now - 90)), "the same head's older copy");
        let key = head(110, now).keyword_hash;
        let held = store.get(&key).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(SignedRecord::feed_head_sequence_of(&held[0].data), Some(110));
    }

    /// A key anyone can derive, filled to its cap with keyword records filed
    /// under it, still takes the record only its owner can make there, and a
    /// responder serves that record first.
    #[test]
    fn a_full_key_makes_room_for_a_record_only_its_owner_can_make() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::feed::FeedHead;

        let mut store = DhtStore::new();
        let owner = SigningKey::from_bytes(&[11u8; 32]);
        let head = FeedHead {
            sequence: 5,
            list_ed2k_hash: [1; 16],
            list_size: 10,
            list_blake3: [2; 32],
            item_count: 1,
            total_size: 0,
            title: "T".into(),
            description: String::new(),
            deleted: false,
        };
        let rec = SignedRecord::feed_head_record(&[6u8; 16], &head, &owner, chrono::Utc::now().timestamp()).unwrap();
        let key = rec.keyword_hash;
        fill_with_junk(&mut store, key);
        assert!(store.store(key, rec.data.clone(), rec.signature), "the owner's record is not shut out");
        let held = store.get_live(&key);
        assert_eq!(held.len(), MAX_RECORDS_PER_KEY);
        assert!(held.iter().any(|r| r.data == rec.data));
        let mut served = held.clone();
        served.sort_by_key(|r| key_binding(&r.data));
        assert_eq!(served[0].data, rec.data, "served ahead of the keyword records");
        store.assert_publisher_index_consistent();
    }

    /// Little room is held beside the records that are charged for, before and
    /// after most of a key lapses.
    #[test]
    fn a_keys_records_take_little_more_room_than_they_need() {
        use super::super::publish::SignedRecord;
        let mut store = DhtStore::new();
        let mut key = [0u8; 16];
        for i in 0..100u8 {
            let sk = SigningKey::from_bytes(&[i + 1; 32]);
            let rec = SignedRecord::keyword("ubuntu", [i; 16], [0u8; 32], 100, "ubuntu.iso", &sk);
            key = rec.keyword_hash;
            assert!(store.store(key, rec.data, rec.signature));
            if i == 0 {
                assert!(store.entries[&key].capacity() < 4);
            }
        }
        assert!(store.entries[&key].capacity() <= 100 + 100 / 8 + 1);
        for record in store.entries.get_mut(&key).unwrap().iter_mut().take(90) {
            record.expires_at_unix = 0;
        }
        assert_eq!(store.expire(), 90);
        assert!(store.entries[&key].capacity() <= 20);
        store.assert_publisher_index_consistent();
    }

    /// The one pass counts what the three it stands for do, and the table on the
    /// page calls only keyword records that.
    #[test]
    fn the_totals_and_the_table_say_what_the_store_holds() {
        use super::super::publish::{source_key, SignedRecord, SourceContact};
        let mut store = DhtStore::new();
        let (ours, theirs) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let keyword = |file: u8, sk: &SigningKey| {
            SignedRecord::keyword("ubuntu", [file; 16], [0u8; 32], 100, "ubuntu.iso", sk)
        };
        let contact = SourceContact {
            ip: std::net::Ipv4Addr::new(203, 0, 113, 1),
            tcp_port: 4662,
            udp_port: 4672,
            flags: 0,
            noise_pub: [7u8; 32],
            ..Default::default()
        };
        let head = crate::network::ember::feed::FeedHead {
            sequence: 1,
            list_ed2k_hash: [1; 16],
            list_size: 10,
            list_blake3: [2; 32],
            item_count: 1,
            total_size: 0,
            title: "T".into(),
            description: String::new(),
            deleted: false,
        };
        let head = SignedRecord::feed_head_record(&[6u8; 16], &head, &theirs, chrono::Utc::now().timestamp()).unwrap();
        let head_key = head.keyword_hash;
        let source = SignedRecord::source([9; 16], [0u8; 32], 100, "x.iso", contact, &theirs);
        for rec in [keyword(1, &ours), keyword(2, &theirs), keyword(3, &theirs), source, head] {
            assert!(store.store(rec.keyword_hash, rec.data, rec.signature));
        }
        let word = keyword(1, &ours).keyword_hash;
        store.entries.get_mut(&word).unwrap()[1].expires_at_unix = 0;

        let us = ours.verifying_key().to_bytes();
        for interval in [Duration::ZERO, Duration::from_secs(7_200)] {
            let totals = store.totals(&us, interval);
            assert_eq!((totals.keys, totals.records), (store.key_count(), store.total_records()));
            assert_eq!((totals.foreign_keys, totals.foreign_records), store.foreign_stats(&us));
            assert_eq!(totals.republish_due, store.republish_backlog(interval));
        }
        let rows: HashMap<_, _> = store.snapshot(10).into_iter().map(|row| (row.key, row)).collect();
        let row = |key: [u8; 16]| (rows[&key].record_count, rows[&key].keyword_records, rows[&key].source_records);
        assert_eq!(row(word), (2, 2, 0));
        assert_eq!(row(source_key(&[9; 16])), (1, 0, 1));
        assert_eq!(row(head_key), (1, 0, 0), "a feed's is neither");
    }

    /// `key` filled to its cap with keyword records seven identities filed
    /// there, though it is no word of their name's.
    fn fill_with_junk(store: &mut DhtStore, key: [u8; 16]) {
        fill_with_records_named(store, key, "spam.iso");
    }

    fn fill_with_records_named(store: &mut DhtStore, key: [u8; 16], name: &str) {
        use super::super::publish::SignedRecord;
        for filled in 0..MAX_RECORDS_PER_KEY {
            let sk = SigningKey::from_bytes(&[0x40 + (filled / MAX_RECORDS_PER_PUBLISHER_PER_KEY) as u8; 32]);
            let mut file = [0u8; 16];
            file[..2].copy_from_slice(&(filled as u16).to_le_bytes());
            let mut data = SignedRecord::keyword("ubuntu", file, [0u8; 32], 100, name, &sk).data;
            data[1..17].copy_from_slice(&key);
            let sig = sign(&sk, &data);
            assert!(store.store(key, data, sig));
        }
        assert_eq!(store.get_live(&key).len(), MAX_RECORDS_PER_KEY);
    }

    /// Junk under a file's key shut every new source of it out, for as long as
    /// it was kept up.
    #[test]
    fn a_source_gets_into_a_key_filled_with_junk() {
        use super::super::publish::{source_key, SignedRecord, SourceContact};

        let mut store = DhtStore::new();
        let file = [0xD7u8; 16];
        let key = source_key(&file);
        fill_with_junk(&mut store, key);
        let from = |last: u8| SourceContact {
            ip: std::net::Ipv4Addr::new(203, 0, 113, last),
            tcp_port: 4662,
            udp_port: 4672,
            flags: 0,
            noise_pub: [7u8; 32],
            ..Default::default()
        };
        let mut seed = 1u8;
        let mut source = |store: &mut DhtStore, last: u8| {
            seed += 1;
            let sk = SigningKey::from_bytes(&[seed; 32]);
            let rec = SignedRecord::source(file, [0u8; 32], 100, "real.iso", from(last), &sk);
            store.store(key, rec.data, rec.signature)
        };
        assert!(source(&mut store, 1), "the first real source");
        assert_eq!(store.get_live(&key).len(), MAX_RECORDS_PER_KEY, "in the place of junk");
        // The address's allowance still binds, however full the key is.
        let allowed = store.scale.max_sources_per_ip();
        for _ in 1..allowed {
            assert!(source(&mut store, 1));
        }
        assert!(!source(&mut store, 1));
        assert!(source(&mut store, 2), "another address");
        store.assert_publisher_index_consistent();
    }

    /// A word of sixteen bytes has the source key of the "file" whose hash is
    /// that word. Made-up sources of it get nobody's results dropped.
    #[test]
    fn a_source_cannot_push_results_out_from_under_a_word() {
        use super::super::publish::{source_key, SignedRecord, SourceContact};

        let mut store = DhtStore::new();
        let file = *b"counterterrorism";
        let key = source_key(&file);
        assert_eq!(key, super::super::search::keyword_hash("counterterrorism"));
        fill_with_records_named(&mut store, key, "counterterrorism.iso");
        let contact = SourceContact {
            ip: std::net::Ipv4Addr::new(203, 0, 113, 1),
            tcp_port: 4662,
            udp_port: 4672,
            flags: 0,
            noise_pub: [7u8; 32],
            ..Default::default()
        };
        let rec = SignedRecord::source(file, [0u8; 32], 100, "x.iso", contact, &SigningKey::from_bytes(&[1; 32]));
        assert!(!store.store(key, rec.data, rec.signature));
        assert!(store.get_live(&key).iter().all(|r| key_binding(&r.data) == 2));
        store.assert_publisher_index_consistent();
    }

    /// The same for a public room, whose key changes every quarter of an hour,
    /// so that every member is a newcomer each time.
    #[test]
    fn a_member_gets_into_a_rooms_key_filled_with_junk() {
        use super::super::publish::SignedRecord;

        let mut store = DhtStore::new();
        let room = SigningKey::from_bytes(&[3u8; 32]).verifying_key().to_bytes();
        let id = channel::channel_id_from_pubkey(&room);
        let secret = channel::public_join_secret(&room);
        let epoch = channel::presence_epoch(chrono::Utc::now().timestamp());
        let key = channel::presence_key(&id, &secret, epoch);
        let presence = |seed: u16, secret: &[u8; 32], private: bool, epoch: i64| {
            let mut bytes = [9u8; 32];
            bytes[..2].copy_from_slice(&seed.to_le_bytes());
            SignedRecord::channel_presence("m", id, room, secret, private, epoch, &[1; 32], &SigningKey::from_bytes(&bytes))
        };
        let real = presence(1, &secret, false, epoch);
        assert_eq!(key_binding(&real.data), 1);
        assert_eq!(key_binding(&presence(1, &secret, false, epoch - 1).data), 1, "announced under the key before");
        assert_eq!(key_binding(&presence(1, &secret, false, epoch - 5).data), 2, "filed ahead or behind");
        assert_eq!(key_binding(&presence(1, &[8; 32], true, epoch).data), 2, "a private room's cannot be told");

        fill_with_junk(&mut store, key);
        let (home, away) = (std::net::Ipv4Addr::new(203, 0, 113, 1), std::net::Ipv4Addr::new(198, 51, 100, 1));
        let mut announce = |seed: u16, from: std::net::Ipv4Addr| {
            let rec = presence(seed, &secret, false, epoch);
            let sender = presence_sender(&rec.data, from.into());
            assert_eq!(sender, Some(from));
            store.store_attributed(key, rec.data, rec.signature, sender)
        };
        for seed in 1..=MAX_MEMBERS_PER_ADDRESS as u16 {
            assert!(announce(seed, home), "member {seed}");
        }
        assert!(!announce(500, home), "one address is not a crowd");
        assert!(announce(501, away));
        // Nor by moving members it already has over from another address.
        assert!(!announce(501, home));
        assert!(announce(1, home), "its own are renewed");

        let mut served = store.get_live(&key);
        assert_eq!(served.len(), MAX_RECORDS_PER_KEY);
        served.sort_by_key(|r| key_binding(&r.data));
        assert_eq!(served.iter().take_while(|r| key_binding(&r.data) == 1).count(), MAX_MEMBERS_PER_ADDRESS + 1);
        assert!(served.iter().any(|r| r.attributed_ip.is_some()));
        assert!(store.persistable(usize::MAX).iter().all(|r| r.attributed_ip.is_none()), "their addresses stay off the disk");
        store.assert_publisher_index_consistent();
    }

    /// One identity holds at most so many feed heads across every key, each
    /// feed's head having a key of its own; a head replacing one it holds is
    /// always taken, a lapsed one frees its place, and our own are not
    /// counted.
    #[test]
    fn a_publisher_holds_few_feed_heads_across_keys() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::feed::FeedHead;

        let mut store = DhtStore::new();
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let now = chrono::Utc::now().timestamp();
        let head = |sk: &SigningKey, feed: u16, sequence: u64| {
            let mut salt = [0u8; 16];
            salt[..2].copy_from_slice(&feed.to_le_bytes());
            let head = FeedHead {
                sequence,
                list_ed2k_hash: [1; 16],
                list_size: 10,
                list_blake3: [2; 32],
                item_count: 1,
                total_size: 0,
                title: "T".into(),
                description: String::new(),
                deleted: false,
            };
            SignedRecord::feed_head_record(&salt, &head, sk, now).unwrap()
        };
        let stored = |store: &mut DhtStore, rec: SignedRecord| store.store(rec.keyword_hash, rec.data, rec.signature);
        let cap = MAX_FEED_HEADS_PER_PUBLISHER as u16;
        for feed in 0..cap {
            assert!(stored(&mut store, head(&sk, feed, 1)), "head {feed}");
        }
        assert!(!stored(&mut store, head(&sk, cap, 1)), "past the cap");
        assert_eq!(store.reject_stats().publisher_cap, 1);
        // A record of another type, filed first under a feed's key with its
        // head's file hash, is no head for one to replace.
        let blocked = head(&sk, cap + 2, 1);
        let mut decoy = SignedRecord::keyword("ubuntu", [0u8; 16], [0u8; 32], 100, "u.iso", &sk).data;
        decoy[1..17].copy_from_slice(&blocked.keyword_hash);
        decoy[17..33].copy_from_slice(&blocked.data[17..33]);
        let decoy_sig = sign(&sk, &decoy);
        assert!(store.store(blocked.keyword_hash, decoy, decoy_sig));
        assert!(!stored(&mut store, blocked), "still past the cap");
        assert_eq!(store.reject_stats().publisher_cap, 2);
        assert!(stored(&mut store, head(&sk, 0, 2)), "a newer head of a feed it holds");
        assert!(stored(&mut store, head(&SigningKey::from_bytes(&[10u8; 32]), cap, 1)), "another publisher's");
        store.assert_publisher_index_consistent();

        let lapsing = head(&sk, 3, 1).keyword_hash;
        store.lapse_for_test(&lapsing, 0);
        store.expire();
        assert!(stored(&mut store, head(&sk, cap, 1)), "room once one has lapsed");
        store.assert_publisher_index_consistent();

        store.set_local_publisher_key(sk.verifying_key().to_bytes());
        assert!(stored(&mut store, head(&sk, cap + 1, 1)), "our own are not counted");
        store.assert_publisher_index_consistent();
    }

    /// A full index shard drops its stalest listing for a fresher one only
    /// once that listing's publisher has stopped re-signing it, so junk
    /// re-signed faster than real feeds cannot push out the listings their
    /// publishers re-sign hourly; one staler than all it holds is refused.
    #[test]
    fn a_full_feed_index_shard_drops_only_a_listing_its_publisher_stopped_re_signing() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::feed::{feed_index_key, feed_index_shard, FeedHead};

        let mut store = DhtStore::new();
        let head = FeedHead {
            sequence: 1,
            list_ed2k_hash: [1; 16],
            list_size: 10,
            list_blake3: [2; 32],
            item_count: 1,
            total_size: 0,
            title: "T".into(),
            description: String::new(),
            deleted: false,
        };
        let now = chrono::Utc::now().timestamp();
        let shard_salts = |publisher: &[u8; 32], n: usize| -> Vec<[u8; 16]> {
            (0..=u16::MAX)
                .map(|i| {
                    let mut salt = [0u8; 16];
                    salt[..2].copy_from_slice(&i.to_le_bytes());
                    salt
                })
                .filter(|salt| feed_index_shard(publisher, salt) == 0)
                .take(n)
                .collect()
        };
        let fill = |store: &mut DhtStore, at: &dyn Fn(usize) -> i64| {
            let mut stored = 0usize;
            let mut identity = 0u16;
            while stored < MAX_RECORDS_PER_KEY {
                identity += 1;
                let mut seed = [0x30u8; 32];
                seed[..2].copy_from_slice(&identity.to_le_bytes());
                let sk = SigningKey::from_bytes(&seed);
                let take = MAX_FEED_LISTINGS_PER_PUBLISHER_PER_KEY.min(MAX_RECORDS_PER_KEY - stored);
                for salt in shard_salts(&sk.verifying_key().to_bytes(), take) {
                    let rec = SignedRecord::feed_listing_record(&salt, &head, false, &sk, at(stored)).unwrap();
                    assert!(store.store(rec.keyword_hash, rec.data, rec.signature), "filling the shard");
                    stored += 1;
                }
            }
        };
        // The first stored is the stalest, and every one was signed within the
        // hour, as a running publisher's is.
        fill(&mut store, &|stored| now - 3600 + stored as i64);
        let key = feed_index_key(0);
        assert_eq!(store.get(&key).map(|r| r.len()), Some(MAX_RECORDS_PER_KEY));

        let newcomer = SigningKey::from_bytes(&[0xEE; 32]);
        let salt = shard_salts(&newcomer.verifying_key().to_bytes(), 1)[0];
        let fresh = SignedRecord::feed_listing_record(&salt, &head, false, &newcomer, now).unwrap();
        assert!(
            !store.store(fresh.keyword_hash, fresh.data.clone(), fresh.signature),
            "a fresher listing does not push out one re-signed on schedule"
        );

        // Three hours on, none of them re-signed since: two re-signs missed.
        for resident in store.entries.get_mut(&key).unwrap() {
            resident.expires_at_unix -= 3 * 3600;
        }
        let staler = SignedRecord::feed_listing_record(&salt, &head, false, &newcomer, now - 5 * 3600).unwrap();
        assert!(!store.store(staler.keyword_hash, staler.data, staler.signature), "staler than every listing held");
        assert!(store.store(fresh.keyword_hash, fresh.data, fresh.signature), "a fresher listing makes room");
        let held = store.get(&key).unwrap();
        assert_eq!(held.len(), MAX_RECORDS_PER_KEY);
        assert!(held.iter().any(|r| r.publisher_key == newcomer.verifying_key().to_bytes()));
        assert!(!held.iter().any(|r| r.created_at == now - 3600), "the stalest listing went");
        store.assert_publisher_index_consistent();

        // Junk stamped ahead of the clock, as far as the skew tolerance
        // allows, is aged from when it was stored: kept while that is recent,
        // given up once it is as old as an unattended listing.
        let mut ahead = DhtStore::new();
        fill(&mut ahead, &|_| now + 1800);
        let since = SignedRecord::feed_listing_record(&salt, &head, false, &newcomer, now - 30).unwrap();
        assert!(!ahead.store(since.keyword_hash, since.data.clone(), since.signature), "stored just now");
        for resident in ahead.entries.get_mut(&key).unwrap() {
            resident.expires_at_unix -= 3 * 3600;
        }
        assert!(ahead.store(since.keyword_hash, since.data, since.signature), "stored three hours ago");
        assert_eq!(ahead.get(&key).map(|r| r.len()), Some(MAX_RECORDS_PER_KEY));
    }

    /// A feed index shard key holds listings only, restored or not: anything
    /// else there takes a slot the full shard's eviction never gives back.
    #[test]
    fn a_feed_index_key_restores_only_listings() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::feed::{feed_index_key, feed_index_shard, FeedHead};

        let sk = SigningKey::from_bytes(&[0x52u8; 32]);
        let key = feed_index_key(0);
        let word = SignedRecord::keyword("ubuntu", [0x33; 16], [0u8; 32], 100, "u.iso", &sk);
        let mut misfiled = word.data.clone();
        misfiled[1..17].copy_from_slice(&key);
        let misfiled_sig = sign(&sk, &misfiled);
        let salt = (0..=u16::MAX)
            .map(|i| {
                let mut salt = [0u8; 16];
                salt[..2].copy_from_slice(&i.to_le_bytes());
                salt
            })
            .find(|salt| feed_index_shard(&sk.verifying_key().to_bytes(), salt) == 0)
            .unwrap();
        let head = FeedHead {
            sequence: 1,
            list_ed2k_hash: [1; 16],
            list_size: 10,
            list_blake3: [2; 32],
            item_count: 1,
            total_size: 0,
            title: "T".into(),
            description: String::new(),
            deleted: false,
        };
        let listing = SignedRecord::feed_listing_record(&salt, &head, false, &sk, now_ts()).unwrap();
        let saved = [(misfiled, misfiled_sig), (listing.data, listing.signature)]
            .into_iter()
            .map(|(data, signature)| PersistedRecord {
                key,
                data,
                signature,
                publisher_key: sk.verifying_key().to_bytes(),
                created_at: now_ts(),
                attributed_ip: None,
            })
            .collect();
        let mut restored = DhtStore::new();
        assert_eq!(restored.restore(saved), 1, "the listing alone");
        assert_eq!(restored.get(&key).unwrap()[0].data.first(), Some(&RECORD_TYPE_FEED_LISTING));
    }

    /// The same for a room index shard key: a record of any other type saved
    /// under one does not come back from disk.
    #[test]
    fn a_room_index_key_restores_only_room_listings() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::channel::ChannelIdentity;

        let room = ChannelIdentity::from_seed(&[0x53; 32]);
        let listing = SignedRecord::channel_index("Lobby", room.channel_id, room.pubkey, false, None, &room.signing_key);
        let key = listing.keyword_hash;
        let sk = SigningKey::from_bytes(&[0x54u8; 32]);
        let word = SignedRecord::keyword("lobby", [0x33; 16], [0u8; 32], 100, "lobby.iso", &sk);
        let mut misfiled = word.data.clone();
        misfiled[1..17].copy_from_slice(&key);
        let misfiled_sig = sign(&sk, &misfiled);
        let saved = [(misfiled, misfiled_sig, sk.verifying_key().to_bytes()), (listing.data, listing.signature, room.pubkey)]
            .into_iter()
            .map(|(data, signature, publisher_key)| PersistedRecord {
                key,
                data,
                signature,
                publisher_key,
                created_at: now_ts(),
                attributed_ip: None,
            })
            .collect();
        let mut restored = DhtStore::new();
        assert_eq!(restored.restore(saved), 1, "the room's listing alone");
        assert!(is_room_listing(&restored.get(&key).unwrap()[0].data));
    }

    /// A full room index shard gives up a listing for another only once its
    /// owner has missed two of its six-hourly re-signs, so rooms whose owners
    /// are online are never pushed out by listings signed more often.
    #[test]
    fn a_full_room_index_shard_drops_only_a_listing_its_owner_stopped_re_signing() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::channel::{index_key, index_shard, ChannelIdentity};

        let now = now_ts();
        let rooms = |from: u32, n: usize| -> Vec<ChannelIdentity> {
            (from..)
                .map(|i| {
                    let mut seed = [0x61u8; 32];
                    seed[..4].copy_from_slice(&i.to_le_bytes());
                    ChannelIdentity::from_seed(&seed)
                })
                .filter(|room| index_shard(&room.channel_id) == 0)
                .take(n)
                .collect()
        };
        let listing = |room: &ChannelIdentity, at: i64| {
            let rec = SignedRecord::channel_index("Room", room.channel_id, room.pubkey, false, None, &room.signing_key);
            redated(&rec, &room.signing_key, at)
        };
        let key = index_key(0);
        let mut store = DhtStore::new();
        for (i, room) in rooms(0, MAX_RECORDS_PER_KEY).iter().enumerate() {
            let (data, sig) = listing(room, now - 3600 + i as i64);
            assert!(store.store(key, data, sig), "filling the shard");
        }
        let newcomer = &rooms(1_000_000, 1)[0];
        let (fresh, fresh_sig) = listing(newcomer, now);
        assert!(!store.store(key, fresh.clone(), fresh_sig), "every owner re-signed within the hour");

        // Eleven hours on: one pass missed, which is not yet two.
        for resident in store.entries.get_mut(&key).unwrap() {
            resident.expires_at_unix -= 11 * 3600;
        }
        assert!(!store.store(key, fresh.clone(), fresh_sig), "one missed re-sign is not stale");

        for resident in store.entries.get_mut(&key).unwrap() {
            resident.expires_at_unix -= 3600;
        }
        assert!(store.store(key, fresh, fresh_sig), "two missed, and the stalest makes way");
        let held = store.get(&key).unwrap();
        assert_eq!(held.len(), MAX_RECORDS_PER_KEY);
        assert!(held.iter().any(|r| r.publisher_key == newcomer.pubkey));
        assert!(!held.iter().any(|r| r.created_at == now - 3600), "the stalest listing went");
        store.assert_publisher_index_consistent();
    }

    #[test]
    fn a_listing_lives_a_week_and_a_head_a_month() {
        assert_eq!(record_ttl(&[RECORD_TYPE_FEED_LISTING]), FEED_LISTING_TTL);
        assert_eq!(FEED_LISTING_TTL.as_secs(), 7 * 24 * 3600);
        assert_eq!(record_ttl(&[RECORD_TYPE_FEED]), CHANNEL_GOVERNANCE_TTL);
    }

    #[test]
    fn a_full_keyword_never_evicts_an_incumbent() {
        use super::super::publish::SignedRecord;

        let mut store = DhtStore::new();
        let mut key = [0u8; 16];
        let mut incumbents: Vec<[u8; 32]> = Vec::new();
        // Fill the key legitimately: enough distinct publishers, each within
        // its share, to reach the per-key cap.
        'fill: for p in 0..16u8 {
            let sk = SigningKey::from_bytes(&[p.wrapping_add(1); 32]);
            for i in 0..MAX_RECORDS_PER_PUBLISHER_PER_KEY {
                let mut file = [0u8; 16];
                file[0] = p;
                file[1] = i as u8;
                let rec = SignedRecord::keyword("ubuntu", file, [0u8; 32], 100, "real.iso", &sk);
                key = rec.keyword_hash;
                if !store.store(key, rec.data.clone(), rec.signature) {
                    break 'fill;
                }
                incumbents.push(rec.publisher_key);
            }
        }
        assert_eq!(
            store.get(&key).map(|r| r.len()),
            Some(MAX_RECORDS_PER_KEY),
            "the key must be legitimately full for this test to mean anything"
        );
        let before = store.get(&key).unwrap().len();

        // A Sybil flood: a fresh identity per record, each holding nothing, so
        // each would have outranked every incumbent under the old rule.
        for s in 0..64u16 {
            let mut seed = [0xA0u8; 32];
            seed[0] = (s >> 8) as u8;
            seed[1] = (s & 0xFF) as u8;
            let sk = SigningKey::from_bytes(&seed);
            let rec = SignedRecord::keyword("ubuntu", [0xC7; 16], [0u8; 32], 100, "spam.iso", &sk);
            assert!(
                !store.store(key, rec.data.clone(), rec.signature),
                "a full key must refuse a newcomer rather than evict for it"
            );
        }

        let after = store.get(&key).unwrap();
        assert_eq!(after.len(), before, "no record was displaced");
        for publisher in &incumbents {
            assert!(
                after.iter().any(|r| &r.publisher_key == publisher),
                "every incumbent publisher still holds records"
            );
        }
    }

    /// A source record names an address to download from. Without a per-IP
    /// cap one host can claim to hold every copy of a file and crowd the
    /// genuine sources out of the answer.
    #[test]
    fn one_address_cannot_claim_every_source_slot() {
        use super::super::publish::{SignedRecord, SourceContact};
        use std::net::Ipv4Addr;

        let mut store = DhtStore::new();
        store.set_scale(scale::NetworkScale::Established);
        let file_hash = [0x77u8; 16];
        let key = super::super::publish::source_key(&file_hash);
        let squatter = Ipv4Addr::new(198, 51, 1, 9);

        let mut accepted = 0;
        for i in 0..10u8 {
            let sk = SigningKey::from_bytes(&[i.wrapping_add(1); 32]);
            let rec = SignedRecord::source(
                file_hash,
                [0u8; 32],
                1,
                "big.iso",
                SourceContact {
                    ip: squatter,
                    tcp_port: 4662,
                    udp_port: 4672,
                    flags: 0,
                    noise_pub: [i; 32],
                    ..Default::default()
                },
                &sk,
            );
            if store.store(key, rec.data.clone(), rec.signature) {
                accepted += 1;
            }
        }
        assert_eq!(
            accepted,
            scale::NetworkScale::Established.max_sources_per_ip(),
            "the cap must bound how many sources one address contributes"
        );

        // A different address is unaffected by the squatter's quota.
        let sk = SigningKey::from_bytes(&[200u8; 32]);
        let honest = SignedRecord::source(
            file_hash,
            [0u8; 32],
            1,
            "big.iso",
            SourceContact {
                ip: Ipv4Addr::new(198, 51, 2, 9),
                tcp_port: 4662,
                udp_port: 4672,
                flags: 0,
                noise_pub: [200u8; 32],
                ..Default::default()
            },
            &sk,
        );
        assert!(
            store.store(key, honest.data.clone(), honest.signature),
            "a genuine source from another address must still be accepted"
        );
    }

    /// Every firewalled source reaches a storer through its buddy, so a buddy
    /// relaying for several users of one file must not be held to one host's
    /// allowance, nor crowd out its own direct source; what it relays is still
    /// bounded.
    #[test]
    fn a_buddys_relayed_sources_have_their_own_larger_allowance() {
        use super::super::publish::{SignedRecord, SourceBuddy, SourceContact};
        use crate::network::ember::SOURCE_FLAG_FIREWALLED;
        use std::net::Ipv4Addr;

        let mut store = DhtStore::new();
        store.set_scale(scale::NetworkScale::Established);
        let cap = scale::NetworkScale::Established.max_sources_per_ip();
        let file_hash = [0x79u8; 16];
        let key = super::super::publish::source_key(&file_hash);
        let buddy = Ipv4Addr::new(198, 51, 7, 1);
        let contact = |ip, flags, i: u8| SourceContact {
            ip,
            tcp_port: 4662,
            udp_port: 4672,
            flags,
            noise_pub: [i; 32],
            ..Default::default()
        };
        let behind_buddy = |i: u8| SourceContact {
            callback_token: Some([0x55; 16]),
            buddy: Some(SourceBuddy {
                ip: buddy,
                udp_port: 4672,
                noise_pub: [0x66; 32],
                ed25519_pub: [0x77; 32],
                endorsed_until: 1_900_000_000,
                endorsement: [0x88; 64],
            }),
            ..contact(Ipv4Addr::new(10, 0, 0, i + 1), SOURCE_FLAG_FIREWALLED, i)
        };

        let mut relayed = 0;
        for i in 0..(cap * RELAYED_SOURCES_PER_IP_FACTOR + 3) as u8 {
            let sk = SigningKey::from_bytes(&[i.wrapping_add(90); 32]);
            let rec = SignedRecord::source(file_hash, [0u8; 32], 100, "shared.iso", behind_buddy(i), &sk);
            if store.store_attributed(key, rec.data.clone(), rec.signature, Some(buddy)) {
                relayed += 1;
            }
        }
        assert_eq!(relayed, cap * RELAYED_SOURCES_PER_IP_FACTOR, "more than one host's worth, and bounded");

        let own = SigningKey::from_bytes(&[0xEE; 32]);
        let direct = SignedRecord::source(file_hash, [0u8; 32], 100, "shared.iso", contact(buddy, 0, 0xEE), &own);
        assert!(
            store.store(key, direct.data.clone(), direct.signature),
            "the buddy's own source is not crowded out by those it relays"
        );
    }

    /// Anyone may send a firewalled record, so only one arriving from the buddy
    /// its trailer names is relayed. From any other address, its own or one
    /// naming somebody else as buddy, it is that address's claim and takes the
    /// direct allowance, which its own direct sources share.
    #[test]
    fn firewalled_sources_not_sent_by_their_buddy_take_the_direct_allowance() {
        use super::super::publish::{SignedRecord, SourceBuddy, SourceContact};
        use crate::network::ember::SOURCE_FLAG_FIREWALLED;
        use std::net::Ipv4Addr;

        let mut store = DhtStore::new();
        store.set_scale(scale::NetworkScale::Established);
        let cap = scale::NetworkScale::Established.max_sources_per_ip();
        let file_hash = [0x7Au8; 16];
        let key = super::super::publish::source_key(&file_hash);
        let sender = Ipv4Addr::new(198, 51, 8, 1);
        let named = Ipv4Addr::new(198, 51, 9, 1);
        let firewalled = |i: u8, buddy: Option<Ipv4Addr>| SourceContact {
            ip: Ipv4Addr::new(10, 0, 0, i + 1),
            tcp_port: 4662,
            udp_port: 4672,
            flags: SOURCE_FLAG_FIREWALLED,
            noise_pub: [i; 32],
            callback_token: buddy.map(|_| [0x55; 16]),
            buddy: buddy.map(|ip| SourceBuddy {
                ip,
                udp_port: 4672,
                noise_pub: [0x66; 32],
                ed25519_pub: [0x77; 32],
                endorsed_until: 1_900_000_000,
                endorsement: [0x88; 64],
            }),
            ..Default::default()
        };

        let mut stored = 0;
        for i in 0..(cap * RELAYED_SOURCES_PER_IP_FACTOR) as u8 {
            let sk = SigningKey::from_bytes(&[i.wrapping_add(150); 32]);
            let buddy = if i % 2 == 0 { None } else { Some(named) };
            let rec = SignedRecord::source(file_hash, [0u8; 32], 100, "fw.iso", firewalled(i, buddy), &sk);
            if store.store_attributed(key, rec.data.clone(), rec.signature, Some(sender)) {
                stored += 1;
            }
        }
        assert_eq!(stored, cap, "one host's worth, however the trailers read");
        assert!(store.get(&key).unwrap().iter().all(|r| !r.attributed_to_buddy));

        // The direct sources at that address are already spent by those claims.
        let own = SigningKey::from_bytes(&[0xED; 32]);
        let direct = SignedRecord::source(
            file_hash,
            [0u8; 32],
            100,
            "fw.iso",
            SourceContact { ip: sender, flags: 0, ..firewalled(0xED, None) },
            &own,
        );
        assert!(!store.store(key, direct.data.clone(), direct.signature));

        // The buddy the trailers name still relays at its own allowance.
        let relayed = SigningKey::from_bytes(&[0xEC; 32]);
        let rec = SignedRecord::source(file_hash, [0u8; 32], 100, "fw.iso", firewalled(0xEC, Some(named)), &relayed);
        assert!(store.store_attributed(key, rec.data.clone(), rec.signature, Some(named)));
        assert!(store.get(&key).unwrap().iter().any(|r| r.attributed_to_buddy));
    }

    /// Store from one address, then replace from another: the replacement
    /// takes a slot of the new address's quota, so the old address's slot is
    /// not freed for the next identity to reuse.
    #[test]
    fn a_replacement_cannot_move_a_source_past_the_per_ip_cap() {
        use super::super::publish::{SignedRecord, SourceContact};
        use std::net::Ipv4Addr;

        let mut store = DhtStore::new();
        store.set_scale(scale::NetworkScale::Established);
        let cap = scale::NetworkScale::Established.max_sources_per_ip();
        let file_hash = [0x78u8; 16];
        let key = super::super::publish::source_key(&file_hash);
        let target = Ipv4Addr::new(198, 51, 4, 1);
        let contact = |ip, i: u8| SourceContact {
            ip,
            tcp_port: 4662,
            udp_port: 4672,
            flags: 0,
            noise_pub: [i; 32],
            ..Default::default()
        };
        let now = now_ts();

        let mut moved = 0;
        for i in 0..(cap as u8 + 3) {
            let sk = SigningKey::from_bytes(&[i.wrapping_add(40); 32]);
            let staging = Ipv4Addr::new(198, 51, 3, i + 1);
            let first = SignedRecord::source_at(file_hash, "big.iso", contact(staging, i), &sk, now - 10);
            assert!(store.store(key, first.data.clone(), first.signature));
            let second = SignedRecord::source_at(file_hash, "big.iso", contact(target, i), &sk, now);
            if store.store(key, second.data.clone(), second.signature) {
                moved += 1;
            }
        }
        assert_eq!(moved, cap, "replacements count against the address they move to");
    }

    /// Records are public, so anyone can harvest one from a FOUND_VALUE and
    /// re-store it. An older copy must not displace a newer one, or a
    /// publisher's record can be pinned to the older copy's earlier expiry.
    #[test]
    fn an_older_copy_cannot_displace_a_newer_record() {
        use super::super::publish::SignedRecord;

        let mut store = DhtStore::new();
        let sk = SigningKey::generate(&mut OsRng);
        let old = SignedRecord::keyword("ubuntu", [1u8; 16], [7u8; 32], 10, "old.iso", &sk);
        let newer = SignedRecord::keyword("ubuntu", [1u8; 16], [8u8; 32], 10, "new.iso", &sk);
        // Same publisher and file, published later — dated inside the signed
        // body, which is the only place the store looks.
        let later = old.timestamp + 60;
        let (newer_data, newer_sig) = redated(&newer, &sk, later);

        let key = old.keyword_hash;
        assert!(store.store(key, newer_data, newer_sig));
        // Replaying the older copy must not take effect, nor be ACKed as held.
        assert!(!store.store(key, old.data.clone(), old.signature));
        let refused = store.reject_stats();
        assert_eq!((refused.timestamp, refused.older_copy), (1, 1), "told apart from a bad date");
        assert!(!store.created_at_admissible(&key, &old.data, 0));
        let refused = store.reject_stats();
        assert_eq!((refused.timestamp, refused.older_copy), (2, 1), "which is not counted with it");

        let held = store.get(&key).expect("record present");
        assert_eq!(held.len(), 1);
        assert_eq!(
            held[0].created_at, later,
            "the newer record must survive the replay"
        );
    }

    /// A publisher whose file has left the local index republishes with a zero
    /// digest. The richer body is kept — and so are its own dates.
    ///
    /// Adopting the incoming record's expiry while keeping the resident body
    /// gave this copy a life its signature does not support: `take_republish_batch`
    /// re-sends the resident bytes, so every peer recomputes the shorter life
    /// from the signed timestamp inside them and only we believed the longer
    /// one. The extension bought nothing the network agreed with. When the
    /// resident copy does lapse, the next republish stores the zero-digest body
    /// fresh, so the record is not lost — it just stops diverging.
    #[test]
    fn a_zero_digest_republish_keeps_the_richer_body_without_inventing_a_longer_life() {
        use super::super::publish::SignedRecord;

        let mut store = DhtStore::new();
        let sk = SigningKey::generate(&mut OsRng);
        let rich = SignedRecord::keyword("ubuntu", [1u8; 16], [9u8; 32], 10, "f.iso", &sk);
        let key = rich.keyword_hash;
        assert!(store.store(key, rich.data.clone(), rich.signature));
        let first_expiry = store.get(&key).unwrap()[0].expires_at_unix;

        let bare = SignedRecord::keyword("ubuntu", [1u8; 16], [0u8; 32], 10, "f.iso", &sk);
        let (bare_data, bare_sig) = redated(&bare, &sk, rich.timestamp + 120);
        assert!(store.store(key, bare_data, bare_sig));

        let held = store.get(&key).expect("record present");
        assert_eq!(held.len(), 1);
        assert_eq!(
            ember_digest_from_record_data(&held[0].data),
            [9u8; 32],
            "the richer digest is kept"
        );
        assert_eq!(
            held[0].expires_at_unix, first_expiry,
            "and its expiry stays the one its own signed body supports — which is \
             what every other holder derives from the bytes we re-send"
        );
        assert_eq!(
            held[0].created_at, rich.timestamp,
            "the resident body's own creation time is what it is dated from"
        );
    }

    /// Key and per-key counts left total memory unbounded, and an attacker
    /// can choose keys that land on us. The byte budget is the limit that
    /// actually protects memory.
    #[test]
    fn the_store_stays_within_its_byte_budget() {
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));
        let budget = 64 * 1024;
        store.set_byte_budget_for_test(budget);

        const BODY_LEN: usize = 1024;
        let (sk, _) = keypair();
        // Twice the budget's worth, so eviction has to run repeatedly.
        let needed = (budget / BODY_LEN) * 2;

        for i in 0..needed {
            let mut key = [0u8; 16];
            key[0..8].copy_from_slice(&(i as u64).to_le_bytes());
            let (body, sig) = signed_body_sized(key, BODY_LEN, &sk);
            store.store(key, body, sig);
        }

        assert!(
            store.byte_len() <= budget,
            "store held {} bytes, over the {budget} budget",
            store.byte_len()
        );
        // Whatever we said we stored, we must actually still hold. Returning
        // true for a record that eviction removed on the way out would have
        // us ACK a replica the publisher does not have.
        let mut key = [0u8; 16];
        key[0..8].copy_from_slice(&((needed - 1) as u64).to_le_bytes());
        assert!(
            store.get_live(&key).len() == 1,
            "the last accepted record must survive its own insert"
        );
        assert!(
            store.total_records() > 0,
            "eviction must not empty the store"
        );

        // Expiring records returns their bytes to the budget.
        let before = store.byte_len();
        store.expire();
        assert!(store.byte_len() <= before);
    }

    /// Under `force` every record is always due, so a key holding more
    /// records than one batch can carry would return the same prefix forever
    /// and never reach its tail.
    #[test]
    fn a_forced_republish_reaches_the_tail_of_a_crowded_key() {
        let mut store = DhtStore::new();
        let key = [0x42u8; 16];
        let total = 12usize;
        for i in 0..total {
            let sk = SigningKey::generate(&mut OsRng);
            let (data, sig) = signed_body(
                key,
                &[super::super::publish::RECORD_TYPE_KEYWORD, i as u8],
                &sk,
            );
            assert!(store.store(key, data.clone(), sig));
        }
        assert_eq!(store.get(&key).unwrap().len(), total);

        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        for _ in 0..total {
            if seen.len() == total {
                break;
            }
            for (data, _sig) in store.take_republish_batch(Duration::from_secs(3600), 4, true) {
                seen.insert(data);
            }
        }
        assert_eq!(
            seen.len(),
            total,
            "a forced pass must eventually cover every record under one key"
        );
    }

    /// With more records due than one batch can carry, restarting the scan
    /// from the beginning each pass replicated the same prefix forever and
    /// never reached the tail.
    #[test]
    fn republish_reaches_every_record_across_passes() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let total = 20usize;
        for i in 0..total {
            // Keyword records: source records are deliberately not relayed by
            // storers, so they would be skipped by this scan.
            let (data, sig) = signed_body(
                [i as u8; 16],
                &[super::super::publish::RECORD_TYPE_KEYWORD, i as u8],
                &sk,
            );
            assert!(store.store([i as u8; 16], data, sig));
        }

        // Batches of 3 with a zero interval, so everything is always due. A
        // scan that resumes where it left off covers all 20 in a handful of
        // passes; one that restarts each time never gets past the first 3.
        let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut passes = 0;
        while seen.len() < total && passes < total {
            for (data, _sig) in store.take_republish_batch(Duration::from_secs(0), 3, false) {
                seen.insert(data);
            }
            passes += 1;
        }
        assert_eq!(
            seen.len(),
            total,
            "every record must be republished, not just the first few (after {passes} passes)"
        );
        assert!(
            passes <= total.div_ceil(3) + 1,
            "coverage took {passes} passes, more than a fair scan needs"
        );
    }

    #[test]
    fn rejects_bad_signature() {
        let mut store = DhtStore::new();
        let key = [1u8; 16];
        let (sk, _) = keypair();
        // A body that names a real author, with a signature that is not theirs.
        let (data, _) = signed_body(key, &[42], &sk);
        assert!(!store.store(key, data, [0u8; 64]));
        assert_eq!(store.total_records(), 0);
        assert_eq!(store.reject_stats().signature, 1);
    }

    /// The author is read out of the body, so this is the only shape the old
    /// "claimed a different publisher key" case can still take: a body naming
    /// one author, signed by another.
    ///
    /// It used to be storable. Verification ran against the key the *caller*
    /// passed rather than the one at `data[73..105]`, so a record whose body
    /// named someone else verified here and then failed for every reader, since
    /// they all re-parse through `SignedRecord::from_wire`.
    #[test]
    fn rejects_a_body_signed_by_someone_other_than_the_author_it_names() {
        let mut store = DhtStore::new();
        let key = [1u8; 16];
        let (author, author_pk) = keypair();
        let (impostor, _) = keypair();

        let data = stamped(padded_for(key, &[42]), author_pk, now_ts());
        assert!(!store.store(key, data.clone(), sign(&impostor, &data)));
        assert_eq!(store.total_records(), 0);
        assert_eq!(store.reject_stats().signature, 1);

        // The same bytes signed by the author they name are accepted, so what
        // was refused above is the mismatch and not anything about the body.
        assert!(store.store(key, data.clone(), sign(&author, &data)));
        assert_eq!(store.total_records(), 1);
    }

    /// A record about to lapse is neither replicated nor counted as owed, even
    /// when forced; one with life left still is.
    #[test]
    fn a_record_about_to_lapse_is_not_replicated() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let (dying, dying_sig) = signed_body([1u8; 16], &[RECORD_TYPE_KEYWORD, 1], &sk);
        let (lively, lively_sig) = signed_body([2u8; 16], &[RECORD_TYPE_KEYWORD, 2], &sk);
        assert!(store.store([1u8; 16], dying, dying_sig));
        assert!(store.store([2u8; 16], lively.clone(), lively_sig));
        for r in store.entries.get_mut(&[1u8; 16]).unwrap() {
            r.expires_at_unix = now_ts() + MIN_REPLICATED_LIFE_SECS / 3;
        }
        for r in store.entries.get_mut(&[2u8; 16]).unwrap() {
            r.expires_at_unix = now_ts() + MIN_REPLICATED_LIFE_SECS * 2;
        }

        assert_eq!(store.republish_backlog(Duration::from_secs(0)), 1);
        let batch = store.take_republish_batch(Duration::from_secs(0), 10, true);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].0, lively);
        assert_eq!(store.total_records(), 2, "still held and served until it lapses");
    }

    #[test]
    fn republish_batch_respects_interval_and_force() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let (d, d_sig) = signed_body([1u8; 16], &[RECORD_TYPE_KEYWORD, 7], &sk);
        assert!(store.store([1u8; 16], d.clone(), d_sig));

        // Freshly stored ⇒ not due within a long interval.
        let due = store.take_republish_batch(Duration::from_secs(3600), 10, false);
        assert!(
            due.is_empty(),
            "a just-stored record is not due for republish"
        );

        // `force` overrides the interval and returns it.
        let forced = store.take_republish_batch(Duration::from_secs(3600), 10, true);
        assert_eq!(forced.len(), 1);
        assert_eq!(forced[0].0, d);

        // A zero interval makes everything due (and `max` bounds the batch).
        let (sk2, _) = keypair();
        let (d2, d2_sig) = signed_body([2u8; 16], &[RECORD_TYPE_KEYWORD, 8], &sk2);
        assert!(store.store([2u8; 16], d2, d2_sig));
        let all_due = store.take_republish_batch(Duration::from_secs(0), 1, false);
        assert_eq!(all_due.len(), 1, "max bounds the batch to 1");
    }

    /// A republish that never reached the wire has to come back around. This
    /// used to be expressed as "stamp it 24 hours ago", which `Instant` cannot
    /// represent on a machine booted more recently than that — so the
    /// saturating fallback marked the record as freshly republished and it sat
    /// out the whole interval instead.
    #[test]
    fn a_dropped_republish_is_due_again_on_the_next_pass() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let key = [3u8; 16];
        let (d, sig) = signed_body(key, &[0x01, 9, 9], &sk);
        assert!(store.store(key, d.clone(), sig));

        // Handed out once, which stamps it as republished.
        let batch = store.take_republish_batch(Duration::from_secs(3600), 10, true);
        assert_eq!(batch.len(), 1);
        assert!(
            store
                .take_republish_batch(Duration::from_secs(3600), 10, false)
                .is_empty(),
            "still inside the interval"
        );

        // The caller could not queue it, so it must be offered again — with
        // the interval unchanged and no reliance on how long the host has
        // been up.
        store.mark_republish_due(&key, &sig);
        let again = store.take_republish_batch(Duration::from_secs(3600), 10, false);
        assert_eq!(again.len(), 1, "a dropped republish must be retried");
        assert_eq!(again[0].0, d);

        // And it is a one-shot: the retry consumed the flag.
        assert!(store
            .take_republish_batch(Duration::from_secs(3600), 10, false)
            .is_empty());
    }

    /// A copy another holder offers us is stamped as replicated, as the same
    /// copy sent whole is; an offer of a copy we do not hold changes nothing.
    #[test]
    fn an_offered_copy_we_hold_is_not_replicated_again_this_interval() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let key = [4u8; 16];
        let (d, sig) = signed_body(key, &[0x01, 9, 9], &sk);
        assert!(store.store(key, d, sig));
        let interval = Duration::from_secs(3600);
        store.mark_republish_due(&key, &sig);
        assert_eq!(store.republish_backlog(interval), 1);

        let mut other = sig;
        other[0] ^= 1;
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&other[..8]);
        assert!(!store.note_copy_offered(&key, &prefix), "another copy is not ours");
        assert!(!store.note_copy_offered(&[5u8; 16], &prefix));
        assert_eq!(store.republish_backlog(interval), 1);

        prefix.copy_from_slice(&sig[..8]);
        assert!(store.note_copy_offered(&key, &prefix));
        assert_eq!(store.republish_backlog(interval), 0);
        assert!(store.take_republish_batch(interval, 10, false).is_empty());
    }

    /// Offers and re-sent copies stand in for our own replication only so
    /// long: a peer repeating either every half interval used to keep a record
    /// from ever being replicated from here.
    #[test]
    fn a_repeated_offer_or_copy_cannot_defer_replication_for_ever() {
        for whole in [false, true] {
            let mut store = DhtStore::new();
            let (sk, _) = keypair();
            let key = [6u8; 16];
            let (d, sig) = signed_body(key, &[RECORD_TYPE_KEYWORD, 9], &sk);
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&sig[..8]);
            let interval = Duration::from_secs(3600);
            let start = Instant::now();
            store.set_clock_for_test(start);
            assert!(store.store(key, d.clone(), sig));

            // Two offers an interval, so the ordinary clock never runs out.
            let mut replicated = Vec::new();
            for half in 1..=MAX_DEFERRED_INTERVALS * 4 {
                store.set_clock_for_test(start + interval * half / 2);
                if whole {
                    assert!(store.store(key, d.clone(), sig));
                } else {
                    assert!(store.note_copy_offered(&key, &prefix));
                }
                let due = store.republish_backlog(interval);
                let batch = store.take_republish_batch(interval, 10, false);
                assert_eq!(batch.len(), due, "the gauge counts what the batch takes");
                if !batch.is_empty() {
                    replicated.push(half);
                }
            }
            assert_eq!(
                replicated,
                vec![MAX_DEFERRED_INTERVALS * 2, MAX_DEFERRED_INTERVALS * 4],
                "deferred in between, but no longer than the cap (whole copies: {whole})"
            );
        }
    }

    #[test]
    fn drop_publisher_files_takes_our_records_for_the_named_files_and_nothing_else() {
        let mut store = DhtStore::new();
        let (ours, our_key) = keypair();
        let (theirs, their_key) = keypair();

        // Two keywords for the file being retracted, one keyword for a file we
        // still share, and another publisher's record for the retracted file —
        // which is theirs to withdraw, not ours.
        // `padded_for` carries the marker byte into the header's file-hash
        // field and leaves the rest zeroed, so the hash to retract is the same
        // shape the stored bodies declare.
        let mut retracted = [0u8; 16];
        retracted[0] = 0x77;
        let mut kept = [0u8; 16];
        kept[0] = 0x88;
        let key_a = [0xA0u8; 16];
        let key_b = [0xB0u8; 16];
        for key in [key_a, key_b] {
            let (body, sig) = signed_body(
                key,
                &[super::super::publish::RECORD_TYPE_KEYWORD, retracted[0]],
                &ours,
            );
            assert!(store.store(key, body, sig));
        }
        let (kept_body, kept_sig) = signed_body(
            key_a,
            &[super::super::publish::RECORD_TYPE_KEYWORD, kept[0]],
            &ours,
        );
        assert!(store.store(key_a, kept_body, kept_sig));
        let (foreign, foreign_sig) = signed_body(
            key_b,
            &[super::super::publish::RECORD_TYPE_KEYWORD, retracted[0]],
            &theirs,
        );
        assert!(store.store(key_b, foreign, foreign_sig));
        assert_eq!(store.total_records(), 4);
        let bytes_before = store.byte_len();

        assert_eq!(
            store.drop_publisher_files(&our_key, &HashSet::from([retracted])),
            2
        );

        assert_eq!(store.total_records(), 2);
        assert!(
            store.byte_len() < bytes_before,
            "the byte charge has to follow the records out"
        );
        let live_a = store.get_live(&key_a);
        assert_eq!(live_a.len(), 1);
        assert_eq!(file_hash_from_record_data(&live_a[0].data)[0], kept[0]);
        let live_b = store.get_live(&key_b);
        assert_eq!(live_b.len(), 1, "another publisher's copy is not ours to drop");
        assert_eq!(live_b[0].publisher_key, their_key);
    }

    #[test]
    fn drop_publisher_files_prunes_keys_it_empties() {
        let mut store = DhtStore::new();
        let (sk, pk) = keypair();
        let key = [0xC0u8; 16];
        let (body, sig) = signed_body(
            key,
            &[super::super::publish::RECORD_TYPE_KEYWORD, 0x99],
            &sk,
        );
        assert!(store.store(key, body, sig));
        assert_eq!(store.key_count(), 1);

        let mut file_hash = [0u8; 16];
        file_hash[0] = 0x99;
        let gone = HashSet::from([file_hash]);
        assert_eq!(store.drop_publisher_files(&pk, &gone), 1);
        assert_eq!(store.key_count(), 0, "a key holding nothing must not linger");
        assert_eq!(store.byte_len(), 0);
        // Retracting a file we never published is a no-op.
        assert_eq!(store.drop_publisher_files(&pk, &gone), 0);
        assert_eq!(store.drop_publisher_files(&pk, &HashSet::new()), 0);
    }

    /// One walk of the store, however many files are being withdrawn: unsharing
    /// a folder hands this thousands of hashes at once.
    #[test]
    fn drop_publisher_files_withdraws_a_bulk_unshare_together() {
        let mut store = DhtStore::new();
        let (sk, pk) = keypair();
        for marker in 1u8..=6 {
            let key = [marker; 16];
            let (body, sig) = signed_body(
                key,
                &[super::super::publish::RECORD_TYPE_KEYWORD, marker],
                &sk,
            );
            assert!(store.store(key, body, sig));
        }
        assert_eq!(store.total_records(), 6);

        let gone: HashSet<[u8; 16]> = (1u8..=4)
            .map(|marker| {
                let mut hash = [0u8; 16];
                hash[0] = marker;
                hash
            })
            .collect();
        assert_eq!(store.drop_publisher_files(&pk, &gone), 4);
        assert_eq!(store.total_records(), 2);
        assert_eq!(store.key_count(), 2);
    }

    #[test]
    fn source_records_are_not_republished() {
        let mut store = DhtStore::new();
        // A "source" record is any blob whose first byte is RECORD_TYPE_SOURCE;
        // its address is bound to the original publisher, so a re-STORE from us
        // (a different IP) would be rejected — we must not relay it.
        let (sk, _) = keypair();
        let (src, src_sig) = signed_body([1u8; 16], &[RECORD_TYPE_SOURCE, 1], &sk);
        assert!(store.store([1u8; 16], src, src_sig));

        // A non-source (keyword) record stays eligible for replication.
        let (sk2, _) = keypair();
        let (kw, kw_sig) = signed_body([2u8; 16], &[0x01u8, 2], &sk2);
        assert!(store.store([2u8; 16], kw.clone(), kw_sig));

        // Even with `force`, only the non-source record is handed back.
        let batch = store.take_republish_batch(Duration::from_secs(0), 10, true);
        assert_eq!(
            batch.len(),
            1,
            "source records must be excluded from republish"
        );
        assert_eq!(batch[0].0, kw);
    }

    /// A record type this build cannot read is held — refusing it would make
    /// every new type a wire break — but not relayed: whether a third party's
    /// copy is valid or useful is exactly what we cannot tell.
    #[test]
    fn records_of_an_unknown_type_are_held_but_not_republished() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let (unknown, unknown_sig) = signed_body([1u8; 16], &[0x7E, 1], &sk);
        assert!(store.store([1u8; 16], unknown, unknown_sig), "held");

        let (sk2, _) = keypair();
        let (kw, kw_sig) = signed_body([2u8; 16], &[RECORD_TYPE_KEYWORD, 2], &sk2);
        assert!(store.store([2u8; 16], kw.clone(), kw_sig));

        assert_eq!(
            store.republish_backlog(Duration::from_secs(0)),
            1,
            "the gauge counts only what the batch will hand out"
        );
        let batch = store.take_republish_batch(Duration::from_secs(0), 10, true);
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].0, kw);
    }

    #[test]
    fn rejects_record_dated_past_ttl() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        // A record created just over the 24h TTL ago is already dead and must
        // not be revived with a fresh local TTL (replay defense).
        let stale_ts = now_ts() - (24 * 3600 + 60);
        let (d, sig) = signed_body_at([1u8; 16], &[1], &sk, stale_ts);
        assert!(!store.store([1u8; 16], d, sig));
        assert_eq!(store.total_records(), 0);
        assert_eq!(store.reject_stats().timestamp, 1);
    }

    /// Expiry has to be the timestamp the signed body names, not a local
    /// countdown started when the bytes happened to arrive. The two agree at the
    /// moment of admission and diverge the moment a clock moves: a wall clock
    /// stepped forward by NTP, or a suspend the monotonic clock did not count,
    /// used to leave the signed TTL over while the local countdown still had
    /// time on it — so this node kept serving the record and republishing it to
    /// peers that all recomputed the age from these same bytes and refused it.
    #[test]
    fn expiry_is_the_death_time_every_holder_derives_from_the_bytes() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let created = now_ts() - 6 * 3600;
        let (d, sig) = signed_body_at([7u8; 16], &[1], &sk, created);
        let ttl = record_ttl(&d).as_secs() as i64;
        assert!(store.store([7u8; 16], d, sig));

        let recs = store.get(&[7u8; 16]).unwrap();
        assert_eq!(
            recs[0].expires_at_unix,
            created + ttl,
            "a second holder admitting these bytes at any other moment has to \
             arrive at the same instant"
        );
    }

    #[test]
    fn rejects_record_dated_far_in_future() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let future_ts = now_ts() + (CLOCK_SKEW_TOLERANCE_SECS + 60);
        let (d, sig) = signed_body_at([1u8; 16], &[1], &sk, future_ts);
        assert!(!store.store([1u8; 16], d, sig));
        assert_eq!(store.total_records(), 0);
        assert_eq!(store.reject_stats().timestamp, 1);
    }

    /// The date window needs only the body, so it is decided before the
    /// signature: a forgery that is also out of date is counted as out of date,
    /// and one that is in date is still caught by the signature.
    #[test]
    fn an_out_of_date_forgery_is_refused_on_its_date() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let (d, mut sig) = signed_body_at([1u8; 16], &[1], &sk, 0);
        sig[0] ^= 1;
        assert!(!store.created_at_admissible(&[1u8; 16], &d, 0));
        assert!(!store.store([1u8; 16], d, sig));
        let stats = store.reject_stats();
        assert_eq!(stats.timestamp, 2, "the pre-check and the store count alike");
        assert_eq!(stats.signature, 0);

        let (d, mut sig) = signed_body([1u8; 16], &[1], &sk);
        sig[0] ^= 1;
        assert!(!store.store([1u8; 16], d, sig));
        assert_eq!(store.reject_stats().signature, 1);
        assert_eq!(store.total_records(), 0);
    }

    #[test]
    fn expiry_tracks_creation_time_not_receipt() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        // Created 23h ago ⇒ stored with ~1h of life left, not a fresh 24h.
        let old_ts = now_ts() - 23 * 3600;
        let (d, sig) = signed_body_at([5u8; 16], &[1], &sk, old_ts);
        assert!(store.store([5u8; 16], d, sig));
        let recs = store.get(&[5u8; 16]).unwrap();
        let remaining = recs[0].expires_at_unix - now_ts();
        assert!(
            (3600 - 300..=3600 + 60).contains(&remaining),
            "expected ~1h of remaining TTL, got {remaining}s"
        );
    }

    /// A source record names an address to download from, so it stops being
    /// true the moment that peer goes offline; a keyword record only says a
    /// file exists under a word and stays true regardless. Giving both the
    /// keyword lifetime meant a peer that left was still handed to downloaders
    /// for the rest of the day.
    /// A restart used to drop every record held for other publishers. On a young
    /// network with few replicas each — or when an update restarts many nodes at
    /// once — that content is missing until replication refills it.
    /// A record that lapsed while the app was closed is the TTL working, not a
    /// peer sending a bad clock — but `restore` used to hand it to
    /// `store_attributed`, which counted it under the timestamp refusal that the
    /// diagnostics label "STORE frames". A node closed overnight came back
    /// reporting dozens of refusals with nothing wrong, and paid an Ed25519
    /// verification for each one first, because the signature check runs before
    /// the clock check.
    #[test]
    fn restoring_an_expired_record_is_not_counted_as_a_bad_timestamp() {
        use super::super::publish::SignedRecord;

        let sk = SigningKey::generate(&mut OsRng);
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));

        let live = SignedRecord::keyword("ubuntu", [1u8; 16], [0u8; 32], 100, "ubuntu.iso", &sk);
        let stale = SignedRecord::keyword("debian", [2u8; 16], [0u8; 32], 100, "debian.iso", &sk);

        // The stale one has to be old in its *signed body*, since that is the
        // only timestamp `restore` reads — the file's own column is ignored
        // precisely because nothing signs it. `SignedRecord::keyword` stamps
        // "now", so age the body at `data[105..113]` and re-sign it, which is
        // exactly what a record written before an overnight shutdown looks like.
        let expired_at = now_ts() - KEYWORD_RECORD_TTL.as_secs() as i64 - 60;
        let mut stale_data = stale.data.clone();
        stale_data[105..113].copy_from_slice(&expired_at.to_le_bytes());
        let stale_sig = sign(&sk, &stale_data);

        let saved = vec![
            PersistedRecord {
                key: live.keyword_hash,
                data: live.data.clone(),
                signature: live.signature,
                publisher_key: live.publisher_key,
                created_at: live.timestamp,
                attributed_ip: None,
            },
            PersistedRecord {
                key: stale.keyword_hash,
                data: stale_data,
                signature: stale_sig,
                publisher_key: stale.publisher_key,
                created_at: expired_at,
                attributed_ip: None,
            },
        ];

        let before = store.reject_stats().timestamp;
        assert_eq!(store.restore(saved), 1, "only the live record comes back");
        assert_eq!(store.total_records(), 1);
        assert_eq!(
            store.reject_stats().timestamp,
            before,
            "an aged-out file entry is not a peer with a bad clock"
        );
    }

    /// Spread over threads, the check keeps exactly the records a single pass
    /// would, in the same order.
    #[test]
    fn verifying_a_restore_over_threads_keeps_the_valid_records_in_order() {
        let sk = SigningKey::generate(&mut OsRng);
        let count = 2 * VERIFY_RECORDS_PER_THREAD_MIN + 100;
        let mut expected = Vec::new();
        let records: Vec<PersistedRecord> = (0..count)
            .map(|i| {
                let mut key = [0u8; 16];
                key[..4].copy_from_slice(&(i as u32).to_le_bytes());
                let kind = if i % 11 == 0 { RECORD_TYPE_SOURCE } else { RECORD_TYPE_KEYWORD };
                let (data, mut signature) = signed_body(key, &[kind, (i % 251) as u8], &sk);
                if i % 7 == 0 {
                    signature[0] ^= 1;
                } else if kind != RECORD_TYPE_SOURCE {
                    expected.push(data.clone());
                }
                PersistedRecord {
                    key,
                    data,
                    signature,
                    publisher_key: sk.verifying_key().to_bytes(),
                    created_at: now_ts(),
                    attributed_ip: None,
                }
            })
            .collect();
        let kept: Vec<Vec<u8>> = VerifiedRecords::verify(records).0.into_iter().map(|r| r.data).collect();
        assert_eq!(kept, expected);
    }

    /// A full store fits the records a restart carries over, and its save fits
    /// the file ceiling: a record takes fewer bytes in the file than the store
    /// charges for it.
    #[test]
    fn a_full_store_survives_a_restart_whole() {
        // key, created_at, publisher key, signature, address flag and address,
        // data length: what `save_store` writes beside each record's data.
        const FILE_OVERHEAD: usize = 16 + 8 + 32 + 64 + 1 + 4 + 4;
        const {
            assert!(crate::network::EMBER_PERSIST_MAX_RECORDS >= MAX_RESIDENT_RECORDS);
            assert!(FILE_OVERHEAD <= std::mem::size_of::<DhtRecord>());
            assert!((MAX_STORE_BYTES + MAX_STORE_BYTES / 4) as u64 <= super::super::bootstrap::MAX_STORE_EMBER_BYTES);
        }
    }

    #[test]
    fn the_store_survives_a_restart_without_trusting_the_file() {
        use super::super::publish::SignedRecord;

        let sk = SigningKey::generate(&mut OsRng);
        let mut store = DhtStore::new();
        store.set_local_id(EmberNodeId([0u8; 16]));

        // Three files sharing one word: one key holding three records, which is
        // the shape a keyword key normally has.
        let mut key = [0u8; 16];
        for i in 0..3u8 {
            let rec = SignedRecord::keyword("ubuntu", [i; 16], [0u8; 32], 100, "u.iso", &sk);
            key = rec.keyword_hash;
            assert!(store.store(key, rec.data.clone(), rec.signature));
        }
        assert_eq!(store.total_records(), 3);

        let saved = store.persistable(100);
        assert_eq!(saved.len(), 3);

        // A fresh store, as a restart would build it.
        let mut restored = DhtStore::new();
        restored.set_local_id(EmberNodeId([0u8; 16]));
        assert_eq!(restored.restore(saved.clone()), 3);
        assert_eq!(restored.total_records(), 3);
        assert_eq!(
            restored.get_live(&key).len(),
            3,
            "every record under the key came back"
        );

        // The file is not trusted: a record whose body was edited fails the same
        // signature check every live STORE passes through.
        let mut tampered = saved.clone();
        tampered[0].data.push(0xFF);
        let mut victim = DhtStore::new();
        assert_eq!(
            victim.restore(tampered),
            2,
            "the edited record must be refused and the others kept"
        );

        // Nor is the key trusted. Rewriting it in the file must not file a
        // validly signed record under an unrelated word — the record goes where
        // its own signed body says, which is the binding the live path gets from
        // `accept_record`.
        let mut misfiled = saved.clone();
        for record in &mut misfiled {
            record.key = [0x99; 16];
        }
        let mut elsewhere = DhtStore::new();
        assert_eq!(elsewhere.restore(misfiled), 3);
        assert!(
            elsewhere.get_live(&[0x99; 16]).is_empty(),
            "nothing may land under the key the file claimed"
        );
        assert_eq!(
            elsewhere.get_live(&key).len(),
            3,
            "the records land under the key their publisher signed"
        );

        // Expiry is recomputed from the signed creation time rather than from when
        // we happen to read the file, so a stale save cannot revive records that
        // died while we were closed. Aged by rewriting the timestamp inside the
        // signed body and re-signing, because that is the only copy that counts.
        let mut aged = saved.clone();
        for record in &mut aged {
            let old = i64::from_le_bytes(record.data[105..113].try_into().unwrap())
                - KEYWORD_RECORD_TTL.as_secs() as i64
                - 60;
            record.data[105..113].copy_from_slice(&old.to_le_bytes());
            record.signature = crate::network::ember::crypto::sign(&sk, &record.data);
            record.created_at = old;
        }
        let mut later = DhtStore::new();
        assert_eq!(later.restore(aged), 0, "expired records must not come back");

        // And the file's own copy of the creation time buys nothing. It is not
        // covered by the signature, so believing it let anything able to write here
        // hand a long-dead record a fresh full life — and pin the newer-copy guard
        // against the publisher's real republishes while it lasted.
        let mut backdated = saved.clone();
        for record in &mut backdated {
            let real = i64::from_le_bytes(record.data[105..113].try_into().unwrap());
            let stale = real - KEYWORD_RECORD_TTL.as_secs() as i64 - 60;
            record.data[105..113].copy_from_slice(&stale.to_le_bytes());
            record.signature = crate::network::ember::crypto::sign(&sk, &record.data);
            // The file claims they are current; only the body says otherwise.
            record.created_at = chrono::Utc::now().timestamp();
        }
        let mut fooled = DhtStore::new();
        assert_eq!(
            fooled.restore(backdated),
            0,
            "the file's creation time must not be able to revive a record"
        );
    }

    #[test]
    fn a_source_record_dies_sooner_than_a_keyword_record() {
        use super::super::publish::{source_key, SignedRecord, SourceContact};
        use std::net::Ipv4Addr;

        let sk = SigningKey::generate(&mut OsRng);
        let mut store = DhtStore::new();
        // Past a source's life, comfortably inside a keyword's.
        let age = SOURCE_RECORD_TTL.as_secs() as i64 + 60;
        assert!(
            age < KEYWORD_RECORD_TTL.as_secs() as i64,
            "the ages must straddle exactly one of the two TTLs"
        );

        let word = SignedRecord::keyword("ubuntu", [0x11; 16], [0u8; 32], 100, "u.iso", &sk);
        let (word_data, word_sig) = redated(&word, &sk, now_ts() - age);
        assert!(
            store.store(word.keyword_hash, word_data, word_sig),
            "a keyword record of this age is still worth holding"
        );

        let file_hash = [0x22u8; 16];
        let src = SignedRecord::source(
            file_hash,
            [0u8; 32],
            100,
            "u.iso",
            SourceContact {
                ip: Ipv4Addr::new(198, 51, 100, 7),
                tcp_port: 4662,
                udp_port: 4672,
                flags: 0,
                noise_pub: [1u8; 32],
                ..Default::default()
            },
            &sk,
        );
        let (src_data, src_sig) = redated(&src, &sk, now_ts() - age);
        assert!(
            !store.store(source_key(&file_hash), src_data, src_sig),
            "a source record this old points at a peer that left hours ago"
        );
    }

    /// [`record_ttl`] tells a room's records apart by the kind packed inside the
    /// one channel record type, so each arm has to take only its own kinds:
    /// the listing a week, the owner's governance and sealed keys a month, and
    /// presence its own short life.
    #[test]
    fn each_kind_of_channel_record_gets_its_own_ttl() {
        use super::super::publish::{ModerationTail, SignedRecord};
        use crate::network::ember::channel::ChannelIdentity;

        let ident = ChannelIdentity::generate();

        let index = SignedRecord::channel_index(
            "Lobby",
            ident.channel_id,
            ident.pubkey,
            false,
            None,
            &ident.signing_key,
        );
        assert_eq!(record_ttl(&index.data), CHANNEL_INDEX_TTL);

        // What a device restored from a backup rebuilds the rooms it owns from,
        // so it has to outlast an owner's absence.
        let moderation = SignedRecord::channel_moderation(
            "",
            "",
            &[],
            &[],
            &ModerationTail::default(),
            ident.channel_id,
            ident.pubkey,
            false,
            &ident.signing_key,
        )
        .expect("the fixture fits one record");
        assert_eq!(record_ttl(&moderation.data), CHANNEL_GOVERNANCE_TTL);
        let epoch = SignedRecord::channel_key_epoch(
            ident.channel_id,
            ident.pubkey,
            &[0x21; 32],
            2,
            &[1u8; crate::network::ember::channel::EPOCH_ENVELOPE_LEN],
            &ident.signing_key,
        );
        assert_eq!(record_ttl(&epoch.data), CHANNEL_GOVERNANCE_TTL);
        // The list a restored device finds those rooms from in the first place.
        let owned = SignedRecord::owned_rooms(&[[3u8; 16]], &ed25519_dalek::SigningKey::from_bytes(&[0x43; 32]))
            .expect("one salt fits");
        assert_eq!(record_ttl(&owned.data), CHANNEL_GOVERNANCE_TTL);
        // Lives as long as the snapshot it sits beside.
        let settings = SignedRecord::channel_settings_at(
            &[(2, [0x5C; 32]), (1, [0x5B; 32])],
            1,
            ident.channel_id,
            ident.pubkey,
            true,
            &ident.signing_key,
            chrono::Utc::now().timestamp(),
        )
        .expect("two commitments fit");
        assert_eq!(record_ttl(&settings.data), CHANNEL_GOVERNANCE_TTL);

        let presence = SignedRecord::channel_presence(
            "Ana",
            ident.channel_id,
            ident.pubkey,
            &[0u8; 32],
            false,
            0,
            &[0u8; 32],
            &ident.signing_key,
        );
        assert_eq!(record_ttl(&presence.data), CHANNEL_PRESENCE_TTL);

        // And a three-week-old snapshot is still one a restored owner finds.
        let now = chrono::Utc::now().timestamp();
        let mut weeks_old = moderation.data.clone();
        weeks_old[105..113].copy_from_slice(&(now - 21 * 86_400).to_le_bytes());
        assert!(record_is_current(&weeks_old, now));
    }

    /// The startup load holds a settings record to the storer rule the wire
    /// does: kept where the room key filed it, dropped from any other slot.
    #[test]
    fn a_settings_record_comes_back_from_disk_only_in_its_own_slot() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::channel::{moderation_key, ChannelIdentity};

        let ident = ChannelIdentity::generate();
        let record = SignedRecord::channel_settings_at(
            &[(1, [0x71; 32])],
            1,
            ident.channel_id,
            ident.pubkey,
            true,
            &ident.signing_key,
            now_ts(),
        )
        .expect("one commitment fits");
        let persisted = |data: Vec<u8>, signature: [u8; 64]| PersistedRecord {
            key: [0u8; 16],
            data,
            signature,
            publisher_key: record.publisher_key,
            created_at: record.timestamp,
            attributed_ip: None,
        };
        let mut restored = DhtStore::new();
        restored.set_local_id(EmberNodeId([0u8; 16]));
        assert_eq!(restored.restore(vec![persisted(record.data.clone(), record.signature)]), 1);
        assert_eq!(restored.get_live(&record.keyword_hash).len(), 1);

        // Re-signed into the snapshot's slot, where it would replace the room's
        // governance: refused, though the room key really did sign it.
        let mut misfiled = record.data.clone();
        misfiled[1..17].copy_from_slice(&moderation_key(&ident.channel_id));
        let signature = sign(&ident.signing_key, &misfiled);
        let mut moved = DhtStore::new();
        moved.set_local_id(EmberNodeId([0u8; 16]));
        assert_eq!(moved.restore(vec![persisted(misfiled, signature)]), 0);
    }

    /// A member who missed the move has only these two records to find the
    /// successor by, so both outlive the day a moderation snapshot gets.
    #[test]
    fn handoff_and_claim_records_outlive_a_members_absence() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::channel::ChannelIdentity;

        let old = ChannelIdentity::generate();
        let successor = ChannelIdentity::generate();
        let handoff = SignedRecord::channel_handoff(
            7,
            successor.pubkey,
            old.channel_id,
            old.pubkey,
            true,
            &old.signing_key,
        );
        assert_eq!(record_ttl(&handoff.data), CHANNEL_HANDOFF_TTL);

        let nominee = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let claim = SignedRecord::channel_succession_claim(
            old.channel_id,
            old.pubkey,
            &successor.pubkey,
            1_700_000_000,
            true,
            &nominee,
        );
        assert_eq!(record_ttl(&claim.data), CHANNEL_HANDOFF_TTL);

        let now = chrono::Utc::now().timestamp();
        let week_old = {
            let mut data = handoff.data.clone();
            data[105..113].copy_from_slice(&(now - 7 * 86_400).to_le_bytes());
            data
        };
        assert!(
            record_is_current(&week_old, now),
            "a week-old handoff is still one a returning member can follow"
        );
    }

    /// Two snapshots an owner signed in the same second: every storer ends up
    /// serving the same one, whichever order they arrived in, and a re-store of
    /// the one it holds is still accepted as the republish it is.
    #[test]
    fn same_second_snapshots_settle_on_one_whatever_the_arrival_order() {
        use super::super::publish::{ModerationTail, SignedRecord};
        use crate::network::ember::channel::ChannelIdentity;

        let ident = ChannelIdentity::generate();
        let at = now_ts() - 5;
        let snapshot = |topic: &str| {
            SignedRecord::channel_moderation_at(
                topic,
                "",
                &[],
                &[],
                &ModerationTail::default(),
                ident.channel_id,
                ident.pubkey,
                false,
                &ident.signing_key,
                at,
            )
            .expect("the fixture fits one record")
        };
        let (a, b) = (snapshot("before"), snapshot("after"));
        assert_eq!(a.keyword_hash, b.keyword_hash);
        let winner = if a.signature > b.signature { &a } else { &b };
        for order in [[&a, &b], [&b, &a]] {
            let mut store = DhtStore::new();
            for (i, record) in order.into_iter().enumerate() {
                let taken = store.store(record.keyword_hash, record.data.clone(), record.signature);
                assert_eq!(
                    taken,
                    i == 0 || record.signature == winner.signature,
                    "only the copy the key now holds is ACKed"
                );
            }
            let held = store.get_live(&a.keyword_hash);
            assert_eq!(held.len(), 1);
            assert_eq!(held[0].signature, winner.signature);
            assert!(store.store(winner.keyword_hash, winner.data.clone(), winner.signature));
            assert_eq!(store.get_live(&a.keyword_hash)[0].signature, winner.signature);
        }
    }

    /// Only the room's owner can renew its listing — the record is signed by the
    /// channel key, and the owner maintenance loop in `network::mod` re-signs one
    /// every 6 hours while the app is open. Replication cannot stand in for that,
    /// which is the point of this test: remaining life comes from the publisher's
    /// signed creation time, so a storer offered the identical bytes past the TTL
    /// refuses them instead of granting a fresh term. Discover
    /// (`commands::channels::gather_channels`) walks exactly these keys, so
    /// [`CHANNEL_INDEX_TTL`] is how long a room stays findable after its owner
    /// goes offline.
    #[test]
    fn a_channel_index_record_cannot_outlive_its_signed_creation_time() {
        use super::super::publish::SignedRecord;
        use crate::network::ember::channel::ChannelIdentity;

        let ident = ChannelIdentity::generate();
        let record = SignedRecord::channel_index(
            "Lobby",
            ident.channel_id,
            ident.pubkey,
            false,
            None,
            &ident.signing_key,
        );
        let ttl = CHANNEL_INDEX_TTL.as_secs() as i64;

        let mut inside = DhtStore::new();
        let (fresh_data, fresh_sig) = redated(&record, &ident.signing_key, now_ts() - ttl + 600);
        assert!(
            inside.store(record.keyword_hash, fresh_data, fresh_sig),
            "ten minutes short of the TTL a storer still holds the listing"
        );
        assert_eq!(inside.get_live(&record.keyword_hash).len(), 1);

        // What a replica re-offering the record looks like once the owner has
        // not re-signed a newer one.
        let mut lapsed = DhtStore::new();
        let (aged_data, aged_sig) = redated(&record, &ident.signing_key, now_ts() - ttl - 600);
        assert!(
            !lapsed.store(record.keyword_hash, aged_data, aged_sig),
            "past the TTL the same signed bytes buy no further life"
        );
        assert!(lapsed.get_live(&record.keyword_hash).is_empty());

        // And what the owner's republish does instead: index records dedupe on
        // publisher plus room id, so a newly signed listing takes the aged
        // one's place with a full TTL rather than piling up beside it.
        let renewed = SignedRecord::channel_index(
            "Lobby",
            ident.channel_id,
            ident.pubkey,
            false,
            None,
            &ident.signing_key,
        );
        assert!(inside.store(
            renewed.keyword_hash,
            renewed.data.clone(),
            renewed.signature
        ));
        let held = inside.get_live(&renewed.keyword_hash);
        assert_eq!(held.len(), 1, "a republish replaces, it does not accumulate");
        assert!(
            held[0].expires_at_unix > now_ts() + ttl - 3600,
            "the replacement carries a fresh full lifetime"
        );
    }

    #[test]
    fn get_live_skips_expired_records() {
        let mut store = DhtStore::new();
        let key = [9u8; 16];
        let (sk, _) = keypair();
        let (d, sig) = signed_body(key, &[1], &sk);
        assert!(store.store(key, d, sig));
        assert_eq!(store.get_live(&key).len(), 1);

        // Force-expire the record in place (without running the sweep).
        for r in store.entries.get_mut(&key).unwrap() {
            r.expires_at_unix = now_ts() - 1;
        }
        assert!(
            store.get_live(&key).is_empty(),
            "an expired record must not be served to a FIND_VALUE"
        );
        // Raw get() still sees it, proving the filtering lives in get_live.
        assert_eq!(store.get(&key).unwrap().len(), 1);
    }

    #[test]
    fn expire_removes_old_records() {
        let mut store = DhtStore::new();
        let key = [1u8; 16];

        // Manually insert an expired record
        let record = DhtRecord {
            data: vec![1],
            signature: [0u8; 64],
            publisher_key: [0xAA; 32],
            stored_at: Instant::now()
                .checked_sub(Duration::from_secs(100))
                .unwrap_or_else(Instant::now),
            created_at: now_ts() - 100,
            attributed_ip: None,
            attributed_to_buddy: false,
            expires_at_unix: now_ts() - 1,
            last_republished: Instant::now(),
            own_turn_at: Instant::now(),
            republish_due: false,
            name_keys: None,
        };
        store.entries.entry(key).or_default().push(record);

        assert_eq!(store.total_records(), 1);
        let removed = store.expire();
        assert_eq!(removed, 1);
        assert_eq!(store.total_records(), 0);
        assert_eq!(store.key_count(), 0);
    }

    #[test]
    fn prefers_nonzero_ember_over_zero_republish() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let key = [7u8; 16];
        // Packed layout: type(1) + keyword(16) + file(16) + ember(32) …
        let mut good = stamped(
            padded_for(key, &[super::super::publish::RECORD_TYPE_KEYWORD]),
            sk.verifying_key().to_bytes(),
            now_ts(),
        );
        good[33..65].fill(0xAB);
        assert!(store.store(key, good.clone(), sign(&sk, &good)));
        let zero_ember = stamped(
            padded_for(key, &[super::super::publish::RECORD_TYPE_KEYWORD]),
            sk.verifying_key().to_bytes(),
            now_ts() + 1,
        );
        let zero_sig = sign(&sk, &zero_ember);
        assert!(store.store(key, zero_ember.clone(), zero_sig));
        let kept = &store.get(&key).unwrap()[0].data;
        assert_eq!(&kept[33..65], &good[33..65]);

        // Once the rich body has less than a republish interval left, the bare
        // republish replaces it rather than leave the key to lapse.
        store.entries.get_mut(&key).unwrap()[0].expires_at_unix = now_ts() + 60;
        let later = stamped(
            padded_for(key, &[super::super::publish::RECORD_TYPE_KEYWORD]),
            sk.verifying_key().to_bytes(),
            now_ts() + 2,
        );
        assert!(store.store(key, later.clone(), sign(&sk, &later)));
        assert_eq!(store.get(&key).unwrap()[0].data, later);
    }

    /// A bare republish keeps the richer body only when it says nothing else
    /// new. A source that moved to another address as its digest went to zero
    /// is the publisher's current record, and keeping the old body served the
    /// old address for hours while the new one was acknowledged.
    #[test]
    fn a_zero_digest_republish_that_moves_a_source_replaces_it() {
        use super::super::publish::{SignedRecord, SourceContact};
        use std::net::Ipv4Addr;

        let mut store = DhtStore::new();
        let sk = SigningKey::from_bytes(&[0x6A; 32]);
        let contact = |ip| SourceContact {
            ip,
            tcp_port: 4662,
            udp_port: 4672,
            noise_pub: [6; 32],
            ..Default::default()
        };
        let was = Ipv4Addr::new(198, 51, 100, 1);
        let now_at = Ipv4Addr::new(198, 51, 100, 2);
        let rich = SignedRecord::source([3; 16], [9; 32], 10, "s.iso", contact(was), &sk);
        assert!(store.store(rich.keyword_hash, rich.data.clone(), rich.signature));
        let moved = SignedRecord::source([3; 16], [0; 32], 10, "s.iso", contact(now_at), &sk);
        let (data, sig) = redated(&moved, &sk, rich.timestamp + 120);
        assert!(store.store(rich.keyword_hash, data.clone(), sig));
        let held = store.get(&rich.keyword_hash).unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].data, data);
        assert_eq!(source_ip_from_record_data(&held[0].data), Some(now_at));

        // The same address, bare, still keeps the digest.
        let bare = SignedRecord::source([3; 16], [0; 32], 10, "s.iso", contact(now_at), &sk);
        let (rich_again, rich_sig) = redated(
            &SignedRecord::source([3; 16], [9; 32], 10, "s.iso", contact(now_at), &sk),
            &sk,
            rich.timestamp + 240,
        );
        assert!(store.store(rich.keyword_hash, rich_again.clone(), rich_sig));
        let (bare_data, bare_sig) = redated(&bare, &sk, rich.timestamp + 360);
        assert!(store.store(rich.keyword_hash, bare_data, bare_sig));
        assert_eq!(store.get(&rich.keyword_hash).unwrap()[0].data, rich_again);
    }

    /// A future-dated record is aged from our clock, so the skew it is allowed
    /// cannot stretch its life, and a short-lived type gets proportionally less
    /// skew: an hour is longer than a presence record's whole life.
    #[test]
    fn future_dated_records_do_not_outlive_their_ttl() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        let key = [8u8; 16];
        let ahead = stamped(
            padded_for(key, &[super::super::publish::RECORD_TYPE_KEYWORD]),
            sk.verifying_key().to_bytes(),
            now_ts() + 1800,
        );
        assert!(store.store(key, ahead.clone(), sign(&sk, &ahead)));
        let held = &store.get(&key).unwrap()[0];
        assert!(held.expires_at_unix <= now_ts() + KEYWORD_RECORD_TTL.as_secs() as i64 + 1);

        let presence_ttl = CHANNEL_PRESENCE_TTL.as_secs() as i64;
        assert_eq!(skew_tolerance_secs(presence_ttl), presence_ttl / 2);
        assert_eq!(
            skew_tolerance_secs(KEYWORD_RECORD_TTL.as_secs() as i64),
            CLOCK_SKEW_TOLERANCE_SECS
        );
    }

    /// Ageing a fast clock's tombstone from our clock let it lapse while the
    /// live record it replaced, admitted until its own date plus the TTL,
    /// could still be stored again and served as present.
    #[test]
    fn a_fast_clocks_tombstone_outlives_the_live_record_it_replaced() {
        let mut store = DhtStore::new();
        let (sk, pk) = keypair();
        let key = [9u8; 16];
        let presence = |flags: u8, created_at: i64| {
            let mut data = padded_for(key, &[RECORD_TYPE_CHANNEL, 1]);
            data[65] = CHANNEL_KIND_PRESENCE;
            data[66] = flags;
            stamped(data, pk, created_at)
        };
        let ttl = CHANNEL_PRESENCE_TTL.as_secs() as i64;
        let fast = now_ts() + 20 * 60;
        let live = presence(0, fast - 5 * 60);
        assert!(store.store(key, live.clone(), sign(&sk, &live)));
        assert!(
            store.get(&key).unwrap()[0].expires_at_unix <= now_ts() + ttl + 1,
            "a live copy is still aged from our clock"
        );

        let departed = presence(CHANNEL_FLAG_DEPARTED, fast);
        assert!(store.store(key, departed.clone(), sign(&sk, &departed)));
        let held = &store.get(&key).unwrap()[0];
        assert_eq!(held.data, departed);
        assert!(
            held.expires_at_unix >= fast - 5 * 60 + ttl,
            "the tombstone has to be held for as long as the live copy is admissible"
        );
    }

    /// The whole point of `foreign_stats` is telling "storing for others"
    /// apart from "my own record happens to be in my own store" — so a
    /// record we authored ourselves must not count towards it.
    #[test]
    fn foreign_stats_excludes_our_own_records_and_expired_ones() {
        use super::super::publish::SignedRecord;

        let mut store = DhtStore::new();
        let us = SigningKey::generate(&mut OsRng);
        let us_pk = us.verifying_key().to_bytes();
        let them = SigningKey::generate(&mut OsRng);
        let them_pk = them.verifying_key().to_bytes();

        let ours = SignedRecord::keyword("ubuntu", [1u8; 16], [0u8; 32], 100, "mine.iso", &us);
        let theirs =
            SignedRecord::keyword("fedora", [2u8; 16], [0u8; 32], 200, "theirs.iso", &them);
        assert!(store.store(ours.keyword_hash, ours.data.clone(), ours.signature));
        assert!(store.store(
            theirs.keyword_hash,
            theirs.data.clone(),
            theirs.signature
        ));

        let (keys, records) = store.foreign_stats(&us_pk);
        assert_eq!(keys, 1, "only the other publisher's key counts");
        assert_eq!(records, 1, "our own record must not count as foreign");

        // An expired foreign record must not count either.
        for r in store.entries.get_mut(&theirs.keyword_hash).unwrap() {
            r.expires_at_unix = now_ts() - 1;
        }
        let (keys, records) = store.foreign_stats(&us_pk);
        assert_eq!(keys, 0, "an expired foreign record must not count");
        assert_eq!(records, 0);

        // Sanity: nothing crashes and returns zero for a key we hold nothing
        // foreign under.
        let (keys, records) = store.foreign_stats(&them_pk);
        assert_eq!(
            keys, 1,
            "our own record is foreign from their point of view"
        );
        assert_eq!(records, 1);
    }

    #[test]
    fn store_churn_soak_expire_and_republish() {
        let mut store = DhtStore::new();
        let (sk, _) = keypair();
        for i in 0u8..64 {
            let key = [i; 16];
            let mut data = stamped(
                padded_for(key, &[1]),
                sk.verifying_key().to_bytes(),
                now_ts(),
            );
            data[33] = i;
            assert!(store.store(key, data.clone(), sign(&sk, &data)));
        }
        assert!(store.total_records() >= 64);
        // Force-expire half the keys in place, then sweep.
        for i in 0u8..32 {
            let key = [i; 16];
            if let Some(recs) = store.entries.get_mut(&key) {
                for r in recs.iter_mut() {
                    r.expires_at_unix = now_ts() - 1;
                }
            }
        }
        let removed = store.expire();
        assert!(removed >= 32);
        let batch = store.take_republish_batch(Duration::from_secs(0), 16, true);
        assert!(!batch.is_empty());
    }

    /// A record keeps the keys of its earliest words only, however long its
    /// name.
    #[test]
    fn a_record_caches_a_bounded_number_of_name_keys() {
        let sk = SigningKey::from_bytes(&[0x4E; 32]);
        let words: String = (0..300).map(|i| format!("word{i:03} ")).collect();
        let rec = super::super::publish::SignedRecord::keyword(
            "word000",
            [1; 16],
            [0; 32],
            1,
            &format!("{words}tail.iso"),
            &sk,
        );
        let mut store = DhtStore::new();
        assert!(store.store(rec.keyword_hash, rec.data.clone(), rec.signature));
        let record = &store.get(&rec.keyword_hash).unwrap()[0];
        assert_eq!(record.name_keys.as_ref().map(|k| k.len()), Some(MAX_NAME_KEYS_PER_RECORD), "filled on the way in");
        let keys = record.name_keys();
        assert_eq!(keys.len(), MAX_NAME_KEYS_PER_RECORD);
        assert!(keys.contains(&super::super::search::keyword_hash("word000")));
        assert!(keys.contains(&super::super::search::keyword_hash("word063")));
        assert!(!keys.contains(&super::super::search::keyword_hash("word064")));
    }

    /// The name keys a record keeps are charged to the byte budget with it, and
    /// discharged with it, so a store of long-named records holds what its
    /// budget says rather than several times that.
    #[test]
    fn a_records_name_keys_are_charged_to_the_byte_budget() {
        use super::super::publish::{SignedRecord, SourceContact};

        let sk = SigningKey::from_bytes(&[0x4F; 32]);
        let words: String = (0..40).map(|i| format!("w{i:02} ")).collect();
        let name = format!("{words}x.iso");
        let rec = SignedRecord::keyword("w00", [1; 16], [0; 32], 1, &name, &sk);
        let mut store = DhtStore::new();
        assert!(store.store(rec.keyword_hash, rec.data.clone(), rec.signature));
        let held = store.get(&rec.keyword_hash).unwrap()[0].name_keys.as_ref().map_or(0, |k| k.len());
        assert!(held >= 40);
        assert_eq!(store.byte_len(), record_cost(rec.data.len()) + held * 16);
        store.assert_publisher_index_consistent();

        // A record under a key derived from its own body keeps none, and
        // still answers when asked.
        let contact = SourceContact {
            ip: std::net::Ipv4Addr::new(198, 51, 100, 2),
            tcp_port: 4662,
            udp_port: 4672,
            noise_pub: [2; 32],
            ..Default::default()
        };
        let source = SignedRecord::source([2; 16], [0; 32], 1, &name, contact, &sk);
        assert!(store.store(source.keyword_hash, source.data.clone(), source.signature));
        let kept = &store.get(&source.keyword_hash).unwrap()[0];
        assert!(kept.name_keys.is_none());
        assert_eq!(kept.name_keys().len(), held);
        assert_eq!(
            store.byte_len(),
            record_cost(rec.data.len()) + held * 16 + record_cost(source.data.len())
        );

        store.lapse_for_test(&rec.keyword_hash, 0);
        store.expire();
        assert_eq!(store.byte_len(), record_cost(source.data.len()), "and given back when it goes");
        store.assert_publisher_index_consistent();
    }

    /// What the store keeps by hand, against a recount: the publisher index,
    /// the byte total, no key held empty or past the key budget, one record per
    /// publisher and file under a key, and a furthest-key bound that never
    /// under-estimates (see `furthest_key_distance`).
    fn store_disagreement(store: &DhtStore) -> Option<String> {
        if let Some(wrong) = store.publisher_index_disagreement() {
            return Some(wrong);
        }
        let mut bytes = 0usize;
        for (key, records) in &store.entries {
            if records.is_empty() {
                return Some(format!("{} is held with nothing under it", hex::encode(key)));
            }
            let mut seen = HashSet::new();
            for r in records {
                if !seen.insert((r.publisher_key, file_hash_from_record_data(&r.data))) {
                    return Some(format!(
                        "{} holds two records from one publisher for one file",
                        hex::encode(key)
                    ));
                }
                bytes += resident_cost(r);
            }
        }
        if store.bytes != bytes {
            return Some(format!("{} bytes counted, {bytes} resident", store.bytes));
        }
        if store.entries.len() > store.key_budget {
            return Some(format!(
                "{} keys held against a budget of {}",
                store.entries.len(),
                store.key_budget
            ));
        }
        if let (Some(bound), Some(local)) = (store.furthest_key_distance, store.local_id) {
            for (key, records) in &store.entries {
                if key_is_displaceable(records) && xor_distance(&local.0, key) > bound {
                    return Some(format!(
                        "{} may be given up but lies past the cached bound",
                        hex::encode(key)
                    ));
                }
            }
        }
        None
    }

    /// Any sequence of what the store is asked to do keeps it true to itself
    /// (see `store_disagreement`). Keys, publishers and files come from small
    /// pools and the budgets and shares are shrunk, so that records replace one
    /// another, keys fill and are given up, the byte budget evicts, and
    /// publishers go over their share and back.
    #[test]
    fn record_store_invariants_hold() {
        use rand::Rng;
        let mut rng = crate::fuzz::rng(0x5707_E5E7);
        let now = now_ts();
        let publishers: Vec<SigningKey> = (1..=5u8).map(|n| SigningKey::from_bytes(&[n; 32])).collect();
        let keys: Vec<[u8; 16]> = (0..20u8)
            .map(|i| {
                let mut key = [0u8; 16];
                key[0] = [0x01, 0x03, 0x10, 0x40, 0x80, 0xC0, 0xFF][usize::from(i) % 7];
                key[1] = i;
                key
            })
            .collect();
        // Signed once and replayed, since `store_checked` and `restore_verified`
        // take records already checked: an Ed25519 signature per step would
        // spend the loop on signing rather than on the store's bookkeeping.
        let pool: Vec<([u8; 16], Vec<u8>, [u8; 64])> = (0..400)
            .map(|_| {
                let key = keys[rng.gen_range(0..keys.len())];
                let sk = &publishers[rng.gen_range(0..publishers.len())];
                let kind = [RECORD_TYPE_KEYWORD, RECORD_TYPE_KEYWORD, RECORD_TYPE_FEED, 0xEE][rng.gen_range(0..4)];
                let mut data = padded_for(key, &[kind, rng.gen_range(0..6)]);
                if rng.gen_bool(0.3) {
                    data[33] = 1;
                }
                if rng.gen_bool(0.3) {
                    let name = b"alpha beta gamma";
                    data[113..115].copy_from_slice(&(name.len() as u16).to_le_bytes());
                    data.extend_from_slice(name);
                }
                data.resize(data.len() + rng.gen_range(0..64), 0);
                let created_at = match rng.gen_range(0..10) {
                    0 => now + rng.gen_range(1..600),
                    1 => now - 2 * 24 * 3600,
                    _ => now - rng.gen_range(0..3_600),
                };
                let data = stamped(data, sk.verifying_key().to_bytes(), created_at);
                let signature = sign(sk, &data);
                (key, data, signature)
            })
            .collect();
        let unit = record_cost(super::super::messages::MIN_STORE_RECORD_BYTES);
        let mut saw_full = false;
        let mut saw_crowding = false;
        for round in 0..crate::fuzz::rounds(30) {
            let mut store = DhtStore::new();
            if rng.gen_bool(0.8) {
                store.set_local_id(EmberNodeId(rng.r#gen()));
            }
            let key_budget = rng.gen_range(4..16);
            store.set_key_budget_for_test(key_budget);
            if rng.gen_bool(0.5) {
                store.set_byte_budget_for_test(unit * rng.gen_range(8..40));
            }
            store.set_publisher_shares_for_test(rng.gen_range(1..5), unit * rng.gen_range(3..20));
            for step in 0..300 {
                let (key, data, signature) = &pool[rng.gen_range(0..pool.len())];
                match rng.gen_range(0..16) {
                    0..=7 => {
                        let record = CheckedRecord { data: data.clone(), signature: *signature };
                        store.store_checked(*key, record, None);
                    }
                    8 => {
                        let mut held: Vec<[u8; 16]> = store.entries.keys().copied().collect();
                        held.sort();
                        if !held.is_empty() {
                            let at = held[rng.gen_range(0..held.len())];
                            let index = rng.gen_range(0..store.entries[&at].len());
                            store.lapse_for_test(&at, index);
                        }
                    }
                    9 => {
                        store.expire();
                    }
                    10 => {
                        let publisher = publishers[rng.gen_range(0..publishers.len())].verifying_key().to_bytes();
                        let files: HashSet<[u8; 16]> = (0..rng.gen_range(1..3))
                            .map(|_| {
                                let mut file = [0u8; 16];
                                file[0] = rng.gen_range(0..6);
                                file
                            })
                            .collect();
                        store.drop_publisher_files(&publisher, &files);
                    }
                    11 => {
                        let interval = Duration::from_secs(rng.gen_range(0..2));
                        store.take_republish_batch(interval, rng.gen_range(1..8), rng.gen_bool(0.3));
                    }
                    12 => store.mark_republish_due(key, signature),
                    13 => {
                        let records = (0..rng.gen_range(1..4))
                            .map(|_| {
                                let (key, data, signature) = &pool[rng.gen_range(0..pool.len())];
                                PersistedRecord {
                                    key: *key,
                                    data: data.clone(),
                                    signature: *signature,
                                    publisher_key: data[73..105].try_into().unwrap(),
                                    created_at: 0,
                                    attributed_ip: None,
                                }
                            })
                            .collect();
                        store.restore_verified(VerifiedRecords(records));
                    }
                    14 => {
                        if rng.gen_bool(0.5) {
                            store.set_responsibility_filtered(rng.gen_bool(0.5));
                        } else {
                            store.set_publisher_shares_for_test(rng.gen_range(1..5), unit * rng.gen_range(3..20));
                        }
                    }
                    _ => {
                        let publisher = &publishers[rng.gen_range(0..publishers.len())];
                        store.set_local_publisher_key(publisher.verifying_key().to_bytes());
                    }
                }
                if let Some(wrong) = store_disagreement(&store) {
                    panic!("round {round}, step {step}: {wrong}");
                }
                saw_full |= store.entries.len() == key_budget;
                saw_crowding |= store.publisher_index.anyone_over_share();
            }
        }
        assert!(saw_full, "no sequence filled the key budget");
        assert!(saw_crowding, "no sequence put a publisher over its share");
    }
}
