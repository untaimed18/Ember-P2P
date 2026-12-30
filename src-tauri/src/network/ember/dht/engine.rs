//! Ember DHT engine: the glue between the signed DHT wire protocol
//! ([`super::messages`]) and the Kademlia routing table
//! ([`super::routing`]).
//!
//! This is the first slice that makes the scaffolded Ember DHT *do*
//! something: it owns our Ed25519 signing identity, derives our
//! 128-bit node ID, holds the routing table, and turns an inbound
//! decrypted DHT frame into (a) routing-table updates and (b) signed
//! response frames for the caller to encrypt and send.
//!
//! It is deliberately transport-agnostic and IO-free: the network task
//! feeds it already-decrypted payloads (Noise has run by then) and
//! ships whatever frames it returns back over [`super::super::transport`].
//! That keeps the protocol logic unit-testable without a live socket or
//! a `NetworkState`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use tracing::trace;

use super::messages::{self, DhtPayload, StoreRefusal, UdpReach, VersionRange};
use super::publish::{
    source_key, SignedRecord, SourceBuddy, SourceContact, RECORD_TYPE_CHANNEL, RECORD_TYPE_FEED,
    RECORD_TYPE_FEED_LISTING, RECORD_TYPE_KEYWORD, RECORD_TYPE_SOURCE,
};
use super::routing::{AddResult, RoutingTable};
use super::store::{CheckedRecord, DhtStore, DhtStoreEntry, StoreRejectStats, StoreTotals};
use super::{EmberContact, EmberNodeId, ID_BITS, K_BUCKET_SIZE};
use crate::network::ember::crypto;
use crate::network::ember::SOURCE_FLAG_FIREWALLED;

/// Collapse identical STORE frames for this long (slice 14). Hourly
/// keyword republish still gets through.
const STORE_SIG_REPLAY_TTL: Duration = Duration::from_secs(60);
const MAX_STORE_SIG_CACHE: usize = 50_000;

/// How long an accepted `PROXY_STORE` forward is assumed to still be occupying
/// a publish slot. `network::mod` hands each one to the publish driver, where an
/// operation lives at most `PUBLISH_TIMEOUT_SECS`, so anything admitted longer
/// ago than this has certainly finished or timed out.
const PROXY_FORWARD_INFLIGHT: Duration = Duration::from_secs(30);

/// Proxy forwards that may be in flight at once, across every sender.
///
/// A forward is the most expensive thing an authenticated peer can ask for:
/// one inbound datagram becomes a `STORE_RECORD` to each of `K_EMBER_REPLICAS`
/// nodes and holds one of `MAX_ACTIVE_PUBLISHES` (128) publish slots until it
/// completes. Under half the slots, which leaves proxied work unable to starve
/// our own publishes, and far enough above one address's share
/// ([`MAX_PROXY_FORWARDS_PER_ADDR`]) that it takes three addresses in two /24s
/// to fill. That share cannot shrink instead: a publisher sends its tick's
/// asks as one burst of [`MAX_PROXY_FORWARDS_PER_SENDER`], and a burst cut
/// short reads to it as a buddy that stopped answering.
/// Since a slot lives at most [`PROXY_FORWARD_INFLIGHT`], counting what was
/// admitted inside that window bounds what can be alive now — which is how the
/// engine enforces a concurrency limit without ever seeing a completion.
const MAX_PROXY_FORWARDS_IN_FLIGHT: usize = 60;

/// Window the per-sender proxy allowance is measured over.
pub(crate) const PROXY_FORWARD_WINDOW: Duration = Duration::from_secs(60);

/// Proxy forwards accepted from one sender per [`PROXY_FORWARD_WINDOW`].
///
/// A firewalled peer asks the HighID named in its source trailer to fan out
/// one source record per file it is republishing, on a two-hour cadence
/// spread over the minute ticks in it. That covers a library of roughly two
/// thousand files without this ever firing. A peer past it is only paced on
/// the favour: its own direct source publish is untouched, since a firewalled
/// source record is accepted from any address.
pub(crate) const MAX_PROXY_FORWARDS_PER_SENDER: usize = 24;

/// Proxy forwards accepted from one source address per [`PROXY_FORWARD_WINDOW`],
/// whatever node IDs its frames are signed under.
///
/// A Noise session proves an address, not an identity: one host can sign valid
/// frames as any number of node IDs, so the per-sender allowance alone let it
/// take every one of [`MAX_PROXY_FORWARDS_IN_FLIGHT`] by rotating. One sender's
/// allowance per address means rotation buys nothing a single identity does not
/// get, and it stays under the in-flight cap so one address cannot close it.
/// Firewalled publishers behind one NAT that pick the same buddy share it.
const MAX_PROXY_FORWARDS_PER_ADDR: usize = MAX_PROXY_FORWARDS_PER_SENDER;
/// Proxy forwards accepted from one /24 (or IPv6 /48) per
/// [`PROXY_FORWARD_WINDOW`]. Addresses in one block are cheap to hold
/// together, so the per-address share alone let a few of them fill the
/// in-flight cap; this keeps any one block to about half of it.
const MAX_PROXY_FORWARDS_PER_SUBNET: usize = 32;
const _: () = assert!(
    2 * MAX_PROXY_FORWARDS_PER_ADDR < MAX_PROXY_FORWARDS_IN_FLIGHT
        && MAX_PROXY_FORWARDS_PER_ADDR <= MAX_PROXY_FORWARDS_PER_SUBNET
        && MAX_PROXY_FORWARDS_PER_SUBNET < MAX_PROXY_FORWARDS_IN_FLIGHT
);

/// How long we remember a publisher we `PROXY_STORE`d for, so a later
/// `CALLBACK_REQ` can still reach them. Matches the source-record TTL: a
/// searcher can find a six-hour-old record, and the buddy named in it has
/// to still know the publisher.
const CALLBACK_CLIENT_TTL: Duration = Duration::from_secs(6 * 3600);
/// Bound on remembered `PROXY_STORE` publishers we will callback-relay for.
const MAX_CALLBACK_CLIENTS: usize = 256;
/// Callback clients one source address may hold at once.
///
/// A full table refuses newcomers rather than evicting a publisher whose
/// records name us (see [`EmberDht::admits_callback_client`]), so without a
/// per-address share one host rotating node IDs could fill it and shut every
/// new publisher out for [`CALLBACK_CLIENT_TTL`]. Sixteen leaves room for
/// several LowID publishers behind one CGNAT address while making a full table
/// cost sixteen addresses.
const MAX_CALLBACK_CLIENTS_PER_ADDR: usize = 16;
/// Callback clients one /24 (or IPv6 /48) may hold at once. Addresses in one
/// block are cheap to hold together, so the per-address share alone still let
/// a single block fill the table; a quarter of it leaves every other network
/// room while staying far above what one ISP's LowID users need of one buddy.
const MAX_CALLBACK_CLIENTS_PER_SUBNET: usize = MAX_CALLBACK_CLIENTS / 4;
const _: () = assert!(MAX_CALLBACK_CLIENTS_PER_SUBNET >= MAX_CALLBACK_CLIENTS_PER_ADDR);
/// Files remembered per callback client, against [`CallbackClient::files`].
///
/// Every record a publisher proxies through us names us for its whole six-hour
/// life, so this has to cover the publisher's library rather than a publish
/// round: at 64 a library of a few hundred files had all but its last 64
/// silently uncallable within minutes, while every one of those records still
/// sent its searchers here. Past the cap the least recently proxied file is
/// forgotten and its searchers fall back to the park path. Bounded by memory:
/// about 56 bytes a grant across [`MAX_CALLBACK_CLIENTS`] publishers is some
/// 15 MiB at the worst a table can be filled to.
pub(crate) const MAX_CALLBACK_FILES_PER_CLIENT: usize = 1024;
/// `CALLBACK_REQ`s we will bounce per searcher per minute.
const MAX_CALLBACK_FORWARDS_PER_SENDER: usize = 8;
const MAX_CALLBACK_FORWARDS_IN_FLIGHT: usize = 32;
/// `CALLBACK_REQ`s we will bounce per source address per minute, across every
/// node ID it signs as — for the reason [`MAX_PROXY_FORWARDS_PER_ADDR`] gives.
/// Half the in-flight cap: searchers behind one CGNAT address get two
/// searchers' worth, and no single address can take all of it.
const MAX_CALLBACK_FORWARDS_PER_ADDR: usize = MAX_CALLBACK_FORWARDS_IN_FLIGHT / 2;
const _: () = assert!(MAX_CALLBACK_FORWARDS_PER_ADDR >= MAX_CALLBACK_FORWARDS_PER_SENDER);
const CALLBACK_FORWARD_WINDOW: Duration = Duration::from_secs(60);
/// Span a bounced `CALLBACK_REQ` is treated as still outstanding, so
/// [`EmberDht::admit_budgeted`] can enforce
/// [`MAX_CALLBACK_FORWARDS_IN_FLIGHT`] as a real concurrency cap instead of a
/// global per-minute rate. A bounce is one UDP frame and the publisher's
/// connect-back follows within a couple of RTTs; 30 s is the same allowance
/// [`PROXY_FORWARD_INFLIGHT`] gives a store fan-out.
const CALLBACK_FORWARD_INFLIGHT: Duration = Duration::from_secs(30);
/// Outbound connect-backs we will honour per buddy per minute.
const MAX_CALLBACK_CONNECTS_PER_BUDDY: usize = 32;
const MAX_CALLBACK_CONNECTS_IN_FLIGHT: usize = 32;
/// Connect-backs we will honour to one searcher address per minute, through
/// any buddy. The budget is charged to the searcher, not the buddy: the
/// callback token is in our public source record, so anyone who looked it up
/// can ask, and a per-buddy charge let one such reader spend every honest
/// searcher's turn. A connect-back serves one file, so this is also how many
/// of our files one searcher can start fetching a minute: the same 8 a buddy
/// bounces per searcher, so a download queue is not cut short.
const MAX_CALLBACK_CONNECTS_PER_SEARCHER: usize = 8;
/// The same per searcher /24, so one network cannot take the in-flight cap:
/// two Ember instances behind one address or ISP block each get their share.
const MAX_CALLBACK_CONNECTS_PER_SEARCHER_SUBNET: usize = 16;
const _: () = assert!(MAX_CALLBACK_CONNECTS_PER_SEARCHER_SUBNET >= MAX_CALLBACK_CONNECTS_PER_SEARCHER);
const _: () = assert!(MAX_CALLBACK_CONNECTS_IN_FLIGHT > MAX_CALLBACK_CONNECTS_PER_SEARCHER_SUBNET);
const CALLBACK_CONNECT_WINDOW: Duration = Duration::from_secs(60);
/// Sub-window for [`MAX_CALLBACK_CONNECTS_IN_FLIGHT`]; see
/// [`CALLBACK_FORWARD_INFLIGHT`].
const CALLBACK_CONNECT_INFLIGHT: Duration = Duration::from_secs(30);
/// Buddies that accepted `PROXY_STORE` for us, kept for the same TTL as the
/// records that name them, so a `CALLBACK` from one of them is accepted.
const MAX_OUR_PROXY_BUDDIES: usize = 32;
/// How long a `PROXY_STORE` we sent may still be ACKed. Handshake (12s) plus
/// the buddy taking a publish slot is well under this; past it the ask is
/// gone and a late or guessed ACK cannot unlock connect-back.
const PROXY_STORE_ASK_TTL: Duration = Duration::from_secs(90);
/// Bound on in-flight `PROXY_STORE` request ids remembered per buddy.
///
/// Must cover one publish tick's whole fan-out. A firewalled publisher names a
/// single buddy and asks it to proxy every source record the tick selected, in
/// one loop that never services inbound UDP — so every ask is recorded before
/// the first ACK is read. `ember_source_files_per_tick` allows up to
/// `EMBER_SOURCE_PUBLISH_MAX_PER_TICK` (256), and 120 even on a one-contact
/// table. At 64 the table overflowed mid-tick and, because eviction took the
/// oldest, it discarded precisely the asks the buddy admits — a buddy accepts
/// the *first* `MAX_PROXY_FORWARDS_PER_SENDER` of a window, so the returning
/// ACKs matched nothing, `flush_ember_proxy_overlay_ack` never ran, and a LowID
/// node published no Ember sources at all.
const MAX_PENDING_PROXY_ASKS_PER_BUDDY: usize = 256;

/// How long a buddy endorsement we issue stays valid.
///
/// Bounds how long a stale endpoint can keep drawing `CALLBACK_REQ` after we
/// move or lose the mapping, and bounds how long a publisher that has since
/// been dropped as a client can keep naming us. Longer than the six-hour
/// source-record TTL would make the expiry meaningless; much shorter would
/// re-ask on every republish cadence.
const BUDDY_ENDORSEMENT_TTL_SECS: i64 = 6 * 3600;
/// Distinct publishers we endorse ourselves to from one source address, and
/// from one /24 (or IPv6 /48), within [`BUDDY_ENDORSEMENT_TTL_SECS`].
///
/// An endorsement is what lets a publisher name us in a firewalled source
/// record, and storers give a record that comes from the buddy it names a
/// larger allowance than one host's. Given to anyone, it let one host minting
/// identities borrow that allowance from every buddy it asked. The callback
/// table's shares, which a publisher past them could not join anyway.
const MAX_ENDORSED_PER_ADDR: usize = MAX_CALLBACK_CLIENTS_PER_ADDR;
const MAX_ENDORSED_PER_SUBNET: usize = MAX_CALLBACK_CLIENTS_PER_SUBNET;
/// Endorsements we remember issuing. Past it the oldest is forgotten, which
/// only loosens the shares above, and reaching it takes publishers from
/// sixteen /24s.
const MAX_ENDORSED_TRACKED: usize = 1024;
const _: () = assert!(MAX_ENDORSED_TRACKED >= 16 * MAX_ENDORSED_PER_SUBNET);
/// Endorsements held from candidate buddies. One is enough to publish; a
/// handful covers churn in whoever we would name.
const MAX_BUDDY_ENDORSEMENTS: usize = 16;
/// How long before re-asking a candidate that has not answered
/// `BUDDY_ENDORSE_REQ`. Long enough that a silent or non-speaking peer costs
/// one frame per interval rather than one per publish tick.
const BUDDY_ENDORSE_REASK: Duration = Duration::from_secs(300);
/// Bound on outstanding `BUDDY_ENDORSE_REQ` bookkeeping.
const MAX_BUDDY_ENDORSE_ASKED: usize = 64;

/// Share of the liveness-ping budget held for unverified leads when there are
/// enough verified contacts due to spend the whole thing. One in four: enough
/// that gossip keeps being promoted once the table is healthy, small enough
/// that the contacts we actually route through stay refreshed.
pub(crate) const LEAD_PING_RESERVE_DIVISOR: usize = 4;

/// Peers whose advertised wire-version range we hold at once.
///
/// Only peers the routing table holds are recorded, and the map is pruned to
/// the table's membership (bucket residents and replacement caches) every
/// maintenance tick, so this is a ceiling between ticks rather than the working
/// size. Set well clear of what a real table holds — occupancy is geometric,
/// so a node sees a few hundred residents and cached peers, not the 5,120 that
/// every bucket and cache full would be. The entries this bounds are the ones a
/// peer rotating node ids could otherwise mint, and the cost of being wrong on
/// the low side is forgetting a range that one ping relearns.
const MAX_TRACKED_PEER_VERSIONS: usize = 1024;

/// How long one answer keeps a contact ahead in `FOUND_NODE` replies. A peer
/// whose NAT mapping closed, or that moved behind one, stops answering but may
/// keep pinging us, and should fall back among the unproven once it does.
const ANSWERED_TTL: Duration = Duration::from_secs(3600);

/// Verified contacts that, held for [`SELECTIVE_STORER_HOLD`], make this node a
/// selective storer: one that replicates what it holds onward and holds remote
/// publishers to the filtered per-publisher shares.
///
/// A quarter of a bucket above k, not k itself. At k the switch sat on the
/// size an overlay of twenty-odd nodes actually has, and one such run crossed it
/// 76 times in twelve hours: each crossing found every record past its republish
/// interval at once and spent the minutes before the next dip re-sending tens of
/// thousands of them to peers that already held them, while the shares tightened
/// and relaxed with it. Above k with margin, the network is genuinely larger than
/// one replica set and churn can leave a key's closest nodes without its record.
pub const SELECTIVE_STORER_ON_CONTACTS: usize = K_BUCKET_SIZE + K_BUCKET_SIZE / 4;

/// Below this many verified contacts, held for [`SELECTIVE_STORER_HOLD`], the
/// node stops being a selective storer: we are then among the k closest to every
/// key, as is every peer we know, so each record already reached all of them
/// from its publisher.
pub const SELECTIVE_STORER_OFF_CONTACTS: usize = K_BUCKET_SIZE;

/// How long the verified count must stay past a threshold before the switch
/// follows it. A contact or two answering late, or a liveness sweep striking a
/// few out, moves the count for minutes at a time without the overlay changing.
pub const SELECTIVE_STORER_HOLD: Duration = Duration::from_secs(15 * 60);

/// A key we are one of this many closest nodes to is taken however full the
/// store is, though it may be trimmed again.
///
/// A full store refuses keys by their distance from us, which cannot say
/// whether anyone else is nearer: in a thin part of the keyspace a node may be
/// the closest there is to a key a long way off. A quarter of a replica set is
/// enough copies to outlast ordinary churn until replication repairs them.
const KEPT_WHILE_FULL: usize = K_BUCKET_SIZE / 4;

/// Whether this node is a selective storer, with hysteresis. See
/// [`SELECTIVE_STORER_ON_CONTACTS`].
#[derive(Debug, Clone, Copy, Default)]
struct SelectiveStorerGate {
    on: bool,
    /// Since when the verified count has continuously argued for the other
    /// state, or `None` while it agrees with the current one.
    contrary_since: Option<Instant>,
    /// When the first count was folded in, which is when the join began.
    first_noted: Option<Instant>,
    /// Whether the switch has changed state since then.
    ever_switched: bool,
}

impl SelectiveStorerGate {
    /// Fold in the current verified count. Returns whether the state changed.
    ///
    /// The hold is waived once: a join that reaches the on-threshold within one
    /// hold of starting switches at once. A count climbing from zero has no
    /// earlier state to flap against, and holding it would leave a node
    /// restarted into a large overlay with replication paused and the loose
    /// shares on for a quarter of an hour after every launch.
    fn note(&mut self, verified: usize, now: Instant) -> bool {
        let first_noted = *self.first_noted.get_or_insert(now);
        let wants_on = if self.on {
            verified >= SELECTIVE_STORER_OFF_CONTACTS
        } else {
            verified >= SELECTIVE_STORER_ON_CONTACTS
        };
        if wants_on == self.on {
            self.contrary_since = None;
            return false;
        }
        let joining = !self.ever_switched
            && now.saturating_duration_since(first_noted) < SELECTIVE_STORER_HOLD;
        let since = *self.contrary_since.get_or_insert(now);
        if !(wants_on && joining) && now.saturating_duration_since(since) < SELECTIVE_STORER_HOLD {
            return false;
        }
        self.on = wants_on;
        self.contrary_since = None;
        self.ever_switched = true;
        true
    }
}

/// What the engine produced from one inbound DHT frame.
#[derive(Default)]
pub struct DhtInbound {
    /// Signed DHT frames to encrypt and send back to the sender
    /// (e.g. a `PONG` answering a `PING`, or a `FOUND_NODE` answering a
    /// `FIND_NODE`). Already wire-encoded.
    pub responses: Vec<Vec<u8>>,
    /// The frame was a `PING` we answered.
    pub ping_received: bool,
    /// The frame was a `PONG`.
    pub pong_received: bool,
    /// For a `PONG`, the `request_id` it answered (so the caller can
    /// resolve a pending-ping waiter and compute RTT).
    pub pong_request_id: Option<u32>,
    /// Observed address echoed in a `PONG` payload (slice 19), if present.
    pub pong_observed: Option<SocketAddr>,
    /// The frame was a `FIND_NODE` we answered with a `FOUND_NODE`.
    pub find_node_received: bool,
    /// For a `FOUND_NODE`, the `request_id` it answered plus the
    /// contacts it carried (so the caller can resolve a pending
    /// find-node waiter). The contacts are not merged into the routing
    /// table; see [`EmberDht::merge_gossip_reply`].
    pub found_node: Option<(u32, Vec<EmberContact>)>,
    /// The verified node ID of the frame's sender (present whenever the
    /// frame decoded — the signature/identity binding has passed). The
    /// caller uses it to correlate a `FOUND_NODE` against an in-flight
    /// iterative-lookup query.
    pub sender_id: Option<EmberNodeId>,
    /// The frame was a `STORE_RECORD` whose signed record we accepted
    /// into the local store (a `STORE_ACK` rides in `responses`).
    pub stored_record: bool,
    /// The frame was a `FIND_VALUE` we answered (with `FOUND_VALUE` if we
    /// held a record, else `FOUND_NODE` with the closest contacts).
    pub find_value_received: bool,
    /// True when that `FIND_VALUE` was answered with `FOUND_VALUE` (hit).
    pub find_value_hit: bool,
    /// Live matching records past the window the `FOUND_VALUE` served.
    ///
    /// Non-zero means this node holds more under the key than one answer can
    /// carry, and the reply said so: the searcher can page through the rest.
    /// Kept as a counter because it is the only view of how far the datagram
    /// ceiling actually binds on real keys.
    pub find_value_withheld: u16,
    /// The frame was a `STORE_ACK`; the `request_id` it answered (so the
    /// caller can resolve the matching publish query).
    pub store_ack_request_id: Option<u32>,
    /// The frame was a `STORE_BATCH_ACK`: `(request_id, accepted bitmap)`.
    pub store_batch_ack: Option<(u32, u64)>,
    /// That ack's per-record refusal codes (see [`messages::store_refusal_at`]),
    /// empty when the storer sent none.
    pub store_batch_ack_reasons: Vec<u8>,
    /// The frame was a `STORE_OFFER` we answered.
    pub store_offer_received: bool,
    /// The frame was a `STORE_OFFER_ACK`: `(request_id, wanted bitmap)`.
    pub store_offer_ack: Option<(u32, u64)>,
    /// How many records an inbound `STORE_BATCH` contributed to our store.
    pub batch_records_stored: u16,
    /// For a `FOUND_VALUE`, the page it carried.
    pub found_value: Option<FoundValuePage>,
    /// The frame was an `ANNOUNCE_PEER` we answered with a `PEER_LIST`.
    pub announce_peer_received: bool,
    /// For a `PEER_LIST`, the `request_id` it answered plus the contacts
    /// it carried (merged only by [`EmberDht::merge_gossip_reply`]).
    pub peer_list: Option<(u32, Vec<EmberContact>)>,
    /// Unverified contacts carried on `ANNOUNCE_PEER` / `PEER_LIST` /
    /// `FOUND_NODE`. An announce's are already offered to the public table,
    /// the replies' only once the caller merges them; the caller may also
    /// keep LAN/CGNAT ones in the session map and ping them now rather than
    /// waiting for the next maintenance tick.
    pub gossip_leads: Vec<EmberContact>,
    /// Of those, how many were peers we did not already hold and the table
    /// accepted.
    pub gossip_new: u32,
    /// Of those, how many were peers we did not already hold and the table
    /// turned away (IP policy, diversity caps, a full bucket).
    ///
    /// Split from `gossip_new` because a table that will not grow has three
    /// very different explanations — nobody is telling us anything, they are
    /// telling us only what we already have, or we are refusing what they
    /// send — and the totals alone cannot separate them.
    pub gossip_refused: u32,
    /// We learned (added) a new contact from this frame's signed sender.
    pub learned_contact: bool,
    /// The signed sender as a contact, even when the routing table refused
    /// the address (LAN while `block_private_ips` is on). The network loop
    /// keeps firsthand eD2K-session peers so FIND_VALUE can still ask them.
    pub sender_contact: Option<EmberContact>,
    /// Full-bucket liveness checks the caller should perform: each is the
    /// current oldest contact `(addr, node_id, noise_pub)` of a bucket that
    /// just rejected a newcomer into its replacement cache. The caller pings
    /// the contact and, if it stays silent, calls
    /// [`EmberDht::evict_contact`] to promote the cached newcomer
    /// (Kademlia's least-recently-seen eviction rule).
    pub ping_oldest: Vec<(SocketAddr, EmberNodeId, [u8; 32])>,
    /// Decode / signature / identity-binding failure. The caller should
    /// drop the frame; the string is for debug logging only.
    pub error: Option<String>,
    /// The frame's version byte is outside this build's supported range.
    /// Distinct from `error` so the caller can count "peer we cannot speak to"
    /// separately from a malformed payload.
    pub version_mismatch: Option<u8>,
    /// A STORE record repeated a publisher signature we accepted inside the
    /// replay window (slice 14), and we still hold that record. Not a refusal:
    /// it is acknowledged like a fresh store, because it is already placed;
    /// this marks only that no new work was done.
    pub store_replay_rejected: bool,
    /// A verified `PROXY_STORE` the caller should fan out via the normal
    /// publish driver (buddy-assisted firewalled source publish).
    /// Carries the wire `request_id` so the caller can ACK only after
    /// `start_publish_to` succeeds.
    pub proxy_store_forward: Option<(u32, SignedRecord)>,
    /// Authenticated channel gossip body (`MSG_CHANNEL_MSG`). The DHT
    /// frame is already bound to `sender_id`; the body is AEAD under the
    /// channel content key and is handled by the network task.
    pub channel_msg: Option<Vec<u8>>,
    /// Overlay relay envelope (`MSG_CHANNEL_RELAY`).
    pub channel_relay: Option<Vec<u8>>,
    /// A verified `CALLBACK_REQ` the caller should encrypt and send to this
    /// publisher (addr, noise_pub, already-signed CALLBACK frame).
    pub callback_forward: Option<(SocketAddr, [u8; 32], Vec<u8>)>,
    /// We are the firewalled publisher; connect-and-serve this searcher.
    pub callback_connect: Option<CallbackConnect>,
    /// A `PROXY_STORE_ACK` matched a request we sent (`request_id`), so this
    /// sender is now a trusted callback buddy for that file.
    pub proxy_store_ack: Option<u32>,
    /// A candidate buddy endorsed its own endpoint for us and we cached it, so
    /// firewalled source publish can now name it.
    pub buddy_endorsed: bool,
}

/// One page of a `FOUND_VALUE`.
///
/// The two positions are what let a searcher walk a key that holds more records
/// than a datagram can carry. Both are the responder's claim about its own
/// store, so a searcher must treat them as hints: require `next_position` to be
/// strictly past what it asked for before following up, and bound the number of
/// follow-ups regardless of what `total_available` says.
#[derive(Debug, Clone)]
pub struct FoundValuePage {
    /// The `request_id` this answered, so the caller can resolve the query.
    pub request_id: u32,
    /// Raw, still publisher-signed record blobs.
    pub records: Vec<Vec<u8>>,
    /// Offset to ask for to continue past this page.
    pub next_position: u16,
    /// Live records the responder claims to hold for the query.
    pub total_available: u16,
}

impl FoundValuePage {
    /// Whether the responder claims records past this page.
    pub fn has_more(&self) -> bool {
        self.next_position < self.total_available
    }
}

/// Destination a firewalled publisher should dial after a buddy-relayed
/// `CALLBACK`. The network loop applies the live IP-filter / ban gates
/// before handing it to the upload listener's connect-and-serve path.
///
/// `file_hash` is the source the searcher asked for (already bound by the
/// PROXY_STORE grant + token). The drain logs it; it is not a push-grant.
#[derive(Debug, Clone)]
pub struct CallbackConnect {
    pub dest_ip: Ipv4Addr,
    pub dest_port: u16,
    pub file_hash: [u8; 16],
    pub crypt_options: u8,
    pub user_hash: Option<[u8; 16]>,
}

struct CallbackClient {
    addr: SocketAddr,
    noise_pub: [u8; 32],
    last_seen: Instant,
    /// Files we actually proxied for this publisher, and the token its signed
    /// trailer named for each. A `CALLBACK_REQ` is bounced only when it matches
    /// an entry here.
    ///
    /// Without it the only question asked was whether the publisher had ever
    /// used us, so any peer holding a Noise session could name a file we never
    /// carried — or a token we never published — and still have us wake the
    /// publisher with a frame it was always going to refuse. The token is
    /// derived from the publisher's signing key (`callback_token`), so we
    /// cannot compute it; we can only remember the one it asked us to relay,
    /// which is exactly what the searcher copies out of the record. It is no
    /// secret: anyone who looked the record up holds it, so it shows the asker
    /// read the record and nothing about who the asker is.
    ///
    /// Keyed by file hash, holding that file's token and when we last proxied
    /// it, so the per-client cap can drop the stalest file rather than an
    /// arbitrary one.
    files: HashMap<[u8; 16], ([u8; 16], Instant)>,
}

/// What happened to one record offered to the local store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreOutcome {
    Stored,
    /// The same publisher signature arrived again inside the replay window.
    Replay,
    /// Failed verification, key binding, anti-reflection, the creation-date
    /// window, proximity, or a store capacity limit — which one, for the ack.
    Rejected(StoreRefusal),
}

/// Which limit refused a record the store turned away, read from which of its
/// refusal counters moved across the call.
///
/// The store keeps those counters per cause already, so this asks them rather
/// than threading a reason through every return in it. A refusal that moved
/// none of them — a budget eviction declining the newcomer — is
/// [`StoreRefusal::Other`], which a publisher treats as worth a retry.
fn store_refusal_between(before: StoreRejectStats, after: StoreRejectStats) -> StoreRefusal {
    if after.publisher_cap > before.publisher_cap {
        StoreRefusal::PublisherFull
    } else if after.per_key_cap > before.per_key_cap || after.source_ip_cap > before.source_ip_cap {
        StoreRefusal::KeyFull
    } else if after.key_cap > before.key_cap {
        StoreRefusal::StoreFull
    } else if after.timestamp > before.timestamp {
        StoreRefusal::Stale
    } else if after.signature > before.signature || after.unparseable > before.unparseable {
        StoreRefusal::Invalid
    } else {
        StoreRefusal::Other
    }
}

/// Owns our DHT identity, routing table, and local record store, and
/// turns inbound frames into routing/store updates plus signed replies.
pub struct EmberDht {
    signing_key: SigningKey,
    local_id: EmberNodeId,
    routing: RoutingTable,
    /// Signed key→records store this node serves to `FIND_VALUE`
    /// queries (it is one of the k closest to those keys).
    store: DhtStore,
    /// Monotonic request-id source for outbound requests. Wraps,
    /// skipping 0 so a live waiter can never key on the sentinel.
    next_request_id: u32,
    /// Recently-seen STORE signatures (`blake3(publisher||sig)` → time)
    /// for slice-14 replay collapse.
    store_sig_seen: HashMap<[u8; 32], Instant>,
    /// Insertion order of `store_sig_seen`, so evicting at capacity is O(1)
    /// instead of a `min_by_key` over the whole cache on every store — work an
    /// attacker could buy per record simply by keeping the cache full. Entries
    /// the TTL sweep removed linger here until the sweep prunes them too, so a
    /// pop skips ids the map no longer holds.
    store_sig_order: VecDeque<[u8; 32]>,
    /// Ceiling on `store_sig_seen`. A field rather than a constant so the
    /// eviction order can be exercised without signing 50,000 records.
    store_sig_cache_max: usize,
    /// When `store_sig_seen` was last swept, so the scan runs on a schedule
    /// rather than once per record of every oversized batch.
    store_sig_swept_at: Option<Instant>,
    /// Our files withdrawn lately, and when: other nodes still hold their
    /// records and would hand them back.
    withdrawn_files: HashMap<[u8; 16], i64>,
    /// The last [`Self::store_totals`], and when they were counted.
    store_totals: Option<(Instant, StoreTotals)>,
    /// When we accepted each recent `PROXY_STORE` forward, who asked for it and
    /// from which address, oldest first. [`Self::accept_proxy_forward`] admits
    /// at most [`MAX_PROXY_FORWARDS_IN_FLIGHT`] per [`PROXY_FORWARD_INFLIGHT`]
    /// and prunes past [`PROXY_FORWARD_WINDOW`], which bounds the queue without
    /// a separate size cap.
    proxy_forwards: VecDeque<(Instant, EmberNodeId, IpAddr)>,
    /// Publishers we recently `PROXY_STORE`d for, so a `CALLBACK_REQ` can
    /// still find them after the proxy fan-out has finished.
    callback_clients: HashMap<EmberNodeId, CallbackClient>,
    /// HighID contacts that *accepted* `PROXY_STORE` for us (`PROXY_STORE_ACK`
    /// with the request id we sent). A `CALLBACK` is accepted only from one
    /// of these, so a random DHT peer cannot tell us to connect to an
    /// arbitrary address, and a contact we merely transmitted to cannot
    /// either.
    our_proxy_buddies: HashMap<EmberNodeId, Instant>,
    /// `PROXY_STORE` request ids still waiting for an ACK, keyed by buddy.
    /// Each entry is `(request_id, file_hash, sent_at)`.
    pending_proxy_asks: HashMap<EmberNodeId, Vec<(u32, [u8; 16], Instant)>>,
    /// Files a buddy ACKed `PROXY_STORE` for. `CALLBACK` is accepted only
    /// for one of these, so an ACKed buddy cannot aim connect-back for an
    /// arbitrary file_hash.
    proxy_file_grants: HashMap<(EmberNodeId, [u8; 16]), Instant>,
    /// Every `proxy_file_grants` entry with its grant time, ordered by that
    /// time, so expiry and the cap only ever pop from the front. A pair whose
    /// time the map no longer holds is a grant since renewed, and is skipped.
    proxy_grant_order: VecDeque<((EmberNodeId, [u8; 16]), Instant)>,
    /// Recent `CALLBACK_REQ`s we bounced, for the per-searcher and per-address
    /// budgets.
    callback_forwards: VecDeque<(Instant, EmberNodeId, IpAddr)>,
    /// Recent `CALLBACK`s we honoured with a connect-back, per buddy.
    callback_connects: VecDeque<(Instant, EmberNodeId, IpAddr)>,
    /// Inbound STORE records refused before they reached the store: the
    /// body did not parse, a channel record was malformed, the DHT key did
    /// not match the record's own content key, or the publisher signature did
    /// not verify.
    ///
    /// The signature is checked after every structural and binding rule and
    /// after the store's creation-date window, so a forged record that also
    /// breaks one of those is counted under that rule — here for the key and
    /// channel rules, in `store_reject_source_ip` or the store's `timestamp`
    /// for the others — without ever being verified.
    store_reject_verify: u64,
    /// Source records whose declared IP did not match the Noise sender
    /// (anti-reflection), excluding firewalled sources.
    store_reject_source_ip: u64,
    /// STORE records for keys this node is not close enough to hold, once
    /// the routing table is large enough to be selective.
    store_reject_proximity: u64,
    /// Verified inbound keyword records whose key no word in their own signed
    /// name hashes to. Counted, never enforced — see `accept_record`.
    keyword_key_off_name: u64,
    /// Inbound records of a type this build does not know that we stored.
    /// Counted, never refused — see `accept_record`.
    unknown_record_types_stored: u64,
    /// Calls to [`Self::verify_inbound_record`], so tests can show which
    /// refusals were decided without an Ed25519 check.
    #[cfg(test)]
    inbound_record_verifications: u64,
    /// The wire-version range each peer has told us it can decode, learned from
    /// the block on a signed `PING` or `PONG`.
    ///
    /// Held here rather than on [`EmberContact`] because it is neither wire nor
    /// persisted state: a contact is encoded into `FOUND_NODE` and written to
    /// `nodes_ember.dat`, and a peer's range is worth exactly as much as the
    /// session it was proved on. Relearned in one maintenance ping if we forget
    /// it, which is also why nothing here needs to survive a restart.
    peer_versions: HashMap<EmberNodeId, VersionRange>,
    /// Contacts that have answered a request of ours, with when they last did.
    ///
    /// A contact's `last_seen` moves on any signed frame, so a peer behind a
    /// NAT that only ever pings us looks exactly as alive as one that can be
    /// reached, and we used to hand it to third parties who cannot reach it.
    /// An answer is the nearest thing to KAD's correlated response, which is
    /// why only the network loop, holding the requests, may record one: a
    /// reply-shaped frame nobody asked for costs its sender nothing. Bounded
    /// and pruned the same way as [`Self::peer_versions`], and read as lapsed
    /// after [`ANSWERED_TTL`].
    answered: HashMap<EmberNodeId, Instant>,
    /// Noise static we currently advertise. A `PROXY_STORE` trailer must
    /// name this key, otherwise a firewalled publisher can steer every
    /// searcher's `CALLBACK_REQ` at someone else.
    local_noise_pub: [u8; 32],
    /// Public IPv4 we currently advertise as a source buddy. Unspecified
    /// until STUN/KAD/eD2K gives us one.
    local_contact_ip: Ipv4Addr,
    /// UDP port we currently advertise as a source buddy.
    local_contact_udp: u16,
    /// Endorsements candidate buddies have signed for us, keyed by their node
    /// ID. A firewalled publisher may only name a buddy it holds one of. Each is
    /// paired with the order we absorbed it in so the cap can evict by
    /// something the sender does not choose. See
    /// [`EmberDht::absorb_buddy_endorsement`].
    buddy_endorsements: HashMap<EmberNodeId, (BuddyEndorsement, u64)>,
    /// Monotonic counter feeding the `u64` above.
    buddy_endorsement_seq: u64,
    /// `BUDDY_ENDORSE_REQ`s we have sent and not yet had answered, with the
    /// request id each carried, so a tick that runs every few seconds does not
    /// re-ask a silent candidate on every pass, and so only the answer to an ask
    /// is absorbed.
    buddy_endorse_asked: HashMap<EmberNodeId, (Instant, u32)>,
    /// Publishers we endorsed ourselves to, with the address each asked from
    /// and when, for [`MAX_ENDORSED_PER_ADDR`] and [`MAX_ENDORSED_PER_SUBNET`].
    endorsed: HashMap<EmberNodeId, (IpAddr, Instant)>,
    /// Whether we replicate onward and apply the filtered shares. See
    /// [`SELECTIVE_STORER_ON_CONTACTS`].
    selective_storer: SelectiveStorerGate,
    /// What our `PING`s and `PONG`s say about our own UDP port, as the network
    /// loop last concluded. `None` until a check has.
    advertised_reach: Option<UdpReach>,
    /// What each peer last said about its own UDP port. Held, bounded and
    /// pruned exactly as [`Self::peer_versions`] is.
    peer_reach: HashMap<EmberNodeId, UdpReach>,
    /// Records a minute we accept from one sender, as our `PING`s, `PONG`s
    /// and `STORE_BATCH_ACK`s state it. `None` until the network loop has set
    /// it from the STORE gate's tier.
    advertised_store_budget: Option<u16>,
    /// What each peer last said it accepts from us a minute. Held, bounded and
    /// pruned as [`Self::peer_reach`] is.
    peer_store_budget: HashMap<EmberNodeId, u16>,
    /// Whether our `PING`s and `PONG`s say we answer `STORE_OFFER`.
    answers_store_offers: bool,
    /// Peers whose last `PING` or `PONG` said they answer `STORE_OFFER`.
    /// Held, bounded and pruned as [`Self::peer_reach`] is.
    peer_store_offers: HashSet<EmberNodeId>,
    /// Buddies a lookup went out for, and where each was heard from since. See
    /// [`Self::seek_buddy`].
    sought_buddies: HashMap<EmberNodeId, SoughtBuddy>,
}

/// A buddy named by a firewalled source record that our table did not hold.
struct SoughtBuddy {
    /// When it was last looked for or heard from.
    at: Instant,
    /// The address it last sent us a signed frame from, and the Noise key of
    /// the session that carried it.
    heard: Option<(SocketAddr, [u8; 32])>,
}

/// How long a buddy we looked for is remembered after its last frame. Past the
/// nine minutes a download's callback retries run, and well under the two hours
/// the table keeps a verified contact it has not heard from.
const SOUGHT_BUDDY_TTL: Duration = Duration::from_secs(30 * 60);
/// Buddies remembered at once; past it the least recently heard goes.
const MAX_SOUGHT_BUDDIES: usize = 64;

/// A candidate buddy's signed statement of its own endpoint, issued to us.
///
/// The publisher copies this verbatim into a source trailer. Nothing here is
/// the publisher's observation of the buddy — the buddy authored all of it,
/// which is exactly why a searcher can trust the endpoint without knowing the
/// buddy itself.
#[derive(Debug, Clone, Copy)]
pub struct BuddyEndorsement {
    /// The buddy's Ed25519 identity key, taken from the authenticated frame
    /// that carried the endorsement (`decode_message` has already bound it to
    /// the sender's node ID).
    pub ed25519_pub: [u8; 32],
    pub ip: Ipv4Addr,
    pub udp_port: u16,
    pub noise_pub: [u8; 32],
    pub expires_at: i64,
    pub signature: [u8; 64],
}

impl BuddyEndorsement {
    /// The trailer form of this endorsement.
    pub fn as_source_buddy(&self) -> SourceBuddy {
        SourceBuddy {
            ip: self.ip,
            udp_port: self.udp_port,
            noise_pub: self.noise_pub,
            ed25519_pub: self.ed25519_pub,
            endorsed_until: self.expires_at,
            endorsement: self.signature,
        }
    }
}

impl EmberDht {
    /// Build the engine from our persistent Ed25519 secret key
    /// (`NodeIdentity::ed25519_secret_key`). Our node ID is
    /// `BLAKE3(ed25519_pub)[..16]`, identical to the `ember_hash`, so
    /// every Ember subsystem agrees on who we are.
    /// `noise_public_key` is our own Noise static key. Every outbound frame is
    /// signed over it and every inbound frame is verified against the session's
    /// peer key, so it has to be right from the first frame — it used to be
    /// filled in later by `set_advertised_buddy` and default to zero, which
    /// would now mean signing against a key no peer will check us with.
    pub fn new(
        ed25519_secret_key: [u8; 32],
        noise_public_key: [u8; 32],
        block_private_ips: bool,
    ) -> Self {
        let signing_key = crypto::signing_key_from_bytes(&ed25519_secret_key);
        let local_id = EmberNodeId(crypto::node_id_from_public_key(
            &signing_key.verifying_key(),
        ));
        let mut store = DhtStore::new();
        // The store ranks records by how responsible we are for their key
        // when it has to free space.
        store.set_local_id(local_id);
        // And it holds our own records to a different standard than a remote
        // publisher's — see `DhtStore::set_local_publisher_key`.
        store.set_local_publisher_key(signing_key.verifying_key().to_bytes());
        // In step with the selective-storer switch from the start, which is off
        // until a join shows a larger overlay. Records restored from disk are
        // admitted before any frame has synced the two.
        store.set_responsibility_filtered(SelectiveStorerGate::default().on);
        Self {
            routing: RoutingTable::new(local_id, block_private_ips),
            store,
            signing_key,
            local_id,
            // Random rather than 1. A counter's *next* value is guessable from
            // any observed frame whatever it starts at, so this does not hide
            // that; what a fixed start leaked was the absolute count — every
            // frame announced how many we had sent since launch, which is an
            // uptime and activity oracle any peer could read. Correlation only
            // needs local uniqueness, which a random start preserves.
            next_request_id: rand::random::<u32>().max(1),
            store_sig_seen: HashMap::new(),
            store_sig_order: VecDeque::new(),
            store_sig_cache_max: MAX_STORE_SIG_CACHE,
            store_sig_swept_at: None,
            withdrawn_files: HashMap::new(),
            store_totals: None,
            proxy_forwards: VecDeque::new(),
            callback_clients: HashMap::new(),
            our_proxy_buddies: HashMap::new(),
            pending_proxy_asks: HashMap::new(),
            proxy_file_grants: HashMap::new(),
            proxy_grant_order: VecDeque::new(),
            callback_forwards: VecDeque::new(),
            callback_connects: VecDeque::new(),
            store_reject_verify: 0,
            store_reject_source_ip: 0,
            store_reject_proximity: 0,
            keyword_key_off_name: 0,
            unknown_record_types_stored: 0,
            #[cfg(test)]
            inbound_record_verifications: 0,
            peer_versions: HashMap::new(),
            answered: HashMap::new(),
            local_noise_pub: noise_public_key,
            local_contact_ip: Ipv4Addr::UNSPECIFIED,
            local_contact_udp: 0,
            buddy_endorsements: HashMap::new(),
            buddy_endorsement_seq: 0,
            buddy_endorse_asked: HashMap::new(),
            endorsed: HashMap::new(),
            selective_storer: SelectiveStorerGate::default(),
            advertised_reach: None,
            peer_reach: HashMap::new(),
            advertised_store_budget: None,
            peer_store_budget: HashMap::new(),
            answers_store_offers: true,
            peer_store_offers: HashSet::new(),
            sought_buddies: HashMap::new(),
        }
    }

    /// Update the endpoint `PROXY_STORE` trailers must name for us to accept.
    pub fn set_advertised_buddy(&mut self, noise_pub: [u8; 32], ip: Ipv4Addr, udp_port: u16) {
        self.local_noise_pub = noise_pub;
        self.local_contact_ip = ip;
        self.local_contact_udp = udp_port;
    }

    /// Whether we have a reachable endpoint to offer as someone's buddy.
    ///
    /// This used to be inferred from `local_noise_pub` still being all zeroes,
    /// which worked only while that field was filled in by
    /// [`Self::set_advertised_buddy`] and nothing else. It is now our real Noise
    /// static key from construction — every frame signature binds to it — so the
    /// zero test would never fire again and we would claim to be a usable buddy
    /// having never been told where we are reachable. The endpoint is the honest
    /// signal, and it is what `sign_buddy_endorsement` already required.
    fn advertises_buddy_endpoint(&self) -> bool {
        self.local_contact_udp != 0
            && !self.local_contact_ip.is_unspecified()
            && !crate::security::is_special_use_v4(self.local_contact_ip)
    }

    /// Sign our own endpoint as `publisher`'s buddy, so `publisher` can name us
    /// in a source trailer and any searcher can verify it without knowing us.
    ///
    /// We sign the endpoint *we* believe is ours, never one the requester
    /// supplied — that is the whole point. `None` while we have no routable
    /// endpoint to offer, which is the honest answer: a node that cannot say
    /// where it is reachable is not a usable buddy.
    fn sign_buddy_endorsement(
        &self,
        publisher: EmberNodeId,
        now: i64,
    ) -> Option<(i64, [u8; 64])> {
        if !self.advertises_buddy_endpoint() {
            return None;
        }
        let candidate = SourceBuddy {
            ip: self.local_contact_ip,
            udp_port: self.local_contact_udp,
            noise_pub: self.local_noise_pub,
            ed25519_pub: self.signing_key.verifying_key().to_bytes(),
            endorsed_until: 0,
            endorsement: [0u8; 64],
        };
        if !candidate.is_routable() {
            return None;
        }
        let expires_at = now.saturating_add(BUDDY_ENDORSEMENT_TTL_SECS);
        let signed = super::publish::buddy_endorsement_signing_bytes(
            self.local_contact_ip,
            self.local_contact_udp,
            &self.local_noise_pub,
            &publisher.0,
            expires_at,
        );
        Some((expires_at, crypto::sign(&self.signing_key, &signed)))
    }

    /// Whether to endorse ourselves to `publisher`, asking from `from`, noting
    /// it if so. One we endorsed before is endorsed again from wherever it
    /// asks now, as long as that address and /24 have room for it.
    fn admit_endorsement(&mut self, publisher: EmberNodeId, from: IpAddr, now: Instant) -> bool {
        let ttl = Duration::from_secs(BUDDY_ENDORSEMENT_TTL_SECS as u64);
        self.endorsed
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < ttl);
        let subnet = super::subnet_key_of(from);
        let (mut from_addr, mut from_subnet) = (0usize, 0usize);
        for (id, (ip, _)) in &self.endorsed {
            if *id == publisher {
                continue;
            }
            from_addr += usize::from(*ip == from);
            from_subnet += usize::from(super::subnet_key_of(*ip) == subnet);
        }
        if from_addr >= MAX_ENDORSED_PER_ADDR || from_subnet >= MAX_ENDORSED_PER_SUBNET {
            return false;
        }
        if self.endorsed.len() >= MAX_ENDORSED_TRACKED && !self.endorsed.contains_key(&publisher) {
            if let Some(oldest) = self
                .endorsed
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(id, _)| *id)
            {
                self.endorsed.remove(&oldest);
            }
        }
        self.endorsed.insert(publisher, (from, now));
        true
    }

    /// Ask `buddy` to endorse its own endpoint for us, unless we asked
    /// recently. `None` means "already asked, wait".
    pub fn build_buddy_endorse_req(
        &mut self,
        buddy: EmberNodeId,
        now: Instant,
    ) -> Option<(u32, Vec<u8>)> {
        if self
            .buddy_endorse_asked
            .get(&buddy)
            .is_some_and(|(at, _)| now.saturating_duration_since(*at) < BUDDY_ENDORSE_REASK)
        {
            return None;
        }
        self.buddy_endorse_asked
            .retain(|_, (at, _)| now.saturating_duration_since(*at) < BUDDY_ENDORSE_REASK);
        if self.buddy_endorse_asked.len() >= MAX_BUDDY_ENDORSE_ASKED {
            if let Some(oldest) = self
                .buddy_endorse_asked
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(id, _)| *id)
            {
                self.buddy_endorse_asked.remove(&oldest);
            }
        }
        let request_id = self.next_request_id();
        self.buddy_endorse_asked.insert(buddy, (now, request_id));
        let msg = messages::build_buddy_endorse_req(self.local_id, request_id);
        Some((
            request_id,
            messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub),
        ))
    }

    /// A live endorsement `buddy` signed for us, if we hold one.
    ///
    /// This is the gate on naming a buddy at all: without an endorsement the
    /// publisher has nothing a searcher would accept, so it must wait rather
    /// than publish a trailer every searcher will park.
    pub fn buddy_endorsement(&self, buddy: &EmberNodeId, now: i64) -> Option<BuddyEndorsement> {
        self.buddy_endorsements
            .get(buddy)
            .map(|(endorsement, _)| *endorsement)
            .filter(|e| e.expires_at > now)
    }

    /// Drop endorsements that have lapsed.
    pub fn prune_buddy_endorsements(&mut self, now: i64) {
        self.buddy_endorsements
            .retain(|_, (e, _)| e.expires_at > now);
    }

    /// Absorb an endorsement a candidate buddy signed for us.
    ///
    /// Verified against the same predicate a searcher will apply, so we never
    /// cache something we would go on to publish and have every searcher
    /// reject. Refusing an endorsement bound to anyone but us is what stops a
    /// peer replaying one it lifted from another publisher's record.
    ///
    /// Only the answer to a `BUDDY_ENDORSE_REQ` we sent that buddy is taken,
    /// matched on its request id. The table is small and evicts by insertion
    /// order, and one Noise session can sign frames under any number of node
    /// IDs, so an unasked endorsement would let one peer flush every one we
    /// had asked for — and holding one is the only way a firewalled node may
    /// publish a source record at all.
    fn absorb_buddy_endorsement(
        &mut self,
        buddy: EmberNodeId,
        request_id: u32,
        ed25519_pub: [u8; 32],
        ip: Ipv4Addr,
        udp_port: u16,
        noise_pub: [u8; 32],
        session_noise_pub: [u8; 32],
        expires_at: i64,
        signature: [u8; 64],
        now: i64,
    ) -> bool {
        if !self
            .buddy_endorse_asked
            .get(&buddy)
            .is_some_and(|(_, asked)| *asked == request_id)
        {
            return false;
        }
        let endorsement = BuddyEndorsement {
            ed25519_pub,
            ip,
            udp_port,
            noise_pub,
            expires_at,
            signature,
        };
        // The signing key must be the one the frame was attributed to, or the
        // trailer would name a node ID whose key cannot verify the signature.
        if crypto::node_id_from_ed25519_bytes(&ed25519_pub) != Some(buddy.0) {
            return false;
        }
        // The Noise key the endorsement advertises must be the one this session
        // is actually encrypted to. `sign_buddy_endorsement` always signs
        // `local_noise_pub`, so an honest buddy cannot produce a mismatch —
        // only a peer naming a key it does not hold can, and we would publish
        // that key in every source record for the endorsement's whole six-hour
        // life. Searchers do corroborate the endpoint against a verified
        // contact before dialling it, so this is not the only guard; it is the
        // cheap one, and it fails at the point where we can still choose a
        // different buddy instead of at every searcher.
        if noise_pub != session_noise_pub {
            return false;
        }
        // `endorsement_covers` only rejects an expiry in the past. Nothing
        // bounded it from above, and `expires_at` arrives as a raw i64 off the
        // wire — so `i64::MAX` was accepted, never lapsed under the retain
        // below, and, because the cap evicts the *soonest*-expiring entry,
        // outranked every honest six-hour endorsement forever. Sixteen cheap
        // identities could fill this table permanently and evict each honest
        // reply with one datagram, which stops a firewalled or LowID node
        // naming a buddy at all — and that is the sole gate on publishing any
        // Ember source record, so its shares simply stop being findable.
        //
        // `sign_buddy_endorsement` never signs longer than the TTL, so this
        // rejects nothing an honest buddy can produce. The skew allowance is
        // for the signer's clock, not for the value's benefit.
        const ENDORSEMENT_CLOCK_SKEW_SECS: i64 = 300;
        if expires_at > now.saturating_add(BUDDY_ENDORSEMENT_TTL_SECS + ENDORSEMENT_CLOCK_SKEW_SECS)
        {
            return false;
        }
        if !endorsement
            .as_source_buddy()
            .endorsement_covers(&self.local_id.0, now)
        {
            return false;
        }
        self.buddy_endorsements
            .retain(|_, (e, _)| e.expires_at > now);
        if self.buddy_endorsements.len() >= MAX_BUDDY_ENDORSEMENTS
            && !self.buddy_endorsements.contains_key(&buddy)
        {
            // Evict the endorsement we have held longest, not the one expiring
            // soonest. Expiry order is attacker-chosen — a peer sets its own
            // `expires_at` — so using it as the eviction key let a newcomer
            // displace an endorsement we had just asked for and received.
            // Insertion order is ours.
            if let Some(oldest) = self
                .buddy_endorsements
                .iter()
                .min_by_key(|(_, (_, seq))| *seq)
                .map(|(id, _)| *id)
            {
                self.buddy_endorsements.remove(&oldest);
            }
        }
        self.buddy_endorse_asked.remove(&buddy);
        self.buddy_endorsement_seq = self.buddy_endorsement_seq.wrapping_add(1);
        self.buddy_endorsements
            .insert(buddy, (endorsement, self.buddy_endorsement_seq));
        true
    }

    /// Whether a firewalled source record's signed trailer names **this** node.
    ///
    /// The strong form is our own endorsement: the trailer must carry a
    /// signature we made, over the endpoint we published, bound to this
    /// publisher and still live. That is a complete consent check — a
    /// publisher cannot name us without having asked, and cannot name us at an
    /// endpoint we did not choose.
    ///
    /// An endorsement is now required, where a trailer naming only our Noise
    /// static used to be enough.
    ///
    /// That fallback existed for publishers whose build predated the
    /// endorsement, and it was never real consent: the Noise static is on every
    /// signed frame we send, so anyone who had ever heard from us could name us
    /// without asking. What it bought them was a replica, a fan-out to twenty
    /// k-closest nodes, and a `callback_clients` slot.
    ///
    /// It buys the honest case nothing any more, which is what makes removing
    /// it free rather than a trade. The endorsement trailer landed before
    /// [`super::EMBER_DHT_VERSION`] went to 4, so every peer that can complete a
    /// frame exchange with us also speaks endorsements — and no v4 searcher will
    /// dial an unendorsed record regardless, because
    /// [`super::publish::DiscoveredSource::takes_callback`] requires
    /// `has_identity()`. Proxying one therefore produced a record nobody could
    /// use, at our expense.
    ///
    /// A publisher pairing with us for the first time sends
    /// `BUDDY_ENDORSE_REQ` on the same tick as its first `PROXY_STORE`, so that
    /// first proxy is refused here. It costs one publish tick: answering the
    /// endorsement is not gated on the proxy budget, and absorbing it
    /// reschedules the publisher's source set, which then arrives endorsed.
    fn trailer_names_us(&self, contact: Option<&SourceContact>, publisher: EmberNodeId, now: i64) -> bool {
        let Some(sc) = contact else {
            return false;
        };
        let Some(buddy) = sc.buddy else {
            return false;
        };
        if !self.advertises_buddy_endpoint() || !buddy.is_routable() {
            return false;
        }
        // The endpoint has to be the one we advertise *now*, not merely one we
        // signed at some point. `endorsement_covers` proves our key signed it;
        // it says nothing about whether that address is still ours. After a
        // DHCP lease change, a port-mapping change or a Noise key rotation, a
        // publisher holding an endorsement issued before the change kept
        // passing here for the rest of its six-hour life — and we then spent a
        // proxy-forward slot, a publish slot, a local replica and a callback
        // slot fanning out a record naming an address that no longer resolves
        // to us, which every searcher refuses at `buddy_endpoint_corroborated`
        // and parks. Rejecting instead makes the publisher re-ask on the normal
        // endorsement cadence and get a trailer that works.
        buddy.ed25519_pub == self.signing_key.verifying_key().to_bytes()
            && buddy.ip == self.local_contact_ip
            && buddy.udp_port == self.local_contact_udp
            && buddy.noise_pub == self.local_noise_pub
            && buddy.endorsement_covers(&publisher.0, now)
    }

    /// Our 128-bit DHT node ID.
    pub fn local_id(&self) -> EmberNodeId {
        self.local_id
    }

    /// Our Ed25519 public key (peers need this to add us as a contact
    /// and to verify our signed frames).
    pub fn ed25519_public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Number of live contacts across all k-buckets.
    pub fn contact_count(&self) -> usize {
        self.routing.total_contacts()
    }

    /// Snapshot of every contact (for the dev panel / diagnostics).
    pub fn contacts(&self) -> Vec<EmberContact> {
        self.routing.all_contacts()
    }

    /// Contacts parked in a bucket's replacement cache rather than holding a
    /// slot. See [`RoutingTable::cached_contacts`].
    pub fn cached_contacts(&self) -> Vec<EmberContact> {
        self.routing.cached_contacts()
    }

    /// Borrow the routing table (read-only). The iterative-lookup driver
    /// uses it to seed a search's shortlist with our k closest contacts
    /// to the target.
    pub fn routing(&self) -> &RoutingTable {
        &self.routing
    }

    /// Purge contacts that have gone quiet, sparing any an in-flight search
    /// still needs. See [`RoutingTable::remove_stale`].
    pub fn remove_stale_contacts(
        &mut self,
        now: i64,
        max_age_secs: i64,
        in_use: &std::collections::HashSet<EmberNodeId>,
    ) -> usize {
        self.routing.remove_stale(now, max_age_secs, in_use)
    }

    /// Look up a contact by node ID.
    pub fn contact_for(&self, node_id: &EmberNodeId) -> Option<&EmberContact> {
        self.routing.get_contact(node_id)
    }

    /// Whether a node we have *actually heard from* vouches for a firewalled
    /// source trailer's buddy endpoint.
    ///
    /// This is the half [`SourceBuddy::endorsement_covers`] cannot supply. That
    /// predicate proves only that whoever authored the trailer holds the private
    /// key for the trailer's *own* `ed25519_pub` — and a publisher is free to
    /// generate that keypair itself, then sign any endpoint it likes. The
    /// signature is therefore self-referential: it binds the endorsement to no
    /// one, and a publisher could name a third party's address and have every
    /// searcher open an unsolicited handshake to it.
    ///
    /// So the named identity must also be one we independently know at exactly
    /// the address and keys the trailer claims. [`EmberContact::is_verified`] is
    /// required rather than mere residency: a contact we were only *told* about
    /// (gossip from `FOUND_NODE`/`PEER_LIST`, or a `nodes_ember.dat` restore,
    /// both of which arrive with `last_seen == 0`) is itself third-party
    /// hearsay, so accepting one would leave the same aiming primitive one hop
    /// further back.
    ///
    /// Failing this parks the source rather than dropping it, and has the caller
    /// look the buddy up by its node id (`ember_buddies::BuddyLookups`). A table
    /// holds every node of a small overlay but about a fifth of one of 500, so
    /// waiting to meet the buddy by chance left most of a large overlay's
    /// callbacks unsent. The lookup reaches it at the address its neighbours
    /// know it by; nothing is ever sent to the trailer's on its word.
    pub fn buddy_endpoint_corroborated(&self, buddy: &SourceBuddy) -> bool {
        let Some(id) = buddy.node_id() else {
            return false;
        };
        let addr = SocketAddr::new(IpAddr::V4(buddy.ip), buddy.udp_port);
        self.heard_from_at(&EmberNodeId(id), addr, &buddy.noise_pub)
    }

    /// Whether the node `id` has sent us a signed frame from `addr` on a session
    /// under `noise_pub`: as the table's contact for it says, or as a buddy we
    /// went looking for. The table cannot be asked alone, since the bucket a
    /// far buddy belongs in is usually full.
    ///
    /// The Ed25519 key needs no comparing: the id is its hash, and both the
    /// table and [`Self::handle_incoming`] take an id only from its key.
    pub fn heard_from_at(&self, id: &EmberNodeId, addr: SocketAddr, noise_pub: &[u8; 32]) -> bool {
        self.routing
            .get_contact(id)
            .is_some_and(|c| c.is_verified() && c.addr == addr && c.noise_pub == *noise_pub)
            || self.sought_buddies.get(id).is_some_and(|sought| {
                sought.at.elapsed() < SOUGHT_BUDDY_TTL && sought.heard == Some((addr, *noise_pub))
            })
    }

    /// Remember where the buddy `id` is heard from, from now until
    /// [`SOUGHT_BUDDY_TTL`] after its last frame. For a lookup about to go out.
    pub fn seek_buddy(&mut self, id: EmberNodeId, now: Instant) {
        self.sought_buddies
            .retain(|_, sought| now.saturating_duration_since(sought.at) < SOUGHT_BUDDY_TTL);
        if self.sought_buddies.len() >= MAX_SOUGHT_BUDDIES && !self.sought_buddies.contains_key(&id) {
            let oldest = self
                .sought_buddies
                .iter()
                .min_by_key(|(_, sought)| sought.at)
                .map(|(id, _)| *id);
            if let Some(oldest) = oldest {
                self.sought_buddies.remove(&oldest);
            }
        }
        self.sought_buddies
            .entry(id)
            .or_insert(SoughtBuddy { at: now, heard: None })
            .at = now;
    }

    /// Contacts worth persisting for the next session: proven, healthy, and
    /// closest to home first. See
    /// [`RoutingTable::export_bootstrap_contacts`].
    pub fn bootstrap_contacts(&self, max: usize) -> Vec<EmberContact> {
        self.routing.export_bootstrap_contacts(max)
    }

    /// Hot-update the LAN/CGNAT admission policy, evicting contacts the new
    /// policy rejects. Returns how many were dropped.
    pub fn set_block_private_ips(&mut self, block_private: bool) -> usize {
        self.routing.set_block_private_ips(block_private)
    }

    /// Admit cached leads the IP policy now allows. See
    /// [`RoutingTable::promote_cached_contacts`].
    pub fn promote_cached_contacts(&mut self) -> usize {
        self.routing.promote_cached_contacts()
    }

    /// Demote residents a tightened diversity tier would no longer admit. See
    /// [`RoutingTable::enforce_scale_quotas`].
    pub fn enforce_scale_quotas(&mut self) -> usize {
        self.routing.enforce_scale_quotas()
    }

    /// Record the wire-version range a peer advertised on a signed frame.
    ///
    /// Only ever called from a frame that has already verified, so the range is
    /// the peer's own claim about itself rather than something a relay wrote —
    /// which matters, because the whole point is deciding what to send them.
    ///
    /// A peer that advertises nothing is left absent rather than stored as a
    /// guess. Absent and "advertised exactly our range" have to stay
    /// distinguishable: the first is a build predating the block, and it is the
    /// count of those that says whether a future version is safe to send.
    ///
    /// Only for a peer the routing table now holds, in a bucket or a
    /// replacement cache. Called after the frame's sender has been offered to
    /// the table, so a sender it refused — self, IP policy, a diversity cap the
    /// cache also refuses — is not recorded: the prune would drop the entry
    /// anyway, and until then it would hold a slot an identity rotator is
    /// otherwise free to mint.
    fn note_peer_versions(&mut self, id: EmberNodeId, versions: Option<VersionRange>) {
        let Some(range) = versions else {
            return;
        };
        if self.routing.get_contact(&id).is_none() {
            return;
        }
        // A full map refuses a newcomer rather than evicting an incumbent, the
        // same way the store's caps do. Safe here in a way it is not there: the
        // entry is advisory, the prune below restores the map to the table's
        // membership every maintenance tick, and one ping relearns it. The cap
        // exists because this is fed by inbound frames, so without it a peer
        // rotating node ids could grow the map for the cost of a handshake.
        if self.peer_versions.len() >= MAX_TRACKED_PEER_VERSIONS
            && !self.peer_versions.contains_key(&id)
        {
            return;
        }
        self.peer_versions.insert(id, range);
    }

    /// Record what a `PING` or `PONG` said about its sender's UDP port.
    ///
    /// Unlike the range, an absent claim *replaces* a held one: every build
    /// that knows the claim sends it on every frame it applies to once it has
    /// concluded, so a frame without it is a node whose check has lapsed, and
    /// the old answer is no longer its word. A build predating the claim never
    /// had an entry to clear.
    fn note_peer_reach(&mut self, id: EmberNodeId, reach: Option<UdpReach>) {
        let Some(reach) = reach else {
            self.peer_reach.remove(&id);
            return;
        };
        if self.routing.get_contact(&id).is_none() {
            return;
        }
        if self.peer_reach.len() >= MAX_TRACKED_PEER_VERSIONS && !self.peer_reach.contains_key(&id) {
            return;
        }
        self.peer_reach.insert(id, reach);
    }

    /// What `id` last said about its own UDP port, if it has said.
    pub fn peer_reach(&self, id: &EmberNodeId) -> Option<UdpReach> {
        self.peer_reach.get(id).copied()
    }

    /// Set what our own `PING`s and `PONG`s claim about our UDP port.
    pub fn set_advertised_reach(&mut self, reach: Option<UdpReach>) {
        self.advertised_reach = reach;
    }

    /// Record what a `PING`, `PONG` or `STORE_BATCH_ACK` said its sender
    /// accepts from us a minute.
    ///
    /// An absent budget replaces a held one, as an absent reachability claim
    /// does: every build that knows the field sends it on every frame it
    /// applies to, so a frame without it is a build that does not.
    fn note_peer_store_budget(&mut self, id: EmberNodeId, budget: Option<u16>) {
        let Some(budget) = budget else {
            self.peer_store_budget.remove(&id);
            return;
        };
        if self.routing.get_contact(&id).is_none() {
            return;
        }
        if self.peer_store_budget.len() >= MAX_TRACKED_PEER_VERSIONS && !self.peer_store_budget.contains_key(&id) {
            return;
        }
        self.peer_store_budget.insert(id, budget);
    }

    /// Records a minute `id` last said it accepts from us, if it has said.
    pub fn peer_store_budget(&self, id: &EmberNodeId) -> Option<u16> {
        self.peer_store_budget.get(id).copied()
    }

    /// How many peers have told us their STORE budget.
    pub fn store_budgets_known(&self) -> usize {
        self.peer_store_budget.len()
    }

    /// Record whether a `PING` or `PONG` said its sender answers
    /// `STORE_OFFER`. An absent flag clears a held one, as for the other
    /// claims.
    fn note_peer_store_offers(&mut self, id: EmberNodeId, answers: bool) {
        if !answers {
            self.peer_store_offers.remove(&id);
            return;
        }
        if self.routing.get_contact(&id).is_none() {
            return;
        }
        if self.peer_store_offers.len() >= MAX_TRACKED_PEER_VERSIONS && !self.peer_store_offers.contains(&id) {
            return;
        }
        self.peer_store_offers.insert(id);
    }

    /// Whether `id` said it answers `STORE_OFFER`, so records may be offered
    /// to it before they are sent.
    pub fn peer_answers_store_offers(&self, id: &EmberNodeId) -> bool {
        self.peer_store_offers.contains(id)
    }

    /// Which of `targets` to offer a replicated `record` first, and which to send
    /// it whole. One only its key's owner can make goes whole to all: a full
    /// store takes it, but cannot tell it from the offer and declines.
    pub fn split_by_offer(&self, record: &[u8], targets: Vec<EmberContact>) -> (Vec<EmberContact>, Vec<EmberContact>) {
        let owner_made = super::store::key_binding(record) == 0;
        targets
            .into_iter()
            .partition(|c| !owner_made && self.peer_answers_store_offers(&c.node_id))
    }

    /// How old [`Self::store_totals`] may be.
    const STORE_TOTALS_KEPT: Duration = Duration::from_secs(10);

    /// [`DhtStore::totals`], at most [`Self::STORE_TOTALS_KEPT`] old: the Ember
    /// page asks every 2.5 seconds, and each count reads the whole store.
    pub fn store_totals(&mut self, interval: Duration, now: Instant) -> StoreTotals {
        if let Some((at, totals)) = self.store_totals {
            if now.saturating_duration_since(at) < Self::STORE_TOTALS_KEPT {
                return totals;
            }
        }
        let totals = self.store.totals(&self.ed25519_public_key(), interval);
        self.store_totals = Some((now, totals));
        totals
    }

    /// Stop offering `id` records until its next `PING` or `PONG` says it
    /// answers offers again.
    ///
    /// For a peer that let an offer go unanswered. A peer we hear from all the
    /// time is seldom pinged, so a claim it made before going back to a build
    /// that predates offers could stand for hours, every offer to it expiring
    /// and no record ever sent. Sent records whole instead, it is replicated to
    /// as every peer was before offers.
    pub fn forget_peer_store_offers(&mut self, id: &EmberNodeId) {
        self.peer_store_offers.remove(id);
    }

    /// Stop saying we answer `STORE_OFFER`, so peers send us records whole, as
    /// to a build that predates it.
    #[cfg(test)]
    pub(crate) fn set_answers_store_offers(&mut self, answers: bool) {
        self.answers_store_offers = answers;
    }

    /// Build a signed `STORE_OFFER` naming `entries`. Returns the request id
    /// its ack will carry, and the frame.
    pub fn build_store_offer(&mut self, entries: Vec<messages::OfferEntry>) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        let msg = messages::build_store_offer(self.local_id, request_id, entries);
        (
            request_id,
            messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub),
        )
    }

    /// Stop trusting what `id` said it accepts, until it says so again.
    ///
    /// For a peer that let a batch go unanswered: a STORE frame over its
    /// budget is refused without an ack, and the budget it advertised may have
    /// tightened since, so the publisher falls back to the default pace until
    /// the peer's next ack or `PONG` restates it.
    pub fn forget_peer_store_budget(&mut self, id: &EmberNodeId) {
        self.peer_store_budget.remove(id);
    }

    /// Set the STORE budget our own frames advertise.
    pub fn set_advertised_store_budget(&mut self, budget: Option<u16>) {
        self.advertised_store_budget = budget;
    }

    /// Verified contacts that have not said for certain how their own UDP port
    /// stands: silent on it, or only suspecting it is filtered.
    pub fn contacts_without_reach_claim(&self) -> Vec<EmberContact> {
        let mut unsure = self.routing.all_contacts();
        unsure.retain(|c| {
            c.is_verified() && matches!(self.peer_reach(&c.node_id), None | Some(UdpReach::Suspected))
        });
        unsure
    }

    /// Verified contacts by what they say about their own UDP port: open,
    /// firewalled or probably so, and silent on it (older builds, or a check not
    /// concluded).
    pub fn reach_census(&self) -> (usize, usize, usize) {
        let mut census = (0, 0, 0);
        for contact in self.routing.all_contacts() {
            if !contact.is_verified() {
                continue;
            }
            match self.peer_reach(&contact.node_id) {
                Some(UdpReach::Open) => census.0 += 1,
                Some(UdpReach::Firewalled | UdpReach::Suspected) => census.1 += 1,
                None => census.2 += 1,
            }
        }
        census
    }

    /// Forget advertised ranges for peers no longer in the routing table —
    /// neither a bucket nor a replacement cache. Returns how many were dropped.
    ///
    /// Runs on the maintenance tick beside the other table passes. The map is
    /// fed from frames and the table is what bounds everything else, so tying
    /// one to the other is what keeps this from being a second, unbounded
    /// notion of "peers we know about".
    pub fn prune_peer_versions(&mut self) -> usize {
        let routing = &self.routing;
        let now = Instant::now();
        self.answered.retain(|id, at| {
            routing.get_contact(id).is_some() && now.saturating_duration_since(*at) < ANSWERED_TTL
        });
        self.peer_reach.retain(|id, _| routing.get_contact(id).is_some());
        self.peer_store_budget.retain(|id, _| routing.get_contact(id).is_some());
        self.peer_store_offers.retain(|id| routing.get_contact(id).is_some());
        if self.peer_versions.is_empty() {
            return 0;
        }
        let before = self.peer_versions.len();
        self.peer_versions
            .retain(|id, _| routing.get_contact(id).is_some());
        before - self.peer_versions.len()
    }

    /// Record that `id` answered a request we sent it and still held open.
    pub fn note_answered(&mut self, id: EmberNodeId, now: Instant) {
        if self.routing.get_contact(&id).is_none() {
            return;
        }
        if self.answered.len() >= MAX_TRACKED_PEER_VERSIONS && !self.answered.contains_key(&id) {
            self.answered
                .retain(|_, at| now.saturating_duration_since(*at) < ANSWERED_TTL);
            if self.answered.len() >= MAX_TRACKED_PEER_VERSIONS {
                return;
            }
        }
        self.answered.insert(id, now);
    }

    /// Whether `id` has answered one of our requests within [`ANSWERED_TTL`].
    fn has_answered(&self, id: &EmberNodeId, now: Instant) -> bool {
        self.answered
            .get(id)
            .is_some_and(|at| now.saturating_duration_since(*at) < ANSWERED_TTL)
    }

    /// Whether `peer` said it can decode `version`.
    ///
    /// `None` means it has not told us — which is not the same as no, and must
    /// not be treated as yes. The caller decides: a frame in the range every
    /// build speaks needs no permission, and a frame outside it has to fall
    /// back rather than assume.
    ///
    /// No production caller yet, deliberately, and this is the whole point of
    /// the feature rather than an oversight: nothing can ask the question until
    /// there are two answers to it, and today `EMBER_DHT_MIN_VERSION` equals
    /// [`super::EMBER_DHT_VERSION`], so every peer we can exchange a frame with
    /// speaks exactly one version. Its first caller is whatever encodes the next
    /// wire change — which is why the primitive ships now, ahead of it: the
    /// ranges have to already be arriving from the field before a bump can use
    /// them, or the first peer to advertise one is also the first to need it.
    /// Covered by `a_ping_exchange_teaches_both_sides_what_the_other_can_decode`.
    #[allow(dead_code)]
    pub fn peer_accepts_version(&self, peer: &EmberNodeId, version: u8) -> Option<bool> {
        self.peer_versions
            .get(peer)
            .map(|range| range.accepts(version))
    }

    /// Peers currently holding an advertised range.
    ///
    /// Read against the verified contact count: while this trails it, a frame
    /// shaped for a version older builds cannot parse would still partition the
    /// overlay, because the peers that would refuse it are exactly the ones not
    /// counted here. When it catches up, a bump can be delivered per peer
    /// instead of on a flag day.
    pub fn peers_advertising_versions(&self) -> usize {
        self.peer_versions.len()
    }

    /// Offer a contact to the routing table, reporting what the table decided.
    ///
    /// Ungated, unlike the boolean [`Self::add_contact`] beside it: that one is
    /// a test convenience, and calling it from the network loop meant the code
    /// only existed under `debug_assertions` — a release build did not compile,
    /// which no amount of `cargo test` or `cargo clippy --all-targets` would
    /// show, since both enable them.
    ///
    /// Returning [`AddResult`] rather than a bool also keeps `PingOldest`
    /// actionable. A full bucket parks the newcomer in the replacement cache
    /// and asks the caller to probe the incumbent; collapsing that to `false`
    /// silently drops the request, so the newcomer waits for a slot that
    /// nothing will ever free.
    pub fn offer_contact(&mut self, contact: EmberContact) -> AddResult {
        self.routing.add_contact(contact)
    }

    /// Insert a contact directly (manual harness seeding). Returns
    /// `true` if it landed in a bucket, `false` if rejected (self,
    /// subnet-diversity limit) or only cached behind a full bucket.
    /// Live traffic uses [`RoutingTable::add_contact`] via signed frames;
    /// this wrapper exists for the `add_ember_dht_contact` harness
    /// command and for unit tests.
    #[cfg(any(test, debug_assertions))]
    pub fn add_contact(&mut self, contact: EmberContact) -> bool {
        matches!(self.offer_contact(contact), AddResult::Added)
    }

    /// Apply the inbound-STORE acceptance rules to one record.
    ///
    /// Shared by `STORE_RECORD` and every record inside a `STORE_BATCH`, so
    /// the two framings cannot drift into accepting different things.
    fn accept_record(
        &mut self,
        key: [u8; 16],
        record: Vec<u8>,
        record_signature: [u8; 64],
        from: SocketAddr,
    ) -> StoreOutcome {
        // Everything down to `verify_inbound_record` reads a body nobody has
        // vouched for yet. That is sound only because each of those checks can
        // refuse and none can admit — the one exception being a byte-identical
        // copy of a record we already verified, which is exactly as authentic.
        // The verification still gates every insert and every replay
        // acknowledged on the strength of signed fields. Its place in the order
        // is the point: junk is refused for the price of reading it, and the
        // Ed25519 check is paid only by a record that would be kept if genuine.
        // `DhtStore::store_checked` takes the proof of that check rather than
        // repeating it, and enforces capacity.
        let Some(parsed) = SignedRecord::parse_unverified(&record, record_signature) else {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        };

        // Anti-reflection for source records: HighID / direct sources must
        // claim the observed Noise sender IP so a peer cannot point
        // downloaders at a third-party victim. Firewalled sources
        // (`SOURCE_FLAG_FIREWALLED`) are exempt: they may be STORED by a
        // HighID buddy (proxy path) or from a NAT mapping that differs from
        // the STUN hint. Authorship is still bound by the publisher Ed25519
        // signature; the record is not republished by storers (see
        // `DhtStore::take_republish_batch`).
        let source_ip_ok = match parsed.source_contact {
            Some(sc) if sc.flags & SOURCE_FLAG_FIREWALLED != 0 => true,
            Some(sc) => from.ip() == std::net::IpAddr::V4(sc.ip),
            None => parsed.record_type != RECORD_TYPE_SOURCE,
        };
        if !source_ip_ok {
            self.store_reject_source_ip = self.store_reject_source_ip.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        }

        if parsed.record_type == RECORD_TYPE_CHANNEL && !parsed.channel_store_ok() {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        }
        if parsed.record_type == RECORD_TYPE_FEED && !parsed.feed_store_ok() {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        }
        if parsed.record_type == RECORD_TYPE_FEED_LISTING && !parsed.feed_listing_store_ok() {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        }
        // An index shard key holds listings only. A keyword record, whose key
        // nothing can check, filed there took a shard's slot that the full
        // shard's eviction, which drops listings alone, never gave back.
        if parsed.record_type != RECORD_TYPE_FEED_LISTING && crate::network::ember::feed::is_feed_index_key(&key) {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        }
        // A room index shard key likewise holds rooms' listings only.
        if crate::network::ember::channel::is_index_key(&key) && !super::store::is_room_listing(&record) {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        }

        if key != parsed.keyword_hash {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        }
        // One of ours, of a file withdrawn since. Shared again, its new records
        // are dated after that.
        if parsed.record_type == RECORD_TYPE_KEYWORD
            && self.withdrawn_files.get(&parsed.file_hash).is_some_and(|at| parsed.timestamp <= *at)
            && parsed.publisher_key == self.ed25519_public_key()
        {
            return StoreOutcome::Rejected(StoreRefusal::Stale);
        }
        // For a keyword record the word itself is not carried, so `keyword_hash`
        // cannot be recomputed and the key check above is all there is. A source
        // record's key *is* derivable from its own signed body — the publisher
        // derived it as `source_key(file_hash)` — so anything else is a record
        // filed where it does not belong. That matters beyond tidiness: the key
        // is what decides XOR distance, and distance is what the store's key cap
        // and byte budget rank evictions by, so a free choice of key is a choice
        // of which of our records to displace.
        if parsed.record_type == RECORD_TYPE_SOURCE && key != source_key(&parsed.file_hash) {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        }

        // Slice 14: collapse identical STORE frames (same publisher
        // signature) for a short window, so a retransmit storm is answered from
        // what we hold rather than verified and stored again each time.
        // Periodic republish still lands after the TTL.
        let mut hasher = blake3::Hasher::new();
        hasher.update(&parsed.publisher_key);
        hasher.update(&record_signature);
        let sig_key = *hasher.finalize().as_bytes();
        let now_inst = self.store.instant_now();
        // Sweep at most once per TTL. `accept_record` runs once per record, so
        // an unconditional size check meant a single 64-record `STORE_BATCH`
        // could walk a 25,000-entry map 64 times — and nothing expires inside
        // one batch, so 63 of those scans could not free anything.
        //
        // The timer is the only gate. Adding "and the map is more than half
        // full" left up to 25,000 lapsed entries resident indefinitely on a
        // quiet node, and those are exactly what the size-capped eviction below
        // then has to evict live entries around.
        let sweep_due = self
            .store_sig_swept_at
            .is_none_or(|at| now_inst.saturating_duration_since(at) >= STORE_SIG_REPLAY_TTL);
        if sweep_due {
            self.store_sig_seen
                .retain(|_, t| now_inst.saturating_duration_since(*t) < STORE_SIG_REPLAY_TTL);
            let live = &self.store_sig_seen;
            self.store_sig_order.retain(|k| live.contains_key(k));
            self.store_sig_swept_at = Some(now_inst);
        }
        let sig_seen = self
            .store_sig_seen
            .get(&sig_key)
            .is_some_and(|t| now_inst.saturating_duration_since(*t) < STORE_SIG_REPLAY_TTL);
        // A replay only counts as one if we still hold what it stands for.
        // This cache is keyed on the signature alone and is cleared by TTL
        // or size pressure — never by eviction — so a record the byte
        // budget or a key-cap displacement had already dropped still
        // classified as a replay, and `STORE_BATCH` set its accepted bit on
        // the strength of "we already hold this exact record". The
        // publisher then retired a file counting a replica that was gone.
        //
        // "Hold" means byte for byte, and that is what lets this answer come
        // before the signature check. The cache key pairs an unverified body's
        // publisher field with a signature nobody has checked, so a match alone
        // would acknowledge any body that carried one we had seen; a body
        // identical to one the store verified on insert is exactly as authentic
        // as that one was.
        if sig_seen
            && self
                .store
                .live_records(&key)
                .any(|h| h.signature == record_signature && h.data == record)
        {
            return StoreOutcome::Replay;
        }

        if !self.store.created_at_admissible(&key, &record, parsed.timestamp) {
            return StoreOutcome::Rejected(StoreRefusal::Stale);
        }

        let presence_from = super::store::presence_sender(&record, from.ip());
        let Some(checked) = self.check_inbound_record(record, record_signature) else {
            self.store_reject_verify = self.store_reject_verify.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::Invalid);
        };

        // The other way a seen signature stops being held is the publisher
        // superseding it with a republish. That is not an eviction to make
        // good: `DhtStore::store` finds the newer copy and keeps it, so a
        // replay of the retired copy must not be treated as a fresh store,
        // re-arm this cache entry, or pay a second Ed25519 verification. Nor
        // is it ACKed, any more than `DhtStore::store` ACKs it once the cache
        // entry has lapsed: the key does not hold that copy.
        //
        // Only past the verification, because what decides it — file hash and
        // creation date — is read from the body, and those are the fields a
        // forger would choose to make an unverified body look superseded.
        if sig_seen
            && self.store.live_records(&key).any(|h| {
                h.publisher_key == parsed.publisher_key
                    && file_hash_from_record_data(&h.data) == Some(parsed.file_hash)
                    && h.created_at > parsed.timestamp
            })
        {
            return StoreOutcome::Rejected(StoreRefusal::Stale);
        }

        // A firewalled source's declared address is exempt from the bind
        // above, so nothing vouches for it. Attribute the record to the peer
        // that actually sent it, or one host can invent an address per record
        // and take a whole key's source slots. A room member is counted against
        // their address likewise, their record naming none.
        let attributed_ip = match parsed.source_contact {
            Some(sc) if sc.flags & SOURCE_FLAG_FIREWALLED != 0 => match from.ip() {
                std::net::IpAddr::V4(v4) => Some(v4),
                std::net::IpAddr::V6(_) => None,
            },
            _ => presence_from,
        };

        // The keyword half of the source-key argument above, measured rather
        // than enforced.
        //
        // The word is not on the wire, but the *name* is — signed beside the key
        // — and the publish loop derives its keywords from that name, so a storer
        // can recompute the set and ask whether the key is one of their hashes.
        // A keyword publisher that answers no chose its key freely, which is the
        // same free choice of eviction victim the source rule above refuses.
        //
        // Refusing on this answer was implemented and backed out, and counting is
        // deliberately where it stops. Enforcing would make a record's validity
        // depend on our tokenizer, so the next publisher to improve it (stemming,
        // more than space-split tokens) would have its records refused by every
        // storer still running the old one — turning a drop-in change into a wire
        // break of the class that forced v3 and v4. What is missing to justify
        // paying that price is evidence that anyone is aiming at all, and that is
        // exactly what this counts. It doubles as a tripwire for the publish and
        // store sides' tokenizers drifting apart, which would show up here as a
        // count climbing with no attacker involved.
        //
        // Cheap next to what admitting a record has already cost by this line:
        // a few BLAKE3 hashes of short words against an Ed25519 verification.
        if parsed.record_type == RECORD_TYPE_KEYWORD
            && !super::search::name_hashes_to_key(&parsed.file_name, &key)
        {
            self.keyword_key_off_name = self.keyword_key_off_name.saturating_add(1);
        }
        // Cheap, but past the verification anyway: a replay of something we
        // hold must still be acknowledged after our distance to its key has
        // grown, and the count above must see every genuine record, kept or not.
        if !self.store_proximity_ok(&key) {
            self.store_reject_proximity = self.store_reject_proximity.saturating_add(1);
            return StoreOutcome::Rejected(StoreRefusal::NotResponsible);
        }
        // A full store does not take a key it would give up at the next trim.
        if self.has_no_room_for(&key) && self.store.refuse_for_room(&key, &parsed.data) {
            return StoreOutcome::Rejected(StoreRefusal::StoreFull);
        }
        // A type byte this build does not know still parses — the header is
        // shared — and is stored like a keyword record, because refusing it
        // would make every new record type a wire break against older storers.
        // What it escapes is every type-specific rule above, so it is counted,
        // and the store does not replicate it onward (see
        // `DhtStore::take_republish_batch`).
        let unknown_type = !matches!(
            parsed.record_type,
            RECORD_TYPE_KEYWORD
                | RECORD_TYPE_SOURCE
                | RECORD_TYPE_CHANNEL
                | RECORD_TYPE_FEED
                | RECORD_TYPE_FEED_LISTING
        );
        let rejects_before = self.store.reject_stats();
        if self.store.store_checked(key, checked, attributed_ip) {
            if unknown_type {
                self.unknown_record_types_stored = self.unknown_record_types_stored.saturating_add(1);
            }
            // At capacity, make room rather than stopping: silently declining to
            // record a signature turns off replay collapse for exactly the
            // publishers arriving during a flood, which is when it earns its
            // keep. The oldest entry is the one closest to ageing out anyway,
            // and taking it from the front of the insertion order keeps that
            // choice O(1) — the flood that fills the cache must not also buy a
            // scan of it per record.
            if self.store_sig_seen.len() >= self.store_sig_cache_max {
                while let Some(oldest) = self.store_sig_order.pop_front() {
                    if self.store_sig_seen.remove(&oldest).is_some() {
                        break;
                    }
                }
            }
            if self.store_sig_seen.insert(sig_key, now_inst).is_none() {
                self.store_sig_order.push_back(sig_key);
            }
            StoreOutcome::Stored
        } else {
            StoreOutcome::Rejected(store_refusal_between(rejects_before, self.store.reject_stats()))
        }
    }

    /// The publisher-signature check for a record that arrived unverified
    /// through [`SignedRecord::parse_unverified`]. Callers ask it last, once
    /// every rule that can refuse the record without crypto has passed.
    fn verify_inbound_record(&mut self, parsed: &SignedRecord) -> bool {
        #[cfg(test)]
        {
            self.inbound_record_verifications += 1;
        }
        parsed.verify()
    }

    /// [`Self::verify_inbound_record`] for a record headed for our own store,
    /// keeping the proof [`DhtStore::store_checked`] takes in place of a
    /// second check. The same check: the body's own author, over the whole
    /// body.
    fn check_inbound_record(&mut self, record: Vec<u8>, signature: [u8; 64]) -> Option<CheckedRecord> {
        #[cfg(test)]
        {
            self.inbound_record_verifications += 1;
        }
        CheckedRecord::verify(record, signature)
    }

    /// Whether we should take on one more `PROXY_STORE` fan-out for `sender`,
    /// charging it against the proxy budgets if so.
    ///
    /// The frame is authenticated and the record is bound to the sender's own
    /// publisher key, which stops a third party amplifying *someone else's*
    /// record — but nothing there stops a peer amplifying its own. The caller
    /// turns each accepted forward into a `STORE_RECORD` to up to
    /// `K_EMBER_REPLICAS` nodes and one of `MAX_ACTIVE_PUBLISHES` publish slots,
    /// so an unmetered version lets any peer holding a Noise session convert one
    /// datagram into twenty and occupy the publish driver indefinitely.
    ///
    /// There is still no *agreement* for who may ask us to fan out stores —
    /// [`Self::callback_clients`] only remembers publishers after we accept, so
    /// that a later `CALLBACK_REQ` can find them. What is bounded here is the
    /// work: how much one peer — and one address, whatever IDs it signs as —
    /// may ask for, and how much may be outstanding.
    fn accept_proxy_forward(&mut self, sender: EmberNodeId, from_ip: IpAddr, now: Instant) -> bool {
        if !self.can_accept_proxy_forward(sender, from_ip, now) {
            return false;
        }
        self.proxy_forwards.push_back((now, sender, from_ip));
        true
    }

    /// [`Self::accept_proxy_forward`] without charging, so the network loop can
    /// refuse a full publish table without spending budget on a silent drop.
    pub fn can_accept_proxy_forward(
        &mut self,
        sender: EmberNodeId,
        from_ip: IpAddr,
        now: Instant,
    ) -> bool {
        while let Some((at, _, _)) = self.proxy_forwards.front() {
            if now.saturating_duration_since(*at) < PROXY_FORWARD_WINDOW {
                break;
            }
            self.proxy_forwards.pop_front();
        }
        let in_flight = self
            .proxy_forwards
            .iter()
            .filter(|(at, _, _)| now.saturating_duration_since(*at) < PROXY_FORWARD_INFLIGHT)
            .count();
        if in_flight >= MAX_PROXY_FORWARDS_IN_FLIGHT {
            return false;
        }
        let from_sender = self
            .proxy_forwards
            .iter()
            .filter(|(_, id, _)| *id == sender)
            .count();
        if from_sender >= MAX_PROXY_FORWARDS_PER_SENDER {
            return false;
        }
        let from_addr = self
            .proxy_forwards
            .iter()
            .filter(|(_, _, ip)| *ip == from_ip)
            .count();
        if from_addr >= MAX_PROXY_FORWARDS_PER_ADDR {
            return false;
        }
        let subnet = super::subnet_key_of(from_ip);
        let from_subnet = self
            .proxy_forwards
            .iter()
            .filter(|(_, _, ip)| super::subnet_key_of(*ip) == subnet)
            .count();
        from_subnet < MAX_PROXY_FORWARDS_PER_SUBNET
    }

    /// Store a local replica, then charge proxy budget and remember the
    /// publisher for `CALLBACK_REQ`.
    ///
    /// Store runs before the *charge* so a full/expired replica cannot burn a
    /// publish slot and a callback grant — but after the budget *check*, which
    /// is the order the two halves need. Storage is the first half of the
    /// favour the budget bounds, so a refusal that came after it left us
    /// holding the replica while telling the publisher no: no ack, no callback
    /// grant, and a record no searcher could ever be bounced to. The only
    /// caller peeks the same budget before it reserves a publish slot, so this
    /// was masked; keeping the invariant here rather than in the caller is what
    /// makes it safe for a second one to exist.
    ///
    /// Called whether or not the fan-out got a publish slot: the caller still
    /// takes and acks a request it has no slot or uplink to fan out. A slot it
    /// did get must be dropped if this returns false.
    pub fn commit_proxy_store(
        &mut self,
        publisher: EmberNodeId,
        from: SocketAddr,
        remote_noise_pub: [u8; 32],
        record: &SignedRecord,
        now: Instant,
    ) -> bool {
        if !self.can_accept_proxy_forward(publisher, from.ip(), now) {
            return false;
        }
        // Without a token no searcher can be bounced through us, so the record
        // is not worth placing, and with no file remembered for it the share
        // below could not count it.
        if record
            .source_contact
            .and_then(|sc| sc.callback_token)
            .is_none_or(|t| t == [0u8; 16])
        {
            return false;
        }
        if !self.proxied_file_has_room(publisher, record.file_hash, from.ip(), now) {
            return false;
        }
        // Before the replica for the same reason as the budget: a publisher we
        // cannot remember gets no bounce, so the records it asked us to place
        // would name a buddy that refuses every searcher.
        if !self.admits_callback_client(publisher, from, now) {
            return false;
        }
        if !self.store_proxy_replica(record, from) {
            return false;
        }
        // Cannot fail: nothing between here and the check above touches the
        // proxy budget, and `now` has not moved.
        if !self.accept_proxy_forward(publisher, from.ip(), now) {
            return false;
        }
        self.remember_callback_client(
            publisher,
            from,
            remote_noise_pub,
            record.file_hash,
            record.source_contact.and_then(|sc| sc.callback_token),
            now,
        );
        true
    }

    /// Whether `publisher`, asking from `from`, may have one more firewalled
    /// source for `file_hash` proxied through us: fewer other publishers in
    /// its /24 (or IPv6 /48) hold a live grant for that file than storers
    /// take sources from one host directly.
    ///
    /// Storers count what we relay against our address with a larger allowance
    /// than one host's, so a host minting publisher identities and asking every
    /// buddy to proxy a record each for a popular file could fill that file's
    /// source key for the six hours those records live. Held to the direct
    /// allowance, a block gets no more of a key through us than it would
    /// storing from its own addresses, however many buddies it asks.
    fn proxied_file_has_room(&self, publisher: EmberNodeId, file_hash: [u8; 16], from: IpAddr, now: Instant) -> bool {
        let subnet = super::subnet_key_of(from);
        let others = self
            .callback_clients
            .iter()
            .filter(|(id, client)| {
                **id != publisher
                    && now.saturating_duration_since(client.last_seen) < CALLBACK_CLIENT_TTL
                    && super::subnet_key_of(client.addr.ip()) == subnet
                    && client
                        .files
                        .get(&file_hash)
                        .is_some_and(|(_, at)| now.saturating_duration_since(*at) < CALLBACK_CLIENT_TTL)
            })
            .count();
        others < self.routing.scale().max_sources_per_ip()
    }

    /// Named-buddy replica: skip the k-closest proximity gate. We accepted
    /// `PROXY_STORE` because the trailer named us, so FIND_VALUE walking this
    /// node must not answer FOUND_NODE.
    ///
    /// Attributed to the sender exactly as the overlay `STORE_RECORD` path
    /// attributes one. Every record that reaches here is a firewalled source,
    /// which is the case whose declared address nothing verifies — so filing it
    /// unattributed let the per-IP source cap count the address in the body,
    /// and one publisher varying an invented address per record could take
    /// every source slot on the key it asked us to hold.
    pub fn store_proxy_replica(&mut self, record: &SignedRecord, from: SocketAddr) -> bool {
        self.sync_store_scale();
        let attributed_ip = match from.ip() {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(_) => None,
        };
        self.store.store_attributed(
            record.keyword_hash,
            record.data.clone(),
            record.signature,
            attributed_ip,
        )
    }

    /// Drop keyword and source records we ourselves published for any of
    /// `file_hashes`. Used when files stop being publicly listable — unshared,
    /// deleted, or restricted to friends after they already went out.
    ///
    /// Remembered for a day while Ember runs, so that replication does not bring
    /// them back.
    pub fn drop_own_file_records(&mut self, file_hashes: &HashSet<[u8; 16]>) -> usize {
        // How long a withdrawn file's records may still come back: a keyword
        // record's life.
        const WITHDRAWN_FILE_SECS: i64 = 24 * 3600;
        let now = chrono::Utc::now().timestamp();
        self.withdrawn_files.retain(|_, at| now.saturating_sub(*at) < WITHDRAWN_FILE_SECS);
        self.withdrawn_files.extend(file_hashes.iter().map(|hash| (*hash, now)));
        let publisher = self.signing_key.verifying_key().to_bytes();
        self.store.drop_publisher_files(&publisher, file_hashes)
    }

    /// Remember that we just `PROXY_STORE`d `file_hash` for `publisher`, so a
    /// later `CALLBACK_REQ` naming that file can be bounced to `addr`.
    ///
    /// `token` is the one the publisher wrote into the record's signed trailer.
    /// A record without one is a pre-token (v1) trailer, which
    /// [`super::publish::DiscoveredSource::takes_callback`] already refuses to
    /// dial, so there is no bounce to authorise and nothing is remembered for
    /// that file.
    fn remember_callback_client(
        &mut self,
        publisher: EmberNodeId,
        addr: SocketAddr,
        noise_pub: [u8; 32],
        file_hash: [u8; 16],
        token: Option<[u8; 16]>,
        now: Instant,
    ) {
        if !self.admits_callback_client(publisher, addr, now) {
            return;
        }
        self.callback_clients
            .retain(|_, c| now.saturating_duration_since(c.last_seen) < CALLBACK_CLIENT_TTL);
        if self.callback_clients.len() >= MAX_CALLBACK_CLIENTS
            && !self.callback_clients.contains_key(&publisher)
        {
            if let Some(oldest) = self
                .callback_clients
                .iter()
                .filter(|(_, c)| c.files.is_empty())
                .min_by_key(|(_, c)| c.last_seen)
                .map(|(id, _)| *id)
            {
                self.callback_clients.remove(&oldest);
            }
        }
        // Updated in place rather than replaced: the entry carries every file
        // this publisher has proxied through us, and a fan-out is one
        // `PROXY_STORE` per file, so overwriting it would leave only the last
        // record of a tick bounceable.
        let client = self
            .callback_clients
            .entry(publisher)
            .or_insert_with(|| CallbackClient {
                addr,
                noise_pub,
                last_seen: now,
                files: HashMap::new(),
            });
        client.addr = addr;
        client.noise_pub = noise_pub;
        client.last_seen = now;
        let Some(token) = token.filter(|t| *t != [0u8; 16]) else {
            return;
        };
        if client.files.len() >= MAX_CALLBACK_FILES_PER_CLIENT
            && !client.files.contains_key(&file_hash)
        {
            if let Some(stalest) = client
                .files
                .iter()
                .min_by_key(|(_, (_, at))| *at)
                .map(|(hash, _)| *hash)
            {
                client.files.remove(&stalest);
            }
        }
        client.files.insert(file_hash, (token, now));
    }

    /// Firewalled Ember users we are relaying for: publishers whose
    /// `PROXY_STORE` we accepted within [`CALLBACK_CLIENT_TTL`], so a searcher's
    /// `CALLBACK_REQ` for their files is still bounced to them through us.
    pub fn relaying_for_count(&self, now: Instant) -> usize {
        self.callback_clients
            .values()
            .filter(|client| now.saturating_duration_since(client.last_seen) < CALLBACK_CLIENT_TTL)
            .count()
    }

    /// Whether [`Self::remember_callback_client`] would take `publisher` from
    /// `addr` now.
    ///
    /// A publisher already held is refreshed unless it comes from an address
    /// [`Self::callback_client_may_move`] refuses: its entry could not follow,
    /// so callbacks would go to where it was, and it is refused like a
    /// newcomer over the same caps so that it moves to another buddy. A
    /// newcomer is refused when
    /// its address already holds [`MAX_CALLBACK_CLIENTS_PER_ADDR`] live entries
    /// or its /24 holds [`MAX_CALLBACK_CLIENTS_PER_SUBNET`], or when the table
    /// is full of publishers holding a live grant — a file whose record names
    /// us and whose searchers we have agreed to bounce. Evicting one of those
    /// breaks every source it published through us until its next republish,
    /// hours away. Entries with no grant (token-less trailers) have nothing to
    /// break, so they still make way.
    fn admits_callback_client(&self, publisher: EmberNodeId, addr: SocketAddr, now: Instant) -> bool {
        if self.callback_clients.contains_key(&publisher) {
            return self.callback_client_may_move(publisher, addr, now);
        }
        let subnet = super::subnet_key_of(addr.ip());
        let mut live = 0usize;
        let mut from_addr = 0usize;
        let mut from_subnet = 0usize;
        let mut evictable = false;
        for client in self.callback_clients.values() {
            if now.saturating_duration_since(client.last_seen) >= CALLBACK_CLIENT_TTL {
                continue;
            }
            live += 1;
            if client.addr.ip() == addr.ip() {
                from_addr += 1;
            }
            if super::subnet_key_of(client.addr.ip()) == subnet {
                from_subnet += 1;
            }
            if client.files.is_empty() {
                evictable = true;
            }
        }
        from_addr < MAX_CALLBACK_CLIENTS_PER_ADDR
            && from_subnet < MAX_CALLBACK_CLIENTS_PER_SUBNET
            && (live < MAX_CALLBACK_CLIENTS || evictable)
    }

    /// Whether a held `publisher` may move to `addr`. The per-address and
    /// per-/24 caps count each entry where it is now, so a move into an
    /// address or /24 already at its cap is refused (the entry keeps its old
    /// address); otherwise one host could admit a full address's worth, move
    /// them elsewhere and admit as many again.
    fn callback_client_may_move(&self, publisher: EmberNodeId, addr: SocketAddr, now: Instant) -> bool {
        let Some(held) = self.callback_clients.get(&publisher) else {
            return false;
        };
        if held.addr.ip() == addr.ip() {
            return true;
        }
        let subnet = super::subnet_key_of(addr.ip());
        let same_subnet = super::subnet_key_of(held.addr.ip()) == subnet;
        let mut from_addr = 0usize;
        let mut from_subnet = 0usize;
        for (id, client) in &self.callback_clients {
            if *id == publisher
                || now.saturating_duration_since(client.last_seen) >= CALLBACK_CLIENT_TTL
            {
                continue;
            }
            if client.addr.ip() == addr.ip() {
                from_addr += 1;
            }
            if super::subnet_key_of(client.addr.ip()) == subnet {
                from_subnet += 1;
            }
        }
        from_addr < MAX_CALLBACK_CLIENTS_PER_ADDR
            && (same_subnet || from_subnet < MAX_CALLBACK_CLIENTS_PER_SUBNET)
    }

    /// Whether a `CALLBACK_REQ` naming `publisher` and `file_hash` is one we
    /// agreed to relay, and where to send it if so.
    ///
    /// The token is checked because it is the only part of the request that a
    /// searcher cannot have invented: it lives in the publisher's signed
    /// trailer, so echoing it proves the sender actually read a record we
    /// proxied. Matching on the publisher alone let any peer with a session
    /// spend our forward budget on frames the publisher would refuse.
    fn callback_relay_target(
        &self,
        publisher: EmberNodeId,
        file_hash: [u8; 16],
        token: [u8; 16],
        now: Instant,
    ) -> Option<(SocketAddr, [u8; 32])> {
        if token == [0u8; 16] {
            return None;
        }
        let client = self.callback_clients.get(&publisher)?;
        if now.saturating_duration_since(client.last_seen) >= CALLBACK_CLIENT_TTL {
            return None;
        }
        let (expected, _) = client.files.get(&file_hash)?;
        callback_tokens_match(expected, &token).then_some((client.addr, client.noise_pub))
    }

    /// Remember that we sent `PROXY_STORE` `request_id` to `buddy`. A later
    /// `PROXY_STORE_ACK` is honoured only if it echoes this id, so a contact
    /// we transmitted to cannot unlock connect-back with a guessed ACK.
    pub fn note_proxy_store_sent(
        &mut self,
        buddy: EmberNodeId,
        request_id: u32,
        file_hash: [u8; 16],
        now: Instant,
    ) {
        self.prune_proxy_asks(now);
        let asks = self.pending_proxy_asks.entry(buddy).or_default();
        asks.retain(|(_, _, at)| now.saturating_duration_since(*at) < PROXY_STORE_ASK_TTL);
        if !asks.iter().any(|(rid, _, _)| *rid == request_id) {
            if asks.len() >= MAX_PENDING_PROXY_ASKS_PER_BUDDY {
                // Keep the entries already here rather than evicting the
                // oldest. The buddy admits the first
                // `MAX_PROXY_FORWARDS_PER_SENDER` asks of its window, so the
                // older entries are the ones whose ACK is actually coming;
                // dropping them to make room for asks the buddy will refuse
                // loses the ACKs we need. The overflowing ask is simply not
                // tracked — its record ages out of `ember_pending_proxy_overlay`
                // exactly as it would have when the buddy refused it.
                return;
            }
            asks.push((request_id, file_hash, now));
        }
    }

    /// Record that `buddy` accepted `PROXY_STORE`. A `CALLBACK` from anyone
    /// else is refused — that message would otherwise be an unauthenticated
    /// "connect to this IP" gadget.
    fn note_proxy_buddy(&mut self, buddy: EmberNodeId, now: Instant) {
        self.our_proxy_buddies
            .retain(|_, at| now.saturating_duration_since(*at) < CALLBACK_CLIENT_TTL);
        if self.our_proxy_buddies.len() >= MAX_OUR_PROXY_BUDDIES
            && !self.our_proxy_buddies.contains_key(&buddy)
        {
            if let Some(oldest) = self
                .our_proxy_buddies
                .iter()
                .min_by_key(|(_, at)| *at)
                .map(|(id, _)| *id)
            {
                self.our_proxy_buddies.remove(&oldest);
            }
        }
        self.our_proxy_buddies.insert(buddy, now);
    }

    /// Ceiling on outstanding proxy grants.
    ///
    /// Every sibling map in this struct carries one; this was the exception,
    /// holding only a TTL. A firewalled node with a large library inserts one
    /// entry per ACKed (buddy, file) pair, so roughly 8,600 per buddy
    /// accumulate across the six-hour window — and the TTL only runs when
    /// [`Self::prune_proxy_asks`] is called, which until now happened solely
    /// while we were actively sending `PROXY_STORE`. If publishing stopped for
    /// any reason (a HighID acquired, the library unshared, the transport
    /// disabled) nothing swept it again and the map froze at its high-water
    /// mark for the life of the process, holding grants that had all lapsed.
    const MAX_PROXY_FILE_GRANTS: usize = 8192;

    pub(crate) fn prune_proxy_asks(&mut self, now: Instant) {
        self.pending_proxy_asks.retain(|_, asks| {
            asks.retain(|(_, _, at)| now.saturating_duration_since(*at) < PROXY_STORE_ASK_TTL);
            !asks.is_empty()
        });
        // Expired grants are a prefix of the order, and past the cap the
        // oldest go first, so both stop at the first live grant that is
        // neither.
        while let Some(&(key, at)) = self.proxy_grant_order.front() {
            let live = self.proxy_file_grants.get(&key) == Some(&at);
            if live
                && now.saturating_duration_since(at) < CALLBACK_CLIENT_TTL
                && self.proxy_file_grants.len() <= Self::MAX_PROXY_FILE_GRANTS
            {
                break;
            }
            self.proxy_grant_order.pop_front();
            if live {
                self.proxy_file_grants.remove(&key);
            }
        }
    }

    fn note_proxy_grant(&mut self, key: (EmberNodeId, [u8; 16]), now: Instant) {
        if self.proxy_file_grants.insert(key, now) == Some(now) {
            return;
        }
        let pos = self.proxy_grant_order.partition_point(|(_, at)| *at <= now);
        self.proxy_grant_order.insert(pos, (key, now));
        // Renewals leave their earlier pair behind; drop those once they
        // outnumber the live ones, which keeps this amortised O(1).
        if self.proxy_grant_order.len() > 2 * self.proxy_file_grants.len() + 64 {
            let grants = &self.proxy_file_grants;
            self.proxy_grant_order
                .retain(|(key, at)| grants.get(key) == Some(at));
        }
    }

    fn complete_proxy_store_ask(
        &mut self,
        buddy: EmberNodeId,
        request_id: u32,
        now: Instant,
    ) -> bool {
        self.prune_proxy_asks(now);
        let Some(asks) = self.pending_proxy_asks.get_mut(&buddy) else {
            return false;
        };
        let Some(idx) = asks.iter().position(|(rid, _, _)| *rid == request_id) else {
            return false;
        };
        let (_, file_hash, _) = asks.remove(idx);
        if asks.is_empty() {
            self.pending_proxy_asks.remove(&buddy);
        }
        self.note_proxy_buddy(buddy, now);
        self.note_proxy_grant((buddy, file_hash), now);
        true
    }

    /// Token a firewalled source record names, and that `CALLBACK` must echo.
    pub fn callback_token(&self, file_hash: &[u8; 16]) -> [u8; 16] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ember-dht-callback-token-v1");
        hasher.update(&self.signing_key.to_bytes());
        hasher.update(file_hash);
        let digest = hasher.finalize();
        let mut token = [0u8; 16];
        token.copy_from_slice(&digest.as_bytes()[..16]);
        token
    }

    fn callback_grant_ok(&self, buddy: EmberNodeId, file_hash: [u8; 16], token: [u8; 16], now: Instant) -> bool {
        // The token only ties the `CALLBACK` to a file we published. The buddy
        // was handed it in the record it proxied, as was every reader of that
        // record, so what stands between a buddy and a connection to an
        // address it named is the grant below, `callback_dest_ok` and the
        // connect budgets, not this comparison.
        if token == [0u8; 16] || !callback_tokens_match(&self.callback_token(&file_hash), &token) {
            return false;
        }
        self.proxy_file_grants
            .get(&(buddy, file_hash))
            .is_some_and(|at| now.saturating_duration_since(*at) < CALLBACK_CLIENT_TTL)
    }

    fn is_recent_proxy_buddy(&self, buddy: EmberNodeId, now: Instant) -> bool {
        self.our_proxy_buddies
            .get(&buddy)
            .is_some_and(|at| now.saturating_duration_since(*at) < CALLBACK_CLIENT_TTL)
    }

    fn accept_callback_forward(&mut self, sender: EmberNodeId, from_ip: IpAddr, now: Instant) -> bool {
        Self::admit_budgeted(
            &mut self.callback_forwards,
            sender,
            from_ip,
            now,
            CALLBACK_FORWARD_WINDOW,
            CALLBACK_FORWARD_INFLIGHT,
            MAX_CALLBACK_FORWARDS_IN_FLIGHT,
            MAX_CALLBACK_FORWARDS_PER_SENDER,
            MAX_CALLBACK_FORWARDS_PER_ADDR,
        )
    }

    /// Whether to connect back to `searcher` for a `CALLBACK` from `buddy`:
    /// within the in-flight cap, the buddy's rate, and the searcher's own
    /// address and /24 shares.
    fn accept_callback_connect(&mut self, buddy: EmberNodeId, searcher: Ipv4Addr, now: Instant) -> bool {
        let net = u32::from(searcher) >> 8;
        let same_net = self
            .callback_connects
            .iter()
            .filter(|(at, _, ip)| {
                now.saturating_duration_since(*at) < CALLBACK_CONNECT_WINDOW
                    && matches!(ip, IpAddr::V4(v4) if u32::from(*v4) >> 8 == net)
            })
            .count();
        if same_net >= MAX_CALLBACK_CONNECTS_PER_SEARCHER_SUBNET {
            return false;
        }
        Self::admit_budgeted(
            &mut self.callback_connects,
            buddy,
            IpAddr::V4(searcher),
            now,
            CALLBACK_CONNECT_WINDOW,
            CALLBACK_CONNECT_INFLIGHT,
            MAX_CALLBACK_CONNECTS_IN_FLIGHT,
            MAX_CALLBACK_CONNECTS_PER_BUDDY,
            MAX_CALLBACK_CONNECTS_PER_SEARCHER,
        )
    }

    /// Admit one unit of relay work against a concurrency cap and a per-peer
    /// rate.
    ///
    /// The two limits are measured over *different* spans, which is the whole
    /// point. `max_in_flight` is a concurrency bound, so it counts only what
    /// was admitted inside `in_flight_window` — a slot lives at most that long,
    /// so counting arrivals inside it bounds what can still be alive without
    /// ever observing a completion. `max_per_sender` is a fairness/anti-flood
    /// rate, so it counts the whole `window`.
    ///
    /// Measuring both over `window` (as this used to) collapsed the
    /// concurrency cap into a global per-minute rate: a buddy could relay only
    /// `max_in_flight` callbacks a *minute* no matter how fast they completed,
    /// so a handful of searchers spending their per-peer quota starved every
    /// other searcher and the firewalled sources behind this buddy looked dead.
    /// [`Self::can_accept_proxy_forward`] always had the sub-window; this is
    /// the same rule.
    ///
    /// `max_per_addr` applies the per-sender rate to the source address as
    /// well, over the same `window`: the node ID is whatever the frame was
    /// signed as, and one session can sign as many.
    fn admit_budgeted(
        q: &mut VecDeque<(Instant, EmberNodeId, IpAddr)>,
        who: EmberNodeId,
        from_ip: IpAddr,
        now: Instant,
        window: Duration,
        in_flight_window: Duration,
        max_in_flight: usize,
        max_per_sender: usize,
        max_per_addr: usize,
    ) -> bool {
        while let Some((at, _, _)) = q.front() {
            if now.saturating_duration_since(*at) < window {
                break;
            }
            q.pop_front();
        }
        let in_flight = q
            .iter()
            .filter(|(at, _, _)| now.saturating_duration_since(*at) < in_flight_window)
            .count();
        if in_flight >= max_in_flight {
            return false;
        }
        let from_who = q.iter().filter(|(_, id, _)| *id == who).count();
        if from_who >= max_per_sender {
            return false;
        }
        let from_addr = q.iter().filter(|(_, _, ip)| *ip == from_ip).count();
        if from_addr >= max_per_addr {
            return false;
        }
        q.push_back((now, who, from_ip));
        true
    }

    /// Whether a connect-back to `ip:port` may be relayed or made: not to a
    /// special-use address, and not to a port below 1024. The searcher's port
    /// is its own claim and a buddy's `CALLBACK` names any address it likes,
    /// so this is what keeps either from aiming a publisher's TCP connection
    /// at a well-known service — on a CGNAT address, one belonging to someone
    /// else entirely. An eD2K client has no reason to listen down there.
    fn callback_dest_ok(ip: Ipv4Addr, port: u16) -> bool {
        port >= 1024 && !crate::security::is_special_use_v4(ip)
    }

    /// Sign a `CALLBACK_REQ` for the buddy named in a firewalled source record.
    pub fn build_callback_req(
        &mut self,
        publisher_id: EmberNodeId,
        file_hash: [u8; 16],
        searcher_tcp_port: u16,
        crypt_options: u8,
        searcher_user_hash: [u8; 16],
        callback_token: [u8; 16],
    ) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        let msg = messages::build_callback_req(
            self.local_id,
            request_id,
            publisher_id,
            file_hash,
            searcher_tcp_port,
            crypt_options,
            searcher_user_hash,
            callback_token,
        );
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Sign a `CALLBACK` (normally produced when bouncing `CALLBACK_REQ`).
    #[cfg(test)]
    pub fn build_callback(
        &mut self,
        file_hash: [u8; 16],
        searcher_ip: Ipv4Addr,
        searcher_tcp_port: u16,
        crypt_options: u8,
        searcher_user_hash: [u8; 16],
        callback_token: [u8; 16],
    ) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        let msg = messages::build_callback(
            self.local_id,
            request_id,
            file_hash,
            searcher_ip,
            searcher_tcp_port,
            crypt_options,
            searcher_user_hash,
            callback_token,
        );
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Shrink the replay cache so its eviction order can be exercised without
    /// signing [`MAX_STORE_SIG_CACHE`] records.
    #[cfg(test)]
    fn set_sig_cache_max_for_test(&mut self, max: usize) {
        self.store_sig_cache_max = max;
    }

    /// Keep the store's abuse limits in step with the routing table, which is
    /// where network size is observed.
    fn sync_store_scale(&mut self) {
        self.sync_store_scale_at(Instant::now());
    }

    /// [`Self::sync_store_scale`] with an explicit clock, so the hold on the
    /// selective-storer switch is testable.
    fn sync_store_scale_at(&mut self, now: Instant) {
        let scale = self.routing.scale();
        self.store.set_scale(scale);
        let verified = self.routing.verified_len();
        if self.selective_storer.note(verified, now) {
            tracing::info!(
                "Ember DHT: {} selective storage at {verified} verified contacts",
                if self.selective_storer.on { "starting" } else { "stopping" }
            );
        }
        // The filtered shares assume records reach us only for keys we are
        // among the closest to, which holds once the overlay is larger than
        // one replica set — the same question the switch answers.
        self.store
            .set_responsibility_filtered(self.selective_storer.on);
    }

    /// Whether this node replicates what it holds onward and holds remote
    /// publishers to the filtered shares. See [`SELECTIVE_STORER_ON_CONTACTS`].
    pub fn selective_storer(&self) -> bool {
        self.selective_storer.on
    }

    /// Re-read the routing table into the selective-storer switch, for callers
    /// about to act on it between inbound frames.
    pub fn refresh_selective_storer(&mut self) {
        self.sync_store_scale();
    }

    /// Whether we are one of the nodes responsible for holding `key`.
    ///
    /// This is Kademlia's actual question — am I among the k closest nodes to
    /// this key? — answered against the contacts we know. It replaces a fixed
    /// "close half of the ID space" rule, which rejected half of all keys
    /// outright regardless of whether any closer node existed, and which
    /// switched on the moment the table reached k contacts: exactly when a
    /// small network's every node is still trivially among the k closest to
    /// everything, so replication silently halved just as the network became
    /// interesting.
    ///
    /// Knowing fewer than k contacts means we are among the k closest by
    /// definition, so everything is stored; there, the per-key and global
    /// capacity caps in [`DhtStore`] are what bound abuse, and refusing would
    /// break publishing on a young network whose every "k closest" set
    /// necessarily includes far-away nodes.
    ///
    /// Asked once per record, so a 64-record `STORE_BATCH` asks it 64 times for
    /// one datagram — which is why it takes the k-th distance straight from the
    /// routing table rather than materialising the k closest contacts and
    /// reading the last one's.
    ///
    /// A contact that says its UDP port is filtered does not count. We leave it
    /// out of every contact list ([`Self::closest_excluding`]), so a publisher's
    /// walk never finds it and a searcher's cannot ask it. Counted here, it took
    /// a place among the k from a node that could serve the key: with 30% of the
    /// overlay firewalled a record kept about 14 of its 20 copies, with half of
    /// it 10. A peer can only say this of itself, so all a false claim does is
    /// have us hold more.
    fn store_proximity_ok(&self, key: &[u8; 16]) -> bool {
        self.among_closest(key, K_BUCKET_SIZE)
    }

    /// Whether we are one of the `k` closest reachable nodes to `key` we know
    /// of. See [`Self::store_proximity_ok`].
    fn among_closest(&self, key: &[u8; 16], k: usize) -> bool {
        let key_id = EmberNodeId(*key);
        let Some(kth) = self.kth_reachable_distance(&key_id, k) else {
            return true;
        };
        let ours = self.local_id.distance(&key_id);
        ours.0 <= kth.0
    }

    /// The distance of the `k`th closest reachable node to `target` we know of,
    /// or `None` when we know fewer.
    fn kth_reachable_distance(&self, target: &EmberNodeId, k: usize) -> Option<EmberNodeId> {
        // Most tables hold no such claim, and then no contact is looked up.
        if self.peer_reach.values().any(|reach| *reach == UdpReach::Firewalled) {
            self.routing.kth_closest_distance_among(target, k, |id| {
                self.peer_reach.get(id) != Some(&UdpReach::Firewalled)
            })
        } else {
            self.routing.kth_closest_distance(target, k)
        }
    }

    /// Whether a full store should turn away a new record under `key` rather
    /// than take it and give it up at the next trim.
    ///
    /// Never one within [`Self::least_reach`], wherever the last trim reached,
    /// nor one for a key we are among the few closest to
    /// ([`KEPT_WHILE_FULL`]): those few are who the storers further out leave
    /// it to.
    fn has_no_room_for(&self, key: &[u8; 16]) -> bool {
        self.store.past_trim(key)
            && self.local_id.distance(&EmberNodeId(*key)).0 >= self.least_reach()
            && !self.among_closest(key, KEPT_WHILE_FULL)
    }

    /// How far from us a key may lie and be taken however full the store is:
    /// half the way to our k-th closest reachable node.
    ///
    /// The k nodes nearest to us share the keys out to the last of them, so that
    /// distance spans about the share of the keyspace that is ours to hold. The
    /// store's own boundary follows what is filed with us, which anyone can put
    /// next to our ID; this follows who is near us, which takes nodes there, in
    /// several /24s. Half of it, as a store twice over its size has a true
    /// boundary about there and should keep to it. Knowing fewer than k nodes,
    /// the whole keyspace is ours.
    fn least_reach(&self) -> [u8; 16] {
        let share = self
            .kth_reachable_distance(&self.local_id, K_BUCKET_SIZE)
            .map_or(u128::MAX, |kth| u128::from_be_bytes(kth.0));
        (share / 2).to_be_bytes()
    }

    /// Contacts closest to `target`, minus the peer that asked.
    ///
    /// The asker is added to our table at the top of `handle_message`, and
    /// its distance to itself is zero, so an unfiltered reply always led with
    /// the one contact it definitely already has — spending a slot of a
    /// response that is capped by both count and datagram size.
    ///
    /// Sized to [`messages::MAX_CONTACTS_PER_DATAGRAM`]: anything past what one
    /// datagram carries is dropped by the encoder, and the session peers below
    /// are appended last.
    fn closest_excluding(
        &self,
        target: &EmberNodeId,
        asker: EmberNodeId,
        session_contacts: &[EmberContact],
    ) -> Vec<EmberContact> {
        let budget = messages::MAX_CONTACTS_PER_DATAGRAM;
        let mut closest = self.routing.find_closest(target, 2 * budget + 1);
        // A contact that told us its own UDP port is filtered is one the asker
        // cannot reach: it reaches us through a mapping its own traffic opened.
        // Handing it out cost every asker a probe, and a lookup that seeded it a
        // query timeout, for an address that was never going to answer.
        closest.retain(|c| {
            c.node_id != asker && self.peer_reach(&c.node_id) != Some(UdpReach::Firewalled)
        });
        // Contacts that have answered us first, then within each group the ones
        // that say unsolicited UDP reaches them, nearest first within each
        // tier: one that has only ever pinged us, and says nothing about its
        // port, may be behind a NAT the asker cannot cross. It still fills a
        // reply the others cannot.
        let now = Instant::now();
        closest.sort_by_key(|c| {
            let answered = self.has_answered(&c.node_id, now);
            let open = self.peer_reach(&c.node_id) == Some(UdpReach::Open);
            (!answered, !open)
        });
        closest.truncate(budget);
        // LAN/CGNAT session peers live beside the public table when
        // `block_private_ips` is on. A neighbour on that island already
        // reached us firsthand; handing them those contacts fills the
        // island. They are never included for a public asker (the caller
        // passes an empty slice).
        //
        // Up to half the reply is held for them. The table can fill a reply
        // on its own, and it cannot hold these at all, so without a share
        // they only ever reached an island whose public view was thin.
        let mut extras: Vec<&EmberContact> = session_contacts
            .iter()
            .filter(|e| e.node_id != asker && e.node_id != self.local_id)
            .filter(|e| !closest.iter().any(|c| c.node_id == e.node_id))
            .collect();
        extras.sort_by_key(|e| e.node_id.distance(target).0);
        extras.dedup_by_key(|e| e.node_id);
        closest.truncate(budget - extras.len().min(budget / 2));
        let room = budget - closest.len();
        closest.extend(extras.into_iter().take(room).cloned());
        closest
    }

    /// A request id no peer can predict from the ones it was sent: each
    /// steps past the last by a random amount, so ids stay distinct across
    /// everything outstanding while a peer that saw ours cannot guess the
    /// ones we sent its neighbours.
    fn next_request_id(&mut self) -> u32 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1 + u32::from(rand::random::<u16>()));
        if self.next_request_id == 0 {
            self.next_request_id = 1;
        }
        id
    }

    /// Build a signed `PING` frame addressed from us. Returns the
    /// `request_id` (for pending-waiter tracking) and the wire bytes.
    /// The frame includes our Ed25519 public key so a peer who has
    /// never seen us can verify the signature and learn our identity.
    pub fn build_ping(&mut self) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        let msg = messages::build_ping_advertising(
            self.local_id,
            request_id,
            self.advertised_reach,
            self.advertised_store_budget,
            self.answers_store_offers,
        );
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Build a signed `FIND_NODE` frame querying for `target`. Returns
    /// the `request_id` and the wire bytes. The answer (`FOUND_NODE`)
    /// arrives via [`Self::handle_message`] as `found_node`.
    pub fn build_find_node(&mut self, target: EmberNodeId) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        let msg = messages::build_find_node(self.local_id, request_id, target);
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Build a signed `ANNOUNCE_PEER` carrying a contact-list gossip dump.
    /// The peer answers with `PEER_LIST` (see [`Self::handle_message`]).
    pub fn build_announce_peer(&mut self, contacts: Vec<EmberContact>) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        let msg = messages::build_announce_peer(self.local_id, request_id, contacts);
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Build a signed `CHANNEL_MSG` gossip frame. No ack is expected.
    ///
    /// Empty, the frame `prepare_outgoing` declines to send, for a body too
    /// large for one datagram. A room line near the 4096-byte text cap seals to
    /// one; such a body is not a bug in the encoder's callers but a line nobody
    /// can be sent, so it is refused here rather than tripping the encoder's
    /// assertion. The send paths say so to the user (`chat_gossip_frame`).
    pub fn build_channel_msg(&mut self, body: Vec<u8>) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        if body.len() > messages::MAX_DELIVERABLE_PAYLOAD {
            tracing::debug!(
                "Ember channel gossip: a {}-byte body does not fit a datagram; not sent",
                body.len()
            );
            return (request_id, Vec::new());
        }
        let msg = messages::build_channel_msg(self.local_id, request_id, body);
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Build a signed `CHANNEL_RELAY` frame for a HighID overlay hop.
    pub fn build_channel_relay(&mut self, body: Vec<u8>) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        if body.len() > messages::MAX_DELIVERABLE_PAYLOAD {
            tracing::debug!(
                "Ember channel relay: a {}-byte envelope does not fit a datagram; not sent",
                body.len()
            );
            return (request_id, Vec::new());
        }
        let msg = messages::build_channel_relay(self.local_id, request_id, body);
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Build a signed `STORE_RECORD` frame carrying a publisher-signed
    /// `record` under `key`. The answer (`STORE_ACK`) arrives via
    /// [`Self::handle_message`] as `store_ack_request_id`.
    pub fn build_store(
        &mut self,
        key: [u8; 16],
        record: Vec<u8>,
        record_signature: [u8; 64],
    ) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        let msg =
            messages::build_store_record(self.local_id, request_id, key, record, record_signature);
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Ask a HighID buddy to fan out our publisher-signed firewalled source
    /// record (`PROXY_STORE`). Same payload shape as `STORE_RECORD`.
    pub fn build_proxy_store(
        &mut self,
        key: [u8; 16],
        record: Vec<u8>,
        record_signature: [u8; 64],
    ) -> (u32, Vec<u8>) {
        let request_id = self.next_request_id();
        let msg =
            messages::build_proxy_store(self.local_id, request_id, key, record, record_signature);
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// Sign a `PROXY_STORE_ACK` for `request_id` / `key` (caller sends after
    /// successfully starting the fan-out publish).
    pub fn build_proxy_store_ack_frame(&self, request_id: u32, key: [u8; 16]) -> Vec<u8> {
        let msg = messages::build_proxy_store_ack(self.local_id, request_id, key);
        messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub)
    }

    /// Build a signed `FIND_VALUE` frame querying for `keys` from
    /// `start_position` in the responder's list for `keys[0]`. The answer
    /// (`FOUND_VALUE`, or `FOUND_NODE` if the peer has no record) arrives
    /// via [`Self::handle_message`].
    ///
    /// Keys past [`messages::MAX_FIND_VALUE_KEYS`] move into the constraint
    /// block rather than being dropped. That run's count byte cannot grow — a
    /// peer refuses a higher count at decode and answers nothing at all, costing
    /// the whole query timeout — but the block trails the fields an older decoder
    /// reads, so it ignores the surplus instead of refusing the frame. A long
    /// query therefore narrows on peers that understand it and is merely
    /// unnarrowed on the ones that do not, where the caller's own filename filter
    /// still applies. Anything past [`messages::MAX_FIND_VALUE_KEYS_TOTAL`] is
    /// dropped; callers pass keys most-selective-first.
    ///
    /// `resume_after` names, for a page follow-up, the records the last page
    /// ended on, so the responder can find where they are now; it is empty for
    /// a node's first query.
    pub fn build_find_value_resuming(
        &mut self,
        mut keys: Vec<[u8; 16]>,
        start_position: u16,
        mut constraints: messages::ValueConstraints,
        resume_after: messages::ResumeAnchors,
    ) -> (u32, Vec<u8>) {
        if keys.len() > messages::MAX_FIND_VALUE_KEYS {
            let surplus = keys.split_off(messages::MAX_FIND_VALUE_KEYS);
            constraints.extra_keys.extend(surplus);
        }
        constraints
            .extra_keys
            .truncate(messages::MAX_FIND_VALUE_EXTRA_KEYS);
        let request_id = self.next_request_id();
        let msg = messages::build_find_value_resuming(
            self.local_id,
            request_id,
            keys,
            start_position,
            constraints,
            resume_after,
        );
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        (request_id, bytes)
    }

    /// [`Self::build_find_value_resuming`] for a query that names no anchors.
    #[cfg(test)]
    pub fn build_find_value(
        &mut self,
        keys: Vec<[u8; 16]>,
        start_position: u16,
        constraints: messages::ValueConstraints,
    ) -> (u32, Vec<u8>) {
        self.build_find_value_resuming(keys, start_position, constraints, messages::ResumeAnchors::default())
    }

    /// Build a signed `STORE_BATCH` carrying as many of `records` as fit one
    /// unfragmented datagram.
    ///
    /// Returns the frame, its request id, and how many records it took, so
    /// the caller can send the remainder in a following batch. Returns `None`
    /// when `records` is empty or the first record alone is too large.
    pub fn build_store_batch(
        &mut self,
        records: &[messages::BatchedRecord],
    ) -> Option<(u32, Vec<u8>, usize)> {
        let mut used = 1usize; // the record count byte
        let mut taken = 0usize;
        for rec in records.iter().take(messages::MAX_STORE_BATCH_RECORDS) {
            let cost = messages::batched_record_wire_len(rec.record.len());
            if used + cost > messages::MAX_UNFRAGMENTED_PAYLOAD {
                // Stop at the first record that does not fit rather than
                // skipping it: `taken` is a prefix length, and the caller
                // relies on that to line the ack bitmap up with the records
                // it queued. A record too large to ever fit is handled by the
                // caller, which drops that one record and continues.
                break;
            }
            used += cost;
            taken += 1;
        }
        if taken == 0 {
            return None;
        }
        let request_id = self.next_request_id();
        let msg = messages::build_store_batch(self.local_id, request_id, records[..taken].to_vec());
        let bytes = messages::encode_message(&msg, &self.signing_key, true, &self.local_noise_pub);
        Some((request_id, bytes, taken))
    }

    /// Whether a record can ever be carried in a batch at all.
    ///
    /// Admission is now the FOUND_VALUE pack budget, which also fits a
    /// one-record batch, so a freshly stored body always returns true. Kept
    /// so a stale queued record (or a future encoder bug) is skipped rather
    /// than stalling every record behind it.
    pub fn record_fits_a_batch(record_len: usize) -> bool {
        /// The leading record-count byte every batch payload carries.
        const COUNT_BYTE: usize = 1;
        COUNT_BYTE + messages::batched_record_wire_len(record_len)
            <= messages::MAX_UNFRAGMENTED_PAYLOAD
    }

    /// Keep a copy of a record we are publishing, when this node is one of
    /// those responsible for its key.
    ///
    /// Kademlia expects a publisher that is itself among the closest nodes to
    /// a key to hold the record like any other storer. Publishing only ever
    /// sends `STORE_RECORD` to *other* contacts, so without this the node that
    /// is often nearest its own keys is the one node guaranteed not to serve
    /// them. On a small network that is fatal: with two peers, each one's
    /// records live exclusively on the other, and neither can answer a
    /// `FIND_VALUE` for what it published itself.
    ///
    /// Returns whether the record was stored (false when we are not
    /// responsible for the key, or the store rejected it).
    ///
    /// Uses the same responsibility test as the inbound `STORE_RECORD` path,
    /// so a publisher holds its own record on exactly the keys it would hold
    /// someone else's.
    pub fn store_own_record(&mut self, record: &SignedRecord) -> bool {
        if !self.store_proximity_ok(&record.keyword_hash) {
            return false;
        }
        self.sync_store_scale();
        self.store
            .store(record.keyword_hash, record.data.clone(), record.signature)
    }

    /// Blobs we already hold for `key`, in `FOUND_VALUE` wire form.
    ///
    /// A search only ever queries other nodes, so records in our own store are
    /// invisible to our own lookups. That is wrong at any size — we may be the
    /// closest node to the key — and on a small network it is the difference
    /// between finding everything and finding nothing.
    ///
    /// `extra_keys` keeps only the records carrying every one of them, which
    /// are the ones a remote peer would serve first and the only ones this
    /// build's own search keeps, rather than contributing everything under the
    /// primary key and relying on a downstream filter to clean up. `constraints` likewise: they
    /// are applied before the cap, exactly as a responder applies them before
    /// it packs, or a narrow search seeded from a large key would be handed
    /// the first records under it and find none of the ones it asked for.
    pub fn local_records(
        &self,
        key: &[u8; 16],
        extra_keys: &[[u8; 16]],
        constraints: &messages::ValueConstraints,
    ) -> Vec<Vec<u8>> {
        let mut keys = Vec::with_capacity(1 + extra_keys.len());
        keys.push(*key);
        keys.extend_from_slice(extra_keys);
        // Deliberately not `intersect_find_value_records`: that packs to what one
        // datagram can carry, which for typical filenames is about five records.
        // Nothing is being sent here — this is our own store being read to seed a
        // local search — so applying a wire limit to it simply threw away most of
        // the answer, and did so worst on a small network, where this node holds
        // much of the index.
        //
        // How much of a search's result budget this may actually occupy is the
        // searcher's call, not ours: see `MAX_LOCAL_SEED_RESULTS`. The cap here is
        // only so one enormous key cannot hand the caller an unbounded vector.
        //
        // The searcher takes our store's records on its word only up to its share
        // per file and digest, so records within that share go first. Capping in
        // store order would let a key dominated by a few files fill the cap with
        // records the seed then turns away, leaving the rest of the key's files
        // out. The records past the share follow rather than being dropped: they
        // are what a remote copy confirms.
        intersect_live_records(&self.store, &keys)
            .map(|(_key, records, matching)| {
                let mut taken: HashMap<([u8; 16], [u8; 32]), usize> = HashMap::new();
                let (within, beyond): (Vec<_>, Vec<_>) = records
                    .into_iter()
                    .take(matching)
                    .filter(|r| super::publish::record_matches_constraints(&r.data, constraints))
                    .partition(|r| {
                        super::search::publisher_share(&r.data).is_none_or(|share| {
                            let n = taken.entry(share).or_insert(0);
                            *n += 1;
                            *n <= super::search::MAX_PUBLISHERS_PER_FILE_PER_NODE
                        })
                    });
                within
                    .into_iter()
                    .chain(beyond)
                    .take(messages::MAX_FOUND_VALUE_RECORDS)
                    .map(record_blob)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Sign a keyword record with our identity, ready to publish. The
    /// engine owns the signing key, so record construction lives here.
    ///
    /// The media-carrying variant below is what production publishes go
    /// through; this one is reached only by the `debug_assertions` harness
    /// publish command and by the tests, so it is gated with them.
    #[cfg(any(test, debug_assertions))]
    pub fn build_keyword_record(
        &self,
        keyword: &str,
        file_hash: [u8; 16],
        ember_file_hash: [u8; 32],
        file_size: u64,
        file_name: &str,
    ) -> SignedRecord {
        SignedRecord::keyword(
            keyword,
            file_hash,
            ember_file_hash,
            file_size,
            file_name,
            &self.signing_key,
        )
    }

    /// The same, announcing the media metadata the publisher holds for the file.
    #[allow(clippy::too_many_arguments)]
    pub fn build_keyword_record_with_media(
        &self,
        keyword: &str,
        file_hash: [u8; 16],
        ember_file_hash: [u8; 32],
        file_size: u64,
        file_name: &str,
        media: Option<&crate::types::MediaMetadata>,
    ) -> SignedRecord {
        SignedRecord::keyword_with_media(
            keyword,
            file_hash,
            ember_file_hash,
            file_size,
            file_name,
            media,
            &self.signing_key,
        )
    }

    /// Sign a source record advertising `contact` as a source for
    /// `file_hash`, ready to publish on the file's source key. The contact
    /// is part of the signed payload, so a downloader can dial it after
    /// verifying the signature.
    pub fn build_source_record(
        &self,
        file_hash: [u8; 16],
        ember_file_hash: [u8; 32],
        file_size: u64,
        file_name: &str,
        contact: SourceContact,
    ) -> SignedRecord {
        SignedRecord::source(
            file_hash,
            ember_file_hash,
            file_size,
            file_name,
            contact,
            &self.signing_key,
        )
    }

    /// Local store stats `(distinct_keys, total_records)` for diagnostics.
    pub fn store_stats(&self) -> (usize, usize) {
        (self.store.key_count(), self.store.total_records())
    }

    /// Whether we already hold the copy under `key` whose signature starts with
    /// `signature_prefix`. See [`DhtStore::holds_copy`].
    #[cfg(test)]
    pub(crate) fn holds_copy(&self, key: &[u8; 16], signature_prefix: &[u8; 8]) -> bool {
        self.store.holds_copy(key, signature_prefix)
    }

    /// See [`DhtStore::set_clock_for_test`].
    #[cfg(test)]
    pub(crate) fn set_clock_for_test(&mut self, at: std::time::Instant) {
        self.store.set_clock_for_test(at);
    }

    /// See [`DhtStore::set_stamp_offered_copies_for_test`].
    #[cfg(test)]
    pub(crate) fn set_stamp_offered_copies_for_test(&mut self, on: bool) {
        self.store.set_stamp_offered_copies_for_test(on);
    }

    /// Bytes the local store's records are charged, and the most it may hold:
    /// how close it is to evicting or refusing for space.
    pub fn store_byte_usage(&self) -> (usize, usize) {
        self.store.byte_usage()
    }

    /// See [`DhtStore::shrink_key_budget_for_test`].
    #[cfg(test)]
    pub(crate) fn shrink_store_for_test(&mut self, keys: usize) {
        self.store.shrink_key_budget_for_test(keys);
    }

    /// Store refusals counted on the local store (signature, timestamp, caps).
    pub fn store_reject_stats(&self) -> StoreRejectStats {
        self.store.reject_stats()
    }

    /// Records refused because nothing could have parsed them: the inbound
    /// frames wire decode turned away, plus the bodies the store's own length
    /// floor refused.
    ///
    /// One cause reached from two sides. `accept_record` bails at
    /// `parse_unverified` before the store is asked, so the wire path can only
    /// ever reach the first; the paths that skip wire decode entirely — `store_own_record`,
    /// the proxy replica, restore — can only ever reach the second. Nothing
    /// double-counts, and splitting them would leave the store's half with no
    /// diagnostic surfacing it.
    pub fn store_reject_verify(&self) -> u64 {
        self.store_reject_verify
            .saturating_add(self.store.reject_stats().unparseable)
    }

    pub fn store_reject_source_ip(&self) -> u64 {
        self.store_reject_source_ip
    }

    pub fn store_reject_proximity(&self) -> u64 {
        self.store_reject_proximity
    }

    /// Verified inbound keyword records whose key no word in their own signed
    /// name hashes to.
    ///
    /// Counted where the record is known to be genuine and new — past the
    /// signature check and past the replay collapse — so a retransmit storm
    /// cannot inflate it, and unsigned junk cannot appear here at all. Counted before
    /// the proximity gate and the store's caps, because the question is what
    /// publishers are doing rather than what we happened to keep.
    ///
    /// Read it as two different findings depending on the shape. A count that
    /// climbs against a handful of publishers is someone choosing keys rather
    /// than deriving them — the aiming the store's eviction rankers are
    /// vulnerable to, and the evidence that would justify enforcing the rule
    /// this only measures. A count that climbs broadly, across publishers, is
    /// far more likely to be our own two tokenizers having drifted apart.
    pub fn keyword_key_off_name(&self) -> u64 {
        self.keyword_key_off_name
    }

    /// Inbound records of a type this build does not know that the store took.
    ///
    /// Stored rather than refused so a new record type is not a wire break,
    /// and counted because such a record escapes every rule tied to a known
    /// type. Counted on acceptance, past the replay collapse, so a retransmit
    /// is not a second record. A count that climbs after a release that
    /// introduced a type is the network upgrading; one that climbs with no such
    /// release is someone using the gap.
    pub fn unknown_record_types_stored(&self) -> u64 {
        self.unknown_record_types_stored
    }

    /// Local store stats `(distinct_keys, total_records)` restricted to
    /// records authored by someone else — what this node is genuinely
    /// storing on the network's behalf, as opposed to [`Self::store_stats`],
    /// which also counts a record of our own that happens to have landed in
    /// our own store.
    pub fn foreign_store_stats(&self) -> (usize, usize) {
        self.store.foreign_stats(&self.ed25519_public_key())
    }

    /// Snapshot of live store keys for the diagnostic UI (capped).
    pub fn store_entries(&self, max: usize) -> Vec<DhtStoreEntry> {
        self.store.snapshot(max)
    }

    /// Drop expired records from the local store. Returns how many went.
    pub fn expire_records(&mut self) -> usize {
        self.store.expire()
    }

    // ── Persistence (slice 7) ──

    /// Bulk-load persisted contacts (from `nodes_ember.dat`) into the
    /// routing table at startup. Detaches the range filter for the pass so a
    /// still-loading `ipfilter.dat` cannot refuse the whole bootstrap set.
    ///
    /// Returns the ids that took a bucket slot — see
    /// [`RoutingTable::load_contacts`] for why the caller must not infer that
    /// from [`Self::contact_for`].
    pub fn load_contacts(&mut self, contacts: Vec<EmberContact>) -> Vec<EmberNodeId> {
        self.routing.load_contacts(contacts)
    }

    // ── Maintenance (slice 6) ──

    /// Bucket indices to refresh this cycle (longest without a lookup first,
    /// capped at `max`). See [`RoutingTable::buckets_for_refresh`].
    pub fn buckets_for_refresh(&self, threshold_secs: i64, max: usize, force: bool) -> Vec<usize> {
        self.routing.buckets_for_refresh(threshold_secs, max, force)
    }

    /// Record that a node lookup for `target` started. See
    /// [`RoutingTable::note_lookup`].
    pub fn note_lookup(&mut self, target: &EmberNodeId, now: i64) {
        self.routing.note_lookup(target, now);
    }

    /// Generate a random target ID that falls in bucket `bucket_idx`
    /// relative to our own ID — i.e. the XOR distance from us has its
    /// highest set bit at `bucket_idx`. A `FIND_NODE` for this target
    /// refreshes that bucket (standard Kademlia bucket refresh).
    pub fn random_target_in_bucket(&self, bucket_idx: usize) -> EmberNodeId {
        let mut d = [0u8; 16];
        for byte in d.iter_mut() {
            *byte = rand::random();
        }
        // Bit `i` (0 = LSB of the last byte … 127 = MSB of the first byte)
        // maps to byte `15 - i/8`, bit `i % 8`. For the leading set bit to
        // land exactly at `bucket_idx`: clear every higher bit, set
        // `bucket_idx`, leave lower bits random.
        for i in 0..ID_BITS {
            let byte = 15 - i / 8;
            let bit = i % 8;
            if i > bucket_idx {
                d[byte] &= !(1 << bit);
            } else if i == bucket_idx {
                d[byte] |= 1 << bit;
            }
        }
        let mut target = [0u8; 16];
        for j in 0..16 {
            target[j] = self.local_id.0[j] ^ d[j];
        }
        EmberNodeId(target)
    }

    /// Contacts to liveness-ping this cycle: those not heard from in more
    /// than `threshold_secs` (or all, when `force`), capped at `max`.
    ///
    /// Verified contacts and unverified leads draw on separate shares of the
    /// budget. Leads arrive with `last_seen == 0`, so ranking the two together
    /// by staleness placed every lead ahead of every proven contact and left
    /// nothing to refresh the table with: a node that had finished joining
    /// spent its whole budget re-probing gossip while the contacts it actually
    /// routes through aged past the timeout and were evicted.
    ///
    /// Leads keep a reserved minority share and take everything the verified
    /// side does not claim, so a starved table — few verified contacts, many
    /// leads — still spends nearly the whole (deliberately wider) budget
    /// finding out which leads are real.
    pub fn contacts_due_for_ping(
        &self,
        now: i64,
        threshold_secs: i64,
        max: usize,
        force: bool,
    ) -> Vec<EmberContact> {
        if max == 0 {
            return Vec::new();
        }
        let (mut leads, mut verified): (Vec<EmberContact>, Vec<EmberContact>) = self
            .routing
            .all_contacts()
            .into_iter()
            .filter(|c| force || !c.is_verified() || (now - c.last_seen) > threshold_secs)
            .partition(|c| !c.is_verified());

        verified.sort_by_key(|c| c.last_seen); // stalest first
                                               // Leads have no staleness to rank by, so prefer those we have not
                                               // already failed against: a wall of dead gossip would otherwise hold
                                               // the reserve until it faults out, keeping fresh leads unprobed.
        leads.sort_by_key(|c| c.failed_queries);

        let lead_reserve = max.div_ceil(LEAD_PING_RESERVE_DIVISOR).min(leads.len());
        let mut due: Vec<EmberContact> = verified.into_iter().take(max - lead_reserve).collect();
        due.extend(leads.into_iter().take(max - due.len()));
        due
    }

    /// Record one failed liveness query against a contact. Returns `true`
    /// if it has now exceeded `MAX_FAILED_QUERIES` and should be evicted.
    pub fn mark_failed_contact(&mut self, node_id: &EmberNodeId) -> bool {
        self.routing.mark_failed(node_id)
    }

    /// Evict a dead contact and promote a replacement from the cache.
    pub fn evict_contact(&mut self, node_id: &EmberNodeId) -> bool {
        self.routing.evict_and_replace(node_id)
    }

    /// Collect locally-stored records due for republish (see
    /// [`DhtStore::take_republish_batch`]).
    pub fn take_republish_batch(
        &mut self,
        interval: std::time::Duration,
        max: usize,
        force: bool,
    ) -> Vec<(Vec<u8>, [u8; 64])> {
        self.store.take_republish_batch(interval, max, force)
    }

    /// Records worth carrying across a restart (see
    /// [`DhtStore::persistable`]).
    pub fn persistable_records(&self, max: usize) -> Vec<super::store::PersistedRecord> {
        self.store.persistable(max)
    }

    /// Load persisted records back into the store, returning how many were
    /// accepted (see [`DhtStore::restore`]).
    pub fn restore_records(&mut self, records: super::store::VerifiedRecords) -> usize {
        self.store.restore_verified(records)
    }

    /// Records waiting to be replicated onward (see
    /// [`DhtStore::republish_backlog`]).
    pub fn republish_backlog(&self, interval: Duration) -> usize {
        self.store.republish_backlog(interval)
    }

    /// Re-arm a record whose republish was never queued (see
    /// [`DhtStore::mark_republish_due`]).
    pub fn mark_republish_due(&mut self, key: &[u8; 16], signature: &[u8; 64]) {
        self.store.mark_republish_due(key, signature);
    }

    /// [`Self::handle_incoming`] with no session peers to offer. Every
    /// production caller has a (possibly empty) slice to hand, so this is a
    /// convenience for the tests that predate the parameter.
    #[cfg(test)]
    pub fn handle_message(
        &mut self,
        payload: &[u8],
        from: SocketAddr,
        remote_noise_pub: [u8; 32],
        now: i64,
    ) -> DhtInbound {
        self.handle_incoming(payload, from, remote_noise_pub, now, &[])
    }

    /// Handle one decrypted inbound DHT frame from `from` over a Noise
    /// session whose peer static key is `remote_noise_pub`. `now` is a
    /// unix timestamp used for contact freshness.
    ///
    /// Every validly-signed frame teaches us a contact (Kademlia learns
    /// from all traffic). A `PING` additionally yields a signed `PONG`
    /// in `responses`.
    ///
    /// `session_contacts` tops `FIND_NODE` / `ANNOUNCE_PEER` / `FIND_VALUE`
    /// misses up with firsthand session peers the public table refused. Pass
    /// an empty slice for a public asker — those addresses are only ever
    /// shared back onto the island they came from.
    pub fn handle_incoming(
        &mut self,
        payload: &[u8],
        from: SocketAddr,
        remote_noise_pub: [u8; 32],
        now: i64,
        session_contacts: &[EmberContact],
    ) -> DhtInbound {
        let mut out = DhtInbound::default();

        if let Some(version) = messages::unsupported_dht_version(payload) {
            out.version_mismatch = Some(version);
            return out;
        }

        // Verifies the Ed25519 signature, the `sender_id == BLAKE3(pubkey)[..16]`
        // binding, and — against `remote_noise_pub` — that the frame was signed
        // for *this* Noise session. A frame that decodes here is therefore
        // attributable to its sender_id and was sent by the party that owns the
        // session, so the address and static key we learn below are genuinely
        // theirs and cannot be a replay captured from another session.
        let msg = match messages::decode_message(payload, true, &remote_noise_pub) {
            Ok(m) => m,
            Err(e) => {
                out.error = Some(e.to_string());
                return out;
            }
        };
        out.sender_id = Some(msg.sender_id);
        self.sync_store_scale();

        // Learn the sender as a contact. `sender_pub_key` is always
        // present because we decoded with `has_pub_key = true`; the
        // binding check above guarantees it matches `sender_id`.
        if let Some(ed25519_pub) = msg.sender_pub_key {
            let contact = EmberContact {
                node_id: msg.sender_id,
                addr: from,
                noise_pub: remote_noise_pub,
                ed25519_pub,
                last_seen: now,
                failed_queries: 0,
            };
            out.sender_contact = Some(contact.clone());
            if let Some(sought) = self.sought_buddies.get_mut(&msg.sender_id) {
                sought.at = Instant::now();
                sought.heard = Some((from, remote_noise_pub));
            }
            // A publisher we relay callbacks for, heard from on a new address or
            // key: callbacks go where it is now. Only a PROXY_STORE used to
            // set this, so a NAT that re-mapped its port between republishes
            // (hours apart for a small library) had every callback sent to a
            // mapping that no longer existed. The frame is authenticated, so
            // only the publisher itself can move it.
            // A move refused over the caps leaves the entry as it was, and its
            // next PROXY_STORE from here is refused so it finds another buddy.
            let may_move = self.callback_client_may_move(msg.sender_id, from, Instant::now());
            if let Some(client) = self.callback_clients.get_mut(&msg.sender_id) {
                if may_move {
                    client.addr = from;
                    client.noise_pub = remote_noise_pub;
                }
            }
            match self.routing.add_contact(contact) {
                AddResult::Added => out.learned_contact = true,
                AddResult::PingOldest {
                    addr,
                    node_id,
                    noise_pub,
                } => out.ping_oldest.push((addr, node_id, noise_pub)),
                AddResult::Rejected => {}
            }
        }
        match msg.payload {
            DhtPayload::Ping {
                versions,
                reach,
                store_budget,
                store_offers,
            } => {
                out.ping_received = true;
                self.note_peer_versions(msg.sender_id, versions);
                self.note_peer_reach(msg.sender_id, reach);
                self.note_peer_store_budget(msg.sender_id, store_budget);
                self.note_peer_store_offers(msg.sender_id, store_offers);
                let pong = messages::build_pong_advertising(
                    self.local_id,
                    msg.request_id,
                    from,
                    self.advertised_reach,
                    self.advertised_store_budget,
                    self.answers_store_offers,
                );
                out.responses
                    .push(messages::encode_message(&pong, &self.signing_key, true, &self.local_noise_pub));
            }
            DhtPayload::Pong {
                observed,
                versions,
                reach,
                store_budget,
                store_offers,
            } => {
                out.pong_received = true;
                self.note_peer_versions(msg.sender_id, versions);
                self.note_peer_reach(msg.sender_id, reach);
                self.note_peer_store_budget(msg.sender_id, store_budget);
                self.note_peer_store_offers(msg.sender_id, store_offers);
                out.pong_request_id = Some(msg.request_id);
                out.pong_observed = observed;
                // The PONG proves liveness of this session's endpoint; refresh
                // the contact's bucket position so it isn't evicted as stale.
                // Keyed on the endpoint too, because `add_contact` above may
                // have refused it and left a different one filed under the ID.
                self.routing
                    .mark_alive(&msg.sender_id, from, &remote_noise_pub);
            }
            DhtPayload::FindNode { target } => {
                out.find_node_received = true;
                let closest = self.closest_excluding(&target, msg.sender_id, session_contacts);
                let found = messages::build_found_node(self.local_id, msg.request_id, closest);
                out.responses
                    .push(messages::encode_message(&found, &self.signing_key, true, &self.local_noise_pub));
            }
            DhtPayload::FoundNode { contacts } => {
                // Not merged here. Only the caller knows whether this answers
                // a query of ours, and an unasked FOUND_NODE is charged to no
                // lookup budget, so merging every one let any session peer
                // write twenty leads of its choosing into the table per
                // datagram. See [`Self::merge_gossip_reply`].
                out.gossip_leads.extend(contacts.iter().cloned());
                out.found_node = Some((msg.request_id, contacts));
            }
            DhtPayload::StoreRecord {
                key,
                record,
                record_signature,
            } => {
                match self.accept_record(key, record, record_signature, from) {
                    StoreOutcome::Stored => {
                        out.stored_record = true;
                        let ack = messages::build_store_ack(self.local_id, msg.request_id, key);
                        out.responses
                            .push(messages::encode_message(&ack, &self.signing_key, true, &self.local_noise_pub));
                    }
                    StoreOutcome::Replay => {
                        // Same as STORE_BATCH: a replay means we already hold
                        // this exact signed record, which is what the publisher
                        // wanted. Silence here made buddy PROXY_STORE fan-out
                        // and any other single-STORE path time out a replica
                        // that was already placed (lost ACK, overlapping
                        // buddies, a retry inside the 60s window).
                        out.store_replay_rejected = true;
                        let ack = messages::build_store_ack(self.local_id, msg.request_id, key);
                        out.responses
                            .push(messages::encode_message(&ack, &self.signing_key, true, &self.local_noise_pub));
                    }
                    // A record that fails to parse/verify, whose key does not
                    // match its content, or (for a non-firewalled source)
                    // whose claimed IP doesn't match the sender, is dropped
                    // with no ACK.
                    StoreOutcome::Rejected(_) => {}
                }
            }
            DhtPayload::StoreBatch { records } => {
                // Identical acceptance rules to a single STORE, applied
                // record by record: batching is a framing optimisation and
                // must not become a way to store something a lone STORE
                // could not.
                // Report acceptance per record. The publisher retires a file
                // only when the record carrying it actually landed, so a
                // total would let one accepted record retire the whole batch.
                let mut accepted = 0u64;
                let mut stored = 0u16;
                let mut reasons = Vec::with_capacity(records.len());
                for (i, rec) in records.into_iter().enumerate() {
                    let refusal = match self.accept_record(rec.key, rec.record, rec.record_signature, from) {
                        StoreOutcome::Stored => {
                            accepted |= 1u64 << i;
                            stored = stored.saturating_add(1);
                            None
                        }
                        StoreOutcome::Replay => {
                            // A replay means we already hold this exact
                            // record, which is what the publisher wanted, so
                            // it counts as placed.
                            accepted |= 1u64 << i;
                            out.store_replay_rejected = true;
                            None
                        }
                        StoreOutcome::Rejected(why) => Some(why),
                    };
                    reasons.push(messages::store_refusal_code(refusal));
                }
                out.stored_record = stored > 0;
                out.batch_records_stored = stored;
                // A batch taken whole needs no reasons, and an older publisher
                // reads none either way.
                if accepted.count_ones() as usize == reasons.len() {
                    reasons.clear();
                }
                // Always answer, even with nothing accepted: the publisher
                // needs to tell "stored nothing" apart from "never arrived"
                // so it can retry rather than assume the records are placed.
                let ack = messages::build_store_batch_ack_with_reasons(
                    self.local_id,
                    msg.request_id,
                    accepted,
                    reasons,
                    self.advertised_store_budget,
                );
                out.responses
                    .push(messages::encode_message(&ack, &self.signing_key, true, &self.local_noise_pub));
            }
            DhtPayload::StoreBatchAck {
                accepted,
                reasons,
                store_budget,
            } => {
                self.note_peer_store_budget(msg.sender_id, store_budget);
                out.store_batch_ack = Some((msg.request_id, accepted));
                out.store_batch_ack_reasons = reasons;
            }
            DhtPayload::ProxyStore {
                key,
                record,
                record_signature,
            } => {
                // Buddy-assisted publish: a firewalled peer asks us to fan
                // out their already-signed source record. We verify it and
                // bind the requester to the publisher identity
                // (`sender_id == BLAKE3(publisher_key)`) so a third party
                // cannot amplify someone else's record. ACK is deferred to
                // the network loop until `start_publish_to` actually starts.
                //
                // `accept_proxy_forward` is what stops a peer amplifying its
                // *own* record without limit, and is charged last so only a
                // frame that would otherwise have been honoured spends budget.
                //
                // Parsed unverified so every binding below refuses first, as
                // in `accept_record`; the record signature is checked last.
                if let Some(parsed) = SignedRecord::parse_unverified(&record, record_signature) {
                    let is_fw_source = parsed.record_type == RECORD_TYPE_SOURCE
                        && parsed
                            .source_contact
                            .map(|sc| sc.flags & SOURCE_FLAG_FIREWALLED != 0)
                            .unwrap_or(false);
                    let publisher_is_sender =
                        crypto::node_id_from_ed25519_bytes(&parsed.publisher_key)
                            .map(|id| EmberNodeId(id) == msg.sender_id)
                            .unwrap_or(false);
                    if is_fw_source
                        && key == parsed.keyword_hash
                        && key == source_key(&parsed.file_hash)
                        && publisher_is_sender
                        && self.trailer_names_us(parsed.source_contact.as_ref(), msg.sender_id, now)
                        && self.verify_inbound_record(&parsed)
                    {
                        // Budget, callback table, and the local replica are
                        // committed only after the caller obtains a publish
                        // slot. Charging here left those spent when the 128-slot
                        // table was full and no ACK went out.
                        out.proxy_store_forward = Some((msg.request_id, parsed));
                    }
                }
            }
            DhtPayload::AnnouncePeer { contacts } => {
                // Peer-list exchange (bootstrap-style gossip): merge the
                // asker's dump, then reply with our closest contacts to
                // the asker so both tables thicken without a FIND_NODE.
                out.announce_peer_received = true;
                out.gossip_leads.extend(contacts.iter().cloned());
                Self::merge_gossip_contacts(&mut self.routing, &contacts, &mut out);
                let closest =
                    self.closest_excluding(&msg.sender_id, msg.sender_id, session_contacts);
                let peer_list = messages::build_peer_list(self.local_id, msg.request_id, closest);
                out.responses.push(messages::encode_message(
                    &peer_list,
                    &self.signing_key,
                    true,
                    &self.local_noise_pub,
                ));
            }
            DhtPayload::PeerList { contacts } => {
                // Left to the caller for the same reason as FOUND_NODE.
                out.gossip_leads.extend(contacts.iter().cloned());
                out.peer_list = Some((msg.request_id, contacts));
            }
            DhtPayload::ProxyStoreAck { key: _ } => {
                // Publisher-side: honour the ACK only when it echoes a
                // request id we actually sent this buddy. That is what
                // unlocks `CALLBACK` connect-back.
                if self.complete_proxy_store_ask(msg.sender_id, msg.request_id, Instant::now()) {
                    out.proxy_store_ack = Some(msg.request_id);
                }
            }
            DhtPayload::FindValue {
                mut keys,
                start_position,
                constraints,
                resume_after,
            } => {
                out.find_value_received = true;
                // Keys the searcher could not fit in the count-prefixed run.
                // Merged here so the intersection below cannot tell where a key
                // travelled, and held to the total so a peer cannot buy an
                // unbounded scan by naming keys in both places.
                keys.extend_from_slice(&constraints.extra_keys);
                keys.truncate(messages::MAX_FIND_VALUE_KEYS_TOTAL);
                // Multi-keyword (when `keys.len() > 1`): serve the primary-key
                // (`keys[0]`) records, those carrying every secondary key first
                // — see `intersect_live_records`.
                if let Some(reply) = intersect_find_value_records(
                    &self.store,
                    &keys,
                    start_position,
                    &resume_after,
                    &constraints,
                ) {
                    out.find_value_hit = true;
                    out.find_value_withheld = reply.withheld.min(u16::MAX as usize) as u16;
                    let fv = messages::build_found_value(
                        self.local_id,
                        msg.request_id,
                        reply.key,
                        reply.blobs,
                        reply.next_position,
                        reply.total_available,
                    );
                    out.responses
                        .push(messages::encode_message(&fv, &self.signing_key, true, &self.local_noise_pub));
                } else {
                    let target = keys
                        .first()
                        .map(|k| EmberNodeId(*k))
                        .unwrap_or(self.local_id);
                    // Exclude the asker, like the FIND_NODE and ANNOUNCE_PEER
                    // paths. `handle_message` adds the sender to the table
                    // before we get here, so a bare `find_closest` could spend
                    // one of only twenty slots telling a peer about itself.
                    let closest = self.closest_excluding(&target, msg.sender_id, session_contacts);
                    let found = messages::build_found_node(self.local_id, msg.request_id, closest);
                    out.responses
                        .push(messages::encode_message(&found, &self.signing_key, true, &self.local_noise_pub));
                }
            }
            DhtPayload::StoreAck { key: _ } => {
                out.store_ack_request_id = Some(msg.request_id);
            }
            DhtPayload::FoundValue {
                key: _,
                records,
                next_position,
                total_available,
            } => {
                out.found_value = Some(FoundValuePage {
                    request_id: msg.request_id,
                    records,
                    next_position,
                    total_available,
                });
            }
            DhtPayload::ChannelMsg { body } => {
                out.channel_msg = Some(body);
            }
            DhtPayload::ChannelRelay { body } => {
                out.channel_relay = Some(body);
            }
            DhtPayload::CallbackReq {
                publisher_id,
                file_hash,
                searcher_tcp_port,
                crypt_options,
                searcher_user_hash,
                callback_token,
            } => {
                // Searcher's IP comes from the datagram, never the payload:
                // a claimed address would let anyone aim the publisher at a
                // third party. The token is copied through so the publisher
                // can bind connect-back to a file it asked us to proxy — and
                // checked here first, against the file this publisher actually
                // asked us to relay, so the bounce itself cannot be spent on a
                // file or token we never carried.
                let now = Instant::now();
                if let std::net::IpAddr::V4(searcher_ip) = from.ip() {
                    if Self::callback_dest_ok(searcher_ip, searcher_tcp_port) {
                        let client =
                            self.callback_relay_target(publisher_id, file_hash, callback_token, now);
                        if let Some((dest, noise)) = client {
                            if self.accept_callback_forward(msg.sender_id, from.ip(), now) {
                                let rid = self.next_request_id();
                                let reply = messages::build_callback(
                                    self.local_id,
                                    rid,
                                    file_hash,
                                    searcher_ip,
                                    searcher_tcp_port,
                                    crypt_options,
                                    searcher_user_hash,
                                    callback_token,
                                );
                                let bytes =
                                    messages::encode_message(&reply, &self.signing_key, true, &self.local_noise_pub);
                                out.callback_forward = Some((dest, noise, bytes));
                            }
                        }
                    }
                }
            }
            DhtPayload::Callback {
                file_hash,
                searcher_ip,
                searcher_tcp_port,
                crypt_options,
                searcher_user_hash,
                callback_token,
            } => {
                let now = Instant::now();
                if self.is_recent_proxy_buddy(msg.sender_id, now)
                    && self.callback_grant_ok(msg.sender_id, file_hash, callback_token, now)
                    && Self::callback_dest_ok(searcher_ip, searcher_tcp_port)
                    && self.accept_callback_connect(msg.sender_id, searcher_ip, now)
                {
                    out.callback_connect = Some(CallbackConnect {
                        dest_ip: searcher_ip,
                        dest_port: searcher_tcp_port,
                        file_hash,
                        crypt_options,
                        user_hash: (searcher_user_hash != [0u8; 16])
                            .then_some(searcher_user_hash),
                    });
                }
            }
            DhtPayload::BuddyEndorseReq => {
                // Answering costs one signature and discloses nothing: the
                // endpoint is what we already advertise to every peer.
                // Deliberately *not* gated on the proxy-forward budget — that
                // is a 60-second rate limit and this is a six-hour statement,
                // so coupling them would make whether we can be named at all
                // depend on how busy the last minute was. What actually bounds
                // the favour is the forward budget at `PROXY_STORE` time and
                // the grant check before a `CALLBACK_REQ` is bounced; the
                // frame rate itself is capped in `protection.rs`. What is
                // bounded here is how many identities one address or /24 may
                // have us name ourselves buddy to.
                let endorsement = if self.advertises_buddy_endpoint()
                    && self.admit_endorsement(msg.sender_id, from.ip(), Instant::now())
                {
                    self.sign_buddy_endorsement(msg.sender_id, now)
                } else {
                    None
                };
                if let Some((expires_at, signature)) = endorsement {
                    let reply = messages::build_buddy_endorse(
                        self.local_id,
                        msg.request_id,
                        self.local_contact_ip,
                        self.local_contact_udp,
                        self.local_noise_pub,
                        expires_at,
                        signature,
                    );
                    out.responses
                        .push(messages::encode_message(&reply, &self.signing_key, true, &self.local_noise_pub));
                }
            }
            DhtPayload::BuddyEndorse {
                ip,
                udp_port,
                noise_pub,
                expires_at,
                signature,
            } => {
                // `decode_message` bound this key to `sender_id`, so the
                // endorsement is attributable before we look at it.
                if let Some(key) = msg.sender_pub_key {
                    out.buddy_endorsed = self.absorb_buddy_endorsement(
                        msg.sender_id,
                        msg.request_id,
                        key,
                        ip,
                        udp_port,
                        noise_pub,
                        remote_noise_pub,
                        expires_at,
                        signature,
                        now,
                    );
                }
            }
            DhtPayload::StoreOffer { entries } => {
                // An entry is wanted unless we hold that exact copy already, or
                // the key is not ours to hold or is one a full store has no room
                // for — sent, it would be refused. An owner-made record is told
                // apart only by its body, so past the trim an offer of one is
                // declined too. Nothing is verified to answer: signatures
                // are checked when the wanted records arrive. A copy we hold is
                // stamped as replicated, as it would be had it come whole.
                let mut wanted = 0u64;
                for (i, e) in entries.iter().enumerate() {
                    if !self.store.note_copy_offered(&e.key, &e.signature_prefix)
                        && self.store_proximity_ok(&e.key)
                        && !self.has_no_room_for(&e.key)
                    {
                        wanted |= 1u64 << i;
                    }
                }
                out.store_offer_received = true;
                let ack = messages::build_store_offer_ack(
                    self.local_id,
                    msg.request_id,
                    wanted,
                    self.advertised_store_budget,
                );
                out.responses
                    .push(messages::encode_message(&ack, &self.signing_key, true, &self.local_noise_pub));
            }
            DhtPayload::StoreOfferAck { wanted, store_budget } => {
                self.note_peer_store_budget(msg.sender_id, store_budget);
                out.store_offer_ack = Some((msg.request_id, wanted));
            }
            other => {
                // Unknown arrive here once peers speak them. We've already
                // learned the sender above.
                trace!(
                    "Ember DHT: ignoring unhandled message type from {from}: {:?}",
                    std::mem::discriminant(&other)
                );
            }
        }

        out
    }

    /// Merge the contacts a `FOUND_NODE` or `PEER_LIST` in `out` carried into
    /// the routing table, once the caller has established that the frame
    /// answers a request we sent its sender. Full-bucket liveness checks and
    /// the new / refused counts land in `out` as for an `ANNOUNCE_PEER`.
    ///
    /// Each contact is unverified — it rode inside a signed frame from the
    /// sender, but we have not heard from it directly — so it enters with the
    /// `last_seen` the wire carried (0) and is pinged before anything trusts it.
    pub fn merge_gossip_reply(&mut self, out: &mut DhtInbound) {
        let contacts = match (&out.found_node, &out.peer_list) {
            (Some((_, contacts)), _) | (None, Some((_, contacts))) => contacts.clone(),
            (None, None) => return,
        };
        Self::merge_gossip_contacts(&mut self.routing, &contacts, out);
    }

    /// Merge unverified gossip contacts from a signed peer frame into the
    /// routing table, collecting any full-bucket liveness checks.
    fn merge_gossip_contacts(
        routing: &mut RoutingTable,
        contacts: &[EmberContact],
        out: &mut DhtInbound,
    ) {
        for contact in contacts {
            // Read before the add: `add_contact` reports `Added` for a contact
            // that was already resident, so the return value alone cannot tell
            // "we learned someone" from "they told us what we already knew" —
            // and those two mean opposite things when a table will not grow.
            let known = routing.get_contact(&contact.node_id).is_some();
            match routing.add_contact(contact.clone()) {
                AddResult::PingOldest {
                    addr,
                    node_id,
                    noise_pub,
                } => out.ping_oldest.push((addr, node_id, noise_pub)),
                AddResult::Added => {
                    if !known {
                        out.gossip_new = out.gossip_new.saturating_add(1);
                    }
                }
                // A peer already waiting in a replacement cache is turned away
                // from its full bucket each time it is named, which past a
                // bucket's worth of nodes was most of this count.
                AddResult::Rejected => {
                    if !known {
                        out.gossip_refused = out.gossip_refused.saturating_add(1);
                    }
                }
            }
        }
    }
}

/// Constant-time comparison of a callback token against the bytes a peer sent.
///
/// The derived `PartialEq` on `[u8; 16]` returns at the first differing byte,
/// so a peer that can time our decision could walk that timing to recover a
/// token one byte at a time — 16x256 probes instead of 2^128. That buys little:
/// every token we check is in a public source record, so whoever wants one can
/// look it up, and the token only shows a sender read that record. Kept
/// constant-time so the comparison is not the cheaper way to get one. Same
/// shape as `transport::cookie_tags_match`.
fn callback_tokens_match(expected: &[u8; 16], got: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(got.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

use super::publish::file_hash_from_record_data;

/// Multi-keyword FIND_VALUE answer: the primary-key blobs, those carrying every
/// secondary key first (see [`intersect_live_records`]), packed for one
/// datagram.
///
/// `start_position` is the searcher's offset into our live list for the primary
/// key, and `resume_after` the records its last page ended on; see
/// [`resume_start`]. Returns `None` when the key is empty or the offset is past
/// its end.
fn intersect_find_value_records(
    store: &DhtStore,
    keys: &[[u8; 16]],
    start_position: u16,
    resume_after: &messages::ResumeAnchors,
    constraints: &messages::ValueConstraints,
) -> Option<FoundValueReply> {
    let (primary, mut filtered, _) = intersect_live_records(store, keys)?;

    // Before the packing below, which is the whole point: a constraint applied
    // after truncation cannot recover the matching records that fell outside the
    // page. `total_available` is then the count of records that *match*, so a
    // searcher pages through the filtered list rather than through positions
    // most of which it would discard.
    if !constraints.is_empty() {
        filtered
            .retain(|record| super::publish::record_matches_constraints(&record.data, constraints));
        if filtered.is_empty() {
            // Nothing here for this searcher. Answering `FOUND_NODE` instead is
            // what we already do for a key we do not hold, and it keeps the walk
            // moving toward peers that may hold a match.
            return None;
        }
    }

    // Pack records until the reply would stop fitting a datagram. A key can
    // legitimately hold far more records than one response can carry, and an
    // oversized reply is dropped undecrypted by the receiver, so the node
    // holding the most records for a popular key would otherwise be the one
    // node that can never answer for it. A partial answer is always better:
    // the searcher merges results across the peers it walks.
    //
    // The window starts where the searcher asked. This used to walk from a
    // per-key cursor we advanced ourselves, wrapping modulo the list, because a
    // v2 searcher had no way to name an offset — so the only way to surface
    // anything past the first window was to rotate it under them and hope they
    // asked again. Rotation could not tell "this searcher wants the next page"
    // from "a different searcher wants the first", and two searchers walking the
    // same hot key advanced each other's windows. An offset the searcher owns
    // has neither problem, so the cursor is gone rather than kept alongside.
    let n = filtered.len();
    let start = resume_start(&filtered, start_position, resume_after);
    if start >= n {
        // Past the end. A searcher paging in good faith stops before this
        // (`next_position >= total_available` says the key is exhausted), so
        // this is either a stale page against a list that has since shrunk or a
        // peer probing. Either way there is nothing to serve, and answering
        // `FOUND_NODE` instead is the same thing we do for a key we do not hold.
        return None;
    }

    let mut used = 0usize;
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let mut past_last_taken = start;
    let mut first_passed_over: Option<usize> = None;
    for (i, r) in filtered.iter().enumerate().skip(start) {
        if blobs.len() >= messages::MAX_FOUND_VALUE_RECORDS {
            break;
        }
        // Nothing this key can hold fits in what is left, so the rest of the
        // scan can only re-decide what has already been decided: `next` is
        // whichever of the two markers is smaller and both are fixed by here.
        // Left as a `continue` the loop touched every record under the key —
        // a thousand of them since the wire-v3 capacity raise — once per
        // inbound `FIND_VALUE`, on the task that also runs eD2K and KAD.
        if used + messages::MIN_FOUND_VALUE_RECORD_BYTES > messages::MAX_FOUND_VALUE_RECORD_BYTES {
            first_passed_over = first_passed_over.or(Some(i));
            break;
        }
        let cost = 2 + r.data.len() + 64;
        if used + cost > messages::MAX_FOUND_VALUE_RECORD_BYTES {
            // Records vary in size, so keep scanning for a smaller one that
            // still fits rather than stopping at the first oversized record.
            first_passed_over = first_passed_over.or(Some(i));
            continue;
        }
        used += cost;
        blobs.push(record_blob(r));
        past_last_taken = i + 1;
    }

    if blobs.is_empty() {
        return None;
    }

    // Resume at the earliest record this page passed over, not one past the last
    // it took. A record skipped mid-window only failed to fit the budget *left*
    // after the ones ahead of it; starting the next page there makes it first,
    // where it always fits — `MAX_STORE_RECORD_BYTES` is derived from what a
    // `FOUND_VALUE` can carry as a singleton, and the store refuses anything
    // larger. Resuming past it instead would hide it for the rest of the walk,
    // which is the exact failure paging exists to remove. The cost is re-sending
    // the records between it and the end of this page, which the searcher dedups
    // by blob hash.
    //
    // Progress is still guaranteed: the record at `start` faces an empty budget,
    // so it is always taken, so whichever of these two wins is greater than
    // `start` — which is what the searcher requires before it will page again.
    let next = first_passed_over.unwrap_or(past_last_taken);
    // Reported in the searcher's numbering, which is where `start_position`
    // lives. Where an anchor moved the start, our list shifted under the
    // searcher; moving both figures by the same amount keeps what it checks —
    // `next` past what it asked, and `next >= total` meaning exhausted — and
    // keeps the blobs it received lined up from the position it asked for,
    // which is how it picks the next page's anchors.
    let to_searcher = |index: usize| {
        (index as i64 + i64::from(start_position) - start as i64).clamp(0, i64::from(u16::MAX)) as u16
    };
    Some(FoundValueReply {
        key: primary,
        blobs,
        // Counted from the end of the window, not from `next`. Rewinding the
        // resume point re-sends the records between the one it passed over and
        // the end of this page, and charging those to `withheld` as well
        // reported records this very reply is carrying as ones it could not
        // carry — on the counters the spec names as the way to read how hard
        // the datagram ceiling binds on real keys.
        withheld: n - past_last_taken,
        next_position: to_searcher(next),
        total_available: to_searcher(n),
    })
}

/// Where a page begins in `filtered`: just after the nearest record the
/// searcher's last page ended on that we still hold, else at `start_position`.
///
/// The position is what an older searcher sends, and it shifts: a record
/// ahead of it that lapsed between pages moved every later one down a place,
/// so the page would start one record too far on and the searcher would never
/// see the one in between. The anchors find the same place by identity.
///
/// A record only ever moves *down* the list (a newcomer is appended, a
/// republish replaces in place), so a match past the position is not where
/// the page ended: the record lapsed and was stored again at the end, or the
/// anchor collides with another. Resuming there would skip everything between.
fn resume_start(
    filtered: &[&super::store::DhtRecord],
    start_position: u16,
    resume_after: &messages::ResumeAnchors,
) -> usize {
    let start_position = start_position as usize;
    let within = &filtered[..start_position.min(filtered.len())];
    for anchor in resume_after.iter() {
        if let Some(at) = within
            .iter()
            .position(|r| messages::record_anchor(&r.data).as_ref() == Some(anchor))
        {
            return at + 1;
        }
    }
    start_position
}

/// A `FOUND_VALUE` answer plus where the searcher should resume.
struct FoundValueReply {
    key: [u8; 16],
    blobs: Vec<Vec<u8>>,
    /// Live matching records past this page's window. Purely diagnostic —
    /// `total_available` is what the searcher acts on.
    withheld: usize,
    next_position: u16,
    total_available: u16,
}

/// `record_data || signature`, the shape a `FOUND_VALUE` blob and a locally
/// seeded record both take.
fn record_blob(record: &super::store::DhtRecord) -> Vec<u8> {
    let mut b = Vec::with_capacity(record.data.len() + 64);
    b.extend_from_slice(&record.data);
    b.extend_from_slice(&record.signature);
    b
}

/// The live records under `keys[0]`, those carrying every other key first,
/// with no packing applied — and how many lead.
///
/// A record carries a key when a word of its signed name hashes to it, in
/// either spelling (see `search::name_word_keys`), which is the same word its
/// publisher derived the key from. Secondary keys live near other ids, so the
/// node closest to the primary rarely holds them; the name is what lets the AND
/// apply here at all.
///
/// Ordered rather than filtered. A searcher from before this keeps whatever
/// its own filter keeps, which matches substrings (`server` in `servers`), so
/// dropping the rest would lose it rows it used to get; leading with the
/// matches puts the rows a newer searcher keeps inside the first pages and the
/// per-node budget. The order depends only on each record's own name and the
/// store's order, so it is the same on every page of one walk and a record
/// never moves ahead of one it followed — which is what page anchors rely on.
///
/// Split out from [`intersect_find_value_records`] so a caller reading its own
/// store does not inherit a limit that exists only because a reply has to fit in
/// one datagram — see [`EmberDht::local_records`].
fn intersect_live_records<'a>(
    store: &'a DhtStore,
    keys: &[[u8; 16]],
) -> Option<([u8; 16], Vec<&'a super::store::DhtRecord>, usize)> {
    let primary = *keys.first()?;
    let mut primary_recs = store.get_live(&primary);
    if primary_recs.is_empty() {
        return None;
    }
    // Records bound to the key ahead of those anyone could file under it, so
    // a key flooded with keyword records still serves the room governance,
    // key epoch, source or member records it exists for in the first pages and
    // within a searcher's per-node allowance. Stable, and by each record's own
    // body alone, so a record only ever moves down past newcomers, as page
    // anchors expect. Cached, as telling a member's takes a hash or two.
    primary_recs.sort_by_cached_key(|r| super::store::key_binding(&r.data));

    // One query can name a hot key many times over; each is tested once.
    let mut extras: Vec<[u8; 16]> = Vec::new();
    for key in &keys[1..] {
        if !extras.contains(key) {
            extras.push(*key);
        }
    }
    if extras.is_empty() {
        let all = primary_recs.len();
        return Some((primary, primary_recs, all));
    }

    // Each record's name keys are worked out once and kept on the record, so a
    // hot key paged by many searchers is tokenized once rather than per page.
    let (mut ordered, rest): (Vec<&_>, Vec<&_>) = primary_recs.into_iter().partition(|r| {
        let words = r.name_keys();
        extras.iter().all(|key| words.contains(key))
    });
    let matching = ordered.len();
    ordered.extend(rest);
    Some((primary, ordered, matching))
}

/// Shorthand for the tests that predate `FIND_VALUE` paging: ask for the first
/// page, which is what every query that is not a follow-up asks for.
#[cfg(test)]
impl EmberDht {
    fn build_find_value_page_one(&mut self, keys: Vec<[u8; 16]>) -> (u32, Vec<u8>) {
        self.build_find_value(keys, 0, messages::ValueConstraints::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dht(seed: u8) -> EmberDht {
        let mut d = EmberDht::new([seed; 32], [seed; 32], false);
        d.set_advertised_buddy([seed; 32], Ipv4Addr::new(8, 8, 8, seed), 4672);
        d
    }

    fn addr(last: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, last], port))
    }

    /// A contact that lands in bucket `bucket` — one bit of XOR distance from
    /// us — in its own /24. Both matter: a k-bucket holds only
    /// [`K_BUCKET_SIZE`] contacts, and subnet diversity refuses crowding, so
    /// contacts minted from a running counter would mostly never be admitted.
    fn contact_in_bucket(local: EmberNodeId, bucket: usize, last_seen: i64) -> EmberContact {
        let mut id = local.0;
        id[15 - bucket / 8] ^= 1 << (bucket % 8);
        let b = bucket as u8;
        EmberContact {
            node_id: EmberNodeId(id),
            addr: SocketAddr::from(([80, 1, b.wrapping_add(1), 1], 4672)),
            noise_pub: [b; 32],
            ed25519_pub: [b; 32],
            last_seen,
            failed_queries: 0,
        }
    }

    /// Gossip and on-disk contacts arrive with `last_seen == 0`. Ranking them
    /// against proven contacts by staleness put every one of them first, so a
    /// joined node spent its entire ping budget re-probing leads while the
    /// contacts it routes through aged out.
    #[test]
    fn leads_cannot_crowd_verified_contacts_out_of_the_ping_budget() {
        let mut d = dht(11);
        let local = d.local_id();
        let now = 100_000i64;
        // Stale enough to be due, and far more leads than the budget.
        for bucket in 0..6 {
            assert!(d.add_contact(contact_in_bucket(local, bucket, now - 5_000)));
        }
        for bucket in 10..51 {
            assert!(d.add_contact(contact_in_bucket(local, bucket, 0)));
        }

        let due = d.contacts_due_for_ping(now, 600, 8, false);
        assert_eq!(due.len(), 8, "the whole budget should be spent");

        let verified = due.iter().filter(|c| c.is_verified()).count();
        assert_eq!(
            verified, 6,
            "every due verified contact must be pinged before leads take the rest"
        );
        assert_eq!(due.len() - verified, 2, "leads keep only their reserve");
    }

    /// The reserve is a floor for leads, not a ceiling: while the table is
    /// starved there are few verified contacts to spend the (deliberately
    /// wider) budget on, and it should go to finding out which leads are real.
    #[test]
    fn a_starved_table_still_spends_its_budget_on_leads() {
        let mut d = dht(12);
        let local = d.local_id();
        let now = 100_000i64;
        assert!(d.add_contact(contact_in_bucket(local, 0, now - 5_000)));
        for bucket in 10..51 {
            assert!(d.add_contact(contact_in_bucket(local, bucket, 0)));
        }

        let due = d.contacts_due_for_ping(now, 600, 32, false);
        assert_eq!(due.len(), 32);
        assert_eq!(
            due.iter().filter(|c| !c.is_verified()).count(),
            31,
            "the one verified contact aside, the budget should go to leads"
        );
    }

    /// A verified contact still inside the freshness window is not due, so it
    /// must not consume budget that a lead could use.
    #[test]
    fn fresh_verified_contacts_are_not_due_for_a_ping() {
        let mut d = dht(13);
        let local = d.local_id();
        let now = 100_000i64;
        for bucket in 0..6 {
            assert!(d.add_contact(contact_in_bucket(local, bucket, now - 10)));
        }
        for bucket in 10..16 {
            assert!(d.add_contact(contact_in_bucket(local, bucket, 0)));
        }

        let due = d.contacts_due_for_ping(now, 600, 8, false);
        assert!(
            due.iter().all(|c| !c.is_verified()),
            "only the leads are due"
        );
        assert_eq!(due.len(), 6, "and there are only six of them");
    }

    /// Dead gossip accumulates failures before eviction; it must not hold the
    /// lead reserve against leads we have never tried.
    #[test]
    fn untried_leads_are_probed_before_ones_already_failing() {
        let mut d = dht(14);
        let local = d.local_id();
        let now = 100_000i64;
        for bucket in 10..21 {
            let mut c = contact_in_bucket(local, bucket, 0);
            c.failed_queries = 2;
            assert!(d.add_contact(c));
        }
        let fresh = contact_in_bucket(local, 30, 0);
        assert!(d.add_contact(fresh.clone()));

        let due = d.contacts_due_for_ping(now, 600, 4, false);
        assert!(
            due.iter().any(|c| c.node_id == fresh.node_id),
            "an untried lead must outrank ones that have already missed"
        );
    }

    /// Publishing sends `STORE_RECORD` only to *other* contacts, so a node
    /// that is itself responsible for a key used to be the one node that
    /// could not answer a `FIND_VALUE` for its own record. With two peers
    /// that means each one's records live solely on the other, and neither
    /// side's search finds anything — which is exactly what a two-node test
    /// produced before this.
    #[test]
    fn a_publisher_serves_its_own_record() {
        let mut d = dht(3);
        let record = d.build_keyword_record("holiday", [0x11; 16], [0x22; 32], 4096, "holiday.mkv");
        let key = record.keyword_hash;

        let unconstrained = messages::ValueConstraints::default();
        assert!(d.local_records(&key, &[], &unconstrained).is_empty(), "nothing stored yet");
        assert!(
            d.store_own_record(&record),
            "we are responsible for this key"
        );

        let held = d.local_records(&key, &[], &unconstrained);
        assert_eq!(held.len(), 1);
        let mut expected = record.data.clone();
        expected.extend_from_slice(&record.signature);
        assert_eq!(held[0], expected, "served blob must be FOUND_VALUE-shaped");
    }

    /// The stored blob has to survive the same parse a searcher runs on
    /// anything that arrives over the wire, or seeding a search from the
    /// local store would hand it records it then silently discards.
    #[test]
    fn a_locally_served_record_round_trips_through_the_wire_parser() {
        let mut d = dht(4);
        let record = d.build_keyword_record("ember", [0xAB; 16], [0xCD; 32], 1234, "ember.iso");
        assert!(d.store_own_record(&record));

        let blob = d
            .local_records(&record.keyword_hash, &[], &messages::ValueConstraints::default())
            .remove(0);
        let parsed = SignedRecord::from_value_blob(&blob).expect("blob must re-verify");
        assert_eq!(
            parsed.record_type,
            super::super::publish::RECORD_TYPE_KEYWORD
        );
        assert_eq!(parsed.keyword_hash, record.keyword_hash);
        assert_eq!(parsed.file_hash, [0xAB; 16]);
        assert_eq!(parsed.file_name, "ember.iso");
    }

    /// A responder drops what the searcher's constraints exclude before it
    /// packs, and the local seed has to as well: capping first handed a narrow
    /// search the front of a big key and none of the records it asked for.
    #[test]
    fn a_local_seed_applies_the_searchs_constraints_before_its_cap() {
        let mut d = dht(46);
        let mut key = [0u8; 16];
        // Past the cap, spread over publishers so no per-publisher share binds.
        for p in 0..3u8 {
            let sk = ed25519_dalek::SigningKey::from_bytes(&[0xA0 + p; 32]);
            for i in 0..=(messages::MAX_FOUND_VALUE_RECORDS / 3) as u8 {
                let mut file_hash = [1u8; 16];
                file_hash[0] = p;
                file_hash[1] = i;
                let rec =
                    SignedRecord::keyword("ubuntu", file_hash, [0u8; 32], 100, "ubuntu-notes.txt", &sk);
                key = rec.keyword_hash;
                assert!(d.store.store(key, rec.data.clone(), rec.signature));
            }
        }
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0xB0; 32]);
        for i in 0..2u8 {
            let rec = SignedRecord::keyword("ubuntu", [i; 16], [0u8; 32], 1 << 30, "ubuntu.iso", &sk);
            assert!(d.store.store(key, rec.data.clone(), rec.signature));
        }

        let unconstrained = d.local_records(&key, &[], &messages::ValueConstraints::default());
        assert_eq!(unconstrained.len(), messages::MAX_FOUND_VALUE_RECORDS);

        let constraints = messages::ValueConstraints {
            min_size: Some(1 << 20),
            ..Default::default()
        };
        let wanted = d.local_records(&key, &[], &constraints);
        assert_eq!(wanted.len(), 2, "both matches, though both sit past the cap");
    }

    /// The seed takes our store's records only up to its share per file and
    /// digest, so a key whose store order leads with one hot file's publishers
    /// must not spend the cap on them and leave the key's other files out.
    #[test]
    fn a_local_seed_is_not_spent_on_one_hot_files_publishers() {
        let mut d = dht(47);
        let hot = [0xF0u8; 16];
        let mut key = [0u8; 16];
        for p in 0..(messages::MAX_FOUND_VALUE_RECORDS as u16 + 20) {
            let mut seed = [0x33u8; 32];
            seed[..2].copy_from_slice(&p.to_le_bytes());
            let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
            let rec = SignedRecord::keyword("ubuntu", hot, [0x77; 32], 100, "ubuntu.iso", &sk);
            key = rec.keyword_hash;
            assert!(d.store.store(key, rec.data.clone(), rec.signature));
        }
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0xB1; 32]);
        let others: Vec<[u8; 16]> = (0..10u8).map(|i| [i; 16]).collect();
        for file in &others {
            let rec = SignedRecord::keyword("ubuntu", *file, [0u8; 32], 100, "ubuntu-2.iso", &sk);
            assert!(d.store.store(key, rec.data.clone(), rec.signature));
        }

        let seed = d.local_records(&key, &[], &messages::ValueConstraints::default());
        assert_eq!(seed.len(), messages::MAX_FOUND_VALUE_RECORDS);
        let files: Vec<[u8; 16]> = seed
            .iter()
            .filter_map(|blob| file_hash_from_record_data(blob))
            .collect();
        assert!(
            others.iter().all(|f| files.contains(f)),
            "every other file under the key is seeded"
        );
        let within_share = super::super::search::MAX_PUBLISHERS_PER_FILE_PER_NODE + others.len();
        assert!(
            files[..within_share].iter().filter(|f| **f == hot).count()
                == super::super::search::MAX_PUBLISHERS_PER_FILE_PER_NODE,
            "the hot file's share leads, and its remaining publishers follow"
        );
    }

    #[test]
    fn node_id_is_ember_hash_of_pubkey() {
        let d = dht(7);
        let expected = crypto::node_id_from_public_key(
            &crypto::verifying_key_from_bytes(&d.ed25519_public_key()).unwrap(),
        );
        assert_eq!(d.local_id().0, expected);
    }

    /// The reason v4 binds a signature to its Noise session.
    ///
    /// Before it, a signed frame was a bearer token: it proved only that its
    /// sender_id had once signed those bytes, never that whoever handed them
    /// over was that sender. Anyone Alice had ever spoken to could replay her
    /// frame verbatim inside their own session, and Carol — who learns a
    /// *verified* contact from the session's address and static key on every
    /// frame that decodes — would file Alice as living at the replayer's
    /// address with the replayer's key. The `noise_pub` pin then held that
    /// entry against the real Alice, and replaying kept it fresh so it never
    /// aged out.
    #[test]
    fn a_frame_replayed_into_another_session_is_refused() {
        let mut alice = dht(41);
        let mut mallory = dht(42);
        let mut carol = dht(43);
        let alice_addr = addr(41, 4672);
        let mallory_addr = addr(42, 4672);

        // Alice pings Mallory, so Mallory holds a genuine Alice-signed frame.
        let (_rid, alice_ping) = alice.build_ping();
        let on_mallory =
            mallory.handle_message(&alice_ping, alice_addr, alice.local_noise_pub, 1000);
        assert!(on_mallory.error.is_none(), "the frame is genuinely Alice's");
        assert!(on_mallory.learned_contact);

        // Mallory replays it to Carol inside Mallory's own Noise session. The
        // bytes are untouched and Alice's signature over them is still valid,
        // so everything except the session binding checks out.
        let on_carol =
            carol.handle_message(&alice_ping, mallory_addr, mallory.local_noise_pub, 1001);
        assert!(
            on_carol.error.is_some(),
            "a frame signed for Mallory's session must not verify in Carol's"
        );
        assert!(
            !on_carol.learned_contact,
            "and it must teach Carol nothing"
        );
        assert_eq!(
            carol.contact_count(),
            0,
            "Alice's node id must not be captured at Mallory's address"
        );

        // Alice reaching Carol directly still works, so the binding refuses
        // only the replay and not the peer.
        let (_rid2, direct) = alice.build_ping();
        let on_carol_direct =
            carol.handle_message(&direct, alice_addr, alice.local_noise_pub, 1002);
        assert!(on_carol_direct.error.is_none());
        assert!(on_carol_direct.learned_contact);
        let held = carol
            .routing()
            .get_contact(&alice.local_id())
            .expect("Carol learns the real Alice");
        assert_eq!(held.addr, alice_addr);
        assert_eq!(held.noise_pub, alice.local_noise_pub);
    }

    /// A room fan-out signs one `CHANNEL_MSG` for all its neighbours. That is
    /// sound because the frame names no recipient and is bound to its
    /// sender's session key, so each neighbour reads it alike.
    #[test]
    fn one_channel_msg_frame_is_read_by_every_neighbour() {
        let mut alice = dht(51);
        let mut bob = dht(52);
        let mut carol = dht(53);
        let alice_addr = addr(51, 4672);
        let (_rid, frame) = alice.build_channel_msg(b"gossip".to_vec());
        for neighbour in [&mut bob, &mut carol] {
            let inbound = neighbour.handle_message(&frame, alice_addr, alice.local_noise_pub, 1000);
            assert!(inbound.error.is_none());
            assert_eq!(inbound.channel_msg.as_deref(), Some(&b"gossip"[..]));
        }
    }

    #[test]
    fn ping_pong_round_trip_learns_both_contacts() {
        let mut a = dht(1);
        let mut b = dht(2);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(1, 4672);
        let b_addr = addr(2, 4672);

        // A pings B.
        let (rid, ping_bytes) = a.build_ping();
        let on_b = b.handle_message(&ping_bytes, a_addr, a_noise, 1000);
        assert!(on_b.ping_received, "B should see a PING");
        assert!(on_b.error.is_none());
        assert_eq!(on_b.responses.len(), 1, "B should answer with one PONG");
        assert!(on_b.learned_contact, "B should learn A");
        assert_eq!(b.contact_count(), 1);

        // B's PONG comes back to A.
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1001);
        assert!(on_a.pong_received, "A should see a PONG");
        assert_eq!(
            on_a.pong_request_id,
            Some(rid),
            "PONG must echo A's request id"
        );
        assert_eq!(
            on_a.pong_observed,
            Some(a_addr),
            "PONG must echo the observed sender addr"
        );
        assert!(on_a.learned_contact, "A should learn B");
        assert_eq!(a.contact_count(), 1);

        // The learned contacts carry the Noise key from the session,
        // which the DHT could not otherwise know.
        let a_knows = a.contacts();
        assert_eq!(a_knows[0].node_id, b.local_id());
        assert_eq!(a_knows[0].noise_pub, b_noise);
        assert_eq!(a_knows[0].addr, b_addr);
    }

    /// A PONG refreshes the endpoint it arrived on, never merely the node ID.
    /// `add_contact` refuses a move to an address the table will not admit and
    /// leaves the entry as it stood, precisely so the old address either still
    /// answers or faults out; the PONG path then stamped it fresh and cleared
    /// its strikes anyway, keeping an endpoint nobody had answered from alive.
    #[test]
    fn a_pong_from_a_refused_address_does_not_refresh_the_held_one() {
        let mut local = EmberDht::new([30; 32], [30; 32], true);
        let mut alice = dht(31);
        let held_addr = SocketAddr::from(([80, 1, 2, 3], 4672));
        assert!(local.add_contact(EmberContact {
            node_id: alice.local_id(),
            addr: held_addr,
            noise_pub: alice.local_noise_pub,
            ed25519_pub: alice.ed25519_public_key(),
            last_seen: 1000,
            failed_queries: 0,
        }));
        local.mark_failed_contact(&alice.local_id());
        local.mark_failed_contact(&alice.local_id());

        let (_rid, ping) = local.build_ping();
        let on_alice = alice.handle_message(&ping, addr(30, 4672), local.local_noise_pub, 5000);
        let pong = on_alice.responses.first().expect("Alice answers");

        // Same key, from a LAN address `block_private_ips` refuses to move to.
        let lan = SocketAddr::from(([192, 168, 1, 50], 4672));
        let on_local = local.handle_message(pong, lan, alice.local_noise_pub, 5001);
        assert!(on_local.pong_received);

        let held = local.contact_for(&alice.local_id()).expect("still held");
        assert_eq!(held.addr, held_addr);
        assert_eq!(held.last_seen, 1000, "the held address answered nothing");
        assert_eq!(held.failed_queries, 2, "so its strikes stand");

        // The held endpoint answering is still a refresh.
        let (_rid, ping) = local.build_ping();
        let on_alice = alice.handle_message(&ping, addr(30, 4672), local.local_noise_pub, 6000);
        local.handle_message(&on_alice.responses[0], held_addr, alice.local_noise_pub, 6001);
        let held = local.contact_for(&alice.local_id()).unwrap();
        assert_eq!(held.failed_queries, 0);
        assert!(held.last_seen > 1000);
    }

    /// A contact that has only ever pinged us may sit behind a NAT the asker
    /// cannot cross, so one that has answered us goes first in a `FOUND_NODE`,
    /// even from further away.
    #[test]
    fn contacts_that_answered_us_lead_a_found_node_reply() {
        let mut d = dht(40);
        let local = d.local_id();
        let asker = EmberNodeId([0xEE; 16]);
        let budget = messages::MAX_CONTACTS_PER_DATAGRAM;
        for bucket in 0..budget + 4 {
            assert!(d.add_contact(contact_in_bucket(local, bucket, 1_000)));
        }
        let far = contact_in_bucket(local, 120, 1_000);
        assert!(d.add_contact(far.clone()));

        let reply = d.closest_excluding(&local, asker, &[]);
        assert!(!reply.iter().any(|c| c.node_id == far.node_id));

        d.note_answered(far.node_id, Instant::now());
        let reply = d.closest_excluding(&local, asker, &[]);
        assert_eq!(reply.len(), budget);
        assert_eq!(reply[0].node_id, far.node_id);
    }

    /// A reply-shaped frame is not an answer on its own: the engine cannot see
    /// which requests are open, so a PONG it decodes marks nobody, and a mark
    /// the network loop does record lapses unless it is renewed.
    #[test]
    fn only_a_recorded_answer_leads_and_it_lapses() {
        let mut local = dht(43);
        let mut peer = dht(44);
        let peer_addr = addr(44, 4672);
        let (_rid, ping) = local.build_ping();
        let on_peer = peer.handle_message(&ping, addr(43, 4672), local.local_noise_pub, 1000);
        let on_local =
            local.handle_message(&on_peer.responses[0], peer_addr, peer.local_noise_pub, 1001);
        assert!(on_local.pong_received);
        assert!(local.contact_for(&peer.local_id()).is_some());

        let t0 = Instant::now();
        assert!(!local.has_answered(&peer.local_id(), t0));

        local.note_answered(peer.local_id(), t0);
        assert!(local.has_answered(&peer.local_id(), t0 + ANSWERED_TTL - Duration::from_secs(1)));
        assert!(!local.has_answered(&peer.local_id(), t0 + ANSWERED_TTL));
    }

    #[test]
    fn find_node_returns_closest_and_asker_learns_them() {
        let mut a = dht(10);
        let mut b = dht(11);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(10, 4672);
        let b_addr = addr(11, 4672);

        // Seed B with a third contact C so it has something to return.
        let c = dht(12);
        let c_contact = EmberContact {
            node_id: c.local_id(),
            addr: addr(12, 4672),
            noise_pub: [0xCC; 32],
            ed25519_pub: c.ed25519_public_key(),
            last_seen: 500,
            failed_queries: 0,
        };
        assert!(b.add_contact(c_contact));

        // A asks B to find a target.
        let target = EmberNodeId([0x42; 16]);
        let (rid, find_bytes) = a.build_find_node(target);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1000);
        assert!(on_b.find_node_received, "B should see a FIND_NODE");
        assert!(on_b.error.is_none());
        assert_eq!(on_b.responses.len(), 1, "B answers with one FOUND_NODE");
        assert!(on_b.learned_contact, "B learns A (the asker)");

        // B's FOUND_NODE returns to A.
        let mut on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1001);
        let (got_rid, contacts) = on_a.found_node.clone().expect("A should see a FOUND_NODE");
        assert_eq!(got_rid, rid, "FOUND_NODE must echo the request id");
        assert!(
            contacts.iter().any(|x| x.node_id == c.local_id()),
            "B should have returned contact C"
        );
        assert!(
            !a.contacts().iter().any(|x| x.node_id == c.local_id()),
            "the reply's contacts wait for the caller to merge them"
        );
        assert!(on_a.gossip_leads.iter().any(|x| x.node_id == c.local_id()));
        // Merged once the caller has matched it to its query, and A learned B
        // (the responder) either way.
        a.merge_gossip_reply(&mut on_a);
        assert_eq!(on_a.gossip_new, 1);
        assert!(
            a.contacts().iter().any(|x| x.node_id == c.local_id()),
            "A should have learned C from the FOUND_NODE"
        );
        assert!(
            a.contacts().iter().any(|x| x.node_id == b.local_id()),
            "A should have learned B (the responder)"
        );
    }

    #[test]
    fn announce_peer_exchanges_lists_and_learns_contacts() {
        let mut a = dht(20);
        let mut b = dht(21);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(20, 4672);
        let b_addr = addr(21, 4672);

        let c = dht(22);
        let c_contact = EmberContact {
            node_id: c.local_id(),
            addr: addr(22, 4672),
            noise_pub: [0xCC; 32],
            ed25519_pub: c.ed25519_public_key(),
            last_seen: 500,
            failed_queries: 0,
        };
        assert!(b.add_contact(c_contact.clone()));

        // A announces an empty dump; B merges nothing extra but replies
        // with its closest (including C).
        let (rid, announce) = a.build_announce_peer(Vec::new());
        let on_b = b.handle_message(&announce, a_addr, a_noise, 1000);
        assert!(on_b.announce_peer_received);
        assert_eq!(on_b.responses.len(), 1);
        assert!(on_b.learned_contact);

        let mut on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1001);
        let (got_rid, contacts) = on_a.peer_list.clone().expect("PEER_LIST");
        assert_eq!(got_rid, rid);
        assert!(
            contacts.iter().any(|x| x.node_id == c.local_id()),
            "B should have returned C in PEER_LIST"
        );
        assert!(!a.contacts().iter().any(|x| x.node_id == c.local_id()));
        a.merge_gossip_reply(&mut on_a);
        assert!(
            a.contacts().iter().any(|x| x.node_id == c.local_id()),
            "A should learn C from PEER_LIST"
        );

        // Reverse direction: A knows D, announces it to B.
        let d = dht(23);
        let d_contact = EmberContact {
            node_id: d.local_id(),
            addr: addr(23, 4672),
            noise_pub: [0xDD; 32],
            ed25519_pub: d.ed25519_public_key(),
            last_seen: 0,
            failed_queries: 0,
        };
        assert!(a.add_contact(d_contact.clone()));
        let (_rid2, announce2) = a.build_announce_peer(vec![d_contact.clone()]);
        let on_b2 = b.handle_message(&announce2, a_addr, a_noise, 2000);
        assert!(
            b.contacts().iter().any(|x| x.node_id == d.local_id()),
            "B should learn D from ANNOUNCE_PEER gossip"
        );
        assert!(on_b2.announce_peer_received);
        let _ = c_contact;
    }

    /// A peer waiting in a full bucket's replacement cache is one we hold, so
    /// hearing of it again is not the table refusing anybody.
    #[test]
    fn only_strangers_the_table_turns_away_count_as_refused() {
        let mut d = dht(24);
        let now = chrono::Utc::now().timestamp();
        let mut contacts = Vec::new();
        for n in 1..=K_BUCKET_SIZE as u8 + 2 {
            contacts.push(EmberContact {
                node_id: d.random_target_in_bucket(127),
                addr: SocketAddr::from(([80, 2, n, 1], 4672)),
                noise_pub: [n; 32],
                ed25519_pub: [n; 32],
                last_seen: now,
                failed_queries: 0,
            });
        }
        let mut stranger = contacts.pop().expect("a stranger");
        for c in &contacts {
            d.offer_contact(c.clone());
        }
        let parked = contacts.last().expect("the one past the bucket").clone();
        assert!(!d.contacts().iter().any(|c| c.node_id == parked.node_id));
        assert!(d.contact_for(&parked.node_id).is_some());

        let mut named_again = parked;
        named_again.last_seen = 0;
        stranger.last_seen = 0;
        let mut out = DhtInbound::default();
        EmberDht::merge_gossip_contacts(&mut d.routing, &[named_again, stranger], &mut out);
        assert_eq!((out.gossip_new, out.gossip_refused), (0, 1));
    }

    #[test]
    fn announce_to_a_lan_neighbour_includes_session_contacts() {
        let mut a = EmberDht::new([20; 32], [20; 32], true);
        let mut b = EmberDht::new([21; 32], [21; 32], true);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = SocketAddr::from(([192, 168, 1, 20], 4672));
        let b_addr = SocketAddr::from(([192, 168, 1, 21], 4672));

        let island = EmberDht::new([22; 32], [22; 32], true);
        let lan = EmberContact {
            node_id: island.local_id(),
            addr: SocketAddr::from(([192, 168, 1, 50], 4672)),
            noise_pub: [0xCC; 32],
            ed25519_pub: island.ed25519_public_key(),
            last_seen: 500,
            failed_queries: 0,
        };
        assert!(
            !b.add_contact(lan.clone()),
            "block_private keeps LAN out of the public table"
        );

        let (rid, announce) = a.build_announce_peer(Vec::new());
        let on_b = b.handle_incoming(&announce, a_addr, a_noise, 1000, std::slice::from_ref(&lan));
        assert!(on_b.announce_peer_received);

        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1001);
        let (got_rid, contacts) = on_a.peer_list.expect("PEER_LIST");
        assert_eq!(got_rid, rid);
        assert!(
            contacts.iter().any(|c| c.node_id == lan.node_id),
            "a LAN neighbour must hear about other session peers"
        );
        assert!(
            on_a.gossip_leads.iter().any(|c| c.node_id == lan.node_id),
            "PEER_LIST contacts must be visible as gossip leads"
        );
    }

    /// Session peers were appended after up to twenty table contacts, but one
    /// datagram carries seventeen and the encoder drops the tail — so whenever
    /// the table could fill a reply, an island neighbour heard about none of
    /// the other island peers.
    #[test]
    fn island_peers_keep_a_share_of_a_reply_the_table_could_fill() {
        let mut a = EmberDht::new([24; 32], [24; 32], true);
        let mut b = EmberDht::new([25; 32], [25; 32], true);
        let local = b.local_id();
        for bucket in 0..super::super::MAX_CONTACTS_PER_RESPONSE {
            assert!(b.add_contact(contact_in_bucket(local, bucket, 500)));
        }
        let island: Vec<EmberContact> = (26..29u8)
            .map(|s| {
                let peer = EmberDht::new([s; 32], [s; 32], true);
                EmberContact {
                    node_id: peer.local_id(),
                    addr: SocketAddr::from(([192, 168, 1, s], 4672)),
                    noise_pub: [s; 32],
                    ed25519_pub: peer.ed25519_public_key(),
                    last_seen: 500,
                    failed_queries: 0,
                }
            })
            .collect();
        let target = EmberNodeId([0x42; 16]);

        let (_rid, find) = a.build_find_node(target);
        let a_addr = SocketAddr::from(([192, 168, 1, 24], 4672));
        let on_b = b.handle_incoming(&find, a_addr, a.local_noise_pub, 1000, &island);
        let b_addr = SocketAddr::from(([192, 168, 1, 25], 4672));
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b.local_noise_pub, 1001);
        let (_rid, contacts) = on_a.found_node.expect("FOUND_NODE");
        for peer in &island {
            assert!(
                contacts.iter().any(|c| c.node_id == peer.node_id),
                "an island neighbour must hear about the other island peers"
            );
        }

        let chosen = b.closest_excluding(&target, a.local_id(), &island);
        assert_eq!(chosen.len(), messages::MAX_CONTACTS_PER_DATAGRAM);
        assert_eq!(
            messages::encode_contact_list(&chosen)[0] as usize,
            chosen.len(),
            "every contact chosen must fit the datagram"
        );
        // A public asker gets no session peers, and the table fills the reply.
        let public = b.closest_excluding(&target, a.local_id(), &[]);
        assert_eq!(public.len(), messages::MAX_CONTACTS_PER_DATAGRAM);
        assert!(public.iter().all(|c| !island.iter().any(|i| i.node_id == c.node_id)));
    }

    #[test]
    fn handle_message_fuzz_never_panics() {
        use rand::Rng;
        let mut rng = crate::fuzz::rng(0xA11C_E11E);
        let mut engine = dht(90);
        let from = addr(90, 4672);
        let noise = [0xEE; 32];
        for _ in 0..crate::fuzz::rounds(1_000) {
            let len = rng.gen_range(0..=1_024);
            let mut buf = vec![0u8; len];
            rng.fill(&mut buf[..]);
            let _ = engine.handle_message(&buf, from, noise, 1_000);
        }
    }

    #[test]
    fn routing_churn_soak_add_evict_stable() {
        let mut engine = dht(91);
        // Flood the table with many distinct contacts, then mark failures
        // until some evict — must not panic or corrupt contact_count.
        for i in 0u16..256 {
            let mut ed = [0u8; 32];
            ed[0] = (i >> 8) as u8;
            ed[1] = i as u8;
            ed[2] = 0x91;
            // Derive a plausible node_id from a synthetic keying scheme:
            // use blake3 of ed for id so add_contact accepts the binding.
            let id_bytes = blake3::hash(&ed);
            let mut node = [0u8; 16];
            node.copy_from_slice(&id_bytes.as_bytes()[..16]);
            let contact = EmberContact {
                node_id: EmberNodeId(node),
                addr: addr((i % 250) as u8 + 1, 4000 + i),
                noise_pub: {
                    let mut n = [0u8; 32];
                    n[0] = i as u8;
                    n[1] = 0x42;
                    n
                },
                ed25519_pub: ed,
                last_seen: i as i64,
                failed_queries: 0,
            };
            let _ = engine.add_contact(contact);
        }
        let before = engine.contact_count();
        assert!(before > 0);
        let snapshot: Vec<_> = engine.contacts().into_iter().map(|c| c.node_id).collect();
        for id in snapshot.iter().take(snapshot.len() / 2) {
            for _ in 0..8 {
                if engine.mark_failed_contact(id) {
                    let _ = engine.evict_contact(id);
                    break;
                }
            }
        }
        assert!(engine.contact_count() <= before);
    }

    /// A storer names why it turned each record away, and the publisher reads
    /// the reasons back position for position; a batch taken whole carries none.
    #[test]
    fn a_store_batch_ack_says_why_each_refused_record_was_refused() {
        let mut a = dht(32);
        let mut b = dht(33);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(32, 4672);
        let b_addr = addr(33, 4672);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[43u8; 32]);
        let good = SignedRecord::keyword("alpha", [1; 16], [0u8; 32], 100, "alpha.iso", &sk);
        let other = SignedRecord::keyword("beta", [2; 16], [0u8; 32], 100, "beta.iso", &sk);
        let records = vec![
            messages::BatchedRecord {
                key: good.keyword_hash,
                record: good.data.clone(),
                record_signature: good.signature,
            },
            // Filed under a key its own body does not name.
            messages::BatchedRecord {
                key: good.keyword_hash,
                record: other.data.clone(),
                record_signature: other.signature,
            },
            // A body nothing can parse.
            messages::BatchedRecord {
                key: other.keyword_hash,
                record: vec![0xFF; 8],
                record_signature: [0u8; 64],
            },
        ];
        let (rid, frame, taken) = a.build_store_batch(&records).expect("a batch");
        assert_eq!(taken, 3);
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1000);
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 2000);
        let (ack_rid, accepted) = on_a.store_batch_ack.expect("ack decodes");
        assert_eq!(ack_rid, rid);
        assert_eq!(accepted, 0b001);
        let reasons = &on_a.store_batch_ack_reasons;
        assert_eq!(messages::store_refusal_at(reasons, 0), None, "taken");
        assert_eq!(messages::store_refusal_at(reasons, 1), Some(StoreRefusal::Invalid));
        assert_eq!(messages::store_refusal_at(reasons, 2), Some(StoreRefusal::Invalid));

        // Taken whole: the ack is the bare bitmap a 1.7.6 storer sends.
        let fresh = SignedRecord::keyword("gamma", [3; 16], [0u8; 32], 100, "gamma.iso", &sk);
        let (_, frame, _) = a
            .build_store_batch(&[messages::BatchedRecord {
                key: fresh.keyword_hash,
                record: fresh.data.clone(),
                record_signature: fresh.signature,
            }])
            .expect("a batch");
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1001);
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 2001);
        assert_eq!(on_a.store_batch_ack.map(|(_, bits)| bits), Some(0b1));
        assert!(on_a.store_batch_ack_reasons.is_empty());
    }

    /// The store's refusal counters name the limit that turned a record away.
    #[test]
    fn a_store_refusal_is_read_from_the_counter_that_moved() {
        let base = StoreRejectStats::default();
        let moved = |f: fn(&mut StoreRejectStats)| {
            let mut after = base;
            f(&mut after);
            store_refusal_between(base, after)
        };
        assert_eq!(moved(|s| s.publisher_cap += 1), StoreRefusal::PublisherFull);
        assert_eq!(moved(|s| s.per_key_cap += 1), StoreRefusal::KeyFull);
        assert_eq!(moved(|s| s.source_ip_cap += 1), StoreRefusal::KeyFull);
        assert_eq!(moved(|s| s.key_cap += 1), StoreRefusal::StoreFull);
        assert_eq!(moved(|s| s.timestamp += 1), StoreRefusal::Stale);
        assert_eq!(moved(|s| s.signature += 1), StoreRefusal::Invalid);
        assert_eq!(moved(|_| {}), StoreRefusal::Other);
    }

    /// Batching is a framing change only: many records reach a peer in one
    /// datagram, and each is subject to exactly the checks a lone STORE would
    /// apply.
    #[test]
    fn a_store_batch_stores_every_record_and_fits_one_datagram() {
        let mut a = dht(30);
        let mut b = dht(31);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(30, 4672);
        let b_addr = addr(31, 4672);

        let sk = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let records: Vec<messages::BatchedRecord> = (0..12u8)
            .map(|i| {
                let rec = SignedRecord::keyword(
                    &format!("word{i}"),
                    [i; 16],
                    [0u8; 32],
                    100,
                    "a-release-name.iso",
                    &sk,
                );
                messages::BatchedRecord {
                    key: rec.keyword_hash,
                    record: rec.data.clone(),
                    record_signature: rec.signature,
                }
            })
            .collect();

        // Drain the way the publisher does: as many datagrams as the byte
        // budget requires, each one deliverable on its own.
        let mut remaining = records.clone();
        let mut frames = 0;
        let mut acked_total = 0usize;
        while !remaining.is_empty() {
            let (rid, frame, taken) = a.build_store_batch(&remaining).expect("a batch");
            assert!(taken > 0, "each batch must make progress");
            assert!(
                frame.len() + messages::TRANSPORT_OVERHEAD <= messages::MAX_UNFRAGMENTED_DATAGRAM,
                "a batch must not fragment"
            );
            frames += 1;

            let on_b = b.handle_message(&frame, a_addr, a_noise, 1000 + frames);
            assert_eq!(on_b.batch_records_stored as usize, taken);
            assert_eq!(on_b.responses.len(), 1, "exactly one ack per batch");

            let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 2000 + frames);
            let (ack_rid, accepted) = on_a.store_batch_ack.expect("ack decodes");
            assert_eq!(ack_rid, rid);
            // The ack names the accepted records positionally, so the set
            // bits must be exactly the batch's records and no others.
            assert_eq!(
                accepted.count_ones() as usize,
                taken,
                "every record in this batch was stored, so every bit is set"
            );
            assert_eq!(
                accepted >> taken,
                0,
                "no bit may be set past the batch's record count"
            );
            acked_total += accepted.count_ones() as usize;

            remaining.drain(..taken);
        }
        assert!(frames > 1, "twelve records exceed one datagram");
        assert_eq!(acked_total, records.len());
        assert_eq!(b.store_stats().1, records.len());
        assert_eq!(
            (b.inbound_record_verifications, b.store.signature_checks),
            (records.len() as u64, 0),
            "one signature check per record"
        );

        // Every record is individually retrievable, so batching did not merge
        // or lose any of them.
        for rec in &records {
            let (_frid, find) = a.build_find_value_page_one(vec![rec.key]);
            let hit = b.handle_message(&find, a_addr, a_noise, 1002);
            assert!(hit.find_value_hit, "each batched key must be servable");
        }
    }

    /// A batch that overflows one datagram is split rather than sent whole
    /// and silently dropped by the peer.
    #[test]
    fn an_oversized_batch_is_split_across_datagrams() {
        let mut a = dht(32);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[43u8; 32]);
        let long_name = "x".repeat(200);
        let records: Vec<messages::BatchedRecord> = (0..40u8)
            .map(|i| {
                let rec =
                    SignedRecord::keyword(&format!("w{i}"), [i; 16], [0u8; 32], 1, &long_name, &sk);
                messages::BatchedRecord {
                    key: rec.keyword_hash,
                    record: rec.data.clone(),
                    record_signature: rec.signature,
                }
            })
            .collect();

        let (_rid, frame, taken) = a.build_store_batch(&records).expect("a batch");
        assert!(taken < records.len(), "the batch must be split");
        assert!(taken > 0, "and must still make progress");
        assert!(frame.len() + messages::TRANSPORT_OVERHEAD <= messages::MAX_UNFRAGMENTED_DATAGRAM);
    }

    /// Responsibility is "am I among the k closest I know of", not a fixed
    /// half of the key space. A node that knows fewer than k contacts is
    /// among the k closest to everything, so it must hold every key — the old
    /// half-space rule discarded about half of them on a coin flip.
    #[test]
    fn a_sparse_node_is_responsible_for_every_key() {
        let mut d = dht(3);
        for i in 0..256u32 {
            let keyword = format!("keyword{i}");
            let key = crate::network::ember::dht::search::keyword_hash(&keyword);
            let record = d.build_keyword_record(&keyword, [1u8; 16], [0u8; 32], 10, "f.iso");
            assert_eq!(record.keyword_hash, key);
            assert!(
                d.store_own_record(&record),
                "a node knowing no contacts must hold {keyword}, on either side of its ID"
            );
            assert!(!d.local_records(&key, &[], &messages::ValueConstraints::default()).is_empty());
        }
    }

    /// With a full table, a key that k known nodes are all closer to is not
    /// ours to hold.
    #[test]
    fn a_well_connected_node_declines_keys_it_is_far_from() {
        let mut d = dht(4);
        let local = d.local_id();

        // Fill the table with contacts clustered around a far corner of the
        // key space, so keys near them are better served by them than by us.
        // Distinct /24s so the routing table's diversity caps admit them all.
        for i in 0..(K_BUCKET_SIZE as u8 + 4) {
            let mut id = [0xFFu8; 16];
            id[15] = i;
            let contact = EmberContact {
                node_id: EmberNodeId(id),
                addr: SocketAddr::from(([80, i, 1, 1], 4672)),
                noise_pub: [i; 32],
                ed25519_pub: [i; 32],
                last_seen: chrono::Utc::now().timestamp(),
                failed_queries: 0,
            };
            let _ = d.add_contact(contact);
        }
        assert!(
            d.routing
                .find_closest(&EmberNodeId([0xFF; 16]), K_BUCKET_SIZE)
                .len()
                >= K_BUCKET_SIZE,
            "the table needs k contacts for proximity gating to engage"
        );

        // A key sitting right on that cluster: those contacts are all much
        // closer to it than we are.
        let mut far_key = [0xFFu8; 16];
        far_key[15] = 0x01;
        assert!(
            !d.store_proximity_ok(&far_key),
            "a key k closer nodes cover is not ours to hold"
        );
        // A key adjacent to our own ID is still ours.
        assert!(d.store_proximity_ok(&local.0));
    }

    /// A contact nobody else can reach is on no publisher's or searcher's walk,
    /// so it must not push a node that is on them out of the k closest.
    #[test]
    fn firewalled_contacts_do_not_count_towards_the_k_closest() {
        let mut d = dht(4);
        let mut ids = Vec::new();
        for i in 0..K_BUCKET_SIZE as u8 {
            let mut id = [0xFFu8; 16];
            id[15] = i;
            assert!(d.add_contact(EmberContact {
                node_id: EmberNodeId(id),
                addr: SocketAddr::from(([80, i, 1, 1], 4672)),
                noise_pub: [i; 32],
                ed25519_pub: [i; 32],
                last_seen: chrono::Utc::now().timestamp(),
                failed_queries: 0,
            }));
            ids.push(EmberNodeId(id));
        }
        let mut key = [0xFFu8; 16];
        key[15] = 0x01;
        for id in &ids {
            d.note_peer_reach(*id, Some(UdpReach::Open));
        }
        assert!(!d.store_proximity_ok(&key), "k reachable nodes are closer");

        d.note_peer_reach(ids[0], Some(UdpReach::Firewalled));
        assert!(d.store_proximity_ok(&key), "only k - 1 of them can be reached");

        // Its check lapsed or its port opened: it counts again.
        d.note_peer_reach(ids[0], None);
        assert!(!d.store_proximity_ok(&key));
    }

    /// The switch follows the verified count only once the count has held past
    /// a threshold, and the band between the two thresholds keeps whichever
    /// state it is in.
    #[test]
    fn selective_storage_switches_with_hysteresis() {
        let mut gate = SelectiveStorerGate::default();
        let start = Instant::now();
        assert!(!gate.note(K_BUCKET_SIZE, start));
        // Past the join, where the hold applies to every switch.
        let t0 = start + SELECTIVE_STORER_HOLD;
        assert!(!gate.note(SELECTIVE_STORER_ON_CONTACTS, t0));
        assert!(!gate.note(SELECTIVE_STORER_ON_CONTACTS, t0 + SELECTIVE_STORER_HOLD / 2));
        // A dip below the bar restarts the hold.
        assert!(!gate.note(SELECTIVE_STORER_ON_CONTACTS - 1, t0 + SELECTIVE_STORER_HOLD / 2));
        assert!(!gate.note(SELECTIVE_STORER_ON_CONTACTS, t0 + SELECTIVE_STORER_HOLD));
        assert!(!gate.on, "the hold restarted at the dip");

        let t1 = t0 + SELECTIVE_STORER_HOLD * 3;
        assert!(gate.note(SELECTIVE_STORER_ON_CONTACTS, t1));
        assert!(gate.on);

        // Hovering at k is the band: it stays on however long that lasts.
        for i in 0..10u32 {
            assert!(!gate.note(K_BUCKET_SIZE + (i as usize % 2), t1 + SELECTIVE_STORER_HOLD * i));
        }
        assert!(gate.on);

        let t2 = t1 + SELECTIVE_STORER_HOLD * 20;
        assert!(!gate.note(K_BUCKET_SIZE - 1, t2));
        assert!(gate.note(K_BUCKET_SIZE - 1, t2 + SELECTIVE_STORER_HOLD));
        assert!(!gate.on);
    }

    /// A node restarted into a large overlay switches as soon as its join
    /// reaches the bar, once; the next switch on waits out the hold again.
    #[test]
    fn a_join_into_a_large_overlay_switches_at_once() {
        let mut gate = SelectiveStorerGate::default();
        let t0 = Instant::now();
        assert!(!gate.note(0, t0));
        assert!(gate.note(SELECTIVE_STORER_ON_CONTACTS, t0 + SELECTIVE_STORER_HOLD / 3));
        assert!(gate.on);

        let t1 = t0 + SELECTIVE_STORER_HOLD / 2;
        assert!(!gate.note(K_BUCKET_SIZE - 1, t1));
        assert!(gate.note(K_BUCKET_SIZE - 1, t1 + SELECTIVE_STORER_HOLD));
        let t2 = t1 + SELECTIVE_STORER_HOLD * 2;
        assert!(!gate.note(SELECTIVE_STORER_ON_CONTACTS, t2), "only the join is spared the hold");

        // And a join that never got there holds like anything else.
        let mut slow = SelectiveStorerGate::default();
        assert!(!slow.note(0, t0));
        assert!(!slow.note(SELECTIVE_STORER_ON_CONTACTS, t0 + SELECTIVE_STORER_HOLD));
    }

    /// A contact that says its UDP port is filtered is left out of what we hand
    /// others, one that says it is open ranks ahead of one that says nothing,
    /// and a frame without the claim clears a held one.
    #[test]
    fn contact_replies_follow_what_peers_say_about_their_own_port() {
        let mut d = dht(6);
        let local = d.local_id();
        let seen = chrono::Utc::now().timestamp();
        let firewalled = contact_in_bucket(local, 3, seen);
        // Farther than the silent one, so only the claim can rank it first.
        let open = contact_in_bucket(local, 5, seen);
        let silent = contact_in_bucket(local, 4, seen);
        for c in [&firewalled, &open, &silent] {
            assert!(d.add_contact(c.clone()));
        }
        d.note_peer_reach(firewalled.node_id, Some(UdpReach::Firewalled));
        d.note_peer_reach(open.node_id, Some(UdpReach::Open));

        let asker = EmberNodeId([0xAB; 16]);
        let reply = d.closest_excluding(&local, asker, &[]);
        let ids: Vec<EmberNodeId> = reply.iter().map(|c| c.node_id).collect();
        assert!(!ids.contains(&firewalled.node_id), "a firewalled contact is nobody's to reach");
        let open_at = ids.iter().position(|id| *id == open.node_id).unwrap();
        let silent_at = ids.iter().position(|id| *id == silent.node_id).unwrap();
        assert!(open_at < silent_at, "an open claim ranks ahead of silence");
        assert_eq!(d.reach_census(), (1, 1, 1));

        // Its check lapsed: no claim on the next frame is no longer firewalled.
        d.note_peer_reach(firewalled.node_id, None);
        let reply = d.closest_excluding(&local, asker, &[]);
        assert!(reply.iter().any(|c| c.node_id == firewalled.node_id));
        assert_eq!(d.reach_census(), (1, 0, 2));

        // One that only suspects it is counted, and treated as before.
        d.note_peer_reach(firewalled.node_id, Some(UdpReach::Suspected));
        assert_eq!(d.reach_census(), (1, 1, 1));
        let reply = d.closest_excluding(&local, asker, &[]);
        assert!(reply.iter().any(|c| c.node_id == firewalled.node_id), "still handed out");
        let unsure: Vec<_> = d.contacts_without_reach_claim().iter().map(|c| c.node_id).collect();
        assert!(unsure.contains(&firewalled.node_id) && unsure.contains(&silent.node_id), "still asked");
        assert!(!unsure.contains(&open.node_id));
    }

    /// Our own claim rides every `PING` and `PONG` we build.
    #[test]
    fn our_pings_and_pongs_carry_our_claim() {
        let mut a = dht(7);
        a.set_advertised_reach(Some(UdpReach::Open));
        let (_rid, frame) = a.build_ping();
        let decoded = messages::decode_message(&frame, true, &a.local_noise_pub).unwrap();
        assert!(matches!(
            decoded.payload,
            DhtPayload::Ping {
                reach: Some(UdpReach::Open),
                ..
            }
        ));

        let mut b = dht(8);
        let (_rid, ping) = b.build_ping();
        let on_a = a.handle_message(&ping, addr(8, 4672), b.local_noise_pub, 1000);
        let pong = messages::decode_message(&on_a.responses[0], true, &a.local_noise_pub).unwrap();
        assert!(matches!(
            pong.payload,
            DhtPayload::Pong {
                reach: Some(UdpReach::Open),
                ..
            }
        ));
    }

    /// A storer that says it answers `STORE_OFFER` asks only for the offered
    /// records it does not already hold, and one that stops saying so is not
    /// offered to again.
    #[test]
    fn a_storer_asks_only_for_the_offered_records_it_lacks() {
        let mut a = dht(50);
        let mut b = dht(51);
        let (a_noise, b_noise) = (a.local_noise_pub, b.local_noise_pub);
        let (a_addr, b_addr) = (addr(50, 4672), addr(51, 4672));
        let ping_b = |a: &mut EmberDht, b: &mut EmberDht, at: i64| {
            let (_, ping) = a.build_ping();
            let on_b = b.handle_message(&ping, a_addr, a_noise, at);
            a.handle_message(&on_b.responses[0], b_addr, b_noise, at + 1);
        };
        ping_b(&mut a, &mut b, 1000);
        assert!(a.peer_answers_store_offers(&b.local_id()));

        let sk = ed25519_dalek::SigningKey::from_bytes(&[52u8; 32]);
        let held = SignedRecord::keyword("held", [1; 16], [0u8; 32], 100, "held.iso", &sk);
        // A record only its key's owner can make is sent whole all the same.
        let to_b = a.contact_for(&b.local_id()).cloned().expect("b answered");
        let split = |record: &[u8]| {
            let (offer_to, send_to) = a.split_by_offer(record, vec![to_b.clone()]);
            (offer_to.len(), send_to.len())
        };
        assert_eq!(split(&held.data), (1, 0));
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
        let head = SignedRecord::feed_head_record(&[6u8; 16], &head, &sk, chrono::Utc::now().timestamp()).unwrap();
        assert_eq!(split(&head.data), (0, 1));
        let missing = SignedRecord::keyword("missing", [2; 16], [0u8; 32], 100, "missing.iso", &sk);
        let batched = |r: &SignedRecord| messages::BatchedRecord {
            key: r.keyword_hash,
            record: r.data.clone(),
            record_signature: r.signature,
        };
        let (_, frame, _) = a.build_store_batch(&[batched(&held)]).expect("a batch");
        b.handle_message(&frame, a_addr, a_noise, 1002);

        let entry = |r: &SignedRecord| {
            let mut signature_prefix = [0u8; 8];
            signature_prefix.copy_from_slice(&r.signature[..8]);
            messages::OfferEntry {
                key: r.keyword_hash,
                signature_prefix,
            }
        };
        let interval = Duration::from_secs(3600);
        b.mark_republish_due(&held.keyword_hash, &held.signature);
        assert_eq!(b.republish_backlog(interval), 1);
        let (rid, offer) = a.build_store_offer(vec![entry(&held), entry(&missing)]);
        let on_b = b.handle_message(&offer, a_addr, a_noise, 1003);
        assert!(on_b.store_offer_received);
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1004);
        assert_eq!(on_a.store_offer_ack, Some((rid, 0b10)), "only the record it lacks");
        assert_eq!(
            b.republish_backlog(interval),
            0,
            "a copy offered while another holder replicates it is not replicated again, as one sent whole is not"
        );

        b.set_answers_store_offers(false);
        ping_b(&mut a, &mut b, 1005);
        assert!(!a.peer_answers_store_offers(&b.local_id()));
    }

    /// Replication does not bring back a file of ours that was withdrawn, but
    /// does our other records, and the same file's once it is shared again.
    #[test]
    fn a_withdrawn_file_is_not_taken_back() {
        let mut a = dht(60);
        let from = addr(61, 4672);
        let sk = a.signing_key.clone();
        let record = |file: u8| SignedRecord::keyword("word", [file; 16], [0u8; 32], 100, "word.iso", &sk);
        let (withdrawn, kept) = (record(1), record(2));
        a.drop_own_file_records(&HashSet::from([[1u8; 16]]));

        let mut offer = |record: &SignedRecord, (data, signature): (Vec<u8>, [u8; 64])| {
            a.accept_record(record.keyword_hash, data, signature, from)
        };
        let whole = |r: &SignedRecord| (r.data.clone(), r.signature);
        assert_eq!(offer(&withdrawn, whole(&withdrawn)), StoreOutcome::Rejected(StoreRefusal::Stale));
        assert_eq!(offer(&kept, whole(&kept)), StoreOutcome::Stored);
        let again = redated(&sk, &withdrawn, chrono::Utc::now().timestamp() + 2);
        assert_eq!(offer(&withdrawn, again), StoreOutcome::Stored);
    }

    /// The page's store figures are counted again only once they are ten seconds
    /// old.
    #[test]
    fn the_store_totals_are_kept_for_a_moment() {
        let mut a = dht(60);
        let interval = Duration::from_secs(7_200);
        let start = Instant::now();
        assert_eq!(a.store_totals(interval, start).records, 0);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[62u8; 32]);
        let rec = SignedRecord::keyword("word", [1; 16], [0u8; 32], 100, "word.iso", &sk);
        assert_eq!(a.accept_record(rec.keyword_hash, rec.data, rec.signature, addr(61, 4672)), StoreOutcome::Stored);
        assert_eq!(a.store_totals(interval, start + EmberDht::STORE_TOTALS_KEPT / 2).records, 0);
        let counted = a.store_totals(interval, start + EmberDht::STORE_TOTALS_KEPT);
        assert_eq!((counted.keys, counted.records, counted.foreign_records), (1, 1, 1));
    }

    /// Members of a public room are counted against the address they announce
    /// from as their records come in, so one host cannot fill the room's key.
    #[test]
    fn one_address_announces_only_so_many_members_of_a_room() {
        use crate::network::ember::channel;

        let mut b = dht(71);
        let room = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key().to_bytes();
        let id = channel::channel_id_from_pubkey(&room);
        let secret = channel::public_join_secret(&room);
        let epoch = channel::presence_epoch(chrono::Utc::now().timestamp());
        let mut announce = |member: u8, from: SocketAddr| {
            let sk = ed25519_dalek::SigningKey::from_bytes(&[member; 32]);
            let rec = SignedRecord::channel_presence("m", id, room, &secret, false, epoch, &[1; 32], &sk);
            b.accept_record(rec.keyword_hash, rec.data, rec.signature, from)
        };
        for member in 1..=32 {
            assert_eq!(announce(member, addr(70, 4672)), StoreOutcome::Stored, "member {member}");
        }
        assert!(matches!(announce(33, addr(70, 4673)), StoreOutcome::Rejected(_)), "another port is the same address");
        assert_eq!(announce(33, addr(72, 4672)), StoreOutcome::Stored);
    }

    /// A store that has trimmed takes no new key past where it trimmed to, whole
    /// or offered — except one it is among the few closest nodes to, however
    /// far off that is, or nobody might hold it, and one within half its share
    /// of the keyspace, wherever the records it was sent put the boundary.
    #[test]
    fn a_full_store_refuses_far_keys_unless_they_are_its_own_to_hold() {
        use ed25519_dalek::Signer;

        let mut a = dht(70);
        let mut b = dht(71);
        let (a_noise, a_addr) = (a.local_noise_pub, addr(70, 4672));
        let local = b.local_id().0;
        let at = |first: u8, second: u8| {
            let mut key = local;
            key[0] ^= first;
            key[1] ^= second;
            key
        };
        // A replica set of nodes, the farthest at distance 0x40: six near the
        // keys at 0x40 and six near those at 0x10, closer to them than we are.
        for i in 0..K_BUCKET_SIZE as u8 {
            let part = match i {
                0..=5 => 0x40,
                6..=11 => 0x10,
                _ => 0x20,
            };
            assert!(b.add_contact(EmberContact {
                node_id: EmberNodeId(at(part, 0x10 + i)),
                addr: SocketAddr::from(([80, i, 1, 1], 4672)),
                noise_pub: [i; 32],
                ed25519_pub: [i; 32],
                last_seen: chrono::Utc::now().timestamp(),
                failed_queries: 0,
            }));
        }
        let sk = ed25519_dalek::SigningKey::from_bytes(&[72u8; 32]);
        let record = |key: [u8; 16]| {
            let mut data = SignedRecord::keyword("room", [1; 16], [0u8; 32], 100, "room.iso", &sk).data;
            data[1..17].copy_from_slice(&key);
            let signature = sk.sign(&data).to_bytes();
            (key, data, signature)
        };
        let accept = |b: &mut EmberDht, (key, data, signature): ([u8; 16], Vec<u8>, [u8; 64])| {
            b.accept_record(key, data, signature, a_addr)
        };
        let (crowded, crowded_too) = (at(0x40, 1), at(0x40, 2));
        assert_eq!(accept(&mut b, record(crowded)), StoreOutcome::Stored);
        assert_eq!(accept(&mut b, record(crowded_too)), StoreOutcome::Stored);
        for n in 1..=8 {
            assert_eq!(accept(&mut b, record(at(0, n))), StoreOutcome::Stored);
        }
        b.store.set_byte_budget_for_test(b.store.byte_len());
        assert_eq!(accept(&mut b, record(at(0, 9))), StoreOutcome::Stored, "a near key trims both of them");
        assert_eq!(b.store_stats(), (9, 9));

        assert_eq!(
            accept(&mut b, record(crowded)),
            StoreOutcome::Rejected(StoreRefusal::StoreFull),
            "it would be the next to go"
        );
        assert_eq!(b.store_reject_stats().no_room, 1);

        // Two more next to us, and the next trim's boundary is there as well.
        for n in 10..=11 {
            assert_eq!(accept(&mut b, record(at(0, n))), StoreOutcome::Stored);
        }
        let within_share = at(0x10, 1);
        assert!(b.store.past_trim(&within_share));
        assert!(!b.among_closest(&within_share, KEPT_WHILE_FULL));
        assert_eq!(accept(&mut b, record(within_share)), StoreOutcome::Stored, "ours to hold all the same");

        // Farther still, but nobody we know of is closer.
        let lonely = at(0x80, 1);
        let entry = |key: [u8; 16]| messages::OfferEntry { key, signature_prefix: [9; 8] };
        let (_rid, offer) = a.build_store_offer(vec![entry(crowded), entry(lonely)]);
        let on_b = b.handle_message(&offer, a_addr, a_noise, chrono::Utc::now().timestamp());
        let ack = messages::decode_message(&on_b.responses[0], true, &b.local_noise_pub).unwrap();
        assert!(
            matches!(ack.payload, DhtPayload::StoreOfferAck { wanted: 0b10, .. }),
            "only the key others are not closer to: {:?}",
            ack.payload
        );
        assert_eq!(accept(&mut b, record(lonely)), StoreOutcome::Stored);
    }

    /// A publisher learns a storer's STORE budget from its `PONG`, keeps it
    /// current from every batch ack, and drops it when an ack arrives without
    /// one or it is told to forget it.
    #[test]
    fn a_storers_budget_is_learned_from_its_pong_and_its_acks() {
        let mut a = dht(40);
        let mut b = dht(41);
        let (a_noise, b_noise) = (a.local_noise_pub, b.local_noise_pub);
        let (a_addr, b_addr) = (addr(40, 4672), addr(41, 4672));
        b.set_advertised_store_budget(Some(300));

        let (_rid, ping) = a.build_ping();
        let on_b = b.handle_message(&ping, a_addr, a_noise, 1000);
        a.handle_message(&on_b.responses[0], b_addr, b_noise, 1001);
        assert_eq!(a.peer_store_budget(&b.local_id()), Some(300));
        assert_eq!(b.peer_store_budget(&a.local_id()), None, "a advertises nothing yet");

        // Its tier tightened: the next ack says so.
        b.set_advertised_store_budget(Some(200));
        let sk = ed25519_dalek::SigningKey::from_bytes(&[44u8; 32]);
        let record = SignedRecord::keyword("delta", [4; 16], [0u8; 32], 100, "delta.iso", &sk);
        let (_, frame, _) = a
            .build_store_batch(&[messages::BatchedRecord {
                key: record.keyword_hash,
                record: record.data.clone(),
                record_signature: record.signature,
            }])
            .expect("a batch");
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1002);
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1003);
        assert!(on_a.store_batch_ack.is_some());
        assert_eq!(a.peer_store_budget(&b.local_id()), Some(200));

        a.forget_peer_store_budget(&b.local_id());
        assert_eq!(a.peer_store_budget(&b.local_id()), None);

        // A storer that stops advertising is paced at the default again.
        a.note_peer_store_budget(b.local_id(), Some(200));
        b.set_advertised_store_budget(None);
        let (_, ping) = a.build_ping();
        let on_b = b.handle_message(&ping, a_addr, a_noise, 1004);
        a.handle_message(&on_b.responses[0], b_addr, b_noise, 1005);
        assert_eq!(a.peer_store_budget(&b.local_id()), None);
    }

    /// An overlay of twenty-odd nodes is one replica set: every record already
    /// reached every node from its publisher, so the node must not start
    /// replicating, however often its count touches k.
    #[test]
    fn an_overlay_the_size_of_one_replica_set_does_not_replicate() {
        let mut d = dht(5);
        let local = d.local_id();
        let seen = chrono::Utc::now().timestamp();
        for bucket in 0..K_BUCKET_SIZE + 3 {
            assert!(d.add_contact(contact_in_bucket(local, bucket, seen)));
        }
        let t0 = Instant::now();
        d.sync_store_scale_at(t0);
        d.sync_store_scale_at(t0 + SELECTIVE_STORER_HOLD * 4);
        assert!(!d.selective_storer());
        assert!(!d.store.responsibility_filtered_for_test());

        for bucket in K_BUCKET_SIZE + 3..SELECTIVE_STORER_ON_CONTACTS {
            assert!(d.add_contact(contact_in_bucket(local, bucket, seen)));
        }
        d.sync_store_scale_at(t0 + SELECTIVE_STORER_HOLD * 5);
        assert!(!d.selective_storer(), "not until the larger count has held");
        d.sync_store_scale_at(t0 + SELECTIVE_STORER_HOLD * 6);
        assert!(d.selective_storer());
        assert!(d.store.responsibility_filtered_for_test());
    }

    #[test]
    fn a_full_found_value_frame_fits_a_datagram() {
        // A key holding far more records than one reply can carry must still
        // produce a deliverable answer. An oversized datagram is discarded by
        // the receiver before decryption, so the sender sees a clean send and
        // the searcher sees only a timeout.
        let mut a = dht(26);
        let mut b = dht(27);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(26, 4672);

        let probe = a.build_keyword_record("linux", [0u8; 16], [0u8; 32], 1, "x.iso");
        let key = probe.keyword_hash;

        // Many distinct publishers, each with a long file name, all under one
        // key — the shape a popular keyword takes on a healthy network.
        let name = "a-fairly-long-release-file-name-for-sizing.iso";
        for i in 0..80u8 {
            let sk = ed25519_dalek::SigningKey::from_bytes(&[i.wrapping_add(1); 32]);
            let rec = SignedRecord::keyword("linux", [i; 16], [0u8; 32], 1, name, &sk);
            assert_eq!(rec.keyword_hash, key);
            assert!(b.store.store(key, rec.data.clone(), rec.signature));
        }

        let (_frid, find_bytes) = a.build_find_value_page_one(vec![key]);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1000);
        assert!(on_b.find_value_hit, "the key is held and must be answered");
        assert_eq!(on_b.responses.len(), 1);

        let frame = &on_b.responses[0];
        let datagram = frame.len() + messages::TRANSPORT_OVERHEAD;
        assert!(
            datagram <= crate::network::ember::transport::MAX_EMBER_DATAGRAM_BYTES,
            "FOUND_VALUE datagram would be {datagram} bytes, over the transport cap"
        );

        // And it still round-trips with real records in it.
        let on_a = a.handle_message(frame, addr(27, 4672), b.local_noise_pub, 1001);
        let blobs = on_a
            .found_value
            .expect("A should see a FOUND_VALUE")
            .records;
        assert!(!blobs.is_empty(), "a partial answer, not an empty one");
        assert!(
            blobs.len() < 80,
            "the reply must be trimmed, not carry all 80"
        );

        // But that trimming belongs to the wire. Reading our own store for a local
        // search is not sending anything, and applying the datagram budget to it
        // threw away most of the answer — worst on a small network, where this node
        // holds much of the index and the local read *is* the search.
        let local = b.local_records(&key, &[], &messages::ValueConstraints::default());
        assert_eq!(
            local.len(),
            80,
            "a local read must return everything the store holds, not one datagram's worth"
        );
        assert!(
            local.len() > blobs.len() * 4,
            "and the gap between the two is the whole point of the split"
        );
    }

    #[test]
    fn an_over_long_find_value_still_gets_answered() {
        // A peer rejects a FIND_VALUE carrying more than MAX_FIND_VALUE_KEYS
        // at decode and sends nothing back, so a long multi-keyword query
        // would otherwise go unanswered by every node it reached.
        let mut a = dht(24);
        let mut b = dht(25);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(24, 4672);

        // A name carrying every word asked for, so the AND keeps the record.
        let words: Vec<String> = (0..messages::MAX_FIND_VALUE_KEYS + 4)
            .map(|i| format!("word{i}"))
            .collect();
        let name = format!("ubuntu {}.iso", words.join(" "));
        let record = a.build_keyword_record("ubuntu", [9u8; 16], [0u8; 32], 4096, &name);
        let key = record.keyword_hash;
        let (_rid, store_bytes) = a.build_store(key, record.data.clone(), record.signature);
        assert!(
            b.handle_message(&store_bytes, a_addr, a_noise, 1000)
                .stored_record
        );

        let mut keys = vec![key];
        keys.extend(words.iter().map(|w| super::super::search::keyword_hash(w)));
        let (_frid, find_bytes) = a.build_find_value_page_one(keys);

        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1001);
        assert!(
            on_b.find_value_received,
            "peer must be able to decode the request"
        );
        assert!(
            on_b.find_value_hit,
            "the primary key survives truncation and still hits"
        );
    }

    #[test]
    fn store_then_find_value_round_trip() {
        let mut a = dht(20); // publisher / searcher
        let mut b = dht(21); // storer
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(20, 4672);
        let b_addr = addr(21, 4672);

        // A signs a keyword record and stores it on B.
        let record = a.build_keyword_record("ubuntu", [9u8; 16], [0u8; 32], 4096, "ubuntu.iso");
        let key = record.keyword_hash;
        let (store_rid, store_bytes) = a.build_store(key, record.data.clone(), record.signature);
        let on_b = b.handle_message(&store_bytes, a_addr, a_noise, 1000);
        assert!(on_b.stored_record, "B should accept the signed record");
        assert_eq!(on_b.responses.len(), 1, "B answers with one STORE_ACK");
        assert_eq!(b.store_stats(), (1, 1));

        // The STORE_ACK returns to A.
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1001);
        assert_eq!(on_a.store_ack_request_id, Some(store_rid));

        // A asks B for the value.
        let (find_rid, find_bytes) = a.build_find_value_page_one(vec![key]);
        let on_b2 = b.handle_message(&find_bytes, a_addr, a_noise, 1002);
        assert!(on_b2.find_value_received);
        assert_eq!(on_b2.responses.len(), 1, "B answers with one FOUND_VALUE");

        // The FOUND_VALUE returns to A; the blob re-verifies and matches.
        let on_a2 = a.handle_message(&on_b2.responses[0], b_addr, b_noise, 1003);
        let page = on_a2.found_value.expect("A should see a FOUND_VALUE");
        assert_eq!(page.request_id, find_rid);
        let blobs = page.records;
        assert_eq!(blobs.len(), 1);
        let parsed = SignedRecord::from_value_blob(&blobs[0]).expect("record verifies");
        assert_eq!(parsed.file_name, "ubuntu.iso");
        assert_eq!(parsed.file_size, 4096);
        assert_eq!(parsed.keyword_hash, key);
    }

    /// A second identical STORE_RECORD inside the replay window must still
    /// STORE_ACK. Batch already treated replay as placed; the single-STORE
    /// path used by buddy fan-out used to stay silent, so a lost ACK or a
    /// retry retired a replica that was already sitting in the store.
    #[test]
    fn a_store_record_replay_still_acks() {
        let mut a = dht(20);
        let mut b = dht(21);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(20, 4672);
        let b_addr = addr(21, 4672);

        let record = a.build_keyword_record("ubuntu", [9u8; 16], [0u8; 32], 4096, "ubuntu.iso");
        let key = record.keyword_hash;
        let (store_rid, store_bytes) = a.build_store(key, record.data.clone(), record.signature);
        assert!(
            b.handle_message(&store_bytes, a_addr, a_noise, 1000)
                .stored_record
        );

        let replay = b.handle_message(&store_bytes, a_addr, a_noise, 1001);
        assert!(
            replay.store_replay_rejected,
            "the identical signature is a replay"
        );
        assert!(!replay.stored_record, "replay is not a new store");
        assert_eq!(
            replay.responses.len(),
            1,
            "the publisher still needs a STORE_ACK"
        );
        let on_a = a.handle_message(&replay.responses[0], b_addr, b_noise, 1002);
        assert_eq!(on_a.store_ack_request_id, Some(store_rid));
        assert_eq!(b.store_stats(), (1, 1), "the live store is unchanged");
    }

    /// A forged record that also breaks a rule readable from its body is
    /// refused on that rule, without the Ed25519 check a flood would otherwise
    /// buy one of per record.
    #[test]
    fn junk_is_refused_before_its_signature_is_checked() {
        let mut a = dht(22);
        let mut b = dht(23);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(22, 4672);

        let record = a.build_keyword_record("ubuntu", [9u8; 16], [0u8; 32], 4096, "ubuntu.iso");
        let mut forged_sig = record.signature;
        forged_sig[0] ^= 1;

        let misfiled = [0xEEu8; 16];
        assert_ne!(misfiled, record.keyword_hash);
        let (_rid, frame) = a.build_store(misfiled, record.data.clone(), forged_sig);
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1000);
        assert!(!on_b.stored_record);
        assert!(on_b.responses.is_empty(), "no STORE_ACK for a refused record");
        assert_eq!(b.store_reject_verify, 1, "counted under the key binding");

        let mut stale = record.data.clone();
        stale[105..113].copy_from_slice(&0i64.to_le_bytes());
        let (_rid, frame) = a.build_store(record.keyword_hash, stale, forged_sig);
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1001);
        assert!(!on_b.stored_record);
        assert!(on_b.responses.is_empty());
        assert_eq!(b.store_reject_stats().timestamp, 1, "counted under the date window");
        assert_eq!(b.store_reject_stats().signature, 0, "the store never saw it either");

        assert_eq!(
            b.inbound_record_verifications, 0,
            "neither refusal needed a signature check"
        );
        assert_eq!(b.store_stats(), (0, 0));

        // The same record intact still costs exactly the one check.
        let (_rid, frame) = a.build_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(b.handle_message(&frame, a_addr, a_noise, 1002).stored_record);
        assert_eq!(b.inbound_record_verifications, 1);
        assert_eq!(b.store.signature_checks, 0, "the store takes its proof rather than checking again");
    }

    /// A feed index shard key holds listings only: a keyword record filed
    /// there is refused, for the price of reading it, before its signature is
    /// checked.
    #[test]
    fn only_a_feed_listing_is_stored_under_a_feed_index_key() {
        let mut a = dht(28);
        let mut b = dht(29);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(28, 4672);

        let key = crate::network::ember::feed::feed_index_key(0);
        let mut data = a.build_keyword_record("ubuntu", [9u8; 16], [0u8; 32], 4096, "ubuntu.iso").data;
        data[1..17].copy_from_slice(&key);
        let signature = crypto::sign(&a.signing_key, &data);
        let (_rid, frame) = a.build_store(key, data, signature);
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1000);
        assert!(!on_b.stored_record);
        assert!(on_b.responses.is_empty(), "no STORE_ACK for a refused record");
        assert_eq!(b.store_reject_verify, 1);
        assert_eq!(b.inbound_record_verifications, 0);
        assert_eq!(b.store_stats(), (0, 0));
    }

    /// A room index shard key holds rooms' listings only, refused the same way,
    /// while the listing the shard exists for is still stored.
    #[test]
    fn only_a_room_listing_is_stored_under_a_room_index_key() {
        use crate::network::ember::channel::{index_key, index_key_for_channel, ChannelIdentity};

        let mut a = dht(30);
        let mut b = dht(31);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(30, 4672);

        let key = index_key(3);
        let mut data = a.build_keyword_record("lobby", [9u8; 16], [0u8; 32], 4096, "lobby.iso").data;
        data[1..17].copy_from_slice(&key);
        let signature = crypto::sign(&a.signing_key, &data);
        let (_rid, frame) = a.build_store(key, data, signature);
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1000);
        assert!(!on_b.stored_record);
        assert!(on_b.responses.is_empty(), "no STORE_ACK for a refused record");
        assert_eq!(b.store_reject_verify, 1);
        assert_eq!(b.inbound_record_verifications, 0);

        let room = ChannelIdentity::from_seed(&[0x31; 32]);
        let listing = SignedRecord::channel_index("Lobby", room.channel_id, room.pubkey, false, None, &room.signing_key);
        assert_eq!(listing.keyword_hash, index_key_for_channel(&room.channel_id));
        let (_rid, frame) = a.build_store(listing.keyword_hash, listing.data.clone(), listing.signature);
        assert!(b.handle_message(&frame, a_addr, a_noise, 1001).stored_record);
    }

    /// A byte-identical retransmit of a record we hold is answered from the
    /// store: acknowledged as placed, and never verified a second time.
    #[test]
    fn an_identical_replay_is_acknowledged_without_a_second_verification() {
        let mut a = dht(24);
        let mut b = dht(25);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(24, 4672);
        let b_addr = addr(25, 4672);

        let record = a.build_keyword_record("debian", [8u8; 16], [0u8; 32], 2048, "debian.iso");
        let key = record.keyword_hash;
        let (_rid, first) = a.build_store(key, record.data.clone(), record.signature);
        assert!(b.handle_message(&first, a_addr, a_noise, 1000).stored_record);
        assert_eq!(b.inbound_record_verifications, 1);
        let held_at = b.store.get_live(&key)[0].stored_at;

        let (single_rid, single) = a.build_store(key, record.data.clone(), record.signature);
        let replay = b.handle_message(&single, a_addr, a_noise, 1001);
        assert!(replay.store_replay_rejected);
        assert!(!replay.stored_record);
        assert_eq!(replay.responses.len(), 1, "still acknowledged");
        let on_a = a.handle_message(&replay.responses[0], b_addr, b_noise, 1002);
        assert_eq!(on_a.store_ack_request_id, Some(single_rid));

        let entry = messages::BatchedRecord {
            key,
            record: record.data.clone(),
            record_signature: record.signature,
        };
        let (_rid, batch, _taken) = a.build_store_batch(&[entry]).expect("a batch");
        let replay = b.handle_message(&batch, a_addr, a_noise, 1003);
        assert!(replay.store_replay_rejected);
        let on_a = a.handle_message(&replay.responses[0], b_addr, b_noise, 1004);
        assert_eq!(
            on_a.store_batch_ack.map(|(_, accepted)| accepted),
            Some(1),
            "a batched replay still sets its accepted bit"
        );

        assert_eq!(
            b.inbound_record_verifications, 1,
            "neither replay paid for a verification"
        );
        assert_eq!(b.store_stats(), (1, 1));
        assert_eq!(
            b.store.get_live(&key)[0].stored_at,
            held_at,
            "a replay does not re-store"
        );
    }

    /// The replay fast path matches bytes, not just the cache key. A copy with
    /// one signature byte flipped misses the cache and is verified; a body
    /// carrying the held record's own signature over different bytes hits the
    /// cache and is verified too. Both are refused, unacknowledged, and leave
    /// the held record exactly as it was.
    #[test]
    fn a_near_copy_of_a_held_record_is_verified_and_refused() {
        let mut a = dht(26);
        let mut b = dht(27);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(26, 4672);

        let record = a.build_keyword_record("fedora", [7u8; 16], [0u8; 32], 1024, "fedora.iso");
        let key = record.keyword_hash;
        let (_rid, first) = a.build_store(key, record.data.clone(), record.signature);
        assert!(b.handle_message(&first, a_addr, a_noise, 1000).stored_record);
        let held_at = b.store.get_live(&key)[0].stored_at;
        let rejected_before = b.store_reject_verify;

        let mut flipped_sig = record.signature;
        flipped_sig[63] ^= 1;
        let (_rid, frame) = a.build_store(key, record.data.clone(), flipped_sig);
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1001);
        assert!(!on_b.stored_record);
        assert!(!on_b.store_replay_rejected, "not the record we hold");
        assert!(on_b.responses.is_empty(), "no STORE_ACK");

        let mut altered = record.data.clone();
        altered[115] ^= 1;
        let (_rid, frame) = a.build_store(key, altered, record.signature);
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1002);
        assert!(!on_b.stored_record);
        assert!(
            !on_b.store_replay_rejected,
            "a seen signature over other bytes is not a replay"
        );
        assert!(on_b.responses.is_empty());

        assert_eq!(b.inbound_record_verifications, 3, "both were verified");
        assert_eq!(b.store_reject_verify, rejected_before + 2);
        let held = b.store.get_live(&key);
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].signature, record.signature);
        assert_eq!(held[0].data, record.data);
        assert_eq!(held[0].stored_at, held_at, "neither refreshed the held copy");
    }

    /// A query with more keywords than the count-prefixed run can name must still
    /// be matched on all of them. The surplus rides in the constraint block, and
    /// the responder merges the two runs before matching — so where a key
    /// travelled cannot change the answer.
    #[test]
    fn keys_past_the_count_prefixed_run_still_intersect() {
        let mut a = dht(70);
        let mut b = dht(71);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(70, 4672);
        let b_addr = addr(71, 4672);

        // Ten words, so two have to travel in the block. Only one of the two
        // files carries every word, and the odd one out lacks the *last* word —
        // the one that would be dropped if the surplus were truncated rather
        // than carried. It is stored first, so only matching can put the other
        // ahead of it.
        let words: Vec<String> = (0..10).map(|i| format!("keyword{i}")).collect();
        let wanted = [0x11u8; 16];
        let other = [0x22u8; 16];
        let all_but_last = words[..words.len() - 1].join(" ");
        for (stored, (file_hash, name)) in [
            (other, format!("{all_but_last}.mkv")),
            (wanted, format!("{}.mkv", words.join(" "))),
        ]
        .into_iter()
        .enumerate()
        {
            let record = a.build_keyword_record(&words[0], file_hash, [0u8; 32], 4096, &name);
            let (_rid, bytes) = a.build_store(record.keyword_hash, record.data.clone(), record.signature);
            assert!(b.handle_message(&bytes, a_addr, a_noise, 1000 + stored as i64).stored_record);
        }

        let keys: Vec<[u8; 16]> = words
            .iter()
            .map(|w| super::super::search::keyword_hash(w))
            .collect();
        assert!(keys.len() > messages::MAX_FIND_VALUE_KEYS);

        let (_rid, find) = a.build_find_value(keys, 0, messages::ValueConstraints::default());
        let reply = b.handle_message(&find, a_addr, a_noise, 2000);
        assert!(reply.find_value_hit);
        let page = a
            .handle_message(&reply.responses[0], b_addr, b_noise, 2001)
            .found_value
            .expect("FOUND_VALUE");
        let hashes: Vec<[u8; 16]> = page
            .records
            .iter()
            .filter_map(|blob| {
                super::super::publish::SignedRecord::from_value_blob(blob).map(|r| r.file_hash)
            })
            .collect();
        assert_eq!(
            hashes,
            vec![wanted, other],
            "the keyword carried in the block has to order the answer like any other"
        );
    }

    /// The point of sending constraints at all: the responder has to drop what
    /// the searcher cannot use *before* it packs a page, so a page carries
    /// matches instead of whatever happened to sit at the front of the key.
    ///
    /// A datagram fits roughly five keyword records, so a key holding fifty
    /// non-matching files ahead of the matches served the searcher pages of
    /// nothing — and a search has a bounded budget, so those pages were spent.
    #[test]
    fn a_responder_applies_a_searchers_constraints_before_it_packs() {
        let mut a = dht(60);
        let mut b = dht(61);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(60, 4672);
        let b_addr = addr(61, 4672);

        // Fifty small files under one word, then the two the searcher wants.
        // Order matters: the wanted files are last, so an unfiltered first page
        // cannot reach them.
        let mut key = [0u8; 16];
        for i in 0..50u8 {
            let mut file_hash = [0u8; 16];
            file_hash[0] = i;
            let record =
                a.build_keyword_record("ubuntu", file_hash, [0u8; 32], 1024, "ubuntu-notes.txt");
            key = record.keyword_hash;
            let (_rid, bytes) = a.build_store(key, record.data.clone(), record.signature);
            assert!(b
                .handle_message(&bytes, a_addr, a_noise, 1000 + i as i64)
                .stored_record);
        }
        for (i, name) in ["ubuntu-release.mkv", "ubuntu-talk.mkv"].iter().enumerate() {
            let mut file_hash = [0xF0u8; 16];
            file_hash[0] = i as u8;
            let record =
                a.build_keyword_record("ubuntu", file_hash, [0u8; 32], 700_000_000, name);
            let (_rid, bytes) = a.build_store(key, record.data.clone(), record.signature);
            assert!(b
                .handle_message(&bytes, a_addr, a_noise, 1100 + i as i64)
                .stored_record);
        }

        // Unconstrained, the first page is all text files — the wanted ones are
        // fifty positions away.
        let (_rid, plain) = a.build_find_value(vec![key], 0, messages::ValueConstraints::default());
        let reply = b.handle_message(&plain, a_addr, a_noise, 2000);
        let page = a
            .handle_message(&reply.responses[0], b_addr, b_noise, 2001)
            .found_value
            .expect("FOUND_VALUE");
        assert_eq!(page.total_available, 52);
        assert!(
            page.records.iter().all(|blob| {
                super::super::publish::SignedRecord::from_value_blob(blob)
                    .is_some_and(|r| r.file_name.ends_with(".txt"))
            }),
            "the front of the key is what an unconstrained page serves"
        );

        // Constrained on size and type, the same first page carries the matches
        // and the total counts only them — so the searcher pages through matches
        // rather than through positions it would throw away.
        let constraints = messages::ValueConstraints {
            min_size: Some(100_000_000),
            file_type: Some("Video".to_string()),
            ..Default::default()
        };
        let (_rid, narrow) = a.build_find_value(vec![key], 0, constraints);
        let reply = b.handle_message(&narrow, a_addr, a_noise, 2002);
        assert!(reply.find_value_hit);
        let page = a
            .handle_message(&reply.responses[0], b_addr, b_noise, 2003)
            .found_value
            .expect("FOUND_VALUE");
        assert_eq!(
            page.total_available, 2,
            "the total has to count matches, or paging walks the discards"
        );
        assert_eq!(page.records.len(), 2);
        for blob in &page.records {
            let record =
                super::super::publish::SignedRecord::from_value_blob(blob).expect("signed");
            assert!(record.file_name.ends_with(".mkv"));
            assert_eq!(record.file_size, 700_000_000);
        }

        // An extension constraint narrows the same way, which is how Ember
        // answers "search by extension" without the extension being a key.
        let by_extension = messages::ValueConstraints {
            file_extension: Some("mkv".to_string()),
            ..Default::default()
        };
        let (_rid, ask) = a.build_find_value(vec![key], 0, by_extension);
        let reply = b.handle_message(&ask, a_addr, a_noise, 2010);
        assert!(reply.find_value_hit);
        let page = a
            .handle_message(&reply.responses[0], b_addr, b_noise, 2011)
            .found_value
            .expect("FOUND_VALUE");
        assert_eq!(page.total_available, 2);
        assert!(page.records.iter().all(|blob| {
            super::super::publish::SignedRecord::from_value_blob(blob)
                .is_some_and(|r| r.file_name.ends_with(".mkv"))
        }));

        // A constraint nothing under the key satisfies is answered the way a key
        // we do not hold is: with contacts, so the walk keeps moving.
        let impossible = messages::ValueConstraints {
            min_size: Some(u64::MAX),
            ..Default::default()
        };
        let (_rid, hopeless) = a.build_find_value(vec![key], 0, impossible);
        let reply = b.handle_message(&hopeless, a_addr, a_noise, 2004);
        assert!(
            !reply.find_value_hit,
            "no match must not be answered as a hit"
        );
    }

    /// A record that lapses between two pages moves every later one down a
    /// place. Paging by position alone then starts the next page one record too
    /// far on and that record is never seen; the anchors the searcher sends
    /// find where the last page ended instead. The anchors are picked the way
    /// the searcher picks them, so both halves are exercised.
    #[test]
    fn a_record_lapsing_between_pages_does_not_hide_the_next_one() {
        let mut a = dht(42);
        let mut b = dht(43);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(42, 4672);
        let b_addr = addr(43, 4672);

        // Enough mid-sized records that a page holds only a few of them.
        let name_len = messages::MAX_STORE_RECORD_BYTES / 4 - super::super::publish::RECORD_HEADER_LEN;
        let mut key = [0u8; 16];
        let mut hashes = Vec::new();
        let mut bodies = Vec::new();
        for i in 0..10u8 {
            let mut file_hash = [0u8; 16];
            file_hash[0] = i + 1;
            hashes.push(file_hash);
            let name = format!("{i}{}", "x".repeat(name_len - 1));
            let record = a.build_keyword_record("ubuntu", file_hash, [0u8; 32], 4096, &name);
            bodies.push(record.data.clone());
            key = record.keyword_hash;
            let (_rid, bytes) = a.build_store(key, record.data.clone(), record.signature);
            assert!(b.handle_message(&bytes, a_addr, a_noise, 1000 + i as i64).stored_record);
        }

        let file_of = |blob: &Vec<u8>| {
            super::super::publish::SignedRecord::from_value_blob(blob)
                .expect("signed")
                .file_hash
        };

        let (_rid, first) = a.build_find_value(vec![key], 0, messages::ValueConstraints::default());
        let reply = b.handle_message(&first, a_addr, a_noise, 2000);
        let page = a
            .handle_message(&reply.responses[0], b_addr, b_noise, 2001)
            .found_value
            .expect("FOUND_VALUE");
        let served = page.records.len();
        assert!(served >= 2 && page.has_more(), "the key must take more than one page");
        assert_eq!(page.next_position as usize, served);
        let mut seen: HashSet<[u8; 16]> = page.records.iter().map(file_of).collect();

        // The first record lapses before the follow-up arrives.
        b.store.lapse_for_test(&key, 0);

        let anchors = super::super::search::page_resume_anchors(&page.records, 0, page.next_position);
        assert!(!anchors.is_empty());
        let (_rid, follow) = a.build_find_value_resuming(
            vec![key],
            page.next_position,
            messages::ValueConstraints::default(),
            anchors,
        );
        let reply = b.handle_message(&follow, a_addr, a_noise, 2002);
        let next = a
            .handle_message(&reply.responses[0], b_addr, b_noise, 2003)
            .found_value
            .expect("FOUND_VALUE");
        assert_eq!(
            file_of(&next.records[0]),
            hashes[served],
            "the page resumes at the record after the last one served"
        );
        assert!(next.next_position > page.next_position, "and still advances in our numbering");
        assert_eq!(next.total_available, 10, "with the total in our numbering too");
        seen.extend(next.records.iter().map(file_of));

        // Without anchors the same follow-up starts one record too far on.
        let (_rid, by_position) =
            a.build_find_value(vec![key], page.next_position, messages::ValueConstraints::default());
        let reply = b.handle_message(&by_position, a_addr, a_noise, 2004);
        let shifted = a
            .handle_message(&reply.responses[0], b_addr, b_noise, 2005)
            .found_value
            .expect("FOUND_VALUE");
        assert_eq!(file_of(&shifted.records[0]), hashes[served + 1]);
        assert!(seen.contains(&hashes[served]));

        // An anchor found only past the position cannot be where the page
        // ended (records never move up the list), so the position stands.
        let mut ahead = messages::ResumeAnchors::default();
        ahead.push(messages::record_anchor(&bodies[9]).expect("a full header"));
        let (_rid, misplaced) = a.build_find_value_resuming(
            vec![key],
            page.next_position,
            messages::ValueConstraints::default(),
            ahead,
        );
        let reply = b.handle_message(&misplaced, a_addr, a_noise, 2006);
        let kept = a
            .handle_message(&reply.responses[0], b_addr, b_noise, 2007)
            .found_value
            .expect("FOUND_VALUE");
        assert_eq!(file_of(&kept.records[0]), hashes[served + 1]);
    }

    /// A record too large for the budget *left* on a page must be reached by a
    /// later one. The packer keeps scanning past it for something that still
    /// fits, so the records a page serves are not always a contiguous run — and
    /// resuming after the last one taken would step over the big record every
    /// time. It is never first, so never faces an empty budget, so never served
    /// at all, while `get_live` and the diagnostics go on reporting it as held.
    #[test]
    fn a_record_skipped_mid_page_is_served_by_a_later_one() {
        let mut a = dht(40);
        let mut b = dht(41);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(40, 4672);
        let b_addr = addr(41, 4672);

        // One record at the body cap — it fits a datagram alone and nothing
        // else can share with it — surrounded by small ones, stored in that
        // order so the big one lands mid-window.
        let big_name = "b".repeat(
            messages::MAX_STORE_RECORD_BYTES - super::super::publish::RECORD_HEADER_LEN,
        );
        let names: Vec<&str> = vec!["small-one.iso", &big_name, "small-two.iso", "small-three.iso"];

        let mut key = [0u8; 16];
        for (i, name) in names.iter().enumerate() {
            let mut file_hash = [0u8; 16];
            file_hash[0] = i as u8;
            let record = a.build_keyword_record("ubuntu", file_hash, [0u8; 32], 4096, name);
            key = record.keyword_hash;
            let (_rid, bytes) = a.build_store(key, record.data.clone(), record.signature);
            assert!(
                b.handle_message(&bytes, a_addr, a_noise, 1000 + i as i64)
                    .stored_record,
                "record {i} should be accepted"
            );
        }

        // Page the key and collect which files were reached.
        let mut seen: HashSet<[u8; 16]> = HashSet::new();
        let mut position = 0u16;
        for round in 0..12 {
            let (_rid, find) =
                a.build_find_value(vec![key], position, messages::ValueConstraints::default());
            let reply = b.handle_message(&find, a_addr, a_noise, 2000 + round);
            assert!(reply.find_value_hit, "page at {position} must be served");
            let page = a
                .handle_message(&reply.responses[0], b_addr, b_noise, 3000 + round)
                .found_value
                .expect("FOUND_VALUE");
            if position == 0 {
                // The first page is the one that has to pass over the big
                // record: it takes the small one ahead of it, cannot fit the
                // big one, and keeps scanning to the two after it.
                assert_eq!(
                    page.records.len(),
                    3,
                    "the packer must keep scanning past a record that does not fit"
                );
                // The crux: it resumes *at* the record it passed over, not after
                // the last one it took (which would be 4, ending the walk with
                // the big record never served).
                assert_eq!(
                    page.next_position, 1,
                    "a page must resume at the record it passed over"
                );
            }
            assert!(
                page.next_position > position,
                "a page must advance or the searcher would re-ask it forever"
            );
            for blob in &page.records {
                seen.insert(file_hash_from_record_data(blob).expect("a packed record"));
            }
            position = page.next_position;
            if !page.has_more() {
                break;
            }
        }

        assert_eq!(
            seen.len(),
            names.len(),
            "every record must be reachable, including the oversized one"
        );
    }

    /// `withheld` is what lies past a page's window, and a page that rewinds its
    /// resume point does not withhold the records it just served. Counting from
    /// `next_position` instead had a reply carrying three of four records report
    /// three of them as ones it could not carry — on the counter pair the spec
    /// names as the way to read how hard the datagram ceiling binds on real keys.
    #[test]
    fn a_rewound_page_does_not_report_what_it_served_as_withheld() {
        let mut a = dht(44);
        let mut b = dht(45);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(44, 4672);

        // The same shape as `a_record_skipped_mid_page_is_served_by_a_later_one`:
        // one record at the body cap, which nothing can share a datagram with,
        // stored second so the packer passes over it and keeps scanning.
        let big_name =
            "b".repeat(messages::MAX_STORE_RECORD_BYTES - super::super::publish::RECORD_HEADER_LEN);
        let names: Vec<&str> = vec!["small-one.iso", &big_name, "small-two.iso", "small-three.iso"];

        let mut key = [0u8; 16];
        for (i, name) in names.iter().enumerate() {
            let mut file_hash = [0u8; 16];
            file_hash[0] = i as u8;
            let record = a.build_keyword_record("ubuntu", file_hash, [0u8; 32], 4096, name);
            key = record.keyword_hash;
            let (_rid, bytes) = a.build_store(key, record.data.clone(), record.signature);
            assert!(
                b.handle_message(&bytes, a_addr, a_noise, 1000 + i as i64)
                    .stored_record,
                "record {i} should be accepted"
            );
        }

        let (_frid, find_bytes) = a.build_find_value_page_one(vec![key]);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1001);
        assert!(on_b.find_value_hit);
        assert_eq!(
            on_b.find_value_withheld, 0,
            "the page reached the end of the key, so nothing lies past its window"
        );
    }

    /// The packer stops scanning a key once the budget left on the page cannot
    /// fit the smallest record the store will hold. That floor was the wire
    /// format's — a length prefix and a signature around an empty body — for as
    /// long as nothing bounded a record body from below, and at 66 bytes it
    /// fired only when the budget was all but spent: on a key of similarly
    /// sized records, never at all. `MIN_STORE_RECORD_BYTES` at acceptance
    /// raises it to what a record really costs.
    ///
    /// Stopping sooner has to be invisible from the outside. No record that
    /// could still have fitted can lie past the stop, because none costs less
    /// than the floor — so the page must serve the same blobs, resume at the
    /// same offset and withhold the same count as a scan that walked the key to
    /// its end.
    #[test]
    fn the_tightened_pack_floor_serves_the_page_the_old_one_did() {
        /// What `MIN_FOUND_VALUE_RECORD_BYTES` was while a record body was
        /// bounded from above only. Spelled out here rather than exported: only
        /// this comparison has any use for it.
        const FORMAT_FLOOR: usize = 2 + 64;

        let mut a = dht(46);
        let mut b = dht(47);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(46, 4672);
        let b_addr = addr(47, 4672);

        // One name length for every record, so what a datagram holds is a plain
        // division — with a remainder too small for another record but larger
        // than the format floor, which is the case the two floors disagree on.
        const PUBLISHED: usize = 20;
        let mut key = [0u8; 16];
        for i in 0..PUBLISHED {
            let mut file_hash = [0u8; 16];
            file_hash[0] = i as u8;
            let record = a.build_keyword_record(
                "ubuntu",
                file_hash,
                [0u8; 32],
                4096,
                &format!("ubuntu-server-22.04.{i:02}-amd64-live.iso"),
            );
            key = record.keyword_hash;
            let (_rid, bytes) = a.build_store(key, record.data.clone(), record.signature);
            assert!(
                b.handle_message(&bytes, a_addr, a_noise, 1000)
                    .stored_record,
                "record {i} should be accepted"
            );
        }

        // What the responder holds, in the order the packer walks it.
        let held: Vec<(usize, [u8; 16])> = b
            .store
            .get_live(&key)
            .iter()
            .map(|r| {
                (
                    2 + r.data.len() + 64,
                    file_hash_from_record_data(&r.data).expect("a stored record"),
                )
            })
            .collect();
        assert_eq!(held.len(), PUBLISHED);

        // The same first-fit walk with no early stop at all — the answer the
        // tightened floor has to reproduce.
        let mut used = 0usize;
        let mut expected: Vec<[u8; 16]> = Vec::new();
        let mut past_last_taken = 0usize;
        let mut first_passed_over: Option<usize> = None;
        for (i, (cost, hash)) in held.iter().enumerate() {
            if used + cost > messages::MAX_FOUND_VALUE_RECORD_BYTES {
                first_passed_over = first_passed_over.or(Some(i));
                continue;
            }
            used += cost;
            expected.push(*hash);
            past_last_taken = i + 1;
        }
        assert!(
            past_last_taken < PUBLISHED,
            "the key has to overflow a datagram for any of this to be in play"
        );

        let left = messages::MAX_FOUND_VALUE_RECORD_BYTES - used;
        assert!(
            left < messages::MIN_FOUND_VALUE_RECORD_BYTES,
            "the tightened floor has to stop this page, or it is not under test"
        );
        assert!(
            left >= FORMAT_FLOOR,
            "and the format floor must not, or both floors are the same test"
        );

        let (_frid, find_bytes) = a.build_find_value_page_one(vec![key]);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1001);
        assert!(on_b.find_value_hit);
        let page = a
            .handle_message(&on_b.responses[0], b_addr, b_noise, 1002)
            .found_value
            .expect("FOUND_VALUE");

        assert_eq!(
            page.records
                .iter()
                .filter_map(|blob| file_hash_from_record_data(blob))
                .collect::<Vec<_>>(),
            expected,
            "the page must serve exactly what a full scan would have"
        );
        assert_eq!(
            page.next_position as usize,
            first_passed_over.unwrap_or(past_last_taken),
            "and resume where a full scan would have"
        );
        assert_eq!(
            on_b.find_value_withheld as usize,
            PUBLISHED - past_last_taken,
            "and withhold what lies past its window"
        );
        assert_eq!(page.total_available as usize, PUBLISHED);
        assert!(
            page.next_position > 0,
            "the record at the start faces an untouched budget, so a page always advances"
        );
    }

    /// A record at the STORE body cap must still pack into FOUND_VALUE as a
    /// singleton. That is the whole point of tying the two budgets together.
    #[test]
    fn a_max_size_store_record_is_served_on_find_value() {
        let mut a = dht(20);
        let mut b = dht(21);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(20, 4672);

        let name_budget =
            messages::MAX_STORE_RECORD_BYTES - super::super::publish::RECORD_HEADER_LEN;
        let name = "n".repeat(name_budget);
        let record = a.build_keyword_record("ubuntu", [9u8; 16], [0u8; 32], 4096, &name);
        assert_eq!(record.data.len(), messages::MAX_STORE_RECORD_BYTES);
        let key = record.keyword_hash;
        let (_rid, store_bytes) = a.build_store(key, record.data.clone(), record.signature);
        assert!(
            b.handle_message(&store_bytes, a_addr, a_noise, 1000)
                .stored_record
        );

        let (_frid, find_bytes) = a.build_find_value_page_one(vec![key]);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1001);
        assert!(
            on_b.find_value_hit,
            "the max-size record must be answerable"
        );
        assert_eq!(on_b.responses.len(), 1);
    }

    /// A node holding more records under one keyword than a datagram can carry
    /// serves a window and reports how many it left out. How often that happens
    /// is what separates "few results because the network is small" from "few
    /// results because every answer is capped", so the shortfall has to leave
    /// the engine rather than staying a local variable.
    #[test]
    fn a_truncated_found_value_reports_what_it_could_not_carry() {
        let mut a = dht(20); // publisher / searcher
        let mut b = dht(21); // storer
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(20, 4672);
        let b_addr = addr(21, 4672);

        const PUBLISHED: usize = 20;
        let mut key = [0u8; 16];
        for i in 0..PUBLISHED {
            let mut file_hash = [0u8; 16];
            file_hash[0] = i as u8;
            let record = a.build_keyword_record(
                "ubuntu",
                file_hash,
                [0u8; 32],
                4096,
                &format!("ubuntu-server-22.04.{i:02}-amd64-live.iso"),
            );
            key = record.keyword_hash;
            let (_rid, bytes) = a.build_store(key, record.data.clone(), record.signature);
            assert!(
                b.handle_message(&bytes, a_addr, a_noise, 1000)
                    .stored_record,
                "record {i} should be accepted"
            );
        }
        assert_eq!(b.store_stats(), (1, PUBLISHED));

        let (_frid, find_bytes) = a.build_find_value_page_one(vec![key]);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1001);
        assert!(on_b.find_value_hit);
        assert!(
            on_b.find_value_withheld > 0,
            "20 records of this size cannot fit one datagram"
        );

        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1002);
        let blobs = on_a.found_value.expect("FOUND_VALUE").records;
        assert!(
            blobs.len() < PUBLISHED,
            "the reply is bounded by what one datagram carries"
        );
        assert_eq!(
            blobs.len() + on_b.find_value_withheld as usize,
            PUBLISHED,
            "every live record is either served or counted as withheld"
        );
    }

    /// Paging an oversized key must reach every live record, and each page must
    /// report where the next one starts. Without that the first window is the
    /// only set this node ever returns, and a late publisher under a popular
    /// word is invisible here no matter how often it is asked for.
    ///
    /// Note what is deliberately *not* asserted: that two identical requests
    /// return different windows. v2 rotated a server-side cursor to fake paging,
    /// which meant two searchers walking the same hot key advanced each other's
    /// window and neither saw a contiguous run. A request now names its own
    /// offset, so the same request is answered the same way every time.
    #[test]
    fn paging_a_truncated_key_reaches_every_record() {
        let mut a = dht(22);
        let mut b = dht(23);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(22, 4672);
        let b_addr = addr(23, 4672);

        const PUBLISHED: usize = 20;
        let mut key = [0u8; 16];
        let mut published: Vec<[u8; 16]> = Vec::new();
        for i in 0..PUBLISHED {
            let mut file_hash = [0u8; 16];
            file_hash[0] = i as u8;
            published.push(file_hash);
            let record = a.build_keyword_record(
                "ubuntu",
                file_hash,
                [0u8; 32],
                4096,
                &format!("ubuntu-server-22.04.{i:02}-amd64-live.iso"),
            );
            key = record.keyword_hash;
            let (_rid, bytes) = a.build_store(key, record.data.clone(), record.signature);
            assert!(
                b.handle_message(&bytes, a_addr, a_noise, 1000)
                    .stored_record,
                "record {i} should be accepted"
            );
        }

        fn hashes_from_blobs(blobs: &[Vec<u8>]) -> Vec<[u8; 16]> {
            blobs
                .iter()
                .filter_map(|blob| file_hash_from_record_data(blob))
                .collect()
        }

        // An identical request is answered identically: paging is the searcher's
        // to drive, not something the responder does behind its back.
        let (_frid, find_bytes) = a.build_find_value_page_one(vec![key]);
        let first = b.handle_message(&find_bytes, a_addr, a_noise, 1001);
        assert!(first.find_value_hit);
        assert!(first.find_value_withheld > 0);
        let first_page = a
            .handle_message(&first.responses[0], b_addr, b_noise, 1002)
            .found_value
            .expect("FOUND_VALUE");
        let repeat = b.handle_message(&find_bytes, a_addr, a_noise, 1003);
        let repeat_page = a
            .handle_message(&repeat.responses[0], b_addr, b_noise, 1004)
            .found_value
            .expect("FOUND_VALUE");
        assert_eq!(
            hashes_from_blobs(&first_page.records),
            hashes_from_blobs(&repeat_page.records),
            "the same offset must serve the same window"
        );
        assert_eq!(
            first_page.total_available as usize, PUBLISHED,
            "the reply must report every live record, not just the ones it carried"
        );
        assert!(
            first_page.has_more(),
            "20 records of this size cannot fit one datagram"
        );

        // Walk the key the way a searcher does, following `next_position`.
        let mut seen: HashSet<[u8; 16]> = HashSet::new();
        let mut page = first_page;
        let mut rounds = 0;
        loop {
            seen.extend(hashes_from_blobs(&page.records));
            if !page.has_more() {
                break;
            }
            rounds += 1;
            assert!(rounds < 40, "paging must terminate");
            let (_rid, next_find) = a.build_find_value(
                vec![key],
                page.next_position,
                messages::ValueConstraints::default(),
            );
            let reply = b.handle_message(&next_find, a_addr, a_noise, 2000 + rounds);
            assert!(reply.find_value_hit, "a page inside the key must be served");
            page = a
                .handle_message(&reply.responses[0], b_addr, b_noise, 3000 + rounds)
                .found_value
                .expect("FOUND_VALUE");
        }
        assert_eq!(
            seen.len(),
            PUBLISHED,
            "paging must cover every live record, got {seen:?}"
        );
        for hash in &published {
            assert!(seen.contains(hash), "missing {}", hex::encode(hash));
        }
    }

    /// Two files under `ubuntu`, one of whose names also spells `server`. Both
    /// are served, so a searcher filtering by substring still gets every row it
    /// used to; the one carrying both words comes first, though it was stored
    /// last.
    #[test]
    fn find_value_serves_records_naming_every_keyword_first() {
        let mut a = dht(30);
        let mut b = dht(31);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(30, 4672);
        let b_addr = addr(31, 4672);

        let both = [1u8; 16];
        let only_ubuntu = [2u8; 16];
        let r_only = a.build_keyword_record("ubuntu", only_ubuntu, [0u8; 32], 50, "ubuntu-servers.iso");
        let r_both = a.build_keyword_record("ubuntu", both, [0u8; 32], 100, "ubuntu-server.iso");
        for rec in [&r_only, &r_both] {
            let (_rid, bytes) = a.build_store(rec.keyword_hash, rec.data.clone(), rec.signature);
            assert!(b.handle_message(&bytes, a_addr, a_noise, 1000).stored_record);
        }

        let server = super::super::search::keyword_hash("server");
        let (_frid, find_bytes) = a.build_find_value_page_one(vec![r_both.keyword_hash, server]);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1001);
        assert!(on_b.find_value_hit, "the peer holds the primary key");
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1002);
        let names: Vec<String> = on_a
            .found_value
            .expect("FOUND_VALUE")
            .records
            .iter()
            .map(|blob| SignedRecord::from_value_blob(blob).unwrap().file_name)
            .collect();
        assert_eq!(names, vec!["ubuntu-server.iso", "ubuntu-servers.iso"]);
    }

    /// Nothing under the primary carries the secondary: the primary's records
    /// are still served, as a searcher predating the ordering expects, rather
    /// than answering `FOUND_NODE` as if the key were empty. Our own store, read
    /// for this build's search, keeps only the records that match.
    #[test]
    fn find_value_with_no_record_matching_every_key_still_serves_the_primary() {
        let mut a = dht(35);
        let mut b = dht(36);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(35, 4672);

        let ubuntu = a.build_keyword_record("ubuntu", [1u8; 16], [0u8; 32], 10, "ubuntu.iso");
        let server = a.build_keyword_record("server", [2u8; 16], [0u8; 32], 10, "server.iso");
        for rec in [&ubuntu, &server] {
            let (_rid, bytes) = a.build_store(rec.keyword_hash, rec.data.clone(), rec.signature);
            assert!(b.handle_message(&bytes, a_addr, a_noise, 1000).stored_record);
        }

        let (_frid, find_bytes) =
            a.build_find_value_page_one(vec![ubuntu.keyword_hash, server.keyword_hash]);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1001);
        assert!(on_b.find_value_hit);

        let unconstrained = messages::ValueConstraints::default();
        assert!(b.local_records(&ubuntu.keyword_hash, &[server.keyword_hash], &unconstrained).is_empty());
        assert_eq!(b.local_records(&ubuntu.keyword_hash, &[], &unconstrained).len(), 1);
    }

    /// A word is matched in either spelling, so a searcher sending the
    /// normalised key finds a name typed in decomposed accents, and one sending
    /// the key of that spelling still does too.
    #[test]
    fn a_secondary_matches_the_name_in_either_spelling() {
        let mut store = DhtStore::new();
        let a = dht(39);
        let rec = a.build_keyword_record("ubuntu", [5u8; 16], [0u8; 32], 10, "ubuntu cafe\u{301}.iso");
        assert!(store.store(rec.keyword_hash, rec.data.clone(), rec.signature));
        let normalised = super::super::search::compute_keyword_hashes("café")[0].0;
        let typed = super::super::search::keyword_hash("cafe\u{301}");
        assert_ne!(normalised, typed);
        for secondary in [normalised, typed] {
            let got = intersect_live_records(&store, &[rec.keyword_hash, secondary]);
            assert_eq!(got.map(|(_, recs, matching)| (recs.len(), matching)), Some((1, 1)));
        }
        let missing = super::super::search::keyword_hash("server");
        let got = intersect_live_records(&store, &[rec.keyword_hash, missing]);
        assert_eq!(got.map(|(_, recs, matching)| (recs.len(), matching)), Some((1, 0)));
    }

    /// `intersect_live_records` tests each distinct secondary once, against the
    /// record's cached name keys. That has to give exactly what testing every
    /// key as named does, record by record and in the same order, repeats and
    /// the primary-as-secondary case included.
    #[test]
    fn repeated_find_value_keys_intersect_as_if_each_were_read() {
        type Answer = ([u8; 16], Vec<[u8; 64]>, usize);
        fn every_key_read(store: &DhtStore, keys: &[[u8; 16]]) -> Option<Answer> {
            let primary = *keys.first()?;
            let primary_recs = store.get_live(&primary);
            if primary_recs.is_empty() {
                return None;
            }
            let carries = |r: &super::super::store::DhtRecord| {
                let rec = SignedRecord::parse_unverified(&r.data, r.signature).unwrap();
                let words = super::super::search::name_word_keys(&rec.file_name);
                keys[1..].iter().all(|key| words.contains(key))
            };
            let mut ordered: Vec<[u8; 64]> =
                primary_recs.iter().filter(|r| carries(r)).map(|r| r.signature).collect();
            let matching = ordered.len();
            ordered.extend(primary_recs.iter().filter(|r| !carries(r)).map(|r| r.signature));
            Some((primary, ordered, matching))
        }

        let a = dht(37);
        let mut store = DhtStore::new();
        let words = ["ubuntu", "server", "desktop", "arm"];
        let mut key_of = HashMap::new();
        for (i, name) in [
            "ubuntu server arm",
            "ubuntu desktop",
            "ubuntu server",
            "server arm",
            "desktop arm",
            "ubuntu",
        ]
        .iter()
        .enumerate()
        {
            for word in name.split(' ') {
                let rec = a.build_keyword_record(word, [i as u8 + 1; 16], [0u8; 32], 10, name);
                key_of.insert(word, rec.keyword_hash);
                assert!(store.store(rec.keyword_hash, rec.data.clone(), rec.signature));
            }
        }
        let missing = [0xEEu8; 16];

        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..400 {
            let len = 1 + (next() % messages::MAX_FIND_VALUE_KEYS_TOTAL as u64) as usize;
            let keys: Vec<[u8; 16]> = (0..len)
                .map(|_| match next() % 5 {
                    4 => missing,
                    w => key_of[words[w as usize]],
                })
                .collect();
            let got = intersect_live_records(&store, &keys).map(|(key, recs, matching)| {
                (key, recs.iter().map(|r| r.signature).collect::<Vec<_>>(), matching)
            });
            assert_eq!(got, every_key_read(&store, &keys), "keys {keys:?}");
        }
    }

    /// Grants are evicted from an ordered queue rather than by sorting the map;
    /// which grants survive each prune has to be exactly what the sort chose.
    #[test]
    fn proxy_grant_eviction_matches_sorting_the_map() {
        type Key = (EmberNodeId, [u8; 16]);
        fn prune_by_sort(grants: &mut HashMap<Key, Instant>, now: Instant) {
            grants.retain(|_, at| now.saturating_duration_since(*at) < CALLBACK_CLIENT_TTL);
            if grants.len() > EmberDht::MAX_PROXY_FILE_GRANTS {
                let excess = grants.len() - EmberDht::MAX_PROXY_FILE_GRANTS;
                let mut oldest: Vec<(Key, Instant)> = grants.iter().map(|(k, at)| (*k, *at)).collect();
                oldest.sort_unstable_by_key(|(_, at)| *at);
                for (key, _) in oldest.into_iter().take(excess) {
                    grants.remove(&key);
                }
            }
        }

        let mut dht = dht(38);
        let mut model: HashMap<Key, Instant> = HashMap::new();
        let t0 = Instant::now();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // Distinct grant times, since the sort breaks ties arbitrarily. Mostly
        // rising like a real clock, now and then earlier than the last.
        let mut used = HashSet::new();
        let mut clock_us = 0u64;
        let mut stamp = |r: u64| {
            clock_us += 2_000;
            let mut us = if r.is_multiple_of(16) {
                clock_us.saturating_sub((r >> 8) % 1_000_000)
            } else {
                clock_us
            };
            while !used.insert(us) {
                us += 1;
            }
            t0 + Duration::from_micros(us)
        };
        let key = |n: u64| {
            let mut file = [0u8; 16];
            file[..8].copy_from_slice(&(n / 7).to_le_bytes());
            (EmberNodeId([(n % 7) as u8; 16]), file)
        };
        /// The order `complete_proxy_store_ask` runs them in.
        fn grant(dht: &mut EmberDht, model: &mut HashMap<Key, Instant>, k: Key, now: Instant) {
            dht.prune_proxy_asks(now);
            prune_by_sort(model, now);
            dht.note_proxy_grant(k, now);
            model.insert(k, now);
        }

        // Past the cap, with a fifth of the grants renewing an earlier key —
        // live, or already evicted.
        let ops = (EmberDht::MAX_PROXY_FILE_GRANTS + 1_500) * 5 / 4;
        for step in 0..ops as u64 {
            let r = next();
            let k = if r.is_multiple_of(5) { key(next() % (step + 1)) } else { key(step) };
            grant(&mut dht, &mut model, k, stamp(r));
            if step.is_multiple_of(64) {
                assert_eq!(dht.proxy_file_grants, model, "step {step}");
            }
        }
        assert!(model.len() >= EmberDht::MAX_PROXY_FILE_GRANTS, "the cap has to bind");
        assert!(dht.proxy_grant_order.len() <= 2 * model.len() + 64);

        // Then expiry, sweeping away progressively more of what is left.
        let span = clock_us;
        for cut in [span / 4, span / 2, span * 3 / 4, span + 2_000_000] {
            let at = t0 + CALLBACK_CLIENT_TTL + Duration::from_micros(cut);
            dht.prune_proxy_asks(at);
            prune_by_sort(&mut model, at);
            assert_eq!(dht.proxy_file_grants, model, "sweep at {cut}us");
            grant(&mut dht, &mut model, key(next()), at);
            assert_eq!(dht.proxy_file_grants, model, "grant after sweep at {cut}us");
        }
        assert_eq!(model.len(), 4, "only the grants made after a sweep outlive the last one");
    }

    fn source_contact_at(last: u8) -> SourceContact {
        SourceContact {
            ip: std::net::Ipv4Addr::new(10, 0, 0, last),
            tcp_port: 4662,
            udp_port: 4672,
            flags: 0,
            noise_pub: [0x44; 32],
            ..Default::default()
        }
    }

    /// A firewalled source contact, which is what both the buddy proxy path and
    /// the key-binding tests need: it exempts the record from the
    /// anti-reflection address bind, so those tests exercise the check they are
    /// about rather than that one.
    fn firewalled_contact_at(last: u8) -> SourceContact {
        SourceContact {
            flags: SOURCE_FLAG_FIREWALLED,
            ..source_contact_at(last)
        }
    }

    /// Run the real `BUDDY_ENDORSE_REQ` / `BUDDY_ENDORSE` exchange so
    /// `publisher` holds `buddy`'s signature over `buddy`'s own endpoint.
    fn endorse(publisher: &mut EmberDht, buddy: &mut EmberDht, now: i64) -> bool {
        endorse_from(publisher, buddy, addr(1, 4672), now)
    }

    /// [`endorse`], asking from `from`.
    fn endorse_from(publisher: &mut EmberDht, buddy: &mut EmberDht, from: SocketAddr, now: i64) -> bool {
        if publisher.buddy_endorsement(&buddy.local_id(), now).is_some() {
            return true;
        }
        let Some((_rid, req)) =
            publisher.build_buddy_endorse_req(buddy.local_id(), Instant::now())
        else {
            return false;
        };
        let publisher_noise = publisher.local_noise_pub;
        let buddy_noise = buddy.local_noise_pub;
        let on_buddy = buddy.handle_message(&req, from, publisher_noise, now);
        let Some(reply) = on_buddy.responses.first() else {
            return false;
        };
        publisher
            .handle_message(reply, addr(2, 4672), buddy_noise, now)
            .buddy_endorsed
    }

    /// A buddy a lookup reached is good to ask for a callback at the endpoint it
    /// signed, though the table has no room to keep it. Anyone else's word for
    /// that endpoint, and one it was not heard from at, are not.
    #[test]
    fn a_buddy_heard_from_directly_counts_though_the_table_drops_it() {
        let mut searcher = dht(60);
        let mut buddy = dht(61);
        let mut publisher = dht(62);
        let now = 1_000;
        assert!(endorse(&mut publisher, &mut buddy, now));
        let named = publisher
            .buddy_endorsement(&buddy.local_id(), now)
            .expect("endorsed")
            .as_source_buddy();
        let at = SocketAddr::from((named.ip, named.udp_port));
        let buddy_noise = buddy.local_noise_pub;

        // Not asked for: only the table answers, and it can lose the contact.
        let (_rid, ping) = buddy.build_ping();
        searcher.handle_message(&ping, at, buddy_noise, now);
        assert!(searcher.buddy_endpoint_corroborated(&named), "the table holds it");
        searcher.evict_contact(&buddy.local_id());
        assert!(!searcher.buddy_endpoint_corroborated(&named));

        searcher.seek_buddy(buddy.local_id(), Instant::now());
        assert!(!searcher.buddy_endpoint_corroborated(&named), "looking is not hearing");
        let elsewhere = SocketAddr::from((named.ip, named.udp_port + 1));
        let (_rid, ping) = buddy.build_ping();
        searcher.handle_message(&ping, elsewhere, buddy_noise, now);
        searcher.evict_contact(&buddy.local_id());
        assert!(!searcher.buddy_endpoint_corroborated(&named), "heard from another port");

        let (_rid, ping) = buddy.build_ping();
        searcher.handle_message(&ping, at, buddy_noise, now);
        searcher.evict_contact(&buddy.local_id());
        assert!(searcher.contact_for(&buddy.local_id()).is_none());
        assert!(searcher.buddy_endpoint_corroborated(&named));

        // A stranger's frame from the same address does not stand in for it.
        let mut other = named;
        other.ed25519_pub = publisher.ed25519_public_key();
        assert!(!searcher.buddy_endpoint_corroborated(&other));
    }

    /// The buddies remembered stay bounded, the least recently heard going first.
    #[test]
    fn the_buddies_looked_for_are_bounded() {
        let mut d = dht(63);
        let start = Instant::now();
        for i in 0..=MAX_SOUGHT_BUDDIES as u64 {
            d.seek_buddy(EmberNodeId([i as u8; 16]), start + Duration::from_millis(i));
        }
        assert_eq!(d.sought_buddies.len(), MAX_SOUGHT_BUDDIES);
        assert!(!d.sought_buddies.contains_key(&EmberNodeId([0; 16])));
        d.seek_buddy(EmberNodeId([200; 16]), start + SOUGHT_BUDDY_TTL * 2);
        assert_eq!(d.sought_buddies.len(), 1, "and lapse");
    }

    /// Firewalled contact whose trailer carries `buddy`'s endorsement —
    /// required for `PROXY_STORE` to be accepted, and for any searcher to dial —
    /// and a callback token, as every trailer naming a buddy does. Tests that
    /// bounce a callback set the file's real one.
    fn firewalled_for_buddy(
        publisher_last: u8,
        publisher: &mut EmberDht,
        buddy: &mut EmberDht,
        now: i64,
    ) -> SourceContact {
        assert!(
            endorse_from(publisher, buddy, addr(publisher_last, 4672), now),
            "the buddy must endorse its own endpoint"
        );
        let mut contact = firewalled_contact_at(publisher_last);
        contact.buddy = publisher
            .buddy_endorsement(&buddy.local_id(), now)
            .map(|e| e.as_source_buddy());
        contact.flags |= crate::network::ember::SOURCE_FLAG_RELAY_CAPABLE;
        contact.callback_token = Some([0x7C; 16]);
        contact
    }

    fn commit_inbound_proxy(
        buddy: &mut EmberDht,
        frame: &[u8],
        from: SocketAddr,
        noise: [u8; 32],
        now: i64,
    ) -> bool {
        let inbound = buddy.handle_message(frame, from, noise, now);
        let Some((_, rec)) = inbound.proxy_store_forward else {
            return false;
        };
        let Some(publisher) = inbound.sender_id else {
            return false;
        };
        buddy.commit_proxy_store(publisher, from, noise, &rec, Instant::now())
    }

    /// A source record body signed under a `keyword_hash` of our choosing.
    ///
    /// `SignedRecord::source` always derives the key from the file hash, so
    /// there is no other way to express the thing under test: a validly signed
    /// source record filed somewhere its own file hash does not lead.
    fn source_record_under_key(
        sk: &ed25519_dalek::SigningKey,
        key: [u8; 16],
        file_hash: [u8; 16],
        contact: SourceContact,
    ) -> (Vec<u8>, [u8; 64]) {
        let name = b"planted.mkv";
        let mut data = Vec::new();
        data.push(RECORD_TYPE_SOURCE);
        data.extend_from_slice(&key);
        data.extend_from_slice(&file_hash);
        data.extend_from_slice(&[0u8; 32]);
        data.extend_from_slice(&100u64.to_le_bytes());
        data.extend_from_slice(&sk.verifying_key().to_bytes());
        data.extend_from_slice(&chrono::Utc::now().timestamp().to_le_bytes());
        data.extend_from_slice(&(name.len() as u16).to_le_bytes());
        data.extend_from_slice(name);
        data.extend_from_slice(&contact.ip.octets());
        data.extend_from_slice(&contact.tcp_port.to_le_bytes());
        data.extend_from_slice(&contact.udp_port.to_le_bytes());
        data.push(contact.flags);
        data.extend_from_slice(&contact.noise_pub);
        let signature = crypto::sign(sk, &data);
        (data, signature)
    }

    /// The same record body re-dated and re-signed, which is what a republish
    /// looks like on the wire. `SignedRecord::keyword` always stamps "now", so
    /// a test cannot otherwise hold two copies of one record minutes apart.
    fn redated(
        sk: &ed25519_dalek::SigningKey,
        record: &SignedRecord,
        at: i64,
    ) -> (Vec<u8>, [u8; 64]) {
        let mut data = record.data.clone();
        data[105..113].copy_from_slice(&at.to_le_bytes());
        let signature = crypto::sign(sk, &data);
        (data, signature)
    }

    /// A source record's DHT key is derivable from its own signed body —
    /// `source_key(file_hash)` is how the publisher derived it — and nothing
    /// recomputed it, so a publisher could file one anywhere. That is not only
    /// a way to plant records under unrelated keys: the key is what decides XOR
    /// distance, and distance is what the store ranks evictions by, so a free
    /// choice of key is a choice of which of our records to displace.
    #[test]
    fn a_source_record_may_only_live_under_the_key_its_file_hash_derives() {
        let mut a = dht(64);
        let mut b = dht(65);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(40, 4672);

        let sk = ed25519_dalek::SigningKey::from_bytes(&[64u8; 32]);
        let file_hash = [0x5A; 16];
        let contact = firewalled_contact_at(40);

        let planted = [0xEE; 16];
        let (data, sig) = source_record_under_key(&sk, planted, file_hash, contact);
        let (_rid, frame) = a.build_store(planted, data, sig);
        let on_b = b.handle_message(&frame, a_addr, a_noise, 1000);
        assert!(
            !on_b.stored_record,
            "a source record filed away from source_key(file_hash) must be refused"
        );
        assert!(on_b.responses.is_empty(), "no STORE_ACK on rejection");
        assert_eq!(b.store_stats(), (0, 0));

        // The publisher's own derivation is untouched, so a well-formed record
        // still stores.
        let derived = source_key(&file_hash);
        let (data, sig) = source_record_under_key(&sk, derived, file_hash, contact);
        let (_rid, frame) = a.build_store(derived, data, sig);
        assert!(
            b.handle_message(&frame, a_addr, a_noise, 1001).stored_record,
            "the key the file hash derives must still be accepted"
        );
    }

    /// The same binding on the proxy path, which fans the record out to up to
    /// `K_EMBER_REPLICAS` nodes on the publisher's behalf and so would place a
    /// misfiled record on twenty peers rather than one.
    #[test]
    fn proxy_store_rejects_a_source_record_filed_under_a_chosen_key() {
        let mut publisher = dht(92);
        let mut buddy = dht(93);

        let sk = ed25519_dalek::SigningKey::from_bytes(&[92u8; 32]);
        let planted = [0xC3; 16];
        let (data, sig) = source_record_under_key(&sk, planted, [0x7B; 16], firewalled_contact_at(92));
        let (_rid, frame) = publisher.build_proxy_store(planted, data, sig);
        let on_buddy = buddy.handle_message(&frame, addr(92, 4672), publisher.local_noise_pub, 2000);
        assert!(
            on_buddy.proxy_store_forward.is_none(),
            "a misfiled source record must not be amplified"
        );
    }

    /// `PROXY_STORE` admits any peer holding a Noise session whose record is
    /// its own: binding the publisher to the sender stops a third party
    /// amplifying *someone else's* record but does nothing about a peer
    /// amplifying its own. Each accepted forward becomes a `STORE_RECORD` to up
    /// to `K_EMBER_REPLICAS` nodes and one publish slot, so an unmetered
    /// version turns one datagram into twenty on demand.
    #[test]
    fn a_buddy_cannot_amplify_its_own_records_without_limit() {
        let mut publisher = dht(88);
        let mut buddy = dht(89);
        let pub_noise = publisher.local_noise_pub;
        let pub_addr = addr(88, 4672);
        let contact = firewalled_for_buddy(88, &mut publisher, &mut buddy, 2000);

        let mut accepted = 0usize;
        for i in 0..(MAX_PROXY_FORWARDS_PER_SENDER + 8) {
            let mut file = [0u8; 16];
            file[0] = i as u8;
            let record = publisher.build_source_record(file, [0u8; 32], 42, "buddy.mkv", contact);
            let (_rid, frame) = publisher.build_proxy_store(
                record.keyword_hash,
                record.data.clone(),
                record.signature,
            );
            if commit_inbound_proxy(&mut buddy, &frame, pub_addr, pub_noise, 2000) {
                accepted += 1;
            }
        }
        assert_eq!(
            accepted, MAX_PROXY_FORWARDS_PER_SENDER,
            "one peer's fan-out favours have to be paced"
        );

        // The allowance is per sender, so an honest buddy is not punished for a
        // noisy one it shares nothing with but our attention.
        let mut other = dht(90);
        let other_contact = firewalled_for_buddy(90, &mut other, &mut buddy, 2001);
        let record =
            other.build_source_record([0x90; 16], [0u8; 32], 42, "other.mkv", other_contact);
        let (_rid, frame) =
            other.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(
            commit_inbound_proxy(&mut buddy, &frame, addr(90, 4672), other.local_noise_pub, 2001),
            "a second buddy must not inherit the first's spent allowance"
        );
    }

    /// Each accepted forward also holds one of `MAX_ACTIVE_PUBLISHES` slots for
    /// as long as the publish runs, so the outstanding total needs its own
    /// bound: enough buddies asking at once would otherwise starve our own
    /// publishes without any single one of them misbehaving. The engine never
    /// sees a completion, but a slot lives at most `PUBLISH_TIMEOUT_SECS`, so
    /// what was admitted inside that window is what can still be alive.
    #[test]
    fn outstanding_proxy_forwards_are_bounded_across_all_senders() {
        let mut buddy = dht(120);
        let mut accepted = 0usize;
        for seed in 130..210u8 {
            let mut publisher = dht(seed);
            // Each in a /24 of its own, so only the cap across senders binds.
            let from = SocketAddr::from(([10, seed, 0, 1], 4672));
            assert!(endorse_from(&mut publisher, &mut buddy, from, 3000));
            let contact = firewalled_for_buddy(seed, &mut publisher, &mut buddy, 3000);
            let record =
                publisher.build_source_record([seed; 16], [0u8; 32], 42, "s.mkv", contact);
            let (_rid, frame) = publisher.build_proxy_store(
                record.keyword_hash,
                record.data.clone(),
                record.signature,
            );
            if commit_inbound_proxy(&mut buddy, &frame, from, [seed; 32], 3000) {
                accepted += 1;
            }
        }
        assert_eq!(
            accepted, MAX_PROXY_FORWARDS_IN_FLIGHT,
            "proxied work must never be able to take the whole publish driver"
        );
        // Const-evaluated so a change to either bound fails the build rather
        // than waiting for this test to run.
        const _: () = assert!(
            MAX_PROXY_FORWARDS_IN_FLIGHT * 2 < 128,
            "and the bound has to sit well under MAX_ACTIVE_PUBLISHES to mean anything"
        );
    }

    /// Records are public, so an old copy can be harvested from a FOUND_VALUE
    /// and replayed. Once its publisher has superseded it the signature cache
    /// still holds the entry but the store no longer holds the record, so the
    /// replay reached `store`, hit the newer-copy guard, and was reported as a
    /// fresh store — an ACK for a record we did not take, a re-armed cache
    /// entry, and two Ed25519 verifications, on demand. It is refused exactly
    /// as `store` refuses it once the cache entry has lapsed.
    #[test]
    fn a_replay_of_a_record_its_publisher_superseded_is_not_a_fresh_store() {
        let mut a = dht(20);
        let mut b = dht(21);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(20, 4672);

        let sk = ed25519_dalek::SigningKey::from_bytes(&[77u8; 32]);
        let base = SignedRecord::keyword("ubuntu", [9u8; 16], [0u8; 32], 4096, "u.iso", &sk);
        let key = base.keyword_hash;
        let (old_data, old_sig) = redated(&sk, &base, base.timestamp - 300);
        let (new_data, new_sig) = redated(&sk, &base, base.timestamp);

        let (_rid, old_frame) = a.build_store(key, old_data.clone(), old_sig);
        assert!(
            b.handle_message(&old_frame, a_addr, a_noise, 1000)
                .stored_record
        );
        let (_rid, new_frame) = a.build_store(key, new_data, new_sig);
        assert!(
            b.handle_message(&new_frame, a_addr, a_noise, 1001)
                .stored_record,
            "the republish supersedes the copy the cache entry stands for"
        );

        let replay = b.handle_message(&old_frame, a_addr, a_noise, 1002);
        assert!(
            !replay.stored_record,
            "a superseded copy must not be reported as stored"
        );
        assert!(
            !replay.store_replay_rejected,
            "a copy we no longer hold is not a replay of one we do"
        );
        assert!(replay.responses.is_empty(), "and is not ACKed: the key does not hold it");
        assert_eq!(b.store_stats(), (1, 1), "and the live store is untouched");

        let entry = messages::BatchedRecord {
            key,
            record: old_data,
            record_signature: old_sig,
        };
        let (_rid, batch, _taken) = a.build_store_batch(&[entry]).expect("a batch");
        let on_b = b.handle_message(&batch, a_addr, a_noise, 1003);
        assert!(!on_b.store_replay_rejected);
        let on_a = a.handle_message(&on_b.responses[0], addr(21, 4672), b.local_noise_pub, 1004);
        assert_eq!(
            on_a.store_batch_ack.map(|(_, accepted)| accepted),
            Some(0),
            "nor does it set its accepted bit in a batch"
        );
        assert_eq!(b.store_stats(), (1, 1));
    }

    /// At capacity the cache used to choose its victim with a `min_by_key` over
    /// up to `MAX_STORE_SIG_CACHE` entries — work a flooder buys per record
    /// simply by keeping it full. Eviction is O(1) now and still takes the
    /// oldest entry: an arbitrary choice would let a flooder keep its own
    /// signature resident while everyone else's fell out.
    #[test]
    fn the_replay_cache_evicts_its_oldest_entry() {
        let mut a = dht(20);
        let mut b = dht(21);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(20, 4672);
        b.set_sig_cache_max_for_test(4);

        let mut frames = Vec::new();
        for i in 0..5u8 {
            let record =
                a.build_keyword_record(&format!("word{i}"), [i; 16], [0u8; 32], 10, "f.iso");
            let (_rid, frame) =
                a.build_store(record.keyword_hash, record.data.clone(), record.signature);
            assert!(
                b.handle_message(&frame, a_addr, a_noise, 1000).stored_record,
                "record {i} should store"
            );
            frames.push(frame);
        }
        assert_eq!(b.store_sig_seen.len(), 4, "the cache must stay at its cap");
        assert_eq!(
            b.store_sig_order.len(),
            b.store_sig_seen.len(),
            "the insertion order must not accumulate ids the cache no longer holds"
        );

        assert!(
            b.handle_message(&frames[0], a_addr, a_noise, 1001)
                .stored_record,
            "the oldest signature is the one that went"
        );
        assert!(
            b.handle_message(&frames[4], a_addr, a_noise, 1002)
                .store_replay_rejected,
            "a signature still in the cache is still collapsed"
        );
    }

    /// The sweep was gated on the cache being over half full as well as on the
    /// timer, so up to 25,000 lapsed entries could sit resident on a quiet node
    /// — and those are exactly what the size cap then evicts live entries
    /// around.
    #[test]
    fn the_replay_cache_is_swept_on_the_timer_not_on_its_size() {
        let mut a = dht(20);
        let mut b = dht(21);
        let record = a.build_keyword_record("ubuntu", [9u8; 16], [0u8; 32], 10, "u.iso");
        let (_rid, frame) =
            a.build_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(
            b.handle_message(&frame, addr(20, 4672), a.local_noise_pub, 1000)
                .stored_record
        );
        assert!(
            b.store_sig_swept_at.is_some(),
            "a nearly-empty cache must still be swept, or lapsed entries never leave it"
        );
    }

    #[test]
    fn source_store_then_find_value_round_trip() {
        let mut a = dht(60); // publisher (the source itself)
        let mut b = dht(61); // storer
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(20, 4672); // 10.0.0.20 — matches the claimed contact IP
        let b_addr = addr(21, 4672);

        // A advertises itself as a source. The claimed contact IP matches the
        // address B observes A storing from, so the anti-reflection check
        // passes (honest self-publish).
        let contact = source_contact_at(20);
        let record = a.build_source_record([7u8; 16], [0u8; 32], 1234, "movie.mkv", contact);
        let key = record.keyword_hash;
        let (_rid, store_bytes) = a.build_store(key, record.data.clone(), record.signature);
        let on_b = b.handle_message(&store_bytes, a_addr, a_noise, 1000);
        assert!(
            on_b.stored_record,
            "B should accept a source record from A's own IP"
        );
        assert_eq!(b.store_stats(), (1, 1));

        // B serves it back on FIND_VALUE and the embedded contact survives the
        // end-to-end round trip and re-verification.
        let (_frid, find_bytes) = a.build_find_value_page_one(vec![key]);
        let on_b2 = b.handle_message(&find_bytes, a_addr, a_noise, 1002);
        let on_a2 = a.handle_message(&on_b2.responses[0], b_addr, b_noise, 1003);
        let blobs = on_a2
            .found_value
            .expect("A should see a FOUND_VALUE")
            .records;
        assert_eq!(blobs.len(), 1);
        let parsed = SignedRecord::from_value_blob(&blobs[0]).expect("record verifies");
        assert_eq!(parsed.record_type, RECORD_TYPE_SOURCE);
        assert_eq!(parsed.source_contact, Some(contact));
    }

    #[test]
    fn source_store_rejected_on_ip_mismatch() {
        let mut a = dht(62);
        let mut b = dht(63);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(30, 4672); // 10.0.0.30

        // The record claims a *different* IP (10.0.0.99) than the address B
        // observes the STORE arriving from — a third-party reflection attempt.
        let contact = source_contact_at(99);
        let record = a.build_source_record([8u8; 16], [0u8; 32], 10, "x", contact);
        let key = record.keyword_hash;
        let (_rid, store_bytes) = a.build_store(key, record.data.clone(), record.signature);
        let on_b = b.handle_message(&store_bytes, a_addr, a_noise, 1000);
        assert!(
            !on_b.stored_record,
            "claimed IP != sender IP must be rejected"
        );
        assert!(
            on_b.responses.is_empty(),
            "no STORE_ACK on reflection rejection"
        );
        assert_eq!(b.store_stats(), (0, 0));
    }

    #[test]
    fn firewalled_source_store_allows_ip_mismatch() {
        let mut a = dht(70);
        let mut b = dht(71);
        let a_noise = a.local_noise_pub;
        // Observed sender IP differs from claimed contact IP (buddy path /
        // symmetric NAT). FIREWALLED exempts anti-reflection.
        let a_addr = addr(30, 4672);
        let mut contact = source_contact_at(99);
        contact.flags = crate::network::ember::SOURCE_FLAG_FIREWALLED;
        let record = a.build_source_record([9u8; 16], [0u8; 32], 10, "fw.mkv", contact);
        let key = record.keyword_hash;
        let (_rid, store_bytes) = a.build_store(key, record.data.clone(), record.signature);
        let on_b = b.handle_message(&store_bytes, a_addr, a_noise, 1000);
        assert!(
            on_b.stored_record,
            "FIREWALLED source must store despite IP mismatch"
        );
        assert_eq!(on_b.responses.len(), 1);
    }

    #[test]
    fn proxy_store_forwards_firewalled_source() {
        let mut publisher = dht(80);
        let mut buddy = dht(81);
        let pub_noise = publisher.local_noise_pub;
        let pub_addr = addr(80, 4672);

        let contact = firewalled_for_buddy(80, &mut publisher, &mut buddy, 2000);
        let record = publisher.build_source_record([3u8; 16], [0u8; 32], 42, "buddy.mkv", contact);
        let key = record.keyword_hash;
        let (_rid, frame) = publisher.build_proxy_store(key, record.data.clone(), record.signature);
        let on_buddy = buddy.handle_message(&frame, pub_addr, pub_noise, 2000);
        assert!(
            on_buddy.proxy_store_forward.is_some(),
            "buddy should accept PROXY_STORE"
        );
        // ACK is deferred until the network loop starts the publish.
        assert!(
            on_buddy.responses.is_empty(),
            "PROXY_STORE_ACK deferred to caller"
        );
        let (rid, fwd) = on_buddy.proxy_store_forward.unwrap();
        assert_ne!(rid, 0);
        assert_eq!(fwd.file_name, "buddy.mkv");
        assert_eq!(fwd.keyword_hash, key);
    }

    /// `PROXY_STORE` follows the same order as a plain STORE: a forgery that
    /// breaks a binding is refused unverified, and one that passes them all is
    /// refused by the signature check it then pays for.
    #[test]
    fn proxy_store_checks_the_record_signature_last() {
        let mut publisher = dht(87);
        let mut buddy = dht(88);
        let pub_noise = publisher.local_noise_pub;
        let pub_addr = addr(87, 4672);

        let contact = firewalled_for_buddy(87, &mut publisher, &mut buddy, 2000);
        let record = publisher.build_source_record([6u8; 16], [0u8; 32], 42, "order.mkv", contact);
        let key = record.keyword_hash;
        let mut forged_sig = record.signature;
        forged_sig[0] ^= 1;
        let before = buddy.inbound_record_verifications;

        let (_rid, frame) = publisher.build_proxy_store([0xEEu8; 16], record.data.clone(), forged_sig);
        let on_buddy = buddy.handle_message(&frame, pub_addr, pub_noise, 2000);
        assert!(on_buddy.proxy_store_forward.is_none());
        assert_eq!(
            buddy.inbound_record_verifications, before,
            "a misfiled record is refused without a signature check"
        );

        let (_rid, frame) = publisher.build_proxy_store(key, record.data.clone(), forged_sig);
        let on_buddy = buddy.handle_message(&frame, pub_addr, pub_noise, 2001);
        assert!(
            on_buddy.proxy_store_forward.is_none(),
            "a forged signature is never forwarded"
        );
        assert_eq!(buddy.inbound_record_verifications, before + 1);

        let (_rid, frame) = publisher.build_proxy_store(key, record.data.clone(), record.signature);
        let on_buddy = buddy.handle_message(&frame, pub_addr, pub_noise, 2002);
        assert!(on_buddy.proxy_store_forward.is_some());
    }

    #[test]
    fn proxy_store_rejects_non_publisher_sender() {
        let publisher = dht(84);
        let mut impostor = dht(85);
        let mut buddy = dht(86);
        let impostor_noise = [0xBB; 32];
        let impostor_addr = addr(85, 4672);

        let mut contact = source_contact_at(84);
        contact.flags = crate::network::ember::SOURCE_FLAG_FIREWALLED
            | crate::network::ember::SOURCE_FLAG_RELAY_CAPABLE;
        let record = publisher.build_source_record([5u8; 16], [0u8; 32], 7, "stolen.mkv", contact);
        let key = record.keyword_hash;
        // Impostor re-packs the publisher-signed record into its own
        // PROXY_STORE frame (sender_id = impostor ≠ publisher).
        let (_rid, frame) = impostor.build_proxy_store(key, record.data.clone(), record.signature);
        let on_buddy = buddy.handle_message(&frame, impostor_addr, impostor_noise, 2000);
        assert!(
            on_buddy.proxy_store_forward.is_none(),
            "must not amplify another publisher's record"
        );
    }

    #[test]
    fn proxy_store_rejects_non_firewalled_source() {
        let mut publisher = dht(82);
        let mut buddy = dht(83);
        let pub_noise = publisher.local_noise_pub;
        let pub_addr = addr(82, 4672);

        // HighID source must not ride PROXY_STORE (would bypass anti-reflection).
        let contact = source_contact_at(82);
        let record = publisher.build_source_record([4u8; 16], [0u8; 32], 1, "direct.mkv", contact);
        let (_rid, frame) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        let on_buddy = buddy.handle_message(&frame, pub_addr, pub_noise, 2000);
        assert!(on_buddy.proxy_store_forward.is_none());
        assert!(on_buddy.responses.is_empty());
    }

    /// Naming our Noise static used to be consent enough, for publishers whose
    /// build predated the endorsement. It was never much of a check — that key
    /// is on every signed frame we send — and under wire v4 it protects nobody:
    /// the endorsement shipped before v4, so a peer that can reach us at all
    /// speaks it, and no v4 searcher dials an unendorsed record anyway. All the
    /// fallback could still do was spend a replica, a twenty-node fan-out and a
    /// callback slot on a record nobody would use.
    #[test]
    fn proxy_store_refuses_a_trailer_that_carries_no_endorsement() {
        let mut publisher = dht(80);
        let mut buddy = dht(81);
        let pub_noise = publisher.local_noise_pub;
        let pub_addr = addr(80, 4672);

        let mut contact = firewalled_contact_at(80);
        contact.flags |= crate::network::ember::SOURCE_FLAG_RELAY_CAPABLE;
        // Correct Noise static, no identity key and so no endorsement.
        contact.buddy = Some(SourceBuddy {
            ip: std::net::Ipv4Addr::new(8, 8, 4, 81),
            udp_port: 4672,
            noise_pub: buddy.local_noise_pub,
            ed25519_pub: [0u8; 32],
            endorsed_until: 0,
            endorsement: [0u8; 64],
        });
        let record = publisher.build_source_record([3u8; 16], [0u8; 32], 42, "nat.mkv", contact);
        let (_rid, frame) = publisher.build_proxy_store(
            record.keyword_hash,
            record.data.clone(),
            record.signature,
        );
        let on_buddy = buddy.handle_message(&frame, pub_addr, pub_noise, 2000);
        assert!(
            on_buddy.proxy_store_forward.is_none(),
            "knowing our public Noise key is not permission to publish through us"
        );

        // The same publisher, once we have endorsed an endpoint for it, is
        // accepted — so this is a consent requirement and not a closed door.
        let endorsed = firewalled_for_buddy(80, &mut publisher, &mut buddy, 2000);
        let record = publisher.build_source_record([3u8; 16], [0u8; 32], 42, "nat.mkv", endorsed);
        let (_rid, frame) = publisher.build_proxy_store(
            record.keyword_hash,
            record.data.clone(),
            record.signature,
        );
        assert!(
            buddy
                .handle_message(&frame, pub_addr, pub_noise, 2001)
                .proxy_store_forward
                .is_some(),
            "an endorsement we signed is what makes the same publisher welcome"
        );
    }

    #[test]
    fn proxy_store_rejects_trailer_that_names_someone_else() {
        let mut publisher = dht(70);
        let mut buddy = dht(71);
        let mut victim = dht(72);
        let pub_noise = publisher.local_noise_pub;
        let pub_addr = addr(70, 4672);

        let contact = firewalled_for_buddy(70, &mut publisher, &mut victim, 2000);
        let record = publisher.build_source_record([6u8; 16], [0u8; 32], 1, "aimed.mkv", contact);
        let (_rid, frame) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        let on_buddy = buddy.handle_message(&frame, pub_addr, pub_noise, 2000);
        assert!(
            on_buddy.proxy_store_forward.is_none(),
            "must not replicate a record that steers CALLBACK_REQ at another node"
        );
    }

    /// A trailer carrying our key but an endpoint we never signed for — or an
    /// endorsement issued to a different publisher — is a record no searcher
    /// will act on, so proxying it only spends our bandwidth.
    #[test]
    fn proxy_store_rejects_an_endorsement_we_did_not_make_for_this_publisher() {
        let mut publisher = dht(74);
        let mut buddy = dht(75);
        let pub_noise = publisher.local_noise_pub;
        let pub_addr = addr(74, 4672);

        let honest = firewalled_for_buddy(74, &mut publisher, &mut buddy, 2000);
        let record = publisher.build_source_record([7u8; 16], [0u8; 32], 1, "ok.mkv", honest);
        let (_rid, frame) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(
            buddy
                .handle_message(&frame, pub_addr, pub_noise, 2000)
                .proxy_store_forward
                .is_some(),
            "our own endorsement, for this publisher, is what consent looks like"
        );

        // Same signature, endpoint moved.
        let mut moved = honest;
        moved.buddy = moved.buddy.map(|b| SourceBuddy {
            ip: std::net::Ipv4Addr::new(9, 9, 9, 9),
            ..b
        });
        let record = publisher.build_source_record([8u8; 16], [0u8; 32], 1, "moved.mkv", moved);
        let (_rid, frame) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(buddy
            .handle_message(&frame, pub_addr, pub_noise, 2001)
            .proxy_store_forward
            .is_none());

        // An endorsement we issued to someone else, replayed by this publisher.
        let mut other = dht(76);
        let lifted = firewalled_for_buddy(74, &mut other, &mut buddy, 2000);
        let record = publisher.build_source_record([9u8; 16], [0u8; 32], 1, "lifted.mkv", lifted);
        let (_rid, frame) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(
            buddy
                .handle_message(&frame, pub_addr, pub_noise, 2002)
                .proxy_store_forward
                .is_none(),
            "an endorsement is bound to the publisher it was issued to"
        );
    }

    /// The endorsement exchange itself: what a candidate buddy will sign, and
    /// what a publisher will accept back.
    #[test]
    fn an_endorsement_is_only_cached_when_it_is_ours_and_live() {
        let mut publisher = dht(100);
        let mut buddy = dht(101);
        let now = 5_000i64;

        assert!(publisher.buddy_endorsement(&buddy.local_id(), now).is_none());
        assert!(endorse(&mut publisher, &mut buddy, now));
        let held = publisher
            .buddy_endorsement(&buddy.local_id(), now)
            .expect("endorsement cached");
        // The buddy signed its *own* endpoint, not anything we told it.
        assert_eq!(held.ip, Ipv4Addr::new(8, 8, 8, 101));
        assert_eq!(held.udp_port, 4672);
        assert_eq!(held.noise_pub, [101u8; 32]);
        assert_eq!(
            held.as_source_buddy().node_id(),
            Some(buddy.local_id().0),
            "the trailer names the buddy's real DHT id"
        );
        assert!(held
            .as_source_buddy()
            .endorsement_covers(&publisher.local_id().0, now));
        assert!(
            !held
                .as_source_buddy()
                .endorsement_covers(&[0x33u8; 16], now),
            "and nobody else can use it"
        );

        // Expiry is enforced on read, so a lapsed endorsement stops being
        // publishable without anything having to sweep it first.
        assert!(publisher
            .buddy_endorsement(&buddy.local_id(), held.expires_at)
            .is_none());
        publisher.prune_buddy_endorsements(held.expires_at);
        assert!(publisher.buddy_endorsement(&buddy.local_id(), now).is_none());

        // A buddy with no routable endpoint of its own has nothing to sign, and
        // says so by staying silent rather than signing 0.0.0.0.
        let mut homeless = EmberDht::new([102u8; 32], [102u8; 32], false);
        let (_rid, req) = publisher
            .build_buddy_endorse_req(homeless.local_id(), Instant::now())
            .expect("fresh candidate");
        let on_homeless = homeless.handle_message(&req, addr(1, 4672), [0x01; 32], now);
        assert!(on_homeless.responses.is_empty());
    }

    /// The Noise key an endorsement advertises is the key every searcher will
    /// dial, and we publish it in a source record for the endorsement's whole
    /// life. So it has to be the key the session it arrived on is actually
    /// encrypted to: `sign_buddy_endorsement` always signs `local_noise_pub`,
    /// which means an honest buddy cannot produce a mismatch and only a peer
    /// naming a key it does not hold can.
    #[test]
    fn an_endorsement_naming_a_key_the_session_does_not_use_is_refused() {
        let mut publisher = dht(120);
        let mut buddy = dht(121);
        let now = 5_000i64;

        let (_rid, req) = publisher
            .build_buddy_endorse_req(buddy.local_id(), Instant::now())
            .expect("fresh candidate");
        let publisher_noise = publisher.local_noise_pub;
        let on_buddy = buddy.handle_message(&req, addr(1, 4672), publisher_noise, now);
        let reply = on_buddy.responses.first().expect("the buddy signs it");

        // Same frame, same signature, delivered over a session belonging to a
        // different static key than the one the endorsement names.
        let absorbed = publisher.handle_message(reply, addr(2, 4672), [0xEEu8; 32], now);
        assert!(
            !absorbed.buddy_endorsed,
            "the advertised key must match the session's"
        );
        assert!(
            publisher
                .buddy_endorsement(&buddy.local_id(), now)
                .is_none(),
            "and nothing is cached, so nothing reaches a source record"
        );

        // Over the session it belongs to, the very same frame is accepted.
        let buddy_noise = buddy.local_noise_pub;
        assert!(
            publisher
                .handle_message(reply, addr(2, 4672), buddy_noise, now)
                .buddy_endorsed
        );
    }

    /// The table holds [`MAX_BUDDY_ENDORSEMENTS`] and evicts the oldest, and
    /// one session can sign under any number of node IDs. Taking endorsements
    /// nobody asked for let a peer flush every honest one with that many
    /// identities — and an endorsement is the only thing that lets a firewalled
    /// node publish a source record.
    #[test]
    fn an_endorsement_we_did_not_ask_for_is_refused_and_evicts_nothing() {
        let mut publisher = dht(150);
        let mut honest = dht(151);
        let now = 5_000i64;
        assert!(endorse(&mut publisher, &mut honest, now));

        // A second engine with the publisher's identity asks, so each reply is
        // a genuine endorsement bound to the publisher — one the publisher never
        // requested.
        let mut twin = dht(150);
        for seed in 160..(160 + MAX_BUDDY_ENDORSEMENTS as u8 + 1) {
            let mut sybil = dht(seed);
            let (_rid, req) = twin
                .build_buddy_endorse_req(sybil.local_id(), Instant::now())
                .expect("fresh candidate");
            let on_sybil = sybil.handle_message(&req, addr(1, 4672), twin.local_noise_pub, now);
            let reply = on_sybil.responses.first().expect("the sybil signs");
            let absorbed = publisher.handle_message(reply, addr(seed, 4672), sybil.local_noise_pub, now);
            assert!(!absorbed.buddy_endorsed, "identity {seed} was never asked");
            assert!(publisher.buddy_endorsement(&sybil.local_id(), now).is_none());
        }
        assert!(
            publisher.buddy_endorsement(&honest.local_id(), now).is_some(),
            "the endorsement we asked for must survive"
        );

        // Asking is necessary but not sufficient: the reply has to answer our
        // request, not someone else's.
        let mut asked = dht(152);
        let (_ours, _req) = publisher
            .build_buddy_endorse_req(asked.local_id(), Instant::now())
            .expect("fresh candidate");
        let (_theirs, twin_req) = twin
            .build_buddy_endorse_req(asked.local_id(), Instant::now())
            .expect("fresh candidate");
        let on_asked = asked.handle_message(&twin_req, addr(1, 4672), twin.local_noise_pub, now);
        let stray = on_asked.responses.first().expect("signed");
        assert!(
            !publisher
                .handle_message(stray, addr(152, 4672), asked.local_noise_pub, now)
                .buddy_endorsed,
            "a reply to a request we did not send is not our answer"
        );
    }

    /// A re-ask on every publish tick would be a frame per tick at a peer too
    /// old to speak the type, which answers nothing.
    #[test]
    fn a_silent_endorse_candidate_is_not_re_asked_every_tick() {
        let mut publisher = dht(110);
        let candidate = dht(111).local_id();
        let now = Instant::now();
        assert!(publisher.build_buddy_endorse_req(candidate, now).is_some());
        assert!(
            publisher.build_buddy_endorse_req(candidate, now).is_none(),
            "the ask is suppressed until the re-ask interval elapses"
        );
        assert!(publisher
            .build_buddy_endorse_req(candidate, now + BUDDY_ENDORSE_REASK)
            .is_some());
    }

    #[test]
    fn callback_req_forwards_only_after_proxy_store() {
        let mut publisher = dht(90);
        let mut buddy = dht(91);
        let mut searcher = dht(92);
        let pub_noise = publisher.local_noise_pub;
        let searcher_noise = searcher.local_noise_pub;
        let pub_addr = addr(90, 4672);
        let searcher_addr = SocketAddr::from(([8, 8, 8, 8], 4662));

        let file_hash = [9u8; 16];
        let token = publisher.callback_token(&file_hash);
        // The trailer carries the token whenever it names a buddy, exactly as
        // the publish path writes it — the buddy authorises a bounce against
        // this value, so a fixture without one is not a record production
        // could emit.
        let contact = SourceContact {
            callback_token: Some(token),
            ..firewalled_for_buddy(90, &mut publisher, &mut buddy, 2000)
        };
        let record = publisher.build_source_record(file_hash, [0u8; 32], 1, "fw.mkv", contact);
        let (proxy_rid, proxy) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(commit_inbound_proxy(
            &mut buddy, &proxy, pub_addr, pub_noise, 2000
        ));
        let (_rid, req) = searcher.build_callback_req(
            publisher.local_id(),
            file_hash,
            4662,
            0,
            [0x11u8; 16],
            token,
        );
        let on_buddy = buddy.handle_message(&req, searcher_addr, searcher_noise, 2001);
        let (dest, _noise, frame) = on_buddy
            .callback_forward
            .expect("buddy should bounce CALLBACK_REQ");
        assert_eq!(dest, pub_addr);

        publisher.note_proxy_store_sent(buddy.local_id(), proxy_rid, file_hash, Instant::now());
        let ack = buddy.build_proxy_store_ack_frame(proxy_rid, record.keyword_hash);
        let on_ack = publisher.handle_message(&ack, addr(91, 4672), buddy.local_noise_pub, 2002);
        assert!(
            on_ack.proxy_store_ack.is_some(),
            "matching PROXY_STORE_ACK unlocks CALLBACK"
        );

        let on_pub = publisher.handle_message(&frame, addr(91, 4672), buddy.local_noise_pub, 2003);
        let connect = on_pub
            .callback_connect
            .expect("publisher should connect-serve the searcher");
        assert_eq!(connect.dest_ip, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(connect.dest_port, 4662);
        assert_eq!(connect.file_hash, file_hash);
        assert_eq!(connect.user_hash, Some([0x11u8; 16]));
    }

    /// A firewalled publisher spreads a large library over a few buddies, each
    /// file's record naming the one that took its `PROXY_STORE`. Each buddy
    /// bounces a searcher to us for its own files, and only those: one asked
    /// about a file another relays never carried it.
    #[test]
    fn callbacks_reach_the_publisher_through_each_of_its_buddies() {
        let mut publisher = dht(140);
        let mut buddies = [dht(141), dht(142)];
        let mut searcher = dht(143);
        let pub_noise = publisher.local_noise_pub;
        let pub_addr = addr(140, 4672);
        let searcher_addr = SocketAddr::from(([8, 8, 8, 8], 4662));
        let files = [[21u8; 16], [22u8; 16]];

        for (at, buddy) in buddies.iter_mut().enumerate() {
            let file_hash = files[at];
            let contact = SourceContact {
                callback_token: Some(publisher.callback_token(&file_hash)),
                ..firewalled_for_buddy(140, &mut publisher, buddy, 3000)
            };
            let record = publisher.build_source_record(file_hash, [0u8; 32], 1, "fw.mkv", contact);
            let (rid, proxy) =
                publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
            assert!(commit_inbound_proxy(buddy, &proxy, pub_addr, pub_noise, 3000));
            publisher.note_proxy_store_sent(buddy.local_id(), rid, file_hash, Instant::now());
            let ack = buddy.build_proxy_store_ack_frame(rid, record.keyword_hash);
            let buddy_addr = addr(141 + at as u8, 4672);
            assert!(publisher
                .handle_message(&ack, buddy_addr, buddy.local_noise_pub, 3001)
                .proxy_store_ack
                .is_some());
        }

        for (at, buddy) in buddies.iter_mut().enumerate() {
            let buddy_addr = addr(141 + at as u8, 4672);
            let ask = |searcher: &mut EmberDht, publisher: &EmberDht, file_hash: [u8; 16]| {
                searcher
                    .build_callback_req(
                        publisher.local_id(),
                        file_hash,
                        4662,
                        0,
                        [0x11u8; 16],
                        publisher.callback_token(&file_hash),
                    )
                    .1
            };
            let own = ask(&mut searcher, &publisher, files[at]);
            let on_buddy = buddy.handle_message(&own, searcher_addr, searcher.local_noise_pub, 3002);
            let (dest, _noise, frame) = on_buddy
                .callback_forward
                .unwrap_or_else(|| panic!("buddy {at} bounces a searcher for its own file"));
            assert_eq!(dest, pub_addr);
            let connect = publisher
                .handle_message(&frame, buddy_addr, buddy.local_noise_pub, 3003)
                .callback_connect
                .unwrap_or_else(|| panic!("the publisher answers buddy {at}'s bounce"));
            assert_eq!(connect.file_hash, files[at]);

            let other = ask(&mut searcher, &publisher, files[1 - at]);
            let refused = buddy.handle_message(&other, searcher_addr, searcher.local_noise_pub, 3004);
            assert!(
                refused.callback_forward.is_none(),
                "buddy {at} never carried the other buddy's file"
            );
        }
    }

    /// Being in `callback_clients` was once the whole test, so any peer holding
    /// a Noise session could name a publisher that had used us and have us wake
    /// it for a file we never carried, or with a token we never published. The
    /// publisher refuses those, so the cost lands entirely on the relay: our
    /// forward budget, and a frame at a peer that was always going to drop it.
    #[test]
    fn a_bounce_is_refused_for_a_file_or_token_we_never_proxied() {
        let mut publisher = dht(130);
        let mut buddy = dht(131);
        let mut searcher = dht(132);
        let pub_noise = publisher.local_noise_pub;
        let searcher_noise = searcher.local_noise_pub;
        let pub_addr = addr(130, 4672);
        let searcher_addr = SocketAddr::from(([8, 8, 8, 8], 4662));

        let proxied = [9u8; 16];
        let token = publisher.callback_token(&proxied);
        let contact = SourceContact {
            callback_token: Some(token),
            ..firewalled_for_buddy(130, &mut publisher, &mut buddy, 2000)
        };
        let record = publisher.build_source_record(proxied, [0u8; 32], 1, "fw.mkv", contact);
        let (_rid, proxy) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(commit_inbound_proxy(
            &mut buddy, &proxy, pub_addr, pub_noise, 2000
        ));

        // A file this publisher never asked us to carry.
        let (_rid, other_file) = searcher.build_callback_req(
            publisher.local_id(),
            [0xEEu8; 16],
            4662,
            0,
            [0x11u8; 16],
            publisher.callback_token(&[0xEEu8; 16]),
        );
        assert!(
            buddy
                .handle_message(&other_file, searcher_addr, searcher_noise, 2001)
                .callback_forward
                .is_none(),
            "only files this publisher proxied through us are bounceable"
        );

        // The right file, with a token that was never in its trailer. A
        // searcher can only have read the real one out of the record.
        let (_rid, bad_token) = searcher.build_callback_req(
            publisher.local_id(),
            proxied,
            4662,
            0,
            [0x11u8; 16],
            [0x77u8; 16],
        );
        assert!(
            buddy
                .handle_message(&bad_token, searcher_addr, searcher_noise, 2002)
                .callback_forward
                .is_none(),
            "the token proves the sender actually read the record we proxied"
        );

        // A zero token is the pre-token trailer, which no searcher dials.
        let (_rid, zero_token) =
            searcher.build_callback_req(publisher.local_id(), proxied, 4662, 0, [0u8; 16], [0u8; 16]);
        assert!(
            buddy
                .handle_message(&zero_token, searcher_addr, searcher_noise, 2003)
                .callback_forward
                .is_none()
        );

        // And the real request still works, so none of the above is a blanket
        // refusal.
        let (_rid, good) = searcher.build_callback_req(
            publisher.local_id(),
            proxied,
            4662,
            0,
            [0x11u8; 16],
            token,
        );
        assert!(buddy
            .handle_message(&good, searcher_addr, searcher_noise, 2004)
            .callback_forward
            .is_some());
    }

    /// A fan-out is one `PROXY_STORE` per file, so the client entry has to
    /// accumulate them. Replacing it wholesale left only the last record of a
    /// publish tick bounceable.
    #[test]
    fn every_file_of_a_publish_tick_stays_bounceable() {
        let mut publisher = dht(133);
        let mut buddy = dht(134);
        let mut searcher = dht(135);
        let pub_noise = publisher.local_noise_pub;
        let searcher_noise = searcher.local_noise_pub;
        let pub_addr = addr(133, 4672);
        let searcher_addr = SocketAddr::from(([8, 8, 8, 8], 4662));
        let base = firewalled_for_buddy(133, &mut publisher, &mut buddy, 2000);

        let files: Vec<[u8; 16]> = (1..=3u8).map(|i| [i; 16]).collect();
        for file_hash in &files {
            let contact = SourceContact {
                callback_token: Some(publisher.callback_token(file_hash)),
                ..base
            };
            let record = publisher.build_source_record(*file_hash, [0u8; 32], 1, "fw.mkv", contact);
            let (_rid, proxy) = publisher.build_proxy_store(
                record.keyword_hash,
                record.data.clone(),
                record.signature,
            );
            assert!(commit_inbound_proxy(
                &mut buddy, &proxy, pub_addr, pub_noise, 2000
            ));
        }

        for file_hash in &files {
            let (_rid, req) = searcher.build_callback_req(
                publisher.local_id(),
                *file_hash,
                4662,
                0,
                [0x11u8; 16],
                publisher.callback_token(file_hash),
            );
            assert!(
                buddy
                    .handle_message(&req, searcher_addr, searcher_noise, 2001)
                    .callback_forward
                    .is_some(),
                "every file of the tick has to stay bounceable, not just the last"
            );
        }
    }

    /// The overlay `STORE_RECORD` path attributes a firewalled source to the
    /// peer that sent it, because nothing verifies the address the record
    /// declares. The buddy's own replica took the same records and filed them
    /// unattributed, so the per-IP source cap counted the *claimed* address and
    /// one publisher varying it per record could take the whole key it had just
    /// asked us to hold.
    #[test]
    fn a_proxy_replica_is_attributed_to_the_publisher_that_sent_it() {
        let mut buddy = dht(137);
        let file_hash = [0x5Au8; 16];
        let key = source_key(&file_hash);

        // Records under a source key dedupe on `(publisher, file)`, so crowding
        // one takes a keypair per record — which is what the per-IP cap is for,
        // and what makes it the only thing standing between one host and the
        // whole key. Each identity declares a different invented address; all of
        // them arrive from the same peer.
        let attacker = addr(136, 4672);
        let sybils = 40u8;
        for i in 1..=sybils {
            let sk = ed25519_dalek::SigningKey::from_bytes(&[0xC0 + i; 32]);
            let contact = SourceContact {
                ip: Ipv4Addr::new(203, 0, 113, i),
                flags: SOURCE_FLAG_FIREWALLED,
                ..source_contact_at(i)
            };
            let record =
                SignedRecord::source(file_hash, [0u8; 32], 1, "fw.mkv", contact, &sk);
            buddy.store_proxy_replica(&record, attacker);
        }

        let held = buddy.local_records(&key, &[], &messages::ValueConstraints::default()).len();
        let loosest = super::super::scale::NetworkScale::Bootstrap.max_sources_per_ip()
            * super::super::store::RELAYED_SOURCES_PER_IP_FACTOR;
        assert!(
            held <= loosest,
            "the sender's own address is what the cap has to count: {held} of \
             {sybils} resident against an allowance of {loosest}"
        );

        // Not a per-key freeze: another host publishing the same file still gets
        // its own allowance.
        let honest = ed25519_dalek::SigningKey::from_bytes(&[0x0F; 32]);
        let contact = SourceContact {
            ip: Ipv4Addr::new(198, 51, 100, 4),
            flags: SOURCE_FLAG_FIREWALLED,
            ..source_contact_at(9)
        };
        let record =
            SignedRecord::source(file_hash, [0u8; 32], 1, "fw.mkv", contact, &honest);
        assert!(
            buddy.store_proxy_replica(&record, addr(200, 4672)),
            "a different host's replica must still be accepted"
        );
    }

    #[test]
    fn callback_req_without_proxy_store_is_dropped() {
        let mut buddy = dht(93);
        let mut searcher = dht(94);
        let searcher_addr = SocketAddr::from(([8, 8, 8, 8], 4662));
        let (_rid, req) =
            searcher.build_callback_req(EmberNodeId([0x99; 16]), [1u8; 16], 4662, 0, [0u8; 16], [0x44u8; 16]);
        let on_buddy = buddy.handle_message(&req, searcher_addr, searcher.local_noise_pub, 2000);
        assert!(on_buddy.callback_forward.is_none());
    }

    #[test]
    fn callback_from_a_stranger_is_dropped() {
        let mut publisher = dht(95);
        let mut stranger = dht(96);
        let searcher_ip = Ipv4Addr::new(8, 8, 4, 4);
        let (_rid, frame) =
            stranger.build_callback([2u8; 16], searcher_ip, 4662, 0, [0u8; 16], [0x55u8; 16]);
        let on_pub = publisher.handle_message(&frame, addr(96, 4672), [0xDDu8; 32], 2000);
        assert!(on_pub.callback_connect.is_none());
    }

    /// `max_in_flight` has to bound concurrency, not throughput. Measuring it
    /// over the full rate window turned it into a global "32 callbacks a
    /// minute" ceiling for a node that relays for up to `MAX_CALLBACK_CLIENTS`
    /// publishers, so a few searchers spending their per-peer quota starved
    /// everyone else and the firewalled sources behind that buddy looked dead.
    #[test]
    fn callback_admission_is_a_concurrency_cap_not_a_per_minute_quota() {
        fn admit(q: &mut VecDeque<(Instant, EmberNodeId, IpAddr)>, who: EmberNodeId, now: Instant) -> bool {
            EmberDht::admit_budgeted(
                q,
                who,
                IpAddr::from([198, 51, 100, who.0[0]]),
                now,
                CALLBACK_FORWARD_WINDOW,
                CALLBACK_FORWARD_INFLIGHT,
                MAX_CALLBACK_FORWARDS_IN_FLIGHT,
                MAX_CALLBACK_FORWARDS_PER_SENDER,
                MAX_CALLBACK_FORWARDS_PER_ADDR,
            )
        }
        // Distinct senders at distinct addresses throughout, so neither
        // per-peer rate is what binds and the assertions are only about the
        // concurrency cap.
        let sender = |i: usize| EmberNodeId([i as u8; 16]);
        let t0 = Instant::now();
        let mut q: VecDeque<(Instant, EmberNodeId, IpAddr)> = VecDeque::new();

        for i in 0..MAX_CALLBACK_FORWARDS_IN_FLIGHT {
            assert!(admit(&mut q, sender(i), t0), "bounce {i} is within budget");
        }
        assert!(
            !admit(&mut q, sender(200), t0),
            "the concurrency cap must still apply while those bounces are live"
        );

        // Past the sub-window those slots cannot still be outstanding, so
        // capacity returns — while the rate window has NOT rolled over, which
        // is exactly the case the old code refused.
        let later = t0 + CALLBACK_FORWARD_INFLIGHT + Duration::from_secs(1);
        assert!(
            later.saturating_duration_since(t0) < CALLBACK_FORWARD_WINDOW,
            "the point of the test is capacity returning *inside* the rate window"
        );
        assert!(
            admit(&mut q, sender(201), later),
            "finished bounces must free capacity before the rate window rolls over"
        );

        // The per-sender allowance is still measured over the whole window, so
        // one peer cannot use that to exceed its own rate.
        let mut solo: VecDeque<(Instant, EmberNodeId, IpAddr)> = VecDeque::new();
        let one = sender(7);
        for _ in 0..MAX_CALLBACK_FORWARDS_PER_SENDER {
            assert!(admit(&mut solo, one, t0));
        }
        assert!(
            !admit(&mut solo, one, later),
            "a single searcher's per-minute rate must survive the sub-window"
        );
    }

    /// One session can sign frames under any number of node IDs, so a budget
    /// keyed only on the ID let one host take every relay slot by rotating.
    #[test]
    fn rotating_node_ids_cannot_take_every_relay_slot_from_one_address() {
        let mut buddy = dht(140);
        let host = IpAddr::from([198, 51, 100, 7]);
        let elsewhere = IpAddr::from([198, 51, 100, 8]);
        let now = Instant::now();

        let proxied = (0..MAX_PROXY_FORWARDS_IN_FLIGHT)
            .filter(|&i| buddy.accept_proxy_forward(EmberNodeId([i as u8; 16]), host, now))
            .count();
        assert_eq!(
            proxied, MAX_PROXY_FORWARDS_PER_ADDR,
            "an address gets one sender's proxy allowance however many IDs it signs as"
        );
        assert!(
            buddy.can_accept_proxy_forward(EmberNodeId([0xEE; 16]), elsewhere, now),
            "and what it could not take is left for everyone else"
        );

        let bounced = (0..MAX_CALLBACK_FORWARDS_IN_FLIGHT)
            .filter(|&i| buddy.accept_callback_forward(EmberNodeId([i as u8; 16]), host, now))
            .count();
        assert_eq!(bounced, MAX_CALLBACK_FORWARDS_PER_ADDR);
        assert!(buddy.accept_callback_forward(EmberNodeId([0xEE; 16]), elsewhere, now));
    }

    /// A distinct /24 per `i`, so filling the table is not also a test of the
    /// per-subnet share.
    fn client_addr(i: usize) -> SocketAddr {
        SocketAddr::from(([198, 18 + (i / 250) as u8, (i % 250) as u8, 1], 4672))
    }

    /// The Ember page's "relaying for N users" counts publishers still inside
    /// the callback window, not every one ever seen.
    #[test]
    fn relaying_for_counts_only_publishers_inside_the_callback_window() {
        let mut buddy = dht(142);
        let now = Instant::now();
        for i in 0..3 {
            let id = EmberNodeId([i as u8, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            buddy.remember_callback_client(id, client_addr(i), [1; 32], [7; 16], Some([9; 16]), now);
        }
        assert_eq!(buddy.relaying_for_count(now), 3);
        assert_eq!(buddy.relaying_for_count(now + CALLBACK_CLIENT_TTL), 0);
    }

    /// Each callback client holds a grant: files whose records name us and
    /// whose searchers we agreed to bounce. Evicting one to seat a newcomer
    /// broke every source it had published through us until its next
    /// republish, and a host rotating node IDs could evict all of them.
    #[test]
    fn a_full_callback_table_refuses_newcomers_rather_than_evicting_live_grants() {
        let mut buddy = dht(141);
        let now = Instant::now();
        for i in 0..MAX_CALLBACK_CLIENTS {
            let id = EmberNodeId([(i % 251) as u8, (i / 251) as u8, 0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            buddy.remember_callback_client(id, client_addr(i), [1; 32], [7; 16], Some([9; 16]), now);
        }
        assert_eq!(buddy.callback_clients.len(), MAX_CALLBACK_CLIENTS);
        let first = EmberNodeId([0, 0, 0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        let newcomer = EmberNodeId([0xAB; 16]);
        let later = now + Duration::from_secs(1);
        let newcomer_addr = client_addr(MAX_CALLBACK_CLIENTS);
        assert!(!buddy.admits_callback_client(newcomer, newcomer_addr, later));
        buddy.remember_callback_client(newcomer, newcomer_addr, [2; 32], [8; 16], Some([9; 16]), later);
        assert!(!buddy.callback_clients.contains_key(&newcomer));
        assert!(
            buddy.callback_relay_target(first, [7; 16], [9; 16], later).is_some(),
            "the least recently seen publisher keeps its grant"
        );

        // A client with no grant has nothing to lose, so it still makes way.
        buddy.callback_clients.get_mut(&first).unwrap().files.clear();
        assert!(buddy.admits_callback_client(newcomer, newcomer_addr, later));
        buddy.remember_callback_client(newcomer, newcomer_addr, [2; 32], [8; 16], Some([9; 16]), later);
        assert!(buddy.callback_clients.contains_key(&newcomer));
        assert!(!buddy.callback_clients.contains_key(&first));
        assert_eq!(buddy.callback_clients.len(), MAX_CALLBACK_CLIENTS);
    }

    /// Refusing newcomers at capacity would let one host fill the table and
    /// shut every new publisher out, so an address holds only a share of it.
    #[test]
    fn one_address_holds_only_a_share_of_the_callback_table() {
        let mut buddy = dht(142);
        let now = Instant::now();
        let host = SocketAddr::from(([198, 51, 100, 9], 4672));
        for i in 0..MAX_CALLBACK_CLIENTS_PER_ADDR {
            let id = EmberNodeId([i as u8; 16]);
            assert!(buddy.admits_callback_client(id, host, now));
            buddy.remember_callback_client(id, host, [1; 32], [7; 16], Some([9; 16]), now);
        }
        let rotated = EmberNodeId([0xCC; 16]);
        assert!(!buddy.admits_callback_client(rotated, host, now));
        assert!(
            buddy.admits_callback_client(EmberNodeId([0x00; 16]), host, now),
            "a publisher already held is still refreshed"
        );
        assert!(buddy.admits_callback_client(rotated, client_addr(0), now));
    }

    /// Addresses in one block are cheap to hold together, so the block as a
    /// whole holds only a share too — and it is the block that is refused,
    /// not the addresses next door.
    #[test]
    fn one_subnet_holds_only_a_share_of_the_callback_table() {
        let mut buddy = dht(145);
        let now = Instant::now();
        for i in 0..MAX_CALLBACK_CLIENTS_PER_SUBNET {
            let host = SocketAddr::from(([198, 51, 100, (i / 4) as u8 + 1], 4672));
            let id = EmberNodeId([i as u8, 0x51, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            assert!(buddy.admits_callback_client(id, host, now));
            buddy.remember_callback_client(id, host, [1; 32], [7; 16], Some([9; 16]), now);
        }
        let newcomer = EmberNodeId([0xCD; 16]);
        let fresh_host_same_block = SocketAddr::from(([198, 51, 100, 250], 4672));
        assert!(!buddy.admits_callback_client(newcomer, fresh_host_same_block, now));
        assert!(buddy.admits_callback_client(
            newcomer,
            SocketAddr::from(([198, 51, 101, 1], 4672)),
            now
        ));
    }

    /// The caps count each entry where it is now, so a host that moved a full
    /// address's entries elsewhere to admit as many again must not be able to
    /// move those too.
    #[test]
    fn a_held_publisher_does_not_move_into_an_address_at_its_cap() {
        let mut buddy = dht(146);
        let now = Instant::now();
        let first_host = SocketAddr::from(([198, 51, 100, 9], 4672));
        let second_host = SocketAddr::from(([203, 0, 113, 9], 4672));
        let id = |i: usize| EmberNodeId([i as u8, 0x46, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for i in 0..MAX_CALLBACK_CLIENTS_PER_ADDR {
            buddy.remember_callback_client(id(i), first_host, [1; 32], [7; 16], Some([9; 16]), now);
        }
        for i in 0..MAX_CALLBACK_CLIENTS_PER_ADDR {
            buddy.remember_callback_client(id(i), second_host, [1; 32], [7; 16], Some([9; 16]), now);
            assert_eq!(buddy.callback_clients[&id(i)].addr, second_host);
        }
        let second_wave = MAX_CALLBACK_CLIENTS_PER_ADDR..2 * MAX_CALLBACK_CLIENTS_PER_ADDR;
        for i in second_wave.clone() {
            assert!(buddy.admits_callback_client(id(i), first_host, now));
            buddy.remember_callback_client(id(i), first_host, [1; 32], [7; 16], Some([9; 16]), now);
        }
        for i in second_wave {
            buddy.remember_callback_client(id(i), second_host, [1; 32], [7; 16], Some([9; 16]), now);
            assert_eq!(buddy.callback_clients[&id(i)].addr, first_host);
        }
        assert!(!buddy.admits_callback_client(EmberNodeId([0xCE; 16]), first_host, now));

        // An authenticated frame from the publisher moves it the same way.
        let mut follower = dht(147);
        let follower_id = follower.local_id;
        let held_addr = client_addr(99);
        buddy.remember_callback_client(follower_id, held_addr, [1; 32], [7; 16], Some([9; 16]), now);
        let (_rid, ping) = follower.build_ping();
        buddy.handle_message(&ping, second_host, follower.local_noise_pub, 5_000);
        assert_eq!(
            buddy.callback_clients[&follower_id].addr,
            held_addr,
            "a frame from an address at its cap leaves the entry where it was"
        );
        let open_host = client_addr(100);
        let (_rid, ping) = follower.build_ping();
        buddy.handle_message(&ping, open_host, follower.local_noise_pub, 5_001);
        assert_eq!(buddy.callback_clients[&follower_id].addr, open_host);
    }

    /// The refusal comes before anything is spent: a publisher we cannot
    /// remember would get records placed naming a buddy that bounces nobody.
    #[test]
    fn a_proxy_we_cannot_remember_places_no_replica() {
        let mut publisher = dht(143);
        let mut buddy = dht(144);
        let now = Instant::now();
        for i in 0..MAX_CALLBACK_CLIENTS {
            let id = EmberNodeId([(i % 251) as u8, (i / 251) as u8, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            buddy.remember_callback_client(id, client_addr(i), [1; 32], [7; 16], Some([9; 16]), now);
        }

        let file_hash = [0x61; 16];
        let contact = SourceContact {
            callback_token: Some(publisher.callback_token(&file_hash)),
            ..firewalled_for_buddy(143, &mut publisher, &mut buddy, 2000)
        };
        let record = publisher.build_source_record(file_hash, [0u8; 32], 1, "fw.mkv", contact);
        let (_rid, proxy) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(!commit_inbound_proxy(
            &mut buddy,
            &proxy,
            addr(143, 4672),
            publisher.local_noise_pub,
            2000
        ));
        assert!(buddy
            .local_records(&record.keyword_hash, &[], &messages::ValueConstraints::default())
            .is_empty());
    }

    /// A held publisher whose move is refused over the caps is refused like a
    /// newcomer would be from there: acking it while its callbacks went to
    /// the address it left would keep it on a buddy that cannot reach it.
    #[test]
    fn a_held_publisher_refused_a_move_is_refused_its_proxy_stores() {
        let mut publisher = dht(148);
        let mut buddy = dht(149);
        let publisher_id = publisher.local_id;
        let held = addr(148, 4672);
        let crowded = SocketAddr::from(([203, 0, 113, 9], 4672));
        let proxy_for = |publisher: &mut EmberDht, buddy: &mut EmberDht, file_hash: [u8; 16]| {
            let contact = SourceContact {
                callback_token: Some(publisher.callback_token(&file_hash)),
                ..firewalled_for_buddy(148, publisher, buddy, 2000)
            };
            let record = publisher.build_source_record(file_hash, [0u8; 32], 1, "fw.mkv", contact);
            publisher
                .build_proxy_store(record.keyword_hash, record.data.clone(), record.signature)
                .1
        };
        let proxy = proxy_for(&mut publisher, &mut buddy, [0x71; 16]);
        assert!(commit_inbound_proxy(&mut buddy, &proxy, held, publisher.local_noise_pub, 2000));
        let seen = buddy.callback_clients[&publisher_id].last_seen;

        let now = Instant::now();
        for i in 0..MAX_CALLBACK_CLIENTS_PER_ADDR {
            let id = EmberNodeId([i as u8, 0x48, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            buddy.remember_callback_client(id, crowded, [1; 32], [7; 16], Some([9; 16]), now);
        }
        assert!(!buddy.admits_callback_client(publisher_id, crowded, now));
        let proxy = proxy_for(&mut publisher, &mut buddy, [0x72; 16]);
        assert!(
            !commit_inbound_proxy(&mut buddy, &proxy, crowded, publisher.local_noise_pub, 2001),
            "refused, so it moves to another buddy"
        );
        let client = &buddy.callback_clients[&publisher_id];
        assert_eq!(client.addr, held);
        assert_eq!(client.last_seen, seen, "and the refused address keeps nothing alive");
        assert!(!client.files.contains_key(&[0x72; 16]));

        let proxy = proxy_for(&mut publisher, &mut buddy, [0x73; 16]);
        assert!(
            commit_inbound_proxy(&mut buddy, &proxy, held, publisher.local_noise_pub, 2002),
            "from where it is held it is still served"
        );
    }

    /// A firewalled publisher fans a whole publish tick at one buddy before
    /// reading a single reply, and the buddy admits only the *first*
    /// `MAX_PROXY_FORWARDS_PER_SENDER` of them. So the earliest asks are the
    /// ones whose ACK actually arrives, and they must still be matchable after
    /// the rest of the tick has been recorded — otherwise the ACK unlocks
    /// nothing, the held record never reaches the overlay, and a LowID node
    /// publishes no Ember sources at all.
    #[test]
    fn a_full_tick_of_proxy_asks_keeps_the_ones_the_buddy_will_ack() {
        let mut publisher = dht(120);
        let mut buddy = dht(121);
        let buddy_id = buddy.local_id();
        let now = Instant::now();

        // The ask table has to survive one tick's worth of fan-out, which is
        // what `ember_source_files_per_tick` is allowed to select.
        let per_tick = 256usize;
        assert!(
            MAX_PENDING_PROXY_ASKS_PER_BUDDY >= per_tick,
            "the ask table must cover a whole publish tick's fan-out"
        );

        let mut first_file = [0u8; 16];
        first_file[0] = 1;
        for i in 0..per_tick {
            let mut file = [0u8; 16];
            file[0] = (i % 251) as u8;
            file[1] = (i / 251) as u8;
            if i == 0 {
                first_file = file;
            }
            publisher.note_proxy_store_sent(buddy_id, i as u32, file, now);
        }

        // The buddy ACKs request id 0 — it accepted the first ask it saw.
        let ack = buddy.build_proxy_store_ack_frame(0, [0xABu8; 16]);
        let on_ack = publisher.handle_message(&ack, addr(121, 4672), buddy.local_noise_pub, 3000);
        assert!(
            on_ack.proxy_store_ack.is_some(),
            "the first ask of a tick must still be ACK-able after the tick is recorded"
        );

        // And that ACK is what grants connect-back for that file.
        let token = publisher.callback_token(&first_file);
        let (_rid, callback) = buddy.build_callback(
            first_file,
            Ipv4Addr::new(8, 8, 8, 8),
            4662,
            0,
            [0u8; 16],
            token,
        );
        let on_cb = publisher.handle_message(&callback, addr(121, 4672), buddy.local_noise_pub, 3001);
        assert!(
            on_cb.callback_connect.is_some(),
            "the ACKed file must be reachable by CALLBACK"
        );
    }

    #[test]
    fn callback_requires_matching_proxy_store_ack() {
        let mut publisher = dht(97);
        let mut buddy = dht(98);
        let searcher_ip = Ipv4Addr::new(8, 8, 8, 8);
        let key = [0xABu8; 16];
        let file_hash = [3u8; 16];
        let token = publisher.callback_token(&file_hash);
        let (rid, _proxy) = publisher.build_proxy_store(key, vec![0u8; 8], [0u8; 64]);
        let (_cb_rid, callback) =
            buddy.build_callback(file_hash, searcher_ip, 4662, 0, [0u8; 16], token);
        let buddy_addr = addr(98, 4672);
        let buddy_noise = buddy.local_noise_pub;

        // Sent but never ACKed: the buddy we transmitted to cannot aim us.
        publisher.note_proxy_store_sent(buddy.local_id(), rid, file_hash, Instant::now());
        let on_sent = publisher.handle_message(&callback, buddy_addr, buddy_noise, 2000);
        assert!(
            on_sent.callback_connect.is_none(),
            "CALLBACK before PROXY_STORE_ACK must be dropped"
        );

        // ACK that does not echo the request id we sent is ignored.
        let wrong_ack = buddy.build_proxy_store_ack_frame(rid.wrapping_add(1), key);
        let on_wrong = publisher.handle_message(&wrong_ack, buddy_addr, buddy_noise, 2001);
        assert!(on_wrong.proxy_store_ack.is_none());
        let on_after_wrong = publisher.handle_message(&callback, buddy_addr, buddy_noise, 2002);
        assert!(on_after_wrong.callback_connect.is_none());

        // Matching ACK unlocks CALLBACK from that buddy for this file+token.
        let ack = buddy.build_proxy_store_ack_frame(rid, key);
        let on_ack = publisher.handle_message(&ack, buddy_addr, buddy_noise, 2003);
        assert!(on_ack.proxy_store_ack.is_some());
        let on_ok = publisher.handle_message(&callback, buddy_addr, buddy_noise, 2004);
        assert!(on_ok.callback_connect.is_some());

        let (_rid, wrong_token) = buddy.build_callback(
            file_hash,
            searcher_ip,
            4662,
            0,
            [0u8; 16],
            [0xFFu8; 16],
        );
        let on_bad_token =
            publisher.handle_message(&wrong_token, buddy_addr, buddy_noise, 2005);
        assert!(
            on_bad_token.callback_connect.is_none(),
            "CALLBACK with a token we did not publish must be dropped"
        );

        let other_hash = [4u8; 16];
        let other_token = publisher.callback_token(&other_hash);
        let (_rid, other_file) =
            buddy.build_callback(other_hash, searcher_ip, 4662, 0, [0u8; 16], other_token);
        let on_other = publisher.handle_message(&other_file, buddy_addr, buddy_noise, 2006);
        assert!(
            on_other.callback_connect.is_none(),
            "CALLBACK for a file we did not PROXY_STORE to this buddy must be dropped"
        );
    }

    #[test]
    fn unsolicited_proxy_store_ack_does_not_unlock_callback() {
        let mut publisher = dht(99);
        let mut stranger = dht(100);
        let searcher_ip = Ipv4Addr::new(8, 8, 4, 4);
        let ack = stranger.build_proxy_store_ack_frame(7, [0x11u8; 16]);
        let on_ack =
            publisher.handle_message(&ack, addr(100, 4672), [0xFFu8; 32], 2000);
        assert!(on_ack.proxy_store_ack.is_none());
        let (_rid, callback) =
            stranger.build_callback([4u8; 16], searcher_ip, 4662, 0, [0u8; 16], [0x66u8; 16]);
        let on_cb =
            publisher.handle_message(&callback, addr(100, 4672), [0xFFu8; 32], 2001);
        assert!(on_cb.callback_connect.is_none());
    }

    /// Connect-backs are charged to the searcher, not the buddy: one reader
    /// of our public source record asking over and over takes its own
    /// share, and every other searcher through the same buddy still gets in.
    #[test]
    fn one_searcher_cannot_spend_a_buddys_callbacks() {
        let mut publisher = dht(101);
        let buddy = dht(102).local_id();
        let now = Instant::now();
        let flooder = Ipv4Addr::new(203, 0, 113, 9);
        let admitted = (0..10).filter(|_| publisher.accept_callback_connect(buddy, flooder, now)).count();
        assert_eq!(admitted, MAX_CALLBACK_CONNECTS_PER_SEARCHER);
        let neighbours = (10..20u8)
            .filter(|n| publisher.accept_callback_connect(buddy, Ipv4Addr::new(203, 0, 113, *n), now))
            .count();
        assert_eq!(
            admitted + neighbours,
            MAX_CALLBACK_CONNECTS_PER_SEARCHER_SUBNET,
            "one /24 takes its share and no more"
        );
        assert!(
            publisher.accept_callback_connect(buddy, Ipv4Addr::new(198, 51, 100, 7), now),
            "a searcher elsewhere still gets through the same buddy"
        );
    }

    /// Neither a searcher's own port claim nor the address a buddy's
    /// `CALLBACK` names can aim a connect-back below 1024: not bounced by the
    /// buddy, not dialled by the publisher.
    #[test]
    fn connect_backs_never_go_to_a_well_known_port() {
        for (port, ok) in [(0u16, false), (80, false), (445, false), (1023, false), (1024, true), (4662, true)] {
            assert_eq!(EmberDht::callback_dest_ok(Ipv4Addr::new(8, 8, 8, 8), port), ok, "port {port}");
        }

        let mut publisher = dht(155);
        let mut buddy = dht(156);
        let mut searcher = dht(157);
        let pub_addr = addr(155, 4672);
        let searcher_addr = SocketAddr::from(([8, 8, 8, 8], 4662));
        let file_hash = [0x6B; 16];
        let token = publisher.callback_token(&file_hash);
        let contact = SourceContact {
            callback_token: Some(token),
            ..firewalled_for_buddy(155, &mut publisher, &mut buddy, 2000)
        };
        let record = publisher.build_source_record(file_hash, [0u8; 32], 1, "fw.mkv", contact);
        let (proxy_rid, proxy) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(commit_inbound_proxy(&mut buddy, &proxy, pub_addr, publisher.local_noise_pub, 2000));

        let ask = |searcher: &mut EmberDht, port: u16| {
            searcher.build_callback_req(publisher.local_id(), file_hash, port, 0, [0x11; 16], token).1
        };
        let low = ask(&mut searcher, 445);
        assert!(buddy.handle_message(&low, searcher_addr, searcher.local_noise_pub, 2001).callback_forward.is_none());
        let high = ask(&mut searcher, 4662);
        assert!(buddy.handle_message(&high, searcher_addr, searcher.local_noise_pub, 2002).callback_forward.is_some());

        publisher.note_proxy_store_sent(buddy.local_id(), proxy_rid, file_hash, Instant::now());
        let ack = buddy.build_proxy_store_ack_frame(proxy_rid, record.keyword_hash);
        assert!(publisher.handle_message(&ack, addr(156, 4672), buddy.local_noise_pub, 2003).proxy_store_ack.is_some());
        let (_rid, aimed) = buddy.build_callback(file_hash, Ipv4Addr::new(8, 8, 8, 8), 445, 0, [0; 16], token);
        let on_pub = publisher.handle_message(&aimed, addr(156, 4672), buddy.local_noise_pub, 2004);
        assert!(on_pub.callback_connect.is_none(), "a buddy cannot aim us at port 445");
        let (_rid, fair) = buddy.build_callback(file_hash, Ipv4Addr::new(8, 8, 8, 8), 4662, 0, [0; 16], token);
        let on_pub = publisher.handle_message(&fair, addr(156, 4672), buddy.local_noise_pub, 2005);
        assert!(on_pub.callback_connect.is_some());
    }

    /// Addresses in one block are cheap to hold together, so a /24 holds only a
    /// share of the proxy forwards in flight, however many of its addresses
    /// ask, and a block elsewhere still gets in.
    #[test]
    fn one_subnet_holds_only_a_share_of_the_proxy_forwards() {
        let mut buddy = dht(158);
        let now = Instant::now();
        let mut admitted = 0;
        for host in 1..=4u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, host));
            for i in 0..MAX_PROXY_FORWARDS_PER_SENDER as u8 {
                let id = EmberNodeId([host, i, 0x58, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                admitted += usize::from(buddy.accept_proxy_forward(id, ip, now));
            }
        }
        assert_eq!(admitted, MAX_PROXY_FORWARDS_PER_SUBNET);
        let elsewhere = IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1));
        assert!(buddy.accept_proxy_forward(EmberNodeId([0xEE; 16]), elsewhere, now));
    }

    /// Storers give what a buddy relays a larger allowance than one host's, so
    /// a block of addresses gets no more publishers of one file proxied through
    /// a buddy than storers take from one host directly: minting identities and
    /// asking buddy after buddy no longer fills a popular file's source key.
    #[test]
    fn one_subnet_gets_few_publishers_of_one_file_proxied() {
        let mut buddy = dht(159);
        let cap = buddy.routing.scale().max_sources_per_ip();
        let file_hash = [0x5E; 16];
        let proxy = |seed: u8, buddy: &mut EmberDht, from: SocketAddr| {
            let mut publisher = dht(seed);
            assert!(endorse_from(&mut publisher, buddy, from, 2000));
            let contact = firewalled_for_buddy(seed, &mut publisher, buddy, 2000);
            let record = publisher.build_source_record(file_hash, [0u8; 32], 1, "pop.mkv", contact);
            let (_rid, frame) =
                publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
            commit_inbound_proxy(buddy, &frame, from, publisher.local_noise_pub, 2000)
        };
        let accepted = (0..cap as u8 + 4)
            .filter(|&i| proxy(160 + i, &mut buddy, SocketAddr::from(([203, 0, 113, i + 1], 4672))))
            .count();
        assert_eq!(accepted, cap);
        assert!(
            proxy(160, &mut buddy, SocketAddr::from(([203, 0, 113, 1], 4672))),
            "one already held is not counted against itself"
        );
        assert!(
            proxy(200, &mut buddy, SocketAddr::from(([198, 51, 100, 1], 4672))),
            "a publisher elsewhere still gets in"
        );
    }

    /// A trailer without a callback token names us for searchers none of whom
    /// we could bounce, so it is not worth a fan-out or a replica.
    #[test]
    fn a_record_no_searcher_could_be_bounced_for_is_not_proxied() {
        let mut publisher = dht(161);
        let mut buddy = dht(162);
        let contact = SourceContact {
            callback_token: None,
            ..firewalled_for_buddy(161, &mut publisher, &mut buddy, 2000)
        };
        let record = publisher.build_source_record([0x62; 16], [0u8; 32], 1, "fw.mkv", contact);
        let (_rid, proxy) =
            publisher.build_proxy_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(!commit_inbound_proxy(&mut buddy, &proxy, addr(161, 4672), publisher.local_noise_pub, 2000));
        assert!(buddy
            .local_records(&record.keyword_hash, &[], &messages::ValueConstraints::default())
            .is_empty());
    }

    /// One address, and one /24, may have us endorse ourselves to only so many
    /// identities within an endorsement's life; one already endorsed is
    /// endorsed again, and a block elsewhere is untouched.
    #[test]
    fn one_address_gets_few_identities_endorsed() {
        let mut buddy = dht(163);
        let host = SocketAddr::from(([198, 51, 100, 9], 4672));
        let endorsed = (0..MAX_ENDORSED_PER_ADDR as u8 + 2)
            .filter(|&i| endorse_from(&mut dht(i.wrapping_add(10)), &mut buddy, host, 2000))
            .count();
        assert_eq!(endorsed, MAX_ENDORSED_PER_ADDR, "over the wire, as a publisher asks");

        let mut fresh = dht(164);
        let now = Instant::now();
        let id = |i: usize| EmberNodeId([i as u8, 0x63, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for i in 0..MAX_ENDORSED_PER_SUBNET {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 101, (i / MAX_ENDORSED_PER_ADDR) as u8 + 1));
            assert!(fresh.admit_endorsement(id(i), ip, now));
        }
        let same_block = IpAddr::V4(Ipv4Addr::new(198, 51, 101, 250));
        let newcomer = EmberNodeId([0xCE; 16]);
        assert!(!fresh.admit_endorsement(newcomer, same_block, now));
        assert!(fresh.admit_endorsement(id(0), IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1)), now));
        assert!(fresh.admit_endorsement(newcomer, IpAddr::V4(Ipv4Addr::new(198, 51, 102, 1)), now));
        let lapsed = now + Duration::from_secs(BUDDY_ENDORSEMENT_TTL_SECS as u64);
        assert!(fresh.admit_endorsement(EmberNodeId([0xCF; 16]), same_block, lapsed));
    }

    #[test]
    fn find_value_without_record_returns_closest_nodes() {
        let mut a = dht(30);
        let mut b = dht(31);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(30, 4672);
        let b_addr = addr(31, 4672);

        // Seed B with a contact C so it has a fallback to return.
        let c = dht(32);
        let c_contact = EmberContact {
            node_id: c.local_id(),
            addr: addr(32, 4672),
            noise_pub: [0xCC; 32],
            ed25519_pub: c.ed25519_public_key(),
            last_seen: 500,
            failed_queries: 0,
        };
        assert!(b.add_contact(c_contact));

        // A asks for a key B does not hold.
        let (find_rid, find_bytes) = a.build_find_value_page_one(vec![[0x55u8; 16]]);
        let on_b = b.handle_message(&find_bytes, a_addr, a_noise, 1000);
        assert!(on_b.find_value_received);
        assert_eq!(on_b.responses.len(), 1, "B falls back to FOUND_NODE");

        // A receives FOUND_NODE (not FOUND_VALUE) with C in it.
        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1001);
        assert!(on_a.found_value.is_none(), "no value should be returned");
        let (got_rid, contacts) = on_a.found_node.expect("A should get FOUND_NODE fallback");
        assert_eq!(got_rid, find_rid);
        assert!(contacts.iter().any(|x| x.node_id == c.local_id()));
    }

    #[test]
    fn store_rejects_key_content_mismatch() {
        let mut a = dht(40);
        let mut b = dht(41);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(40, 4672);

        let record = a.build_keyword_record("debian", [1u8; 16], [0u8; 32], 10, "d.iso");
        // Claim a key that does not match the record's content key.
        let bogus_key = [0xEE; 16];
        let (_rid, store_bytes) = a.build_store(bogus_key, record.data.clone(), record.signature);
        let on_b = b.handle_message(&store_bytes, a_addr, a_noise, 1000);
        assert!(!on_b.stored_record, "key/content mismatch must be rejected");
        assert!(on_b.responses.is_empty(), "no STORE_ACK on rejection");
        assert_eq!(b.store_stats(), (0, 0));
    }

    /// A ping exchange teaches each side what the other can decode, which is
    /// the piece that lets a future wire change be sent per peer instead of on
    /// a flag day.
    #[test]
    fn a_ping_exchange_teaches_both_sides_what_the_other_can_decode() {
        let mut a = dht(60);
        let mut b = dht(61);
        let a_noise = a.local_noise_pub;
        let b_noise = b.local_noise_pub;
        let a_addr = addr(60, 4672);
        let b_addr = addr(61, 4672);

        let (_rid, ping) = a.build_ping();
        let on_b = b.handle_message(&ping, a_addr, a_noise, 1000);
        assert!(on_b.ping_received);
        assert_eq!(
            b.peer_accepts_version(&a.local_id(), super::super::EMBER_DHT_VERSION),
            Some(true),
            "B learned A's range from the PING"
        );

        let on_a = a.handle_message(&on_b.responses[0], b_addr, b_noise, 1001);
        assert!(on_a.pong_received);
        assert_eq!(
            a.peer_accepts_version(&b.local_id(), super::super::EMBER_DHT_VERSION),
            Some(true),
            "and A learned B's from the PONG"
        );

        // The number that decides whether a bump is safe is how many peers have
        // answered this question at all.
        assert_eq!(a.peers_advertising_versions(), 1);
        assert_eq!(b.peers_advertising_versions(), 1);
    }

    /// A version we have not been told about is unknown, not permitted. The
    /// caller has to be able to tell "said no" from "never said", because
    /// treating silence as yes is exactly the flag day this replaces.
    #[test]
    fn a_peer_that_never_advertised_is_unknown_rather_than_willing() {
        let a = dht(62);
        let stranger = dht(63);
        assert_eq!(
            a.peer_accepts_version(&stranger.local_id(), super::super::EMBER_DHT_VERSION),
            None
        );
        assert_eq!(a.peers_advertising_versions(), 0);
    }

    /// The map is fed by inbound frames, so it follows the routing table rather
    /// than growing beside it: a peer that leaves the table is forgotten, and
    /// one ping relearns it if it comes back.
    #[test]
    fn advertised_ranges_are_forgotten_once_the_peer_leaves_the_table() {
        let mut a = dht(64);
        let mut b = dht(65);
        let b_addr = addr(65, 4672);

        let (_rid, ping) = b.build_ping();
        a.handle_message(&ping, b_addr, b.local_noise_pub, 1000);
        assert_eq!(a.peers_advertising_versions(), 1);
        assert_eq!(
            a.prune_peer_versions(),
            0,
            "a peer still in the table keeps its range"
        );

        a.routing.remove_contact(&b.local_id());
        assert_eq!(a.prune_peer_versions(), 1);
        assert_eq!(a.peers_advertising_versions(), 0);
    }

    /// A sender the table refused is not a peer we track, so its range is not
    /// recorded. Recording every decoded PING let a peer rotating identities
    /// hold the map full between prunes, refusing the ranges of peers we do
    /// hold.
    #[test]
    fn a_sender_the_table_refused_leaves_no_range_behind() {
        let mut a = EmberDht::new([66; 32], [66; 32], true);
        let mut b = dht(67);
        let lan = SocketAddr::from(([192, 168, 1, 67], 4672));

        let (_rid, ping) = b.build_ping();
        let on_a = a.handle_message(&ping, lan, b.local_noise_pub, 1000);
        assert!(on_a.ping_received, "the PING is still answered");
        assert!(a.contact_for(&b.local_id()).is_none(), "block_private refused the sender");
        assert_eq!(a.peers_advertising_versions(), 0);
    }

    /// The table holds peers in its replacement caches as well as its buckets,
    /// and the cap on the map is sized for both. Pruning against bucket
    /// residents alone forgot every cached peer's range on each tick.
    #[test]
    fn a_cached_peer_keeps_its_advertised_range() {
        let mut a = dht(68);
        let mut b = dht(69);
        let local = a.local_id();
        let bucket = local.bucket_index(&b.local_id()).expect("a bucket");
        for i in 1..=K_BUCKET_SIZE as u8 {
            let mut id = b.local_id().0;
            id[15] ^= i;
            assert_eq!(local.bucket_index(&EmberNodeId(id)), Some(bucket));
            assert!(a.add_contact(EmberContact {
                node_id: EmberNodeId(id),
                addr: SocketAddr::from(([80, 1, i, 1], 4672)),
                noise_pub: [i; 32],
                ed25519_pub: [i; 32],
                last_seen: 900,
                failed_queries: 0,
            }));
        }

        let (_rid, ping) = b.build_ping();
        let on_a = a.handle_message(&ping, addr(69, 4672), b.local_noise_pub, 1000);
        assert!(!on_a.ping_oldest.is_empty(), "the full bucket parks B in its cache");
        assert!(
            !a.contacts().iter().any(|c| c.node_id == b.local_id()),
            "B holds no bucket slot"
        );
        assert_eq!(a.peers_advertising_versions(), 1, "a cached peer is held");
        assert_eq!(a.prune_peer_versions(), 0);
        assert_eq!(a.peers_advertising_versions(), 1);
    }

    /// The measurement the keyword half of that rule stops at. A storer cannot
    /// refuse a key it cannot recompute, but it can recompute the *name* and say
    /// whether the key is one of the words in it — and a publisher that derived
    /// its key honestly always answers yes.
    #[test]
    fn a_keyword_key_derived_from_its_own_name_is_not_counted_as_aimed() {
        let mut a = dht(42);
        let mut b = dht(43);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(42, 4672);

        // "debian" is exactly what this tokenizer takes from the name: the "12"
        // is under the length floor and "iso" is a trailing three-character
        // extension, so the word the publisher filed under is the only one left.
        let record = a.build_keyword_record("debian", [1u8; 16], [0u8; 32], 10, "debian-12.iso");
        let (_rid, store_bytes) = a.build_store(record.keyword_hash, record.data, record.signature);
        let on_b = b.handle_message(&store_bytes, a_addr, a_noise, 1000);

        assert!(on_b.stored_record, "an honestly keyed record is still stored");
        assert_eq!(
            b.keyword_key_off_name(),
            0,
            "a key the record's own name hashes to is not aiming"
        );
    }

    /// The other side of it: nothing in the name hashes to the key, so the
    /// publisher chose the key rather than deriving it — which for the eviction
    /// rankers is a choice of which of our records to displace. Counted and
    /// stored, never refused, because refusing would tie a record's validity to
    /// our tokenizer.
    #[test]
    fn a_keyword_key_no_word_of_its_name_hashes_to_is_counted_but_still_stored() {
        let mut a = dht(44);
        let mut b = dht(45);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(44, 4672);

        let record = a.build_keyword_record("debian", [2u8; 16], [0u8; 32], 10, "ubuntu-24.iso");
        let (_rid, store_bytes) = a.build_store(record.keyword_hash, record.data, record.signature);
        let on_b = b.handle_message(&store_bytes, a_addr, a_noise, 1000);

        assert!(
            on_b.stored_record,
            "the count is a measurement, so the record must still be accepted"
        );
        assert_eq!(b.keyword_key_off_name(), 1);

        // A retransmit of the same signed bytes is the same attempt. The replay
        // collapse sits above the count for exactly this reason: without it a
        // storm would read as a publisher aiming thousands of times.
        let on_b_again = b.handle_message(&store_bytes, a_addr, a_noise, 1001);
        assert!(
            on_b_again.store_replay_rejected,
            "the identical signature is a replay"
        );
        assert_eq!(
            b.keyword_key_off_name(),
            1,
            "a replay is not a second attempt"
        );
    }

    /// A feed head is a type this build knows: stored under its own key, not
    /// counted as unknown, and refused under any other.
    #[test]
    fn a_feed_head_is_stored_under_its_key_and_refused_elsewhere() {
        let mut a = dht(57);
        let mut b = dht(58);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(57, 4672);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[57u8; 32]);
        let head = crate::network::ember::feed::FeedHead {
            sequence: 1,
            list_ed2k_hash: [1; 16],
            list_size: 100,
            list_blake3: [2; 32],
            item_count: 1,
            total_size: 0,
            title: "Feed".into(),
            description: String::new(),
            deleted: false,
        };
        let record = SignedRecord::feed_head_record(&[5u8; 16], &head, &sk, chrono::Utc::now().timestamp()).unwrap();
        let (_rid, frame) = a.build_store(record.keyword_hash, record.data.clone(), record.signature);
        assert!(b.handle_message(&frame, a_addr, a_noise, 1000).stored_record);
        assert_eq!(b.unknown_record_types_stored(), 0);

        let mut wrong_key = record.keyword_hash;
        wrong_key[0] ^= 1;
        let (_rid, frame) = a.build_store(wrong_key, record.data, record.signature);
        assert!(!b.handle_message(&frame, a_addr, a_noise, 1001).stored_record);

        // Its listing is a known type too, kept under its index shard.
        let listing =
            SignedRecord::feed_listing_record(&[5u8; 16], &head, false, &sk, chrono::Utc::now().timestamp()).unwrap();
        let (_rid, frame) = a.build_store(listing.keyword_hash, listing.data.clone(), listing.signature);
        assert!(b.handle_message(&frame, a_addr, a_noise, 1002).stored_record);
        assert_eq!(b.unknown_record_types_stored(), 0);
        let mut wrong_shard = listing.keyword_hash;
        wrong_shard[0] ^= 1;
        let (_rid, frame) = a.build_store(wrong_shard, listing.data, listing.signature);
        assert!(!b.handle_message(&frame, a_addr, a_noise, 1003).stored_record);
    }

    /// A type byte this build does not know is stored, not refused — refusing
    /// would make every new record type a wire break against older storers —
    /// but it escapes every type-specific rule, so it is counted.
    #[test]
    fn a_record_of_an_unknown_type_is_stored_and_counted() {
        let mut a = dht(47);
        let mut b = dht(48);
        let a_noise = a.local_noise_pub;
        let a_addr = addr(47, 4672);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[47u8; 32]);

        let base = SignedRecord::keyword("debian", [3u8; 16], [0u8; 32], 10, "debian-12.iso", &sk);
        let mut data = base.data.clone();
        data[0] = 0x7E;
        let signature = crypto::sign(&sk, &data);
        let (_rid, frame) = a.build_store(base.keyword_hash, data, signature);
        assert!(
            b.handle_message(&frame, a_addr, a_noise, 1000).stored_record,
            "an unknown type is held, not refused"
        );
        assert_eq!(b.unknown_record_types_stored(), 1);

        assert!(b.handle_message(&frame, a_addr, a_noise, 1001).store_replay_rejected);
        assert_eq!(b.unknown_record_types_stored(), 1, "a replay is not a second record");

        let known = SignedRecord::keyword("debian", [4u8; 16], [0u8; 32], 10, "debian-12.iso", &sk);
        let (_rid, frame) = a.build_store(known.keyword_hash, known.data, known.signature);
        assert!(b.handle_message(&frame, a_addr, a_noise, 1002).stored_record);
        assert_eq!(b.unknown_record_types_stored(), 1, "a keyword record is not counted");
    }

    #[test]
    fn random_target_lands_in_requested_bucket() {
        let d = dht(55);
        let local = d.local_id();
        // Every bucket index must produce a target whose XOR distance from
        // us has its leading bit exactly at that index.
        for bucket in [0usize, 1, 63, 119, 120, 126, 127] {
            for _ in 0..16 {
                let target = d.random_target_in_bucket(bucket);
                assert_ne!(target, local, "target must differ from us");
                assert_eq!(
                    local.bucket_index(&target),
                    Some(bucket),
                    "target for bucket {bucket} landed in the wrong bucket"
                );
            }
        }
    }

    #[test]
    fn tampered_frame_is_rejected_and_teaches_nothing() {
        let mut a = dht(3);
        let mut b = dht(4);
        let (_rid, mut ping_bytes) = a.build_ping();

        // Flip a byte inside the signed region (the request id).
        ping_bytes[3] ^= 0xFF;

        let on_b = b.handle_message(&ping_bytes, addr(3, 4672), a.local_noise_pub, 1000);
        assert!(on_b.error.is_some(), "signature check must fail");
        assert!(!on_b.ping_received);
        assert!(on_b.responses.is_empty());
        assert_eq!(
            b.contact_count(),
            0,
            "a forged frame must not seed the table"
        );
    }

    #[test]
    fn manual_add_contact_seeds_table() {
        let mut a = dht(5);
        let peer = dht(6);
        let contact = EmberContact {
            node_id: peer.local_id(),
            addr: addr(6, 4672),
            noise_pub: [0xCC; 32],
            ed25519_pub: peer.ed25519_public_key(),
            last_seen: 1000,
            failed_queries: 0,
        };
        assert!(a.add_contact(contact));
        assert_eq!(a.contact_count(), 1);
    }
}
