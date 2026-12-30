//! `NetworkState`, the network task's mutable state, and the pending-request
//! structs it holds.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;

/// Returned by the network task when an outgoing Ember ping has been
/// scheduled. The Tauri command awaits the `pong_rx` oneshot with a
/// timeout to convert this into a final `EmberPingResult`.
///
/// Compiled out of release alongside `ember_ping_peer`, like its
/// `EmberDht*Pending` siblings below.
#[cfg(debug_assertions)]
#[derive(Debug)]
pub struct EmberPingPending {
    pub pong_rx: oneshot::Receiver<std::time::Duration>,
}

/// Returned by the network task when an outgoing Ember DHT `FIND_NODE`
/// has been scheduled. The Tauri command awaits `contacts_rx` with a
/// timeout; the waiter resolves with the contacts the peer returned.
#[cfg(debug_assertions)]
#[derive(Debug)]
pub struct EmberDhtFindPending {
    pub contacts_rx: oneshot::Receiver<Vec<EmberDhtContactInfo>>,
}

/// Returned by the network task when an iterative lookup has started.
/// The Tauri command awaits `contacts_rx` with a timeout; the waiter
/// resolves with the closest contacts that responded once the multi-hop
/// search converges.
#[cfg(debug_assertions)]
#[derive(Debug)]
pub struct EmberDhtLookupPending {
    pub contacts_rx: oneshot::Receiver<Vec<EmberDhtContactInfo>>,
}

/// Returned by the network task when a keyword publish has started. The
/// Tauri command awaits `result_rx` with a timeout; the waiter resolves
/// once every targeted node has acked, failed, or timed out.
#[derive(Debug)]
pub struct EmberPublishPending {
    /// The DHT key (hex) the record was published under, so the caller
    /// can later `FIND_VALUE` the same key. Only the harness publish
    /// command reads this; production channel publishes wait on
    /// `result_rx` alone.
    #[cfg(debug_assertions)]
    pub key: String,
    pub result_rx: oneshot::Receiver<EmberPublishResult>,
}

/// Outcome of a publish: how many of the targeted nodes stored the record.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EmberPublishResult {
    /// Nodes that acknowledged storing the record.
    pub stored_on: usize,
    /// Nodes the publish meant to store the record on.
    pub targets: usize,
    /// STOREs handed to the transport, sent or queued behind a handshake.
    /// An ack lost on the way back leaves `stored_on` short of what was
    /// stored, so only 0 here means no node can hold the record.
    pub sent: usize,
}

/// Tally of work kicked off by one Ember DHT maintenance cycle (slice 6).
/// The pings and refreshes resolve asynchronously afterwards (their
/// effects show up in the diagnostics counters and contact eviction); this
/// is the immediate "what did the cycle initiate" summary.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct EmberMaintenanceResult {
    /// Buckets for which a random-target refresh lookup was launched.
    pub buckets_refreshed: usize,
    /// Liveness `PING`s sent to stale contacts.
    pub liveness_pings_sent: usize,
    /// Locally-stored records re-published to the closest nodes.
    pub records_republished: usize,
    /// Records due for replication at the start of this cycle.
    pub republish_due: usize,
    /// How many of those the per-cycle budget selected.
    pub republish_selected: usize,
    /// Selected records the batch queue refused, put back on the schedule.
    pub republish_rearmed: usize,
    /// `ANNOUNCE_PEER` contact-list exchanges started this cycle.
    pub announces_sent: usize,
    /// KAD-bridge bootstrap `PING`s sent to KAD-learned Ember peers (slice
    /// 13). Non-zero only while the table is still sparse.
    pub kad_bridge_pings_sent: usize,
    /// Friend sessions asked for their Ember DHT contacts. Like the bridge,
    /// non-zero only while the table is short of a working set.
    pub friend_contact_asks: usize,
    /// Friends asked to meet over UDP this cycle.
    pub friend_meets: usize,
}

/// Persisted peak of verified Ember DHT contacts, so a restart does not
/// erase the only number that answers "is this table growing?".
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct EmberVerifiedHighwater {
    /// Local calendar day `daily` belongs to (`YYYY-MM-DD`).
    #[serde(default)]
    pub(super) day: String,
    #[serde(default)]
    pub(super) daily: u32,
    #[serde(default)]
    pub(super) alltime: u32,
}

/// The external address our Ember source records are published under, what
/// they say of our TCP port, and the unix time either last changed.
///
/// Persisted because the publish stamps in known.met outlive the session: on
/// the next launch this says which of them still vouch for records naming the
/// right address. See [`hydrate_ember_publish_schedule`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct EmberSourceAddress {
    #[serde(default)]
    pub(super) ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub(super) since: i64,
    /// The TCP port those records name. `None` when not known, as in a file
    /// from before 1.9.5; not kept up while firewalled, when nobody dials it.
    #[serde(default)]
    pub(super) tcp_port: Option<u16>,
    /// Whether they say we are firewalled. `None` until there is a verdict.
    #[serde(default)]
    pub(super) firewalled: Option<bool>,
}

/// Returned by the network task when an iterative `FIND_VALUE` lookup has
/// started. The Tauri command awaits `answer_rx` with a timeout; the
/// waiter resolves with the verified records collected by the search.
#[derive(Debug)]
pub struct EmberValueLookupPending {
    pub search_id: u32,
    pub answer_rx: oneshot::Receiver<EmberValueAnswer>,
}

/// What a value lookup came to.
#[derive(Debug, Default)]
pub struct EmberValueAnswer {
    /// The verified record blobs it gathered.
    pub records: Vec<Vec<u8>>,
    /// Nodes that answered. A walk nobody answered — offline, or a routing
    /// table of contacts that have gone — finishes empty-handed whether or not
    /// the record exists, so a caller reading "nothing found" as "nothing
    /// there" checks this first.
    pub responded: usize,
    /// It ran to its end. One cancelled by a caller out of time hands over what
    /// it had gathered, which says nothing about what it had not.
    pub finished: bool,
    /// It read all its key holds (see `IterativeSearch::read_whole`).
    pub whole: bool,
}

pub(super) struct PendingDownload {
    pub(super) transfer_id: String,
    pub(super) file_hash: String,
    pub(super) file_name: String,
    pub(super) file_size: u64,
    pub(super) expected_aich: Option<String>,
    pub(super) control: Arc<TransferControl>,
    pub(super) search_count: u32,
    /// When sources were last searched for (`None` = due now). Monotonic: on
    /// the wall clock a step back held the next search for the length of the
    /// step.
    pub(super) last_search_at: Option<std::time::Instant>,
    /// Download priority: 0 = low, 1 = normal, 2 = high
    pub(super) priority: u32,
}

/// Pending `find_sources`/`find_notes` IPC response channel, paired with the
/// caller-generated `request_id` so `NetworkCommand::CancelSearch` can find
/// and tear down the underlying KAD search if the IPC caller times out.
pub(super) type PendingHelperSearchTx<T> = (u64, oneshot::Sender<T>);

/// Source record held until the named buddy ACKs `PROXY_STORE`, so overlay
/// `FIND_VALUE` cannot advertise a buddy that cannot bounce `CALLBACK_REQ`.
pub(super) struct EmberPendingProxyOverlay {
    pub(super) record: ember::dht::publish::SignedRecord,
    pub(super) reference: EmberRecordRef,
    pub(super) queued_at: std::time::Instant,
    /// The buddy the record's trailer names, kept as the file's once it acks.
    pub(super) names: super::ember_publishing::EmberRecordBuddy,
}

pub(super) const EMBER_PROXY_OVERLAY_TTL: std::time::Duration = std::time::Duration::from_secs(90);
pub(super) const MAX_EMBER_PENDING_PROXY_OVERLAY: usize = 256;

/// How long a client `OP_REASKFILEPING` waits for its answer before its
/// `pending_udp_reasks` entry counts as unanswered.
const UDP_REASK_ANSWER_SECS: i64 = 30;

/// A client UDP reask we await the answer to; see
/// [`NetworkState::pending_udp_reasks`].
#[derive(Debug, Clone, Copy)]
pub(super) struct PendingUdpReask {
    pub(super) file_hash: [u8; 16],
    pub(super) sent_at: std::time::Instant,
    /// Sent through the source's buddy (`OP_REASKCALLBACKUDP`).
    pub(super) relayed: bool,
}

/// Take the reask that an answer from `ip`:`port` is to, as the UDP port we
/// hold the source under and the file asked about.
///
/// A firewalled source answers a relayed reask from a NAT mapping it has just
/// opened, whose port need not be the one it advertised. eMule goes by the
/// address alone when one source is there (`GetDownloadClientByIP_UDP`,
/// DownloadQueue.cpp:1210-1234), for any reask. Here that is for a relayed one
/// only, still within its answer time and the only one out to that address: a
/// direct reask is answered from the port it went to, and anybody else behind
/// the same address could otherwise have us drop a source it is not.
pub(super) fn take_udp_reask(
    pending: &mut HashMap<(Ipv4Addr, u16), PendingUdpReask>,
    ip: Ipv4Addr,
    port: u16,
    now: std::time::Instant,
) -> Option<(u16, [u8; 16])> {
    if let Some(reask) = pending.remove(&(ip, port)) {
        return Some((port, reask.file_hash));
    }
    let mut at_ip = pending
        .iter()
        .filter(|((at, _), reask)| *at == ip && !udp_reask_unanswered(reask.sent_at, now))
        .map(|((_, port), reask)| (*port, reask.relayed));
    let (stored_port, relayed) = at_ip.next()?;
    if !relayed || at_ip.next().is_some() {
        return None;
    }
    pending
        .remove(&(ip, stored_port))
        .map(|reask| (stored_port, reask.file_hash))
}

/// Whether `key` still awaits the answer to a reask about another file.
///
/// The answers (`OP_REASKACK`, `OP_FILENOTFOUND`, `OP_QUEUEFULL`) name no
/// file, so a second reask to the same peer replaced the first one's entry and
/// the first answer was credited to the second file: a healthy source written
/// off for a file it still had, or one file's rank and part bitmap put on the
/// other's row. Leave the second reask due until this one is answered or
/// stale.
pub(super) fn udp_reask_awaits_other_file(
    pending: &HashMap<(Ipv4Addr, u16), PendingUdpReask>,
    key: (Ipv4Addr, u16),
    file_hash: &[u8; 16],
    now: std::time::Instant,
) -> bool {
    pending.get(&key).is_some_and(|reask| {
        reask.file_hash != *file_hash && !udp_reask_unanswered(reask.sent_at, now)
    })
}

/// Whether a reask sent at `sent_at` has gone unanswered for good.
pub(super) fn udp_reask_unanswered(sent_at: std::time::Instant, now: std::time::Instant) -> bool {
    now.saturating_duration_since(sent_at)
        >= std::time::Duration::from_secs(UDP_REASK_ANSWER_SECS as u64)
}

pub(super) struct NetworkState {
    pub(super) local_id: KadId,
    pub(super) user_hash: [u8; 16],
    pub(super) routing_table: RoutingTable,
    pub(super) search_manager: SearchManager,
    pub(super) publish_manager: PublishManager,
    pub(super) dht_store: DhtStore,
    pub(super) stats: NetworkStats,
    pub(super) pending_keyword_searches: HashMap<SearchId, PendingKeywordSearch>,
    /// Pending server TCP search: when we send OP_SEARCHREQUEST, store the results here
    /// until the server tick receives OP_SEARCHRESULT.
    pub(super) pending_server_search: Option<PendingServerSearch>,
    pub(super) active_search_request: Option<ActiveSearchRequest>,
    /// The latest search once it has finished, kept so Search More can
    /// continue it (`start_search_more`). Replaced by the next search and
    /// dropped when that one is cancelled.
    pub(super) finished_search: Option<ActiveSearchRequest>,
    /// eMule OP_QUERY_MORE_RESULT: when the next page of the current server
    /// search may be asked for. Set only when the server flagged more results;
    /// `None` means no page is owed.
    pub(super) server_search_more_due_at: Option<std::time::Instant>,
    pub(super) server_search_more_requests: u8,
    /// A second TCP search to send this server once the current one finishes,
    /// as `(request_id, wire expression)`. A related search has two different
    /// questions for the one connected server — the keyword query the user can
    /// see, and eMule's co-share request for the seed hashes — and a
    /// connection carries one search at a time. Lives here beside
    /// `server_search_more_due_at` because it is sent from the same place, by
    /// the same rule: never in the tick that delivered the first search's last
    /// page, but `SERVER_MORE_RESULTS_DELAY` after it (`server_followup_due_at`).
    pub(super) server_followup_search: Option<(u64, Vec<u8>)>,
    /// When the queued follow-up search may go out; set as the first search's
    /// last page is handled.
    pub(super) server_followup_due_at: Option<std::time::Instant>,
    /// Counter for throttling server keep-alive (sent every N poll ticks)
    pub(super) server_poll_count: u32,
    /// Counter for pending server search timeout (in poll ticks)
    pub(super) server_search_age: u32,
    /// Counter for pending server UDP search timeout (in poll ticks)
    pub(super) server_udp_search_age: u32,
    /// Throttled UDP global search queue: packets to send one-at-a-time at
    /// 750ms intervals (eMule UDPSEARCHSPEED = SEC2MS(3)/4).
    ///
    /// Each entry carries the `request_id` it was queued for. The queue drains
    /// over minutes at that rate, so "the search this belongs to is whatever is
    /// active when the packet finally goes out" is only true for as long as
    /// every teardown path remembers to clear it — and a server's reply is
    /// admitted on the strength of its IP being in `udp_search_sent_ips`, so
    /// getting that wrong puts answers to the previous query into the current
    /// tab. Carrying the id makes it a property of the packet instead.
    pub(super) udp_search_queue: VecDeque<(u64, Vec<u8>, std::net::SocketAddr)>,
    /// The server a global search last reached, so the next sweep starts
    /// after it (eMule `GetNextSearchServer` keeps its place the same way).
    pub(super) udp_sweep_last_sent: Option<std::net::SocketAddr>,
    /// Source searches tied to pending downloads (search_id -> (transfer_id, file_hash_md4)).
    /// File hash is carried alongside so the search-completion handler can build
    /// CallbackReqs / inject sources without re-reading `pending_downloads`, which
    /// gets consumed the moment `try_start_from_known` promotes a transfer to
    /// active (server returned sources first).
    pub(super) download_source_searches: HashMap<SearchId, (String, [u8; 16])>,
    /// Per-source-search cursor of how many of `search.results` have already
    /// been streamed into the download (search_id -> processed result count).
    /// KAD source searches stay alive for ~60s collecting results; rather than
    /// dumping everything into the download only at completion (which left a
    /// download visibly starved for up to a minute even when KAD answered
    /// within seconds), the `search_poll_timer` tick streams freshly-arrived
    /// reachable sources incrementally — eMule's `CSearch::ProcessResult`
    /// hands each source to the download the moment a node answers. Entries
    /// are pruned when their search leaves `download_source_searches`.
    pub(super) source_search_stream_cursor: HashMap<SearchId, usize>,
    /// Direct sources a KAD source search found before capacity eviction ended
    /// it: `(file_hash, ip, tcp_port, udp_port, user_hash, connect_options)`.
    /// The eviction path injects them into the download at once but cannot
    /// reach the source manager, so they are recorded as KAD finds on the next
    /// search-poll tick instead of reaching the Origin column unlabelled.
    pub(super) evicted_kad_sources: Vec<([u8; 16], Ipv4Addr, u16, u16, [u8; 16], u8)>,
    /// Downloads waiting for sources (transfer_id -> PendingDownload)
    pub(super) pending_downloads: HashMap<String, PendingDownload>,
    pub(super) data_dir: PathBuf,
    /// Serializes every known.met writer, including shutdown, so a timed-out
    /// periodic snapshot cannot rename over a newer authoritative save.
    pub(super) known_met_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// A change that should not wait for the periodic writer (a friends-only
    /// download completing): the catalog is saved right after the event, or
    /// as soon as a save already running finishes.
    pub(super) known_met_save_soon: bool,
    /// Commands answered once the known.met save that carries them lands.
    pub(super) catalog_commits: CatalogCommits,
    /// Reads of `ipfilter.dat` running or waiting off the loop.
    pub(super) ip_filter_loads: IpFilterLoads,
    /// Monotonic generation for async `server.met` writes (latest wins).
    pub(super) server_met_save_generation: Arc<std::sync::atomic::AtomicU64>,
    /// Serializes async `server.met` writers so a superseded snapshot cannot
    /// finish after a newer one and clobber it (generation check under lock).
    pub(super) server_met_save_lock: Arc<std::sync::Mutex<()>>,
    /// Same ownership rule for periodic/disconnect/shutdown nodes.dat writes.
    pub(super) nodes_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// The same rule for `nodes_ember.dat`, on its own lock: the periodic write
    /// is spawned from the arm that has just handed `nodes_save_lock` to the
    /// nodes.dat task, so sharing one would either stall the event loop or skip
    /// the ember save every tick.
    pub(super) ember_nodes_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// The same rule for the verified-contact high-water file. On Windows two
    /// atomic replaces of one file in flight at once can collide on the fixed
    /// replace-backup name, and an older snapshot must not land last.
    pub(super) ember_highwater_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// The same rule for `ember_source_address.json`.
    pub(super) ember_source_address_save_lock: Arc<tokio::sync::Mutex<()>>,
    pub(super) external_ip: Option<Ipv4Addr>,
    pub(super) external_udp_port: Option<u16>,
    /// STUN-over-TCP-confirmed public TCP port (probe from the listen port),
    /// once stability-confirmed by `apply_tcp_mapping_keepalive`. `None` when
    /// unconfirmed or STUN keep-alive is off/suspended — advertising then
    /// falls back to the configured listener port.
    pub(super) external_tcp_port: Option<u16>,
    /// `Some(port)` while UPnP holds a live inbound TCP forward. Outranks
    /// `external_tcp_port` in `advertised_tcp_port` — see that function.
    pub(super) upnp_tcp_port: Option<u16>,
    /// Live Hello / publish TCP port (updated by mapping keep-alive).
    pub(super) advertise_tcp_port: Arc<std::sync::atomic::AtomicU16>,
    /// Live Hello / publish UDP port (updated by mapping keep-alive).
    pub(super) advertise_udp_port: Arc<std::sync::atomic::AtomicU16>,
    pub(super) stun_keepalive_enabled: bool,
    /// Session auto-suspend when NAT is symmetric/open/unstable (Settings ports win).
    pub(super) stun_ka_auto_suspended: bool,
    /// When auto-suspend started (for periodic retry).
    pub(super) stun_ka_suspended_at: Option<std::time::Instant>,
    /// Last STUN-observed public UDP port awaiting stability confirmation.
    pub(super) stun_ka_candidate_port: Option<u16>,
    /// Consecutive identical candidate observations (need 2 before advertise).
    pub(super) stun_ka_stable_hits: u8,
    /// Same stability tracking as `stun_ka_candidate_port` /
    /// `stun_ka_stable_hits`, but for STUN over TCP. Kept separate because
    /// TCP and UDP NAT mappings are independent.
    pub(super) stun_ka_tcp_candidate_port: Option<u16>,
    pub(super) stun_ka_tcp_stable_hits: u8,
    /// Public UDP port last stably advertised by STUN keep-alive (if any).
    /// Used so revert/firewall recheck do not wipe peer-voted ports.
    pub(super) stun_sourced_udp_port: Option<u16>,
    pub(super) firewalled: bool,
    pub(super) firewall_checks_sent: u32,
    /// Our nickname as Settings has it now, in the form eMule clients are
    /// given ([`crate::types::AppSettings::ed2k_nickname`]). Downloads outlive a rename, so
    /// they read this per connection: a friend hearing the old name from one
    /// session and the new one from another would see their card flip.
    pub(super) shared_nickname: Arc<tokio::sync::RwLock<String>>,
    pub(super) peer_nicknames: HashMap<KadId, String>,
    /// Outstanding publish requests awaiting `PublishRes` acks.
    ///
    /// Keyed by `(target_hash, peer_addr)` so each publish-to-peer
    /// pair is tracked individually — this lets the ack counter count
    /// *every* successful delivery instead of collapsing to one per
    /// target (fixes the long-standing 0-confirmed publish cycle bug
    /// where many peers acked but we silently dropped all but the first).
    /// Value carries the original file hash/target (for retry book-keeping),
    /// the latest send timestamp (for stale cleanup), whether this is a source
    /// publish (vs keyword/notes), and how many publish packets are pending for
    /// this `(target, peer)` pair. The count matters for eMule-style keyword
    /// batches split into multiple `PublishKeyReq` packets with the same target.
    pub(super) publish_pending: HashMap<(KadId, SocketAddr), (KadId, i64, bool, u32)>,
    /// When a peer last confirmed a publish of each target, keyed
    /// `(target, is_source)` as `publish_pending`'s values name them: what
    /// lets the cleanup tell a publish nobody confirmed, which it redoes,
    /// from one a peer or two left unanswered.
    pub(super) publish_last_ack: HashMap<(KadId, bool), i64>,
    pub(super) publish_confirmed: u32,
    /// Diagnostic counters for `PublishRes` packet accounting. These let
    /// the `Publish cycle:` log line surface exactly where packets are
    /// being dropped. Seen from newest (closest to the "packet leaves the
    /// wire") to oldest (closest to the handler):
    ///
    /// - `publish_res_plain_seen`: raw inbound with `data[0]==0xE4 &&
    ///   data[1]==0x4B`, counted **before** IP filter / rate limit /
    ///   decompress / decrypt. Obfuscated responses look like ciphertext
    ///   at byte 0 and are *not* counted here (they can't be — byte 1 is
    ///   random). Use this to tell whether plain PublishRes even reach
    ///   our socket.
    /// - `publish_res_obf_decoded`: obfuscated UDP packets that
    ///   successfully decrypt **and** decode as a `PublishRes`. Pairs
    ///   with `obf_decoded_total` so you can see whether the drop is
    ///   specific to PublishRes or general to our decrypt path.
    /// - `obf_decoded_total`: any obfuscated UDP packet that decrypted
    ///   and decoded. Baseline for the previous counter.
    /// - `publish_res_wire`: `PublishRes` reached the decoded-message
    ///   stage (plain or obfuscated), before `validate_response`.
    /// - `publish_res_received`: handler entered, any load value.
    /// - `publish_res_unmatched`: decoded but `validate_response` said
    ///   unsolicited, OR handler couldn't match `publish_pending`.
    pub(super) publish_res_plain_seen: u64,
    pub(super) publish_res_obf_decoded: u64,
    pub(super) obf_decoded_total: u64,
    pub(super) publish_res_wire: u64,
    pub(super) publish_res_received: u64,
    pub(super) publish_res_unmatched: u64,
    /// Per-file count of KAD peers that acknowledged the most recent source
    /// publish cycle with a `PublishRes`. Used as a crude "complete sources"
    /// estimate for files the user is purely sharing (where SourceManager
    /// has no entries because we never searched/downloaded them).
    /// Reset to 0 at the start of each source-publish cycle.
    pub(super) source_publish_acks: HashMap<KadId, u32>,
    /// Store-keyword searches: search_id -> keyword-centric publish batch.
    pub(super) store_keyword_searches: HashMap<SearchId, KeywordPublishBatch>,
    /// Store-source searches: search_id -> (file_hash, publish message)
    pub(super) store_source_searches: HashMap<SearchId, (KadId, KadMessage)>,
    /// Pending notes searches: search_id -> (request_id, response sender).
    /// `request_id` (caller-generated) lets `NetworkCommand::CancelSearch`
    /// cancel a `find_notes` call on IPC timeout, same as it already does for
    /// `search_files`'s keyword searches.
    pub(super) pending_notes_searches:
        HashMap<SearchId, PendingHelperSearchTx<Result<Vec<SearchResult>, String>>>,
    /// Pending note publishes, including the exact StorePacket payload used by
    /// both eager lookup sends and completion mop-up.
    pub(super) pending_note_publishes: HashMap<SearchId, PendingNotePublish>,
    /// Notes we have published to the KAD DHT, keyed by the file's KadId.
    /// Re-published periodically so our comments/ratings don't expire from
    /// the network after ~24h; loaded from the `published_notes` table at
    /// startup so republishing survives restarts.
    pub(super) published_notes: HashMap<KadId, PublishedNote>,
    /// eMule `CSharedFileList::m_currFileNotes`: round-robin cursor over
    /// `published_notes`, mirroring `PublishManager::source_cursor` (see
    /// `round_robin_next`) since notes live outside `PublishManager`.
    pub(super) notes_publish_cursor: Option<KadId>,
    pub(super) flood_protection: FloodProtection,
    /// Per-destination pacing of our own KAD requests, so no eMule/aMule
    /// node ever sees us over its request-flood budget. A mutex because the
    /// send helpers only hold `&NetworkState`.
    pub(super) kad_outbound: parking_lot::Mutex<kad::outbound::KadOutboundGovernor>,
    /// Pending Kad <7 (and crypt-off) Hello verification challenges.
    pub(super) legacy_challenges: LegacyChallengeTracker,
    pub(super) buddy_manager: BuddyManager,
    /// Our UDP verification key seed (random, stable for session)
    pub(super) udp_key_seed: u32,
    pub(super) tcp_port: u16,
    pub(super) udp_port: u16,
    /// Actual UDP port the QUIC broker endpoint bound to. `None` until
    /// the broker is initialised, then set to the real `local_addr()`
    /// port — which may differ from `tcp_port` if the requested port
    /// was already in use (e.g. when `tcp_port == udp_port` and the Kad
    /// UDP socket got there first). Anything that advertises our QUIC
    /// reachability (rendezvous registration / heartbeat) must read
    /// from here, not from `settings.tcp_port`.
    pub(super) quic_port: Option<u16>,
    /// Public UDP port of the QUIC socket, discovered by a STUN transaction
    /// run on that socket before quinn took ownership of it. `None` when the
    /// probe found nothing, in which case `quic_port` is the best guess.
    ///
    /// Separate from `quic_port` because a re-mapping NAT gives them different
    /// values, and every consumer wants one specific side of that: UPnP maps
    /// the *bound* port, while anything a peer dials needs the *public* one
    /// (read it through `advertised_quic_port`). Mapping keep-alive holds the
    /// mapping open but cannot re-read this port: quinn never surfaces
    /// non-QUIC datagrams.
    pub(super) quic_public_port: Option<u16>,
    /// Whether QUIC runs on the KAD / Ember UDP socket (see
    /// [`super::ember::udp_mux`]). When it does, `quic_port` is `udp_port` and
    /// the port a peer dials is the KAD socket's advertised one, so
    /// `quic_public_port` stays `None`.
    pub(super) quic_shares_udp: bool,
    /// The QUIC half of the shared socket, until the endpoint takes it.
    pub(super) quic_shared_socket: Option<ember::udp_mux::SharedQuicSocket>,
    /// The key the shared socket's classifier and the endpoint's connection
    /// ids agree on.
    pub(super) quic_cid_key: Option<ember::udp_mux::CidKey>,
    /// The listener left on `tcp_port` beside a shared socket (see
    /// `build_legacy_endpoint`), held for its mapping keep-alive.
    pub(super) quic_legacy_endpoint: Option<Arc<quinn::Endpoint>>,
    pub(super) upnp_mapped: bool,
    /// IP filter for blocking known-bad ranges (eMule ipfilter.dat compatible)
    pub(super) ip_filter: IpFilter,
    /// Cached set of banned peer IPs for fast lookup at network level
    pub(super) banned_ips: HashSet<Ipv4Addr>,
    /// Whether to use protocol obfuscation (RC4 encryption) for outgoing KAD packets
    pub(super) obfuscation_enabled: bool,
    /// Shared firewall status that can be updated from spawned tasks
    pub(super) firewalled_shared: Arc<std::sync::atomic::AtomicBool>,
    /// Set by the upload listener when a KAD firewall-probe IP connects
    /// back. Consumed by the network loop to call `handle_tcp_connect_back`
    /// without conflating real proof with UPnP clearing `firewalled_shared`.
    pub(super) tcp_connect_back_shared: Arc<std::sync::atomic::AtomicBool>,
    /// Shared external IPv4 encoded as a little-endian u32 — the same
    /// layout ed2k uses for a HighID `client_id` on the wire.
    /// `0` means unknown (no trusted source has reported our public IP yet);
    /// any non-zero value is our public IPv4 confirmed by a trusted source
    /// (ed2k server HighID, multi-reporter KAD consensus, or UPnP→firewall
    /// re-verification). The upload listener reads it where it needs the
    /// address peers see us at, such as checking a SecIdent signature made
    /// over it. Never the client ID a Hello advertises: a LowID node knows
    /// its public IP too (see `ed2k::messages::hello_client_id`). Keeps this
    /// in sync with `external_ip` via `set_external_ip` so there is no way to
    /// update one without the other.
    pub(super) external_ip_shared: Arc<std::sync::atomic::AtomicU32>,
    /// Whether we've done the initial self-lookup (FindNode for own ID)
    pub(super) self_lookup_done: bool,
    /// Timestamp of last self-lookup (eMule repeats every 4 hours)
    pub(super) last_self_lookup: i64,
    /// When the KAD stack was started (eMule: first self FindNode after MIN2S(3))
    pub(super) kad_started_at: i64,
    /// When the network loop started, for
    /// [`crate::types::NetworkStats::session_age_secs`].
    pub(super) session_started: std::time::Instant,
    /// eMule `CPrefs::m_tLastContact` — updated on each accepted incoming KAD UDP packet.
    pub(super) last_kad_contact: Option<i64>,
    /// Whether UDP is firewalled (separate from TCP, like eMule)
    pub(super) udp_firewalled: bool,
    /// Whether UDP firewall status has been verified
    pub(super) udp_fw_verified: bool,
    /// Whether the initial post-bootstrap publish has been done
    pub(super) first_publish_done: bool,
    /// Whether the initial KAD source search burst for pending downloads has been done
    pub(super) kad_initial_source_burst_done: bool,
    /// Whether the immediate friend presence publish has fired after IP discovery
    pub(super) friend_presence_initial_done: bool,
    /// ed2k server list
    pub(super) server_list: ServerList,
    /// Whether we're connected to an ed2k server
    pub(super) server_connected: bool,
    /// Active ed2k server session. The socket itself lives in the link's
    /// reader and writer tasks; see [`ServerLink`].
    pub(super) server_connection: Option<ServerLink>,
    /// Address of the currently connected server
    pub(super) server_addr: Option<SocketAddr>,
    /// Throttled UDP source-request queue: packets paced at ~1 per second
    /// (eMule sends one per ~1s during its global sweep).
    pub(super) udp_source_queue: VecDeque<(Vec<u8>, std::net::SocketAddr)>,
    /// Last UDP source request per `(server_ip, server_tcp_port, file_hash)`.
    /// Enforces eMule's 30-minute UDP source reask cadence per server/file.
    pub(super) server_udp_source_reask_at: HashMap<(String, u16, [u8; 16]), std::time::Instant>,
    /// Pending client UDP OP_REASKFILEPING context. OP_REASKACK carries no
    /// file hash, so correlate by sender endpoint to update only one file list;
    /// answers are matched by [`take_udp_reask`].
    /// `sent_at` lets the cap-eviction pass below drop the oldest (most likely dead/unreachable) entries
    /// instead of nuking every in-flight reask whenever the table fills up.
    /// See [`udp_reask_awaits_other_file`] before inserting. `sent_at` is
    /// monotonic, so a clock step cannot make an old reask look pending.
    pub(super) pending_udp_reasks: HashMap<(Ipv4Addr, u16), PendingUdpReask>,
    /// Order-independent fingerprint `(entry_count, xor_fold)` of the last
    /// `OP_OFFERFILES` list actually sent from the `SharedFilesChanged`
    /// handler, so a re-fire whose offer set is byte-for-byte identical to
    /// what the server already has can skip re-sending it. Without this,
    /// a long AICH-only re-hash pass — which fires `SharedFilesChanged`
    /// every ~30s purely to checkpoint `known.met`, without actually
    /// adding/removing/completing any shared file — rebuilds and
    /// re-transmits the *entire* offer list to the server every single
    /// time even though nothing the server cares about changed. `None`
    /// until the first send this session, so the first `SharedFilesChanged`
    /// after connecting always sends unconditionally.
    pub(super) last_offer_files_signature: Option<(usize, u64)>,
    /// Set by SharedFilesChangedAck; main loop builds/queues chunked OP_OFFERFILES.
    pub(super) request_offer_files: bool,
    /// Hashes successfully included in an `OP_OFFERFILES` this server session.
    /// Drives the Library eD2K "published" badge (connection alone is not enough).
    pub(super) offered_ed2k_hashes: HashSet<[u8; 16]>,
    /// Round-robin cursor for TCP OP_GETSOURCES batching across downloads.
    pub(super) server_tcp_getsources_cursor: usize,
    /// Earliest instant at which another TCP `OP_GETSOURCES` frame may go
    /// out, shared by every path that sends one. eMule's `m_dwNextTCPSrcReq`;
    /// see `SERVER_TCP_SRCREQ_INTERVAL_SECS` for the server-credit accounting
    /// this protects. `None` means "may send now". The server source-request
    /// clocks are monotonic; see `server_tcp_srcreq_frame_open`.
    pub(super) server_tcp_srcreq_next_at: Option<std::time::Instant>,
    /// When each file last went out in a TCP `OP_GETSOURCES`, whatever
    /// the path — eMule's per-file `m_LastSearchTime`. Deliberately kept
    /// across server sessions, as eMule's is, so a reconnect does not re-ask
    /// the new server for everything at once. See
    /// `SERVER_TCP_SRCREQ_FILE_REASK_SECS`.
    pub(super) server_tcp_srcreq_file_at: HashMap<[u8; 16], std::time::Instant>,
    /// The most recent successful server login (`None` before the first).
    /// Server source requests (OP_GETSOURCES) are held off until the
    /// connection has settled for `SERVER_SOURCE_SETTLE_SECS` so we don't
    /// blast a burst at the server before it has finished its post-login
    /// welcome sequence (OP_SERVERSTATUS / message / list / ident). eMule
    /// likewise paces source requests from its periodic ProcessLocalRequests
    /// loop rather than firing them the instant OP_IDCHANGE arrives; sending
    /// too early risks the server's flood protection silently dropping the
    /// request (and, on some servers, the rest of the session's source
    /// replies). Also how long the session lasted when it drops. Monotonic:
    /// on the wall clock a step back closed the source-request frame, and read
    /// a long session as one that dropped at once, for the length of the step.
    pub(super) server_logged_in_at: Option<std::time::Instant>,
    /// Downloads that asked for the connected server's sources outside the
    /// periodic sweep — a new download, Find Sources — as `(transfer_id,
    /// file_hash, file_size)`, served first by the next frame. eMule's
    /// `m_localServerReqQueue`: nothing sends `OP_GETSOURCES` on its own, so
    /// these share the frame budget like every other request.
    pub(super) server_tcp_srcreq_asks: VecDeque<(String, [u8; 16], u64)>,
    /// Per-file (hash hex) timestamp of the last *starved* fast re-ask of the
    /// connected server for sources. eMule keeps pulling the connected
    /// server's (growing) source list for a download that has no working
    /// sources; our normal batch is every 4 min, far too slow to recover
    /// when the initial source set is dead. This map throttles the fast
    /// re-ask to a flood-safe per-file interval (see
    /// `STARVED_SERVER_REASK_SECS`).
    pub(super) starved_server_reask_at: std::collections::HashMap<String, std::time::Instant>,
    /// Round-robin cursor for fair KAD search slot distribution across downloads.
    pub(super) kad_source_search_cursor: usize,
    /// Dead source tracking (prevents reconnecting to failing sources)
    pub(super) dead_sources: DeadSourceList,
    /// Tracks which IP sent each byte range for corruption blame attribution
    pub(super) corruption_blackbox: CorruptionBlackBox,
    /// Pending AICH recovery retries: (file_hash, part_index) -> (failed_ips, retry_count)
    pub(super) aich_recovery_pending: ed2k::transfer::SharedAichPending,
    /// eMule-style persistent source lists per download (survives connection failures)
    pub(super) per_file_sources: HashMap<String, ed2k::sources::PerFileSourceList>,
    /// Cap for each list in `per_file_sources`, from Max sources per file.
    pub(super) max_sources_per_file: usize,
    /// Each download's KAD source search clock, eMule's `m_LastSearchTimeKad`
    /// and `m_TotalSearchesKad`: the file's whether it is pending or running
    /// (see `kad_source_search_may_start`).
    /// `(last search, searches so far)`. Monotonic, as is
    /// `ember_source_search_state`: on the wall clock a step back held each
    /// download's next search for the length of the step.
    pub(super) active_kad_search_state: HashMap<String, (std::time::Instant, u32)>,
    /// Downloads held back until running ones are done with the disk space they
    /// still need (`DiskRoom::Promised`), as the last source retry tick found
    /// them. Nothing starts one meanwhile; discovery goes on.
    pub(super) waits_for_disk_room: HashSet<String>,
    /// Senders for injecting new sources into active multi-source downloads
    pub(super) active_source_senders: HashMap<String, mpsc::Sender<DownloadSource>>,
    /// UDP source-discovery diagnostic counters. Surfaced in the
    /// periodic discovery health log so the user can verify UDP
    /// source-asking is actually flowing (vs silently broken by
    /// firewall, missing obfuscation, dead servers, etc.). All four
    /// are monotonic since process start; the health log prints
    /// deltas. Saturating arithmetic so a long-running session can't
    /// overflow `u64`.
    pub(super) udp_discovery_sent: u64,
    pub(super) udp_discovery_send_errs: u64,
    pub(super) udp_discovery_replies: u64,
    pub(super) udp_discovery_sources_found: u64,
    /// Senders for injecting *pre-handshaked* peer streams into active
    /// multi-source downloads. Distinct from `active_source_senders`
    /// because the payload (`EstablishedSource`) carries an
    /// already-adopted reader/writer pair — used by the LowID-callback
    /// fast path to avoid the wasted-redial bug where we'd otherwise
    /// metadata-inject the peer and then try a fresh outbound connect
    /// to a NAT'd address. Mirrors `active_source_senders` in
    /// lifecycle: created at MultiSourceDownload construction, removed
    /// when the download completes / fails / is cancelled. Always
    /// registered/removed in lockstep with `active_source_senders` so
    /// neither leaks past the other.
    pub(super) active_established_senders:
        HashMap<String, mpsc::Sender<ed2k::multi_source::EstablishedSource>>,
    /// Overflow queue for sources discovered faster than the active download can accept them
    pub(super) active_source_overflow: HashMap<String, VecDeque<DownloadSource>>,
    /// Known sources a (re)started worker was not given because we asked them
    /// too recently, as eMule's `GetTimeUntilReask` holds a source back after
    /// a resume. Handed to the worker one by one as each falls due; see
    /// `release_held_sources`. Dropped with the worker's sender.
    pub(super) held_sources: HashMap<String, Vec<(std::net::Ipv4Addr, u16)>>,
    /// Transfers started from a friend's file listing, mapped to that friend's
    /// Ember hash. Seeded by `StartDownload` only after the caller-supplied
    /// hash is checked against live friend membership, so this is always a
    /// friend we actually have.
    ///
    /// Lets a failed dial to that friend escalate to `OP_EMBER_XFER_REQ`
    /// instead of parking the source as dead: a friend behind NAT is
    /// unreachable by dialing but perfectly able to dial *us*, and unlike the
    /// eD2K/KAD callback paths that fallback needs neither a server login nor
    /// a HighID.
    pub(super) transfer_friend_hint: HashMap<String, [u8; 16]>,
    /// Friends whose queued chat is to be flushed again while their session is
    /// up, with when and how many tries it has had. See
    /// `chat::schedule_chat_flush`.
    pub(super) chat_flush_due: HashMap<[u8; 16], (std::time::Instant, u32)>,
    /// The chat rows the flush at a friend's latest session start delivered,
    /// and when. A friend re-sends their last read receipt as a session
    /// starts, and it names a line by its text alone; see
    /// `chat::receipt_excludes`.
    pub(super) chat_session_flushed: HashMap<[u8; 16], (std::time::Instant, Vec<i64>)>,
    /// In-flight friend transfer requests, keyed by `(friend, file hash)`.
    /// Bounds retries and lets an `OP_EMBER_XFER_ACK` be matched to the
    /// request it answers.
    pub(super) friend_xfer_attempts: HashMap<([u8; 16], [u8; 16]), FriendXferAttempt>,
    /// Downloads with a source parked behind another file's request to the
    /// same friend, which is released when that request is over. See
    /// `friend_transfer::route_friend_transfer_only_source`.
    pub(super) friend_xfer_waiting: HashMap<[u8; 16], HashSet<String>>,
    /// When we last accepted an inbound `OP_EMBER_XFER_REQ` from each friend.
    /// A friend session is authenticated, so this is not an anti-spoofing
    /// measure — it just stops a buggy or malicious *friend* from using us as
    /// a dialer at an unbounded rate.
    pub(super) friend_xfer_inbound_last: HashMap<[u8; 16], std::time::Instant>,
    /// Session counters for friend transfer negotiation, surfaced through
    /// `get_ember_diagnostics`.
    pub(super) friend_xfer_stats: FriendXferStats,
    /// Friends whose [`ed2k::messages::EmberXferMethod::Punch`] request we
    /// accepted, mapped to when we accepted it.
    ///
    /// Read by the punch responder to decide that an arriving punch from this
    /// friend must take the eD2K *serve* role rather than the default inbound
    /// role — the friend is the downloader and is waiting for our `OP_HELLO`.
    /// Entries are short-lived: they only need to outlive the rendezvous punch
    /// TTL, and a stale one would wrongly make a later *social* punch from the
    /// same friend take the serve role.
    pub(super) friend_xfer_punch_serve: HashMap<[u8; 16], std::time::Instant>,
    /// JoinHandles for spawned download tasks, keyed by transfer_id
    pub(super) download_handles: HashMap<String, tokio::task::JoinHandle<()>>,
    /// Comment/rating manager
    pub(super) comment_manager: Arc<RwLock<CommentManager>>,
    pub(super) firewall_checker: FirewallChecker,
    /// eMule `CUDPFirewallTester::m_liPossibleTestClients`: fresh contacts
    /// (discovered via the crippled NODEFWCHECKUDP-style lookup below and kept
    /// OUT of the routing table) that we have never sent a UDP packet to, used
    /// as UDP-firewall probe targets. Drawing probe targets from already-known
    /// routing-table peers can yield a false "UDP open" verdict behind a
    /// restricted-cone NAT, so probes must go to genuinely fresh IPs.
    pub(super) udp_fw_candidate_pool: VecDeque<KadContact>,
    /// The in-flight fresh-node lookup seeding `udp_fw_candidate_pool`
    /// (eMule `CSearchManager::FindNodeFWCheckUDP`). Tracked so we don't start
    /// duplicate lookups while one is still gathering candidates.
    pub(super) udp_fw_node_search: Option<SearchId>,
    /// Whether we have LowID from the server
    pub(super) low_id: bool,
    /// Our server-assigned client ID. One input to the ID our Hellos
    /// advertise; changes must be followed by `refresh_hello_client_id`.
    pub(super) server_client_id: u32,
    /// The TCP port we advertised in `OP_LOGINREQUEST` for the current
    /// session. eD2k has no "update my port" message once logged in — the
    /// server only learns a new port by us reconnecting — so this lets the
    /// mapping keep-alive notice a STUN-confirmed remap that arrived *after*
    /// login and trigger a reconnect while still LowID (see the
    /// `tcp_map_ka_result_rx` arm). `None` while disconnected; irrelevant
    /// then since the reconnect check is gated on `server_connected`.
    pub(super) server_login_tcp_port: Option<u16>,
    /// Last time the mapping keep-alive triggered a reconnect to push a
    /// newly confirmed TCP port to the server (see `tcp_map_ka_result_rx`).
    /// A per-value cooldown already falls out of the two-hit confirmation
    /// gate (`tcp_port_confirmation`), but this adds an explicit floor so a
    /// pathologically unstable mapping (a "confirmed" port that keeps
    /// changing every couple of cycles) can't reconnect-thrash the server
    /// session.
    pub(super) last_tcp_remap_reconnect_at: Option<std::time::Instant>,
    /// Background server connection task (non-blocking)
    pub(super) pending_server_connect: Option<tokio::task::JoinHandle<ServerConnectResult>>,
    /// Upload waiters saved by the last session, held until the startup scan's
    /// first reconcile says which files we serve (see
    /// `ed2k::upload_queue_store`). Taken once.
    pub(super) restored_upload_queue:
        Option<crate::network::ed2k::upload_queue_store::PendingRestore>,
    /// Shared set of user hashes expected as incoming buddy connections (checked by upload listener)
    pub(super) pending_buddy_hashes: PendingBuddySet,
    /// Shared buddy info for Hello tags (updated when buddy connects/disconnects)
    pub(super) shared_buddy_info: upload_server::SharedBuddyInfo,
    /// Shared IP filter snapshot for the upload handler
    pub(super) shared_ip_filter: kad::ip_filter::SharedIpFilter,
    /// The limiter every transfer shares, for the receives this loop starts.
    pub(super) bandwidth_limiter: Arc<BandwidthLimiter>,
    /// KAD wire bytes, both ways. Same Arc as `StatsManager::kad_counters`.
    pub(super) kad_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    /// Ember Peer Exchange wire bytes (`OP_EMBER_SOURCEEXCHANGE`).
    /// Same Arc as `StatsManager::epx_counters`.
    pub(super) epx_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    /// Ember DHT (and Ember-native handshake / transport ping) wire bytes.
    /// Same Arc as `StatsManager::ember_dht_counters`.
    pub(super) ember_dht_overhead: crate::storage::statistics::SharedSxOverheadCounters,
    /// Event receiver for our buddy connection (we are firewalled)
    pub(super) buddy_event_rx: Option<mpsc::Receiver<BuddyEvent>>,
    /// Event receiver for the client we're serving as buddy for
    pub(super) serving_event_rx: Option<mpsc::Receiver<BuddyEvent>>,
    /// Background buddy outgoing connect+handshake task.
    pub(super) pending_outgoing_buddy:
        Option<tokio::task::JoinHandle<Option<kad::buddy::OutgoingBuddyConnection>>>,
    /// Whether the server auto-reconnect loop is allowed to run.
    /// Starts from settings; enabled on manual connect, disabled on manual disconnect
    /// or after auto-connect gives up on the preferred server.
    pub(super) server_auto_reconnect: bool,
    /// It stopped because the IP filter blocks the preferred server, and goes
    /// on once that is over (`apply_server_ip_filter`).
    pub(super) server_reconnect_held_by_filter: bool,
    /// Consecutive preferred-server connection failures for exponential backoff
    /// (reset by a session that lasts). After [`AUTO_CONNECT_MAX_FAILURES`],
    /// auto-reconnect stops or, with auto-connect on, slows down.
    pub(super) server_reconnect_failures: u32,
    /// The last connect attempt failed because our own network was down.
    pub(super) server_reconnect_network_down: bool,
    /// The last attempt failed to log in at all, with the network up. Only
    /// then is a fast retry worth making plain: a session that logged in and
    /// was later dropped proved the encrypted path works.
    pub(super) server_last_attempt_failed: bool,
    /// Whether the last server session to end was LowID. `low_id` is cleared
    /// with the session, but the reconnect still has to log in on a port other
    /// than the one that earned it.
    pub(super) last_server_session_low_id: bool,
    /// Only server auto-reconnect / auto-connect may dial. Set on connect and
    /// persisted as last successful server on login.
    pub(super) preferred_ed2k_server: Option<(String, u16)>,
    /// Instant when the last server connect attempt was started
    pub(super) server_last_connect_attempt: Option<std::time::Instant>,
    /// When a server was last followed to a new address by its hostname
    /// (`follow_moved_server`), so DNS that flips between answers cannot turn
    /// reconnecting into a loop.
    pub(super) server_last_moved_at: Option<std::time::Instant>,
    /// Pending USS ping timestamps for RTT measurement (at most one in flight).
    pub(super) pending_uss_pings: HashMap<SocketAddr, std::time::Instant>,
    /// Currently selected USS ping target
    pub(super) uss_host: Option<(SocketAddr, KadId)>,
    /// Last USS host — excluded on the next selection so rotation cannot
    /// immediately re-pick the same unresponsive contact.
    pub(super) uss_prev_host: Option<SocketAddr>,
    /// Consecutive timed-out USS pings, for the log.
    pub(super) uss_missed_pongs: u32,
    /// When the last USS ping went out, to any host in the pool.
    pub(super) uss_last_ping_at: Option<std::time::Instant>,
    /// When the current USS host was selected
    pub(super) uss_host_selected_at: i64,
    /// Shared RTT queue for feeding latency samples to the limiter loop
    pub(super) uss_rtt_queue: crate::bandwidth::UssRttQueue,
    /// Shared USS enabled flag
    pub(super) uss_enabled_flag: crate::bandwidth::UssEnabledFlag,
    /// AICH recovery sets computed this session and not yet appended to
    /// `known2_64.met`. The file is indexed and read by `ed2k::aich::Known2Store`,
    /// never held in memory; only this queue is.
    pub(super) pending_known2_sets: Vec<ed2k::aich::AICHRecoveryHashSet>,
    /// Shared max upload slots (updated on settings change, read by upload handler)
    pub(super) upload_max_slots: Arc<std::sync::atomic::AtomicUsize>,
    /// Shared obfuscation flag mirroring `state.obfuscation_enabled`. The
    /// upload listener captures this `Arc` at spawn time and reads it on
    /// every Hello / EmuleInfo build, so toggling obfuscation in
    /// Settings hot-reloads inbound advertised crypt support to match
    /// the outbound paths (which use `state.obfuscation_enabled`
    /// directly). Without this, inbound and outbound diverge until
    /// restart.
    pub(super) obfuscation_enabled_shared: Arc<std::sync::atomic::AtomicBool>,
    /// The download folders, live: download workers and the upload listener
    /// hold this rather than the folder they were started with.
    pub(super) download_folders: crate::storage::part_folders::SharedDownloadFolders,
    /// known.met's records for the upload listener's hashset answers.
    /// Published when the catalog is absorbed and on every save of it.
    pub(super) known_records_shared: ed2k::upload::SharedKnownRecords,
    /// Shared "filter incoming connections via IP filter" flag for the
    /// TCP accept loop.
    pub(super) filter_incoming_shared: Arc<std::sync::atomic::AtomicBool>,
    /// Shared "answer vanilla OP_ASKSHAREDFILES browse requests" flag for
    /// the upload listener. Mirrors `settings.allow_shared_files_browse`.
    pub(super) share_browsing_shared: Arc<std::sync::atomic::AtomicBool>,
    /// Whether the EPX payload needs rebuilding (set on source changes, cleared after rebuild)
    pub(super) ember_payload_dirty: bool,
    /// The downloads it was last built from; see `shareable_downloads`.
    pub(super) ember_share_downloads: std::collections::BTreeSet<String>,
    /// Ember users we have been connected to, and when last. Counted for the
    /// user, and vouches for their hosts (see `ember_session_introduced_among`),
    /// so never filled from what others say. Pruned by
    /// `prune_stale_ember_peers` against `KNOWN_EMBER_PEER_TTL`, and capped at
    /// `MAX_KNOWN_EMBER_PEERS`.
    pub(super) known_ember_peers: HostPortMap<std::time::Instant>,
    /// `(ip, port) -> (noise_pub, last_seen)` cache populated from KAD
    /// source publishes that carry `kad::publish::EMBER_NOISE_PUB_TAG`.
    /// Lets `ember_ping_peer` (and future Ember-native callers) dial a
    /// peer's Noise transport without copying hex pubkeys around.
    /// Bounded by `MAX_KNOWN_EMBER_NOISE_KEYS` and pruned by
    /// `KNOWN_EMBER_PEER_TTL` so a long session can't unboundedly
    /// retain stale keys for peers that have rotated.
    pub(super) ember_noise_keys: HashMap<(Ipv4Addr, u16), ([u8; 32], std::time::Instant)>,
    /// `(ip, udp_port)` of Ember peers met over an eD2K client-to-client
    /// session (capability bit plus a verified `ember_hash` binding) for whom
    /// we hold no Noise static key — the key only ever arrives on a KAD
    /// `ember_npub` tag, and this peer was reached through a server-sourced
    /// download or upload instead.
    ///
    /// They are still dialable: `EmberTransport::prepare_outgoing` falls back
    /// to Noise_XX when no static key is supplied, costing one extra round
    /// trip. That is what lets a KAD-less client still join the DHT. Keyed by
    /// UDP port because the Noise transport rides the shared KAD UDP socket.
    /// Bounded and pruned exactly like `known_ember_peers`.
    pub(super) ember_keyless_peers: HostPortMap<std::time::Instant>,
    /// Signed DHT identity of an eD2K-session Ember peer. Kept even when the
    /// routing table refuses the address (LAN / `block_private_ips`) so
    /// FIND_VALUE can still ask a connected publisher. A contact that has
    /// answered us is purged once it goes `EMBER_CONTACT_STALE_SECS` unheard
    /// (see `ember_session_contact_is_live`) — a peer that keeps sending signed
    /// frames renews its entry without needing a fresh eD2K introduction. A LAN
    /// `PEER_LIST` lead not yet asked (`last_seen == 0`) stays only while an
    /// eD2K introduction for its host is still inside `KNOWN_EMBER_PEER_TTL`.
    pub(super) ember_session_dht_contacts: HostPortMap<ember::dht::EmberContact>,
    /// Every Ember peer we remember, across restarts — the thing
    /// `nodes_ember.dat` actually holds.
    ///
    /// Deliberately not the routing table. The table is live state: a lead that
    /// will not answer three pings has to lose its bucket slot, and a peer the
    /// public table refuses outright (LAN or CGNAT under `block_private_ips`)
    /// never gets one at all. Writing the file straight from the table made
    /// those two facts mean "forget this address", which cost a node most of
    /// its peers on every restart and could only ever shrink the file. See
    /// [`ember::dht::peer_cache`].
    pub(super) ember_bootstrap_cache: ember::dht::peer_cache::BootstrapCache,
    /// What this session knows about `nodes_ember.dat`. Lets the save path tell
    /// "the book is genuinely empty" from "we never got to look at it", and
    /// from "we read a truncated file and must not write our subset back over
    /// it" — see [`ember::dht::bootstrap::save_nodes`]. `Loaded` when the file
    /// is simply absent, which is a new profile rather than a failure.
    pub(super) ember_nodes_file: ember::dht::bootstrap::NodesFileState,
    /// Unix time of our last self-publish to the Ember rendezvous key, so it
    /// republishes on the same cadence as any other source record. 0 = never.
    pub(super) ember_rendezvous_published_at: i64,
    /// The in-flight rendezvous *lookup*, if any. Tracked separately from
    /// download and UI source searches so its results can be harvested for
    /// Noise keys and then discarded — nobody is waiting on them.
    pub(super) ember_rendezvous_search: Option<SearchId>,
    /// Of that lookup: the answers already read, and the Noise keys they taught
    /// us.
    pub(super) ember_rendezvous_early: (usize, usize),
    /// The addresses the last rendezvous lookup listed, so the bridge's debug
    /// lines can follow each advert to a contact or to silence. An address
    /// leaves when it first answers.
    pub(super) ember_rendezvous_listed: HashSet<(Ipv4Addr, u16)>,
    /// Unix time the last rendezvous lookup started, to space out retries
    /// while the routing table is still empty. 0 = never.
    pub(super) ember_rendezvous_looked_up_at: i64,
    /// Consecutive rendezvous lookups that converted nobody from the live
    /// table, driving the retry backoff. Reset when any listed peer is
    /// already a routing-table or session contact. A node holding 1–19
    /// contacts that include a listed peer therefore never escalates.
    pub(super) ember_rendezvous_empty_streak: u32,
    /// When each contact was last sent an `ANNOUNCE_PEER`, so gossip
    /// exchange rotates through the table instead of pinning itself to
    /// whichever peers answered most recently. Pruned against the live
    /// contact set alongside the staleness purge.
    pub(super) ember_announced_at: HashMap<ember::dht::EmberNodeId, i64>,
    /// Record keys still unplaced for each file being published. A file's
    /// republish schedule advances only when this empties, so a file is not
    /// retired while some of its keywords remain unsearchable.
    pub(super) ember_publish_unplaced: HashMap<([u8; 16], EmberPublishKind), HashSet<[u8; 16]>>,
    /// Files in `ember_publish_unplaced` whose current round has already
    /// placed at least one record, so the round counts as published however
    /// its last key resolves.
    pub(super) ember_publish_placed: HashSet<([u8; 16], EmberPublishKind)>,
    /// Records some storer has failed to place this round, with whether every
    /// such failure so far was a refusal another try would meet again. See
    /// `note_ember_store_attempt_failed`.
    pub(super) ember_publish_refusals: HashMap<EmberRecordRef, bool>,
    /// Keys each storer has said it has no room for from us. Our library
    /// publishes skip those storers for those keys until the refusal lapses.
    pub(super) ember_storer_refusals: EmberStorerRefusals,
    /// The capacity each pass last cut its kept subset at. See
    /// `ember_steady_capacity`.
    pub(super) ember_kept_source_capacity: Option<usize>,
    pub(super) ember_kept_keyword_capacity: Option<usize>,
    /// Our files allowed under each over-subscribed keyword. See
    /// `ember_keyword_cap_from`.
    pub(super) ember_keyword_cap: HashMap<[u8; 16], HashSet<[u8; 16]>>,
    /// When `ember_keyword_cap` was last worked out, and over how many
    /// publishable files.
    pub(super) ember_keyword_cap_at: Option<std::time::Instant>,
    pub(super) ember_keyword_cap_files: usize,
    /// The media header reads under way for keyword records, off this task.
    pub(super) ember_media_probe: super::ember_publishing::EmberMediaProbe,
    /// Rounds in `ember_publish_unplaced` in which at least one key failed on
    /// every replica, with those keys, so a round that also placed others
    /// comes back soon for the ones that did not.
    pub(super) ember_publish_partial: HashMap<([u8; 16], EmberPublishKind), HashSet<[u8; 16]>>,
    /// How many files' keyword records were due at the last keyword pass, so
    /// the source pass that runs before it leaves them part of the tick.
    pub(super) ember_keyword_due_last: usize,
    /// The keys a file's pending partial keyword retry is for. The retry
    /// re-sends only these: sending the whole set again for one refused word
    /// cost a file's every keyword, three times a session.
    pub(super) ember_keyword_retry_keys: HashMap<[u8; 16], HashSet<[u8; 16]>>,
    /// Files whose keyword rounds have used up their partial retries, so a
    /// round that loses a key again waits out the full interval. Cleared by a
    /// round that places every key.
    pub(super) ember_keyword_retries_spent: HashSet<[u8; 16]>,
    /// Consecutive publish rounds each file has left unconfirmed, driving the
    /// [`EMBER_PUBLISH_MAX_ATTEMPTS`] backoff.
    pub(super) ember_publish_attempts: HashMap<([u8; 16], EmberPublishKind), EmberPublishAttempts>,
    /// Bookkeeping for the publish heartbeat, accumulated by the selection and
    /// flush paths and reset each time it logs.
    pub(super) ember_publish_pass: EmberPublishPassStats,
    /// Batched publish queue: groups a tick's records by destination so a
    /// large library's republish fits the link and the peer rate limits.
    pub(super) ember_batch_publish: EmberBatchPublisher,
    /// Replicated records offered, or waiting to be offered, to storers that
    /// answer `STORE_OFFER`. See `flush_ember_store_offers`.
    pub(super) ember_store_offers: EmberOfferQueue,
    /// Unix time the Ember DHT started, the reference for scheduling the
    /// first self-lookup and the fallback for disconnect detection before
    /// anything has been received.
    pub(super) ember_started_at: i64,
    /// Whether the join-time self-lookup has run yet. Cleared when the DHT
    /// looks disconnected so a recovering node repeats it.
    pub(super) ember_self_lookup_done: bool,
    /// Unix time of the last self-lookup, for the periodic repeat.
    pub(super) ember_last_self_lookup: i64,
    /// Unix time we last received any Ember DHT frame. `None` until the first
    /// one arrives. Drives disconnect detection.
    ///
    /// Only ever written when a frame actually arrives. The disconnect re-arm
    /// used to stamp it too, to keep itself from firing every tick, which made
    /// `ember_dht_seconds_since_inbound` read a couple of seconds on a node
    /// that had heard nothing for an hour — "joined and quiet" and "stuck
    /// rejoining" looked identical in diagnostics, and the second is the one
    /// worth seeing. The debounce lives in `ember_rearmed_at` instead.
    pub(super) ember_last_inbound: Option<i64>,
    /// Unix time the disconnect re-arm last fired, so it fires once per silent
    /// stretch rather than on every maintenance tick within one.
    pub(super) ember_rearmed_at: Option<i64>,
    /// Overlay contact count as of the previous maintenance tick, so emptying
    /// can re-arm bootstrap on the *transition* to zero rather than every tick
    /// spent there.
    pub(super) ember_last_overlay_contacts: usize,
    /// Unix time of the last empty-overlay re-arm. 0 = never. Floors how often
    /// that re-arm may fire so a node with no reachable peers cannot hammer
    /// the rendezvous lookup every eviction cycle.
    pub(super) ember_empty_rearmed_at: i64,
    /// Unix time the maintenance tick last ran, so the next one can tell that
    /// nothing was pinging the table in between. `None` before the first.
    pub(super) ember_maint_last_run: Option<i64>,
    /// Unix time until which the staleness purge ages nothing out. 0 = never
    /// held. See `ember_stale_purge_hold`.
    pub(super) ember_stale_purge_held_until: i64,
    /// Session contacts already pinged during the hold in force, so each is
    /// asked once per hold rather than every tick. Emptied when no hold is in
    /// force; bounded by `MAX_EMBER_SESSION_DHT_CONTACTS`.
    pub(super) ember_session_hold_pinged: HashSet<(Ipv4Addr, u16)>,
    /// Nodes a real lookup found to be closest to a record key, per key, with
    /// the unix time we learned them.
    ///
    /// Kademlia says to find the k closest nodes to a key and store there. Our
    /// own table cannot answer that question well for a distant key: bucket `b`
    /// holds twenty nodes drawn from a range of `2^b` addresses, so its
    /// "closest" are nowhere near the true closest, while a searcher's walk
    /// converges on exactly those. Publishing from the table alone therefore
    /// puts records slightly beside where lookups go looking, and further beside
    /// as the network grows. Storer-side replication drags them back over a few
    /// hours, so it self-heals rather than failing outright — but starting in
    /// the right place is cheaper than converging on it.
    ///
    /// Once k contacts have answered us, storers refuse what is not near them,
    /// so a record sent beside the true closest is not stored at all and there
    /// is nothing for replication to drag back; see
    /// [`ember_publish_awaits_lookup`].
    ///
    /// Each entry is resolved through the table at send time, so a contact it
    /// still holds is addressed where the table says. The contacts are kept
    /// whole for the ones it does not: a far key's closest nodes all fall in one
    /// bucket, which is already full, and their replacement-cache slots are
    /// taken by the next lookup there. Resolving by ID alone lost most of a
    /// fresh answer within the minute it took to publish against it, and doing
    /// so from half an hour on sent each two-hourly source round mostly to our
    /// own table's closest, which refuse a distant key: some twelve of its
    /// twenty copies on an overlay of 500. A node that is known to have left is
    /// taken out instead; see [`drop_gone_publish_targets`].
    pub(super) ember_publish_targets: HashMap<[u8; 16], (Vec<ember::dht::EmberContact>, i64)>,
    /// Keys waiting for such a lookup, oldest first, behind those a publish
    /// waits on (see [`ember_publish_awaits_lookup_in`]). On a small table
    /// publishing never blocks on this: a key with no cached set publishes
    /// from the table now and gets a better set for its next republish.
    pub(super) ember_publish_target_queue: std::collections::VecDeque<[u8; 16]>,
    /// Keys whose publish is waiting on a target lookup: when the wait began,
    /// and whether the lookup has since ended without finding anyone. One that
    /// found a set takes its wait with it. See [`ember_publish_awaits_lookup`].
    pub(super) ember_publish_target_waits: HashMap<[u8; 16], (i64, bool)>,
    /// When the current minute of awaited target lookups began, and how many
    /// it has started. See [`EMBER_MAX_AWAITED_TARGET_LOOKUPS_PER_MIN`].
    pub(super) ember_awaited_lookup_minute: Option<(std::time::Instant, usize)>,
    /// In-flight target lookups, search id to the key each is resolving.
    pub(super) ember_publish_target_lookups: HashMap<u32, [u8; 16]>,
    /// Whether those lookups keep finding nodes our table lacks. See
    /// [`ember_table_is_network`].
    pub(super) ember_table_coverage: EmberTableCoverage,
    /// Our key-epoch records waiting for a target lookup, by key. See
    /// [`hold_key_record_in`].
    pub(super) ember_key_record_holds: HashMap<[u8; 16], KeyRecordHold>,
    /// Held keys waiting for their lookup to start, a rotation's first.
    pub(super) ember_key_record_queue: std::collections::VecDeque<[u8; 16]>,
    /// Held keys whose lookup has landed, waiting for the search tick to
    /// publish them.
    pub(super) ember_key_records_ready: std::collections::VecDeque<[u8; 16]>,
    /// In-flight key-record lookups, search id to key. Apart from
    /// `ember_publish_target_lookups`, whose count bounds the library's.
    pub(super) ember_key_record_lookups: HashMap<u32, [u8; 16]>,
    /// Whether this session managed to read `store_ember.dat` (or found there was
    /// none to read). Only the shutdown save consults it, to tell an empty store
    /// from a file it never got to open — see `bootstrap::save_store`.
    pub(super) ember_store_loaded: bool,
    /// First stranger address to reach us unsolicited since the last reset, and
    /// when. A second one, from a different host and inside
    /// [`EMBER_UDP_REACHABLE_TTL_SECS`] of it, is what actually concludes our UDP
    /// port is open — see the reachability rule in `handle_ember_dht_inbound`.
    ///
    /// Timestamped because the pair has to be corroboration rather than a
    /// coincidence: the rule exists precisely because the list of paths that dial
    /// peers we hold no contact for is known to be incomplete, so an unaged first
    /// witness plus one uncovered dial hours later would be enough to conclude a
    /// filtered port is open.
    pub(super) ember_reach_witness: Option<(IpAddr, i64)>,
    /// Unix time a peer we had never contacted reached us on our own UDP port,
    /// which is the only Ember-native evidence that the port is open to the
    /// internet. `None` until that happens.
    ///
    /// Reachability otherwise comes entirely from the eD2K/KAD side —
    /// `firewalled` from the server's connect-back or KAD's firewall check,
    /// `udp_firewalled` from KAD's UDP probe. Both start pessimistic and
    /// `udp_firewalled` is only ever cleared by a KAD result, so a node running
    /// Ember with KAD switched off could never learn it was reachable and
    /// advertised every source record as firewalled for the life of the
    /// process. That fails safe, but it routes connections through a relay that
    /// did not need one, and it hides exactly the open-port nodes that make the
    /// best relays for everyone else. See [`ember_udp_reachable`].
    pub(super) ember_udp_reachable_at: Option<i64>,
    /// The last background outside-in probe we started, and the address and
    /// advertised TCP port it was about. See [`maybe_probe_from_outside`].
    pub(super) outside_probe_last: Option<(std::time::Instant, std::net::Ipv4Addr, u16)>,
    /// When we last pinged our named source buddy to keep its path to us open.
    pub(super) ember_buddy_keepalive_at: Option<std::time::Instant>,
    /// The Noise session last seen with each named buddy, to notice one that
    /// restarted and forgot the files it carries for us.
    pub(super) ember_buddy_sessions: super::ember_buddies::BuddySessions,
    /// Lookups for buddies firewalled sources name and we have never met, and
    /// the callbacks waiting on them.
    pub(super) ember_buddy_lookups: super::ember_buddies::BuddyLookups,
    /// The external address `ember_reach_witness` and `ember_udp_reachable_at`
    /// were earned under. The evidence is dropped when the address moves to a
    /// different one, not when it is merely unknown for a while: KAD
    /// disconnect clears the address until STUN reports the same one again.
    /// See [`reach_evidence_survives`].
    pub(super) ember_reach_external_ip: Option<Ipv4Addr>,
    /// When `external_ip` last changed.
    pub(super) external_ip_since: std::time::Instant,
    /// The address the firewall checker's verdicts are about, and when a move
    /// away from it last had them forgotten. See
    /// [`forget_port_verdicts_after_move`].
    pub(super) port_verdicts_ip: Option<Ipv4Addr>,
    pub(super) port_verdicts_forgotten_at: Option<std::time::Instant>,
    /// The address our source records carry. Unlike `external_ip` this is
    /// never cleared: an address that is unknown for a while has not moved.
    pub(super) ember_source_address: EmberSourceAddress,
    /// Whether `ember_source_address` changed since it was last written out.
    pub(super) ember_source_address_dirty: bool,
    /// When each peer's last browse of our shares was reported, so repeats
    /// inside the quiet window stay out of the log and off the screen. See
    /// [`shares_browse_is_new`].
    pub(super) shares_browsed_seen: HashMap<(SharesBrowser, bool), std::time::Instant>,
    /// KAD-bridge bootstrap bookkeeping (slice 13): when the bridge last
    /// DHT-pinged each KAD-learned Ember peer and how many of those pings have
    /// gone unanswered, so it moves through the `ember_noise_keys` cache
    /// instead of re-pinging the same freshest few every cycle, while still
    /// retrying a peer — after [`bridge_retry_after`], which lengthens with the
    /// count — so one lost ping isn't final. Anything a peer sends us clears its
    /// count, so proven-reachable peers never carry a backoff, only the rest in
    /// [`EMBER_BRIDGE_ANSWERED_REST`] if the table found no room for them.
    pub(super) ember_kad_bridge_attempted: HashMap<(Ipv4Addr, u16), (std::time::Instant, u32)>,

    /// When the 1 Hz cold-start bridge pass last ran, so it keeps its own
    /// spacing rather than inheriting the maintenance tick's per-cycle budget.
    /// See [`EMBER_BRIDGE_FAST_INTERVAL`].
    pub(super) ember_bridge_fast_at: Option<std::time::Instant>,
    /// How far the current overlay join has got. See [`EmberJoinProgress`].
    pub(super) ember_join_progress: EmberJoinProgress,

    /// Start of the current one-second gossip-probe window and how many probes
    /// it has spent, so a per-tick budget cannot be re-granted to every inbound
    /// frame. See `probe_ember_gossip_leads`.
    pub(super) ember_gossip_probe_window: (std::time::Instant, usize),

    /// Which peers' introductions have been worth probing. Decides how much of
    /// the gossip-probe budget one introducer may spend; see
    /// [`ember::dht::gossip`] for why it never refuses a contact outright and
    /// is not consulted while the table is starved.
    pub(super) ember_gossip_reputation: ember::dht::gossip::GossipReputation,

    /// When we last asked each friend for its Ember DHT contacts, and when we
    /// last answered that question for them. Kept apart so the two directions
    /// cannot throttle each other: a friend asking us on its own schedule says
    /// nothing about when we should next ask them.
    pub(super) ember_friend_contacts_asked: HashMap<[u8; 16], std::time::Instant>,
    /// Per friend: asks in a row that taught us nobody new, and when the next
    /// ask is due. See `ember_friend_contact_backoff`.
    pub(super) ember_friend_contact_backoff: HashMap<[u8; 16], (u32, std::time::Instant)>,
    /// When each contact that had not stated its reachability was last pinged
    /// to ask. See `ember_reach_probe_targets`.
    pub(super) ember_reach_probed: HashMap<ember::dht::EmberNodeId, std::time::Instant>,
    pub(super) ember_friend_contacts_served: HashMap<[u8; 16], std::time::Instant>,

    /// The same pair for `EMBER_EXT_DHT_MEET`: when we last asked each friend
    /// to meet over UDP, and when we last `PING`ed one for a meet (its ask or
    /// its answer). An ask stays here until the friend turns up as a verified
    /// contact (counted as a meet that worked) or its interval lapses.
    pub(super) ember_friend_meets_asked: HashMap<[u8; 16], std::time::Instant>,
    pub(super) ember_friend_meets_pinged: HashMap<[u8; 16], std::time::Instant>,

    /// Session store-ack/fail totals as of the previous Ember publish
    /// heartbeat, so that line can report a per-cycle delta next to the total
    /// instead of printing a lifetime counter among per-cycle ones.
    pub(super) ember_publish_beat_acked: u32,
    pub(super) ember_publish_beat_failed: u32,
    /// The storer's counters as of the previous store heartbeat.
    pub(super) ember_store_beat: EmberStoreBeat,
    /// EPX lists taken per address, `(count, window start)`; see
    /// `check_and_record_epx_rate`.
    pub(super) ember_epx_rate: HashMap<IpAddr, (u32, std::time::Instant)>,
    /// Diagnostic counters surfaced via `get_ember_diagnostics`. Increment
    /// from inside `network/mod.rs` (EPX events, peer-count snapshots) or
    /// from `ConnectionBroker::stats()` for broker-owned counters.
    pub(super) ember_diagnostics: EmberDiagnostics,
    /// Peak verified-contact counts, loaded from `ember_dht_highwater.json`
    /// so a restart does not reset the only long-run health signal.
    pub(super) ember_verified_highwater: EmberVerifiedHighwater,
    pub(super) ember_verified_highwater_dirty: bool,
    /// Shared anti-leech client-software filter. Held here so the
    /// settings command path can hot-swap the pattern list without the
    /// upload listener needing to re-subscribe; the upload server
    /// already holds an `Arc` clone of this same handle.
    pub(super) antileech: crate::security::antileech::SharedAntiLeechFilter,
    /// Mapping of ed2k file hash → AICH root hash we trust for it
    pub(super) aich_root_map: HashMap<[u8; 16], [u8; 20]>,
    /// When each callback placeholder row was inserted. Monotonic: on the wall
    /// clock a step back kept a placeholder that would never resolve on screen
    /// for the length of the step.
    pub(super) callback_row_pending_since: HashMap<(String, String, u16), std::time::Instant>,
    /// Semaphore limiting concurrent outgoing TCP connections for firewall checks
    pub(super) firewall_connect_semaphore: Arc<tokio::sync::Semaphore>,
    /// Global admission protects both the UDP response and TCP connect-back
    /// sides from spoofed-source amplification.
    pub(super) firewall_req_response_bucket: TokenBucket,
    pub(super) firewall_req_connect_bucket: TokenBucket,
    /// K18: per-IP cooldown timestamps for incoming FirewalledReq. An
    /// attacker with UDP spoof capability can send many FirewalledReq
    /// packets that each trigger an outgoing TCP connect-back attempt
    /// on our end (default 5s timeout, ~16 in flight). A simple 60s
    /// per-IP cooldown + compact size cap blocks that amplification
    /// without hurting legit peers (eMule only rechecks its firewall
    /// status once an hour).
    pub(super) firewall_req_cooldown: HashMap<Ipv4Addr, i64>,
    /// Ember friends currently connected (ember_hash -> last_seen_timestamp)
    pub(super) online_friends: HashMap<[u8; 16], i64>,
    /// The status each friend last sent on their current session. Read only
    /// for friends in `online_friends`, so an offline friend never shows one;
    /// dropped when the session ends or the friend is removed. A friend with
    /// no entry shows online.
    pub(super) friend_statuses: HashMap<[u8; 16], crate::types::FriendStatus>,
    /// The user has been idle past `auto_away_minutes`, so friends see Away
    /// while the chosen status is Online. See `friend_status::on_idle_check`.
    pub(super) idle_away: bool,
    /// When idle time was last read; `None` asks for a read on the next tick.
    pub(super) last_idle_check: Option<std::time::Instant>,
    /// Session-bound FIFO correlation for friend browse requests. See
    /// [`browse::PendingBrowseRequest`] for why a request ID alone is
    /// insufficient.
    pub(super) pending_browse_requests: PendingBrowseRequests,
    /// Short-lived dedup for inbound Ember chat messages: ember_hash ->
    /// (last message text, received-at timestamp). Only canonical v2 sessions
    /// can reach this map; the short window suppresses accidental same-session
    /// application retries without accepting generic transfer-path chat.
    pub(super) recent_ember_chat: HashMap<[u8; 16], (String, i64)>,
    /// Disappearing-message timers a friend named for something we have no
    /// row for yet, by friend and target, with when each arrived. The timer
    /// follows its message, but the message can still be on its way to the
    /// database, so it is held for `CHAT_EXPIRE_HOLD_SECS` and applied when the
    /// row lands. Bounded by `MAX_HELD_CHAT_EXPIRES` (both in `chat.rs`).
    pub(super) held_chat_expires: HashMap<([u8; 16], ember::crypto::ChatExpireTarget), (u32, i64)>,
    /// The chat mailbox round in progress, if any (`chat_mailbox.rs`).
    pub(super) chat_mailbox_round: Option<tokio::task::JoinHandle<()>>,
    /// When the last round started, which spaces out rounds asked for early.
    pub(super) chat_mailbox_last_round: Option<std::time::Instant>,
    /// A round was asked for early while one ran or too soon after: the tick
    /// starts it once it may.
    pub(super) chat_mailbox_rerun: bool,
    /// Shared Ember session map for sending outbound packets to friend connections
    pub(super) ember_sessions: upload_server::EmberSessionMap,
    /// Shared flag: set while the app is shutting down, so the upload listener
    /// stops accepting new connections and terminates active sessions before the
    /// multi-second save sequence tears their state down.
    ///
    /// Shutdown is the *only* thing that raises this, and the name says so on
    /// purpose. Going offline must not: eMule's global Disconnect stops the
    /// server connection and KAD and never touches its listen socket
    /// (`CemuleDlg::CloseConnection`; `CListenSocket::StopListening` is only
    /// called by `OnAccept` shedding load), so a disconnected eMule keeps serving
    /// the peers that already hold a queue slot or know its address. Two earlier
    /// rules tried to raise this on disconnect and both stopped uploads that
    /// should have kept running — see `handle_server_disconnect`.
    ///
    /// Nothing clears it, because there is no path back from shutdown.
    pub(super) uploads_halted_for_shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// Whether we have successfully registered with the rendezvous server
    pub(super) rendezvous_registered: bool,
    /// Last successful `/register` had intro *and* every pairwise presence
    /// miss, so existing keyed friends cannot resolve us. Kept in sync with
    /// the `ember:friend-discoverable` event; `IsFriendDiscoverable` is
    /// `rendezvous_registered && !last_presence_blocked`.
    pub(super) last_presence_blocked: bool,
    /// The last successful `/register` said this identity is online on
    /// another device too. What `ember:friend-discoverable` carries as
    /// `elsewhere`, kept for a window that opens between two heartbeats.
    pub(super) identity_online_elsewhere: bool,
    /// Invalidates late initial/heartbeat results after timeout/disconnect.
    pub(super) rendezvous_register_generation: u64,
    /// The beat the next `/register` selects its rooms with. See
    /// [`select_rendezvous_rooms`].
    ///
    /// Apart from the generation above because that one also moves on
    /// failures, the watchdog and resets, each of which skipped a slice of
    /// rooms that was never registered. This advances only when a
    /// registration lands, so a retry publishes the rooms that were missed.
    pub(super) rendezvous_room_beat: u64,
    /// The beat the last successful `/register` used, so neighbor dialing
    /// walks the rooms we were actually published for.
    pub(super) rendezvous_published_beat: u64,
    /// Last time we registered with the rendezvous server (for heartbeat)
    pub(super) rendezvous_last_register: Option<std::time::Instant>,
    /// When the last presence heartbeat was spawned, including failures.
    /// Separated from `rendezvous_last_register` so a failed attempt can
    /// back off without the success-path 120s clock (which is cleared on
    /// error so the first retry is fast).
    pub(super) rendezvous_last_attempt: Option<std::time::Instant>,
    /// Consecutive failed presence heartbeats. Drives
    /// [`presence_failure_retry_secs`]; reset on success.
    pub(super) rendezvous_register_fail_streak: u32,
    /// A registration failed since the last that did not. Unlike the streak, a
    /// new address does not reset it.
    pub(super) rendezvous_was_down: bool,
    /// When the last forced refresh was requested. A registration started
    /// before it may predate what the refresh is for (a reset intro secret, a
    /// new friend), so that attempt's success must not restart the heartbeat
    /// clock and cancel the refresh.
    pub(super) rendezvous_force_register_at: Option<tokio::time::Instant>,
    /// Tracks active outbound friend session tasks to prevent duplicates.
    /// ember_hash -> Instant when the session was started.
    pub(super) outbound_session_tasks: HashMap<[u8; 16], std::time::Instant>,
    /// Whether the initial friend search has been queued after connect
    pub(super) friend_search_initial_done: bool,
    /// Friends still owed a startup presence lookup, drained
    /// [`INITIAL_FRIEND_SEARCH_PER_TICK`] at a time by the bootstrap timer.
    /// Filtered against live state on the way out, so anyone who turns up on
    /// their own before their turn costs nothing.
    pub(super) friend_search_initial_queue: Vec<[u8; 16]>,
    /// When the initial friend search started (for 30-min auto-retry cutoff)
    pub(super) friend_search_started_at: Option<std::time::Instant>,
    /// When the startup sweep began waiting for the network to be ready to
    /// dial friends (see `friends::startup_sweep_ready`).
    pub(super) friend_search_waiting_since: Option<std::time::Instant>,
    /// When the startup sweep's follow-up pass is due. Set once the sweep's
    /// queue has emptied.
    pub(super) friend_search_followup_at: Option<std::time::Instant>,
    /// The follow-up pass has run; there is only ever one per connection.
    pub(super) friend_search_followup_done: bool,
    /// Backoff tracker for friend reconnection: ember_hash -> last attempt time.
    /// Prevents tight reconnect loops when sessions fail immediately.
    pub(super) friend_reconnect_last: HashMap<[u8; 16], std::time::Instant>,
    /// Friends whose connection ended and who have not been back, for a few
    /// more tries to reach them.
    pub(super) friend_reconnects: HashMap<[u8; 16], super::friends::FriendReconnect>,
    /// When friends were last asked for the downloads that are from them.
    pub(super) friends_asked_at: Option<std::time::Instant>,
    /// Friends' messages the disk would not take, to be stored once it does.
    pub(super) unsaved_chat: VecDeque<super::chat::InboundChat>,
    /// Friends whose messages were lost to a locked history, and the user told.
    pub(super) locked_chat_told: HashSet<[u8; 16]>,
    /// When the last relay offer to us came, for how often to ask for more.
    pub(super) relay_offer_last: Option<std::time::Instant>,
    /// People told on a session of theirs that we refused or removed them,
    /// when and which: a request that crossed the answer is not a new one.
    pub(super) friend_verdicts_answered:
        HashMap<[u8; 16], (std::time::Instant, crate::network::FriendRequestVerdict)>,
    /// Shared registry of active download trackers — the shutdown path iterates
    /// this to persist `.part.met` files when download tasks are aborted.
    pub(super) tracker_registry: SharedTrackerRegistry,
    /// Cached NAT type info for LowID-to-LowID hole-punch decisions
    pub(super) nat_info: ember::nat::NatInfo,
    /// Invalidates NAT probe results that arrive after a watchdog/disconnect
    /// has superseded the task.
    pub(super) nat_probe_generation: u64,
    /// Invalidates mapping keep-alive (STUN/TCP-hold) cycle results that
    /// arrive after a reset has superseded them — a `NetworkState` field (not
    /// a loop-local) specifically so `reset_stun_keepalive_session` can bump
    /// it and stop a stale in-flight result from re-populating
    /// `external_udp_port` / `stun_sourced_udp_port` / advertise ports right
    /// after clearing them.
    pub(super) mapping_ka_generation: u64,
    /// Live-updated mirror of `nat_info` (plus the QUIC endpoint once
    /// available) shared with spawned friend-dial tasks via
    /// `connect_friend_with_fallback`, so a fresh read right before the
    /// hole-punch attempt sees the current values instead of whatever was
    /// true when the task was spawned — see `FriendNatContext`'s doc
    /// comment. Kept in sync wherever `nat_info` or `connection_broker` is
    /// updated.
    pub(super) friend_nat_context: ember::nat::SharedFriendNatContext,
    /// Connection broker for LowID-to-LowID transfers via hole-punch/relay
    pub(super) connection_broker: Option<ember::broker::ConnectionBroker>,
    /// Broker event receiver (fed by ConnectionBroker, consumed in main select loop)
    pub(super) broker_event_rx: Option<mpsc::Receiver<ember::broker::BrokerEvent>>,
    /// Manages relay sessions when this node acts as a relay for other peers
    pub(super) relay_manager: Arc<tokio::sync::Mutex<ember::relay::RelayManager>>,
    /// Peer reputation tracking (score, ban, decay)
    pub(super) reputation: ember::reputation::ReputationManager,
    /// Digest of the relay offer last delivered to each friend, so a steady set
    /// is sent once rather than every tick.
    ///
    /// Keyed by `(session_id, digest)` rather than digest alone. Pruning to live
    /// sessions was supposed to re-offer the set to a friend who reconnects, but
    /// a reconnect reinstates the same Ember hash, so the entry survived and the
    /// friend waited out the refresh bucket — up to ten minutes — before hearing
    /// anything. The session id changes on every new session, which is exactly
    /// the event that should invalidate this.
    pub(super) friend_relay_offer_sent: HashMap<[u8; 16], (u64, u64)>,
    /// Our own Ed25519 public key, so relay admission can recognise our own
    /// attestation coming back to us: a friend on 1.9.2 or older folds it into
    /// the set it forwards, and it returns on the next exchange. Admitting it would let the broker
    /// pick us as our own relay.
    pub(super) local_ed25519_pubkey: [u8; 32],
    /// When each friend's last accepted relay offer was processed.
    ///
    /// Verifying an offer costs up to `MAX_RELAY_ATTESTATIONS` Ed25519
    /// signature checks on the network loop. A friend is authenticated, not
    /// trusted, so nothing stops a malicious or compromised one from sending
    /// offers back to back; this throttles the cost to once per
    /// [`FRIEND_RELAY_OFFER_MIN_INTERVAL`] regardless of how fast they arrive.
    pub(super) friend_relay_offer_seen: HashMap<[u8; 16], std::time::Instant>,
    /// Last unsolicited file offer accepted from each friend, throttling the
    /// prompts one of them can raise. See [`FRIEND_FILE_OFFER_MIN_INTERVAL`].
    pub(super) friend_file_offer_seen: HashMap<[u8; 16], std::time::Instant>,
    /// Ember-native Noise transport. Always initialised at network
    /// startup so the dispatch decision in `handle_udp_packet` can be
    /// gated purely on `settings.ember_native_enabled` — toggling the
    /// flag at runtime is observable on the next packet without
    /// reinitialising state. Sessions are cleared when the flag flips
    /// off so a stale handshake from the "on" period cannot decrypt
    /// later traffic if the user re-enables.
    pub(super) ember_transport: ember::transport::EmberTransport,
    /// Pending `EmberControlMessage::Ping` requests we sent and are
    /// waiting on a `Pong` for. Keyed by the wire `nonce`. Each entry
    /// carries the start time (for RTT) and a oneshot the harness
    /// command awaits with a timeout. Bounded by the cap below so
    /// a misbehaving peer cannot grow the map without limit.
    pub(super) ember_pending_pings: HashMap<u64, (std::time::Instant, oneshot::Sender<std::time::Duration>)>,
    /// Ember-native DHT engine: our Ed25519 DHT identity, the Kademlia
    /// routing table, and the PING/PONG driver. Always constructed at
    /// startup (like `ember_transport`) so the dispatch path can route
    /// DHT frames whenever `ember_native_enabled` is on, without
    /// reinitialising state when the flag toggles. Contacts are learned
    /// from any validly-signed inbound frame and seeded manually via
    /// the harness `add_ember_dht_contact` command.
    pub(super) ember_dht: ember::dht::engine::EmberDht,
    /// Slice 14: per-IP Ember DHT rate limits.
    pub(super) ember_dht_protection: ember::dht::protection::DhtProtection,
    /// Slice 19: observed-IP voting from PONG payloads (NAT self-discovery).
    pub(super) ember_observed_votes: ember::dht::observed::EmberObservedIpVotes,
    /// Set when the votes confirm an address other than `external_ip`, so the
    /// event loop asks STUN again even when the activity gate would not.
    pub(super) ember_observed_ip_moved: bool,
    /// Expected Ember BLAKE3 digests a transfer will enforce at completion
    /// (ed2k -> digest plus the evidence behind it). Seeded from DHT records,
    /// from the row the user clicked, and from locally hashed files; conflicts
    /// are resolved by [`seed_ember_content_hash`], never by arrival order.
    pub(super) ember_content_hashes: HashMap<[u8; 16], EmberDigestPin>,
    /// Pending Ember DHT `PING` requests awaiting a `PONG`, keyed by the
    /// wire `request_id`. Mirrors `ember_pending_pings` (the control
    /// ping map) and is bounded by `MAX_EMBER_PENDING_PINGS`.
    pub(super) ember_dht_pending_pings:
        HashMap<u32, (std::time::Instant, SocketAddr, oneshot::Sender<std::time::Duration>)>,
    /// Pending Ember DHT `FIND_NODE` requests awaiting a `FOUND_NODE`,
    /// keyed by `request_id`. The waiter receives the contacts the peer
    /// returned. Bounded by `MAX_EMBER_PENDING_PINGS`.
    /// The destination is kept alongside the waiter so an answer has to come
    /// from the peer the query went to, the way `ember_dht_pending_pings`
    /// already requires. Request ids come from one guessable counter, so
    /// matching on the id alone let any peer holding a session answer somebody
    /// else's query with its own contact list.
    pub(super) ember_dht_pending_finds: HashMap<
        u32,
        (
            std::time::Instant,
            SocketAddr,
            oneshot::Sender<Vec<EmberDhtContactInfo>>,
        ),
    >,
    /// Active iterative Ember DHT lookups (slice 4). The state machine
    /// (shortlist, α-parallelism, convergence) lives in `SearchManager`;
    /// the network task drives it by sending `FIND_NODE` frames and
    /// feeding `FOUND_NODE` answers back in.
    pub(super) ember_search: ember::dht::search::SearchManager,
    /// In-flight iterative-lookup queries keyed by the **wire**
    /// `request_id` of the `FIND_NODE` we sent, so an arriving
    /// `FOUND_NODE` can be routed to the right search and shortlist
    /// entry, and stale queries can be expired.
    pub(super) ember_dht_search_requests: HashMap<u32, EmberSearchRequest>,
    /// Each node's lookup round trips, which set its queries' budgets; see
    /// `ember_dht::LookupRttTable`.
    pub(super) ember_lookup_rtt: super::ember_dht::LookupRttTable,
    /// Silence already held against a contact, and addresses that have just
    /// ignored a handshake; see `ember_dht::ContactSilence`.
    pub(super) ember_contact_silence: super::ember_dht::ContactSilence,
    /// Iterative-lookup waiters keyed by `search_id`. Resolved with the
    /// closest contacts that responded once the search converges (or
    /// with an empty set if it times out).
    pub(super) ember_dht_pending_lookups: HashMap<u32, oneshot::Sender<Vec<EmberDhtContactInfo>>>,
    /// Value-lookup (`FIND_VALUE`) waiters keyed by `search_id`. Resolved
    /// with the verified record blobs the search gathered once it converges, or
    /// is cancelled (see [`EmberValueAnswer::finished`]). Kept separate from
    /// `ember_dht_pending_lookups` because a value lookup yields records,
    /// not contacts.
    pub(super) ember_dht_pending_value_lookups: HashMap<u32, oneshot::Sender<EmberValueAnswer>>,
    /// Active keyword/source publishes (slice 5). `PublishManager` tracks
    /// the targeted nodes and their acks; the network task drives it by
    /// sending `STORE_RECORD` frames and feeding `STORE_ACK`s back in.
    pub(super) ember_publish: ember::dht::publish::PublishManager,
    /// In-flight publish `STORE_RECORD`s keyed by the **wire** `request_id`
    /// of the store we sent, so an arriving `STORE_ACK` can be routed to
    /// the right publish and target, and stale stores can be expired.
    pub(super) ember_dht_publish_requests: HashMap<u32, EmberPublishRequest>,
    /// Publish waiters keyed by `publish_id`. Resolved with the store
    /// tally once every targeted node has acked, failed, or timed out.
    pub(super) ember_dht_pending_publishes: HashMap<u32, oneshot::Sender<EmberPublishResult>>,
    /// In-flight maintenance liveness pings (slice 6) keyed by the wire
    /// `request_id`, mapping to the pinged contact and when the ping went
    /// out. A `PONG` clears the entry; the 1-second sweep faults and
    /// eventually evicts contacts whose entry outlives
    /// `EMBER_MAINT_PING_TIMEOUT`. Unlike `ember_dht_pending_pings` these
    /// have no waiter — they exist purely to drive eviction.
    pub(super) ember_dht_maint_pings: HashMap<u32, EmberMaintPing>,
    /// When each shared file's Ember DHT *source* record next falls due,
    /// keyed by its 16-byte eD2K hash (slice 9): `EMBER_SOURCE_REPUBLISH`
    /// after it was last placed. Mirrors KAD's per-file source-publish
    /// schedule but is driven independently of KAD connectivity so it works
    /// on a KAD-less network. A file with no entry is due now.
    pub(super) ember_source_publish_at: HashMap<[u8; 16], std::time::Instant>,
    /// The buddies our firewalled source records are named at now, the
    /// longest-serving first. Each relays a buddy's per-sender allowance a
    /// minute, so a library one cannot keep on is spread over a few
    /// (`ember_source_buddies_wanted`).
    pub(super) ember_named_source_buddies: Vec<ember::dht::EmberNodeId>,
    /// The buddy, endpoint and key each file's source record out names. A
    /// file whose buddy is no longer named, or moved, is republished rather
    /// than left pointing searchers at it until its own republish comes
    /// round; the rest stay as they are. Kept through a gap in which none is
    /// named: the same buddy coming back as it was is not a change, and
    /// making the whole library due again for it re-proxied everything after
    /// every blip.
    pub(super) ember_record_buddies: HashMap<[u8; 16], super::ember_publishing::EmberRecordBuddy>,
    /// Whether a buddy has been named since the session began or we were last
    /// reachable: until then the records out name none we relay through.
    pub(super) ember_relaying: bool,
    /// Our TCP port and its verdict as the last publish pass saw them. A change
    /// counts once two passes in a row agree on it.
    pub(super) ember_source_reach_seen: Option<(u16, Option<bool>)>,
    /// Who lately spoke a version of the overlay this build does not.
    pub(super) ember_version_refusals: super::ember_dht::VersionRefusals,
    /// The last count of files Ember can publish, and when. See
    /// [`ember_publishable_total`].
    pub(super) ember_publishable_total: Option<(std::time::Instant, u32)>,
    /// Files the last firewalled publish pass could have kept on, for how
    /// many buddies the next one names.
    pub(super) ember_relayed_publishable: usize,
    /// Unix-second copy of the source-publish stamps, written to known.met
    /// so a restart does not treat the whole library as never-published.
    pub(super) ember_source_publish_unix: HashMap<[u8; 16], u32>,
    /// When each shared file's Ember DHT *keyword* records next fall due,
    /// keyed by its 16-byte eD2K hash (slice 8): `EMBER_KEYWORD_REPUBLISH`
    /// after they were last placed. A file with no entry is due now.
    pub(super) ember_keyword_publish_at: HashMap<[u8; 16], std::time::Instant>,
    /// Unix-second copy of the keyword-publish stamps, written to known.met
    /// so a restart does not republish every keyword on launch.
    pub(super) ember_keyword_publish_unix: HashMap<[u8; 16], u32>,
    /// Tells when the wall clock has parted from the one the two schedules
    /// above run on. See [`resync_ember_publish_schedule`].
    pub(super) ember_publish_clock: super::ember_publishing::EmberPublishClock,
    /// Shared files whose Ember DHT source record has been acknowledged by
    /// at least one storer, keyed by 16-byte eD2K hash. Drives the Library
    /// "Ember" badge, the same way `PublishManager`'s source timestamps
    /// drive the KAD badge.
    ///
    /// Deliberately *not* derived from `ember_source_publish_at`: that map
    /// is a scheduling clock and `charge_ember_publish_round` stamps it
    /// for rounds that were never confirmed, so a file nobody stored would
    /// otherwise light up the badge.
    pub(super) ember_published_sources: HashSet<[u8; 16]>,
    /// In-flight Ember DHT *keyword* searches started for a user search
    /// (slice 10), keyed by `search_id` -> the originating search context.
    /// Distinct from the dev value-lookup waiters
    /// (`ember_dht_pending_value_lookups`): completion feeds the streaming
    /// search-results pipeline rather than a oneshot.
    pub(super) ember_keyword_searches: HashMap<u32, EmberKeywordSearch>,
    /// Keyword-search result batches gathered by completed Ember DHT
    /// lookups (slice 10), awaiting async emit. Completion is detected
    /// synchronously in `maybe_finish_ember_search`, but emitting needs the
    /// async enrich pipeline + app_handle, so batches are buffered here and
    /// drained on the next `ember_search_timer` tick.
    pub(super) ember_pending_keyword_results: Vec<EmberKeywordResultBatch>,
    /// In-flight Ember DHT source lookups for active/pending downloads
    /// (slice 9), keyed by `search_id`, mapping to the `(transfer_id,
    /// file_hash)` the lookup is for so `FOUND_VALUE` records can be parsed
    /// into sources and injected into the matching download.
    pub(super) ember_download_source_searches: HashMap<u32, (String, [u8; 16])>,
    /// Per-download Ember DHT source-search throttle (slice 9), keyed by
    /// `transfer_id` → `(last_search_unix, search_count)`. Mirrors
    /// `active_kad_search_state`: the `search_count` drives the
    /// `ember_source_search_interval` backoff so a long-running download
    /// queries the DHT eagerly at first, then progressively less often.
    pub(super) ember_source_search_state: HashMap<String, (std::time::Instant, u32)>,
    /// Sources parsed from completed Ember DHT source lookups, awaiting
    /// async injection into the matching downloads (slice 9). The
    /// completion point (`maybe_finish_ember_search`) is synchronous, but
    /// injection (`handle_epx_sources`) is async, so results are buffered
    /// here and drained on the next `ember_search_timer` tick.
    pub(super) ember_pending_source_injections: Vec<([u8; 16], Vec<ember::dht::publish::DiscoveredSource>)>,
    /// Buddy-relayed Ember `CALLBACK`s asking us (firewalled publisher) to
    /// connect-and-serve the searcher. Drained on the search timer, which
    /// has `connect_serve_tx`.
    pub(super) ember_pending_callback_connects: Vec<ember::dht::engine::CallbackConnect>,
    /// eD2K `OP_DIRECTCALLBACKREQ`s waiting to be dialed back, drained with
    /// `ember_pending_callback_connects` on the search timer.
    pub(super) pending_direct_callbacks: Vec<ember::dht::engine::CallbackConnect>,
    /// When each requester IP last had a direct callback accepted; eMule
    /// allows one per 180 s (`CClientList::AllowCalbackRequest`).
    pub(super) direct_callback_requests: HashMap<Ipv4Addr, std::time::Instant>,
    /// Firewalled source records waiting for `PROXY_STORE_ACK` before overlay
    /// `STORE_BATCH`. Keyed by `(buddy, request_id)`.
    pub(super) ember_pending_proxy_overlay: HashMap<(ember::dht::EmberNodeId, u32), EmberPendingProxyOverlay>,
    /// How much of each buddy's `PROXY_STORE` allowance we have used, and
    /// which buddies have stopped answering.
    pub(super) ember_proxy_buddies: EmberProxyBuddyPacer,
    /// Channel gossip ids already persisted or flooded this session.
    pub(super) channel_gossip_seen: HashMap<[u8; 16], std::time::Instant>,
    pub(super) channel_gossip_seen_order: VecDeque<[u8; 16]>,
    /// Timestamps of recent relayed `CHANNEL_MSG` frames (token bucket).
    pub(super) channel_gossip_sent_times: VecDeque<std::time::Instant>,
    /// The same, for frames this user originated.
    ///
    /// Separate from the relay bucket because the two deserve opposite
    /// treatment when the room is busy. Relaying is work done on the mesh's
    /// behalf and shedding it is how a flood stops spreading; a line the user
    /// typed is the one frame in the system that has no second chance, since
    /// the local copy is already stored and on screen, so dropping it shows
    /// them a message the room never received.
    pub(super) channel_gossip_local_times: VecDeque<std::time::Instant>,
    /// Originated gossip that had no neighbor (or hit the local send budget)
    /// and is waiting to be tried again.
    pub(super) channel_origin_retry: VecDeque<(std::time::Instant, Vec<u8>)>,
    /// Delivery verdicts for originated lines — `(channel_id, msg_id,
    /// delivery)` — buffered until the tick that can persist and emit them.
    /// See [`note_channel_delivery`].
    pub(super) channel_delivery_notes: VecDeque<([u8; 16], [u8; 16], i64)>,
    /// Where a full verdict buffer is flushed from outside the tick.
    pub(super) channel_delivery_sink: (Arc<Database>, crate::host::AppHandle),
    /// Inbound `CHANNEL_MSG` timestamps keyed by the DHT hop's node id.
    pub(super) channel_gossip_from_times: HashMap<[u8; 16], VecDeque<std::time::Instant>>,
    /// Room row plus derived content keys, memoised for the packet paths.
    /// See [`cached_channel_view`].
    pub(super) channel_view_cache: HashMap<[u8; 16], CachedChannelView>,
    /// Inbound chat timestamps keyed by (room, signed author), so one member
    /// cannot flood a room by spreading the load across many hops.
    pub(super) channel_gossip_author_times:
        HashMap<([u8; 16], [u8; 32]), VecDeque<std::time::Instant>>,
    /// Inbound catch-up requests keyed by (room, signed requester), on their
    /// own far tighter budget than chat: answering one costs us up to
    /// `CHANNEL_HISTORY_SYNC_MAX` sealed unicasts, so it is the one frame where
    /// the asker spends less than we do.
    pub(super) channel_history_sync_times:
        HashMap<([u8; 16], [u8; 32]), VecDeque<std::time::Instant>>,
    /// Inbound typing signals keyed by (room, signed author). Apart from the
    /// chat budget so a member's typing cannot spend what their next line needs.
    pub(super) channel_typing_recv_times:
        HashMap<([u8; 16], [u8; 32]), VecDeque<std::time::Instant>>,
    /// Typing signals this device has sent, per room. Each one is a datagram
    /// to every reachable member, so the ceiling holds whatever the UI asks.
    pub(super) channel_typing_sent_times: HashMap<[u8; 16], VecDeque<std::time::Instant>>,
    /// Last history-sync request per (channel_id, neighbor pubkey), stamped on
    /// the attempt whether or not any path to the neighbor was found.
    pub(super) channel_history_sync_at: HashMap<([u8; 16], [u8; 32]), std::time::Instant>,
    /// Latest publish of each owned room's committed handoff record: the
    /// publish id while one is out, and when it was started.
    pub(super) channel_handoff_publishes: HashMap<[u8; 16], (Option<u32>, i64)>,
    /// Rooms whose handoff is being finished right now. Shared with the tasks
    /// that do it, so the publish acknowledgement and the periodic driver
    /// cannot both hand the registry name over.
    pub(super) channel_handoff_completing: Arc<std::sync::Mutex<HashSet<[u8; 16]>>>,
    /// Rooms whose committed handoff has already been reported as not landing,
    /// so the report goes out once per window rather than every pass.
    pub(super) channel_handoff_failure_noted: HashSet<[u8; 16]>,
    /// When the latest handoff fetch of each owned room that found no record
    /// of ours was started. What tells a commitment that was never stored from
    /// one whose acknowledgement went missing.
    pub(super) channel_handoff_absent_at: HashMap<[u8; 16], i64>,
    /// Consecutive history-sync attempts that found no path to the neighbor,
    /// per (channel_id, neighbor pubkey). Cleared on a send; drives
    /// [`ember::channel::history_sync_retry_secs`].
    pub(super) channel_history_sync_failures: HashMap<([u8; 16], [u8; 32]), u32>,
    /// The room's [`Self::channel_history_sync_ingested`] count when we last
    /// asked this neighbor.
    ///
    /// The stamp above is written when a request is *sent*, so it cannot tell
    /// a neighbor who had nothing to add from one that is still feeding us a
    /// backlog — both wait the full five minutes. A reply is not a frame we
    /// can correlate (it arrives as ordinary gossip), but its lines have a
    /// shape of their own. When more of them have landed since the ask, the
    /// gap is still closing and this neighbor is worth asking again on the
    /// shorter [`ember::channel::CHANNEL_HISTORY_WALK_SECS`] rather than the
    /// idle interval. The room's newest timestamp cannot stand in for this:
    /// live chat advances it too.
    pub(super) channel_history_sync_mark: HashMap<([u8; 16], [u8; 32]), i64>,
    /// Lines stored per room from catch-up-shaped frames this session. See
    /// [`ember::channel::gossip_is_catch_up_shaped`].
    pub(super) channel_history_sync_ingested: HashMap<[u8; 16], i64>,
    /// In-flight FIND_VALUE of channel presence keys (`search_id` → channel).
    pub(super) ember_channel_presence_searches: HashMap<u32, [u8; 16]>,
    /// Presence blobs accumulated for a channel while any FIND_VALUE for it
    /// is still in flight. Applied only when the last search completes, so
    /// current and previous epoch are newest-wins together rather than two
    /// independent races.
    pub(super) ember_channel_presence_buffer: HashMap<[u8; 16], Vec<Vec<u8>>>,
    /// Presence blobs waiting for DB upsert + UI emit (async drain).
    pub(super) ember_pending_channel_presence: Vec<([u8; 16], Vec<Vec<u8>>)>,
    /// The room lookup results being written off the loop. One at a time, so
    /// batches land in the order their lookups finished.
    pub(super) ember_channel_ingest:
        Option<tokio::task::JoinHandle<super::channel_membership::ChannelIngestResults>>,
    /// The rooms whose moderation lookups `ember_channel_ingest` is writing,
    /// and whether one of them counts as a read
    /// (`channel_membership::moderation_look_answered`).
    pub(super) ember_channel_ingest_moderation: HashMap<[u8; 16], bool>,
    /// The same for lookups that have ended and wait for the next ingest.
    pub(super) channel_moderation_look_read: HashMap<[u8; 16], bool>,
    /// Last presence FIND_VALUE start per channel.
    pub(super) channel_presence_fetch_at: HashMap<[u8; 16], i64>,
    /// Looks in a row that found nobody else in a room not on screen, for how
    /// long the next one waits. Opening or joining the room starts it over.
    pub(super) channel_presence_empty_looks: HashMap<[u8; 16], u32>,
    /// The one room the user currently has open, if any.
    ///
    /// Presence costs are paid per room, and a user who has joined thirty of
    /// them is reading one. Walking and beating that one harder is the whole
    /// difference between a roster that is right when somebody looks at it and
    /// one that is right five minutes later.
    pub(super) channel_focused: Option<[u8; 16]>,
    /// Last mesh presence beat per channel.
    pub(super) channel_beacon_beat_at: HashMap<[u8; 16], i64>,
    /// Freshest beacon held per room, keyed by the member that signed it.
    ///
    /// Bounded by the roster, because a beacon is only kept for a member the
    /// roster already admits — the cap and eviction rules in
    /// `upsert_channel_member` are what stop a flood of invented identities
    /// becoming gossip neighbors, and this map must not be a way around them.
    pub(super) channel_beacons: HashMap<[u8; 16], HashMap<[u8; 32], ember::channel::PresenceBeacon>>,
    /// Last time a member's beacon was passed on as a flood, per (room, member).
    pub(super) channel_beacon_flood_at: HashMap<([u8; 16], [u8; 32]), i64>,
    /// Rolling `(window start, count)` of members a room's roster has gained
    /// from beacons, which is the one thing this layer must not make cheap.
    pub(super) channel_beacon_inserts: HashMap<[u8; 16], (i64, usize)>,
    /// Roster rows whose `last_seen` moved since the last presence emit.
    ///
    /// Coalesced rather than emitted as they land: a busy room touches the same
    /// handful of rows many times a second, and the UI only needs to know where
    /// they ended up.
    pub(super) channel_presence_dirty: HashMap<[u8; 16], HashMap<[u8; 32], i64>>,
    /// In-flight FIND_VALUE of channel moderation keys (`search_id` → channel).
    pub(super) ember_channel_moderation_searches: HashMap<u32, [u8; 16]>,
    /// Moderation blobs waiting for DB apply + UI emit (async drain), with how
    /// many peers answered the search that produced them. Zero means we learned
    /// nothing either way, which succession has to tell apart from a room whose
    /// owner really has stopped publishing.
    pub(super) ember_pending_channel_moderation: Vec<([u8; 16], Vec<Vec<u8>>, usize)>,
    /// Last moderation FIND_VALUE start per channel.
    pub(super) channel_moderation_fetch_at: HashMap<[u8; 16], i64>,
    /// Last owner moderation STORE per channel.
    pub(super) channel_moderation_publish_at: HashMap<[u8; 16], i64>,
    /// When the newest moderation lookup some peer answered began, per
    /// channel: how fresh this device's view of the network's snapshot is.
    pub(super) channel_moderation_looked_at: HashMap<[u8; 16], i64>,
    /// When a due owner republish first asked for, or began waiting on, a
    /// fresh look at the network's snapshot
    /// (`channel_membership::owner_republish_read_gate`).
    pub(super) channel_republish_read_asked: HashMap<[u8; 16], i64>,
    /// How long a due owner republish has been putting itself off for want of
    /// an answered look, and when it last did; cleared once it signs.
    pub(super) channel_republish_deferred: HashMap<[u8; 16], (i64, i64)>,
    /// The older epoch whose key records are being renewed, if any, and when
    /// the rooms we own were last looked over for one
    /// (`channel_membership::maybe_renew_retained_channel_epochs`).
    pub(super) channel_retained_renewal: Option<super::channel_membership::RetainedEpochRenewal>,
    pub(super) channel_retained_scan_at: i64,
    /// The epoch the owner pass last re-sealed for each room we own, and when
    /// (`channel_membership::maybe_publish_owned_channel_records`).
    pub(super) channel_epoch_resealed: HashMap<[u8; 16], (i64, i64)>,
    /// Key records of each owned room's current epoch still to start, as the
    /// publish table has room (`channel_membership::drain_channel_epoch_handouts`).
    pub(super) channel_epoch_handouts: HashMap<[u8; 16], super::channel_membership::EpochHandout>,
    /// Owner moderation STOREs in flight, by publish id, so one that stores
    /// nowhere is retried soon (`channel_membership::note_owner_snapshot_finished`).
    pub(super) owner_snapshot_publishes: HashMap<u32, [u8; 16]>,
    /// A room was just left: publish its leave notice on the next tick rather
    /// than the next minute, by when Ember may be closed.
    pub(super) channel_departures_now: bool,
    /// Moderation lookups started per channel this session, which is what
    /// settings lookups ride: one on every third.
    pub(super) channel_moderation_passes: HashMap<[u8; 16], u64>,
    /// Rooms whose settings record is to be looked up on the next pass.
    pub(super) channel_settings_fetch_owed: HashSet<[u8; 16]>,
    /// In-flight FIND_VALUE of channel settings keys (`search_id` → channel).
    pub(super) ember_channel_settings_searches: HashMap<u32, [u8; 16]>,
    /// Settings blobs waiting for the database.
    pub(super) ember_pending_channel_settings: Vec<([u8; 16], Vec<Vec<u8>>)>,
    /// What this device last published as each owned room's settings, and when
    /// it is due again. See [`super::channel_membership::maybe_publish_channel_settings`].
    pub(super) channel_settings_published:
        HashMap<[u8; 16], super::channel_membership::ChannelSettingsPublished>,
    /// Last Channel-username refresh against Rendezvous.
    pub(super) channel_username_refresh_at: i64,
    /// Rendezvous base URL, refreshed from settings on the channel heartbeat.
    /// Cached because the gossip handlers need it to hand a room's registry
    /// name to its successor, and they are several layers below the loop that
    /// holds `AppSettings`.
    pub(super) rendezvous_url: String,
    /// Member Ed25519 → Noise static key from presence extra (no IP).
    pub(super) ember_channel_noise_keys: HashMap<[u8; 32], ([u8; 32], std::time::Instant)>,
    /// When `channel_member_touches` was last written through to SQLite. See
    /// [`flush_channel_member_touches`].
    pub(super) channel_member_touch_flushed_at: Option<std::time::Instant>,
    /// Channel roster as last read from SQLite, when, and at which generation.
    /// See [`channels_lite_cached`].
    pub(super) channel_roster_cache:
        Option<(Arc<Vec<crate::storage::database::StoredChannel>>, std::time::Instant, u64)>,
    /// Last rendezvous lookup attempt per neighbor Ed25519 pubkey.
    pub(super) channel_neighbor_lookup_at: HashMap<[u8; 32], std::time::Instant>,
    /// When a neighbor we hold no contact for was last walked for, and how many
    /// walks in a row have not found it.
    pub(super) channel_neighbor_walks: HashMap<[u8; 32], (std::time::Instant, u32)>,
    pub(super) channel_neighbor_lookup_inflight: HashSet<[u8; 32]>,
    /// When a lookup last handed us a neighbor's address and we pinged it. A
    /// later lookup for the same neighbor means the ping never became a
    /// contact, which is when the room relay is offered as well.
    pub(super) channel_neighbor_pinged_at: HashMap<[u8; 32], std::time::Instant>,
    /// Earliest tick at which [`maybe_dial_channel_neighbors`] should read the
    /// member roster again. `None` means "next tick". See
    /// [`CHANNEL_NEIGHBOR_IDLE_RESCAN`].
    pub(super) channel_neighbor_scan_after: Option<std::time::Instant>,
    /// Live channel-capability WebSocket relays (`peer Ed25519` → outbound).
    ///
    /// Keyed with the session id that registered the outbox so a close can be
    /// matched against it — see [`ChannelRelayEvent::Closed`].
    pub(super) channel_relay_outboxes: HashMap<[u8; 32], (u64, mpsc::Sender<Vec<u8>>)>,
    /// Peers with a session being negotiated but not yet open.
    ///
    /// The duplicate guard used to read `channel_relay_outboxes`, which is only
    /// populated once the ticket dance, the WebSocket connect and the handshake
    /// have all finished — up to ~55 seconds during which the guard saw nothing
    /// and a second session was started for the same peer.
    pub(super) channel_relay_pending: HashSet<[u8; 32]>,
    /// Every relay session counted against the caps, negotiating or open, by
    /// peer: its id, and the room it is charged to. One whose entry is gone or
    /// names another id was given up, and is dropped when it next reports.
    pub(super) channel_relay_rooms: HashMap<[u8; 32], (u64, [u8; 16])>,
    pub(super) channel_relay_offer_at: HashMap<[u8; 32], std::time::Instant>,
    /// In-flight FIND_VALUE of channel handoff keys (`search_id` → old id).
    pub(super) ember_channel_handoff_searches: HashMap<u32, [u8; 16]>,
    pub(super) ember_pending_channel_handoff: Vec<([u8; 16], Vec<Vec<u8>>)>,
    pub(super) channel_handoff_fetch_at: HashMap<[u8; 16], i64>,
    /// Our Ed25519 seed, for deriving the pairwise key that authenticates
    /// transfer frames. Held here because the gossip handlers have to verify
    /// an inbound frame before anything else looks at it, and they are far
    /// from the command loop that owns the identity.
    pub(super) local_ed25519_seed: [u8; 32],
    /// Ember Transfer: files we have offered or are sending, by transfer id.
    pub(super) xfer_send: HashMap<[u8; 16], ember::xfer::SendState>,
    /// Ember Transfer: files we accepted and are pulling in.
    pub(super) xfer_recv: HashMap<[u8; 16], ember::xfer::RecvState>,
    /// Where [`finish_xfer_recv`] posts a verified transfer back to the event
    /// loop. Held here rather than threaded through the four frames between
    /// the loop and the block handler that completes a transfer.
    pub(super) xfer_finish_tx: mpsc::UnboundedSender<XferFinishResult>,
    /// Verifications handed to the blocking pool that the loop has not yet
    /// applied. Shutdown drains exactly this many results before it tears the
    /// socket down, so a transfer that finished hashing as the user quit still
    /// gets its completion frame instead of being timed out by the sender.
    pub(super) xfer_finish_in_flight: usize,
    /// Bytes room transfers sent as blocks, by the recipient's Ember identity,
    /// for the KAD process tick to count against it in the credit ledger.
    pub(super) xfer_block_uploads: Vec<([u8; 16], u64)>,
    /// Receives being verified and moved into place, by transfer id. Out of
    /// `xfer_recv` by then, so this is what a cancel, a leave or a ban finds
    /// them by.
    pub(super) xfer_finishing: HashMap<[u8; 16], super::channel_xfer::XferFinishing>,
    /// Accepts whose part file is being readied off the loop, with the size
    /// each will need. Counted with `xfer_recv` against the receive cap and
    /// the free-space check, since each is about to become a receive.
    pub(super) xfer_accepting: HashMap<[u8; 16], u64>,
    /// Where that disk work reports back; drained by the Kad process tick,
    /// which is why both halves live here.
    pub(super) xfer_accept_tx: mpsc::UnboundedSender<super::channel_xfer::XferAcceptPrepared>,
    pub(super) xfer_accept_rx: mpsc::UnboundedReceiver<super::channel_xfer::XferAcceptPrepared>,
    /// `last_seen` touches waiting to be written, keyed by `(room, member)` and
    /// holding the newest timestamp seen. Drained by
    /// [`flush_channel_member_touches`] on its own interval.
    pub(super) channel_member_touches: HashMap<([u8; 16], [u8; 32]), i64>,
    /// Offers waiting on the user to accept or decline.
    pub(super) xfer_pending: HashMap<[u8; 16], ember::xfer::PendingOffer>,
    /// Transfers the QUIC accept loop may serve as streams. Shared with that
    /// loop; `drive_channel_transfers` keeps it in step with `xfer_send`.
    pub(super) xfer_grants: ember::xfer::StreamGrants,
    /// Stream ports senders named for transfers offered to us, as
    /// `(sender, ports, when)`, consulted when the offer is accepted.
    pub(super) xfer_stream_ports:
        HashMap<[u8; 16], ([u8; 32], ember::channel::XferStreamPorts, std::time::Instant)>,
    /// Receives running over a QUIC stream.
    pub(super) xfer_streams: HashMap<[u8; 16], StreamFetch>,
    /// Where a stream fetch reports how it ended; drained by
    /// `drive_channel_transfers`, which is why both halves live here.
    pub(super) xfer_stream_tx: mpsc::UnboundedSender<StreamFetchOutcome>,
    pub(super) xfer_stream_rx: mpsc::UnboundedReceiver<StreamFetchOutcome>,
    /// Data-block send budget. Separate from the chat one on purpose — see
    /// [`xfer_block_rate_ok`].
    pub(super) xfer_block_times: VecDeque<std::time::Instant>,
    /// The room transfer that sent the last block: the next one after it goes
    /// first on the next pass ([`ember::xfer::SendTurns`]).
    pub(super) xfer_send_last: Option<[u8; 16]>,
    /// Upload allowance taken from the limiter but not yet spent on a block.
    /// See [`xfer_upload_allowance_ok`].
    pub(super) xfer_upload_credit: u64,
    /// `channel_file_offers` as in force here
    /// ([`crate::types::channel_file_offers_in_force`]), so an inbound offer
    /// can be judged without reaching back into the settings the command loop
    /// owns.
    pub(super) xfer_offer_policy: &'static str,
    /// Read-only view of the friends list, for the `"friends"` offer policy.
    pub(super) xfer_friend_hashes: crate::app_state::SharedFriendHashes,
    /// Room libraries: ours answered, theirs asked, files fetched from them.
    pub(super) room_library: super::room_library::LibraryState,
    /// Chat attachments a friend has offered us that nobody has answered yet,
    /// with what accepting one needs. What its row does not hold is kept
    /// beside it, sealed, so a restart can bring it back: see
    /// [`chat_attach::sweep_interrupted`].
    pub(super) attach_inbound: HashMap<[u8; 16], chat_attach::InboundAttach>,
    /// Receives in flight with the friend each is from, so a cancel from
    /// either side, or removing the friend, can stop one.
    pub(super) attach_fetches: HashMap<[u8; 16], ([u8; 16], tokio::task::JoinHandle<()>)>,
    /// Recent auto-accepts per friend, as `(when, bytes)`, for the budget that
    /// stops a friend filling the disk one small file at a time. See
    /// [`chat_attach::auto_accept_allowed`].
    pub(super) attach_auto_log: HashMap<[u8; 16], VecDeque<(i64, u64)>>,
    /// Received attachments whose card the user pressed "Try again" on, and
    /// when. That press is their acceptance of the re-offer it asks for.
    pub(super) attach_retry_asked: HashMap<[u8; 16], i64>,
    /// Files we sent and offered again because the friend pressed "Try again",
    /// and when. The friend's next accept answers that offer rather than
    /// asking for another, which is what keeps the two from looping.
    pub(super) attach_reoffered: HashMap<[u8; 16], i64>,
    /// Files we offered that the friend said they are keeping for their user,
    /// with the friend and how the file looked when last checked. In memory
    /// only, like the hold itself: a restart releases every held offer. See
    /// [`chat_attach::check_held_sources`].
    pub(super) attach_held_sources: chat_attach::HeldSources,
    /// Friends owed an empty `EMBER_EXT_ATTACH_WAITS` their session had no
    /// room for, with the half-minute ticks left to send it on. See
    /// [`chat_attach::retry_owed_holds`].
    pub(super) attach_waits_owed: HashMap<[u8; 16], u8>,
    /// Held offers whose file is being looked at on the blocking pool, so a
    /// look that is slow to return is not started again behind itself.
    pub(super) attach_held_looking: HashSet<[u8; 16]>,
    /// Where those looks report back; drained by the Kad process tick, which
    /// is why both halves live here.
    pub(super) attach_held_tx: mpsc::UnboundedSender<chat_attach::HeldLooked>,
    pub(super) attach_held_rx: mpsc::UnboundedReceiver<chat_attach::HeldLooked>,
    /// The owned-rooms list last published, and when. See
    /// `channel_membership::maybe_publish_owned_rooms_list`.
    pub(super) owned_rooms_published: Option<Vec<[u8; 16]>>,
    pub(super) owned_rooms_published_at: i64,
    /// In-flight FIND_VALUE of a content-key epoch record (`search_id` →
    /// channel + epoch).
    pub(super) ember_channel_epoch_searches: HashMap<u32, ([u8; 16], i64)>,
    /// What the lookups of a room's epoch have gathered while one is still in
    /// flight: one walk for the v2 key, one for the v1 key.
    pub(super) ember_channel_epoch_buffer:
        HashMap<([u8; 16], i64), super::channel_membership::EpochLookupHeld>,
    /// Epoch blobs waiting to be opened and stored (async drain), and how the
    /// lookups that found them ended.
    pub(super) ember_pending_channel_epoch:
        Vec<([u8; 16], i64, Vec<Vec<u8>>, super::channel_membership::EpochLookupEnd)>,
    /// Last epoch FIND_VALUE start per channel.
    ///
    /// Per channel rather than per (channel, epoch): we only ever chase the one
    /// epoch the owner currently advertises, and keying on the epoch too meant
    /// a long-lived client accumulated an entry for every rotation a room had
    /// ever had, with nothing to remove them.
    pub(super) channel_epoch_fetch_at: HashMap<[u8; 16], i64>,
    /// When an answered lookup of `(room, epoch)`, an epoch older than the one
    /// the room had announced by then, last found nothing; it is passed over
    /// until `channel_membership::CHANNEL_EPOCH_MISS_RETRY_SECS` after that.
    /// Pruned past that on every lookup pass, so it holds at most the
    /// retention window's epochs for each private room.
    pub(super) channel_epoch_missed: HashMap<([u8; 16], i64), i64>,
    /// In-flight FIND_VALUE of a succession claim (`search_id` → channel).
    pub(super) ember_channel_claim_searches: HashMap<u32, [u8; 16]>,
    /// Claim blobs waiting to be verified against the owner's nomination.
    pub(super) ember_pending_channel_claim: Vec<([u8; 16], Vec<Vec<u8>>)>,
    /// When the owner pass first held a room's snapshot for a claim lookup,
    /// by room; see [`ember::channel::owner_return_waits_for_claims`].
    pub(super) channel_return_held_since: HashMap<[u8; 16], i64>,
}

/// One in-flight iterative-lookup `FIND_NODE`, tracked by the network
/// task so a matching `FOUND_NODE` (or a timeout) can be applied to the
/// owning [`ember::dht::search::SearchManager`] search. The expected
/// responder id is held inside the search itself (`pending_requests`),
/// which `process_response` uses to reject forged or misrouted answers.
pub(super) struct EmberSearchRequest {
    /// The owning search.
    pub(super) search_id: u32,
    /// The per-search request id `next_to_query` handed out (the
    /// correlation token `process_response` / `mark_failed` expect).
    pub(super) per_search_req_id: u32,
    /// When the staleness sweep should give up on this query.
    ///
    /// A deadline rather than a send time because the budget is not the same
    /// for every query: one queued behind a Noise handshake has not reached the
    /// peer yet, and charging it the ordinary budget expired it before it had
    /// been asked anything — which on a cold table is every first contact.
    pub(super) deadline: std::time::Instant,
    /// When it was sent: the start of its round trip.
    pub(super) sent_at: std::time::Instant,
    /// When its node should have answered: what its own round trips say, or half
    /// the budget if that is sooner. `None` behind a handshake. Past it the
    /// query is stalled, not failed: it is sent once more, the search asks
    /// someone else meanwhile, and the answer is still taken until `deadline`.
    /// See `ember_dht::LookupRttTable`.
    pub(super) stall_at: Option<std::time::Instant>,
    /// Whether the sweep has already stalled it.
    pub(super) stalled: bool,
    /// The query as it was sent, for sending it again when it stalls; empty
    /// behind a handshake. The same frame, so either answer finds this entry.
    pub(super) frame: Vec<u8>,
    /// Whether it went out twice, so its answer times neither.
    pub(super) resent: bool,
    /// The key of the node it went to.
    pub(super) noise_pub: [u8; 32],
    /// Unix time the query was issued, so the sweep can tell whether the peer
    /// has been heard from since. Same rule as the liveness ping: a peer that
    /// answered something else while this query was outstanding is alive, and
    /// charging it a strike walks a working contact toward eviction.
    pub(super) sent_unix: i64,
    /// The session this query was queued behind, when it was sent behind a
    /// Noise handshake. The sweep asks whether that session exists by the
    /// deadline: if not, the peer never answered the handshake either, which
    /// the search treats differently from a lost reply — see
    /// [`ember::dht::search::QueryFailure::HandshakeNeverCompleted`].
    pub(super) handshake_to: Option<(std::net::SocketAddr, [u8; 32])>,
    /// When the sweep gives up on that handshake, for a query sent behind one:
    /// a peer that has not answered it by then is not going to, and the query
    /// fails then rather than at `deadline`. See
    /// `ember_dht::EMBER_SEARCH_HANDSHAKE_TIMEOUT`.
    pub(super) handshake_deadline: Option<std::time::Instant>,
    /// Where the query went. An answer is taken only from there: the reply's
    /// sender id is whatever key it was signed with, and a host holding many
    /// keys could otherwise answer for ones it had gossiped at addresses in
    /// other /24s, from its own, and pass for that many independent nodes.
    pub(super) sent_to: std::net::SocketAddr,
}

#[cfg(test)]
mod take_udp_reask_tests {
    use super::*;
    use std::time::{Duration, Instant};

    const SOURCE: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 7);

    fn reask(file: u8, relayed: bool, sent_at: Instant) -> PendingUdpReask {
        PendingUdpReask { file_hash: [file; 16], sent_at, relayed }
    }

    #[test]
    fn a_relayed_reask_is_answered_from_whatever_port_the_nat_gave() {
        let now = Instant::now();
        let other = Ipv4Addr::new(81, 2, 69, 8);
        let mut pending = HashMap::from([
            ((SOURCE, 4672), reask(1, true, now)),
            ((other, 4672), reask(2, true, now)),
        ]);
        assert_eq!(
            take_udp_reask(&mut pending, SOURCE, 50_001, now),
            Some((4672, [1; 16])),
            "by the port the source's row is under"
        );
        assert_eq!(take_udp_reask(&mut pending, SOURCE, 50_001, now), None, "one answer each");
        assert!(pending.contains_key(&(other, 4672)));
    }

    #[test]
    fn a_direct_or_overdue_reask_needs_its_exact_port() {
        let now = Instant::now();
        let mut pending = HashMap::from([((SOURCE, 4672), reask(1, false, now))]);
        assert_eq!(take_udp_reask(&mut pending, SOURCE, 50_001, now), None);
        assert_eq!(take_udp_reask(&mut pending, SOURCE, 4672, now), Some((4672, [1; 16])));

        let late = now + Duration::from_secs(UDP_REASK_ANSWER_SECS as u64);
        pending.insert((SOURCE, 4672), reask(1, true, now));
        assert_eq!(take_udp_reask(&mut pending, SOURCE, 50_001, late), None);
        assert_eq!(take_udp_reask(&mut pending, SOURCE, 4672, late), Some((4672, [1; 16])));
    }

    #[test]
    fn several_reasks_to_one_address_are_told_apart_by_port_only() {
        let now = Instant::now();
        for second_relayed in [true, false] {
            let mut pending = HashMap::from([
                ((SOURCE, 4672), reask(1, true, now)),
                ((SOURCE, 4673), reask(2, second_relayed, now)),
            ]);
            assert_eq!(take_udp_reask(&mut pending, SOURCE, 50_001, now), None);
            assert_eq!(pending.len(), 2);
            assert_eq!(take_udp_reask(&mut pending, SOURCE, 4673, now), Some((4673, [2; 16])));
        }
    }
}
