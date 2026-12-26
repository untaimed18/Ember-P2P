//! An in-process Ember overlay that grows past what one routing table holds,
//! for measuring whether records still reach the nodes a search will ask.
//!
//! `ember_sim` gives every node every other as a contact, which is the overlay
//! as it was at a few dozen nodes. Past about a hundred a bucket holds a
//! fraction of its half of the keyspace, and what decides where a record lands
//! is the lookups, how long their answers are kept, and what the table still
//! resolves of them. This one runs those: nodes join one at a time knowing a
//! few others, look themselves up, and learn the rest only from the frames
//! that reach them.
//!
//! What is real: each node's engine and routing table, every `FIND_NODE`,
//! `FIND_VALUE` and `STORE_BATCH` frame, the iterative searches, and the
//! publisher's rules (when a publish waits for a lookup, which nodes a
//! looked-up set resolves to, when the table is taken as the network). The
//! production functions this drives are all called from [`rules`], so a change
//! to one's signature is a change there alone.
//!
//! What is modelled: time, latency and loss on a clock of its own; Noise, as a
//! round trip more for a first contact; firewalled nodes, which answer only
//! those they have just spoken to; and nodes that left without a word.
//!
//! What it leaves out:
//! - STORE budgets and pacing, storer replication and full stores, which
//!   `ember_sim` covers.
//! - The settle rule that ends a keyword walk early. It reads the real clock,
//!   which hardly moves here, so a value walk runs until it has asked its whole
//!   shortlist; the time its last new record arrived is reported beside the
//!   time it ended.
//! - A `PING` between two reachable nodes is applied to both tables directly
//!   rather than signed twice, since what it leaves behind is the same.
//!
//! Run the report with
//! `cargo test --lib ember_sim_growth::growth_report -- --ignored --nocapture`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use super::*;
use ember::dht::engine::{DhtInbound, EmberDht};
use ember::dht::messages::{store_refusal_at, BatchedRecord, StoreRefusal, UdpReach};
use ember::dht::publish::SignedRecord;
use ember::dht::search::{IterativeSearch, QueryFailure, SearchManager as EmberSearchManager, SearchType as EmberSearchType};
use ember::dht::store::{PersistedRecord, VerifiedRecords};
use ember::dht::{EmberContact, EmberNodeId};

/// Every production function whose behaviour this measures, called from one
/// place each.
mod rules {
    use super::*;
    use ember::dht::messages::ValueConstraints;
    use ember::dht::search::{QueryTarget, ValuePage};

    /// Whether the publish of `key` waits for a target lookup.
    pub(super) fn waits_for_lookup(publisher: &mut Publisher, dht: &EmberDht, key: [u8; 16], now: i64) -> bool {
        let table_is_network = ember_table_is_network_in(dht.routing().verified_len(), &publisher.coverage, now);
        ember_publish_awaits_lookup_in(
            table_is_network,
            &publisher.cache,
            &mut publisher.waits,
            &mut publisher.queue,
            false,
            key,
            now,
        )
    }

    /// Where a publish of `key` goes.
    pub(super) fn targets(publisher: &mut Publisher, dht: &EmberDht, key: [u8; 16], now: i64) -> Vec<EmberContact> {
        ember_publish_targets_for(
            &publisher.cache,
            &mut publisher.queue,
            EMBER_PUBLISH_TARGET_QUEUE_MAX,
            dht.routing(),
            key,
            now,
        )
    }

    /// File what a target lookup for `key` found, and end the wait on it.
    pub(super) fn file_targets(publisher: &mut Publisher, key: [u8; 16], found: Vec<EmberContact>, now: i64) {
        if found.is_empty() {
            if let Some(wait) = publisher.waits.get_mut(&key) {
                wait.1 = true;
            }
            return;
        }
        let found = found
            .into_iter()
            .map(|mut c| {
                c.last_seen = now;
                c.failed_queries = 0;
                c
            })
            .collect();
        keep_publish_targets_in(&mut publisher.cache, key, found, now, HashSet::new);
        publisher.waits.remove(&key);
    }

    /// What happens to the sets and waits kept before a publish pass reads
    /// them: old ones go, and so do the nodes known to have left.
    pub(super) fn before_a_pass(publisher: &mut Publisher, dht: &EmberDht, now: i64) {
        let fresh = |at: i64| now.saturating_sub(at) < EMBER_PUBLISH_TARGETS_TTL_SECS;
        publisher.cache.retain(|_, (_, at)| fresh(*at));
        publisher.waits.retain(|_, (since, _)| fresh(*since));
        let (gone, routing) = (&publisher.gone, dht.routing());
        drop_gone_publish_targets(
            &mut publisher.cache,
            |id| gone.get(id).copied(),
            |id| routing.get_contact(id).map(|c| c.last_seen),
        );
    }

    /// The frame `query` goes out as, for a walk of `kind`.
    pub(super) fn query_frame(
        dht: &mut EmberDht,
        target: EmberNodeId,
        kind: EmberSearchType,
        extra: &[[u8; 16]],
        query: &QueryTarget,
    ) -> Vec<u8> {
        if query.find_node || kind == EmberSearchType::FindNode {
            return dht.build_find_node(target).1;
        }
        let mut keys = vec![target.0];
        if query.narrow {
            keys.extend_from_slice(extra);
        }
        dht.build_find_value_resuming(keys, query.start_position, ValueConstraints::default(), query.resume_after)
            .1
    }

    /// Make `search` a user's search for `words`, taking only what its rows
    /// would be built from.
    pub(super) fn search_for(search: &mut IterativeSearch, words: &[&str]) {
        let words: Vec<String> = words.iter().map(|word| word.to_string()).collect();
        search.mark_keyword_lookup();
        search.set_record_filter(ember_record_filter(&words, None));
    }

    /// Hand the answer `inbound` from `node` to the search that asked.
    pub(super) fn answer(search: &mut IterativeSearch, request_id: u32, node: &EmberNodeId, inbound: DhtInbound) {
        if let Some(page) = inbound.found_value {
            let next = page.has_more().then_some(ValuePage {
                next_position: page.next_position,
                total_available: page.total_available,
            });
            search.process_response(request_id, node, Vec::new(), page.records, next);
        } else if let Some((_, contacts)) = inbound.found_node {
            search.process_response(request_id, node, contacts, Vec::new(), None);
        } else {
            search.mark_failed(request_id);
        }
    }

    /// Charge a contact one unanswered query, evicting it once it has missed
    /// too many.
    pub(super) fn strike(dht: &mut EmberDht, id: &EmberNodeId) {
        if dht.mark_failed_contact(id) {
            dht.evict_contact(id);
        }
    }

    /// Whether an unanswered lookup query may be charged to the contact held.
    pub(super) fn strike_lands(dht: &EmberDht, queried: &EmberContact, sent_unix: i64) -> bool {
        dht.contact_for(&queried.node_id).is_some_and(|held| {
            ember_search_fault_lands(held, queried) && ember_ping_timeout_is_a_fault(Some(held.last_seen), sent_unix)
        })
    }
}

/// How long a NAT keeps the way back open after its host last sent.
const NAT_MAPPING_MS: u64 = 60_000;
/// How long a Noise session outlives its last frame, about as the transport
/// keeps one.
const SESSION_MS: u64 = 900_000;
/// Lookups the publisher runs at once, so a queue of them takes a share of
/// their summed time.
const LOOKUPS_AT_ONCE: u64 = EMBER_MAX_CONCURRENT_AWAITED_TARGET_LOOKUPS as u64;

/// Records under the popular word, who signed them, and how many also carry the
/// rare one.
const POPULAR_RECORDS: usize = 1_000;
const POPULAR_PUBLISHERS: usize = 10;
const RARE_RECORDS: usize = 12;
const POPULAR_WORD: &str = "popular";
const RARE_WORD: &str = "rareword";
/// Records under a word one node holds alone, and the publishers it takes for
/// a storer to hold that many. One in nine is of an edition whose name is too
/// short to be hashed, so a search for it is filtered by the searcher alone.
const LONE_RECORDS: usize = 300;
const LONE_PUBLISHERS: usize = 3;
const LONE_WORD: &str = "solitary";
const LONE_EDITION: &str = "v2";

/// One overlay and what happens to it.
#[derive(Clone, Copy, Debug)]
struct GrowthConfig {
    nodes: usize,
    /// Files the publisher shares, each a source record under a key of its own.
    files: usize,
    /// Share of nodes that leave without a word once the overlay has grown, so
    /// the first publish meets them still in everybody's tables.
    gone: f64,
    /// Share of nodes behind a NAT that lets nothing unasked in.
    firewalled: f64,
    /// Chance that one datagram is lost.
    loss: f64,
    /// Share of nodes replaced by newcomers between one publish and the next.
    churn: f64,
    /// Whether every node repeats its self-lookup once the overlay has grown,
    /// as the four-hour repeat does. The report does; it doubles the frames.
    settle: bool,
    seed: u64,
}

impl GrowthConfig {
    fn with_nodes(nodes: usize) -> Self {
        Self {
            nodes,
            files: 40,
            gone: 0.04,
            firewalled: 0.04,
            loss: 0.01,
            churn: 0.02,
            settle: false,
            seed: 0x192,
        }
    }
}

struct GrowthNode {
    dht: EmberDht,
    addr: SocketAddr,
    noise: [u8; 32],
    live: bool,
    firewalled: bool,
    /// This node's share of any path's round trip, in milliseconds.
    hop_ms: u64,
    /// When it last exchanged a frame with each node.
    talked: HashMap<usize, u64>,
}

struct Overlay {
    cfg: GrowthConfig,
    nodes: Vec<GrowthNode>,
    by_addr: HashMap<SocketAddr, usize>,
    rng: StdRng,
    clock_ms: u64,
    t0: Instant,
    unix0: i64,
}

/// What one query came to.
struct Exchange {
    /// Whether a Noise session was already up.
    session: bool,
    round_trip_ms: u64,
    answer: Option<DhtInbound>,
}

/// Something a walk is waiting for.
struct Awaited {
    at_ms: u64,
    request_id: u32,
    contact: EmberContact,
    what: Happens,
}

enum Happens {
    Answered(Box<DhtInbound>),
    /// The node's own round trips are up: it is sent the query again, and the
    /// search asks someone else too.
    Stalls { to: usize, frame: Vec<u8> },
    /// Nothing came. Whether a session was up when it was sent.
    Expires { session: bool },
}

/// How one iterative search went.
struct Walked {
    elapsed_ms: u64,
    /// When the last record it did not hold yet arrived, from its start.
    last_new_ms: u64,
    queries: usize,
    /// The closest nodes that answered.
    found: Vec<EmberContact>,
    /// The record blobs it gathered.
    records: Vec<Vec<u8>>,
}

struct Publisher {
    node: usize,
    files: Vec<([u8; 16], SignedRecord)>,
    cache: HashMap<[u8; 16], (Vec<EmberContact>, i64)>,
    queue: VecDeque<[u8; 16]>,
    waits: HashMap<[u8; 16], (i64, bool)>,
    /// Nodes its table gave up for dead, and when. The live publisher also
    /// counts one that lets two rounds of batches go unanswered.
    gone: HashMap<EmberNodeId, i64>,
    coverage: EmberTableCoverage,
    lookups_started: u32,
}

/// What one publish of the whole library did.
#[derive(Debug, Default)]
struct Round {
    /// Of each file's true closest live, reachable nodes, how many took it.
    landed: Vec<usize>,
    /// Records sent, counting each storer's copy, and what became of the ones
    /// not taken.
    sent: usize,
    refused_not_closest: usize,
    refused_other: usize,
    unanswered: usize,
    /// Every target lookup it ran: milliseconds and queries.
    lookups: Vec<(u64, usize)>,
}

impl Round {
    fn landed_mean(&self) -> f64 {
        mean(self.landed.iter().map(|&n| n as f64))
    }

    fn landed_worst(&self) -> usize {
        self.landed.iter().copied().min().unwrap_or(0)
    }

    fn refused_share(&self) -> f64 {
        self.refused_not_closest as f64 / (self.sent - self.unanswered).max(1) as f64
    }
}

/// Everything one overlay was measured for.
struct GrowthReport {
    nodes: usize,
    /// Verified contacts per live node.
    contacts: f64,
    first: Round,
    after_two_hours: Round,
    after_four_hours: Round,
    /// Source lookups: how many of those run found the file, and their time to
    /// the last record, time to the end, and queries.
    sources_found: usize,
    sources_asked: usize,
    source_ms: f64,
    source_end_ms: f64,
    source_queries: f64,
    /// A search for the popular word: distinct files, and as above.
    popular_files: usize,
    popular_ms: u64,
    popular_end_ms: u64,
    popular_queries: usize,
    /// Of the files whose name also carries the rare word, how many a search
    /// for both found.
    both_words_found: usize,
    /// Of the files of the short-named edition only one node holds, how many a
    /// search for them found, of how many, and in how many queries.
    lone_found: usize,
    lone_files: usize,
    lone_queries: usize,
}

fn mean(values: impl Iterator<Item = f64>) -> f64 {
    let (mut sum, mut n) = (0.0, 0usize);
    for value in values {
        sum += value;
        n += 1;
    }
    sum / n.max(1) as f64
}

impl Overlay {
    /// Grow an overlay to its size one join at a time, half a minute apart, and
    /// then lose a few nodes nobody has noticed are gone.
    fn grow(cfg: GrowthConfig) -> Self {
        let mut overlay = Self {
            cfg,
            nodes: Vec::new(),
            by_addr: HashMap::new(),
            rng: StdRng::seed_from_u64(cfg.seed),
            clock_ms: 0,
            t0: Instant::now(),
            unix0: chrono::Utc::now().timestamp(),
        };
        for _ in 0..cfg.nodes {
            let node = overlay.add_node();
            overlay.join(node);
            overlay.clock_ms += 30_000;
        }
        if cfg.settle {
            for node in overlay.live() {
                let own = overlay.nodes[node].dht.local_id();
                overlay.look_up(node, own);
            }
        }
        for node in overlay.pick_live(cfg.gone, None) {
            overlay.nodes[node].live = false;
        }
        overlay
    }

    fn add_node(&mut self) -> usize {
        let i = self.nodes.len();
        let noise: [u8; 32] = self.rng.gen();
        // A /24 each, so the diversity caps are not what is measured.
        let addr = SocketAddr::from((Ipv4Addr::new(20 + (i >> 8) as u8, (i & 0xff) as u8, 1, 10), 4672));
        // The first few are the ones everybody can start from.
        let firewalled = i >= K_EMBER_REPLICAS && self.rng.gen_bool(self.cfg.firewalled);
        let mut dht = EmberDht::new(self.rng.gen(), noise, false);
        dht.set_advertised_reach(Some(if firewalled { UdpReach::Firewalled } else { UdpReach::Open }));
        self.nodes.push(GrowthNode {
            dht,
            addr,
            noise,
            live: true,
            firewalled,
            hop_ms: self.rng.gen_range(10..90),
            talked: HashMap::new(),
        });
        self.by_addr.insert(addr, i);
        i
    }

    /// Bring `node` in as the rendezvous key does: it dials up to a bucket's
    /// worth of listed nodes, then looks itself up.
    fn join(&mut self, node: usize) {
        let mut listed: Vec<usize> = self.live().into_iter().filter(|&i| i != node && !self.nodes[i].firewalled).collect();
        listed.shuffle(&mut self.rng);
        listed.truncate(ember::dht::K_BUCKET_SIZE);
        for peer in listed {
            self.ping(node, peer);
        }
        let own = self.nodes[node].dht.local_id();
        self.look_up(node, own);
    }

    fn live(&self) -> Vec<usize> {
        (0..self.nodes.len()).filter(|&i| self.nodes[i].live).collect()
    }

    /// A random `share` of the live nodes, `but` aside.
    fn pick_live(&mut self, share: f64, but: Option<usize>) -> Vec<usize> {
        let mut live = self.live();
        let count = (live.len() as f64 * share).round() as usize;
        live.retain(|&i| Some(i) != but);
        live.shuffle(&mut self.rng);
        live.truncate(count);
        live
    }

    fn unix(&self) -> i64 {
        self.unix0 + (self.clock_ms / 1_000) as i64
    }

    fn contact(&self, node: usize, last_seen: i64) -> EmberContact {
        let node = &self.nodes[node];
        EmberContact {
            node_id: node.dht.local_id(),
            addr: node.addr,
            noise_pub: node.noise,
            ed25519_pub: node.dht.ed25519_public_key(),
            last_seen,
            failed_queries: 0,
        }
    }

    /// Whether `from` and `to` exchanged a frame within `within_ms`.
    fn talked_within(&self, from: usize, to: usize, within_ms: u64) -> bool {
        self.nodes[to]
            .talked
            .get(&from)
            .is_some_and(|&at| self.clock_ms.saturating_sub(at) < within_ms)
    }

    /// Whether a datagram from `from` gets to `to`.
    fn reaches(&self, from: usize, to: usize) -> bool {
        from != to
            && self.nodes[to].live
            && (!self.nodes[to].firewalled || self.talked_within(from, to, NAT_MAPPING_MS))
    }

    /// Put `frame` from node `from` through node `to`'s engine.
    fn deliver(&mut self, from: usize, to: usize, frame: &[u8]) -> DhtInbound {
        let (addr, noise) = (self.nodes[from].addr, self.nodes[from].noise);
        let (unix, now) = (self.unix(), self.t0 + Duration::from_millis(self.clock_ms));
        let dht = &mut self.nodes[to].dht;
        dht.set_clock_for_test(now);
        dht.handle_message(frame, addr, noise, unix)
    }

    /// Send `frame` from `from` to `to` and take the answer back, as the
    /// network loop does: its contacts are merged and its sender counts as
    /// having answered.
    fn exchange(&mut self, from: usize, to: usize, frame: &[u8]) -> Exchange {
        let session = self.talked_within(from, to, SESSION_MS);
        let mut round_trip_ms = self.nodes[from].hop_ms + self.nodes[to].hop_ms + self.rng.gen_range(0..30u64);
        if !session {
            round_trip_ms *= 2;
        }
        let lost = self.rng.gen_bool((self.cfg.loss * 2.0).min(1.0));
        if !self.reaches(from, to) || (session && lost) {
            return Exchange {
                session,
                round_trip_ms,
                answer: None,
            };
        }
        if lost {
            // The first handshake message goes out again after a second.
            round_trip_ms += 1_000;
        }
        if self.nodes[from].firewalled && !session {
            // Only a `PING` says so, and a peer that has not heard hands us out.
            let (_, ping) = self.nodes[from].dht.build_ping();
            self.deliver(from, to, &ping);
        }
        let reply = self.deliver(from, to, frame).responses.into_iter().next();
        self.note_talked(from, to);
        let answer = reply.map(|reply| {
            let mut inbound = self.deliver(to, from, &reply);
            let answered = self.nodes[to].dht.local_id();
            let asker = &mut self.nodes[from].dht;
            asker.merge_gossip_reply(&mut inbound);
            asker.note_answered(answered, Instant::now());
            inbound
        });
        Exchange {
            session,
            round_trip_ms,
            answer,
        }
    }

    fn note_talked(&mut self, a: usize, b: usize) {
        let at = self.clock_ms;
        self.nodes[a].talked.insert(b, at);
        self.nodes[b].talked.insert(a, at);
    }

    /// One liveness `PING` from `from`, answered or charged.
    fn ping(&mut self, from: usize, to: usize) {
        let id = self.nodes[to].dht.local_id();
        if !self.reaches(from, to) {
            rules::strike(&mut self.nodes[from].dht, &id);
            return;
        }
        if self.nodes[from].firewalled || self.nodes[to].firewalled {
            // The real frames, for what they say about each end's port.
            let (_, ping) = self.nodes[from].dht.build_ping();
            let pong = self.deliver(from, to, &ping).responses.into_iter().next();
            if let Some(pong) = pong {
                self.deliver(to, from, &pong);
            }
        }
        let unix = self.unix();
        for (holder, heard) in [(from, to), (to, from)] {
            let contact = self.contact(heard, unix);
            self.nodes[holder].dht.offer_contact(contact);
        }
        self.nodes[from].dht.note_answered(id, Instant::now());
        self.note_talked(from, to);
    }

    /// Ask every lead `node`'s table took whether it is there, as the gossip
    /// probes do within seconds of its being named.
    fn probe_leads(&mut self, node: usize) {
        let leads: Vec<usize> = self.nodes[node]
            .dht
            .contacts()
            .iter()
            .filter(|c| !c.is_verified())
            .filter_map(|c| self.by_addr.get(&c.addr).copied())
            .collect();
        for lead in leads {
            self.ping(node, lead);
        }
    }

    fn look_up(&mut self, node: usize, target: EmberNodeId) -> Walked {
        let unix = self.unix();
        let mut searches = EmberSearchManager::new();
        let id = searches
            .start_background_find_node(target, self.nodes[node].dht.routing())
            .expect("an empty pool takes a search");
        self.nodes[node].dht.note_lookup(&target, unix);
        let search = searches.get_mut(id).expect("just started");
        self.walk(node, search, &[])
    }

    /// Look records up under `key`: those of a user's search for `words`, or a
    /// file's sources when there are none.
    fn find_value(&mut self, node: usize, key: [u8; 16], extra: &[[u8; 16]], words: &[&str]) -> Walked {
        let mut searches = EmberSearchManager::new();
        let id = searches
            .start_background_find_value(EmberNodeId(key), extra.to_vec(), self.nodes[node].dht.routing())
            .expect("an empty pool takes a search");
        let search = searches.get_mut(id).expect("just started");
        if words.is_empty() {
            search.mark_settling_lookup();
        } else {
            rules::search_for(search, words);
        }
        self.walk(node, search, extra)
    }

    /// Drive `search` from `node` until it completes, on the simulated clock.
    fn walk(&mut self, node: usize, search: &mut IterativeSearch, extra: &[[u8; 16]]) -> Walked {
        /// Past what any search is given.
        const GIVE_UP_MS: u64 = 60_000;
        let (target, kind) = (search.target, search.search_type);
        let sent_unix = self.unix();
        let (mut now_ms, mut last_new_ms, mut held) = (0u64, 0u64, 0usize);
        let mut queries = 0usize;
        let mut awaited: Vec<Awaited> = Vec::new();
        loop {
            loop {
                let batch = search.next_to_query();
                if batch.is_empty() {
                    break;
                }
                for query in batch {
                    queries += 1;
                    let frame = rules::query_frame(&mut self.nodes[node].dht, target, kind, extra, &query);
                    let to = self.by_addr[&query.contact.addr];
                    let outcome = self.exchange(node, to, &frame);
                    let mut expect = |after_ms: u64, what: Happens| {
                        awaited.push(Awaited {
                            at_ms: now_ms + after_ms,
                            request_id: query.request_id,
                            contact: query.contact.clone(),
                            what,
                        });
                    };
                    let session = outcome.session;
                    match outcome.answer {
                        Some(inbound) => expect(outcome.round_trip_ms, Happens::Answered(Box::new(inbound))),
                        None if session => {
                            expect(EMBER_LOOKUP_RESEND_AFTER.as_millis() as u64, Happens::Stalls { to, frame });
                            expect(EMBER_SEARCH_QUERY_TIMEOUT.as_millis() as u64, Happens::Expires { session });
                        }
                        None => expect(EMBER_SEARCH_HANDSHAKE_TIMEOUT.as_millis() as u64, Happens::Expires { session }),
                    }
                }
            }
            if search.poll_complete() || now_ms > GIVE_UP_MS {
                break;
            }
            let next = awaited.iter().enumerate().min_by_key(|(_, a)| a.at_ms).map(|(i, _)| i);
            let Some(next) = next else {
                break;
            };
            let due = awaited.swap_remove(next);
            now_ms = due.at_ms;
            match due.what {
                Happens::Answered(inbound) => {
                    rules::answer(search, due.request_id, &due.contact.node_id, *inbound);
                    if search.results.len() > held {
                        held = search.results.len();
                        last_new_ms = now_ms;
                    }
                }
                Happens::Stalls { to, frame } => {
                    if search.mark_stalled(due.request_id) && search.note_resent(due.request_id) {
                        queries += 1;
                        let again = self.exchange(node, to, &frame);
                        if let Some(inbound) = again.answer {
                            awaited.push(Awaited {
                                at_ms: now_ms + again.round_trip_ms,
                                request_id: due.request_id,
                                contact: due.contact,
                                what: Happens::Answered(Box::new(inbound)),
                            });
                        }
                    }
                }
                Happens::Expires { session } => {
                    let failure = if session {
                        QueryFailure::TimedOut
                    } else {
                        QueryFailure::HandshakeNeverCompleted
                    };
                    // Nothing to charge when the second asking was answered.
                    let failed = search.mark_failed_with(due.request_id, failure).is_some();
                    let dht = &mut self.nodes[node].dht;
                    if failed && rules::strike_lands(dht, &due.contact, sent_unix) {
                        rules::strike(dht, &due.contact.node_id);
                    }
                }
            }
        }
        self.probe_leads(node);
        Walked {
            elapsed_ms: now_ms,
            last_new_ms,
            queries,
            found: search.closest_responded(),
            records: std::mem::take(&mut search.results).into_iter().map(|r| r.data).collect(),
        }
    }

    /// The hourly bucket refresh of one node, a few cycles of it.
    fn refresh(&mut self, node: usize) {
        for _ in 0..4 {
            let due = self.nodes[node].dht.routing().buckets_for_refresh_at(
                self.unix(),
                EMBER_BUCKET_REFRESH_SECS,
                EMBER_MAINT_MAX_REFRESH,
                false,
            );
            if due.is_empty() {
                return;
            }
            for bucket in due {
                let target = self.nodes[node].dht.random_target_in_bucket(bucket);
                self.look_up(node, target);
            }
        }
    }

    /// Let `secs` pass: some nodes leave and as many join, and by the end every
    /// table has dropped who is gone and heard from who is not. `keep` stays,
    /// and the nodes its table gave up are returned.
    ///
    /// Replacement caches are emptied, as nothing keeps a parked peer fresh.
    /// On a live node some of them speak up in the meantime, so what a table
    /// still resolves of an old lookup is at its worst here.
    fn pass_time(&mut self, secs: u64, keep: usize) -> Vec<EmberNodeId> {
        let leaving = self.pick_live(self.cfg.churn, Some(keep));
        for &node in &leaving {
            self.nodes[node].live = false;
        }
        for _ in &leaving {
            let node = self.add_node();
            self.join(node);
        }
        self.clock_ms += secs * 1_000;
        let mut given_up = Vec::new();
        for node in self.live() {
            let evicted = self.keep_up(node);
            if node == keep {
                given_up = evicted;
            }
        }
        given_up
    }

    /// What the liveness passes of a few hours leave of one table. Returns the
    /// contacts it gave up.
    fn keep_up(&mut self, node: usize) -> Vec<EmberNodeId> {
        let mut evicted = Vec::new();
        let unix = self.unix();
        let own = self.nodes[node].dht.local_id();
        for held in self.nodes[node].dht.contacts() {
            let heard = self.by_addr.get(&held.addr).copied().filter(|&peer| {
                let peer = &self.nodes[peer];
                // One behind a NAT is heard from as long as it still pings us.
                peer.live && (!peer.firewalled || peer.dht.contact_for(&own).is_some())
            });
            match heard {
                Some(peer) => {
                    let contact = self.contact(peer, unix);
                    self.nodes[node].dht.offer_contact(contact);
                }
                None => {
                    self.nodes[node].dht.evict_contact(&held.node_id);
                    evicted.push(held.node_id);
                }
            }
        }
        let dht = &mut self.nodes[node].dht;
        dht.remove_stale_contacts(unix, EMBER_CONTACT_STALE_SECS, &HashSet::new());
        dht.enforce_scale_quotas();
        dht.promote_cached_contacts();
        dht.prune_peer_versions();
        evicted
    }

    /// The nodes a record under `key` belongs on: the closest that are up and
    /// that anyone can reach.
    fn true_closest(&self, key: &[u8; 16]) -> Vec<usize> {
        let key = EmberNodeId(*key);
        let mut nodes = self.live();
        nodes.retain(|&i| !self.nodes[i].firewalled);
        nodes.sort_by_key(|&i| self.nodes[i].dht.local_id().distance(&key).0);
        nodes.truncate(K_EMBER_REPLICAS);
        nodes
    }

    /// A live, reachable node other than `but`.
    fn somebody(&mut self, but: &[usize]) -> usize {
        let mut nodes = self.live();
        nodes.retain(|&i| !self.nodes[i].firewalled && !but.contains(&i));
        *nodes.choose(&mut self.rng).expect("someone else is up")
    }

    fn publisher(&mut self) -> Publisher {
        let node = self.somebody(&[]);
        self.refresh(node);
        let std::net::IpAddr::V4(ip) = self.nodes[node].addr.ip() else {
            unreachable!("simulated nodes are IPv4");
        };
        let contact = ember::dht::publish::SourceContact {
            ip,
            tcp_port: 4662,
            udp_port: 4672,
            noise_pub: self.nodes[node].noise,
            ..Default::default()
        };
        let files = (0..self.cfg.files)
            .map(|i| {
                let hash: [u8; 16] = self.rng.gen();
                let name = format!("shared file {i:04}.mkv");
                let size = 700_000_000 + i as u64;
                let record = self.nodes[node].dht.build_source_record(hash, [7; 32], size, &name, contact);
                (hash, record)
            })
            .collect();
        Publisher {
            node,
            files,
            cache: HashMap::new(),
            queue: VecDeque::new(),
            waits: HashMap::new(),
            gone: HashMap::new(),
            coverage: EmberTableCoverage::default(),
            lookups_started: 0,
        }
    }

    /// Publish every file once, as the publish ticks do: files whose lookup is
    /// ready go out, the rest wait for theirs, and whatever the sends queued is
    /// looked up behind them.
    fn publish(&mut self, publisher: &mut Publisher) -> Round {
        let node = publisher.node;
        rules::before_a_pass(publisher, &self.nodes[node].dht, self.unix());
        let mut round = Round::default();
        let mut took: Vec<HashSet<usize>> = vec![HashSet::new(); publisher.files.len()];
        let mut due: Vec<usize> = (0..publisher.files.len()).collect();
        for _ in 0..3 {
            let unix = self.unix();
            let (mut ready, mut waiting) = (Vec::new(), Vec::new());
            for file in due {
                let key = publisher.files[file].1.keyword_hash;
                if rules::waits_for_lookup(publisher, &self.nodes[node].dht, key, unix) {
                    waiting.push(file);
                } else {
                    ready.push(file);
                }
            }
            self.send(publisher, &ready, &mut took, &mut round);
            self.run_target_lookups(publisher, &mut round);
            due = waiting;
            if due.is_empty() {
                break;
            }
        }
        assert!(due.is_empty(), "a file still waits after its lookup ended: {} of them", due.len());
        round.landed = publisher
            .files
            .iter()
            .zip(&took)
            .map(|((_, record), took)| {
                self.true_closest(&record.keyword_hash)
                    .iter()
                    .filter(|&&closest| took.contains(&closest))
                    .count()
            })
            .collect();
        round
    }

    /// Run every target lookup queued, filing each answer as
    /// `maybe_finish_ember_search` does.
    fn run_target_lookups(&mut self, publisher: &mut Publisher, round: &mut Round) {
        let mut spent_ms = 0u64;
        while let Some(key) = publisher.queue.pop_front() {
            let table: Vec<EmberNodeId> = self.nodes[publisher.node]
                .dht
                .routing()
                .find_closest_prefer_verified(&EmberNodeId(key), K_EMBER_REPLICAS)
                .into_iter()
                .filter(|c| c.is_verified())
                .map(|c| c.node_id)
                .collect();
            publisher.lookups_started += 1;
            let id = publisher.lookups_started;
            publisher.coverage.note_started(id, table);
            let walked = self.look_up(publisher.node, EmberNodeId(key));
            spent_ms += walked.elapsed_ms;
            round.lookups.push((walked.elapsed_ms, walked.queries));
            let unix = self.unix();
            publisher.coverage.note_landed(id, key, &walked.found, unix);
            rules::file_targets(publisher, key, walked.found, unix);
        }
        self.clock_ms += spent_ms / LOOKUPS_AT_ONCE;
    }

    /// Send the `ready` files to where the publisher's rules say, noting who
    /// took each in `took`.
    fn send(&mut self, publisher: &mut Publisher, ready: &[usize], took: &mut [HashSet<usize>], round: &mut Round) {
        let unix = self.unix();
        let now = self.t0 + Duration::from_millis(self.clock_ms);
        let node = publisher.node;
        let refusals = EmberStorerRefusals::default();
        let mut by_storer: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        self.nodes[node].dht.set_clock_for_test(now);
        for &file in ready {
            let (hash, record) = publisher.files[file].clone();
            let key = record.keyword_hash;
            let held = self.nodes[node].dht.store_own_record(&record);
            if held {
                took[file].insert(node);
            }
            let dht = &self.nodes[node].dht;
            let targets = rules::targets(publisher, dht, key, unix);
            let targets = ember_own_record_targets(dht.local_id(), &refusals, targets, key, hash, held, now);
            for target in targets {
                if let Some(&storer) = self.by_addr.get(&target.addr) {
                    by_storer.entry(storer).or_default().push(file);
                }
            }
        }
        for (storer, files) in by_storer {
            let wire: Vec<BatchedRecord> = files
                .iter()
                .map(|&file| {
                    let record = &publisher.files[file].1;
                    BatchedRecord {
                        key: record.keyword_hash,
                        record: record.data.clone(),
                        record_signature: record.signature,
                    }
                })
                .collect();
            let mut offset = 0usize;
            while offset < wire.len() {
                let Some((_, frame, taken)) = self.nodes[node].dht.build_store_batch(&wire[offset..]) else {
                    panic!("a source record does not fit a batch");
                };
                let batch = &files[offset..offset + taken];
                offset += taken;
                round.sent += taken;
                let Some(ack) = self.exchange(node, storer, &frame).answer else {
                    round.unanswered += taken;
                    continue;
                };
                let accepted = ack.store_batch_ack.map_or(0, |(_, bits)| bits);
                for (at, &file) in batch.iter().enumerate() {
                    if accepted & (1u64 << at) != 0 {
                        took[file].insert(storer);
                    } else if store_refusal_at(&ack.store_batch_ack_reasons, at) == Some(StoreRefusal::NotResponsible) {
                        round.refused_not_closest += 1;
                    } else {
                        round.refused_other += 1;
                    }
                }
            }
        }
    }

    /// Put a thousand files' records under one word on the nodes closest to it,
    /// a few missing from each at random, and say who holds them. The copies
    /// are otherwise in one order, as storers a publisher sent the same library
    /// to have them.
    fn plant_popular_word(&mut self) -> Vec<usize> {
        let signers: Vec<EmberDht> = (0..POPULAR_PUBLISHERS)
            .map(|_| EmberDht::new(self.rng.gen(), self.rng.gen(), false))
            .collect();
        let records: Vec<PersistedRecord> = (0..POPULAR_RECORDS)
            .map(|i| {
                let hash: [u8; 16] = self.rng.gen();
                let name = if i % (POPULAR_RECORDS / RARE_RECORDS) == 0 && i / (POPULAR_RECORDS / RARE_RECORDS) < RARE_RECORDS {
                    format!("{POPULAR_WORD} {RARE_WORD} {i:04}.mkv")
                } else {
                    format!("{POPULAR_WORD} recording {i:04}.mkv")
                };
                as_stored(signers[i % signers.len()].build_keyword_record(
                    POPULAR_WORD,
                    hash,
                    [9; 32],
                    1_000_000 + i as u64,
                    &name,
                ))
            })
            .collect();
        let holders = self.true_closest(&ember::dht::search::keyword_hash(POPULAR_WORD));
        let copies: Vec<Vec<PersistedRecord>> = holders
            .iter()
            .map(|_| records.iter().filter(|_| !self.rng.gen_bool(0.03)).cloned().collect())
            .collect();
        // A thousand signature checks a holder, on a thread each.
        let checked: Vec<VerifiedRecords> = std::thread::scope(|scope| {
            let checks: Vec<_> = copies
                .into_iter()
                .map(|copy| scope.spawn(move || VerifiedRecords::verify(copy)))
                .collect();
            checks
                .into_iter()
                .map(|check| check.join().expect("a signature check panicked"))
                .collect()
        });
        for (&holder, copy) in holders.iter().zip(checked) {
            let kept = self.nodes[holder].dht.restore_records(copy);
            assert!(kept * 10 > POPULAR_RECORDS * 9, "a holder kept only {kept}");
        }
        holders
    }

    /// Put files under a word of their own on the one node closest to it, and
    /// say which that is and how many are of [`LONE_EDITION`].
    fn plant_lone_word(&mut self) -> (usize, usize) {
        let signers: Vec<EmberDht> = (0..LONE_PUBLISHERS)
            .map(|_| EmberDht::new(self.rng.gen(), self.rng.gen(), false))
            .collect();
        let mut editions = 0;
        let mut records = Vec::with_capacity(LONE_RECORDS);
        for i in 0..LONE_RECORDS {
            let hash: [u8; 16] = self.rng.gen();
            let edition = if i % 9 == 0 { LONE_EDITION } else { "v1" };
            editions += usize::from(edition == LONE_EDITION);
            let name = format!("{LONE_WORD} {edition} {i:04}.mkv");
            let signer = &signers[i % signers.len()];
            records.push(as_stored(signer.build_keyword_record(LONE_WORD, hash, [9; 32], 1_000_000 + i as u64, &name)));
        }
        let holder = self.true_closest(&ember::dht::search::keyword_hash(LONE_WORD))[0];
        let kept = self.nodes[holder].dht.restore_records(VerifiedRecords::verify(records));
        assert_eq!(kept, LONE_RECORDS);
        (holder, editions)
    }
}

/// `record` as a storer keeps it.
fn as_stored(record: SignedRecord) -> PersistedRecord {
    PersistedRecord {
        key: record.keyword_hash,
        data: record.data,
        signature: record.signature,
        publisher_key: record.publisher_key,
        created_at: record.timestamp,
        attributed_ip: None,
    }
}

/// The distinct files `records` name.
fn files_in(records: &[Vec<u8>]) -> HashSet<[u8; 16]> {
    records
        .iter()
        .filter_map(|data| ember::dht::publish::file_hash_from_record_data(data))
        .collect()
}

fn measure(cfg: GrowthConfig) -> GrowthReport {
    let mut overlay = Overlay::grow(cfg);
    let live = overlay.live();
    let contacts = mean(live.iter().map(|&i| overlay.nodes[i].dht.routing().verified_len() as f64));

    let mut publisher = overlay.publisher();
    let first = overlay.publish(&mut publisher);

    let mut sources = Vec::new();
    let mut sources_found = 0;
    for (hash, record) in publisher.files.iter().step_by(4) {
        let searcher = overlay.somebody(&[publisher.node]);
        let walked = overlay.find_value(searcher, record.keyword_hash, &[], &[]);
        sources_found += usize::from(files_in(&walked.records).contains(hash));
        sources.push(walked);
    }

    const TWO_HOURS: u64 = EMBER_SOURCE_REPUBLISH.as_secs();
    let mut republish = |overlay: &mut Overlay| {
        let given_up = overlay.pass_time(TWO_HOURS, publisher.node);
        let at = overlay.unix();
        publisher.gone.extend(given_up.into_iter().map(|id| (id, at)));
        overlay.publish(&mut publisher)
    };
    let after_two_hours = republish(&mut overlay);
    let after_four_hours = republish(&mut overlay);

    let mut busy = overlay.plant_popular_word();
    busy.push(publisher.node);
    let searcher = overlay.somebody(&busy);
    overlay.refresh(searcher);
    let word = ember::dht::search::keyword_hash(POPULAR_WORD);
    let popular = overlay.find_value(searcher, word, &[], &[POPULAR_WORD]);
    let rare = ember::dht::search::keyword_hash(RARE_WORD);
    let both = overlay.find_value(searcher, word, &[rare], &[POPULAR_WORD, RARE_WORD]);
    let both_words: Vec<Vec<u8>> = both
        .records
        .into_iter()
        .filter(|data| data.windows(RARE_WORD.len()).any(|w| w == RARE_WORD.as_bytes()))
        .collect();

    // Without loss: a page lost twice ends a node's paging, and here there is
    // no other holder to make up for it.
    overlay.cfg.loss = 0.0;
    let (holder, lone_files) = overlay.plant_lone_word();
    let searcher = overlay.somebody(&[holder]);
    let word = ember::dht::search::keyword_hash(LONE_WORD);
    let lone = overlay.find_value(searcher, word, &[], &[LONE_WORD, LONE_EDITION]);

    GrowthReport {
        nodes: cfg.nodes,
        contacts,
        first,
        after_two_hours,
        after_four_hours,
        sources_found,
        sources_asked: sources.len(),
        source_ms: mean(sources.iter().map(|w| w.last_new_ms as f64)),
        source_end_ms: mean(sources.iter().map(|w| w.elapsed_ms as f64)),
        source_queries: mean(sources.iter().map(|w| w.queries as f64)),
        popular_files: files_in(&popular.records).len(),
        popular_ms: popular.last_new_ms,
        popular_end_ms: popular.elapsed_ms,
        popular_queries: popular.queries,
        both_words_found: files_in(&both_words).len(),
        lone_found: files_in(&lone.records).len(),
        lone_files,
        lone_queries: lone.queries,
    }
}

impl GrowthReport {
    fn print(&self) {
        println!("\n== {} nodes, {:.0} verified contacts each ==", self.nodes, self.contacts);
        println!(
            "{:<14} {:>12} {:>7} {:>7} {:>12} {:>9} {:>11} {:>9} {:>11} {:>9}",
            "publish", "of 20 right", "worst", "sent", "not closest", "refused", "unanswered", "lookups", "lookup ms", "queries"
        );
        for (name, round) in [
            ("first", &self.first),
            ("after 2 h", &self.after_two_hours),
            ("after 4 h", &self.after_four_hours),
        ] {
            println!(
                "{:<14} {:>12.1} {:>7} {:>7} {:>11.1}% {:>9} {:>11} {:>9} {:>11.0} {:>9.1}",
                name,
                round.landed_mean(),
                round.landed_worst(),
                round.sent,
                round.refused_share() * 100.0,
                round.refused_other,
                round.unanswered,
                round.lookups.len(),
                mean(round.lookups.iter().map(|&(ms, _)| ms as f64)),
                mean(round.lookups.iter().map(|&(_, queries)| queries as f64)),
            );
        }
        println!(
            "source lookups: {} of {} found their file, last record after {:.0} ms, ended after {:.0} ms, {:.1} queries",
            self.sources_found, self.sources_asked, self.source_ms, self.source_end_ms, self.source_queries
        );
        println!(
            "popular word: {} of {POPULAR_RECORDS} files, last after {} ms, ended after {} ms, {} queries",
            self.popular_files, self.popular_ms, self.popular_end_ms, self.popular_queries
        );
        println!("both words: {} of {RARE_RECORDS} files", self.both_words_found);
        println!(
            "one holder, filtered: {} of {} files, {} queries",
            self.lone_found, self.lone_files, self.lone_queries
        );
    }
}

/// On an overlay several times what one table holds, records reach the nodes a
/// search will ask, on the first publish and on every republish after it.
///
/// The republishes are the point. A looked-up target set outlives most of what
/// the table can resolve of it, so a republish that trusted a two-hour-old one
/// went mostly to nodes that refused it.
#[test]
fn growth_republishes_reach_the_closest_nodes_past_one_tables_reach() {
    let report = measure(GrowthConfig::with_nodes(200));
    report.print();

    assert!(
        report.contacts < 120.0,
        "a table that holds everyone does not test this: {:.0} contacts",
        report.contacts
    );
    // The first round meets nodes that left minutes ago and are still counted
    // by the storers around them, so it is allowed a little less.
    for (name, round, floor) in [
        ("first publish", &report.first, 16.0),
        ("republish at 2 h", &report.after_two_hours, 17.0),
        ("republish at 4 h", &report.after_four_hours, 17.0),
    ] {
        assert!(
            round.landed_mean() >= floor,
            "{name} reached {:.1} of the true {K_EMBER_REPLICAS} on average",
            round.landed_mean()
        );
        assert!(
            round.refused_share() <= 0.15,
            "{name}: {:.1}% of stores went to a node that is not among the closest",
            round.refused_share() * 100.0
        );
    }
    assert!(
        report.sources_found * 10 >= report.sources_asked * 9,
        "{} of {} source lookups found their file",
        report.sources_found,
        report.sources_asked
    );
    // The replicas hold their records in much the same order. Read from the
    // front by every one of them, that is the same hundred or so files.
    assert!(report.popular_files >= 200, "a popular word found {} files", report.popular_files);
    assert!(
        report.both_words_found + 2 >= RARE_RECORDS,
        "both words found {} of {RARE_RECORDS} files",
        report.both_words_found
    );
    // The records left out must not count against the node that serves them, or
    // its paging stops at about half of these.
    assert!(
        report.lone_found * 10 >= report.lone_files * 9,
        "a filtered search of one holder found {} of {} files",
        report.lone_found,
        report.lone_files
    );
}

/// The same measurements from the overlay's size of early December 2026 to ten
/// times its size at the end of it.
#[test]
#[ignore = "a report, not a check: run with --ignored --nocapture"]
fn growth_report() {
    for nodes in [40, 100, 200, 500] {
        measure(GrowthConfig {
            settle: true,
            churn: 0.05,
            ..GrowthConfig::with_nodes(nodes)
        })
        .print();
    }
}
