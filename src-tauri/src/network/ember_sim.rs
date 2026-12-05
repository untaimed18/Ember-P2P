//! An in-process overlay of Ember DHT nodes, for measuring what a publishing
//! change does to placement and search before it reaches the live network.
//!
//! Every frame goes through the receiving node's real engine, and every
//! `STORE_BATCH` through its real STORE gate first, so a node refuses what the
//! live one would. The publisher is built from the pieces the network loop
//! uses — the batch queue and its per-peer pacing, the budgeting pace, the
//! advertised budgets, the storer refusal memory — on a simulated clock, so an
//! hour of publishing runs in seconds.
//!
//! What it leaves out, and why that is fair for what it measures:
//! - Sockets and Noise. A frame reaches its node directly, with the sender's
//!   key as the session key the handshake would have proved.
//! - Iterative lookups. Every node knows every other, so the closest nodes in
//!   a node's own table are the ones a lookup would converge on.
//! - The per-file republish schedule. The publisher queues each record once
//!   and retries it only when no copy of it has landed.
//!
//! Run the report with
//! `cargo test --lib ember_sim::sim_report -- --ignored --nocapture`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use super::*;
use ember::dht::engine::EmberDht;
use ember::dht::messages::{BatchedRecord, ValueConstraints};
use ember::dht::protection::DhtProtection;
use ember::dht::scale::NetworkScale;
use ember::dht::EmberNodeId;

/// One simulated overlay and what to publish into it.
#[derive(Clone, Copy, Debug)]
struct SimConfig {
    nodes: usize,
    files: usize,
    /// Share of nodes running a build from before storers advertised their
    /// STORE budget.
    legacy_share: f64,
    /// Nodes each record is stored on.
    replicas: usize,
    /// Distinct keys each storer may hold, in place of the production 50,000,
    /// so a library small enough to sign can fill them.
    store_keys: Option<usize>,
    /// Whether the publisher remembers the records storers refused as full
    /// and stops sending them there. Off to measure what that saves.
    remember_refusals: bool,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            nodes: 30,
            files: 200,
            legacy_share: 0.0,
            replicas: K_EMBER_REPLICAS,
            store_keys: None,
            remember_refusals: true,
        }
    }
}

struct SimNode {
    dht: EmberDht,
    gate: DhtProtection,
    addr: SocketAddr,
    noise: [u8; 32],
    online: bool,
    legacy: bool,
    /// A verified-contact count the node's maintenance reads in place of its
    /// table's, for a node whose table is growing.
    forced_contacts: Option<usize>,
}

/// What a run did, for the assertions and the report.
#[derive(Default, Debug, Clone, Copy)]
struct SimStats {
    /// Simulated minutes until nothing was left to send or awaiting an ack.
    minutes: u32,
    /// Whether everything drained inside the time allowed.
    drained: bool,
    records: usize,
    /// Records at least one storer took.
    placed: usize,
    /// Records put on the wire, counting each storer's copy, taken or not.
    records_sent: usize,
    /// Storer copies taken, across every record.
    copies: usize,
    /// Records the publisher holds in its own store, being among the closest
    /// to their key.
    own_copies: usize,
    /// `STORE_BATCH` frames a storer's gate refused for being over its budget.
    /// Such a frame is never acked, so every record in it is lost to that round.
    rate_refused_frames: usize,
    /// Records a storer turned away, by the reason it gave: not among the
    /// closest to the key, no room (store, key or our share of it), anything else.
    refused_not_closest: usize,
    refused_full: usize,
    refused_other: usize,
    /// Of `refused_full`: the store's key limit or our share of it, one key's
    /// limit, and our share of one key.
    refused_store_full: usize,
    refused_key_full: usize,
    refused_publisher_full: usize,
    /// Batches that were never answered.
    unanswered_batches: usize,
    /// The publisher's budgeting pace when the run ended.
    final_pace: usize,
}

struct Sim {
    cfg: SimConfig,
    nodes: Vec<SimNode>,
    index: HashMap<EmberNodeId, usize>,
    publisher: usize,
    batches: EmberBatchPublisher,
    refusals: EmberStorerRefusals,
    library: HashMap<EmberRecordRef, ember::dht::publish::SignedRecord>,
    /// The library's records in the order they were built, for each round.
    order: Vec<EmberRecordRef>,
    /// Times each record has been queued this round. Past
    /// `EMBER_PUBLISH_MAX_ATTEMPTS` it is given up on, as the live schedule
    /// parks a file whose rounds keep failing.
    attempts: HashMap<EmberRecordRef, u32>,
    /// Every file, with its source key and the key of its first keyword.
    files: Vec<([u8; 16], [u8; 16], [u8; 16])>,
    pending: VecDeque<EmberRecordRef>,
    placed: HashSet<EmberRecordRef>,
    /// Acks sent during the current flush, by the storer that sent them. A
    /// flush puts every frame on the wire before the first ack is back, so
    /// they are read only once it has.
    acks: Vec<(usize, Vec<u8>)>,
    stats: SimStats,
    t0: Instant,
    unix0: i64,
    /// Simulated minutes run so far, across rounds, so time never goes back.
    clock_minutes: u64,
}

/// Words file names are built from. Each is shared by a few dozen files at
/// most, well under a storer's per-publisher share of one key.
const WORDS_A: [&str; 7] = ["amber", "river", "crystal", "harbor", "meadow", "falcon", "summit"];
const WORDS_B: [&str; 11] = [
    "voyage", "anthem", "lantern", "orchard", "glacier", "canyon", "ember", "willow", "comet", "prairie", "thunder",
];

impl Sim {
    fn new(cfg: SimConfig) -> Self {
        assert!(cfg.nodes >= 2 && cfg.nodes < 250, "one /24 per node, seeded by a byte");
        let legacy = (cfg.nodes as f64 * cfg.legacy_share).round() as usize;
        let nodes: Vec<SimNode> = (0..cfg.nodes)
            .map(|i| {
                let seed = i as u8 + 1;
                let noise = [seed; 32];
                let ip = Ipv4Addr::new(10, seed, 0, 1);
                let mut dht = EmberDht::new([seed; 32], noise, false);
                dht.set_advertised_buddy(noise, ip, 4672);
                SimNode {
                    dht,
                    gate: DhtProtection::new(),
                    addr: SocketAddr::from((ip, 4672)),
                    noise,
                    online: true,
                    // Taken from the end, so the publisher, node 0, is one only
                    // when every node is.
                    legacy: i >= cfg.nodes - legacy,
                    forced_contacts: None,
                }
            })
            .collect();
        let index = nodes.iter().enumerate().map(|(i, n)| (n.dht.local_id(), i)).collect();
        let mut sim = Self {
            cfg,
            nodes,
            index,
            publisher: 0,
            batches: EmberBatchPublisher::default(),
            refusals: EmberStorerRefusals::default(),
            library: HashMap::new(),
            order: Vec::new(),
            attempts: HashMap::new(),
            files: Vec::new(),
            pending: VecDeque::new(),
            placed: HashSet::new(),
            acks: Vec::new(),
            stats: SimStats::default(),
            t0: Instant::now(),
            unix0: chrono::Utc::now().timestamp(),
            clock_minutes: 0,
        };
        if let Some(keys) = cfg.store_keys {
            for node in &mut sim.nodes {
                node.dht.shrink_store_for_test(keys);
            }
        }
        sim.ping_everyone(sim.t0);
        sim.maintain();
        // A second round, so each node's budget rides a PONG as it does once a
        // live node has run its first maintenance tick.
        sim.ping_everyone(sim.t0);
        sim.build_library();
        sim
    }

    fn unix(&self, now: Instant) -> i64 {
        self.unix0 + now.saturating_duration_since(self.t0).as_secs() as i64
    }

    /// Deliver `frame` from node `from` to node `to`, returning what `to` made of it.
    fn deliver(&mut self, from: usize, to: usize, frame: &[u8], now: Instant) -> ember::dht::engine::DhtInbound {
        let (addr, noise) = (self.nodes[from].addr, self.nodes[from].noise);
        let unix = self.unix(now);
        self.nodes[to].dht.handle_message(frame, addr, noise, unix)
    }

    fn ping_everyone(&mut self, now: Instant) {
        for from in 0..self.nodes.len() {
            for to in 0..self.nodes.len() {
                if from == to {
                    continue;
                }
                let (_, ping) = self.nodes[from].dht.build_ping();
                let answered = self.deliver(from, to, &ping, now);
                for pong in answered.responses {
                    self.deliver(to, from, &pong, now);
                }
            }
        }
    }

    /// What every node's maintenance tick does to its STORE gate and the
    /// budget it advertises.
    fn maintain(&mut self) {
        for node in &mut self.nodes {
            let verified = node.forced_contacts.unwrap_or_else(|| node.dht.routing().verified_len());
            node.gate.set_scale(NetworkScale::from_contacts(verified));
            let budget = if node.legacy { None } else { ember_advertised_store_budget(verified) };
            node.dht.set_advertised_store_budget(budget);
        }
    }

    fn build_library(&mut self) {
        let publisher = &self.nodes[self.publisher];
        let ip = match publisher.addr.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => unreachable!("simulated nodes are IPv4"),
        };
        let contact = ember::dht::publish::SourceContact {
            ip,
            tcp_port: 4662,
            udp_port: 4672,
            noise_pub: publisher.noise,
            ..Default::default()
        };
        for i in 0..self.cfg.files {
            let mut file_hash = [0u8; 16];
            file_hash[..4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            let ember_hash = [i as u8 | 1; 32];
            let name = format!("{} {} {:04}.mkv", WORDS_A[i % WORDS_A.len()], WORDS_B[i % WORDS_B.len()], i);
            let size = 700_000_000 + i as u64;
            let source = publisher.dht.build_source_record(file_hash, ember_hash, size, &name, contact);
            let words = ember::dht::search::ember_file_keywords(&name);
            let first_word = ember::dht::search::keyword_hash(&words[0]);
            self.files.push((file_hash, source.keyword_hash, first_word));
            let mut records = vec![(EmberPublishKind::Source, source)];
            for word in &words {
                let record = publisher
                    .dht
                    .build_keyword_record_with_media(word, file_hash, ember_hash, size, &name, None);
                records.push((EmberPublishKind::Keyword, record));
            }
            for (kind, record) in records {
                let reference = EmberRecordRef {
                    file_hash,
                    kind,
                    key: record.keyword_hash,
                };
                self.library.insert(reference, record);
                self.order.push(reference);
            }
        }
        self.start_round();
    }

    /// Queue the whole library again, as the next republish does, and count
    /// what this round does from zero. What storers hold and what the
    /// publisher remembers of their refusals carry over.
    fn start_round(&mut self) {
        self.placed.clear();
        self.attempts.clear();
        self.pending = self.order.iter().copied().collect();
        self.stats = SimStats {
            records: self.order.len(),
            ..SimStats::default()
        };
    }

    /// The pace the publisher budgets each tick to, as `ember_publish_pace` does.
    fn pace(&self) -> usize {
        let dht = &self.nodes[self.publisher].dht;
        ember_budgeting_pace(
            dht.routing()
                .all_contacts()
                .iter()
                .filter(|c| c.is_verified())
                .map(|c| ember_store_pace(dht.peer_store_budget(&c.node_id))),
        )
    }

    /// One publish tick: queue as many records as the tick's budget allows.
    fn tick(&mut self, now: Instant) {
        let contacts = self.nodes[self.publisher].dht.routing().verified_held();
        let pace = self.pace();
        if self.batches.queued_count >= ember_publish_backpressure_threshold(contacts, pace) {
            return;
        }
        for _ in 0..ember_deliverable_records_per_tick(contacts, pace) {
            let Some(reference) = self.pending.pop_front() else {
                break;
            };
            let mut targets = self.nodes[self.publisher]
                .dht
                .routing()
                .find_closest_prefer_verified(&EmberNodeId(reference.key), self.cfg.replicas);
            targets.retain(|c| c.is_verified());
            let forgetful = EmberStorerRefusals::default();
            let refusals = if self.cfg.remember_refusals { &self.refusals } else { &forgetful };
            let (key, file) = (reference.key, reference.file_hash);
            if targets.is_empty() || ember_every_target_refuses(refusals, &targets, key, file, now) {
                continue;
            }
            // As the live publisher does: keep our own copy, and send the
            // rest of the replica set what it has room for.
            let signed = &self.library[&reference];
            let publisher = &mut self.nodes[self.publisher].dht;
            let held = publisher.store_own_record(signed);
            let targets =
                ember_own_record_targets(publisher.local_id(), refusals, targets, key, file, held, now);
            let record = BatchedRecord {
                key: signed.keyword_hash,
                record: signed.data.clone(),
                record_signature: signed.signature,
            };
            if !self.batches.enqueue(&targets, reference, record) {
                self.pending.push_front(reference);
                break;
            }
            *self.attempts.entry(reference).or_default() += 1;
        }
    }

    /// One flush, shaped as `flush_ember_batch_publish`.
    fn flush(&mut self, now: Instant) {
        self.stats.unanswered_batches += self
            .batches
            .in_flight
            .values()
            .filter(|batch| now >= batch.deadline)
            .count();
        for reference in self.batches.expire(now) {
            self.retry(reference);
        }
        for node in self.batches.take_unanswered_peers() {
            self.nodes[self.publisher].dht.forget_peer_store_budget(&node);
        }

        let mut destinations: Vec<EmberNodeId> = self.batches.queued.keys().copied().collect();
        destinations.sort_by_key(|id| id.0);
        for node_id in destinations {
            let Some((contact, mut queued)) = self.batches.queued.remove(&node_id) else {
                continue;
            };
            self.batches.queued_count -= queued.len();
            let budget = self.nodes[self.publisher].dht.peer_store_budget(&node_id);
            let pace = self.batches.pace_for(node_id, budget, now);
            let allowance = self.batches.record_allowance(node_id, now, pace);
            let wire: Vec<BatchedRecord> = queued.iter().map(|q| q.record.clone()).collect();
            let (mut offset, mut frames, mut sent) = (0usize, 0usize, 0usize);
            while offset < wire.len() && frames < EMBER_MAX_BATCH_FRAMES_PER_PEER && sent < allowance {
                let window = (offset + (allowance - sent)).min(wire.len());
                let Some((request_id, frame, taken)) =
                    self.nodes[self.publisher].dht.build_store_batch(&wire[offset..window])
                else {
                    break;
                };
                self.batches.in_flight.insert(
                    request_id,
                    EmberBatchInFlight {
                        node_id,
                        records: queued[offset..offset + taken].iter().map(|q| q.reference).collect(),
                        deadline: now + EMBER_BATCH_ACK_TIMEOUT,
                        voided: 0,
                    },
                );
                offset += taken;
                frames += 1;
                sent += taken;
                self.stats.records_sent += taken;
                self.send_batch(node_id, &frame, taken, now);
            }
            self.batches.note_records_sent(node_id, now, sent);
            if offset < queued.len() {
                let tail = queued.split_off(offset);
                for dropped in self.batches.carry_over(node_id, &contact, tail) {
                    self.retry(dropped.reference);
                }
            }
        }
        for (from, ack) in std::mem::take(&mut self.acks) {
            self.read_ack(from, &ack, now);
        }
    }

    /// Put one batch through its storer's gate and engine. Its ack waits for
    /// the end of the flush.
    fn send_batch(&mut self, to_id: EmberNodeId, frame: &[u8], records: usize, now: Instant) {
        let to = self.index[&to_id];
        if !self.nodes[to].online {
            return;
        }
        let (ip, from_id) = (self.nodes[self.publisher].addr.ip(), self.nodes[self.publisher].dht.local_id());
        if !self.nodes[to].gate.allow_store_batch_at(ip, Some(from_id.0), records as u32, now) {
            self.stats.rate_refused_frames += 1;
            return;
        }
        let stored = self.deliver(self.publisher, to, frame, now);
        self.acks.extend(stored.responses.into_iter().map(|ack| (to, ack)));
    }

    /// Put a storer's ack through the publisher's engine and batch queue.
    fn read_ack(&mut self, from: usize, ack: &[u8], now: Instant) {
        use ember::dht::messages::StoreRefusal;
        let answered = self.deliver(from, self.publisher, ack, now);
        let Some((request_id, accepted)) = answered.store_batch_ack else {
            return;
        };
        let from_id = self.nodes[from].dht.local_id();
        let outcome =
            self.batches
                .note_ack_with_reasons(request_id, accepted, &answered.store_batch_ack_reasons, from_id);
        self.stats.copies += outcome.placed.len();
        self.placed.extend(outcome.placed);
        for (reference, refusal) in outcome.refused.into_iter().zip(outcome.refusals) {
            match refusal {
                Some(StoreRefusal::NotResponsible) => self.stats.refused_not_closest += 1,
                Some(full @ (StoreRefusal::StoreFull | StoreRefusal::KeyFull | StoreRefusal::PublisherFull)) => {
                    self.stats.refused_full += 1;
                    match full {
                        StoreRefusal::StoreFull => self.stats.refused_store_full += 1,
                        StoreRefusal::KeyFull => self.stats.refused_key_full += 1,
                        _ => self.stats.refused_publisher_full += 1,
                    }
                }
                _ => self.stats.refused_other += 1,
            }
            if let Some((scope, hold)) =
                ember_full_refusal(from_id, reference, refusal, EMBER_SOURCE_RECORD_TTL, EMBER_KEYWORD_RECORD_TTL)
            {
                if self.cfg.remember_refusals {
                    self.refusals.note(scope, now + hold);
                }
            }
            self.retry(reference);
        }
    }

    /// Queue `reference` again if no copy of it landed, none is still out, and
    /// it has attempts left this round.
    fn retry(&mut self, reference: EmberRecordRef) {
        if !self.placed.contains(&reference)
            && !self.batches.record_still_outstanding(reference)
            && !self.pending.contains(&reference)
            && self.attempts.get(&reference).copied().unwrap_or(0) < EMBER_PUBLISH_MAX_ATTEMPTS
        {
            self.pending.push_back(reference);
        }
    }

    fn idle(&self) -> bool {
        self.pending.is_empty() && self.batches.queued_count == 0 && self.batches.in_flight.is_empty()
    }

    /// Publish the library for up to `minutes`, calling `before_flush` with the
    /// minute and the flush within it before each flush, so a scenario can
    /// change the overlay under the publisher at any point in a minute.
    fn run(&mut self, minutes: u32, mut before_flush: impl FnMut(&mut Sim, u32, u32)) -> SimStats {
        let flushes = (60 / EMBER_FLUSH_INTERVAL.as_secs()).max(1) as u32;
        for minute in 0..minutes {
            self.maintain();
            let start = self.t0 + Duration::from_secs((self.clock_minutes + u64::from(minute)) * 60);
            self.tick(start);
            for flush in 0..flushes {
                before_flush(self, minute, flush);
                self.flush(start + EMBER_FLUSH_INTERVAL * flush);
            }
            if self.idle() {
                self.stats.minutes = minute + 1;
                self.stats.drained = true;
                break;
            }
        }
        if !self.stats.drained {
            self.stats.minutes = minutes;
        }
        self.clock_minutes += u64::from(self.stats.minutes);
        self.stats.placed = self.placed.len();
        self.stats.final_pace = self.pace();
        let publisher = &self.nodes[self.publisher].dht;
        self.stats.own_copies = self
            .library
            .iter()
            .filter(|(reference, _)| {
                publisher
                    .local_records(&reference.key, &[], &ValueConstraints::default())
                    .iter()
                    .any(|data| ember::dht::publish::file_hash_from_record_data(data) == Some(reference.file_hash))
            })
            .count();
        self.stats
    }

    /// Of the library's files, how many a search from `searcher` finds by
    /// source key and by keyword, and how many of those finds two online nodes
    /// confirm.
    ///
    /// A walk for a key ends at the closest nodes the searcher knows, and asks
    /// its own store too, so those are the nodes counted.
    fn search(&self, searcher: usize) -> SearchStats {
        let mut out = SearchStats::default();
        for &(file, source_key, keyword_key) in &self.files {
            out.files += 1;
            let source = self.holders(searcher, source_key, file);
            let keyword = self.holders(searcher, keyword_key, file);
            out.by_source += usize::from(source >= 1);
            out.by_keyword += usize::from(keyword >= 1);
            out.confirmed += usize::from(source >= 2 && keyword >= 2);
        }
        out
    }

    fn holders(&self, searcher: usize, key: [u8; 16], file: [u8; 16]) -> usize {
        let mut asked: Vec<usize> = self.nodes[searcher]
            .dht
            .routing()
            .find_closest_prefer_verified(&EmberNodeId(key), K_EMBER_REPLICAS)
            .iter()
            .map(|c| self.index[&c.node_id])
            .collect();
        asked.push(searcher);
        asked
            .into_iter()
            .filter(|&i| self.nodes[i].online)
            .filter(|&i| {
                self.nodes[i]
                    .dht
                    .local_records(&key, &[], &ValueConstraints::default())
                    .iter()
                    .any(|data| ember::dht::publish::file_hash_from_record_data(data) == Some(file))
            })
            .count()
    }

    /// Take every `step`-th node offline, the publisher aside, as if they left
    /// between one republish and the next.
    fn drop_out(&mut self, share: f64) {
        let leaving = ((self.nodes.len() - 1) as f64 * share).round() as usize;
        let mut taken = 0;
        let step = ((self.nodes.len() - 1) / leaving.max(1)).max(1);
        let mut i = 1;
        while taken < leaving && i < self.nodes.len() {
            self.nodes[i].online = false;
            taken += 1;
            i += step;
        }
    }
}

impl Sim {
    /// Take `share` of the nodes offline, the publisher aside, all from the
    /// part of the keyspace nearest `around`: storers leaving together from one
    /// neighbourhood, which is what takes every copy of a record at once.
    fn drop_out_near(&mut self, around: [u8; 16], share: f64) {
        let around = EmberNodeId(around);
        let mut others: Vec<usize> = (0..self.nodes.len()).filter(|&i| i != self.publisher).collect();
        others.sort_by_key(|&i| self.nodes[i].dht.local_id().distance(&around).0);
        let leaving = (others.len() as f64 * share).round() as usize;
        for &i in others.iter().take(leaving) {
            self.nodes[i].online = false;
        }
    }
}

#[derive(Default, Debug, Clone, Copy)]
struct SearchStats {
    files: usize,
    by_source: usize,
    by_keyword: usize,
    confirmed: usize,
}

impl SearchStats {
    fn found_share(&self) -> f64 {
        (self.by_source.min(self.by_keyword)) as f64 / self.files.max(1) as f64
    }
}

/// Searches from a spread of nodes, the publisher's own store aside.
fn search_from_many(sim: &Sim) -> SearchStats {
    let mut total = SearchStats::default();
    for searcher in (1..sim.nodes.len()).step_by(5).filter(|&i| sim.nodes[i].online) {
        let one = sim.search(searcher);
        total.files += one.files;
        total.by_source += one.by_source;
        total.by_keyword += one.by_keyword;
        total.confirmed += one.confirmed;
    }
    total
}

/// Storers that advertise their budget take the same library in fewer minutes
/// than storers that do not, with no frame refused for being over a budget.
#[test]
fn sim_storers_that_advertise_their_budget_take_a_library_faster() {
    let legacy = Sim::new(SimConfig {
        legacy_share: 1.0,
        ..Default::default()
    })
    .run(60, |_, _, _| {});
    let current = Sim::new(SimConfig::default()).run(60, |_, _, _| {});
    println!("legacy storers:  {legacy:?}");
    println!("current storers: {current:?}");

    for stats in [legacy, current] {
        assert!(stats.drained, "the library has to go out: {stats:?}");
        assert_eq!(stats.placed, stats.records);
        assert_eq!(stats.rate_refused_frames, 0, "no storer may be paced past its budget");
        assert_eq!(stats.unanswered_batches, 0);
        assert_eq!(
            stats.refused_not_closest, 0,
            "no record goes to a storer our own copy makes redundant: {stats:?}"
        );
        assert!(stats.own_copies > 0, "the publisher is among the closest to some keys");
    }
    assert_eq!(legacy.final_pace, EMBER_STORE_RECORDS_PER_PEER_PER_MIN as usize);
    assert!(current.final_pace > legacy.final_pace);
    assert!(
        current.minutes * 4 <= legacy.minutes * 3,
        "advertised budgets should take a library at least a third faster: \
         {} minutes against {}",
        current.minutes,
        legacy.minutes
    );
}

/// A mixed overlay is never worse than one of older builds alone, and no older
/// storer is ever sent more than its tier admits.
#[test]
fn sim_older_storers_are_never_paced_past_their_tier() {
    let legacy = Sim::new(SimConfig {
        legacy_share: 1.0,
        ..Default::default()
    })
    .run(60, |_, _, _| {});
    for share in [0.2, 0.5] {
        let mixed = Sim::new(SimConfig {
            legacy_share: share,
            ..Default::default()
        })
        .run(60, |_, _, _| {});
        println!("{share} legacy: {mixed:?}");
        assert!(mixed.drained);
        assert_eq!(mixed.placed, mixed.records);
        assert_eq!(mixed.rate_refused_frames, 0, "{share} legacy");
        assert!(mixed.minutes <= legacy.minutes, "{share} legacy took longer than none at all");
    }
}

/// Storers whose tables grow past eighty verified contacts — where their STORE
/// gate tightens from 200 records a minute to 120 — cost a publisher nothing:
/// they advertised the tighter budget well before enforcing it, so it had
/// already slowed down. Growth is a contact a flush, quicker than a live table
/// grows.
#[test]
fn sim_storers_growing_into_the_tighter_tier_refuse_nothing() {
    let mut sim = Sim::new(SimConfig::default());
    let stats = sim.run(60, |sim, minute, flush| {
        let contacts = 50 + (minute * 10 + flush) as usize;
        for node in &mut sim.nodes {
            node.forced_contacts = Some(contacts);
        }
        sim.maintain();
    });
    println!("growing past eighty contacts: {stats:?}");
    assert!(stats.drained, "{stats:?}");
    assert_eq!(stats.placed, stats.records);
    assert_eq!(stats.rate_refused_frames, 0, "{stats:?}");
    assert_eq!(stats.final_pace, EMBER_STORE_RECORDS_PER_PEER_PER_MIN as usize);
}

/// The worst case advertising cannot see coming: every storer's table jumps
/// past eighty at once, mid-minute, after it has taken most of a minute at the
/// looser budget. The frames past the tighter one are refused without an ack.
/// The publisher stops at the next flush, for want of the acks, and settles at
/// the tighter pace; nothing is lost for good, and it costs at most one flush
/// per storer.
#[test]
fn sim_storers_jumping_into_the_tighter_tier_cost_one_flush_and_recover() {
    for at_flush in [0u32, 1, 2, 3] {
        let mut sim = Sim::new(SimConfig::default());
        let storers = sim.nodes.len() - 1;
        let stats = sim.run(60, |sim, minute, flush| {
            if minute == 1 && flush == at_flush {
                for node in &mut sim.nodes {
                    node.forced_contacts = Some(90);
                }
                sim.maintain();
            }
        });
        println!("jumped before flush {at_flush} of minute 1: {stats:?}");
        assert!(stats.drained, "{stats:?}");
        assert_eq!(stats.placed, stats.records, "nothing is lost for good");
        assert!(
            stats.rate_refused_frames <= storers * EMBER_MAX_BATCH_FRAMES_PER_PEER,
            "no more than one flush per storer: {stats:?}"
        );
        assert_eq!(
            stats.final_pace,
            EMBER_STORE_RECORDS_PER_PEER_PER_MIN as usize,
            "the publisher settles at the tighter tier's pace"
        );
    }
}

/// A published library is found from every node, by source and by keyword,
/// and with twenty copies a record outlives a third of its storers leaving.
#[test]
fn sim_published_files_are_found_and_survive_storers_leaving() {
    let mut sim = Sim::new(SimConfig::default());
    let stats = sim.run(60, |_, _, _| {});
    assert!(stats.drained);
    let all = search_from_many(&sim);
    assert_eq!(all.by_source, all.files, "{all:?}");
    assert_eq!(all.by_keyword, all.files, "{all:?}");
    assert_eq!(all.confirmed, all.files, "{all:?}");

    sim.drop_out(0.3);
    let after = search_from_many(&sim);
    println!("after a third of storers left: {after:?}");
    assert_eq!(after.by_source, after.files, "{after:?}");
    assert_eq!(after.by_keyword, after.files, "{after:?}");
}

/// Twenty copies outlive a third of the storers leaving together from one
/// part of the keyspace — the departure that hurts most, since a key's copies
/// all sit with its nearest nodes.
#[test]
fn sim_twenty_copies_survive_storers_leaving_from_one_neighbourhood() {
    let mut sim = Sim::new(SimConfig::default());
    assert!(sim.run(60, |_, _, _| {}).drained);
    let around = sim.files[0].1;
    sim.drop_out_near(around, 0.3);
    let after = search_from_many(&sim);
    println!("after a third left from one neighbourhood: {after:?}");
    assert_eq!(after.by_source, after.files, "{after:?}");
    assert_eq!(after.by_keyword, after.files, "{after:?}");
}

/// Storers that fill up refuse our records as full. Remembering that, later
/// rounds stop sending them those records, and place and find just as much as
/// a publisher that keeps sending them.
///
/// It takes a round to learn. A full store makes room by giving up its
/// farthest key, so keys it took early in the first round can be gone by the
/// second, and are refused then for the first time. By the third there is
/// little left to learn.
#[test]
fn sim_full_storers_are_not_sent_again_what_they_refused() {
    let rounds = |remember_refusals: bool| {
        let mut sim = Sim::new(SimConfig {
            store_keys: Some(160),
            remember_refusals,
            ..Default::default()
        });
        let mut each = Vec::new();
        for round in 0..3 {
            if round > 0 {
                sim.start_round();
            }
            each.push(sim.run(60, |_, _, _| {}));
        }
        (each, search_from_many(&sim))
    };
    let (remembered, found) = rounds(true);
    let (forgotten, blind_found) = rounds(false);
    for (round, (r, f)) in remembered.iter().zip(&forgotten).enumerate() {
        println!("round {}: remembering {r:?}\n         not remembering {f:?}", round + 1);
    }
    println!("found: {found:?} against {blind_found:?}");

    assert!(remembered[0].refused_full > 0, "the storers have to fill for this to mean anything");
    let (last, blind_last) = (remembered[2], forgotten[2]);
    assert!(blind_last.refused_full > 0);
    assert!(
        last.refused_not_closest <= blind_last.refused_not_closest,
        "skipping refusals must not cost the skip of the storer our own copy outranks: {} against {}",
        last.refused_not_closest,
        blind_last.refused_not_closest
    );
    assert!(
        last.refused_full * 10 <= blind_last.refused_full,
        "by the third round nearly every refusal is skipped: {} against {}",
        last.refused_full,
        blind_last.refused_full
    );
    for (r, f) in remembered.iter().zip(&forgotten) {
        assert!(r.records_sent <= f.records_sent);
        assert!(
            r.copies * 100 >= f.copies * 98,
            "skipping refusals must not cost placements: {} copies against {}",
            r.copies,
            f.copies
        );
        assert_eq!(r.placed, f.placed);
    }
    assert!(
        found.found_share() + 0.01 >= blind_found.found_share(),
        "nor findability: {found:?} against {blind_found:?}"
    );
}

/// The numbers the plan's later phases are decided on: publishing time for
/// each mix of builds, and search after storers leave for twenty copies and
/// for ten.
#[test]
#[ignore = "a report, not a check: run with --ignored --nocapture"]
fn sim_report() {
    println!("\n== Publishing: 30 nodes, 200 files ==");
    println!("{:>8} {:>8} {:>10} {:>8} {:>15}", "legacy", "minutes", "placed", "copies", "rate-refused");
    for share in [1.0, 0.5, 0.25, 0.0] {
        let s = Sim::new(SimConfig {
            legacy_share: share,
            ..Default::default()
        })
        .run(90, |_, _, _| {});
        println!(
            "{:>7.0}% {:>8} {:>10} {:>8} {:>15}",
            share * 100.0,
            s.minutes,
            format!("{}/{}", s.placed, s.records),
            s.copies,
            s.rate_refused_frames
        );
    }

    println!("\n== Search after storers leave: 40 nodes, 150 files ==");
    println!("{:>8} {:>14} {:>8} {:>10} {:>10}", "copies", "who left", "left", "found", "confirmed");
    for replicas in [K_EMBER_REPLICAS, 10] {
        for clustered in [false, true] {
            for share in [0.0, 0.3, 0.5, 0.7] {
                if clustered && share == 0.0 {
                    continue;
                }
                let mut sim = Sim::new(SimConfig {
                    nodes: 40,
                    files: 150,
                    replicas,
                    ..Default::default()
                });
                sim.run(90, |_, _, _| {});
                if clustered {
                    let around = sim.files[0].1;
                    sim.drop_out_near(around, share);
                } else {
                    sim.drop_out(share);
                }
                let s = search_from_many(&sim);
                println!(
                    "{:>8} {:>14} {:>7.0}% {:>9.1}% {:>9.1}%",
                    replicas,
                    if clustered { "one region" } else { "spread out" },
                    share * 100.0,
                    s.found_share() * 100.0,
                    s.confirmed as f64 / s.files.max(1) as f64 * 100.0
                );
            }
        }
    }

    println!("\n== Storers full (160 keys each): 30 nodes, 200 files, three rounds ==");
    println!("{:>12} {:>8} {:>12} {:>12} {:>10}", "refusals", "round", "sent", "refused full", "placed");
    for remember in [true, false] {
        let mut sim = Sim::new(SimConfig {
            store_keys: Some(160),
            remember_refusals: remember,
            ..Default::default()
        });
        for round in 1..=3 {
            if round > 1 {
                sim.start_round();
            }
            let s = sim.run(60, |_, _, _| {});
            println!(
                "{:>12} {:>8} {:>12} {:>12} {:>10}",
                if remember { "remembered" } else { "forgotten" },
                round,
                s.records_sent,
                s.refused_full,
                format!("{}/{}", s.placed, s.records)
            );
        }
    }
}
