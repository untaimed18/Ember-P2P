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
//!   a node's own table are the ones a lookup would converge on. An overlay
//!   that outgrows the table, and the lookups it then needs, are measured in
//!   `ember_sim_growth`.
//! - The per-file republish schedule. The publisher queues each record once
//!   and retries it only when no copy of it has landed.
//!
//! Storer replication runs on the simulated clock too: each store, and the
//! engine's window for collapsing a re-sent copy, read it in place of the real
//! one, so a run can wait out the live two-hour interval and show what one
//! holder's replication does to the others' clocks.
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
    /// Whether every node runs storer replication, as the maintenance tick
    /// does once its table outgrows one replica set. A run that replicates
    /// goes its full length rather than stopping when the library drains.
    replicate: bool,
    /// Whether nodes answer `STORE_OFFER`, so replication offers records
    /// before sending them. Off is every node on a build that predates it.
    offers: bool,
    /// How long a node waits after a record was stored or replicated before
    /// replicating it, on the simulated clock. Zero makes every record due on
    /// every pass, the live node's state while its backlog shows a number;
    /// [`EMBER_RECORD_REPUBLISH_SECS`] is the live interval, where what one
    /// holder's replication does to the others' clocks decides the work.
    interval: Duration,
    /// Whether a declined offer of a copy the storer holds stamps it as
    /// replicated, as one sent whole does. Off is 1.8.3.
    stamp_offered: bool,
    /// Records a node replicates per tick. Whether one holder's replication
    /// can stand in for the others' turns on this being well under what comes
    /// due: every holder received a record from its publisher in the same
    /// minute, so with room to spare they all take it up in the same tick,
    /// before anyone's copy or offer has reached the rest. A live store comes
    /// due several times faster than its budget (about 85,000 records every
    /// two hours against about 75 a minute), so holders work through it in
    /// different orders and the first to reach a record stands in for the
    /// others.
    replication_per_tick: usize,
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
            replicate: false,
            offers: true,
            interval: Duration::ZERO,
            stamp_offered: true,
            replication_per_tick: SIM_REPLICATION_PER_TICK,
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
    /// This node's storer replication: its own queue, paced as the publisher's
    /// is, as the live node shares one queue between the two.
    replication: EmberBatchPublisher,
    /// Replicated records it is offering, or will offer, before sending.
    offers: EmberOfferQueue,
    /// Whether offers sent to it go unanswered, as on a node gone back to a
    /// build that predates them after saying it answers them.
    ignores_offers: bool,
}

impl SimNode {
    /// Node `i`, keyed and addressed from its index.
    fn new(i: usize, legacy: bool, cfg: &SimConfig) -> Self {
        let seed = i as u8 + 1;
        let noise = [seed; 32];
        let ip = Ipv4Addr::new(10, seed, 0, 1);
        let mut dht = EmberDht::new([seed; 32], noise, false);
        dht.set_advertised_buddy(noise, ip, 4672);
        dht.set_answers_store_offers(cfg.offers && !legacy);
        dht.set_stamp_offered_copies_for_test(cfg.stamp_offered);
        SimNode {
            dht,
            gate: DhtProtection::new(),
            addr: SocketAddr::from((ip, 4672)),
            noise,
            online: true,
            legacy,
            forced_contacts: None,
            replication: EmberBatchPublisher::default(),
            offers: EmberOfferQueue::default(),
            ignores_offers: false,
        }
    }
}

/// What storer replication did, across every node.
#[derive(Default, Debug, Clone, Copy)]
struct ReplicationStats {
    /// Records put on the wire, counting each storer's copy.
    records_sent: usize,
    /// Of those, records the storer already held, byte for byte: what an offer
    /// would have saved.
    already_held: usize,
    /// Copies storers took.
    copies: usize,
    /// Copies storers turned away.
    refused: usize,
    /// Records offered rather than sent, and of those, the ones a storer
    /// asked for.
    offered: usize,
    offer_wanted: usize,
    /// Records nodes took up to replicate, one per holder's pass over a
    /// record: how many of a record's holders did the work.
    passes: usize,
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
    /// Acks sent during the current flush: the storer that sent each and the
    /// node it answers. A flush puts every frame on the wire before the first
    /// ack is back, so they are read only once it has.
    acks: Vec<(usize, usize, Vec<u8>)>,
    stats: SimStats,
    replication: ReplicationStats,
    t0: Instant,
    unix0: i64,
    /// Simulated minutes run so far, across rounds, so time never goes back.
    clock_minutes: u64,
}

/// Records a node replicates per tick in the simulation, well under the live
/// budget so a run takes seconds. It sets how fast replication repairs the
/// overlay, not what share of what it sends the storer already holds.
const SIM_REPLICATION_PER_TICK: usize = 24;

/// How fully the overlay holds the library's keyword records: of each record's
/// k closest online nodes, how many hold that exact copy.
#[derive(Default, Debug, Clone, Copy)]
struct ReplicaHealth {
    /// Holder slots, k per record.
    slots: usize,
    /// Of those, the ones that hold the record.
    held: usize,
    /// Records none of their k closest online nodes hold.
    missing: usize,
}

impl ReplicaHealth {
    fn share(&self) -> f64 {
        self.held as f64 / self.slots.max(1) as f64
    }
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
        // Legacy nodes are taken from the end, so the publisher, node 0, is one
        // only when every node is.
        // A legacy build predates offers as well as the advertised budget.
        let nodes: Vec<SimNode> = (0..cfg.nodes)
            .map(|i| {
                let legacy = i >= cfg.nodes - legacy;
                SimNode::new(i, legacy, &cfg)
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
            replication: ReplicationStats::default(),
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
        for node in &mut sim.nodes {
            node.dht.refresh_selective_storer();
        }
        sim.build_library();
        sim
    }

    /// Bring `count` new nodes online, with empty stores, each known to every
    /// node and knowing every node: the overlay's churn from the arriving side.
    fn join(&mut self, count: usize) {
        let now = self.t0 + Duration::from_secs(self.clock_minutes * 60);
        let first = self.nodes.len();
        for i in first..first + count {
            self.nodes.push(SimNode::new(i, false, &self.cfg));
            self.index.insert(self.nodes[i].dht.local_id(), i);
        }
        for new in first..first + count {
            for other in 0..self.nodes.len() {
                if other == new || !self.nodes[other].online {
                    continue;
                }
                for (from, to) in [(new, other), (other, new)] {
                    let (_, ping) = self.nodes[from].dht.build_ping();
                    let answered = self.deliver(from, to, &ping, now);
                    for pong in answered.responses {
                        self.deliver(to, from, &pong, now);
                    }
                }
            }
        }
        self.maintain();
        for node in &mut self.nodes {
            node.dht.refresh_selective_storer();
        }
    }

    fn unix(&self, now: Instant) -> i64 {
        self.unix0 + now.saturating_duration_since(self.t0).as_secs() as i64
    }

    /// Deliver `frame` from node `from` to node `to`, returning what `to` made of it.
    fn deliver(&mut self, from: usize, to: usize, frame: &[u8], now: Instant) -> ember::dht::engine::DhtInbound {
        let (addr, noise) = (self.nodes[from].addr, self.nodes[from].noise);
        let unix = self.unix(now);
        self.nodes[to].dht.set_clock_for_test(now);
        self.nodes[to].dht.handle_message(frame, addr, noise, unix)
    }

    /// Records every online node would replicate now.
    fn backlog(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.online)
            .map(|n| n.dht.republish_backlog(self.cfg.interval))
            .sum()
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
        self.pace_of(self.publisher)
    }

    fn pace_of(&self, node: usize) -> usize {
        let dht = &self.nodes[node].dht;
        ember_budgeting_pace(
            dht.routing()
                .all_contacts()
                .iter()
                .filter(|c| c.is_verified())
                .map(|c| ember_store_pace(dht.peer_store_budget(&c.node_id))),
        )
    }

    /// One maintenance tick's storer replication on every node, shaped as
    /// `run_ember_maintenance` does it: half the deliverable budget, nothing
    /// while the node's queue is backed up or it is not a selective storer.
    /// A record is due once [`SimConfig::interval`] has passed since it was
    /// stored or replicated, by this node or, through what it was sent or
    /// offered, by another holder.
    fn replicate(&mut self, now: Instant) {
        let interval = self.cfg.interval;
        for i in 0..self.nodes.len() {
            if !self.nodes[i].online || !self.nodes[i].dht.selective_storer() {
                continue;
            }
            let contacts = self.nodes[i].dht.routing().verified_held();
            let pace = self.pace_of(i);
            if self.nodes[i].replication.queued_count >= ember_publish_backpressure_threshold(contacts, pace) {
                continue;
            }
            let budget = (ember_deliverable_records_per_tick(contacts, pace) / 2)
                .min(EMBER_MAINT_MAX_REPUBLISH)
                .min(self.cfg.replication_per_tick);
            let node = &mut self.nodes[i];
            node.dht.set_clock_for_test(now);
            let batch = node.dht.take_republish_batch(interval, budget, false);
            self.replication.passes += batch.len();
            for (data, signature) in batch {
                let Some(record) = ember::dht::publish::SignedRecord::from_wire(&data, signature) else {
                    continue;
                };
                let targets: Vec<_> = node
                    .dht
                    .routing()
                    .find_closest_prefer_verified(&EmberNodeId(record.keyword_hash), K_EMBER_REPLICAS)
                    .into_iter()
                    .filter(|c| c.is_verified())
                    .collect();
                let reference = EmberRecordRef {
                    file_hash: record.file_hash,
                    kind: EmberPublishKind::Replication,
                    key: record.keyword_hash,
                };
                let batched = BatchedRecord {
                    key: record.keyword_hash,
                    record: data,
                    record_signature: signature,
                };
                // As `run_ember_maintenance` does: offered to storers that
                // answer offers, sent whole to the rest.
                let (offer_to, send_to): (Vec<_>, Vec<_>) = targets
                    .into_iter()
                    .partition(|c| node.dht.peer_answers_store_offers(&c.node_id));
                let sent = send_to.is_empty() || node.replication.enqueue(&send_to, reference, batched.clone());
                let offered = offer_to.iter().all(|contact| {
                    node.offers.enqueue(
                        contact,
                        ember_publish::EmberQueuedRecord {
                            reference,
                            record: batched.clone(),
                            queued_at: now,
                        },
                    )
                });
                if (send_to.is_empty() && offer_to.is_empty()) || !sent || !offered {
                    node.dht.mark_republish_due(&record.keyword_hash, &signature);
                }
            }
        }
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

    /// One flush, shaped as `flush_ember_batch_publish`: the publisher's
    /// library queue, then every node's replication queue, then the acks.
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
        let mut batches = std::mem::take(&mut self.batches);
        let (sent, dropped) = self.drain(self.publisher, &mut batches, false, now);
        self.batches = batches;
        self.stats.records_sent += sent;
        for dropped in dropped {
            self.retry(dropped.reference);
        }

        if self.cfg.replicate {
            for i in 0..self.nodes.len() {
                self.offer(i, now);
            }
            for i in 0..self.nodes.len() {
                let mut batches = std::mem::take(&mut self.nodes[i].replication);
                batches.expire(now);
                for node in batches.take_unanswered_peers() {
                    self.nodes[i].dht.forget_peer_store_budget(&node);
                }
                let (sent, dropped) = self.drain(i, &mut batches, true, now);
                self.replication.records_sent += sent;
                for dropped in dropped {
                    self.nodes[i].dht.mark_republish_due(&dropped.record.key, &dropped.record.record_signature);
                }
                self.nodes[i].replication = batches;
            }
        }

        for (storer, sender, ack) in std::mem::take(&mut self.acks) {
            self.read_ack(storer, sender, &ack, now);
        }
    }

    /// Node `from`'s offers for this flush, shaped as `flush_ember_store_offers`.
    /// The storers' answers wait with the batch acks for the end of the flush.
    fn offer(&mut self, from: usize, now: Instant) {
        for lost in self.nodes[from].offers.expire(now) {
            self.nodes[from]
                .dht
                .mark_republish_due(&lost.record.key, &lost.record.record_signature);
        }
        let unanswered = self.nodes[from].offers.take_unanswered_peers();
        ember_forget_offers_ignored(&mut self.nodes[from].dht, unanswered);
        if !self.nodes[from].online {
            return;
        }
        for node_id in self.nodes[from].offers.destinations() {
            let Some((contact, mut records)) = self.nodes[from].offers.take(&node_id) else {
                continue;
            };
            let mut frames = 0usize;
            while !records.is_empty() && frames < EMBER_MAX_OFFER_FRAMES_PER_PEER {
                let rest = records.split_off(records.len().min(ember::dht::messages::MAX_STORE_OFFER_ENTRIES));
                let offer = std::mem::replace(&mut records, rest);
                let entries = offer.iter().map(|queued| ember_offer_entry(&queued.record)).collect();
                let (request_id, frame) = self.nodes[from].dht.build_store_offer(entries);
                self.replication.offered += offer.len();
                let sent_unix = self.unix(now);
                self.nodes[from]
                    .offers
                    .note_sent(request_id, &contact, offer, now + EMBER_BATCH_ACK_TIMEOUT, sent_unix);
                frames += 1;
                let to = self.index[&node_id];
                if self.nodes[to].online && !self.nodes[to].ignores_offers {
                    let answered = self.deliver(from, to, &frame, now);
                    self.acks.extend(answered.responses.into_iter().map(|ack| (to, from, ack)));
                }
            }
            for dropped in self.nodes[from].offers.carry_over(&contact, records) {
                self.nodes[from]
                    .dht
                    .mark_republish_due(&dropped.record.key, &dropped.record.record_signature);
            }
        }
    }

    /// Send what `batches`, node `from`'s queue, may send this flush. Returns
    /// the records sent and those carry-over had to drop.
    fn drain(
        &mut self,
        from: usize,
        batches: &mut EmberBatchPublisher,
        replicating: bool,
        now: Instant,
    ) -> (usize, Vec<ember_publish::EmberQueuedRecord>) {
        let (mut total, mut dropped) = (0usize, Vec::new());
        if !self.nodes[from].online {
            return (total, dropped);
        }
        let mut destinations: Vec<EmberNodeId> = batches.queued.keys().copied().collect();
        destinations.sort_by_key(|id| id.0);
        for node_id in destinations {
            let Some((contact, mut queued)) = batches.queued.remove(&node_id) else {
                continue;
            };
            batches.queued_count -= queued.len();
            let budget = self.nodes[from].dht.peer_store_budget(&node_id);
            let pace = batches.pace_for(node_id, budget, now);
            let allowance = batches.record_allowance(node_id, now, pace);
            let wire: Vec<BatchedRecord> = queued.iter().map(|q| q.record.clone()).collect();
            let (mut offset, mut frames, mut sent) = (0usize, 0usize, 0usize);
            while offset < wire.len() && frames < EMBER_MAX_BATCH_FRAMES_PER_PEER && sent < allowance {
                let window = (offset + (allowance - sent)).min(wire.len());
                let Some((request_id, frame, taken)) = self.nodes[from].dht.build_store_batch(&wire[offset..window])
                else {
                    break;
                };
                batches.in_flight.insert(
                    request_id,
                    EmberBatchInFlight {
                        node_id,
                        records: queued[offset..offset + taken].iter().map(|q| q.reference).collect(),
                        deadline: now + EMBER_BATCH_ACK_TIMEOUT,
                        silence_from: None,
                        voided: 0,
                    },
                );
                self.send_batch(from, node_id, &frame, &wire[offset..offset + taken], replicating, now);
                offset += taken;
                frames += 1;
                sent += taken;
            }
            batches.note_records_sent(node_id, now, sent);
            total += sent;
            if offset < queued.len() {
                let tail = queued.split_off(offset);
                dropped.extend(batches.carry_over(node_id, &contact, tail));
            }
        }
        (total, dropped)
    }

    /// Put one batch from node `from` through its storer's gate and engine.
    /// Its ack waits for the end of the flush.
    fn send_batch(
        &mut self,
        from: usize,
        to_id: EmberNodeId,
        frame: &[u8],
        records: &[BatchedRecord],
        replicating: bool,
        now: Instant,
    ) {
        let to = self.index[&to_id];
        if !self.nodes[to].online {
            return;
        }
        // Counted before delivery, so a copy this batch itself places is not
        // read as one the storer already had.
        if replicating {
            let storer = &self.nodes[to].dht;
            self.replication.already_held += records
                .iter()
                .filter(|r| {
                    let mut prefix = [0u8; 8];
                    prefix.copy_from_slice(&r.record_signature[..8]);
                    storer.holds_copy(&r.key, &prefix)
                })
                .count();
        }
        let (ip, from_id) = (self.nodes[from].addr.ip(), self.nodes[from].dht.local_id());
        if !self.nodes[to].gate.allow_store_batch_at(ip, Some(from_id.0), records.len() as u32, now) {
            self.stats.rate_refused_frames += 1;
            return;
        }
        let stored = self.deliver(from, to, frame, now);
        self.acks.extend(stored.responses.into_iter().map(|ack| (to, from, ack)));
    }

    /// Put a storer's ack through its sender's engine and batch queue.
    fn read_ack(&mut self, storer: usize, sender: usize, ack: &[u8], now: Instant) {
        use ember::dht::messages::StoreRefusal;
        let answered = self.deliver(storer, sender, ack, now);
        if let Some((request_id, wanted)) = answered.store_offer_ack {
            let from_id = self.nodes[storer].dht.local_id();
            if let Some((contact, wanted, _)) = self.nodes[sender].offers.note_ack(request_id, wanted, from_id) {
                self.replication.offer_wanted += wanted.len();
                let node = &mut self.nodes[sender];
                for queued in wanted {
                    if !node
                        .replication
                        .enqueue(std::slice::from_ref(&contact), queued.reference, queued.record.clone())
                    {
                        node.dht.mark_republish_due(&queued.record.key, &queued.record.record_signature);
                    }
                }
            }
            return;
        }
        let Some((request_id, accepted)) = answered.store_batch_ack else {
            return;
        };
        let from_id = self.nodes[storer].dht.local_id();
        if sender != self.publisher || !self.batches.awaits_ack(request_id, from_id) {
            let outcome = self.nodes[sender].replication.note_ack_with_reasons(
                request_id,
                accepted,
                &answered.store_batch_ack_reasons,
                from_id,
            );
            self.replication.copies += outcome.placed.len();
            self.replication.refused += outcome.refused.len();
            return;
        }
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
            for node in &mut self.nodes {
                node.dht.set_clock_for_test(start);
            }
            self.tick(start);
            if self.cfg.replicate {
                self.replicate(start);
            }
            for flush in 0..flushes {
                before_flush(self, minute, flush);
                self.flush(start + EMBER_FLUSH_INTERVAL * flush);
            }
            if self.idle() && !self.stats.drained {
                self.stats.minutes = minute + 1;
                self.stats.drained = true;
                if !self.cfg.replicate {
                    break;
                }
            }
        }
        if !self.stats.drained || self.cfg.replicate {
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
    /// Keyword records only: storers never replicate source records, which
    /// name their publisher's address, so those are the publisher's to keep up.
    fn replica_health(&self) -> ReplicaHealth {
        let mut health = ReplicaHealth::default();
        for (reference, record) in &self.library {
            if reference.kind != EmberPublishKind::Keyword {
                continue;
            }
            let key = EmberNodeId(reference.key);
            let mut closest: Vec<usize> = (0..self.nodes.len()).filter(|&i| self.nodes[i].online).collect();
            closest.sort_by_key(|&i| self.nodes[i].dht.local_id().distance(&key).0);
            closest.truncate(K_EMBER_REPLICAS);
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&record.signature[..8]);
            let held = closest
                .iter()
                .filter(|&&i| self.nodes[i].dht.holds_copy(&reference.key, &prefix))
                .count();
            health.slots += closest.len();
            health.held += held;
            health.missing += usize::from(held == 0);
        }
        health
    }

    /// Of the keyword records `node` is among the k closest online nodes to,
    /// the share it holds.
    fn held_by(&self, node: usize) -> f64 {
        let (mut owed, mut held) = (0usize, 0usize);
        for (reference, record) in &self.library {
            if reference.kind != EmberPublishKind::Keyword {
                continue;
            }
            let key = EmberNodeId(reference.key);
            let mut closest: Vec<usize> = (0..self.nodes.len()).filter(|&i| self.nodes[i].online).collect();
            closest.sort_by_key(|&i| self.nodes[i].dht.local_id().distance(&key).0);
            closest.truncate(K_EMBER_REPLICAS);
            if !closest.contains(&node) {
                continue;
            }
            owed += 1;
            let mut prefix = [0u8; 8];
            prefix.copy_from_slice(&record.signature[..8]);
            held += usize::from(self.nodes[node].dht.holds_copy(&reference.key, &prefix));
        }
        held as f64 / owed.max(1) as f64
    }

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

/// A newcomer every node has heard say it answers offers, and which then
/// leaves them unanswered — gone back to an older build — is still given what
/// it should hold: an unanswered offer has it sent records whole.
#[test]
fn sim_a_storer_that_stops_answering_offers_is_still_replicated_to() {
    let mut sim = Sim::new(SimConfig {
        files: 60,
        replicate: true,
        ..Default::default()
    });
    sim.run(3, |_, _, _| {});
    sim.join(1);
    let newcomer = sim.nodes.len() - 1;
    assert!(
        sim.nodes[0].dht.peer_answers_store_offers(&sim.nodes[newcomer].dht.local_id()),
        "every node has heard it answers offers"
    );
    sim.nodes[newcomer].ignores_offers = true;
    sim.nodes[newcomer].dht.set_answers_store_offers(false);
    let before = sim.held_by(newcomer);
    // Alive, and heard from: it looks nodes up as any node does, between the
    // offers going out at the top of the minute and their expiring.
    sim.run(12, |sim, minute, flush| {
        if flush != 3 {
            return;
        }
        let now = sim.t0
            + Duration::from_secs((sim.clock_minutes + u64::from(minute)) * 60)
            + EMBER_FLUSH_INTERVAL * flush;
        for other in 0..sim.nodes.len() - 1 {
            let target = sim.nodes[other].dht.local_id();
            let (_, find) = sim.nodes[newcomer].dht.build_find_node(target);
            let answered = sim.deliver(newcomer, other, &find, now);
            for reply in answered.responses {
                sim.deliver(other, newcomer, &reply, now);
            }
        }
    });
    let after = sim.held_by(newcomer);
    println!("newcomer held {before:.2} before, {after:.2} after");
    assert!(before < 0.5, "it starts empty: {before}");
    assert!(after > 0.9, "and is filled anyway: {after}");
}

/// An overlay where half the nodes predate `STORE_OFFER` repairs as fully:
/// they are sent records whole, as before, and the rest are offered them.
#[test]
fn sim_offers_among_older_storers_repair_as_much() {
    let (_, _, all_old, sent_whole) = churn_and_repair(false, 0.0);
    let (_, _, mixed, half) = churn_and_repair(true, 0.5);
    println!("all older builds: {all_old:?} {sent_whole:?}");
    println!("half older:       {mixed:?} {half:?}");
    assert_eq!(mixed.missing, 0, "{mixed:?}");
    assert!(mixed.share() + 0.01 >= all_old.share(), "{mixed:?} against {all_old:?}");
    assert!(half.offered > 0 && half.records_sent > 0, "both kinds of storer were reached: {half:?}");
    assert!(half.records_sent < sent_whole.records_sent);
}

/// Publish a small library with replication on, lose a fifth of the storers,
/// bring in six new ones, and let replication repair the overlay. Returns the
/// replica health after publishing, after the churn and after the repair, and
/// what replication did during the repair.
fn churn_and_repair(
    offers: bool,
    legacy_share: f64,
) -> (ReplicaHealth, ReplicaHealth, ReplicaHealth, ReplicationStats) {
    let mut sim = Sim::new(SimConfig {
        files: 60,
        replicate: true,
        offers,
        legacy_share,
        ..Default::default()
    });
    sim.run(3, |_, _, _| {});
    let published = sim.replica_health();
    sim.drop_out(0.2);
    sim.join(6);
    let gap = sim.replica_health();
    sim.replication = ReplicationStats::default();
    sim.run(12, |_, _, _| {});
    (published, gap, sim.replica_health(), sim.replication)
}

/// Storer replication fills in for storers that leave: newcomers among a
/// record's closest nodes are given it, so the overlay holds the library about
/// as fully as before. And it says how much of what replication sends the
/// storer already held — the waste `STORE_OFFER` is for.
#[test]
fn sim_replication_fills_in_for_storers_that_leave() {
    let (published, gap, repaired, r) = churn_and_repair(false, 0.0);
    println!("published {published:?}\nafter churn {gap:?}\nrepaired {repaired:?}\nreplication {r:?}");
    println!(
        "already held: {:.1}% of {} records replicated",
        r.already_held as f64 / r.records_sent.max(1) as f64 * 100.0,
        r.records_sent
    );
    assert!(published.share() > 0.95, "{published:?}");
    assert!(gap.share() < published.share(), "the churn has to open a gap: {gap:?}");
    assert!(repaired.share() > gap.share(), "replication has to close some of it: {repaired:?}");
    assert_eq!(repaired.missing, 0, "{repaired:?}");
    assert!(r.already_held * 2 > r.records_sent, "most of what it re-sends is already held: {r:?}");
}

/// With `STORE_OFFER`, replication repairs the overlay as fully as it does
/// without, while sending only the records storers lack: the records it puts
/// on the wire fall by nearly all their number, and what it sends in their
/// place is a 24-byte entry each.
#[test]
fn sim_offering_before_sending_repairs_as_much_for_a_fraction_of_the_records() {
    let (_, _, without, sent_whole) = churn_and_repair(false, 0.0);
    let (_, gap, with, offered) = churn_and_repair(true, 0.0);
    println!("without offers: {without:?} {sent_whole:?}");
    println!("with offers:    {with:?} {offered:?} (gap {gap:?})");
    assert!(offered.offered > 0, "replication has to offer: {offered:?}");
    assert_eq!(with.missing, 0, "{with:?}");
    assert!(
        with.share() + 0.01 >= without.share(),
        "offering must repair as much: {:.3} against {:.3}",
        with.share(),
        without.share()
    );
    // Several replicators offer a newcomer the same record at once, and each is
    // told to send it, so some of what follows an offer lands second. That is
    // bounded by what is missing, not by what is held, which is the point.
    assert!(
        offered.records_sent * 20 <= sent_whole.records_sent,
        "records on the wire should fall by nearly all their number: {} against {}",
        offered.records_sent,
        sent_whole.records_sent
    );
}

/// Publish a small library with replication on the live interval, then run
/// long enough for every record to come due twice. Returns the replica health
/// at the end, what replication did after publishing, and the backlog left.
fn replication_over_intervals(offers: bool, stamp_offered: bool, legacy_share: f64) -> (ReplicaHealth, ReplicationStats, usize) {
    let mut sim = Sim::new(SimConfig {
        files: 40,
        replicate: true,
        offers,
        stamp_offered,
        legacy_share,
        interval: Duration::from_secs(EMBER_RECORD_REPUBLISH_SECS),
        replication_per_tick: 1,
        ..Default::default()
    });
    sim.run(10, |_, _, _| {});
    sim.replication = ReplicationStats::default();
    sim.run(250, |_, _, _| {});
    (sim.replica_health(), sim.replication, sim.backlog())
}

/// A record held by twenty nodes is replicated by about one of them each
/// interval, not by all twenty: a copy sent whole resets the others' clocks
/// when it replaces theirs. Offering a copy has to do the same, or every
/// holder replicates every record every interval, as 1.8.3 did.
#[test]
fn sim_one_holders_replication_stands_in_for_the_others() {
    let (whole_health, whole, _) = replication_over_intervals(false, true, 0.0);
    let (_, unstamped, _) = replication_over_intervals(true, false, 0.0);
    let (stamped_health, stamped, _) = replication_over_intervals(true, true, 0.0);
    let (mixed_health, mixed, _) = replication_over_intervals(true, true, 0.5);
    println!("sent whole (1.8.2):         {whole_health:?} {whole:?}");
    println!("offered, unstamped (1.8.3): {unstamped:?}");
    println!("offered, stamped (1.8.4):   {stamped_health:?} {stamped:?}");
    println!("half on older builds:       {mixed_health:?} {mixed:?}");
    assert!(whole.passes > 0, "records have to come due: {whole:?}");
    assert!(
        unstamped.passes >= whole.passes * 3,
        "without the stamp every holder takes every record up: {} against {}",
        unstamped.passes,
        whole.passes
    );
    assert!(
        stamped.passes * 3 <= unstamped.passes && stamped.passes <= whole.passes + whole.passes / 2,
        "with it, about one holder does, as when copies were sent whole: {} against {} and {}",
        stamped.passes,
        unstamped.passes,
        whole.passes
    );
    assert!(
        mixed.passes <= whole.passes * 2,
        "and so on an overlay half on older builds: {} against {}",
        mixed.passes,
        whole.passes
    );
    for health in [stamped_health, mixed_health] {
        assert_eq!(health.missing, 0, "{health:?}");
        assert!(health.share() + 0.01 >= whole_health.share(), "{health:?} against {whole_health:?}");
    }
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
