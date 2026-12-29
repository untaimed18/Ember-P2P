use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Maximum reputation score.
const MAX_REPUTATION: i32 = 1000;

/// Minimum reputation score.
const MIN_REPUTATION: i32 = -1000;

/// Default reputation for unknown peers.
const DEFAULT_REPUTATION: i32 = 0;

/// Score changes for various events.
const SCORE_SUCCESSFUL_CHUNK: i32 = 1;
const SCORE_FAILED_CHUNK: i32 = -5;
const SCORE_CORRUPT_DATA: i32 = -50;
const SCORE_TIMEOUT: i32 = -2;
const SCORE_SUCCESSFUL_HANDSHAKE: i32 = 3;
const SCORE_PROTOCOL_VIOLATION: i32 = -20;

/// Decay interval: scores decay toward zero once per hour.
const DECAY_INTERVAL: Duration = Duration::from_secs(3600);

/// Decay factor (multiply by this each interval).
const DECAY_FACTOR: f64 = 0.95;

/// Reputation threshold below which a peer is banned.
const BAN_THRESHOLD: i32 = -200;
/// IP correlation is intentionally more conservative than identity bans to
/// avoid penalising unrelated peers behind the same NAT.
const IP_BAN_THRESHOLD: i32 = -400;

/// How long a ban on an identity lasts.
const BAN_DURATION: Duration = Duration::from_secs(24 * 3600);

/// How long one on an address does. Everyone behind the same VPN exit or CGNAT
/// is shut out with it, so it is hours, as for `AUTO_BAN_TTL_CONTENT_SECS`.
const IP_BAN_DURATION: Duration = Duration::from_secs(4 * 3600);

/// Maximum number of tracked peers (evict oldest low-reputation entries).
const MAX_TRACKED_PEERS: usize = 10_000;
const MAX_TRACKED_IPS: usize = 10_000;

/// What an eviction pass trims a full table down to. Well under the cap so the
/// pass — a walk of the whole table, on the network task — runs once per
/// thousand new entries rather than on every one once the table has filled.
const PEERS_EVICT_TARGET: usize = MAX_TRACKED_PEERS * 9 / 10;
const IPS_EVICT_TARGET: usize = MAX_TRACKED_IPS * 9 / 10;

/// Move the `count` smallest entries by `key` to the front, in no particular
/// order, and return them. Linear rather than a full sort.
fn smallest_by_key<T, K: Ord>(mut items: Vec<T>, count: usize, key: impl Fn(&T) -> K) -> Vec<T> {
    if count == 0 {
        return Vec::new();
    }
    if count < items.len() {
        items.select_nth_unstable_by_key(count - 1, key);
        items.truncate(count);
    }
    items
}

/// Represents a tracked event type for reputation scoring.
///
/// Every variant here is scored against a peer identified by its **eD2K user
/// hash** — that is what every production caller passes and what
/// [`ReputationManager::is_banned`] is consulted with before an upload slot or
/// a source re-ask is granted.
///
/// There is deliberately no variant for answering a DHT query, and a
/// `DhtResponse` one was removed rather than wired up. Three things ruled it
/// out, and all three still apply:
///
/// 1. **It is a different identity.** A `KadId` and an `EmberNodeId` are both
///    `[u8; 16]`, exactly like a user hash, and a `KadId` is generated at
///    random rather than derived from one. Scoring DHT traffic here would file
///    one identity's behaviour under another's name, in a map read for ban
///    decisions — and because all three are the same type, nothing would
///    catch it.
/// 2. **It would evict the records that matter.** [`MAX_TRACKED_PEERS`] is
///    10,000, and a routing table plus ordinary lookup traffic meets far more
///    distinct contacts than that in one session. DHT entries would crowd out
///    the eD2K peers this map exists to gate.
/// 3. **It would dilute the scale.** At the +1 such an event is worth, fifty
///    answered queries — nothing for a well-connected node — would absorb a
///    [`SCORE_CORRUPT_DATA`] strike, letting a peer buy immunity with cheap
///    traffic.
///
/// DHT liveness is already tracked where it is also used, as `last_seen` and
/// `failed_queries` on an `EmberContact` and as `verified` / `contact_type` on
/// a `KadContact`. "Does this node answer queries" is a routing concern; this
/// enum answers "should we serve this peer".
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReputationEvent {
    SuccessfulChunk,
    FailedChunk,
    CorruptData,
    Timeout,
    SuccessfulHandshake,
    ProtocolViolation,
}

impl ReputationEvent {
    fn score_delta(self) -> i32 {
        match self {
            ReputationEvent::SuccessfulChunk => SCORE_SUCCESSFUL_CHUNK,
            ReputationEvent::FailedChunk => SCORE_FAILED_CHUNK,
            ReputationEvent::CorruptData => SCORE_CORRUPT_DATA,
            ReputationEvent::Timeout => SCORE_TIMEOUT,
            ReputationEvent::SuccessfulHandshake => SCORE_SUCCESSFUL_HANDSHAKE,
            ReputationEvent::ProtocolViolation => SCORE_PROTOCOL_VIOLATION,
        }
    }

    /// What also counts toward the penalty goodwill cannot offset: proof of
    /// misbehaviour. Timeouts and failed chunks are what an honest peer on a
    /// poor link produces, and with nothing to offset them a few an hour
    /// would decay toward a ban on their own.
    fn penalty_delta(self) -> i32 {
        match self {
            ReputationEvent::CorruptData | ReputationEvent::ProtocolViolation => self.score_delta(),
            _ => 0,
        }
    }
}

/// Per-peer reputation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerReputation {
    pub node_id: [u8; 16],
    pub score: i32,
    pub successful_transfers: u64,
    pub failed_transfers: u64,
    pub last_interaction: u64,
    pub first_seen: u64,
    pub banned_until: Option<u64>,
    /// The corrupt-data and protocol-violation strikes alone, decaying like
    /// `score`.
    ///
    /// Good and bad share `score`, which is clamped at +1000, so a peer that
    /// first banked goodwill by downloading from us needed twenty-four
    /// corrupt-data strikes to reach the ban instead of four. This is what the
    /// ban also reads, so goodwill cannot cancel corruption.
    #[serde(default)]
    pub penalty: i32,
}

/// Decay `value` toward zero by `intervals` hours: multiply, truncate toward
/// zero, and move at least one step, so a small score does not settle at ±10
/// where `10 × 0.95` rounds back to 10.
fn decayed(value: i32, intervals: u32) -> i32 {
    if intervals == 0 || value == 0 {
        return value;
    }
    // Capped so the exponent cannot wrap negative on a pathological interval
    // count; 0.95 to the ten thousandth is already zero.
    let factor = DECAY_FACTOR.powi(intervals.min(10_000) as i32);
    let scaled = (value as f64 * factor).trunc() as i32;
    let stepped = if scaled == value { value - value.signum() } else { scaled };
    stepped.clamp(MIN_REPUTATION, MAX_REPUTATION)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpReputation {
    pub ip: [u8; 4],
    pub score: i32,
    pub last_interaction: u64,
    pub banned_until: Option<u64>,
    /// As [`PeerReputation::penalty`], across every identity at this address.
    #[serde(default)]
    pub penalty: i32,
    /// The identity whose ban this address was taken into, so the two are
    /// shown as one and lifted together.
    #[serde(default)]
    pub banned_with: Option<[u8; 16]>,
}

impl IpReputation {
    fn new(ip: [u8; 4], now: u64) -> Self {
        Self {
            ip,
            score: DEFAULT_REPUTATION,
            last_interaction: now,
            banned_until: None,
            penalty: 0,
            banned_with: None,
        }
    }

    fn apply_event(&mut self, event: ReputationEvent, now: u64) {
        let delta = event.score_delta();
        self.score = (self.score + delta).clamp(MIN_REPUTATION, MAX_REPUTATION);
        self.penalty = (self.penalty + event.penalty_delta()).max(MIN_REPUTATION);
        self.last_interaction = now;
        // See `PeerReputation::apply_event` for why this is gated on a
        // negative delta and on not already being banned.
        let banworthy = self.score <= IP_BAN_THRESHOLD || self.penalty <= IP_BAN_THRESHOLD;
        if delta < 0 && banworthy && !self.is_banned(now) {
            self.banned_until = Some(now + IP_BAN_DURATION.as_secs());
            // For the address itself, over every identity seen there.
            self.banned_with = None;
        }
    }

    fn is_banned(&self, now: u64) -> bool {
        self.banned_until.is_some_and(|until| now < until)
    }

    fn apply_decay(&mut self, intervals: u32) {
        self.score = decayed(self.score, intervals);
        self.penalty = decayed(self.penalty, intervals);
    }
}

impl PeerReputation {
    fn new(node_id: [u8; 16], now: u64) -> Self {
        Self {
            node_id,
            score: DEFAULT_REPUTATION,
            successful_transfers: 0,
            failed_transfers: 0,
            last_interaction: now,
            first_seen: now,
            banned_until: None,
            penalty: 0,
        }
    }

    pub fn is_banned(&self, now: u64) -> bool {
        self.banned_until.is_some_and(|until| now < until)
    }

    fn apply_event(&mut self, event: ReputationEvent, now: u64) {
        let delta = event.score_delta();
        self.score = (self.score + delta).clamp(MIN_REPUTATION, MAX_REPUTATION);
        self.penalty = (self.penalty + event.penalty_delta()).max(MIN_REPUTATION);
        self.last_interaction = now;

        match event {
            ReputationEvent::SuccessfulChunk => self.successful_transfers += 1,
            ReputationEvent::FailedChunk | ReputationEvent::CorruptData => {
                self.failed_transfers += 1;
            }
            _ => {}
        }

        // Arm the ban on the *downward crossing* only. Testing the score
        // alone re-armed a full `BAN_DURATION` on every subsequent event,
        // including positive ones — a peer at or below the threshold could
        // never reach `banned_until`, so `lift_expired_bans` (the only path
        // that restores a usable score) never fired for it and the ban was
        // effectively permanent. The `is_banned` guard also keeps a negative
        // event arriving during a live ban from extending it, while still
        // arming a fresh ban for a record that is below the threshold but
        // unbanned — a peer loaded from disk that way, or one whose ban
        // lapsed before `lift_expired_bans` next ran.
        let banworthy = self.score <= BAN_THRESHOLD || self.penalty <= BAN_THRESHOLD;
        if delta < 0 && banworthy && !self.is_banned(now) {
            self.banned_until = Some(now + BAN_DURATION.as_secs());
        }
    }

    fn apply_decay(&mut self, intervals: u32) {
        self.score = decayed(self.score, intervals);
        self.penalty = decayed(self.penalty, intervals);
    }
}

/// On-disk representation of `ReputationManager`. Wrapping the peer list
/// with `last_decay` (rather than persisting a bare array, as before) lets
/// `load()` know how long the process was offline and apply the decay
/// that would otherwise have happened on the normal hourly tick.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedReputation {
    last_decay: u64,
    peers: Vec<PeerReputation>,
    #[serde(default)]
    ips: Vec<IpReputation>,
}

/// Manages reputation scores for all known peers.
#[derive(Clone)]
pub struct ReputationManager {
    peers: HashMap<[u8; 16], PeerReputation>,
    ips: HashMap<[u8; 4], IpReputation>,
    last_decay: u64,
    /// Bumped by every mutation that changes persisted state. The 300s save
    /// timer compares this against the value it last wrote and skips the
    /// clone-serialise-fsync entirely when it has not moved — on a long-lived
    /// node the maps sit near their 20k cap and rarely change between ticks,
    /// so that was ~2 MB rewritten 288 times a day to persist identical bytes.
    /// Not part of `PersistedReputation`, so the on-disk format is unchanged
    /// and a restart simply starts counting from zero.
    generation: u64,
}

impl ReputationManager {
    pub fn new() -> Self {
        Self {
            peers: HashMap::new(),
            ips: HashMap::new(),
            last_decay: now_secs(),
            generation: 0,
        }
    }

    /// Mark persisted state as changed. Callers must only invoke this when
    /// something actually changed — a mutator that early-returns, or one whose
    /// guard found nothing to do, must not bump, or the save gate degrades
    /// back into an unconditional write.
    fn touch(&mut self) {
        self.generation = self.generation.saturating_add(1);
    }

    /// Counter to compare against the value captured at the last successful
    /// save. See [`Self::touch`].
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Record an event for a peer, creating their entry if needed.
    /// Returns `true` if this event caused the peer to become banned.
    pub fn record_event(&mut self, node_id: &[u8; 16], event: ReputationEvent) -> bool {
        let now = now_secs();
        let entry = self
            .peers
            .entry(*node_id)
            .or_insert_with(|| PeerReputation::new(*node_id, now));
        let was_banned = entry.is_banned(now);
        entry.apply_event(event, now);
        let now_banned = entry.is_banned(now);

        if self.peers.len() > MAX_TRACKED_PEERS {
            self.evict_stale();
        }
        self.touch();

        !was_banned && now_banned
    }

    /// Record the same event against both the freely-rotatable node identity
    /// and the observed IPv4 address. The stricter IP threshold means normal
    /// NAT-sharing peers are not banned for a handful of failures, while a
    /// Sybil that rotates keys for every violation still accumulates one
    /// address-level score.
    pub fn record_event_with_ip(
        &mut self,
        node_id: &[u8; 16],
        ip: std::net::Ipv4Addr,
        event: ReputationEvent,
    ) -> (bool, bool) {
        let node_banned = self.record_event(node_id, event);
        let now = now_secs();
        let key = ip.octets();
        let entry = self
            .ips
            .entry(key)
            .or_insert_with(|| IpReputation::new(key, now));
        let was_banned = entry.is_banned(now);
        entry.apply_event(event, now);
        let ip_banned = !was_banned && entry.is_banned(now);
        if self.ips.len() > MAX_TRACKED_IPS {
            self.evict_stale_ips();
        }
        (node_banned, ip_banned)
    }

    /// Get a peer's score without triggering decay (for use in immutable contexts).
    pub fn score(&self, node_id: &[u8; 16]) -> i32 {
        self.peers
            .get(node_id)
            .map_or(DEFAULT_REPUTATION, |p| p.score)
    }

    /// Check if a peer is currently banned.
    pub fn is_banned(&self, node_id: &[u8; 16]) -> bool {
        let now = now_secs();
        self.peers.get(node_id).is_some_and(|p| p.is_banned(now))
    }

    /// Get full reputation record for a peer.
    pub fn get_peer(&self, node_id: &[u8; 16]) -> Option<&PeerReputation> {
        self.peers.get(node_id)
    }

    /// Number of tracked peers.
    pub fn tracked_count(&self) -> usize {
        self.peers.len()
    }

    /// Number of currently banned peers: for their behaviour, or by hand.
    ///
    /// `by_hand` is the lasting list of the latter. A manual ban is mirrored
    /// here too, but only for [`BAN_DURATION`], after which the peer would drop
    /// out of the count while still banned.
    pub fn banned_count(&self, by_hand: &std::collections::HashSet<[u8; 16]>) -> usize {
        let now = now_secs();
        let for_behaviour = self
            .peers
            .iter()
            .filter(|(id, p)| p.is_banned(now) && !by_hand.contains(*id))
            .count();
        for_behaviour + by_hand.len()
    }

    /// Clear an active ban for a specific peer (manual unban from the UI).
    /// Resets `banned_until` and pulls the score back above the ban
    /// threshold so the peer isn't immediately re-banned by stale
    /// negative score. Returns `true` if the peer had a record. No-op if
    /// the peer is unknown.
    pub fn clear_ban(&mut self, node_id: &[u8; 16]) -> bool {
        if let Some(peer) = self.peers.get_mut(node_id) {
            peer.banned_until = None;
            if peer.score <= BAN_THRESHOLD {
                peer.score = BAN_THRESHOLD + 1;
            }
            peer.penalty = peer.penalty.max(BAN_THRESHOLD + 1);
            self.touch();
            true
        } else {
            false
        }
    }

    /// Clear an active IP-correlation ban (and soften the IP score) so a
    /// manual unban that removes the IP from `banned_ips` is not
    /// immediately re-armed by the next scored event against a still-
    /// banned `IpReputation` row.
    pub fn clear_ip_ban(&mut self, ip: std::net::Ipv4Addr) -> bool {
        let key = ip.octets();
        if let Some(entry) = self.ips.get_mut(&key) {
            entry.banned_until = None;
            if entry.score <= IP_BAN_THRESHOLD {
                entry.score = IP_BAN_THRESHOLD + 1;
            }
            entry.penalty = entry.penalty.max(IP_BAN_THRESHOLD + 1);
            self.touch();
            true
        } else {
            false
        }
    }

    /// Mirror a node-identity ban onto an observed IPv4 so periodic
    /// `banned_ips` rebuilds (which re-seed from
    /// `currently_banned_ips`) keep enforcing that address for the
    /// reputation TTL even when the IP is not yet in SourceManager.
    pub fn mirror_node_ban_to_ip(&mut self, ip: std::net::Ipv4Addr, node_id: &[u8; 16]) {
        let now = now_secs();
        let key = ip.octets();
        let entry = self
            .ips
            .entry(key)
            .or_insert_with(|| IpReputation::new(key, now));
        entry.last_interaction = now;
        entry.banned_until = Some(now + IP_BAN_DURATION.as_secs());
        entry.banned_with = Some(*node_id);
        if self.ips.len() > MAX_TRACKED_IPS {
            self.evict_stale_ips();
        }
        self.touch();
    }

    /// Every ban in force for behaviour, as `(address, identity, until)`: an
    /// address with the identity it was banned with, then the identities no
    /// address is shut for, or no longer. Without those in `by_hand`, which are
    /// the user's own bans.
    pub fn bans_for_behaviour(
        &self,
        by_hand: &std::collections::HashSet<[u8; 16]>,
    ) -> Vec<(Option<std::net::Ipv4Addr>, Option<[u8; 16]>, u64)> {
        let now = now_secs();
        let mut bans: Vec<_> = self
            .ips
            .values()
            .filter(|entry| entry.is_banned(now) && !entry.banned_with.is_some_and(|id| by_hand.contains(&id)))
            .map(|entry| (Some(std::net::Ipv4Addr::from(entry.ip)), entry.banned_with, entry.banned_until.unwrap_or(now)))
            .collect();
        let with_address: std::collections::HashSet<[u8; 16]> = bans.iter().filter_map(|(_, id, _)| *id).collect();
        bans.extend(
            self.peers
                .iter()
                .filter(|(id, peer)| peer.is_banned(now) && !by_hand.contains(*id) && !with_address.contains(*id))
                .map(|(id, peer)| (None, Some(*id), peer.banned_until.unwrap_or(now))),
        );
        bans
    }

    /// The addresses banned along with `node_id`.
    pub fn addresses_banned_with(&self, node_id: &[u8; 16]) -> Vec<std::net::Ipv4Addr> {
        self.ips
            .values()
            .filter(|entry| entry.banned_until.is_some() && entry.banned_with.as_ref() == Some(node_id))
            .map(|entry| std::net::Ipv4Addr::from(entry.ip))
            .collect()
    }

    /// IPv4 addresses whose IP-reputation ban has not yet expired.
    pub fn currently_banned_ips(&self) -> Vec<std::net::Ipv4Addr> {
        let now = now_secs();
        self.ips
            .iter()
            .filter(|(_, p)| p.is_banned(now))
            .map(|(octets, _)| std::net::Ipv4Addr::from(*octets))
            .collect()
    }

    /// Apply a manual UI ban so reputation-gated paths and the Trust
    /// badge agree with the persistent ban list. Creates a tracker
    /// entry if needed. Duration matches automatic score bans.
    pub fn apply_manual_ban(&mut self, node_id: &[u8; 16]) {
        let now = now_secs();
        let peer = self
            .peers
            .entry(*node_id)
            .or_insert_with(|| PeerReputation::new(*node_id, now));
        peer.banned_until = Some(now + BAN_DURATION.as_secs());
        peer.last_interaction = now;
        if peer.score > BAN_THRESHOLD {
            peer.score = BAN_THRESHOLD;
        }
        self.touch();
    }

    /// Lift bans that have expired.
    pub fn lift_expired_bans(&mut self) {
        let now = now_secs();
        // Counted rather than assumed: this runs on a timer, and bumping the
        // generation on a tick that lifted nothing would re-dirty the state
        // every cycle and defeat the save gate.
        let mut lifted = 0usize;
        for peer in self.peers.values_mut() {
            if let Some(until) = peer.banned_until {
                if now >= until {
                    peer.banned_until = None;
                    peer.score = (peer.score / 2).max(BAN_THRESHOLD + 1);
                    peer.penalty = (peer.penalty / 2).max(BAN_THRESHOLD + 1);
                    lifted += 1;
                }
            }
        }
        for ip in self.ips.values_mut() {
            if ip.banned_until.is_some_and(|until| now >= until) {
                ip.banned_until = None;
                ip.score = (ip.score / 2).max(IP_BAN_THRESHOLD + 1);
                ip.penalty = (ip.penalty / 2).max(IP_BAN_THRESHOLD + 1);
                lifted += 1;
            }
        }
        if lifted > 0 {
            self.touch();
        }
    }

    /// Apply periodic score decay toward zero.
    pub fn maybe_decay(&mut self) {
        let now = now_secs();
        let elapsed = now.saturating_sub(self.last_decay);
        let intervals = (elapsed / DECAY_INTERVAL.as_secs()) as u32;
        if intervals == 0 {
            return;
        }
        // Advance by whole intervals rather than to `now`. The caller ticks
        // every 60s, so `elapsed` at the moment `intervals` first reaches 1 is
        // typically 3600..3659 — assigning `now` discarded that remainder and
        // made decay drift measurably slower than its hourly contract, with
        // the error compounding across a long session.
        self.last_decay = self
            .last_decay
            .saturating_add(u64::from(intervals) * DECAY_INTERVAL.as_secs());
        for peer in self.peers.values_mut() {
            peer.apply_decay(intervals);
        }
        for ip in self.ips.values_mut() {
            ip.apply_decay(intervals);
        }
        // `last_decay` advanced above, which is itself persisted state, so this
        // is unconditional — but only reached when `intervals > 0`, i.e. about
        // once an hour rather than on every 60s tick.
        self.touch();
    }

    /// Save reputation data to disk as JSON.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let persisted = PersistedReputation {
            last_decay: self.last_decay,
            peers: self.peers.values().cloned().collect(),
            ips: self.ips.values().cloned().collect(),
        };
        let json =
            serde_json::to_string(&persisted).map_err(|e| format!("reputation serialize: {e}"))?;
        // Atomic (temp file + fsync + rename) like `known.met` and the
        // credit/key material below — this file is rewritten every 5
        // minutes for the life of any active session, so a crash or
        // power-loss mid-write under a plain truncating `fs::write` would
        // silently wipe the entire peer-reputation/ban database on next
        // launch (a corrupt-JSON `load()` falls back to `Self::new()`,
        // un-banning every flooder/abuser with no error surfaced).
        crate::security::atomic_write(path, json.as_bytes(), true)
            .map_err(|e| format!("reputation write: {e}"))
    }

    /// Strictly load reputation data from disk. Missing is a valid first-run
    /// state; read/parse failures are returned so startup policy can keep
    /// network and upload admission closed.
    ///
    /// Loaded entries are normalized: `score` is clamped to
    /// `[MIN_REPUTATION, MAX_REPUTATION]` and `banned_until` is
    /// capped to at most `now + BAN_DURATION`, or `IP_BAN_DURATION` for an
    /// address (with 1-hour skew allowance). This prevents a tampered or hand-edited
    /// `reputation.json` from bypassing the runtime invariants
    /// enforced by `apply_event`/`record_event` (e.g. setting
    /// `banned_until = u64::MAX` for a permanent ban, or
    /// `score = i32::MAX` to whitewash a known-bad peer).
    pub fn load_checked(path: &Path) -> Result<Self, String> {
        // `save` publishes through `atomic_write`, whose Windows replace-fallback
        // can leave the only copy parked under the backup name with nothing at
        // `path`. Reading that as a first run un-bans every flooder, and the next
        // 5-minute save overwrites the parked copy — making the loss permanent.
        crate::security::recover_interrupted_replace(path);
        let data = match std::fs::read_to_string(path) {
            Ok(d) => d,
            // A missing file is the expected first-run state, not a
            // problem worth logging.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => {
                return Err(format!(
                    "reputation load failed to read {}: {e}",
                    path.display()
                ));
            }
        };

        // Prefer the current wrapped format (carries `last_decay` so decay
        // for elapsed offline time can be applied below); fall back to the
        // legacy bare-array format from before `last_decay` was persisted.
        let (entries, ip_entries, persisted_last_decay) =
            match serde_json::from_str::<PersistedReputation>(&data) {
                Ok(p) => (p.peers, p.ips, Some(p.last_decay)),
                Err(_) => match serde_json::from_str::<Vec<PeerReputation>>(&data) {
                    Ok(e) => (e, Vec::new(), None),
                    Err(e) => {
                        return Err(format!(
                            "reputation load failed to parse {}: {e}",
                            path.display()
                        ));
                    }
                },
            };

        let now = now_secs();
        let max_ban = now.saturating_add(BAN_DURATION.as_secs() + 3600);
        let max_ip_ban = now.saturating_add(IP_BAN_DURATION.as_secs() + 3600);
        let mut peers = HashMap::with_capacity(entries.len());
        let mut newest_interaction = 0u64;
        for mut entry in entries {
            entry.score = entry.score.clamp(MIN_REPUTATION, MAX_REPUTATION);
            entry.penalty = entry.penalty.clamp(MIN_REPUTATION, 0);
            entry.banned_until =
                entry
                    .banned_until
                    .map(|until| if until > max_ban { max_ban } else { until });
            newest_interaction = newest_interaction.max(entry.last_interaction);
            peers.insert(entry.node_id, entry);
        }
        let mut ips = HashMap::with_capacity(ip_entries.len());
        for mut entry in ip_entries {
            entry.score = entry.score.clamp(MIN_REPUTATION, MAX_REPUTATION);
            entry.penalty = entry.penalty.clamp(MIN_REPUTATION, 0);
            entry.banned_until = entry.banned_until.map(|until| until.min(max_ip_ban));
            newest_interaction = newest_interaction.max(entry.last_interaction);
            ips.insert(entry.ip, entry);
        }

        // Decay scores for time elapsed while the app was offline. Without
        // this, a peer whose score cratered right before a long shutdown
        // reappears at the exact same score instead of having decayed
        // toward zero the way it would have if the process had stayed up.
        // Prefer the persisted `last_decay`; for legacy files that never
        // recorded it, fall back to the most recent `last_interaction`
        // across all peers as the best available proxy.
        let last_decay = persisted_last_decay
            .filter(|&d| d <= now)
            .unwrap_or_else(|| newest_interaction.min(now));
        let elapsed = now.saturating_sub(last_decay);
        let intervals = (elapsed / DECAY_INTERVAL.as_secs()) as u32;
        if intervals > 0 {
            for peer in peers.values_mut() {
                peer.apply_decay(intervals);
            }
            for ip in ips.values_mut() {
                ip.apply_decay(intervals);
            }
        }

        // Starts at 0 like a fresh manager: what was just loaded matches disk,
        // so the first save tick has nothing to write until something changes.
        let mut mgr = Self {
            peers,
            ips,
            last_decay: now,
            generation: 0,
        };
        // Defensive: enforce the per-load size cap too in case the
        // file claims more peers than the runtime cap (also a
        // potential memory-exhaustion vector via JSON parse).
        if mgr.peers.len() > MAX_TRACKED_PEERS {
            mgr.evict_stale();
        }
        if mgr.ips.len() > MAX_TRACKED_IPS {
            mgr.evict_stale_ips();
        }
        Ok(mgr)
    }

    fn evict_stale_ips(&mut self) {
        if self.ips.len() <= MAX_TRACKED_IPS {
            return;
        }
        let to_remove = self.ips.len() - IPS_EVICT_TARGET;
        let now = now_secs();
        let entries: Vec<([u8; 4], bool, i32, u64)> = self
            .ips
            .iter()
            .map(|(ip, record)| {
                (
                    *ip,
                    record.is_banned(now),
                    record.score.min(record.penalty),
                    record.last_interaction,
                )
            })
            .collect();
        // Preserve active bans; otherwise evict least-informative, stalest
        // rows first. See `evict_stale` for why "least informative" is
        // distance from `DEFAULT_REPUTATION` with negatives kept longest.
        let victims = smallest_by_key(entries, to_remove, |(ip, banned, score, last)| {
            (*banned, *score < 0, score.unsigned_abs(), *last, *ip)
        });
        for (ip, _, _, _) in victims {
            self.ips.remove(&ip);
        }
    }

    /// Remove the oldest, lowest-scoring peers, down to [`PEERS_EVICT_TARGET`].
    fn evict_stale(&mut self) {
        if self.peers.len() <= MAX_TRACKED_PEERS {
            return;
        }
        let to_remove = self.peers.len() - PEERS_EVICT_TARGET;
        let now = now_secs();

        // A banned peer's score sits at or below `BAN_THRESHOLD` by
        // definition, which is exactly the range naive lowest-score-first
        // eviction targets first — so under table pressure the worst
        // offenders were evicted (and thus silently unbanned, since
        // `is_banned` on an unknown id just returns `false`) before any
        // well-behaved peer. Prefer evicting non-banned peers; only reach
        // into the banned set (soonest-expiring first) if that alone
        // can't free enough slots.
        let mut non_banned: Vec<([u8; 16], i32, u64)> = Vec::new();
        let mut banned: Vec<([u8; 16], u64)> = Vec::new();
        for (id, p) in self.peers.iter() {
            if p.is_banned(now) {
                banned.push((*id, p.banned_until.unwrap_or(0)));
            } else {
                // Strikes count as the score they would be without goodwill,
                // or evicting the peer would forgive them.
                non_banned.push((*id, p.score.min(p.penalty), p.last_interaction));
            }
        }
        // Evicting a peer forgets it completely: `score` on an unknown id
        // returns `DEFAULT_REPUTATION` and `is_banned` returns false. So a
        // record's worth is how far it sits from that default, and the cost of
        // dropping it is asymmetric — forgetting goodwill only costs the peer
        // some priority, while forgetting a penalty silently forgives
        // misbehaviour that has not yet reached the ban threshold. Order is
        // therefore: scores at/above the default first (nearest the default
        // first, so a peer at 0 carrying no information goes before one that
        // earned +900), and negative scores last (least negative first), so
        // the rows closest to a ban are the very last to be forgotten. Oldest
        // interaction breaks ties.
        let non_banned = smallest_by_key(non_banned, to_remove, |(id, score, last)| {
            (*score < 0, score.unsigned_abs(), *last, *id)
        });
        let removed = non_banned.len();
        for (id, _, _) in non_banned {
            self.peers.remove(&id);
        }
        if removed < to_remove {
            let banned = smallest_by_key(banned, to_remove - removed, |(id, until)| (*until, *id));
            for (id, _) in banned {
                self.peers.remove(&id);
            }
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_now() -> u64 {
        1_700_000_000
    }

    #[test]
    fn default_reputation() {
        let mgr = ReputationManager::new();
        let id = [1u8; 16];
        assert_eq!(mgr.score(&id), DEFAULT_REPUTATION);
    }

    #[test]
    fn score_increases_on_success() {
        let mut mgr = ReputationManager::new();
        let id = [2u8; 16];
        mgr.record_event(&id, ReputationEvent::SuccessfulChunk);
        mgr.record_event(&id, ReputationEvent::SuccessfulChunk);
        mgr.record_event(&id, ReputationEvent::SuccessfulChunk);
        assert!(mgr.score(&id) > 0);
    }

    #[test]
    fn score_decreases_on_failure() {
        let mut mgr = ReputationManager::new();
        let id = [3u8; 16];
        mgr.record_event(&id, ReputationEvent::CorruptData);
        assert!(mgr.score(&id) < 0);
    }

    #[test]
    fn ban_on_low_score() {
        let mut mgr = ReputationManager::new();
        let id = [4u8; 16];
        for _ in 0..10 {
            mgr.record_event(&id, ReputationEvent::CorruptData);
        }
        assert!(mgr.is_banned(&id));
    }

    #[test]
    fn score_clamped() {
        let mut mgr = ReputationManager::new();
        let id = [5u8; 16];
        for _ in 0..2000 {
            mgr.record_event(&id, ReputationEvent::SuccessfulChunk);
        }
        assert_eq!(mgr.score(&id), MAX_REPUTATION);

        let id2 = [6u8; 16];
        for _ in 0..200 {
            mgr.record_event(&id2, ReputationEvent::CorruptData);
        }
        assert_eq!(mgr.score(&id2), MIN_REPUTATION);
    }

    /// A ban has to be able to expire. Re-arming it on every subsequent event
    /// — including the positive ones a recovering peer earns — pushed
    /// `banned_until` forever forward, so `lift_expired_bans` never fired and
    /// the ban was permanent in practice.
    #[test]
    fn a_positive_event_does_not_extend_a_live_ban() {
        let mut peer = PeerReputation::new([7u8; 16], test_now());
        let mut now = test_now();
        while peer.score > BAN_THRESHOLD {
            peer.apply_event(ReputationEvent::CorruptData, now);
        }
        let armed_until = peer.banned_until.expect("crossing the threshold bans");

        // Time passes, and the peer behaves. Neither the good behaviour nor
        // the passage of time may move the expiry out.
        now += 3600;
        peer.apply_event(ReputationEvent::SuccessfulChunk, now);
        peer.apply_event(ReputationEvent::SuccessfulHandshake, now);
        assert_eq!(
            peer.banned_until,
            Some(armed_until),
            "a peer that is behaving must not have its ban pushed out"
        );

        // And the ban genuinely lapses.
        assert!(!peer.is_banned(armed_until));
    }

    /// The flip side: misbehaving again after a ban has lapsed, but before
    /// `lift_expired_bans` has restored the score, must still re-arm.
    #[test]
    fn misbehaving_after_a_lapsed_ban_re_arms_it() {
        let mut peer = PeerReputation::new([8u8; 16], test_now());
        let mut now = test_now();
        while peer.score > BAN_THRESHOLD {
            peer.apply_event(ReputationEvent::CorruptData, now);
        }
        let first = peer.banned_until.expect("banned");

        now = first + 1;
        assert!(!peer.is_banned(now), "the first ban has lapsed");
        peer.apply_event(ReputationEvent::CorruptData, now);
        assert!(
            peer.banned_until.is_some_and(|until| until > first),
            "a fresh violation must arm a fresh ban"
        );
        assert!(peer.is_banned(now));
    }

    /// Eviction forgets a peer completely, and an unknown peer scores
    /// `DEFAULT_REPUTATION` with no ban. Shedding the most-negative records
    /// first therefore forgave exactly the peers worth remembering.
    #[test]
    fn eviction_sheds_uninformative_rows_before_negative_ones() {
        let mut mgr = ReputationManager::new();
        let now = now_secs();

        // One peer close to the ban threshold, one with earned goodwill, and
        // enough neutral rows to force eviction.
        let nearly_banned = [0xA1u8; 16];
        let trusted = [0xA2u8; 16];
        mgr.peers.insert(
            nearly_banned,
            PeerReputation {
                score: BAN_THRESHOLD + 1,
                ..PeerReputation::new(nearly_banned, now)
            },
        );
        mgr.peers.insert(
            trusted,
            PeerReputation {
                score: 900,
                ..PeerReputation::new(trusted, now)
            },
        );
        for i in 0..(MAX_TRACKED_PEERS + 10) {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            id[15] = 0x5A;
            mgr.peers.insert(id, PeerReputation::new(id, now));
        }

        mgr.evict_stale();

        assert_eq!(mgr.peers.len(), PEERS_EVICT_TARGET);
        assert!(
            mgr.peers.contains_key(&nearly_banned),
            "a record one point from a ban must outlive neutral filler"
        );
        assert!(
            mgr.peers.contains_key(&trusted),
            "earned goodwill should also outlive rows carrying no information"
        );
    }

    /// Decay has to advance by whole intervals. Snapping `last_decay` to `now`
    /// discarded the sub-interval remainder on every tick, so scores decayed
    /// slower than the documented hourly rate and the error compounded.
    #[test]
    fn decay_does_not_lose_the_sub_interval_remainder() {
        let mut mgr = ReputationManager::new();
        let start = now_secs();
        // Pretend the last decay was 90 minutes ago: one whole interval plus
        // half of the next.
        mgr.last_decay = start.saturating_sub(DECAY_INTERVAL.as_secs() + 1800);
        mgr.maybe_decay();
        assert_eq!(
            mgr.last_decay,
            start.saturating_sub(DECAY_INTERVAL.as_secs() + 1800) + DECAY_INTERVAL.as_secs(),
            "the unconsumed 30 minutes must stay on the clock"
        );
    }

    #[test]
    fn peer_not_banned_by_default() {
        let mgr = ReputationManager::new();
        let id = [7u8; 16];
        assert!(!mgr.is_banned(&id));
    }

    #[test]
    fn transfer_counters() {
        let mut mgr = ReputationManager::new();
        let id = [8u8; 16];
        mgr.record_event(&id, ReputationEvent::SuccessfulChunk);
        mgr.record_event(&id, ReputationEvent::SuccessfulChunk);
        mgr.record_event(&id, ReputationEvent::FailedChunk);
        let peer = mgr.get_peer(&id).unwrap();
        assert_eq!(peer.successful_transfers, 2);
        assert_eq!(peer.failed_transfers, 1);
    }

    #[test]
    fn decay_toward_zero() {
        let mut rep = PeerReputation::new([9u8; 16], test_now());
        rep.score = 100;
        rep.apply_decay(10);
        assert!(rep.score < 100);
        assert!(rep.score > 0);

        let mut rep2 = PeerReputation::new([10u8; 16], test_now());
        rep2.score = -100;
        rep2.apply_decay(10);
        assert!(rep2.score > -100);
        assert!(rep2.score < 0);
    }

    /// One interval at a time, as the hourly tick runs it, a small score still
    /// reaches zero. Rounding `10 × 0.95` gave 10 back, so every score used to
    /// settle at ±10 and stay there.
    #[test]
    fn hourly_decay_reaches_zero() {
        for start in [10, -10, 3, -1, 250] {
            let mut rep = PeerReputation::new([11u8; 16], test_now());
            rep.score = start;
            for _ in 0..200 {
                rep.apply_decay(1);
            }
            assert_eq!(rep.score, 0, "from {start}");
        }
    }

    /// Goodwill banked by downloading from us does not cancel corruption: four
    /// corrupt-data strikes ban a peer whatever its score.
    #[test]
    fn banked_goodwill_does_not_delay_a_corruption_ban() {
        let mut mgr = ReputationManager::new();
        let peer = [12u8; 16];
        for _ in 0..400 {
            mgr.record_event(&peer, ReputationEvent::SuccessfulHandshake);
        }
        for _ in 0..3 {
            mgr.record_event(&peer, ReputationEvent::CorruptData);
        }
        assert!(!mgr.is_banned(&peer), "three strikes are not enough");
        mgr.record_event(&peer, ReputationEvent::CorruptData);
        assert!(mgr.is_banned(&peer), "the fourth bans it despite its score");
    }

    /// Timeouts and failed chunks are a poor link, not misbehaviour: a peer
    /// whose goodwill outweighs them is not banned for them.
    #[test]
    fn a_poor_link_offset_by_goodwill_is_not_banned() {
        let mut mgr = ReputationManager::new();
        let peer = [13u8; 16];
        for _ in 0..60 {
            for _ in 0..3 {
                mgr.record_event(&peer, ReputationEvent::SuccessfulHandshake);
            }
            mgr.record_event(&peer, ReputationEvent::FailedChunk);
            mgr.record_event(&peer, ReputationEvent::Timeout);
        }
        assert!(!mgr.is_banned(&peer));
        assert_eq!(mgr.peers[&peer].penalty, 0);
    }

    #[test]
    fn tracked_count() {
        let mut mgr = ReputationManager::new();
        assert_eq!(mgr.tracked_count(), 0);
        mgr.record_event(&[11u8; 16], ReputationEvent::SuccessfulChunk);
        mgr.record_event(&[12u8; 16], ReputationEvent::SuccessfulChunk);
        assert_eq!(mgr.tracked_count(), 2);
    }

    fn unique_temp_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "ember_reputation_{label}_{}_{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
        ))
    }

    /// Eviction trims well below the cap, so a full table pays for one pass
    /// per batch of newcomers rather than one per newcomer.
    #[test]
    fn a_full_table_is_trimmed_in_batches() {
        let mut mgr = ReputationManager::new();
        let id = |i: usize| {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            id
        };
        for i in 0..=MAX_TRACKED_PEERS {
            mgr.record_event(&id(i), ReputationEvent::SuccessfulChunk);
        }
        assert_eq!(mgr.tracked_count(), PEERS_EVICT_TARGET);
        let headroom = MAX_TRACKED_PEERS - PEERS_EVICT_TARGET;
        for i in 0..headroom {
            mgr.record_event(&id(MAX_TRACKED_PEERS + 1 + i), ReputationEvent::SuccessfulChunk);
        }
        assert_eq!(
            mgr.tracked_count(),
            MAX_TRACKED_PEERS,
            "nothing is evicted again until the cap is passed"
        );

        let ip = |i: usize| std::net::Ipv4Addr::from((i as u32).wrapping_add(0x0A00_0000));
        for i in 0..=MAX_TRACKED_IPS {
            mgr.record_event_with_ip(&id(0), ip(i), ReputationEvent::SuccessfulChunk);
        }
        assert_eq!(mgr.ips.len(), IPS_EVICT_TARGET);
    }

    #[test]
    fn smallest_by_key_returns_exactly_the_smallest() {
        let picked = smallest_by_key(vec![5, 1, 9, 3, 7], 2, |v| *v);
        let mut picked = picked;
        picked.sort();
        assert_eq!(picked, vec![1, 3]);
        assert!(smallest_by_key(vec![1, 2], 0, |v| *v).is_empty());
        assert_eq!(smallest_by_key(vec![2, 1], 5, |v| *v).len(), 2);
    }

    #[test]
    fn eviction_prefers_non_banned_peers_over_banned() {
        let mut mgr = ReputationManager::new();
        let banned_id = [20u8; 16];
        // Drive one peer into a ban.
        for _ in 0..10 {
            mgr.record_event(&banned_id, ReputationEvent::CorruptData);
        }
        assert!(mgr.is_banned(&banned_id));

        // Fill the map past capacity with well-behaved peers so eviction
        // triggers on the next event.
        for i in 0..MAX_TRACKED_PEERS {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            id[15] = 0xFF; // keep distinct from `banned_id`
            mgr.record_event(&id, ReputationEvent::SuccessfulChunk);
        }

        assert!(
            mgr.is_banned(&banned_id),
            "a banned peer must not be evicted ahead of well-behaved peers"
        );
        assert!(mgr.tracked_count() <= MAX_TRACKED_PEERS);
    }

    #[test]
    fn save_and_load_roundtrip_preserves_last_decay() {
        let path = unique_temp_path("roundtrip");
        let mut mgr = ReputationManager::new();
        mgr.record_event(&[30u8; 16], ReputationEvent::SuccessfulHandshake);
        mgr.save(&path).expect("save reputation");

        let loaded = ReputationManager::load_checked(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(loaded.tracked_count(), 1);
        assert_eq!(loaded.score(&[30u8; 16]), SCORE_SUCCESSFUL_HANDSHAKE);
    }

    /// A crash inside `atomic_write`'s Windows replace-fallback leaves nothing at
    /// `reputation.json` and the only copy parked under the fixed
    /// `.ember-replace-bak` name. Without a `recover_interrupted_replace` on the
    /// load path that absence reads as a first run, silently un-banning every
    /// peer the ban database was holding — and the next save (every 5 minutes)
    /// overwrites the parked copy, making it permanent.
    #[test]
    fn load_recovers_state_parked_by_an_interrupted_replace() {
        let path = unique_temp_path("interrupted_replace");
        let node_id = [32u8; 16];
        let mut mgr = ReputationManager::new();
        for _ in 0..10 {
            mgr.record_event(&node_id, ReputationEvent::CorruptData);
        }
        assert!(mgr.is_banned(&node_id));
        mgr.save(&path).expect("save reputation");

        // Reproduce the crash window: the destination has been moved aside and
        // the replacement never landed.
        let mut backup_name = path.file_name().unwrap().to_os_string();
        backup_name.push(".ember-replace-bak");
        let backup = path.with_file_name(backup_name);
        std::fs::rename(&path, &backup).unwrap();
        assert!(!path.exists());

        let recovered = ReputationManager::load_checked(&path).unwrap();
        let still_banned = recovered.is_banned(&node_id);
        let tracked = recovered.tracked_count();
        let restored_in_place = path.exists();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);

        assert!(
            still_banned,
            "a ban must be recovered from the parked file, not reset to a clean first run"
        );
        assert_eq!(tracked, 1);
        assert!(restored_in_place, "the parked copy should be restored in place");
    }

    #[test]
    fn load_applies_decay_for_elapsed_offline_time() {
        let path = unique_temp_path("offline_decay");
        let node_id = [31u8; 16];
        let stale_last_decay = test_now().saturating_sub(10 * DECAY_INTERVAL.as_secs());
        let mut peer = PeerReputation::new(node_id, stale_last_decay);
        peer.score = 500;
        let persisted = PersistedReputation {
            last_decay: stale_last_decay,
            peers: vec![peer],
            ips: Vec::new(),
        };
        std::fs::write(&path, serde_json::to_string(&persisted).unwrap())
            .expect("write persisted reputation");

        let loaded = ReputationManager::load_checked(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert!(
            loaded.score(&node_id) < 500,
            "score should have decayed toward zero for the elapsed offline interval"
        );
    }

    #[test]
    fn load_accepts_legacy_bare_array_format() {
        let path = unique_temp_path("legacy_format");
        let node_id = [32u8; 16];
        let peer = PeerReputation::new(node_id, test_now());
        std::fs::write(&path, serde_json::to_string(&vec![peer]).unwrap())
            .expect("write legacy reputation");

        let loaded = ReputationManager::load_checked(&path).unwrap();
        let _ = std::fs::remove_file(&path);

        assert_eq!(loaded.tracked_count(), 1);
    }

    #[test]
    fn rotating_node_ids_still_accumulate_ip_reputation() {
        let mut manager = ReputationManager::new();
        let ip = std::net::Ipv4Addr::new(203, 0, 113, 9);
        let mut ip_banned = false;
        for index in 0..25u8 {
            let mut node_id = [0u8; 16];
            node_id[0] = index;
            let (_, newly_ip_banned) =
                manager.record_event_with_ip(&node_id, ip, ReputationEvent::ProtocolViolation);
            ip_banned |= newly_ip_banned;
        }
        assert!(
            ip_banned,
            "rotating free identities must not reset address-level abuse history"
        );
        assert!(manager.currently_banned_ips().contains(&ip));
        assert!(manager.clear_ip_ban(ip));
        assert!(!manager.currently_banned_ips().contains(&ip));
    }

    /// A manual unban has to stick: the score is lifted clear of the ban
    /// threshold, or the peer's next bad event re-bans them on the spot.
    #[test]
    fn clearing_a_manual_ban_lifts_it_and_the_score() {
        let mut manager = ReputationManager::new();
        let id = [7u8; 16];
        manager.apply_manual_ban(&id);
        assert!(manager.is_banned(&id));

        assert!(manager.clear_ban(&id));
        assert!(!manager.is_banned(&id));
        assert!(manager.score(&id) > BAN_THRESHOLD);
        assert!(!manager.clear_ban(&[8u8; 16]), "an unknown peer has nothing to clear");
    }

    /// A peer banned by hand counts once while its mirrored ban runs, and
    /// still counts after that has lapsed.
    #[test]
    fn a_manual_ban_counts_for_as_long_as_it_lasts() {
        let mut manager = ReputationManager::new();
        let by_hand = std::collections::HashSet::from([[7u8; 16]]);
        manager.apply_manual_ban(&[7u8; 16]);
        for _ in 0..10 {
            manager.record_event(&[8u8; 16], ReputationEvent::CorruptData);
        }
        assert_eq!(manager.banned_count(&by_hand), 2);

        manager.peers.get_mut(&[7u8; 16]).unwrap().banned_until = Some(now_secs() - 1);
        assert_eq!(manager.banned_count(&by_hand), 2);
        assert_eq!(manager.banned_count(&Default::default()), 1);
    }

    #[test]
    fn strict_load_rejects_corrupt_file() {
        let path = unique_temp_path("corrupt");
        std::fs::write(&path, b"not valid json{{{").expect("write corrupt reputation");

        assert!(
            ReputationManager::load_checked(&path).is_err(),
            "startup loader must fail closed on corrupt reputation state"
        );
        let _ = std::fs::remove_file(&path);
    }
}
