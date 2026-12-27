use std::collections::HashMap;
use std::time::{Duration, Instant};

use tracing::debug;

/// eMule: BLOCKTIME — base blocking duration for global dead sources (15 minutes)
const BLOCKTIME_SECS: i64 = 900;
/// eMule: BLOCKTIMEFW — longer blocking for firewalled sources (30 minutes)
const BLOCKTIMEFW_SECS: i64 = 1800;
/// eMule per-file dead source timeout (45 minutes) — longer because file-specific
/// failures are more likely to persist than transient global failures
const BLOCKTIME_PER_FILE_SECS: i64 = 2700;
/// Shorter cooldown for transient failures (10 minutes) — gives the source
/// time to recover without wasting bandwidth on tight retry loops
const BLOCKTIME_TRANSIENT_SECS: i64 = 600;
/// eMule: FILEREASKTIME — minimum time between file re-asks (29 minutes)
pub const FILEREASKTIME_SECS: i64 = 1740;
/// eMule `MIN_REQUESTTIME` (`opcodes.h:116`, `MIN2MS(10)`). Uploaders treat a
/// second `OP_STARTUPLOADREQ` / reconnect faster than this as a bad client and
/// ban the user hash. Hello/connect failures must cool at least this long or we
/// look like a bot and the next dial is RST'd immediately.
///
/// Exactly 600, not a round-down. This was 590, which is inside the window it
/// is meant to stay clear of: `UploadClient.cpp:604` charges a strike when
/// `curTick < lastasked + MIN_REQUESTTIME`, and `BADCLIENTBAN` strikes is a
/// two-hour ban. Ember's own redial floor is this constant
/// (`HELLO_FAIL_COOLDOWN_SECS`), so ten seconds short meant every dial on that
/// path landed one strike inside a real eMule's counter — the same class of
/// mistake as the 60 s floor that got Ember banned by its peers, just small
/// enough to survive the fix that found that one.
///
/// Shared with the uploader, where it is the threshold *we* ban on. Raising it
/// to eMule's value makes our own banning marginally more lenient, which is the
/// safe direction for a constant that has to serve both roles.
pub const MIN_REQUESTTIME_SECS: i64 = 600;
/// How long the upload listener remembers an expected inbound KAD callback.
/// Matches [`FILEREASKTIME_SECS`] so a slow buddy relay is not dropped while
/// we are still within the normal reask window.
pub const PENDING_KAD_CALLBACK_SECS: i64 = FILEREASKTIME_SECS;
/// How often to re-send a KAD `CallbackReq` for a firewalled source that has
/// not connected back yet.
///
/// eMule does NOT wait a full `FILEREASKTIME` between callback attempts — a
/// firewalled source that fails to connect back is re-attempted on the next
/// connection cycle, and eMule's UDP packet tracker (`PacketTracking.cpp`)
/// permits one `KADEMLIA_CALLBACK_REQ` per buddy per minute. Re-asking once
/// per ~29 minutes (the old behaviour, inherited from `FILEREASKTIME_SECS`)
/// meant a single lost UDP packet or a momentarily-unavailable buddy left the
/// source stuck on "Waiting for callback" for the rest of the session. 90s
/// stays safely inside eMule's per-minute budget while retrying promptly.
pub const KAD_CALLBACK_REASK_SECS: i64 = 90;
/// The same for `OP_DIRECTCALLBACKREQ`, which goes to the source itself. eMule
/// ignores a second one from an address within three minutes.
pub const DIRECT_CALLBACK_REASK_SECS: i64 = 200;
/// eMule: SOURCECLIENTREASKS — normal source re-ask interval (40 minutes)
pub const SOURCECLIENTREASKS_SECS: i64 = 2400;
/// eMule: DOWNLOADTIMEOUT — no data timeout (100 seconds)
pub const DOWNLOADTIMEOUT_SECS: i64 = 100;
/// Cleanup interval (5 minutes)
const CLEANUP_INTERVAL_SECS: i64 = 300;
/// D14: hard caps on map size. A long-running session with heavy churn
/// (buggy swarms, IP filtering, mass failures) can otherwise grow these
/// maps without bound. When we exceed the cap, oldest-expiring entries
/// are dropped first — they're closest to becoming usable again anyway.
const MAX_GLOBAL_DEAD_ENTRIES: usize = 20_000;
const MAX_PER_FILE_DEAD_ENTRIES: usize = 20_000;

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct DeadSourceKey {
    client_id: u32,
    ip: u32,
    port: u16,
    /// eMule includes user_hash for LowID Kad sources
    user_hash: Option<[u8; 16]>,
    /// eMule includes Kad port for dual-port matching
    kad_port: u16,
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct PerFileDeadKey {
    file_hash: [u8; 16],
    ip: u32,
    port: u16,
}

/// Expiries are monotonic, as eMule's `::GetTickCount()` ones are. On the wall
/// clock a step back (NTP correcting a fast clock, or Windows re-reading an RTC
/// a dual-booted Linux left in UTC) kept every source blocked in the last
/// 15 to 45 minutes blocked for the length of the step as well. Nothing here is
/// persisted, so nothing needs a wall time.
pub struct DeadSourceList {
    /// Global dead source list (eMule: theApp.clientlist->m_globDeadSourceList)
    sources: HashMap<DeadSourceKey, Instant>,
    /// Per-file dead source list (eMule: CPartFile::m_DeadSourceList)
    per_file: HashMap<PerFileDeadKey, Instant>,
    last_cleanup: Option<Instant>,
}

fn secs(s: i64) -> Duration {
    Duration::from_secs(s.max(0) as u64)
}

impl DeadSourceList {
    pub fn new() -> Self {
        Self {
            sources: HashMap::new(),
            per_file: HashMap::new(),
            last_cleanup: None,
        }
    }

    fn cleanup_due(&self, now: Instant) -> bool {
        self.last_cleanup
            .is_none_or(|at| now.duration_since(at) > secs(CLEANUP_INTERVAL_SECS))
    }

    /// Drop the soonest-to-expire entries until `map` is back under
    /// `max_entries`. Used when cleanup alone can't keep up (e.g. steady churn
    /// of new dead sources before any prior ones expire).
    ///
    /// Evicting a single entry per call meant a full `min_by_key` scan of a
    /// 20,000-entry map on every `add_dead_source*` once at the cap. Dropping a
    /// batch instead (the oldest ~10% of the cap, and never fewer than the
    /// current overflow) amortizes that scan over the thousands of inserts that
    /// follow while still guaranteeing the documented maximum is never exceeded.
    fn evict_overflow<K: Eq + std::hash::Hash, V: Ord + Copy>(
        map: &mut HashMap<K, V>,
        max_entries: usize,
    ) {
        if map.len() <= max_entries {
            return;
        }
        let overflow = map.len() - max_entries;
        let batch = overflow.max(max_entries / 10);
        let mut expiries: Vec<V> = map.values().copied().collect();
        // `batch` is at least 1 (overflow > 0) and at most `map.len()`, so the
        // index is in range. Everything below the cutoff goes; of the entries
        // tied at the cutoff (rare for instants, common for the second-granular
        // values the test uses) only as many as needed are dropped.
        let cutoff = *expiries.select_nth_unstable(batch - 1).1;
        let below_cutoff = expiries.iter().filter(|&&expiry| expiry < cutoff).count();
        let mut ties_to_drop = batch.saturating_sub(below_cutoff);
        map.retain(|_, expiry| {
            if *expiry < cutoff {
                false
            } else if *expiry == cutoff && ties_to_drop > 0 {
                ties_to_drop -= 1;
                false
            } else {
                true
            }
        });
    }

    fn evict_global_overflow(&mut self) {
        Self::evict_overflow(&mut self.sources, MAX_GLOBAL_DEAD_ENTRIES);
    }

    fn evict_per_file_overflow(&mut self) {
        Self::evict_overflow(&mut self.per_file, MAX_PER_FILE_DEAD_ENTRIES);
    }

    /// Add a source to the global dead list.
    ///
    /// `source_is_firewalled` selects the longer block time, and it is a property
    /// of *the source*: eMule writes
    /// `curTick + (client.HasLowID() ? BLOCKTIMEFW : BLOCKTIME)`
    /// (`DeadSourceList.cpp:121`). Callers used to pass our own firewall state
    /// instead, which got it wrong in both directions — a HighID node blocked
    /// firewalled sources for the short window and re-dialled peers unlikely to
    /// have become reachable, while a LowID node applied the long window to every
    /// source including reachable HighID peers that had merely blipped.
    ///
    /// Only a source we could not connect to belongs here: the source sweep
    /// adds the rows it retires for failing again and again.
    pub fn add_dead_source(
        &mut self,
        client_id: u32,
        ip: u32,
        port: u16,
        source_is_firewalled: bool,
    ) {
        let now = Instant::now();
        let block_time = if source_is_firewalled {
            BLOCKTIMEFW_SECS
        } else {
            BLOCKTIME_SECS
        };
        let expiry = now + secs(block_time);

        let key = DeadSourceKey {
            client_id,
            ip,
            port,
            user_hash: None,
            kad_port: 0,
        };
        self.sources.insert(key, expiry);

        if self.cleanup_due(now) {
            self.cleanup();
        }
        self.evict_global_overflow();
    }

    /// Add a source to the per-file dead list (longer timeout, file-specific failure).
    pub fn add_dead_source_for_file(&mut self, file_hash: [u8; 16], ip: u32, port: u16) {
        let now = Instant::now();
        let expiry = now + secs(BLOCKTIME_PER_FILE_SECS);

        let key = PerFileDeadKey {
            file_hash,
            ip,
            port,
        };
        self.per_file.insert(key, expiry);

        if self.cleanup_due(now) {
            self.cleanup();
        }
        self.evict_per_file_overflow();
    }

    /// Add a source to the per-file dead list with a shorter cooldown for
    /// transient failures (connection timeout, EOF, etc.). The source will
    /// be eligible for retry sooner than a permanent failure.
    pub fn add_transient_dead_source_for_file(&mut self, file_hash: [u8; 16], ip: u32, port: u16) {
        let now = Instant::now();
        let key = PerFileDeadKey {
            file_hash,
            ip,
            port,
        };
        let expiry = now + secs(BLOCKTIME_TRANSIENT_SECS);
        if self.per_file.get(&key).is_none_or(|&existing| expiry > existing) {
            self.per_file.insert(key, expiry);
        }

        if self.cleanup_due(now) {
            self.cleanup();
        }
        self.evict_per_file_overflow();
    }

    /// Check if a source is dead globally (any file).
    pub fn is_dead_source(&mut self, client_id: u32, ip: u32, port: u16) -> bool {
        let now = Instant::now();
        if self.cleanup_due(now) {
            self.cleanup();
        }
        let key = DeadSourceKey {
            client_id,
            ip,
            port,
            user_hash: None,
            kad_port: 0,
        };
        if let Some(&expiry) = self.sources.get(&key) {
            now < expiry
        } else {
            false
        }
    }

    /// Check if a source is dead for a specific file (checks both global and per-file lists).
    /// For HighID sources, eMule uses the IP as the client_id, so we check both
    /// client_id=0 and client_id=ip to cover all registration paths.
    pub fn is_dead_source_for_file(&mut self, file_hash: &[u8; 16], ip: u32, port: u16) -> bool {
        if self.is_dead_source(0, ip, port) {
            return true;
        }
        if ip != 0 && self.is_dead_source(ip, ip, port) {
            return true;
        }
        let now = Instant::now();
        let key = PerFileDeadKey {
            file_hash: *file_hash,
            ip,
            port,
        };
        if let Some(&expiry) = self.per_file.get(&key) {
            now < expiry
        } else {
            false
        }
    }

    pub fn cleanup(&mut self) {
        let now = Instant::now();
        let before_global = self.sources.len();
        let before_file = self.per_file.len();
        self.sources.retain(|_, expiry| *expiry > now);
        self.per_file.retain(|_, expiry| *expiry > now);
        let removed = (before_global - self.sources.len()) + (before_file - self.per_file.len());
        if removed > 0 {
            debug!(
                "Dead source cleanup: removed {removed} expired entries ({} global, {} per-file remaining)",
                self.sources.len(), self.per_file.len()
            );
        }
        self.last_cleanup = Some(now);
    }

    pub fn len(&self) -> usize {
        self.sources.len() + self.per_file.len()
    }

    pub fn remove(&mut self, client_id: u32, ip: u32, port: u16) {
        let key = DeadSourceKey {
            client_id,
            ip,
            port,
            user_hash: None,
            kad_port: 0,
        };
        self.sources.remove(&key);
    }

    /// Remove a source from the per-file dead list (e.g. on successful download).
    pub fn remove_for_file(&mut self, file_hash: &[u8; 16], ip: u32, port: u16) {
        let key = PerFileDeadKey {
            file_hash: *file_hash,
            ip,
            port,
        };
        self.per_file.remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_hash(b: u8) -> [u8; 16] {
        [b; 16]
    }

    /// L6: a freshly added source is seen as dead until its window expires.
    #[test]
    fn add_and_check_global_dead() {
        let mut d = DeadSourceList::new();
        d.add_dead_source(0, 0x01020304, 4662, false);
        assert!(d.is_dead_source(0, 0x01020304, 4662));
        assert!(!d.is_dead_source(0, 0x01020305, 4662));
    }

    /// L6: per-file block set doesn't leak into other files.
    #[test]
    fn per_file_isolation() {
        let mut d = DeadSourceList::new();
        d.add_dead_source_for_file(file_hash(1), 0x11223344, 4662);
        assert!(d.is_dead_source_for_file(&file_hash(1), 0x11223344, 4662));
        assert!(!d.is_dead_source_for_file(&file_hash(2), 0x11223344, 4662));
    }

    /// L6 / D14: adding past `MAX_GLOBAL_DEAD_ENTRIES` does not grow the
    /// global map without bound — the oldest-expiring entries are evicted.
    #[test]
    fn global_evicts_oldest_when_at_cap() {
        let mut d = DeadSourceList::new();
        for i in 0..(MAX_GLOBAL_DEAD_ENTRIES + 50) as u32 {
            d.add_dead_source(0, i, 4662, false);
        }
        assert!(d.sources.len() <= MAX_GLOBAL_DEAD_ENTRIES);
    }

    /// D14: overflow eviction drops the soonest-to-expire entries as one batch
    /// (not one entry per full scan) and never leaves the map above the cap.
    #[test]
    fn overflow_eviction_drops_oldest_batch() {
        let cap = 1_000usize;
        let mut map: HashMap<u32, i64> = HashMap::new();
        for i in 0..=(cap as u32) {
            map.insert(i, 10_000 + i as i64);
        }
        DeadSourceList::evict_overflow(&mut map, cap);
        assert_eq!(map.len(), cap + 1 - cap / 10);
        assert!(
            map.keys().all(|&key| key >= (cap / 10) as u32),
            "surviving entries must be the latest-expiring ones"
        );
    }

    /// L6 / D14: per-file map also caps.
    #[test]
    fn per_file_evicts_oldest_when_at_cap() {
        let mut d = DeadSourceList::new();
        for i in 0..(MAX_PER_FILE_DEAD_ENTRIES + 25) as u32 {
            d.add_dead_source_for_file(file_hash(0), i, 4662);
        }
        assert!(d.per_file.len() <= MAX_PER_FILE_DEAD_ENTRIES);
    }

    /// L6: transient failures use the shorter cooldown, so a peer marked
    /// dead once transiently is still covered but has less penalty than
    /// a permanent failure. This test just asserts behaviour is consistent
    /// (entry present after add).
    #[test]
    fn transient_entry_registers() {
        let mut d = DeadSourceList::new();
        d.add_transient_dead_source_for_file(file_hash(7), 0xFFEEDDCC, 4662);
        assert!(d.is_dead_source_for_file(&file_hash(7), 0xFFEEDDCC, 4662));
    }

    /// `multi_source`'s hello/connect-failure cooldown is derived from this
    /// constant. It used to be a flat 60 s, which re-asked far inside eMule's
    /// `MIN_REQUESTTIME` and got our user hash banned by the uploader — after
    /// which every dial to that peer was refused and the UI painted a
    /// reachable source as Failed. Pinning the value keeps the reask floor
    /// above the ban threshold; the ordering keeps a hello failure cheaper
    /// than a confirmed queue slot, which cools for the full reask interval.
    #[test]
    fn hello_fail_cooldown_is_emule_min_request_time() {
        // `opcodes.h:116` is `MIN2MS(10)`. Not 590: the comparison it has to
        // clear is `curTick < lastasked + MIN_REQUESTTIME`
        // (`UploadClient.cpp:604`), so anything under 600 lands inside the
        // window and charges a strike rather than avoiding one.
        assert_eq!(MIN_REQUESTTIME_SECS, 600);
        const { assert!(MIN_REQUESTTIME_SECS < FILEREASKTIME_SECS) };
    }
}
