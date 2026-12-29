use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::Serialize;
use tracing::{info, warn};

/// Text-format limits shared by the streaming loaders and their preflight
/// validator. Keeping one definition prevents a file from being accepted at
/// import time and then loading as an empty filter.
const MAX_TEXT_FILTER_LINE_BYTES: usize = 8 * 1024;
const MAX_TEXT_FILTER_LINES: usize = 5_000_000;
/// Maximum size of an IP filter archive, extracted list, or persisted
/// `ipfilter.dat`. Shared by download, import, and streaming load paths so a
/// list accepted on download is never rejected on reload. Raised from 50 MiB
/// after the default `upd.emule-security.org/ipfilter.zip` (`guarding.p2p`)
/// grew past 50 MiB uncompressed.
pub const MAX_IPFILTER_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_TEXT_FILTER_FILE_BYTES: u64 = MAX_IPFILTER_FILE_BYTES as u64;
/// The largest `ipfilter.dat` Ember 1.9.0 and older read. With the filter on,
/// they block every ordinary peer rather than run without a larger one.
const OLDER_MAX_FILE_BYTES: usize = 50 * 1024 * 1024;
/// Hard cap on one `get_ip_filter_stats` page so the Security IPC path
/// cannot serialize tens of thousands of rows.
pub const MAX_STATS_PAGE: usize = 256;

#[derive(Debug)]
struct IpRange {
    start: u32,
    end: u32,
    description: String,
    /// eMule access level. Blocked rows are `< 127`; permit rows are kept
    /// only so a manual add/remove can rewrite `ipfilter.dat` without
    /// dropping 127+ exceptions.
    access_level: u32,
    /// Atomic so [`IpFilter::is_blocked_readonly`] (and shared-snapshot
    /// collection) can attribute hits without `&mut self`.
    hits: AtomicU64,
}

impl Clone for IpRange {
    fn clone(&self) -> Self {
        Self {
            start: self.start,
            end: self.end,
            description: self.description.clone(),
            access_level: self.access_level,
            hits: AtomicU64::new(self.hits.load(Ordering::Relaxed)),
        }
    }
}

impl IpRange {
    fn new(start: u32, end: u32, description: String) -> Self {
        Self {
            start,
            end,
            description,
            access_level: 0,
            hits: AtomicU64::new(0),
        }
    }

    fn with_level(mut self, access_level: u32) -> Self {
        self.access_level = access_level;
        self
    }

    fn hit_count(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    fn add_hits(&self, n: u64) {
        if n > 0 {
            self.hits.fetch_add(n, Ordering::Relaxed);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IpFilterEntry {
    pub start_ip: String,
    pub end_ip: String,
    pub description: String,
    pub hits: u64,
}

/// Lightweight shared IP filter for use in spawned tasks (upload handler).
/// Contains a sorted snapshot of blocked ranges and settings.
pub type SharedIpFilter = std::sync::Arc<std::sync::RwLock<IpFilterSnapshot>>;

pub struct IpFilterSnapshot {
    pub ranges: Vec<(u32, u32)>,
    /// Per-range hit counters parallel to [`Self::ranges`]. Hot-path blocks
    /// (upload / KAD / multi-source) only see this snapshot; without these,
    /// the Security page Hits column stayed at 0 while the header total grew.
    pub range_hits: Vec<AtomicU64>,
    pub enabled: bool,
    pub block_private: bool,
    /// False while a deferred/on-enable load of `ipfilter.dat` is still in
    /// flight. When `enabled && !ranges_ready`, [`Self::is_blocked`] fail-closes
    /// (treats every non-special IP as blocked) so peers cannot slip through
    /// an empty range list at startup.
    pub ranges_ready: bool,
    /// Hits from range-based (ipfilter.dat) matches (and fail-closed blocks
    /// while ranges are still loading).
    pub hit_counter: AtomicU64,
    /// Hits from always-blocked bogus IPs and (when `block_private`) LAN/CGNAT
    /// space. Kept separate from `hit_counter` so [`IpFilter::collect_shared_hits`]
    /// can attribute them to the right bucket in the stats UI rather than
    /// folding every upload-path block into the range total.
    pub special_hit_counter: AtomicU64,
}

impl std::fmt::Debug for IpFilterSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpFilterSnapshot")
            .field("ranges", &self.ranges.len())
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl IpFilterSnapshot {
    fn record_range_hit(&self, idx: usize) {
        if let Some(counter) = self.range_hits.get(idx) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        self.hit_counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn is_blocked(&self, ip: Ipv4Addr) -> bool {
        // Always-unroutable space is rejected regardless of any toggle.
        if crate::security::is_bogus_v4(ip) {
            self.special_hit_counter.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        // RFC1918 / link-local / CGNAT only when the user opted in.
        if self.block_private && crate::security::is_lan_or_cgnat_v4(ip) {
            self.special_hit_counter.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.enabled && !self.ranges_ready {
            // Fail closed until ipfilter.dat has been applied (or confirmed
            // absent). Avoids a startup window where enabled+empty ranges
            // admit peers that the list would block.
            self.hit_counter.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.enabled {
            let ip_u32 = u32::from(ip);
            if let Ok(idx) = self.ranges.binary_search_by(|&(start, end)| {
                if ip_u32 < start {
                    std::cmp::Ordering::Greater
                } else if ip_u32 > end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            }) {
                self.record_range_hit(idx);
                return true;
            }
        }
        false
    }

    /// Whether a range of the list covers `ip`, for a connection that is
    /// already open: not while the list is loading, which says nothing about
    /// anyone, nor for the `0.0.0.0/8` a relayed peer is known by. Not a hit.
    pub fn covers(&self, ip: Ipv4Addr) -> bool {
        let ip_u32 = u32::from(ip);
        self.enabled
            && self.ranges_ready
            && ip.octets()[0] != 0
            && self
                .ranges
                .get(self.ranges.partition_point(|&(_, end)| end < ip_u32))
                .is_some_and(|&(start, _)| start <= ip_u32)
    }

    /// KAD UDP / routing-table admission while `ipfilter.dat` may still be
    /// loading. TCP [`Self::is_blocked`] fail-closes in that window. Failing
    /// KAD the same way would drop every non-seed Hello and blackhole cold
    /// start, so we still admit [`super::bootstrap::is_default_bootstrap_ip`]
    /// seeds. Everything else waits until ranges are ready — `nodes.dat` and
    /// `nodes_ember.dat` are inserted before this snapshot is attached, and
    /// `evict_filtered_contacts` still runs after load (skipping this window
    /// so it cannot wipe those files). Bogus/private rules always apply.
    pub fn is_blocked_for_kad(&self, ip: Ipv4Addr) -> bool {
        if crate::security::is_bogus_v4(ip) {
            self.special_hit_counter.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.block_private && crate::security::is_lan_or_cgnat_v4(ip) {
            self.special_hit_counter.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.enabled && !self.ranges_ready {
            return !super::bootstrap::is_default_bootstrap_ip(ip);
        }
        if self.enabled && self.ranges_ready {
            let ip_u32 = u32::from(ip);
            if let Ok(idx) = self.ranges.binary_search_by(|&(start, end)| {
                if ip_u32 < start {
                    std::cmp::Ordering::Greater
                } else if ip_u32 > end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            }) {
                self.record_range_hit(idx);
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IpFilterStats {
    pub enabled: bool,
    pub block_private: bool,
    /// False while an enabled filter has not finished (or failed) loading
    /// ranges — peer paths fail-closed in that window.
    pub ranges_ready: bool,
    pub range_count: usize,
    /// Rows matching the current stats query (before offset/limit).
    #[serde(default)]
    pub matched_count: usize,
    pub total_hits: u64,
    pub entries: Vec<IpFilterEntry>,
}

/// First line of a list Ember saved with the user's own changes in it, a
/// comment to every reader: its rows under a range they added may be that
/// range, and not what the list had there.
pub const SAVED_BY_EMBER: &[u8] = b"# Saved by Ember with your own changes in it\n";

/// `text` with [`SAVED_BY_EMBER`] before it.
pub fn saved_by_ember(text: Vec<u8>) -> Vec<u8> {
    [SAVED_BY_EMBER, &text].concat()
}

/// Written for a range without a description, as other programs expect one, and
/// read back as none.
const NO_DESCRIPTION: &str = "Ember imported range";

/// The rows of an [`IpFilter`] as they stood when it was taken, for writing
/// them out on another thread. Taking one copies two pointers; the filter
/// copies its rows only if it is edited while one is still held.
pub struct IpFilterRows {
    blocked: Arc<Vec<IpRange>>,
    permits: Arc<Vec<IpRange>>,
}

impl IpFilterRows {
    pub fn blocks_nothing(&self) -> bool {
        self.blocked.is_empty()
    }

    /// See [`IpFilter::canonical_dat_bytes`].
    pub fn canonical_dat_bytes(&self) -> Vec<u8> {
        fn dat_line(range: &IpRange) -> Vec<u8> {
            let start = Ipv4Addr::from(range.start);
            let end = Ipv4Addr::from(range.end);
            let description = range.description.replace(['\r', '\n'], " ");
            let description = description.trim();
            let description = if description.is_empty() { NO_DESCRIPTION } else { description };
            let level = range.access_level.min(255);
            format!("{start} - {end} , {level:03} , {description}\n").into_bytes()
        }

        let mut rows: Vec<&IpRange> = self.blocked.iter().collect();
        rows.extend(self.permits.iter());
        rows.sort_by_key(|r| r.start);
        let mut bytes = Vec::with_capacity(rows.len().saturating_mul(48));
        for range in rows {
            bytes.extend_from_slice(&dat_line(range));
        }
        bytes
    }
}

/// An [`IpFilter`] as it stood when this was taken, for the Security page's
/// list. Searching and sorting half a million rows takes a good part of a
/// second, which the network task has no time for.
pub struct IpFilterView {
    rows: Arc<Vec<IpRange>>,
    enabled: bool,
    block_private: bool,
    ranges_ready: bool,
    range_hits: u64,
    special_hits: u64,
}

/// The rows a query matched, in its order.
struct StatsOrder {
    /// Which list it is of. Weak, so an edit of the list need not copy it.
    rows: std::sync::Weak<Vec<IpRange>>,
    query: String,
    sort: String,
    sort_asc: bool,
    at: std::time::Instant,
    order: Arc<Vec<u32>>,
}

/// The last query's rows, so that scrolling through them does not search and
/// sort again for each page.
static LAST_STATS_ORDER: std::sync::Mutex<Option<StatsOrder>> = std::sync::Mutex::new(None);

/// How long it serves for pages further down. Hits change the order, but not so
/// that rows may jump about while scrolling.
const STATS_ORDER_FOR: std::time::Duration = std::time::Duration::from_secs(30);

impl IpFilterView {
    /// Page of blocked ranges for the Security UI. `limit` is clamped to
    /// [`MAX_STATS_PAGE`] except when `usize::MAX` is passed (tests / full
    /// dump). Blocking for a long list.
    pub fn query(&self, query: &str, sort: &str, sort_asc: bool, offset: usize, limit: usize) -> IpFilterStats {
        let per_range_hits: u64 = self.rows.iter().map(|r| r.hit_count()).sum();
        let order = self.order(query, sort, sort_asc, offset);
        let page_limit = if limit == usize::MAX { order.len() } else { limit.clamp(1, MAX_STATS_PAGE) };
        let entries = order
            .iter()
            .skip(offset)
            .take(page_limit)
            .map(|&i| {
                let r = &self.rows[i as usize];
                IpFilterEntry {
                    start_ip: Ipv4Addr::from(r.start).to_string(),
                    end_ip: Ipv4Addr::from(r.end).to_string(),
                    description: r.description.clone(),
                    hits: r.hit_count(),
                }
            })
            .collect();
        IpFilterStats {
            enabled: self.enabled,
            block_private: self.block_private,
            ranges_ready: self.ranges_ready,
            range_count: self.rows.len(),
            matched_count: order.len(),
            total_hits: self.range_hits.max(per_range_hits) + self.special_hits,
            entries,
        }
    }

    fn order(&self, query: &str, sort: &str, sort_asc: bool, offset: usize) -> Arc<Vec<u32>> {
        let query = query.trim().to_ascii_lowercase();
        // Held while working one out: a second request for it then finds it.
        let mut last = LAST_STATS_ORDER.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let rows = Arc::downgrade(&self.rows);
        if let Some(known) = last.as_ref().filter(|known| {
            offset > 0
                && known.rows.ptr_eq(&rows)
                && (known.query.as_str(), known.sort.as_str(), known.sort_asc) == (&query, sort, sort_asc)
                && known.at.elapsed() < STATS_ORDER_FOR
        }) {
            return known.order.clone();
        }
        let order = Arc::new(self.work_out_order(&query, sort, sort_asc));
        *last = Some(StatsOrder {
            rows,
            query,
            sort: sort.to_string(),
            sort_asc,
            at: std::time::Instant::now(),
            order: order.clone(),
        });
        order
    }

    fn work_out_order(&self, query: &str, sort: &str, sort_asc: bool) -> Vec<u32> {
        // A whole address finds the range that holds it, which need not show
        // it: "is this one blocked?" got a wrong no.
        // Of a range as the list shows it, by its first.
        let address = parse_ip_lenient(query.split(['-', '\u{2192}']).next().unwrap_or(query)).map(u32::from);
        let matches = |r: &IpRange| {
            query.is_empty()
                || address.is_some_and(|ip| r.start <= ip && ip <= r.end)
                || Ipv4Addr::from(r.start).to_string().contains(query)
                || Ipv4Addr::from(r.end).to_string().contains(query)
                || r.description.to_ascii_lowercase().contains(query)
        };
        // In the order of their addresses, as the list is kept.
        let mut order: Vec<u32> = (0u32..).zip(self.rows.iter()).filter(|(_, r)| matches(r)).map(|(i, _)| i).collect();
        match sort {
            // Read once, as they may be counted up meanwhile.
            "hits" => order.sort_by_cached_key(|&i| self.rows[i as usize].hit_count()),
            "description" => order.sort_by(|&a, &b| self.rows[a as usize].description.cmp(&self.rows[b as usize].description)),
            _ => {}
        }
        if !sort_asc {
            order.reverse();
        }
        order
    }
}

pub struct IpFilter {
    /// Behind an `Arc` for [`Self::rows`].
    blocked_ranges: Arc<Vec<IpRange>>,
    /// Level ≥ 127 rows from the last dat load. Not consulted by
    /// [`Self::is_blocked`]; serialized back on manual rewrite so allow-
    /// exceptions survive Add/Remove.
    permit_ranges: Arc<Vec<IpRange>>,
    enabled: bool,
    block_private: bool,
    /// See [`IpFilterSnapshot::ranges_ready`].
    ranges_ready: bool,
    /// Whether a filter file has actually been read into this instance.
    ///
    /// Distinct from `ranges_ready`, which is "safe to apply" and is true for
    /// a *disabled* filter that has read nothing. Startup only reads
    /// `ipfilter.dat` when the filter is enabled, so this is what tells a
    /// manual edit whether serializing the live list back over that file
    /// would preserve it or destroy it.
    loaded_from_disk: bool,
    /// Total range-based filter hits (atomic so readonly checks can also count)
    total_range_hits: AtomicU64,
    /// Hits from blocking private/reserved/special IPs (not in any range)
    total_special_hits: AtomicU64,
}

impl IpFilter {
    pub fn new(enabled: bool, block_private: bool) -> Self {
        IpFilter {
            blocked_ranges: Arc::new(Vec::new()),
            permit_ranges: Arc::new(Vec::new()),
            enabled,
            block_private,
            // Disabled ⇒ nothing to load. Enabled ⇒ fail closed until the
            // first load pass finishes (or confirms there is no file).
            ranges_ready: !enabled,
            loaded_from_disk: false,
            total_range_hits: AtomicU64::new(0),
            total_special_hits: AtomicU64::new(0),
        }
    }

    /// Mark the range list as applied (or confirmed empty/absent). Clears the
    /// startup fail-closed gate.
    pub fn mark_ranges_ready(&mut self) {
        self.ranges_ready = true;
    }

    /// Keep enabled filters fail-closed after a readable-but-empty load. This
    /// is used by startup validation; normal imports reject zero-range files
    /// before they can replace a live filter.
    pub fn mark_ranges_not_ready(&mut self) {
        self.ranges_ready = false;
    }

    pub fn ranges_ready(&self) -> bool {
        self.ranges_ready
    }

    /// Replace `self.blocked_ranges` with `new_ranges` after sorting,
    /// merging overlaps, and carrying over hit counts for ranges that
    /// survive the reload unchanged (same start/end).
    ///
    /// This is the *only* place that mutates `self.blocked_ranges` on a
    /// (re)load path, and every loader below (`.dat`/`.txt`, `.p2p`, `.p2b`)
    /// calls it only after it has fully and successfully read the new data.
    /// That ordering is what guarantees a failed read (missing file, I/O
    /// error, corrupt header) never leaves `self` with fewer ranges than it
    /// started with — the old filter stays in effect until a fresh one is
    /// actually in hand, "clear-then-fail" is impossible by construction.
    fn commit_ranges(&mut self, mut new_ranges: Vec<IpRange>) -> usize {
        let saved_hits: std::collections::HashMap<(u32, u32), u64> = self
            .blocked_ranges
            .iter()
            .filter(|r| r.hit_count() > 0)
            .map(|r| ((r.start, r.end), r.hit_count()))
            .collect();

        new_ranges.sort_by_key(|r| r.start);
        self.blocked_ranges = Arc::new(new_ranges);
        self.merge_overlapping();

        if !saved_hits.is_empty() {
            for r in self.blocked_ranges.iter() {
                if let Some(&hits) = saved_hits.get(&(r.start, r.end)) {
                    r.hits.store(hits, Ordering::Relaxed);
                }
            }
        }
        // A successful commit means the range list is intentional — clear the
        // fail-closed gate (also covers empty files that parse cleanly).
        self.ranges_ready = true;
        self.loaded_from_disk = true;
        self.blocked_ranges.len()
    }

    /// Whether a filter file has been read into this instance, so the live
    /// range list may safely be written back over `ipfilter.dat`.
    pub fn has_loaded_ranges(&self) -> bool {
        self.loaded_from_disk
    }

    /// Record that the persisted file has been folded in by some other route
    /// (used when a manual edit loads it on demand before rewriting it).
    pub fn mark_loaded_from_disk(&mut self) {
        self.loaded_from_disk = true;
    }

    /// (Re)load the filter from `path`, dispatching on extension: `.p2b` ->
    /// PeerGuardian binary, `.p2p` -> PeerGuardian text, anything else ->
    /// eMule `ipfilter.dat` / plain text.
    ///
    /// Returns `None` if the file could not be read at all (missing,
    /// unreadable, truncated/corrupt binary header, etc.) — `self` is left
    /// completely untouched in that case, so a bad path or a download gone
    /// wrong can never wipe out a filter that was working. Returns
    /// `Some(count)` with the number of ranges after merging once a new list
    /// has actually been read (a readable-but-empty or all-invalid file
    /// legitimately yields `Some(0)`; distinguishing that from "couldn't
    /// read it" is the caller's job — see `count_valid_entries` for
    /// pre-flight validation of downloaded/imported content).
    pub fn load_from_file(&mut self, path: &Path) -> Option<usize> {
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default();

        match ext.as_str() {
            "p2b" => self.load_p2b_file(path),
            "p2p" => self.load_p2p_file(path),
            _ => self.load_dat_file(path),
        }
    }

    /// Load the eMule `ipfilter.dat` / plain-text format. Also accepts
    /// PeerGuardian `.p2p`-style lines as a per-line fallback, since
    /// real-world "ipfilter.dat" downloads sometimes ship that format under
    /// a `.dat` name.
    fn load_dat_file(&mut self, path: &Path) -> Option<usize> {
        if text_filter_file_too_large(path) {
            return None;
        }
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                warn!("Failed to open ipfilter.dat: {e}");
                return None;
            }
        };
        let mut reader = std::io::BufReader::new(file);
        let mut new_ranges = Vec::new();
        let mut permit_ranges = Vec::new();
        let mut count = 0usize;
        let mut overlong_drops = 0usize;
        let mut io_failed = false;
        let mut raw_line = Vec::new();
        for lineno in 0..MAX_TEXT_FILTER_LINES {
            match read_filter_line(&mut reader, &mut raw_line) {
                Ok(None) => break,
                Ok(Some(false)) => {
                    overlong_drops += 1;
                    continue;
                }
                Ok(Some(true)) => {}
                Err(e) => {
                    warn!(
                        "Stopping ipfilter.dat parse after I/O error at line {}: {e}",
                        lineno + 1
                    );
                    io_failed = true;
                    break;
                }
            }
            let line = String::from_utf8_lossy(&raw_line);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            match parse_ipfilter_line(line) {
                Some(ParsedIpFilterLine::Block(range)) => {
                    new_ranges.push(range);
                    count += 1;
                }
                Some(ParsedIpFilterLine::Permit(range)) => {
                    permit_ranges.push(range);
                }
                None => {
                    if let Some(range) = parse_p2p_line(line) {
                        new_ranges.push(range);
                        count += 1;
                    }
                }
            }
        }
        if overlong_drops > 0 {
            warn!(
                "ipfilter.dat: dropped {overlong_drops} lines longer than {MAX_TEXT_FILTER_LINE_BYTES} bytes"
            );
        }
        if io_failed {
            return None;
        }

        self.replace_permit_ranges(permit_ranges);
        let final_count = self.commit_ranges(new_ranges);
        info!(
            "Loaded {count} IP filter entries ({final_count} ranges after merge, {} permit rows) from {}",
            self.permit_ranges.len(),
            path.display()
        );
        Some(final_count)
    }

    /// Merge overlapping and adjacent ranges of the sorted list, in place: a
    /// large list is never held twice.
    fn merge_overlapping(&mut self) {
        Arc::make_mut(&mut self.blocked_ranges).dedup_by(|range, last| {
            if range.start > last.end.saturating_add(1) {
                return false;
            }
            last.end = last.end.max(range.end);
            if last.description.is_empty() {
                last.description = std::mem::take(&mut range.description);
            }
            last.add_hits(range.hit_count());
            true
        });
    }

    fn replace_permit_ranges(&mut self, mut permits: Vec<IpRange>) {
        permits.sort_by_key(|r| r.start);
        self.permit_ranges = Arc::new(permits);
    }

    pub fn is_blocked(&mut self, ip: Ipv4Addr) -> bool {
        if crate::security::is_bogus_v4(ip) {
            self.total_special_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.block_private && crate::security::is_lan_or_cgnat_v4(ip) {
            self.total_special_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.enabled && !self.ranges_ready {
            self.total_range_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.enabled {
            let ip_u32 = u32::from(ip);
            if let Ok(idx) = self.blocked_ranges.binary_search_by(|range| {
                if ip_u32 < range.start {
                    std::cmp::Ordering::Greater
                } else if ip_u32 > range.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            }) {
                self.blocked_ranges[idx].add_hits(1);
                self.total_range_hits.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Check if an IP is blocked without requiring &mut self.
    /// Increments both the atomic total and the matching per-range counter.
    pub fn is_blocked_readonly(&self, ip: Ipv4Addr) -> bool {
        if crate::security::is_bogus_v4(ip) {
            self.total_special_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.block_private && crate::security::is_lan_or_cgnat_v4(ip) {
            self.total_special_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.enabled && !self.ranges_ready {
            self.total_range_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.enabled {
            let ip_u32 = u32::from(ip);
            if let Ok(idx) = self.blocked_ranges.binary_search_by(|range| {
                if ip_u32 < range.start {
                    std::cmp::Ordering::Greater
                } else if ip_u32 > range.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            }) {
                self.blocked_ranges[idx].add_hits(1);
                self.total_range_hits.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    /// Whether `ip` is blocked, asked about rather than turned away: nothing
    /// is counted as a hit.
    pub fn would_block(&self, ip: Ipv4Addr) -> bool {
        let ip_u32 = u32::from(ip);
        crate::security::is_bogus_v4(ip)
            || (self.block_private && crate::security::is_lan_or_cgnat_v4(ip))
            || (self.enabled
                && (!self.ranges_ready
                    || self.blocked_ranges.get(self.blocked_ranges.partition_point(|range| range.end < ip_u32))
                        .is_some_and(|range| range.start <= ip_u32)))
    }

    /// KAD UDP ingress while ranges may still be loading — see
    /// [`IpFilterSnapshot::is_blocked_for_kad`].
    pub fn is_blocked_readonly_for_kad(&self, ip: Ipv4Addr) -> bool {
        if crate::security::is_bogus_v4(ip) {
            self.total_special_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.block_private && crate::security::is_lan_or_cgnat_v4(ip) {
            self.total_special_hits.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if self.enabled && !self.ranges_ready {
            return !super::bootstrap::is_default_bootstrap_ip(ip);
        }
        if self.enabled && self.ranges_ready {
            let ip_u32 = u32::from(ip);
            if let Ok(idx) = self.blocked_ranges.binary_search_by(|range| {
                if ip_u32 < range.start {
                    std::cmp::Ordering::Greater
                } else if ip_u32 > range.end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            }) {
                self.blocked_ranges[idx].add_hits(1);
                self.total_range_hits.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        false
    }

    pub fn range_count(&self) -> usize {
        self.blocked_ranges.len()
    }

    /// Whether the last load read rows at or above the blocking level, which
    /// are kept to write back but block nothing.
    pub fn has_permit_ranges(&self) -> bool {
        !self.permit_ranges.is_empty()
    }

    /// Serialize the active ranges into the canonical text format used by
    /// `ipfilter.dat`. Binary `.p2b` imports must be converted before they
    /// replace that stable startup path; otherwise the next launch would
    /// dispatch their bytes to the text parser and lose every range.
    pub fn canonical_dat_bytes(&self) -> Vec<u8> {
        self.rows().canonical_dat_bytes()
    }

    pub fn rows(&self) -> IpFilterRows {
        IpFilterRows {
            blocked: self.blocked_ranges.clone(),
            permits: self.permit_ranges.clone(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn blocks_private(&self) -> bool {
        self.block_private
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            // Nothing to await — clear fail-closed gate.
            self.ranges_ready = true;
        } else {
            // Caller must load (or confirm absence) then `mark_ranges_ready`.
            self.ranges_ready = false;
        }
    }

    pub fn set_block_private(&mut self, block_private: bool) {
        self.block_private = block_private;
    }

    /// Merge ranges from `other` into this filter. Used when a deferred
    /// ipfilter.dat load finishes and the live filter may already hold
    /// user-added ranges from AddIpRange during the load window.
    pub fn merge_ranges_from(&mut self, other: &IpFilter) {
        if !other.blocked_ranges.is_empty() {
            let blocked = Arc::make_mut(&mut self.blocked_ranges);
            blocked.extend(other.blocked_ranges.iter().cloned());
            blocked.sort_by_key(|r| r.start);
            self.merge_overlapping();
        }
        if !other.permit_ranges.is_empty() {
            let permits = Arc::make_mut(&mut self.permit_ranges);
            permits.extend(other.permit_ranges.iter().cloned());
            permits.sort_by_key(|r| r.start);
            permits.dedup_by(|a, b| a.start == b.start && a.end == b.end);
        }
    }

    /// Count `other`'s hits in this filter's totals, for one taking over from
    /// it. Per-range hits come over with [`Self::merge_ranges_from`].
    pub fn carry_total_hits_from(&self, other: &IpFilter) {
        self.total_range_hits
            .fetch_add(other.total_range_hits.load(Ordering::Relaxed), Ordering::Relaxed);
        self.total_special_hits
            .fetch_add(other.total_special_hits.load(Ordering::Relaxed), Ordering::Relaxed);
    }

    /// Give each range here the hits of `other`'s ranges inside it, for a new
    /// list taking over from the one before.
    pub fn carry_range_hits_from(&self, other: &IpFilter) {
        for old in other.blocked_ranges.iter().filter(|range| range.hit_count() > 0) {
            let at = self.blocked_ranges.partition_point(|range| range.end < old.start);
            if let Some(range) = self.blocked_ranges.get(at) {
                if range.start <= old.start && range.end >= old.end {
                    range.add_hits(old.hit_count());
                }
            }
        }
    }

    /// Create a shared snapshot for use by the upload handler.
    pub fn create_shared_snapshot(&self) -> SharedIpFilter {
        let ranges: Vec<(u32, u32)> = self
            .blocked_ranges
            .iter()
            .map(|r| (r.start, r.end))
            .collect();
        let range_hits = (0..ranges.len()).map(|_| AtomicU64::new(0)).collect();
        std::sync::Arc::new(std::sync::RwLock::new(IpFilterSnapshot {
            ranges,
            range_hits,
            enabled: self.enabled,
            block_private: self.block_private,
            ranges_ready: self.ranges_ready,
            hit_counter: AtomicU64::new(0),
            special_hit_counter: AtomicU64::new(0),
        }))
    }

    /// Update an existing shared snapshot with current filter state, preserving
    /// its live hit counters (range and special) so an in-flight settings
    /// change or reload doesn't drop pending upload-path hits.
    pub fn update_shared_snapshot(&self, shared: &SharedIpFilter) {
        let mut snap = shared.write().unwrap_or_else(|e| e.into_inner());
        let pending: std::collections::HashMap<(u32, u32), u64> = snap
            .ranges
            .iter()
            .zip(snap.range_hits.iter())
            .filter_map(|(&(start, end), counter)| {
                let n = counter.load(Ordering::Relaxed);
                (n > 0).then_some(((start, end), n))
            })
            .collect();

        snap.ranges = self
            .blocked_ranges
            .iter()
            .map(|r| (r.start, r.end))
            .collect();
        snap.range_hits = snap
            .ranges
            .iter()
            .map(|&(start, end)| AtomicU64::new(pending.get(&(start, end)).copied().unwrap_or(0)))
            .collect();
        snap.enabled = self.enabled;
        snap.block_private = self.block_private;
        snap.ranges_ready = self.ranges_ready;
    }

    /// Collect hits from the shared snapshot into the totals, preserving the
    /// range-vs-special split and attributing range hits to matching entries
    /// so the Security page Hits column stays in sync with the header total.
    pub fn collect_shared_hits(&self, shared: &SharedIpFilter) {
        let snap = shared.read().unwrap_or_else(|e| e.into_inner());
        let range_hits = snap.hit_counter.swap(0, Ordering::Relaxed);
        if range_hits > 0 {
            self.total_range_hits
                .fetch_add(range_hits, Ordering::Relaxed);
        }
        let special_hits = snap.special_hit_counter.swap(0, Ordering::Relaxed);
        if special_hits > 0 {
            self.total_special_hits
                .fetch_add(special_hits, Ordering::Relaxed);
        }

        for (i, counter) in snap.range_hits.iter().enumerate() {
            let n = counter.swap(0, Ordering::Relaxed);
            if n == 0 {
                continue;
            }
            let Some(&(start, end)) = snap.ranges.get(i) else {
                continue;
            };
            // Sorted by start, with no two ranges sharing one.
            if let Ok(idx) = self.blocked_ranges.binary_search_by_key(&start, |r| r.start) {
                let range = &self.blocked_ranges[idx];
                if range.end == end {
                    range.add_hits(n);
                }
            }
        }
    }

    #[cfg(test)]
    pub fn get_stats(&self) -> IpFilterStats {
        self.query_stats("", "range", true, 0, usize::MAX)
    }

    #[cfg(test)]
    pub fn query_stats(
        &self,
        query: &str,
        sort: &str,
        sort_asc: bool,
        offset: usize,
        limit: usize,
    ) -> IpFilterStats {
        self.stats_view().query(query, sort, sort_asc, offset, limit)
    }

    /// The filter as it stands, for [`IpFilterView::query`] on another thread.
    pub fn stats_view(&self) -> IpFilterView {
        IpFilterView {
            rows: self.blocked_ranges.clone(),
            enabled: self.enabled,
            block_private: self.block_private,
            ranges_ready: self.ranges_ready,
            range_hits: self.total_range_hits.load(Ordering::Relaxed),
            special_hits: self.total_special_hits.load(Ordering::Relaxed),
        }
    }

    pub fn add_range(&mut self, start: Ipv4Addr, end: Ipv4Addr, description: String) -> bool {
        let s = u32::from(start);
        let e = u32::from(end);
        if s > e {
            return false;
        }
        let blocked = Arc::make_mut(&mut self.blocked_ranges);
        blocked.push(IpRange::new(s, e, description));
        blocked.sort_by_key(|r| r.start);
        self.merge_overlapping();
        true
    }

    /// The rows covering any of `start..=end`, cut to it, `limit` at most.
    pub fn rows_within(&self, start: u32, end: u32, limit: usize) -> Vec<(u32, u32, String)> {
        let from = self.blocked_ranges.partition_point(|range| range.end < start);
        self.blocked_ranges[from..]
            .iter()
            .take_while(|range| range.start <= end)
            .take(limit)
            .map(|range| (range.start.max(start), range.end.min(end), range.description.clone()))
            .collect()
    }

    /// [`Self::add_range`] for many ranges, sorting and merging once.
    pub fn add_ranges(&mut self, ranges: impl IntoIterator<Item = (u32, u32, String)>) {
        let before = self.blocked_ranges.len();
        let blocked = Arc::make_mut(&mut self.blocked_ranges);
        blocked.extend(
            ranges
                .into_iter()
                .filter(|(start, end, _)| start <= end)
                .map(|(start, end, description)| IpRange::new(start, end, description)),
        );
        if blocked.len() > before {
            blocked.sort_by_key(|r| r.start);
            self.merge_overlapping();
        }
    }

    /// Remove the row `start..=end`, returning its description; `None` when
    /// there is no such row.
    pub fn remove_range(&mut self, start: Ipv4Addr, end: Ipv4Addr) -> Option<String> {
        let at = self
            .blocked_ranges
            .iter()
            .position(|r| r.start == u32::from(start) && r.end == u32::from(end))?;
        Some(Arc::make_mut(&mut self.blocked_ranges).remove(at).description)
    }

    /// Stop blocking each `start..=end`, which is what unblocking a merged row
    /// did. A range wholly inside goes; one reaching past either end keeps
    /// only what lies outside, as a new list merging the old row with a
    /// neighbour must not bring the unblocked addresses back. One pass over
    /// the list, however many are given.
    pub fn remove_all_within(&mut self, removed: impl IntoIterator<Item = (u32, u32)>) {
        let mut cuts: Vec<(u32, u32)> =
            removed.into_iter().filter(|(start, end)| start <= end).collect();
        if cuts.is_empty() {
            return;
        }
        cuts.sort_unstable();
        cuts.dedup_by(|cut, last| {
            if cut.0 > last.1.saturating_add(1) {
                return false;
            }
            last.1 = last.1.max(cut.1);
            true
        });
        let mut kept = Vec::with_capacity(self.blocked_ranges.len());
        for mut range in Arc::make_mut(&mut self.blocked_ranges).drain(..) {
            let mut next = cuts.partition_point(|&(_, end)| end < range.start);
            loop {
                let Some(&(start, end)) = cuts.get(next).filter(|cut| cut.0 <= range.end) else {
                    kept.push(range);
                    break;
                };
                if range.start < start {
                    let mut left = range.clone();
                    left.end = start - 1;
                    kept.push(left);
                }
                if range.end <= end {
                    break;
                }
                range.start = end + 1;
                next += 1;
            }
        }
        self.blocked_ranges = Arc::new(kept);
    }

    /// Load a PeerGuardian .p2p text file (format: "Description: IP1 - IP2")
    pub fn load_p2p_file(&mut self, path: &Path) -> Option<usize> {
        if text_filter_file_too_large(path) {
            return None;
        }
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) => {
                warn!("Failed to read .p2p file: {e}");
                return None;
            }
        };
        let mut reader = std::io::BufReader::new(file);

        let mut new_ranges = Vec::new();
        let mut count = 0;
        let mut overlong_drops = 0usize;
        let mut io_failed = false;
        let mut raw_line = Vec::new();
        for lineno in 0..MAX_TEXT_FILTER_LINES {
            match read_filter_line(&mut reader, &mut raw_line) {
                Ok(None) => break,
                Ok(Some(false)) => {
                    overlong_drops += 1;
                    continue;
                }
                Ok(Some(true)) => {}
                Err(e) => {
                    warn!(
                        "Stopping .p2p parse after I/O error at line {}: {e}",
                        lineno + 1
                    );
                    io_failed = true;
                    break;
                }
            }
            let line = String::from_utf8_lossy(&raw_line);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            if let Some(range) = parse_p2p_line(line) {
                new_ranges.push(range);
                count += 1;
            }
        }
        if overlong_drops > 0 {
            warn!(".p2p file: dropped {overlong_drops} lines longer than {MAX_TEXT_FILTER_LINE_BYTES} bytes");
        }
        if io_failed {
            return None;
        }

        self.replace_permit_ranges(Vec::new());
        let final_count = self.commit_ranges(new_ranges);
        info!(
            "Loaded {count} entries ({final_count} ranges after merge) from .p2p file {}",
            path.display()
        );
        Some(final_count)
    }

    /// Load a PeerGuardian .p2b binary file (v1 or v2).
    pub fn load_p2b_file(&mut self, path: &Path) -> Option<usize> {
        // A .p2b stores tiny fixed-size records, so a legitimate full list is
        // comfortably under this cap. Refuse to slurp a pathologically large
        // (or malicious) file into memory.
        const MAX_P2B_BYTES: u64 = 256 * 1024 * 1024;
        if let Ok(meta) = std::fs::metadata(path) {
            if meta.len() > MAX_P2B_BYTES {
                warn!(
                    ".p2b file too large ({} bytes), refusing to load",
                    meta.len()
                );
                return None;
            }
        }
        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => {
                warn!("Failed to read .p2b file: {e}");
                return None;
            }
        };

        if data.len() < 8 {
            warn!(".p2b file too small");
            return None;
        }

        if &data[0..4] != b"\xff\xff\xff\xff" || &data[4..7] != b"P2B" {
            warn!("Invalid .p2b header");
            return None;
        }

        let version = data[7];
        if version != 1 && version != 2 {
            warn!("Unsupported .p2b version: {version}");
            return None;
        }

        let mut pos = 8;
        let mut new_ranges = Vec::new();
        let mut count = 0;

        while pos < data.len() {
            let name_end = data[pos..].iter().position(|&b| b == 0);
            let name_end = match name_end {
                Some(e) => pos + e,
                None => break,
            };
            let desc = String::from_utf8_lossy(&data[pos..name_end]).to_string();
            pos = name_end + 1;

            if pos + 8 > data.len() {
                break;
            }

            let start =
                u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;
            let end = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            pos += 4;

            if start <= end {
                new_ranges.push(IpRange::new(start, end, desc));
                count += 1;
            }
        }

        self.replace_permit_ranges(Vec::new());
        let final_count = self.commit_ranges(new_ranges);
        info!(
            "Loaded {count} entries ({final_count} ranges after merge) from .p2b file {}",
            path.display()
        );
        Some(final_count)
    }
}

/// Returns true if the IP is private (RFC1918), loopback, link-local, or any
/// other special-use / reserved range.
///
/// Thin alias over the crate-wide [`crate::security::is_special_use_v4`]
/// classifier so every code path agrees on what "private or reserved" means.
/// Kept as a named export for the KAD callback-source and routing call sites.
pub fn is_private_or_reserved(ip: Ipv4Addr) -> bool {
    crate::security::is_special_use_v4(ip)
}

pub fn is_lan_ip(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

/// Whether `ip` is acceptable as a KAD contact / download source.
///
/// Always rejects truly-unroutable space ([`crate::security::is_bogus_v4`]):
/// `0.0.0.0/8`, class-E, broadcast, multicast, documentation / benchmarking,
/// etc. — none of which can be a real peer regardless of settings. RFC1918 /
/// link-local / CGNAT space is rejected only when `block_private` is set, so a
/// user who deliberately turns the toggle off to reach LAN peers still doesn't
/// admit obvious garbage into the routing table.
pub fn is_valid_contact_ip(ip: Ipv4Addr, block_private: bool) -> bool {
    if crate::security::is_bogus_v4(ip) {
        return false;
    }
    if block_private && crate::security::is_lan_or_cgnat_v4(ip) {
        return false;
    }
    true
}

fn text_filter_file_too_large(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_TEXT_FILTER_FILE_BYTES => {
            warn!(
                "IP filter text file too large ({} bytes), refusing to load",
                meta.len()
            );
            true
        }
        _ => false,
    }
}

/// Read one text-filter line, capping the buffer at
/// [`MAX_TEXT_FILTER_LINE_BYTES`]. Returns `Ok(None)` on EOF,
/// `Ok(Some(true))` when `buf` holds a line (without the newline), and
/// `Ok(Some(false))` when an overlong line was discarded.
fn read_filter_line<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<bool>> {
    use std::io::{BufRead, Read};
    buf.clear();
    let n = {
        let mut limited = reader.take(MAX_TEXT_FILTER_LINE_BYTES as u64 + 1);
        limited.read_until(b'\n', buf)?
    };
    if n == 0 {
        return Ok(None);
    }
    let overlong = n == MAX_TEXT_FILTER_LINE_BYTES + 1 && buf.last() != Some(&b'\n');
    if overlong {
        let mut discard = Vec::new();
        let _ = reader.read_until(b'\n', &mut discard)?;
        buf.clear();
        return Ok(Some(false));
    }
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    Ok(Some(true))
}

/// Guess the parser a download should use. Magic wins over the URL so a
/// `.dat` link that actually serves PeerGuardian binary is not counted
/// with the text parser (and then written over `ipfilter.dat` as garbage).
pub fn sniff_ipfilter_ext(data: &[u8], source: &str) -> &'static str {
    if is_p2b_magic(data) {
        return "p2b";
    }
    let lower = source.to_ascii_lowercase();
    let path = lower.split(['?', '#']).next().unwrap_or(&lower);
    if path.ends_with(".p2b") {
        "p2b"
    } else if path.ends_with(".p2p") {
        "p2p"
    } else {
        "dat"
    }
}

fn is_p2b_magic(data: &[u8]) -> bool {
    data.len() >= 7 && &data[0..4] == b"\xff\xff\xff\xff" && &data[4..7] == b"P2B"
}

/// Convert a PeerGuardian `.p2b` payload into the canonical `ipfilter.dat`
/// text the startup loader expects.
pub fn canonicalize_p2b_to_dat(data: &[u8]) -> Option<Vec<u8>> {
    let ranges = parse_p2b_bytes(data)?;
    if ranges.is_empty() {
        return None;
    }
    let mut filter = IpFilter::new(false, false);
    filter.replace_permit_ranges(Vec::new());
    filter.commit_ranges(ranges);
    Some(filter.canonical_dat_bytes())
}

fn parse_p2b_bytes(data: &[u8]) -> Option<Vec<IpRange>> {
    if data.len() < 8 || !is_p2b_magic(data) {
        return None;
    }
    let version = data[7];
    if version != 1 && version != 2 {
        return None;
    }

    let mut pos = 8;
    let mut new_ranges = Vec::new();
    while pos < data.len() {
        let name_end = data[pos..].iter().position(|&b| b == 0);
        let name_end = match name_end {
            Some(e) => pos + e,
            None => break,
        };
        let desc = String::from_utf8_lossy(&data[pos..name_end]).to_string();
        pos = name_end + 1;
        if pos + 8 > data.len() {
            break;
        }
        let start = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        let end = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        if start <= end {
            new_ranges.push(IpRange::new(start, end, desc));
        }
    }
    Some(new_ranges)
}

fn parse_p2p_line(line: &str) -> Option<IpRange> {
    let colon_pos = line.rfind(':')?;
    let description = line[..colon_pos].trim().to_string();
    let ip_range = line[colon_pos + 1..].trim();
    let dash_pos = ip_range.find('-')?;
    let start_ip = parse_ip_lenient(&ip_range[..dash_pos])?;
    let end_ip = parse_ip_lenient(&ip_range[dash_pos + 1..])?;
    let start = u32::from(start_ip);
    let end = u32::from(end_ip);
    if start > end {
        return None;
    }
    Some(IpRange::new(start, end, description))
}

/// Parse an IP address string, handling leading zeros (e.g., "003.000.000.000")
/// which are common in ipfilter.dat files but rejected by Rust's Ipv4Addr parser.
/// Empty octets (`1..3.4`) are rejected — they used to collapse to `0`.
fn parse_ip_lenient(s: &str) -> Option<Ipv4Addr> {
    let s = s.trim();
    // Try direct parse first (fast path for IPs without leading zeros)
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        return Some(ip);
    }
    let octets: Vec<&str> = s.split('.').collect();
    if octets.len() != 4 || octets.iter().any(|octet| octet.is_empty()) {
        return None;
    }
    // Strip leading zeros from each octet and retry
    let stripped: String = octets
        .into_iter()
        .map(|octet| {
            let trimmed = octet.trim_start_matches('0');
            if trimmed.is_empty() {
                "0"
            } else {
                trimmed
            }
        })
        .collect::<Vec<_>>()
        .join(".");
    stripped.parse().ok()
}

/// eMule's default IP-filter level. An ipfilter.dat entry blocks only when its
/// access level is *below* this value; `level >= 127` means "permitted" (kept
/// in the file for reference, not enforced). We expose no user-facing filter
/// level, so we hard-code eMule's documented default rather than the off-by-one
/// `>= 128` cutoff this used to apply (which wrongly blocked level-127 entries).
const IPFILTER_BLOCK_LEVEL: u32 = 127;

#[derive(Debug)]
enum ParsedIpFilterLine {
    Block(IpRange),
    Permit(IpRange),
}

fn parse_ipfilter_line(line: &str) -> Option<ParsedIpFilterLine> {
    let parts: Vec<&str> = line.splitn(3, ',').collect();
    if parts.len() < 2 {
        return None;
    }

    let access_level: u32 = parts[1].trim().parse().ok()?;

    let description = parts
        .get(2)
        .map(|description| description.trim())
        .filter(|description| *description != NO_DESCRIPTION)
        .unwrap_or_default()
        .to_string();

    // Range form is "start - end"; a bare single IP (no dash) is a /32 host.
    let ip_range_part = parts[0].trim();
    let (start_ip, end_ip) = match ip_range_part.split_once('-') {
        Some((s, e)) => (parse_ip_lenient(s)?, parse_ip_lenient(e)?),
        None => {
            let single = parse_ip_lenient(ip_range_part)?;
            (single, single)
        }
    };
    let start = u32::from(start_ip);
    let end = u32::from(end_ip);
    if start > end {
        return None;
    }

    let range = IpRange::new(start, end, description).with_level(access_level);
    if access_level >= IPFILTER_BLOCK_LEVEL {
        Some(ParsedIpFilterLine::Permit(range))
    } else {
        Some(ParsedIpFilterLine::Block(range))
    }
}

/// Count how many valid IP-filter entries `data` contains, without
/// constructing or mutating an [`IpFilter`] and without touching disk.
/// `ext_hint` selects the parser the same way [`IpFilter::load_from_file`]
/// dispatches on a path's extension (`"p2b"` -> PeerGuardian binary,
/// `"p2p"` -> PeerGuardian text, anything else -> eMule `ipfilter.dat` /
/// plain text, which also accepts `.p2p`-style lines as a fallback).
///
/// This exists so a downloaded or imported payload can be sanity-checked
/// *before* it's ever written over `ipfilter.dat` or handed to
/// `ReloadIpFilter` — a corrupt response, an HTML error page from a dead
/// mirror, or a truncated transfer parses to zero entries here, so the
/// command handler can reject it up front instead of letting
/// `load_from_file` faithfully replace a working filter with an empty one.
/// See `commands::security::download_and_load_ipfilter` and friends.
pub fn count_valid_entries(data: &[u8], ext_hint: &str) -> usize {
    match ext_hint.to_ascii_lowercase().as_str() {
        "p2b" => count_p2b_entries(data),
        "p2p" => count_text_entries(data, false),
        _ => count_text_entries(data, true),
    }
}

/// How much a list blocks: its ranges once merged, and the part of all IPv4
/// addresses inside them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ListShape {
    pub ranges: usize,
    pub share: f64,
}

/// The shape of the text of an `ipfilter.dat`. Blocking for a large one.
pub fn list_shape(data: &[u8]) -> ListShape {
    let mut rows: Vec<(u32, u32)> = text_rows(data)
        .filter(|range| range.access_level < IPFILTER_BLOCK_LEVEL)
        .map(|range| (range.start, range.end))
        .collect();
    rows.sort_unstable();
    let (mut ranges, mut covered) = (0usize, 0u64);
    let mut current: Option<(u32, u32)> = None;
    for (start, end) in rows {
        match &mut current {
            Some((_, last)) if start <= last.saturating_add(1) => *last = end.max(*last),
            _ => {
                covered += current.map_or(0, |(from, to)| u64::from(to - from) + 1);
                current = Some((start, end));
                ranges += 1;
            }
        }
    }
    covered += current.map_or(0, |(from, to)| u64::from(to - from) + 1);
    ListShape { ranges, share: covered as f64 / (1u64 << 32) as f64 }
}

/// Whether a list downloaded from the default address is not to be believed.
///
/// One valid row used to be enough to replace the installed list, so a mistake
/// at the source could take the protection away, or block nearly everyone. In
/// December 2026 the default list had 789,229 ranges, covering 19.6% of all
/// addresses. `installed` is the list it would replace unasked, which it should
/// not fall far short of, or outgrow without being any longer: that is one
/// range gone wrong. `None` when the user asked for the download.
pub fn implausible_list(new: ListShape, installed: Option<ListShape>) -> bool {
    new.share > 0.5
        || new.ranges < MIN_DEFAULT_LIST_RANGES
        || installed.is_some_and(|old| {
            new.ranges < old.ranges / 2
                || (new.ranges < old.ranges.saturating_mul(2) && new.share > 0.25 && new.share > 2.0 * old.share)
        })
}

/// Fewer ranges than this are not the default list, whoever asks.
const MIN_DEFAULT_LIST_RANGES: usize = 1000;

/// `data`, the text of an `ipfilter.dat` about to be stored, small enough for
/// Ember 1.9.0 and older to read after a downgrade. A larger list is written in
/// canonical form with its descriptions shortened, or left out, as far as it
/// takes. Every row keeps its range and access level, so a list too large even
/// without descriptions is stored as it is. Blocking for a large one.
pub fn fit_for_older_versions(data: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if data.len() <= OLDER_MAX_FILE_BYTES {
        return data.into();
    }
    match with_descriptions_to_fit(data, OLDER_MAX_FILE_BYTES - SAVED_BY_EMBER.len()) {
        Some(fitted) => {
            let fitted = if data.starts_with(SAVED_BY_EMBER) { saved_by_ember(fitted) } else { fitted };
            info!(
                "Shortened the IP filter's descriptions to store it in {} bytes instead of {}",
                fitted.len(),
                data.len()
            );
            fitted.into()
        }
        None => {
            warn!("The IP filter is too large for Ember 1.9.0 and older to read, even without descriptions");
            data.into()
        }
    }
}

/// The rows of `data` in canonical form, each description cut to the longest
/// length that keeps the whole within `max` bytes. `None` if there is none, or
/// there are no rows.
fn with_descriptions_to_fit(data: &[u8], max: usize) -> Option<Vec<u8>> {
    fn before_description(range: &IpRange) -> String {
        let (start, end) = (Ipv4Addr::from(range.start), Ipv4Addr::from(range.end));
        format!("{start} - {end} , {:03} , ", range.access_level)
    }

    // How many rows have a description of each length. Decoding can make three
    // bytes of one that is not UTF-8.
    let mut of_length = vec![0usize; 3 * MAX_TEXT_FILTER_LINE_BYTES + 1];
    let (mut rows, mut bare) = (0usize, 0usize);
    for range in text_rows(data) {
        rows += 1;
        bare += before_description(&range).len() + 1;
        of_length[range.description.len()] += 1;
    }
    if rows == 0 {
        return None;
    }
    let mut room = max.checked_sub(bare)?;
    let mut kept = 0;
    let mut longer = rows - of_length[0];
    while longer > 0 && longer <= room {
        room -= longer;
        kept += 1;
        longer -= of_length[kept];
    }

    let mut fitted = Vec::with_capacity(max - room);
    for range in text_rows(data) {
        let mut end = kept.min(range.description.len());
        while !range.description.is_char_boundary(end) {
            end -= 1;
        }
        fitted.extend_from_slice(before_description(&range).as_bytes());
        fitted.extend_from_slice(range.description[..end].trim_end().as_bytes());
        fitted.push(b'\n');
    }
    Some(fitted)
}

/// Every row [`IpFilter::load_from_file`] reads from the text of an
/// `ipfilter.dat`, permitted ones too, in order and not merged.
fn text_rows(data: &[u8]) -> impl Iterator<Item = IpRange> + '_ {
    data.split_inclusive(|&b| b == b'\n')
        .take(MAX_TEXT_FILTER_LINES)
        .filter_map(|raw_line| {
            let content = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
            // As `read_filter_line` counts it, a carriage return included.
            if content.len() > MAX_TEXT_FILTER_LINE_BYTES {
                return None;
            }
            let line = String::from_utf8_lossy(content);
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                return None;
            }
            match parse_ipfilter_line(line) {
                Some(ParsedIpFilterLine::Block(range) | ParsedIpFilterLine::Permit(range)) => Some(range),
                None => parse_p2p_line(line),
            }
        })
}

/// Shared line-counting pass for the `.dat`/`.txt` and `.p2p` formats.
/// `try_dat_format` mirrors `load_dat_file`'s fallback behavior (attempt the
/// eMule parser, then the PeerGuardian one) versus `load_p2p_file`, which
/// only ever accepts PeerGuardian-style lines.
fn count_text_entries(data: &[u8], try_dat_format: bool) -> usize {
    let mut count = 0;
    // `read_until` in the loaders includes the newline in its byte count and
    // only examines the first `MAX_TEXT_FILTER_LINES` records. Match both
    // details exactly so preflight cannot accept entries the real load drops.
    for raw_line in data
        .split_inclusive(|&b| b == b'\n')
        .take(MAX_TEXT_FILTER_LINES)
    {
        // Match `read_filter_line`: the cap is on content, not the
        // terminating newline `split_inclusive` leaves in place.
        let content = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if content.len() > MAX_TEXT_FILTER_LINE_BYTES {
            continue;
        }
        // Lossy decoding matches the tolerance real ipfilter.dat downloads
        // need (non-UTF8 bytes occasionally show up in description fields);
        // a strict UTF-8 requirement here would make this validator
        // *stricter* than the loader it's meant to predict.
        let line = String::from_utf8_lossy(content);
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let is_valid = if try_dat_format {
            match parse_ipfilter_line(line) {
                Some(ParsedIpFilterLine::Block(_)) => true,
                Some(ParsedIpFilterLine::Permit(_)) => false,
                None => parse_p2p_line(line).is_some(),
            }
        } else {
            parse_p2p_line(line).is_some()
        };
        if is_valid {
            count += 1;
        }
    }
    count
}

/// Mirrors [`IpFilter::load_p2b_file`]'s header check and record walk
/// without allocating descriptions or storing ranges.
fn count_p2b_entries(data: &[u8]) -> usize {
    if data.len() < 8 || &data[0..4] != b"\xff\xff\xff\xff" || &data[4..7] != b"P2B" {
        return 0;
    }
    let version = data[7];
    if version != 1 && version != 2 {
        return 0;
    }

    let mut pos = 8;
    let mut count = 0;
    while pos < data.len() {
        let name_end = match data[pos..].iter().position(|&b| b == 0) {
            Some(e) => pos + e,
            None => break,
        };
        pos = name_end + 1;
        if pos + 8 > data.len() {
            break;
        }
        let start = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        let end = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        pos += 4;
        if start <= end {
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_private_ips() {
        assert!(is_private_or_reserved(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_or_reserved(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_private_or_reserved(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_private_or_reserved(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(is_private_or_reserved(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(is_private_or_reserved(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(is_private_or_reserved(Ipv4Addr::new(255, 255, 255, 255)));
        assert!(is_private_or_reserved(Ipv4Addr::new(100, 64, 0, 1))); // CGNAT
        assert!(is_private_or_reserved(Ipv4Addr::new(198, 18, 0, 1))); // benchmarking
        assert!(is_private_or_reserved(Ipv4Addr::new(192, 88, 99, 1))); // 6to4 anycast
        assert!(is_private_or_reserved(Ipv4Addr::new(224, 0, 0, 1))); // multicast
        assert!(!is_private_or_reserved(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_private_or_reserved(Ipv4Addr::new(93, 184, 216, 34)));
    }

    #[test]
    fn test_ip_filter_with_ranges() {
        let mut filter = IpFilter::new(true, false);
        filter.mark_ranges_ready();
        filter.add_range(
            Ipv4Addr::new(1, 0, 0, 0),
            Ipv4Addr::new(1, 0, 0, 255),
            "test".to_string(),
        );
        assert!(filter.is_blocked(Ipv4Addr::new(1, 0, 0, 50)));
        assert!(!filter.is_blocked(Ipv4Addr::new(2, 0, 0, 50)));
    }

    #[test]
    fn test_ip_filter_disabled() {
        let mut filter = IpFilter::new(false, false);
        filter.add_range(
            Ipv4Addr::new(1, 0, 0, 0),
            Ipv4Addr::new(1, 0, 0, 255),
            String::new(),
        );
        assert!(!filter.is_blocked(Ipv4Addr::new(1, 0, 0, 50)));
        assert!(filter.is_blocked(Ipv4Addr::new(255, 255, 255, 255)));
    }

    #[test]
    fn test_ip_filter_block_private() {
        let mut filter = IpFilter::new(false, true);
        assert!(filter.is_blocked(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!filter.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));

        let mut filter_no_priv = IpFilter::new(false, false);
        assert!(!filter_no_priv.is_blocked(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn test_valid_contact_ip() {
        assert!(is_valid_contact_ip(Ipv4Addr::new(8, 8, 8, 8), true));
        assert!(!is_valid_contact_ip(Ipv4Addr::new(192, 168, 1, 1), true));
        assert!(is_valid_contact_ip(Ipv4Addr::new(192, 168, 1, 1), false));
        assert!(!is_valid_contact_ip(Ipv4Addr::UNSPECIFIED, false));
        assert!(!is_valid_contact_ip(Ipv4Addr::LOCALHOST, false));
    }

    #[test]
    fn test_valid_contact_ip_rejects_bogus_even_when_private_allowed() {
        // With block_private = false a user may want LAN peers, but bogus /
        // unroutable space must still be refused — this is the regression that
        // motivated splitting "bogus (always)" from "LAN (gated)".
        for ip in [
            Ipv4Addr::new(0, 1, 2, 3),         // 0.0.0.0/8 "this network"
            Ipv4Addr::new(240, 0, 0, 1),       // class E / reserved
            Ipv4Addr::new(255, 255, 255, 255), // limited broadcast
            Ipv4Addr::new(224, 0, 0, 1),       // multicast
            Ipv4Addr::new(192, 0, 2, 5),       // TEST-NET-1 (documentation)
            Ipv4Addr::new(198, 51, 100, 7),    // TEST-NET-2
            Ipv4Addr::new(203, 0, 113, 9),     // TEST-NET-3
            Ipv4Addr::new(198, 18, 0, 1),      // benchmarking
            Ipv4Addr::new(192, 0, 0, 1),       // protocol assignments
            Ipv4Addr::new(192, 88, 99, 1),     // 6to4 relay anycast
        ] {
            assert!(
                !is_valid_contact_ip(ip, false),
                "{ip} must be rejected even with block_private = false"
            );
        }
        // LAN space, by contrast, is admitted only when block_private is off.
        assert!(is_valid_contact_ip(Ipv4Addr::new(10, 0, 0, 5), false));
        assert!(!is_valid_contact_ip(Ipv4Addr::new(10, 0, 0, 5), true));
        // A normal public address is always fine.
        assert!(is_valid_contact_ip(Ipv4Addr::new(1, 1, 1, 1), false));
    }

    #[test]
    fn test_is_blocked_rejects_bogus_when_filter_off_and_private_allowed() {
        // Filter disabled AND private allowed: still must drop unroutable IPs.
        let mut filter = IpFilter::new(false, false);
        assert!(filter.is_blocked(Ipv4Addr::new(0, 1, 2, 3)));
        assert!(filter.is_blocked(Ipv4Addr::new(240, 0, 0, 1)));
        assert!(filter.is_blocked(Ipv4Addr::new(192, 0, 2, 5)));
        // ...but a genuine public IP passes when the filter is off.
        assert!(!filter.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));
        // LAN is allowed through when block_private is off.
        assert!(!filter.is_blocked(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn test_hit_counting() {
        let mut filter = IpFilter::new(true, false);
        filter.mark_ranges_ready();
        filter.add_range(
            Ipv4Addr::new(1, 0, 0, 0),
            Ipv4Addr::new(1, 0, 0, 255),
            "test range".to_string(),
        );
        filter.is_blocked(Ipv4Addr::new(1, 0, 0, 1));
        filter.is_blocked(Ipv4Addr::new(1, 0, 0, 2));
        filter.is_blocked(Ipv4Addr::new(1, 0, 0, 3));
        let stats = filter.get_stats();
        assert_eq!(stats.total_hits, 3);
        assert_eq!(stats.entries[0].hits, 3);
        assert_eq!(stats.entries[0].description, "test range");
    }

    #[test]
    fn test_remove_range() {
        let mut filter = IpFilter::new(true, false);
        filter.add_range(
            Ipv4Addr::new(1, 0, 0, 0),
            Ipv4Addr::new(1, 0, 0, 255),
            String::new(),
        );
        assert_eq!(filter.range_count(), 1);
        assert!(filter.remove_range(Ipv4Addr::new(1, 0, 0, 0), Ipv4Addr::new(1, 0, 0, 255)).is_some());
        assert_eq!(filter.range_count(), 0);
    }

    fn blocked(filter: &IpFilter) -> Vec<(u32, u32, &str)> {
        filter
            .blocked_ranges
            .iter()
            .map(|r| (r.start, r.end, r.description.as_str()))
            .collect()
    }

    #[test]
    fn ranges_added_together_merge_as_they_do_one_by_one() {
        let mut filter = IpFilter::new(true, false);
        filter.add_ranges([
            (50, 60, "c".to_string()),
            (10, 20, String::new()),
            (21, 30, "b".to_string()),
            (15, 18, "inside".to_string()),
            (9, 1, "inverted".to_string()),
            (u32::MAX - 1, u32::MAX, "last".to_string()),
            (u32::MAX, u32::MAX, String::new()),
        ]);
        assert_eq!(
            blocked(&filter),
            [(10, 30, "inside"), (50, 60, "c"), (u32::MAX - 1, u32::MAX, "last")]
        );
    }

    #[test]
    fn ranges_removed_together_leave_only_what_lies_outside_them() {
        let mut filter = IpFilter::new(true, false);
        filter.add_ranges([
            (0, 5, "low".to_string()),
            (10, 100, "wide".to_string()),
            (200, 210, "gone".to_string()),
            (300, u32::MAX, "high".to_string()),
        ]);
        filter.remove_all_within([
            (60, 70),
            (20, 30),
            (25, 40),
            (195, 220),
            (400, u32::MAX),
            (0, 0),
            (9, 1),
        ]);
        assert_eq!(
            blocked(&filter),
            [
                (1, 5, "low"),
                (10, 19, "wide"),
                (41, 59, "wide"),
                (71, 100, "wide"),
                (300, 399, "high"),
            ]
        );
    }

    fn parse_block(line: &str) -> IpRange {
        match parse_ipfilter_line(line) {
            Some(ParsedIpFilterLine::Block(range)) => range,
            other => panic!("expected block row, got {other:?}"),
        }
    }

    #[test]
    fn a_range_without_a_description_still_has_none_once_saved_and_read() {
        let mut filter = IpFilter::new(true, false);
        filter.add_ranges([(1, 2, String::new())]);
        let saved = String::from_utf8(filter.canonical_dat_bytes()).unwrap();
        assert_eq!(parse_block(saved.trim()).description, "");
    }

    #[test]
    fn test_parse_ipfilter_dat_format() {
        // Standard emule ipfilter.dat format
        let line1 = "1.0.0.0 - 1.0.0.255 , 000 , Test Range";
        let r1 = parse_block(line1);
        assert_eq!(r1.start, u32::from(Ipv4Addr::new(1, 0, 0, 0)));
        assert_eq!(r1.end, u32::from(Ipv4Addr::new(1, 0, 0, 255)));
        assert_eq!(r1.description, "Test Range");

        // With leading zeros (common in ipfilter.dat files)
        let line2 = "003.000.000.000 - 003.255.255.255 , 000 , IANA-ARIN";
        let r2 = parse_block(line2);
        assert_eq!(r2.start, u32::from(Ipv4Addr::new(3, 0, 0, 0)));
        assert_eq!(r2.end, u32::from(Ipv4Addr::new(3, 255, 255, 255)));
        assert_eq!(r2.description, "IANA-ARIN");

        // Without leading zeros (should always work)
        let line3 = "3.0.0.0 - 3.255.255.255 , 000 , IANA-ARIN";
        let r3 = parse_ipfilter_line(line3);
        assert!(
            matches!(r3, Some(ParsedIpFilterLine::Block(_))),
            "Failed to parse ipfilter.dat line without leading zeros"
        );

        // Access level boundary: eMule blocks `level < 127`, permits `>= 127`.
        assert!(
            matches!(
                parse_ipfilter_line("1.0.0.0 - 1.0.0.255 , 128 , Allowed"),
                Some(ParsedIpFilterLine::Permit(_))
            ),
            "Level 128 is a permit row"
        );
        assert!(
            matches!(
                parse_ipfilter_line("1.0.0.0 - 1.0.0.255 , 127 , Allowed"),
                Some(ParsedIpFilterLine::Permit(_))
            ),
            "Level 127 is permitted in eMule and must be kept as a permit"
        );
        assert!(
            matches!(
                parse_ipfilter_line("1.0.0.0 - 1.0.0.255 , 126 , Blocked"),
                Some(ParsedIpFilterLine::Block(_))
            ),
            "Level 126 is below the filter level and must be kept"
        );

        // Single-host entry (no dash) is treated as a /32.
        let host = parse_block("1.2.3.4 , 0 , Single host");
        assert_eq!(host.start, u32::from(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(host.end, u32::from(Ipv4Addr::new(1, 2, 3, 4)));

        // P2P format
        let p2p = "Test Range:1.0.0.0-1.0.0.255";
        let rp = parse_p2p_line(p2p);
        assert!(rp.is_some(), "Failed to parse P2P line");
    }

    #[test]
    fn test_snapshot_hit_accounting() {
        // Range hits and special/bogus hits must land in separate buckets so
        // the stats UI doesn't report private/bogus blocks as range matches.
        let mut filter = IpFilter::new(true, true);
        filter.mark_ranges_ready();
        filter.add_range(
            Ipv4Addr::new(5, 0, 0, 0),
            Ipv4Addr::new(5, 0, 0, 255),
            "range".to_string(),
        );
        let shared = filter.create_shared_snapshot();
        {
            let snap = shared.read().unwrap();
            assert!(snap.is_blocked(Ipv4Addr::new(5, 0, 0, 1))); // range hit
            assert!(snap.is_blocked(Ipv4Addr::new(192, 168, 0, 1))); // LAN (gated) hit
            assert!(snap.is_blocked(Ipv4Addr::new(240, 0, 0, 1))); // bogus hit
            assert!(!snap.is_blocked(Ipv4Addr::new(8, 8, 8, 8))); // public, allowed
            assert_eq!(snap.hit_counter.load(Ordering::Relaxed), 1);
            assert_eq!(snap.special_hit_counter.load(Ordering::Relaxed), 2);
        }
        filter.collect_shared_hits(&shared);
        let stats = filter.get_stats();
        // 1 range hit + 2 special hits, none double-counted.
        assert_eq!(stats.total_hits, 3);
        assert_eq!(
            stats.entries[0].hits, 1,
            "shared range hits must show in the Hits column"
        );
    }

    #[test]
    fn test_readonly_hit_counting_attributes_per_range() {
        let mut filter = IpFilter::new(true, false);
        filter.mark_ranges_ready();
        filter.add_range(
            Ipv4Addr::new(1, 0, 0, 0),
            Ipv4Addr::new(1, 0, 0, 255),
            "test range".to_string(),
        );
        assert!(filter.is_blocked_readonly(Ipv4Addr::new(1, 0, 0, 1)));
        assert!(filter.is_blocked_readonly(Ipv4Addr::new(1, 0, 0, 2)));
        let stats = filter.get_stats();
        assert_eq!(stats.total_hits, 2);
        assert_eq!(stats.entries[0].hits, 2);
    }

    #[test]
    fn test_enabled_fail_closed_until_ranges_ready() {
        let mut filter = IpFilter::new(true, false);
        assert!(!filter.ranges_ready());
        // Public IP must be blocked while the deferred load has not finished.
        assert!(filter.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(filter.is_blocked_readonly(Ipv4Addr::new(1, 1, 1, 1)));

        filter.mark_ranges_ready();
        assert!(filter.ranges_ready());
        assert!(!filter.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));

        let snap = filter.create_shared_snapshot();
        let snap = snap.read().unwrap();
        assert!(snap.ranges_ready);
        assert!(!snap.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn test_kad_admission_skips_fail_closed_until_ranges_ready() {
        let mut filter = IpFilter::new(true, false);
        assert!(!filter.ranges_ready());
        // Peer gates still fail-closed…
        assert!(filter.is_blocked_readonly(Ipv4Addr::new(8, 8, 8, 8)));
        // Random public IPs wait until the filter file is applied.
        assert!(filter.is_blocked_readonly_for_kad(Ipv4Addr::new(8, 8, 8, 8)));
        // Hardcoded seeds must still get through or cold start never starts.
        let seed = Ipv4Addr::new(212, 63, 206, 35);
        assert!(!filter.is_blocked_readonly_for_kad(seed));
        let snap = filter.create_shared_snapshot();
        let snap = snap.read().unwrap();
        assert!(snap.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(snap.is_blocked_for_kad(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!snap.is_blocked_for_kad(seed));
        drop(snap);

        filter.mark_ranges_ready();
        // With an empty intentional list, KAD path still admits public IPs.
        assert!(!filter.is_blocked_readonly_for_kad(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn test_set_enabled_reopens_fail_closed_gate() {
        let mut filter = IpFilter::new(false, false);
        assert!(filter.ranges_ready());
        filter.set_enabled(true);
        assert!(!filter.ranges_ready());
        assert!(filter.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));
        filter.mark_ranges_ready();
        assert!(!filter.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));
        filter.set_enabled(false);
        assert!(filter.ranges_ready());
    }

    fn unique_temp_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "ember_ipfilter_test_{}_{}_{name}",
            std::process::id(),
            nanos,
        ))
    }

    #[test]
    fn test_load_from_file_fully_replaces_old_ranges() {
        // The core guarantee behind "downloading a fresh filter removes the
        // old one": reloading from a new file must not merge with whatever
        // was already in memory, whether that's a previous download or a
        // manually-added range.
        let path = unique_temp_path("replace.dat");
        std::fs::write(&path, "1.0.0.0 - 1.0.0.255 , 000 , First List\n")
            .expect("write first ipfilter.dat");

        let mut filter = IpFilter::new(true, false);
        assert_eq!(filter.load_from_file(&path), Some(1));
        assert!(filter.is_blocked(Ipv4Addr::new(1, 0, 0, 1)));

        filter.add_range(
            Ipv4Addr::new(9, 9, 9, 0),
            Ipv4Addr::new(9, 9, 9, 255),
            "manual".to_string(),
        );
        assert_eq!(filter.range_count(), 2);

        std::fs::write(&path, "2.0.0.0 - 2.0.0.255 , 000 , Second List\n")
            .expect("write second ipfilter.dat");
        assert_eq!(filter.load_from_file(&path), Some(1));

        assert_eq!(
            filter.range_count(),
            1,
            "old ranges must not survive a fresh load"
        );
        assert!(
            !filter.is_blocked(Ipv4Addr::new(1, 0, 0, 1)),
            "stale range from the first file must be gone"
        );
        assert!(
            !filter.is_blocked(Ipv4Addr::new(9, 9, 9, 1)),
            "manually-added range must be gone after a fresh load"
        );
        assert!(
            filter.is_blocked(Ipv4Addr::new(2, 0, 0, 1)),
            "the fresh list's range must be active"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_load_from_file_tolerates_invalid_utf8_mid_file() {
        // `BufRead::lines()` hard-errors (and used to abort the whole parse)
        // on the first byte sequence that isn't valid UTF-8. A stray bad
        // byte partway through a large real-world ipfilter.dat must not
        // silently discard every range that came after it.
        let path = unique_temp_path("invalid_utf8.dat");
        let mut data = Vec::new();
        data.extend_from_slice(b"1.0.0.0 - 1.0.0.255 , 000 , Before\n");
        data.extend_from_slice(&[0xFF, 0xFE, b'\n']); // invalid UTF-8, own line
        data.extend_from_slice(b"2.0.0.0 - 2.0.0.255 , 000 , After\n");
        std::fs::write(&path, &data).expect("write ipfilter.dat with invalid utf8");

        let mut filter = IpFilter::new(true, false);
        assert_eq!(filter.load_from_file(&path), Some(2));
        assert!(filter.is_blocked(Ipv4Addr::new(1, 0, 0, 1)));
        assert!(
            filter.is_blocked(Ipv4Addr::new(2, 0, 0, 1)),
            "ranges after an invalid-UTF8 line must still load"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_load_from_file_missing_file_keeps_existing_ranges() {
        let mut filter = IpFilter::new(true, false);
        filter.add_range(
            Ipv4Addr::new(1, 0, 0, 0),
            Ipv4Addr::new(1, 0, 0, 255),
            "keep me".to_string(),
        );

        let missing = unique_temp_path("does-not-exist.dat");
        assert_eq!(filter.load_from_file(&missing), None);

        // A failed read must never wipe out a working filter — "fail
        // closed", not fail open — so a bad download/import path can't
        // silently drop protection.
        assert_eq!(filter.range_count(), 1);
        assert!(filter.is_blocked(Ipv4Addr::new(1, 0, 0, 1)));
    }

    #[test]
    fn test_load_from_file_corrupt_p2b_keeps_existing_ranges() {
        let mut filter = IpFilter::new(true, false);
        filter.add_range(
            Ipv4Addr::new(1, 0, 0, 0),
            Ipv4Addr::new(1, 0, 0, 255),
            "keep me".to_string(),
        );

        let path = unique_temp_path("corrupt.p2b");
        std::fs::write(&path, b"not a p2b file").expect("write corrupt p2b");
        assert_eq!(filter.load_from_file(&path), None);
        assert_eq!(
            filter.range_count(),
            1,
            "a corrupt binary header must not clear the existing filter"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_count_valid_entries_dat_format() {
        let data = b"# comment\n1.0.0.0 - 1.0.0.255 , 000 , Blocked\n1.2.3.4 , 0 , Single host\n";
        assert_eq!(count_valid_entries(data, "dat"), 2);
    }

    #[test]
    fn test_count_valid_entries_rejects_garbage() {
        // An HTML error page (or any content with no parseable lines) from a
        // dead mirror must count as zero — this is what lets the download
        // commands refuse to overwrite a working filter with garbage.
        let html = b"<!DOCTYPE html>\n<html><body>404 Not Found</body></html>\n";
        assert_eq!(count_valid_entries(html, "dat"), 0);
        assert_eq!(count_valid_entries(b"", "dat"), 0);
    }

    #[test]
    fn preflight_rejects_entries_the_loader_drops_for_line_length() {
        let mut data = b"1.2.3.4 - 1.2.3.4 , 0 , ".to_vec();
        data.extend(vec![b'x'; MAX_TEXT_FILTER_LINE_BYTES]);
        data.push(b'\n');

        // This text is syntactically a valid range, but the streaming loader
        // drops it because the raw line exceeds its 8 KiB cap. Preflight must
        // make the identical decision so a live filter cannot be replaced by
        // an empty one.
        assert_eq!(count_valid_entries(&data, "dat"), 0);

        data.extend_from_slice(b"8.8.8.8 - 8.8.8.8 , 0 , valid\n");
        assert_eq!(count_valid_entries(&data, "dat"), 1);
    }

    #[test]
    fn test_count_valid_entries_p2p_format() {
        let data = b"Some List:1.0.0.0-1.0.0.255\nAnother:2.0.0.0-2.255.255.255\n";
        assert_eq!(count_valid_entries(data, "p2p"), 2);
    }

    #[test]
    fn test_count_valid_entries_p2b_format() {
        // Build a minimal valid .p2b (v1) buffer by hand, mirroring
        // `load_p2b_file`'s expected layout: magic + version, then a
        // NUL-terminated description followed by 4-byte start/end (BE).
        let mut data = Vec::new();
        data.extend_from_slice(b"\xff\xff\xff\xffP2B");
        data.push(1);
        data.extend_from_slice(b"desc\0");
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&10u32.to_be_bytes());
        assert_eq!(count_valid_entries(&data, "p2b"), 1);
        assert_eq!(count_valid_entries(b"not a p2b file", "p2b"), 0);
    }

    #[test]
    fn canonical_dat_bytes_preserve_p2b_ranges_across_restart() {
        let source = unique_temp_path("source.p2b");
        let persisted = unique_temp_path("ipfilter.dat");
        let mut data = Vec::new();
        data.extend_from_slice(b"\xff\xff\xff\xffP2B");
        data.push(1);
        data.extend_from_slice(b"binary\0");
        data.extend_from_slice(&u32::from(Ipv4Addr::new(8, 8, 8, 0)).to_be_bytes());
        data.extend_from_slice(&u32::from(Ipv4Addr::new(8, 8, 8, 255)).to_be_bytes());
        std::fs::write(&source, data).unwrap();

        let mut imported = IpFilter::new(true, false);
        assert_eq!(imported.load_from_file(&source), Some(1));
        std::fs::write(&persisted, imported.canonical_dat_bytes()).unwrap();

        let mut restarted = IpFilter::new(true, false);
        assert_eq!(restarted.load_from_file(&persisted), Some(1));
        assert!(restarted.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));

        let _ = std::fs::remove_file(source);
        let _ = std::fs::remove_file(persisted);
    }

    #[test]
    fn parse_ip_lenient_rejects_empty_octets() {
        assert!(
            parse_ipfilter_line("1..3.4 - 1.0.3.4 , 0 , bad").is_none(),
            "empty octets must not collapse to 0"
        );
        assert!(parse_ip_lenient("1..3.4").is_none());
        assert!(parse_ip_lenient("1.2.3").is_none());
        assert_eq!(
            parse_ip_lenient("003.000.000.001"),
            Some(Ipv4Addr::new(3, 0, 0, 1))
        );
    }

    #[test]
    fn permit_rows_survive_canonical_rewrite() {
        let path = unique_temp_path("permit.dat");
        std::fs::write(
            &path,
            "1.0.0.0 - 1.0.0.255 , 000 , Blocked\n\
             8.8.8.8 - 8.8.8.8 , 127 , Google DNS\n",
        )
        .unwrap();

        let mut filter = IpFilter::new(true, false);
        assert_eq!(filter.load_from_file(&path), Some(1));
        assert!(filter.is_blocked(Ipv4Addr::new(1, 0, 0, 1)));
        assert!(!filter.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));

        let rewritten = unique_temp_path("permit-rewritten.dat");
        std::fs::write(&rewritten, filter.canonical_dat_bytes()).unwrap();
        let text = std::fs::read_to_string(&rewritten).unwrap();
        assert!(text.contains("127"), "permit level must be written back");

        let mut reloaded = IpFilter::new(true, false);
        assert_eq!(reloaded.load_from_file(&rewritten), Some(1));
        assert!(reloaded.is_blocked(Ipv4Addr::new(1, 0, 0, 1)));
        assert!(!reloaded.is_blocked(Ipv4Addr::new(8, 8, 8, 8)));
        let again = String::from_utf8(reloaded.canonical_dat_bytes()).unwrap();
        assert!(again.contains("127"));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&rewritten);
    }

    /// Descriptions make way for the size limit; ranges and access levels do
    /// not, and neither do the user's edits, which go by range.
    #[test]
    fn a_list_is_fitted_by_its_descriptions_alone() {
        let list = "# a comment\n\
             1.0.0.0 - 1.0.0.255 , 000 , A fairly long description, with a comma\n\
             003.000.000.000 - 003.000.000.255 , 100 , Short\r\n\
             8.8.8.8 - 8.8.8.8 , 300 , A permitted range\n\
             P2P: a list: 映映映映映映映映:5.0.0.0-5.0.0.255\n\
             1.0.0.128 - 1.0.1.255 , 000 ,\n";
        let ranges = |data: &[u8]| -> Vec<(u32, u32, u32)> {
            text_rows(data).map(|r| (r.start, r.end, r.access_level)).collect()
        };
        let expected = ranges(list.as_bytes());
        assert_eq!(expected.len(), 5);
        let bare = with_descriptions_to_fit(list.as_bytes(), usize::MAX)
            .map(|whole| whole.len() - text_rows(list.as_bytes()).map(|r| r.description.len()).sum::<usize>())
            .unwrap();
        let mut last = 0;
        for max in bare..bare + 120 {
            let fitted = with_descriptions_to_fit(list.as_bytes(), max).unwrap();
            assert!(fitted.len() <= max);
            assert_eq!(ranges(&fitted), expected, "{}", String::from_utf8_lossy(&fitted));
            last = last.max(fitted.len());
        }
        assert!(last > bare, "descriptions are kept as far as they fit");
        assert!(with_descriptions_to_fit(list.as_bytes(), bare - 1).is_none(), "never at a range's cost");
        assert!(with_descriptions_to_fit(b"<html>not a list</html>\n", 1000).is_none());
        assert!(matches!(
            fit_for_older_versions(list.as_bytes()),
            std::borrow::Cow::Borrowed(same) if same == list.as_bytes()
        ));

        let load = |name: &str, data: &[u8]| {
            let path = unique_temp_path(name);
            std::fs::write(&path, data).unwrap();
            let mut filter = IpFilter::new(true, false);
            let count = filter.load_from_file(&path);
            let _ = std::fs::remove_file(&path);
            let mut edits = crate::storage::ipfilter_edits::IpFilterEdits::default();
            let row = [Ipv4Addr::new(3, 0, 0, 0), Ipv4Addr::new(3, 0, 0, 255)].map(u32::from);
            edits.record_remove(row[0], row[1], String::new());
            edits.record_add(
                u32::from(Ipv4Addr::new(9, 0, 0, 0)),
                u32::from(Ipv4Addr::new(9, 0, 0, 255)),
                "mine".into(),
            );
            edits.apply(&mut filter);
            let blocked: Vec<(u32, u32)> = filter.blocked_ranges.iter().map(|r| (r.start, r.end)).collect();
            (count, blocked, filter.permit_ranges.len())
        };
        let fitted = with_descriptions_to_fit(list.as_bytes(), bare).unwrap();
        let plain = load("whole.dat", list.as_bytes());
        assert_eq!(plain.0, Some(3));
        assert_eq!(load("fitted.dat", &fitted), plain, "loads and takes edits as the whole list does");
    }

    #[test]
    fn asking_about_an_address_agrees_with_blocking_it_and_counts_nothing() {
        let mut filter = IpFilter::new(true, true);
        assert!(filter.would_block(Ipv4Addr::new(8, 8, 8, 8)), "no list yet");
        for (start, end) in [((8, 0, 0, 0), (8, 0, 0, 255)), ((9, 0, 0, 0), (9, 0, 0, 0))] {
            let ip = |(a, b, c, d)| Ipv4Addr::new(a, b, c, d);
            filter.add_range(ip(start), ip(end), "x".into());
        }
        filter.mark_ranges_ready();
        let asked: Vec<bool> = [[7, 255, 255, 255], [8, 0, 0, 0], [8, 0, 0, 255], [8, 0, 1, 0], [9, 0, 0, 0], [9, 0, 0, 1], [192, 168, 1, 1]]
            .map(|octets| filter.would_block(Ipv4Addr::from(octets)))
            .into();
        assert_eq!(asked, [false, true, true, false, true, false, true]);
        assert_eq!(filter.get_stats().total_hits, 0);
        filter.set_enabled(false);
        assert!(!filter.would_block(Ipv4Addr::new(8, 0, 0, 0)));
    }

    #[test]
    fn a_list_is_judged_by_its_length_and_what_it_covers() {
        let shape = list_shape(
            b"1.0.0.0 - 1.255.255.255 , 0 , a\n1.5.0.0 - 2.255.255.255 , 0 , overlaps\n\
              3.0.0.0 - 3.255.255.255 , 0 , adjacent\n9.9.9.9 , 0 , one\n8.8.8.8 , 200 , allowed\n",
        );
        assert_eq!(shape.ranges, 2);
        assert!((shape.share - 3.0 / 256.0).abs() < 1e-6);
        assert_eq!(list_shape(b"0.0.0.0 - 255.255.255.255 , 0 , all\n"), ListShape { ranges: 1, share: 1.0 });

        let list = |ranges, share| ListShape { ranges, share };
        let usual = Some(list(60_000, 0.2));
        assert!(!implausible_list(list(59_000, 0.21), usual));
        assert!(!implausible_list(list(200_000, 0.24), usual), "a longer list is welcome");
        assert!(implausible_list(list(1, 0.0), usual), "all but empty");
        assert!(implausible_list(list(60_000, 0.45), usual), "suddenly twice as much");
        assert!(implausible_list(list(1, 1.0), None), "everyone, asked for or not");
        assert!(implausible_list(list(10, 0.01), None), "next to nothing, asked for or not");
        assert!(!implausible_list(list(20_000, 0.1), None), "a shorter one the user asked for");
        assert!(!implausible_list(list(60_000, 0.3), Some(list(0, 0.0))), "over an empty one");
        assert!(!implausible_list(list(60_000, 0.3), Some(list(1, 0.0))), "over a damaged one");
    }

    #[test]
    fn count_valid_entries_ignores_permit_rows() {
        let data = b"1.0.0.0 - 1.0.0.255 , 000 , Blocked\n8.8.8.8 - 8.8.8.8 , 127 , Permit\n";
        assert_eq!(count_valid_entries(data, "dat"), 1);
        assert_eq!(
            count_valid_entries(b"8.8.8.8 - 8.8.8.8 , 127 , Permit only\n", "dat"),
            0
        );
    }

    #[test]
    fn query_stats_pages_and_filters() {
        let mut filter = IpFilter::new(true, false);
        filter.mark_ranges_ready();
        filter.add_range(
            Ipv4Addr::new(1, 0, 0, 0),
            Ipv4Addr::new(1, 0, 0, 255),
            "alpha".to_string(),
        );
        filter.add_range(
            Ipv4Addr::new(2, 0, 0, 0),
            Ipv4Addr::new(2, 0, 0, 255),
            "beta".to_string(),
        );
        filter.add_range(
            Ipv4Addr::new(3, 0, 0, 0),
            Ipv4Addr::new(3, 0, 0, 255),
            "gamma".to_string(),
        );
        filter.is_blocked(Ipv4Addr::new(3, 0, 0, 1));
        filter.is_blocked(Ipv4Addr::new(3, 0, 0, 2));

        let page = filter.query_stats("", "hits", false, 0, 1);
        assert_eq!(page.matched_count, 3);
        assert_eq!(page.entries.len(), 1);
        assert_eq!(page.entries[0].description, "gamma");
        assert_eq!(page.range_count, 3);

        let search = filter.query_stats("beta", "range", true, 0, 256);
        assert_eq!(search.matched_count, 1);
        assert_eq!(search.entries[0].description, "beta");

        // An address inside a range, which shows it nowhere, and one in none.
        for query in ["2.0.0.77", "002.000.000.077", "2.0.0.0 - 2.0.0.255", "2.0.0.0 \u{2192} 2.0.0.255"] {
            let search = filter.query_stats(query, "range", true, 0, 256);
            assert_eq!(search.entries.iter().map(|e| e.description.as_str()).collect::<Vec<_>>(), ["beta"]);
        }
        assert_eq!(filter.query_stats("2.0.1.77", "range", true, 0, 256).matched_count, 0);

        // Further pages of a query keep to its first page's order until the
        // list changes.
        let second = |filter: &IpFilter| filter.query_stats("", "hits", false, 1, 1).entries[0].description.clone();
        filter.query_stats("", "hits", false, 0, 1);
        assert_eq!(second(&filter), "beta");
        for _ in 0..5 {
            filter.is_blocked(Ipv4Addr::new(1, 0, 0, 1));
        }
        assert_eq!(second(&filter), "beta", "no jumping about while scrolling");
        filter.add_range(Ipv4Addr::new(4, 0, 0, 0), Ipv4Addr::new(4, 0, 0, 1), "delta".into());
        assert_eq!(second(&filter), "gamma");
    }

    #[test]
    fn a_new_list_takes_over_the_hits_of_the_ranges_that_stay() {
        let ip = |a, d| Ipv4Addr::new(a, 0, 0, d);
        let mut old = IpFilter::new(true, false);
        for a in [1, 2, 3] {
            old.add_range(ip(a, 0), ip(a, 99), String::new());
        }
        old.mark_ranges_ready();
        for a in [1, 2, 2, 3, 3, 3] {
            assert!(old.is_blocked(ip(a, 5)));
        }
        let mut new = IpFilter::new(true, false);
        new.add_range(ip(1, 0), ip(1, 99), "same".into());
        new.add_range(ip(2, 0), ip(2, 200), "wider".into());
        new.add_range(ip(3, 0), ip(3, 50), "narrower".into());
        new.carry_range_hits_from(&old);
        let hits: Vec<u64> = new.get_stats().entries.iter().map(|e| e.hits).collect();
        assert_eq!(hits, [1, 2, 0]);
    }

    #[test]
    fn sniff_ipfilter_ext_prefers_p2b_magic() {
        let mut data = Vec::new();
        data.extend_from_slice(b"\xff\xff\xff\xffP2B");
        data.push(1);
        assert_eq!(sniff_ipfilter_ext(&data, "https://example.com/ipfilter.dat"), "p2b");
        assert_eq!(
            sniff_ipfilter_ext(b"1.0.0.0 - 1.0.0.255 , 0 , x\n", "https://x/list.p2p?dl=1"),
            "p2p"
        );
        assert_eq!(sniff_ipfilter_ext(b"not binary", "https://x/ipfilter.dat"), "dat");
        assert!(canonicalize_p2b_to_dat(&data).is_none());
        data.extend_from_slice(b"desc\0");
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&10u32.to_be_bytes());
        let dat = canonicalize_p2b_to_dat(&data).expect("p2b should canonicalize");
        assert!(String::from_utf8_lossy(&dat).contains("0.0.0.1"));
    }
}
