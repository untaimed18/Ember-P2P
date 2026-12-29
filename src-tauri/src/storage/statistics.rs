use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::database::Database;
use crate::bandwidth::limiter::BandwidthLimiter;

const MAX_RATE_HISTORY: usize = 300;

/// Ticks the displayed rate is taken over.
const RATE_WINDOW: usize = 10;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TransferStats {
    pub session_downloaded: u64,
    pub session_uploaded: u64,
    pub session_down_overhead: u64,
    pub session_up_overhead: u64,
    pub session_down_rate: f64,
    pub session_up_rate: f64,
    /// The highest `session_down_rate` / `session_up_rate` this session, of
    /// those taken over a full window of ticks.
    pub session_peak_down_rate: f64,
    pub session_peak_up_rate: f64,
    /// Passed on between friends who cannot reach each other. Not in
    /// `session_uploaded`.
    pub session_relayed: u64,
    pub session_completed_down: u32,
    pub session_completed_up: u32,
    pub session_start_time: i64,
    /// Seconds Ember has been running this session, sleep left out. Prefer
    /// this over `now - session_start_time`, which a clock change moves.
    pub session_elapsed_secs: u64,

    pub cum_downloaded: u64,
    pub cum_uploaded: u64,
    pub cum_relayed: u64,
    pub cum_down_overhead: u64,
    pub cum_up_overhead: u64,
    pub cum_conn_time: u64,
    pub cum_completed_down: u32,
    pub cum_completed_up: u32,
    pub stat_last_reset: i64,

    pub overhead_server: u64,
    pub overhead_kad: u64,
    pub overhead_source_exchange: u64,
    pub overhead_file_request: u64,
    /// Ember Peer Exchange (`OP_EMBER_SOURCEEXCHANGE`). Split from
    /// Source Exchange so classic SX and EPX can be read separately.
    pub overhead_epx: u64,
    /// Ember DHT application traffic: Noise-wrapped FIND/STORE/PING
    /// frames, handshake packets that exist to carry them, and
    /// Ember-native transport Ping/Pong on that same channel.
    pub overhead_ember_dht: u64,

    /// Payload rates over the last few minutes and the last hour, for the
    /// Statistics page's graph.
    #[serde(default)]
    pub rate_history: RateHistory,
}

/// Minutes of one-minute averages kept for the graph.
const MAX_MINUTE_HISTORY: usize = 60;

/// Recent transfer rates, oldest first. Each sample is `[down, up]` in bytes
/// per second.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct RateHistory {
    /// Unix seconds of the newest sample in `recent`.
    pub recent_end: i64,
    /// One sample a second by the clock, the last five minutes up to
    /// `recent_end`, starting later only while the session is younger.
    /// Seconds no tick covered (a sleep) are zeros.
    pub recent: Vec<[u64; 2]>,
    /// One average per completed minute, the last hour. Minutes the process
    /// did not see (a sleep) are zeros, so the axis stays true to the clock.
    pub minutes: Vec<[u64; 2]>,
    /// The average of the minute under way, or the current rate in its first
    /// seconds, when that would swing with every block.
    #[serde(default)]
    pub minute: [u64; 2],
}

/// The minute being averaged for [`RateHistory::minutes`].
#[derive(Debug, Default)]
struct MinuteAccumulator {
    minute: i64,
    down: u64,
    up: u64,
    /// Milliseconds the ticks folded in so far covered. Not whole seconds: a
    /// clock ticking every 1.01 s crosses a second boundary early now and then,
    /// and rounding each tick up made the hour view read a tenth too low.
    millis: u64,
}

impl MinuteAccumulator {
    /// The rate so far. Not for one that has covered no time.
    fn per_second(&self) -> [u64; 2] {
        let rate = |bytes: u64| (u128::from(bytes) * 1000 / u128::from(self.millis.max(1))) as u64;
        [rate(self.down), rate(self.up)]
    }

    /// [`Self::per_second`] once there is enough of it to mean something.
    fn average(&self) -> Option<[u64; 2]> {
        (self.millis >= 10_000).then(|| self.per_second())
    }
}

/// Lock-free counters that the ed2k upload / transfer / multi_source
/// tasks bump on every peer-to-peer Source Exchange packet they send
/// or receive (`OP_REQUESTSOURCES` / `OP_ANSWERSOURCES` and the
/// versioned SX2 variants). Ember `OP_EMBER_SOURCEEXCHANGE` is counted
/// on [`StatsManager::epx_counters`] instead. The network-loop's stats
/// tick swaps these out into `StatsManager::add_overhead` so the SX
/// bytes flow into `overhead_source_exchange` alongside server
/// source-asking traffic. Without this the SX category was effectively
/// zero for KAD/Ember-only sessions, even when the actual peer-to-peer
/// source-exchange protocol was very active.
#[derive(Debug, Default)]
pub struct SxOverheadCounters {
    pub upload_bytes: AtomicU64,
    pub download_bytes: AtomicU64,
}

impl SxOverheadCounters {
    pub fn record_upload(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.upload_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_download(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.download_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Take back `bytes` of a datagram just recorded that were file data, which
    /// the bandwidth limiter counts: a room file sent in blocks travels inside
    /// Ember DHT datagrams. Only for the task that drains these counters, so
    /// the bytes are still here.
    pub fn exclude_upload(&self, bytes: u64) {
        take_back(&self.upload_bytes, bytes);
    }

    /// [`Self::exclude_upload`] for a datagram received.
    pub fn exclude_download(&self, bytes: u64) {
        take_back(&self.download_bytes, bytes);
    }
}

fn take_back(counter: &AtomicU64, bytes: u64) {
    // `fetch_update` rather than its newer name: see `BandwidthLimiter::charge_upload`.
    #[allow(deprecated)]
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
        Some(held.saturating_sub(bytes))
    });
}

/// What every eD2K peer connection counts its file requests on. One for the
/// process rather than handed down to each session, because it is written in
/// the packet read and write helpers that all of them share.
pub fn peer_requests() -> &'static SharedSxOverheadCounters {
    static COUNTERS: std::sync::LazyLock<SharedSxOverheadCounters> =
        std::sync::LazyLock::new(Default::default);
    &COUNTERS
}

/// As [`peer_requests`], for the connection to the eD2K server.
pub fn server_session() -> &'static SharedSxOverheadCounters {
    static COUNTERS: std::sync::LazyLock<SharedSxOverheadCounters> =
        std::sync::LazyLock::new(Default::default);
    &COUNTERS
}

pub type SharedSxOverheadCounters = Arc<SxOverheadCounters>;

pub struct StatsManager {
    pub stats: TransferStats,
    down_rate_history: VecDeque<(i64, u64)>,
    up_rate_history: VecDeque<(i64, u64)>,
    /// The time each tick of the last few covered. See `windowed_rate`.
    tick_gaps: VecDeque<Duration>,
    minute_history: VecDeque<[u64; 2]>,
    minute_acc: MinuteAccumulator,
    last_down_snapshot: u64,
    last_up_snapshot: u64,
    pub session_down_counter: Arc<AtomicU64>,
    pub session_up_counter: Arc<AtomicU64>,
    pub sx_counters: SharedSxOverheadCounters,
    /// What peers and we ask each other about files, over TCP
    /// ([`peer_requests`]) and UDP.
    pub file_req_counters: SharedSxOverheadCounters,
    /// The TCP connection to the server ([`server_session`]).
    pub server_counters: SharedSxOverheadCounters,
    pub epx_counters: SharedSxOverheadCounters,
    pub ember_dht_counters: SharedSxOverheadCounters,
    pub kad_counters: SharedSxOverheadCounters,
    /// Time Ember has been running, up to `last_tick`. Added up tick by tick
    /// rather than read off one Instant: Windows' keeps counting through a
    /// sleep, which put whole nights into the all-time uptime.
    running: Duration,
    last_tick: Instant,
    /// Whether the saved totals have been read. Until they have, nothing is
    /// saved: the start date would become today's for good.
    loaded: bool,
}

/// A gap between ticks longer than this is the computer having slept, not a
/// late tick, and is left out of the running time.
const SLEEP_GAP: Duration = Duration::from_secs(60);

/// Whether `Instant` runs on while the computer sleeps, as on Windows. There a
/// clock well ahead of it was set, not slept through. Linux's stands still, so
/// the two look alike and are taken for a sleep.
const INSTANT_COUNTS_SLEEP: bool = cfg!(windows);

/// How far ahead the clock has to jump, in seconds, to have been set.
const CLOCK_SET: i64 = 30;

/// `gap` as time Ember was running for.
fn awake(gap: Duration) -> Duration {
    if gap > SLEEP_GAP { Duration::ZERO } else { gap }
}

impl StatsManager {
    pub fn new() -> Self {
        let now = chrono::Utc::now().timestamp();
        Self {
            stats: TransferStats {
                session_start_time: now,
                stat_last_reset: now,
                ..Default::default()
            },
            down_rate_history: VecDeque::with_capacity(MAX_RATE_HISTORY),
            up_rate_history: VecDeque::with_capacity(MAX_RATE_HISTORY),
            tick_gaps: VecDeque::with_capacity(RATE_WINDOW),
            minute_history: VecDeque::with_capacity(MAX_MINUTE_HISTORY),
            minute_acc: MinuteAccumulator::default(),
            last_down_snapshot: 0,
            last_up_snapshot: 0,
            session_down_counter: Arc::new(AtomicU64::new(0)),
            session_up_counter: Arc::new(AtomicU64::new(0)),
            sx_counters: Arc::new(SxOverheadCounters::default()),
            file_req_counters: Arc::new(SxOverheadCounters::default()),
            epx_counters: Arc::new(SxOverheadCounters::default()),
            ember_dht_counters: Arc::new(SxOverheadCounters::default()),
            server_counters: Arc::new(SxOverheadCounters::default()),
            kad_counters: Arc::new(SxOverheadCounters::default()),
            running: Duration::ZERO,
            last_tick: Instant::now(),
            loaded: false,
        }
    }

    /// Drain the lock-free byte counters into `add_overhead` so the bytes show
    /// up under the matching rows on the Statistics page. Call from the network
    /// loop's periodic stats tick (same cadence as `refresh_rate`) so
    /// the UI sees fresh totals without burdening every send/recv site
    /// with a Mutex.
    fn drain_sx_counters(&mut self) {
        let counters = [
            (OverheadCategory::Server, self.server_counters.clone()),
            (OverheadCategory::Kad, self.kad_counters.clone()),
            (OverheadCategory::SourceExchange, self.sx_counters.clone()),
            (OverheadCategory::FileRequest, self.file_req_counters.clone()),
            (OverheadCategory::Epx, self.epx_counters.clone()),
            (OverheadCategory::EmberDht, self.ember_dht_counters.clone()),
        ];
        for (category, counters) in counters {
            let up = counters.upload_bytes.swap(0, Ordering::Relaxed);
            let down = counters.download_bytes.swap(0, Ordering::Relaxed);
            self.add_overhead(category, OverheadDirection::Upload, up);
            self.add_overhead(category, OverheadDirection::Download, down);
        }
    }

    pub fn load_cumulative(&mut self, db: &Database) {
        match db.load_statistics() {
            Err(e) => tracing::warn!("Failed to load cumulative statistics: {e}"),
            Ok(rows) => {
                self.loaded = true;
                for (key, value) in rows {
                    match key.as_str() {
                        "cum_downloaded" => self.stats.cum_downloaded = value.max(0) as u64,
                        "cum_uploaded" => self.stats.cum_uploaded = value.max(0) as u64,
                        "cum_relayed" => self.stats.cum_relayed = value.max(0) as u64,
                        "cum_down_overhead" => self.stats.cum_down_overhead = value.max(0) as u64,
                        "cum_up_overhead" => self.stats.cum_up_overhead = value.max(0) as u64,
                        "cum_conn_time" => self.stats.cum_conn_time = value.max(0) as u64,
                        "cum_completed_down" => {
                            self.stats.cum_completed_down = value.max(0).min(u32::MAX as i64) as u32
                        }
                        "cum_completed_up" => {
                            self.stats.cum_completed_up = value.max(0).min(u32::MAX as i64) as u32
                        }
                        "stat_last_reset" => self.stats.stat_last_reset = value,
                        _ => {}
                    }
                }
            }
        }
    }

    /// What to save now. Reads the saved totals first if that failed earlier,
    /// and is empty while it still does.
    pub fn save_pairs(&mut self, db: &Database) -> Vec<(&'static str, i64)> {
        if !self.loaded {
            self.load_cumulative(db);
        }
        if self.loaded { self.cumulative_save_pairs() } else { Vec::new() }
    }

    fn cumulative_save_pairs(&self) -> Vec<(&'static str, i64)> {
        let safe_add = |a: u64, b: u64| -> i64 {
            let sum = a.saturating_add(b);
            if sum > i64::MAX as u64 {
                i64::MAX
            } else {
                sum as i64
            }
        };
        let safe_add32 = |a: u32, b: u32| -> i64 { (a as i64).saturating_add(b as i64) };
        vec![
            (
                "cum_downloaded",
                safe_add(self.stats.cum_downloaded, self.stats.session_downloaded),
            ),
            (
                "cum_uploaded",
                safe_add(self.stats.cum_uploaded, self.stats.session_uploaded),
            ),
            (
                "cum_relayed",
                safe_add(self.stats.cum_relayed, self.stats.session_relayed),
            ),
            (
                "cum_down_overhead",
                safe_add(
                    self.stats.cum_down_overhead,
                    self.stats.session_down_overhead,
                ),
            ),
            (
                "cum_up_overhead",
                safe_add(self.stats.cum_up_overhead, self.stats.session_up_overhead),
            ),
            (
                "cum_conn_time",
                safe_add(self.stats.cum_conn_time, self.running_time().as_secs()),
            ),
            (
                "cum_completed_down",
                safe_add32(
                    self.stats.cum_completed_down,
                    self.stats.session_completed_down,
                ),
            ),
            (
                "cum_completed_up",
                safe_add32(self.stats.cum_completed_up, self.stats.session_completed_up),
            ),
            ("stat_last_reset", self.stats.stat_last_reset),
        ]
    }

    /// Take in what the limiter and the overhead counters have counted so far.
    pub fn read_counters(&mut self, limiter: &BandwidthLimiter) {
        self.session_down_counter.store(limiter.total_downloaded(), Ordering::Relaxed);
        // File data of our own: what was relayed for friends has its own line,
        // and protocol traffic is overhead.
        self.session_up_counter.store(limiter.uploaded_data(), Ordering::Relaxed);
        self.stats.session_downloaded = limiter.total_downloaded();
        self.stats.session_uploaded = limiter.uploaded_data();
        self.stats.session_relayed = limiter.relayed();
        self.drain_sx_counters();
    }

    /// The once-a-second tick: [`Self::record_rate_after`] at the present time.
    pub fn record_rate(&mut self) {
        let tick = Instant::now();
        let gap = tick.saturating_duration_since(self.last_tick);
        self.last_tick = tick;
        self.running += awake(gap);
        self.record_rate_after(chrono::Utc::now().timestamp(), gap);
    }

    /// Snapshot the session byte counters and recompute the smoothed
    /// download/upload rates. `now` is the unix time in seconds and `gap` the
    /// time since the previous tick, both passed in so the rate math can be
    /// tested.
    fn record_rate_after(&mut self, now: i64, gap: Duration) {
        let down = self.session_down_counter.load(Ordering::Relaxed);
        let up = self.session_up_counter.load(Ordering::Relaxed);

        self.stats.session_downloaded = down;
        self.stats.session_uploaded = up;

        let down_delta = down.saturating_sub(self.last_down_snapshot);
        let up_delta = up.saturating_sub(self.last_up_snapshot);

        self.last_down_snapshot = down;
        self.last_up_snapshot = up;

        // After the clock steps back the history's newer ticks lie ahead of
        // `now`, where the graph cannot place them; after it is set forward
        // they lie too far behind, and the graph would show a gap that never
        // was. Shift them to end where the time since says.
        let mut clock_set = false;
        let since = i64::try_from(gap.as_secs()).unwrap_or(i64::MAX).max(1);
        if let Some(&(newest, _)) = self.down_rate_history.back() {
            let ahead = now.saturating_sub(newest).saturating_sub(since);
            clock_set = now < newest || (INSTANT_COUNTS_SLEEP && ahead > CLOCK_SET);
            if clock_set {
                let shift = now.saturating_sub(since).saturating_sub(newest);
                for (at, _) in self
                    .down_rate_history
                    .iter_mut()
                    .chain(self.up_rate_history.iter_mut())
                {
                    *at = at.saturating_add(shift);
                }
            }
        }

        self.down_rate_history.push_back((now, down_delta));
        self.up_rate_history.push_back((now, up_delta));
        if self.down_rate_history.len() > MAX_RATE_HISTORY {
            self.down_rate_history.pop_front();
        }
        if self.up_rate_history.len() > MAX_RATE_HISTORY {
            self.up_rate_history.pop_front();
        }

        self.tick_gaps.push_back(gap);
        if self.tick_gaps.len() > RATE_WINDOW {
            self.tick_gaps.pop_front();
        }

        self.stats.session_down_rate = Self::windowed_rate(&self.down_rate_history, &self.tick_gaps);
        self.stats.session_up_rate = Self::windowed_rate(&self.up_rate_history, &self.tick_gaps);
        // Only over a whole window, which one with a sleep in it is not: a
        // peak is kept for good, and over a tick or two one burst would set it.
        if self.tick_gaps.len() == RATE_WINDOW && self.tick_gaps.iter().all(|gap| *gap <= SLEEP_GAP) {
            let stats = &mut self.stats;
            stats.session_peak_down_rate = stats.session_peak_down_rate.max(stats.session_down_rate);
            stats.session_peak_up_rate = stats.session_peak_up_rate.max(stats.session_up_rate);
        }

        let last_tick = clock_set.then(|| now.saturating_sub(since));
        self.fold_into_minutes(now, gap, last_tick, down_delta, up_delta);
        self.stats.rate_history = RateHistory {
            recent_end: now,
            recent: Self::recent_series(&self.down_rate_history, &self.up_rate_history, now),
            minutes: self.minute_history.iter().copied().collect(),
            minute: self.minute_acc.average().unwrap_or([
                self.stats.session_down_rate as u64,
                self.stats.session_up_rate as u64,
            ]),
        };
    }

    /// The last five minutes to `now`, one slot a second by the clock. A tick's
    /// bytes are spread over the seconds since the tick before it, so a late
    /// tick is no spike, and seconds no tick covered (a sleep) are zeros, so
    /// what came before a sleep is not drawn as the last five minutes.
    fn recent_series(
        down: &VecDeque<(i64, u64)>,
        up: &VecDeque<(i64, u64)>,
        now: i64,
    ) -> Vec<[u64; 2]> {
        let Some(&(first, _)) = down.front() else {
            return Vec::new();
        };
        let start = first.max(now - MAX_RATE_HISTORY as i64 + 1).min(now);
        let mut series = vec![[0u64; 2]; (now - start + 1) as usize];
        let mut previous: Option<i64> = None;
        for (&(at, down), &(_, up)) in down.iter().zip(up.iter()) {
            // The seconds after the previous tick up to this one; a clock that
            // stepped back leaves just this tick's own second.
            let from = previous.map_or(at, |p| p.saturating_add(1).min(at));
            previous = Some(at);
            let seconds = (at - from + 1) as u64;
            let share = [down / seconds, up / seconds];
            for second in from.max(start)..=at.min(now) {
                let slot = &mut series[(second - start) as usize];
                slot[0] = slot[0].saturating_add(share[0]);
                slot[1] = slot[1].saturating_add(share[1]);
            }
        }
        series
    }

    /// Add one tick's bytes to the minute being averaged, closing it — and any
    /// minutes skipped since, as zeros — once the clock has moved past it.
    /// `gap` is the time since the previous tick, so a minute with a
    /// stall averages its bytes over the time that passed, not the ticks.
    /// `last_tick` is when that was by a clock that has been set since.
    fn fold_into_minutes(&mut self, now: i64, gap: Duration, last_tick: Option<i64>, down: u64, up: u64) {
        let minute = now.div_euclid(60);
        let acc = &mut self.minute_acc;
        if acc.millis > 0 && minute != acc.minute {
            self.minute_history.push_back(acc.per_second());
            // Those the clock was set over were not skipped, only those slept
            // through.
            let last = last_tick.map_or(acc.minute, |at| at.div_euclid(60));
            let skipped = minute.saturating_sub(last).saturating_sub(1).clamp(0, MAX_MINUTE_HISTORY as i64);
            for _ in 0..skipped {
                self.minute_history.push_back([0, 0]);
            }
            while self.minute_history.len() > MAX_MINUTE_HISTORY {
                self.minute_history.pop_front();
            }
            *acc = MinuteAccumulator::default();
        }
        // Only this minute's share of a long gap, in time and in bytes: the
        // rest belongs to minutes already closed (as zeros, after a sleep).
        let covered = u64::try_from(gap.as_millis()).unwrap_or(u64::MAX).max(1);
        let into_minute = (now - minute * 60 + 1) as u64 * 1000;
        let millis = covered.min(into_minute);
        let share =
            |bytes: u64| (u128::from(bytes) * u128::from(millis) / u128::from(covered)) as u64;
        acc.minute = minute;
        acc.down = acc.down.saturating_add(share(down));
        acc.up = acc.up.saturating_add(share(up));
        acc.millis += millis;
    }

    /// Moving-average rate (bytes/sec) over the most recent ticks: what they
    /// moved, over the time they really covered (`gaps`) rather than the whole
    /// seconds they are stamped with, which a late tick can halve.
    ///
    /// Leaves out the oldest tick of the window, and with it the first of the
    /// session, whose bytes were moved before anything was being timed. Goes
    /// back no further than a sleep: spread over it, the speeds read next to
    /// nothing for ten seconds after waking.
    fn windowed_rate(history: &VecDeque<(i64, u64)>, gaps: &VecDeque<Duration>) -> f64 {
        if history.len() == 1 {
            return history[0].1 as f64;
        }
        let window = (RATE_WINDOW - 1).min(history.len().saturating_sub(1));
        let (bytes, time) = history
            .iter()
            .rev()
            .zip(gaps.iter().rev())
            .take(window)
            .take_while(|(_, gap)| **gap <= SLEEP_GAP)
            .fold((0u64, Duration::ZERO), |(bytes, time), ((_, moved), gap)| {
                (bytes.saturating_add(*moved), time + *gap)
            });
        if time.is_zero() { 0.0 } else { bytes as f64 / time.as_secs_f64() }
    }

    pub fn add_overhead(
        &mut self,
        category: OverheadCategory,
        direction: OverheadDirection,
        bytes: u64,
    ) {
        match direction {
            OverheadDirection::Download => {
                self.stats.session_down_overhead =
                    self.stats.session_down_overhead.saturating_add(bytes)
            }
            OverheadDirection::Upload => {
                self.stats.session_up_overhead =
                    self.stats.session_up_overhead.saturating_add(bytes)
            }
        }
        match category {
            OverheadCategory::Kad => {
                self.stats.overhead_kad = self.stats.overhead_kad.saturating_add(bytes)
            }
            OverheadCategory::FileRequest => {
                self.stats.overhead_file_request =
                    self.stats.overhead_file_request.saturating_add(bytes)
            }
            OverheadCategory::Server => {
                self.stats.overhead_server = self.stats.overhead_server.saturating_add(bytes)
            }
            OverheadCategory::SourceExchange => {
                self.stats.overhead_source_exchange =
                    self.stats.overhead_source_exchange.saturating_add(bytes)
            }
            OverheadCategory::Epx => {
                self.stats.overhead_epx = self.stats.overhead_epx.saturating_add(bytes)
            }
            OverheadCategory::EmberDht => {
                self.stats.overhead_ember_dht = self.stats.overhead_ember_dht.saturating_add(bytes)
            }
        }
    }

    pub fn record_completed_download(&mut self) {
        self.stats.session_completed_down = self.stats.session_completed_down.saturating_add(1);
    }

    /// Count a fully completed upload (peer received the entire file this
    /// session). Partial upload sessions must not call this — they still
    /// contribute bytes via `session_up_counter`.
    pub fn record_completed_upload(&mut self) {
        self.stats.session_completed_up = self.stats.session_completed_up.saturating_add(1);
    }

    pub fn get_stats(&self) -> TransferStats {
        let mut stats = self.stats.clone();
        stats.session_elapsed_secs = self.running_time().as_secs();
        stats
    }

    /// Time Ember has been running this session, without any sleep.
    fn running_time(&self) -> Duration {
        self.running + awake(self.last_tick.elapsed())
    }
}

#[derive(Debug, Clone, Copy)]
pub enum OverheadCategory {
    Kad,
    /// What peers and we ask each other about files, in both directions:
    /// opening a file, its parts, hashes and comments, the upload queue, and
    /// the requests for blocks (`messages::is_file_request`), plus the queue
    /// messages sent over UDP. A source request bundled into an
    /// `OP_MULTIPACKET` counts here with the rest of that packet.
    FileRequest,
    Server,
    SourceExchange,
    /// Ember Peer Exchange: `OP_EMBER_SOURCEEXCHANGE`. Fed via
    /// `StatsManager::epx_counters` (drained on the same 1s tick as
    /// `sx_counters`) so upload/transfer/multi_source bump a lock-free atomic instead of taking the stats mutex
    /// per packet.
    Epx,
    /// Ember DHT (FIND/STORE/PING and the Noise handshake / transport
    /// Ping-Pong that carry those frames). Fed via
    /// `StatsManager::ember_dht_counters`.
    EmberDht,
}

#[derive(Debug, Clone, Copy)]
pub enum OverheadDirection {
    Download,
    Upload,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tick at `now`, as long after the previous one as the two say.
    fn tick(mgr: &mut StatsManager, now: i64) {
        let last = mgr.down_rate_history.back().map_or(now - 1, |(at, _)| *at);
        let gap = Duration::from_secs(now.saturating_sub(last).max(1) as u64);
        mgr.record_rate_after(now, gap);
    }

    /// The network loop's timer runs a hair slow, so its ticks drift across
    /// the clock's seconds. A steady rate still has to read as that rate.
    #[test]
    fn the_hour_view_is_right_when_ticks_drift() {
        for period_ms in [1_000u64, 1_010, 1_100, 1_450] {
            let mut mgr = StatsManager::new();
            let start_ms: u64 = 1_790_000_040_000;
            for i in 1..=(130_000 / period_ms) {
                let at = i * period_ms;
                mgr.session_down_counter.store(at / 10, Ordering::Relaxed);
                mgr.record_rate_after(((start_ms + at) / 1000) as i64, Duration::from_millis(period_ms));
            }
            let minutes = &mgr.stats.rate_history.minutes;
            assert_eq!(minutes.len(), 2);
            for [down, _] in minutes {
                assert!((98..=102).contains(down), "{down} B/s at {period_ms} ms a tick");
            }
        }
    }

    /// Windows' monotonic clock runs on through a sleep; a night of it is not
    /// time Ember was running.
    #[test]
    fn a_sleep_is_not_running_time() {
        assert_eq!(awake(Duration::from_secs(3)), Duration::from_secs(3), "a late tick is");
        assert_eq!(awake(Duration::from_secs(8 * 3600)), Duration::ZERO);

        let mut mgr = StatsManager::new();
        mgr.running = Duration::from_secs(90);
        mgr.stats.cum_conn_time = 1_000;
        if let Some(asleep_since) = Instant::now().checked_sub(Duration::from_secs(120)) {
            mgr.last_tick = asleep_since;
            assert_eq!(mgr.get_stats().session_elapsed_secs, 90);
            mgr.record_rate();
            assert_eq!(mgr.get_stats().session_elapsed_secs, 90);
        }
        let saved = mgr.cumulative_save_pairs();
        assert!(saved.contains(&("cum_conn_time", 1_090)), "{saved:?}");
    }

    /// The hour view ends in the minute under way: the current rate at first,
    /// then its average.
    #[test]
    fn the_minute_under_way_is_there_from_its_first_second() {
        let mut mgr = StatsManager::new();
        let start: i64 = 1_790_000_040;
        for i in 0..60 {
            mgr.session_down_counter.fetch_add(100, Ordering::Relaxed);
            tick(&mut mgr, start + i);
        }
        for i in 60..75 {
            mgr.session_down_counter.fetch_add(400, Ordering::Relaxed);
            tick(&mut mgr, start + i);
            if i == 60 {
                let now = mgr.stats.rate_history.minute[0];
                assert_eq!(now, mgr.stats.session_down_rate as u64);
                assert!((100..400).contains(&now), "{now}");
            }
        }
        assert_eq!(mgr.stats.rate_history.minutes, vec![[100, 0]]);
        assert_eq!(mgr.stats.rate_history.minute, [400, 0]);
    }

    /// Setting the clock an hour ahead used to blank the hour view and empty
    /// the five-minute one, as if the computer had slept through it.
    #[cfg(windows)]
    #[test]
    fn a_clock_set_forward_keeps_the_graph() {
        let mut mgr = StatsManager::new();
        let start: i64 = 1_790_000_040;
        for i in 0..600 {
            mgr.session_down_counter.fetch_add(100, Ordering::Relaxed);
            tick(&mut mgr, start + i);
        }
        let minutes = mgr.stats.rate_history.minutes.len();
        mgr.session_down_counter.fetch_add(100, Ordering::Relaxed);
        mgr.record_rate_after(start + 599 + 3600, Duration::from_secs(1));
        let history = &mgr.stats.rate_history;
        assert_eq!(history.recent.len(), MAX_RATE_HISTORY);
        assert!(history.recent.iter().all(|slot| *slot == [100, 0]), "{:?}", history.recent);
        assert!(history.minutes.len() <= minutes + 1);
        assert!(history.minutes.iter().all(|minute| *minute == [100, 0]), "{:?}", history.minutes);

        // Asleep for ten minutes, and the clock put an hour back on waking:
        // the ten minutes still show.
        mgr.record_rate_after(start + 599 + 600, Duration::from_secs(600));
        let slept = mgr.stats.rate_history.minutes.iter().filter(|minute| **minute == [0, 0]).count();
        assert!((9..=10).contains(&slept), "{slept}");
    }

    /// A table that cannot be read is no empty one, and a row that makes no
    /// sense costs only itself.
    #[test]
    fn an_unreadable_table_is_not_taken_for_a_new_one() {
        let path = std::env::temp_dir().join(format!(
            "ember-stats-broken-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        {
            let db = Database::open_at(&path).expect("open");
            db.save_statistics(&[("cum_downloaded", 500)]).expect("save");
            let direct = rusqlite::Connection::open(&path).expect("second connection");
            direct
                .execute("INSERT INTO statistics (key, value) VALUES ('cum_uploaded', 'x')", [])
                .expect("a value that is no number");
            let mut mgr = StatsManager::new();
            mgr.load_cumulative(&db);
            assert!(mgr.loaded);
            assert_eq!((mgr.stats.cum_downloaded, mgr.stats.cum_uploaded), (500, 0));
            mgr.stats.session_uploaded = 9;
            db.save_statistics(&mgr.save_pairs(&db)).expect("saved over it");

            direct.execute("ALTER TABLE statistics RENAME TO gone", []).expect("rename");
            let mut mgr = StatsManager::new();
            assert!(mgr.save_pairs(&db).is_empty());
            assert!(!mgr.loaded);
            direct.execute("ALTER TABLE gone RENAME TO statistics", []).expect("rename back");
            assert!(mgr.save_pairs(&db).contains(&("cum_uploaded", 9)));
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    /// The totals are not saved over before they were read, and are read again
    /// when it is time to save.
    #[test]
    fn nothing_is_saved_until_the_saved_totals_were_read() {
        let path = std::env::temp_dir().join(format!(
            "ember-stats-load-{}-{}.db",
            std::process::id(),
            rand::random::<u64>()
        ));
        {
            let db = Database::open_at(&path).expect("open");
            db.save_statistics(&[("cum_downloaded", 500), ("stat_last_reset", 1_000)]).expect("save");
            // As after a failed read at the start.
            let mut mgr = StatsManager::new();
            assert!(!mgr.loaded);
            let limiter = BandwidthLimiter::new(0, 0);
            limiter.charge_download(70);
            mgr.read_counters(&limiter);
            let saved = mgr.save_pairs(&db);
            assert!(saved.contains(&("cum_downloaded", 570)), "{saved:?}");
            assert!(saved.contains(&("stat_last_reset", 1_000)), "{saved:?}");
            assert!(mgr.loaded);
        }
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    /// Speeds after waking are those since waking, not spread over the night.
    #[test]
    fn a_rate_does_not_reach_back_over_a_sleep() {
        let mut mgr = StatsManager::new();
        for t in 1..=20i64 {
            mgr.session_down_counter.fetch_add(500, Ordering::Relaxed);
            tick(&mut mgr, t);
        }
        tick(&mut mgr, 8 * 3600);
        for t in 1..=3i64 {
            mgr.session_down_counter.fetch_add(200, Ordering::Relaxed);
            tick(&mut mgr, 8 * 3600 + t);
            assert!((mgr.stats.session_down_rate - 200.0).abs() < 1e-6, "{}", mgr.stats.session_down_rate);
        }
        mgr.session_down_counter.fetch_add(1_000_000, Ordering::Relaxed);
        tick(&mut mgr, 8 * 3600 + 4);
        assert!((mgr.stats.session_peak_down_rate - 500.0).abs() < 1e-6, "one burst after waking is no peak");
    }

    /// Two ticks 1.9 s apart can be stamped one second apart.
    #[test]
    fn a_late_tick_does_not_double_the_rate() {
        let mut mgr = StatsManager::new();
        mgr.record_rate_after(100, Duration::from_secs(1));
        mgr.session_down_counter.store(1_900, Ordering::Relaxed);
        mgr.record_rate_after(101, Duration::from_millis(1_900));
        assert!((mgr.stats.session_down_rate - 1_000.0).abs() < 1e-6);
        assert_eq!(mgr.stats.session_peak_down_rate, 0.0, "too soon for a peak");
    }

    #[test]
    fn the_peak_is_the_highest_rate_over_a_full_window() {
        let mut mgr = StatsManager::new();
        // Moved before the first tick: no rate to speak of.
        mgr.session_down_counter.store(1_000_000, Ordering::Relaxed);
        tick(&mut mgr, 0);
        assert_eq!(mgr.stats.session_peak_down_rate, 0.0);
        for t in 1..=20i64 {
            mgr.session_down_counter.fetch_add(if t <= 12 { 500 } else { 10 }, Ordering::Relaxed);
            tick(&mut mgr, t);
        }
        assert!((mgr.stats.session_peak_down_rate - 500.0).abs() < 1e-6);
        assert!(mgr.stats.session_down_rate < 500.0);
    }

    /// Relayed traffic is saved on its own, and an older database without it
    /// starts at none.
    #[test]
    fn relayed_traffic_is_saved_apart_from_uploads() {
        let mut mgr = StatsManager::new();
        mgr.stats.cum_relayed = 5;
        mgr.stats.session_relayed = 7;
        mgr.stats.session_uploaded = 3;
        let saved = mgr.cumulative_save_pairs();
        assert!(saved.contains(&("cum_relayed", 12)), "{saved:?}");
        assert!(saved.contains(&("cum_uploaded", 3)), "{saved:?}");
    }

    #[test]
    fn file_data_is_taken_back_out_of_the_datagram_it_came_in() {
        let counters = SxOverheadCounters::default();
        counters.record_download(1_100);
        counters.exclude_download(1_008);
        counters.record_upload(50);
        counters.exclude_upload(80);
        assert_eq!(counters.download_bytes.load(Ordering::Relaxed), 92);
        assert_eq!(counters.upload_bytes.load(Ordering::Relaxed), 0, "never below nothing");
    }

    /// Steady 100 B/s for a full window must report exactly 100 B/s — not
    /// the old `window / (window - 1)` (~111 B/s) overestimate.
    #[test]
    fn rate_steady_state_is_accurate() {
        let mut mgr = StatsManager::new();
        for t in 0..=10i64 {
            mgr.session_down_counter
                .store((t as u64) * 100, Ordering::Relaxed);
            tick(&mut mgr, t);
        }
        assert!(
            (mgr.stats.session_down_rate - 100.0).abs() < 1e-6,
            "expected 100 B/s steady-state, got {}",
            mgr.stats.session_down_rate
        );
    }

    /// With only two samples spanning one 1-second interval, the rate must
    /// be the single interval's delta — the old code summed the priming
    /// first-tick delta into the same 1s span and roughly doubled it.
    #[test]
    fn rate_two_samples_not_doubled() {
        let mut mgr = StatsManager::new();
        // First tick carries a non-zero priming delta (bytes already moved
        // before the first record_rate call): 500 B.
        mgr.session_down_counter.store(500, Ordering::Relaxed);
        tick(&mut mgr, 0);
        // Second tick: +100 B over 1 second => 100 B/s.
        mgr.session_down_counter.store(600, Ordering::Relaxed);
        tick(&mut mgr, 1);
        assert!(
            (mgr.stats.session_down_rate - 100.0).abs() < 1e-6,
            "expected 100 B/s from two samples, got {} (priming delta leaked in?)",
            mgr.stats.session_down_rate
        );
    }

    #[test]
    fn the_graph_history_averages_each_minute_and_keeps_an_hour() {
        let mut mgr = StatsManager::new();
        // Minute 0: 60 ticks of 120 B down, 30 B up.
        let start: i64 = 1_790_000_040;
        assert_eq!(start % 60, 0, "the test starts on a minute boundary");
        for i in 0..60 {
            mgr.session_down_counter.store((i as u64 + 1) * 120, Ordering::Relaxed);
            mgr.session_up_counter.store((i as u64 + 1) * 30, Ordering::Relaxed);
            tick(&mut mgr, start + i);
        }
        assert!(mgr.stats.rate_history.minutes.is_empty(), "the minute is still open");
        assert_eq!(mgr.stats.rate_history.recent.len(), 60);
        assert_eq!(mgr.stats.rate_history.recent_end, start + 59);

        // The next tick closes it.
        mgr.session_down_counter.store(61 * 120, Ordering::Relaxed);
        mgr.session_up_counter.store(61 * 30, Ordering::Relaxed);
        tick(&mut mgr, start + 60);
        assert_eq!(mgr.stats.rate_history.minutes, vec![[120, 30]]);

        // Asleep for three minutes: those read as zeros, not as missing.
        tick(&mut mgr, start + 60 + 4 * 60);
        assert_eq!(
            mgr.stats.rate_history.minutes,
            vec![[120, 30], [120, 30], [0, 0], [0, 0], [0, 0]]
        );

        // An hour cap, however long the gap.
        tick(&mut mgr, start + 10 * 3600);
        assert_eq!(mgr.stats.rate_history.minutes.len(), MAX_MINUTE_HISTORY);
        assert_eq!(mgr.stats.rate_history.recent.len(), MAX_RATE_HISTORY);
        assert!(
            mgr.stats.rate_history.recent.iter().all(|slot| *slot == [0, 0]),
            "the five minutes after a long sleep show nothing from before it"
        );

        // A clock stepping back does not invent minutes.
        let before = mgr.stats.rate_history.minutes.len();
        tick(&mut mgr, start);
        tick(&mut mgr, start + 1);
        assert_eq!(mgr.stats.rate_history.minutes.len(), MAX_MINUTE_HISTORY.min(before + 1));
    }

    /// Ticks stamped before the clock stepped back used to stay ahead of `now`:
    /// a step of over five minutes left a one-second graph for five minutes,
    /// a shorter one drew two ticks in each second at the right edge.
    #[test]
    fn a_clock_stepping_back_keeps_the_five_minute_graph() {
        let mut mgr = StatsManager::new();
        let start: i64 = 1_790_000_040;
        for i in 0..MAX_RATE_HISTORY as i64 {
            mgr.session_down_counter.store((i as u64 + 1) * 100, Ordering::Relaxed);
            tick(&mut mgr, start + i);
        }
        let steady = |mgr: &StatsManager| {
            let recent = &mgr.stats.rate_history.recent;
            assert_eq!(recent.len(), MAX_RATE_HISTORY);
            assert!(recent.iter().all(|slot| *slot == [100, 0]), "{recent:?}");
            assert!((mgr.stats.session_down_rate - 100.0).abs() < 1e-6);
        };
        steady(&mgr);

        let back_ten_minutes = start + MAX_RATE_HISTORY as i64 - 1 - 600;
        mgr.session_down_counter
            .store((MAX_RATE_HISTORY as u64 + 1) * 100, Ordering::Relaxed);
        tick(&mut mgr, back_ten_minutes);
        assert_eq!(mgr.stats.rate_history.recent_end, back_ten_minutes);
        steady(&mgr);

        mgr.session_down_counter
            .store((MAX_RATE_HISTORY as u64 + 2) * 100, Ordering::Relaxed);
        tick(&mut mgr, back_ten_minutes - 60);
        steady(&mgr);
    }

    /// A tick that ran late carries several seconds of bytes: the graph shows
    /// the rate those seconds had, not one second of all of it, and the minute
    /// averages over the time that passed.
    #[test]
    fn a_late_tick_is_spread_over_the_seconds_it_covers() {
        let mut mgr = StatsManager::new();
        let start: i64 = 1_790_000_040;
        tick(&mut mgr, start);
        mgr.session_down_counter.store(100, Ordering::Relaxed);
        tick(&mut mgr, start + 1);
        mgr.session_down_counter.store(600, Ordering::Relaxed);
        tick(&mut mgr, start + 6);
        let recent = &mgr.stats.rate_history.recent;
        assert_eq!(recent.len(), 7);
        assert_eq!(recent[1], [100, 0]);
        assert!(recent[2..].iter().all(|slot| *slot == [100, 0]), "{recent:?}");

        // The minute closes over the seven seconds its ticks covered.
        tick(&mut mgr, start + 60);
        assert_eq!(mgr.stats.rate_history.minutes, vec![[600 / 7, 0]]);
    }

    /// Upload path shares the same helper; verify it is wired up too.
    #[test]
    fn upload_rate_uses_same_window() {
        let mut mgr = StatsManager::new();
        for t in 0..=10i64 {
            mgr.session_up_counter
                .store((t as u64) * 2048, Ordering::Relaxed);
            tick(&mut mgr, t);
        }
        assert!(
            (mgr.stats.session_up_rate - 2048.0).abs() < 1e-6,
            "expected 2048 B/s steady-state upload, got {}",
            mgr.stats.session_up_rate
        );
    }

    /// Every shared counter has to reach its own row on the tick.
    #[test]
    fn drain_sx_counters_also_drains_requests_kad_and_the_server() {
        let mut mgr = StatsManager::new();
        mgr.file_req_counters.record_upload(37);
        mgr.file_req_counters.record_download(91);
        mgr.kad_counters.record_upload(1_000);
        mgr.kad_counters.record_download(2_000);
        mgr.server_counters.record_upload(10_000);
        mgr.server_counters.record_download(20_000);
        assert_eq!(mgr.stats.overhead_file_request, 0);

        mgr.drain_sx_counters();

        assert_eq!(mgr.stats.overhead_file_request, 128);
        assert_eq!(mgr.stats.overhead_kad, 3_000);
        assert_eq!(mgr.stats.overhead_server, 30_000);
        assert_eq!(mgr.stats.session_up_overhead, 11_037);
        assert_eq!(mgr.stats.session_down_overhead, 22_091);
        // Counters are one-shot per tick — a second drain without new
        // traffic must not double-count.
        mgr.drain_sx_counters();
        assert_eq!(mgr.stats.overhead_file_request, 128);
    }

    /// EPX and Ember DHT counters must land in their own rows — not SX
    /// or KAD — and a second drain without new traffic must not
    /// double-count.
    #[test]
    fn drain_sx_counters_also_drains_epx_and_ember_dht_overhead() {
        let mut mgr = StatsManager::new();
        mgr.epx_counters.record_upload(11);
        mgr.epx_counters.record_download(22);
        mgr.ember_dht_counters.record_upload(33);
        mgr.ember_dht_counters.record_download(44);
        assert_eq!(mgr.stats.overhead_epx, 0);
        assert_eq!(mgr.stats.overhead_ember_dht, 0);

        mgr.drain_sx_counters();

        assert_eq!(mgr.stats.overhead_epx, 33);
        assert_eq!(mgr.stats.overhead_ember_dht, 77);
        assert_eq!(mgr.stats.overhead_source_exchange, 0);
        assert_eq!(mgr.stats.overhead_kad, 0);
        assert_eq!(mgr.stats.session_up_overhead, 44);
        assert_eq!(mgr.stats.session_down_overhead, 66);

        mgr.drain_sx_counters();
        assert_eq!(mgr.stats.overhead_epx, 33);
        assert_eq!(mgr.stats.overhead_ember_dht, 77);
    }

    #[test]
    fn get_stats_fills_monotonic_session_elapsed() {
        let mgr = StatsManager::new();
        let snap = mgr.get_stats();
        assert_eq!(snap.session_elapsed_secs, mgr.running_time().as_secs());
        // Stored stats keep session_elapsed_secs at default; only get_stats
        // materialises the Instant-based value for IPC/UI.
        assert_eq!(mgr.stats.session_elapsed_secs, 0);
    }
}
