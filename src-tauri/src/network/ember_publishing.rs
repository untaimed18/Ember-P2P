//! Ember DHT publishing: the publish schedule, source and keyword records,
//! batch flushes, publish targets, and buddy endorsements.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;
use super::ember_publish::EmberProxyAskExpiry;

/// Feed records we already hold for `key` into a lookup that has just started.
///
/// A search only ever queries *other* nodes, so our own store is invisible to
/// our own lookups without this. That is wrong at any size — we may well be
/// among the closest nodes to the key — and on a small network it is the
/// difference between finding everything and finding nothing. Every
/// `start_find_value` call site needs it, so it lives here rather than being
/// repeated at each one.
pub(super) fn seed_ember_local_records(
    state: &mut NetworkState,
    search_id: u32,
    key: &[u8; 16],
    extra_keys: &[[u8; 16]],
) {
    // The search's own constraints, so the seed narrows the way a responder
    // would. Set by the caller before seeding; empty for lookups that set none.
    let constraints = state
        .ember_search
        .get(search_id)
        .map(|search| search.value_constraints().clone())
        .unwrap_or_default();
    let local = state.ember_dht.local_records(key, extra_keys, &constraints);
    if local.is_empty() {
        return;
    }
    let local_id = state.ember_dht.local_id();
    let seeded = state
        .ember_search
        .seed_local_results(search_id, local_id, local);
    debug!("Ember DHT: seeded {seeded} local record(s) into search {search_id}");
}

/// The per-file publish schedule, borrowed as a unit.
///
/// The maps only mean anything together: a file is due when `*_at` says so
/// *and* `unplaced` says its last round finished, `placed` says whether that
/// round has landed anything yet, and `attempts` decides when a file that keeps
/// failing is parked. Passing them as a bundle is also what lets
/// the state machine be exercised without standing up a whole [`NetworkState`],
/// which is where the bugs were — an attempt charged before the record reached
/// the wire, and a pending marker that outlived the records it tracked.
pub(super) struct EmberPublishSchedule<'a> {
    pub(super) unplaced: &'a mut HashMap<([u8; 16], EmberPublishKind), HashSet<[u8; 16]>>,
    /// Rounds still in progress that have already placed at least one record.
    pub(super) placed: &'a mut HashSet<([u8; 16], EmberPublishKind)>,
    /// Rounds still in progress in which a key has failed on every replica,
    /// with those keys.
    pub(super) partial: &'a mut HashMap<([u8; 16], EmberPublishKind), HashSet<[u8; 16]>>,
    /// The keys each file's pending partial keyword retry re-sends.
    pub(super) retry_keys: &'a mut HashMap<[u8; 16], HashSet<[u8; 16]>>,
    /// Files whose keyword rounds have used up their partial retries.
    pub(super) retries_spent: &'a mut HashSet<[u8; 16]>,
    pub(super) attempts: &'a mut HashMap<([u8; 16], EmberPublishKind), EmberPublishAttempts>,
    /// When each file's source record next falls due.
    pub(super) source_at: &'a mut HashMap<[u8; 16], std::time::Instant>,
    /// When each file's keyword records next fall due.
    pub(super) keyword_at: &'a mut HashMap<[u8; 16], std::time::Instant>,
}

impl EmberPublishSchedule<'_> {
    pub(super) fn reborrow(&mut self) -> EmberPublishSchedule<'_> {
        EmberPublishSchedule {
            unplaced: self.unplaced,
            placed: self.placed,
            partial: self.partial,
            retry_keys: self.retry_keys,
            retries_spent: self.retries_spent,
            attempts: self.attempts,
            source_at: self.source_at,
            keyword_at: self.keyword_at,
        }
    }

    /// Advance the republish clock for `kind` from `at`, so selection stops
    /// offering the file until its interval has passed again.
    pub(super) fn stamp(&mut self, file_hash: [u8; 16], kind: EmberPublishKind, at: std::time::Instant) {
        match kind {
            EmberPublishKind::Keyword => {
                self.keyword_at.insert(file_hash, at + EMBER_KEYWORD_REPUBLISH);
            }
            EmberPublishKind::Source => {
                self.source_at.insert(file_hash, at + EMBER_SOURCE_REPUBLISH);
            }
            // Replication carries someone else's record; there is no local
            // schedule for it.
            EmberPublishKind::Replication => {}
        }
    }

    /// Close `slot`'s round once none of its records remain unplaced, stamping
    /// the file if any record in the round landed. Returns whether it did.
    ///
    /// Which of a file's keys resolves last is an accident of timing — a
    /// timeout always resolves after the acks — so the verdict has to rest on
    /// the round as a whole rather than on the final reply.
    ///
    /// A keyword round that placed some keys but lost one on every replica is
    /// still published, but comes back after [`EMBER_KEYWORD_PARTIAL_RETRY`]
    /// rather than the twelve-hour interval: its siblings used to hide the
    /// failure, and on a file's first publish that word stayed unsearchable
    /// for twelve hours. Counted against [`EMBER_PUBLISH_MAX_ATTEMPTS`] like a
    /// failed round, so a word that never lands stops being retried.
    ///
    /// Stopped for good, not for the one interval: the file stays in
    /// `retries_spent` until a round places every key. A key storers refuse
    /// for as long as the file is shared — past the per-publisher cap on a
    /// word most of the library carries, or under a full key — otherwise
    /// brought the whole file's keyword set back three times every interval.
    ///
    /// The retry is for the keys that failed alone (`retry_keys`), not the
    /// file's whole set again.
    pub(super) fn finish_round(&mut self, slot: ([u8; 16], EmberPublishKind), now: std::time::Instant) -> bool {
        self.unplaced.remove(&slot);
        let failed = self.partial.remove(&slot);
        if !self.placed.remove(&slot) {
            return false;
        }
        if slot.1 == EmberPublishKind::Keyword {
            self.retry_keys.remove(&slot.0);
            match failed {
                None => {
                    self.retries_spent.remove(&slot.0);
                }
                Some(failed) if !self.retries_spent.contains(&slot.0) => {
                    let attempts = self.attempts.entry(slot).or_insert(EmberPublishAttempts {
                        rounds_failed: 0,
                        last_charged: now,
                    });
                    attempts.rounds_failed += 1;
                    attempts.last_charged = now;
                    if attempts.rounds_failed <= EMBER_PUBLISH_MAX_ATTEMPTS {
                        self.keyword_at.insert(slot.0, now + EMBER_KEYWORD_PARTIAL_RETRY);
                        self.retry_keys.insert(slot.0, failed);
                        return true;
                    }
                    self.retries_spent.insert(slot.0);
                }
                Some(_) => {}
            }
        }
        self.attempts.remove(&slot);
        self.stamp(slot.0, slot.1, now);
        true
    }
}

impl NetworkState {
    pub(super) fn publish_schedule(&mut self) -> EmberPublishSchedule<'_> {
        EmberPublishSchedule {
            unplaced: &mut self.ember_publish_unplaced,
            placed: &mut self.ember_publish_placed,
            partial: &mut self.ember_publish_partial,
            retry_keys: &mut self.ember_keyword_retry_keys,
            retries_spent: &mut self.ember_keyword_retries_spent,
            attempts: &mut self.ember_publish_attempts,
            source_at: &mut self.ember_source_publish_at,
            keyword_at: &mut self.ember_keyword_publish_at,
        }
    }
}

/// How stale a file's records of `kind` are, or `None` when it must not be
/// selected this tick.
///
/// The `unplaced` check is the load-bearing part: a file whose previous round is
/// still queued or awaiting an ack must not be picked again, because
/// re-enqueueing puts a second copy of every record on the wire, and the flush's
/// carry-over means a backlog can legitimately span several ticks.
///
/// `due_at` holds when each file next falls due; `interval` turns that back
/// into seconds since the last publish, which is what the ranking orders by.
pub(super) fn ember_publish_staleness(
    unplaced: &HashMap<([u8; 16], EmberPublishKind), HashSet<[u8; 16]>>,
    due_at: &HashMap<[u8; 16], std::time::Instant>,
    file_hash: [u8; 16],
    kind: EmberPublishKind,
    interval: std::time::Duration,
    now: std::time::Instant,
) -> Option<u64> {
    if unplaced.contains_key(&(file_hash, kind)) {
        return None;
    }
    match due_at.get(&file_hash) {
        // Never published ranks above anything with a timestamp.
        None => Some(u64::MAX),
        Some(due) if now < *due => None,
        Some(due) => Some(
            now.duration_since(*due)
                .as_secs()
                .saturating_add(interval.as_secs()),
        ),
    }
}

/// Note that `reference`'s record has been queued for publishing, so the file
/// is not considered published until it lands somewhere.
pub(super) fn track_ember_record_pending(schedule: EmberPublishSchedule<'_>, reference: EmberRecordRef) {
    if reference.kind == EmberPublishKind::Replication {
        return;
    }
    let slot = (reference.file_hash, reference.kind);
    let placed = schedule.placed;
    schedule
        .unplaced
        .entry(slot)
        .or_insert_with(|| {
            // A new round starts with nothing placed.
            placed.remove(&slot);
            HashSet::new()
        })
        .insert(reference.key);
}

/// Forget a queued record we have given up on sending, without treating it as
/// placed.
///
/// The counterpart to [`track_ember_record_pending`] for the give-up paths. A
/// file that stays marked pending is skipped by selection, so a record dropped
/// by the flush would otherwise take its file out of the rotation permanently.
/// The republish clock is stamped only if another key of the same round
/// landed; otherwise the file comes back around as due. Returns whether it was
/// stamped, which the caller owes [`note_ember_file_published`].
///
/// The failure count is left alone: a dropped round says nothing about whether
/// peers will take the file, and clearing it here would let a file whose rounds
/// alternate between refusals and drops escape the [`EMBER_PUBLISH_MAX_ATTEMPTS`]
/// park and return every tick without backoff.
pub(super) fn untrack_ember_record_pending(
    mut schedule: EmberPublishSchedule<'_>,
    reference: EmberRecordRef,
) -> bool {
    if reference.kind == EmberPublishKind::Replication {
        return false;
    }
    let slot = (reference.file_hash, reference.kind);
    let Some(unplaced) = schedule.unplaced.get_mut(&slot) else {
        return false;
    };
    // A key dropped before it reached anyone is as unplaced as one every
    // storer refused. Without the partial mark a sibling that did land closed
    // the round as complete, and the dropped word stayed unsearchable for the
    // whole interval instead of coming back on the partial retry.
    if unplaced.remove(&reference.key) {
        schedule.partial.entry(slot).or_default().insert(reference.key);
    }
    if !unplaced.is_empty() {
        return false;
    }
    schedule.finish_round(slot, std::time::Instant::now())
}

/// [`untrack_ember_record_pending`] against the live schedule, counting the
/// file as published when the round it closes had placed something.
pub(super) fn drop_ember_record_pending(state: &mut NetworkState, reference: EmberRecordRef) {
    if untrack_ember_record_pending(state.publish_schedule(), reference) {
        note_ember_file_published(state, reference.file_hash, reference.kind);
    }
}

/// What handing queued records back to the schedule left for the caller.
#[derive(Default)]
pub(super) struct EmberReleasedRecords {
    /// Records given up on, including those left to another replica's copy.
    pub(super) dropped: usize,
    /// Replication records the store must re-arm for republish.
    pub(super) rearm: Vec<ember::dht::messages::BatchedRecord>,
    /// Records whose release closed a round that had placed something; each
    /// owes [`note_ember_file_published`].
    pub(super) published: Vec<EmberRecordRef>,
}

/// Untrack `records` from `schedule`, skipping any whose reference
/// `still_outstanding` reports is still queued or in flight elsewhere.
pub(super) fn settle_released_ember_records(
    mut schedule: EmberPublishSchedule<'_>,
    records: Vec<super::ember_publish::EmberQueuedRecord>,
    still_outstanding: impl Fn(EmberRecordRef) -> bool,
) -> EmberReleasedRecords {
    let mut released = EmberReleasedRecords::default();
    for queued in records {
        if still_outstanding(queued.reference) {
            released.dropped += 1;
        } else if queued.reference.kind == EmberPublishKind::Replication {
            released.rearm.push(queued.record);
        } else {
            if untrack_ember_record_pending(schedule.reborrow(), queued.reference) {
                released.published.push(queued.reference);
            }
            released.dropped += 1;
        }
    }
    released
}

/// Mark `reference`'s record as placed, closing its file's round once none of
/// its records remain unplaced. Returns whether the file was stamped published,
/// which the caller owes [`note_ember_file_published`].
pub(super) fn place_ember_record_pending(
    mut schedule: EmberPublishSchedule<'_>,
    reference: EmberRecordRef,
    now: std::time::Instant,
) -> bool {
    let slot = (reference.file_hash, reference.kind);
    // No pending set means this round was already accounted for; a later
    // duplicate ack from another storer should not re-stamp anything.
    let Some(unplaced) = schedule.unplaced.get_mut(&slot) else {
        return false;
    };
    unplaced.remove(&reference.key);
    let finished = unplaced.is_empty();
    schedule.placed.insert(slot);
    finished && schedule.finish_round(slot, now)
}

/// Apply a storer's confirmation that `reference`'s record landed, advancing
/// the file's republish schedule once none of its records remain unplaced.
pub(super) fn confirm_ember_record_placed(state: &mut NetworkState, reference: EmberRecordRef) {
    if !state.ember_batch_publish.record_still_outstanding(reference) {
        state.ember_publish_refusals.remove(&reference);
    }
    if place_ember_record_pending(state.publish_schedule(), reference, std::time::Instant::now()) {
        note_ember_file_published(state, reference.file_hash, reference.kind);
    }
}

/// Bookkeeping for a file whose round has just been stamped as published.
///
/// Counted here rather than at enqueue: this is the point at which the file is
/// genuinely published, so the figure means what its label says instead of
/// counting attempts that may have been dropped or refused.
pub(super) fn note_ember_file_published(state: &mut NetworkState, file_hash: [u8; 16], kind: EmberPublishKind) {
    match kind {
        EmberPublishKind::Keyword => {
            state.ember_diagnostics.ember_dht_keywords_published = state
                .ember_diagnostics
                .ember_dht_keywords_published
                .saturating_add(1);
            let mut unix = chrono::Utc::now().timestamp().max(0) as u32;
            // A round waiting on its partial retry is saved as though published
            // long enough ago that a restart brings it back on the retry's
            // schedule; saved as now, the lost word waited out the whole
            // interval after any restart.
            if state.ember_keyword_retry_keys.contains_key(&file_hash) {
                unix = unix.saturating_sub(
                    (EMBER_KEYWORD_REPUBLISH - EMBER_KEYWORD_PARTIAL_RETRY).as_secs() as u32,
                );
            }
            state.ember_keyword_publish_unix.insert(file_hash, unix);
        }
        EmberPublishKind::Source => {
            state.ember_published_sources.insert(file_hash);
            state.ember_diagnostics.ember_dht_sources_published = state
                .ember_diagnostics
                .ember_dht_sources_published
                .saturating_add(1);
            let unix = chrono::Utc::now().timestamp().max(0) as u32;
            state.ember_source_publish_unix.insert(file_hash, unix);
        }
        // Replication has no local schedule; the ack is already counted by
        // the acked-records diagnostic.
        EmberPublishKind::Replication => {}
    }
}

/// Convert a persisted Ember publish unix timestamp into the in-session
/// `Instant` at which the file next falls due, or `None` when it is due now.
///
/// A deadline rather than the publish time itself, because `Instant` counts
/// from boot on Windows: a publish older than the machine's uptime has no
/// `Instant` of its own, and an app started at login would see every such stamp
/// as never published and republish the whole library. What is left of the
/// interval always lies ahead, so it is always representable.
pub(super) fn ember_publish_instant(
    last_unix: u32,
    now_unix: i64,
    now_inst: std::time::Instant,
    interval: std::time::Duration,
) -> Option<std::time::Instant> {
    if last_unix == 0 {
        return None;
    }
    let elapsed = (now_unix.max(0) as u64).saturating_sub(last_unix as u64);
    let remaining = interval.checked_sub(std::time::Duration::from_secs(elapsed))?;
    (!remaining.is_zero()).then(|| now_inst + remaining)
}

/// How far the wall clock may drift from the monotonic one before the publish
/// schedule is moved after it.
const EMBER_CLOCK_STEP_SECS: i64 = 300;

/// The wall clock and the monotonic one, read together. Records age by the
/// first and republishes are timed by the second, which stops while Linux
/// sleeps and does not follow a corrected clock.
#[derive(Debug, Default)]
pub(super) struct EmberPublishClock {
    anchor: Option<(i64, std::time::Instant)>,
}

impl EmberPublishClock {
    /// Seconds the wall clock has moved beyond the monotonic one since the last
    /// step, once that is enough to matter; negative when set back. Short sleeps
    /// add up, as the anchor moves only when a step is reported.
    pub(super) fn step(&mut self, now_unix: i64, now: std::time::Instant) -> Option<i64> {
        let Some((unix, at)) = self.anchor else {
            self.anchor = Some((now_unix, now));
            return None;
        };
        let elapsed = i64::try_from(now.saturating_duration_since(at).as_secs()).unwrap_or(i64::MAX);
        let step = now_unix.saturating_sub(unix).saturating_sub(elapsed);
        if step.unsigned_abs() < EMBER_CLOCK_STEP_SECS.unsigned_abs() {
            return None;
        }
        self.anchor = Some((now_unix, now));
        Some(step)
    }
}

/// When a file placed at `last_unix` falls due, in the past if it is overdue,
/// so the longest overdue still goes first. `None` when no `Instant` is that old.
fn ember_due_since(
    last_unix: u32,
    now_unix: i64,
    now: std::time::Instant,
    interval: std::time::Duration,
) -> Option<std::time::Instant> {
    let elapsed = std::time::Duration::from_secs((now_unix.max(0) as u64).saturating_sub(u64::from(last_unix)));
    match interval.checked_sub(elapsed) {
        Some(left) => now.checked_add(left),
        None => now.checked_sub(elapsed.saturating_sub(interval)),
    }
}

/// Bring due times forward after the wall clock moved `step` seconds. Never
/// later, and never for a file without one, which is due already. A file never
/// placed was only put off: a sleep counts towards its wait, and a clock set
/// back ends it, since storers refused what the wrong clock dated.
pub(super) fn resync_ember_due_times(
    due_at: &mut HashMap<[u8; 16], std::time::Instant>,
    placed_unix: &HashMap<[u8; 16], u32>,
    interval: std::time::Duration,
    step: i64,
    now_unix: i64,
    now: std::time::Instant,
) {
    due_at.retain(|file, due| {
        let moved = match placed_unix.get(file) {
            Some(last) => ember_due_since(*last, now_unix, now, interval),
            None => u64::try_from(step)
                .ok()
                .and_then(|secs| due.checked_sub(std::time::Duration::from_secs(secs))),
        };
        let Some(moved) = moved else {
            return false;
        };
        *due = (*due).min(moved);
        true
    });
}

/// [`resync_ember_due_times`] for both schedules, when the clocks have parted.
/// The per-tick budgets spread a large library out, as after a restart.
pub(super) fn resync_ember_publish_schedule(state: &mut NetworkState) {
    let (now_unix, now) = (chrono::Utc::now().timestamp(), std::time::Instant::now());
    let Some(step) = state.ember_publish_clock.step(now_unix, now) else {
        return;
    };
    info!("Ember: the clock moved {step}s against the publish schedule (sleep or a clock change); bringing it up to date");
    resync_ember_due_times(
        &mut state.ember_source_publish_at,
        &state.ember_source_publish_unix,
        EMBER_SOURCE_REPUBLISH,
        step,
        now_unix,
        now,
    );
    resync_ember_due_times(
        &mut state.ember_keyword_publish_at,
        &state.ember_keyword_publish_unix,
        EMBER_KEYWORD_REPUBLISH,
        step,
        now_unix,
        now,
    );
}

/// Load the persisted publish stamps into the in-session schedule.
///
/// `source_valid_since` is when our source records' address last changed (see
/// [`EmberSourceAddress`]). A source stamp from before it vouches for a record
/// naming the old address, so it keeps the badge and the TTL bookkeeping but
/// does not hold the file out of publishing.
pub(super) fn hydrate_ember_publish_schedule(
    known_files: &KnownFileList,
    source_valid_since: i64,
    source_dest: &mut HashMap<[u8; 16], std::time::Instant>,
    source_unix: &mut HashMap<[u8; 16], u32>,
    keyword_dest: &mut HashMap<[u8; 16], std::time::Instant>,
    keyword_unix: &mut HashMap<[u8; 16], u32>,
    published_sources: &mut HashSet<[u8; 16]>,
) {
    let now_unix = chrono::Utc::now().timestamp();
    let now_inst = std::time::Instant::now();
    for record in known_files.iter_records() {
        // A stamp says a record was placed once, not that the file is still
        // offered. known.met outlives unsharing, outlives a friends-only
        // restriction, and outlives deletion entirely — `delete_shared_file`
        // drops the index row and leaves the catalog record standing. Hydrating
        // those lit the Ember badge, and inflated the published-files figure the
        // Ember page shows, for files nobody could ask us for; the reconcile
        // that would have pruned the set is skipped on the startup pass because
        // it runs before known.met is absorbed and therefore is not yet
        // authoritative.
        //
        // Skipping the clocks alongside the badge is the safe direction: a file
        // that becomes publishable again is then due immediately rather than
        // waiting out an interval on the strength of records that have since
        // lapsed.
        if !record.is_shared
            || record.friends_only
            || crate::sharing::never_shared::is_never_shared(&record.file_name)
        {
            continue;
        }
        if record.last_ember_source_publish != 0 {
            source_unix
                .entry(record.file_hash)
                .or_insert(record.last_ember_source_publish);
            let age = (now_unix.max(0) as u64)
                .saturating_sub(record.last_ember_source_publish as u64);
            if age < EMBER_SOURCE_RECORD_TTL.as_secs() {
                published_sources.insert(record.file_hash);
            }
            let schedulable = if i64::from(record.last_ember_source_publish) > source_valid_since {
                record.last_ember_source_publish
            } else {
                0
            };
            if let std::collections::hash_map::Entry::Vacant(e) = source_dest.entry(record.file_hash) {
                if let Some(at) = ember_publish_instant(
                    schedulable,
                    now_unix,
                    now_inst,
                    EMBER_SOURCE_REPUBLISH,
                ) {
                    e.insert(at);
                }
            }
        }
        if record.last_ember_keyword_publish != 0 {
            keyword_unix
                .entry(record.file_hash)
                .or_insert(record.last_ember_keyword_publish);
            if let std::collections::hash_map::Entry::Vacant(e) = keyword_dest.entry(record.file_hash) {
                if let Some(at) = ember_publish_instant(
                    record.last_ember_keyword_publish,
                    now_unix,
                    now_inst,
                    EMBER_KEYWORD_REPUBLISH,
                ) {
                    e.insert(at);
                }
            }
        }
    }
}

#[cfg(test)]
mod ember_publish_hydration_tests {
    use super::*;
    use crate::storage::known_files::KnownFileRecord;

    fn published_record(hash: [u8; 16], is_shared: bool, friends_only: bool) -> KnownFileRecord {
        let now = chrono::Utc::now().timestamp().max(0) as u32;
        KnownFileRecord {
            file_hash: hash,
            part_hashes: Vec::new(),
            file_name: "clip.mkv".into(),
            file_size: 1,
            file_path: format!("C:/Library/{}.mkv", hex::encode(hash)),
            aich_hash: String::new(),
            ember_file_hash: String::new(),
            modified_at: 0,
            all_time_transferred: 0,
            all_time_requested: 0,
            all_time_accepted: 0,
            upload_priority: 0,
            last_publish_src: 0,
            last_shared: 0,
            is_shared,
            friends_only,
            complete_sources: 0,
            last_ember_source_publish: now,
            last_ember_keyword_publish: now,
            media: None,
            media_scanned: false,
        }
    }

    fn hydrate(known: &KnownFileList) -> (HashSet<[u8; 16]>, HashMap<[u8; 16], u32>) {
        let mut source_at = HashMap::new();
        let mut source_unix = HashMap::new();
        let mut keyword_at = HashMap::new();
        let mut keyword_unix = HashMap::new();
        let mut published = HashSet::new();
        hydrate_ember_publish_schedule(
            known,
            0,
            &mut source_at,
            &mut source_unix,
            &mut keyword_at,
            &mut keyword_unix,
            &mut published,
        );
        (published, source_unix)
    }

    #[test]
    fn a_fresh_stamp_on_a_public_share_still_lights_the_badge() {
        let mut known = KnownFileList::new();
        known.add_or_update(published_record([0x11; 16], true, false));
        let (published, source_unix) = hydrate(&known);
        assert!(published.contains(&[0x11; 16]));
        assert!(source_unix.contains_key(&[0x11; 16]));
    }

    #[test]
    fn a_stamp_left_behind_by_an_unshare_or_a_delete_does_not_light_the_badge() {
        // Unsharing persists `is_shared = false`; deleting leaves the record
        // saying `is_shared = true`, which is why the delete path names its
        // hashes to `UnpublishEmberFiles` instead of relying on this filter.
        let mut known = KnownFileList::new();
        known.add_or_update(published_record([0x22; 16], false, false));
        let (published, source_unix) = hydrate(&known);
        assert!(
            published.is_empty(),
            "an unshared file has no live source record to report"
        );
        assert!(
            source_unix.is_empty(),
            "and no schedule either, so re-sharing publishes it promptly"
        );
    }

    #[test]
    fn a_friends_only_restriction_survives_a_restart() {
        let mut known = KnownFileList::new();
        known.add_or_update(published_record([0x33; 16], true, true));
        let (published, _) = hydrate(&known);
        assert!(
            published.is_empty(),
            "a restricted file must never be reported as published on the open DHT"
        );
    }

    #[test]
    fn a_type_never_shared_lights_no_badge_after_a_restart() {
        crate::sharing::never_shared::add_for_test("ember-ns-badge");
        let mut known = KnownFileList::new();
        let mut record = published_record([0x34; 16], true, false);
        record.file_name = "a.ember-ns-badge".to_string();
        known.add_or_update(record);
        assert!(hydrate(&known).0.is_empty());
    }

    /// A source stamp earned under an address we have since left vouches for a
    /// record naming the wrong address. The record is still out there, so the
    /// badge and TTL bookkeeping stay, but the file must be due again.
    #[test]
    fn a_source_stamp_from_before_an_address_change_does_not_hold_the_file_back() {
        let mut known = KnownFileList::new();
        known.add_or_update(published_record([0x44; 16], true, false));
        let stamped = known
            .iter_records()
            .next()
            .expect("one record")
            .last_ember_source_publish;
        for (valid_since, scheduled) in [(i64::from(stamped) - 60, true), (i64::from(stamped), false)] {
            let mut source_at = HashMap::new();
            let mut source_unix = HashMap::new();
            let mut keyword_at = HashMap::new();
            let mut keyword_unix = HashMap::new();
            let mut published = HashSet::new();
            hydrate_ember_publish_schedule(
                &known,
                valid_since,
                &mut source_at,
                &mut source_unix,
                &mut keyword_at,
                &mut keyword_unix,
                &mut published,
            );
            assert_eq!(source_at.contains_key(&[0x44; 16]), scheduled);
            assert!(published.contains(&[0x44; 16]));
            assert!(source_unix.contains_key(&[0x44; 16]));
            assert!(
                keyword_at.contains_key(&[0x44; 16]),
                "keyword records carry no address"
            );
        }
    }

    /// Only a move to a different address voids the source schedule. Knowing no
    /// address counts as a move, because nothing then says which address the
    /// saved stamps were earned under.
    #[test]
    fn the_source_address_changes_only_when_a_different_one_is_adopted() {
        let a = Ipv4Addr::new(203, 0, 113, 7);
        let b = Ipv4Addr::new(198, 51, 100, 9);
        let mut address = EmberSourceAddress::default();
        assert!(address.adopt(a, 1_000));
        assert_eq!(address, EmberSourceAddress { ip: Some(a), since: 1_000, ..Default::default() });
        assert!(!address.adopt(a, 2_000), "the same address is not a move");
        assert_eq!(address.since, 1_000, "and keeps its original date");
        assert!(address.adopt(b, 3_000));
        assert_eq!(address, EmberSourceAddress { ip: Some(b), since: 3_000, ..Default::default() });
    }

    #[test]
    fn a_changed_port_or_verdict_republishes_once_and_an_unknown_one_does_not() {
        let mut a = EmberSourceAddress::default();
        assert!(!a.adopt_reach(4662, None, 10_000), "never saved: noted, not a move");
        assert_eq!((a.tcp_port, a.since), (Some(4662), 0));
        assert!(a.adopt_reach(5000, None, 20_000));
        assert!(!a.adopt_reach(6000, None, 20_300), "inside the floor");
        assert_eq!(a.tcp_port, Some(5000), "and not taken up, so it is asked again");
        assert!(a.adopt_reach(6000, None, 20_600));

        let mut relayed = EmberSourceAddress { firewalled: Some(true), ..Default::default() };
        assert!(!relayed.adopt_reach(7000, None, 30_000), "untested is not open");
        assert!(!relayed.adopt_reach(7001, Some(true), 30_000), "nobody dials the port");
        assert!(relayed.adopt_reach(7001, Some(false), 30_000));
        assert_eq!(relayed.tcp_port, Some(7001));
    }

    #[test]
    fn the_configured_port_is_not_taken_for_the_outside_one_too_soon() {
        let minute = std::time::Duration::from_secs(60);
        assert!(!ember_port_settled(None, None, true, minute));
        assert!(ember_port_settled(Some(4662), None, true, minute));
        assert!(ember_port_settled(None, Some(40_123), true, minute));
        assert!(ember_port_settled(None, None, false, minute), "nothing will report one");
        assert!(ember_port_settled(None, None, true, EMBER_PORT_SETTLE));
    }

    #[test]
    fn an_address_file_without_a_port_still_loads() {
        let old: EmberSourceAddress =
            serde_json::from_slice(br#"{"ip":"203.0.113.7","since":1700000000}"#).expect("old file");
        assert_eq!(old.ip, Some(Ipv4Addr::new(203, 0, 113, 7)));
        assert_eq!((old.since, old.tcp_port, old.firewalled), (1_700_000_000, None, None));
    }

    #[test]
    fn the_source_address_survives_a_restart() {
        let dir = std::env::temp_dir().join(format!(
            "ember-source-address-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = ember_source_address_path(&dir);
        assert_eq!(load_ember_source_address(&path), EmberSourceAddress::default());

        let saved = EmberSourceAddress {
            ip: Some(Ipv4Addr::new(203, 0, 113, 7)),
            since: 1_700_000_000,
            tcp_port: Some(4662),
            firewalled: Some(false),
        };
        save_ember_source_address(&path, &saved);
        assert_eq!(load_ember_source_address(&path), saved);

        std::fs::write(&path, b"not json").expect("overwrite");
        assert_eq!(
            load_ember_source_address(&path),
            EmberSourceAddress::default(),
            "unreadable is unknown, which republishes once"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

pub(super) fn sync_ember_source_publish_to_known(
    unix_map: &HashMap<[u8; 16], u32>,
    known_files: &mut KnownFileList,
) {
    for (hash, ts) in unix_map {
        known_files.set_last_ember_source_publish(hash, *ts);
    }
}

pub(super) fn sync_ember_keyword_publish_to_known(
    unix_map: &HashMap<[u8; 16], u32>,
    known_files: &mut KnownFileList,
) {
    for (hash, ts) in unix_map {
        known_files.set_last_ember_keyword_publish(hash, *ts);
    }
}

pub(super) fn sync_ember_publish_to_known(
    source_unix: &HashMap<[u8; 16], u32>,
    keyword_unix: &HashMap<[u8; 16], u32>,
    known_files: &mut KnownFileList,
) {
    sync_ember_source_publish_to_known(source_unix, known_files);
    sync_ember_keyword_publish_to_known(keyword_unix, known_files);
}

/// How long the count of files Ember can publish is kept. Counting them walks
/// the whole library, and the Ember page asks every 2.5 seconds.
const EMBER_PUBLISHABLE_TOTAL_KEPT: std::time::Duration = std::time::Duration::from_secs(30);

/// How many files of the library Ember can publish, for the Ember page: up to
/// [`EMBER_PUBLISHABLE_TOTAL_KEPT`] old, but never from before the shares last
/// changed.
pub(super) async fn ember_publishable_total(
    state: &mut NetworkState,
    local_index: &Arc<RwLock<LocalIndex>>,
    known_files: &KnownFileList,
) -> u32 {
    if let Some((at, total)) = state.ember_publishable_total {
        if at.elapsed() < EMBER_PUBLISHABLE_TOTAL_KEPT {
            return total;
        }
    }
    let total = {
        // By Ember's own rule rather than KAD's publish list, which also holds
        // files still waiting for their BLAKE3 digest: those can never get an
        // Ember record, so counting them left "X of Y" short for good. So did
        // files on an unplugged drive.
        let idx = local_index.read().await;
        let restricted = collect_friends_only_hashes(&idx, known_files);
        let mut seen: HashSet<String> = HashSet::new();
        idx.all_files()
            .iter()
            .filter(|f| {
                is_ember_publishable(f)
                    && kad_may_advertise_complete(f, known_files, &restricted)
                    && seen.insert(f.hash.to_ascii_lowercase())
            })
            .count()
            .min(u32::MAX as usize) as u32
    };
    // Before known.met is read none may be published, which is no count to keep.
    if known_files.is_authoritative() {
        state.ember_publishable_total = Some((std::time::Instant::now(), total));
    }
    total
}

/// Least time between two republishes of the library over a changed port or
/// verdict, so one that keeps changing cannot republish it every few minutes.
const EMBER_REACH_REPUBLISH_FLOOR_SECS: i64 = 600;

impl EmberSourceAddress {
    /// Take `ip` as the address source records are published under from
    /// `now_unix` on. Returns whether that is a change, including from no
    /// address at all — in which case nothing says which address the saved
    /// stamps were earned under, and republishing is the safe direction.
    pub(super) fn adopt(&mut self, ip: Ipv4Addr, now_unix: i64) -> bool {
        if self.ip == Some(ip) {
            return false;
        }
        self.ip = Some(ip);
        self.since = now_unix;
        true
    }

    /// Whether the records out say something else than `tcp_port` and
    /// `firewalled` (`None`: not tested). What was never saved has not moved.
    fn reach_moved(&self, tcp_port: u16, firewalled: Option<bool>) -> bool {
        let verdict_moved = self.firewalled.is_some() && firewalled.is_some() && self.firewalled != firewalled;
        let relayed = firewalled.or(self.firewalled) == Some(true);
        verdict_moved || (!relayed && self.tcp_port.is_some_and(|port| port != tcp_port))
    }

    fn set_reach(&mut self, tcp_port: u16, firewalled: Option<bool>) {
        self.firewalled = firewalled.or(self.firewalled);
        if self.firewalled != Some(true) {
            self.tcp_port = Some(tcp_port);
        }
    }

    /// Take up `tcp_port` and `firewalled`. Returns whether the records out are
    /// wrong now. Within the floor nothing is taken up, so a later pass asks
    /// again.
    pub(super) fn adopt_reach(&mut self, tcp_port: u16, firewalled: Option<bool>, now_unix: i64) -> bool {
        let moved = self.reach_moved(tcp_port, firewalled);
        if moved {
            if (0..EMBER_REACH_REPUBLISH_FLOOR_SECS).contains(&now_unix.saturating_sub(self.since)) {
                return false;
            }
            self.since = now_unix;
        }
        self.set_reach(tcp_port, firewalled);
        moved
    }
}

pub(super) fn ember_source_address_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("ember_source_address.json")
}

/// Unreadable is treated as unknown: the cost is one republish of the library.
pub(super) fn load_ember_source_address(path: &std::path::Path) -> EmberSourceAddress {
    crate::security::recover_interrupted_replace(path);
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub(super) fn save_ember_source_address(path: &std::path::Path, address: &EmberSourceAddress) {
    let Ok(bytes) = serde_json::to_vec(address) else {
        return;
    };
    if let Err(e) = crate::security::atomic_write(path, &bytes, true) {
        debug!("Failed to persist the Ember source-record address: {e}");
    }
}

/// Note that source records will carry `ip` from now on, and when that differs
/// from the address they were published under, drop everything that vouches
/// for records naming the old one.
///
/// The republish clock goes so the next tick re-announces with the new
/// address; the per-tick budget spreads a large library out. Records not yet
/// sent go too — storers bind a source record to its sender's address and
/// refuse the stale ones, charging their files failed rounds — as do the
/// pending sets, and copies already in flight are voided, so a late ack or
/// timeout for a record that went out under the old address cannot settle the
/// round that republishes it.
pub(super) fn note_ember_source_address(state: &mut NetworkState, ip: Ipv4Addr) {
    if !state
        .ember_source_address
        .adopt(ip, chrono::Utc::now().timestamp())
    {
        return;
    }
    state.ember_source_address_dirty = true;
    void_ember_source_publishes(state);
}

/// Make every source record due again and let go of those not yet settled. See
/// [`note_ember_source_address`].
fn void_ember_source_publishes(state: &mut NetworkState) {
    state.ember_source_publish_at.clear();
    state
        .ember_batch_publish
        .drop_kind(EmberPublishKind::Source);
    state
        .ember_batch_publish
        .void_in_flight_kind(EmberPublishKind::Source);
    state.ember_pending_proxy_overlay.clear();
    state
        .ember_publish_unplaced
        .retain(|(_, kind), _| *kind != EmberPublishKind::Source);
    state
        .ember_publish_placed
        .retain(|(_, kind)| *kind != EmberPublishKind::Source);
    state
        .ember_publish_partial
        .retain(|(_, kind), _| *kind != EmberPublishKind::Source);
}

/// How long after the start the port seen from outside may still be unknown:
/// STUN reports a remapped one only once something is connected, and then twice.
const EMBER_PORT_SETTLE: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Whether the TCP port we advertise can be held against the saved one. Until
/// UPnP or STUN has reported it is only the configured port, and a node behind a
/// router that remaps it would replace right records with wrong ones at every
/// start.
fn ember_port_settled(
    upnp: Option<u16>,
    stun: Option<u16>,
    stun_enabled: bool,
    since_start: std::time::Duration,
) -> bool {
    upnp.is_some() || stun.is_some() || !stun_enabled || since_start >= EMBER_PORT_SETTLE
}

/// Publish the library again when our TCP port or its verdict is no longer what
/// the records out say, whether it changed in this session or between two.
fn note_ember_source_reach(state: &mut NetworkState, tcp_port: u16, firewalled: Option<bool>) {
    if !ember_port_settled(
        state.upnp_tcp_port,
        state.external_tcp_port,
        state.stun_keepalive_enabled,
        state.session_started.elapsed(),
    ) {
        return;
    }
    let seen = (tcp_port, firewalled);
    let settled = state.ember_source_reach_seen.replace(seen) == Some(seen);
    if !settled || tcp_port == 0 {
        return;
    }
    let before = state.ember_source_address;
    let moved = state
        .ember_source_address
        .adopt_reach(tcp_port, firewalled, chrono::Utc::now().timestamp());
    state.ember_source_address_dirty |= state.ember_source_address != before;
    if moved {
        info!("Ember: our TCP port or its firewall state changed; publishing source records again");
        void_ember_source_publishes(state);
    }
}

/// Take up what source records say from now on where the caller has already made
/// the library due, so that [`note_ember_source_reach`] does not do it again.
fn record_ember_source_reach(state: &mut NetworkState, tcp_port: u16, firewalled: bool) {
    state.ember_source_address.set_reach(tcp_port, Some(firewalled));
    state.ember_source_address.since = chrono::Utc::now().timestamp();
    state.ember_source_address_dirty = true;
}

/// How often we re-announce an Ember DHT *source* record for each shared
/// file. Source records are never relayed by other nodes (the publisher's
/// IP is bound at store time), so the publisher must re-announce within the
/// record TTL. 2 h is deliberately tighter than KAD's own source cadence
/// (`kad::publish::REPUBLISH_SOURCE_SECS`, 5 h) and leaves three times the margin
/// against the 6 h `SOURCE_RECORD_TTL`.
///
/// That margin is what covers a library too large for a pass to finish in one
/// interval. `ember_source_files_per_tick` sizes a pass to fit this interval, but
/// only up to `EMBER_SOURCE_PUBLISH_MAX_PER_TICK` (256 a tick, on 60 s ticks):
/// past roughly 30,000 publishable files a pass runs longer than 2 h, and past
/// roughly 90,000 longer than the 6 h TTL, at which point the oldest records lapse
/// before the round-robin returns to them. (The 25 % headroom above is gone a
/// little earlier, around 24,500, which is not the same thing as overrunning.) A
/// small routing table lowers both figures, since the same function will not queue
/// more than the flush can deliver. Raising the ceiling would trade that for more
/// traffic per tick on every node, so it stays where it is and the limit is
/// recorded here instead.
pub(super) const EMBER_SOURCE_REPUBLISH: std::time::Duration = std::time::Duration::from_secs(2 * 3600);
/// Live window for a source record on the DHT (matches `dht/store.rs`).
pub(super) const EMBER_SOURCE_RECORD_TTL: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
/// Live window for a keyword record on the DHT (matches `dht/store.rs`).
pub(super) const EMBER_KEYWORD_RECORD_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// Floor on shared-file source records (re)published per `publish_timer`
/// tick, so a nearly-idle library still makes progress every minute.
pub(super) const EMBER_SOURCE_PUBLISH_MIN_PER_TICK: usize = 5;

/// Hard ceiling on the same, so one tick's selection cannot become an
/// arbitrarily long queue however large the library or the table.
///
/// The binding limit in practice is [`ember_deliverable_records_per_tick`]; this
/// only bounds the extreme.
pub(super) const EMBER_SOURCE_PUBLISH_MAX_PER_TICK: usize = 256;

/// Records a publish tick may queue and still expect the flush to deliver,
/// with each peer paced at `per_peer` records a minute (see
/// [`ember_publish_pace`]).
///
/// A record goes to `min(contacts, K_EMBER_REPLICAS)` peers, so with a table at
/// or below k every peer receives every record and the deliverable total is one
/// peer's minute of allowance. Above k the target sets diverge and the total
/// scales with the table.
///
/// Queueing past this is not free. The overflow is held over by
/// `flush_ember_batch_publish`, and past
/// [`ember_publish::EMBER_MAX_CARRY_OVER_PER_PEER`] it is
/// dropped and its files return to the due pool having achieved nothing — so a
/// budget the flush cannot drain converts directly into wasted signing, wasted
/// cloning, and files that never publish. The keyword path had exactly that
/// shape: up to 96 files a tick, several records each, all landing on the same
/// few peers on a small table.
pub(super) fn ember_deliverable_records_per_tick(contacts: usize, per_peer: usize) -> usize {
    if contacts <= K_EMBER_REPLICAS {
        per_peer
    } else {
        per_peer.saturating_mul(contacts) / K_EMBER_REPLICAS.max(1)
    }
}

/// Keyword records a filename is assumed to yield, for budgeting only.
///
/// `extract_keywords` splits on separators so the real count varies per name;
/// budgeting on an estimate keeps selection O(1) per file rather than tokenising
/// the library every tick. Erring high is the safe direction: underestimating
/// produces a queue the flush cannot drain.
///
/// Four was an under-estimate of about half, which is the unsafe direction. That
/// function splits on nineteen separators plus whitespace, keeps every deduplicated
/// token of three bytes or more, and has no upper bound — a name in the ordinary
/// `Some.Movie.Title.2021.1080p.BluRay.x264-GROUP.mkv` shape yields eight, and
/// scene names commonly run six to ten. So each tick queued roughly twice what the
/// flush could carry, the surplus was held over and eventually dropped, and every
/// dropped record had already cost a signature and a clone and charged its file a
/// publish attempt.
pub(super) const EMBER_KEYWORDS_PER_FILE_ESTIMATE: usize = 8;

/// How many ticks a backlog of due source records should take to drain.
///
/// Only shapes a cold start — a first run, a re-enable (which clears the
/// schedule), or a return from a long outage. In the steady state the backlog
/// is one interval's worth of files and the floor covers it.
pub(super) const EMBER_SOURCE_BACKLOG_DRAIN_TICKS: usize = 10;

/// Media probes one keyword publish tick may start.
///
/// A small slice, so the reads stay a trickle on the disk the transfers use.
/// Nothing is lost by going slower, because a file not yet read publishes
/// without media now and gains it on republish.
pub(super) const MEDIA_PROBES_PER_TICK: usize = 8;

/// The media probe under way, if any: header reads of shared files on the
/// blocking pool, never waited on.
///
/// The keyword tick used to await them, and it runs on the network `select!`,
/// so a share that had gone away or a disk spinning up suspended eD2K, KAD and
/// Ember for as long as the reads took. Now the tick takes what has finished
/// and starts the next slice, and a read that never returns costs only the
/// media of the files after it.
#[derive(Default)]
pub(super) struct EmberMediaProbe {
    task: Option<tokio::task::JoinHandle<Vec<MediaProbed>>>,
}

/// A file's hash, and the media its header held.
type MediaProbed = ([u8; 16], Option<crate::types::MediaMetadata>);

impl EmberMediaProbe {
    /// What the last probe found, once it has finished. Never waits for it.
    async fn take_finished(&mut self) -> Vec<MediaProbed> {
        let Some(task) = self.task.take_if(|task| task.is_finished()) else {
            return Vec::new();
        };
        task.await.unwrap_or_else(|e| {
            debug!("Ember keyword publish: media probe task failed: {e}");
            Vec::new()
        })
    }

    fn is_running(&self) -> bool {
        self.task.is_some()
    }

    /// Read `files` with `read`, unless a probe is under way or has results
    /// waiting. A file whose header makes the reader panic counts as holding
    /// no media, or it would be read again on every pass and take the rest of
    /// its slice with it.
    fn start(
        &mut self,
        files: Vec<([u8; 16], String)>,
        read: impl Fn(&str) -> Option<crate::types::MediaMetadata> + Send + 'static,
    ) {
        if files.is_empty() || self.is_running() {
            return;
        }
        self.task = Some(tokio::task::spawn_blocking(move || {
            files
                .into_iter()
                .map(|(hash, path)| {
                    let media = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| read(&path))).unwrap_or(None);
                    (hash, media)
                })
                .collect()
        }));
    }
}

#[cfg(test)]
mod media_probe_tests {
    use super::*;

    async fn finished(probe: &mut EmberMediaProbe) -> Vec<MediaProbed> {
        for _ in 0..500 {
            let found = probe.take_finished().await;
            if !found.is_empty() {
                return found;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the probe never finished");
    }

    fn file(n: u8) -> ([u8; 16], String) {
        ([n; 16], format!("f{n}.mp3"))
    }

    /// A read that does not come back holds nothing up, and nothing else is
    /// read meanwhile; its result is taken once it does.
    #[tokio::test]
    async fn a_stuck_read_is_not_waited_for_and_runs_alone() {
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        let mut probe = EmberMediaProbe::default();
        probe.start(vec![file(1)], move |_| {
            let _ = stuck.recv();
            None
        });
        assert!(probe.take_finished().await.is_empty(), "returns at once");
        assert!(probe.is_running());
        probe.start(vec![file(2)], |_| None);
        release.send(()).unwrap();
        assert_eq!(finished(&mut probe).await.iter().map(|(hash, _)| hash[0]).collect::<Vec<_>>(), vec![1]);
        assert!(!probe.is_running());
        probe.start(vec![file(2)], |_| None);
        assert_eq!(finished(&mut probe).await.len(), 1, "the next slice may be read now");
    }

    #[tokio::test]
    async fn a_header_that_breaks_the_reader_counts_as_no_media() {
        let mut probe = EmberMediaProbe::default();
        probe.start(vec![file(1), file(2)], |path| {
            assert!(path != "f1.mp3", "a broken header");
            Some(crate::types::MediaMetadata { bitrate: Some(320), ..Default::default() })
        });
        let found = finished(&mut probe).await;
        assert_eq!(found.len(), 2);
        assert!(found[0].1.is_none());
        assert_eq!(found[1].1.as_ref().and_then(|media| media.bitrate), Some(320));
    }
}

/// Which of this tick's due files still need reading for media.
///
/// `scanned` answers "has this hash been probed", or `None` for a hash known.met
/// has never heard of — which is not the same as unprobed and must not be treated
/// as a reason to read a disk, since there would be nowhere to record the answer.
///
/// Split out from [`maybe_publish_ember_keywords`] to be testable: the selection is
/// where the cost lives, and dropping the already-probed check would silently
/// re-read the whole library on every republish tick — exactly what the durable
/// scanned marker exists to prevent.
pub(super) fn files_needing_media_probe(
    due: &[([u8; 16], u64, String, [u8; 32], String)],
    scanned: impl Fn(&[u8; 16]) -> Option<bool>,
    limit: usize,
) -> Vec<([u8; 16], String)> {
    due.iter()
        .filter(|(hash, _, _, _, path)| {
            // An empty path is a row with nothing to read; it is skipped rather
            // than marked scanned, because a later scan may fill the path in.
            !path.is_empty() && scanned(hash) == Some(false)
        })
        .take(limit)
        .map(|(hash, _, _, _, path)| (*hash, path.clone()))
        .collect()
}

/// The constraints an Ember keyword search attaches to its `FIND_VALUE`s.
///
/// A function so the choice is testable and stated once. Availability is
/// deliberately absent: KAD can filter on it because its keyword entries carry a
/// publisher-claimed source count, while an Ember record carries none and the
/// number the search page shows counts distinct publishers across the network,
/// which no single responder can see.
///
/// A size of zero is the search page's "no limit", as on every other search
/// path, so it is not sent: a responder reads `max_size` as a hard ceiling.
pub(super) fn ember_keyword_constraints(
    file_type_filter: Option<String>,
    min_size: Option<u64>,
    max_size: Option<u64>,
    file_extension: Option<String>,
) -> ember::dht::messages::ValueConstraints {
    ember::dht::messages::ValueConstraints {
        min_size: min_size.filter(|v| *v > 0),
        max_size: max_size.filter(|v| *v > 0),
        // A responder compares one type exactly, so it would answer Program
        // without the archives and disc images Program covers; those rows are
        // narrowed here instead.
        file_type: file_type_filter.filter(|t| t != "Pro"),
        file_extension,
        extra_keys: Vec::new(),
    }
}

/// Files whose source records go out this tick, for a library of
/// `publishable` files with `due` of them currently past their interval.
///
/// Two things have to hold. A full pass must fit inside
/// [`EMBER_SOURCE_REPUBLISH`], or the files past the cut are never published
/// at all — a fixed five per tick covered only 600 files, the same silent
/// cliff [`ember_keyword_files_per_tick`] exists to avoid. And a cold start
/// should not take a whole pass to become findable: at five per tick a
/// 160-file library needed half an hour before its last file existed on the
/// network. The steady-state term guarantees the first, the backlog term the
/// second, and the ceiling keeps either from outrunning the flush.
///
/// `contacts` is the routing-table size, which decides how much the flush can
/// actually deliver — see [`ember_deliverable_records_per_tick`]. A source file
/// is one record, so files and records are the same currency here.
pub(super) fn ember_source_files_per_tick(
    publishable: usize,
    due: usize,
    contacts: usize,
    per_peer: usize,
) -> usize {
    let ticks_per_cycle =
        (EMBER_SOURCE_REPUBLISH.as_secs() / EMBER_MAINT_INTERVAL.as_secs()).max(1) as usize;
    // Round up, then add ~25% headroom for ticks lost to an empty routing
    // table or a failed flush.
    let steady = publishable.div_ceil(ticks_per_cycle);
    let steady = steady + steady.div_ceil(4);
    let drain = due.div_ceil(EMBER_SOURCE_BACKLOG_DRAIN_TICKS);
    let deliverable = ember_deliverable_records_per_tick(contacts, per_peer)
        .max(EMBER_SOURCE_PUBLISH_MIN_PER_TICK);
    steady
        .max(drain)
        .clamp(
            EMBER_SOURCE_PUBLISH_MIN_PER_TICK,
            EMBER_SOURCE_PUBLISH_MAX_PER_TICK,
        )
        .min(deliverable)
}

// ── DHT keyword publishing (slice 8) ──

/// How often we re-announce Ember DHT *keyword* records for each shared
/// file. Unlike source records, keyword records are replicated by other
/// nodes (`take_republish_batch`), so the publisher's own re-announce
/// cadence can be slower; 12 h matches the KAD keyword-republish spirit
/// and sits inside the 24 h record TTL.
pub(super) const EMBER_KEYWORD_REPUBLISH: std::time::Duration = std::time::Duration::from_secs(12 * 3600);

/// When a keyword round that lost one of its keys comes back for another go.
/// See [`EmberPublishSchedule::finish_round`].
pub(super) const EMBER_KEYWORD_PARTIAL_RETRY: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Floor on how many files' keyword records are (re)published per tick.
///
/// The real budget is derived from library size by
/// [`ember_keyword_files_per_tick`] so a whole library cycles inside the
/// record TTL; this is only the minimum for a small library.
pub(super) const EMBER_KEYWORD_PUBLISH_MIN_PER_TICK: usize = 2;

/// Ceiling on files per tick, so one tick cannot queue an unbounded burst
/// even for an enormous library. At the batch sizes the publisher produces
/// this is a few hundred datagrams, spread across the k closest peers.
pub(super) const EMBER_KEYWORD_PUBLISH_MAX_PER_TICK: usize = 96;

/// How many ticks a backlog of files due for keyword records should take to
/// drain, as [`EMBER_SOURCE_BACKLOG_DRAIN_TICKS`] is for sources.
pub(super) const EMBER_KEYWORD_BACKLOG_DRAIN_TICKS: usize = 10;

/// Files whose keyword records should go out this tick for a library of
/// `publishable` files, `due` of them past their interval, to complete a full
/// cycle within its republish interval.
///
/// Publishing a fixed two files per minute caps the library at about 1,400
/// files before the cycle stops fitting inside the 12-hour interval, and
/// everything beyond that silently never gets republished. The budget
/// therefore follows library size: one full pass per interval, plus a little
/// headroom for ticks lost to an empty routing table or a failed flush.
///
/// And it drains a backlog, as the source budget does. The steady term alone
/// spread a cold start — a first run, a re-enable, a return from an outage —
/// over the whole twelve-hour interval even where the flush could carry it in
/// minutes, so most of a library stayed out of search for hours.
///
/// Then bounded by what the flush can deliver. Unlike a source file, a keyword
/// file is *several* records — one per keyword, each to its own target set — so
/// the file budget has to be divided by
/// [`EMBER_KEYWORDS_PER_FILE_ESTIMATE`] before comparing against
/// [`ember_deliverable_records_per_tick`]. Without that division a small table
/// was asked for several hundred records a tick and could carry a few dozen.
pub(super) fn ember_keyword_files_per_tick(
    publishable: usize,
    due: usize,
    contacts: usize,
    per_peer: usize,
) -> usize {
    let ticks_per_cycle =
        (EMBER_KEYWORD_REPUBLISH.as_secs() / EMBER_MAINT_INTERVAL.as_secs()).max(1) as usize;
    // Round up, then add ~25% headroom.
    let per_tick = publishable.div_ceil(ticks_per_cycle);
    let with_headroom = per_tick + per_tick.div_ceil(4);
    let drain = due.div_ceil(EMBER_KEYWORD_BACKLOG_DRAIN_TICKS);
    let deliverable_files = (ember_deliverable_records_per_tick(contacts, per_peer)
        / EMBER_KEYWORDS_PER_FILE_ESTIMATE.max(1))
    .max(EMBER_KEYWORD_PUBLISH_MIN_PER_TICK);
    with_headroom
        .max(drain)
        .clamp(
            EMBER_KEYWORD_PUBLISH_MIN_PER_TICK,
            EMBER_KEYWORD_PUBLISH_MAX_PER_TICK,
        )
        .min(deliverable_files)
}

/// The records of a tick sources may take, out of the `deliverable` the flush
/// can carry, with `keywords_due` files' keyword records waiting.
///
/// Half, while keywords wait. Each publisher was sized to the whole flush on
/// its own, and sources go first, so a source backlog (a first run, an address
/// change, a firewalled node's restart) filled the queue every tick, the
/// backed-up gate turned the keyword pass away, and for a large library the
/// files left search for the better part of an hour.
pub(super) fn ember_source_record_share(deliverable: usize, keywords_due: usize) -> usize {
    if keywords_due == 0 {
        deliverable
    } else {
        deliverable - deliverable / 2
    }
}

/// Files whose keyword records may go out after sources took `source_records`
/// of the `deliverable` records this tick.
pub(super) fn ember_keyword_files_left(deliverable: usize, source_records: usize) -> usize {
    (deliverable.saturating_sub(source_records) / EMBER_KEYWORDS_PER_FILE_ESTIMATE.max(1))
        .max(EMBER_KEYWORD_PUBLISH_MIN_PER_TICK)
}

/// Source files a tick can publish, tick after tick, out of `deliverable`
/// records: the share sources keep while keywords wait — which for a library
/// too large to keep whole is every tick — and through `buddies` buddies, when
/// firewalled, no more than they relay for one sender between them.
pub(super) fn ember_source_sustained_per_tick(deliverable: usize, buddies: usize) -> usize {
    let mut per_tick = ember_source_record_share(deliverable, 1).min(EMBER_SOURCE_PUBLISH_MAX_PER_TICK);
    if buddies > 0 {
        per_tick = per_tick.min(ember_buddy_relays_per_tick().saturating_mul(buddies));
    }
    per_tick.max(EMBER_SOURCE_PUBLISH_MIN_PER_TICK)
}

/// Records one buddy relays for us a publish tick: its per-sender allowance.
fn ember_buddy_relays_per_tick() -> usize {
    ember::dht::engine::MAX_PROXY_FORWARDS_PER_SENDER.saturating_mul(EMBER_MAINT_INTERVAL.as_secs() as usize)
        / (ember::dht::engine::PROXY_FORWARD_WINDOW.as_secs() as usize).max(1)
}

/// Most buddies a firewalled publisher names at once. Two keep on what a
/// reachable node at the default pace does; a third covers storers that
/// advertise a faster one. Each is one more peer that relays for us and is
/// pinged to keep our NAT open to it.
pub(super) const EMBER_MAX_SOURCE_BUDDIES: usize = 3;

/// Buddies a firewalled library of `publishable` files wants named: as many
/// as keep it on whole and callable, one at the least. A buddy remembers
/// callbacks for only the files we proxied through it most recently, far
/// fewer than its allowance keeps on, so that is what decides.
pub(super) fn ember_source_buddies_wanted(publishable: usize) -> usize {
    let kept_on = ember_continuous_capacity(ember_buddy_relays_per_tick(), EMBER_SOURCE_RECORD_TTL);
    let per_buddy = kept_on.clamp(1, ember::dht::engine::MAX_CALLBACK_FILES_PER_CLIENT);
    publishable.div_ceil(per_buddy).clamp(1, EMBER_MAX_SOURCE_BUDDIES)
}

/// The buddy a firewalled source record names, as its trailer does: node,
/// endpoint and key. A file is republished once its record's no longer
/// matches one we name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EmberRecordBuddy {
    node: ember::dht::EmberNodeId,
    ip: Ipv4Addr,
    udp_port: u16,
    noise_pub: [u8; 32],
}

impl EmberRecordBuddy {
    pub(super) fn named(contact: &ember::dht::EmberContact, buddy: &ember::dht::publish::SourceBuddy) -> Self {
        EmberRecordBuddy { node: contact.node_id, ip: buddy.ip, udp_port: buddy.udp_port, noise_pub: buddy.noise_pub }
    }
}

/// A named buddy a publish pass sends through, and how many more of its
/// per-sender allowance the pass may spend.
pub(super) struct EmberRelaySlot {
    pub(super) contact: ember::dht::EmberContact,
    pub(super) buddy: ember::dht::publish::SourceBuddy,
    pub(super) left: usize,
}

/// The relay a file's record goes through: the one it names already, while
/// that one has room and carries no more than its share of our files, else
/// the one with room whose records name the fewest (`carried`, by relay). A
/// buddy remembers callbacks for only so many of our files, so one that
/// served alone for a while, as one does after every start, hands the excess
/// to the others as it comes due rather than keeping what it will forget.
pub(super) fn ember_pick_relay(
    relays: &[EmberRelaySlot],
    names: Option<&EmberRecordBuddy>,
    carried: &[usize],
) -> Option<usize> {
    let has_room = |relay: &EmberRelaySlot| relay.left > 0;
    let load = |at: usize| carried.get(at).copied().unwrap_or(0);
    let share = carried.iter().sum::<usize>().div_ceil(relays.len().max(1));
    let lightest = (0..relays.len()).filter(|&at| has_room(&relays[at])).min_by_key(|&at| load(at));
    match ember_relay_named(relays, names).filter(|&at| has_room(&relays[at])) {
        // Moved only to one lighter by more than the file itself, or two
        // buddies carrying the same would trade files back and forth.
        Some(own) if load(own) > share => match lightest {
            Some(other) if load(other) + 1 < load(own) => Some(other),
            _ => Some(own),
        },
        Some(own) => Some(own),
        None => lightest,
    }
}

/// Which of `relays` a record naming `names` names.
pub(super) fn ember_relay_named(relays: &[EmberRelaySlot], names: Option<&EmberRecordBuddy>) -> Option<usize> {
    let names = names?;
    relays
        .iter()
        .position(|relay| EmberRecordBuddy::named(&relay.contact, &relay.buddy) == *names)
}

/// Keyword files a tick can publish, tick after tick, out of `deliverable`
/// records, with sources taking their share first.
pub(super) fn ember_keyword_sustained_per_tick(deliverable: usize) -> usize {
    ember_keyword_files_left(deliverable, ember_source_record_share(deliverable, 1))
        .min(EMBER_KEYWORD_PUBLISH_MAX_PER_TICK)
}

/// Files a pass publishing `files_per_tick` a tick keeps on the network without
/// a gap: each one refreshed before its `record_ttl` runs out.
///
/// A fifth short of the full lifetime, the same headroom the per-tick budgets
/// leave for ticks lost to an empty table or a failed flush.
pub(super) fn ember_continuous_capacity(files_per_tick: usize, record_ttl: std::time::Duration) -> usize {
    let ticks = (record_ttl.as_secs() / EMBER_MAINT_INTERVAL.as_secs()).max(1) as usize;
    files_per_tick.saturating_mul(ticks).saturating_mul(4) / 5
}

/// How much a file is worth keeping on the network when not all of a library
/// can be: how often it has been asked for, then how much of it has been sent.
pub(super) fn ember_publish_priority(file: &FileInfo) -> (u32, u64) {
    (
        file.alltime_requests.max(file.requests),
        file.alltime_transferred.max(file.bytes_transferred),
    )
}

/// One library file as [`ember_kept_files`] weighs it.
pub(super) struct EmberKeepCandidate {
    /// See [`ember_publish_priority`].
    pub(super) priority: (u32, u64),
    /// The file's modification time, Unix seconds: how recently it arrived,
    /// since a finished download is written last and the index keeps no time
    /// a share was added.
    pub(super) modified_at: i64,
    pub(super) hash: [u8; 16],
}

/// Of a kept subset, the share held for the newest files rather than the
/// most requested: one in this many.
pub(super) const EMBER_KEPT_NEWEST_SHARE: usize = 10;

/// The files a pass keeps publishing when `candidates` holds more than it can
/// keep up, or `None` when they all fit.
///
/// Most of `capacity` goes to the files of highest priority, ties to the lower
/// hash so the cut falls in the same place every tick. A tenth goes to the
/// newest of the rest: priority is earned by being asked for, and a file
/// nobody can find on Ember could otherwise only earn it through KAD and the
/// servers.
///
/// A library past what the network can hold used to rotate: every file went
/// out in turn, stayed for a record's lifetime, and was gone until its turn
/// came round again, so no file — however wanted — was findable all the time.
/// Keeping a fixed set instead leaves the rest to KAD and the servers, which
/// carry them anyway.
pub(super) fn ember_kept_files(
    mut candidates: Vec<EmberKeepCandidate>,
    capacity: usize,
) -> Option<HashSet<[u8; 16]>> {
    if candidates.len() <= capacity {
        return None;
    }
    let newest = capacity / EMBER_KEPT_NEWEST_SHARE;
    candidates.sort_unstable_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.hash.cmp(&b.hash)));
    let mut rest = candidates.split_off(capacity - newest);
    let mut kept: HashSet<[u8; 16]> = candidates.into_iter().map(|c| c.hash).collect();
    rest.sort_unstable_by(|a, b| b.modified_at.cmp(&a.modified_at).then_with(|| a.hash.cmp(&b.hash)));
    kept.extend(rest.into_iter().take(newest).map(|c| c.hash));
    Some(kept)
}

/// The capacity a pass cuts its kept subset at: the one it last used while
/// `computed` stays within a tenth of it, `computed` once it moves further.
///
/// Capacity follows the contact count and the pace storers advertise, which
/// move a little from minute to minute. Cutting at each new figure sent the
/// files at the edge in and out of the subset, and a file dropped for a few
/// minutes is a file whose records lapse and must be placed again.
pub(super) fn ember_steady_capacity(held: Option<usize>, computed: usize) -> usize {
    match held {
        Some(held) if held.abs_diff(computed) <= computed / 10 => held,
        _ => computed,
    }
}

/// How often a download re-queries the Ember DHT for sources, indexed by
/// how many times it has already searched (slice 9): eager at first, then
/// progressively calmer so a long-running download isn't a steady DHT load.
/// Its own schedule, not KAD's: the Ember DHT is not held to eMule's hourly
/// source-search cadence (`kad_source_search_interval`).
pub(super) fn ember_source_search_interval(search_count: u32) -> std::time::Duration {
    let secs = match search_count {
        0 => 0,
        1 => 30,
        2 => 60,
        3 => 300,
        4 => 900,
        _ => 1800,
    };
    std::time::Duration::from_secs(secs)
}

/// Hand one signed DHT frame to the transport for `contact`. `Some(true)` when
/// it is queued behind a Noise handshake, `Some(false)` when it went out, and
/// `None` when it could not be sent.
async fn send_ember_dht_frame(
    socket: &UdpSocket,
    state: &mut NetworkState,
    contact: &ember::dht::EmberContact,
    frame: &[u8],
) -> Option<bool> {
    let (packet, behind_handshake) =
        match state
            .ember_transport
            .prepare_outgoing(contact.addr, Some(&contact.noise_pub), frame)
        {
            ember::transport::OutgoingResult::Ready { packet } => (packet, false),
            ember::transport::OutgoingResult::HandshakeStarted { packet } => (packet, true),
            ember::transport::OutgoingResult::Queued => return Some(true),
            ember::transport::OutgoingResult::Error(e) => {
                debug!("Ember DHT: transport error for {}: {e}", contact.addr);
                return None;
            }
        };
    match send_ember_udp(socket, &packet, contact.addr, &state.ember_dht_overhead).await {
        Ok(_) => Some(behind_handshake),
        Err(e) => {
            debug!("Ember DHT: send to {} failed: {e}", contact.addr);
            None
        }
    }
}

/// Offer queued replication records to the storers that answer `STORE_OFFER`.
///
/// A record the storer asks for joins the batch queue for that storer alone
/// when its ack arrives (`handle_ember_dht_message`), paced and acked like any
/// other. An offer that goes unanswered, or a record that cannot be offered,
/// makes the record due again, so a lost offer costs one replication cycle and
/// never the record. A storer that has stopped saying it answers offers is
/// sent its records whole.
pub(super) async fn flush_ember_store_offers(socket: &UdpSocket, state: &mut NetworkState) {
    let now = std::time::Instant::now();
    state.ember_publish_pass.offers.unanswered += state.ember_store_offers.unanswered_count(now);
    for lost in state.ember_store_offers.expire(now) {
        state
            .ember_dht
            .mark_republish_due(&lost.record.key, &lost.record.record_signature);
    }
    let unanswered = state.ember_store_offers.take_unanswered_peers();
    ember_forget_offers_ignored(&mut state.ember_dht, unanswered);
    for node_id in state.ember_store_offers.destinations() {
        let Some((contact, mut records)) = state.ember_store_offers.take(&node_id) else {
            continue;
        };
        let refused = ember_addr_ip_verdict(state, contact.addr).refuses();
        if refused || !state.ember_dht.peer_answers_store_offers(&node_id) {
            for queued in records {
                if refused
                    || !state
                        .ember_batch_publish
                        .enqueue(std::slice::from_ref(&contact), queued.reference, queued.record.clone())
                {
                    state
                        .ember_dht
                        .mark_republish_due(&queued.record.key, &queued.record.record_signature);
                }
            }
            continue;
        }
        let mut frames = 0usize;
        while !records.is_empty() && frames < EMBER_MAX_OFFER_FRAMES_PER_PEER {
            let rest = records.split_off(records.len().min(ember::dht::messages::MAX_STORE_OFFER_ENTRIES));
            let offer = std::mem::replace(&mut records, rest);
            let entries = offer.iter().map(|queued| ember_offer_entry(&queued.record)).collect();
            let (request_id, frame) = state.ember_dht.build_store_offer(entries);
            let Some(behind_handshake) = send_ember_dht_frame(socket, state, &contact, &frame).await else {
                let mut back = offer;
                back.append(&mut records);
                records = back;
                break;
            };
            state.ember_publish_pass.offered += offer.len();
            state.ember_store_offers.note_sent(
                request_id,
                &contact,
                offer,
                ember_batch_ack_deadline(now, behind_handshake),
                chrono::Utc::now().timestamp(),
            );
            frames += 1;
        }
        for dropped in state.ember_store_offers.carry_over(&contact, records) {
            state
                .ember_dht
                .mark_republish_due(&dropped.record.key, &dropped.record.record_signature);
        }
    }
}

/// Send everything the batch publisher has queued, one or more `STORE_BATCH`
/// datagrams per destination.
///
/// Whatever a destination's frame budget could not carry is held over for the
/// next flush rather than discarded. Dropping it looked harmless because the
/// file stayed due, but the file had already been charged a publish attempt at
/// selection: three ticks of that parked it for a full republish interval
/// without one of its records ever having left the host.
/// Totals accumulate into `state.ember_publish_pass.flush` rather than being
/// returned, because the drain runs both from the publish tick and from its own
/// timer and the heartbeat wants the sum of both.
pub(super) async fn flush_ember_batch_publish(socket: &UdpSocket, state: &mut NetworkState) {
    let mut stats = EmberFlushStats::default();
    let flush_at = std::time::Instant::now();
    state.ember_batch_publish.prune_sent_window(flush_at);
    // A record is released only once no other copy of it is still queued or in
    // flight; those can still place it, and settle its file when they resolve.
    let stale = state.ember_batch_publish.expire_queued(flush_at);
    let (dropped, rearmed) = release_ember_queued_records(state, stale);
    stats.records_dropped += dropped;
    stats.records_rearmed += rearmed;
    let destinations: Vec<ember::dht::EmberNodeId> =
        state.ember_batch_publish.queued.keys().copied().collect();

    for node_id in destinations {
        let Some((contact, mut queued)) = state.ember_batch_publish.queued.remove(&node_id) else {
            continue;
        };
        // What this peer will still accept this minute. Sending past it wastes
        // the records outright: the storer's rate limiter refuses them and
        // never acks, so they would be republished from scratch forever.
        let pace = state.ember_batch_publish.pace_for(
            node_id,
            state.ember_dht.peer_store_budget(&node_id),
            flush_at,
        );
        let allowance = state
            .ember_batch_publish
            .record_allowance(node_id, flush_at, pace);
        state.ember_batch_publish.queued_count = state
            .ember_batch_publish
            .queued_count
            .saturating_sub(queued.len());
        // A ban or policy change can land between queueing and this flush.
        if ember_addr_ip_verdict(state, contact.addr).refuses() {
            let (dropped, rearmed) = release_ember_queued_records(state, queued);
            stats.records_dropped += dropped;
            stats.records_rearmed += rearmed;
            continue;
        }
        // Materialise the wire records once and walk them with an offset.
        // Rebuilding the remainder for every batch would clone each record
        // about as many times as there are batches for this destination.
        let wire: Vec<ember::dht::messages::BatchedRecord> =
            queued.iter().map(|q| q.record.clone()).collect();
        let mut offset = 0usize;
        let mut frames_sent = 0usize;
        let mut records_sent = 0usize;
        let mut charged = 0usize;
        // Records that can never be sent, as opposed to ones merely held over.
        let mut unsendable: Vec<EmberRecordRef> = Vec::new();

        while offset < wire.len()
            && frames_sent < EMBER_MAX_BATCH_FRAMES_PER_PEER
            && records_sent < allowance
        {
            // A record too large for any batch would otherwise stall this
            // destination forever and take every record behind it with it.
            // Skip just that one and carry on.
            if !ember::dht::engine::EmberDht::record_fits_a_batch(wire[offset].record.len()) {
                warn!(
                    "Ember batch publish: skipping a {}-byte record that cannot fit a datagram",
                    wire[offset].record.len()
                );
                unsendable.push(queued[offset].reference);
                offset += 1;
                continue;
            }
            // Offer the packer only as many records as the peer's remaining
            // allowance covers, so a full datagram cannot overshoot it.
            let window = (offset + (allowance - records_sent)).min(wire.len());
            let Some((wire_req_id, frame, taken)) =
                state.ember_dht.build_store_batch(&wire[offset..window])
            else {
                break;
            };

            let mut behind_handshake = false;
            let sent = match state.ember_transport.prepare_outgoing(
                contact.addr,
                Some(&contact.noise_pub),
                &frame,
            ) {
                ember::transport::OutgoingResult::Ready { packet } => {
                    match send_ember_udp(socket, &packet, contact.addr, &state.ember_dht_overhead)
                        .await
                    {
                        Ok(_) => true,
                        Err(e) => {
                            debug!("Ember batch publish: send to {} failed: {e}", contact.addr);
                            false
                        }
                    }
                }
                ember::transport::OutgoingResult::HandshakeStarted { packet } => {
                    behind_handshake = true;
                    match send_ember_udp(socket, &packet, contact.addr, &state.ember_dht_overhead)
                        .await
                    {
                        Ok(_) => true,
                        Err(e) => {
                            debug!("Ember batch publish: send to {} failed: {e}", contact.addr);
                            false
                        }
                    }
                }
                ember::transport::OutgoingResult::Queued => {
                    behind_handshake = true;
                    true
                }
                ember::transport::OutgoingResult::Error(e) => {
                    debug!(
                        "Ember batch publish: transport error for {}: {e}",
                        contact.addr
                    );
                    false
                }
            };

            let carried: Vec<EmberRecordRef> = queued[offset..offset + taken]
                .iter()
                .map(|q| q.reference)
                .collect();

            if !sent {
                // Leave `offset` alone so this frame's records are held over
                // with the rest of the tail rather than counted as delivered.
                break;
            }
            offset += taken;
            frames_sent += 1;
            records_sent += taken;
            // Charged whether or not the bytes have left the socket yet. A
            // frame the transport queued behind an in-progress handshake is
            // committed — it flushes the moment the handshake completes — so
            // it spends this peer's minute exactly like one already on the
            // wire.
            //
            // Excluding it was a hole in the pacing, not a rounding detail:
            // `charged` is all that `note_records_sent` records, so a peer
            // mid-handshake was charged nothing, and the flush six seconds
            // later saw the full allowance again. Over a handshake's lifetime
            // that let one cold peer be committed several times its per-minute
            // ceiling. The transport only holds a bounded queue per handshake
            // and discards the *oldest* frame past it, so the surplus did not
            // just arrive late — the earliest batches were dropped silently
            // while their `in_flight` entries lived on to expire, charge their
            // files a failed round, and eventually park them.
            charged += taken;
            if behind_handshake {
                stats.frames_behind_handshake += 1;
                stats.records_behind_handshake += taken;
            } else {
                stats.frames_sent += 1;
                stats.records_sent += taken;
            }
            // Over its budget a storer drops a batch without a word, which only
            // one that has stated its budget can be paced clear of.
            let silence_from = state
                .ember_dht
                .peer_store_budget(&node_id)
                .map(|_| std::time::Instant::now());
            state.ember_batch_publish.in_flight.insert(
                wire_req_id,
                EmberBatchInFlight {
                    node_id,
                    silence_from,
                    records: carried,
                    deadline: ember_batch_ack_deadline(
                        std::time::Instant::now(),
                        behind_handshake,
                    ),
                    voided: 0,
                },
            );
        }

        state
            .ember_batch_publish
            .note_records_sent(node_id, flush_at, charged);

        if offset < queued.len() {
            let tail = queued.split_off(offset);
            let held = tail.len();
            let dropped = state
                .ember_batch_publish
                .carry_over(node_id, &contact, tail);
            stats.records_carried += held - dropped.len();
            // A record we gave up on must stop counting against its file, or
            // the file sits marked as pending a placement that will never come
            // and `skip-pending` selection never offers it again — unless
            // another replica's copy is still queued or in flight, which can
            // still place it and settles the round when it resolves.
            //
            // Replication is the exception, and it needs the opposite treatment.
            // `take_republish_batch` stamped the record as republished when it
            // handed it over, before anything had been sent, so a drop here does
            // not merely fail to place it — it costs the record a full republish
            // interval of silence for something we still hold and still owe the
            // network. `untrack_ember_record_pending` cannot do this itself: it
            // deliberately ignores replication, which has no per-file schedule to
            // untrack, and it never sees the signature this needs.
            //
            // Counted as rescheduled rather than dropped, so the heartbeat's
            // `dropped` stays what it claims to be: work that was thrown away.
            let (dropped, rearmed) = release_ember_queued_records(state, dropped);
            stats.records_dropped += dropped;
            stats.records_rearmed += rearmed;
        }
        stats.records_dropped += unsendable.len();
        for reference in unsendable {
            drop_ember_record_pending(state, reference);
        }
    }

    let window = &mut state.ember_publish_pass.flush;
    window.frames_sent += stats.frames_sent;
    window.records_sent += stats.records_sent;
    window.frames_behind_handshake += stats.frames_behind_handshake;
    window.records_behind_handshake += stats.records_behind_handshake;
    window.records_dropped += stats.records_dropped;
    window.records_rearmed += stats.records_rearmed;
    // Not cumulative: this is the depth still waiting, not a rate.
    window.records_carried = stats.records_carried;
}

/// Push a publish forward: pull the targets not yet stored on, send each
/// a signed `STORE_RECORD` over the Noise transport, and record the
/// in-flight wire requests. Then resolve the waiter if the publish has
/// finished (all targets acked/failed, or nothing to do).
///
/// Called when a publish starts, when a `STORE_ACK` advances it, and from
/// the staleness sweep after a store is marked failed.
pub(super) async fn drive_ember_publish(socket: &UdpSocket, state: &mut NetworkState, publish_id: u32) {
    // The record bytes, signature, and key are fixed for the publish.
    let (key, record_bytes, record_sig) = match state.ember_publish.get_mut(publish_id) {
        Some(op) => (
            op.record.keyword_hash,
            op.record.data.clone(),
            op.record.signature,
        ),
        None => return,
    };

    let batch = match state.ember_publish.get_mut(publish_id) {
        Some(op) => op.next_to_store(),
        None => return,
    };

    for (contact, per_pub_req_id) in batch {
        let (wire_req_id, frame) =
            state
                .ember_dht
                .build_store(key, record_bytes.clone(), record_sig);

        let mut behind_handshake = false;
        let send_ok = match state.ember_transport.prepare_outgoing(
            contact.addr,
            Some(&contact.noise_pub),
            &frame,
        ) {
            ember::transport::OutgoingResult::Ready { packet } => {
                match send_ember_udp(socket, &packet, contact.addr, &state.ember_dht_overhead).await
                {
                    Ok(_) => true,
                    Err(e) => {
                        debug!(
                            "Ember DHT publish {publish_id}: send to {} failed: {e}",
                            contact.addr
                        );
                        false
                    }
                }
            }
            ember::transport::OutgoingResult::HandshakeStarted { packet } => {
                behind_handshake = true;
                match send_ember_udp(socket, &packet, contact.addr, &state.ember_dht_overhead).await
                {
                    Ok(_) => true,
                    Err(e) => {
                        debug!(
                            "Ember DHT publish {publish_id}: send to {} failed: {e}",
                            contact.addr
                        );
                        false
                    }
                }
            }
            ember::transport::OutgoingResult::Queued => {
                behind_handshake = true;
                true
            }
            ember::transport::OutgoingResult::Error(e) => {
                debug!(
                    "Ember DHT publish {publish_id}: transport error for {}: {e}",
                    contact.addr
                );
                false
            }
        };

        if !send_ok {
            // Couldn't reach this target — mark it failed so the publish
            // doesn't wait on a node we never stored to.
            if let Some(op) = state.ember_publish.get_mut(publish_id) {
                op.mark_failed(per_pub_req_id);
            }
            continue;
        }
        let forwarded = state.ember_publish.get_mut(publish_id).is_some_and(|op| {
            op.sent += 1;
            op.forwarded
        });
        // The storer charges a single STORE to the same per-node budget as a
        // batch, so the batch pacing has to see it too, or the batch that
        // follows overruns the budget and is refused whole, unacked.
        let sent_at = std::time::Instant::now();
        state
            .ember_batch_publish
            .note_records_sent(contact.node_id, sent_at, 1);
        if forwarded {
            state.ember_batch_publish.note_forwarded(contact.node_id, sent_at);
        }

        let budget = if behind_handshake {
            EMBER_SEARCH_QUEUED_QUERY_TIMEOUT
        } else {
            EMBER_SEARCH_QUERY_TIMEOUT
        };
        state.ember_dht_publish_requests.insert(
            wire_req_id,
            EmberPublishRequest {
                publish_id,
                per_pub_req_id,
                node_id: contact.node_id,
                deadline: std::time::Instant::now() + budget,
            },
        );
    }

    maybe_finish_ember_publish(state, publish_id);
}

/// What a publish got through, for its waiter.
pub(super) fn ember_publish_result(op: &ember::dht::publish::PublishOperation) -> EmberPublishResult {
    EmberPublishResult {
        stored_on: op.acked.len(),
        targets: op.targets.len(),
        sent: op.sent,
    }
}

/// Resolve and tear down a publish once every targeted node has acked,
/// failed, or timed out. Safe to call after every batch / ack; a no-op
/// while stores are still outstanding.
pub(super) fn maybe_finish_ember_publish(state: &mut NetworkState, publish_id: u32) {
    let ours = state.ember_dht.ed25519_public_key();
    let result = match state.ember_publish.get_mut(publish_id) {
        Some(op) => {
            if !op.poll_complete() {
                return;
            }
            let acked = op.acked.len() as u32;
            let failed = (op.targets.len().saturating_sub(op.acked.len())) as u32;
            // A buddy's fan-out of someone else's record says nothing about how
            // our own publishing is doing. Only a source record arrives that
            // way, and only one signed by its publisher.
            if op.record.record_type == ember::dht::publish::RECORD_TYPE_SOURCE
                && op.record.publisher_key != ours
            {
                let diag = &mut state.ember_diagnostics;
                diag.ember_dht_buddy_forward_stores_acked =
                    diag.ember_dht_buddy_forward_stores_acked.saturating_add(acked);
                diag.ember_dht_buddy_forward_stores_failed =
                    diag.ember_dht_buddy_forward_stores_failed.saturating_add(failed);
            } else {
                state.ember_publish_pass.single_stores.answered += acked as usize;
                state.ember_publish_pass.single_stores.unanswered += failed as usize;
                state.ember_diagnostics.ember_dht_stores_acked = state
                    .ember_diagnostics
                    .ember_dht_stores_acked
                    .saturating_add(acked);
                state.ember_diagnostics.ember_dht_stores_failed = state
                    .ember_diagnostics
                    .ember_dht_stores_failed
                    .saturating_add(failed);
                state.ember_diagnostics.ember_dht_replication_sum = state
                    .ember_diagnostics
                    .ember_dht_replication_sum
                    .saturating_add(acked as u64);
                state.ember_diagnostics.ember_dht_publishes_completed = state
                    .ember_diagnostics
                    .ember_dht_publishes_completed
                    .saturating_add(1);
            }
            ember_publish_result(op)
        }
        None => return,
    };

    super::channel_membership::note_owner_snapshot_finished(state, publish_id, result.stored_on);
    if let Some(tx) = state.ember_dht_pending_publishes.remove(&publish_id) {
        let _ = tx.send(result);
    }

    state.ember_publish.remove(publish_id);
    state
        .ember_dht_publish_requests
        .retain(|_, r| r.publish_id != publish_id);
}

/// Whether the batch queue still holds more than a tick's deliverable work.
///
/// Backpressure for the selection paths. The flush holds over what it cannot
/// send, so a tick that selects while the queue is already deep only pushes the
/// backlog closer to [`ember_publish::EMBER_MAX_CARRY_OVER_PER_PEER`], where it
/// is dropped and
/// the files return to the due pool having cost a signature and a clone each.
/// Waiting a tick for the drain to catch up is strictly better.
///
/// Both sides have to be counted in the same unit, and getting that wrong was
/// silently switching keyword publishing off. `queued_count` counts one entry per
/// *(record x replica)* — `enqueue` increments it inside the fan-out loop —
/// whereas `ember_deliverable_records_per_tick` counts distinct records. Comparing
/// them directly made the gate up to `K_EMBER_REPLICAS` times too strict: on a
/// twenty-contact table it declared a backlog at six real records.
///
/// The consequence was invisible in the worst way. Source selection runs first
/// each tick and leaves its ordinary fan-out queued, so keyword selection — which
/// runs second behind the same gate — returned without doing anything. On a
/// twenty-contact table the old threshold was 120 queue entries, i.e. six records,
/// which one tick of source publishing exceeds at only a few dozen due files; and
/// a first run, a re-enable or an address change makes the whole library due at
/// once. Sources kept publishing, so files stayed downloadable by hash
/// while their keyword records expired and the files quietly left search.
pub(super) fn ember_publish_queue_is_backed_up(state: &NetworkState) -> bool {
    ember_publish_queue_is_backed_up_at(
        state.ember_batch_publish.queued_count,
        ember_publishable_peer_count(state),
        ember_publish_pace(state),
    )
}

/// The queue depth, in entries, at which selection should wait a tick.
pub(super) fn ember_publish_backpressure_threshold(contacts: usize, per_peer: usize) -> usize {
    // What one tick's worth of records actually occupies in the queue.
    let fan_out = contacts.clamp(1, K_EMBER_REPLICAS);
    // Capped at half the queue, or the gate stops existing on a table above about
    // seventy contacts: the threshold grows with the table while the queue does
    // not, so past that point only `enqueue`'s hard ceiling pushes back — and it
    // pushes back by refusing records mid-tick, after their signature and clone
    // have already been paid for. Half leaves room for the tick in flight.
    ember_deliverable_records_per_tick(contacts, per_peer)
        .saturating_mul(fan_out)
        .min(EMBER_BATCH_QUEUE_MAX / 2)
}

/// Split from the `NetworkState` reader so the rule can be tested directly. The
/// previous test built the arithmetic a second time and never called the gate,
/// which meant it asserted only that its own expression was self-consistent.
pub(super) fn ember_publish_queue_is_backed_up_at(queued_count: usize, contacts: usize, per_peer: usize) -> bool {
    queued_count >= ember_publish_backpressure_threshold(contacts, per_peer)
}

/// Whether a library file may be advertised on the Ember DHT.
///
/// Scope is decided by `is_public_listable`, never by `shared` alone: a
/// friends-only file is served to mutual friends over the friend path, and
/// publishing it here would make it worldwide-discoverable — the same leak
/// that predicate already prevents on the KAD and ed2k-server paths.
///
/// The BLAKE3 gate rides along because both publishers need it: an all-zero
/// digest makes downloaders skip verification, and the record would carry
/// those zeros until its republish interval elapsed.
pub(super) fn is_ember_publishable(file: &FileInfo) -> bool {
    file.is_public_listable() && !file.hash.is_empty() && !file.ember_file_hash.is_empty()
}

#[cfg(test)]
mod ember_publish_scope_tests {
    use super::*;

    fn public_share() -> FileInfo {
        FileInfo {
            id: "0123456789abcdef0123456789abcdef".to_string(),
            name: "movie.mkv".to_string(),
            path: "C:/Library/movie.mkv".to_string(),
            size: 1024,
            hash: "0123456789abcdef0123456789abcdef".to_string(),
            aich_hash: String::new(),
            ember_file_hash: "ab".repeat(32),
            extension: "mkv".to_string(),
            modified_at: 0,
            priority: "normal".to_string(),
            requests: 0,
            accepted: 0,
            bytes_transferred: 0,
            alltime_requests: 0,
            alltime_accepted: 0,
            alltime_transferred: 0,
            complete_sources: 0,
            folder: String::new(),
            shared: true,
            friends_only: false,
            shared_kad: false,
            shared_ed2k: false,
            shared_ember: false,
        }
    }

    /// Both Ember publishers used to test `shared` directly, which let a
    /// friends-only file through as a source *and* a keyword record — the
    /// exact leak `is_public_listable` exists to stop. It is worse here than
    /// on the browse path: a DHT record is replicated to peers and outlives
    /// the session that published it.
    #[test]
    fn a_friends_only_file_is_never_published_to_the_dht() {
        let mut restricted = public_share();
        restricted.friends_only = true;
        assert!(!is_ember_publishable(&restricted));
    }

    #[test]
    fn a_public_share_with_a_digest_is_published() {
        assert!(is_ember_publishable(&public_share()));
    }

    #[test]
    fn unshared_or_unhashed_files_are_skipped() {
        let mut unshared = public_share();
        unshared.shared = false;
        assert!(!is_ember_publishable(&unshared));

        // Without a BLAKE3 digest the record would tell downloaders to skip
        // verification, and would carry that gap until its next republish.
        let mut undigested = public_share();
        undigested.ember_file_hash = String::new();
        assert!(!is_ember_publishable(&undigested));

        let mut unhashed = public_share();
        unhashed.hash = String::new();
        assert!(!is_ember_publishable(&unhashed));
    }
}

/// Records carried across a restart in `store_ember.dat`: as many as a full
/// store can hold, so a restart keeps everything the node was storing.
///
/// Each one costs an Ed25519 verification on the way back in, so this also
/// bounds what a forged file can make startup do. The checks are spread over
/// every core (`VerifiedRecords::verify`).
///
/// It was twenty thousand, sized for a young network, and a store on an overlay
/// of a few dozen nodes holds several times that, since each node holds every
/// key it is among the twenty closest to. Every restart then kept under a
/// quarter of the store, and the rest had to be sent to it again.
pub(super) const EMBER_PERSIST_MAX_RECORDS: usize = ember::dht::store::MAX_RESIDENT_RECORDS;

/// How long a looked-up target set is trusted before the key queues again.
///
/// Long enough that a republish reuses the lookup rather than paying for a new
/// one, short enough that the set still reflects a network peers join and leave.
/// Sources go out every two hours, so one lookup serves two rounds: a library of
/// three thousand files asks for about a dozen a minute rather than twenty-five.
/// A set that loses its nodes sooner is given up sooner, see
/// [`drop_gone_publish_targets`].
pub(super) const EMBER_PUBLISH_TARGETS_TTL_SECS: i64 = 4 * 3600;

/// Fewest target lookups started per maintenance cycle while any are queued.
pub(super) const EMBER_MAINT_MIN_TARGET_LOOKUPS: usize = 2;
/// Most target lookups started per maintenance cycle.
///
/// A lookup is a handful of round trips and occupies a background search slot
/// for well under a minute, so this many a minute stays far inside the
/// background share of the search pool.
pub(super) const EMBER_MAINT_MAX_TARGET_LOOKUPS: usize = 8;

/// Target lookups that may run at once while publishes wait on them.
///
/// Topped up every second as they finish, rather than started in a batch on
/// the minute tick. A walk over a table this size takes seconds, so a batch of
/// sixteen a minute left the pool idle most of the minute — and with a file
/// needing its source key and about eight keywords looked up, sixteen a minute
/// published two files a minute while hundreds waited.
pub(super) const EMBER_MAX_CONCURRENT_AWAITED_TARGET_LOOKUPS: usize = 8;

/// Most awaited target lookups started in a minute, however fast they finish.
///
/// A `FIND_NODE` walk ends only once the k closest nodes it knows of that can
/// still answer all have, and half a bucket at least (`closest_have_responded`,
/// `MIN_RESPONSES_TO_CONVERGE`), so it costs some twenty to thirty queries:
/// this many walks a minute is forty to sixty queries a second over the table.
/// Waits start from k verified contacts, and on an overlay of a few dozen nodes
/// nearly every walk asks nearly every node, so each peer gets up to two a
/// second from this alone, before presence walks, source lookups and keyword
/// searches. A peer admits about twelve a second sustained from one address
/// (`MAX_LOOKUPS_PER_WINDOW` over its trailing half window), which leaves one
/// node well inside it; several of ours behind one shared address split it.
pub(super) const EMBER_MAX_AWAITED_TARGET_LOOKUPS_PER_MIN: usize = 120;

/// Awaited target lookups to start now, with `queued` keys waiting,
/// `in_flight` target lookups running, and `started_this_minute` already
/// started in the current minute.
pub(super) fn ember_awaited_target_lookups_to_start(
    queued: usize,
    in_flight: usize,
    started_this_minute: usize,
) -> usize {
    queued
        .min(EMBER_MAX_CONCURRENT_AWAITED_TARGET_LOOKUPS.saturating_sub(in_flight))
        .min(EMBER_MAX_AWAITED_TARGET_LOOKUPS_PER_MIN.saturating_sub(started_this_minute))
}

/// Target lookups to start this maintenance cycle with `queued` keys waiting
/// and no publish waiting on them (those are started by
/// [`ember_awaited_target_lookups_to_start`]).
///
/// Enough to drain the queue within a quarter of a target set's lifetime. A
/// fixed two a minute assumed one key per file; there are about eight (the
/// source key plus each keyword), so at two a minute a large library held
/// fewer fresh target sets than it had keys, a full queue took longer to drain
/// than a set lived, and most records went to our own table's closest, which
/// on a large overlay refuse on proximity. Such a lookup only improves a
/// republish hours away, so an hour is soon enough.
pub(super) fn ember_target_lookups_this_cycle(queued: usize) -> usize {
    let cycles = (EMBER_PUBLISH_TARGETS_TTL_SECS as u64 / 4 / EMBER_MAINT_INTERVAL.as_secs()).max(1) as usize;
    queued
        .div_ceil(cycles)
        .clamp(EMBER_MAINT_MIN_TARGET_LOOKUPS, EMBER_MAINT_MAX_TARGET_LOOKUPS)
}

/// Longest a publish waits on its target lookup before going to our own
/// table's closest anyway. The lookup may never run — the search pool full,
/// the queue full, every send failing — and a file must not sit unpublished
/// on its account.
pub(super) const EMBER_PUBLISH_LOOKUP_WAIT_SECS: i64 = 10 * 60;

/// Publishes that may be waiting on lookups at once. Past it, new keys
/// publish from the table as they did before waits existed. Only waits still
/// holding a publish back count: one that ended is kept for a while so its key
/// does not wait again, and counting those let a few hours of ordinary
/// republishing use up every place.
pub(super) const EMBER_PUBLISH_TARGET_WAITS_MAX: usize = 4096;

/// Keys that may be waiting for a target lookup at once.
pub(super) const EMBER_PUBLISH_TARGET_QUEUE_MAX: usize = 512;

/// Looked-up target sets kept.
///
/// Room for the source keys of some four and a half thousand files, whose sets
/// are wanted again in two hours, beside [`EMBER_OTHER_TARGETS_MIN`] others. A
/// contact is 128 bytes, so a set of `K_EMBER_REPLICAS` is 2.5 KB and all of
/// them about 14 MB at the very most, reached only by a library that large on an
/// overlay large enough to need lookups.
pub(super) const EMBER_PUBLISH_TARGETS_MAX: usize = 5632;

/// Sets kept for keys that are not our own files' source keys, however many of
/// those there are.
///
/// A keyword's set is used within minutes of its lookup, by the file that waited
/// for it and by others due then that share the word, and has aged out long
/// before the next round twelve hours on. So these go first, but not down to
/// none: a file goes out only once every one of its keywords has its set, and
/// would wait for ever if each took the place of the last.
pub(super) const EMBER_OTHER_TARGETS_MIN: usize = 1024;

/// Keep `found` as the target set for `key`, making room if need be: an aged-out
/// set first, then the oldest that is not for one of our `source_keys`, and the
/// oldest of those only once the others are down to
/// [`EMBER_OTHER_TARGETS_MIN`]. `source_keys` is only asked for when there is no
/// room.
pub(super) fn keep_publish_targets_in(
    cache: &mut HashMap<[u8; 16], (Vec<ember::dht::EmberContact>, i64)>,
    key: [u8; 16],
    found: Vec<ember::dht::EmberContact>,
    now: i64,
    source_keys: impl FnOnce() -> HashSet<[u8; 16]>,
) {
    if cache.len() >= EMBER_PUBLISH_TARGETS_MAX && !cache.contains_key(&key) {
        cache.retain(|_, (_, at)| now.saturating_sub(*at) < EMBER_PUBLISH_TARGETS_TTL_SECS);
    }
    if cache.len() >= EMBER_PUBLISH_TARGETS_MAX && !cache.contains_key(&key) {
        let sources = source_keys();
        let oldest = |source: bool| {
            cache
                .iter()
                .filter(|(k, _)| sources.contains(*k) == source)
                .min_by_key(|(_, (_, at))| *at)
                .map(|(k, _)| *k)
        };
        let others = cache.keys().filter(|k| !sources.contains(*k)).count();
        let victim = if others > EMBER_OTHER_TARGETS_MIN {
            oldest(false)
        } else {
            oldest(true).or_else(|| oldest(false))
        };
        if let Some(victim) = victim {
            cache.remove(&victim);
        }
    }
    cache.insert(key, (found, now));
}

/// File what a target lookup for `key` found, for the publishes that go there.
///
/// Each node answered the walk over a Noise session to the address and key the
/// shortlist holds, so that is what is kept, stamped as heard from: the
/// shortlist's copy of a contact learned from `FOUND_NODE` never reads as
/// verified. The wait on the lookup goes, since the set now answers for the key;
/// left behind, it would have the key publish from our own table once the set
/// is given up.
pub(super) fn file_ember_publish_targets(
    state: &mut NetworkState,
    key: [u8; 16],
    contacts: Vec<ember::dht::EmberContact>,
    now: i64,
) {
    let found = contacts
        .into_iter()
        .map(|mut c| {
            c.last_seen = now;
            c.failed_queries = 0;
            c
        })
        .collect();
    let (due, unplaced) = (&state.ember_source_publish_at, &state.ember_publish_unplaced);
    keep_publish_targets_in(&mut state.ember_publish_targets, key, found, now, || {
        due.keys()
            .chain(unplaced.keys().filter(|(_, kind)| *kind == EmberPublishKind::Source).map(|(file, _)| file))
            .map(ember::dht::publish::source_key)
            .collect()
    });
    state.ember_publish_target_waits.remove(&key);
}

/// Take the nodes known to have left since their lookup out of the target sets
/// kept, and let go of a set they leave short.
///
/// A set names nodes the table mostly never had room for, so nothing but this
/// watches them: `gone_since` says when a node stopped answering, and `heard_at`
/// when the table last heard from it, which counts for more. A set is let go
/// once it has lost a node and is under three quarters of a replica set, so its
/// key waits for a fresh lookup before its next publish. Above that a lookup
/// would be spent on finding a few more copies than there already are.
pub(super) fn drop_gone_publish_targets(
    cache: &mut HashMap<[u8; 16], (Vec<ember::dht::EmberContact>, i64)>,
    gone_since: impl Fn(&ember::dht::EmberNodeId) -> Option<i64>,
    heard_at: impl Fn(&ember::dht::EmberNodeId) -> Option<i64>,
) {
    cache.retain(|_, (found, learned_at)| {
        let learned_at = *learned_at;
        let before = found.len();
        found.retain(|c| {
            !gone_since(&c.node_id).is_some_and(|since| {
                since >= learned_at && heard_at(&c.node_id).is_none_or(|heard| heard <= since)
            })
        });
        found.len() == before || found.len() * 4 >= K_EMBER_REPLICAS * 3
    });
}

/// [`drop_gone_publish_targets`] against the live state, before a publish pass
/// reads the sets.
fn refresh_ember_publish_targets(state: &mut NetworkState) {
    let now = chrono::Utc::now().timestamp();
    state.ember_batch_publish.prune_gone(now - EMBER_PUBLISH_TARGETS_TTL_SECS);
    if !state.ember_batch_publish.any_gone() {
        return;
    }
    let (batches, routing) = (&state.ember_batch_publish, state.ember_dht.routing());
    drop_gone_publish_targets(
        &mut state.ember_publish_targets,
        |id| batches.gone_since(id),
        |id| routing.get_contact(id).map(|c| c.last_seen),
    );
}

/// The nodes to store a record under `key` on.
///
/// Prefers the set a real lookup found, and falls back to our own table's
/// closest while no lookup has resolved yet — queueing the key so the next
/// republish does better. See [`NetworkState::ember_publish_targets`] for why
/// the table's answer is not the same as the network's.
///
/// The key is queued only while the queue holds fewer than `queue_limit` keys
/// (capped at [`EMBER_PUBLISH_TARGET_QUEUE_MAX`]).
pub(super) fn ember_publish_targets_for(
    cache: &HashMap<[u8; 16], (Vec<ember::dht::EmberContact>, i64)>,
    queue: &mut std::collections::VecDeque<[u8; 16]>,
    queue_limit: usize,
    routing: &ember::dht::routing::RoutingTable,
    key: [u8; 16],
    now: i64,
) -> Vec<ember::dht::EmberContact> {
    let target = ember::dht::EmberNodeId(key);
    let fresh = match cache.get(&key) {
        Some((found, learned_at))
            if !found.is_empty()
                && now.saturating_sub(*learned_at) < EMBER_PUBLISH_TARGETS_TTL_SECS =>
        {
            Some(found)
        }
        _ => None,
    };

    // Resolve the remembered nodes against the table as it is now. Anyone it
    // holds is addressed where the table says, and anyone it does not where the
    // lookup reached them: past a hundred or so nodes the table never had room
    // for most of what a lookup finds. The ones known to have left are out of
    // the set already (`drop_gone_publish_targets`).
    let mut out: Vec<ember::dht::EmberContact> = fresh
        .map(|found| {
            found
                .iter()
                .filter_map(|cached| match routing.get_contact(&cached.node_id) {
                    Some(held) => Some(held.clone()),
                    None if !routing.definitely_blocked(&cached.addr) => Some(cached.clone()),
                    None => None,
                })
                .filter(|c| c.is_verified())
                .collect()
        })
        .unwrap_or_default();

    // Whether the lookup's answer still gives us anywhere to send. Counted before
    // the top-up, because it is what decides if this key needs asking about again.
    let resolved = out.len();

    // Top up from our own closest. Two cases need it: a lookup that converged
    // once its frontier settled returns only the nodes that answered, which can
    // be half a bucket, and an entry thinned by eviction would otherwise fan out
    // to fewer replicas the longer it lived. Either way a publish should reach
    // K_EMBER_REPLICAS nodes, not however many survived.
    if out.len() < K_EMBER_REPLICAS {
        for contact in routing.find_closest_prefer_verified(&target, K_EMBER_REPLICAS) {
            if out.len() >= K_EMBER_REPLICAS {
                break;
            }
            if !contact.is_verified() {
                continue;
            }
            if !out.iter().any(|held| held.node_id == contact.node_id) {
                out.push(contact);
            }
        }
    }

    // Queue a lookup whenever the cache no longer supplies most of where this
    // publish is actually going, which covers more than an empty or aged entry: an
    // entry can be well inside its TTL and still resolve to few or none of its
    // nodes, if they have since been filtered out. Keying this on freshness alone
    // left that case publishing to fallbacks for the rest of the entry's life —
    // worse than holding no entry, which at least asks.
    //
    // Measured against what we are actually sending to rather than against
    // `K_EMBER_REPLICAS`, so the threshold means the same thing on a small table as
    // on a full one: one survivor out of twenty is the same situation as none, while
    // one out of two is a table with nothing better to offer. An entry carrying most
    // of its set does not re-queue.
    //
    // That only holds because a node the table does not hold still counts. A
    // lookup's answers are all close to the key, so all in one bucket, which is
    // already full: resolved by the table alone they came to almost nothing, every
    // key re-queued on every publish, and the 512-slot queue stayed pinned,
    // silently dropping genuinely new keys.
    //
    // It does not stop the queue filling, though: every key the cache does not
    // hold queues once, the queue drains two a minute, and the cache holds far
    // fewer keys than a storer can. So records that are not ours queue under a
    // lower `queue_limit`, or none — see [`ember_overlay_publish_targets_within`].
    if resolved * 2 < out.len()
        && queue.len() < queue_limit.min(EMBER_PUBLISH_TARGET_QUEUE_MAX)
        && !queue.contains(&key)
    {
        queue.push_back(key);
    }
    out
}

/// Landed target lookups in a row that must have found nobody our table lacked
/// before publishes stop waiting on lookups. See [`EmberTableCoverage`].
pub(super) const EMBER_TABLE_COVERAGE_SAMPLE: usize = 16;

/// How long a landed lookup counts toward [`EMBER_TABLE_COVERAGE_SAMPLE`].
/// Lookups keep running at the background rate while nothing waits on them, a
/// few a minute while anything publishes, so a sample this old means they have
/// stopped and the table's answer has gone unchecked.
pub(super) const EMBER_TABLE_COVERAGE_MAX_AGE_SECS: i64 = 30 * 60;

/// Whether our own table already holds the nodes target lookups find, as the
/// lookups themselves show it.
///
/// On an overlay not much larger than a bucket the table can hold every node,
/// and then a lookup walks nearly all of them to return the set the table would
/// have given: a publish waiting on it waits for nothing, and a cold start's
/// pace is set by how fast lookups finish rather than by what storers take.
///
/// Judged on the lookups rather than on `estimated_network_size`, which is
/// diagnostic-only and can be inflated by grinding ids near ours. Gaming this
/// can only make a lookup find a node the table lacks, and one that does brings
/// the waits back.
#[derive(Debug, Default)]
pub(super) struct EmberTableCoverage {
    /// Our table's closest verified nodes to each running lookup's key, as they
    /// stood when it started: a walk adds what it meets to the table, so the
    /// table at its end would hold whatever it found.
    started: HashMap<u32, Vec<ember::dht::EmberNodeId>>,
    /// The latest landed lookups, newest last: when, and whether each found a
    /// node our table's answer lacked.
    recent: VecDeque<(i64, bool)>,
}

impl EmberTableCoverage {
    pub(super) fn note_started(&mut self, search_id: u32, table: Vec<ember::dht::EmberNodeId>) {
        self.started.insert(search_id, table);
    }

    /// Lookup `search_id` for `key` landed, and `found` answered it.
    pub(super) fn note_landed(
        &mut self,
        search_id: u32,
        key: [u8; 16],
        found: &[ember::dht::EmberContact],
        now: i64,
    ) {
        let Some(table) = self.started.remove(&search_id) else {
            return;
        };
        // A walk that reached nobody says nothing about the network.
        if found.is_empty() {
            return;
        }
        self.recent.push_back((now, ember_lookup_found_beyond_table(key, &table, found)));
        while self.recent.len() > EMBER_TABLE_COVERAGE_SAMPLE {
            self.recent.pop_front();
        }
    }

    /// Lookup `search_id` ended without landing.
    pub(super) fn note_abandoned(&mut self, search_id: u32) {
        self.started.remove(&search_id);
    }

    /// Drop what is kept for lookups no longer running, however they ended.
    pub(super) fn retain_running(&mut self, running: impl Fn(&u32) -> bool) {
        self.started.retain(|id, _| running(id));
    }

    /// Whether the last [`EMBER_TABLE_COVERAGE_SAMPLE`] lookups, all inside
    /// [`EMBER_TABLE_COVERAGE_MAX_AGE_SECS`], found nobody the table lacked.
    pub(super) fn holds_network(&self, now: i64) -> bool {
        self.recent.len() >= EMBER_TABLE_COVERAGE_SAMPLE
            && self
                .recent
                .iter()
                .all(|&(at, beyond)| !beyond && now.saturating_sub(at) < EMBER_TABLE_COVERAGE_MAX_AGE_SECS)
    }

    /// Of the recent lookups still inside the age limit, how many found a node
    /// the table lacked, and how many there are.
    pub(super) fn recent_counts(&self, now: i64) -> (usize, usize) {
        self.recent
            .iter()
            .filter(|(at, _)| now.saturating_sub(*at) < EMBER_TABLE_COVERAGE_MAX_AGE_SECS)
            .fold((0, 0), |(beyond, all), &(_, b)| (beyond + usize::from(b), all + 1))
    }
}

/// Whether a lookup for `key` that `found` these nodes found one closer to the
/// key than our `table`'s farthest and missing from it, so publishing to the
/// table's answer would have missed a storer. One farther than all of the
/// table's is only filling in for a table node that did not answer. Short of a
/// full replica set, the table had room for anyone it lacked.
pub(super) fn ember_lookup_found_beyond_table(
    key: [u8; 16],
    table: &[ember::dht::EmberNodeId],
    found: &[ember::dht::EmberContact],
) -> bool {
    let target = ember::dht::EmberNodeId(key);
    let farthest = table.iter().map(|id| id.distance(&target).0).max();
    found.iter().any(|c| {
        !table.contains(&c.node_id)
            && (table.len() < K_EMBER_REPLICAS || farthest.is_none_or(|f| c.node_id.distance(&target).0 < f))
    })
}

/// Whether our own table's closest are the network's answer for any key, so a
/// publish need not wait on a lookup to find it: below k answered contacts we
/// are among the k closest to every key and so is everyone we know, and past
/// it, lookups keep finding nobody the table lacks.
pub(super) fn ember_table_is_network_in(verified: usize, coverage: &EmberTableCoverage, now: i64) -> bool {
    verified < ember::dht::K_BUCKET_SIZE || coverage.holds_network(now)
}

pub(super) fn ember_table_is_network(state: &NetworkState) -> bool {
    ember_table_is_network_in(
        state.ember_dht.routing().verified_len(),
        &state.ember_table_coverage,
        chrono::Utc::now().timestamp(),
    )
}

/// Whether our own publish under `key` should wait for a target lookup rather
/// than go to our own table's closest now. Queues the lookup when it starts a
/// wait. The caller skips the file this tick; it stays due, so the next tick
/// publishes it against the set the lookup found.
///
/// Where our table is the network's answer ([`ember_table_is_network`]),
/// nothing waits. Elsewhere a storer refuses a key it is not among the closest
/// to (`store_proximity_ok`), and for a distant key our table's closest are not —
/// a bucket holds twenty nodes drawn from half the keyspace. Publishing first
/// and looking up afterwards therefore sent every new key, and every keyword at
/// each twelve-hour republish (its four-hour target set long gone), to nodes
/// that refused it, and the lookup's answer only served a republish that found
/// it already expired.
///
/// A wait ends with its lookup, and after [`EMBER_PUBLISH_LOOKUP_WAIT_SECS`] at
/// the latest. One whose lookup found nobody, never ran or timed out is
/// remembered for a target set's lifetime, and the key publishes from the table
/// until then rather than waiting again.
pub(super) fn ember_publish_awaits_lookup(state: &mut NetworkState, key: [u8; 16]) -> bool {
    let table_is_network = ember_table_is_network(state);
    let in_flight = state.ember_publish_target_lookups.values().any(|k| *k == key);
    ember_publish_awaits_lookup_in(
        table_is_network,
        &state.ember_publish_targets,
        &mut state.ember_publish_target_waits,
        &mut state.ember_publish_target_queue,
        in_flight,
        key,
        chrono::Utc::now().timestamp(),
    )
}

/// Where a publish under one key stands against [`ember_publish_awaits_lookup`],
/// read without starting anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EmberLookupGate {
    /// It can go out now.
    Ready,
    /// It is waiting on a lookup already asked for.
    Waiting,
    /// It would start a wait, and queue its lookup, if asked now.
    WouldWait,
}

pub(super) fn ember_publish_lookup_gate(state: &NetworkState, key: [u8; 16]) -> EmberLookupGate {
    ember_publish_lookup_gate_in(
        ember_table_is_network(state),
        &state.ember_publish_targets,
        &state.ember_publish_target_waits,
        &state.ember_publish_target_queue,
        state.ember_publish_target_lookups.values().any(|k| *k == key),
        key,
        chrono::Utc::now().timestamp(),
    )
}

/// Whether a wait still holds its publish back: its lookup has not ended, nor
/// has it run past [`EMBER_PUBLISH_LOOKUP_WAIT_SECS`].
fn ember_target_wait_is_open(&(since, ended): &(i64, bool), now: i64) -> bool {
    !ended && now.saturating_sub(since) < EMBER_PUBLISH_LOOKUP_WAIT_SECS
}

/// [`ember_publish_lookup_gate`] over its inputs alone.
pub(super) fn ember_publish_lookup_gate_in(
    table_is_network: bool,
    cache: &HashMap<[u8; 16], (Vec<ember::dht::EmberContact>, i64)>,
    waits: &HashMap<[u8; 16], (i64, bool)>,
    queue: &std::collections::VecDeque<[u8; 16]>,
    in_flight: bool,
    key: [u8; 16],
    now: i64,
) -> EmberLookupGate {
    if table_is_network {
        return EmberLookupGate::Ready;
    }
    let fresh = cache.get(&key).is_some_and(|(found, at)| {
        !found.is_empty() && now.saturating_sub(*at) < EMBER_PUBLISH_TARGETS_TTL_SECS
    });
    if fresh {
        return EmberLookupGate::Ready;
    }
    if let Some(&(since, ended)) = waits.get(&key) {
        return if !ended && now.saturating_sub(since) < EMBER_PUBLISH_LOOKUP_WAIT_SECS {
            EmberLookupGate::Waiting
        } else {
            EmberLookupGate::Ready
        };
    }
    // Counted only when there are enough of any kind to matter: this is asked
    // for every key of every due file, and the ended ones are few.
    let waits_full = waits.len() >= EMBER_PUBLISH_TARGET_WAITS_MAX
        && waits.values().filter(|wait| ember_target_wait_is_open(wait, now)).count() >= EMBER_PUBLISH_TARGET_WAITS_MAX;
    if waits_full
        || (!in_flight && !queue.contains(&key) && queue.len() >= EMBER_PUBLISH_TARGET_QUEUE_MAX)
    {
        return EmberLookupGate::Ready;
    }
    EmberLookupGate::WouldWait
}

/// [`ember_publish_awaits_lookup`] over its inputs alone, so the rule can be
/// tested without standing up a whole `NetworkState`.
pub(super) fn ember_publish_awaits_lookup_in(
    table_is_network: bool,
    cache: &HashMap<[u8; 16], (Vec<ember::dht::EmberContact>, i64)>,
    waits: &mut HashMap<[u8; 16], (i64, bool)>,
    queue: &mut std::collections::VecDeque<[u8; 16]>,
    in_flight: bool,
    key: [u8; 16],
    now: i64,
) -> bool {
    match ember_publish_lookup_gate_in(table_is_network, cache, waits, queue, in_flight, key, now) {
        EmberLookupGate::Ready => false,
        EmberLookupGate::Waiting => true,
        EmberLookupGate::WouldWait => {
            if !in_flight {
                // Behind the keys already waiting and ahead of the rest: the
                // queue also holds refresh keys, a buddy's forwarded keys and
                // channel-record keys, which nothing is held back for, and the
                // top-up drains it from the front.
                if let Some(at) = queue.iter().position(|k| *k == key) {
                    queue.remove(at);
                }
                let at = queue
                    .iter()
                    .rposition(|k| {
                        waits.get(k).is_some_and(|&(since, ended)| {
                            !ended && now.saturating_sub(since) < EMBER_PUBLISH_LOOKUP_WAIT_SECS
                        })
                    })
                    .map_or(0, |last| last + 1);
                queue.insert(at, key);
            }
            waits.insert(key, (now, false));
            true
        }
    }
}

/// Which of the stalest due files go out this tick, and which start waiting.
///
/// `gates` yields each candidate's gate, stalest first, and is read only as far
/// as needed. A file whose lookup is ready takes a slot of `budget`; one
/// already waiting is passed over without taking one; and at most `budget` new
/// waits start, so a backlog larger than the queue does not fill it in one
/// tick. Cutting to `budget` before looking left the stalest files, waiting,
/// holding every slot for minutes while files behind them with nothing to wait
/// for never got a turn, and only the files inside the cut ever had their
/// lookups queued.
pub(super) fn ember_publish_pick(
    gates: impl IntoIterator<Item = EmberLookupGate>,
    budget: usize,
) -> EmberPublishPick {
    let mut pick = EmberPublishPick::default();
    let mut gates = gates.into_iter().take(EMBER_PUBLISH_PICK_SCAN_MAX).enumerate();
    while pick.send.len() < budget || pick.start_wait.len() < budget {
        let Some((i, gate)) = gates.next() else {
            break;
        };
        match gate {
            EmberLookupGate::Ready if pick.send.len() < budget => pick.send.push(i),
            EmberLookupGate::Waiting => pick.waiting += 1,
            EmberLookupGate::WouldWait if pick.start_wait.len() < budget => pick.start_wait.push(i),
            _ => {}
        }
    }
    pick
}

/// Most due files one tick reads the gate of. Past it the rest wait for a later
/// tick, stalest first as ever: each read is a name tokenised and every key
/// looked up in the lookup queue, under the Library's read lock, and a large
/// library whose head is all waiting would otherwise be read in full every
/// minute.
pub(super) const EMBER_PUBLISH_PICK_SCAN_MAX: usize = 2048;

/// See [`ember_publish_pick`]. Indexes into the candidates it was given.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct EmberPublishPick {
    pub send: Vec<usize>,
    pub start_wait: Vec<usize>,
    pub waiting: usize,
}

/// A target lookup for `key` has ended, found anything or not, so a publish
/// waiting on it stops waiting.
pub(super) fn note_ember_target_lookup_ended(state: &mut NetworkState, key: [u8; 16]) {
    if let Some(wait) = state.ember_publish_target_waits.get_mut(&key) {
        wait.1 = true;
    }
}

/// Publishes waiting on a target lookup that has not ended, and how many
/// seconds the oldest of them has waited — for the heartbeat, to show whether
/// lookups are what holds publishing back. None while the table is the
/// network's answer, when a wait holds nothing back.
pub(super) fn ember_publish_lookup_waits(state: &NetworkState) -> (usize, i64) {
    if ember_table_is_network(state) {
        return (0, 0);
    }
    let now = chrono::Utc::now().timestamp();
    state
        .ember_publish_target_waits
        .values()
        .filter(|(since, ended)| !ended && now.saturating_sub(*since) < EMBER_PUBLISH_LOOKUP_WAIT_SECS)
        .fold((0, 0), |(open, oldest), (since, _)| (open + 1, oldest.max(now.saturating_sub(*since))))
}

/// Whether any publish is waiting on a target lookup that has not ended.
///
/// A wait past [`EMBER_PUBLISH_LOOKUP_WAIT_SECS`] holds nothing back any more
/// and does not count, or the faster lookup rate stayed on for the four hours
/// until it was pruned. Nor does any while the table is the network's answer.
pub(super) fn ember_publish_lookups_awaited(state: &NetworkState) -> bool {
    if ember_table_is_network(state) {
        return false;
    }
    let now = chrono::Utc::now().timestamp();
    state
        .ember_publish_target_waits
        .values()
        .any(|(since, ended)| !ended && now.saturating_sub(*since) < EMBER_PUBLISH_LOOKUP_WAIT_SECS)
}

/// Forget waits older than a target set's lifetime, so a key can wait again
/// for the lookup its next republish needs, and the sets that have reached it.
pub(super) fn prune_ember_publish_target_waits(state: &mut NetworkState) {
    let now = chrono::Utc::now().timestamp();
    state
        .ember_publish_targets
        .retain(|_, (_, at)| now.saturating_sub(*at) < EMBER_PUBLISH_TARGETS_TTL_SECS);
    state
        .ember_publish_target_waits
        .retain(|_, (since, _)| now.saturating_sub(*since) < EMBER_PUBLISH_TARGETS_TTL_SECS);
}

/// Keys whose key-epoch records may be held for a target lookup at once:
/// both forms for every member of several full rooms. Past it a record only
/// goes to our own table's closest, as every key-epoch record did before.
pub(super) const KEY_RECORD_HOLDS_MAX: usize = 2048;

/// Records held under one key. A storer keeps one per key, publisher and
/// `file_hash`, so a later copy replaces an earlier one; this only bounds a
/// key that several owners publish under.
pub(super) const KEY_RECORDS_PER_KEY: usize = 4;

/// How long a held record waits for its lookup. Half the owner's renewal
/// interval, so a record the queue never reached is dropped before the next
/// renewal holds it again.
pub(super) const KEY_RECORD_HOLD_SECS: i64 = 3 * 3600;

/// Lookups a held key gets before it is let go: one that found nobody is
/// asked again once, as the walk may only have met a churning frontier.
pub(super) const KEY_RECORD_LOOKUP_TRIES: u8 = 2;

/// Fewest and most key-record lookups started per maintenance cycle. Their own
/// budget, and their own in-flight map (`ember_key_record_lookups`), beside
/// the library's, so a large room's renewal neither waits behind the library's
/// keys nor holds them back.
pub(super) const KEY_RECORD_MIN_LOOKUPS: usize = 2;
pub(super) const KEY_RECORD_MAX_LOOKUPS: usize = 8;

/// Lookups for our own room presence, and for the listings, snapshots and
/// settings of rooms we run, started per maintenance cycle. Apart from those of
/// key epochs, as none of these can wait behind a large room's renewal.
///
/// Four are as many as rooms announced in a cycle
/// (`maybe_publish_channel_presence`), so none falls behind: a user in fifty
/// rooms asks for some three or four a minute, since a key lasts
/// [`ember::channel::PRESENCE_EPOCH_SECS`] and what its lookup found serves
/// every announce under it. The rest are for the others.
pub(super) const PRESENCE_LOOKUPS_PER_CYCLE: usize = 8;

/// How long a held presence record waits for its lookup: until the next announce,
/// which holds a newer one, usually under another key.
pub(super) const PRESENCE_HOLD_SECS: i64 = ember::channel::PRESENCE_REPUBLISH_SECS;

/// Held keys whose lookup has landed that one search tick publishes.
pub(super) const KEY_RECORD_FLUSH_PER_TICK: usize = 8;

/// Key-epoch and presence records sent to our own table's closest, held until a
/// lookup has found the nodes really closest to their key. See
/// [`hold_key_record_in`].
#[derive(Debug, Clone)]
pub(super) struct KeyRecordHold {
    pub records: Vec<ember::dht::publish::SignedRecord>,
    /// When it was last held.
    pub held_at: i64,
    /// Lookups started for it.
    pub lookups: u8,
    /// The nodes its own lookup found, and when. Kept here rather than in the
    /// library's target cache: a key epoch's set is published against once, at
    /// once, and would only push library sets out of that cache. A presence
    /// key's is filed there as well, for the next announce under the same key
    /// (see [`note_key_record_lookup_landed`]).
    pub found: Option<(Vec<ember::dht::EmberContact>, i64)>,
}

impl KeyRecordHold {
    /// Whether what is held is our presence in a room, whose key is good for
    /// minutes where a key epoch's is good for weeks.
    pub(super) fn is_presence(&self) -> bool {
        use ember::dht::publish::{channel_kind_from_data, CHANNEL_KIND_PRESENCE};
        self.records
            .iter()
            .all(|record| channel_kind_from_data(&record.data) == Some(CHANNEL_KIND_PRESENCE))
    }

    /// Whether it holds a key epoch, of which a large room has hundreds.
    pub(super) fn is_epoch(&self) -> bool {
        use ember::dht::publish::{channel_kind_from_data, CHANNEL_KIND_EPOCH};
        self.records
            .iter()
            .any(|record| channel_kind_from_data(&record.data) == Some(CHANNEL_KIND_EPOCH))
    }
}

/// Whether a key-epoch or presence record under `key` should also be held for a target
/// lookup: the table no longer is the network's answer (see
/// [`ember_table_is_network`]) and no lookup has answered for the key
/// lately.
pub(super) fn key_record_needs_lookup_in(
    table_is_network: bool,
    cache: &HashMap<[u8; 16], (Vec<ember::dht::EmberContact>, i64)>,
    key: [u8; 16],
    now: i64,
) -> bool {
    !table_is_network
        && !cache.get(&key).is_some_and(|(found, at)| {
            !found.is_empty() && now.saturating_sub(*at) < EMBER_PUBLISH_TARGETS_TTL_SECS
        })
}

/// Hold `record` until a lookup for its key lands, queueing that lookup: at
/// the front for a record a member is waiting on (a rotation, an unban's
/// re-seal), at the back for the owner's renewal of a key members already
/// hold. Returns whether it was held.
///
/// Key-epoch records are one key per member, so they cannot go through the
/// library's lookup queue (see [`start_own_channel_publish`]); and a lookup
/// for each lands long after the publish that needed it, so they cannot wait
/// on it either. They go out at once to our own table's closest, which is the
/// network's answer on a small overlay, and again from here to the nodes the
/// lookup found, which a storer past k contacts requires (`store_proximity_ok`).
///
/// Our presence in a room goes the same way, for the same reason: its key
/// changes every quarter of an hour, so a publish that waited for the lookup
/// would leave us missing from the room meanwhile, and one that never asked put
/// a member of a large overlay where nobody's walk ends for about one key in
/// eleven at 500 nodes.
pub(super) fn hold_key_record_in(
    holds: &mut HashMap<[u8; 16], KeyRecordHold>,
    queue: &mut VecDeque<[u8; 16]>,
    record: ember::dht::publish::SignedRecord,
    urgent: bool,
    now: i64,
) -> bool {
    let key = record.keyword_hash;
    if !holds.contains_key(&key) && holds.len() >= KEY_RECORD_HOLDS_MAX {
        return false;
    }
    let hold = holds.entry(key).or_insert_with(|| KeyRecordHold {
        records: Vec::new(),
        held_at: now,
        lookups: 0,
        found: None,
    });
    hold.held_at = now;
    hold.lookups = 0;
    hold.records
        .retain(|held| held.publisher_key != record.publisher_key || held.file_hash != record.file_hash);
    hold.records.push(record);
    if hold.records.len() > KEY_RECORDS_PER_KEY {
        hold.records.remove(0);
    }
    let queued = queue.iter().position(|k| *k == key);
    if urgent {
        if let Some(at) = queued {
            queue.remove(at);
        }
        queue.push_front(key);
    } else if queued.is_none() {
        queue.push_back(key);
    }
    true
}

/// A target lookup for `key` has ended: publish what is held under it if the
/// lookup found anyone, or queue it again while it has tries left.
pub(super) fn note_key_record_lookup_ended_in(
    holds: &mut HashMap<[u8; 16], KeyRecordHold>,
    queue: &mut VecDeque<[u8; 16]>,
    ready: &mut VecDeque<[u8; 16]>,
    key: [u8; 16],
    found: bool,
) {
    let Some(hold) = holds.get(&key) else {
        return;
    };
    if found {
        if !ready.contains(&key) {
            ready.push_back(key);
        }
    } else if hold.lookups < KEY_RECORD_LOOKUP_TRIES {
        if !queue.contains(&key) {
            queue.push_back(key);
        }
    } else {
        holds.remove(&key);
    }
}

pub(super) fn note_key_record_lookup_ended(state: &mut NetworkState, key: [u8; 16], found: bool) {
    note_key_record_lookup_ended_in(
        &mut state.ember_key_record_holds,
        &mut state.ember_key_record_queue,
        &mut state.ember_key_records_ready,
        key,
        found,
    );
}

/// One of [`start_key_record_lookups`]' own lookups for `key` has ended, and
/// `contacts` answered it: kept with the hold for its publish.
pub(super) fn note_key_record_lookup_landed(
    state: &mut NetworkState,
    key: [u8; 16],
    contacts: &[ember::dht::EmberContact],
) {
    let now = chrono::Utc::now().timestamp();
    if !contacts.is_empty() && state.ember_key_record_holds.get(&key).is_some_and(|hold| !hold.is_epoch()) {
        file_ember_publish_targets(state, key, contacts.to_vec(), now);
    }
    note_key_record_lookup_landed_in(
        &mut state.ember_key_record_holds,
        &mut state.ember_key_record_queue,
        &mut state.ember_key_records_ready,
        key,
        contacts,
        now,
    );
}

pub(super) fn note_key_record_lookup_landed_in(
    holds: &mut HashMap<[u8; 16], KeyRecordHold>,
    queue: &mut VecDeque<[u8; 16]>,
    ready: &mut VecDeque<[u8; 16]>,
    key: [u8; 16],
    contacts: &[ember::dht::EmberContact],
    now: i64,
) {
    if let Some(hold) = holds.get_mut(&key).filter(|_| !contacts.is_empty()) {
        // Heard from over a session on this walk, as the library's sets are
        // filed (see `file_ember_publish_targets`).
        let found = contacts
            .iter()
            .cloned()
            .map(|mut c| {
                c.last_seen = now;
                c.failed_queries = 0;
                c
            })
            .collect();
        hold.found = Some((found, now));
    }
    note_key_record_lookup_ended_in(holds, queue, ready, key, !contacts.is_empty());
}

/// Drop holds past [`KEY_RECORD_HOLD_SECS`], or [`PRESENCE_HOLD_SECS`] for
/// presence, and the queued and ready keys they leave behind, so both stay
/// within the holds.
pub(super) fn prune_key_record_holds_in(
    holds: &mut HashMap<[u8; 16], KeyRecordHold>,
    queue: &mut VecDeque<[u8; 16]>,
    ready: &mut VecDeque<[u8; 16]>,
    now: i64,
) {
    holds.retain(|_, hold| {
        let kept_for = if hold.is_presence() { PRESENCE_HOLD_SECS } else { KEY_RECORD_HOLD_SECS };
        now.saturating_sub(hold.held_at) < kept_for
    });
    queue.retain(|key| holds.contains_key(key));
    ready.retain(|key| holds.contains_key(key));
}

/// Take the first queued key whose kind still has a lookup left this cycle,
/// leaving the rest in their order. A key nothing is held under any more is
/// taken too, for the caller to drop.
pub(super) fn take_next_key_record_in(
    queue: &mut VecDeque<[u8; 16]>,
    holds: &HashMap<[u8; 16], KeyRecordHold>,
    presence_left: usize,
    epochs_left: usize,
) -> Option<[u8; 16]> {
    let at = queue.iter().position(|key| match holds.get(key) {
        Some(hold) if hold.is_epoch() => epochs_left > 0,
        Some(_) => presence_left > 0,
        None => true,
    })?;
    queue.remove(at)
}

/// Key-epoch lookups to start this cycle with `queued` keys waiting: enough
/// to reach every one within half its hold, up to [`KEY_RECORD_MAX_LOOKUPS`]
/// a cycle. That cap reaches some 720 keys in half a hold and 1440 in a whole
/// one, so the tail of a renewal of more keys than that lapses with its hold
/// and stays on our own table's closest; its members already hold the key.
pub(super) fn key_record_lookups_this_cycle(queued: usize) -> usize {
    let cycles = (KEY_RECORD_HOLD_SECS as u64 / 2 / EMBER_MAINT_INTERVAL.as_secs()).max(1) as usize;
    queued.div_ceil(cycles).clamp(KEY_RECORD_MIN_LOOKUPS, KEY_RECORD_MAX_LOOKUPS)
}

/// Start up to `count` lookups from the publish-target queue; how many started.
/// Stops at a full search pool, putting the key back.
pub(super) async fn start_ember_publish_target_lookups(
    socket: &UdpSocket,
    state: &mut NetworkState,
    count: usize,
) -> usize {
    let mut started = 0;
    let running = &state.ember_publish_target_lookups;
    state.ember_table_coverage.retain_running(|id| running.contains_key(id));
    for _ in 0..count {
        let Some(key) = state.ember_publish_target_queue.pop_front() else {
            break;
        };
        let table: Vec<ember::dht::EmberNodeId> = state
            .ember_dht
            .routing()
            .find_closest_prefer_verified(&ember::dht::EmberNodeId(key), K_EMBER_REPLICAS)
            .into_iter()
            .filter(|c| c.is_verified())
            .map(|c| c.node_id)
            .collect();
        match start_ember_background_find_node(state, ember::dht::EmberNodeId(key)) {
            Some(search_id) => {
                state.ember_table_coverage.note_started(search_id, table);
                state.ember_publish_target_lookups.insert(search_id, key);
                drive_ember_search(socket, state, search_id).await;
                started += 1;
            }
            None => {
                state.ember_publish_target_queue.push_front(key);
                break;
            }
        }
    }
    started
}

/// Keep [`EMBER_MAX_CONCURRENT_AWAITED_TARGET_LOOKUPS`] lookups running while
/// publishes wait on them. Runs every second.
///
/// The waiting keys are at the front of the queue (see
/// [`ember_publish_awaits_lookup_in`]), so they go first; once they have all
/// started, the keys behind them go at this rate too while any wait is open.
pub(super) async fn top_up_awaited_target_lookups(socket: &UdpSocket, state: &mut NetworkState) {
    if state.ember_publish_target_queue.is_empty()
        || state.ember_publish_target_lookups.len() >= EMBER_MAX_CONCURRENT_AWAITED_TARGET_LOOKUPS
        || !ember_publish_lookups_awaited(state)
        || state.ember_dht.routing().verified_len() == 0
    {
        return;
    }
    let now = std::time::Instant::now();
    let (minute_start, started_this_minute) = state
        .ember_awaited_lookup_minute
        .filter(|(at, _)| now.saturating_duration_since(*at) < std::time::Duration::from_secs(60))
        .unwrap_or((now, 0));
    let count = ember_awaited_target_lookups_to_start(
        state.ember_publish_target_queue.len(),
        state.ember_publish_target_lookups.len(),
        started_this_minute,
    );
    let started = start_ember_publish_target_lookups(socket, state, count).await;
    state.ember_awaited_lookup_minute = Some((minute_start, started_this_minute + started));
}

/// Start this cycle's key-record lookups, from the maintenance tick. A key
/// whose set another lookup has meanwhile found is published without one.
pub(super) async fn start_key_record_lookups(socket: &UdpSocket, state: &mut NetworkState) {
    let now = chrono::Utc::now().timestamp();
    prune_key_record_holds_in(
        &mut state.ember_key_record_holds,
        &mut state.ember_key_record_queue,
        &mut state.ember_key_records_ready,
        now,
    );
    let table_is_network = ember_table_is_network(state);
    let holds = &state.ember_key_record_holds;
    let presence_queued = state
        .ember_key_record_queue
        .iter()
        .filter(|key| holds.get(*key).is_some_and(|hold| !hold.is_epoch()))
        .count();
    let mut presence_left = PRESENCE_LOOKUPS_PER_CYCLE;
    let mut epochs_left = key_record_lookups_this_cycle(state.ember_key_record_queue.len() - presence_queued);
    // Each key is looked at once a cycle, so keys skipped below do not spin.
    let mut left = state.ember_key_record_queue.len();
    while left > 0 {
        left -= 1;
        let Some(key) = take_next_key_record_in(
            &mut state.ember_key_record_queue,
            &state.ember_key_record_holds,
            presence_left,
            epochs_left,
        ) else {
            break;
        };
        let Some(epoch) = state.ember_key_record_holds.get(&key).map(KeyRecordHold::is_epoch) else {
            continue;
        };
        if !key_record_needs_lookup_in(table_is_network, &state.ember_publish_targets, key, now) {
            if !state.ember_key_records_ready.contains(&key) {
                state.ember_key_records_ready.push_back(key);
            }
            continue;
        }
        // Its end, whoever started it, reports here.
        if state.ember_publish_target_lookups.values().any(|k| *k == key)
            || state.ember_key_record_lookups.values().any(|k| *k == key)
        {
            continue;
        }
        match start_ember_background_find_node(state, ember::dht::EmberNodeId(key)) {
            Some(search_id) => {
                if epoch {
                    epochs_left -= 1;
                } else {
                    presence_left -= 1;
                }
                if let Some(hold) = state.ember_key_record_holds.get_mut(&key) {
                    hold.lookups = hold.lookups.saturating_add(1);
                }
                state.ember_key_record_lookups.insert(search_id, key);
                drive_ember_search(socket, state, search_id).await;
            }
            None => {
                // Search cap reached: keep its place and stop for this cycle.
                state.ember_key_record_queue.push_front(key);
                break;
            }
        }
    }
}

/// Where to publish what is held under `key`: the set its own lookup `found`,
/// resolved against the table as a library set is, or else the library's set,
/// which a library lookup for the same key filed.
fn key_record_publish_targets(
    state: &mut NetworkState,
    key: [u8; 16],
    found: Option<&(Vec<ember::dht::EmberContact>, i64)>,
) -> Vec<ember::dht::EmberContact> {
    let Some(found) = found else {
        return ember_overlay_publish_targets_within(state, key, 0);
    };
    let own = HashMap::from([(key, found.clone())]);
    let now = chrono::Utc::now().timestamp();
    let mut targets =
        ember_publish_targets_for(&own, &mut VecDeque::new(), 0, state.ember_dht.routing(), key, now);
    // As `ember_overlay_publish_targets_within` finishes a library set.
    targets.retain(|c| !ember_addr_banned(state, c.addr));
    ember_top_up_session_targets(&state.ember_session_dht_contacts, &mut targets);
    targets
}

/// Publish what is held under keys whose lookup has landed, from the search
/// tick, against the set the lookup found.
pub(super) async fn publish_ready_key_records(socket: &UdpSocket, state: &mut NetworkState) {
    for _ in 0..KEY_RECORD_FLUSH_PER_TICK {
        let Some(key) = state.ember_key_records_ready.pop_front() else {
            return;
        };
        let Some(hold) = state.ember_key_record_holds.remove(&key) else {
            continue;
        };
        let targets = key_record_publish_targets(state, key, hold.found.as_ref());
        let mut records = hold.records.into_iter();
        while let Some(record) = records.next() {
            let Some(publish_id) = state.ember_publish.start_publish_to(record.clone(), targets.clone()) else {
                // Too many publishes in flight: put the rest back for a later tick.
                let rest: Vec<_> = std::iter::once(record).chain(records).collect();
                state.ember_key_record_holds.insert(
                    key,
                    KeyRecordHold {
                        records: rest,
                        held_at: hold.held_at,
                        lookups: hold.lookups,
                        found: hold.found,
                    },
                );
                state.ember_key_records_ready.push_front(key);
                return;
            };
            drive_ember_publish(socket, state, publish_id).await;
        }
    }
}

/// How long a stranger's PING keeps proving our UDP port is open.
///
/// Long enough that the evidence does not lapse between arrivals — once we are
/// in the network, gossip keeps bringing strangers to us, but on no fixed
/// schedule — and short enough that a network change we did not otherwise
/// notice stops us claiming reachability we have lost. An address change clears
/// the evidence outright (see [`set_external_ip`]), which catches the common
/// case long before this expires.
pub(super) const EMBER_UDP_REACHABLE_TTL_SECS: i64 = 3600;

/// [`ember_udp_reachable`] over its inputs alone, so the rule can be tested
/// without standing up a whole `NetworkState`.
pub(super) fn ember_udp_reachable_from(
    nat_type: ember::nat::NatType,
    proven_at: Option<i64>,
    now: i64,
) -> bool {
    // No NAT at all. The prober reports `Open` only when our own socket address
    // is the address the world sees, so there is nothing between us and inbound
    // traffic. This is the one case we can settle without waiting for a peer,
    // and it covers the dedicated-IP nodes that make the best relays.
    if nat_type == ember::nat::NatType::Open {
        return true;
    }
    match proven_at {
        Some(at) => now.saturating_sub(at) < EMBER_UDP_REACHABLE_TTL_SECS,
        None => false,
    }
}

/// Whether Ember has its own evidence that our UDP port is reachable from the
/// internet, so `udp_firewalled` does not force relayed publishing on a node
/// that does not need it. See [`NetworkState::ember_udp_reachable_at`].
pub(super) fn ember_udp_reachable(state: &NetworkState) -> bool {
    ember_udp_reachable_from(
        state.nat_info.nat_type,
        state.ember_udp_reachable_at,
        chrono::Utc::now().timestamp(),
    )
}

/// Same TCP-firewalled predicate publish uses for `SOURCE_FLAG_FIREWALLED`
/// and consume uses before sending `CALLBACK_REQ`. `state.firewalled` starts
/// as `!upnp_success` and Ember-only nodes never clear it, so consume must
/// not use that flag.
#[cfg(test)]
pub(super) fn ember_tcp_firewalled_from(
    low_id: bool,
    tcp_status: crate::network::kad::firewall::FirewallStatus,
) -> bool {
    ember_tcp_firewalled_with(low_id, tcp_status, None)
}

/// [`ember_tcp_firewalled_from`], with what the rendezvous server's
/// outside-in probe found when it dialled our TCP port (`None` when it has
/// not, or about another address or port).
///
/// The probe decides only while KAD and the eD2K server have said nothing:
/// both are peers' own experience of us and outrank it. Before it, a node
/// without them never learned it was firewalled at all — it published direct
/// sources nobody could dial, never took a buddy, and asked firewalled
/// publishers to call it back on a port that refused them.
pub(super) fn ember_tcp_firewalled_with(
    low_id: bool,
    tcp_status: crate::network::kad::firewall::FirewallStatus,
    outside_tcp_open: Option<bool>,
) -> bool {
    ember_tcp_verdict_with(low_id, tcp_status, outside_tcp_open) == Some(true)
}

/// Whether our TCP port is known to be firewalled, as
/// [`ember_tcp_firewalled_with`] weighs it: `None` while nothing has tested it.
pub(super) fn ember_tcp_verdict_with(
    low_id: bool,
    tcp_status: crate::network::kad::firewall::FirewallStatus,
    outside_tcp_open: Option<bool>,
) -> Option<bool> {
    use crate::network::kad::firewall::FirewallStatus;
    if low_id {
        return Some(true);
    }
    match tcp_status {
        FirewallStatus::Firewalled => Some(true),
        FirewallStatus::Open => Some(false),
        FirewallStatus::Unknown => outside_tcp_open.map(|open| !open),
    }
}

/// How long an outside-in verdict stands without a fresh probe.
pub(super) const OUTSIDE_VERDICT_TTL_SECS: i64 = 2 * 3600;

/// The outside-in probe's TCP finding, while it is about the address and port
/// we advertise now and recent enough to trust.
pub(super) fn ember_outside_tcp_open(state: &NetworkState) -> Option<bool> {
    let verdict = crate::network::reachability::outside_verdict()?;
    let fresh = chrono::Utc::now().timestamp().saturating_sub(verdict.at_unix) < OUTSIDE_VERDICT_TTL_SECS;
    (fresh
        && ember_known_ipv4(state) == Some(verdict.ip)
        && verdict.tcp_port == advertised_tcp_port(state))
    .then_some(verdict.tcp_open)
}

/// How long after start the background probe waits, so the first one goes out
/// with the external address and ports settled rather than mid-discovery.
const OUTSIDE_PROBE_SETTLE: std::time::Duration = std::time::Duration::from_secs(90);
/// How often the background probe repeats while nothing else has judged TCP,
/// to notice a port opened or closed since. With a change of address or port
/// it goes again sooner, though never more than once in
/// [`OUTSIDE_PROBE_CHANGE_FLOOR`]: the server allows an address six probes an
/// hour, and the connection doctor draws on the same allowance, so an address
/// that keeps changing must leave it at least two of them.
const OUTSIDE_PROBE_REPEAT: std::time::Duration = std::time::Duration::from_secs(30 * 60);
const OUTSIDE_PROBE_CHANGE_FLOOR: std::time::Duration = std::time::Duration::from_secs(15 * 60);
const _: () = assert!(3600 / OUTSIDE_PROBE_CHANGE_FLOOR.as_secs() <= 4);

/// Ask the rendezvous server to dial us from outside, when nothing else has
/// told us whether peers can reach our TCP port: no LowID or HighID from an
/// eD2K server, no verdict from KAD's firewall check. An Ember-only node never
/// has either. Also takes a probe's UDP finding as proof our UDP port is open.
pub(super) fn maybe_probe_from_outside(state: &mut NetworkState, settings: &AppSettings) {
    apply_outside_udp_proof(state);
    if !settings.ember_native_enabled || settings.rendezvous_url.is_empty() {
        return;
    }
    if state.low_id
        || state.firewall_checker.tcp_status() != crate::network::kad::firewall::FirewallStatus::Unknown
    {
        return;
    }
    if state.session_started.elapsed() < OUTSIDE_PROBE_SETTLE {
        return;
    }
    let Some(ip) = ember_known_ipv4(state) else {
        return;
    };
    let (tcp_port, udp_port) = (advertised_tcp_port(state), advertised_udp_port(state));
    if tcp_port == 0 || udp_port == 0 {
        return;
    }
    let now = std::time::Instant::now();
    let due = state.outside_probe_last.is_none_or(|(at, last_ip, last_tcp)| {
        let since = now.saturating_duration_since(at);
        since >= OUTSIDE_PROBE_REPEAT
            || ((last_ip != ip || last_tcp != tcp_port) && since >= OUTSIDE_PROBE_CHANGE_FLOOR)
    });
    if !due {
        return;
    }
    let Some(running) = crate::network::reachability::BackgroundProbe::begin() else {
        return;
    };
    state.outside_probe_last = Some((now, ip, tcp_port));
    let url = settings.rendezvous_url.clone();
    tokio::spawn(async move {
        let _running = running;
        match crate::network::reachability::outside_in_probe(&url, tcp_port, udp_port).await {
            Ok((crate::network::rendezvous::Reachability::Probed(answer), udp_arrived)) => info!(
                "Outside-in probe: TCP {tcp_port} {}, UDP {udp_port} {}",
                answer.tcp,
                match udp_arrived {
                    Some(true) => "reached us",
                    Some(false) => "did not arrive",
                    None => "not sent",
                }
            ),
            Ok((other, _)) => debug!("Outside-in probe not run: {other:?}"),
            Err(e) => debug!("Outside-in probe failed: {e}"),
        }
    });
}

/// How often a firewalled publisher pings its named buddy.
///
/// Under the 30 s many NATs give an idle UDP filter entry, on the 10 s tick
/// that drives it. The buddy sends CALLBACK to the address it saw us at, and
/// otherwise heard from us only on a PROXY_STORE, hours apart for a small
/// library, so on a restricted NAT every callback after the first minute was
/// dropped at our own router.
const EMBER_BUDDY_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(20);
/// How much earlier than [`EMBER_BUDDY_KEEPALIVE`] a tick may ping. Ticks run
/// late by varying amounts, so two of them land a hair under 20 s apart about
/// half the time, and a strict check would push that ping to the third tick,
/// 30 s.
const EMBER_BUDDY_KEEPALIVE_SLACK: std::time::Duration = std::time::Duration::from_secs(5);

/// Keep the path from each named buddy to us open; see [`EMBER_BUDDY_KEEPALIVE`].
pub(super) async fn keep_named_buddy_reachable(socket: &UdpSocket, state: &mut NetworkState) {
    if state.ember_named_source_buddies.is_empty() {
        return;
    }
    let now = std::time::Instant::now();
    if state
        .ember_buddy_keepalive_at
        .is_some_and(|at| {
            now.saturating_duration_since(at) < EMBER_BUDDY_KEEPALIVE - EMBER_BUDDY_KEEPALIVE_SLACK
        })
    {
        return;
    }
    state.ember_buddy_keepalive_at = Some(now);
    let named = state.ember_named_source_buddies.clone();
    state.ember_buddy_sessions.retain_named(&named);
    for buddy in named {
        let Some(contact) = state.ember_dht.contact_for(&buddy).cloned() else {
            continue;
        };
        if ember_addr_ip_verdict(state, contact.addr).refuses() {
            continue;
        }
        let session = state.ember_transport.session_generation(&contact.addr, &contact.noise_pub);
        if state.ember_buddy_sessions.note_session(buddy, session, now) {
            let due = make_buddy_files_due(&state.ember_record_buddies, &mut state.ember_source_publish_at, &buddy);
            info!("Ember: our session with buddy {buddy} was replaced, so it may have restarted; giving it {due} file(s) again");
        }
        // Its answer to the last ping would have been heard by now. Two in a
        // row unheard have this one dial it afresh.
        if let Some(sent_at) = state.ember_buddy_sessions.note_pinged(buddy, now) {
            state
                .ember_transport
                .note_unanswered(&contact.addr, &contact.noise_pub, sent_at);
        }
        super::channel_relay::ping_ember_udp_peer(socket, state, contact.addr, Some(&contact.noise_pub)).await;
    }
}

/// Make every file whose record names `buddy` due for republish, so it is
/// proxied through it again. They keep it as their buddy, and go at the pace
/// its allowance sets. Returns how many there are.
///
/// Each due time goes back by a whole interval rather than being forgotten, so
/// the file placed longest ago still goes first. With them all ranked alike, a
/// large Library and a buddy that keeps changing sessions left some files
/// waiting until their records had lapsed. One the clock cannot express has its
/// time forgotten, which puts it at the front.
fn make_buddy_files_due(
    record_buddies: &HashMap<[u8; 16], EmberRecordBuddy>,
    publish_at: &mut HashMap<[u8; 16], std::time::Instant>,
    buddy: &ember::dht::EmberNodeId,
) -> usize {
    let carried: Vec<[u8; 16]> = record_buddies
        .iter()
        .filter(|(_, names)| names.node == *buddy)
        .map(|(file, _)| *file)
        .collect();
    for file in &carried {
        let Some(due) = publish_at.get_mut(file) else {
            continue;
        };
        match due.checked_sub(EMBER_SOURCE_REPUBLISH) {
            Some(earlier) => *due = earlier,
            None => {
                publish_at.remove(file);
            }
        }
    }
    carried.len()
}

#[cfg(test)]
mod buddy_restart_tests {
    use super::*;

    /// Only the files the restarted buddy carried are proxied again, the one
    /// placed longest ago first.
    #[test]
    fn a_restarted_buddys_files_fall_due_and_no_others() {
        let names = |node: u8| EmberRecordBuddy {
            node: ember::dht::EmberNodeId([node; 16]),
            ip: Ipv4Addr::new(80, 1, 1, node),
            udp_port: 4672,
            noise_pub: [node; 32],
        };
        let record_buddies = HashMap::from([([1; 16], names(1)), ([2; 16], names(2)), ([3; 16], names(1))]);
        // Well after the clock's start, so there is room to go back.
        let now = std::time::Instant::now() + EMBER_SOURCE_REPUBLISH;
        let minutes = |n: u64| std::time::Duration::from_secs(n * 60);
        // Placed 90, 90, 30 and 90 minutes ago.
        let mut publish_at: HashMap<[u8; 16], std::time::Instant> = [(1u8, 30), (2, 30), (3, 90), (4, 30)]
            .into_iter()
            .map(|(file, left)| ([file; 16], now + minutes(left)))
            .collect();
        let due = make_buddy_files_due(&record_buddies, &mut publish_at, &ember::dht::EmberNodeId([1; 16]));
        assert_eq!(due, 2);
        let staleness = |file: u8| {
            ember_publish_staleness(
                &HashMap::new(),
                &publish_at,
                [file; 16],
                EmberPublishKind::Source,
                EMBER_SOURCE_REPUBLISH,
                now,
            )
        };
        assert!(staleness(1) > staleness(3) && staleness(3).is_some());
        assert_eq!(staleness(2), None, "another buddy's");
        assert_eq!(staleness(4), None, "nor one that names no buddy");
    }
}

/// A datagram from the rendezvous server can only reach us unsolicited — we
/// never send it UDP, so no NAT mapping toward it exists — which makes its
/// arrival the same proof two strangers reaching us would be.
fn apply_outside_udp_proof(state: &mut NetworkState) {
    let Some(verdict) = crate::network::reachability::outside_verdict() else {
        return;
    };
    if verdict.udp_arrived != Some(true)
        || ember_known_ipv4(state) != Some(verdict.ip)
        || verdict.udp_port != advertised_udp_port(state)
        || state.ember_udp_reachable_at.is_some_and(|at| at >= verdict.at_unix)
    {
        return;
    }
    if state.ember_udp_reachable_at.is_none() {
        info!("Ember: the rendezvous server's probe reached our UDP port unsolicited, treating it as open");
    }
    state.ember_udp_reachable_at = Some(verdict.at_unix);
    state.ember_reach_external_ip = state.external_ip;
}

/// [`ember_tcp_verdict_with`] for the running state.
pub(super) fn ember_tcp_verdict(state: &NetworkState) -> Option<bool> {
    ember_tcp_verdict_with(
        state.low_id,
        state.firewall_checker.tcp_status(),
        ember_outside_tcp_open(state),
    )
}

pub(super) fn ember_tcp_firewalled(state: &NetworkState) -> bool {
    ember_tcp_verdict(state) == Some(true)
}

/// [`ember_tcp_firewalled`] for deciding whether a firewalled peer can call
/// us back (the KAD LowID-to-LowID broker, a friend transfer's transport).
/// With no verdict yet it takes `state.firewalled`, firewalled unless UPnP
/// mapped the port: a callback to a port nobody can reach fails outright,
/// where a broker or punch we did not need only costs a little time.
pub(super) fn ember_tcp_firewalled_or_presumed(state: &NetworkState) -> bool {
    ember_tcp_firewalled_or_presumed_with(
        state.low_id,
        state.firewall_checker.tcp_status(),
        ember_outside_tcp_open(state),
        state.firewalled,
    )
}

pub(super) fn ember_tcp_firewalled_or_presumed_with(
    low_id: bool,
    tcp_status: crate::network::kad::firewall::FirewallStatus,
    outside_tcp_open: Option<bool>,
    presumed: bool,
) -> bool {
    if !low_id
        && tcp_status == crate::network::kad::firewall::FirewallStatus::Unknown
        && outside_tcp_open.is_none()
    {
        return presumed;
    }
    ember_tcp_firewalled_with(low_id, tcp_status, outside_tcp_open)
}

/// The buddy trailer we may write for `contact`, from the endorsement that
/// contact signed for us.
///
/// Every byte comes from the endorsement, not from our observation of the
/// contact: the endpoint a searcher dials has to be one the buddy signed, or
/// the signature will not verify there. That also means a buddy whose own
/// `(ip, udp)` self-view differs from the address we reach it at is named at
/// *its* view — which is the address its endorsement makes checkable.
pub(super) fn ember_named_source_buddy(
    state: &NetworkState,
    contact: &ember::dht::EmberContact,
    now: i64,
) -> Option<ember::dht::publish::SourceBuddy> {
    let endorsement = state.ember_dht.buddy_endorsement(&contact.node_id, now)?;
    if state
        .ember_proxy_buddies
        .endorsement_dropped(&contact.node_id, &endorsement.signature)
    {
        return None;
    }
    // A record lives six hours and is republished every two, and searchers
    // refuse an endorsement past its expiry. Naming one that dies before the
    // next republish left each record published in its last two hours
    // uncallable until that republish; see `ember_buddy_endorsement_renew_due`.
    if !ember_buddy_endorsement_outlives_republish(endorsement.expires_at, now) {
        return None;
    }
    let buddy = endorsement.as_source_buddy();
    buddy.is_routable().then_some(buddy)
}

/// Life an endorsement must have left for a record to name it: past the next
/// republish, with half an hour to spare for a slow cycle.
const EMBER_BUDDY_ENDORSEMENT_MIN_LIFE_SECS: i64 = EMBER_SOURCE_REPUBLISH.as_secs() as i64 + 1800;
/// Asking this much before the minimum gives the buddy a few maintenance cycles
/// to answer before records stop naming it.
const EMBER_BUDDY_ENDORSEMENT_RENEW_SECS: i64 = EMBER_BUDDY_ENDORSEMENT_MIN_LIFE_SECS + 3600;

pub(super) fn ember_buddy_endorsement_outlives_republish(expires_at: i64, now: i64) -> bool {
    expires_at >= now.saturating_add(EMBER_BUDDY_ENDORSEMENT_MIN_LIFE_SECS)
}

/// Whether the named buddy should be asked for a fresh endorsement now, while
/// the one we hold can still be named.
pub(super) fn ember_buddy_endorsement_renew_due(expires_at: i64, now: i64) -> bool {
    expires_at < now.saturating_add(EMBER_BUDDY_ENDORSEMENT_RENEW_SECS)
}

/// Whether consume should `CALLBACK_REQ` this source. Unusable, unendorsed,
/// uncorroborated or locally blocked buddies fall through to the firewalled park
/// path instead of being dropped.
///
/// `buddy_endpoint_corroborated` must be
/// `EmberDht::buddy_endpoint_corroborated` for this source's buddy — the
/// endorsement alone is signed under a publisher-supplied key and so names no
/// one. See [`ember::dht::publish::DiscoveredSource::takes_callback`].
pub(super) fn ember_source_uses_callback(
    src: &ember::dht::publish::DiscoveredSource,
    we_are_unreachable: bool,
    buddy_blocked_or_banned: bool,
    buddy_endpoint_corroborated: bool,
    now: i64,
) -> bool {
    src.takes_callback(we_are_unreachable, buddy_endpoint_corroborated, now)
        && !buddy_blocked_or_banned
}

/// A firewalled source that asked downloaders to use the Ember broker
/// (`SOURCE_FLAG_RELAY_CAPABLE`), on a path with no callback to offer. Same
/// gate KAD uses via `is_ember_capable` before `attempt_low_to_low`.
///
/// Not limited to downloaders that are firewalled themselves: a reachable one
/// gets here only when the record named no buddy it could use, or the buddy's
/// callbacks ran out, and parking the row then left it unreachable for the
/// rest of the transfer.
pub(super) fn ember_firewalled_source_should_broker(flags: u8, ip: Ipv4Addr, port: u16) -> bool {
    flags & ember::SOURCE_FLAG_FIREWALLED != 0
        && flags & ember::SOURCE_FLAG_RELAY_CAPABLE != 0
        && port != 0
        && !ip.is_unspecified()
}

/// Start the punch/relay broker for a firewalled Ember source. Advertises
/// our QUIC bind port, not a KAD-UDP-probed one. No-op when the broker
/// was never constructed (no confirmed external IP / QUIC endpoint yet).
pub(super) async fn start_ember_low_to_low_broker(
    state: &mut NetworkState,
    transfer_id: &str,
    file_hash: [u8; 16],
    source_ip: Ipv4Addr,
    source_port: u16,
    target: ember::broker::RelayTarget,
) -> bool {
    let ext = state.nat_info.external_addr.map(|addr| {
        SocketAddr::new(
            addr.ip(),
            advertised_quic_port(state).unwrap_or(state.tcp_port),
        )
    });
    let nat_type = state.nat_info.nat_type;
    let Some(broker) = state.connection_broker.as_mut() else {
        return false;
    };
    broker
        .attempt_low_to_low(
            transfer_id,
            file_hash,
            source_ip,
            source_port,
            target,
            nat_type,
            ext,
        )
        .await
}

/// SourceManager has no firewalled bit. FIREWALLED Ember DHT contacts must
/// never be registered there — pending promotion would TCP-dial the claimed
/// NAT IP.
pub(super) fn ember_source_is_sm_dialable(src: &ember::dht::publish::DiscoveredSource) -> bool {
    src.flags & ember::SOURCE_FLAG_FIREWALLED == 0
}

pub(super) fn pending_download_has_parked_ember_sources(state: &NetworkState, transfer_id: &str) -> bool {
    state.per_file_sources.get(transfer_id).is_some_and(|pfs| {
        pfs.sources.iter().any(|s| {
            matches!(
                s.state,
                ed2k::sources::DownloadSourceState::WaitCallbackKad
                    | ed2k::sources::DownloadSourceState::LowToLowIp
                    | ed2k::sources::DownloadSourceState::EmberRelay
            )
        })
    })
}

/// Drop publish-set entries whose source record has outlived
/// `EMBER_SOURCE_RECORD_TTL`.
///
/// `ember_source_publish_unix` is written in lockstep with
/// `ember_published_sources`, so it dates each entry without the set having to
/// carry timestamps of its own. An entry with no stamp is left alone: the only
/// way to hold one is to have been placed this session by a path that also
/// stamps it, and guessing would darken a live badge.
pub(super) fn prune_expired_ember_published_sources(state: &mut NetworkState) {
    if state.ember_published_sources.is_empty() {
        return;
    }
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let ttl = EMBER_SOURCE_RECORD_TTL.as_secs();
    let stamps = &state.ember_source_publish_unix;
    state.ember_published_sources.retain(|hash| {
        stamps
            .get(hash)
            .is_none_or(|placed| now.saturating_sub(*placed as u64) < ttl)
    });
}

/// Withdraw everything we hold for `file_hashes`' Ember publications, because
/// those files have stopped being publicly listable — unshared, restricted to
/// friends, or gone from the library altogether.
///
/// Takes the whole set at once because every caller is a bulk operation and the
/// expensive parts here (the resident record store, the queued publish batches)
/// are whole-collection walks. One walk per file would make unsharing a folder
/// O(files x store) on the network task.
///
/// What this cannot do is recall the replicas already sitting on other nodes.
/// There is no delete in the DHT wire protocol, so those lapse on their own
/// TTL (6 h for a source record, 24 h for a keyword record) and the upload path
/// refuses the file throughout, which makes the residue a stale search hit
/// rather than a served byte.
///
/// Dropping our *own* copies is the part that is not merely tidiness.
/// [`ember::dht::store::DhtStore::persistable`] carries keyword records across
/// restarts, and `take_republish_batch` re-pushes whatever the store holds to
/// the nodes currently closest to each key. So a node that unshared a file and
/// left its store alone kept answering `FIND_VALUE` for it, and kept seeding
/// fresh storers with it, for as long as the signed body stayed inside its TTL
/// — with nothing left in the library to explain where the hit came from.
///
/// The persisted stamps go for the same reason in the other direction:
/// [`hydrate_ember_publish_schedule`] reads them back on the next launch, so
/// leaving them behind both re-lit the Ember badge for a file that no longer
/// has a record and held the file out of publishing for the rest of a
/// republish interval if it was shared again.
pub(super) fn retract_ember_publish(
    state: &mut NetworkState,
    known_files: &mut KnownFileList,
    file_hashes: &HashSet<[u8; 16]>,
) {
    if file_hashes.is_empty() {
        return;
    }
    state.ember_dht.drop_own_file_records(file_hashes);
    state.ember_batch_publish.drop_files(file_hashes);
    let awaiting_buddy: Vec<(ember::dht::EmberNodeId, u32)> = state
        .ember_pending_proxy_overlay
        .iter()
        .filter(|(_, pending)| file_hashes.contains(&pending.reference.file_hash))
        .map(|(key, _)| *key)
        .collect();
    for key in awaiting_buddy {
        state.ember_pending_proxy_overlay.remove(&key);
    }
    state
        .ember_publish_refusals
        .retain(|reference, _| !file_hashes.contains(&reference.file_hash));
    for file_hash in file_hashes {
        for kind in [EmberPublishKind::Keyword, EmberPublishKind::Source] {
            state.ember_publish_unplaced.remove(&(*file_hash, kind));
            state.ember_publish_placed.remove(&(*file_hash, kind));
            state.ember_publish_partial.remove(&(*file_hash, kind));
            state.ember_publish_attempts.remove(&(*file_hash, kind));
        }
        state.ember_keyword_retry_keys.remove(file_hash);
        state.ember_keyword_retries_spent.remove(file_hash);
        state.ember_published_sources.remove(file_hash);
        state.ember_source_publish_at.remove(file_hash);
        state.ember_record_buddies.remove(file_hash);
        state.ember_source_publish_unix.remove(file_hash);
        state.ember_keyword_publish_at.remove(file_hash);
        state.ember_keyword_publish_unix.remove(file_hash);
        known_files.set_last_ember_source_publish(file_hash, 0);
        known_files.set_last_ember_keyword_publish(file_hash, 0);
    }
}

/// How long a file whose `PROXY_STORE` the buddy refused waits before it is
/// offered again.
pub(super) const EMBER_PROXY_REFUSED_RETRY: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Settle the round of a source record whose `PROXY_STORE` ask expired
/// unacked, by what the buddy's silence meant. Returns whether it closed a
/// round that had placed something, which the caller owes
/// [`note_ember_file_published`].
///
/// A refused file is held back [`EMBER_PROXY_REFUSED_RETRY`]. Released
/// as it was, a file the buddy will never take (a per-file or per-/24 share
/// already full, a record it cannot use) ranked first again on the next tick,
/// and enough of them held every proxy slot each minute while the rest of a
/// firewalled library never republished. Not charged as a failed round,
/// though: an ask merely lost on the way looks the same from here, and three
/// such charges parked a file for the whole republish interval. A buddy that
/// went silent is no fault of the file's, and the skip deals with it.
pub(super) fn settle_expired_proxy_ask(
    mut schedule: EmberPublishSchedule<'_>,
    reference: EmberRecordRef,
    expiry: EmberProxyAskExpiry,
    now: std::time::Instant,
) -> bool {
    match expiry {
        EmberProxyAskExpiry::Refused => {
            if untrack_ember_record_pending(schedule.reborrow(), reference) {
                return true;
            }
            if reference.kind == EmberPublishKind::Source {
                schedule.source_at.insert(reference.file_hash, now + EMBER_PROXY_REFUSED_RETRY);
            }
            false
        }
        EmberProxyAskExpiry::Silent
        | EmberProxyAskExpiry::Skipped => {
            untrack_ember_record_pending(schedule, reference)
        }
    }
}

/// Let go of the `PROXY_STORE` asks still waiting on an ack whose record names
/// a buddy `gone` picks, handing their files back to be published again.
fn drop_ember_proxy_asks(state: &mut NetworkState, gone: impl Fn(&EmberRecordBuddy) -> bool) {
    let asks: Vec<(ember::dht::EmberNodeId, u32)> = state
        .ember_pending_proxy_overlay
        .iter()
        .filter(|(_, pending)| gone(&pending.names))
        .map(|(key, _)| *key)
        .collect();
    for key in asks {
        if let Some(pending) = state.ember_pending_proxy_overlay.remove(&key) {
            drop_ember_record_pending(state, pending.reference);
        }
    }
}

pub(super) fn prune_ember_pending_proxy_overlay(state: &mut NetworkState) {
    let now = std::time::Instant::now();
    let expired: Vec<(ember::dht::EmberNodeId, u32, EmberRecordRef, std::time::Instant)> = state
        .ember_pending_proxy_overlay
        .iter()
        .filter(|(_, pending)| now.duration_since(pending.queued_at) >= EMBER_PROXY_OVERLAY_TTL)
        .map(|(k, pending)| (k.0, k.1, pending.reference, pending.queued_at))
        .collect();
    for (buddy, rid, reference, asked_at) in expired {
        state.ember_pending_proxy_overlay.remove(&(buddy, rid));
        let expiry = state.ember_proxy_buddies.note_expired(buddy, asked_at, now);
        if expiry == EmberProxyAskExpiry::Skipped {
            let now_ts = chrono::Utc::now().timestamp();
            if let Some(endorsement) = state.ember_dht.buddy_endorsement(&buddy, now_ts) {
                state
                    .ember_proxy_buddies
                    .drop_endorsement(buddy, endorsement.signature, endorsement.expires_at);
            }
        }
        if settle_expired_proxy_ask(state.publish_schedule(), reference, expiry, now) {
            note_ember_file_published(state, reference.file_hash, reference.kind);
        }
    }
}

pub(super) async fn flush_ember_proxy_overlay_ack(
    socket: &UdpSocket,
    state: &mut NetworkState,
    buddy: ember::dht::EmberNodeId,
    request_id: u32,
) {
    prune_ember_pending_proxy_overlay(state);
    let Some(pending) = state
        .ember_pending_proxy_overlay
        .remove(&(buddy, request_id))
    else {
        return;
    };
    state
        .ember_proxy_buddies
        .note_acked(buddy, std::time::Instant::now());
    // Only now does the buddy hold what the record names it for.
    state.ember_record_buddies.insert(pending.reference.file_hash, pending.names);
    let held = state.ember_dht.store_own_record(&pending.record);
    if !enqueue_ember_source_overlay(state, &pending.record, pending.reference, held) {
        drop_ember_record_pending(state, pending.reference);
    }
    flush_ember_batch_publish(socket, state).await;
}

pub(super) fn enqueue_ember_source_overlay(
    state: &mut NetworkState,
    record: &ember::dht::publish::SignedRecord,
    reference: EmberRecordRef,
    held: bool,
) -> bool {
    let replica_set = ember_overlay_publish_targets(state, record.keyword_hash);
    let targets = ember_own_record_targets(
        state.ember_dht.local_id(),
        &state.ember_storer_refusals,
        replica_set,
        record.keyword_hash,
        reference.file_hash,
        held,
        std::time::Instant::now(),
    );
    state.ember_batch_publish.enqueue(
        &targets,
        reference,
        ember::dht::messages::BatchedRecord {
            key: record.keyword_hash,
            record: record.data.clone(),
            record_signature: record.signature,
        },
    )
}

/// The IPv4 address our source records name. Prefers the confirmed external
/// IP (eD2K HighID / KAD firewall vote), falling back to the STUN-mapped
/// address so a KAD-less Ember seeder (HighID or LowID) can still advertise
/// sources after a NAT probe.
pub(super) fn ember_known_ipv4(state: &NetworkState) -> Option<std::net::Ipv4Addr> {
    state.external_ip.or(match state.nat_info.external_addr.map(|a| a.ip()) {
        Some(std::net::IpAddr::V4(ip)) => Some(ip),
        _ => None,
    })
}

/// Whether the reachability verdict the last publish tick settled is out of
/// date in a way the next tick would correct, so that tick is worth bringing
/// forward: it had no IPv4 and one is known now, or it called for a relay and
/// TCP no longer reads firewalled, which is the only thing that does. An
/// address found while UDP is only assumed firewalled, the startup default
/// before anything has measured it, waits for the tick's own schedule.
pub(super) fn ember_reachability_recheck_due_from(
    shown_no_ipv4: bool,
    shown_relayed: bool,
    ipv4_known: bool,
    tcp_firewalled: bool,
    udp_firewalled: bool,
    udp_measured: bool,
    udp_proven: bool,
) -> bool {
    let udp_assumed = udp_firewalled && !udp_proven && !udp_measured;
    (shown_no_ipv4 && ipv4_known && !udp_assumed) || (shown_relayed && !tcp_firewalled)
}

/// The reachability flags the source publisher shows, as `(udp_unreachable,
/// waiting_buddy, firewalled_publishing)`; all three false reads "Direct".
///
/// Only TCP decides between direct and relayed. A node whose TCP port is open
/// puts its own address in its records and asks no buddy, however its UDP
/// port stands, so it must not read "relayed".
pub(super) fn ember_reachability_flags(
    ipv4_known: bool,
    tcp_firewalled: bool,
    buddy_named: bool,
) -> (bool, bool, bool) {
    (
        !ipv4_known,
        ipv4_known && tcp_firewalled && !buddy_named,
        ipv4_known && tcp_firewalled && buddy_named,
    )
}

/// [`ember_reachability_recheck_due_from`] for the running state. Mirrors the
/// verdict [`maybe_publish_ember_sources`] settles, so a tick it brings
/// forward clears what brought it. Due too when the page still says nothing has
/// tested our TCP port and by now something has.
pub(super) fn ember_reachability_recheck_due(state: &NetworkState) -> bool {
    let diag = &state.ember_diagnostics;
    if !diag.ember_dht_reachability_known && ember_tcp_verdict(state).is_some() {
        return true;
    }
    let shown_relayed = diag.ember_dht_firewalled_publishing || diag.ember_dht_waiting_buddy;
    if !diag.ember_dht_udp_unreachable && !shown_relayed {
        return false;
    }
    ember_reachability_recheck_due_from(
        diag.ember_dht_udp_unreachable,
        shown_relayed,
        ember_known_ipv4(state).is_some(),
        // As the publisher has it: a lapsed verdict does not end a relay, and
        // calling for a tick over one would call for the next as well.
        ember_tcp_verdict(state) != Some(false),
        state.udp_firewalled,
        state.firewall_checker.udp_status() != crate::network::kad::firewall::FirewallStatus::Unknown,
        ember_udp_reachable(state),
    )
}

#[cfg(test)]
mod ember_reachability_recheck_tests {
    use super::ember_reachability_recheck_due_from as due;

    #[test]
    fn an_assumed_udp_firewall_never_brings_the_verdict_forward() {
        // An address, but UDP firewalled only by the startup default.
        assert!(!due(true, false, true, false, true, false, false));
        // Kad's check has answered, either way.
        assert!(due(true, false, true, false, true, true, false));
        assert!(due(true, false, true, false, false, true, false));
        // Ember's own evidence settles it as well.
        assert!(due(true, false, true, false, true, false, true));
        // Still no address: nothing to settle yet.
        assert!(!due(true, false, false, false, false, true, false));
    }

    #[test]
    fn a_relayed_verdict_is_corrected_once_nothing_calls_for_a_relay() {
        assert!(due(false, true, true, false, false, true, false));
        assert!(due(false, true, true, false, true, true, true), "Ember proved UDP");
        // TCP open publishes direct however UDP stands, so only TCP keeps it.
        assert!(due(false, true, true, false, true, true, false), "UDP measured firewalled");
        assert!(due(false, true, true, false, true, false, false), "UDP only assumed");
        assert!(!due(false, true, true, true, false, true, false), "TCP firewalled");
        assert!(!due(false, true, true, true, true, false, false), "TCP and UDP firewalled");
    }

    #[test]
    fn only_a_firewalled_tcp_port_reads_relayed() {
        use super::ember_reachability_flags as flags;
        // TCP open, UDP closed: published direct, no buddy, so "Direct".
        assert_eq!(flags(true, false, false), (false, false, false));
        assert_eq!(flags(true, true, false), (false, true, false), "waiting for a buddy");
        assert_eq!(flags(true, true, true), (false, false, true), "relayed through one");
        assert_eq!(flags(false, true, true), (true, false, false), "no address yet");
    }
}

#[cfg(test)]
mod ember_buddy_publish_tests {
    use super::*;

    #[derive(Default)]
    struct Maps {
        unplaced: HashMap<([u8; 16], EmberPublishKind), HashSet<[u8; 16]>>,
        placed: HashSet<([u8; 16], EmberPublishKind)>,
        partial: HashMap<([u8; 16], EmberPublishKind), HashSet<[u8; 16]>>,
        retry_keys: HashMap<[u8; 16], HashSet<[u8; 16]>>,
        retries_spent: HashSet<[u8; 16]>,
        attempts: HashMap<([u8; 16], EmberPublishKind), EmberPublishAttempts>,
        source_at: HashMap<[u8; 16], std::time::Instant>,
        keyword_at: HashMap<[u8; 16], std::time::Instant>,
    }

    impl Maps {
        fn schedule(&mut self) -> EmberPublishSchedule<'_> {
            EmberPublishSchedule {
                unplaced: &mut self.unplaced,
                placed: &mut self.placed,
                partial: &mut self.partial,
                retry_keys: &mut self.retry_keys,
                retries_spent: &mut self.retries_spent,
                attempts: &mut self.attempts,
                source_at: &mut self.source_at,
                keyword_at: &mut self.keyword_at,
            }
        }
    }

    fn source_ref(file: u8) -> EmberRecordRef {
        EmberRecordRef {
            file_hash: [file; 16],
            kind: EmberPublishKind::Source,
            key: ember::dht::publish::source_key(&[file; 16]),
        }
    }

    /// A file the buddy turned away waits a while instead of taking a proxy
    /// slot on every tick, without being charged a failed round, which an ask
    /// lost on the way would earn too; one lost to a silent buddy is released
    /// as it was.
    #[test]
    fn a_proxy_ask_the_buddy_refused_holds_its_file_back_a_while() {
        let mut maps = Maps::default();
        let refused = source_ref(1);
        let start = std::time::Instant::now();
        for round in 1..=EMBER_PUBLISH_MAX_ATTEMPTS + 1 {
            let now = start + (EMBER_BATCH_ACK_TIMEOUT + std::time::Duration::from_secs(1)) * round;
            track_ember_record_pending(maps.schedule(), refused);
            assert!(!settle_expired_proxy_ask(maps.schedule(), refused, EmberProxyAskExpiry::Refused, now));
            assert!(!maps.unplaced.contains_key(&(refused.file_hash, refused.kind)));
            assert!(!maps.attempts.contains_key(&(refused.file_hash, refused.kind)), "no failed round");
            assert_eq!(maps.source_at.get(&refused.file_hash), Some(&(now + EMBER_PROXY_REFUSED_RETRY)));
        }

        let lost = source_ref(2);
        for expiry in [EmberProxyAskExpiry::Silent, EmberProxyAskExpiry::Skipped] {
            track_ember_record_pending(maps.schedule(), lost);
            assert!(!settle_expired_proxy_ask(maps.schedule(), lost, expiry, start));
            assert!(!maps.attempts.contains_key(&(lost.file_hash, lost.kind)));
            assert!(!maps.source_at.contains_key(&lost.file_hash));
            assert!(!maps.unplaced.contains_key(&(lost.file_hash, lost.kind)));
        }
    }

    fn buddy_contact(addr: SocketAddr, noise_pub: [u8; 32]) -> ember::dht::EmberContact {
        ember::dht::EmberContact {
            node_id: ember::dht::EmberNodeId([9; 16]),
            addr,
            noise_pub,
            ed25519_pub: [9; 32],
            last_seen: 1,
            failed_queries: 0,
        }
    }

    fn endorsement(ip: Ipv4Addr, udp_port: u16, noise_pub: [u8; 32]) -> ember::dht::engine::BuddyEndorsement {
        ember::dht::engine::BuddyEndorsement {
            ed25519_pub: [9; 32],
            ip,
            udp_port,
            noise_pub,
            expires_at: 1,
            signature: [0; 64],
        }
    }

    /// The buddy accepts only trailers naming the key and endpoint it has now,
    /// so an endorsement that names others is no use to name.
    #[test]
    fn an_endorsement_is_stale_once_the_buddy_moves_or_changes_key() {
        let public = Ipv4Addr::new(80, 1, 2, 3);
        let held = endorsement(public, 4672, [5; 32]);
        let at = |ip: Ipv4Addr, port: u16| SocketAddr::from((ip, port));
        assert!(!ember_buddy_endorsement_is_stale(&held, &buddy_contact(at(public, 4672), [5; 32])));
        assert!(ember_buddy_endorsement_is_stale(&held, &buddy_contact(at(public, 4672), [6; 32])), "new key");
        assert!(
            !ember_buddy_endorsement_is_stale(&held, &buddy_contact(at(public, 4673), [5; 32])),
            "a port its NAT remapped is still its own view"
        );
        assert!(
            ember_buddy_endorsement_is_stale(&held, &buddy_contact(at(Ipv4Addr::new(80, 1, 2, 4), 4672), [5; 32])),
            "new address"
        );
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::new(80, 1, 2, 4).to_ipv6_mapped()), 4672);
        assert!(ember_buddy_endorsement_is_stale(&held, &buddy_contact(mapped, [5; 32])));
        // On our LAN we reach it at its private address; it signs its public one.
        let lan = at(Ipv4Addr::new(192, 168, 1, 7), 4672);
        assert!(!ember_buddy_endorsement_is_stale(&held, &buddy_contact(lan, [5; 32])));
        assert!(ember_buddy_endorsement_is_stale(&held, &buddy_contact(lan, [6; 32])));
    }

    #[test]
    fn no_callback_is_asked_to_a_port_publishers_refuse() {
        for (port, ok) in [(0u16, false), (80, false), (1023, false), (1024, true), (4662, true)] {
            assert_eq!(ember_callback_port_accepted(port), ok, "port {port}");
        }
    }
}

/// Auto-publish Ember DHT source records for our shared files (slice 9 + 15).
///
/// Runs on the 60-second publish tick, gated on `ember_native_enabled`
/// plus a non-empty Ember routing table (NOT on KAD connectivity), so the
/// DHT advertises us as a source even on a KAD-less network.
///
/// HighID / TCP-open peers publish a direct contact. LowID / TCP-Firewalled
/// peers (KAD or server) also self-publish when we have an observed external
/// IPv4 (eD2K/KAD/STUN) — the Noise UDP path still reaches DHT storers,
/// satisfying the anti-reflection IP bind — and set
/// `SOURCE_FLAG_FIREWALLED | SOURCE_FLAG_RELAY_CAPABLE` so downloaders
/// route LowID↔LowID via the Ember broker instead of a doomed TCP dial.
/// Ember-only nodes with no TCP proof do not advertise FIREWALLED just
/// because UPnP failed at startup. A UDP-unreachable node with TCP open
/// publishes its direct contact itself, adding only `SOURCE_FLAG_RELAY_CAPABLE`;
/// it names no buddy and asks none.
pub(super) async fn maybe_publish_ember_sources(
    socket: &UdpSocket,
    state: &mut NetworkState,
    settings: &AppSettings,
    local_index: &Arc<RwLock<LocalIndex>>,
    known_files: &KnownFileList,
) {
    refresh_ember_advertised_buddy(state);
    let tcp_port = advertised_tcp_port(state);
    let udp_port = advertised_udp_port(state);
    // Refresh firewall-awareness gauges every tick (slice 15), even when
    // we skip publishing (empty table / no IP yet).
    let tcp_verdict = ember_tcp_verdict(state);
    // A verdict that lapsed, as the outside probe's does when our address moves,
    // is not an open port: a relay in use is kept until something finds it open.
    let firewalled_like = tcp_verdict == Some(true) || (tcp_verdict.is_none() && state.ember_relaying);
    // SOURCE_FLAG_FIREWALLED tells downloaders not to TCP-dial. That is a TCP
    // fact: LowID, or KAD/server concluding Firewalled. The pessimistic
    // startup `state.firewalled` (`!upnp_success`) is not — Ember-only never
    // clears it, and an open UDP port is not proof TCP accepts connections
    // either. UDP-unreachable still advertises relay without parking the TCP
    // contact. PROXY_STORE is only for TCP-firewalled records: the buddy
    // rejects a HighID source, and consume only CALLBACK_REQs FIREWALLED
    // trailers.
    let udp_needs_help = state.udp_firewalled && !ember_udp_reachable(state);
    let relay_capable = firewalled_like || udp_needs_help;

    // TTL-expire source records still held for a buddy ACK, genuinely before
    // anything can return early. It needs no peers, no external IP and no TCP
    // port, and it must not be reachable only on the paths that get that far:
    // three of the returns below (empty publishable table, no external IPv4,
    // IPv6-only mapping) sat above it, and the first of those is exactly what a
    // node hits when turning on `block_private_ips` momentarily empties the
    // table.
    //
    // This is the only periodic sweep of `ember_pending_proxy_overlay`, and
    // `ember_publish_staleness` returns `None` for any file with an `unplaced`
    // entry. So a firewalled node whose named buddy never ACKs (it can legally
    // send nothing: budget refused, publish table full, or replica rejected)
    // pinned its whole library within a couple of ticks on the 5-file-per-tick
    // floor and never again ran the sweep that would release it — publishing no
    // Ember source record for the rest of the session while ~10 signed records
    // stayed resident. The 256-entry cap never fired either, because the map
    // never grew that far.
    prune_ember_pending_proxy_overlay(state);
    // A publish set entry only means "we placed a record"; the record itself
    // lapses after `EMBER_SOURCE_RECORD_TTL` whether or not we ever re-STORE.
    // Unshare and friends-only both prune this set, but nothing did when a
    // replica simply expired — so a node that lost its buddy kept reporting
    // those files as published for the rest of the session.
    prune_expired_ember_published_sources(state);
    state.ember_proxy_buddies.prune(std::time::Instant::now());
    state.ember_storer_refusals.prune(std::time::Instant::now());
    // Before either publisher reads the sets; the keyword pass follows this one.
    refresh_ember_publish_targets(state);
    note_ember_source_reach(state, tcp_port, tcp_verdict);

    let known_ipv4 = ember_known_ipv4(state);
    // The HighIDs named in the trailers — and the only contacts we PROXY_STORE.
    let EmberBuddyChoice {
        candidates: buddy_candidates,
        named: named_buddies,
        reask: buddy_reask,
    } = if firewalled_like {
        let wanted = ember_source_buddies_wanted(state.ember_relayed_publishable);
        ember_source_buddy_choice(state, wanted)
    } else {
        EmberBuddyChoice {
            candidates: Vec::new(),
            named: Vec::new(),
            reask: Vec::new(),
        }
    };
    let waiting_buddy = firewalled_like && named_buddies.is_empty();
    // Set before any of the returns below, which is what makes them truthful on
    // a cold start or an empty table: the /ember page reads all three false as
    // "Direct". With no routable IPv4 yet, firewalled seeders can't satisfy
    // anti-reflection and HighID seeders have nothing to claim, so both are
    // still being worked out. A firewalled node with no buddy is not reported as
    // "relayed / sharing still works" while its source STORE is skipped, and
    // one whose TCP port is open publishes its own address, however closed its
    // UDP port, so it reads "Direct" — once something has tested the TCP port.
    (
        state.ember_diagnostics.ember_dht_udp_unreachable,
        state.ember_diagnostics.ember_dht_waiting_buddy,
        state.ember_diagnostics.ember_dht_firewalled_publishing,
    ) = ember_reachability_flags(known_ipv4.is_some(), firewalled_like, !named_buddies.is_empty());
    state.ember_diagnostics.ember_dht_reachability_known = tcp_verdict.is_some() || firewalled_like;
    // Nobody is our buddy while we wait for one, so nobody is kept reachable
    // for. The records already out still name the last ones, so the next
    // buddies named make them due again only where they are others, or moved.
    if waiting_buddy {
        state.ember_named_source_buddies.clear();
        // Nor is an ask still out to one let place a record naming it.
        drop_ember_proxy_asks(state, |_| true);
    }
    state.ember_diagnostics.ember_dht_source_buddies = named_buddies.len() as u32;
    // Whether source records can be placed, for the feeds' reach: not at all
    // with Ember off or no TCP port; left as it was while there is nobody to
    // place them with yet or uploads are halting, which pass.
    let halting = state.uploads_halted_for_shutdown.load(std::sync::atomic::Ordering::Relaxed);
    if !settings.ember_native_enabled || tcp_port == 0 {
        crate::network::feed_reach::note_source_publishing(false);
    } else if !halting && ember_publishable_peer_count(state) > 0 {
        crate::network::feed_reach::note_source_publishing(known_ipv4.is_some() && !waiting_buddy);
    }

    // Not serving: the upload listener is refusing every inbound connection,
    // so a source record placed now names a node that will not hand the file
    // over — and it outlives the decision by a full source TTL, which is DHT
    // pollution rather than a local UX quirk.
    //
    // `uploads_halted_for_shutdown` is the right signal and `ember_tcp_firewalled`
    // is not: the firewall verdict reads `Unknown` after any event that rebuilds
    // the checker, and a node would then publish itself as a *reachable* HighID
    // source while refusing every connect. This flag names the one state in which
    // the listener really is refusing everything.
    //
    // Note that going offline is not that state — it leaves the listener up, so a
    // record placed before a disconnect stays honest and is deliberately left to
    // lapse on its own TTL.
    if state
        .uploads_halted_for_shutdown
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        return;
    }

    if !settings.ember_native_enabled || tcp_port == 0 || ember_publishable_peer_count(state) == 0 {
        return;
    }
    let Some(external_ip) = known_ipv4 else {
        return;
    };
    if state.external_ip.is_none() {
        set_external_ip(state, Some(external_ip));
        state.stats.external_ip = external_ip.to_string();
    }

    // A buddy whose endorsement we stopped naming is asked for a new one now,
    // rather than on the renewal cadence hours later: until it answers, the
    // records naming it go nowhere.
    if !buddy_reask.is_empty() {
        ask_ember_buddy_endorsements(socket, state, &buddy_reask).await;
    }

    if waiting_buddy {
        // Nobody has endorsed an endpoint for us yet, so there is
        // no buddy we may name. This used to fall back to the
        // pre-endorsement trailer, which named a verified contact's
        // observed address on nobody's authority but ours.
        //
        // That trailer has no consumer left. It shipped before wire
        // v4, so every peer that can still exchange frames with us
        // speaks endorsements, and a current-build searcher refuses
        // to dial an unendorsed buddy — the record was published,
        // proxied, replicated twenty ways and then parked by
        // everyone who found it. Publishing nothing this tick and
        // asking again is strictly cheaper, and the ask below is
        // answered in one round trip by any peer that could have
        // served as the buddy anyway.
        //
        // Nothing is stamped for a file we skip, so it stays due and
        // the next tick retries it; `ember_dht_waiting_buddy` is
        // what surfaces the wait.
        ask_ember_buddy_endorsements(socket, state, &buddy_candidates).await;
    }

    if firewalled_like {
        let now_ts = chrono::Utc::now().timestamp();
        // A buddy no longer named, including one replaced for going quiet:
        // records naming it would send searchers to a peer that no longer
        // relays for us until each came up for republish, up to two hours
        // later. Making those due lets the per-tick budget pace them; files
        // whose buddy is still named stay as they are.
        //
        // Every file at the session's first naming too. Buddies are not
        // remembered across a restart, so the records restored with their
        // stamps name last session's, or, on a node that was reachable
        // before, no buddy and a direct address nobody can dial.
        if !named_buddies.is_empty() {
            let named: Vec<EmberRecordBuddy> = named_buddies
                .iter()
                .map(|(contact, buddy)| EmberRecordBuddy::named(contact, buddy))
                .collect();
            if !state.ember_relaying {
                void_ember_source_publishes(state);
                state.ember_record_buddies.clear();
                state.ember_relaying = true;
                record_ember_source_reach(state, tcp_port, true);
            } else {
                let gone: Vec<[u8; 16]> = state
                    .ember_record_buddies
                    .iter()
                    .filter(|(_, buddy)| !named.contains(buddy))
                    .map(|(file, _)| *file)
                    .collect();
                for file in gone {
                    state.ember_record_buddies.remove(&file);
                    state.ember_source_publish_at.remove(&file);
                }
            }
            // An ask still out to a buddy no longer named is let go, so a late
            // ack cannot place a record naming it and stamp the file fresh.
            drop_ember_proxy_asks(state, |names| !named.contains(names));
            state.ember_named_source_buddies = named_buddies.iter().map(|(contact, _)| contact.node_id).collect();
        }
        let now = std::time::Instant::now();
        let mut ask_others = named_buddies.len() < ember_source_buddies_wanted(state.ember_relayed_publishable);
        for (contact, _) in &named_buddies {
            let renew = state
                .ember_dht
                .buddy_endorsement(&contact.node_id, now_ts)
                .is_some_and(|e| ember_buddy_endorsement_renew_due(e.expires_at, now_ts));
            if renew {
                ask_ember_buddy_endorsements(socket, state, std::slice::from_ref(contact)).await;
            }
            // A buddy we are skipping is named only for want of another
            // endorsement, once it has endorsed us afresh, and asks went out
            // only while nobody was named, so one that kept endorsing but
            // never acked a PROXY_STORE (a full
            // publish table, a saturated uplink, a moved endpoint) stayed our
            // buddy for good while nothing was placed.
            ask_others |= state.ember_proxy_buddies.is_skipped(&contact.node_id, now);
        }
        // For a replacement, or for the buddies a library too large for the
        // ones named wants; the per-candidate pacing bounds this to one ask
        // each every few minutes.
        if ask_others && !waiting_buddy {
            let others: Vec<ember::dht::EmberContact> = buddy_candidates
                .iter()
                .filter(|candidate| !named_buddies.iter().any(|(named, _)| named.node_id == candidate.node_id))
                .cloned()
                .collect();
            ask_ember_buddy_endorsements(socket, state, &others).await;
        }
    } else {
        state.ember_named_source_buddies.clear();
        if std::mem::take(&mut state.ember_relaying) {
            // Reachable again: the records naming a buddy and flagged
            // firewalled would keep searchers on the relay until their
            // republish.
            state.ember_record_buddies.clear();
            void_ember_source_publishes(state);
            drop_ember_proxy_asks(state, |_| true);
            record_ember_source_reach(state, tcp_port, false);
        }
    }

    // The endorsement ask above is wanted every tick, so this comes after it.
    if ember_publish_queue_is_backed_up(state) {
        return;
    }

    // Select shared files whose source record is missing or past its
    // republish interval, bounded per tick. Snapshot under a short read lock
    // so it isn't held across the publish awaits below.
    //
    // Rank by staleness rather than index order: never-published files rank
    // highest, then the oldest publish first. A library larger than the
    // per-tick budget therefore republishes every file round-robin instead
    // of starving everything past the first `MAX_PER_TICK` entries. Only the
    // chosen few clone their name.
    let now = std::time::Instant::now();
    // A firewalled file is one PROXY_STORE to a named buddy, which refuses
    // whatever exceeds its per-sender allowance without an ack.
    let mut relays: Vec<EmberRelaySlot> = named_buddies
        .iter()
        .map(|(contact, buddy)| EmberRelaySlot {
            contact: contact.clone(),
            buddy: *buddy,
            left: state.ember_proxy_buddies.allowance(contact.node_id, now),
        })
        .collect();
    let proxy_allowance = if firewalled_like {
        relays.iter().map(|relay| relay.left).sum()
    } else {
        usize::MAX
    };
    // Feed lists: never in the index, so never keyword-published, but their
    // followers find them through source records alone. Chosen first, ahead
    // of the Library: a firewalled node's buddy takes only so many a minute,
    // and a large Library spent all of it, so a list was never placed and
    // nobody could fetch the feed. Our own feeds' lists, and those of
    // followed feeds whose files are shared; the others are not announced. A
    // few a pass, so a hundred spread out; the stalest first, as the
    // Library's are.
    const FEED_LISTS_PER_PASS: usize = 4;
    let hidden = crate::sharing::feed_files::hidden_shares();
    let list_hashes: HashSet<[u8; 16]> = hidden.iter().map(|(hash, _)| *hash).collect();
    let mut lists: Vec<(u64, [u8; 16], crate::sharing::feed_files::HiddenShare)> =
        hidden
            .into_iter()
            .filter_map(|(hash, share)| {
                ember_publish_staleness(
                    &state.ember_publish_unplaced,
                    &state.ember_source_publish_at,
                    hash,
                    EmberPublishKind::Source,
                    EMBER_SOURCE_REPUBLISH,
                    now,
                )
                .map(|staleness| (staleness, hash, share))
            })
            .collect();
    lists.sort_unstable_by_key(|(staleness, ..)| std::cmp::Reverse(*staleness));
    lists.truncate(proxy_allowance.min(FEED_LISTS_PER_PASS));
    let library_allowance = proxy_allowance.saturating_sub(lists.len());
    let (mut due, start_waits): (Vec<([u8; 16], u64, String, [u8; 32])>, Vec<[u8; 16]>) = {
        let idx = local_index.read().await;
        let files = idx.all_files();
        let restricted = collect_friends_only_hashes(&idx, known_files);
        let mut ranked: Vec<(u64, usize, [u8; 16])> = Vec::new();
        // The index can hold one file twice (shared from two folders); one
        // record covers both.
        let mut seen: HashSet<[u8; 16]> = HashSet::new();
        let mut candidates: Vec<EmberKeepCandidate> = Vec::new();
        for (i, f) in files.iter().enumerate() {
            if !is_ember_publishable(f)
                || !kad_may_advertise_complete(f, known_files, &restricted)
            {
                continue;
            }
            let Some(hash) = hex::decode(&f.hash)
                .ok()
                .and_then(|v| <[u8; 16]>::try_from(v).ok())
            else {
                continue;
            };
            if !seen.insert(hash) {
                continue;
            }
            candidates.push(EmberKeepCandidate {
                priority: ember_publish_priority(f),
                modified_at: f.modified_at,
                hash,
            });
            let Some(staleness) = ember_publish_staleness(
                &state.ember_publish_unplaced,
                &state.ember_source_publish_at,
                hash,
                EmberPublishKind::Source,
                EMBER_SOURCE_REPUBLISH,
                now,
            ) else {
                continue;
            };
            ranked.push((staleness, i, hash));
        }
        let peers = ember_publishable_peer_count(state);
        let pace = ember_publish_pace(state);
        let deliverable = ember_deliverable_records_per_tick(peers, pace);
        // What the library wants rather than how many are named this tick: a
        // buddy missing for a minute must not cut the kept set, and with
        // fewer named the allowance only slows the pass.
        let buddies = if firewalled_like {
            state.ember_relayed_publishable = candidates.len();
            ember_source_buddies_wanted(candidates.len())
        } else {
            0
        };
        let capacity = ember_steady_capacity(
            state.ember_kept_source_capacity,
            ember_continuous_capacity(
                ember_source_sustained_per_tick(deliverable, buddies),
                EMBER_SOURCE_RECORD_TTL,
            ),
        );
        state.ember_kept_source_capacity = Some(capacity);
        let mut publishable = candidates.len();
        if let Some(kept) = ember_kept_files(candidates, capacity) {
            let before = ranked.len();
            ranked.retain(|(_, _, hash)| kept.contains(hash));
            state.ember_publish_pass.left_out += before - ranked.len();
            publishable = kept.len();
        }
        // A file no longer shared is none a buddy carries for us. One left out
        // over capacity keeps its entry: its record is still out naming that
        // buddy, and must fall due if the buddy goes while it is.
        state.ember_record_buddies.retain(|file, _| seen.contains(file) || list_hashes.contains(file));
        ranked.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.0));
        state.ember_publish_pass.due += ranked.len();
        let budget = ember_source_files_per_tick(publishable, ranked.len(), peers, pace)
            .min(ember_source_record_share(deliverable, state.ember_keyword_due_last))
            .min(library_allowance);
        let pick = ember_publish_pick(
            ranked.iter().map(|&(_, _, hash)| {
                ember_publish_lookup_gate(state, ember::dht::publish::source_key(&hash))
            }),
            budget,
        );
        state.ember_publish_pass.selected += pick.send.len();
        state.ember_publish_pass.source_records += pick.send.len() + lists.len();
        state.ember_publish_pass.awaiting_lookup += pick.waiting + pick.start_wait.len();
        let start_waits = pick
            .start_wait
            .iter()
            .map(|&at| ember::dht::publish::source_key(&ranked[at].2))
            .collect();
        let send = pick
            .send
            .iter()
            .map(|&at| {
                let (_, i, hash) = ranked[at];
                let f = &files[i];
                (hash, f.size, f.name.clone(), parse_ember_file_hash(&f.ember_file_hash))
            })
            .collect();
        (send, start_waits)
    };
    for key in start_waits {
        ember_publish_awaits_lookup(state, key);
    }
    for (_, hash, share) in lists {
        if !due.iter().any(|(listed, ..)| *listed == hash) {
            due.push((hash, share.size, share.name, parse_ember_file_hash(&share.ember_file_hash)));
        }
    }
    if due.is_empty() {
        return;
    }

    let mut flags = 0u8;
    if settings.obfuscation_enabled {
        flags |= ember::SOURCE_FLAG_OBFUSCATION;
    }
    if firewalled_like {
        flags |= ember::SOURCE_FLAG_FIREWALLED | ember::SOURCE_FLAG_RELAY_CAPABLE;
    } else if relay_capable {
        flags |= ember::SOURCE_FLAG_RELAY_CAPABLE;
    }

    let mut contact = ember::dht::publish::SourceContact {
        ip: external_ip,
        tcp_port,
        udp_port,
        flags,
        noise_pub: *state.ember_transport.local_noise_public_key(),
        user_hash: None,
        buddy: None,
        callback_token: None,
        // Only a firewalled source is reached through a relay, and HighID
        // records stay at their 41 bytes.
        quic_port: firewalled_like.then(|| advertised_quic_port(state)).flatten(),
    };
    if !relays.is_empty() {
        contact.user_hash = Some(state.user_hash);
    }
    let mut carried: Vec<usize> = relays
        .iter()
        .map(|relay| {
            let named = EmberRecordBuddy::named(&relay.contact, &relay.buddy);
            state.ember_record_buddies.values().filter(|buddy| **buddy == named).count()
        })
        .collect();

    for (file_hash, file_size, file_name, ember_file_hash) in due {
        // Nothing is tracked or stamped for a file skipped here, so it stays
        // due and goes out on a later tick against the nodes its lookup finds.
        if ember_publish_awaits_lookup(state, ember::dht::publish::source_key(&file_hash)) {
            state.ember_publish_pass.awaiting_lookup += 1;
            continue;
        }
        // Every storer it would go to has said it has no room for it. Sending
        // anyway buys a refusal from each, and leaving it due would put it
        // first again next tick, so it waits out an interval as a file every
        // storer refused for good does.
        if ember_every_storer_refuses(state, ember::dht::publish::source_key(&file_hash), file_hash) {
            state
                .publish_schedule()
                .stamp(file_hash, EmberPublishKind::Source, now);
            state.ember_publish_pass.refused_full += 1;
            continue;
        }

        // The buddy its record names already, while that one has room: moving
        // a file to another only to spend the same allowance there would make
        // the old record's buddy the wrong one for nothing.
        let relay = if relays.is_empty() {
            None
        } else {
            let names = state.ember_record_buddies.get(&file_hash);
            let Some(at) = ember_pick_relay(&relays, names, &carried) else {
                break;
            };
            let had = ember_relay_named(&relays, names);
            if had != Some(at) {
                carried[at] += 1;
                if let Some(had) = had {
                    carried[had] -= 1;
                }
            }
            relays[at].left -= 1;
            Some(at)
        };
        let mut file_contact = contact;
        if let Some(at) = relay {
            file_contact.buddy = Some(relays[at].buddy);
            file_contact.callback_token = Some(state.ember_dht.callback_token(&file_hash));
        }
        let record = state.ember_dht.build_source_record(
            file_hash,
            ember_file_hash,
            file_size,
            &file_name,
            file_contact,
        );
        let reference = EmberRecordRef {
            file_hash,
            kind: EmberPublishKind::Source,
            key: record.keyword_hash,
        };

        // Overlay STORE names the buddy in the trailer. Hold it until that
        // buddy ACKs PROXY_STORE so FIND_VALUE cannot succeed while
        // callback_clients is still empty.
        if let Some(at) = relay {
            let buddy = &relays[at].contact;
            if let Some(rid) = ask_ember_source_buddy(socket, state, &record, buddy).await {
                if state.ember_pending_proxy_overlay.len() >= MAX_EMBER_PENDING_PROXY_OVERLAY {
                    if let Some(oldest) = state
                        .ember_pending_proxy_overlay
                        .iter()
                        .min_by_key(|(_, p)| p.queued_at)
                        .map(|(k, _)| *k)
                    {
                        if let Some(dropped) = state.ember_pending_proxy_overlay.remove(&oldest) {
                            drop_ember_record_pending(state, dropped.reference);
                        }
                    }
                }
                track_ember_record_pending(state.publish_schedule(), reference);
                state.ember_pending_proxy_overlay.insert(
                    (buddy.node_id, rid),
                    EmberPendingProxyOverlay {
                        record,
                        reference,
                        queued_at: std::time::Instant::now(),
                        names: EmberRecordBuddy::named(buddy, &relays[at].buddy),
                    },
                );
            }
            continue;
        }

        let held = state.ember_dht.store_own_record(&record);
        if enqueue_ember_source_overlay(state, &record, reference, held) {
            track_ember_record_pending(state.publish_schedule(), reference);
        }
    }

    flush_ember_batch_publish(socket, state).await;
}

/// What [`ember_source_buddy_choice`] settled for this tick.
pub(super) struct EmberBuddyChoice {
    /// Contacts endorsement asks may go to, most recently seen first.
    pub(super) candidates: Vec<ember::dht::EmberContact>,
    /// The buddies to name, each with the trailer its endorsement makes, the
    /// longest-serving first.
    pub(super) named: Vec<(ember::dht::EmberContact, ember::dht::publish::SourceBuddy)>,
    /// Candidates whose endorsement we stopped naming, to be asked for a new
    /// one at once.
    pub(super) reask: Vec<ember::dht::EmberContact>,
}

/// Whether the endorsement `contact` signed for us no longer describes the
/// key and endpoint we reach it at. The buddy accepts only a `PROXY_STORE`
/// whose trailer names its current ones, and refuses the rest without an ack,
/// so such an endorsement can only stall publishing until it lapses.
///
/// The address is compared only while we reach the buddy at a public one: on
/// our LAN it signs the public self-view searchers reach it at, which is not
/// the address we use. The port never is: a NAT that remaps the buddy's port
/// leaves it signing its own view of it, which is what it checks trailers
/// against, so the endorsement still works.
pub(super) fn ember_buddy_endorsement_is_stale(
    endorsement: &ember::dht::engine::BuddyEndorsement,
    contact: &ember::dht::EmberContact,
) -> bool {
    if endorsement.noise_pub != contact.noise_pub {
        return true;
    }
    let reached_at = match contact.addr.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    match reached_at {
        Some(ip) if !crate::security::is_special_use_v4(ip) => ip != endorsement.ip,
        _ => false,
    }
}

/// Contacts a firewalled publisher may name as its buddy, most recently seen
/// first, and up to `wanted` of them holding a live endorsement for us.
///
/// A buddy that has let [`ember_publish::EMBER_BUDDY_SILENT_ROUNDS_BEFORE_SKIP`]
/// rounds of asks in a row expire unanswered is left out of the candidates for
/// [`ember_publish::EMBER_BUDDY_SKIP`], and the endorsement it held then is
/// dropped (see [`prune_ember_pending_proxy_overlay`]), so the next endorsed
/// contact is named in its place. One that endorses us afresh while skipped is
/// still named when no other endorsed contact is left: without a buddy no
/// firewalled source publishes at all, which is never better than asking one
/// that has just answered.
///
/// Banned peers and those the IP policy refuses are never candidates: every
/// frame to them is dropped on the way out, and theirs on the way in.
pub(super) fn ember_source_buddy_choice(state: &mut NetworkState, wanted: usize) -> EmberBuddyChoice {
    let now_ts = chrono::Utc::now().timestamp();
    let now = std::time::Instant::now();
    state.ember_dht.prune_buddy_endorsements(now_ts);
    let engine = &state.ember_dht;
    state
        .ember_proxy_buddies
        .forget_replaced_endorsements(now_ts, |id| {
            engine.buddy_endorsement(id, now_ts).map(|e| e.signature)
        });
    let mut c = state.ember_dht.contacts();
    for extra in state.ember_session_dht_contacts.values() {
        if !c.iter().any(|held| held.node_id == extra.node_id) {
            c.push(extra.clone());
        }
    }
    let local_id = state.ember_dht.local_id();
    c.retain(|x| {
        ember_buddy_candidate(x, local_id, &state.ember_named_source_buddies)
            && !ember_addr_ip_verdict(state, x.addr).refuses()
    });
    c.sort_by_key(|contact| std::cmp::Reverse(contact.last_seen));
    for contact in &c {
        let Some(endorsement) = state.ember_dht.buddy_endorsement(&contact.node_id, now_ts) else {
            continue;
        };
        if ember_buddy_endorsement_is_stale(&endorsement, contact)
            && !state
                .ember_proxy_buddies
                .endorsement_dropped(&contact.node_id, &endorsement.signature)
        {
            debug!(
                "Ember: buddy {} moved or changed key since endorsing us; asking it again",
                contact.addr
            );
            state.ember_proxy_buddies.drop_endorsement(
                contact.node_id,
                endorsement.signature,
                endorsement.expires_at,
            );
        }
    }
    let reask: Vec<ember::dht::EmberContact> = c
        .iter()
        .filter(|x| state.ember_proxy_buddies.has_dropped_endorsement(&x.node_id))
        .cloned()
        .collect();
    let (live, skipped): (Vec<_>, Vec<_>) = c
        .into_iter()
        .partition(|x| !state.ember_proxy_buddies.is_skipped(&x.node_id, now));
    let endorsed = |contact: &ember::dht::EmberContact| {
        ember_named_source_buddy(state, contact, now_ts).map(|buddy| (contact.clone(), buddy))
    };
    // The buddies already named stay named while they still qualify, in their
    // order, more than `wanted` included: picking the most recently heard
    // endorsed contacts afresh each tick changed the names whenever another
    // one spoke, and every change makes the files naming the old one due
    // again.
    let mut named: Vec<_> = state
        .ember_named_source_buddies
        .iter()
        .filter_map(|id| live.iter().find(|contact| contact.node_id == *id))
        .filter_map(endorsed)
        .collect();
    for contact in &live {
        if named.len() >= wanted {
            break;
        }
        if !named.iter().any(|(held, _)| held.node_id == contact.node_id) {
            named.extend(endorsed(contact));
        }
    }
    if named.is_empty() {
        named.extend(skipped.iter().find_map(endorsed));
    }
    EmberBuddyChoice {
        candidates: live,
        named,
        reask,
    }
}

/// Whether `contact` may stand as our buddy.
///
/// One unanswered query passes over a newcomer, but not a buddy already
/// named: it keeps its place until it is about to be evicted. A single lost
/// datagram used to name another endorsed contact, and a new name makes every
/// firewalled source record naming the old one due again.
pub(super) fn ember_buddy_candidate(
    contact: &ember::dht::EmberContact,
    local_id: ember::dht::EmberNodeId,
    named: &[ember::dht::EmberNodeId],
) -> bool {
    let tolerated = if named.contains(&contact.node_id) {
        ember::dht::MAX_FAILED_QUERIES - 1
    } else {
        0
    };
    contact.node_id != local_id && contact.is_verified() && contact.failed_queries <= tolerated
}

/// Ask the best few candidates to endorse their own endpoints for us.
///
/// A firewalled publisher cannot name a buddy it holds no endorsement from, so
/// this is what unblocks firewalled source publish. Bounded per tick, and the
/// engine suppresses re-asking a candidate that has not answered — a peer too
/// old to speak `BUDDY_ENDORSE_REQ` decodes it as an unknown type and stays
/// silent, so this must never become a per-tick retry loop.
pub(super) async fn ask_ember_buddy_endorsements(
    socket: &UdpSocket,
    state: &mut NetworkState,
    candidates: &[ember::dht::EmberContact],
) {
    /// Candidates asked per tick. The first routable few are the ones the
    /// selection loop would name anyway.
    const MAX_ASKS_PER_TICK: usize = 3;
    let now = std::time::Instant::now();
    let mut asked = 0usize;
    for contact in candidates {
        if asked >= MAX_ASKS_PER_TICK {
            break;
        }
        if !matches!(contact.addr.ip(), std::net::IpAddr::V4(ip)
            if !crate::security::is_special_use_v4(ip))
            || contact.addr.port() == 0
            || ember_addr_ip_verdict(state, contact.addr).refuses()
        {
            continue;
        }
        let replacing = state.ember_proxy_buddies.has_dropped_endorsement(&contact.node_id);
        if replacing && !state.ember_proxy_buddies.may_reask(&contact.node_id, now) {
            continue;
        }
        let Some((_rid, frame)) = state
            .ember_dht
            .build_buddy_endorse_req(contact.node_id, now)
        else {
            continue;
        };
        if replacing {
            state.ember_proxy_buddies.note_reasked(contact.node_id, now);
        }
        asked += 1;
        state.ember_diagnostics.ember_dht_buddy_endorse_asks =
            state.ember_diagnostics.ember_dht_buddy_endorse_asks.saturating_add(1);
        match state.ember_transport.prepare_outgoing(
            contact.addr,
            Some(&contact.noise_pub),
            &frame,
        ) {
            ember::transport::OutgoingResult::Ready { packet }
            | ember::transport::OutgoingResult::HandshakeStarted { packet } => {
                let _ = send_ember_udp(
                    socket,
                    &packet,
                    contact.addr,
                    &state.ember_dht_overhead,
                )
                .await;
            }
            ember::transport::OutgoingResult::Queued
            | ember::transport::OutgoingResult::Error(_) => {}
        }
    }
}

/// Send `PROXY_STORE` to the HighID named in the source trailer.
pub(super) async fn ask_ember_source_buddy(
    socket: &UdpSocket,
    state: &mut NetworkState,
    record: &ember::dht::publish::SignedRecord,
    buddy: &ember::dht::EmberContact,
) -> Option<u32> {
    if ember_addr_ip_verdict(state, buddy.addr).refuses() {
        return None;
    }
    let key = record.keyword_hash;
    let (rid, frame) =
        state
            .ember_dht
            .build_proxy_store(key, record.data.clone(), record.signature);
    let sent =
        match state
            .ember_transport
            .prepare_outgoing(buddy.addr, Some(&buddy.noise_pub), &frame)
        {
            ember::transport::OutgoingResult::Ready { packet }
            |             ember::transport::OutgoingResult::HandshakeStarted { packet } => {
                send_ember_udp(socket, &packet, buddy.addr, &state.ember_dht_overhead)
                    .await
                    .is_ok()
            }
            ember::transport::OutgoingResult::Queued => {
                // Handshake already in flight; the frame is queued and
                // will flush when the session completes — same as
                // `drive_ember_publish`. Treating this as failure skipped
                // buddy fan-out for the whole tick.
                true
            }
            ember::transport::OutgoingResult::Error(_) => false,
        };
    if sent {
        let now = std::time::Instant::now();
        state
            .ember_dht
            .note_proxy_store_sent(buddy.node_id, rid, record.file_hash, now);
        state.ember_proxy_buddies.note_asked(buddy.node_id, now);
        // Charged to the buddy's store budget as a batch record is; see
        // `drive_ember_publish`.
        state.ember_batch_publish.note_records_sent(buddy.node_id, now, 1);
        state.ember_diagnostics.ember_dht_buddy_publishes = state
            .ember_diagnostics
            .ember_dht_buddy_publishes
            .saturating_add(1);
        Some(rid)
    } else {
        None
    }
}

/// Whether a firewalled publisher would connect back to our eD2K TCP port at
/// `tcp_port`. Buddies refuse to bounce, and publishers to dial, a port below
/// 1024: a searcher's port is its own claim, and honouring it would let one aim
/// a publisher's connection at a well-known service. A `CALLBACK_REQ` naming
/// such a port only costs the buddy's forwarding allowance.
pub(super) fn ember_callback_port_accepted(tcp_port: u16) -> bool {
    tcp_port >= 1024
}

/// Send Ember `CALLBACK_REQ` to the HighID buddy named in a firewalled source record.
///
/// `buddy_node_id` is the DHT identity the signed trailer named. It is required
/// — and the callers corroborate it against a contact they already hold —
/// because `SOURCE_FLAG_FIREWALLED` exempts the record from the storer's
/// anti-reflection sender-IP bind, so the address alone is only the publisher's
/// claim. Refusing a zero ID here keeps every send site honest about that.
#[allow(clippy::too_many_arguments)]
pub(super) async fn send_ember_callback_req(
    socket: &UdpSocket,
    state: &mut NetworkState,
    buddy_ip: Ipv4Addr,
    buddy_udp: u16,
    buddy_noise: [u8; 32],
    buddy_node_id: [u8; 16],
    publisher_id: ember::dht::EmberNodeId,
    file_hash: [u8; 16],
    searcher_tcp_port: u16,
    crypt_options: u8,
    searcher_user_hash: [u8; 16],
    callback_token: [u8; 16],
) -> bool {
    if buddy_udp == 0 || crate::security::is_special_use_v4(buddy_ip) {
        return false;
    }
    if buddy_node_id == [0u8; 16] {
        return false;
    }
    if callback_token == [0u8; 16] {
        return false;
    }
    if !ember_callback_port_accepted(searcher_tcp_port) {
        return false;
    }
    let addr = SocketAddr::new(std::net::IpAddr::V4(buddy_ip), buddy_udp);
    let (_rid, frame) = state.ember_dht.build_callback_req(
        publisher_id,
        file_hash,
        searcher_tcp_port,
        crypt_options,
        searcher_user_hash,
        callback_token,
    );
    let sent = match state
        .ember_transport
        .prepare_outgoing(addr, Some(&buddy_noise), &frame)
    {
        ember::transport::OutgoingResult::Ready { packet }
        | ember::transport::OutgoingResult::HandshakeStarted { packet } => {
            send_ember_udp(socket, &packet, addr, &state.ember_dht_overhead)
                .await
                .is_ok()
        }
        ember::transport::OutgoingResult::Queued => true,
        ember::transport::OutgoingResult::Error(_) => false,
    };
    if sent {
        state.ember_diagnostics.ember_dht_callback_sent = state
            .ember_diagnostics
            .ember_dht_callback_sent
            .saturating_add(1);
    }
    sent
}

/// How often the per-keyword allowance is worked out again from the library,
/// short of the count of files kept published changing, which redoes it at once.
/// Renames are what this catches, and files that took another's place among
/// those kept; at worst one waits this long for its word.
const EMBER_KEYWORD_CAP_REBUILD: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Our files allowed under each keyword that more of them carry than a storer
/// will take from one publisher, keyed by keyword hash. A keyword absent from
/// the map is under the cap and every file carrying it publishes there.
///
/// Every storer refuses a publisher's records past
/// [`ember::dht::store::MAX_RECORDS_PER_PUBLISHER_PER_KEY`] under one key, so a
/// library with more files than that under a common word sent the excess every
/// round only to be refused everywhere, and which ones each storer kept was
/// whichever arrived first. The files kept are the ones whose hash is closest to
/// the key: a fixed choice, so the same files hold their slots round after
/// round, and adding a file to the library moves at most one out.
pub(super) fn ember_keyword_cap_from(
    files: impl IntoIterator<Item = ([u8; 16], HashSet<[u8; 16]>)>,
) -> HashMap<[u8; 16], HashSet<[u8; 16]>> {
    let cap = ember::dht::store::MAX_RECORDS_PER_PUBLISHER_PER_KEY;
    let mut by_key: HashMap<[u8; 16], Vec<[u8; 16]>> = HashMap::new();
    for (file, keys) in files {
        for key in keys {
            by_key.entry(key).or_default().push(file);
        }
    }
    by_key
        .into_iter()
        .filter_map(|(key, mut carriers)| {
            carriers.sort_unstable();
            carriers.dedup();
            if carriers.len() <= cap {
                return None;
            }
            carriers.sort_by_key(|file| ember::dht::EmberNodeId(*file).distance(&ember::dht::EmberNodeId(key)).0);
            carriers.truncate(cap);
            Some((key, carriers.into_iter().collect()))
        })
        .collect()
}

/// Whether `file` may publish under `key`. See [`ember_keyword_cap_from`].
pub(super) fn ember_keyword_within_cap(
    cap: &HashMap<[u8; 16], HashSet<[u8; 16]>>,
    file: &[u8; 16],
    key: &[u8; 16],
) -> bool {
    cap.get(key).is_none_or(|allowed| allowed.contains(file))
}

/// The words of a file to publish this round, of those `within_cap` lets it
/// publish under: the ones its pending partial retry is for, when it has one,
/// or else all of them. Also whether that retry is moot and should go: none
/// of its keys is one the name still yields (renamed meanwhile) under the
/// cap, so the whole set goes, as a new name or a rebuilt cap needs. A retry
/// kept that way would hold the file to words it can never send again.
pub(super) fn ember_keywords_to_send(
    words: Vec<String>,
    retry: Option<&HashSet<[u8; 16]>>,
    within_cap: impl Fn(&[u8; 16]) -> bool,
) -> (Vec<String>, bool) {
    let words: Vec<String> = words
        .into_iter()
        .filter(|word| within_cap(&ember::dht::search::keyword_hash(word)))
        .collect();
    let Some(retry) = retry else {
        return (words, false);
    };
    let only: Vec<String> = words
        .iter()
        .filter(|word| retry.contains(&ember::dht::search::keyword_hash(word)))
        .cloned()
        .collect();
    if only.is_empty() { (words, true) } else { (only, false) }
}

/// Publish Ember DHT *keyword* records for shared files (slice 8) so a
/// keyword search can find them on a KAD-less network. Mirrors
/// `maybe_publish_ember_sources`, but keys off each filename keyword and
/// (unlike source records) does NOT require us to be reachable: the record
/// is stored on other nodes, so our firewall / LowID status is irrelevant.
/// Selection is staleness-ranked and bounded per tick so a large library
/// republishes round-robin instead of starving everything past the budget.
pub(super) async fn maybe_publish_ember_keywords(
    socket: &UdpSocket,
    state: &mut NetworkState,
    settings: &AppSettings,
    local_index: &Arc<RwLock<LocalIndex>>,
    known_files: &mut KnownFileList,
) {
    // Remembered whatever this tick does next, "none" included: that is the
    // answer for most of a library, and has to be as durable as a positive one
    // or every archive is read again on every pass.
    for (hash, media) in state.ember_media_probe.take_finished().await {
        known_files.set_media(&hash, media);
    }
    if !settings.ember_native_enabled || ember_publishable_peer_count(state) == 0 {
        return;
    }
    if ember_publish_queue_is_backed_up(state) {
        return;
    }

    let now = std::time::Instant::now();
    // The path trails the fields the publish itself needs, for the one-time media
    // probe below.
    let (due, start_waits): (Vec<([u8; 16], u64, String, [u8; 32], String)>, Vec<[u8; 16]>) = {
        let idx = local_index.read().await;
        let files = idx.all_files();
        let restricted = collect_friends_only_hashes(&idx, known_files);
        let mut ranked: Vec<(u64, usize, [u8; 16])> = Vec::new();
        let mut seen: HashSet<[u8; 16]> = HashSet::new();
        let mut publishable_files: Vec<(usize, [u8; 16])> = Vec::new();
        let mut candidates: Vec<EmberKeepCandidate> = Vec::new();
        for (i, f) in files.iter().enumerate() {
            if !is_ember_publishable(f)
                || !kad_may_advertise_complete(f, known_files, &restricted)
            {
                continue;
            }
            let Some(hash) = hex::decode(&f.hash)
                .ok()
                .and_then(|v| <[u8; 16]>::try_from(v).ok())
            else {
                continue;
            };
            if !seen.insert(hash) {
                continue;
            }
            publishable_files.push((i, hash));
            candidates.push(EmberKeepCandidate {
                priority: ember_publish_priority(f),
                modified_at: f.modified_at,
                hash,
            });
            let Some(staleness) = ember_publish_staleness(
                &state.ember_publish_unplaced,
                &state.ember_keyword_publish_at,
                hash,
                EmberPublishKind::Keyword,
                EMBER_KEYWORD_REPUBLISH,
                now,
            ) else {
                continue;
            };
            ranked.push((staleness, i, hash));
        }
        // Budget follows library size so the whole library completes a cycle
        // inside the republish interval. A fixed budget silently stopped
        // republishing everything past the first few thousand files.
        let publishable = seen.len();
        let signed_keys = |i: usize, hash: &[u8; 16]| -> Vec<[u8; 16]> {
            let media = known_files.media_for(hash).and_then(|(_, media)| media);
            let signed_name =
                ember::dht::publish::keyword_record_signed_name(&files[i].name, media.as_ref());
            ember::dht::search::ember_file_keywords(&signed_name)
                .iter()
                .map(|word| ember::dht::search::keyword_hash(word))
                .collect()
        };
        let peers = ember_publishable_peer_count(state);
        let pace = ember_publish_pace(state);
        let deliverable = ember_deliverable_records_per_tick(peers, pace);
        let capacity = ember_steady_capacity(
            state.ember_kept_keyword_capacity,
            ember_continuous_capacity(ember_keyword_sustained_per_tick(deliverable), EMBER_KEYWORD_RECORD_TTL),
        );
        state.ember_kept_keyword_capacity = Some(capacity);
        let kept = ember_kept_files(candidates, capacity);
        let mut kept_files = publishable;
        if let Some(kept) = &kept {
            let before = ranked.len();
            ranked.retain(|(_, _, hash)| kept.contains(hash));
            state.ember_publish_pass.left_out += before - ranked.len();
            kept_files = kept.len();
        }
        // Shared out among the files kept on alone: a place under a crowded
        // word given to one that is never sent is a place lost. It is also what
        // keeps this short for a library many times what the network can hold.
        if kept_files != state.ember_keyword_cap_files
            || state
                .ember_keyword_cap_at
                .is_none_or(|at| now.saturating_duration_since(at) >= EMBER_KEYWORD_CAP_REBUILD)
        {
            state.ember_keyword_cap = ember_keyword_cap_from(
                publishable_files
                    .iter()
                    .filter(|(_, hash)| kept.as_ref().is_none_or(|kept| kept.contains(hash)))
                    .map(|&(i, hash)| (hash, signed_keys(i, &hash).into_iter().collect())),
            );
            state.ember_keyword_cap_at = Some(now);
            state.ember_keyword_cap_files = kept_files;
        }
        ranked.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.0));
        state.ember_publish_pass.due += ranked.len();
        state.ember_keyword_due_last = ranked.len();
        // `ranked` is already cut to the kept subset, so a backlog drains only
        // the files the network is meant to keep.
        let budget = ember_keyword_files_per_tick(kept_files, ranked.len(), peers, pace).min(ember_keyword_files_left(
            deliverable,
            state.ember_publish_pass.source_records,
        ));
        // A file goes out only once every one of its keywords can; its keys are
        // those of the name as its record will sign it, or of a pending retry.
        let retry_keys = state.ember_keyword_retry_keys.clone();
        let cap = std::mem::take(&mut state.ember_keyword_cap);
        let keys_of = |at: usize| -> Vec<[u8; 16]> {
            let (_, i, hash) = ranked[at];
            let media = known_files.media_for(&hash).and_then(|(_, media)| media);
            let signed_name =
                ember::dht::publish::keyword_record_signed_name(&files[i].name, media.as_ref());
            ember_keywords_to_send(
                ember::dht::search::ember_file_keywords(&signed_name),
                retry_keys.get(&hash),
                |key| ember_keyword_within_cap(&cap, &hash, key),
            )
            .0
            .iter()
            .map(|word| ember::dht::search::keyword_hash(word))
            .collect()
        };
        let pick = ember_publish_pick(
            (0..ranked.len()).map(|at| {
                let gates: Vec<EmberLookupGate> = keys_of(at)
                    .into_iter()
                    .map(|key| ember_publish_lookup_gate(state, key))
                    .collect();
                if gates.contains(&EmberLookupGate::WouldWait) {
                    EmberLookupGate::WouldWait
                } else if gates.contains(&EmberLookupGate::Waiting) {
                    EmberLookupGate::Waiting
                } else {
                    EmberLookupGate::Ready
                }
            }),
            budget,
        );
        state.ember_publish_pass.selected += pick.send.len();
        state.ember_publish_pass.awaiting_lookup += pick.waiting + pick.start_wait.len();
        let start_waits = pick.start_wait.iter().flat_map(|&at| keys_of(at)).collect();
        let send = pick
            .send
            .iter()
            .map(|&at| {
                let (_, i, hash) = ranked[at];
                let f = &files[i];
                (
                    hash,
                    f.size,
                    f.name.clone(),
                    parse_ember_file_hash(&f.ember_file_hash),
                    f.path.clone(),
                )
            })
            .collect();
        state.ember_keyword_cap = cap;
        (send, start_waits)
    };
    for key in start_waits {
        ember_publish_awaits_lookup(state, key);
    }
    if due.is_empty() {
        return;
    }

    // Read the media off files that have never been probed, a small slice at a
    // time and off this task ([`EmberMediaProbe`]). They publish without media
    // now and gain it on republish.
    if !state.ember_media_probe.is_running() {
        let unscanned = files_needing_media_probe(
            &due,
            |hash| known_files.media_for(hash).map(|(seen, _)| seen),
            MEDIA_PROBES_PER_TICK,
        );
        state
            .ember_media_probe
            .start(unscanned, crate::commands::sharing::extract_media_metadata);
    }

    let mut files_with_no_keywords: Vec<[u8; 16]> = Vec::new();
    let mut files_capped_out: Vec<[u8; 16]> = Vec::new();
    for (file_hash, file_size, file_name, ember_file_hash, _path) in due {
        // Whatever an earlier probe found. Announced with the
        // record so an Ember-only search hit can fill the Length, Bitrate, Codec
        // and tag columns a server result fills — something KAD has no room for
        // in a keyword entry at all.
        let media = known_files
            .media_for(&file_hash)
            .and_then(|(_, media)| media);
        // KAD's tokenization, which Ember has published under since 1.6.5,
        // plus the normalised spellings newer searchers walk — of the name as
        // the record signs it, so a word cut off to fit is not a key the
        // record's own name cannot vouch for.
        let signed_name = ember::dht::publish::keyword_record_signed_name(&file_name, media.as_ref());
        let words = ember::dht::search::ember_file_keywords(&signed_name);
        if words.is_empty() {
            // Nothing to publish for this name, ever. Mark it done so it does
            // not get re-selected every tick and starve the rest of the
            // library.
            files_with_no_keywords.push(file_hash);
            continue;
        }
        let (keywords, retry_moot) = ember_keywords_to_send(
            words,
            state.ember_keyword_retry_keys.get(&file_hash),
            |key| ember_keyword_within_cap(&state.ember_keyword_cap, &file_hash, key),
        );
        if retry_moot {
            state.ember_keyword_retry_keys.remove(&file_hash);
        }
        if keywords.is_empty() {
            // Every word it has is held by closer files. That changes only with
            // the library, so it is looked at again when the allowance is next
            // worked out rather than a whole republish interval from now.
            files_capped_out.push(file_hash);
            continue;
        }
        let mut planned: Vec<(String, EmberRecordRef, Vec<ember::dht::EmberContact>)> = Vec::new();
        // Every keyword is asked, so each one that needs a lookup queues it in
        // this pass rather than one per tick; the file then waits for all of
        // them, for the same all-or-nothing reason as below.
        let mut awaiting_lookup = false;
        for keyword in keywords {
            let key = ember::dht::search::keyword_hash(&keyword);
            if ember_publish_awaits_lookup(state, key) {
                awaiting_lookup = true;
                continue;
            }
            let targets = ember_overlay_publish_targets(state, key);
            // A word every storer has said it has no room for is left out of
            // this round, as one over the keyword cap is; the file's other
            // words still go.
            if ember_every_target_refuses(&state.ember_storer_refusals, &targets, key, file_hash, now) {
                continue;
            }
            let reference = EmberRecordRef {
                file_hash,
                kind: EmberPublishKind::Keyword,
                key,
            };
            planned.push((keyword, reference, targets));
        }
        if awaiting_lookup {
            state.ember_publish_pass.awaiting_lookup += 1;
            continue;
        }
        if planned.is_empty() {
            // Every word was refused everywhere: wait out an interval rather
            // than come first again next tick.
            state.ember_keyword_retry_keys.remove(&file_hash);
            state
                .publish_schedule()
                .stamp(file_hash, EmberPublishKind::Keyword, now);
            state.ember_publish_pass.refused_full += 1;
            continue;
        }
        // All-or-nothing: tracking only the keywords that fit the queue let
        // the ones that landed stamp the file, locking the skipped terms out
        // for a full republish interval.
        if planned.iter().any(|(_, _, t)| t.is_empty()) {
            continue;
        }
        let need: usize = planned.iter().map(|(_, _, t)| t.len()).sum();
        if state
            .ember_batch_publish
            .queued_count
            .saturating_add(need)
            > EMBER_BATCH_QUEUE_MAX
        {
            continue;
        }
        // Signed and kept only now, with the file sure to go out. A file held
        // back above comes round again on a later tick, and our own store
        // answers FIND_VALUE and republishes what it holds, so each pass that
        // skipped it still put fresh copies of its records into circulation
        // that nothing had scheduled.
        for (keyword, reference, targets) in planned {
            let record = state.ember_dht.build_keyword_record_with_media(
                &keyword,
                file_hash,
                ember_file_hash,
                file_size,
                &file_name,
                media.as_ref(),
            );
            debug_assert_eq!(record.keyword_hash, reference.key);
            let held = state.ember_dht.store_own_record(&record);
            let targets = ember_own_record_targets(
                state.ember_dht.local_id(),
                &state.ember_storer_refusals,
                targets,
                reference.key,
                file_hash,
                held,
                std::time::Instant::now(),
            );
            if state.ember_batch_publish.enqueue(
                &targets,
                reference,
                ember::dht::messages::BatchedRecord {
                    key: record.keyword_hash,
                    record: record.data.clone(),
                    record_signature: record.signature,
                },
            ) {
                track_ember_record_pending(state.publish_schedule(), reference);
            }
        }
    }
    for hash in files_with_no_keywords {
        state
            .publish_schedule()
            .stamp(hash, EmberPublishKind::Keyword, now);
    }
    for hash in files_capped_out {
        state
            .ember_keyword_publish_at
            .insert(hash, now + EMBER_KEYWORD_CAP_REBUILD);
    }

    flush_ember_batch_publish(socket, state).await;
}
