//! Reaching firewalled files through their buddies: looking up a buddy a
//! searcher has not met, and noticing that one of ours restarted.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;
use ember::dht::publish::DiscoveredSource;
use ember::dht::EmberNodeId;

/// Buddy lookups started a minute. Each asks some twenty to thirty nodes, and
/// anyone can sign records naming buddies, so this bounds what they cost us.
const BUDDY_LOOKUPS_PER_MIN: usize = 4;
/// Buddy lookups running at once.
const BUDDY_LOOKUPS_RUNNING_MAX: usize = 2;
/// Buddies one file's records may have looked up in [`BUDDY_LOOKUP_RETRY`], so
/// one download cannot take every lookup of the minute.
const BUDDY_LOOKUPS_PER_FILE: usize = 3;
/// How long a lookup counts against its file once finished, how long one that
/// reached its buddy stands, and how long one may wait to start.
const BUDDY_LOOKUP_RETRY: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// How long a buddy whose lookup did not reach it is left alone. Longer than it
/// counts against the file, so the file's next lookups go to buddies not tried
/// yet: a few dead or invented ones took them every time otherwise.
const BUDDY_NOT_FOUND_REST: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// Buddies remembered at once.
const BUDDIES_SOUGHT_MAX: usize = 64;
/// Callbacks that may wait on one buddy.
const CALLBACKS_WAITING_PER_BUDDY: usize = 32;

/// Where one buddy's lookup stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuddyLookupStage {
    Queued,
    /// The search looking for it.
    Running(u32),
    /// When it finished.
    Ended(std::time::Instant),
}

impl BuddyLookupStage {
    /// Whether it still counts towards [`BUDDY_LOOKUPS_PER_FILE`].
    fn is_charged(&self, now: std::time::Instant) -> bool {
        match self {
            Self::Queued | Self::Running(_) => true,
            Self::Ended(at) => now.saturating_duration_since(*at) < BUDDY_LOOKUP_RETRY,
        }
    }
}

struct SoughtBuddy {
    stage: BuddyLookupStage,
    queued_at: std::time::Instant,
    /// The file whose record had it looked up. Files that join it are not
    /// charged, as they cost nothing.
    charged_to: [u8; 16],
    /// Whether the buddy has answered at an endpoint a record gave for it.
    answered: bool,
    /// Sources to ask it to call back, by file.
    waiting: Vec<([u8; 16], DiscoveredSource)>,
}

/// Lookups for buddies that firewalled source records name and we have never
/// heard from.
///
/// A `CALLBACK_REQ` goes only to a buddy that has answered us at the endpoint
/// its endorsement names (`EmberDht::buddy_endpoint_corroborated`). On a small
/// overlay the routing table holds every node, so that was always so; at 500
/// nodes it holds about a fifth of them, and the rest of the callbacks were
/// never sent. The buddy's node id is in the endorsement, so it can be looked
/// up like any other node: its neighbours name the address they know it by, and
/// the search asks it there. The sources wait on the relay path meanwhile.
#[derive(Default)]
pub(super) struct BuddyLookups {
    sought: HashMap<EmberNodeId, SoughtBuddy>,
    /// When each recent lookup started, for [`BUDDY_LOOKUPS_PER_MIN`].
    started: VecDeque<std::time::Instant>,
}

impl BuddyLookups {
    /// Have `buddy` looked up for `file_hash`, and `source` asked for once it
    /// answers. Joins a lookup already out for it; does nothing for a buddy
    /// looked for lately, or past the bounds above.
    pub(super) fn want(
        &mut self,
        buddy: EmberNodeId,
        file_hash: [u8; 16],
        source: Option<DiscoveredSource>,
        now: std::time::Instant,
    ) {
        self.prune(now);
        if !self.sought.contains_key(&buddy) {
            let charged = self
                .sought
                .values()
                .filter(|s| s.charged_to == file_hash && s.stage.is_charged(now))
                .count();
            if charged >= BUDDY_LOOKUPS_PER_FILE || !self.make_room(now) {
                return;
            }
        }
        let sought = self.sought.entry(buddy).or_insert_with(|| SoughtBuddy {
            stage: BuddyLookupStage::Queued,
            queued_at: now,
            charged_to: file_hash,
            answered: false,
            waiting: Vec::new(),
        });
        if matches!(sought.stage, BuddyLookupStage::Ended(_)) {
            return;
        }
        let Some(source) = source else {
            return;
        };
        if sought.waiting.len() < CALLBACKS_WAITING_PER_BUDDY && !sought.waiting.contains(&(file_hash, source)) {
            sought.waiting.push((file_hash, source));
        }
    }

    /// Whether another buddy can be remembered, forgetting the one that failed
    /// longest ago if it takes that. Never one that still counts against its
    /// file, or a flood of names would win that file its lookups back.
    fn make_room(&mut self, now: std::time::Instant) -> bool {
        if self.sought.len() < BUDDIES_SOUGHT_MAX {
            return true;
        }
        let oldest = self
            .sought
            .iter()
            .filter_map(|(buddy, s)| match s.stage {
                BuddyLookupStage::Ended(at) if !s.stage.is_charged(now) => Some((at, *buddy)),
                _ => None,
            })
            .min_by_key(|(at, _)| *at);
        oldest.is_some_and(|(_, buddy)| self.sought.remove(&buddy).is_some())
    }

    fn prune(&mut self, now: std::time::Instant) {
        let within = |at: std::time::Instant, span: std::time::Duration| now.saturating_duration_since(at) < span;
        self.sought.retain(|_, sought| match sought.stage {
            BuddyLookupStage::Queued => within(sought.queued_at, BUDDY_LOOKUP_RETRY),
            BuddyLookupStage::Running(_) => true,
            BuddyLookupStage::Ended(at) if sought.answered => within(at, BUDDY_LOOKUP_RETRY),
            BuddyLookupStage::Ended(at) => within(at, BUDDY_NOT_FOUND_REST),
        });
        while self
            .started
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) >= std::time::Duration::from_secs(60))
        {
            self.started.pop_front();
        }
    }

    /// The buddy to look up next, longest waiting first, if one may be now.
    fn next_to_start(&mut self, now: std::time::Instant) -> Option<EmberNodeId> {
        self.prune(now);
        let running = self
            .sought
            .values()
            .filter(|s| matches!(s.stage, BuddyLookupStage::Running(_)))
            .count();
        if running >= BUDDY_LOOKUPS_RUNNING_MAX || self.started.len() >= BUDDY_LOOKUPS_PER_MIN {
            return None;
        }
        self.sought
            .iter()
            .filter(|(_, s)| s.stage == BuddyLookupStage::Queued)
            .min_by_key(|(_, s)| s.queued_at)
            .map(|(buddy, _)| *buddy)
    }

    fn note_started(&mut self, buddy: EmberNodeId, search_id: u32, now: std::time::Instant) {
        if let Some(sought) = self.sought.get_mut(&buddy) {
            sought.stage = BuddyLookupStage::Running(search_id);
            self.started.push_back(now);
        }
    }

    /// Take the sources whose buddy has answered at the endpoint they name, as
    /// `answered` says, and close the lookups whose search is no longer
    /// `running`. A source still waiting on one of those stays on the relay
    /// path it was given.
    fn settle(
        &mut self,
        now: std::time::Instant,
        answered: impl Fn(&DiscoveredSource) -> bool,
        running: impl Fn(u32) -> bool,
    ) -> Vec<([u8; 16], DiscoveredSource)> {
        let mut ready = Vec::new();
        for sought in self.sought.values_mut() {
            let waited = sought.waiting.len();
            sought.waiting.retain(|(file_hash, source)| {
                let answered = answered(source);
                if answered {
                    ready.push((*file_hash, *source));
                }
                !answered
            });
            sought.answered |= sought.waiting.len() < waited;
            if matches!(sought.stage, BuddyLookupStage::Running(search_id) if !running(search_id)) {
                sought.stage = BuddyLookupStage::Ended(now);
                sought.waiting.clear();
            }
        }
        ready
    }

    /// Note that `buddy` has answered at the endpoint a callback goes to, for a
    /// lookup no source waited on.
    pub(super) fn note_heard(&mut self, buddy: &EmberNodeId) {
        if let Some(sought) = self.sought.get_mut(buddy) {
            sought.answered = true;
        }
    }

    /// Whether no lookup is waiting or out.
    pub(super) fn is_idle(&self) -> bool {
        self.sought
            .values()
            .all(|s| matches!(s.stage, BuddyLookupStage::Ended(_)))
    }
}

/// What to walk toward to reach `buddy`: the id beside its own. A walk never
/// asks the node it is named after, only those around it, and one bit off
/// leaves the buddy the closest node there is to the target.
fn buddy_lookup_target(buddy: &EmberNodeId) -> EmberNodeId {
    let mut id = buddy.0;
    id[15] ^= 1;
    EmberNodeId(id)
}

/// The buddy to look up before `source` can be called back, when that is all
/// that stands in the way: its record is one we would send a `CALLBACK_REQ`
/// for, had its buddy answered us.
pub(super) fn unmet_buddy_of(
    state: &NetworkState,
    source: &DiscoveredSource,
    no_connect_back: bool,
    buddy_blocked_or_banned: bool,
    now_ts: i64,
) -> Option<EmberNodeId> {
    let buddy = source.buddy?;
    if !ember_source_uses_callback(source, no_connect_back, buddy_blocked_or_banned, true, now_ts) {
        return None;
    }
    let id = EmberNodeId(buddy.node_id()?);
    let addr = SocketAddr::new(IpAddr::V4(buddy.ip), buddy.udp_port);
    (id != state.ember_dht.local_id()
        && !state.ember_dht.routing().definitely_blocked(&addr)
        && !state.ember_dht.buddy_endpoint_corroborated(&buddy))
    .then_some(id)
}

/// Queue the sources whose buddy a lookup has reached for injection, where they
/// now take the callback path, and start the lookups that may start.
pub(super) async fn drive_buddy_lookups(socket: &UdpSocket, state: &mut NetworkState) {
    let now = std::time::Instant::now();
    let engine = &state.ember_dht;
    let searches = &state.ember_search;
    let ready = state.ember_buddy_lookups.settle(
        now,
        |source| source.buddy.is_some_and(|buddy| engine.buddy_endpoint_corroborated(&buddy)),
        |search_id| searches.get(search_id).is_some(),
    );
    state
        .ember_pending_source_injections
        .extend(ready.into_iter().map(|(file_hash, source)| (file_hash, vec![source])));
    while let Some(buddy) = state.ember_buddy_lookups.next_to_start(now) {
        let Some(search_id) = state
            .ember_search
            .start_background_find_node(buddy_lookup_target(&buddy), state.ember_dht.routing())
        else {
            // No search slot free; it stays queued for the next tick.
            break;
        };
        state.ember_dht.seek_buddy(buddy, now);
        state.ember_buddy_lookups.note_started(buddy, search_id, now);
        debug!("Ember: looking up buddy {buddy}, which a firewalled source names and we have not met");
        drive_ember_search(socket, state, search_id).await;
    }
}

/// Least time between two rounds of re-proxying our files to one buddy because
/// its session changed. A lossy path can change it without a restart.
const BUDDY_REPROXY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// The session we last saw with each buddy our records name.
///
/// A buddy keeps the publishers it bounces callbacks for in memory. One that
/// restarted has forgotten us and drops every `CALLBACK_REQ` for our files
/// without a word, while its endorsement, signed with the key it still has,
/// stays good: each file was uncallable until its own two-hourly republish.
/// It has also forgotten our Noise session, so the two of us have had to make a
/// new one, and that we can see, whatever version it runs.
#[derive(Default)]
pub(super) struct BuddySessions {
    watched: HashMap<EmberNodeId, WatchedBuddy>,
}

#[derive(Default)]
struct WatchedBuddy {
    /// `EmberTransport::session_generation` when last seen.
    session: Option<u64>,
    /// When our last keepalive to it went out.
    pinged_at: Option<std::time::Instant>,
    /// Its session changed and our files have not been given to it again yet.
    owed: bool,
    reproxied_at: Option<std::time::Instant>,
}

impl BuddySessions {
    /// Forget buddies no record of ours names any more.
    pub(super) fn retain_named(&mut self, named: &[EmberNodeId]) {
        self.watched.retain(|buddy, _| named.contains(buddy));
    }

    /// Note the proven session we hold with `buddy`, if any. Returns whether
    /// the files it carries should be given to it again now.
    pub(super) fn note_session(&mut self, buddy: EmberNodeId, session: Option<u64>, now: std::time::Instant) -> bool {
        let watched = self.watched.entry(buddy).or_default();
        let Some(session) = session else {
            return false;
        };
        if watched.session.replace(session).is_some_and(|before| before != session) {
            watched.owed = true;
        }
        let due = watched.owed
            && watched
                .reproxied_at
                .is_none_or(|at| now.saturating_duration_since(at) >= BUDDY_REPROXY_INTERVAL);
        if due {
            watched.owed = false;
            watched.reproxied_at = Some(now);
        }
        due
    }

    /// Note that a keepalive to `buddy` goes out now. Returns when the one
    /// before it did.
    pub(super) fn note_pinged(&mut self, buddy: EmberNodeId, now: std::time::Instant) -> Option<std::time::Instant> {
        self.watched.entry(buddy).or_default().pinged_at.replace(now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn id(n: u8) -> EmberNodeId {
        EmberNodeId([n; 16])
    }

    fn source(publisher: u8) -> DiscoveredSource {
        DiscoveredSource {
            ip: Ipv4Addr::new(80, 1, 1, publisher),
            tcp_port: 4662,
            udp_port: 4672,
            flags: ember::SOURCE_FLAG_FIREWALLED,
            user_hash: None,
            buddy: None,
            callback_token: Some([1; 16]),
            publisher_id: [publisher; 16],
            quic_port: None,
        }
    }

    /// Two files naming one buddy share its lookup, and both callbacks go out
    /// when it answers, though the search is still running.
    #[test]
    fn files_naming_one_buddy_share_a_lookup_and_are_retried_when_it_answers() {
        let mut lookups = BuddyLookups::default();
        let now = Instant::now();
        assert!(lookups.is_idle());
        lookups.want(id(1), [1; 16], Some(source(1)), now);
        lookups.want(id(1), [2; 16], Some(source(2)), now);
        lookups.want(id(1), [2; 16], Some(source(2)), now);
        assert!(!lookups.is_idle());
        assert_eq!(lookups.next_to_start(now), Some(id(1)));
        lookups.note_started(id(1), 7, now);
        assert_eq!(lookups.next_to_start(now), None, "one lookup for both");

        assert!(lookups.settle(now, |_| false, |_| true).is_empty());
        let mut ready = lookups.settle(now, |_| true, |_| true);
        ready.sort_by_key(|(file, _)| *file);
        assert_eq!(ready, vec![([1; 16], source(1)), ([2; 16], source(2))]);
        assert!(lookups.settle(now, |_| true, |_| true).is_empty(), "each once");
    }

    /// Three dead buddies use up a file's lookups for ten minutes. After that
    /// the lookups go to one not tried yet, though the dead ones are still named.
    #[test]
    fn dead_buddies_do_not_keep_a_file_from_one_not_tried() {
        let mut lookups = BuddyLookups::default();
        let now = Instant::now();
        for n in 1..=3 {
            lookups.want(id(n), [1; 16], Some(source(n)), now);
            lookups.note_started(id(n), u32::from(n), now);
        }
        assert!(lookups.settle(now, |_| false, |_| false).is_empty());
        lookups.want(id(4), [1; 16], Some(source(4)), now);
        assert_eq!(lookups.next_to_start(now), None, "the file has had its three");

        let later = now + BUDDY_LOOKUP_RETRY;
        for n in 1..=4 {
            lookups.want(id(n), [1; 16], Some(source(n)), later);
        }
        assert_eq!(lookups.next_to_start(later), Some(id(4)));
        lookups.note_started(id(4), 9, later);
        assert_eq!(lookups.next_to_start(later), None, "none of the dead ones");
    }

    /// One that answered and has been lost sight of since is looked up again
    /// sooner than one that never did, whether or not a source waited on it.
    #[test]
    fn a_buddy_that_answered_is_looked_up_again_sooner() {
        let mut lookups = BuddyLookups::default();
        let now = Instant::now();
        lookups.want(id(1), [1; 16], Some(source(1)), now);
        lookups.want(id(2), [2; 16], None, now);
        lookups.want(id(3), [3; 16], None, now);
        for n in 1..=3 {
            lookups.note_started(id(n), u32::from(n), now);
        }
        lookups.note_heard(&id(2));
        assert_eq!(lookups.settle(now, |_| true, |_| false).len(), 1);

        let later = now + BUDDY_LOOKUP_RETRY;
        lookups.prune(later);
        let mut left: Vec<EmberNodeId> = lookups.sought.keys().copied().collect();
        left.sort_unstable_by_key(|buddy| buddy.0);
        assert_eq!(left, vec![id(3)]);
    }

    /// The hour's memory stays within its bound: a full one forgets the buddy
    /// that failed longest ago, but none that still counts against its file.
    #[test]
    fn buddies_remembered_are_bounded() {
        let mut lookups = BuddyLookups::default();
        let now = Instant::now();
        let max = BUDDIES_SOUGHT_MAX as u8;
        for n in 0..max {
            let ended = now + Duration::from_secs(u64::from(n));
            lookups.want(id(n), [n; 16], Some(source(n)), ended);
            lookups.note_started(id(n), u32::from(n), ended);
            let _ = lookups.settle(ended, |_| false, |_| false);
        }
        assert_eq!(lookups.sought.len(), BUDDIES_SOUGHT_MAX);
        lookups.want(id(max), [max; 16], Some(source(max)), now + Duration::from_secs(u64::from(max)));
        assert!(!lookups.sought.contains_key(&id(max)), "all of them still count");

        lookups.want(id(max), [max; 16], Some(source(max)), now + BUDDY_LOOKUP_RETRY);
        assert!(lookups.sought.contains_key(&id(max)));
        assert!(!lookups.sought.contains_key(&id(0)), "the oldest made way");
        assert_eq!(lookups.sought.len(), BUDDIES_SOUGHT_MAX);
    }

    /// A lookup that found nobody leaves its sources to the relay, and the buddy
    /// is not looked up again until the interval is up.
    #[test]
    fn a_buddy_not_found_is_left_alone_for_a_while() {
        let mut lookups = BuddyLookups::default();
        let now = Instant::now();
        lookups.want(id(1), [1; 16], Some(source(1)), now);
        lookups.note_started(id(1), 7, now);
        assert!(lookups.settle(now, |_| false, |_| false).is_empty());
        assert!(lookups.is_idle());

        lookups.want(id(1), [1; 16], Some(source(1)), now);
        assert_eq!(lookups.next_to_start(now), None);
        assert!(lookups.settle(now, |_| true, |_| false).is_empty(), "nothing was kept waiting");

        let later = now + BUDDY_NOT_FOUND_REST;
        lookups.want(id(1), [1; 16], Some(source(1)), later);
        assert_eq!(lookups.next_to_start(later), Some(id(1)));
    }

    /// Records are free to sign, so neither one file's nor everyone's together
    /// can have more than a few buddies looked up.
    #[test]
    fn lookups_are_bounded_per_file_and_per_minute() {
        let mut lookups = BuddyLookups::default();
        let now = Instant::now();
        for n in 0..20 {
            lookups.want(id(n), [1; 16], Some(source(n)), now);
        }
        assert_eq!(lookups.sought.len(), BUDDY_LOOKUPS_PER_FILE);
        for n in 20..40 {
            lookups.want(id(n), [n; 16], Some(source(n)), now);
        }

        let mut started = 0u32;
        while let Some(buddy) = lookups.next_to_start(now) {
            lookups.note_started(buddy, started, now);
            started += 1;
            if (started as usize).is_multiple_of(BUDDY_LOOKUPS_RUNNING_MAX) {
                assert_eq!(lookups.next_to_start(now), None, "no more than that at once");
                let _ = lookups.settle(now, |_| false, |_| false);
            }
        }
        assert_eq!(started as usize, BUDDY_LOOKUPS_PER_MIN);
        assert!(lookups.next_to_start(now + Duration::from_secs(60)).is_some());
    }

    /// The walk has to ask the buddy itself, which a walk named after it never
    /// does.
    #[test]
    fn a_buddy_lookup_asks_the_buddy_its_neighbours_name() {
        let buddy = ember::dht::EmberContact {
            node_id: id(9),
            addr: SocketAddr::from(([80, 2, 2, 9], 4672)),
            noise_pub: [9; 32],
            ed25519_pub: [9; 32],
            last_seen: 0,
            failed_queries: 0,
        };
        let neighbour = ember::dht::EmberContact {
            node_id: id(8),
            addr: SocketAddr::from(([80, 3, 3, 8], 4672)),
            noise_pub: [8; 32],
            ed25519_pub: [8; 32],
            last_seen: chrono::Utc::now().timestamp(),
            failed_queries: 0,
        };
        let mut table = ember::dht::routing::RoutingTable::new(id(1), false);
        let _ = table.add_contact(neighbour.clone());
        let mut searches = ember::dht::search::SearchManager::new();
        let search_id = searches
            .start_background_find_node(buddy_lookup_target(&buddy.node_id), &table)
            .expect("a free slot");
        let search = searches.get_mut(search_id).unwrap();
        let first = search.next_to_query();
        assert_eq!(first.len(), 1);
        assert!(
            search
                .process_response(first[0].request_id, &neighbour.node_id, vec![buddy.clone()], Vec::new(), None)
                .accepted
        );
        let next = search.next_to_query();
        assert_eq!(next.iter().map(|q| q.contact.addr).collect::<Vec<_>>(), vec![buddy.addr]);
    }

    /// A changed session is a buddy that may have restarted: its files go to it
    /// again once, not on every change a lossy path makes.
    #[test]
    fn a_buddy_whose_session_changed_is_given_our_files_again() {
        let mut sessions = BuddySessions::default();
        let now = Instant::now();
        assert!(!sessions.note_session(id(1), Some(4), now), "the first is no change");
        assert!(!sessions.note_session(id(1), Some(4), now));
        assert!(!sessions.note_session(id(1), None, now), "none held while it is dialled");
        assert!(sessions.note_session(id(1), Some(5), now));
        assert!(!sessions.note_session(id(1), Some(5), now), "once");

        assert!(!sessions.note_session(id(1), Some(6), now), "too soon after the last");
        let later = now + BUDDY_REPROXY_INTERVAL;
        assert!(sessions.note_session(id(1), Some(6), later), "but not forgotten");

        assert_eq!(sessions.note_pinged(id(1), now), None);
        assert_eq!(sessions.note_pinged(id(1), later), Some(now));
        sessions.retain_named(&[id(2)]);
        assert!(!sessions.note_session(id(1), Some(7), later), "one no longer named starts afresh");
    }
}
