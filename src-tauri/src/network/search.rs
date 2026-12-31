//! Search lifecycle: search legs, result noting and filtering, enrichment,
//! and finishing or cancelling a search.
//!
//! Shares the parent module's namespace through `use super::*`, the same
//! way `command.rs` does.

use super::*;

/// Mirrors `MAX_UDP_SOURCE_QUEUE`. Without this cap a single
/// `start_search` call enqueues one packet per known server, so a user
/// who imported a 5000-entry server.met would buffer 5000 packets and
/// drain at one packet per `udp_search_timer` tick (~750 ms each), i.e.
/// over an hour of useless trailing search traffic. The drained packet
/// is small (~50 B), so 500 ≈ 25 KB peak, comfortably under any
/// realistic working-set memory budget while letting eMule's typical
/// 100–200 servers fit without truncation.
pub(super) const MAX_UDP_SEARCH_QUEUE: usize = 500;

/// Extra safety margin (seconds) added on top of the queued-packet drain
/// estimate to compute `ActiveSearchRequest::udp_search_deadline`. Covers
/// the post-drain grace window (`search_timeout_secs / 10`, clamped 10-30s)
/// plus headroom for a few of its resets by legitimately slow stragglers
/// before the hard deadline steps in.
pub(super) const UDP_SEARCH_HARD_DEADLINE_BUFFER_SECS: i64 = 90;

/// Backstop on the UDP global sweep: stop querying further servers once the
/// replies *from that sweep* have summed to this many sources. Counts are
/// per-result FT_SOURCES, spam-capped at 5 (eMule `AddResultCount`), so this is
/// roughly 200–1000 distinct files depending on how well-sourced they are.
///
/// Two things about this number are deliberate, because getting either wrong is
/// what made a "Global" search stop being global.
///
/// It is a *backstop*, not the thing that normally ends the sweep. The sweep's
/// real limits are the 750 ms send throttle, the post-drain grace period and
/// `udp_search_deadline`; this only exists so a query that is pulling in
/// thousands of sources does not keep working through a 500-entry server list
/// for results nobody will scroll to. At 100 — where it used to sit — it was
/// the *first* limit to fire rather than the last, and it ended the sweep after
/// twenty-odd files.
///
/// And it counts only what the UDP leg itself brought back. It used to be one
/// counter shared with the TCP leg, which is the same bug in a more damaging
/// form: the connected server answers in a single ~200-row batch on a 2 s
/// timer, while UDP leaves at one packet per 750 ms — so the first TCP reply
/// spent the whole budget before three of the other servers had been asked, and
/// `stop_ed2k_udp_search_if_capped` then cleared the rest of the queue. A global
/// search reached two or three of a hundred servers. What the connected server
/// indexes says nothing about what the others do; that is the entire reason the
/// global leg exists.
pub(super) const MAX_UDP_SEARCH_SOURCES: u32 = 1_000;
pub(super) const ED2K_SEARCH_SOURCE_CAP: u32 = 5;

/// `OP_QUERY_MORE_RESULT` pages we will ask the connected server for, on top of
/// the first batch: eMule's `MAX_MORE_SEARCH_REQ` (`Opcodes.h:61`).
pub(super) const MAX_SERVER_MORE_REQUESTS: u8 = 5;

/// How long after a page that flagged more results the next one is asked for.
///
/// eMule asks only when the user presses "More" (`SearchResultsWnd.cpp:1266`),
/// so a server never sees a page requested in the same instant the last one
/// arrived. Asking automatically is ours; doing it at that pace is not.
pub(super) const SERVER_MORE_RESULTS_DELAY: std::time::Duration =
    std::time::Duration::from_secs(5);

/// Whether a server page earns a request for the next one: the server set
/// its "more results" byte (`SearchList.cpp:264-281`), fewer than
/// `MAX_SERVER_MORE_REQUESTS` pages have been asked for
/// (`SearchResultsWnd.cpp:463`), and the search is still under its result cap.
pub(super) fn server_should_ask_for_more(
    server_has_more: bool,
    more_requests_sent: u8,
    under_result_cap: bool,
) -> bool {
    server_has_more && under_result_cap && more_requests_sent < MAX_SERVER_MORE_REQUESTS
}

#[cfg(test)]
mod server_more_results_tests {
    use super::{server_should_ask_for_more, MAX_SERVER_MORE_REQUESTS};

    #[test]
    fn only_a_page_the_server_flagged_earns_another() {
        assert!(server_should_ask_for_more(true, 0, true));
        assert!(!server_should_ask_for_more(false, 0, true), "a full page alone is not a flag");
    }

    #[test]
    fn the_follow_ups_stop_at_emules_cap_and_the_result_ceiling() {
        assert!(server_should_ask_for_more(true, MAX_SERVER_MORE_REQUESTS - 1, true));
        assert!(!server_should_ask_for_more(true, MAX_SERVER_MORE_REQUESTS, true));
        assert!(!server_should_ask_for_more(true, 0, false));
    }
}

/// Whether the UDP global-search leg should be force-completed this tick.
/// True once the post-drain quiet-period grace expires (`server_udp_search_age`
/// exceeds `udp_grace_secs` — this counter resets on every non-empty
/// `SearchResult` batch, letting a genuinely slow server keep contributing)
/// OR once `now` reaches the absolute `udp_search_deadline` set when the leg
/// was queued, whichever comes first. The deadline is what actually bounds a
/// server (or spoofed sender) that keeps trickling results forever.
pub(super) fn udp_search_leg_should_complete(
    server_udp_search_age: u32,
    udp_grace_secs: u64,
    now: i64,
    udp_search_deadline: i64,
) -> bool {
    let grace_expired = u64::from(server_udp_search_age) > udp_grace_secs;
    let hard_deadline_passed = now >= udp_search_deadline;
    grace_expired || hard_deadline_passed
}

/// How many 2-second `server_timer` ticks before the TCP search age expires.
/// Floor 30s (the historic bound); cap 60s so a 600s user timeout does not
/// leave a silent server leg hanging for minutes.
pub(super) fn server_search_age_limit(search_timeout_secs: u64) -> u32 {
    const TICK_SECS: u64 = 2;
    let wait_secs = (search_timeout_secs / 10).clamp(30, 60);
    (wait_secs / TICK_SECS).saturating_sub(1) as u32
}

#[cfg(test)]
mod server_search_age_limit_tests {
    use super::server_search_age_limit;

    #[test]
    fn tcp_age_scales_between_thirty_and_sixty_seconds() {
        // Comparison is `age > limit` on 2s ticks, so 14 → 30s, 29 → 60s.
        assert_eq!(server_search_age_limit(30), 14);
        assert_eq!(server_search_age_limit(300), 14);
        assert_eq!(server_search_age_limit(450), 21);
        assert_eq!(server_search_age_limit(600), 29);
        assert_eq!(server_search_age_limit(10_000), 29);
    }
}

/// Which search expression the connected server is asked first, and which — if
/// any — is queued to follow it.
///
/// A related search has two questions for the one server it can put them to:
/// the keyword query derived from the seed's filename, and eMule's co-share
/// request for the seed hashes. A connection carries one search at a time, so
/// they are sent in sequence; the keyword query leads because it is the half
/// the user can see in the search box. Only when there are no keywords to send
/// at all — a file named `S01E02.mkv` is all marker and no title — does the
/// co-share request carry the whole search.
pub(super) fn server_search_phases(
    keyword_expr: &[u8],
    co_share_expr: Option<Vec<u8>>,
    has_keyword_query: bool,
) -> (Vec<u8>, Option<Vec<u8>>) {
    match co_share_expr {
        Some(co_share) if has_keyword_query => (keyword_expr.to_vec(), Some(co_share)),
        Some(co_share) => (co_share, None),
        None => (keyword_expr.to_vec(), None),
    }
}

#[cfg(test)]
mod server_search_phases_tests {
    use super::server_search_phases;

    const KEYWORD: &[u8] = b"keyword-expr";
    const CO_SHARE: &[u8] = b"co-share-expr";

    /// The bug this guards: a related search on a file with a usable title
    /// asked the connected server *only* the co-share question, so the title
    /// never reached the leg most likely to answer it. Worse where the seed is
    /// a file the user already has — Library and Transfers — because the local
    /// index's one match is the seed, which the plan withholds by design,
    /// leaving the search with nothing to find at all.
    #[test]
    fn keyword_query_leads_and_the_co_share_request_follows_it() {
        let (first, followup) = server_search_phases(KEYWORD, Some(CO_SHARE.to_vec()), true);
        assert_eq!(first, KEYWORD);
        assert_eq!(followup.as_deref(), Some(CO_SHARE));
    }

    #[test]
    fn co_share_request_carries_a_search_that_has_no_keywords() {
        let (first, followup) = server_search_phases(KEYWORD, Some(CO_SHARE.to_vec()), false);
        assert_eq!(first, CO_SHARE);
        assert!(followup.is_none(), "nothing left to ask after it");
    }

    /// No `SRV_TCPFLG_RELATEDSEARCH`, or no valid seed hash: an ordinary
    /// one-phase keyword search, related or not.
    #[test]
    fn without_a_co_share_request_nothing_is_queued() {
        let (first, followup) = server_search_phases(KEYWORD, None, true);
        assert_eq!(first, KEYWORD);
        assert!(followup.is_none());
    }
}

/// Which legs of a search actually get asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SearchLegs {
    /// The connected eD2k server, over its TCP session.
    pub(super) server: bool,
    /// `OP_GLOBSEARCH` to the rest of the server list, over UDP.
    pub(super) udp: bool,
    pub(super) kad: bool,
    pub(super) ember: bool,
}

/// Work out which legs a search runs on.
///
/// `has_keyword_query` is whether a keyword leg has anything at all to send
/// (terms, or filters that stand on their own); `has_keywords` is whether the
/// parsed query left a positive term *the keyword DHTs can look up*, which is
/// what Kad and Ember walk to. A query that is nothing but a server directive
/// (`ed2k::<hash>` / `related::<hash>`) leaves none: the term is an instruction
/// to a server, so its MD4 is a key no publisher has ever written.
///
/// The rule worth naming here: `Server` asks that one connection and nothing
/// else. It is what keeps "Search Related Files" the server-side feature it is
/// in eMule — the co-share request is a question only the connected server can
/// answer, and the keyword half of a related plan is put to that same server
/// rather than fanned out to Kad, the Ember DHT or the rest of the server
/// list.
pub(super) fn search_legs(
    method: SearchMethod,
    has_keyword_query: bool,
    has_keywords: bool,
) -> SearchLegs {
    SearchLegs {
        server: matches!(method, SearchMethod::Global | SearchMethod::Server),
        // `has_keyword_query` is what stops a co-share-only related search
        // here: the search expression is empty in that case, and this leg
        // would queue a keywordless `OP_GLOBSEARCH` to every server in the
        // list. Only the one connected server can answer a co-share request,
        // and it is asked over TCP.
        udp: has_keyword_query && matches!(method, SearchMethod::Global),
        kad: has_keywords && matches!(method, SearchMethod::Global | SearchMethod::Kad),
        // Gated on `has_keywords` for the same reason Kad is: the Ember DHT
        // walks to a keyword hash, so with no lookupable term there is no walk
        // to start. Starting one already required `compute_keyword_hashes` to
        // yield a key, so this only makes the leg honest about it rather than
        // leaving a leg claimed here and quietly abandoned there.
        ember: has_keywords && matches!(method, SearchMethod::Global | SearchMethod::Ember),
    }
}

#[cfg(test)]
mod search_legs_tests {
    use super::{search_legs, SearchLegs, SearchMethod};

    /// eMule's "Search Related Files" is server-side, and this is the gate that
    /// keeps ours the same: a related search is issued as a `Server` search, so
    /// neither half of its plan — not even the keyword query derived from the
    /// seed's name — reaches Kad or the Ember DHT.
    #[test]
    fn server_asks_the_server_and_nothing_else() {
        assert_eq!(
            search_legs(SearchMethod::Server, true, true),
            SearchLegs {
                server: true,
                udp: false,
                kad: false,
                ember: false,
            },
        );
    }

    #[test]
    fn global_asks_every_leg_it_can() {
        assert_eq!(
            search_legs(SearchMethod::Global, true, true),
            SearchLegs {
                server: true,
                udp: true,
                kad: true,
                ember: true,
            },
        );
    }

    #[test]
    fn kad_and_ember_methods_stay_on_their_own_network() {
        assert_eq!(
            search_legs(SearchMethod::Kad, true, true),
            SearchLegs {
                server: false,
                udp: false,
                kad: true,
                ember: false,
            },
        );
        assert_eq!(
            search_legs(SearchMethod::Ember, true, true),
            SearchLegs {
                server: false,
                udp: false,
                kad: false,
                ember: true,
            },
        );
    }

    /// A co-share-only related search: the seed's name yielded no searchable
    /// word, so there is nothing to put on a keyword leg and the hashes go to
    /// the server on their own.
    #[test]
    fn a_search_with_no_keywords_asks_no_keyword_leg() {
        let legs = search_legs(SearchMethod::Global, false, false);
        assert!(!legs.udp, "a keywordless OP_GLOBSEARCH is not a search");
        assert!(!legs.kad);
        assert!(!legs.ember, "the Ember DHT walk needs a keyword hash");
        assert!(legs.server, "the co-share request still goes over TCP");
    }

    /// A query that is only an `ed2k::<hash>` / `related::<hash>` directive:
    /// the servers resolve it from their own index, and the caller reports no
    /// DHT-lookupable keyword so neither keyword DHT is sent after a key that
    /// was never published.
    #[test]
    fn a_server_directive_query_asks_no_dht_leg() {
        let legs = search_legs(SearchMethod::Global, true, false);
        assert!(legs.server, "the directive goes to the connected server");
        assert!(legs.udp, "the rest of the server list can resolve it too");
        assert!(
            !legs.kad,
            "the MD4 of the directive text is not a published key"
        );
        assert!(!legs.ember);
    }
}

/// Contribute one ed2k result's sources toward the running ed2k totals — the
/// diagnostic `ed2k_found_sources` and, for a UDP reply, the sweep's own
/// [`MAX_UDP_SEARCH_SOURCES`] backstop (eMule spam-caps each result at 5).
pub(super) fn ed2k_result_source_contribution(availability: u32) -> u32 {
    availability.clamp(1, ED2K_SEARCH_SOURCE_CAP)
}

/// Hashes already shared or downloading — eMule `AddResultCount` skips these
/// when updating the search stop counter (`sharedfiles` / `downloadqueue`
/// `GetFileByID`). Results are still shown; only the cap counter ignores them.
pub(super) fn owned_or_downloading_search_hashes(
    hashes: impl IntoIterator<Item = impl AsRef<str>>,
    local_index: &LocalIndex,
    transfer_manager: &TransferManager,
    pending_downloads: &HashMap<String, PendingDownload>,
) -> HashSet<String> {
    let mut owned = HashSet::new();
    for hash in hashes {
        let hash = hash.as_ref();
        if hash.is_empty() || owned.contains(hash) {
            continue;
        }
        if local_index.get_by_hash(hash).is_some()
            || transfer_manager.has_pending_for_hash(hash)
            || pending_downloads.values().any(|pd| pd.file_hash == hash)
        {
            owned.insert(hash.to_string());
        }
    }
    owned
}

/// Per-file state one search keeps, keyed by hash and size.
///
/// A hash is public, so a reply can pair a real one with any size it likes;
/// here, as in the merge (`search::merge::merge_search_vecs`), each size is a
/// file of its own, so a row with a made-up size neither borrows the real
/// file's counts nor adds to them. A row of size 0 says nothing about the size
/// and joins the first sized entry for its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PerFile<V> {
    entries: HashMap<(String, u64), V>,
    first_size: HashMap<String, u64>,
}

impl<V> Default for PerFile<V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            first_size: HashMap::new(),
        }
    }
}

impl<V: Default> PerFile<V> {
    fn key(&self, hash: &str, size: u64) -> (String, u64) {
        let size = match size {
            0 => self.first_size.get(hash).copied().unwrap_or(0),
            size => size,
        };
        (hash.to_string(), size)
    }

    pub(super) fn get(&self, hash: &str, size: u64) -> Option<&V> {
        self.entries.get(&self.key(hash, size))
    }

    /// Files tracked.
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.values()
    }

    /// The entry for a file and whether it was already there, created unless
    /// `cap` files are already tracked.
    fn tracked_mut(&mut self, hash: &str, size: u64, cap: usize) -> Option<(&mut V, bool)> {
        if size != 0 && !self.first_size.contains_key(hash) {
            // An entry kept for the hash before any size was known is this
            // file's: the first sized row is the one an unknown size joins.
            if let Some(unsized_entry) = self.entries.remove(&(hash.to_string(), 0)) {
                self.entries.insert((hash.to_string(), size), unsized_entry);
            }
            if self.entries.len() < cap || self.entries.contains_key(&(hash.to_string(), size)) {
                self.first_size.insert(hash.to_string(), size);
            }
        }
        let key = self.key(hash, size);
        let existed = self.entries.contains_key(&key);
        if !existed && self.entries.len() >= cap {
            return None;
        }
        Some((self.entries.entry(key).or_default(), existed))
    }
}

/// Names one file is kept being given by, each network or server once.
const MAX_NAME_VOTES: usize = 32;

/// What a file on screen is called, by whom. The first answer names the row, so
/// one quick with a misleading name kept it whatever everyone after it said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct NameVotes {
    /// The name on screen, once the row is.
    shown: Option<String>,
    /// Another took the first one's place.
    renamed: bool,
    votes: Vec<(String, String)>,
}

impl NameVotes {
    fn count(&self, name: &str) -> usize {
        self.votes.iter().filter(|(_, voted)| voted == name).count()
    }

    /// `giver` calls the file `name`: its first word on it is the one counted.
    fn vote(&mut self, giver: &str, name: &str) {
        if name.is_empty()
            || self.votes.len() >= MAX_NAME_VOTES
            || self.votes.iter().any(|(voter, _)| voter == giver)
        {
            return;
        }
        self.votes.push((giver.to_string(), name.to_string()));
        let Some(shown) = self.shown.as_deref() else {
            return;
        };
        let given = self.count(name);
        if name != shown && given >= 2 && given > self.count(shown) {
            self.shown = Some(name.to_string());
            self.renamed = true;
        }
    }

    /// What a row about to be shown as `name` is called by more: its earlier
    /// answers can have been held back by the filters.
    fn better_than(&self, name: &str) -> Option<&str> {
        let own = self.count(name);
        self.votes
            .iter()
            .map(|(_, voted)| (self.count(voted), voted.as_str()))
            .filter(|&(given, voted)| voted != name && given >= 2 && given > own)
            .max_by_key(|&(given, _)| given)
            .map(|(_, voted)| voted)
    }

    /// Whether the row on screen should now be called `name`.
    fn elected(&self, name: &str) -> bool {
        self.renamed && self.shown.as_deref() == Some(name)
    }
}

/// One file's ed2k source count across the servers that reported it.
///
/// The UDP sweep asks each of the other servers once, so their counts add up.
/// The connected server is one server, and its "More" pages re-list what it
/// already said, so it counts with the largest figure it gave. The file's
/// total is both together.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ed2kSourceCount {
    udp: u32,
    tcp: u32,
}

impl Ed2kSourceCount {
    fn note(&mut self, incoming: u32, from_udp: bool) {
        let incoming = crate::search::merge::clamp_source_count(incoming);
        if from_udp {
            self.udp = crate::search::merge::clamp_source_count(self.udp.saturating_add(incoming));
        } else {
            self.tcp = self.tcp.max(incoming);
        }
    }

    pub(super) fn total(self) -> u32 {
        crate::search::merge::clamp_source_count(self.udp.saturating_add(self.tcp))
    }
}

/// The running ed2k totals for one file: its sources and, on the same rule
/// because eMule's `AddCompleteSources` is `AddSources` with a different tag,
/// its complete sources.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Ed2kNotedSources {
    pub(super) sources: Ed2kSourceCount,
    pub(super) complete: Ed2kSourceCount,
}

fn is_udp_server_row(r: &SearchResult) -> bool {
    crate::search::merge::is_ed2k_network_origin(&r.result_origin)
        && r.result_origin
            .split('·')
            .any(|p| p.trim() == crate::search::merge::ORIGIN_SERVER_UDP)
}

/// Record ed2k (TCP/UDP) result availability toward the global-search cap
/// (see [`Ed2kSourceCount`] for how the servers' counts combine). Only the
/// spam-capped contribution *delta* is added to `ed2k_found_sources`.
///
/// `skip_hashes` are shared/downloading files (eMule `AddResultCount`): their
/// availability is still tracked for UI resights, but they do not advance the
/// stop counter.
pub(super) fn note_ed2k_search_results(
    active: &mut ActiveSearchRequest,
    results: &[SearchResult],
    skip_hashes: &HashSet<String>,
) -> bool {
    for r in results {
        let from_udp = is_udp_server_row(r);
        if r.file.hash.is_empty() {
            let contribution = ed2k_result_source_contribution(r.availability);
            active.ed2k_found_sources = active.ed2k_found_sources.saturating_add(contribution);
            if from_udp {
                active.udp_found_sources = active.udp_found_sources.saturating_add(contribution);
            }
            continue;
        }
        let skip_count = skip_hashes.contains(&r.file.hash);
        // Bounded exactly as `streamed_hashes` and `dht_noted_availability`
        // are, and for the reason they are: a global sweep of every server in
        // the list can answer with far more distinct files than any user will
        // look at. A file already being tracked keeps accumulating; a new one
        // past the cap simply goes untracked and carries its own slice, which
        // beats abandoning the totals outright.
        //
        // Untracked files must not advance the stop counters either. With no
        // stored previous value, the old contribution is 0 on *every*
        // sighting, so a past-the-cap file re-listed by each server in a
        // global sweep would add its whole slice again each time instead of a
        // delta, inflating `udp_found_sources` against `MAX_UDP_SEARCH_SOURCES`
        // and ending the sweep early. Past 20,000 distinct files the sweep's
        // other bounds govern, and erring toward running the full course
        // loses nothing.
        let Some((noted, existed)) = active.ed2k_noted_sources.tracked_mut(
            &r.file.hash,
            r.file.size,
            MAX_STREAMED_HASHES_SOFT_CAP,
        ) else {
            continue;
        };
        let old_contrib = if existed {
            ed2k_result_source_contribution(noted.sources.total())
        } else {
            0
        };
        noted.sources.note(r.availability, from_udp);
        // Complete sources deliberately do not feed `ed2k_found_sources`: the
        // result cap counts sources, and a complete source has already been
        // counted as one.
        noted.complete.note(r.file.complete_sources, from_udp);
        let new_contrib = ed2k_result_source_contribution(noted.sources.total());
        if !skip_count && new_contrib > old_contrib {
            let delta = new_contrib - old_contrib;
            active.ed2k_found_sources = active.ed2k_found_sources.saturating_add(delta);
            // Only a UDP reply advances the sweep's own backstop.
            if from_udp {
                active.udp_found_sources = active.udp_found_sources.saturating_add(delta);
            }
        }
    }
    active.udp_found_sources > MAX_UDP_SEARCH_SOURCES
}

/// Distinct sizes `streamed_hashes` keeps for one hash. A hash already shown
/// under this many sizes is being claimed for files it is not; a row giving it
/// yet another size is held back until someone else gives the same one (see
/// [`dedup_streamed_batch`]). Four made-up sizes arriving first used to keep the
/// real one out for good.
pub(super) const MAX_STREAMED_SIZES_PER_HASH: usize = 4;

/// Sizes one hash can reach that way.
pub(super) const MAX_CONFIRMED_SIZES_PER_HASH: usize = 8;

/// Sizes held back for one hash, waiting to be given again; the newest stay.
const MAX_REFUSED_SIZES_PER_HASH: usize = 16;

/// Mark hashes as streamed only after a row was actually accepted/emitted
/// (so a type-filter miss does not permanently block later Kad sightings).
pub(super) fn mark_streamed_hashes(active: &mut ActiveSearchRequest, results: &[SearchResult]) {
    for r in results {
        if r.file.hash.is_empty() {
            continue;
        }
        if let Some((names, _)) =
            active.name_votes.tracked_mut(&r.file.hash, r.file.size, MAX_STREAMED_HASHES_SOFT_CAP)
        {
            names.shown.get_or_insert_with(|| r.file.name.clone());
        }
        if active.streamed_hashes.len() >= MAX_STREAMED_HASHES_SOFT_CAP
            && !active.streamed_hashes.contains_key(&r.file.hash)
        {
            continue;
        }
        let sizes = active.streamed_hashes.entry(r.file.hash.clone()).or_default();
        if sizes.len() < MAX_CONFIRMED_SIZES_PER_HASH && !sizes.contains(&r.file.size) {
            sizes.push(r.file.size);
        }
    }
}

/// Running per-file source totals for the DHT legs of one search.
///
/// Kept apart from `ed2k_noted_sources`, and from each other, because the
/// rule for combining counts is per-leg: inside a leg the answers add up (each
/// KAD node and each Ember publisher is a separate claim on a separate file),
/// while across legs the biggest wins — a file on both the server and KAD is
/// one swarm being counted twice, not twice the sources. Since the UI merges a
/// row's counts by taking the max, holding the legs separately here is what
/// keeps that cross-leg max from quietly becoming a sum.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct DhtNotedAvailability {
    pub(super) kad: u32,
    pub(super) ember: u32,
}

/// How a DHT batch's counts relate to what its leg has already reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DhtBatchKind {
    /// Records the leg has not handed over before — the cursor-advanced tail
    /// slice KAD's streaming path sends. KAD's swarm estimates raise the total
    /// to the larger.
    Incremental,
    /// A rebuild over every record the walk has gathered: every Ember batch,
    /// streamed or closing, and KAD's closing batch. It *is* the total, so it
    /// replaces Ember's count and raises KAD's — folding it in as an increment
    /// would double every count.
    Cumulative,
}

/// Fold a DHT batch into the request's running per-file totals for that leg,
/// and put the total on each row.
///
/// KAD converts only the records it has not converted before, so a KAD batch
/// counts that slice alone; Ember rebuilds every batch over everything its
/// walk has gathered, so an Ember batch is already the file's total. The UI
/// merges counts by max, so these per-leg totals are what keep a row's count
/// from being the largest single slice (see the body for why KAD slices do
/// not add).
pub(super) fn note_dht_availability(
    active: &mut ActiveSearchRequest,
    results: &mut [SearchResult],
    kind: DhtBatchKind,
) {
    for r in results {
        if r.file.hash.is_empty() {
            continue;
        }
        // Bounded the way `streamed_hashes` is: at the cap, files already being
        // tracked keep accumulating and a new one simply goes untracked, which
        // beats abandoning the totals for the rest of the search.
        let Some((noted, _)) = active.dht_noted_availability.tracked_mut(
            &r.file.hash,
            r.file.size,
            MAX_STREAMED_HASHES_SOFT_CAP,
        ) else {
            continue;
        };
        // A KAD count is a swarm estimate — the largest `TAG_SOURCES`, or the
        // publisher addresses seen — and every keyword entry sits on about ten
        // nodes, so the same publishers come back in slice after slice. Adding
        // slices counted them once per responder, and the UI's max-merge kept
        // the overshoot even after the closing rebuild got it right; within a
        // batch `convert_search_results` already takes the max for this reason.
        // An Ember batch is a rebuild over everything its walk gathered, so it
        // replaces the running count, upwards or down.
        let (slot, additive) = match r.result_origin.as_str() {
            crate::search::merge::ORIGIN_KAD => (&mut noted.kad, false),
            crate::search::merge::ORIGIN_EMBER => (&mut noted.ember, true),
            // Anything else is a server row (handled by the ed2k total) or an
            // already-merged origin, which no streamed batch carries.
            _ => continue,
        };
        *slot = match kind {
            DhtBatchKind::Incremental if additive => slot.saturating_add(r.availability),
            DhtBatchKind::Cumulative if additive => r.availability,
            DhtBatchKind::Incremental | DhtBatchKind::Cumulative => (*slot).max(r.availability),
        }
        .min(MAX_KAD_AVAILABILITY);
        r.availability = r.availability.max(*slot);
    }
}

/// Fold ed2k re-sights into the request's running per-file totals and put that
/// **absolute** total on each row, which is what the UI's max-merge has to land
/// on for a row to end up showing the sum of every server that answered.
///
/// Runs before the client-constraint filter, because a re-sight is an increment
/// to a row that is already on screen — it only exists for a hash in
/// `streamed_hashes`, which nothing enters until it has been emitted. Filtering
/// it first compared "Min sources" against one server's slice instead of the
/// file's count: a second server answering with 4 sources for a row already
/// showing 25 was discarded under a minimum of 10, and its 4 left the total for
/// good. Now the filter sees the summed count, so a displayed row's own number
/// is what decides, and it can no longer drop its own increments.
pub(super) fn note_ed2k_resight_availability(
    active: &mut ActiveSearchRequest,
    updates: &mut [SearchResult],
    skip_hashes: &HashSet<String>,
) {
    for r in updates {
        if crate::search::merge::is_ed2k_network_origin(&r.result_origin) {
            let _ = note_ed2k_search_results(active, std::slice::from_ref(r), skip_hashes);
            if let Some(noted) = active.ed2k_noted_sources.get(&r.file.hash, r.file.size) {
                r.availability = noted.sources.total();
                r.file.complete_sources = noted.complete.total();
            }
        }
    }
}

/// Fold a batch of new ed2k rows into the running per-file totals and put each
/// file's total on its row, before [`enrich_and_emit_search_results`] filters
/// them.
///
/// "Min sources" is a question about the file, not about one server's reply: a
/// file two servers each report with 6 sources meets a minimum of 10. A row the
/// filters will drop still has its sources remembered, but it does not advance
/// the stop counters: it is not a result the user is shown. The counters
/// follow [`note_ed2k_search_results`] otherwise, which still takes the rows
/// that are already on screen.
pub(super) fn note_ed2k_batch_availability(
    active: &mut ActiveSearchRequest,
    results: &mut [SearchResult],
    skip_hashes: &HashSet<String>,
) {
    // Files this batch has charged to the counters. With the files already on
    // screen they are the ones whose stored total was counted; any other
    // stored total is sources held back from rows the filters dropped.
    let mut charged: HashSet<(String, u64)> = HashSet::new();
    for r in results.iter_mut() {
        if !crate::search::merge::is_ed2k_network_origin(&r.result_origin) {
            continue;
        }
        let from_udp = is_udp_server_row(r);
        let (prev, tracked) = if r.file.hash.is_empty() {
            (None, false)
        } else {
            match active.ed2k_noted_sources.tracked_mut(
                &r.file.hash,
                r.file.size,
                MAX_STREAMED_HASHES_SOFT_CAP,
            ) {
                Some((noted, existed)) => {
                    let prev = existed.then(|| noted.sources.total());
                    noted.sources.note(r.availability, from_udp);
                    noted.complete.note(r.file.complete_sources, from_udp);
                    r.availability = noted.sources.total();
                    r.file.complete_sources = noted.complete.total();
                    (prev, true)
                }
                None => (None, false),
            }
        };
        if !tracked {
            r.availability = crate::search::merge::clamp_source_count(r.availability);
            r.file.complete_sources =
                crate::search::merge::clamp_source_count(r.file.complete_sources);
        }
        let accepted = crate::search::merge::result_matches_client_filters(
            r,
            active.file_type_filter.as_deref(),
            active.min_size,
            active.max_size,
            active.file_extension.as_deref(),
            active.min_availability,
        );
        let hash = r.file.hash.as_str();
        if accepted && !skip_hashes.contains(hash) && (hash.is_empty() || tracked) {
            let file = active.ed2k_noted_sources.key(hash, r.file.size);
            let counted_before =
                active.already_streamed(hash, r.file.size) || charged.contains(&file);
            let old_contrib = match prev {
                Some(p) if counted_before => ed2k_result_source_contribution(p),
                _ => 0,
            };
            let delta = ed2k_result_source_contribution(r.availability).saturating_sub(old_contrib);
            active.ed2k_found_sources = active.ed2k_found_sources.saturating_add(delta);
            if from_udp {
                active.udp_found_sources = active.udp_found_sources.saturating_add(delta);
            }
            if !hash.is_empty() {
                charged.insert(file);
            }
        }
    }
}

/// Emit already-seen-hash updates without spam re-scoring. Ed2k rows update
/// the cap map and carry **absolute** summed/max availability for the UI
/// (frontend takes max). Kad rows only refresh availability/sources/origin.
pub(super) fn emit_search_resight_updates(
    app_handle: &crate::host::AppHandle,
    request_id: u64,
    mut updates: Vec<SearchResult>,
    active: &mut ActiveSearchRequest,
    skip_hashes: &HashSet<String>,
) {
    if updates.is_empty() {
        return;
    }
    note_ed2k_resight_availability(active, &mut updates, skip_hashes);
    let mut updates = filter_results_by_client_constraints(updates, active);
    if updates.is_empty() {
        return;
    }
    let renamed: Vec<usize> = (0..updates.len())
        .filter(|&i| {
            let file = &updates[i].file;
            active.name_votes.get(&file.hash, file.size).is_some_and(|names| names.elected(&file.name))
        })
        .collect();
    for &i in &renamed {
        let inferred = crate::search::index::infer_file_type(&updates[i].file.extension);
        if !inferred.is_empty() {
            updates[i].file_type = inferred;
        }
        updates[i].clean_name =
            crate::search::cleanup::cleanup_filename(&updates[i].file.name, &active.cleanup_strings);
    }
    let _ = app_handle.emit(
        "search-results",
        SearchResultsEvent {
            request_id,
            results: &updates,
            renamed,
        },
    );
}

pub(super) fn stop_ed2k_udp_search_if_capped(state: &mut NetworkState, app_handle: &crate::host::AppHandle) {
    let Some(active) = state.active_search_request.as_mut() else {
        return;
    };
    if !active.udp_pending {
        return;
    }
    if active.udp_found_sources <= MAX_UDP_SEARCH_SOURCES {
        return;
    }
    let request_id = active.request_id;
    active.udp_pending = false;
    state.server_udp_search_age = 0;
    state.udp_search_queue.clear();
    debug!(
        "Stopping ed2k UDP global sweep: it has returned {} summed sources (backstop {})",
        active.udp_found_sources, MAX_UDP_SEARCH_SOURCES
    );
    maybe_finish_active_search(state, app_handle, request_id);
}

/// One KAD walk of a search. An `OR` can have several, one per side
/// ([`kad_lookup_keywords`]); see [`settle_kad_walk`] for how they end.
pub(super) struct PendingKeywordSearch {
    /// The search's reply, held by one of its walks.
    pub(super) tx: Option<oneshot::Sender<Vec<SearchResult>>>,
    pub(super) local_results: Vec<SearchResult>,
    /// Positive (non-negated) keywords, used for spam scoring of streamed
    /// results. The full boolean tree lives in `query_expr`.
    pub(super) keywords: Vec<String>,
    /// Parsed boolean query tree. Drives local re-filtering of Kad results
    /// (which are looked up by a single keyword hash, so the responding node
    /// can only partially apply OR/NOT branches it doesn't store).
    pub(super) query_expr: crate::search::query::QueryExpr,
    pub(super) request_id: u64,
    pub(super) last_streamed_count: usize,
    /// When rows last went out (or the search started), so a trickle that
    /// never reaches a full batch is still flushed before the walk ends.
    pub(super) last_streamed_at: std::time::Instant,
    pub(super) file_type_filter: Option<String>,
}

/// The KAD walk that held `tx` and found `rows` is over and off
/// `pending_keyword_searches`. While the search has another, that one takes both
/// over; the last to end answers for all of them and ends the KAD leg.
pub(super) fn settle_kad_walk(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    request_id: u64,
    tx: Option<oneshot::Sender<Vec<SearchResult>>>,
    rows: Vec<SearchResult>,
) {
    if let Some(other) = state
        .pending_keyword_searches
        .values_mut()
        .find(|pending| pending.request_id == request_id)
    {
        other.local_results.extend(rows);
        other.tx = other.tx.take().or(tx);
        return;
    }
    if let Some(tx) = tx {
        let _ = tx.send(rows);
    }
    if let Some(active) = state.active_search_request.as_mut() {
        if active.request_id == request_id {
            active.kad_pending = false;
        }
    }
    maybe_finish_active_search(state, app_handle, request_id);
}

pub(super) struct PendingServerSearch {
    pub(super) tx: Option<oneshot::Sender<Vec<SearchResult>>>,
    pub(super) results: Vec<SearchResult>,
    pub(super) request_id: u64,
    /// The server has answered this search at least once, so a request still
    /// waiting (a More page, the co-share half of a related search) going
    /// unanswered is not the server failing to answer it.
    pub(super) answered: bool,
}

#[derive(Clone)]
pub(super) struct ActiveSearchRequest {
    pub(super) request_id: u64,
    pub(super) server_pending: bool,
    pub(super) kad_pending: bool,
    pub(super) udp_pending: bool,
    /// True while an Ember DHT keyword `FIND_VALUE` for this request is in
    /// flight (slice 10). Like the other `*_pending` flags it gates
    /// `search-complete`; cleared when the Ember results are emitted or the
    /// lookup expires.
    pub(super) ember_pending: bool,
    /// Whether each keyword DHT leg was actually started for this request, as
    /// opposed to merely permitted by the search method.
    ///
    /// The `*_pending` flags cannot answer this at completion, because by then
    /// both are false whether the leg ran and finished or never ran at all.
    /// Only a request where both ran can say anything about their relative
    /// recall — see `note_dht_recall_sample`.
    pub(super) kad_ran: bool,
    /// The most nodes and results its KAD walks have reported together.
    pub(super) kad_progress: (usize, usize),
    pub(super) ember_ran: bool,
    /// Absolute unix timestamp after which the UDP global-search leg is
    /// force-completed regardless of `server_udp_search_age`. That age
    /// counter resets to 0 every time a non-empty `SearchResult` batch
    /// arrives (see the `ServerUdpResponse::SearchResult` handler) so a
    /// straggler server can still contribute — intentional — but without
    /// an absolute ceiling a server that keeps trickling results
    /// indefinitely would keep `udp_pending`, and so the whole search's
    /// `search-complete` event, alive forever. Only meaningful while
    /// `udp_pending` is true; see `UDP_SEARCH_HARD_DEADLINE_BUFFER_SECS`.
    pub(super) udp_search_deadline: i64,
    /// IPv4s we successfully sent an `OP_GLOBSEARCHREQ*` to for this
    /// request (eMule `SentUDPRequestNotification`). UDP search replies
    /// from any other IP are ignored as unsolicited / late.
    pub(super) udp_search_sent_ips: HashSet<Ipv4Addr>,
    /// Running sum of ed2k (TCP/UDP) result availability (eMule
    /// `m_foundSourcesCount`). Diagnostic only — no leg stops on it. Kept
    /// because it is the one number that says how much the ed2k side of a
    /// search actually found.
    pub(super) ed2k_found_sources: u32,
    /// The part of `ed2k_found_sources` that the UDP global sweep brought in,
    /// which is what that sweep's backstop ([`MAX_UDP_SEARCH_SOURCES`]) reads.
    /// Held separately so the connected server's TCP reply cannot spend it.
    pub(super) udp_found_sources: u32,
    /// Per-file running ed2k totals of sources and complete sources, so a later
    /// UDP/TCP re-sight only adds the spam-capped contribution delta to
    /// `ed2k_found_sources` (eMule `UpdateResultCount`).
    ///
    /// Needed apart from the merge in `search::merge` because a streamed
    /// re-sight carries one server's slice and the row has to be emitted with
    /// the file's absolute total: the frontend merges batches by max, so
    /// without this a row kept whichever single server answered with the most.
    pub(super) ed2k_noted_sources: PerFile<Ed2kNotedSources>,
    /// The same running per-file total for the DHT legs; see
    /// [`DhtNotedAvailability`] for why theirs is kept apart from the ed2k one.
    pub(super) dht_noted_availability: PerFile<DhtNotedAvailability>,
    /// What each network and server calls the files found.
    pub(super) name_votes: PerFile<NameVotes>,
    /// The user's filename cleanups, for a row renamed by those.
    pub(super) cleanup_strings: Vec<String>,
    pub(super) file_type_filter: Option<String>,
    pub(super) min_size: Option<u64>,
    pub(super) max_size: Option<u64>,
    pub(super) file_extension: Option<String>,
    pub(super) min_availability: Option<u32>,
    /// Keywords extracted from the original query, used by the spam-filter
    /// scorer when streamed results arrive from the network event loop.
    /// Empty for a search with no positive keyword (filter-only, or a related
    /// search's co-share request), whose streamed rows are scored without any.
    pub(super) keywords: Vec<String>,
    /// The words every server reply row should share one of, as
    /// `SearchTicket::match_terms` holds the TCP leg's replies to them. A UDP
    /// reply is only matched to a search by the server it came from, so a
    /// slow answer to the previous search from a server this one also asked
    /// would otherwise land in this tab. Empty accepts every row.
    pub(super) reply_match_terms: Vec<String>,
    /// The query, when it has words too short for a server to be asked for:
    /// its rows are held to those here (`QueryExpr::short_words_allow`). KAD and
    /// Ember rows are held to the whole query as they are read.
    pub(super) short_words: Option<crate::search::query::QueryExpr>,
    /// Source IP of the connected eD2k server at request-start time. Used to
    /// tell whether Search More can still page the same server. The TCP leg
    /// hands it to [`enrich_and_emit_search_results`], which does not score or
    /// stamp TCP rows with it: server reputation only applies to UDP
    /// global-search rows, keyed by the UDP server that answered.
    pub(super) server_ip: Option<String>,
    pub(super) server_result_count: usize,
    /// File hashes already forwarded to the UI for this request, across
    /// *all* origins (KAD tail-slice batches, UDP global-search per-server
    /// batches, TCP server "more results" pages). Each streaming call site
    /// only sees its own small batch, so without this a popular file
    /// re-announced later by a different KAD node / different eD2K server
    /// gets spam-scored a second time by `BatchSpamContext::analyze`'s
    /// batch-local heuristics — `is_spam` can flip false→true (never back,
    /// since the frontend merges with OR) well after the row was already
    /// shown, making it vanish under "hide spam" and look like the same
    /// file flickering. Once a hash has been streamed, every further sighting
    /// of it — Kad, Ember and ed2k (Server/UDP) alike — is returned separately
    /// as a lightweight availability/origin update instead of a second row (no
    /// spam re-score), which is what lets the UI sum sources like eMule and
    /// show one row carrying every network that has the file.
    /// Bounded well below `MAX_STREAMED_HASHES_SOFT_CAP` in practice since
    /// KAD/TCP/UDP each cap their own result counts, but a hard cap keeps
    /// a pathological all-servers global search from growing this
    /// unboundedly for the lifetime of one search.
    ///
    /// Each hash maps to the sizes it was streamed with, up to
    /// [`MAX_STREAMED_SIZES_PER_HASH`]: a row claiming another size is a
    /// different file as far as the UI's merge is concerned, so it is scored
    /// as a new row rather than passed as a re-sight, and a later row of any
    /// of those sizes is a re-sight of its own row.
    pub(super) streamed_hashes: std::collections::HashMap<String, Vec<u64>>,
    /// Further sizes given for a hash already at its cap, each once with who
    /// gave it first (network and server). No more hashes than
    /// `streamed_hashes` may hold.
    pub(super) refused_sizes: std::collections::HashMap<String, Vec<(u64, String)>>,
    /// Hashes never to forward to the UI for this request. Set only by a
    /// related search, to the seed files it was started from: a co-share
    /// request and a title probe both return the seed itself, and listing the
    /// file you just right-clicked as one of its own related files is noise.
    /// Kept separate from `streamed_hashes` so these are dropped outright
    /// rather than being reported back as availability re-sights.
    pub(super) exclude_hashes: std::collections::HashSet<String>,
    /// Cross-packet spam batch context for this search (same-name/many-hashes
    /// across UDP/Kad/server pages, not only inside one emit).
    pub(super) batch_spam: crate::search::spam::BatchSpamContext,
    /// The expression the UDP global leg sent, kept so Search More can put the
    /// same question to the servers this search did not reach. Empty when the
    /// search had no UDP leg, which is also what keeps Search More from adding
    /// one.
    pub(super) udp_search_expr: Vec<u8>,
    /// The same question for a server that cannot read a 64-bit size: the
    /// limit cut to 32 bits, which leaves out nothing it can index. `None` when
    /// the search sends no 64-bit size, or wants only files past 4 GiB.
    pub(super) udp_search_expr_32: Option<Vec<u8>>,
    /// The connected server ended this search's leg while still flagging more
    /// results — the page cap or the result cap stopped it, not the server —
    /// so Search More can ask it for further pages.
    pub(super) server_has_more: bool,
    /// Running as a Search More. Stop sets such a request aside instead of
    /// dropping it: the page keeps its id, since no `search_files` answer is
    /// left to discard, and can ask the servers it has not reached yet.
    pub(super) continued: bool,
}

impl ActiveSearchRequest {
    /// A request with no leg started, no filters and nothing seen yet.
    pub(super) fn new(request_id: u64) -> Self {
        Self {
            request_id,
            server_pending: false,
            kad_pending: false,
            udp_pending: false,
            ember_pending: false,
            kad_ran: false,
            kad_progress: (0, 0),
            ember_ran: false,
            udp_search_deadline: 0,
            udp_search_sent_ips: HashSet::new(),
            ed2k_found_sources: 0,
            udp_found_sources: 0,
            ed2k_noted_sources: PerFile::default(),
            dht_noted_availability: PerFile::default(),
            name_votes: PerFile::default(),
            cleanup_strings: Vec::new(),
            file_type_filter: None,
            min_size: None,
            max_size: None,
            file_extension: None,
            min_availability: None,
            keywords: Vec::new(),
            reply_match_terms: Vec::new(),
            short_words: None,
            server_ip: None,
            server_result_count: 0,
            streamed_hashes: HashMap::new(),
            refused_sizes: HashMap::new(),
            exclude_hashes: HashSet::new(),
            batch_spam: crate::search::spam::BatchSpamContext::default(),
            udp_search_expr: Vec::new(),
            udp_search_expr_32: None,
            server_has_more: false,
            continued: false,
        }
    }

    /// Whether a row for `hash` at `size` re-sights a row already on screen:
    /// one streamed at that size, or any row of the hash when one of the two
    /// sizes is unknown and the other is the only one there is (the merge
    /// joins an unknown size to the first sized row).
    pub(super) fn already_streamed(&self, hash: &str, size: u64) -> bool {
        !hash.is_empty()
            && self.streamed_hashes.get(hash).is_some_and(|sizes| {
                size == 0 || sizes.contains(&size) || sizes.as_slice() == [0]
            })
    }

    /// Whether a server reply row named `name` can answer this search (see
    /// `reply_match_terms`).
    pub(super) fn reply_row_matches(&self, name: &str) -> bool {
        crate::search::query::name_contains_any_term(name, &self.reply_match_terms)
    }

    /// Whether a server row for `hash` named `name` has the short words of the
    /// query, and none it leaves out (see `short_words`). A file already on
    /// screen stays there, and another name for it only adds to its row.
    pub(super) fn short_words_allow(&self, hash: &str, name: &str) -> bool {
        self.short_words.as_ref().is_none_or(|query| {
            self.streamed_hashes.contains_key(hash) || query.short_words_allow(name)
        })
    }

    /// The file's running ed2k source total, if it has one.
    #[cfg(test)]
    pub(super) fn ed2k_noted_total(&self, hash: &str, size: u64) -> Option<u32> {
        self.ed2k_noted_sources.get(hash, size).map(|n| n.sources.total())
    }

    /// The file's running ed2k complete-source total, if it has one.
    #[cfg(test)]
    pub(super) fn ed2k_noted_complete_total(&self, hash: &str, size: u64) -> Option<u32> {
        self.ed2k_noted_sources.get(hash, size).map(|n| n.complete.total())
    }
}

/// What Search More found to do for a finished search: how many servers it
/// asked that the search had not reached, and whether it asked the connected
/// server for further pages. `started` is false when there was nothing left,
/// or, with `not_connected`, when what is left has to wait for a server.
#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct SearchMoreOutcome {
    pub started: bool,
    pub not_connected: bool,
    pub servers: u32,
    pub server_pages: bool,
}

/// Global-search packets for the servers in the list that `request` has not
/// asked: never sent one, or queued and dropped when the sweep stopped early
/// (its source backstop, its deadline, or the queue cap). A server that was
/// asked and stayed silent is not asked again.
pub(super) fn unasked_udp_search_packets(
    state: &NetworkState,
    request: &ActiveSearchRequest,
) -> Vec<(Vec<u8>, std::net::SocketAddr)> {
    if request.udp_search_expr.is_empty() {
        return Vec::new();
    }
    // The connected server had the search over its own connection, unless there
    // was none yet when it began.
    let asked_the_connected = request.server_ip.is_some();
    udp_search_packets(state, &request.udp_search_expr, request.udp_search_expr_32.as_deref(), asked_the_connected)
        .into_iter()
        .filter(|(_, addr)| match addr.ip() {
            // Nor the server the search ran on, which is in the list like any
            // other once it is no longer the connected one.
            std::net::IpAddr::V4(ip) => {
                !request.udp_search_sent_ips.contains(&ip)
                    && request.server_ip.as_deref() != Some(ip.to_string().as_str())
            }
            std::net::IpAddr::V6(_) => false,
        })
        .take(MAX_UDP_SEARCH_QUEUE)
        .collect()
}

/// A global-search packet for every eligible server in the list, starting
/// after the one the last sweep reached, so its caps (the queue, the source
/// backstop, the deadline) do not spend every sweep on the top of the list.
///
/// A server that cannot read a 64-bit size gets `expr_32`: eMule skips it,
/// but it cannot index a file past 4 GiB, so a limit cut to 32 bits leaves out
/// nothing it holds — and a server whose flags are not known yet is one.
///
/// The connected server is left out with `skip_connected`.
pub(super) fn udp_search_packets(
    state: &NetworkState,
    expr: &[u8],
    expr_32: Option<&[u8]>,
    skip_connected: bool,
) -> Vec<(Vec<u8>, std::net::SocketAddr)> {
    let uses_64bit = kad::messages::search_expression_uses_64bit(expr);
    let connected_addr = state.server_addr.filter(|_| skip_connected);
    let mut packets: Vec<(Vec<u8>, std::net::SocketAddr)> = state
        .server_list
        .servers()
        .iter()
        .filter(|server| is_eligible_udp_server(server, connected_addr))
        .filter_map(|server| {
            let large = server.udp_flags & ed2k::server_udp::SRV_UDPFLG_LARGEFILES != 0;
            if uses_64bit && !large {
                ServerUdpSocket::build_global_search_packet(server, expr_32?, false)
            } else {
                ServerUdpSocket::build_global_search_packet(server, expr, uses_64bit)
            }
        })
        .collect();
    if let Some(at) = state
        .udp_sweep_last_sent
        .and_then(|last| packets.iter().position(|(_, addr)| *addr == last))
    {
        packets.rotate_left(at + 1);
    }
    packets
}

/// Whether the connected server can still give `request` more pages: it said
/// so when the leg ended, and it is the same server, still connected. A new
/// session forgets the search (`reset_ed2k_server_session` clears the flag).
pub(super) fn server_can_give_more(state: &NetworkState, request: &ActiveSearchRequest) -> bool {
    request.server_has_more
        && state.server_connected
        && state.server_connection.is_some()
        && request.server_ip.is_some()
        && state.server_addr.map(|a| a.ip().to_string()) == request.server_ip
}

/// Whether Search More has anything to do for `request`.
pub(super) fn search_more_available(state: &NetworkState, request: &ActiveSearchRequest) -> bool {
    server_can_give_more(state, request) || !unasked_udp_search_packets(state, request).is_empty()
}

/// Continue the finished search `request_id`: ask the servers it did not reach
/// and the connected server's further pages, streaming into the same request
/// id so the results land in the same tab. Kad and Ember are not walked again —
/// neither can page, and a second walk of the same keyword asks the same
/// closest nodes for the same records.
pub(super) fn start_search_more(
    state: &mut NetworkState,
    request_id: u64,
) -> SearchMoreOutcome {
    if state.active_search_request.is_some() {
        return SearchMoreOutcome::default();
    }
    let Some(mut request) = state.finished_search.take() else {
        return SearchMoreOutcome::default();
    };
    if request.request_id != request_id {
        state.finished_search = Some(request);
        return SearchMoreOutcome::default();
    }
    let packets = unasked_udp_search_packets(state, &request);
    let server_pages = server_can_give_more(state, &request);
    // The sweep is for while a server is connected, as in the search itself; a
    // dropped one leaves the rest to be asked once there is one again.
    let not_connected = !packets.is_empty() && !state.server_connected;
    if not_connected || (packets.is_empty() && !server_pages) {
        state.finished_search = Some(request);
        return SearchMoreOutcome { not_connected, ..Default::default() };
    }

    let servers = u32::try_from(packets.len()).unwrap_or(u32::MAX);
    if !packets.is_empty() {
        state.udp_search_queue.clear();
        for (packet, addr) in packets {
            state.udp_search_queue.push_back((request_id, packet, addr));
        }
        // A fresh backstop: it bounds one sweep, and this is another.
        request.udp_found_sources = 0;
        request.udp_pending = true;
        state.server_udp_search_age = 0;
        request.udp_search_deadline = chrono::Utc::now().timestamp()
            + state.udp_search_queue.len() as i64
            + UDP_SEARCH_HARD_DEADLINE_BUFFER_SECS;
    }
    if server_pages {
        // eMule's More: a fresh allowance of pages from where the server left
        // off, the first asked on the next server tick.
        request.server_has_more = false;
        request.server_result_count = 0;
        request.server_pending = true;
        state.server_search_more_requests = 0;
        state.server_search_more_due_at = Some(std::time::Instant::now());
        state.pending_server_search = Some(PendingServerSearch {
            tx: None,
            results: Vec::new(),
            request_id,
            answered: true,
        });
        state.server_search_age = 0;
    }
    info!(
        "Search More for request {request_id}: {servers} server(s) not yet asked{}",
        if server_pages { ", plus the connected server's next pages" } else { "" }
    );
    request.continued = true;
    state.active_search_request = Some(request);
    SearchMoreOutcome { started: true, not_connected: false, servers, server_pages }
}

/// Ceiling on the sources a single file may be credited with from one DHT leg,
/// well under the u16 the ed2k wire uses. Publisher counts are unverifiable
/// claims that arrive one node at a time, so the running total in
/// `ActiveSearchRequest::dht_noted_availability` is held to the same number the
/// per-batch tags are, and a Sybil cannot rank a file by asserting millions.
pub(super) const MAX_KAD_AVAILABILITY: u32 = 5_000;

/// A source count a KAD keyword answer gives a file. Past 65,500 it is no
/// count, as eMule reads it (`CSearch::ProcessResultKeyword`), and unknown
/// rather than held to the ceiling, where a node making it up ranked its file
/// above every honest one.
pub(super) fn kad_source_count(claimed: u64) -> u32 {
    if claimed > 65_500 {
        0
    } else {
        claimed.min(MAX_KAD_AVAILABILITY.into()) as u32
    }
}

/// Soft cap on `ActiveSearchRequest::streamed_hashes`. Once reached, the set
/// stops growing (bounding memory for a pathological all-servers global
/// search) but dedup itself doesn't stop: hashes already tracked before the
/// cap was hit are still filtered on every subsequent sighting — only a
/// *new* hash first seen after the cap goes untracked (and so can't be
/// deduped against a later repeat of itself). That's strictly better than
/// giving up on dedup entirely once the cap is reached.
pub(super) const MAX_STREAMED_HASHES_SOFT_CAP: usize = 20_000;

/// Rows the `search_files` oneshot carries back.
///
/// The reply is a second channel, not the main one: every row it holds that
/// the UI can use has either been streamed already or is a local hit, and the
/// ones left are whatever the KAD leg gathered but never emitted. Bounded
/// because it is serialized across IPC in one go, and sorted by availability
/// first so the cut falls on the least-sourced rows.
pub(super) const SEARCH_INVOKE_REPLY_MAX: usize = 2000;

/// Move the request's cross-packet spam context out for one enrichment pass,
/// leaving an empty one in its place.
///
/// Moved rather than cloned. `BatchSpamContext` holds up to 4096 name keys and
/// 4096 hash keys (each with up to 1024 members) plus 1024 row snapshots, and
/// this runs on the network task once per inbound result packet — so the clone
/// was O(context) per packet for the life of a search. Every call site is
/// `take` → enrich → [`store_search_batch_spam`] with nothing in between that
/// reads the field, so the empty stand-in is never observed.
pub(super) fn take_search_batch_spam(
    state: &mut NetworkState,
    request_id: u64,
) -> crate::search::spam::BatchSpamContext {
    state
        .active_search_request
        .as_mut()
        .filter(|a| a.request_id == request_id)
        .map(|a| std::mem::take(&mut a.batch_spam))
        .unwrap_or_default()
}

pub(super) fn store_search_batch_spam(
    state: &mut NetworkState,
    request_id: u64,
    batch: crate::search::spam::BatchSpamContext,
) {
    if let Some(active) = state.active_search_request.as_mut() {
        if active.request_id == request_id {
            active.batch_spam = batch;
        }
    }
}

/// Borrows the batch: the streaming enrichment path emits every batch it is
/// about to hand back to its caller, and these vectors are long runs of
/// multi-`String` rows, so serializing in place avoids cloning each one.
#[derive(Clone, serde::Serialize)]
pub(super) struct SearchResultsEvent<'a> {
    pub(super) request_id: u64,
    pub(super) results: &'a [SearchResult],
    /// Which of `results` bring the name their row on screen should have now
    /// (see [`NameVotes`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) renamed: Vec<usize>,
}

#[derive(Clone, serde::Serialize)]
pub(super) struct SearchProgressEvent {
    pub(super) request_id: u64,
    pub(super) nodes_contacted: usize,
    pub(super) results_so_far: usize,
    pub(super) phase: String,
}

/// A network a search could not ask, or that never answered, so the tab can
/// say so after the search ends instead of looking like a complete answer.
#[derive(Clone, serde::Serialize)]
pub(super) struct SearchNoticeEvent {
    pub(super) request_id: u64,
    pub(super) notice: &'static str,
}

pub(super) fn emit_search_notice(
    app_handle: &crate::host::AppHandle,
    request_id: u64,
    notice: &'static str,
) {
    use crate::host::Emitter;
    let _ = app_handle.emit("search-notice", SearchNoticeEvent { request_id, notice });
}

#[derive(Clone, serde::Serialize)]
pub(super) struct SearchCompleteEvent {
    pub(super) request_id: u64,
    /// Search More has something to do for this search; see
    /// [`search_more_available`].
    pub(super) can_search_more: bool,
}

impl SearchCompleteEvent {
    /// A search that ended with nothing left for Search More.
    pub(super) fn done(request_id: u64) -> Self {
        Self { request_id, can_search_more: false }
    }
}

/// A note (comment/rating) we have explicitly published to the KAD DHT via
/// `PublishNote`. DHT note entries expire after ~24h, so these are
/// re-published periodically (see the publish-timer notes block) and persisted
/// in the `published_notes` table so republishing survives restarts.
#[derive(Clone, Debug)]
pub(super) struct PublishedNote {
    pub(super) rating: u8,
    pub(super) comment: String,
    pub(super) file_name: Option<String>,
    pub(super) file_size: Option<u64>,
    /// Unix timestamp of the most recent (re)publish.
    pub(super) last_publish: i64,
}

#[derive(Clone, Debug)]
pub(super) struct PendingNotePublish {
    pub(super) file_hash: KadId,
    pub(super) rating: u8,
    pub(super) comment: String,
    pub(super) file_name: Option<String>,
    pub(super) file_size: Option<u64>,
    pub(super) message: KadMessage,
}

/// eMule's `MAXFILECOMMENTLEN`, in the UTF-16 units it counts. Its KAD readers
/// drop a longer description (`Search.cpp`), and a storing node that holds one
/// past about 2,000 bytes fails to serialize it and so answers no note request
/// for that file at all (`CIndexed::SendValidNoteResult`).
pub(crate) const MAX_NOTE_COMMENT_UNITS: usize = 128;

/// `comment` cut to what an eMule note can carry.
pub(crate) fn clip_note_comment(comment: &str) -> &str {
    let mut units = 0;
    for (at, c) in comment.char_indices() {
        units += c.len_utf16();
        if units > MAX_NOTE_COMMENT_UNITS {
            return &comment[..at];
        }
    }
    comment
}

pub(super) fn build_publish_notes_message(
    local_id: KadId,
    file_hash: KadId,
    local_file: Option<FileInfo>,
    file_name: Option<&str>,
    file_size: Option<u64>,
    rating: u8,
    comment: &str,
) -> KadMessage {
    let mut tags = Vec::new();
    if let Some(file) = local_file {
        tags.push(KadTag {
            name: TagName::Id(TAG_FILENAME),
            value: TagValue::String(file.name),
        });
        tags.push(KadTag {
            name: TagName::Id(TAG_FILESIZE),
            value: TagValue::Uint64(file.size),
        });
    } else {
        if let Some(name) = file_name.filter(|name| !name.is_empty()) {
            tags.push(KadTag {
                name: TagName::Id(TAG_FILENAME),
                value: TagValue::String(name.to_string()),
            });
        }
        if let Some(size) = file_size.filter(|size| *size > 0) {
            tags.push(KadTag {
                name: TagName::Id(TAG_FILESIZE),
                value: TagValue::Uint64(size),
            });
        }
    }
    let comment = clip_note_comment(comment);
    if !comment.is_empty() {
        tags.push(KadTag {
            name: TagName::Id(TAG_DESCRIPTION),
            value: TagValue::String(comment.to_string()),
        });
    }
    if rating > 0 {
        tags.push(KadTag {
            name: TagName::Id(TAG_FILERATING),
            value: TagValue::Uint8(rating),
        });
    }
    KadMessage::PublishNotesReq {
        target: file_hash,
        sender_id: local_id,
        tags,
    }
}

/// Filter search results by client constraints (type / size / extension /
/// min availability), matching eMule's AddToList post-filter behavior.
pub(super) fn filter_results_by_client_constraints(
    mut results: Vec<SearchResult>,
    active: &ActiveSearchRequest,
) -> Vec<SearchResult> {
    results.retain(|r| {
        crate::search::merge::result_matches_client_filters(
            r,
            active.file_type_filter.as_deref(),
            active.min_size,
            active.max_size,
            active.file_extension.as_deref(),
            active.min_availability,
        )
    });
    results
}

pub(super) fn filter_results_by_type(
    results: Vec<SearchResult>,
    file_type_filter: &Option<String>,
) -> Vec<SearchResult> {
    let mut results = results;
    if let Some(ref ft) = file_type_filter {
        results.retain(|r| {
            crate::search::merge::result_matches_client_filters(
                r,
                Some(ft.as_str()),
                None,
                None,
                None,
                None,
            )
        });
    }
    results
}

/// Partition a streamed batch for `request_id`:
/// - **New** hashes stay in `results` for full spam enrichment (hashes are
///   recorded in `streamed_hashes` only after a successful emit).
/// - **Already-streamed** hashes are returned as lightweight availability /
///   origin updates (no spam re-score) — ed2k and Kad alike.
/// - A hash already shown under [`MAX_STREAMED_SIZES_PER_HASH`] sizes that
///   arrives with yet another is dropped, until another network or server says
///   the same: one reply repeating itself is still one reply.
///
/// A no-op (passes everything through, returns empty updates) if there's no
/// matching active search. Must run before spam enrichment so repeats never
/// reach `BatchSpamContext`.
pub(super) fn dedup_streamed_batch(
    active_search_request: &mut Option<ActiveSearchRequest>,
    request_id: u64,
    results: &mut Vec<SearchResult>,
) -> Vec<SearchResult> {
    dedup_streamed_batch_from(active_search_request, request_id, results, "")
}

/// [`dedup_streamed_batch`] for a reply from `server`, one of the many a sweep
/// asks. Its rows do not say so themselves until later.
pub(super) fn dedup_streamed_batch_from(
    active_search_request: &mut Option<ActiveSearchRequest>,
    request_id: u64,
    results: &mut Vec<SearchResult>,
    server: &str,
) -> Vec<SearchResult> {
    let Some(active) = active_search_request.as_mut() else {
        return Vec::new();
    };
    if active.request_id != request_id {
        return Vec::new();
    }
    let mut resights = Vec::new();
    let mut kept: Vec<SearchResult> = Vec::with_capacity(results.len());
    // Sizes this batch adds: nothing is marked until it has been emitted, so
    // one reply could otherwise bring any number.
    let mut added: std::collections::HashMap<String, Vec<u64>> = std::collections::HashMap::new();
    let mut rows_per_hash: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for r in results.iter() {
        *rows_per_hash.entry(r.file.hash.as_str()).or_default() += 1;
    }
    // Only so many of a hash's sizes get in, and on Ember the count is of
    // publishers: the size most of them give goes ahead of single made-up ones.
    if rows_per_hash.values().any(|&rows| rows > MAX_STREAMED_SIZES_PER_HASH) {
        results.sort_by_key(|r| std::cmp::Reverse(r.availability));
    }
    for mut r in results.drain(..) {
        if active.exclude_hashes.contains(&r.file.hash) {
            continue;
        }
        if !r.file.hash.is_empty() {
            // Servers beside each other are one owner's, with one say.
            let giver = match server.rsplit_once('.') {
                Some((block, _)) => block,
                None => r.result_origin.as_str(),
            };
            if let Some((names, _)) =
                active.name_votes.tracked_mut(&r.file.hash, r.file.size, MAX_STREAMED_HASHES_SOFT_CAP)
            {
                names.vote(giver, &r.file.name);
            }
        }
        if active.already_streamed(&r.file.hash, r.file.size) {
            // The row streamed without a size now has one.
            if let Some(sizes) = active.streamed_hashes.get_mut(&r.file.hash) {
                if r.file.size != 0 && sizes.as_slice() == [0] {
                    sizes[0] = r.file.size;
                }
            }
            resights.push(r);
        } else {
            let new_here = added.entry(r.file.hash.clone()).or_default();
            if !r.file.hash.is_empty() && r.file.size != 0 && !new_here.contains(&r.file.size) {
                let shown =
                    active.streamed_hashes.get(&r.file.hash).map_or(0, Vec::len) + new_here.len();
                if shown >= MAX_STREAMED_SIZES_PER_HASH {
                    let giver = format!("{} {server}", r.result_origin);
                    if active.refused_sizes.len() >= MAX_STREAMED_HASHES_SOFT_CAP
                        && !active.refused_sizes.contains_key(&r.file.hash)
                    {
                        continue;
                    }
                    let refused = active.refused_sizes.entry(r.file.hash.clone()).or_default();
                    match refused.iter().find(|(size, _)| *size == r.file.size) {
                        Some((_, first)) if *first != giver => {}
                        Some(_) => continue,
                        None => {
                            if refused.len() >= MAX_REFUSED_SIZES_PER_HASH {
                                refused.remove(0);
                            }
                            refused.push((r.file.size, giver));
                            continue;
                        }
                    }
                    if shown >= MAX_CONFIRMED_SIZES_PER_HASH {
                        continue;
                    }
                }
                new_here.push(r.file.size);
            }
            let better = active
                .name_votes
                .get(&r.file.hash, r.file.size)
                .and_then(|names| names.better_than(&r.file.name))
                .map(str::to_string);
            if let Some(name) = better {
                crate::search::merge::rename_result(&mut r, name);
            }
            kept.push(r);
        }
    }
    *results = kept;
    // The row is dropped, but the name it was re-advertised under is what
    // "same file, many names" counts.
    active.batch_spam.note_resighted(&resights);
    resights
}

/// Whether an enrichment pass has anything to do.
///
/// The re-sighted names [`dedup_streamed_batch`] queues only feed batch
/// statistics, so with those off the queue is dropped here and a packet of
/// nothing but re-sightings does no work. With them on such a packet still
/// runs: folding its names in can complete a collision and upgrade a row on
/// screen.
pub(super) fn enrichment_has_work(
    results_empty: bool,
    batch: Option<&mut crate::search::spam::BatchSpamContext>,
    batch_stats_wanted: bool,
) -> bool {
    let Some(batch) = batch else {
        return !results_empty;
    };
    if !batch_stats_wanted {
        batch.clear_pending_resights();
    }
    !results_empty || batch.has_pending_resights()
}

/// Whether the currently connected eD2k server can answer eMule's native
/// co-share request (`related::<HASH>`), i.e. "what else do the clients holding
/// this file share".
///
/// Servers without the capability treat the term as an ordinary filename
/// substring and answer with nothing, so a related search must fall back to its
/// derived keyword query instead of sending the co-share term blindly.
pub(super) fn server_supports_related_search(state: &NetworkState) -> bool {
    state.server_connected
        && state
            .server_connection
            .as_ref()
            .is_some_and(|c| related_search_flag_set(c.session.server_flags))
}

/// `SRV_TCPFLG_RELATEDSEARCH` in the TCP capability flags a server sends with
/// `OP_IDCHANGE`.
pub(super) fn related_search_flag_set(server_flags: u32) -> bool {
    server_flags & ed2k::server::SRV_TCPFLG_RELATEDSEARCH != 0
}

pub(super) fn emit_search_results_event(
    app_handle: &crate::host::AppHandle,
    request_id: u64,
    results: &[SearchResult],
) {
    if results.is_empty() {
        return;
    }
    let _ = app_handle.emit(
        "search-results",
        SearchResultsEvent {
            request_id,
            results,
            renamed: Vec::new(),
        },
    );
}

/// Shared source-admissibility gate used by injection, StartDownload,
/// live-source collection, and the search UI. Order matches
/// `inject_source_into_active_transfers`: IP filter → banlist → self
/// address → port 0 → reputation / self user-hash.
///
/// Counts no hit in the filter: this is asked of the same source again and
/// again, by every search result and every retry. See [`admit_new_source`].
pub(super) fn is_source_admissible(
    state: &NetworkState,
    ip: Ipv4Addr,
    port: u16,
    user_hash: Option<&[u8; 16]>,
) -> bool {
    if port == 0 {
        return false;
    }
    if state.ip_filter.would_block(ip) {
        return false;
    }
    if state.banned_ips.contains(&ip) {
        return false;
    }
    if let Some(ext) = state.external_ip {
        // Compare against both the raw bind port and whatever we actually
        // publish (which may be STUN-remapped) — see `is_self_source`.
        if ip == ext && (port == state.tcp_port || port == advertised_tcp_port(state)) {
            return false;
        }
    }
    if let Some(uh) = user_hash {
        if is_user_banned(state, uh) {
            return false;
        }
        if *uh != [0u8; 16] && *uh == state.user_hash {
            return false;
        }
    }
    true
}

/// Whether nothing is to be asked of a peer that would connect to us, nor
/// taken from it once it does: it is banned, or the filter covers its address
/// and "Filter incoming connections" is on. Off, as it is by default, such a
/// peer may connect to us like any other. A source only another peer can reach
/// is never dialled, so [`is_source_admissible`] never saw it.
pub(super) fn is_callback_refused(state: &NetworkState, ip: Ipv4Addr, user_hash: Option<&[u8; 16]>) -> bool {
    let filtered = state.filter_incoming_shared.load(std::sync::atomic::Ordering::Relaxed);
    is_public_address_refused(state, ip, filtered) || user_hash.is_some_and(|hash| is_user_banned(state, hash))
}

/// Whether `ip` is banned or, where `filtered`, on the list. An address that is
/// not a public one says nothing here: a relayed peer is known by a stand-in.
/// Not counted as a hit: what asks this asks again every few seconds.
pub(super) fn is_public_address_refused(state: &NetworkState, ip: Ipv4Addr, filtered: bool) -> bool {
    !crate::security::is_special_use_v4(ip)
        && (state.banned_ips.contains(&ip) || (filtered && state.ip_filter.would_block(ip)))
}

/// Whether a KAD contact from a list the user gave may be asked, as the routing
/// table judges it: with the filter on and its list not in, only the built-in
/// ones may.
pub(super) fn kad_contact_allowed(state: &NetworkState, ip: Ipv4Addr) -> bool {
    !state.banned_ips.contains(&ip) && !state.ip_filter.is_blocked_readonly_for_kad(ip)
}

/// [`is_source_admissible`] for a source on its way into a download, which is
/// where the filter turns it away and a hit is counted.
pub(super) fn admit_new_source(
    state: &NetworkState,
    ip: Ipv4Addr,
    port: u16,
    user_hash: Option<&[u8; 16]>,
) -> bool {
    port != 0 && !state.ip_filter.is_blocked_readonly(ip) && is_source_admissible(state, ip, port, user_hash)
}

/// Search-result IP gate: filter + banlist only (no port / hash yet).
pub(super) fn is_search_source_safe(state: &NetworkState, ip: Ipv4Addr) -> bool {
    is_source_admissible(state, ip, 1, None)
}

/// Apply spam scoring + filename cleanup + comment URL stripping to a
/// batch of streamed search results, then forward them to the existing
/// `emit_search_results` pipeline. This is the streaming counterpart to
/// `commands::search::enrich_results` (used by the synchronous local
/// search path).
///
/// Without this, network-discovered results — which is where spam
/// actually lives — would reach the UI with `spam_rating: 0` /
/// `is_spam: false` regardless of the user's spam-filter settings,
/// because the construction sites stub those fields and the frontend
/// trusts them.
///
/// Acquires only a read lock on `spam_filter`, so it's safe to call
/// Enrich, type/size/ext/avail-filter, and emit. Returns the rows this batch
/// newly accepted — not everything the emit carried — so ed2k callers count
/// only accepted results toward their running totals. Hashes must be marked
/// streamed by the caller via [`mark_streamed_hashes`] after this returns.
///
/// The distinction matters because the emit also carries spam *upgrades*: rows
/// an earlier packet already put on screen, re-sent because this packet pushed
/// them over a batch-collision bar. They are not new sightings, and the callers
/// treat what comes back as one — `note_dht_availability` adds a row's
/// availability onto the leg's running total, so handing an upgrade back would
/// count the same publishers a second time.
#[allow(clippy::too_many_arguments)]
pub(super) async fn enrich_and_emit_search_results(
    app_handle: &crate::host::AppHandle,
    spam_filter: &Arc<RwLock<crate::search::spam::SpamFilter>>,
    comment_manager: &Arc<RwLock<CommentManager>>,
    local_index: &Arc<RwLock<LocalIndex>>,
    settings: &AppSettings,
    request_id: u64,
    mut results: Vec<SearchResult>,
    file_type_filter: &Option<String>,
    min_size: Option<u64>,
    max_size: Option<u64>,
    file_extension: Option<&str>,
    min_availability: Option<u32>,
    keywords: &[String],
    server_ip: Option<&str>,
    accumulated_batch: Option<&mut crate::search::spam::BatchSpamContext>,
) -> Vec<SearchResult> {
    let mut accumulated_batch = accumulated_batch;
    let spam_enabled = settings.spam_filter_enabled;
    let spam_profile =
        crate::search::spam::SpamFilterProfile::from_setting(&settings.spam_filter_profile);
    let batch_stats_wanted =
        spam_enabled && spam_profile != crate::search::spam::SpamFilterProfile::Relaxed;
    if !enrichment_has_work(results.is_empty(), accumulated_batch.as_deref_mut(), batch_stats_wanted) {
        return Vec::new();
    }
    let cleanup_strings =
        crate::search::cleanup::parse_cleanup_strings(&settings.filename_cleanups);

    // Server reputation is about the UDP server that answered a global search
    // (eMule's `CSearchList` rule). The TCP leg passes the connected server;
    // scoring or stamping its rows with it would make every TCP row carry that
    // server's reputation, and Mark spam on any of them train it. Only a UDP
    // batch keeps its server.
    let server_ip = server_ip.filter(|_| {
        !results.is_empty()
            && results
                .iter()
                .all(|r| r.result_origin == crate::search::merge::ORIGIN_SERVER_UDP)
    });
    if let Some(sip) = server_ip {
        for result in &mut results {
            if result.origin_server_ip.is_none() {
                result.origin_server_ip = Some(sip.to_string());
            }
        }
    }

    // Ask the Library by hash as rows arrive. The search starts out knowing
    // only the files whose names match it, so one held under another name was
    // flagged like any stranger's.
    if let Some(acc) = accumulated_batch.as_deref_mut() {
        let idx = local_index.read().await;
        acc.add_owned_hashes(
            results
                .iter()
                .filter(|r| idx.get_by_hash(&r.file.hash).is_some())
                .map(|r| r.file.hash.clone()),
        );
    }

    let mut upgrades = Vec::new();
    let analyzed_batch;
    // Nothing downstream reads batch statistics with the filter off or under
    // `relaxed`: `apply_search_enrichment_with_batch` ignores the context, and
    // `colliding_hashes` walks every name and hash key — up to 4096 each — and
    // clones a `String` per hash in every colliding bucket. `absorb` is the
    // heavier half and used to run regardless, allocating a normalized name, a
    // normalized hash and a snapshot per result, on the network task, for every
    // inbound packet of a search whose results nobody was going to score.
    //
    // The cost of skipping it: a filter switched on *during* a search starts
    // with whatever the context has absorbed since, not the whole search. The
    // settings change already triggers `rescoreOpenTabs`, which re-scores
    // without batch context at all, so this changes nothing a user sees.
    let batch_for_score: Option<&crate::search::spam::BatchSpamContext> =
        if let Some(acc) = accumulated_batch {
            if batch_stats_wanted {
                let prev_colliding = acc.colliding_hashes();
                acc.absorb(&results);
                let skip: std::collections::HashSet<String> = results
                    .iter()
                    .map(|r| r.file.hash.trim().to_ascii_lowercase())
                    .collect();
                upgrades = acc.upgrade_rows(&prev_colliding, &skip);
            }
            // Handed over even when the statistics are off, because this context
            // also carries the owned-file exemption. With nothing absorbed it
            // reports `enabled = false`, so not one of the collision signals can
            // fire off the back of it.
            Some(&*acc)
        } else if batch_stats_wanted {
            analyzed_batch = crate::search::spam::BatchSpamContext::analyze(&results);
            Some(&analyzed_batch)
        } else {
            None
        };

    let community: std::collections::HashMap<String, crate::search::spam::CommunityRating> = {
        let cm = comment_manager.read().await;
        let mut map = crate::commands::search::community_ratings_for(
            &cm,
            &results,
            spam_enabled,
            spam_profile,
        );
        if !upgrades.is_empty() {
            map.extend(crate::commands::search::community_ratings_for(
                &cm,
                &upgrades,
                spam_enabled,
                spam_profile,
            ));
        }
        map
    };

    {
        let spam = spam_filter.read().await;
        crate::commands::search::apply_search_enrichment_with_batch(
            &mut results,
            &spam,
            keywords,
            server_ip,
            spam_enabled,
            spam_profile,
            &cleanup_strings,
            &community,
            false,
            batch_for_score,
        );
        if !upgrades.is_empty() {
            // Upgrades are rows earlier packets sent; each keeps the server it
            // arrived with, never this packet's.
            crate::commands::search::apply_search_enrichment_with_batch(
                &mut upgrades,
                &spam,
                keywords,
                None,
                spam_enabled,
                spam_profile,
                &cleanup_strings,
                &community,
                false,
                batch_for_score,
            );
            // Flagged or not, the row on screen takes what was found out about
            // it: a mark made later goes by the reasons a row holds. One not
            // flagged only if it passes the search's filters, or a row they
            // left out would turn up after all.
            let nothing = crate::search::spam::SpamReasonCode::NoSignals.as_code();
            upgrades.retain(|r| {
                r.is_spam
                    || (r.spam_reason_details.iter().any(|reason| reason.code != nothing)
                        && crate::search::merge::result_matches_client_filters(
                            r,
                            file_type_filter.as_deref(),
                            min_size,
                            max_size,
                            file_extension,
                            min_availability,
                        ))
            });
        }
    }

    // Auto-redemption: if a server's results came back mostly clean, decay its
    // learned spam reputation (escalation stays user-driven). Only relevant for
    // UDP server batches, so it's gated on a known server IP.
    if spam_enabled && !results.is_empty() {
        if let Some(sip) = server_ip {
            if spam_filter.read().await.has_server_reputation(sip) {
                spam_filter
                    .write()
                    .await
                    .record_server_clean_batch(sip, &results, spam_profile);
            }
        }
    }

    results.retain(|r| {
        crate::search::merge::result_matches_client_filters(
            r,
            file_type_filter.as_deref(),
            min_size,
            max_size,
            file_extension,
            min_availability,
        )
    });
    // Upgrades ride along in the emit but are deliberately not filtered: each
    // one is a re-send of a row this search already showed, so it has passed
    // these constraints once. Judging it again on the fields the rebuilt row
    // carries is the wrong question, and asking it is how every upgrade in a
    // search narrowed by type, extension or Min sources used to be discarded.
    //
    // Appended for the emit and then split off again, so the caller gets only
    // this packet's own rows (see the note on the return value above).
    let accepted = results.len();
    results.append(&mut upgrades);
    emit_search_results_event(app_handle, request_id, &results);
    results.truncate(accepted);
    results
}

/// Whether a second TCP server search is queued for `request_id`.
pub(super) fn has_queued_server_followup(state: &NetworkState, request_id: u64) -> bool {
    state
        .server_followup_search
        .as_ref()
        .is_some_and(|(rid, _)| *rid == request_id)
}

/// Forget the queued second server search for `request_id`, for the paths that
/// stop a search rather than let it run its course (the ed2k source cap, a
/// silent server, cancel). Leaves a follow-up belonging to another request
/// alone.
pub(super) fn drop_queued_server_followup(state: &mut NetworkState, request_id: u64) {
    if has_queued_server_followup(state, request_id) {
        state.server_followup_search = None;
    }
}

/// End the TCP server leg for `request_id` now that its results are in — or
/// keep it pending when a second request is queued for it, so the server tick
/// sends that, `SERVER_MORE_RESULTS_DELAY` from now, before anything reports
/// the search complete.
pub(super) fn end_or_continue_server_search_leg(
    state: &mut NetworkState,
    request_id: u64,
    finished_search_requests: &mut Vec<u64>,
) {
    if has_queued_server_followup(state, request_id) {
        state.server_followup_due_at =
            Some(std::time::Instant::now() + SERVER_MORE_RESULTS_DELAY);
        return;
    }
    if let Some(active) = state.active_search_request.as_mut() {
        if active.request_id == request_id {
            active.server_pending = false;
        }
    }
    finished_search_requests.push(request_id);
}

/// Fold one finished search into the Ember-versus-KAD recall tally.
///
/// The tripwire for "richer keyword indexing (stemming, more than space-split
/// tokens) **if recall lags KAD on real libraries**". Nothing measured that:
/// the search-quality averages describe how a walk *ran* — nodes answered,
/// milliseconds, records returned — not whether Ember found the files KAD did.
///
/// Read as a triple. `both` climbing with the two `_only` counts near zero is
/// the tokenizers agreeing, which is the case for doing nothing. `kad_only`
/// pulling ahead of `ember_only` is recall lagging, and by how much; the
/// reverse is Ember finding files KAD's index missed, which is worth knowing
/// before anyone "fixes" the tokenizer toward KAD's.
///
/// Only counted when both legs actually ran, or an Ember-only search would
/// report every file as `ember_only` and an unavailable KAD leg would look like
/// Ember winning. Presence, not availability: a leg's count for a file is zero
/// or it is not, so it does not matter that Ember counts publishers where KAD
/// counts a claimed swarm. The sample is bounded by whatever
/// `note_dht_availability` was able to track, which is deliberate — it caps the
/// per-search cost of a diagnostic nobody is waiting on.
pub(super) fn note_dht_recall_sample(state: &mut NetworkState) {
    let Some(active) = state.active_search_request.as_ref() else {
        return;
    };
    if !(active.kad_ran && active.ember_ran) {
        return;
    }
    let (mut both, mut kad_only, mut ember_only) = (0u32, 0u32, 0u32);
    for seen in active.dht_noted_availability.values() {
        match (seen.kad > 0, seen.ember > 0) {
            (true, true) => both += 1,
            (true, false) => kad_only += 1,
            (false, true) => ember_only += 1,
            (false, false) => {}
        }
    }
    let diag = &mut state.ember_diagnostics;
    diag.ember_dht_recall_searches = diag.ember_dht_recall_searches.saturating_add(1);
    diag.ember_dht_recall_both = diag.ember_dht_recall_both.saturating_add(both);
    diag.ember_dht_recall_kad_only = diag.ember_dht_recall_kad_only.saturating_add(kad_only);
    diag.ember_dht_recall_ember_only = diag.ember_dht_recall_ember_only.saturating_add(ember_only);
}

pub(super) fn maybe_finish_active_search(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    request_id: u64,
) {
    let should_complete = state.active_search_request.as_ref().is_some_and(|active| {
        active.request_id == request_id
            && !active.server_pending
            && !active.kad_pending
            && !active.udp_pending
            && !active.ember_pending
    });
    if should_complete {
        // Before the request is put aside: it owns the per-leg tallies.
        note_dht_recall_sample(state);
        // Kept rather than dropped, so Search More can continue it with what
        // it already knows: the servers it asked, the rows it streamed (a
        // re-sighting then updates a row instead of adding it again), and its
        // spam context. Replaced by the next search.
        let finished = state.active_search_request.take();
        let can_search_more = finished
            .as_ref()
            .is_some_and(|request| search_more_available(state, request));
        state.finished_search = finished;
        state.server_search_age = 0;
        state.server_udp_search_age = 0;
        let _ = app_handle.emit(
            "search-complete",
            SearchCompleteEvent { request_id, can_search_more },
        );
    }
}

/// Per-search teardown shared by the periodic `cleanup()` sweep and the
/// eMule-style fast `prune_stopped()` reap. Releases the removed searches'
/// in-use contacts back to the routing table and resolves/drops any result
/// channels and publish bookkeeping keyed by those search ids. Idempotent:
/// a second call for the same id is a no-op (every lookup returns `None`),
/// so it's safe for the cleanup sweep and the fast reap to overlap.
///
/// `rendezvous_target` is [`rendezvous_search_target`] read before the
/// removal.
pub(super) fn finalize_removed_searches(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    removed_sids: &[SearchId],
    released_in_use: &[KadId],
    rendezvous_target: Option<KadId>,
) {
    finalize_removed_searches_with_keyword_results(
        state,
        app_handle,
        removed_sids,
        released_in_use,
        &HashMap::new(),
        rendezvous_target,
    );
}

/// The target of the search `ember_rendezvous_search` names, while the manager
/// still holds it. Read before any removal, so teardown can tell the rendezvous
/// lookup from an unrelated search that reused its id.
pub(super) fn rendezvous_search_target(state: &NetworkState) -> Option<KadId> {
    state
        .ember_rendezvous_search
        .and_then(|rendezvous| state.search_manager.get(&rendezvous))
        .map(|search| search.target)
}

/// Like [`finalize_removed_searches`], but when capacity eviction already
/// extracted FindKeyword / FindSource / FindNotes result entries, deliver or
/// inject those instead of dropping them with the removed `SearchState`.
///
/// `rendezvous_target` is the target of the search `ember_rendezvous_search`
/// named, read before the removal took it out of the manager; see
/// [`ember_rendezvous_id_reused`].
pub(super) fn finalize_removed_searches_with_keyword_results(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    removed_sids: &[SearchId],
    released_in_use: &[KadId],
    preserved_results: &HashMap<SearchId, (KadId, Vec<kad::messages::SearchResultEntry>)>,
    rendezvous_target: Option<KadId>,
) {
    if !released_in_use.is_empty() {
        state.routing_table.release_contacts_in_use(released_in_use);
    }
    for sid in removed_sids {
        if ember_rendezvous_id_reused(state.ember_rendezvous_search, *sid, rendezvous_target) {
            state.ember_rendezvous_search = None;
        }
        if let Some(PendingKeywordSearch {
            tx,
            mut local_results,
            query_expr,
            request_id,
            ..
        }) = state.pending_keyword_searches.remove(sid)
        {
            if let Some((_, entries)) = preserved_results.get(sid) {
                if !entries.is_empty() {
                    let mut network_results = convert_search_results_matching(
                        entries,
                        |ip| is_search_source_safe(state, ip),
                        Some(&query_expr),
                    );
                    if let Some(active) = state.active_search_request.as_mut() {
                        if active.request_id == request_id {
                            // Same rebuild as the completion path, reaching the
                            // UI through the invoke reply instead of an event.
                            note_dht_availability(
                                active,
                                &mut network_results,
                                DhtBatchKind::Cumulative,
                            );
                            network_results =
                                filter_results_by_client_constraints(network_results, active);
                        }
                    }
                    local_results.extend(network_results);
                }
            }
            settle_kad_walk(state, app_handle, request_id, tx, local_results);
        }
        // Ember rendezvous lookup: nobody is waiting on the result, the point
        // is purely the Noise keys it carries. Clear the slot either way so a
        // later tick can retry.
        if state.ember_rendezvous_search == Some(*sid) {
            state.ember_rendezvous_search = None;
            let peers: Vec<KadSource> = preserved_results
                .get(sid)
                .map(|(_, entries)| {
                    extract_kad_sources(entries)
                        .into_iter()
                        .filter(|s| !is_self_source(s, state))
                        .collect()
                })
                .unwrap_or_default();
            let established = ember_established_addrs(state);
            harvest_ember_noise_keys(
                &mut state.ember_noise_keys,
                &peers,
                &established,
                state.ember_transport.local_noise_public_key(),
            );
            note_ember_rendezvous_lookup(
                state,
                peers.len(),
                ember_rendezvous_converted_contacts(state, &peers),
            );
            note_rendezvous_adverts(state, &peers, &established);
        }
        if let Some((_, tx)) = state.pending_notes_searches.remove(sid) {
            if let Some((target, entries)) = preserved_results.get(sid) {
                // The searched file hash, as on the completion path. An entry's
                // id is the note's publisher, which put a stranger's id in the
                // file-hash field of every note.
                let notes = convert_note_search_results(entries, target);
                let _ = tx.send(Ok(notes));
            } else {
                let _ = tx.send(Err(crate::commands::errors::coded(
                    "search_kad_busy",
                    "KAD search capacity reached",
                )));
            }
        }
        // Download-backed FindSource: inject any collected sources before
        // dropping the mapping so capacity eviction does not discard them (S9).
        if let Some((transfer_id, file_hash)) = state.download_source_searches.remove(sid) {
            if let Some((_, entries)) = preserved_results.get(sid) {
                let all = extract_kad_sources(entries);
                let established = ember_established_addrs(state);
                harvest_ember_noise_keys(
                    &mut state.ember_noise_keys,
                    &all,
                    &established,
                    state.ember_transport.local_noise_public_key(),
                );
                let kad_sources: Vec<KadSource> = all
                    .into_iter()
                    .filter(|s| !is_self_source(s, state))
                    .collect();
                let direct: Vec<&KadSource> = kad_sources
                    .iter()
                    .filter(|s| {
                        s.buddy_ip.is_none()
                            && s.tcp_port != 0
                            && !s.ip.is_unspecified()
                            && s.lowid == 0
                    })
                    .collect();
                if !direct.is_empty() {
                    let matching = [transfer_id.clone()];
                    let mut injected = 0usize;
                    state.evicted_kad_sources.extend(direct.iter().map(|ds| {
                        (
                            file_hash,
                            ds.ip,
                            ds.tcp_port,
                            ds.udp_port,
                            ds.source_user_hash.unwrap_or([0u8; 16]),
                            ds.connect_options,
                        )
                    }));
                    for ds in &direct {
                        let source = DownloadSource {
                            peer_ip: ds.ip.to_string(),
                            peer_port: ds.tcp_port,
                            available_parts: Vec::new(),
                            peer_user_hash: ds.source_user_hash,
                            peer_connect_options: Some(ds.connect_options),
                        };
                        let stats = inject_source_into_active_transfers(
                            state,
                            file_hash,
                            &matching,
                            &source,
                            ds.udp_port,
                        );
                        injected += stats.injected + stats.persisted;
                    }
                    if let Some(pd) = state.pending_downloads.get_mut(&transfer_id) {
                        pd.last_search_at = None;
                    }
                    if injected > 0 {
                        info!(
                            "Evicted download source search {}: preserved {} source(s) for {}",
                            sid.0, injected, transfer_id
                        );
                        let _ = app_handle.emit(
                            "transfer:sources-updated",
                            serde_json::json!({ "transfer_id": transfer_id }),
                        );
                    }
                }
            }
            state.source_search_stream_cursor.remove(sid);
        }
        state.store_keyword_searches.remove(sid);
        let removed_store_src = state.store_source_searches.remove(sid);
        forget_rendezvous_publish(state, removed_store_src.as_ref());
        state.pending_note_publishes.remove(sid);
    }
}

/// Start a KAD search and immediately finalize any searches evicted by the
/// search-storm capacity path. Without this, `start_search` would drop those
/// SearchIds from the manager while leaving `pending_keyword_searches` /
/// `download_source_searches` / store maps orphaned until their own timeouts.
pub(super) fn start_kad_search(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    target: KadId,
    search_type: SearchType,
    initial_contacts: Vec<KadContact>,
) -> SearchId {
    let rendezvous_target = rendezvous_search_target(state);
    let (sid, evicted, released, preserved_results) =
        state
            .search_manager
            .start_search(target, search_type, initial_contacts);
    if !evicted.is_empty() {
        finalize_removed_searches_with_keyword_results(
            state,
            app_handle,
            &evicted,
            &released,
            &preserved_results,
            rendezvous_target,
        );
    }
    sid
}

/// eMule `CSearch::SetGUIName`: record what the KAD → Searches list should show
/// in its Name column for a just-started search. Publish searches are the ones
/// that need it — their target is a hash of the file or keyword, so the row is
/// unreadable without the subject being carried alongside. Call right after
/// `start_kad_search`; a rejected start (`SearchId(0)`, search-storm cap) and an
/// empty name are both no-ops.
pub(super) fn name_kad_search(state: &mut NetworkState, sid: SearchId, name: &str) {
    if sid == SearchId(0) || name.is_empty() {
        return;
    }
    if let Some(search) = state.search_manager.get_mut(&sid) {
        search.display_name = name.to_string();
    }
}

/// Split a `Transfer::peer_id` into its address and port halves.
///
/// `peer_id` is a display string, not a parsed socket address, and it can carry
/// a bracketed IPv6 literal (`[2001:db8::1]:4662`). Splitting on the *first*
/// colon turned that into address `"[2001"` and a port that does not parse, so
/// a resume-after-restart or a disk-full promotion rebuilt `StartDownload` with
/// an address nothing could dial — and it failed quietly, surfacing only as a
/// transfer that never found a source. Parsing as a `SocketAddr` first and
/// falling back to the *last* colon handles both forms; the IPv4-only download
/// path then rejects an IPv6 address on its own terms rather than on a
/// tokenizing accident. Mirrors `parse_peer_ip` / `parse_peer_port` in the IPC
/// layer.
pub(super) fn split_peer_id(peer_id: &str) -> (String, u16) {
    if let Ok(addr) = peer_id.parse::<SocketAddr>() {
        return (addr.ip().to_string(), addr.port());
    }
    match peer_id.rsplit_once(':') {
        Some((ip, port)) => (
            ip.trim_start_matches('[').trim_end_matches(']').to_string(),
            port.parse().unwrap_or(0),
        ),
        None => (String::new(), 0),
    }
}

/// End the walks still feeding `search_id` — the older spelling of its word
/// and its `OR` branches: nothing reads their records once the search they
/// feed is gone.
pub(super) fn drop_running_ember_companion(state: &mut NetworkState, search_id: u32) {
    for walk in ember_feeding_walks(&state.ember_search, search_id) {
        state.ember_search.remove(walk);
        state
            .ember_dht_search_requests
            .retain(|_, r| r.search_id != walk);
    }
}

/// Release every piece of state keyed by an Ember `search_id` and settle
/// whatever was waiting on it.
///
/// Shared by the expiry backstop and `CancelEmberSearch` so the two cannot
/// drift — and they had. Cancel dropped only the search slot and the dev value
/// waiter, leaving the keyword, claim, epoch, moderation, handoff,
/// publish-target and download-source entries behind. `alloc_id` only refuses
/// ids still present in `searches`, so releasing the slot alone let the very
/// same id be handed to an unrelated walk, whose records were then delivered
/// into the abandoned caller's map.
pub(super) fn release_ember_search_state(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    search_id: u32,
) {
    // A given id is either a node- or a value-lookup; draining both maps
    // resolves whichever waiter exists.
    if let Some(tx) = state.ember_dht_pending_lookups.remove(&search_id) {
        let _ = tx.send(Vec::new());
    }
    // What it had gathered, marked unfinished: a caller out of time still
    // wants the head or the listings that did arrive.
    if let Some(tx) = state.ember_dht_pending_value_lookups.remove(&search_id) {
        let answer = state.ember_search.get_mut(search_id).map(|search| {
            let responded = search.responded_count();
            let records = std::mem::take(&mut search.results).into_iter().map(|record| record.data).collect();
            EmberValueAnswer { records, responded, finished: false, whole: false }
        });
        let _ = tx.send(answer.unwrap_or_default());
    }
    // An abandoned download source lookup just means "no sources found this
    // round"; drop its bookkeeping so the map cannot leak across a
    // long-running download.
    state.ember_download_source_searches.remove(&search_id);
    // A user keyword lookup (slice 10) must still clear `ember_pending` and
    // re-check `search-complete`, or the UI spins forever on the Ember leg.
    if let Some(kw) = state.ember_keyword_searches.remove(&search_id) {
        if let Some(active) = state.active_search_request.as_mut() {
            if active.request_id == kw.request_id {
                active.ember_pending = false;
            }
        }
        maybe_finish_active_search(state, app_handle, kw.request_id);
    }
    if let Some(channel_id) = state.ember_channel_presence_searches.remove(&search_id) {
        flush_channel_presence_if_idle(state, channel_id);
    }
    state.ember_channel_moderation_searches.remove(&search_id);
    rearm_abandoned_settings_lookup(
        &mut state.ember_channel_settings_searches,
        &mut state.channel_settings_fetch_owed,
        search_id,
    );
    state.ember_channel_handoff_searches.remove(&search_id);
    if let Some((channel_id, epoch)) = state.ember_channel_epoch_searches.remove(&search_id) {
        abandon_channel_epoch_lookup(state, channel_id, epoch);
    }
    state.ember_channel_claim_searches.remove(&search_id);
    // A publish-target lookup can end here rather than through
    // `maybe_finish_ember_search`: if every send in its first batch fails, the
    // whole shortlist goes back to Pending, so the search never reports
    // complete, and with no wire request registered nothing re-drives it. The
    // key recovers on its own — the next publish re-queues it — and a publish
    // waiting on it stops waiting.
    if let Some(key) = state.ember_publish_target_lookups.remove(&search_id) {
        note_ember_target_lookup_ended(state, key);
        note_key_record_lookup_ended(state, key, false);
        state.ember_table_coverage.note_abandoned(search_id);
    }
    if let Some(key) = state.ember_key_record_lookups.remove(&search_id) {
        note_key_record_lookup_ended(state, key, false);
    }
    drop_running_ember_companion(state, search_id);
    state.ember_search.remove(search_id);
    state
        .ember_dht_search_requests
        .retain(|_, r| r.search_id != search_id);
}

/// Put a stopped Search More in the state the next Search More expects: no
/// leg running. One stopped while waiting on a page the server had said was
/// there keeps that page owed, so the next Search More asks for it again.
fn settle_stopped_continuation(request: &mut ActiveSearchRequest) {
    request.server_has_more |= request.server_pending;
    request.server_pending = false;
    request.udp_pending = false;
    request.kad_pending = false;
    request.ember_pending = false;
}

pub(super) fn cancel_search_request(state: &mut NetworkState, app_handle: &crate::host::AppHandle, request_id: u64) {
    // Drop in-flight Ember DHT keyword lookups for this request so a
    // cancelled search stops walking (not just unmapping bookkeeping while
    // FIND_VALUE continues until the 60s expiry).
    let ember_sids: Vec<u32> = state
        .ember_keyword_searches
        .iter()
        .filter(|(_, kw)| kw.request_id == request_id)
        .map(|(sid, _)| *sid)
        .collect();
    state
        .ember_keyword_searches
        .retain(|_, kw| kw.request_id != request_id);
    state
        .ember_pending_keyword_results
        .retain(|b| b.request_id != request_id);
    for sid in ember_sids {
        drop_running_ember_companion(state, sid);
        state.ember_search.remove(sid);
        state
            .ember_dht_search_requests
            .retain(|_, r| r.search_id != sid);
    }

    // Match by `request_id` across both IPC-facing search kinds that carry one
    // (keyword `search_files` and `find_notes`, which used to have no cancel
    // path at all and so kept their KAD search alive — wasting a routing-table
    // in-use slot and a search-manager slot — until the search's own lifetime
    // expired well after the IPC caller had already timed out and moved on).
    let cancelled: Vec<SearchId> = state
        .pending_keyword_searches
        .iter()
        .filter(|(_, pending)| pending.request_id == request_id)
        .map(|(sid, _)| *sid)
        .chain(
            state
                .pending_notes_searches
                .iter()
                .filter(|(_, (rid, _))| *rid == request_id)
                .map(|(sid, _)| *sid),
        )
        .collect();

    for sid in &cancelled {
        if let Some(search) = state.search_manager.get_mut(sid) {
            search.mark_completed();
        }
    }

    for sid in &cancelled {
        if let Some(PendingKeywordSearch {
            tx: Some(tx), local_results, ..
        }) = state.pending_keyword_searches.remove(sid)
        {
            let _ = tx.send(local_results);
        }
        if let Some(removed) = state.search_manager.remove(sid) {
            state
                .routing_table
                .release_contacts_in_use(&removed.in_use_ids);
        }
        // Clear any auxiliary per-search bookkeeping keyed by the same sid so a
        // cancelled search can't leave dangling channels/entries behind. Mirrors
        // `finalize_removed_searches`; idempotent (each lookup is a no-op when
        // absent).
        if let Some((_, tx)) = state.pending_notes_searches.remove(sid) {
            let _ = tx.send(Ok(Vec::new()));
        }
        state.download_source_searches.remove(sid);
        state.store_keyword_searches.remove(sid);
        let removed_store_src = state.store_source_searches.remove(sid);
        forget_rendezvous_publish(state, removed_store_src.as_ref());
        state.pending_note_publishes.remove(sid);
    }

    if state
        .pending_server_search
        .as_ref()
        .is_some_and(|pending| pending.request_id == request_id)
    {
        if let Some(mut pending) = state.pending_server_search.take() {
            if let Some(tx) = pending.tx.take() {
                let _ = tx.send(pending.results);
            }
        }
        state.server_search_age = 0;
    }
    drop_queued_server_followup(state, request_id);

    // A stopped search is not continued: the page has already let go of its
    // id. A Search More is the exception, see `continued`.
    if state
        .finished_search
        .as_ref()
        .is_some_and(|finished| finished.request_id == request_id && !finished.continued)
    {
        state.finished_search = None;
    }
    if state
        .active_search_request
        .as_ref()
        .is_some_and(|active| active.request_id == request_id)
    {
        let stopped = state.active_search_request.take();
        state.server_search_age = 0;
        state.server_udp_search_age = 0;
        state.udp_search_queue.clear();
        let mut event = SearchCompleteEvent::done(request_id);
        if let Some(mut request) = stopped.filter(|request| request.continued) {
            settle_stopped_continuation(&mut request);
            event.can_search_more = search_more_available(state, &request);
            state.finished_search = Some(request);
        }
        let _ = app_handle.emit("search-complete", event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absurd_kad_source_count_is_unknown() {
        assert_eq!(kad_source_count(42), 42);
        assert_eq!(kad_source_count(20_000), MAX_KAD_AVAILABILITY);
        assert_eq!(kad_source_count(65_500), MAX_KAD_AVAILABILITY);
        assert_eq!(kad_source_count(65_501), 0);
        assert_eq!(kad_source_count(u64::MAX), 0);
    }

    /// A note's description is cut to the 128 UTF-16 units eMule reads, on a
    /// character boundary.
    #[test]
    fn a_note_comment_is_cut_to_what_emule_reads() {
        assert_eq!(clip_note_comment(&"a".repeat(300)).len(), 128);
        assert_eq!(clip_note_comment(&"あ".repeat(300)).chars().count(), 128);
        assert_eq!(clip_note_comment(&"😀".repeat(100)).chars().count(), 64);
        assert_eq!(clip_note_comment("short"), "short");
    }

    fn row(hash: &str, name: &str) -> SearchResult {
        SearchResult {
            file: crate::types::FileInfo {
                id: hash.to_string(),
                name: name.to_string(),
                path: String::new(),
                size: 1000,
                hash: hash.to_string(),
                aich_hash: String::new(),
                ember_file_hash: String::new(),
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
                shared: false,
                friends_only: false,
                shared_kad: false,
                shared_ed2k: false,
                shared_ember: false,
            },
            peer_id: String::new(),
            peer_name: String::new(),
            availability: 1,
            file_type: String::new(),
            source_addresses: Vec::new(),
            rating: None,
            comment: None,
            media: None,
            spam_rating: 0,
            is_spam: false,
            clean_name: String::new(),
            other_names: Vec::new(),
            result_origin: crate::search::merge::ORIGIN_SERVER_UDP.to_string(),
            origin_server_ip: None,
            spam_reasons: Vec::new(),
            spam_reason_details: Vec::new(),
        }
    }

    fn active(request_id: u64) -> ActiveSearchRequest {
        ActiveSearchRequest {
            udp_pending: true,
            ..ActiveSearchRequest::new(request_id)
        }
    }

    #[test]
    fn a_row_takes_the_name_most_answers_give_it() {
        let hash = "1".repeat(32);
        let mut request = Some(active(5));
        let mut hear = |server: &str, name: &str| {
            let mut batch = vec![row(&hash, name)];
            dedup_streamed_batch_from(&mut request, 5, &mut batch, server);
            let active = request.as_mut().unwrap();
            mark_streamed_hashes(active, &batch);
            active.name_votes.get(&hash, 1000).unwrap().elected(name)
        };
        let size = row(&hash, "x").file.size;
        assert_eq!(size, 1000, "the size asked about above");
        assert!(!hear("1.1.1.1", "wrong.avi"));
        assert!(!hear("2.2.2.2", "Film.avi"), "one against one changes nothing");
        assert!(!hear("2.2.2.2", "Film.avi"), "nor does one repeating itself");
        assert!(hear("3.3.3.3", "Film.avi"));
        assert!(!hear("4.4.4.4", "wrong.avi"), "two against two keeps it");
        assert!(hear("5.5.5.5", "Film.avi"));

        // Not on screen yet, a row comes in under the name most gave it.
        let mut request = Some(active(5));
        for (server, name) in [("1.1.1.1", "Film.avi"), ("2.2.2.2", "Film.avi"), ("2.2.2.9", "wrong.exe")] {
            let mut batch = vec![row(&hash, name)];
            dedup_streamed_batch_from(&mut request, 5, &mut batch, server);
            assert_eq!(batch[0].file.name, "Film.avi");
        }
    }

    #[test]
    fn a_stopped_search_more_keeps_an_unread_server_page_owed() {
        let mut request = ActiveSearchRequest {
            server_pending: true,
            kad_pending: true,
            ember_pending: true,
            continued: true,
            ..active(3)
        };
        settle_stopped_continuation(&mut request);
        assert!(request.server_has_more);
        assert!(
            !(request.server_pending || request.udp_pending || request.kad_pending || request.ember_pending),
            "no leg may stay pending, or the next Search More never completes"
        );

        // Stopped after the server's leg had ended: what it said then stands.
        let mut request = ActiveSearchRequest { continued: true, ..active(4) };
        settle_stopped_continuation(&mut request);
        assert!(!request.server_has_more);
        assert!(!request.udp_pending);
    }

    /// The dropped re-sighting's name has to reach the batch context, or a
    /// hash re-advertised under new names by other servers is never seen as
    /// "same file, many names".
    #[test]
    fn dedup_hands_resighted_names_to_the_batch_context() {
        let target = "1".repeat(32);
        let mut request = Some(active(7));
        let mut first: Vec<SearchResult> = std::iter::once(row(&target, "Original Name Alpha.mkv"))
            .chain((2..10).map(|i| row(&format!("{i:032x}"), &format!("Unrelated Title {i}.mkv"))))
            .collect();
        assert!(dedup_streamed_batch(&mut request, 7, &mut first).is_empty());
        let a = request.as_mut().unwrap();
        a.batch_spam.absorb(&first);
        mark_streamed_hashes(a, &first);

        let mut second = vec![
            row(&target, "Garden Planner Deluxe.mkv"),
            row(&target, "Ocean Documentary Series.mkv"),
            row(&target, "Jazz Piano Collection.mkv"),
        ];
        let resights = dedup_streamed_batch(&mut request, 7, &mut second);
        assert_eq!(resights.len(), 3);
        assert!(second.is_empty());

        let batch = &mut request.as_mut().unwrap().batch_spam;
        assert!(batch.has_pending_resights());
        let prev = batch.colliding_hashes();
        batch.absorb(&second);
        let upgrades = batch.upgrade_rows(&prev, &HashSet::new());
        assert_eq!(
            upgrades.iter().map(|r| r.file.hash.as_str()).collect::<Vec<_>>(),
            [target.as_str()]
        );
    }

    #[test]
    fn a_packet_of_only_resightings_runs_only_while_batch_stats_are_on() {
        let resighted = |batch: &mut crate::search::spam::BatchSpamContext| {
            batch.note_resighted(&[row(&"2".repeat(32), "Some Title.mkv")]);
        };

        let mut batch = crate::search::spam::BatchSpamContext::default();
        assert!(!enrichment_has_work(true, Some(&mut batch), true), "nothing queued, nothing to do");
        resighted(&mut batch);
        assert!(enrichment_has_work(true, Some(&mut batch), true));
        assert!(batch.has_pending_resights(), "kept for the absorb that follows");

        // Filter off or relaxed: the queue is dropped, so it cannot keep an
        // empty packet running or grow until it caps.
        assert!(!enrichment_has_work(true, Some(&mut batch), false));
        assert!(!batch.has_pending_resights());
        resighted(&mut batch);
        assert!(enrichment_has_work(false, Some(&mut batch), false), "real rows always run");
        assert!(!batch.has_pending_resights());

        assert!(!enrichment_has_work(true, None, true));
        assert!(enrichment_has_work(false, None, false));
    }

    fn sourced(hash: &str, origin: &str, availability: u32) -> SearchResult {
        SearchResult {
            availability,
            result_origin: origin.to_string(),
            ..row(hash, "Some Title.mkv")
        }
    }

    fn passes(a: &ActiveSearchRequest, r: &SearchResult) -> bool {
        crate::search::merge::result_matches_client_filters(
            r,
            a.file_type_filter.as_deref(),
            a.min_size,
            a.max_size,
            a.file_extension.as_deref(),
            a.min_availability,
        )
    }

    #[test]
    fn min_sources_judges_a_new_file_on_every_servers_sources() {
        let hash = "3".repeat(32);
        let none = HashSet::new();
        let mut a = active(1);
        a.min_availability = Some(10);

        let mut first = vec![sourced(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 6)];
        note_ed2k_batch_availability(&mut a, &mut first, &none);
        assert!(!passes(&a, &first[0]), "6 sources alone are under the minimum");
        assert_eq!(a.ed2k_noted_total(&hash, 1000), Some(6), "but they are kept");
        assert_eq!(a.udp_found_sources, 0, "a dropped row is not a found result");

        let mut second = vec![sourced(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 6)];
        note_ed2k_batch_availability(&mut a, &mut second, &none);
        assert_eq!(second[0].availability, 12);
        assert!(passes(&a, &second[0]));
        assert_eq!(
            a.udp_found_sources,
            ED2K_SEARCH_SOURCE_CAP,
            "the file is charged in full once it is shown"
        );
        assert_eq!(a.ed2k_found_sources, ED2K_SEARCH_SOURCE_CAP);
    }

    /// The batch path charges the counters exactly as the per-row path did for
    /// rows that pass, so a search without filters stops where it used to.
    #[test]
    fn the_batch_path_counts_like_the_per_row_path_without_filters() {
        let none = HashSet::new();
        let rows = || {
            vec![
                sourced(&"4".repeat(32), crate::search::merge::ORIGIN_SERVER_UDP, 2),
                sourced(&"5".repeat(32), crate::search::merge::ORIGIN_SERVER_UDP, 9),
                sourced(&"4".repeat(32), crate::search::merge::ORIGIN_SERVER_UDP, 1),
                sourced("", crate::search::merge::ORIGIN_SERVER_UDP, 3),
            ]
        };
        let mut by_row = active(1);
        let _ = note_ed2k_search_results(&mut by_row, &rows(), &none);
        let mut by_batch = active(1);
        note_ed2k_batch_availability(&mut by_batch, &mut rows(), &none);
        assert_eq!(by_batch.udp_found_sources, by_row.udp_found_sources);
        assert_eq!(by_batch.ed2k_found_sources, by_row.ed2k_found_sources);
        assert_eq!(by_batch.ed2k_noted_sources, by_row.ed2k_noted_sources);

        // A TCP re-list repeats the same server, so the larger figure stands.
        let hash = "6".repeat(32);
        let mut tcp = active(1);
        for n in [4, 3] {
            let mut batch = vec![sourced(&hash, crate::search::merge::ORIGIN_SERVER_TCP, n)];
            note_ed2k_batch_availability(&mut tcp, &mut batch, &none);
            assert_eq!(batch[0].availability, 4);
        }
        assert_eq!(tcp.udp_found_sources, 0, "TCP never spends the UDP backstop");
    }

    #[test]
    fn a_row_the_filters_drop_spends_nothing_of_the_udp_backstop() {
        let none = HashSet::new();
        let mut a = active(1);
        a.file_extension = Some("flac".to_string());
        let mut batch: Vec<SearchResult> = (0..50)
            .map(|i| sourced(&format!("{i:032x}"), crate::search::merge::ORIGIN_SERVER_UDP, 20))
            .collect();
        note_ed2k_batch_availability(&mut a, &mut batch, &none);
        assert_eq!(a.udp_found_sources, 0);
        assert_eq!(a.ed2k_found_sources, 0);
    }

    fn sized(hash: &str, origin: &str, availability: u32, size: u64) -> SearchResult {
        let mut r = sourced(hash, origin, availability);
        r.file.size = size;
        r
    }

    /// The connected server's count and the other servers' counts are
    /// different servers' sources: a file with 6 over TCP and 6 over UDP has
    /// 12, and the connected server repeating its 6 on a More page leaves it
    /// at 12.
    #[test]
    fn the_connected_servers_count_adds_to_the_sweeps() {
        use crate::search::merge::{ORIGIN_SERVER_TCP, ORIGIN_SERVER_UDP};
        let hash = "7".repeat(32);
        let none = HashSet::new();
        let mut a = active(1);
        a.min_availability = Some(10);
        for (origin, n, total) in [
            (ORIGIN_SERVER_TCP, 6, 6),
            (ORIGIN_SERVER_UDP, 6, 12),
            (ORIGIN_SERVER_TCP, 6, 12),
            (ORIGIN_SERVER_TCP, 8, 14),
            (ORIGIN_SERVER_UDP, 2, 16),
        ] {
            let mut batch = vec![sourced(&hash, origin, n)];
            note_ed2k_batch_availability(&mut a, &mut batch, &none);
            assert_eq!(batch[0].availability, total, "{origin} {n}");
        }
        assert_eq!(a.ed2k_noted_total(&hash, 1000), Some(16));

        let mut b = active(2);
        let _ = note_ed2k_search_results(&mut b, &[sourced(&hash, ORIGIN_SERVER_UDP, 6)], &none);
        let _ = note_ed2k_search_results(&mut b, &[sourced(&hash, ORIGIN_SERVER_TCP, 6)], &none);
        assert_eq!(b.ed2k_noted_total(&hash, 1000), Some(12), "the per-row path agrees");
    }

    /// A row pairing a real hash with another size is a file of its own: it
    /// neither borrows the real file's count nor adds to it, and a row with no
    /// size joins the first sized one, as the merge has it.
    #[test]
    fn each_size_of_a_hash_keeps_its_own_count() {
        use crate::search::merge::ORIGIN_SERVER_UDP;
        let hash = "8".repeat(32);
        let none = HashSet::new();
        let mut a = active(1);
        a.min_availability = Some(10);

        let mut real = vec![sized(&hash, ORIGIN_SERVER_UDP, 9, 1000)];
        note_ed2k_batch_availability(&mut a, &mut real, &none);
        let mut fake = vec![sized(&hash, ORIGIN_SERVER_UDP, 4, 777)];
        note_ed2k_batch_availability(&mut a, &mut fake, &none);
        assert_eq!(fake[0].availability, 4, "the fake size borrows nothing");
        assert!(!passes(&a, &fake[0]));
        let mut unknown = vec![sized(&hash, ORIGIN_SERVER_UDP, 2, 0)];
        note_ed2k_batch_availability(&mut a, &mut unknown, &none);
        assert_eq!(unknown[0].availability, 11, "an unknown size joins the first sized row");

        assert_eq!(a.ed2k_noted_total(&hash, 1000), Some(11));
        assert_eq!(a.ed2k_noted_total(&hash, 777), Some(4));
        assert_eq!(a.ed2k_noted_total(&hash, 0), Some(11));
        assert_eq!(a.ed2k_noted_sources.len(), 2);

        let mut dht = active(2);
        let kad_row = |size: u64, n: u32| SearchResult {
            result_origin: crate::search::merge::ORIGIN_KAD.to_string(),
            ..sized(&hash, ORIGIN_SERVER_UDP, n, size)
        };
        let mut rows = vec![kad_row(1000, 5), kad_row(777, 3)];
        note_dht_availability(&mut dht, &mut rows, DhtBatchKind::Incremental);
        assert_eq!((rows[0].availability, rows[1].availability), (5, 3));
        assert_eq!(dht.dht_noted_availability.get(&hash, 777).map(|n| n.kad), Some(3));
    }

    /// Sources first reported without a size belong to the file once its
    /// size turns up, rather than being left behind under an unknown size.
    #[test]
    fn an_unknown_size_entry_becomes_the_first_sized_one() {
        use crate::search::merge::ORIGIN_SERVER_UDP;
        let hash = "9".repeat(32);
        let none = HashSet::new();
        let mut a = active(1);
        let _ = note_ed2k_search_results(&mut a, &[sized(&hash, ORIGIN_SERVER_UDP, 3, 0)], &none);
        let _ = note_ed2k_search_results(&mut a, &[sized(&hash, ORIGIN_SERVER_UDP, 4, 1000)], &none);
        assert_eq!(a.ed2k_noted_total(&hash, 1000), Some(7));
        assert_eq!(a.ed2k_noted_sources.len(), 1);
        assert_eq!(a.ed2k_found_sources, 5, "charged as one file, capped once");
    }

    /// Both sizes of a hash are on screen as rows of their own, so a later
    /// row of either is a re-sight rather than another new row every batch;
    /// past the per-hash bound a further size is dropped.
    #[test]
    fn a_re_sight_of_either_size_is_recognised() {
        let hash = "a".repeat(32);
        let mut request = Some(active(3));
        let shown = vec![
            sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 1000),
            sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 777),
        ];
        mark_streamed_hashes(request.as_mut().unwrap(), &shown);

        let mut batch = vec![
            sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 777),
            sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 1000),
            sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 0),
            sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 555),
        ];
        let resights = dedup_streamed_batch(&mut request, 3, &mut batch);
        assert_eq!(resights.iter().map(|r| r.file.size).collect::<Vec<_>>(), [777, 1000, 0]);
        assert_eq!(batch.iter().map(|r| r.file.size).collect::<Vec<_>>(), [555]);

        let more: Vec<SearchResult> = [555, 444, 333]
            .iter()
            .map(|&size| sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, size))
            .collect();
        mark_streamed_hashes(request.as_mut().unwrap(), &more);
        assert!(request.as_ref().unwrap().streamed_hashes[&hash].len() >= MAX_STREAMED_SIZES_PER_HASH);
        let mut batch = vec![
            sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 444),
            sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 222),
        ];
        let resights = dedup_streamed_batch(&mut request, 3, &mut batch);
        assert_eq!(resights[0].file.size, 444);
        assert_eq!(resights.len(), 1);
        assert!(batch.is_empty(), "a further size is dropped");
    }

    /// Made-up sizes arriving first cannot keep the real one out: it is let in
    /// once someone else gives it too, and only so many are.
    #[test]
    fn a_size_past_the_cap_is_let_in_when_another_server_gives_it() {
        let hash = "c".repeat(32);
        let row = |size: u64| sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, size);
        let mut request = Some(active(6));
        let mut arrive = |rows: Vec<SearchResult>, server: &str| {
            let mut batch = rows;
            let resights = dedup_streamed_batch_from(&mut request, 6, &mut batch, server);
            mark_streamed_hashes(request.as_mut().unwrap(), &batch);
            (batch.len(), resights.len(), request.as_ref().unwrap().streamed_hashes[&hash].len())
        };
        let flood = || (1..=40).map(row).collect::<Vec<_>>();
        assert_eq!(arrive(flood(), "9.9.9.9"), (4, 0, 4), "one reply brings no more than the cap");
        assert_eq!(arrive(flood(), "9.9.9.9"), (0, 4, 4), "nor does it by repeating itself");

        assert_eq!(arrive(vec![row(700)], "1.1.1.1").0, 0, "one server's word is not enough");
        assert_eq!(arrive(vec![row(700)], "1.1.1.1").0, 0, "however often it is given");
        assert_eq!(arrive(vec![row(700)], "2.2.2.2"), (1, 0, 5));
        assert_eq!(arrive(vec![row(700)], "3.3.3.3"), (0, 1, 5), "a re-sight from then on");

        for size in 800..900 {
            arrive(vec![row(size)], "1.1.1.1");
            arrive(vec![row(size)], "2.2.2.2");
        }
        let request = request.unwrap();
        assert_eq!(request.streamed_hashes[&hash].len(), MAX_CONFIRMED_SIZES_PER_HASH);
        assert_eq!(request.refused_sizes[&hash].len(), MAX_REFUSED_SIZES_PER_HASH);
    }

    /// The size most publishers give gets in, wherever it comes in the batch.
    #[test]
    fn a_batch_past_the_cap_keeps_the_size_most_give() {
        let hash = "d".repeat(32);
        let row = |size: u64, publishers: u32| {
            sized(&hash, crate::search::merge::ORIGIN_EMBER, publishers, size)
        };
        let mut request = Some(active(8));
        let mut batch = vec![row(1, 1), row(2, 1), row(3, 1), row(4, 1), row(700, 6)];
        dedup_streamed_batch(&mut request, 8, &mut batch);
        assert_eq!(batch.iter().map(|r| r.file.size).collect::<Vec<_>>(), [700, 1, 2, 3]);
    }

    /// A UDP reply is matched to a search only by the server it came from, so
    /// a slow answer to the previous search is held to this one's words, as
    /// the connected server's replies are.
    #[test]
    fn a_udp_reply_row_must_share_a_word_with_the_search() {
        let mut a = active(5);
        assert!(a.reply_row_matches("anything.avi"), "no words: every row");
        a.reply_match_terms = vec!["matrix".to_string(), "reloaded".to_string()];
        assert!(a.reply_row_matches("The.MATRIX.1999.avi"));
        assert!(!a.reply_row_matches("ubuntu-24.04.iso"));
    }

    /// A row streamed before its size was known stands for the first size
    /// that turns up, and a second size after that is a file of its own.
    #[test]
    fn a_row_streamed_without_a_size_takes_the_first_one_seen() {
        let hash = "b".repeat(32);
        let mut request = Some(active(4));
        mark_streamed_hashes(
            request.as_mut().unwrap(),
            &[sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 0)],
        );
        let mut first = vec![sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 1000)];
        assert_eq!(dedup_streamed_batch(&mut request, 4, &mut first).len(), 1);
        let mut second = vec![sized(&hash, crate::search::merge::ORIGIN_SERVER_UDP, 1, 777)];
        assert!(dedup_streamed_batch(&mut request, 4, &mut second).is_empty());
        assert_eq!(second.len(), 1);
    }
}
