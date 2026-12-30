use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

use tracing::{debug, trace, warn};

use super::messages::{record_anchor, ResumeAnchors, MAX_RESUME_ANCHORS};
use super::publish::SignedRecord;
use super::routing::RoutingTable;
use super::{EmberContact, EmberNodeId, ALPHA, K_BUCKET_SIZE};

/// Maximum concurrent searches.
const MAX_ACTIVE_SEARCHES: usize = 64;

/// How much of that pool automatic work may occupy.
///
/// The cap is one pool shared by everything, and almost every creator is
/// background: channel presence starts a walk a second, download source
/// lookups up to one a second, bucket refresh a few more, and publish-target
/// lookups up to eight at a time while a publish waits on them.
/// Each of those retries on its own tick, so a refusal costs them nothing. The
/// user's keyword search has no second chance — `start_find_value` returning
/// `None` drops the Ember leg for that query, the results arrive KAD-only, and
/// nothing says so. Holding a quarter of the pool back means the one search
/// somebody is actually waiting on is never the one turned away.
const MAX_BACKGROUND_SEARCHES: usize = MAX_ACTIVE_SEARCHES * 3 / 4;

/// How much of the pool the extra walks of keyword searches may occupy — a
/// search's second spelling and its `OR` branches.
///
/// Those walks only widen a search that is already running, so they stop short
/// of the last few slots, which stay for the next search the user starts.
const MAX_FEEDING_SEARCHES: usize = MAX_ACTIVE_SEARCHES - 4;

/// How long a search can run before being considered timed out.
const SEARCH_TIMEOUT_SECS: u64 = 60;

/// Distinct files a search may collect from the network before it stops.
///
/// KAD's budget is the same number (`SEARCHFILE_TOTAL` and
/// `SEARCHKEYWORD_TOTAL`, both 300) and deliberately the same currency: its
/// keyword index holds one entry per file and folds every later publisher of
/// that file into it (`CIndexed::AddKeyword` calls `MergeIPsAndFilenames`), so
/// 300 answers there are 300 rows.
///
/// Ember cannot fold records together, because each is signed by the publisher
/// that wrote it and a merged record would have no signer. Publishers arrive as
/// separate blobs instead, so counting *blobs* made this budget mean "300
/// divided by how widely these files are shared" — a keyword whose files had
/// ten sharers apiece stopped the walk at thirty rows. Only a blob that buys
/// something new is charged: a file the search does not have yet for a keyword
/// record, and every record for anything else, since the source records under
/// one file's key all name that same file and each is a different source.
pub const MAX_SEARCH_RESULTS: usize = 300;

/// Blobs a search will hold while reaching for [`MAX_SEARCH_RESULTS`].
///
/// The file budget stops charging for repeat publishers, so something has to
/// keep charging for the bytes: without this, a key whose records are all for
/// the same few files would be walked, verified and buffered to the last node.
///
/// Four times the file budget is the compromise. Twelve hundred blobs where the
/// budget itself used to stop the walk at three hundred, so it is never worse
/// than counting blobs was, and it reaches the full three hundred rows on any
/// key whose files average four publishers or fewer — the ordinary case. Past
/// that the walk still ends on blobs, having collected four times the rows.
const MAX_SEARCH_RESULT_BLOBS: usize = MAX_SEARCH_RESULTS * 4;

/// The same two limits for a walk of one shard of a public index
/// ([`IterativeSearch::mark_index_lookup`]), which is after everything filed
/// there: what one storer holds under a key at most, and twice that in blobs,
/// for the copies of one listing that storers hold at different ages.
///
/// At [`MAX_SEARCH_RESULTS`], twenty identities filing what a storer takes from
/// each ended every walk of a shard before a new listing was read.
const MAX_INDEX_RESULTS: usize = 1000;
const MAX_INDEX_RESULT_BLOBS: usize = MAX_INDEX_RESULTS * 2;

/// Listings of one publisher an index walk is charged for: as many feeds as an
/// identity may keep. Twice that are taken, as a storer keeps twice that, so
/// withdrawals leave room for the feeds listed since; the rest are junk.
const MAX_LISTINGS_CHARGED_PER_PUBLISHER: usize = crate::network::ember::feed::FEEDS_PER_IDENTITY;
const MAX_LISTINGS_TAKEN_PER_PUBLISHER: usize = 2 * MAX_LISTINGS_CHARGED_PER_PUBLISHER;

/// Records our own store may seed into a search before the walk begins.
///
/// Half, so the network always has room. The local seed used to be limited to
/// whatever fitted one datagram — about five records — purely as a side effect of
/// sharing the wire packer, and lifting that (correctly: nothing is being sent)
/// exposed the real hazard. A node that stores a popular key could seed all 300
/// results; remote replies used to complete the search the moment the combined
/// budget was full. Local seed no longer counts toward that budget, so the walk
/// still descends. Half the slots are reserved so the network always has room.
const MAX_LOCAL_SEED_RESULTS: usize = MAX_SEARCH_RESULTS / 2;

/// Blobs one responder (see [`Responder`]) may offer a single search, whether
/// or not they are kept.
///
/// `check_complete` ends a `FIND_VALUE` the moment the result budget is full,
/// so whoever fills it decides when the walk stops. A quarter means a flooder
/// needs four distinct /24s on the shortlist to crowd the walk out early
/// instead of managing it alone, and [`MAX_PAGES_PER_NODE`] is sized so an
/// honest node holding that much of a popular key can actually hand over its
/// whole allowance — this cap, not the round trips, is what decides one peer's
/// share.
///
/// Charged per *distinct* blob offered, not per blob accepted. Counting only
/// what survives verification would leave junk free: a forged blob costs a slot
/// in the dedup set and a signature check either way, and a peer that sends
/// nothing but junk would never reach its own limit.
///
/// A repeat is the one thing not charged — of a blob this search already holds,
/// or of one it already turned away from the same node — because the responder
/// is not the only reason one arrives: a page resuming at a record it passed
/// over re-sends the tail of the previous page by design. A record the per-file
/// share turns away is charged the first time, like any other offer.
/// Duplicates cannot fill the result budget this cap protects — dedup drops
/// them before `MAX_SEARCH_RESULTS` sees them — so charging for them only ever
/// cut a well-stocked storer off part-way through its own key.
///
/// Only the share while the walk still has somewhere to go — see
/// [`IterativeSearch::per_node_result_allowance`] for the tier that applies once
/// the shortlist is exhausted.
const MAX_RESULTS_PER_NODE: usize = MAX_SEARCH_RESULTS / 4;

/// Keyword records naming one file and one digest that a responder (see
/// [`Responder`]) may contribute to a search on its own word.
///
/// A keyword row's availability and complete-sources count the distinct
/// publishers behind it, and its digest is the one most of them name. A record
/// proves only the key it carries and keys are free, so without this one
/// responder could return seventy-five records for a popular file, each signed
/// by a fresh key, and decide both: lift a fake to the top of a list sorted by
/// sources, or out-vote the file's real BLAKE3 digest so the download a click
/// starts fails its content check.
///
/// Per digest, with "names none" a digest of its own, because a storer returns
/// what it holds in its own order and anyone may STORE to it. Shared across the
/// file, the share would go to whichever records come first, so records planted
/// on an honest storer under a fake digest could fill it and leave the real
/// digest's publishers nothing. Per digest, each claim a storer holds gets its
/// own share. What one node can add to a row by inventing digests is bounded
/// where the row is built, which counts only the publishers that agree with it.
///
/// A record the share turns away is held rather than dropped — see
/// [`IterativeSearch::turned_away`] — and taken once a node in another /24
/// returns the same blob, or once the walk ends with the node that offered it
/// the only one to have returned a record. Our own store's seed is held to the
/// same share, as one more responder.
pub(super) const MAX_PUBLISHERS_PER_FILE_PER_NODE: usize = 5;

/// Turned-away records one responder may unlock per file and digest by
/// returning a second copy.
///
/// A second copy is taken as independent word, but anyone may STORE to an
/// honest node, so a record planted there is "confirmed" by it. Bounding what
/// one confirmer unlocks keeps that linear in the storers an attacker reaches,
/// while an honest popular file answered by two storers still shows most of
/// its publishers.
const MAX_CONFIRMED_PER_FILE_PER_NODE: usize = 4 * MAX_PUBLISHERS_PER_FILE_PER_NODE;

/// How many times one node may be queried within a single search.
///
/// A timeout is not proof a node is gone — it may have been mid-handshake,
/// briefly saturated, or the datagram may simply have been lost. Marking it
/// failed forever on the first miss threw away real peers on lossy paths. Two
/// is the smallest value that tolerates a single loss, and it bounds the extra
/// work at one repeat query per node so a search still converges.
///
/// The second attempt goes out when the first stalls, not once it has timed
/// out ([`IterativeSearch::note_resent`]), so a silent node holds the walk's
/// end for one query timeout rather than two. A node whose handshake never
/// completed gets no second one — see
/// [`QueryFailure::HandshakeNeverCompleted`].
const MAX_QUERY_ATTEMPTS: u8 = 2;

/// Shortlist entries one responder's contacts may occupy.
///
/// The node IDs inside a `FOUND_NODE` are the sender's to invent, so without a
/// quota one peer answering the first round could fill the top of the shortlist
/// with IDs closer than every real node, at addresses nobody answers. The walk
/// dispatches those first and each waits out the twelve-second queued-query
/// budget behind a handshake that never completes, so seventeen of them, α at a
/// time, spend most of `SEARCH_TIMEOUT_SECS` — all of it, at two attempts —
/// before a single honest hop is taken.
///
/// A bucket's worth spread across one round of α answers is k/α each, so a
/// round of honest answers still fills the shortlist while one liar holds at
/// most a fifth of it. The closest contacts a responder names are the ones
/// kept. Seeds from our own table and pinned session peers were referred by
/// nobody and are exempt.
const MAX_SHORTLIST_ENTRIES_PER_REFERRER: usize = K_BUCKET_SIZE.div_ceil(ALPHA);

/// Shortlist entries one /24 (IPv6 /48) may hold, and one address. The same
/// limits the routing table keeps on the nearest twenty
/// (`routing::keep_nearest_diverse`). Node ids are free, so without these one
/// host naming its own keys, ground close to the target, filled the closest
/// set: a `FIND_NODE` then ended on it and our records were published to it
/// alone, and a keyword walk settled once it had answered.
const MAX_SHORTLIST_ENTRIES_PER_SUBNET: usize = 3;
const MAX_SHORTLIST_ENTRIES_PER_IP: usize = 2;

/// Entries a `FIND_NODE` keeps past the k closest that can still answer.
///
/// A node learned from a `FOUND_NODE` is trimmed at rank k before anyone knows
/// which of the k are dead. When one then never answered, the live node behind
/// it had been dropped already and nothing named it again, so a publish-target
/// lookup ended on fewer than k nodes and the record got that many copies
/// fewer. The end rule reads only the k closest live entries, so a spare is
/// asked only while a query slot has nothing nearer to do.
const FIND_NODE_SPARES: usize = ALPHA;

/// Firsthand session peers [`IterativeSearch::seed_extra_contacts`] may pin
/// onto one shortlist.
///
/// Pins are exempt from the k-trim, so they are additive to the Kademlia
/// shortlist rather than competing with it, and `FIND_VALUE` exhausts the
/// shortlist rather than converging early. Half a bucket keeps the LAN/island
/// publishers this exists to reach without letting them dominate the walk —
/// the session table can hold 64, more than three times `K_BUCKET_SIZE`, and
/// querying all of them at `MAX_QUERY_ATTEMPTS` does not fit inside
/// `SEARCH_TIMEOUT_SECS` at ALPHA concurrency.
const MAX_PINNED_EXTRA_CONTACTS: usize = super::K_BUCKET_SIZE / 2;

/// Distinct nodes one search may ask. Retries of a node already asked are not
/// counted.
///
/// Nothing else bounds it. A `FIND_VALUE` walks until its shortlist runs out,
/// so a chain of identities that each answer at once and name the next kept a
/// search walking, and verifying what they sent, for the whole of
/// `SEARCH_TIMEOUT_SECS` on the task that also drives eD2K and KAD. An honest
/// walk asks its seeds and the few buckets' worth of nodes it passes on the
/// way down to the k closest, so five buckets and the pinned session peers is
/// well past it. Once spent, the walk ends when what it has outstanding has
/// answered.
const MAX_NODES_QUERIED_PER_SEARCH: usize = 5 * K_BUCKET_SIZE + MAX_PINNED_EXTRA_CONTACTS;

/// Publisher signatures one search may check before it ends.
///
/// The per-responder allowances bound what each /24 costs, not how many /24s
/// answer. Twice the blobs a search will hold: dedup runs ahead of
/// verification, so an honest walk checks each record about once, and records
/// the per-file share turns away are checked as well.
const MAX_BLOBS_VERIFIED_PER_SEARCH: usize = 2 * MAX_SEARCH_RESULT_BLOBS;

/// Of those, the ones that may go to records the search does not show (see
/// [`IterativeSearch::vouch_for_unshown`]).
///
/// Half, so they can neither end a search nor leave it short of checks: what is
/// left still covers every blob it may hold. Past it such a record only stops
/// earning its node pages.
const MAX_UNSHOWN_VERIFIED_PER_SEARCH: usize = MAX_BLOBS_VERIFIED_PER_SEARCH / 2;
/// And to those of one responder, so that one host cannot spend them all. More
/// than the page rate asks of a node paged to its last page.
const MAX_UNSHOWN_VERIFIED_PER_NODE: usize = MAX_UNSHOWN_VERIFIED_PER_SEARCH / 4;
const _: () = assert!(
    MAX_UNSHOWN_VERIFIED_PER_NODE >= (MAX_PAGES_PER_NODE_EXHAUSTED as usize + 1) * MIN_RECORDS_PER_PAGE_TO_CONTINUE
);

/// Consecutive responses that bring nothing closer before a `FIND_NODE` walk
/// calls itself converged.
///
/// One round's worth: with [`ALPHA`] queries outstanding, this many answers in a
/// row that fail to improve on the best node we have seen means the frontier has
/// stopped moving. That is necessary but not sufficient. Kademlia's own
/// termination rule is that a lookup ends once it has heard from the k closest
/// nodes it knows of, which [`IterativeSearch::closest_have_responded`] checks;
/// continuing past that is spending round trips to re-learn what we already
/// have.
///
/// Deliberately not applied to `FIND_VALUE`. There, every extra node asked is
/// another chance at a record the closer ones did not hold, so recall is worth
/// more than the saved traffic — the walk keeps going until it runs out of
/// shortlist.
const STALE_RESPONSES_TO_CONVERGE: u8 = ALPHA as u8;

/// Records a `FOUND_VALUE` page carries, packed against
/// [`super::messages::MAX_FOUND_VALUE_RECORD_BYTES`] (1231).
///
/// An estimate, and only ever used to size [`MAX_PAGES_PER_NODE`]. A node whose
/// records run larger fits fewer per page and runs out of pages before it runs
/// out of allowance, which costs it the tail of what it was welcome to send.
///
/// **Three, not five, because keyword records grew a media block.** Five was
/// right when a record was header + name + signature: 115 + 40 + 64, plus the
/// 2-byte length prefix, is 221 bytes, and 1231/221 is 5. A record carrying
/// duration, bitrate, codec, artist, album and title costs around 295 — four per
/// page — and one with every text field at its cap costs 450, which is two. At
/// five, a node holding a music keyword would be allowed 75 blobs and reach 60 of
/// them, which is the same "the round trips are the binding limit, not the
/// allowance" failure [`MAX_PAGES_PER_NODE`] was raised to fix, reintroduced by
/// the media block rather than by long names.
///
/// Three covers the ordinary media record with room to spare and still leaves the
/// worst case short — but that case is bounded by the earned tier in
/// [`IterativeSearch::per_node_page_allowance`], which grants a page per page's
/// worth actually delivered, so a node genuinely sending large records earns the
/// pages to finish.
///
/// Keyword records, because they are what a user waits on. A source record
/// carries a contact block and a callback trailer, so two or three fit a page
/// and a storer reaches around half its allowance; sizing the ceiling for those
/// instead would be dozens of round trips per node for a budget KAD caps at
/// twenty answers in total (`SEARCHFINDSOURCE_TOTAL`).
const RECORDS_PER_UNFRAGMENTED_PAGE: usize = 3;

/// Average records per page a node must sustain to keep paging past the base
/// ceiling.
///
/// A *rate*, not a price. Charging a fixed number of records per extra page —
/// which is what this was first written as — cannot separate the two cases it
/// needs to: set the price low enough that an honest node serving three records a
/// page can still reach its allowance, and a peer serving one record a page earns
/// nearly as fast. An average distinguishes them by construction, because the
/// drip-feeder's average is below the floor from its first page and never
/// recovers, while any node genuinely filling datagrams is far above it forever.
///
/// Two, because [`RECORDS_PER_UNFRAGMENTED_PAGE`] is three and the worst-case
/// media record still fits two: the floor has to sit at or under what an honest
/// node actually manages, or it disqualifies the nodes it exists to serve.
const MIN_RECORDS_PER_PAGE_TO_CONTINUE: usize = 2;

/// Extra `FIND_VALUE` pages one node may be asked for within a single search.
///
/// A datagram carries only a few keyword records, so on a popular key the
/// first answer is a small fraction of what the responder holds. Paging is how
/// the rest becomes reachable, but it is also the one mechanism here that lets a
/// *responder* decide how many queries we send — it reports the total — so it
/// needs a ceiling that does not depend on that claim.
///
/// Sized so that ceiling is never the binding one: a node gets exactly the
/// pages its [`MAX_RESULTS_PER_NODE`] allowance can be spent in, and the
/// allowance decides its share. A fixed eight reached about forty-five records
/// of the seventy-five a node was welcome to send, which cost nothing where
/// twenty nodes hold the key and everything where one or two do — and one or
/// two is what a young overlay, or an unpopular keyword on any overlay, looks
/// like. KAD does not ration this at all: `CIndexed::SendValidKeywordResult`
/// answers a single request with up to 300 results, split across as many
/// datagrams as they take.
const MAX_PAGES_PER_NODE: u8 = (MAX_RESULTS_PER_NODE / RECORDS_PER_UNFRAGMENTED_PAGE) as u8;

/// The same ceiling once the shortlist is exhausted, sized to the whole result
/// budget for the same reason: the offer allowance should decide how much of a
/// key one node serves, not the round trips. Reached only when there is nothing
/// left to walk to, so the extra queries cannot come at the expense of a hop the
/// search would otherwise have taken — and `SEARCH_TIMEOUT_SECS` still bounds
/// how many of them actually fit.
const MAX_PAGES_PER_NODE_EXHAUSTED: u8 = (MAX_SEARCH_RESULTS / RECORDS_PER_UNFRAGMENTED_PAGE) as u8;
/// The same for an index walk, whose budget is larger: see [`MAX_INDEX_RESULTS`].
const MAX_INDEX_PAGES_PER_NODE_EXHAUSTED: u8 = 250;
/// Pages a node of an index walk is granted once nothing binds its share,
/// before it has to earn more. Twice the ordinary grant: storers hold a shard
/// in slightly different orders, so finding all of it takes reading most of it
/// from two of them, and the second reading brings little that is new.
const MAX_INDEX_PAGES_PER_NODE: u8 = 2 * MAX_PAGES_PER_NODE;

/// Responders that page a one-word keyword search's key from the front, in
/// order. Any others that hold it read elsewhere in the key: see
/// [`IterativeSearch::next_spread_window`].
///
/// Replicas hold a key in much the same order, since each appends a record as
/// it arrives. Paging all of them from the front fetched the same first
/// hundred records twenty times over, earned none of them the pages to go
/// further, and ended the search on those. Two still read in order, so a key
/// their pages can reach is read whole however the others are ordered, and a
/// record is seen from two responders, which a digest needs to be corroborated.
/// With only one or two holders nothing is spread at all.
const IN_ORDER_READERS: usize = 2;

/// Positions of a key the spread readers share out. A storer holds at most a
/// thousand records under one key, so a larger total is a claim, not a list.
const SPREAD_POSITIONS: usize = 1024;

/// Records a page still on its way is taken to carry, when choosing where the
/// next one starts.
const SPREAD_PAGE_GUESS: u16 = 4;

/// Pages in a row that bring nothing new before a spread reader stops, once
/// two responders have read every position it could go to. Orders differ from
/// storer to storer, so covering the positions is not quite covering the
/// records; this is what finds most of the rest.
///
/// An index walk stops instead once it holds as many listings as its storers
/// say there are ([`IterativeSearch::holds_what_is_claimed`]), or after
/// [`LAST_PASS_PAGES_TO_STOP`].
const BARREN_PAGES_TO_STOP: u8 = 3;
/// Pages an index walk asks of a node once two responders have read every
/// position it could go to: enough to find most of what storers holding a
/// shard in different orders hid, and a bound on what claims that nothing can
/// meet cost the storers that made none.
const LAST_PASS_PAGES_TO_STOP: u8 = 12;

/// Pages in a row holding only records without the query's other words before
/// a node is paged no further.
///
/// A storer serves the records that carry them first, so such a page is past
/// the last of them. Two, because storers have ordered them that way only
/// since 1.7.4 and an older one can mix them.
const PAGES_PAST_MATCHES_TO_STOP: u8 = 2;

/// Records under a key from which it is taken to be full. A storer refuses the
/// thousand-and-first (`store::MAX_RECORDS_PER_KEY`); a little under it, as a
/// full key always has a few that have lapsed and are not served.
const FULL_KEY_RECORDS: u16 = 950;
/// The same for a node sent the search's type, size or extension limits, which
/// counts only the records inside them: a full key two thirds of it videos
/// answers a search for videos with some seven hundred. A tenth of a key, as
/// the cost of taking one for full that is not is a single extra walk.
const FULL_KEY_RECORDS_FILTERED: u16 = 100;

/// Nodes that must have answered before convergence may end a `FIND_NODE`.
///
/// Guards the case where the first few answers happen to arrive from the nodes
/// we already had: without a floor, a walk seeded from a thin table could
/// declare itself converged after a handful of replies and never reach the
/// neighbourhood it was looking for. Half a bucket matches the bar KAD sets
/// before its own stale-round rule may fire.
const MIN_RESPONSES_TO_CONVERGE: usize = K_BUCKET_SIZE / 2;

/// How long a keyword walk, or a value lookup marked as settling
/// ([`IterativeSearch::mark_settling_lookup`]), whose k closest live contacts
/// have all answered may go without taking a new record before it ends.
///
/// A keyword record lives on the k nodes closest to its key, so once those have
/// answered, and the session peers pinned for their own records have too, what
/// is left on the shortlist is farther nodes — mostly verified seeds the trim
/// keeps — that seldom hold anything, and walking them all to exhaustion can
/// take most of `SEARCH_TIMEOUT_SECS`, holding the search's completion that
/// long. One query timeout's worth of quiet: an answer still on its way from a
/// near node lands inside it, and any record taken restarts it.
const KEYWORD_SETTLE_SECS: u64 = 5;

/// Diagnostic row for one in-flight Ember DHT search (slice 16).
#[derive(Debug, Clone)]
pub struct SearchSnapshot {
    pub id: u32,
    pub search_type: String,
    pub target: String,
    pub keyword_count: u32,
    pub results: u32,
    pub queried: u32,
    pub in_flight: u32,
    pub responded: u32,
    pub pending: u32,
    pub complete: bool,
    /// Seconds since the search started (wall-clock relative).
    pub started_at_secs: u64,
}

/// What a response did for the search that received it.
///
/// The two answers are genuinely independent and collapsing them into one
/// boolean was a real bug. The caller needs `accepted` to decide whether to
/// retire the wire-request correlation entry and drive the next round; it used
/// to read `new_closer` for that, which is false for *every* `FOUND_VALUE`
/// (that path carries no contacts at all) and for any `FOUND_NODE` on a
/// converged hop. Correct answers were therefore treated as unaccepted, so the
/// lookup could not advance until the query deadline expired — a full timeout
/// per hop, against a whole-search cap only a few timeouts wide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseOutcome {
    /// The response correlated with an outstanding query and was applied.
    /// False means it was refused — unknown request id, or a sender other than
    /// the node we asked — and that query is still legitimately outstanding.
    pub accepted: bool,
    /// The response contributed a node strictly closer than the best already
    /// on the shortlist, so the search has somewhere new to go.
    pub new_closer: bool,
}

impl ResponseOutcome {
    /// A response that did not correlate with any outstanding query.
    pub const REFUSED: Self = Self {
        accepted: false,
        new_closer: false,
    };
}

/// Why a query will never be answered, which decides whether the node may be
/// asked again inside this search.
///
/// The distinction is about the caller, not the node. Returning a node with
/// attempts left to `Pending` only means anything if something is going to
/// drive the search again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryFailure {
    /// The query reached the wire and its deadline passed. The 1 Hz sweep that
    /// reports it drives the search again immediately afterwards, so a node put
    /// back on the queue really does get asked.
    TimedOut,
    /// The query never left this process — transport error, unroutable
    /// address, unusable `noise_pub`. No wire request is registered for it, so
    /// no deadline exists that could expire and re-drive the walk.
    NotSent,
    /// The query waited behind a Noise handshake that had still not completed
    /// when its deadline passed. Not retried, whether or not the routing table
    /// vouches for the contact: message 1 went out again while it waited
    /// (`transport::MSG1_RESEND_AFTER`), so a lost datagram has had its second
    /// chance, and another handshake would hold the walk open as long again
    /// for a node that ignored both.
    ///
    /// A page is the exception, and is asked again at its offset: its node has
    /// answered this search, so the session was dropped rather than never there.
    HandshakeNeverCompleted,
}

/// State of a node in the search shortlist.
#[derive(Debug, Clone, PartialEq)]
enum NodeState {
    /// Not yet queried.
    Pending,
    /// Query sent, awaiting response.
    InFlight,
    /// Responded successfully.
    Responded,
    /// Failed or timed out.
    Failed,
}

/// A single entry in the iterative search shortlist.
struct ShortlistEntry {
    contact: EmberContact,
    distance: EmberNodeId,
    state: NodeState,
    /// Live eD2K-session peers. Kept past the k-cap and queried first so a
    /// connected publisher is asked even when it is not XOR-closest to the key.
    pinned: bool,
    /// The responder whose `FOUND_NODE` named this contact, charged against
    /// [`MAX_SHORTLIST_ENTRIES_PER_REFERRER`]. `None` for a seed from our own
    /// table or a pinned session peer.
    referrer: Option<EmberNodeId>,
}

/// Type of iterative search.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SearchType {
    /// FIND_NODE: looking for nodes closest to a target.
    FindNode,
    /// FIND_VALUE: looking for records associated with keys.
    FindValue,
}

/// Whether a keyword search would show the record in a value blob
/// (`record_data || signature`). See [`IterativeSearch::set_record_filter`].
pub type RecordFilter = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// What a lookup of a raw key is after, which decides when it may end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawLookup {
    /// Its empty answer is read as "there is none": every node it can reach is
    /// asked.
    Exhaustive,
    /// A record kept on the nodes closest to its key: see
    /// [`IterativeSearch::mark_settling_lookup`].
    Settling,
    /// Everything filed under one shard of a public index: see
    /// [`IterativeSearch::mark_index_lookup`].
    Index,
}

/// Only the records signed by `publisher`: for a key anybody may file under
/// where one publisher's record is all that is wanted. Without it, junk under
/// as many throwaway keys as a walk takes ended it before that one was read.
pub fn published_by(publisher: [u8; 32]) -> RecordFilter {
    Box::new(move |blob: &[u8]| publisher_key_from_record_data(blob) == Some(publisher))
}

/// One page a node served of the key a search is reading.
#[derive(Debug, Clone, Copy)]
struct ReadWindow {
    node: EmberNodeId,
    /// Whose reading it counts as.
    by: Responder,
    start: u16,
    /// Where the records that proved real end. What a node merely says it
    /// served does not mark a position read, or a claim would steer the other
    /// readers off records nobody has fetched.
    vouched: u16,
    /// Where the node said the page ended: what it need not be asked for again.
    served: u16,
}

/// What a `FOUND_VALUE` reported about the records it did not carry.
///
/// Both fields are the responder's claim about its own store, so nothing here is
/// trusted beyond deciding whether to send one more query: see
/// [`IterativeSearch::queue_next_page`] for the progress and budget checks.
#[derive(Debug, Clone, Copy)]
pub struct ValuePage {
    pub next_position: u16,
    pub total_available: u16,
}

/// One query the driver should send on a search's behalf.
#[derive(Debug, Clone)]
pub struct QueryTarget {
    pub contact: EmberContact,
    /// Per-search correlation token, echoed back through
    /// [`IterativeSearch::process_response`].
    pub request_id: u32,
    /// Record offset for a `FIND_VALUE`. Zero for a `FIND_NODE` and for the
    /// first query sent to any node.
    pub start_position: u16,
    /// For a page follow-up, the records the last page ended on. Empty for a
    /// first query.
    pub resume_after: ResumeAnchors,
    /// Send a `FIND_NODE` for the search's target, whatever kind the search is:
    /// a value walk asking a node that answered with records for the contacts
    /// it did not send. See [`IterativeSearch::referral_queue`].
    pub find_node: bool,
    /// Send a `FIND_VALUE` the search's extra keys and constraints. False for
    /// a node that was neither pinned nor among the k closest live entries when
    /// it was first asked: a hop the walk only routes through is told the
    /// primary key alone, and does not learn the rest of the query. A pinned
    /// session peer is asked in full wherever it sorts, since it is asked for
    /// records of its own. A page follow-up keeps what its node's first query
    /// had, since its offsets count records of that same query.
    pub narrow: bool,
}

/// The other walk of a keyword search whose query hashes to two keys — the
/// normalised one and the spelling as typed (see [`legacy_keyword_hashes`]).
/// Each key lives at its own place in the DHT, so each needs a walk of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Companion {
    /// Nobody has asked yet whether this search needs one.
    #[default]
    Unconsidered,
    /// It does not, or its companion has finished.
    None,
    /// The companion walk still running, which this search waits for before it
    /// reports its results.
    Running(u32),
    /// This search is the companion: its records go to the search named here.
    FeedsInto(u32),
}

/// The anchors for the page after one that was asked to begin at `asked_start`
/// and said to continue at `next_position`.
///
/// A responder serves every record from where the page began up to the one it
/// says to continue at (the first it passed over, or one past the last it
/// took), and reports both positions in our numbering. So blob
/// `next_position - asked_start - 1` is the record the page ended on, and the
/// blobs before it are the records ahead of it in the responder's list.
/// Nearest first. Empty when the page does not reach that far, which only a
/// responder breaking that rule can cause; the position alone is then what
/// the follow-up carries, as it did before anchors existed.
pub(super) fn page_resume_anchors(blobs: &[Vec<u8>], asked_start: u16, next_position: u16) -> ResumeAnchors {
    let mut anchors = ResumeAnchors::default();
    let Some(ended_on) = next_position
        .checked_sub(asked_start)
        .and_then(|span| span.checked_sub(1))
        .map(usize::from)
        .filter(|&at| at < blobs.len())
    else {
        return anchors;
    };
    for blob in blobs[..=ended_on].iter().rev().take(MAX_RESUME_ANCHORS) {
        let Some(anchor) = blob
            .len()
            .checked_sub(64)
            .and_then(|body| record_anchor(&blob[..body]))
        else {
            break;
        };
        anchors.push(anchor);
    }
    anchors
}

/// A query awaiting an answer.
struct PendingQuery {
    node: EmberNodeId,
    /// The offset this query asked for. Kept so a `FOUND_VALUE` can be required
    /// to advance past it, and so a page follow-up is distinguishable from a
    /// first query (only the latter is ever zero).
    start_position: u16,
    /// The anchors it carried, so a retry or a re-ask of the same window
    /// carries them again.
    resume_after: ResumeAnchors,
    /// For a page, whether the answer that earned it delivered anything. See
    /// [`OwedPage::backed`].
    backed: bool,
    /// A `FIND_NODE` to a node that already answered this value walk — see
    /// [`IterativeSearch::referral_queue`].
    referral: bool,
}

/// A page follow-up waiting to be sent, or parked until it may be.
#[derive(Debug, Clone, Copy)]
struct OwedPage {
    node: EmberNodeId,
    start: u16,
    resume_after: ResumeAnchors,
    /// The answer that asked for this page carried at least one new record
    /// with a valid publisher signature.
    ///
    /// Only a backed page holds other nodes to the quarter share in
    /// [`IterativeSearch::pages_owed_elsewhere`]. The claim that earns a page is
    /// free to make — zero records and `next_position: 1` against a large total
    /// clears every check in `queue_next_page` — so counting it let one peer
    /// keep the share binding on everyone else for its whole page allowance.
    backed: bool,
}

impl PendingQuery {
    /// Whether this query was a page follow-up rather than a node's first.
    fn is_page(&self) -> bool {
        self.start_position > 0
    }

    /// Whether this query went to a node that has already answered the search,
    /// as a page or a referral, rather than being that node's first.
    fn is_follow_up(&self) -> bool {
        self.is_page() || self.referral
    }
}

/// A search result record from a FOUND_VALUE response.
#[derive(Debug, Clone)]
pub struct SearchResultRecord {
    pub data: Vec<u8>,
    /// The first node that returned this record — our own id for a record
    /// seeded from the local store.
    ///
    /// The publisher signature proves the record is intact and names the key
    /// that signed it, but keys are free, so it says nothing about how many
    /// parties stand behind a claim. Consumers that count publishers use this
    /// to bound what one responder can vouch for.
    pub from_node: EmberNodeId,
    /// A second node that returned the identical blob, if any. A record held
    /// by two responders is not one responder's word.
    pub confirmed_by: Option<EmberNodeId>,
    /// The /24 (IPv6 /48) `from_node` answered from; `None` for our own store
    /// or a node whose address the search no longer holds.
    ///
    /// A node id is a keypair, so counting responders by id let one host
    /// answering under three keys vouch for a claim three times. Consumers that
    /// count independent responders count these instead where they are known.
    pub from_subnet: Option<u64>,
    /// The /24 `confirmed_by` answered from, likewise.
    pub confirmed_subnet: Option<u64>,
    /// Seeded from our own store rather than returned by a remote node.
    ///
    /// Our store admits a HighID source record only when the STORE came from
    /// the address it names, so such a record is not one responder's say-so
    /// about where to dial. Its publishers and digest still count as one
    /// responder's word.
    pub from_local_store: bool,
}

/// Who a per-responder share or allowance is charged to: the /24 (IPv6 /48) a
/// node answered from, or its id where the search does not know that — our own
/// store, or a node the shortlist no longer holds.
///
/// A node id is a keypair, so shares keyed on it gave one host answering under
/// four keys four of everything: the whole result budget, which ends the walk,
/// and four shares of every file's publishers. A reply is accepted only from
/// the address its query went to, so the shortlist's address for a node is
/// the one its answers came from. Honest storers sharing a /24 share one
/// allowance, which costs recall and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Responder {
    Subnet(u64),
    Node(EmberNodeId),
}

impl Responder {
    fn of(node: EmberNodeId, subnet: Option<u64>) -> Self {
        subnet.map_or(Self::Node(node), Self::Subnet)
    }
}

/// A per-file share: the responder, the file, and the digest claimed for it.
type ShareKey = (Responder, [u8; 16], [u8; 32]);

/// The publisher key a packed record body carries, at the offset
/// `SignedRecord::parse_unverified` reads it from.
fn publisher_key_from_record_data(data: &[u8]) -> Option<[u8; 32]> {
    data.get(73..105)?.try_into().ok()
}

/// The share a held record counts against while one responder's word is all
/// that stands behind it, and the record's publisher. `None` for a record a
/// second /24 also returned, and for anything but a keyword record.
fn single_word_share(record: &SearchResultRecord) -> Option<(ShareKey, [u8; 32])> {
    if record.confirmed_by.is_some() {
        return None;
    }
    let (file, digest) = publisher_share(&record.data)?;
    let publisher = publisher_key_from_record_data(&record.data)?;
    Some(((Responder::of(record.from_node, record.from_subnet), file, digest), publisher))
}

/// `records` with each responder held to its share of every file across them
/// all, as [`IterativeSearch::absorb_results`] holds it once a finished walk
/// joins its search: for the rows of several walks folded while they run.
pub fn within_shares<'a, T>(
    records: impl Iterator<Item = (&'a SearchResultRecord, T)>,
) -> impl Iterator<Item = (&'a SearchResultRecord, T)> {
    let mut counted: HashMap<ShareKey, HashSet<[u8; 32]>> = HashMap::new();
    records.filter(move |(record, _)| {
        let Some((share, publisher)) = single_word_share(record) else {
            return true;
        };
        let publishers = counted.entry(share).or_default();
        publishers.contains(&publisher)
            || (publishers.len() < MAX_PUBLISHERS_PER_FILE_PER_NODE && publishers.insert(publisher))
    })
}

/// An active iterative search.
pub struct IterativeSearch {
    pub id: u32,
    pub search_type: SearchType,
    pub target: EmberNodeId,
    /// For multi-keyword searches: additional keyword hashes to include.
    pub keyword_hashes: Vec<[u8; 16]>,
    /// What this search will accept, sent with every `FIND_VALUE` so responders
    /// can drop the rest before they pack a page. Empty for a lookup with no
    /// filters, and for every kind of value lookup that is not a user search.
    value_constraints: super::messages::ValueConstraints,
    shortlist: Vec<ShortlistEntry>,
    /// Collected value results (for FIND_VALUE searches).
    pub results: Vec<SearchResultRecord>,
    /// BLAKE3 of every blob already in `results`.
    ///
    /// A popular record is held by many nodes, and a Kademlia walk asks twenty
    /// of them, so without this the same signed blob took a slot per peer that
    /// returned it. On a well-replicated keyword that filled
    /// [`MAX_SEARCH_RESULTS`] with copies of a handful of files and completed
    /// the search, hiding everything the later hops would have found.
    seen_results: HashSet<[u8; 32]>,
    /// Where in `results` each held blob sits, so a repeat from another node
    /// can be noted as [`SearchResultRecord::confirmed_by`].
    result_slots: HashMap<[u8; 32], usize>,
    /// Keyword records taken per `(responder, file, digest)`, against
    /// [`MAX_PUBLISHERS_PER_FILE_PER_NODE`].
    publishers_taken: HashMap<ShareKey, usize>,
    /// Authentic records the per-file share turned away, by blob digest, with
    /// the node that offered them and that node's /24 (none for our own store).
    ///
    /// Not in `seen_results`, so another node's copy is still taken — and taken
    /// as confirmed, since two nodes returned it — provided it comes from a
    /// different /24: a second keypair on the same host is not a second word.
    /// A repeat from the node that offered it is free, like any other repeat,
    /// because a page that resumes mid-window re-sends it by design. Bounded by
    /// the offer allowances remote entries were charged to, and our own store's
    /// entries by [`MAX_LOCAL_SEED_RESULTS`].
    turned_away: HashMap<[u8; 32], (EmberNodeId, Option<u64>)>,
    /// Turned-away records each responder has unlocked by returning a second
    /// copy, per file and digest, against [`MAX_CONFIRMED_PER_FILE_PER_NODE`].
    confirmations_taken: HashMap<ShareKey, usize>,
    /// The /24 each node answered from, recorded when it answers so a record's
    /// first offerer can still be told apart after the shortlist trims it.
    /// Bounded by the nodes that answer.
    responder_subnets: HashMap<EmberNodeId, u64>,
    /// The bytes of turned-away records, kept only for the one node whose
    /// records could still be taken without a second copy: the sole remote node
    /// to have contributed anything, or our own store while no remote node has.
    /// Emptied the moment that stops being true. See
    /// [`IterativeSearch::take_sole_contributors_held`].
    sole_held: Vec<([u8; 32], Vec<u8>)>,
    /// Remote responders that have handed this search at least one authentic
    /// record, taken, turned away, or a copy of one already held. Counted as
    /// the shares are, so nodes answering from one /24 are one word.
    contributors: HashSet<Responder>,
    /// The id our own store's seed is attributed to, once it has seeded.
    local_node: Option<EmberNodeId>,
    /// Authentic records each node offered that the per-file share turned away.
    /// Counted toward the page rate only while they could still be taken — see
    /// [`IterativeSearch::per_node_page_allowance`].
    held_delivered: HashMap<EmberNodeId, usize>,
    /// Blobs each responder has offered, against [`MAX_RESULTS_PER_NODE`].
    /// Bounded by the number of nodes that answer, which the shortlist bounds.
    offered_results: HashMap<Responder, usize>,
    /// Publisher signatures checked, against [`MAX_BLOBS_VERIFIED_PER_SEARCH`].
    verified_blobs: usize,
    /// Of those, the ones that carried a valid publisher signature.
    ///
    /// Separate from `offered_results` because the two answer different
    /// questions. The offer allowance charges junk deliberately — a forged blob
    /// costs a dedup slot and a signature check either way, so leaving it free
    /// would let a peer that sends nothing else page forever without ever
    /// reaching its own limit. Earning pages is the opposite case: it is a
    /// reward for *delivering*, and a blob that fails verification delivered
    /// nothing. See [`IterativeSearch::per_node_page_allowance`].
    delivered_results: HashMap<EmberNodeId, usize>,
    /// Records this search does not show whose signatures were checked, by blob
    /// digest, and whether they were good. Bounded by
    /// [`MAX_UNSHOWN_VERIFIED_PER_SEARCH`].
    unshown: HashMap<[u8; 32], bool>,
    /// Those checks by responder, against [`MAX_UNSHOWN_VERIFIED_PER_NODE`].
    unshown_verified: HashMap<Responder, usize>,
    /// Authentic records each node was first to offer that the search does not
    /// show. Apart from `delivered_results`, which also says how much of what a
    /// node offers can be taken: none of these can.
    unshown_delivered: HashMap<EmberNodeId, usize>,
    /// Nodes with a query currently outstanding or permanently given up on.
    /// A node that failed but has attempts left is removed, which is what
    /// makes it eligible to be picked again.
    queried: HashSet<EmberNodeId>,
    /// Queries sent per node this search, against [`MAX_QUERY_ATTEMPTS`].
    attempts: HashMap<EmberNodeId, u8>,
    /// When this search started.
    pub started_at: Instant,
    /// True when the search has converged or found enough results.
    pub complete: bool,
    /// Monotonic per-search request-ID counter. Per-call random
    /// `u32`s collide with measurable probability over a long
    /// search; on collision the previous mapping was silently
    /// overwritten and the displaced node became un-ackable until
    /// timeout. Using a counter scoped to the search makes
    /// collisions impossible within one search lifetime.
    next_request_id: u32,
    /// Request IDs we've sent mapped to what we asked for.
    pending_requests: HashMap<u32, PendingQuery>,
    /// Outstanding requests past their node's own round-trip budget. Still
    /// pending, so a late answer is taken, but they give up their concurrency
    /// slot (at most [`ALPHA`] of them) so the walk asks someone else
    /// meanwhile. See [`Self::mark_stalled`].
    stalled: HashSet<u32>,
    /// Nodes that reported records past the page they served, with the offset to
    /// resume at. Drained by [`Self::next_to_query`].
    page_queue: VecDeque<OwedPage>,
    /// Pages refused only because the quarter share was binding, held until
    /// nothing else is owed and re-offered one at a time by
    /// [`Self::release_parked_page`].
    ///
    /// Dropping them instead lost the node for the rest of the search: nothing
    /// else ever puts it back on `page_queue`, so when the peer that was holding
    /// the share down finished, the storers it had cut off were already gone
    /// and the walk ended short of the budget it had every record for.
    parked_pages: VecDeque<OwedPage>,
    /// A shortlist query took a slot while a page was waiting, so the next
    /// lone free slot belongs to a page. See [`Self::next_to_query`].
    page_turn_owed: bool,
    /// Page follow-ups queued per node, against [`MAX_PAGES_PER_NODE`].
    pages_queued: HashMap<EmberNodeId, u8>,
    /// The nodes paging this key in order, and who each counts as. See
    /// [`IN_ORDER_READERS`].
    in_order_readers: Vec<(EmberNodeId, Responder)>,
    /// The pages of the key read so far, for a one-word keyword search. Bounded
    /// by the pages and nodes a search may ask for.
    windows_read: Vec<ReadWindow>,
    /// The records each spread reader last said it holds.
    key_totals: HashMap<EmberNodeId, u16>,
    /// Pages in a row from each node that brought nothing new, against
    /// [`BARREN_PAGES_TO_STOP`].
    barren_pages: HashMap<EmberNodeId, u8>,
    /// Pages in a row from each node past the last record with the query's
    /// other words, against [`PAGES_PAST_MATCHES_TO_STOP`].
    pages_past_matches: HashMap<EmberNodeId, u8>,
    /// Which records this keyword search would show. See
    /// [`Self::set_record_filter`].
    record_filter: Option<RecordFilter>,
    /// A responder said the key holds [`FULL_KEY_RECORDS`] or more, or
    /// [`FULL_KEY_RECORDS_FILTERED`] within the search's limits.
    key_full: bool,
    /// [`Self::takes_second_word`] has answered yes.
    second_word_considered: bool,
    /// Queries sent per `(node, offset)` page, against [`MAX_QUERY_ATTEMPTS`].
    ///
    /// Separate from `attempts`, which counts a node's opening query. A page is
    /// retried on the offset it asked for rather than on the node, because the
    /// node has already answered once and re-asking it from zero would re-send
    /// records the search holds. Bounded by `pages_queued`, which caps the
    /// distinct offsets one node may be asked for.
    page_attempts: HashMap<(EmberNodeId, u16), u8>,
    /// Answers in a row that brought nothing closer than the best node already
    /// on the shortlist. See [`STALE_RESPONSES_TO_CONVERGE`].
    stale_responses: u8,
    /// Set the first time this search dispatches a shortlist query. Seed-class
    /// preference (pinned, then verified, then mute leads) applies only to that
    /// opening batch. Inferring it from `queried.is_empty()` re-ran the
    /// preference after a timeout retried every seed, because retries clear
    /// `queried`.
    seed_round_done: bool,
    /// How many of `results` came from [`SearchManager::seed_local_results`].
    /// Local copies must not count toward the FIND_VALUE completion budget:
    /// a full seed plus two remote nodes used to fill `MAX_SEARCH_RESULTS` and
    /// stop the walk before it descended.
    seeded_count: usize,
    /// What the remote results have bought, against [`MAX_SEARCH_RESULTS`]: the
    /// file hash of a keyword record, or the blob digest of anything else. See
    /// that constant for why this is not simply a count of blobs.
    budget_spent: HashSet<[u8; 16]>,
    /// Nodes that answered a `FIND_VALUE` with records, owed a `FIND_NODE` for
    /// the contacts that answer could not carry.
    ///
    /// A responder holding even one record under the key answers with records
    /// alone, and `FOUND_VALUE` has no room for contacts. The shortlist only
    /// grows from `FOUND_NODE`, so a walk whose nearest hops all hold something
    /// never learned of the replicas closer still — which are where most of a
    /// key's records sit. Asking each such node for contacts as well restores
    /// the descent without anything a responder of any version has to parse
    /// differently. Only nodes among the k closest the walk can still reach are
    /// asked, once each: a farther one has k better places to send us already.
    referral_queue: VecDeque<EmberNodeId>,
    /// Nodes ever queued for a referral, so none is asked twice.
    referred: HashSet<EmberNodeId>,
    /// The other walk of a two-key keyword search, if any — see [`Companion`].
    pub companion: Companion,
    /// Walks for the other branches of an `OR` query, or for the next word of
    /// one whose own key is full, each [`Companion::FeedsInto`] this search,
    /// which waits for them as it does for its companion.
    pub branch_walks: Vec<u32>,
    /// How many of `results` came from a companion through
    /// [`Self::absorb_results`].
    absorbed_count: usize,
    /// A user keyword search, as [`Self::mark_keyword_lookup`] records.
    keyword_lookup: bool,
    /// A value lookup that may end as a keyword walk does, as
    /// [`Self::mark_settling_lookup`] records.
    settles: bool,
    /// A walk of one shard of a public index, as [`Self::mark_index_lookup`]
    /// records.
    index_lookup: bool,
    /// What an index walk has taken of each publisher's listings.
    listings_taken: HashMap<[u8; 32], PublisherListings>,
    /// Every listing an index walk holds a copy of, our own store's included.
    listings_held: HashSet<[u8; 16]>,
    /// The most records each responder has said it holds under an index
    /// walk's key, for [`Self::read_whole`].
    claimed_totals: HashMap<Responder, u16>,
    /// Pages each node of an index walk was asked for on its last pass: see
    /// [`LAST_PASS_PAGES_TO_STOP`].
    last_pass_pages: HashMap<EmberNodeId, u8>,
    /// When this walk last took a record, against [`KEYWORD_SETTLE_SECS`].
    last_new_record: Instant,
    /// Nodes whose first query carried the primary key alone — see
    /// [`QueryTarget::narrow`].
    broad_nodes: HashSet<EmberNodeId>,
    /// Nodes the walks absorbed through [`Self::absorb_walk`] had asked.
    absorbed_nodes: usize,
    /// What the keyword search layer made of `results`, entry for entry from
    /// the front — `None` for a record it does not show — so a streaming
    /// rebuild reads only the records added since the last one. `results` is
    /// only ever appended to while the search is held. Shorter than `results` until it has caught up; filled and read
    /// by `network::ember_search`, and dropped with the search.
    pub keyword_readings: Vec<Option<KeywordReading>>,
}

/// A keyword record a search shows, as the layer building its rows read it: the
/// parsed record and the name it displays. See
/// [`IterativeSearch::keyword_readings`].
#[derive(Debug, Clone)]
pub struct KeywordReading {
    pub record: SignedRecord,
    pub name: String,
}

/// One publisher's listings in an index walk, by the feed or room each names.
#[derive(Debug, Default)]
struct PublisherListings {
    taken: HashSet<[u8; 16]>,
    charged: HashSet<[u8; 16]>,
}

/// What an index walk is charged for a listing of `file` by `publisher`: the
/// same for every copy, whichever age a storer holds it at.
fn listing_identity(publisher: &[u8; 32], file: &[u8; 16]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(publisher);
    hasher.update(file);
    let mut identity = [0u8; 16];
    identity.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    identity
}

/// What one result blob buys against [`MAX_SEARCH_RESULTS`].
///
/// A keyword record is charged for its file, so the second publisher of a file
/// the search already holds is free: it adds a source count and a digest vote to
/// a row that exists either way. Every other record type is charged for itself.
fn budget_identity(data: &[u8], blob_digest: &[u8; 32]) -> [u8; 16] {
    if data.first() == Some(&super::publish::RECORD_TYPE_KEYWORD) {
        if let Some(file_hash) = super::publish::file_hash_from_record_data(data) {
            return file_hash;
        }
    }
    let mut identity = [0u8; 16];
    identity.copy_from_slice(&blob_digest[..16]);
    identity
}

/// The share a keyword record is charged to under
/// [`MAX_PUBLISHERS_PER_FILE_PER_NODE`]: the file it names and the digest it
/// claims for it. `None` for every other record type, which has no such share.
pub(super) fn publisher_share(data: &[u8]) -> Option<([u8; 16], [u8; 32])> {
    if data.first() != Some(&super::publish::RECORD_TYPE_KEYWORD) {
        return None;
    }
    Some((
        super::publish::file_hash_from_record_data(data)?,
        super::publish::ember_digest_from_record_data(data)?,
    ))
}

impl IterativeSearch {
    fn new(
        id: u32,
        search_type: SearchType,
        target: EmberNodeId,
        keyword_hashes: Vec<[u8; 16]>,
        initial_contacts: Vec<EmberContact>,
    ) -> Self {
        let mut shortlist: Vec<ShortlistEntry> = initial_contacts
            .into_iter()
            .filter(|c| c.is_dialable())
            .map(|c| {
                let distance = target.distance(&c.node_id);
                ShortlistEntry {
                    contact: c,
                    distance,
                    state: NodeState::Pending,
                    pinned: false,
                    referrer: None,
                }
            })
            .collect();
        shortlist.sort_by_key(|a| a.distance.0);
        shortlist.truncate(K_BUCKET_SIZE);

        Self {
            id,
            search_type,
            target,
            keyword_hashes,
            shortlist,
            results: Vec::new(),
            seen_results: HashSet::new(),
            result_slots: HashMap::new(),
            publishers_taken: HashMap::new(),
            turned_away: HashMap::new(),
            confirmations_taken: HashMap::new(),
            responder_subnets: HashMap::new(),
            sole_held: Vec::new(),
            contributors: HashSet::new(),
            local_node: None,
            held_delivered: HashMap::new(),
            offered_results: HashMap::new(),
            verified_blobs: 0,
            delivered_results: HashMap::new(),
            unshown: HashMap::new(),
            unshown_verified: HashMap::new(),
            unshown_delivered: HashMap::new(),
            queried: HashSet::new(),
            attempts: HashMap::new(),
            started_at: Instant::now(),
            complete: false,
            pending_requests: HashMap::new(),
            stalled: HashSet::new(),
            page_queue: VecDeque::new(),
            parked_pages: VecDeque::new(),
            page_turn_owed: false,
            pages_queued: HashMap::new(),
            in_order_readers: Vec::new(),
            windows_read: Vec::new(),
            key_totals: HashMap::new(),
            barren_pages: HashMap::new(),
            pages_past_matches: HashMap::new(),
            record_filter: None,
            key_full: false,
            second_word_considered: false,
            page_attempts: HashMap::new(),
            next_request_id: 1,
            stale_responses: 0,
            seed_round_done: false,
            seeded_count: 0,
            budget_spent: HashSet::new(),
            value_constraints: super::messages::ValueConstraints::default(),
            referral_queue: VecDeque::new(),
            referred: HashSet::new(),
            companion: Companion::Unconsidered,
            branch_walks: Vec::new(),
            absorbed_count: 0,
            keyword_lookup: false,
            settles: false,
            index_lookup: false,
            listings_taken: HashMap::new(),
            listings_held: HashSet::new(),
            claimed_totals: HashMap::new(),
            last_pass_pages: HashMap::new(),
            last_new_record: Instant::now(),
            broad_nodes: HashSet::new(),
            absorbed_nodes: 0,
            keyword_readings: Vec::new(),
        }
    }

    /// Mark this as a user keyword search.
    ///
    /// Only keyword records answer one, so any other type under its key is
    /// dropped as it arrives rather than charged to the result budget, and the
    /// walk may end once its neighbourhood has settled (see
    /// [`KEYWORD_SETTLE_SECS`]). The other value lookups share this type and
    /// take every record type; those not marked settling
    /// ([`Self::mark_settling_lookup`]) keep exhausting their shortlist.
    pub fn mark_keyword_lookup(&mut self) {
        self.keyword_lookup = true;
    }

    /// Let this value lookup end once its neighbourhood has settled, as a
    /// keyword walk does (see [`KEYWORD_SETTLE_SECS`]), rather than walk its
    /// whole shortlist.
    ///
    /// For lookups after records stored on the k nodes closest to their key,
    /// which those nodes hold once they have answered: a file's sources and a
    /// room's presence. Not for a lookup whose empty answer is read as "there
    /// is none" (a room's moderation, settings, handoff or claim), which keeps
    /// asking every node it can before it concludes that. The size Discover
    /// shows for a room may be 0 by one: it is only shown, and read again soon.
    pub fn mark_settling_lookup(&mut self) {
        self.settles = true;
    }

    /// Walk one shard of a public index: after everything filed under its key
    /// rather than any one record.
    ///
    /// It ends as a settling lookup does, reads its storers in different places
    /// ([`Self::spreads_pages`]), takes up to [`MAX_INDEX_RESULTS`], and is
    /// charged by listing rather than by blob, no publisher for more than
    /// [`MAX_LISTINGS_CHARGED_PER_PUBLISHER`]. Storers answer oldest first, so
    /// without these whoever filed first decided what a walk got to read.
    pub fn mark_index_lookup(&mut self) {
        self.settles = true;
        self.index_lookup = true;
    }

    /// End this walk as `lookup` says.
    pub fn mark_raw_lookup(&mut self, lookup: RawLookup) {
        match lookup {
            RawLookup::Exhaustive => {}
            RawLookup::Settling => self.mark_settling_lookup(),
            RawLookup::Index => self.mark_index_lookup(),
        }
    }

    /// Distinct results this search may collect.
    fn result_limit(&self) -> usize {
        if self.index_lookup { MAX_INDEX_RESULTS } else { MAX_SEARCH_RESULTS }
    }

    /// Blobs it may hold while collecting them.
    fn blob_limit(&self) -> usize {
        if self.index_lookup { MAX_INDEX_RESULT_BLOBS } else { MAX_SEARCH_RESULT_BLOBS }
    }

    /// Pages one node may be asked for once nothing else is outstanding.
    fn exhausted_page_limit(&self) -> u8 {
        if self.index_lookup { MAX_INDEX_PAGES_PER_NODE_EXHAUSTED } else { MAX_PAGES_PER_NODE_EXHAUSTED }
    }

    /// Whether this walk read all its key holds, so a record it did not find is
    /// not there: no limit ended it, it holds as many listings as its storers
    /// say they have, and two of them were read from end to end between those
    /// that answered. The count alone would let one storer's made-up listings
    /// stand in for those not read.
    pub fn read_whole(&self) -> bool {
        !self.value_budget_full()
            && self.verified_blobs < MAX_BLOBS_VERIFIED_PER_SEARCH
            && self.holds_what_is_claimed()
            && self.read_twice_to(self.claimed_total())
    }

    /// Whether this walk holds as many listings as its storers say they have.
    /// Listings, not records: storers hold copies of one signed at different
    /// times, and each is a record.
    fn holds_what_is_claimed(&self) -> bool {
        self.claimed_total() <= self.listings_held.len()
    }

    /// How many records there are by its storers' word: the second highest
    /// claim, where two made one, as one is only a claim.
    fn claimed_total(&self) -> usize {
        let mut claims: Vec<u16> = self.claimed_totals.values().copied().collect();
        claims.sort_unstable_by(|a, b| b.cmp(a));
        let claimed = claims.get(1).or(claims.first()).copied().unwrap_or(0);
        usize::from(claimed).min(MAX_INDEX_RESULTS)
    }

    /// Whether each of the first `positions` of the key was read from two
    /// responders, or from the only one that served any of it.
    fn read_twice_to(&self, positions: usize) -> bool {
        let responders: HashSet<Responder> = self.windows_read.iter().map(|window| window.by).collect();
        let mut readers: Vec<[Option<Responder>; 2]> = vec![[None; 2]; positions];
        for window in &self.windows_read {
            let to = usize::from(window.vouched).min(positions);
            for [first, second] in readers.get_mut(usize::from(window.start)..to).unwrap_or_default() {
                if first.is_none() {
                    *first = Some(window.by);
                } else if *first != Some(window.by) {
                    *second = Some(window.by);
                }
            }
        }
        readers.iter().all(|[first, second]| second.is_some() || (first.is_some() && responders.len() == 1))
    }

    /// Whether an index walk has taken all it will of this publisher's listings
    /// and this is another. Always false for any other search.
    fn past_publishers_listings(&self, data: &[u8]) -> bool {
        self.index_lookup
            && publisher_key_from_record_data(data)
                .zip(super::publish::file_hash_from_record_data(data))
                .is_some_and(|(publisher, file)| {
                    self.listings_taken.get(&publisher).is_some_and(|listings| {
                        listings.taken.len() >= MAX_LISTINGS_TAKEN_PER_PUBLISHER && !listings.taken.contains(&file)
                    })
                })
    }

    /// Charge an authentic record this search is taking to its budget.
    ///
    /// An index walk is charged once a listing, and for none that is a
    /// withdrawal or past what its publisher may list: neither puts anything
    /// on the page. Both still count toward [`Self::blob_limit`].
    fn charge_budget(&mut self, data: &[u8], blob_digest: &[u8; 32]) {
        if !self.index_lookup {
            self.budget_spent.insert(budget_identity(data, blob_digest));
            return;
        }
        let Some((publisher, file)) =
            publisher_key_from_record_data(data).zip(super::publish::file_hash_from_record_data(data))
        else {
            return;
        };
        self.listings_held.insert(listing_identity(&publisher, &file));
        let withdrawn = SignedRecord::feed_listing_withdrawn_in(data);
        let listings = self.listings_taken.entry(publisher).or_default();
        listings.taken.insert(file);
        if withdrawn || (listings.charged.len() >= MAX_LISTINGS_CHARGED_PER_PUBLISHER && !listings.charged.contains(&file)) {
            return;
        }
        listings.charged.insert(file);
        self.budget_spent.insert(listing_identity(&publisher, &file));
    }

    /// Whether [`Self::mark_keyword_lookup`] was called.
    pub fn is_keyword_lookup(&self) -> bool {
        self.keyword_lookup
    }

    /// Take only the records `shows` accepts.
    ///
    /// It must be the rule the rows are built by, so that what is turned away
    /// here is exactly what would never have been shown. Taken, such a record
    /// spent the file budget a match elsewhere needed and restarted the quiet
    /// time that ends the walk.
    pub fn set_record_filter(&mut self, shows: RecordFilter) {
        self.record_filter = Some(shows);
    }

    /// Whether [`Self::set_record_filter`] was called.
    pub fn has_record_filter(&self) -> bool {
        self.record_filter.is_some()
    }

    /// Whether a responder has reported the key this walk is on as full, asked
    /// once: true the first time only. Storers refuse records past that, so
    /// files filed later are only under their names' other words. One
    /// responder's word is enough, as all it can buy is one more walk.
    pub fn takes_second_word(&mut self) -> bool {
        self.key_full && !std::mem::replace(&mut self.second_word_considered, true)
    }

    fn shows(&self, blob: &[u8]) -> bool {
        self.record_filter.as_ref().is_none_or(|shows| shows(blob))
    }

    /// Whether a record's name is without one of the query's other words, by
    /// the test a storer orders its answer with.
    fn lacks_a_keyword(&self, blob: &[u8]) -> bool {
        let words = super::publish::name_bytes_from_record_data(blob)
            .map(|name| name_word_keys(&String::from_utf8_lossy(name)))
            .unwrap_or_default();
        self.keyword_hashes.iter().any(|key| !words.contains(key))
    }

    /// Whether a record this search does not show is authentic, and if so
    /// whether this is the first copy of it: `None` when its signature is bad or
    /// was not checked.
    ///
    /// Such a record is worth nothing to the search, but holding it is still
    /// what shows a node to be reading out a real list. Taken for nothing, a
    /// query with a word too short to be hashed (`windows 11`) stopped paging
    /// the only holder of its key after a quarter of the pages, as if the node
    /// had been answering next to nothing, and with several holders no part of
    /// the key ever counted as read. Each is checked once, within limits of its
    /// own ([`MAX_UNSHOWN_VERIFIED_PER_SEARCH`]).
    fn vouch_for_unshown(&mut self, from: Responder, blob: &[u8], now_unix: i64) -> Option<bool> {
        let digest = *blake3::hash(blob).as_bytes();
        if let Some(&authentic) = self.unshown.get(&digest) {
            return authentic.then_some(false);
        }
        let checked = self.unshown_verified.get(&from).copied().unwrap_or(0);
        if checked >= MAX_UNSHOWN_VERIFIED_PER_NODE
            || self.unshown.len() >= MAX_UNSHOWN_VERIFIED_PER_SEARCH
            || self.verified_blobs >= MAX_BLOBS_VERIFIED_PER_SEARCH
            || !SignedRecord::value_blob_is_current(blob, now_unix)
        {
            return None;
        }
        self.unshown_verified.insert(from, checked + 1);
        self.verified_blobs += 1;
        let authentic = SignedRecord::value_blob_is_authentic(blob);
        self.unshown.insert(digest, authentic);
        authentic.then_some(true)
    }

    /// Authentic records `node` was first to offer, shown or not.
    fn records_delivered(&self, node: &EmberNodeId) -> usize {
        let count = |delivered: &HashMap<EmberNodeId, usize>| delivered.get(node).copied().unwrap_or(0);
        count(&self.delivered_results) + count(&self.unshown_delivered)
    }

    /// Records held that came from the network rather than our own store.
    ///
    /// A companion's records are not counted: they were bought from its own
    /// budget, and charging them again here would end this walk short.
    fn remote_blobs(&self) -> usize {
        self.results
            .len()
            .saturating_sub(self.seeded_count)
            .saturating_sub(self.absorbed_count)
    }

    /// Take the records a finished companion walk gathered (see [`Companion`]),
    /// skipping any blob this search already holds.
    ///
    /// Each walk held its responders to [`MAX_PUBLISHERS_PER_FILE_PER_NODE`] on
    /// its own, so a file found by several walks of one search gave a responder
    /// a share in each, and as many more publishers on the row. The share is
    /// held across them here, in publishers rather than records: an honest
    /// storer returns the same publishers under each key a file is filed under,
    /// and those add nothing to the row, while a publisher it has not yet been
    /// counted for is taken only while its share has room.
    pub fn absorb_results(&mut self, records: Vec<SearchResultRecord>) {
        let mut counted: HashMap<ShareKey, HashSet<[u8; 32]>> = HashMap::new();
        for (share, publisher) in self.results.iter().filter_map(single_word_share) {
            counted.entry(share).or_default().insert(publisher);
        }
        for record in records {
            let blob_digest = *blake3::hash(&record.data).as_bytes();
            if self.seen_results.contains(&blob_digest) {
                continue;
            }
            if let Some((share, publisher)) = single_word_share(&record) {
                let publishers = counted.entry(share).or_default();
                if !publishers.contains(&publisher) && publishers.len() >= MAX_PUBLISHERS_PER_FILE_PER_NODE {
                    continue;
                }
                // Charged where this search's own walk reads it too, or a
                // responder could give the rest of the walk five more.
                if publishers.insert(publisher) {
                    *self.publishers_taken.entry(share).or_insert(0) += 1;
                }
            }
            self.seen_results.insert(blob_digest);
            self.result_slots.insert(blob_digest, self.results.len());
            self.results.push(record);
            self.absorbed_count = self.absorbed_count.saturating_add(1);
        }
    }

    /// Note that `node` handed this search an authentic record.
    ///
    /// Held bytes are only worth keeping while one node's word is all there is,
    /// so the first remote contributor ends our own store's claim to them and a
    /// second ends the first's.
    fn note_contributor(&mut self, node: EmberNodeId) {
        if self.local_node == Some(node) {
            return;
        }
        let responder = self.responder(&node);
        if self.contributors.insert(responder) {
            self.sole_held = Vec::new();
        }
    }

    /// The /24 (IPv6 /48) a responding node answered from, or `None` for our own
    /// store and for a node the shortlist no longer holds.
    fn node_subnet(&self, node: &EmberNodeId) -> Option<u64> {
        if self.local_node == Some(*node) {
            return None;
        }
        self.responder_subnets.get(node).copied().or_else(|| {
            self.shortlist
                .iter()
                .find(|e| e.contact.node_id == *node)
                .map(|e| e.contact.subnet_key())
        })
    }

    /// What `node`'s offers and shares are charged to.
    fn responder(&self, node: &EmberNodeId) -> Responder {
        Responder::of(*node, self.node_subnet(node))
    }

    /// Whether `node` may be sent a first query, or the retry of one: always
    /// for a node already asked, otherwise until
    /// [`MAX_NODES_QUERIED_PER_SEARCH`] nodes have been.
    fn may_ask(&self, node: &EmberNodeId) -> bool {
        self.attempts.contains_key(node) || self.attempts.len() < MAX_NODES_QUERIED_PER_SEARCH
    }

    /// Whether `node`'s turned-away records could still be taken without a
    /// second node's copy — see [`Self::take_sole_contributors_held`].
    ///
    /// Our own store is one more responder here as everywhere else: once it
    /// has seeded a record under the key, a single remote node is no longer the
    /// only word.
    fn holds_sole_word(&self, node: &EmberNodeId) -> bool {
        if self.local_node == Some(*node) {
            self.contributors.is_empty()
        } else {
            self.seeded_count == 0
                && self.contributors.len() == 1
                && self.contributors.contains(&self.responder(node))
        }
    }

    /// Hold an authentic record `node`'s per-file share turned away. See
    /// [`Self::turned_away`].
    fn hold_turned_away(&mut self, node: EmberNodeId, blob_digest: [u8; 32], data: Vec<u8>) {
        self.note_contributor(node);
        let subnet = self.node_subnet(&node);
        self.turned_away.insert(blob_digest, (node, subnet));
        *self.held_delivered.entry(node).or_insert(0) += 1;
        if self.holds_sole_word(&node) {
            self.sole_held.push((blob_digest, data));
        }
    }

    /// Take what the per-file share turned away from the only responder to
    /// have returned an authentic record, now the walk has nobody left to ask.
    /// Nodes that answered with contacts only, or not at all, are not a
    /// second word.
    ///
    /// The share stops one node's word outweighing another's. With a single
    /// node answering there is no other word, and holding it to five
    /// publishers a file just under-reports every popular file on the overlays
    /// where that happens: a young one, where one storer holds a keyword, or a
    /// keyword whose other replicas have gone. The digest is not at stake —
    /// pinning one needs two responders whatever this admits.
    fn take_sole_contributors_held(&mut self) {
        if self.search_type != SearchType::FindValue || self.sole_held.is_empty() {
            return;
        }
        let seeded = match self.contributors.len() {
            0 if self.local_node.is_some() => true,
            1 if self.seeded_count == 0 => false,
            _ => {
                self.sole_held = Vec::new();
                return;
            }
        };
        for (blob_digest, data) in std::mem::take(&mut self.sole_held) {
            let full = if seeded {
                self.seeded_count >= MAX_LOCAL_SEED_RESULTS
            } else {
                self.value_budget_full()
            };
            if full {
                break;
            }
            let Some((node, subnet)) = self.turned_away.remove(&blob_digest) else {
                continue;
            };
            if !self.seen_results.insert(blob_digest) {
                continue;
            }
            if seeded {
                self.seeded_count = self.seeded_count.saturating_add(1);
            } else {
                self.budget_spent.insert(budget_identity(&data, &blob_digest));
            }
            self.result_slots.insert(blob_digest, self.results.len());
            self.results.push(SearchResultRecord {
                data,
                from_node: node,
                confirmed_by: None,
                from_subnet: subnet,
                confirmed_subnet: None,
                from_local_store: seeded,
            });
        }
    }

    /// Whether a `FIND_VALUE` has collected everything it set out to collect.
    ///
    /// Either ceiling ends it: [`MAX_SEARCH_RESULTS`] distinct files, or
    /// [`MAX_SEARCH_RESULT_BLOBS`] blobs however few files those turn out to be.
    /// The local seed counts toward neither — a popular key we already store
    /// would otherwise finish the search off the seed plus a couple of answers,
    /// before the walk reached the closer hops holding the rest of the index.
    fn value_budget_full(&self) -> bool {
        self.budget_spent.len() >= self.result_limit()
            || self.remote_blobs() >= self.blob_limit()
    }

    /// Whether this walk still has somewhere to go.
    ///
    /// An unqueried shortlist entry is a hop it can still descend to, and an
    /// outstanding query is an answer that may yet name one — a `FOUND_NODE` from
    /// it can add entries. Both have to count, or a search whose last α queries
    /// are in flight would look finished while the closer nodes it was reaching
    /// for are exactly what has not answered yet.
    ///
    /// A referral owed or outstanding is descent too: its answer is contacts.
    fn can_still_descend(&self) -> bool {
        !self.referral_queue.is_empty()
            || self.referrals_in_flight() > 0
            || self.shortlist.iter().any(|entry| {
                entry.state == NodeState::InFlight
                    || (entry.state == NodeState::Pending
                        && !self.queried.contains(&entry.contact.node_id)
                        && self.may_ask(&entry.contact.node_id))
            })
    }

    /// Whether some *other* node is still owed a page follow-up.
    ///
    /// Pages are outstanding work that is not a hop, so [`Self::can_still_descend`]
    /// cannot see them, and the upper allowance tier below is justified by there
    /// being nothing left for extra records to crowd out. A queued or in-flight
    /// page is exactly such a thing: `check_complete` ends a `FIND_VALUE` the
    /// moment the result budget is full, and the page queue dies with the search.
    ///
    /// `node`'s own pages are deliberately excluded. The upper tier exists for
    /// the lone storer that has to page its way through the only copy of a
    /// keyword, so counting the pages it is in the middle of serving would deny
    /// it the tier in precisely the case the tier was added for.
    ///
    /// Only pages earned by an answer that delivered something count — see
    /// [`OwedPage::backed`]. Parked pages do not count either: they are waiting
    /// for exactly this to become false.
    fn pages_owed_elsewhere(&self, node: &EmberNodeId) -> bool {
        self.page_queue.iter().any(|p| p.backed && p.node != *node)
            || self
                .pending_requests
                .values()
                .any(|p| p.is_page() && p.backed && p.node != *node)
    }

    /// Whether the quarter share is what binds `node` right now, rather than
    /// the budget itself.
    fn share_binds(&self, node: &EmberNodeId) -> bool {
        self.can_still_descend() || self.pages_owed_elsewhere(node)
    }

    /// Blobs one node may offer this search, and the pages it may be asked for.
    ///
    /// Two tiers. [`MAX_RESULTS_PER_NODE`] exists because filling the result
    /// budget ends the walk, so a node allowed to fill it alone also decides how
    /// far the search gets — but that cost only exists while there is a walk
    /// left. Once the shortlist is exhausted and nothing is outstanding, there is
    /// no hop the extra records could crowd out, and the only thing left to play
    /// for is recall. A lone storer may then spend what remains of the global
    /// budget.
    ///
    /// This is the case a young overlay is permanently in — one or two nodes hold
    /// an unpopular keyword — and it was where the quarter share cost the most:
    /// the tail of the only index that had the key, with nothing else on the
    /// shortlist to make up the difference. KAD rations none of this
    /// (`CIndexed::SendValidKeywordResult` answers one request with up to 300),
    /// so the share was also the one axis where Ember recall sat below it.
    ///
    /// "Nothing is outstanding" has to include pages owed to other nodes, not
    /// just hops. The last shortlist answer of a round arrives after every other
    /// entry has already responded, so on the hop test alone it was handed the
    /// whole budget while peers that had answered earlier still had pages
    /// queued — and filling the budget then completed the search and discarded
    /// those pages. One flooder answering last could take the walk's whole
    /// output and drop the records the honest storers were mid-way through
    /// handing over.
    ///
    /// A node the share cuts off is parked rather than dropped, so it gets the
    /// rest of the budget once whatever was binding it has finished — see
    /// [`Self::parked_pages`].
    ///
    /// The upper tier is for recall, so a node must also have been offering
    /// records the search can take: see [`Self::offers_mostly_admissible`].
    fn per_node_result_allowance(&self, node: &EmberNodeId) -> usize {
        if self.share_binds(node) || !self.offers_mostly_admissible(node) {
            MAX_RESULTS_PER_NODE
        } else {
            self.result_limit()
        }
    }

    /// Whether at least half of what `node`'s responder has offered this search
    /// could be taken: authentic, and within its per-file share or held where
    /// [`Self::take_sole_contributors_held`] can still take it.
    ///
    /// Junk and turned-away records are charged to the offer allowance, which
    /// bounds a node's pages at that allowance's worth of them. Granting the
    /// upper tier regardless would let a node answering nothing but a hot file's
    /// minted publishers be paged on through it once the walk ran out of other
    /// nodes, for records none of which are taken.
    fn offers_mostly_admissible(&self, node: &EmberNodeId) -> bool {
        let responder = self.responder(node);
        let offered = self.offered_results.get(&responder).copied().unwrap_or(0);
        let mut admissible: usize = self
            .delivered_results
            .iter()
            .filter(|(delivered_by, _)| self.responder(delivered_by) == responder)
            .map(|(_, delivered)| delivered)
            .sum();
        if self.holds_sole_word(node) {
            admissible += self.held_delivered.get(node).copied().unwrap_or(0);
        }
        admissible.saturating_mul(2) >= offered
    }

    /// Page follow-ups one node may be queued, on the same two tiers — but the
    /// upper tier has to be *earned* rather than granted.
    ///
    /// Pages are the one mechanism where a responder's claim about its own store
    /// makes us send traffic, so the ceiling exists to bound queries as well as
    /// records. Simply handing an exhausted shortlist the full
    /// [`MAX_PAGES_PER_NODE_EXHAUSTED`] would have quadrupled what a peer serving
    /// one record per page while claiming sixty thousand can buy.
    ///
    /// So the base ceiling is granted and everything past it is conditional on the
    /// node sustaining [`MIN_RECORDS_PER_PAGE_TO_CONTINUE`] records per page on
    /// average. A node filling datagrams is far above that floor from its first
    /// answer and never notices this; a node answering one record at a time is
    /// below it from its first answer and stops at the base ceiling. The offer
    /// allowance remains what actually ends an honest node's paging.
    ///
    /// Counted from `delivered_results` rather than `offered_results`, because
    /// forging the blobs is cheaper than holding the records: well-framed junk
    /// carrying the target's sixteen bytes is free to produce, and charging it
    /// to the offer cap — which is right, since checking it costs us either way
    /// — meant it also bought the tier the cap exists to ration.
    ///
    /// Authentic records the search does not show count too: the rate asks
    /// whether a node is filling its pages, not whether the query matched.
    ///
    /// Records the per-file share turned away count as delivered only while
    /// [`Self::take_sole_contributors_held`] could still take them. A lone storer
    /// of a hot file then earns the pages to hand the file over; a node among
    /// others, whose turned-away records only a second copy can admit, does not
    /// earn pages to send more of them.
    fn per_node_page_allowance(&self, node: &EmberNodeId) -> u8 {
        if self.share_binds(node) {
            return MAX_PAGES_PER_NODE;
        }
        let granted = if self.index_lookup { MAX_INDEX_PAGES_PER_NODE } else { MAX_PAGES_PER_NODE };
        let queued = self.pages_queued.get(node).copied().unwrap_or(0);
        if queued < granted {
            return granted;
        }
        // Pages this node has actually answered: the opening query, then one per
        // follow-up queued.
        let served = usize::from(queued).saturating_add(1);
        let mut delivered = self.records_delivered(node);
        if self.holds_sole_word(node) {
            delivered += self.held_delivered.get(node).copied().unwrap_or(0);
        }
        if delivered >= served.saturating_mul(MIN_RECORDS_PER_PAGE_TO_CONTINUE) {
            self.exhausted_page_limit()
        } else {
            granted
        }
    }

    /// Pull the next request id, keeping the counter monotonic within a search.
    fn take_request_id(&mut self) -> u32 {
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        req_id
    }

    /// Page follow-ups currently awaiting an answer.
    fn pages_in_flight(&self) -> usize {
        self.pending_requests
            .values()
            .filter(|p| p.is_page())
            .count()
    }

    /// Stalled requests still awaiting an answer, as many as free a slot: no
    /// more than [`ALPHA`], so a walk of slow nodes holds at most twice its
    /// usual queries outstanding.
    fn stalled_count(&self) -> usize {
        self.stalled
            .iter()
            .filter(|id| self.pending_requests.contains_key(id))
            .count()
            .min(ALPHA)
    }

    /// A query has outlived its node's own round-trip budget, before the fixed
    /// one. It stays pending: an answer still arriving is accepted, and only the
    /// fixed deadline fails it or holds it against the node. It may be sent
    /// again meanwhile, see [`Self::note_resent`].
    /// But the walk stops waiting on it for its next query, the way a dead node
    /// used to hold a slot for the full 5 seconds. Returns whether it was
    /// outstanding.
    pub fn mark_stalled(&mut self, request_id: u32) -> bool {
        if !self.pending_requests.contains_key(&request_id) {
            return false;
        }
        self.stalled.insert(request_id);
        true
    }

    /// Whether an outstanding request may be sent to its node a second time
    /// while it is still pending, which spends the node's other attempt.
    ///
    /// Asked when a query stalls. One lost datagram is not evidence, so a node
    /// gets two, but sending the second only once the first had timed out made
    /// a silent node hold the end of the walk for both. Whichever answer comes
    /// first is taken, and the fixed deadline then has the last word. A
    /// referral is never sent twice, as it is never retried.
    pub fn note_resent(&mut self, request_id: u32) -> bool {
        let Some(pending) = self.pending_requests.get(&request_id) else {
            return false;
        };
        let sent = if pending.is_page() {
            self.page_attempts.get_mut(&(pending.node, pending.start_position))
        } else if pending.referral {
            None
        } else {
            self.attempts.get_mut(&pending.node)
        };
        match sent {
            Some(sent) if *sent < MAX_QUERY_ATTEMPTS => {
                *sent += 1;
                true
            }
            _ => false,
        }
    }

    /// Referral `FIND_NODE`s currently awaiting an answer.
    fn referrals_in_flight(&self) -> usize {
        self.pending_requests
            .values()
            .filter(|p| p.referral)
            .count()
    }

    /// Queue a referral to `node` if it answered with records and sits among
    /// the k closest entries that can still answer. See [`Self::referral_queue`].
    fn maybe_queue_referral(&mut self, node: &EmberNodeId) {
        if self.search_type != SearchType::FindValue || self.referred.contains(node) {
            return;
        }
        let near = self
            .shortlist
            .iter()
            .filter(|entry| entry.state != NodeState::Failed)
            .take(K_BUCKET_SIZE)
            .any(|entry| entry.contact.node_id == *node);
        if near {
            self.referred.insert(*node);
            self.referral_queue.push_back(*node);
        }
    }

    /// Get the next batch of queries to send (up to ALPHA outstanding).
    ///
    /// Two kinds of work share the budget: nodes on the shortlist that have not
    /// been asked yet, and page follow-ups to nodes that already answered with
    /// more records than their datagram could carry.
    pub fn next_to_query(&mut self) -> Vec<QueryTarget> {
        // The response handlers drive a search once more before it is removed,
        // and anything sent then is answered to nobody.
        if self.complete {
            return Vec::new();
        }
        let in_flight = self
            .shortlist
            .iter()
            .filter(|e| e.state == NodeState::InFlight)
            .count()
            + self.pages_in_flight()
            + self.referrals_in_flight();
        let in_flight = in_flight.saturating_sub(self.stalled_count());

        let can_send = ALPHA.saturating_sub(in_flight);
        if can_send == 0 {
            return Vec::new();
        }
        self.release_parked_page();

        let mut batch = Vec::new();

        // Page follow-ups are the cheaper half of the budget: the node has
        // already answered, so a Noise session is live and the records are known
        // to exist, where a fresh shortlist node may hold nothing. They still
        // only get half the batch while there is anywhere left to descend to —
        // a hot key would otherwise page one node for the whole search while the
        // frontier stood still, which is how a walk misses the closer nodes that
        // hold the rest of the index.
        let has_descent = !self.referral_queue.is_empty()
            || self.shortlist.iter().any(|e| {
                e.state == NodeState::Pending
                    && !self.queried.contains(&e.contact.node_id)
                    && self.may_ask(&e.contact.node_id)
            });
        // Half, rounded *down*, so the descent always gets the odd slot. The
        // floor of one this used to carry handed the last free slot to a page
        // whenever only one was free — which is the steady state of a walk at
        // `ALPHA` concurrency, since replies arrive one at a time and each frees
        // exactly one slot. A key that keeps paging then took every slot a reply
        // gave back and the frontier never moved, which is the failure the half
        // split exists to prevent, reached by the arithmetic meant to implement
        // it.
        //
        // Rounding down alone starved pages the other way, though: at one free
        // slot the page share is zero for as long as any shortlist entry is
        // unasked, and a shortlist that keeps learning leads can outlast
        // `SEARCH_TIMEOUT_SECS`, ending the search with the pages never sent. So
        // a lone slot alternates — once a shortlist query has taken one while a
        // page waited, the next goes to the page — which is the half split this
        // exists to implement, spread over successive replies instead of within
        // one batch.
        let mut page_budget = if has_descent { can_send / 2 } else { can_send };
        if page_budget == 0 && self.page_turn_owed {
            page_budget = 1;
        }
        let mut skipped_pages = Vec::new();
        while batch.len() < page_budget {
            let Some(owed) = self.page_queue.pop_front() else {
                break;
            };
            let (node_id, start) = (owed.node, owed.start);
            // The shortlist is trimmed as the walk progresses, so a node that
            // answered may no longer be on it. Re-queue the page rather than
            // dropping the rest of that node's records; the trim keep-set now
            // includes in-flight pages so this should be rare.
            let Some(contact) = self
                .shortlist
                .iter()
                .find(|e| e.contact.node_id == node_id)
                .map(|e| e.contact.clone())
            else {
                skipped_pages.push(owed);
                continue;
            };
            let req_id = self.take_request_id();
            *self.page_attempts.entry((node_id, start)).or_insert(0) += 1;
            self.pending_requests.insert(
                req_id,
                PendingQuery {
                    node: node_id,
                    start_position: start,
                    resume_after: owed.resume_after,
                    backed: owed.backed,
                    referral: false,
                },
            );
            batch.push(QueryTarget {
                contact,
                request_id: req_id,
                start_position: start,
                resume_after: owed.resume_after,
                find_node: false,
                narrow: !self.broad_nodes.contains(&node_id),
            });
        }
        for item in skipped_pages {
            self.page_queue.push_back(item);
        }
        let pages_sent = batch.len();
        if pages_sent > 0 {
            self.page_turn_owed = false;
        }
        if batch.len() >= can_send {
            return batch;
        }
        let page_waiting = !self.page_queue.is_empty();
        // Referrals ahead of unasked entries: the node has answered, so it is
        // alive, and it is among the closest the walk knows of, so the contacts
        // it names are the likeliest of anything to be closer still. One whose
        // entry the trim has since dropped is no longer near enough to ask.
        while batch.len() < can_send {
            let Some(node_id) = self.referral_queue.pop_front() else {
                break;
            };
            let Some(contact) = self
                .shortlist
                .iter()
                .find(|e| e.contact.node_id == node_id && e.state == NodeState::Responded)
                .map(|e| e.contact.clone())
            else {
                continue;
            };
            let req_id = self.take_request_id();
            self.pending_requests.insert(
                req_id,
                PendingQuery {
                    node: node_id,
                    start_position: 0,
                    resume_after: ResumeAnchors::default(),
                    backed: false,
                    referral: true,
                },
            );
            batch.push(QueryTarget {
                contact,
                request_id: req_id,
                start_position: 0,
                resume_after: ResumeAnchors::default(),
                find_node: true,
                narrow: false,
            });
        }
        // The class preference — pinned session peers, then verified contacts,
        // then mute leads — applies to the *opening* batch only, and exists so
        // the first round does not lead with a lead the routing table happened
        // to sort first.
        //
        // It must not outrank XOR distance after that. Every contact learned
        // mid-walk decodes with `last_seen: 0`, so `is_verified()` is false and
        // it always lands in the last class, while a healthy table seeds the
        // search entirely with verified contacts. Applying the preference on
        // every batch therefore asked — and, since a fault returns the entry to
        // `Pending`, retried — all ~20 seeds before the closest node the walk
        // had actually discovered. With quiet seeds that spent roughly 40s of
        // the 60s `SEARCH_TIMEOUT_SECS` without descending toward the target at
        // all: keyword searches missed, and publish lookups resolved to far
        // nodes that storers then refuse on proximity. It also broke the
        // invariant `routing.rs` states explicitly — that seed order cannot
        // matter because the search re-sorts by distance and walks that order.
        //
        // `queried` is emptied when a node is retried after a timeout, so it
        // is not a reliable "have we dispatched yet" flag. `seed_round_done`
        // is set on the first shortlist dispatch and stays set, so retries
        // walk XOR order like every later batch.
        let seed_round = !self.seed_round_done;
        let passes = if seed_round { 3 } else { 1 };
        // Taken before anything below changes state; dispatching moves entries
        // to `InFlight`, which leaves this set as it is.
        let near: HashSet<EmberNodeId> = if self.search_type == SearchType::FindValue {
            self.shortlist
                .iter()
                .filter(|entry| entry.state != NodeState::Failed)
                .take(K_BUCKET_SIZE)
                .map(|entry| entry.contact.node_id)
                .collect()
        } else {
            HashSet::new()
        };
        for prefer in 0..passes {
            for entry in &mut self.shortlist {
                if batch.len() >= can_send {
                    break;
                }
                if seed_round {
                    let class = if entry.pinned {
                        0
                    } else if entry.contact.is_verified() {
                        1
                    } else {
                        2
                    };
                    if class != prefer {
                        continue;
                    }
                }
                if entry.state == NodeState::Pending
                    && !self.queried.contains(&entry.contact.node_id)
                    && (self.attempts.contains_key(&entry.contact.node_id)
                        || self.attempts.len() < MAX_NODES_QUERIED_PER_SEARCH)
                {
                    entry.state = NodeState::InFlight;
                    self.queried.insert(entry.contact.node_id);
                    *self.attempts.entry(entry.contact.node_id).or_insert(0) += 1;
                    let narrow = entry.pinned || near.contains(&entry.contact.node_id);
                    if narrow {
                        self.broad_nodes.remove(&entry.contact.node_id);
                    } else if self.search_type == SearchType::FindValue {
                        self.broad_nodes.insert(entry.contact.node_id);
                    }
                    let req_id = self.next_request_id;
                    self.next_request_id = self.next_request_id.wrapping_add(1);
                    self.pending_requests.insert(
                        req_id,
                        PendingQuery {
                            node: entry.contact.node_id,
                            start_position: 0,
                            resume_after: ResumeAnchors::default(),
                            backed: false,
                            referral: false,
                        },
                    );
                    batch.push(QueryTarget {
                        contact: entry.contact.clone(),
                        request_id: req_id,
                        start_position: 0,
                        resume_after: ResumeAnchors::default(),
                        find_node: false,
                        narrow,
                    });
                }
            }
            if batch.len() >= can_send {
                break;
            }
        }
        if batch.len() > pages_sent {
            self.seed_round_done = true;
            if page_waiting {
                self.page_turn_owed = true;
            }
        }
        batch
    }

    /// Keep firsthand session peers on the shortlist even when they are not
    /// among the k XOR-closest routing-table contacts.
    ///
    /// Keyword records on a LAN or island publisher never reach the public
    /// walk unless that peer is asked directly.
    ///
    /// Capped, because a pin is exempt from the k-trim and `FIND_VALUE`
    /// deliberately never converges early — it exhausts the shortlist. The
    /// session table holds up to `MAX_EMBER_SESSION_DHT_CONTACTS` (64) against
    /// a `K_BUCKET_SIZE` of 20, so pinning all of them could outnumber the
    /// entire Kademlia shortlist three to one; with those peers slow or gone,
    /// which is the LAN/CGNAT case this mechanism exists for, 84 entries at
    /// `MAX_QUERY_ATTEMPTS` is well past what `SEARCH_TIMEOUT_SECS` allows at
    /// ALPHA concurrency, and the search expired having never descended toward
    /// the target. Most-recently-seen first, so the cap keeps the peers most
    /// likely to answer.
    pub fn seed_extra_contacts(&mut self, mut contacts: Vec<EmberContact>) -> usize {
        // Ranked, then capped on what is actually *pinned* — not on candidates.
        // Truncating the input first spent slots on peers the filters below
        // discard, and the commonest discard is "already on the shortlist",
        // which adds nothing. Session peers are exactly the peers most likely
        // to be routing-table contacts already seeding it, so on the small
        // overlay this exists for, the LAN publisher that is *not* in the table
        // — the one the pin is for — was the one ordered out.
        contacts.sort_by_key(|c| std::cmp::Reverse(c.last_seen));
        let mut added = 0;
        for contact in contacts {
            if added >= MAX_PINNED_EXTRA_CONTACTS {
                break;
            }
            if !contact.is_dialable() {
                continue;
            }
            if contact.node_id == self.target {
                continue;
            }
            if let Some(existing) = self
                .shortlist
                .iter_mut()
                .find(|e| e.contact.node_id == contact.node_id)
            {
                existing.pinned = true;
                continue;
            }
            if self.queried.contains(&contact.node_id) {
                continue;
            }
            let distance = self.target.distance(&contact.node_id);
            self.shortlist.push(ShortlistEntry {
                contact,
                distance,
                state: NodeState::Pending,
                pinned: true,
                referrer: None,
            });
            added += 1;
        }
        self.shortlist
            .sort_by_key(|a| a.distance.0);
        added
    }

    /// Process a FOUND_NODE / FOUND_VALUE response from a peer.
    ///
    /// See [`ResponseOutcome`] for why acceptance and progress are reported
    /// separately rather than as one boolean.
    pub fn process_response(
        &mut self,
        request_id: u32,
        from_id: &EmberNodeId,
        mut closer_nodes: Vec<EmberContact>,
        mut value_records: Vec<Vec<u8>>,
        mut page: Option<ValuePage>,
    ) -> ResponseOutcome {
        // Reject responses we didn't ask for: an attacker (or a buggy
        // peer) sending arbitrary `(request_id, from_id)` pairs must
        // not be able to flip a node to `Responded`, merge `closer_nodes`,
        // or contribute to `value_records`. The caller is responsible
        // for transport-layer auth; this is the request-correlation
        // gate.
        let expected = self.pending_requests.remove(&request_id);
        if expected.as_ref().map(|p| p.node) != Some(*from_id) {
            debug!(
                "Search {}: rejected response from {} (request_id {} expected {:?})",
                self.id,
                from_id,
                request_id,
                expected.as_ref().map(|p| p.node)
            );
            // Re-insert if we removed a real pending request for a
            // different node — we still want it to be matchable when
            // the right response arrives. (No-op when `expected` was
            // None.)
            if let Some(real) = expected {
                self.pending_requests.insert(request_id, real);
            }
            return ResponseOutcome::REFUSED;
        }
        self.stalled.remove(&request_id);
        let (asked_start, asked_resume, asked_referral, asked_first) = expected
            .map(|p| (p.start_position, p.resume_after, p.referral, !p.is_follow_up()))
            .unwrap_or_default();

        for entry in &mut self.shortlist {
            if entry.contact.node_id == *from_id {
                entry.state = NodeState::Responded;
                break;
            }
        }

        // Collect value results. Bind each FOUND_VALUE blob to the queried
        // DHT key: blobs are `record_data || 64-byte sig` with keyword_hash
        // at bytes [1..17]. Without this check a malicious LOOKUP peer can
        // return any publisher-signed keyword records as hits for the query.
        // A `FIND_NODE` asked for contacts, so a value answer to it is unasked
        // for and nothing downstream reads it: `maybe_finish_ember_search`'s
        // `FindNode` arm never looks at `results`. Taking it anyway meant a peer
        // we sent `FIND_NODE` could reply `FOUND_VALUE` under that request id
        // and buy up to 300 Ed25519 verifications and a few hundred KB of dead
        // buffer per search, aimed at the task that also drives eD2K, KAD and
        // the UI. The key binding below is scoped to value searches too, so
        // these were the blobs entering unchecked.
        //
        // The paging half has to go with it. `queue_next_page` has no search
        // type of its own, and `next_to_query` reserves half the α budget for
        // pages — so a single peer could take half a `FIND_NODE` walk's
        // concurrency for repeat queries to itself, which cannot even make
        // progress: the driver builds a plain `FIND_NODE` for a page follow-up
        // and ignores `start_position`.
        //
        // A referral asked for contacts too, so the same holds for its answer.
        let value_answer_expected = self.search_type == SearchType::FindValue && !asked_referral;
        if self.keyword_lookup && value_answer_expected {
            // A node sent the walked key alone was sent no limits either.
            let full = if self.value_constraints.is_empty() || self.broad_nodes.contains(from_id) {
                FULL_KEY_RECORDS
            } else {
                FULL_KEY_RECORDS_FILTERED
            };
            self.key_full |= page.is_some_and(|page| page.total_available >= full);
        }
        if !value_answer_expected {
            if !value_records.is_empty() {
                debug!(
                    "Search {}: ignoring {} record(s) offered to a FIND_NODE",
                    self.id,
                    value_records.len()
                );
                value_records = Vec::new();
            }
            page = None;
        }
        // Read once, before the loop takes a borrow of `offered_results`: the
        // shortlist states this reads cannot change inside it (the responder was
        // marked above, and nothing here queries anyone).
        let offer_allowance = self.per_node_result_allowance(from_id);
        let from_subnet = self.node_subnet(from_id);
        let from_responder = Responder::of(*from_id, from_subnet);
        let now_unix = chrono::Utc::now().timestamp();
        if let Some(subnet) = from_subnet.filter(|_| value_answer_expected) {
            self.responder_subnets.insert(*from_id, subnet);
        }
        // One whose answer had no further page holds what it had served by its
        // end, which is as much a claim as a total it gives.
        if self.index_lookup && !value_records.is_empty() {
            let served = asked_start.saturating_add(value_records.len().min(usize::from(u16::MAX)) as u16);
            let total = page.map_or(served, |page| page.total_available);
            let claimed = self.claimed_totals.entry(from_responder).or_insert(0);
            *claimed = total.max(*claimed);
        }
        let mut cut_short = false;
        let mut delivered_now = 0usize;
        let next_resume = page
            .map(|page| page_resume_anchors(&value_records, asked_start, page.next_position))
            .unwrap_or_default();
        // Records this reply carried for our key, taken or not. A page with
        // none earns no follow-up: otherwise an empty answer bought another
        // query, up to the per-node page allowance, and a cheap identity could
        // hold half the search's slots answering nothing.
        let mut carried = 0usize;
        // Of those, the ones the search would show, and the ones without one of
        // the query's other words.
        let mut shown = 0usize;
        let mut without_a_word = 0usize;
        // And the ones whose signature is known good, by a check here or from a
        // copy already held.
        let mut vouched = 0u16;
        for data in value_records {
            if self.search_type == SearchType::FindValue {
                if data.len() < 17 + 64 {
                    continue;
                }
                let mut kh = [0u8; 16];
                kh.copy_from_slice(&data[1..17]);
                if kh != self.target.0 {
                    debug!(
                        "Search {}: dropping FOUND_VALUE blob whose keyword_hash does not match target",
                        self.id
                    );
                    continue;
                }
                // Treated like a record for another key: nothing that answers
                // this search, so it neither buys a slot of the file budget nor
                // earns a page.
                if self.keyword_lookup && data[0] != super::publish::RECORD_TYPE_KEYWORD {
                    debug!(
                        "Search {}: dropping a FOUND_VALUE blob that is not a keyword record",
                        self.id
                    );
                    continue;
                }
            }
            carried += 1;
            // Never shown, so it takes no slot and no share of anything, and is
            // no news. It still counts toward the page it came on.
            if !self.shows(&data) {
                if self.lacks_a_keyword(&data) {
                    without_a_word += 1;
                }
                if let Some(first_copy) = self.vouch_for_unshown(from_responder, &data, now_unix) {
                    vouched = vouched.saturating_add(1);
                    if first_copy {
                        *self.unshown_delivered.entry(*from_id).or_insert(0) += 1;
                        delivered_now += 1;
                    }
                }
                continue;
            }
            shown += 1;
            // No single peer gets to fill the budget. See
            // [`MAX_RESULTS_PER_NODE`]: the walk ends when the budget is full,
            // so without this the node that answers first also decides how far
            // the search gets to go.
            let offered = self.offered_results.entry(from_responder).or_insert(0);
            if *offered >= offer_allowance {
                cut_short = true;
                continue;
            }
            // Dedup before the cap, not after: counting copies against
            // `MAX_SEARCH_RESULTS` is what let a well-replicated record end
            // the search before the closer hops were reached.
            let blob_digest = *blake3::hash(&data).as_bytes();
            if self.seen_results.contains(&blob_digest) {
                vouched = vouched.saturating_add(1);
                // And before the *allowance*, because a page that resumes at a
                // record it passed over deliberately re-sends everything
                // between that record and the end of the previous page. Those
                // duplicates cost bandwidth either way, but charging them here
                // spent a well-stocked storer's offer allowance on records we
                // already had, cutting it off before it ran out of either pages
                // or key — so the searcher saw fewer *distinct* records than
                // paging exists to reach.
                if let Some(&slot) = self.result_slots.get(&blob_digest) {
                    let first = self.results[slot].from_node;
                    let independent = self.local_node == Some(first)
                        || matches!(
                            (self.node_subnet(&first), from_subnet),
                            (Some(a), Some(b)) if a != b
                        );
                    let held = &mut self.results[slot];
                    if independent && held.from_node != *from_id && held.confirmed_by.is_none() {
                        held.confirmed_by = Some(*from_id);
                        held.confirmed_subnet = from_subnet;
                    }
                    self.note_contributor(*from_id);
                }
                continue;
            }
            // A record another node's share turned away is taken on this second
            // copy, and charged to no one's share: it is not one node's word.
            // Only from another /24: a copy from the same block is an offer
            // that takes nothing. Past what one confirmer may unlock, the copy
            // is weighed as this node's own word instead.
            let (first_offered_by, prior_offerer) = match self.turned_away.get(&blob_digest).copied() {
                None => (None, None),
                Some((first, _)) if first == *from_id => {
                    vouched = vouched.saturating_add(1);
                    continue;
                }
                Some((first, first_subnet)) => {
                    let independent = self.local_node == Some(first)
                        || matches!((first_subnet, from_subnet), (Some(a), Some(b)) if a != b);
                    if !independent {
                        *offered += 1;
                        continue;
                    }
                    let within = publisher_share(&data).is_none_or(|(file, digest)| {
                        self.confirmations_taken
                            .get(&(from_responder, file, digest))
                            .is_none_or(|&n| n < MAX_CONFIRMED_PER_FILE_PER_NODE)
                    });
                    (within.then_some(first), Some(first))
                }
            };
            let share = publisher_share(&data).filter(|_| first_offered_by.is_none());
            let over_share = share.is_some_and(|(file, digest)| {
                self.publishers_taken
                    .get(&(from_responder, file, digest))
                    .is_some_and(|&n| n >= MAX_PUBLISHERS_PER_FILE_PER_NODE)
            });
            *offered += 1;
            if !SignedRecord::value_blob_is_current(&data, now_unix) {
                debug!("Search {}: dropping an expired or future-dated FOUND_VALUE blob", self.id);
                continue;
            }
            if self.past_publishers_listings(&data) {
                continue;
            }
            if self.verified_blobs >= MAX_BLOBS_VERIFIED_PER_SEARCH {
                break;
            }
            self.verified_blobs += 1;
            if over_share {
                // Charged like any other offer, or a node could be paged to its
                // ceiling handing over records none of which are taken.
                if SignedRecord::value_blob_is_authentic(&data) {
                    vouched = vouched.saturating_add(1);
                    self.hold_turned_away(*from_id, blob_digest, data);
                }
                continue;
            }
            self.seen_results.insert(blob_digest);
            // Check the signature before the blob takes a slot. Consumers
            // re-parse through `from_value_blob` and drop anything forged, so
            // a junk blob was never going to reach the caller — but until it
            // was checked here it still cost a result slot, and filling those
            // slots is what ends the walk. Unsigned bytes carrying the right
            // sixteen at `[1..17]` were enough, which is free to produce.
            if !SignedRecord::value_blob_is_authentic(&data) {
                debug!(
                    "Search {}: dropping FOUND_VALUE blob with no valid publisher signature",
                    self.id
                );
                continue;
            }
            *self.delivered_results.entry(*from_id).or_insert(0) += 1;
            vouched = vouched.saturating_add(1);
            delivered_now += 1;
            self.note_contributor(*from_id);
            if !self.value_budget_full() {
                self.charge_budget(&data, &blob_digest);
                if let Some((file, digest)) = share {
                    *self
                        .publishers_taken
                        .entry((from_responder, file, digest))
                        .or_insert(0) += 1;
                }
                let prior_subnet = self.turned_away.get(&blob_digest).and_then(|(_, subnet)| *subnet);
                let (from_node, confirmed_by, from_node_subnet, confirmed_subnet) = match first_offered_by {
                    Some(first) => {
                        self.turned_away.remove(&blob_digest);
                        if let Some((file, digest)) = publisher_share(&data) {
                            *self
                                .confirmations_taken
                                .entry((from_responder, file, digest))
                                .or_insert(0) += 1;
                        }
                        (first, Some(*from_id), prior_subnet, from_subnet)
                    }
                    None => {
                        self.turned_away.remove(&blob_digest);
                        (*from_id, prior_offerer, from_subnet, prior_offerer.and(prior_subnet))
                    }
                };
                self.result_slots.insert(blob_digest, self.results.len());
                self.results.push(SearchResultRecord {
                    data,
                    from_node,
                    confirmed_by,
                    from_subnet: from_node_subnet,
                    confirmed_subnet,
                    from_local_store: self.local_node == Some(from_node),
                });
                self.last_new_record = Instant::now();
            }
        }

        if carried > 0 {
            if self.spreads_pages() && !(cut_short && asked_start > 0) {
                let served = page
                    .map_or(asked_start.saturating_add(carried.min(usize::from(u16::MAX)) as u16), |page| page.next_position)
                    .max(asked_start.saturating_add(1));
                self.windows_read.push(ReadWindow {
                    node: *from_id,
                    by: from_responder,
                    start: asked_start,
                    vouched: asked_start.saturating_add(vouched).min(served),
                    served,
                });
                let barren = self.barren_pages.entry(*from_id).or_insert(0);
                *barren = if delivered_now > 0 { 0 } else { barren.saturating_add(1) };
            }
            // Only a node that was sent the other words orders by them.
            if self.record_filter.is_some() && !self.keyword_hashes.is_empty() && !self.broad_nodes.contains(from_id) {
                let past = self.pages_past_matches.entry(*from_id).or_insert(0);
                *past = if shown == 0 && without_a_word == carried { past.saturating_add(1) } else { 0 };
            }
            // The end of its list ends an ordinary node's paging; a spread
            // reader may have started past records nobody has read.
            if page.is_none() && asked_start > 0 {
                page = self.key_totals.get(from_id).map(|&total| ValuePage {
                    next_position: total.max(asked_start.saturating_add(1)),
                    total_available: total,
                });
            }
        }
        if let Some(page) = page.filter(|_| carried > 0) {
            self.queue_next_page(
                from_id,
                (asked_start, asked_resume),
                (page, next_resume),
                cut_short,
                delivered_now > 0,
            );
        }
        if asked_first && carried > 0 && closer_nodes.is_empty() {
            self.maybe_queue_referral(from_id);
        }

        // Merge closer nodes into shortlist
        let mut new_closer = false;
        let current_best = self
            .shortlist
            .first()
            .map(|e| e.distance)
            .unwrap_or(EmberNodeId([0xFF; 16]));

        // Closest first, so the quota keeps the contacts this responder named
        // nearest the target rather than whichever it happened to list first.
        closer_nodes.sort_by_key(|c| self.target.distance(&c.node_id).0);
        // The quota is the responder's /24's, not its node id's: one host
        // answering under many keys is one referrer.
        let from_subnet = self.node_subnet(from_id);
        let mut referred = self
            .shortlist
            .iter()
            .filter(|e| {
                e.referrer.is_some_and(|referrer| {
                    referrer == *from_id || (from_subnet.is_some() && self.node_subnet(&referrer) == from_subnet)
                })
            })
            .count();
        for contact in closer_nodes {
            if !contact.is_dialable() {
                continue;
            }
            if self.queried.contains(&contact.node_id) {
                continue;
            }
            if contact.node_id == self.target {
                continue; // skip if it's the target itself
            }

            let distance = self.target.distance(&contact.node_id);

            // Check if we already have this node
            if self
                .shortlist
                .iter()
                .any(|e| e.contact.node_id == contact.node_id)
            {
                continue;
            }
            if referred >= MAX_SHORTLIST_ENTRIES_PER_REFERRER {
                break;
            }
            let subnet = contact.subnet_key();
            let ip = contact.addr.ip();
            let same_subnet = self.shortlist.iter().filter(|e| e.contact.subnet_key() == subnet).count();
            let same_ip = self.shortlist.iter().filter(|e| e.contact.addr.ip() == ip).count();
            if same_subnet >= MAX_SHORTLIST_ENTRIES_PER_SUBNET || same_ip >= MAX_SHORTLIST_ENTRIES_PER_IP {
                continue;
            }
            referred += 1;

            if distance.0 < current_best.0 {
                new_closer = true;
            }

            self.shortlist.push(ShortlistEntry {
                contact,
                distance,
                state: NodeState::Pending,
                pinned: false,
                referrer: Some(*from_id),
            });
        }

        // Re-sort and trim. One response can carry enough closer contacts to
        // push an entry we are still waiting on past the cap, and trimming
        // purely by distance would drop it: the search would then see no
        // in-flight work and could declare itself complete while a response
        // is genuinely outstanding, and `next_to_query` would undercount the
        // in-flight total and exceed ALPHA. Entries awaiting a reply are kept
        // regardless of rank, as are pinned session peers, verified contacts
        // and nodes still owed a page, so the list can run past K by up to
        // ALPHA in-flight entries plus those.
        self.shortlist
            .sort_by_key(|a| a.distance.0);
        if self.shortlist.len() > K_BUCKET_SIZE {
            // A node we still owe a page to is kept for the same reason as one
            // with a reply outstanding: `next_to_query` can only reach a page
            // through the shortlist, so trimming the entry silently drops the
            // rest of that node's records. It has already proved it holds
            // matching records, which is more than most of the list has done,
            // and gossip contacts answer with `last_seen: 0` so the verified
            // clause does not cover them.
            let owed: HashSet<EmberNodeId> = self
                .page_queue
                .iter()
                .chain(self.parked_pages.iter())
                .map(|p| p.node)
                .chain(
                    self.pending_requests
                        .values()
                        .filter(|p| p.is_page())
                        .map(|p| p.node),
                )
                .collect();
            // An entry that failed holds no place: the end rule passes over it,
            // so counting it left the walk ending on that many nodes fewer.
            let places = match self.search_type {
                SearchType::FindNode => K_BUCKET_SIZE + FIND_NODE_SPARES,
                SearchType::FindValue => K_BUCKET_SIZE,
            };
            let mut kept = 0usize;
            self.shortlist.retain(|e| {
                if e.state != NodeState::Failed {
                    kept += 1;
                }
                kept <= places
                    || e.state == NodeState::InFlight
                    || e.pinned
                    || e.contact.is_verified()
                    || owed.contains(&e.contact.node_id)
            });
        }

        // An answer that moved the frontier resets the convergence count; one
        // that did not brings a `FIND_NODE` walk closer to finishing.
        if new_closer {
            self.stale_responses = 0;
        } else {
            self.stale_responses = self.stale_responses.saturating_add(1);
        }

        // Check convergence
        self.check_complete();

        ResponseOutcome {
            accepted: true,
            new_closer,
        }
    }

    /// Decide whether a `FOUND_VALUE` earns one more query to the same node.
    ///
    /// Every check here exists because `page` is the *responder's* account of
    /// its own store, and this is the one place a peer's claim can cause us to
    /// send traffic. A node that reports an enormous total, or one that keeps
    /// naming a position it has already served, must cost a bounded number of
    /// queries either way.
    ///
    /// `cut_short` says the offer allowance turned away records this answer
    /// carried, and `backed` that it delivered at least one new signed record —
    /// see [`OwedPage::backed`].
    fn queue_next_page(
        &mut self,
        node: &EmberNodeId,
        (asked_start, asked_resume): (u16, ResumeAnchors),
        (page, next_resume): (ValuePage, ResumeAnchors),
        cut_short: bool,
        backed: bool,
    ) {
        if self.search_type != SearchType::FindValue {
            return;
        }
        // The responder says the key is exhausted, from here on: a spread
        // reader may still be sent back to what was skipped ahead of it.
        let more = page.next_position < page.total_available;
        if !more && !self.key_totals.contains_key(node) {
            return;
        }
        // It has reached the records without the query's other words.
        if self.pages_past_matches.get(node).is_some_and(|&pages| pages >= PAGES_PAST_MATCHES_TO_STOP) {
            return;
        }
        // Require forward progress. Without this a responder answering with the
        // offset we just asked for — by bug or on purpose — would have us re-ask
        // the same window until the search timed out, and every answer would
        // dedup to nothing while still costing a round trip.
        if page.next_position <= asked_start {
            return;
        }
        // Nothing left to put the records in. Local seed is held in `results`
        // but does not consume the remote budget — see
        // [`Self::value_budget_full`].
        if self.value_budget_full() {
            return;
        }
        let spread = self.reads_spread(node);
        if spread {
            self.key_totals.insert(*node, page.total_available);
        }
        // This node has already offered everything one peer is allowed to
        // contribute, so a further page could only be discarded — for now. If
        // the share is what stops it, the node is parked instead, and resumes
        // where the allowance cut it off: re-asking the window it just served
        // costs nothing for the records we kept, which dedup before they are
        // charged, and returns the ones we turned away.
        let resume_at = if cut_short && asked_start > 0 {
            (asked_start, asked_resume)
        } else {
            (page.next_position, next_resume)
        };
        let offered = self.offered_results.get(&self.responder(node)).copied().unwrap_or(0);
        if offered >= self.per_node_result_allowance(node) {
            if self.share_binds(node) && offered < self.result_limit() {
                self.park_page(node, resume_at);
            }
            return;
        }
        let page_allowance = self.per_node_page_allowance(node);
        let queued = self.pages_queued.get(node).copied().unwrap_or(0);
        if queued >= page_allowance {
            if self.share_binds(node) && queued < self.exhausted_page_limit() {
                self.park_page(node, resume_at);
            }
            return;
        }
        let (start, resume_after) = if spread {
            match self.next_spread_window(node, page.next_position) {
                Some(start) if start == page.next_position => (start, next_resume),
                // Somewhere the last page did not end, so its anchors do not apply.
                Some(start) => (start, ResumeAnchors::default()),
                None => return,
            }
        } else {
            (page.next_position, next_resume)
        };
        *self.pages_queued.entry(*node).or_insert(0) += 1;
        self.page_queue.push_back(OwedPage {
            node: *node,
            start,
            resume_after,
            backed,
        });
    }

    /// Whether this search shares its key's pages out among the nodes that hold
    /// it (see [`IN_ORDER_READERS`]).
    ///
    /// One-word keyword searches and index walks only. A search with more words
    /// is answered with its matches first and stops past them, and a lookup of
    /// one room or feed wants the newest copy of a record, which any one storer
    /// may lack.
    fn spreads_pages(&self) -> bool {
        self.index_lookup || (self.keyword_lookup && self.keyword_hashes.is_empty())
    }

    /// Whether `node`, which owes this search more than its first page, reads
    /// where [`Self::next_spread_window`] sends it. The first few responders to
    /// owe one read in order instead, and are noted as doing so here.
    fn reads_spread(&mut self, node: &EmberNodeId) -> bool {
        if !self.spreads_pages() || self.in_order_readers.iter().any(|(reader, _)| reader == node) {
            return false;
        }
        let by = self.responder(node);
        if self.in_order_readers.len() < IN_ORDER_READERS
            && self.in_order_readers.iter().all(|(_, held)| *held != by)
        {
            self.in_order_readers.push((*node, by));
            return false;
        }
        true
    }

    /// Where a spread reader's next page starts, its last having ended at
    /// `next`; `None` when it has nothing left worth asking for.
    ///
    /// It reads on while nobody has read what follows. Otherwise it goes to the
    /// longest stretch of its own list that nobody has read, then to the
    /// longest only one responder has. Two, as a record from one responder is
    /// only its word, and one responder answering with records of its own
    /// making cannot steer the others off a stretch. Once all of it has been
    /// read twice it goes on through what it has not served itself, until
    /// [`BARREN_PAGES_TO_STOP`] pages bring nothing new.
    ///
    /// How much of the key a node may be asked for, and what it may add, are
    /// decided before this and are the same as for any other node.
    fn next_spread_window(&mut self, node: &EmberNodeId, next: u16) -> Option<u16> {
        let (start, last_pass) = self.spread_window(node, next)?;
        if last_pass {
            *self.last_pass_pages.entry(*node).or_insert(0) += 1;
        }
        Some(start)
    }

    /// [`Self::next_spread_window`], and whether it is a page of an index walk's
    /// last pass.
    fn spread_window(&self, node: &EmberNodeId, next: u16) -> Option<(u16, bool)> {
        let total = usize::from(self.key_totals.get(node).copied().unwrap_or(0)).min(SPREAD_POSITIONS);
        let by = self.responder(node);
        let mut own = vec![false; total];
        let mut readers: Vec<[Option<Responder>; 2]> = vec![[None; 2]; total];
        let on_the_way = self
            .page_queue
            .iter()
            .map(|page| (page.node, page.start))
            .chain(
                self.pending_requests
                    .values()
                    .filter(|query| query.is_page())
                    .map(|query| (query.node, query.start_position)),
            )
            .map(|(node, start)| {
                let end = start.saturating_add(SPREAD_PAGE_GUESS);
                ReadWindow { node, by: self.responder(&node), start, vouched: end, served: end }
            });
        for window in self.windows_read.iter().copied().chain(on_the_way) {
            let from = usize::from(window.start);
            if window.node == *node {
                if let Some(span) = own.get_mut(from..usize::from(window.served).min(total)) {
                    span.fill(true);
                }
            }
            if let Some(span) = readers.get_mut(from..usize::from(window.vouched).min(total)) {
                for [first, second] in span {
                    if first.is_none() {
                        *first = Some(window.by);
                    } else if *first != Some(window.by) {
                        *second = Some(window.by);
                    }
                }
            }
        }

        let at = usize::from(next);
        if readers.get(at).is_some_and(|[first, _]| first.is_none()) && !own[at] {
            return Some((next, false));
        }
        let longest = |wanted: &dyn Fn(&[Option<Responder>; 2]) -> bool| -> Option<u16> {
            let (mut start, mut length, mut run) = (0usize, 0usize, 0usize);
            for (at, (mine, read_by)) in own.iter().zip(&readers).enumerate() {
                if *mine || !wanted(read_by) {
                    run = 0;
                    continue;
                }
                run += 1;
                if run > length {
                    length = run;
                    start = at + 1 - run;
                }
            }
            // The middle of a long stretch, so the reader coming up on it from
            // the front has room to go on.
            if length > 4 * usize::from(SPREAD_PAGE_GUESS) {
                start += length / 2;
            }
            (length > 0).then(|| u16::try_from(start).ok()).flatten()
        };
        longest(&|[first, _]| first.is_none())
            .or_else(|| longest(&|[first, second]| second.is_none() && *first != Some(by)))
            .map(|start| (start, false))
            .or_else(|| {
                // Each its own longest stretch, or all would go back over the
                // same front of the key for a record that is not in it. Not
                // with a filter: what that leaves out is not held, so the
                // claims are never met.
                if self.index_lookup && self.record_filter.is_none() {
                    let spent = self.last_pass_pages.get(node).is_some_and(|&pages| pages >= LAST_PASS_PAGES_TO_STOP);
                    return if spent || self.holds_what_is_claimed() {
                        None
                    } else {
                        longest(&|_| true).map(|start| (start, true))
                    };
                }
                if self.barren_pages.get(node).is_some_and(|&pages| pages >= BARREN_PAGES_TO_STOP) {
                    return None;
                }
                own.iter().position(|mine| !mine).and_then(|at| u16::try_from(at).ok()).map(|start| (start, false))
            })
            // A page is told from a node's first query by its offset.
            .filter(|&(start, _)| start > 0)
    }

    /// Hold a page the quarter share refused until nothing else is owed. See
    /// [`Self::parked_pages`].
    fn park_page(&mut self, node: &EmberNodeId, (start, resume_after): (u16, ResumeAnchors)) {
        if self.parked_pages.iter().any(|p| p.node == *node) {
            return;
        }
        self.parked_pages.push_back(OwedPage {
            node: *node,
            start,
            resume_after,
            backed: false,
        });
    }

    /// Re-offer one parked page once nothing is left that could bind the share.
    ///
    /// One at a time, and only with no delivering page outstanding anywhere, so
    /// the released node really is the only one with work and gets the upper
    /// tier — releasing them together would have each hold the others to the
    /// share again and park them straight back, every round trip wasted. The
    /// allowances are re-checked on the tier the node can now have, and a
    /// release is charged to `pages_queued` like any page, so a node cannot be
    /// parked and released past its ceiling and the search still ends.
    fn release_parked_page(&mut self) {
        if self.search_type != SearchType::FindValue
            || self.complete
            || self.parked_pages.is_empty()
        {
            return;
        }
        if self.value_budget_full() {
            self.parked_pages.clear();
            return;
        }
        let backed_page_owed = self.page_queue.iter().any(|p| p.backed)
            || self
                .pending_requests
                .values()
                .any(|p| p.is_page() && p.backed);
        if self.can_still_descend() || backed_page_owed {
            return;
        }
        while let Some(mut parked) = self.parked_pages.pop_front() {
            let node = parked.node;
            let offered = self.offered_results.get(&self.responder(&node)).copied().unwrap_or(0);
            if offered >= self.per_node_result_allowance(&node) {
                continue;
            }
            let queued = self.pages_queued.get(&node).copied().unwrap_or(0);
            if queued >= self.per_node_page_allowance(&node) {
                continue;
            }
            // Others have read on since it was parked.
            if self.reads_spread(&node) {
                let Some(start) = self.next_spread_window(&node, parked.start) else {
                    continue;
                };
                if start != parked.start {
                    parked.start = start;
                    parked.resume_after = ResumeAnchors::default();
                }
            }
            *self.pages_queued.entry(node).or_insert(0) += 1;
            // A fresh window as far as retries go: the parked offset may be one
            // this node was already asked for, and losing the re-ask to a
            // single dropped datagram would lose the node all over again.
            self.page_attempts.remove(&(node, parked.start));
            parked.backed = self.records_delivered(&node) > 0;
            self.page_queue.push_back(parked);
            return;
        }
    }

    /// Mark a node's request as failed (timeout, error).
    ///
    /// Returns the node when the failure is evidence the *contact* is not
    /// answering, so the caller can also hold it against the routing table.
    /// Without that, a dead gossip lead stayed a lookup seed until the liveness
    /// sweep happened to reach it.
    ///
    /// `None` for a page follow-up, which is a failure of one request and not of
    /// the peer — see [`Self::mark_failed_with`].
    ///
    /// A node with attempts left goes back to `Pending` rather than `Failed`,
    /// so one lost datagram does not permanently remove it from this search.
    /// See [`MAX_QUERY_ATTEMPTS`].
    pub fn mark_failed(&mut self, request_id: u32) -> Option<EmberNodeId> {
        self.mark_failed_with(request_id, QueryFailure::TimedOut)
    }

    /// [`Self::mark_failed`] for a caller that can say whether a retry is
    /// actually coming.
    ///
    /// [`QueryFailure::NotSent`] leaves the entry `Failed` even with attempts
    /// to spare. The send-failure path registers no wire request, so no
    /// deadline will ever expire and re-drive the search: a node returned to
    /// `Pending` there is work `check_complete` keeps seeing as outstanding
    /// forever. A one-entry shortlist — the shape of a handful-of-nodes
    /// deployment — then held its search slot and its waiter until the
    /// whole-search backstop, two minutes later.
    ///
    /// [`QueryFailure::HandshakeNeverCompleted`] does the same; see that
    /// variant.
    pub fn mark_failed_with(
        &mut self,
        request_id: u32,
        failure: QueryFailure,
    ) -> Option<EmberNodeId> {
        let Some(pending) = self.pending_requests.remove(&request_id) else {
            self.check_complete();
            return None;
        };
        self.stalled.remove(&request_id);
        let node_id = pending.node;
        // A page follow-up that went unanswered leaves the node exactly as it
        // was: it has already answered this search at least once, so it is not a
        // dead contact, and returning it to `Pending` would have the walk re-ask
        // it from offset zero for records it has already handed us.
        //
        // The offset itself is retried instead. A first query gets
        // `MAX_QUERY_ATTEMPTS` because one lost datagram is not evidence, and a
        // page is no different — but dropping it silently was worse than
        // dropping a first query, because nothing else will ever ask for that
        // window: the node stays `Responded`, so the walk never revisits it, and
        // the rest of its records are lost to this search. Popular keys are
        // exactly the ones that page, and they serve about five records a
        // datagram, so a single loss could cost most of a well-stocked peer's
        // contribution.
        //
        // `NotSent` is excluded for the same reason it is on a first query: the
        // send path registered no wire request, and re-queueing work that just
        // failed to leave the host invites the driver to spin on it.
        //
        // A page is also never reported to the caller, because the caller's only
        // use for the return is to charge a failure against the routing table.
        // Doing that here contradicts the paragraph above — the search has just
        // decided this peer is alive — and the guard on the timeout sweep cannot
        // catch it: the answer that proves the peer alive arrives *before* the
        // page is sent, so `last_seen < sent_unix` and the fault lands anyway.
        // The incentive it created was backwards. Only a node holding more
        // records than one datagram can carry is ever paged, so the peers
        // serving most of a hot key were the ones most exposed to being evicted
        // for a dropped UDP packet — at three strikes, and now two per lost
        // window rather than one, since the retry above can miss as well. A
        // genuinely dead peer is still caught, by the liveness ping that exists
        // for exactly that and answers to nothing a searcher chose to ask.
        //
        // A referral is neither retried nor reported, for the same reason as a
        // page: the node has answered this search, and the records it gave are
        // held whether or not its contacts ever arrive.
        let fault_worthy = !pending.is_follow_up();
        if fault_worthy {
            let spent = self
                .attempts
                .get(&node_id)
                .copied()
                .unwrap_or(MAX_QUERY_ATTEMPTS);
            let retryable = spent < MAX_QUERY_ATTEMPTS
                && match failure {
                    QueryFailure::TimedOut => true,
                    QueryFailure::HandshakeNeverCompleted | QueryFailure::NotSent => false,
                };
            for entry in &mut self.shortlist {
                if entry.contact.node_id == node_id {
                    entry.state = if retryable {
                        NodeState::Pending
                    } else {
                        NodeState::Failed
                    };
                    break;
                }
            }
            if retryable {
                // Eligible for `next_to_query` again. The attempt count is
                // kept, so this can only happen `MAX_QUERY_ATTEMPTS` times.
                self.queried.remove(&node_id);
            }
        } else if pending.is_page() && failure != QueryFailure::NotSent {
            // A page goes to a node that has already answered this search, so a
            // handshake that stalled here is a dropped session, not a phantom.
            let start = pending.start_position;
            let spent = self
                .page_attempts
                .get(&(node_id, start))
                .copied()
                .unwrap_or(MAX_QUERY_ATTEMPTS);
            if spent < MAX_QUERY_ATTEMPTS {
                // Back onto the queue at the same offset. `next_to_query`
                // charges the attempt when it dispatches, so a node that never
                // answers cannot be re-asked past the cap, and `check_complete`
                // counts a queued page as outstanding work so the retry is not
                // stranded behind an early completion.
                self.page_queue.push_back(OwedPage {
                    node: node_id,
                    start,
                    resume_after: pending.resume_after,
                    backed: pending.backed,
                });
            }
        }
        self.check_complete();
        fault_worthy.then_some(node_id)
    }

    /// The node a query is outstanding to, and whether it is a follow-up (a page
    /// or a referral) to a node that has already answered, so a caller about to
    /// report its failure can tell what a retry would be sent to — see
    /// [`QueryFailure::HandshakeNeverCompleted`].
    pub fn pending_query(&self, request_id: u32) -> Option<(EmberNodeId, bool)> {
        self.pending_requests
            .get(&request_id)
            .map(|p| (p.node, p.is_follow_up()))
    }

    /// The contact an outstanding first query went to, as the shortlist holds
    /// it: the address and key that were actually dialled. `None` for a
    /// follow-up, whose failure says nothing about the contact.
    pub fn queried_contact(&self, request_id: u32) -> Option<EmberContact> {
        let pending = self.pending_requests.get(&request_id)?;
        if pending.is_follow_up() {
            return None;
        }
        self.shortlist
            .iter()
            .find(|e| e.contact.node_id == pending.node)
            .map(|e| e.contact.clone())
    }

    /// Re-evaluate and return the completion state. Unlike the internal
    /// [`Self::check_complete`] (only run on a response or failure), the
    /// driver calls this after dispatching a batch so a search that has
    /// nothing left to query — e.g. started against an empty routing
    /// table, or already exhausted — is recognised as complete
    /// immediately instead of stalling until the overall timeout.
    pub fn poll_complete(&mut self) -> bool {
        self.check_complete();
        self.complete
    }

    fn check_complete(&mut self) {
        if self.complete {
            return;
        }

        // Complete if timed out
        if self.started_at.elapsed().as_secs() > SEARCH_TIMEOUT_SECS {
            self.take_sole_contributors_held();
            self.complete = true;
            return;
        }

        // Complete if no more nodes to query and nothing in flight.
        //
        // Queued and outstanding pages count as work: a walk that has asked
        // every node it knows of may still be owed most of the records, and
        // finishing here would discard them along with the search. A parked page
        // becomes one here once nothing else is left to hold it back.
        self.release_parked_page();
        let has_pending = self
            .shortlist
            .iter()
            .any(|e| e.state == NodeState::Pending && self.may_ask(&e.contact.node_id));
        let has_in_flight = self
            .shortlist
            .iter()
            .any(|e| e.state == NodeState::InFlight);
        let has_pages = !self.page_queue.is_empty() || self.pages_in_flight() > 0;
        let has_referrals = !self.referral_queue.is_empty() || self.referrals_in_flight() > 0;

        if !has_pending && !has_in_flight && !has_pages && !has_referrals {
            self.take_sole_contributors_held();
            self.complete = true;
            return;
        }

        // A FIND_NODE walk whose frontier has stopped moving, and that has heard
        // from the k closest nodes it knows of, has the answer it came for;
        // querying the rest of the shortlist only re-learns nodes we already
        // hold. FIND_VALUE is excluded on purpose — see
        // [`STALE_RESPONSES_TO_CONVERGE`].
        if self.search_type == SearchType::FindNode
            && self.closest_have_responded()
            && self.stale_responses >= STALE_RESPONSES_TO_CONVERGE
            && self.responded_count() >= MIN_RESPONSES_TO_CONVERGE
        {
            trace!(
                "Search {}: converged after {} answers brought nothing closer",
                self.id,
                self.stale_responses
            );
            self.complete = true;
            return;
        }

        if self.walk_settled() {
            trace!(
                "Search {}: its neighbourhood has answered and nothing new arrived for {KEYWORD_SETTLE_SECS}s",
                self.id
            );
            self.take_sole_contributors_held();
            self.complete = true;
            return;
        }

        if self.search_type == SearchType::FindValue && self.verified_blobs >= MAX_BLOBS_VERIFIED_PER_SEARCH {
            debug!(
                "Search {}: checked {MAX_BLOBS_VERIFIED_PER_SEARCH} signatures; ending with what it holds",
                self.id
            );
            self.take_sole_contributors_held();
            self.complete = true;
            return;
        }

        // For FIND_VALUE, complete once the remote budget is spent — see
        // [`Self::value_budget_full`].
        if self.search_type == SearchType::FindValue && self.value_budget_full() {
            self.complete = true;
        }
    }

    /// Whether the k closest entries that can still answer all have.
    ///
    /// This is Kademlia's termination rule, and the stale count cannot stand in
    /// for it: that measures progress against the head alone, so a walk could
    /// converge with entries ranked two to k never asked — and a publish-target
    /// lookup files its answer as where a record lives for four hours.
    ///
    /// Failed entries are passed over, which is what keeps one fabricated
    /// contact from deciding when a walk ends in either direction. Contacts
    /// arrive inside `FOUND_NODE` unverified, so a peer queried in the first
    /// round can return an invented ID one bit from the target. It is not the
    /// target itself, so the only exclusion misses it; it sorts to the head; and
    /// it stays there once it has failed, so no real node is ever "closer" and
    /// every later answer counts as stale. While it is pending or in flight it
    /// holds the walk open like any other close entry. Once it has failed it
    /// leaves the window, which is then the k closest nodes that can still
    /// answer, and every one of those has to respond before the walk ends. The
    /// pin can neither end a walk early nor hold it open past its own timeout,
    /// and a dead contact near the target — which stale gossip produces often
    /// enough — costs its own timeouts rather than the rest of the shortlist.
    fn closest_have_responded(&self) -> bool {
        self.shortlist
            .iter()
            .filter(|entry| entry.state != NodeState::Failed)
            .take(K_BUCKET_SIZE)
            .all(|entry| entry.state == NodeState::Responded)
    }

    /// Whether a keyword walk, or a value lookup marked settling, may end
    /// before its shortlist is exhausted: see [`KEYWORD_SETTLE_SECS`].
    ///
    /// Pages and referrals are records and descent still owed by nodes that
    /// have answered, parked pages included, so any of them holds the walk
    /// open. A pinned session peer has to have answered or failed wherever it
    /// sorts, since it is on the shortlist for records the neighbourhood of the
    /// key does not hold.
    fn walk_settled(&self) -> bool {
        (self.keyword_lookup || self.settles)
            && self.search_type == SearchType::FindValue
            && self.page_queue.is_empty()
            && self.parked_pages.is_empty()
            && self.referral_queue.is_empty()
            && !self
                .pending_requests
                .values()
                .any(|p| p.is_follow_up())
            && self
                .shortlist
                .iter()
                .filter(|entry| entry.pinned)
                .all(|entry| matches!(entry.state, NodeState::Responded | NodeState::Failed))
            && self.closest_have_responded()
            && self.last_new_record.elapsed().as_secs() >= KEYWORD_SETTLE_SECS
    }

    /// Whether this walk has queries it could send and none outstanding.
    ///
    /// Nothing re-drives a search but an answer or an expired query, and a
    /// walk in this state has neither: [`Self::next_to_query`] has work for it,
    /// but the driver that last ran gave up on a run of undialable contacts.
    pub fn stalled(&self) -> bool {
        !self.complete
            && self.pending_requests.is_empty()
            && (!self.page_queue.is_empty()
                || !self.parked_pages.is_empty()
                || !self.referral_queue.is_empty()
                || self.shortlist.iter().any(|entry| {
                    entry.state == NodeState::Pending
                        && !self.queried.contains(&entry.contact.node_id)
                        && self.may_ask(&entry.contact.node_id)
                }))
    }

    /// Shortlist entries that have answered us.
    pub fn responded_count(&self) -> usize {
        self.shortlist
            .iter()
            .filter(|e| e.state == NodeState::Responded)
            .count()
    }

    /// Narrow every `FIND_VALUE` this search sends to what the user asked for.
    ///
    /// Set once, right after the search is started, by the keyword path only. The
    /// other value lookups — source discovery, channel presence, the dev
    /// commands — are asking for one specific record rather than browsing an
    /// index, so there is nothing for a responder to filter.
    pub fn set_value_constraints(&mut self, constraints: super::messages::ValueConstraints) {
        self.value_constraints = constraints;
    }

    /// What to attach to this search's queries.
    pub fn value_constraints(&self) -> &super::messages::ValueConstraints {
        &self.value_constraints
    }

    /// Nodes this search has sent a query to, for the progress the search page
    /// shows while a walk is still running. Counts nodes asked rather than
    /// nodes that answered, matching the `nodes_contacted` KAD reports: a walk
    /// waiting on silent peers is still making progress the user can see.
    ///
    /// Distinct nodes ever asked, so the figure never goes back: not `queried`,
    /// which a retry empties of the node it is about to ask again. The nodes a
    /// walk that fed this one had asked are counted from when it hands over, as
    /// they were counted beside this search's own while it ran.
    pub fn queried_count(&self) -> usize {
        self.attempts.len() + self.absorbed_nodes
    }

    /// Take a finished walk's records (see [`Self::absorb_results`]) and the
    /// count of nodes it asked.
    pub fn absorb_walk(&mut self, walk: IterativeSearch) {
        self.absorbed_nodes += walk.queried_count();
        self.absorb_results(walk.results);
    }

    /// Get the closest responded nodes (useful for FIND_NODE results).
    ///
    /// Capped at k. The shortlist keeps pinned session peers past rank k and
    /// `next_to_query` asks them first, so a walk that exhausts its shortlist
    /// can leave more than k entries `Responded`. `network/mod.rs` files this
    /// set as the key's publish targets and trusts it for hours, so without the
    /// cap a record fans out past `K_EMBER_REPLICAS`. The shortlist is ordered
    /// by distance, so what drops off is the farthest — the nodes likeliest to
    /// refuse the store on proximity anyway.
    pub fn closest_responded(&self) -> Vec<EmberContact> {
        self.shortlist
            .iter()
            .filter(|e| e.state == NodeState::Responded)
            .take(K_BUCKET_SIZE)
            .map(|e| e.contact.clone())
            .collect()
    }
}

/// Manages multiple concurrent iterative searches.
pub struct SearchManager {
    searches: HashMap<u32, IterativeSearch>,
    next_id: u32,
}

impl SearchManager {
    pub fn new() -> Self {
        Self {
            searches: HashMap::new(),
            next_id: 1,
        }
    }

    /// Start a new FIND_NODE search.
    /// Returns `None` when the active-search cap is reached so the
    /// caller can surface a "busy" state instead of unbounded growth.
    ///
    /// Reaching for the whole pool is only ever the debug diagnostics panel;
    /// the walks the app starts for itself are maintenance and take
    /// [`Self::start_background_find_node`]. `test` keeps it alive for
    /// `cargo test --release`, where `debug_assertions` is off.
    #[cfg(any(debug_assertions, test))]
    pub fn start_find_node(
        &mut self,
        target: EmberNodeId,
        routing_table: &RoutingTable,
    ) -> Option<u32> {
        self.start_find_node_within(target, routing_table, MAX_ACTIVE_SEARCHES)
    }

    /// [`Self::start_find_node`] for automatic work, which yields the reserve.
    /// See [`MAX_BACKGROUND_SEARCHES`].
    pub fn start_background_find_node(
        &mut self,
        target: EmberNodeId,
        routing_table: &RoutingTable,
    ) -> Option<u32> {
        self.start_find_node_within(target, routing_table, MAX_BACKGROUND_SEARCHES)
    }

    fn start_find_node_within(
        &mut self,
        target: EmberNodeId,
        routing_table: &RoutingTable,
        cap: usize,
    ) -> Option<u32> {
        let initial = routing_table.find_lookup_seeds(&target, K_BUCKET_SIZE);
        let id = self.alloc_id(cap)?;
        let search = IterativeSearch::new(id, SearchType::FindNode, target, vec![], initial);
        trace!("Starting FIND_NODE search {} for target {}", id, target);
        self.searches.insert(id, search);
        Some(id)
    }

    /// Start a new FIND_VALUE search with multiple keyword hashes.
    /// Returns `None` when the active-search cap is reached.
    pub fn start_find_value(
        &mut self,
        primary_key: EmberNodeId,
        keyword_hashes: Vec<[u8; 16]>,
        routing_table: &RoutingTable,
    ) -> Option<u32> {
        self.start_find_value_within(
            primary_key,
            keyword_hashes,
            routing_table,
            MAX_ACTIVE_SEARCHES,
        )
    }

    /// [`Self::start_find_value`] for an extra walk of a running keyword
    /// search, which leaves the last slots free. See [`MAX_FEEDING_SEARCHES`].
    pub fn start_feeding_find_value(
        &mut self,
        primary_key: EmberNodeId,
        keyword_hashes: Vec<[u8; 16]>,
        routing_table: &RoutingTable,
    ) -> Option<u32> {
        self.start_find_value_within(primary_key, keyword_hashes, routing_table, MAX_FEEDING_SEARCHES)
    }

    /// [`Self::start_find_value`] for automatic work, which yields the reserve.
    /// See [`MAX_BACKGROUND_SEARCHES`].
    pub fn start_background_find_value(
        &mut self,
        primary_key: EmberNodeId,
        keyword_hashes: Vec<[u8; 16]>,
        routing_table: &RoutingTable,
    ) -> Option<u32> {
        self.start_find_value_within(
            primary_key,
            keyword_hashes,
            routing_table,
            MAX_BACKGROUND_SEARCHES,
        )
    }

    fn start_find_value_within(
        &mut self,
        primary_key: EmberNodeId,
        keyword_hashes: Vec<[u8; 16]>,
        routing_table: &RoutingTable,
        cap: usize,
    ) -> Option<u32> {
        let initial = routing_table.find_lookup_seeds(&primary_key, K_BUCKET_SIZE);
        let id = self.alloc_id(cap)?;
        let search = IterativeSearch::new(
            id,
            SearchType::FindValue,
            primary_key,
            keyword_hashes,
            initial,
        );
        trace!(
            "Starting FIND_VALUE search {} for key {} ({} keywords)",
            id,
            primary_key,
            search.keyword_hashes.len()
        );
        self.searches.insert(id, search);
        Some(id)
    }

    /// Pin firsthand session peers onto a search that has just started.
    pub fn seed_extra_contacts(
        &mut self,
        search_id: u32,
        contacts: Vec<EmberContact>,
    ) -> usize {
        self.searches
            .get_mut(&search_id)
            .map(|s| s.seed_extra_contacts(contacts))
            .unwrap_or(0)
    }

    /// Fold records we already hold locally into a fresh `FIND_VALUE`.
    ///
    /// The shortlist only ever contains *other* nodes, so a record in our own
    /// store would otherwise never reach the search that is looking for it.
    /// Attributed to `local_id` for provenance; callers verify the publisher
    /// signature on every blob regardless of who supplied it.
    pub fn seed_local_results(
        &mut self,
        search_id: u32,
        local_id: EmberNodeId,
        records: Vec<Vec<u8>>,
    ) -> usize {
        let Some(search) = self.searches.get_mut(&search_id) else {
            return 0;
        };
        search.local_node = Some(local_id);
        let mut added = 0;
        for data in records {
            if search.results.len() >= MAX_LOCAL_SEED_RESULTS {
                break;
            }
            // The same key binding the wire path applies to FOUND_VALUE
            // blobs. `DhtStore::store_attributed` re-derives the key from the
            // signed body and refuses a mismatch, so this should never reject
            // anything; keeping the two paths identical means the invariant
            // holds here even if that gate ever moves.
            if data.len() < 17 + 64 || data[1..17] != search.target.0 {
                continue;
            }
            // Turned away here as it would be from the wire: the places are few.
            if !search.shows(&data) {
                continue;
            }
            // Register the blob exactly as the wire path does. A record we hold
            // is one the peers closest to this key are also likely to hold, so
            // without this every seeded record could take a second slot when a
            // peer returns the identical bytes. That was near-free when the
            // local read inherited the datagram packer's limit of about five
            // records; at `MAX_LOCAL_SEED_RESULTS` it is a hundred and fifty of
            // them, and a walk that spends its remote budget re-collecting what
            // it already started with ends before the closer hops are reached.
            let blob_digest = *blake3::hash(&data).as_bytes();
            if search.seen_results.contains(&blob_digest)
                || search.turned_away.contains_key(&blob_digest)
            {
                continue;
            }
            // Anyone may store to us, so our own store is one more responder
            // and gets one responder's share of a file's publishers.
            if let Some((file, digest)) = publisher_share(&data) {
                let taken = search
                    .publishers_taken
                    .entry((Responder::Node(local_id), file, digest))
                    .or_insert(0);
                if *taken >= MAX_PUBLISHERS_PER_FILE_PER_NODE {
                    search.hold_turned_away(local_id, blob_digest, data);
                    continue;
                }
                *taken += 1;
            }
            if search.index_lookup {
                let listing = publisher_key_from_record_data(&data).zip(super::publish::file_hash_from_record_data(&data));
                search.listings_held.extend(listing.map(|(publisher, file)| listing_identity(&publisher, &file)));
            }
            search.seen_results.insert(blob_digest);
            search.result_slots.insert(blob_digest, search.results.len());
            search.results.push(SearchResultRecord {
                data,
                from_node: local_id,
                confirmed_by: None,
                from_subnet: None,
                confirmed_subnet: None,
                from_local_store: true,
            });
            search.seeded_count = search.seeded_count.saturating_add(1);
            added += 1;
        }
        added
    }

    /// Get a mutable reference to an active search.
    pub fn get_mut(&mut self, search_id: u32) -> Option<&mut IterativeSearch> {
        self.searches.get_mut(&search_id)
    }

    /// Get a reference to an active search.
    pub fn get(&self, search_id: u32) -> Option<&IterativeSearch> {
        self.searches.get(&search_id)
    }

    /// Remove a completed search and return it.
    pub fn remove(&mut self, search_id: u32) -> Option<IterativeSearch> {
        self.searches.remove(&search_id)
    }

    /// Clean up timed-out searches. Returns the searches that were removed
    /// so the caller can record outcome quality before dropping them.
    pub fn cleanup_expired(&mut self) -> Vec<IterativeSearch> {
        let expired: Vec<u32> = self
            .searches
            .iter()
            .filter(|(_, s)| s.started_at.elapsed().as_secs() > SEARCH_TIMEOUT_SECS * 2)
            .map(|(id, _)| *id)
            .collect();
        let mut removed = Vec::with_capacity(expired.len());
        for id in &expired {
            if let Some(search) = self.searches.remove(id) {
                removed.push(search);
            }
        }
        if !removed.is_empty() {
            debug!("Cleaned up {} expired searches", removed.len());
        }
        removed
    }

    /// Number of active searches.
    pub fn active_count(&self) -> usize {
        self.searches.len()
    }

    /// Every search id currently held, so a caller can re-evaluate completion
    /// without waiting for a wire event.
    ///
    /// [`Self::alloc_id`] refuses a new search once this map reaches
    /// [`MAX_ACTIVE_SEARCHES`], and it counts entries rather than walks still
    /// in flight — a search that has converged holds its slot until something
    /// removes it. The only removal that did not need a response or an expired
    /// query was [`Self::cleanup_expired`], at twice `SEARCH_TIMEOUT_SECS`, so
    /// a finished walk could occupy one of the 64 slots for two minutes.
    pub fn active_ids(&self) -> Vec<u32> {
        self.searches.keys().copied().collect()
    }

    /// Diagnostic snapshot of every in-flight iterative search (slice 16).
    pub fn snapshot(&self) -> Vec<SearchSnapshot> {
        self.searches
            .values()
            .map(|s| {
                let in_flight = s
                    .shortlist
                    .iter()
                    .filter(|e| e.state == NodeState::InFlight)
                    .count() as u32;
                let responded = s
                    .shortlist
                    .iter()
                    .filter(|e| e.state == NodeState::Responded)
                    .count() as u32;
                let pending = s
                    .shortlist
                    .iter()
                    .filter(|e| e.state == NodeState::Pending)
                    .count() as u32;
                SearchSnapshot {
                    id: s.id,
                    search_type: match s.search_type {
                        SearchType::FindNode => "Node",
                        SearchType::FindValue => "Value",
                    }
                    .to_string(),
                    target: s.target.to_hex(),
                    keyword_count: 1 + s.keyword_hashes.len() as u32,
                    results: s.results.len() as u32,
                    queried: s.queried.len() as u32,
                    in_flight,
                    responded,
                    pending,
                    complete: s.complete,
                    started_at_secs: s.started_at.elapsed().as_secs(),
                }
            })
            .collect()
    }

    /// Nodes that an unfinished search is still relying on.
    ///
    /// A lookup walks a shortlist of contacts; if the routing table drops one
    /// mid-walk the search loses that branch and any records behind it. The
    /// staleness purge consults this so table hygiene cannot sabotage a
    /// lookup already in progress.
    pub fn nodes_in_use(&self) -> HashSet<EmberNodeId> {
        self.searches
            .values()
            .filter(|s| !s.complete)
            .flat_map(|s| s.shortlist.iter())
            .filter(|e| matches!(e.state, NodeState::Pending | NodeState::InFlight))
            .map(|e| e.contact.node_id)
            .collect()
    }

    fn alloc_id(&mut self, cap: usize) -> Option<u32> {
        if self.searches.len() >= cap {
            if cap < MAX_ACTIVE_SEARCHES {
                // Routine and self-correcting: the caller re-queues whatever it
                // was walking for and tries again next tick. Logging it as a
                // warning would bury the one that is worth seeing.
                debug!(
                    "Ember search pool at its background ceiling ({}/{cap}); deferring",
                    self.searches.len()
                );
            } else {
                warn!(
                    "Too many active Ember searches ({}), rejecting new search",
                    self.searches.len()
                );
            }
            return None;
        }
        // Skip IDs that are already in use (defends against the
        // pathological case where wrapping returns to a still-active
        // ID). The cap above means at most MAX_ACTIVE_SEARCHES
        // iterations, so this is bounded.
        for _ in 0..=MAX_ACTIVE_SEARCHES {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if !self.searches.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }
}

/// Compute the BLAKE3-based keyword hash used as a DHT key.
///
/// Hashes the text as given, lowercased. Every key published so far was made
/// this way from a tokenizer's words, so it stays exactly as it is; the
/// normalised keys come from running [`normalize_keyword_text`] *before* the
/// tokenizer, whose output this then leaves unchanged.
pub fn keyword_hash(keyword: &str) -> [u8; 16] {
    let normalized = keyword.to_lowercase();
    let hash = blake3::hash(normalized.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&hash.as_bytes()[..16]);
    key
}

/// Ember's keyword normal form: NFKC, then a char-by-char lowercase with the
/// final sigma `ς` folded to `σ`.
///
/// Without it, text that reads the same hashes apart: a decomposed `Café`
/// against the composed one, full-width `ＵＢＵＮＴＵ` against `ubuntu`, `οδος`
/// against `ΟΔΟΣ` (which lowercases 1:1 to `οδοσ`). ASCII comes out exactly as
/// `to_ascii_lowercase`, so an ASCII keyword keeps the key it always had.
///
/// Ember only. A KAD keyword hash has to match eMule's byte for byte, so the
/// KAD tokenizer in `kad::publish` is never handed normalised text.
pub fn normalize_keyword_text(text: &str) -> String {
    if text.is_ascii() {
        return text.to_ascii_lowercase();
    }
    let nfkc = icu_normalizer::ComposingNormalizerBorrowed::new_nfkc();
    let lower = |s: &str| -> String {
        s.chars()
            .flat_map(char::to_lowercase)
            .map(|c| if c == 'ς' { 'σ' } else { c })
            .collect()
    };
    // Twice: NFKC can produce capitals (`㎆` is `MB`), and lowercasing can
    // produce a sequence NFKC would rewrite.
    let once = lower(&nfkc.normalize(text));
    lower(&nfkc.normalize(&once))
}

/// The words the Ember publish loop files a keyword record for `file_name`
/// under: the KAD tokenizer's words, which is what releases from 1.6.5 on have
/// published under, then the words of the normalised name that hash anywhere
/// else. `file_name` is the name as the record will sign it
/// (`publish::keyword_record_signed_name`).
///
/// Both, so a searcher of either generation finds the record: an older one
/// walks the key of the spelling it was typed in, a newer one the normalised
/// key and that spelling's key as well (see [`legacy_keyword_hashes`]). For an
/// ASCII name the two sets are the same words.
pub fn ember_publish_keywords(file_name: &str) -> Vec<String> {
    let mut words = crate::network::kad::publish::extract_keywords(file_name);
    let mut keys: HashSet<[u8; 16]> = words.iter().map(|w| keyword_hash(w)).collect();
    for word in crate::network::kad::publish::extract_keywords(&normalize_keyword_text(file_name)) {
        if keys.insert(keyword_hash(&word)) {
            words.push(word);
        }
    }
    words
}

/// [`ember_publish_keywords`] less the words only the `[Ember-P2P]` name tag
/// contributes, which is what the publish loop files a shared file under.
///
/// Every tagged file in every library would otherwise be filed under `ember`
/// and `p2p`. Those keys fill (a storer takes 150 records of one publisher per
/// key and 1,000 in all), every later tagged file's publish then comes back
/// partial and is retried, and a match under them is one of a thousand
/// arbitrary records anyway. A word the rest of the name also holds is kept,
/// and a name that is nothing but the tag keeps its words, so no file loses
/// its only keys.
pub fn ember_file_keywords(file_name: &str) -> Vec<String> {
    let all = ember_publish_keywords(file_name);
    let untagged = strip_name_tag(file_name);
    if untagged.len() == file_name.len() {
        return all;
    }
    let own: HashSet<[u8; 16]> = ember_publish_keywords(&untagged)
        .iter()
        .map(|word| keyword_hash(word))
        .collect();
    let kept: Vec<String> = all
        .iter()
        .filter(|word| own.contains(&keyword_hash(word)))
        .cloned()
        .collect();
    if kept.is_empty() { all } else { kept }
}

/// `file_name` with every `[Ember-P2P]` tag in it, in any case, taken out.
fn strip_name_tag(file_name: &str) -> String {
    let tag = crate::sharing::name_tag::EMBER_NAME_TAG;
    let lower = file_name.to_ascii_lowercase();
    let tag_lower = tag.to_ascii_lowercase();
    let mut out = String::with_capacity(file_name.len());
    let mut at = 0;
    while let Some(found) = lower[at..].find(&tag_lower) {
        out.push_str(&file_name[at..at + found]);
        out.push(' ');
        at += found + tag.len();
    }
    out.push_str(&file_name[at..]);
    out
}

/// Whether any keyword the publish loop would derive from `file_name` hashes to
/// `key` — that is, whether a keyword record filed under `key` could have been
/// aimed there by the name it carries.
///
/// Both sides of the index are here on purpose: [`ember_publish_keywords`] is
/// the same derivation the publisher ran over the name, and [`keyword_hash`] is
/// the same hash it filed the result under, so this asks the publisher's own
/// question rather than an approximation of it. The derivation 1.6.0 to 1.6.4
/// used ([`v16_keywords`]) is asked too, since those releases speak the same
/// wire version and their records are still live. A name with no words at all
/// — nothing at least three characters long once the extension is stripped —
/// answers false for every key, because there is no word under which it could
/// be found.
///
/// A store-side question, not a rule: making a record's validity depend on this
/// tokenizer would refuse tomorrow's publisher from every storer still running
/// today's. A searcher can afford to ask it, since dropping a row costs recall
/// rather than interoperability.
pub fn name_hashes_to_key(file_name: &str, key: &[u8; 16]) -> bool {
    ember_publish_keywords(file_name)
        .iter()
        .chain(v16_keywords(file_name, true).iter())
        .any(|word| keyword_hash(word) == *key)
}

/// The tokenizer 1.6.0 to 1.6.4 published with: split on the KAD separators and
/// on any whitespace, keep words of three bytes or more, lowercase in full, keep
/// a repeat where it first appeared, and — with `strip_trailing_extension` —
/// drop the last *new* word as an extension when it is three characters and
/// three bytes and more than one word survived.
fn v16_keywords(text: &str, strip_trailing_extension: bool) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut last = (0usize, 0usize);
    for word in text.split(|c: char| crate::network::kad::publish::is_kad_keyword_separator(c) || c.is_whitespace()) {
        if word.len() < 3 {
            continue;
        }
        let lower = word.to_lowercase();
        if !words.contains(&lower) {
            last = (word.chars().count(), word.len());
            words.push(lower);
        }
    }
    if strip_trailing_extension && words.len() > 1 && last == (3, 3) {
        words.pop();
    }
    words
}

/// Every key a word of `file_name` hashes to, in either spelling, the trailing
/// three-letter token the publisher drops as an extension included.
///
/// What a multi-keyword search tests its secondary words against. Looser than
/// [`name_hashes_to_key`] by that one token, so `ubuntu iso` still finds
/// `ubuntu.iso`, whose publisher filed it under `ubuntu` alone.
///
/// A name holding whitespace other than the space is also cut on it, as 1.6.0
/// to 1.6.4 cut it, so `alpha<TAB>beta` carries `alpha` and `beta`.
pub fn name_word_keys(file_name: &str) -> HashSet<[u8; 16]> {
    name_word_key_list(file_name).into_iter().collect()
}

/// [`name_word_keys`] as a list without repeats: the name's words as typed in
/// the order they appear, then the keys only their normalised spelling or the
/// 1.6 split adds. A caller keeping a prefix keeps the earliest words.
pub fn name_word_key_list(file_name: &str) -> Vec<[u8; 16]> {
    use crate::network::kad::publish::extract_query_keywords;
    let mut seen: HashSet<[u8; 16]> = HashSet::new();
    let mut keys = Vec::new();
    let mut add = |word: &String| {
        let key = keyword_hash(word);
        if seen.insert(key) {
            keys.push(key);
        }
    };
    extract_query_keywords(file_name).iter().for_each(&mut add);
    if !file_name.is_ascii() {
        extract_query_keywords(&normalize_keyword_text(file_name))
            .iter()
            .for_each(&mut add);
    }
    if file_name.chars().any(|c| c.is_whitespace() && c != ' ') {
        v16_keywords(file_name, false).iter().for_each(&mut add);
    }
    keys
}

/// Compute keyword hashes for a multi-word query. Returns `(hash, text)` pairs
/// sorted by keyword length descending (longest / most selective first). The
/// first entry is the primary DHT walk key; the rest ride on FIND_VALUE for
/// peer-side `file_hash` intersection.
///
/// Tokenized by the same function that splits a filename on the publish side,
/// so this cannot walk to a key no publisher ever wrote to. A DHT keyword index
/// is only navigable when both ends agree where a word ends, and splitting on
/// whitespace alone would hash `blade-runner` whole while the publisher stored
/// `blade` and `runner`.
///
/// The query is normalised first ([`normalize_keyword_text`]), so these are the
/// normalised keys. Where the query as typed hashes elsewhere, publishers older
/// than normalisation filed under that other key, which
/// [`legacy_keyword_hashes`] gives; an ASCII query has one set of keys.
pub fn compute_keyword_hashes(query: &str) -> Vec<([u8; 16], String)> {
    hash_query_words(crate::network::kad::publish::extract_query_keywords(
        &normalize_keyword_text(query),
    ))
}

/// [`compute_keyword_hashes`] without the normalisation: the keys a release
/// that predates it walks for `query`, and publishes the same spelling under.
pub fn legacy_keyword_hashes(query: &str) -> Vec<([u8; 16], String)> {
    hash_query_words(crate::network::kad::publish::extract_query_keywords(query))
}

fn hash_query_words(mut keywords: Vec<String>) -> Vec<([u8; 16], String)> {
    // Already lowercased and deduplicated (case-insensitively) by the
    // tokenizer; this only imposes the most-selective-first ordering the
    // primary/secondary split depends on.
    //
    // The name tag's words go last, whatever their length: publishers do not
    // file under them (see `ember_file_keywords`), so walking one first missed
    // every tagged file, and `[Ember-P2P] Linux` walked `ember`. They still
    // ride along to be matched against the names a storer holds.
    let tag_words =
        crate::network::kad::publish::extract_query_keywords(crate::sharing::name_tag::EMBER_NAME_TAG);
    keywords.sort_by_key(|kw| (tag_words.contains(kw), std::cmp::Reverse(kw.len())));

    keywords
        .into_iter()
        .map(|kw| (keyword_hash(&kw), kw))
        .collect()
}

/// Remaining keyword hashes attached to FIND_VALUE for peer-side `file_hash`
/// intersection. Pass `intersect = false` for OR queries: that intersection
/// is AND semantics and would drop the non-matching half at any peer that
/// also stored a secondary key.
pub fn extra_keyword_hashes(hashed: &[([u8; 16], String)], intersect: bool) -> Vec<[u8; 16]> {
    if !intersect {
        Vec::new()
    } else {
        hashed.iter().skip(1).map(|(h, _)| *h).collect()
    }
}

/// Shorthands for the tests that predate `FIND_VALUE` paging.
///
/// Both of those tests' concerns — which node a batch picked, and what a search
/// does with an answer — are unchanged by paging, so they keep asserting on the
/// narrower shape rather than restating `start_position: 0` and `None` several
/// dozen times. The paging tests use the real signatures directly.
#[cfg(test)]
impl IterativeSearch {
    /// [`Self::next_to_query`] reduced to `(contact, request_id)`.
    fn query_pairs(&mut self) -> Vec<(EmberContact, u32)> {
        self.next_to_query()
            .into_iter()
            .map(|q| (q.contact, q.request_id))
            .collect()
    }

    /// [`Self::process_response`] for an answer that carried no page
    /// information: every `FOUND_NODE`, and any `FOUND_VALUE` from a peer with
    /// nothing left to offer.
    fn process_unpaged(
        &mut self,
        request_id: u32,
        from_id: &EmberNodeId,
        closer_nodes: Vec<EmberContact>,
        value_records: Vec<Vec<u8>>,
    ) -> ResponseOutcome {
        self.process_response(request_id, from_id, closer_nodes, value_records, None)
    }

    /// Blobs charged to `node`'s responder.
    fn offered_by(&self, node: &EmberNodeId) -> usize {
        self.offered_results.get(&self.responder(node)).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    /// The name tag files nothing under its own words, unless the rest of the
    /// name has them too or has no words at all.
    #[test]
    fn a_tagged_file_is_not_filed_under_the_tag() {
        let words = ember_file_keywords("[Ember-P2P] Ubuntu Desktop.iso");
        assert!(words.contains(&"ubuntu".to_string()) && words.contains(&"desktop".to_string()));
        assert!(!words.iter().any(|w| w == "ember" || w == "p2p"), "{words:?}");

        let words = ember_file_keywords("[ember-p2p] Ember Overview.pdf");
        assert!(words.contains(&"ember".to_string()), "the name's own word stays");
        assert!(!words.contains(&"p2p".to_string()));

        assert_eq!(
            ember_file_keywords("[Ember-P2P] 01.mp3"),
            ember_publish_keywords("[Ember-P2P] 01.mp3"),
            "a name with no other words keeps the tag's, rather than none"
        );
        assert_eq!(ember_file_keywords("Ubuntu Desktop.iso"), ember_publish_keywords("Ubuntu Desktop.iso"));
    }

    fn make_id(byte: u8) -> EmberNodeId {
        let mut id = [0u8; 16];
        id[0] = byte;
        EmberNodeId(id)
    }

    fn make_contact(id_byte: u8) -> EmberContact {
        EmberContact {
            node_id: make_id(id_byte),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 1, id_byte, 1)), 4662),
            noise_pub: [id_byte; 32],
            ed25519_pub: [id_byte; 32],
            last_seen: chrono::Utc::now().timestamp(),
            failed_queries: 0,
        }
    }

    /// The anchors come from the blob the page ended on and the ones ahead of
    /// it, nearest first, and from nothing when the page does not reach it.
    #[test]
    fn resume_anchors_name_where_the_page_ended() {
        let blob = |n: u8| {
            let mut b = vec![0u8; super::super::publish::RECORD_HEADER_LEN + 64];
            b[17] = n;
            b[73] = n;
            b
        };
        let anchor = |n: u8| record_anchor(&blob(n)[..super::super::publish::RECORD_HEADER_LEN]).unwrap();
        let blobs: Vec<Vec<u8>> = (0..5).map(blob).collect();

        let picked: Vec<[u8; 8]> = page_resume_anchors(&blobs, 4, 8).iter().copied().collect();
        assert_eq!(picked, vec![anchor(3), anchor(2), anchor(1)]);
        let picked: Vec<[u8; 8]> = page_resume_anchors(&blobs, 4, 5).iter().copied().collect();
        assert_eq!(picked, vec![anchor(0)]);

        assert!(page_resume_anchors(&blobs, 4, 4).is_empty(), "no progress, no anchor");
        assert!(page_resume_anchors(&blobs, 0, 9).is_empty(), "past what the page carried");
        assert!(page_resume_anchors(&[vec![0u8; 70]], 0, 1).is_empty(), "too short to name");
    }

    /// A FOUND_NODE lead we have never reached: `last_seen == 0`, so
    /// `is_verified()` is false and the k-trim will drop it unless it is
    /// in-flight, pinned, or owed a page.
    fn make_lead(id_byte: u8) -> EmberContact {
        let mut c = make_contact(id_byte);
        c.last_seen = 0;
        c
    }

    /// A FOUND_VALUE blob — `record_data || 64-byte publisher signature` —
    /// for `keyword`, made a distinct record by `filler`.
    ///
    /// Genuinely signed rather than merely shaped right: `process_response`
    /// verifies every blob before it takes a result slot, so a hand-rolled one
    /// exercises the rejection path and nothing else.
    fn signed_value_blob(keyword: &str, filler: u16) -> Vec<u8> {
        signed_value_blob_named(keyword, filler, "file.iso")
    }

    /// [`signed_value_blob`] with the file name spelled out, so a caller can
    /// build several distinct records for the *same* file — which is what a file
    /// with several publishers looks like on the wire.
    fn signed_value_blob_named(keyword: &str, filler: u16, file_name: &str) -> Vec<u8> {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut file_hash = [0u8; 16];
        file_hash[..2].copy_from_slice(&filler.to_le_bytes());
        let rec = SignedRecord::keyword(keyword, file_hash, [0u8; 32], 100, file_name, &sk);
        let mut blob = rec.data.clone();
        blob.extend_from_slice(&rec.signature);
        blob
    }

    /// `count` distinct records that all describe one file, as its `count`
    /// publishers would each have written it.
    fn one_files_publishers(keyword: &str, filler: u16, count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|i| signed_value_blob_named(keyword, filler, &format!("release.{i}.iso")))
            .collect()
    }

    /// The key records for `keyword` land under, and therefore the target a
    /// search has to walk to in order to find them.
    fn keyword_target(keyword: &str) -> EmberNodeId {
        EmberNodeId(keyword_hash(keyword))
    }

    /// A blob with the right sixteen bytes at `[1..17]` and noise behind them
    /// — what costs an attacker nothing to produce.
    fn unsigned_value_blob(target: EmberNodeId, filler: u8) -> Vec<u8> {
        let mut blob = vec![0x01u8];
        blob.extend_from_slice(&target.0);
        blob.extend_from_slice(&[filler; 160]);
        blob
    }

    /// A blob whose framing is impeccable and whose signature is not: a real
    /// record with one bit of the signature flipped. The framing checks let
    /// this through, so only the verification can turn it away.
    fn forged_value_blob(keyword: &str, filler: u16) -> Vec<u8> {
        let mut blob = signed_value_blob(keyword, filler);
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        blob
    }

    /// A table with a full bucket's worth of contacts, each in its own /24 so
    /// the diversity caps never refuse one.
    fn table_with_contacts(local: EmberNodeId, count: u8) -> RoutingTable {
        let mut rt = RoutingTable::new(local, false);
        for i in 0..count {
            rt.add_contact(make_contact(0x40 + i));
        }
        rt
    }

    /// Answer every query with nothing closer, until the walk either finishes
    /// or runs out of shortlist. Returns how many nodes answered.
    fn walk_until_done(search: &mut IterativeSearch) -> usize {
        let mut answered = 0usize;
        while !search.complete {
            let batch = search.query_pairs();
            if batch.is_empty() {
                break;
            }
            for (contact, req_id) in batch {
                search.process_unpaged(req_id, &contact.node_id, vec![], vec![]);
                answered += 1;
            }
        }
        answered
    }

    /// Querying every entry that ever reached the shortlist spends round trips
    /// re-learning nodes the walk already holds. Kademlia ends a lookup once it
    /// has heard from the k closest nodes it knows of — and not before, since
    /// the answer is what a publish-target lookup files as where a record lives.
    /// Verified seeds that closer leads pushed past rank k stay on the shortlist
    /// (the trim exempts them), and asking them is exactly that wasted work.
    #[test]
    fn a_find_node_walk_stops_once_the_k_closest_have_answered() {
        let target = make_id(0x01);
        let rt = table_with_contacts(make_id(0x00), K_BUCKET_SIZE as u8);

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        // Round one: each seed names two leads closer than every seed, which
        // pushes the ten farthest seeds past rank k.
        let mut answered = 0usize;
        let mut next_lead = 0x02u8;
        for (contact, req_id) in search.query_pairs() {
            let leads = vec![make_lead(next_lead), make_lead(next_lead + 1)];
            next_lead += 2;
            search.process_unpaged(req_id, &contact.node_id, leads, vec![]);
            answered += 1;
        }
        let beyond_k: Vec<EmberNodeId> = search
            .shortlist
            .iter()
            .skip(K_BUCKET_SIZE)
            .map(|e| e.contact.node_id)
            .collect();
        assert_eq!(beyond_k.len(), 10, "verified seeds survive the trim");

        answered += walk_until_done(search);

        assert!(search.complete, "the walk must finish");
        assert_eq!(
            answered, K_BUCKET_SIZE,
            "every one of the k closest has to answer, and nothing past them"
        );
        assert!(
            beyond_k.iter().all(|id| !search.queried.contains(id)),
            "stopping short of the seeds past rank k is the point"
        );
    }

    /// The stale count only measures progress against the head, so it can call
    /// a walk converged while nodes ranked two to k have never answered. The
    /// walk has to wait for every one of the k closest — and still end when one
    /// of them never answers at all.
    #[test]
    fn a_find_node_walk_waits_for_every_one_of_the_k_closest() {
        let target = make_id(0x01);
        let rt = table_with_contacts(make_id(0x00), K_BUCKET_SIZE as u8);

        for straggler_answers in [true, false] {
            let mut sm = SearchManager::new();
            let sid = sm.start_find_node(target, &rt).expect("slot");
            let search = sm.get_mut(sid).unwrap();

            // The second-closest seed stays silent; everyone else answers with
            // nothing closer, so the head responds and the frontier stalls.
            let batch = search.query_pairs();
            let (straggler, mut straggler_req) = batch[1].clone();
            for (contact, req_id) in batch {
                if contact.node_id != straggler.node_id {
                    search.process_unpaged(req_id, &contact.node_id, vec![], vec![]);
                }
            }
            let answered = walk_until_done(search);
            assert_eq!(answered, K_BUCKET_SIZE - 5, "the rest of the seeds are asked");
            assert!(
                search.responded_count() >= MIN_RESPONSES_TO_CONVERGE
                    && search.stale_responses >= STALE_RESPONSES_TO_CONVERGE,
                "the stale count and response floor alone would end the walk here"
            );
            assert!(
                !search.complete,
                "not while one of the k closest is still outstanding"
            );

            if straggler_answers {
                search.process_unpaged(straggler_req, &straggler.node_id, vec![], vec![]);
                assert!(search.complete);
                assert_eq!(search.closest_responded().len(), K_BUCKET_SIZE);
            } else {
                // A verified contact gets its retry, then the walk ends without it.
                for _ in 0..MAX_QUERY_ATTEMPTS {
                    assert!(!search.complete);
                    search.mark_failed(straggler_req);
                    if let Some((contact, req_id)) = search.query_pairs().pop() {
                        assert_eq!(contact.node_id, straggler.node_id);
                        straggler_req = req_id;
                    }
                }
                assert!(search.complete, "a node that never answers cannot hold it open");
                assert_eq!(search.closest_responded().len(), K_BUCKET_SIZE - 1);
            }
        }
    }

    /// One responder answering the first round with a shortlist's worth of IDs
    /// closer than every real node, at addresses that never complete a
    /// handshake, must not be able to run a lookup past `SEARCH_TIMEOUT_SECS`
    /// before it reaches the honest nodes nearer the target.
    ///
    /// Simulated on a clock rather than waited out: an honest node answers in a
    /// tenth of a second, and a phantom costs the driver's queued-query budget
    /// before the sweep reports its handshake never completed.
    #[test]
    fn one_responder_stuffing_the_shortlist_cannot_stall_a_lookup() {
        let phantom_ms = crate::network::EMBER_SEARCH_QUEUED_QUERY_TIMEOUT.as_millis() as u64;
        const HONEST_MS: u64 = 100;
        let target = make_id(0x01);
        let rt = table_with_contacts(make_id(0x00), K_BUCKET_SIZE as u8);
        let phantoms: Vec<EmberContact> = (1..=17u8)
            .map(|i| {
                let mut id = target.0;
                id[15] = i;
                EmberContact {
                    node_id: EmberNodeId(id),
                    addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(81, 2, 3, i)), 4672),
                    noise_pub: [0xEE; 32],
                    ed25519_pub: [0xEE; 32],
                    last_seen: 0,
                    failed_queries: 0,
                }
            })
            .collect();
        let honest: Vec<EmberContact> = (0x02..=0x05u8).map(make_lead).collect();
        let is_phantom = |id: &EmberNodeId| phantoms.iter().any(|p| p.node_id == *id);

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let round_one: Vec<EmberNodeId> = search
            .shortlist
            .iter()
            .take(ALPHA)
            .map(|e| e.contact.node_id)
            .collect();
        let mut now = 0u64;
        let mut in_flight: Vec<(u64, EmberNodeId, u32)> = Vec::new();
        let mut phantom_queries = 0usize;
        loop {
            for (contact, req_id) in search.query_pairs() {
                let cost = if is_phantom(&contact.node_id) {
                    phantom_queries += 1;
                    phantom_ms
                } else {
                    HONEST_MS
                };
                in_flight.push((now + cost, contact.node_id, req_id));
            }
            if search.complete || in_flight.is_empty() {
                break;
            }
            in_flight.sort_by_key(|(at, _, _)| std::cmp::Reverse(*at));
            let (at, node, req_id) = in_flight.pop().unwrap();
            now = at;
            if is_phantom(&node) {
                search.mark_failed_with(req_id, QueryFailure::HandshakeNeverCompleted);
                continue;
            }
            // The closest seed is the liar; the other seeds of round one each
            // name one honest node nearer the target.
            let closer = match round_one.iter().position(|id| *id == node) {
                Some(0) => phantoms.clone(),
                Some(i) => vec![honest[i - 1].clone()],
                None => vec![],
            };
            search.process_unpaged(req_id, &node, closer, vec![]);
        }

        assert!(search.complete, "the walk must end on its own");
        assert!(
            now < SEARCH_TIMEOUT_SECS * 1000,
            "the walk took {now} ms against a {SEARCH_TIMEOUT_SECS} s cap"
        );
        assert!(
            phantom_queries <= MAX_SHORTLIST_ENTRIES_PER_REFERRER,
            "{phantom_queries} queries went to invented contacts"
        );
        let found = search.closest_responded();
        assert!(
            honest.iter().all(|h| found.iter().any(|c| c.node_id == h.node_id)),
            "the honest nodes nearer the target are what the lookup returns"
        );
        assert!(found.iter().all(|c| !is_phantom(&c.node_id)));
    }

    /// Contacts inside a `FOUND_NODE` are unverified, so the first peer queried
    /// can return an invented ID one bit from the target. It pins the head of the
    /// shortlist for the rest of the walk — it is not the target itself, so the
    /// only exclusion misses it, and a failed entry is never removed. Every later
    /// answer then counts as stale, and convergence would end the walk at the
    /// response floor having reached the attacker and a few contacts we already
    /// had. For a publish-target lookup that set was then cached for four hours.
    #[test]
    fn one_invented_contact_cannot_end_a_find_node_walk() {
        let target = make_id(0x40);
        let rt = table_with_contacts(make_id(0x00), K_BUCKET_SIZE as u8);

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        // Round one: the first peer answers with an ID one bit off the target,
        // which sorts ahead of every real node and can never answer.
        let batch = search.query_pairs();
        let mut phantom_id = target.0;
        phantom_id[15] ^= 1;
        let phantom = EmberContact {
            node_id: EmberNodeId(phantom_id),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 4672),
            noise_pub: [0xEE; 32],
            ed25519_pub: [0xEE; 32],
            last_seen: 0,
            failed_queries: 0,
        };
        let mut answered = 0usize;
        for (i, (contact, req_id)) in batch.into_iter().enumerate() {
            let closer = if i == 0 {
                vec![phantom.clone()]
            } else {
                vec![]
            };
            search.process_unpaged(req_id, &contact.node_id, closer, vec![]);
            answered += 1;
        }

        // Everyone else answers honestly with nothing closer, and the phantom
        // never answers at all.
        loop {
            let batch = search.query_pairs();
            if batch.is_empty() {
                break;
            }
            for (contact, req_id) in batch {
                if contact.node_id == phantom.node_id {
                    search.mark_failed(req_id);
                } else {
                    search.process_unpaged(req_id, &contact.node_id, vec![], vec![]);
                    answered += 1;
                }
            }
        }

        assert!(
            answered > MIN_RESPONSES_TO_CONVERGE,
            "the pin must not be able to end the walk at the convergence floor: \
             only {answered} peers were asked"
        );
        // Verified seeds stay on the shortlist even after a closer unverified
        // phantom is merged, so the walk still asks every real contact.
        assert_eq!(
            answered,
            K_BUCKET_SIZE,
            "the walk must still ask every verified seed"
        );
        assert!(search.complete, "and it must still terminate");
    }

    /// The same rule must not touch FIND_VALUE. There, one more node asked is
    /// one more chance at a record the closer ones did not hold, so recall is
    /// worth more than the round trips convergence would save.
    #[test]
    fn a_find_value_walk_keeps_asking_after_the_frontier_settles() {
        let target = make_id(0x01);
        let rt = table_with_contacts(make_id(0x00), K_BUCKET_SIZE as u8);

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let answered = walk_until_done(search);

        assert_eq!(
            answered, K_BUCKET_SIZE,
            "every peer on the shortlist must still be asked for records"
        );
    }

    /// The active-search cap counts searches the manager still *holds*, not
    /// walks still running, and until the sweep in the network loop's search
    /// timer nothing removed a converged search without a wire event to notice
    /// it — leaving the 120 s `cleanup_expired` backstop as the only reaper.
    /// A node with several background walkers (channel presence alone starts
    /// one a second, plus download source lookups and bucket refreshes) then
    /// refuses the user's own search while most of the 64 slots are held by
    /// searches that have already finished.
    #[test]
    fn a_converged_search_holds_its_slot_until_it_is_removed() {
        let rt = RoutingTable::new(make_id(0x00), false);
        let mut sm = SearchManager::new();

        // Nobody to ask, so the walk is over the moment it is polled.
        let sid = sm.start_find_node(make_id(0x7F), &rt).expect("slot");
        assert!(
            sm.get_mut(sid).expect("held").poll_complete(),
            "a search with an empty shortlist has already converged"
        );

        assert_eq!(
            sm.active_count(),
            1,
            "converging does not free the slot — something has to remove it"
        );
        assert_eq!(
            sm.active_ids(),
            vec![sid],
            "so the sweep has to be able to enumerate it"
        );

        assert!(sm.remove(sid).is_some());
        assert_eq!(sm.active_count(), 0);
    }

    /// Almost every search this node starts is automatic — channel presence
    /// alone starts one a second — and all of them retry on their own tick. The
    /// user's keyword search does not: a refusal drops the Ember leg for that
    /// query with nothing said. Background work therefore yields a reserve it
    /// cannot take.
    #[test]
    fn background_work_cannot_take_the_slots_held_for_the_user() {
        let rt = RoutingTable::new(make_id(0x00), false);
        let mut sm = SearchManager::new();

        for i in 0..MAX_BACKGROUND_SEARCHES {
            assert!(
                sm.start_background_find_node(make_id(i as u8), &rt).is_some(),
                "background walk {i} is within its ceiling"
            );
        }

        assert!(
            sm.start_background_find_node(make_id(0xAA), &rt).is_none(),
            "background work must stop at its ceiling, not at the hard cap"
        );
        assert!(
            sm.active_count() < MAX_ACTIVE_SEARCHES,
            "which leaves the pool short of full"
        );

        // The reserve is what the person waiting on a search gets to use.
        for i in MAX_BACKGROUND_SEARCHES..MAX_ACTIVE_SEARCHES {
            assert!(
                sm.start_find_node(make_id(i as u8), &rt).is_some(),
                "user search {i} must still find a slot"
            );
        }
        assert_eq!(sm.active_count(), MAX_ACTIVE_SEARCHES);
        assert!(
            sm.start_find_node(make_id(0xBB), &rt).is_none(),
            "and the hard cap still binds once even the reserve is spent"
        );
    }

    /// Two peers holding the same record is the normal case for anything
    /// worth finding, and a walk asks twenty of them. Counting each copy
    /// against the result cap let one popular record end the search.
    #[test]
    fn the_same_record_from_two_peers_is_kept_once() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let a = make_contact(0xF0);
        let b = make_contact(0xE0);
        rt.add_contact(a.clone());
        rt.add_contact(b.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();

        let shared = signed_value_blob("ubuntu", 0x11);
        let only_b = signed_value_blob("ubuntu", 0x22);
        for (contact, req_id) in batch {
            let records = if contact.node_id == b.node_id {
                vec![shared.clone(), only_b.clone()]
            } else {
                vec![shared.clone()]
            };
            search.process_unpaged(req_id, &contact.node_id, vec![], records);
        }

        assert_eq!(
            search.results.len(),
            2,
            "the duplicate must not take a second slot"
        );
        assert!(search.results.iter().any(|r| r.data == shared));
        assert!(search.results.iter().any(|r| r.data == only_b));
    }

    /// Dedup has to be by content, not by responder: a peer returning the
    /// same blob twice in one response must not get two slots either.
    #[test]
    fn one_peer_repeating_itself_gains_nothing() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let (_, req_id) = search.query_pairs().remove(0);

        let blob = signed_value_blob("ubuntu", 0x33);
        search.process_unpaged(req_id, &peer.node_id, vec![], vec![blob.clone(); 50]);

        assert_eq!(search.results.len(), 1);
    }

    /// Taking a result slot has to cost a signature. A slot is what ends a
    /// `FIND_VALUE` walk, and bytes carrying the queried key and nothing else
    /// are free to produce — which used to be enough to take one.
    #[test]
    fn only_signed_records_take_a_result_slot() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let (_, req_id) = search.query_pairs().remove(0);

        let genuine = signed_value_blob("ubuntu", 0x01);
        let mut offered: Vec<Vec<u8>> = (0..20).map(|i| unsigned_value_blob(target, i)).collect();
        offered.extend((0..20).map(|i| forged_value_blob("ubuntu", 0x40 + i)));
        offered.push(genuine.clone());

        search.process_unpaged(req_id, &peer.node_id, vec![], offered);

        assert_eq!(search.results.len(), 1, "only the signed record survives");
        assert_eq!(search.results[0].data, genuine);
    }

    /// Filling the result budget ends the walk, so no one peer may fill it.
    /// Otherwise whoever answers first decides how far the search goes, and
    /// the closer hops it existed to reach are never asked.
    #[test]
    fn one_peer_cannot_fill_the_result_budget() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let flooder = make_contact(0xF0);
        rt.add_contact(flooder.clone());
        rt.add_contact(make_contact(0xE0));

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();
        let (_, req_id) = batch
            .iter()
            .find(|(c, _)| c.node_id == flooder.node_id)
            .expect("the flooder is queried");

        // Every one of them genuinely signed and distinct, so the per-node cap
        // is the only thing left that can turn any of them away — and there
        // are more than the whole budget, so without it this one answer would
        // both fill the results and end the walk.
        let flood: Vec<Vec<u8>> = (0..(MAX_SEARCH_RESULTS as u16 + 20))
            .map(|i| signed_value_blob("ubuntu", i))
            .collect();
        assert!(flood.len() > MAX_SEARCH_RESULTS);

        search.process_unpaged(*req_id, &flooder.node_id, vec![], flood);

        assert_eq!(search.results.len(), MAX_RESULTS_PER_NODE);
        assert!(
            !search.complete,
            "one peer's answer must not end the walk while another is outstanding"
        );
    }

    /// A single-peer `FIND_VALUE` search against a node holding more than one
    /// datagram's worth: the search must go back to that same node at the offset
    /// it named, and keep going until the key is exhausted.
    #[test]
    fn a_search_pages_a_node_that_reports_more_records() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        // Five records a page, fifteen held.
        const TOTAL: u16 = 15;
        const PER_PAGE: u16 = 5;
        let mut asked: Vec<u16> = Vec::new();
        let mut served = 0u16;
        loop {
            let batch = next_value_queries(search);
            if batch.is_empty() {
                break;
            }
            assert_eq!(batch.len(), 1, "only one node is known");
            let query = &batch[0];
            assert_eq!(query.contact.node_id, peer.node_id);
            asked.push(query.start_position);

            let page_end = (query.start_position + PER_PAGE).min(TOTAL);
            let blobs: Vec<Vec<u8>> = (query.start_position..page_end)
                .map(|i| signed_value_blob("ubuntu", i))
                .collect();
            served += blobs.len() as u16;
            search.process_response(
                query.request_id,
                &peer.node_id,
                vec![],
                blobs,
                Some(ValuePage {
                    next_position: page_end,
                    total_available: TOTAL,
                }),
            );
        }

        assert_eq!(
            asked,
            vec![0, 5, 10],
            "the search must follow the offsets the peer reported"
        );
        assert_eq!(served, TOTAL);
        assert_eq!(search.results.len(), TOTAL as usize);
        assert!(
            search.poll_complete(),
            "an exhausted key with nothing left to ask ends the search"
        );
    }

    /// A queued page is outstanding work. Completing while one is pending would
    /// throw away most of the records on any key big enough to need paging —
    /// and on a one-node search there is nothing else keeping the walk alive.
    #[test]
    fn a_search_does_not_complete_while_a_page_is_owed() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let batch = search.next_to_query();
        let query = &batch[0];

        search.process_response(
            query.request_id,
            &peer.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 0)],
            Some(ValuePage {
                next_position: 1,
                total_available: 40,
            }),
        );

        // The only node has answered, so without the page this search is done.
        assert!(
            !search.poll_complete(),
            "a queued page must keep the search alive"
        );
        let follow_up = next_value_queries(search);
        assert_eq!(follow_up.len(), 1);
        assert_eq!(follow_up[0].start_position, 1);
    }

    /// A first query gets a second attempt because one lost datagram is not
    /// evidence. A page had none, and losing one cost strictly more: the node
    /// stays `Responded`, so the walk never comes back to it, and the rest of
    /// its window is gone for this search. Popular keys are exactly the ones
    /// that page.
    #[test]
    fn a_lost_page_is_retried_at_the_offset_it_asked_for() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let first = search.next_to_query();
        assert_eq!(first[0].start_position, 0);
        search.process_response(
            first[0].request_id,
            &peer.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 1)],
            Some(ValuePage {
                next_position: 4,
                total_available: 40,
            }),
        );

        let page = next_value_queries(search);
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].start_position, 4);

        // The page datagram is lost. Reported as nobody's fault: the caller's
        // only use for the return is to charge the routing table, and this peer
        // answered moments ago.
        assert_eq!(
            search.mark_failed(page[0].request_id),
            None,
            "a lost page must not be charged against the contact"
        );
        assert!(
            !search.poll_complete(),
            "the search still owes this node's window"
        );

        let retry = search.next_to_query();
        assert_eq!(retry.len(), 1, "the lost page is asked again");
        assert_eq!(
            retry[0].start_position, 4,
            "at the offset it asked for, not from zero"
        );

        // A second loss is where it stops: the node is not answering, and the
        // walk must not spend the rest of the search on it.
        assert_eq!(search.mark_failed(retry[0].request_id), None);
        assert!(
            search
                .next_to_query()
                .iter()
                .all(|q| q.start_position != 4),
            "one retry, the same allowance a first query gets"
        );
    }

    /// The return value is what the timeout sweep charges against the routing
    /// table, so reporting a lost page as a contact failure evicted peers for
    /// dropped UDP packets — at three strikes, and only ever the peers holding
    /// more records than one datagram can carry, because those are the only ones
    /// that get paged. The sweep's own guard cannot catch it: the answer proving
    /// the peer alive arrives *before* the page is sent, so `last_seen` is older
    /// than the page's `sent_unix` and the fault lands anyway.
    #[test]
    fn a_lost_page_is_not_charged_against_the_contact_but_a_lost_query_is() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let pager = make_contact(0xF0);
        let quiet = make_contact(0xF1);
        rt.add_contact(pager.clone());
        rt.add_contact(quiet.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let opening = search.next_to_query();
        let find = |id| {
            opening
                .iter()
                .find(|q| q.contact.node_id == id)
                .map(|q| q.request_id)
                .expect("both nodes are queried")
        };
        let (pager_req, quiet_req) = (find(pager.node_id), find(quiet.node_id));

        // A first query that goes unanswered is evidence about the contact, and
        // has to stay so — this is the case the return value exists for.
        assert_eq!(
            search.mark_failed(quiet_req),
            Some(quiet.node_id),
            "an unanswered first query is still the contact's failure"
        );

        // The pager answers, then loses its page.
        search.process_response(
            pager_req,
            &pager.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 1)],
            Some(ValuePage {
                next_position: 3,
                total_available: 90,
            }),
        );
        let page = search
            .next_to_query()
            .into_iter()
            .find(|q| q.contact.node_id == pager.node_id)
            .expect("the pager is asked for its next window");
        assert_eq!(page.start_position, 3);
        assert_eq!(
            search.mark_failed(page.request_id),
            None,
            "a peer that just answered must not be faulted for a lost page"
        );
    }

    /// A send that never left the host registers no wire request, so re-queueing
    /// it invites the driver to spin on work it has just been told it cannot do.
    /// The same reasoning already excludes a first query from retry.
    #[test]
    fn a_page_that_never_reached_the_wire_is_not_re_queued() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let first = search.next_to_query();
        search.process_response(
            first[0].request_id,
            &peer.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 1)],
            Some(ValuePage {
                next_position: 4,
                total_available: 40,
            }),
        );
        let page = search.next_to_query();
        assert_eq!(page[0].start_position, 4);

        search.mark_failed_with(page[0].request_id, QueryFailure::NotSent);
        assert!(
            search.next_to_query().is_empty(),
            "nothing is re-queued for a query the host could not send"
        );
    }

    /// `next_position` and `total_available` are the responder's claims about
    /// its own store, and they are the only thing here that can make us send
    /// more traffic. A peer must not be able to buy unbounded queries with them.
    #[test]
    fn a_peer_cannot_page_a_search_forever() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let mut pages = 0u32;
        let mut offset = 0u16;
        loop {
            let batch = search.next_to_query();
            if batch.is_empty() {
                break;
            }
            let query = &batch[0];
            offset = offset.saturating_add(1);
            pages += 1;
            assert!(pages < 100, "paging must terminate");
            // One record per page against a claimed total of 60,000: honest in
            // shape, ruinous if believed without limit.
            search.process_response(
                query.request_id,
                &peer.node_id,
                vec![],
                vec![signed_value_blob("ubuntu", offset)],
                Some(ValuePage {
                    next_position: offset,
                    total_available: 60_000,
                }),
            );
        }
        // One record per page is below `MIN_RECORDS_PER_PAGE_TO_CONTINUE` from the
        // first answer, so this peer never qualifies for a page past the base
        // ceiling however large a total it claims: the opening query plus
        // `MAX_PAGES_PER_NODE` follow-ups, and no more.
        //
        // Pinned exactly rather than loosely, because this is the bound that stops
        // a responder's claim about its own store from buying round trips — and it
        // has already moved once by accident, when one constant both sized the
        // ceiling and priced an extra page.
        assert_eq!(
            pages,
            MAX_PAGES_PER_NODE as u32 + 1,
            "one record per page against a claimed 60,000 bought {pages} queries"
        );
        assert!(
            (pages as u8) < MAX_PAGES_PER_NODE_EXHAUSTED,
            "a drip-feeding peer must not reach the ceiling an honest storer earns"
        );
    }

    /// The tier past the base ceiling is earned by *delivering* records, and a
    /// blob that fails verification delivered nothing. Forging one is free —
    /// [`forged_value_blob`] is a real record with one signature bit flipped, so
    /// it clears every framing check — which made two a page the cheapest thing
    /// on the wire that looks like an honest storer keeping pace.
    ///
    /// The drip-feeder test above covers the peer that sends too few records;
    /// this one covers the peer that sends enough of the wrong ones.
    #[test]
    fn forged_records_do_not_earn_the_exhausted_page_tier() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let mut pages = 0u32;
        let mut filler = 0u16;
        loop {
            let batch = search.next_to_query();
            if batch.is_empty() {
                break;
            }
            let query = &batch[0];
            pages += 1;
            assert!(
                pages < MAX_PAGES_PER_NODE_EXHAUSTED as u32 + 10,
                "paging must terminate"
            );
            // Exactly the floor the earning rule asks for, and every one of them
            // junk. Distinct fillers so dedup — which runs before the signature
            // check — cannot be what turns them away.
            let blobs = (0..MIN_RECORDS_PER_PAGE_TO_CONTINUE)
                .map(|_| {
                    filler = filler.saturating_add(1);
                    forged_value_blob("ubuntu", filler)
                })
                .collect();
            search.process_response(
                query.request_id,
                &peer.node_id,
                vec![],
                blobs,
                Some(ValuePage {
                    next_position: filler,
                    total_available: 60_000,
                }),
            );
        }

        assert!(
            search.results.is_empty(),
            "nothing forged may reach the caller"
        );
        assert_eq!(
            pages,
            MAX_PAGES_PER_NODE as u32 + 1,
            "junk at the earning rate bought {pages} queries"
        );
        assert_eq!(
            search.offered_by(&peer.node_id),
            pages as usize * MIN_RECORDS_PER_PAGE_TO_CONTINUE,
            "junk is still charged to the offer allowance, which is what stops it being free"
        );
        assert_eq!(
            search.delivered_results.get(&peer.node_id).copied(),
            None,
            "and delivered nothing"
        );
    }

    /// A responder resuming at a record it passed over re-sends the tail of the
    /// page it just served: the packer skips a record too large for the budget
    /// *left*, then rewinds so a later page can lead with it. Those duplicates
    /// cost bandwidth, and nothing can be done about that from here — but
    /// charging them to the per-node offer allowance as well spent a
    /// well-stocked storer's budget on records this search already held, cutting
    /// it off before it ran out of either pages or key.
    #[test]
    fn a_re_sent_record_costs_bandwidth_but_not_offer_allowance() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        // Four records that do not divide evenly into a datagram: record 1 is
        // too large for the budget left after record 0, so page one takes 0, 2
        // and 3 and resumes at 1. Page two leads with 1 — where it always fits —
        // and re-sends 2 and 3 behind it.
        const TOTAL: u16 = 4;
        let script: [(u16, &[u16], u16); 2] = [(0, &[0, 2, 3], 1), (1, &[1, 2, 3], TOTAL)];
        // Signed once: the record carries a whole-second timestamp, so signing
        // per page lets a second boundary make the re-sent copies new records.
        let held: Vec<Vec<u8>> = (0..TOTAL).map(|i| signed_value_blob("ubuntu", i)).collect();

        let mut blobs_on_the_wire = 0usize;
        for (expected_start, served, next_position) in script {
            let batch = next_value_queries(search);
            assert_eq!(batch.len(), 1, "only one node is known");
            let query = &batch[0];
            assert_eq!(query.start_position, expected_start);
            blobs_on_the_wire += served.len();
            let blobs = served.iter().map(|i| held[*i as usize].clone()).collect();
            search.process_response(
                query.request_id,
                &peer.node_id,
                vec![],
                blobs,
                Some(ValuePage {
                    next_position,
                    total_available: TOTAL,
                }),
            );
        }

        assert_eq!(
            blobs_on_the_wire, 6,
            "the rewind is what puts two of the four records on the wire twice"
        );
        assert_eq!(
            search.results.len(),
            TOTAL as usize,
            "and every distinct record still reaches the caller exactly once"
        );
        assert_eq!(
            search.offered_by(&peer.node_id),
            TOTAL as usize,
            "the allowance is charged per distinct record, not per blob received"
        );
        assert!(
            next_value_queries(search).is_empty(),
            "the key is exhausted, so there is nothing left to page"
        );
        assert!(search.poll_complete());
    }

    /// A responder that names an offset it has already served would otherwise
    /// have the search re-ask the same window until the timeout, every answer
    /// deduping to nothing while still costing a round trip.
    #[test]
    fn a_page_that_does_not_advance_earns_no_follow_up() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let batch = search.next_to_query();
        let query = &batch[0];
        assert_eq!(query.start_position, 0);

        search.process_response(
            query.request_id,
            &peer.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 0)],
            // Claims plenty more, but points back at the window just served.
            Some(ValuePage {
                next_position: 0,
                total_available: 900,
            }),
        );

        assert!(
            next_value_queries(search).is_empty(),
            "a page that does not advance must not be followed"
        );
        assert!(search.poll_complete());
    }

    /// A page that goes unanswered must not put the node back on the walk as if
    /// it had never replied: it would be re-asked from offset zero for records
    /// it has already handed over, and a well-stocked peer would be re-served
    /// its own first page for the life of the search.
    ///
    /// The lost window itself *is* retried — see
    /// [`a_lost_page_is_retried_at_the_offset_it_asked_for`] — so what this pins
    /// is the narrower property: every query after the first names the offset it
    /// was owed, and the node never returns to `Pending`.
    #[test]
    fn an_unanswered_page_does_not_requery_the_node_from_the_start() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let first = search.next_to_query();
        search.process_response(
            first[0].request_id,
            &peer.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 0)],
            Some(ValuePage {
                next_position: 1,
                total_available: 40,
            }),
        );

        let page = next_value_queries(search);
        assert_eq!(page[0].start_position, 1);
        assert_eq!(search.mark_failed(page[0].request_id), None);

        // Drive the rest of the walk out, failing everything, and check that
        // nothing ever asks this node for its first page again.
        let mut rounds = 0;
        loop {
            let batch = next_value_queries(search);
            if batch.is_empty() {
                break;
            }
            rounds += 1;
            assert!(rounds < 16, "the walk has to terminate");
            for query in batch {
                assert_ne!(
                    query.start_position, 0,
                    "a node that has already answered must never be re-asked from the start"
                );
                search.mark_failed(query.request_id);
            }
        }
        assert!(search.poll_complete());
    }

    /// A timeout is not proof a node is gone. Giving up on the first miss
    /// removed reachable peers from the walk on any lossy path.
    #[test]
    fn a_node_that_times_out_once_is_asked_again() {
        let target = make_id(0x01);
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let (_, first) = search.query_pairs().remove(0);
        assert_eq!(search.mark_failed(first), Some(peer.node_id));
        assert!(!search.complete, "one miss must not end a one-peer search");

        let retry = search.query_pairs();
        assert_eq!(retry.len(), 1, "the node is eligible again");
        assert_eq!(retry[0].0.node_id, peer.node_id);
    }

    /// A handshake that never completed is not tried again, however well known
    /// the contact, since the transport has already sent its message 1 twice. A
    /// lost reply is still worth a second query.
    #[test]
    fn a_handshake_that_never_completed_is_not_retried_but_a_timeout_is() {
        let target = make_id(0x01);
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let (_, first) = search.query_pairs().remove(0);
        assert_eq!(search.pending_query(first), Some((peer.node_id, false)));
        search.mark_failed_with(first, QueryFailure::HandshakeNeverCompleted);
        assert!(
            search.query_pairs().is_empty(),
            "a verified contact is not dialled again either"
        );
        assert!(search.poll_complete());

        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let (_, first) = search.query_pairs().remove(0);
        search.mark_failed_with(first, QueryFailure::TimedOut);
        assert_eq!(search.query_pairs().len(), 1, "one lost datagram is not evidence");
    }

    /// Only if something is going to ask again. The send-failure path registers
    /// no wire request, so no deadline exists to expire and re-drive the walk —
    /// a node put back on `Pending` there is work `check_complete` sees as
    /// outstanding forever, and a one-entry shortlist held its search slot and
    /// its waiter until the whole-search backstop two minutes later.
    #[test]
    fn a_query_that_never_reached_the_wire_ends_a_one_peer_search() {
        let target = make_id(0x01);
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let (_, first) = search.query_pairs().remove(0);
        assert_eq!(
            search.mark_failed_with(first, QueryFailure::NotSent),
            Some(peer.node_id)
        );
        const _: () = assert!(
            MAX_QUERY_ATTEMPTS > 1,
            "the point is that the node still had an attempt to spare"
        );
        assert!(
            search.complete,
            "a walk nothing will re-drive has to finish on the spot"
        );
        assert!(
            search.query_pairs().is_empty(),
            "and must not queue a retry no one is going to send"
        );
    }

    /// The other arm has to keep the retry, since the deadline sweep that
    /// reports a timeout drives the search again straight afterwards.
    #[test]
    fn a_timed_out_query_is_still_retried_when_asked_for_explicitly() {
        let target = make_id(0x01);
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let (_, first) = search.query_pairs().remove(0);
        assert_eq!(
            search.mark_failed_with(first, QueryFailure::TimedOut),
            Some(peer.node_id)
        );
        assert!(!search.complete, "one miss must not end a one-peer search");
        let retry = search.query_pairs();
        assert_eq!(retry.len(), 1, "the node is eligible again");
        assert_eq!(retry[0].0.node_id, peer.node_id);
    }

    /// A publish-target lookup resolves through `closest_responded`, and
    /// `network/mod.rs` files that set as the key's replicas for hours. Pinned
    /// session peers are kept past rank k and asked first, so a walk that has
    /// to exhaust its shortlist — which a dead contact at the head forces, and
    /// that is not rare — leaves more than k nodes responded and fans the
    /// record out past `K_EMBER_REPLICAS`.
    #[test]
    fn a_lookup_resolves_with_at_most_k_nodes() {
        let target = make_id(0x00);
        let rt = table_with_contacts(make_id(0xFF), K_BUCKET_SIZE as u8);

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        // Connected session peers, pinned exactly as `start_ember_find_node`
        // does, and far enough out to sit past the k-trim.
        let extras: Vec<EmberContact> = (0..4).map(|i| make_contact(0xF0 + i)).collect();
        assert_eq!(sm.seed_extra_contacts(sid, extras), 4);

        let search = sm.get_mut(sid).unwrap();
        // The closest contact never answers, so the head can never be
        // `Responded` and convergence cannot fire: the walk exhausts instead.
        let dead_head = make_id(0x40);
        let mut responded = 0usize;
        loop {
            let batch = search.query_pairs();
            if batch.is_empty() {
                break;
            }
            for (contact, req_id) in batch {
                if contact.node_id == dead_head {
                    search.mark_failed(req_id);
                } else {
                    search.process_unpaged(req_id, &contact.node_id, vec![], vec![]);
                    responded += 1;
                }
            }
        }

        assert!(
            responded > K_BUCKET_SIZE,
            "the walk has to leave more than k nodes responded for this to bite, \
             got {responded}"
        );
        let resolved = search.closest_responded();
        assert_eq!(
            resolved.len(),
            K_BUCKET_SIZE,
            "a lookup must not resolve with more replicas than a key is meant to have"
        );
        assert!(
            !resolved.iter().any(|c| c.node_id == make_id(0xF3)),
            "and the entries dropped must be the farthest ones"
        );
    }

    /// Retry has to be bounded, or a dead node keeps a search alive forever.
    #[test]
    fn retries_are_capped_so_a_dead_node_ends_the_search() {
        let target = make_id(0x01);
        let mut rt = RoutingTable::new(make_id(0x00), false);
        rt.add_contact(make_contact(0xF0));

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        for attempt in 1..=MAX_QUERY_ATTEMPTS {
            let batch = search.query_pairs();
            assert_eq!(batch.len(), 1, "attempt {attempt} should go out");
            search.mark_failed(batch[0].1);
        }

        assert!(
            search.query_pairs().is_empty(),
            "the node is spent after {MAX_QUERY_ATTEMPTS} attempts"
        );
        assert!(search.poll_complete(), "and the search converges");
    }

    #[test]
    fn keyword_hash_deterministic() {
        let h1 = keyword_hash("test");
        let h2 = keyword_hash("test");
        assert_eq!(h1, h2);
    }

    #[test]
    fn keyword_hash_case_insensitive() {
        let h1 = keyword_hash("Hello");
        let h2 = keyword_hash("hello");
        assert_eq!(h1, h2);
    }

    #[test]
    fn compute_keyword_hashes_sorts_by_length() {
        let hashes = compute_keyword_hashes("a longer short");
        assert_eq!(hashes.len(), 2); // "a" filtered out (under 3 bytes)
        assert_eq!(hashes[0].1, "longer"); // longest first
        assert_eq!(hashes[1].1, "short");
    }

    /// Publishers do not file under the name tag's words, so a search never
    /// walks one while it has another word to walk.
    #[test]
    fn a_query_never_walks_the_name_tag_first() {
        let words = |q: &str| -> Vec<String> { compute_keyword_hashes(q).into_iter().map(|(_, w)| w).collect() };
        assert_eq!(words("[Ember-P2P] Linux"), ["linux", "ember", "p2p"]);
        assert_eq!(words("ember linux")[0], "linux");
        assert_eq!(words("ember"), ["ember"], "alone it is still searched");
        assert_eq!(words("ember overview")[0], "overview");
    }

    /// The publisher splits a filename on separators, so a query carrying one
    /// has to be split the same way or it walks to a key nothing was stored
    /// under.
    #[test]
    fn a_query_is_tokenized_exactly_like_the_filename_it_should_match() {
        let published = crate::network::kad::publish::extract_keywords("Blade.Runner.2049.mkv");
        let searched: Vec<String> = compute_keyword_hashes("Blade.Runner.2049")
            .into_iter()
            .map(|(_, kw)| kw)
            .collect();
        for token in ["blade", "runner", "2049"] {
            assert!(
                published.contains(&token.to_string()),
                "publisher stores {token}"
            );
            assert!(
                searched.contains(&token.to_string()),
                "search must ask for {token}"
            );
        }
    }

    /// Pasting a filename into the search box is the ordinary case, so the key
    /// it walks must be one the publisher of that filename wrote to.
    #[test]
    fn pasting_a_filename_walks_a_key_the_publisher_wrote_to() {
        let name = "ubuntu-24.04-desktop.iso";
        let publisher_keys: Vec<[u8; 16]> = crate::network::kad::publish::extract_keywords(name)
            .iter()
            .map(|kw| keyword_hash(kw))
            .collect();
        let primary = compute_keyword_hashes(name)
            .first()
            .map(|(hash, _)| *hash)
            .expect("a filename yields at least one query key");
        assert!(
            publisher_keys.contains(&primary),
            "the walked key must be one the publisher stored under"
        );
    }

    /// The trailing-three-character strip exists to drop `.mkv` off a filename.
    /// Applied to a query it would throw away the last word typed, which is
    /// usually the most specific one.
    #[test]
    fn a_query_keeps_its_last_short_word() {
        let searched: Vec<String> = compute_keyword_hashes("the big cat")
            .into_iter()
            .map(|(_, kw)| kw)
            .collect();
        assert_eq!(searched.len(), 3);
        assert!(
            searched.contains(&"cat".to_string()),
            "the most specific word must survive"
        );
    }

    #[test]
    fn compute_keyword_hashes_drops_non_adjacent_duplicates() {
        // "iso" repeats with a same-length word between the two copies, so
        // sorting by length alone leaves them non-adjacent.
        let hashes = compute_keyword_hashes("iso abc iso");
        assert_eq!(hashes.len(), 2, "the repeated keyword is counted once");
        assert_eq!(hashes.iter().filter(|(_, k)| k == "iso").count(), 1);
    }

    /// An id one bit from `target`: closer than anything a table seeded from
    /// `make_contact` holds.
    fn next_to(target: EmberNodeId) -> EmberContact {
        let mut contact = make_lead(0x01);
        let mut id = target.0;
        id[15] ^= 1;
        contact.node_id = EmberNodeId(id);
        contact
    }

    /// A node holding records under the key answers with records alone, so a
    /// walk whose nearest hops all hold something never heard of the replicas
    /// closer still. Such a node is asked for contacts as well, once, and the
    /// contacts it names are walked.
    #[test]
    fn a_value_responder_is_asked_for_the_contacts_its_answer_had_no_room_for() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let holder = make_contact(0xF0);
        rt.add_contact(holder.clone());
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let first = search.next_to_query();
        assert_eq!(first.len(), 1);
        assert!(!first[0].find_node);
        search.process_unpaged(
            first[0].request_id,
            &holder.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 1)],
        );
        assert!(!search.poll_complete(), "the referral is still owed");

        let referral = search.next_to_query();
        assert_eq!(referral.len(), 1);
        assert!(referral[0].find_node, "a FIND_NODE, which every version answers");
        assert_eq!(referral[0].contact.node_id, holder.node_id);
        let closer = next_to(target);
        search.process_unpaged(referral[0].request_id, &holder.node_id, vec![closer.clone()], vec![]);

        let next = search.next_to_query();
        assert_eq!(next.len(), 1);
        assert_eq!(next[0].contact.node_id, closer.node_id);
        assert!(!next[0].find_node);
        search.process_unpaged(
            next[0].request_id,
            &closer.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 2)],
        );
        let last = next_value_queries(search);
        assert!(last.is_empty(), "each value responder is asked for contacts once");
        assert!(search.poll_complete());
        assert_eq!(search.results.len(), 2, "the closer replica's record was reached");
    }

    /// A referral goes to a node that has just answered, so losing it says
    /// nothing about the node: it is neither retried nor reported, and the
    /// walk ends with the records that node already gave.
    #[test]
    fn a_lost_referral_is_not_charged_or_retried() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let holder = make_contact(0xF0);
        rt.add_contact(holder.clone());
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let first = search.next_to_query();
        search.process_unpaged(
            first[0].request_id,
            &holder.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 1)],
        );
        let referral = search.next_to_query();
        assert!(referral[0].find_node);
        assert_eq!(search.pending_query(referral[0].request_id), Some((holder.node_id, true)));
        assert!(search.queried_contact(referral[0].request_id).is_none());
        assert_eq!(search.mark_failed(referral[0].request_id), None);
        assert!(search.next_to_query().is_empty());
        assert!(search.poll_complete());
        assert_eq!(search.results.len(), 1);
    }

    /// A referral asked for contacts, so records riding its answer were not
    /// asked for and are not taken; and a node whose answer already carried
    /// contacts needs no referral, whatever else it carried.
    #[test]
    fn a_referral_takes_contacts_only_and_contacts_need_no_referral() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let holder = make_contact(0xF0);
        let pointer = make_contact(0xE0);
        rt.add_contact(holder.clone());
        rt.add_contact(pointer.clone());
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let lead = next_to(target);
        let batch = search.next_to_query();
        assert_eq!(batch.len(), 2);
        for query in &batch {
            if query.contact.node_id == holder.node_id {
                search.process_unpaged(
                    query.request_id,
                    &holder.node_id,
                    vec![],
                    vec![signed_value_blob("ubuntu", 1)],
                );
            } else {
                search.process_unpaged(
                    query.request_id,
                    &pointer.node_id,
                    vec![lead.clone()],
                    vec![signed_value_blob("ubuntu", 3)],
                );
            }
        }
        let next = search.next_to_query();
        let referrals: Vec<_> = next.iter().filter(|q| q.find_node).collect();
        assert_eq!(referrals.len(), 1, "only the responder that sent no contacts is asked");
        assert_eq!(referrals[0].contact.node_id, holder.node_id);
        for query in &next {
            if query.find_node {
                search.process_unpaged(
                    query.request_id,
                    &holder.node_id,
                    vec![],
                    vec![signed_value_blob("ubuntu", 2)],
                );
            } else {
                assert_eq!(query.contact.node_id, lead.node_id);
                search.process_unpaged(query.request_id, &lead.node_id, vec![], vec![]);
            }
        }
        assert_eq!(search.results.len(), 2, "records on a referral's answer are not taken");
        assert!(next_value_queries(search).is_empty());
        assert!(search.poll_complete());
    }

    /// The timeout sweep charges the routing table only for the address and
    /// key it actually dialled, which is the shortlist's copy — possibly an
    /// address some other peer's `FOUND_NODE` paired with a real node's id.
    /// A query past its node's round trips frees its slot for another node, at
    /// most ALPHA of them, and its late answer is still taken.
    #[test]
    fn a_stalled_query_frees_its_slot_and_its_late_answer_still_counts() {
        let target = make_id(0x01);
        let mut rt = RoutingTable::new(make_id(0x00), false);
        for id in 0x10..0x30u8 {
            rt.add_contact(make_contact(id));
        }
        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let first = search.next_to_query();
        assert_eq!(first.len(), ALPHA);
        assert!(search.next_to_query().is_empty(), "every slot taken");

        assert!(search.mark_stalled(first[0].request_id));
        assert_eq!(search.next_to_query().len(), 1, "the stalled query's slot");

        for query in &first[1..] {
            search.mark_stalled(query.request_id);
        }
        let more = search.next_to_query();
        for query in &more {
            search.mark_stalled(query.request_id);
        }
        assert!(search.next_to_query().is_empty(), "no more than ALPHA slots are freed");

        let late = search.process_unpaged(first[0].request_id, &first[0].contact.node_id, vec![], vec![]);
        assert!(late.accepted, "a late answer is taken");
        assert!(!search.mark_stalled(first[0].request_id), "answered: no longer outstanding");
    }

    #[test]
    fn queried_contact_is_what_the_shortlist_dialled() {
        let target = make_id(0x01);
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let referrer = make_contact(0xF0);
        rt.add_contact(referrer.clone());
        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let first = search.next_to_query();
        assert_eq!(
            search.queried_contact(first[0].request_id).map(|c| (c.node_id, c.addr)),
            Some((referrer.node_id, referrer.addr))
        );
        let mut lie = make_contact(0x02);
        lie.addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(81, 9, 9, 9)), 4662);
        lie.last_seen = 0;
        search.process_unpaged(first[0].request_id, &referrer.node_id, vec![lie.clone()], vec![]);
        let next = search.next_to_query();
        let dialled = search.queried_contact(next[0].request_id).expect("a first query");
        assert_eq!(dialled.node_id, lie.node_id);
        assert_eq!(dialled.addr, lie.addr);
    }

    /// A companion's records join the search once each, and are not charged to
    /// this walk's own budget, which they were not bought from.
    #[test]
    fn a_companions_records_are_taken_once_without_spending_this_walk() {
        let target = keyword_target("ubuntu");
        let rt = table_with_contacts(make_id(0x00), 2);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let records: Vec<SearchResultRecord> = (0..4)
            .map(|i| SearchResultRecord {
                data: signed_value_blob("ubuntu", i),
                from_node: make_id(0x40),
                confirmed_by: None,
                from_subnet: Some(1),
                confirmed_subnet: None,
                from_local_store: false,
            })
            .collect();
        search.absorb_results(records.clone());
        search.absorb_results(records);
        assert_eq!(search.results.len(), 4);
        assert_eq!(search.remote_blobs(), 0);
    }

    /// The keys every release has used for an ASCII word, pinned to their bytes.
    /// Normalisation must not move one of them, or a new searcher and an old
    /// publisher stop meeting on every ordinary query.
    #[test]
    fn ascii_keywords_keep_the_keys_they_always_had() {
        let legacy = |word: &str| {
            let mut key = [0u8; 16];
            key.copy_from_slice(&blake3::hash(word.to_lowercase().as_bytes()).as_bytes()[..16]);
            key
        };
        for query in ["Ubuntu Server", "Blade.Runner.2049", "the big cat", "ABC-def_ghi"] {
            assert_eq!(compute_keyword_hashes(query), legacy_keyword_hashes(query), "{query}");
            for (key, word) in compute_keyword_hashes(query) {
                assert_eq!(key, legacy(&word), "{word}");
            }
        }
        assert_eq!(normalize_keyword_text("MiXeD 123 ~!"), "mixed 123 ~!");
        let name = "Some.Movie.Title.2049.1080p.mkv";
        assert_eq!(
            ember_publish_keywords(name),
            crate::network::kad::publish::extract_keywords(name),
            "an ASCII name publishes exactly the words it always did"
        );
    }

    /// Composed and decomposed accents, full-width letters and the two Greek
    /// sigmas each read as one word, so each must land on one key.
    #[test]
    fn spellings_that_read_the_same_share_a_normalised_key() {
        let key = |q: &str| compute_keyword_hashes(q)[0].0;
        assert_eq!(key("Cafe\u{301}"), key("Café"));
        assert_eq!(key("ＵＢＵＮＴＵ"), key("ubuntu"));
        assert_eq!(key("οδος"), key("ΟΔΟΣ"));
        assert_eq!(key("ΟΔΟΣ"), key("οδοσ"));

        // The legacy derivation keeps them apart, which is why a search walks
        // that key as well when the two differ.
        let legacy = |q: &str| legacy_keyword_hashes(q)[0].0;
        assert_ne!(legacy("Cafe\u{301}"), legacy("Café"));
        assert_eq!(legacy("Cafe\u{301}"), legacy_keyword_hashes("cafe\u{301}")[0].0);
        assert_ne!(key("Cafe\u{301}"), legacy("Cafe\u{301}"));
        assert_eq!(key("Café"), legacy("Café"), "a composed name already had its normal key");
    }

    #[test]
    fn normalisation_is_stable_under_a_second_pass() {
        for text in ["Cafe\u{301}", "ＡＢＣ", "ΟΔΟΣ οδος", "İstanbul", "Straße", "㎆", "ﬁle"] {
            let once = normalize_keyword_text(text);
            assert_eq!(normalize_keyword_text(&once), once, "{text}");
            assert_eq!(once.to_lowercase(), once, "keyword_hash must not change it again");
        }
    }

    /// A name whose normalised words hash elsewhere is published under both, so
    /// a searcher of either generation finds it, and the store-side check
    /// accepts a record filed under either.
    #[test]
    fn a_name_is_published_under_its_legacy_and_its_normalised_keys() {
        let name = "Cafe\u{301} del Mar.mp3";
        let keys: Vec<[u8; 16]> = ember_publish_keywords(name)
            .iter()
            .map(|w| keyword_hash(w))
            .collect();
        let legacy = keyword_hash("cafe\u{301}");
        let normalised = compute_keyword_hashes("café")[0].0;
        assert!(keys.contains(&legacy));
        assert!(keys.contains(&normalised));
        assert_eq!(keys.len(), 4, "cafe in both spellings, del and mar once each");
        assert!(name_hashes_to_key(name, &legacy));
        assert!(name_hashes_to_key(name, &normalised));
        assert!(!name_hashes_to_key(name, &keyword_hash("mp3")), "the extension is not a key");
        assert!(name_word_keys(name).contains(&keyword_hash("mp3")));
    }

    /// 1.6.0 to 1.6.4 cut on any whitespace, lowercased in full and stripped the
    /// last *new* word as an extension, and their records are still live on the
    /// same wire version, so a name filed that way still vouches for its key.
    #[test]
    fn a_name_filed_by_the_1_6_tokenizer_still_derives_its_key() {
        // A tab: one token to the current tokenizer, two to 1.6.
        assert!(name_hashes_to_key("alpha\tbeta.mkv", &keyword_hash("beta")));
        assert!(name_word_keys("alpha\tbeta.mkv").contains(&keyword_hash("alpha")));
        // A word-final capital sigma: `ς` in full lowercasing.
        assert!(name_hashes_to_key("ΟΔΟΣ ΤΟΥ.mp3", &keyword_hash("οδος")));
        // A repeat stays where it first appeared, so the last *new* word is
        // what 1.6 stripped: `song` here, never the repeated `abc`.
        assert!(name_hashes_to_key("abc song abc", &keyword_hash("abc")));
        assert_eq!(v16_keywords("abc song abc", true), vec!["abc", "song"]);
        assert_eq!(v16_keywords("abc song mp3", true), vec!["abc", "song"]);
        // And it is not a licence for unrelated names.
        assert!(!name_hashes_to_key("alpha\tbeta.mkv", &keyword_hash("gamma")));
    }

    #[test]
    fn extra_keyword_hashes_skip_on_or_keep_on_and() {
        let hashed = compute_keyword_hashes("ubuntu server");
        assert_eq!(hashed.len(), 2);
        assert!(extra_keyword_hashes(&hashed, false).is_empty());
        assert_eq!(extra_keyword_hashes(&hashed, true).len(), 1);
        assert_eq!(extra_keyword_hashes(&hashed, true)[0], hashed[1].0);
    }

    #[test]
    fn a_shortlist_trim_never_drops_a_query_in_flight() {
        // One peer can answer with a full K contacts, all closer than another
        // peer we are still waiting on. Trimming the shortlist purely by
        // distance would evict that outstanding entry, hiding it from the
        // in-flight check and from ALPHA accounting.
        let target = make_id(0x01);
        let local = make_id(0x00);
        let mut rt = RoutingTable::new(local, false);
        let responder = make_contact(0xF0);
        let still_waiting = make_contact(0xE0);
        rt.add_contact(responder.clone());
        rt.add_contact(still_waiting.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("search slot");
        let search = sm.get_mut(sid).unwrap();

        let batch = search.query_pairs();
        assert_eq!(batch.len(), 2, "both known contacts go out together");
        let req_id = batch
            .iter()
            .find(|(c, _)| c.node_id == responder.node_id)
            .map(|(_, r)| *r)
            .expect("responder was queried");

        // A full response, every contact closer to the target than either
        // peer already on the shortlist.
        let closer: Vec<EmberContact> = (2..=(K_BUCKET_SIZE as u8 + 1)).map(make_contact).collect();
        assert_eq!(closer.len(), K_BUCKET_SIZE);
        search.process_unpaged(req_id, &responder.node_id, closer, vec![]);

        let waiting = search
            .shortlist
            .iter()
            .find(|e| e.contact.node_id == still_waiting.node_id)
            .expect("the outstanding query must survive the trim");
        assert_eq!(waiting.state, NodeState::InFlight);
        assert!(!search.complete, "a reply is still outstanding");
    }

    #[test]
    fn search_manager_find_node() {
        let local = make_id(0);
        let mut rt = RoutingTable::new(local, false);
        rt.add_contact(make_contact(0x80));
        rt.add_contact(make_contact(0x40));
        rt.add_contact(make_contact(0x20));

        let mut sm = SearchManager::new();
        let search_id = sm.start_find_node(make_id(0xFF), &rt).expect("search slot");

        let search = sm.get_mut(search_id).unwrap();
        let to_query = search.query_pairs();
        assert!(!to_query.is_empty());
        assert!(to_query.len() <= ALPHA);
    }

    #[test]
    fn search_converges() {
        let local = make_id(0);
        let mut rt = RoutingTable::new(local, false);
        rt.add_contact(make_contact(0x80));

        let mut sm = SearchManager::new();
        let search_id = sm.start_find_node(make_id(0xFF), &rt).expect("search slot");

        let search = sm.get_mut(search_id).unwrap();
        let batch = search.query_pairs();
        assert!(!batch.is_empty());

        // Simulate response with no new nodes
        let (_, req_id) = &batch[0];
        search.process_unpaged(*req_id, &make_id(0x80), vec![], vec![]);

        // No more pending, no in-flight → complete
        assert!(search.complete);
    }

    /// The driver retires a query's wire-correlation entry and dispatches the
    /// next round only when a response is *accepted*. Reporting acceptance as
    /// "found something closer" made a value hit — which carries no contacts
    /// at all — and a converged final hop both look like refusals, so the
    /// lookup stalled for a full query timeout at every hop that mattered.
    #[test]
    fn a_correct_answer_is_accepted_even_when_it_brings_nothing_closer() {
        let local = make_id(0x00);
        let mut rt = RoutingTable::new(local, false);
        rt.add_contact(make_contact(0x80));

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(make_id(0xFF), &rt).expect("search slot");
        let search = sm.get_mut(sid).unwrap();
        let (_, req_id) = search.query_pairs().into_iter().next().unwrap();

        let outcome = search.process_unpaged(req_id, &make_id(0x80), vec![], vec![]);
        assert!(
            outcome.accepted,
            "a peer that knows nobody closer still answered the question"
        );
        assert!(!outcome.new_closer);

        // And a reply from someone we did not ask is still refused, so the
        // query stays outstanding for the peer that owes us one.
        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(make_id(0xFF), &rt).expect("search slot");
        let search = sm.get_mut(sid).unwrap();
        let (_, req_id) = search.query_pairs().into_iter().next().unwrap();
        let outcome = search.process_unpaged(req_id, &make_id(0x7F), vec![], vec![]);
        assert_eq!(outcome, ResponseOutcome::REFUSED);
        assert!(
            search.pending_requests.contains_key(&req_id),
            "the real responder's slot must survive an impostor's answer"
        );
    }

    #[test]
    fn search_discovers_closer_node_multi_hop() {
        // We only know B at the start; B points us at a much closer C;
        // the search must hop to C and then converge with both responded.
        let local = make_id(0x00);
        let mut rt = RoutingTable::new(local, false);
        rt.add_contact(make_contact(0x80)); // B

        let target = make_id(0x01);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("search slot");
        let search = sm.get_mut(sid).unwrap();

        // Round 1: the only pending node is B.
        let batch = search.query_pairs();
        assert_eq!(batch.len(), 1);
        let (b_contact, b_req) = batch.into_iter().next().unwrap();
        assert_eq!(b_contact.node_id, make_id(0x80));

        // B answers with a closer node C (dist 0x02 < B's 0x81).
        let c = make_contact(0x03);
        let outcome = search.process_unpaged(b_req, &make_id(0x80), vec![c], vec![]);
        assert!(outcome.accepted);
        assert!(outcome.new_closer, "C is closer than B → search continues");
        assert!(!search.complete, "C is still pending");

        // Round 2: hop to C.
        let batch2 = search.query_pairs();
        assert_eq!(batch2.len(), 1);
        let (c_contact, c_req) = batch2.into_iter().next().unwrap();
        assert_eq!(c_contact.node_id, make_id(0x03));

        // C knows no one closer → search converges.
        search.process_unpaged(c_req, &make_id(0x03), vec![], vec![]);
        assert!(search.complete);

        let responded = search.closest_responded();
        assert_eq!(
            responded.first().map(|x| x.node_id),
            Some(make_id(0x03)),
            "closest responded node should be C"
        );
        assert!(responded.iter().any(|x| x.node_id == make_id(0x80)));
    }

    #[test]
    fn poll_complete_finishes_empty_search() {
        // A search seeded from an empty routing table has nothing to
        // query; the driver relies on poll_complete to recognise this
        // instead of stalling until the overall timeout.
        let local = make_id(0x00);
        let rt = RoutingTable::new(local, false);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(make_id(0xFF), &rt).expect("search slot");
        let search = sm.get_mut(sid).unwrap();

        assert!(search.query_pairs().is_empty());
        assert!(search.poll_complete(), "empty search must complete on poll");
        assert!(search.closest_responded().is_empty());
    }

    #[test]
    fn search_processes_value_results() {
        let local = make_id(0);
        let mut rt = RoutingTable::new(local, false);
        rt.add_contact(make_contact(0x80));

        let target = keyword_target("ubuntu");
        let mut sm = SearchManager::new();
        let search_id = sm
            .start_find_value(target, vec![], &rt)
            .expect("search slot");

        let search = sm.get_mut(search_id).unwrap();
        let batch = search.query_pairs();
        let (_, req_id) = &batch[0];

        let matching = signed_value_blob("ubuntu", 0x01);
        // A second, genuinely different record under the same key — two
        // publishers, or one publisher with two files. Distinct content
        // matters: identical blobs are deduplicated, so repeating one here
        // would test the dedup rather than the keyword binding this covers.
        let other_matching = signed_value_blob("ubuntu", 0x02);
        // Signed just as properly, but filed under another word, so it is the
        // key binding alone that turns it away.
        let mismatched = signed_value_blob("debian", 0x03);

        search.process_unpaged(
            *req_id,
            &make_id(0x80),
            vec![],
            vec![matching, mismatched, other_matching],
        );

        assert_eq!(
            search.results.len(),
            2,
            "both distinct records kept, the wrong-key one dropped"
        );
    }

    /// The extra keys on a `FIND_VALUE` are an AND filter for multi-word
    /// search, never a union. The walk converges on the primary alone, and a
    /// record filed under a secondary is dropped the moment it arrives — so
    /// batching independent keys into one search returns a fraction of them
    /// and reports success. That is how the public-channel index came to serve
    /// two of its sixteen shards; `commands::channels::gather_channels` runs
    /// one search per shard, and this is the property that says it must.
    #[test]
    fn a_multi_key_find_value_returns_nothing_for_its_secondary_keys() {
        let local = make_id(0);
        let mut rt = RoutingTable::new(local, false);
        rt.add_contact(make_contact(0x80));

        let primary = keyword_target("ubuntu");
        let secondary = keyword_target("debian");
        let mut sm = SearchManager::new();
        let search_id = sm
            .start_find_value(primary, vec![secondary.0], &rt)
            .expect("search slot");

        let search = sm.get_mut(search_id).unwrap();
        let batch = search.query_pairs();
        let (_, req_id) = &batch[0];

        search.process_unpaged(
            *req_id,
            &make_id(0x80),
            vec![],
            vec![
                signed_value_blob("ubuntu", 0x01),
                signed_value_blob("debian", 0x02),
            ],
        );

        assert_eq!(
            search.results.len(),
            1,
            "a record filed under a secondary key must not reach the caller"
        );
    }

    #[test]
    fn seed_extra_contacts_are_queried_first_and_survive_the_k_trim() {
        let local = make_id(0);
        let target = make_id(0);
        let rt = table_with_contacts(local, K_BUCKET_SIZE as u8);
        let mut extra = make_contact(0xFE);
        extra.addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 4672);

        let mut sm = SearchManager::new();
        let sid = sm
            .start_find_value(target, vec![], &rt)
            .expect("search slot");
        assert_eq!(sm.seed_extra_contacts(sid, vec![extra.clone()]), 1);

        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();
        assert_eq!(
            batch[0].0.node_id, extra.node_id,
            "a connected session peer is asked before XOR-closest public nodes"
        );

        let responder = batch
            .iter()
            .find(|(c, _)| c.node_id != extra.node_id)
            .expect("the first batch still includes a routing-table contact");
        let closer: Vec<EmberContact> = (2..=(K_BUCKET_SIZE as u8 + 1)).map(make_contact).collect();
        search.process_unpaged(responder.1, &responder.0.node_id, closer, vec![]);
        assert!(
            search
                .shortlist
                .iter()
                .any(|e| e.contact.node_id == extra.node_id && e.pinned),
            "a pinned session peer must not be trimmed off by closer gossip"
        );
    }

    /// Local seed used to occupy the FIND_VALUE completion budget. A node
    /// storing a popular key seeded half the slots; two remote answers then
    /// filled the rest and `check_complete` ended the walk before closer hops
    /// were asked.
    #[test]
    fn a_full_local_seed_plus_two_nodes_does_not_complete_the_walk() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        for i in 0xA0..0xA8 {
            rt.add_contact(make_contact(i));
        }
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let seeds: Vec<Vec<u8>> = (0..MAX_LOCAL_SEED_RESULTS as u16)
            .map(|i| signed_value_blob("ubuntu", i))
            .collect();
        assert_eq!(
            sm.seed_local_results(sid, make_id(0x00), seeds),
            MAX_LOCAL_SEED_RESULTS
        );

        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();
        assert!(
            batch.len() >= 2,
            "need two remote answers against a still-open shortlist"
        );
        let (a_contact, a_req) = batch[0].clone();
        let (b_contact, b_req) = batch[1].clone();
        let flood_a: Vec<Vec<u8>> = (0..MAX_RESULTS_PER_NODE as u16)
            .map(|i| signed_value_blob("ubuntu", 0x1000 + i))
            .collect();
        let flood_b: Vec<Vec<u8>> = (0..MAX_RESULTS_PER_NODE as u16)
            .map(|i| signed_value_blob("ubuntu", 0x2000 + i))
            .collect();
        search.process_unpaged(a_req, &a_contact.node_id, vec![], flood_a);
        search.process_unpaged(b_req, &b_contact.node_id, vec![], flood_b);

        assert_eq!(
            search.results.len(),
            MAX_LOCAL_SEED_RESULTS + 2 * MAX_RESULTS_PER_NODE
        );
        assert_eq!(
            search.results.iter().filter(|r| r.from_local_store).count(),
            MAX_LOCAL_SEED_RESULTS,
            "only the seed is marked as our own store's"
        );
        assert!(
            !search.complete,
            "local seed must not count toward the FIND_VALUE completion budget"
        );
        assert!(
            !search.next_to_query().is_empty(),
            "the walk must still descend after the seed plus two answers"
        );
    }

    /// Push used to refuse at `results.len() >= 300` while `check_complete`
    /// counted only remotes. A full local seed then made 300 remotes
    /// unreachable, so the walk burned `SEARCH_TIMEOUT_SECS` holding a slot.
    #[test]
    fn a_full_local_seed_still_accepts_the_remote_result_budget() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        for i in 0xA0..0xA8 {
            rt.add_contact(make_contact(i));
        }
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let seeds: Vec<Vec<u8>> = (0..MAX_LOCAL_SEED_RESULTS as u16)
            .map(|i| signed_value_blob("ubuntu", i))
            .collect();
        assert_eq!(
            sm.seed_local_results(sid, make_id(0x00), seeds),
            MAX_LOCAL_SEED_RESULTS
        );

        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();
        assert!(
            batch.len() >= 4,
            "need four remote answers to fill the remote budget against a full seed"
        );
        for (i, (contact, req)) in batch.iter().take(4).enumerate() {
            let flood: Vec<Vec<u8>> = (0..MAX_RESULTS_PER_NODE as u16)
                .map(|j| signed_value_blob("ubuntu", 0x1000 + (i as u16) * 0x100 + j))
                .collect();
            search.process_unpaged(*req, &contact.node_id, vec![], flood);
        }

        assert_eq!(
            search.results.len(),
            MAX_LOCAL_SEED_RESULTS + MAX_SEARCH_RESULTS,
            "the result vector must hold the local seed plus 300 remotes"
        );
        assert!(
            search.complete,
            "the walk may complete once 300 *remote* records are in hand"
        );
    }

    /// The result budget counts files, because a file arrives once per publisher
    /// and KAD — whose index folds publishers into one entry — spends its own
    /// 300 on rows. Counting blobs made this budget mean "300 divided by how
    /// widely these files are shared", so the more sharers a keyword's files
    /// had, the fewer of them the walk lived to see.
    #[test]
    fn repeat_publishers_of_one_file_do_not_spend_the_file_budget() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        for i in 0xA0..0xA8 {
            rt.add_contact(make_contact(i));
        }
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();
        assert!(
            batch.len() >= 4,
            "need four answers to fill a budget that counts blobs"
        );

        // Four nodes, each spending its whole offer allowance on files of five
        // publishers apiece: 300 blobs — the entire budget, when blobs are what
        // it counts — describing sixty files.
        let files_per_node = MAX_RESULTS_PER_NODE / MAX_PUBLISHERS_PER_FILE_PER_NODE;
        for (i, (contact, req)) in batch.iter().take(4).enumerate() {
            let publishers = (0..files_per_node)
                .flat_map(|f| {
                    one_files_publishers(
                        "ubuntu",
                        (i * files_per_node + f) as u16,
                        MAX_PUBLISHERS_PER_FILE_PER_NODE,
                    )
                })
                .collect();
            search.process_unpaged(*req, &contact.node_id, vec![], publishers);
        }

        assert_eq!(search.results.len(), 4 * MAX_RESULTS_PER_NODE);
        assert_eq!(search.budget_spent.len(), 4 * files_per_node);
        assert!(
            !search.complete,
            "sixty files must not exhaust a three-hundred-file budget"
        );
        assert!(
            !search.next_to_query().is_empty(),
            "the walk must still have somewhere to go"
        );
    }

    /// What keeps the file budget from being unbounded: a key holding nothing
    /// but publishers of the same few files must still end the walk, rather than
    /// have every node on the shortlist paged, verified and buffered to reach a
    /// row count it cannot supply.
    #[test]
    fn a_key_of_nothing_but_repeat_publishers_still_ends_the_walk() {
        let target = keyword_target("ubuntu");
        let rt = table_with_contacts(make_id(0x00), K_BUCKET_SIZE as u8);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let files = (MAX_RESULTS_PER_NODE / MAX_PUBLISHERS_PER_FILE_PER_NODE) as u16;
        let mut node = 0u16;
        while !search.complete {
            let batch = search.query_pairs();
            if batch.is_empty() {
                break;
            }
            for (contact, req) in batch {
                // Its whole allowance, all of it about the same few files every
                // other node names, in records distinct from every other node's
                // so the blob dedup cannot help.
                let publishers: Vec<Vec<u8>> = (0..MAX_RESULTS_PER_NODE)
                    .map(|i| {
                        signed_value_blob_named(
                            "ubuntu",
                            i as u16 % files,
                            &format!("release.{node}.{i}.iso"),
                        )
                    })
                    .collect();
                node += 1;
                search.process_unpaged(req, &contact.node_id, vec![], publishers);
            }
        }

        assert!(search.complete, "the blob ceiling has to end the walk");
        assert_eq!(
            search.budget_spent.len(),
            usize::from(files),
            "fifteen files, however many publishers named them"
        );
        assert!(search.remote_blobs() >= MAX_SEARCH_RESULT_BLOBS);
    }

    /// The same key reduced to one hot file, where the blob ceiling never binds:
    /// each node's share of the file is taken and everything after it is turned
    /// away. Those records have to cost the node its offer allowance, or every
    /// storer is paged to its page ceiling for the five records it was allowed.
    #[test]
    fn a_key_of_one_hot_file_pages_each_node_only_its_allowance() {
        let target = keyword_target("ubuntu");
        let rt = table_with_contacts(make_id(0x00), K_BUCKET_SIZE as u8);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        // Small records, so a page carries more than the page ceiling assumes
        // and the allowance is what binds.
        const PER_PAGE: u16 = 5;
        let mut queries: HashMap<EmberNodeId, usize> = HashMap::new();
        drive_value_search(search, |node, start| {
            *queries.entry(*node).or_insert(0) += 1;
            let end = start + PER_PAGE;
            let records = (start..end)
                .map(|i| signed_value_blob_named("ubuntu", 0, &format!("r.{}.{i}", node.0[0])))
                .collect();
            (
                records,
                Some(ValuePage {
                    next_position: end,
                    total_available: 600,
                }),
            )
        });

        assert!(search.poll_complete(), "the walk has to end");
        assert_eq!(queries.len(), K_BUCKET_SIZE);
        let bound = MAX_RESULTS_PER_NODE / usize::from(PER_PAGE);
        for (node, asked) in &queries {
            assert!(
                *asked <= bound,
                "a node was asked {asked} times for its share of one file, past the {bound} \
                 its offer allowance pays for"
            );
            assert!(search.offered_by(node) <= MAX_RESULTS_PER_NODE);
            assert_eq!(
                search.results.iter().filter(|r| r.from_node == *node).count(),
                MAX_PUBLISHERS_PER_FILE_PER_NODE
            );
        }
    }

    /// A keyword row counts distinct publishers, and a publisher is a key
    /// anyone can mint, so one node's answer may only speak for its share of a
    /// file's publishers. A record a second node also returns is no longer one
    /// node's word, so it is taken — noted against both — whichever node's
    /// share turned it away first.
    #[test]
    fn one_node_speaks_for_only_its_share_of_a_files_publishers() {
        let target = keyword_target("ubuntu");
        let rt = table_with_contacts(make_id(0x00), 4);
        let local = make_id(0x00);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let publishers = one_files_publishers("ubuntu", 7, 20);

        // Our own store is one more responder, held to the same share.
        assert_eq!(
            sm.seed_local_results(sid, local, publishers.clone()),
            MAX_PUBLISHERS_PER_FILE_PER_NODE
        );
        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();
        let (a, a_req) = batch[0].clone();
        let (b, b_req) = batch[1].clone();

        // A holds the same twenty: every one now has two responders behind it.
        search.process_unpaged(a_req, &a.node_id, vec![], publishers.clone());
        assert_eq!(search.results.len(), publishers.len());
        assert!(
            search
                .results
                .iter()
                .all(|r| r.from_node == local && r.confirmed_by == Some(a.node_id)),
            "a copy from a second node is taken, and noted against the first"
        );

        // B holds twenty publishers of the same file nobody else returned.
        let only_b: Vec<Vec<u8>> = (0..20)
            .map(|i| signed_value_blob_named("ubuntu", 7, &format!("mirror.{i}.iso")))
            .collect();
        search.process_unpaged(b_req, &b.node_id, vec![], only_b);
        let from_b = search
            .results
            .iter()
            .filter(|r| r.from_node == b.node_id)
            .count();
        assert_eq!(
            from_b, MAX_PUBLISHERS_PER_FILE_PER_NODE,
            "what only one node vouches for is held to its share"
        );
    }

    /// [`signed_value_blob_named`] claiming `digest` as the file's content hash.
    fn signed_value_blob_claiming(filler: u16, file_name: &str, digest: [u8; 32]) -> Vec<u8> {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut file_hash = [0u8; 16];
        file_hash[..2].copy_from_slice(&filler.to_le_bytes());
        let rec = SignedRecord::keyword("ubuntu", file_hash, digest, 100, file_name, &sk);
        let mut blob = rec.data.clone();
        blob.extend_from_slice(&rec.signature);
        blob
    }

    /// Anyone may STORE to a storer, and a storer answers in its own order, so
    /// records planted under a fake digest can come first on every storer near
    /// a keyword. A share per file would go to them and leave the real digest's
    /// publishers nothing from any storer; a share per digest leaves each claim
    /// its own.
    #[test]
    fn records_planted_first_cannot_squeeze_out_another_digests_publishers() {
        let target = keyword_target("ubuntu");
        let rt = table_with_contacts(make_id(0x00), 4);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let (fake, real) = ([0xEEu8; 32], [0x77u8; 32]);

        let batch = search.query_pairs();
        assert!(batch.len() >= 3);
        for (n, (contact, req)) in batch.iter().take(3).enumerate() {
            let mut held: Vec<Vec<u8>> = (0..40)
                .map(|i| signed_value_blob_claiming(7, &format!("planted.{n}.{i}.iso"), fake))
                .collect();
            held.extend(
                (0..MAX_PUBLISHERS_PER_FILE_PER_NODE)
                    .map(|i| signed_value_blob_claiming(7, &format!("real.{n}.{i}.iso"), real)),
            );
            search.process_unpaged(*req, &contact.node_id, vec![], held);
        }

        for (contact, _) in batch.iter().take(3) {
            let claiming = |digest: [u8; 32]| {
                search
                    .results
                    .iter()
                    .filter(|r| {
                        r.from_node == contact.node_id
                            && super::super::publish::ember_digest_from_record_data(&r.data)
                                == Some(digest)
                    })
                    .count()
            };
            assert_eq!(
                claiming(real),
                MAX_PUBLISHERS_PER_FILE_PER_NODE,
                "every storer's real-digest publishers are taken behind the planted ones"
            );
            assert_eq!(claiming(fake), MAX_PUBLISHERS_PER_FILE_PER_NODE);
        }
    }

    /// A lone storer of a popular file is what a young overlay, or a keyword
    /// whose other replicas are gone, looks like. With nobody else answering
    /// there is no other node's word to weigh it against, so the walk takes
    /// what the share turned away once it has nobody left to ask — and the
    /// records it turned away still count toward the storer's page rate.
    #[test]
    fn a_lone_storer_hands_over_every_publisher_of_a_hot_file() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        // More than the base page ceiling can carry, so the storer has to earn
        // the upper tier with records the share mostly turns away.
        const HELD: u16 = 120;
        let file = one_files_publishers("ubuntu", 7, usize::from(HELD));
        drive_value_search(search, |_, start| {
            let end = (start + RECORDS_PER_UNFRAGMENTED_PAGE as u16).min(HELD);
            (
                file[usize::from(start)..usize::from(end)].to_vec(),
                Some(ValuePage {
                    next_position: end,
                    total_available: HELD,
                }),
            )
        });

        assert!(search.poll_complete());
        assert_eq!(
            search.results.len(),
            usize::from(HELD),
            "every publisher the only storer holds is taken once the walk is over"
        );
        assert!(search.results.iter().all(|r| r.from_node == peer.node_id));
    }

    /// Two storers holding the same records vouch for each other's, however
    /// the share split them.
    #[test]
    fn two_storers_holding_a_hot_file_hand_over_all_of_it() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        rt.add_contact(make_contact(0xF0));
        rt.add_contact(make_contact(0xE0));
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        const HELD: u16 = 30;
        let file = one_files_publishers("ubuntu", 7, usize::from(HELD));
        drive_value_search(search, |_, start| {
            let end = (start + RECORDS_PER_UNFRAGMENTED_PAGE as u16).min(HELD);
            (
                file[usize::from(start)..usize::from(end)].to_vec(),
                Some(ValuePage {
                    next_position: end,
                    total_available: HELD,
                }),
            )
        });

        assert!(search.poll_complete());
        assert_eq!(search.results.len(), usize::from(HELD));
        assert!(
            search.results.iter().all(|r| r.confirmed_by.is_some()),
            "each record has both storers behind it"
        );
    }

    /// A second keypair on the same /24 is not a second word: its copies of
    /// what the share turned away confirm nothing, and the block answering
    /// alone is a lone storer, taken as one key answering alone would be.
    #[test]
    fn a_second_copy_from_the_same_block_is_not_a_confirmation() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let first = make_contact(0xF0);
        let mut sibling = make_contact(0xE0);
        sibling.addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 1, 0xF0, 2)), 4662);
        rt.add_contact(first.clone());
        rt.add_contact(sibling);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        const HELD: u16 = 30;
        let file = one_files_publishers("ubuntu", 7, usize::from(HELD));
        drive_value_search(search, |_, start| {
            let end = (start + RECORDS_PER_UNFRAGMENTED_PAGE as u16).min(HELD);
            (
                file[usize::from(start)..usize::from(end)].to_vec(),
                Some(ValuePage {
                    next_position: end,
                    total_available: HELD,
                }),
            )
        });

        assert!(search.poll_complete());
        assert_eq!(
            search.results.len(),
            usize::from(HELD),
            "one block answering alone is a lone storer, however many keys answer from it"
        );
        assert!(search.results.iter().all(|r| r.confirmed_by.is_none()));
    }

    /// Our own store is one more responder. Once it has seeded a record under
    /// the key, the lone remote storer is no longer the only word, so what its
    /// share turned away stays turned away.
    #[test]
    fn a_seeded_local_store_keeps_a_lone_remote_storer_to_its_share() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        rt.add_contact(make_contact(0xF0));
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let local = make_id(0x00);
        let ours = one_files_publishers("ubuntu", 9, 1);
        assert_eq!(sm.seed_local_results(sid, local, ours), 1);
        let search = sm.get_mut(sid).unwrap();

        const HELD: u16 = 30;
        let file = one_files_publishers("ubuntu", 7, usize::from(HELD));
        drive_value_search(search, |_, start| {
            let end = (start + RECORDS_PER_UNFRAGMENTED_PAGE as u16).min(HELD);
            (
                file[usize::from(start)..usize::from(end)].to_vec(),
                Some(ValuePage {
                    next_position: end,
                    total_available: HELD,
                }),
            )
        });

        assert!(search.poll_complete());
        assert_eq!(
            search.results.len(),
            1 + MAX_PUBLISHERS_PER_FILE_PER_NODE,
            "our record plus the remote storer's share"
        );
    }

    /// The other side of taking a lone storer's word: with anyone else
    /// answering, publishers only one node returned stay at its share when the
    /// walk ends, so minting them still cannot lift a row.
    #[test]
    fn a_minting_node_among_others_stays_at_its_share_when_the_walk_ends() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let minter = make_contact(0xF0);
        rt.add_contact(minter.clone());
        rt.add_contact(make_contact(0xE0));
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        drive_value_search(search, |node, _| {
            if *node == minter.node_id {
                (one_files_publishers("ubuntu", 7, 40), None)
            } else {
                ((100..110).map(|i| signed_value_blob("ubuntu", i)).collect(), None)
            }
        });

        assert!(search.poll_complete());
        let from_minter = search
            .results
            .iter()
            .filter(|r| r.from_node == minter.node_id)
            .count();
        assert_eq!(from_minter, MAX_PUBLISHERS_PER_FILE_PER_NODE);
        assert_eq!(search.results.len(), MAX_PUBLISHERS_PER_FILE_PER_NODE + 10);
    }

    /// [`MAX_RESULTS_PER_NODE`] is meant to be the limit that decides how much
    /// of a key one node serves. A fixed eight pages made the *round trips* the
    /// limit instead: about forty-five records of the seventy-five the node was
    /// welcome to send, with nothing else to make up the difference on an
    /// overlay where one or two nodes hold the key.
    #[test]
    fn one_node_can_serve_its_whole_allowance_through_paging() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let total = MAX_RESULTS_PER_NODE as u16;
        let per_page = RECORDS_PER_UNFRAGMENTED_PAGE as u16;
        loop {
            let batch = next_value_queries(search);
            if batch.is_empty() {
                break;
            }
            let query = &batch[0];
            let page_end = (query.start_position + per_page).min(total);
            let page: Vec<Vec<u8>> = (query.start_position..page_end)
                .map(|i| signed_value_blob("ubuntu", i))
                .collect();
            search.process_response(
                query.request_id,
                &peer.node_id,
                vec![],
                page,
                Some(ValuePage {
                    next_position: page_end,
                    total_available: total,
                }),
            );
        }

        assert_eq!(
            search.results.len(),
            MAX_RESULTS_PER_NODE,
            "paging must reach every record the node was allowed to offer"
        );
    }

    /// The quarter share exists so one peer cannot end a walk that had further to
    /// go. With the shortlist exhausted there is no further to go, and holding a
    /// lone storer to a quarter of the budget then just discards the tail of the
    /// only index that had the key — which is every unpopular keyword on a young
    /// overlay. KAD rations none of it.
    #[test]
    fn a_lone_storer_may_spend_the_budget_once_the_shortlist_is_exhausted() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let peer = make_contact(0xF0);
        rt.add_contact(peer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        // More than one peer's old share, and more than the pages that share
        // could have been spent in.
        let total = MAX_SEARCH_RESULTS as u16;
        let per_page = RECORDS_PER_UNFRAGMENTED_PAGE as u16;
        loop {
            let batch = next_value_queries(search);
            if batch.is_empty() {
                break;
            }
            let query = &batch[0];
            let page_end = (query.start_position + per_page).min(total);
            let page: Vec<Vec<u8>> = (query.start_position..page_end)
                .map(|i| signed_value_blob("ubuntu", i))
                .collect();
            search.process_response(
                query.request_id,
                &peer.node_id,
                vec![],
                page,
                Some(ValuePage {
                    next_position: page_end,
                    total_available: total,
                }),
            );
        }

        assert!(
            search.results.len() > MAX_RESULTS_PER_NODE,
            "a sole storer was held to {MAX_RESULTS_PER_NODE} with nothing else to ask, \
             collecting {} of the {total} records it offered",
            search.results.len()
        );
        assert_eq!(
            search.results.len(),
            MAX_SEARCH_RESULTS,
            "the global budget is what should stop it now"
        );
    }

    /// The other half of the same rule, and the one that matters for abuse: while
    /// any query is still outstanding the walk may yet be given a closer hop, so
    /// the share still binds. Without the in-flight half of `can_still_descend`
    /// the first responder of an α-wide round would look like the last node alive
    /// and be handed the whole budget.
    #[test]
    fn the_share_still_binds_while_another_query_is_outstanding() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let flooder = make_contact(0xF0);
        rt.add_contact(flooder.clone());
        rt.add_contact(make_contact(0xE0));

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();
        let (_, req_id) = batch
            .iter()
            .find(|(c, _)| c.node_id == flooder.node_id)
            .expect("the flooder is queried");

        let flood: Vec<Vec<u8>> = (0..(MAX_SEARCH_RESULTS as u16 + 20))
            .map(|i| signed_value_blob("ubuntu", i))
            .collect();
        search.process_unpaged(*req_id, &flooder.node_id, vec![], flood);

        assert_eq!(
            search.results.len(),
            MAX_RESULTS_PER_NODE,
            "the second node has not answered, so the walk can still descend"
        );
        assert!(!search.complete);
    }

    /// The other half again, for the outstanding work that is not a hop.
    ///
    /// A page is owed to a node that has already answered, so it leaves no mark
    /// on the shortlist: every entry reads `Responded` while most of the key is
    /// still to come. On the hop test alone, the last answer of a round was
    /// therefore handed the whole budget — and a `FIND_VALUE` ends the moment
    /// that budget is full, taking the page queue with it. One peer answering
    /// last could take the walk's entire output and discard what the storer
    /// beside it was part-way through handing over.
    #[test]
    fn the_share_still_binds_while_another_node_is_owed_a_page() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let pager = make_contact(0xF0);
        let flooder = make_contact(0xE0);
        rt.add_contact(pager.clone());
        rt.add_contact(flooder.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let batch = search.query_pairs();
        let pager_req = batch
            .iter()
            .find(|(c, _)| c.node_id == pager.node_id)
            .map(|(_, r)| *r)
            .expect("the pager is queried");
        let flooder_req = batch
            .iter()
            .find(|(c, _)| c.node_id == flooder.node_id)
            .map(|(_, r)| *r)
            .expect("the flooder is queried");

        // The pager answers first and still owes us the rest of its key.
        search.process_response(
            pager_req,
            &pager.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 0)],
            Some(ValuePage {
                next_position: 1,
                total_available: 600,
            }),
        );
        assert!(
            !search.page_queue.is_empty(),
            "the pager's follow-up is queued"
        );

        // Now the last shortlist entry answers, with more than one node's share.
        let flood: Vec<Vec<u8>> = (0..(MAX_SEARCH_RESULTS as u16 + 20))
            .map(|i| signed_value_blob("ubuntu", i + 1))
            .collect();
        search.process_unpaged(flooder_req, &flooder.node_id, vec![], flood);

        let from_flooder = search
            .results
            .iter()
            .filter(|r| r.from_node == flooder.node_id)
            .count();
        assert_eq!(
            from_flooder, MAX_RESULTS_PER_NODE,
            "a page is still owed elsewhere, so the quarter share has to bind"
        );
        assert!(
            !search.complete,
            "and the walk must stay open to collect it"
        );
    }

    /// `ALPHA` is 5 and replies arrive one at a time, so the steady state of a
    /// walk is exactly one free slot. The page budget's floor of one handed that
    /// slot to a page every time, so a key that kept paging took back every slot
    /// a reply freed and the frontier never moved — the failure the half-split
    /// exists to prevent, produced by the arithmetic meant to implement it.
    #[test]
    fn a_queued_page_does_not_take_the_last_descent_slot() {
        let target = keyword_target("ubuntu");
        let rt = table_with_contacts(make_id(0x00), 8);

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let opening = search.next_to_query();
        assert_eq!(opening.len(), ALPHA, "the opening round fills the budget");

        // One of them answers with a page outstanding, freeing a single slot.
        let answered = &opening[0];
        search.process_response(
            answered.request_id,
            &answered.contact.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 0)],
            Some(ValuePage {
                next_position: 1,
                total_available: 600,
            }),
        );
        assert!(!search.page_queue.is_empty(), "a page is waiting");

        let next = search.next_to_query();
        assert_eq!(next.len(), 1, "one slot freed, one query sent");
        assert_eq!(
            next[0].start_position, 0,
            "the freed slot has to go to a node the walk has not asked yet, \
             not back to the node that is paging"
        );
    }

    /// The other side of the same arithmetic. At one free slot, rounding down
    /// gave pages nothing for as long as any shortlist entry was unasked, and a
    /// walk that keeps learning leads could reach `SEARCH_TIMEOUT_SECS` with its
    /// pages never sent. The lone slot alternates instead.
    #[test]
    fn a_waiting_page_gets_the_next_lone_slot_after_the_descent_takes_one() {
        let target = keyword_target("ubuntu");
        let rt = table_with_contacts(make_id(0x00), 12);

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let opening = search.next_to_query();
        assert_eq!(opening.len(), ALPHA);
        search.process_response(
            opening[0].request_id,
            &opening[0].contact.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 0)],
            Some(ValuePage {
                next_position: 1,
                total_available: 600,
            }),
        );
        let first = search.next_to_query();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].start_position, 0, "the descent takes the first lone slot");

        search.process_unpaged(opening[1].request_id, &opening[1].contact.node_id, vec![], vec![]);
        let second = search.next_to_query();
        assert_eq!(second.len(), 1);
        assert_eq!(
            (second[0].contact.node_id, second[0].start_position),
            (opening[0].contact.node_id, 1),
            "the waiting page takes the next one, though the shortlist still has unasked entries"
        );

        search.process_unpaged(opening[2].request_id, &opening[2].contact.node_id, vec![], vec![]);
        let third = search.next_to_query();
        assert_eq!(third.len(), 1);
        assert_eq!(
            third[0].start_position, 0,
            "with no page waiting the slot goes back to the descent"
        );
    }

    /// [`IterativeSearch::next_to_query`] with every referral in it answered at
    /// once with no contacts, as by a node that knows nobody closer, for the
    /// tests whose subject is the value queries.
    fn next_value_queries(search: &mut IterativeSearch) -> Vec<QueryTarget> {
        loop {
            let (referrals, values): (Vec<_>, Vec<_>) =
                search.next_to_query().into_iter().partition(|q| q.find_node);
            if referrals.is_empty() {
                return values;
            }
            for query in referrals {
                search.process_unpaged(query.request_id, &query.contact.node_id, vec![], vec![]);
            }
            if !values.is_empty() {
                return values;
            }
        }
    }

    /// Answer every query `search` sends with `answer`, until it has nothing
    /// left to send. Returns how many value queries were answered; a referral
    /// is answered with no contacts, as by a node that knows nobody closer.
    fn drive_value_search(
        search: &mut IterativeSearch,
        mut answer: impl FnMut(&EmberNodeId, u16) -> (Vec<Vec<u8>>, Option<ValuePage>),
    ) -> usize {
        let mut answered = 0usize;
        loop {
            let batch = search.next_to_query();
            if batch.is_empty() {
                break;
            }
            for query in batch {
                if query.find_node {
                    search.process_unpaged(query.request_id, &query.contact.node_id, vec![], vec![]);
                    continue;
                }
                answered += 1;
                assert!(answered < 2_000, "the search must terminate");
                let (records, page) = answer(&query.contact.node_id, query.start_position);
                search.process_response(
                    query.request_id,
                    &query.contact.node_id,
                    vec![],
                    records,
                    page,
                );
            }
        }
        answered
    }

    /// An honest storer's page at `start`: [`RECORDS_PER_UNFRAGMENTED_PAGE`] of
    /// its `total` distinct files, numbered from `base`.
    fn storer_page(base: u16, total: u16, start: u16) -> (Vec<Vec<u8>>, Option<ValuePage>) {
        let end = (start + RECORDS_PER_UNFRAGMENTED_PAGE as u16).min(total);
        let records = (start..end)
            .map(|i| signed_value_blob("ubuntu", base + i))
            .collect();
        (
            records,
            Some(ValuePage {
                next_position: end,
                total_available: total,
            }),
        )
    }

    /// Replicas paging side by side each hold the others to the quarter share,
    /// so each reached it while another still owed a page — and was dropped,
    /// since nothing ever re-queued it. The last one standing got the upper
    /// tier; the rest were gone, and the walk ended short of a budget the
    /// replicas together held more than enough for.
    #[test]
    fn replicas_cut_off_by_the_share_resume_once_the_others_finish() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let bases: HashMap<EmberNodeId, u16> = [(0xF0, 0u16), (0xE0, 1000), (0xD0, 2000)]
            .into_iter()
            .map(|(byte, base)| {
                rt.add_contact(make_contact(byte));
                (make_id(byte), base)
            })
            .collect();

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        // Each holds more than its share and less than the budget, so no one
        // node can finish the search alone.
        const HELD: u16 = 120;
        drive_value_search(search, |node, start| storer_page(bases[node], HELD, start));

        assert_eq!(
            search.budget_spent.len(),
            MAX_SEARCH_RESULTS,
            "three storers holding {} files between them must fill the budget",
            HELD as usize * bases.len()
        );
        assert!(search.poll_complete());
    }

    /// The attack on the same rule: a peer answering nothing but a page claim
    /// held every other node to the share for its whole page allowance, and the
    /// honest storer it cut off never came back.
    #[test]
    fn an_empty_page_claim_does_not_hold_other_nodes_to_the_share() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let storer = make_contact(0xF0);
        let claimer = make_contact(0xE0);
        rt.add_contact(storer.clone());
        rt.add_contact(claimer.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let mut claimer_queries = 0usize;
        drive_value_search(search, |node, start| {
            if *node == claimer.node_id {
                claimer_queries += 1;
                (
                    vec![],
                    Some(ValuePage {
                        next_position: start + 1,
                        total_available: 600,
                    }),
                )
            } else {
                storer_page(0, MAX_SEARCH_RESULTS as u16, start)
            }
        });

        assert_eq!(
            search.budget_spent.len(),
            MAX_SEARCH_RESULTS,
            "the lone storer must be able to fill the budget"
        );
        assert!(
            claimer_queries <= MAX_PAGES_PER_NODE as usize + 1,
            "the claimer is still held to the base page ceiling, and got {claimer_queries} queries"
        );
        assert!(search.poll_complete());
    }

    /// A peer that does deliver — one real record a page — still holds the
    /// others to the share while it pages, which is the rule working. What it
    /// may not do is make that permanent: the storer it cut off is parked and
    /// picks up where it stopped once the peer runs out of pages.
    #[test]
    fn a_storer_parked_behind_a_delivering_pager_resumes_after_it() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let storer = make_contact(0xF0);
        let dripper = make_contact(0xE0);
        rt.add_contact(storer.clone());
        rt.add_contact(dripper.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();

        let mut dripper_queries = 0usize;
        drive_value_search(search, |node, start| {
            if *node == dripper.node_id {
                dripper_queries += 1;
                (
                    vec![signed_value_blob("ubuntu", 5000 + start)],
                    Some(ValuePage {
                        next_position: start + 1,
                        total_available: 600,
                    }),
                )
            } else {
                storer_page(0, MAX_SEARCH_RESULTS as u16, start)
            }
        });

        let from_storer = search
            .results
            .iter()
            .filter(|r| r.from_node == storer.node_id)
            .count();
        assert!(
            from_storer > MAX_RESULTS_PER_NODE,
            "the storer stopped at {from_storer}, its share, and never resumed"
        );
        assert_eq!(search.budget_spent.len(), MAX_SEARCH_RESULTS);
        assert_eq!(
            dripper_queries,
            MAX_PAGES_PER_NODE as usize + 1,
            "the dripper never earns the upper page tier"
        );
        assert!(
            search.offered_by(&storer.node_id) <= MAX_SEARCH_RESULTS,
            "the per-node hard limit still holds"
        );
        assert!(search.poll_complete());
    }

    /// A page already taken out of `page_queue` and sitting in
    /// `pending_requests` used to be trimmed off as a Responded unverified
    /// entry. `next_to_query` then dropped the rest of that node's records.
    #[test]
    fn an_in_flight_page_survives_shortlist_trim() {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let pager = make_lead(0xF0);
        let helper = make_lead(0xE0);
        rt.add_contact(pager.clone());
        rt.add_contact(helper.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let batch = search.next_to_query();
        let pager_req = batch
            .iter()
            .find(|q| q.contact.node_id == pager.node_id)
            .map(|q| q.request_id)
            .expect("pager is queried");
        let helper_req = batch
            .iter()
            .find(|q| q.contact.node_id == helper.node_id)
            .map(|q| q.request_id)
            .expect("helper is queried");

        search.process_response(
            pager_req,
            &pager.node_id,
            vec![],
            vec![signed_value_blob("ubuntu", 0)],
            Some(ValuePage {
                next_position: 1,
                total_available: 40,
            }),
        );

        let closer: Vec<EmberContact> = (1..=(K_BUCKET_SIZE as u8 + 4)).map(make_lead).collect();
        search.process_unpaged(helper_req, &helper.node_id, closer, vec![]);

        let page = search.next_to_query();
        assert!(
            page.iter().any(|q| {
                q.contact.node_id == pager.node_id && q.start_position == 1
            }),
            "the page must be dispatched, not dropped, after closer leads fill the shortlist"
        );

        let even_closer: Vec<EmberContact> = (0x10..=0x10 + K_BUCKET_SIZE as u8)
            .map(make_lead)
            .collect();
        // A closer lead we have not asked yet is Pending; pick one off the
        // shortlist by asking it through the normal path so its answer can
        // trim. If ALPHA already filled with pages, drain by marking nothing
        // — the keep-set must still hold the pager while the page is in flight.
        assert!(
            search
                .shortlist
                .iter()
                .any(|e| e.contact.node_id == pager.node_id),
            "an in-flight page's node must stay on the shortlist through the k-trim"
        );
        let _ = even_closer;
    }

    /// After the opening batch, a timeout that empties `queried` must not
    /// re-apply the seed-class preference. Retries walk XOR order so a closer
    /// mute lead is asked before a far verified seed.
    #[test]
    fn retries_walk_xor_order_not_the_seed_preference() {
        let target = make_id(0x01);
        let mut rt = RoutingTable::new(make_id(0x00), false);
        let far = make_contact(0xF0);
        let close = make_lead(0x02);
        rt.add_contact(far.clone());
        rt.add_contact(close.clone());

        let mut sm = SearchManager::new();
        let sid = sm.start_find_node(target, &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let first = search.query_pairs();
        assert_eq!(
            first[0].0.node_id, far.node_id,
            "the opening batch still prefers a verified seed"
        );
        for (_, req) in &first {
            search.mark_failed_with(*req, QueryFailure::TimedOut);
        }

        let retry = search.query_pairs();
        assert_eq!(
            retry[0].0.node_id, close.node_id,
            "after the first dispatch, retries walk XOR order, not seed class"
        );
    }

    /// A signed source record filed under `key` — the record type a keyword
    /// search never asked for, at the key it walks.
    fn source_record_under(file_hash: [u8; 16], filler: u8) -> Vec<u8> {
        let sk = SigningKey::from_bytes(&[filler; 32]);
        let rec = SignedRecord::source(
            file_hash,
            [0u8; 32],
            100,
            "file.iso",
            super::super::publish::SourceContact {
                ip: Ipv4Addr::new(81, 2, 3, filler),
                tcp_port: 4662,
                ..Default::default()
            },
            &sk,
        );
        let mut blob = rec.data.clone();
        blob.extend_from_slice(&rec.signature);
        blob
    }

    /// Only keyword records answer a keyword search, so anything else under
    /// its key buys none of its budget, and earns no page and no referral. The
    /// other value lookups still take every record type.
    #[test]
    fn a_keyword_search_takes_no_other_record_type() {
        let file_hash = [0x33u8; 16];
        let target = EmberNodeId(super::super::publish::source_key(&file_hash));
        let rt = table_with_contacts(make_id(0x00), 2);
        let records: Vec<Vec<u8>> = (1..=10).map(|i| source_record_under(file_hash, i)).collect();
        for keyword_lookup in [true, false] {
            let mut sm = SearchManager::new();
            let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
            let search = sm.get_mut(sid).unwrap();
            if keyword_lookup {
                search.mark_keyword_lookup();
            }
            let batch = search.query_pairs();
            let (contact, req) = &batch[0];
            let page = Some(ValuePage {
                next_position: 10,
                total_available: 40,
            });
            search.process_response(*req, &contact.node_id, vec![], records.clone(), page);
            if keyword_lookup {
                assert!(search.results.is_empty());
                assert!(search.budget_spent.is_empty(), "nothing charged to the budget");
                assert!(search.page_queue.is_empty() && search.parked_pages.is_empty(), "no page");
                assert!(search.referral_queue.is_empty(), "no referral");
            } else {
                assert_eq!(search.results.len(), records.len());
                assert_eq!(search.page_queue.len(), 1);
                assert_eq!(search.referral_queue.len(), 1);
            }
        }
    }

    /// A contact `distance` (in its first byte) from `target`.
    fn at_distance(target: EmberNodeId, distance: u8, verified: bool) -> EmberContact {
        let mut contact = if verified {
            make_contact(distance)
        } else {
            make_lead(distance)
        };
        contact.node_id = EmberNodeId(std::array::from_fn(|i| {
            target.0[i] ^ if i == 0 { distance } else { 0 }
        }));
        contact
    }

    /// Answer a keyword-key walk until it ends, the first answer naming four
    /// leads closer than every seed, which pushes four verified seeds past rank
    /// k where the trim keeps them, and the `record_at`th answer carrying a new
    /// record. Each answer is made with the quiet time reading `quiet_since`.
    /// Returns how many queries were answered.
    fn walk_past_the_neighbourhood(walk: Walk, quiet_since: Instant, record_at: Option<usize>) -> usize {
        let target = keyword_target("ubuntu");
        let mut rt = RoutingTable::new(make_id(0x00), false);
        for distance in 0x40..0x40 + K_BUCKET_SIZE as u8 {
            rt.add_contact(at_distance(target, distance, true));
        }
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        match walk {
            Walk::Keyword => search.mark_keyword_lookup(),
            Walk::Raw(lookup) => search.mark_raw_lookup(lookup),
        }
        let mut leads: Vec<EmberContact> = (2..6).map(|d| at_distance(target, d, false)).collect();
        let mut asked = 0usize;
        while !search.complete {
            let batch = search.query_pairs();
            if batch.is_empty() {
                break;
            }
            for (contact, req) in batch {
                asked += 1;
                search.last_new_record = quiet_since;
                let records = if record_at == Some(asked) {
                    vec![signed_value_blob("ubuntu", 1)]
                } else {
                    vec![]
                };
                search.process_unpaged(req, &contact.node_id, std::mem::take(&mut leads), records);
            }
        }
        assert!(search.poll_complete());
        asked
    }

    #[derive(Clone, Copy)]
    enum Walk {
        Keyword,
        Raw(RawLookup),
    }

    /// Records live on the k nodes closest to their key. Once those have
    /// answered and nothing new has come in for a while, a keyword walk, and
    /// a source or presence lookup marked settling, ends instead of asking the
    /// farther seeds the trim keeps. A record taken restarts the quiet time, as
    /// does any answer arriving while it is short; other value lookups always
    /// exhaust.
    #[test]
    fn a_keyword_walk_ends_once_its_neighbourhood_has_answered_and_gone_quiet() {
        let every_entry = K_BUCKET_SIZE + 4;
        let quiet = Instant::now()
            .checked_sub(std::time::Duration::from_secs(KEYWORD_SETTLE_SECS + 1))
            .expect("the clock reaches back that far");
        for walk in [Walk::Keyword, Walk::Raw(RawLookup::Settling), Walk::Raw(RawLookup::Index)] {
            let settled = walk_past_the_neighbourhood(walk, quiet, None);
            assert_eq!(settled, K_BUCKET_SIZE, "the k closest, and no farther");

            // A record from the last of the k closest restarts the quiet time, so
            // the walk goes on to the farther seeds rather than ending on it.
            let restarted = walk_past_the_neighbourhood(walk, quiet, Some(K_BUCKET_SIZE));
            assert!(restarted > settled, "asked {restarted}");

            assert_eq!(walk_past_the_neighbourhood(walk, Instant::now(), None), every_entry);
        }
        assert_eq!(walk_past_the_neighbourhood(Walk::Raw(RawLookup::Exhaustive), quiet, None), every_entry);
    }

    /// The nodes a search reports having asked never drop: not when a node is
    /// put back to be asked again, nor when a walk feeding it hands over.
    #[test]
    fn nodes_asked_never_drops() {
        let rt = table_with_contacts(make_id(0x00), 3);
        let mut sm = SearchManager::new();
        let main = sm.start_find_value(make_id(0x01), vec![], &rt).expect("slot");
        let fed = sm.start_find_value(make_id(0x02), vec![], &rt).expect("slot");
        let first = sm.get_mut(main).unwrap().query_pairs();
        sm.get_mut(fed).unwrap().query_pairs();
        assert_eq!(sm.get(main).unwrap().queried_count(), 3);

        sm.get_mut(main).unwrap().mark_failed_with(first[0].1, QueryFailure::TimedOut);
        assert_eq!(sm.get(main).unwrap().queried_count(), 3, "a node to be asked again");

        let walk = sm.remove(fed).unwrap();
        let before = sm.get(main).unwrap().queried_count() + walk.queried_count();
        sm.get_mut(main).unwrap().absorb_walk(walk);
        assert_eq!(sm.get(main).unwrap().queried_count(), before);
    }

    /// Extra walks of a running keyword search leave the last slots of the
    /// pool for the next search the user starts.
    #[test]
    fn extra_walks_leave_the_last_slots_for_a_new_search() {
        let rt = RoutingTable::new(make_id(0x00), false);
        let mut sm = SearchManager::new();
        for i in 0..MAX_FEEDING_SEARCHES {
            let id = sm.start_find_value(make_id(i as u8), vec![], &rt);
            assert!(id.is_some());
        }
        assert!(sm.start_feeding_find_value(make_id(0xF0), vec![], &rt).is_none());
        assert!(sm.start_find_value(make_id(0xF1), vec![], &rt).is_some());
    }

    /// Automatic lookups filling their share do not crowd out one the user
    /// waits on.
    #[test]
    fn a_full_background_share_leaves_room_for_what_the_user_asked() {
        let rt = RoutingTable::new(make_id(0x00), false);
        let mut sm = SearchManager::new();
        for i in 0..MAX_BACKGROUND_SEARCHES {
            assert!(sm.start_background_find_value(make_id(i as u8), vec![], &rt).is_some());
        }
        assert!(sm.start_background_find_value(make_id(0xF0), vec![], &rt).is_none());
        assert!(sm.start_feeding_find_value(make_id(0xF1), vec![], &rt).is_some());
    }

    /// A walk whose driver gave up on a run of undialable contacts has nothing
    /// outstanding, so nothing would drive it again; one still waiting on an
    /// answer, or finished, is not stalled.
    #[test]
    fn a_walk_with_work_and_nothing_in_flight_is_stalled() {
        let rt = table_with_contacts(make_id(0x00), K_BUCKET_SIZE as u8);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(make_id(0x01), vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        assert!(search.stalled(), "never driven");

        let batch = search.query_pairs();
        assert!(!search.stalled(), "waiting on answers");
        for (_, req) in batch {
            search.mark_failed_with(req, QueryFailure::NotSent);
        }
        assert!(search.stalled(), "the rest of the shortlist was never tried");

        walk_until_done(search);
        assert!(search.complete);
        assert!(!search.stalled());
    }

    /// `make_contact(id_byte)` moved into the /24 `80.9.9.0`.
    fn on_one_host(id_byte: u8) -> EmberContact {
        EmberContact {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(80, 9, 9, id_byte)), 4662),
            ..make_contact(id_byte)
        }
    }

    /// Answer every query `answer` has an answer for, and leave the rest in
    /// flight, until the walk has nothing more to send.
    fn answer_some(search: &mut IterativeSearch, mut answer: impl FnMut(&EmberNodeId) -> Option<Vec<Vec<u8>>>) {
        loop {
            let batch = search.query_pairs();
            if batch.is_empty() {
                break;
            }
            for (contact, req_id) in batch {
                if let Some(records) = answer(&contact.node_id) {
                    search.process_unpaged(req_id, &contact.node_id, vec![], records);
                }
            }
        }
    }

    /// Four keypairs answering from one /24 share one offer allowance: they
    /// cannot fill the result budget and end the walk as four hosts could.
    #[test]
    fn keypairs_on_one_host_share_one_offer_allowance() {
        let target = keyword_target("ubuntu");
        let sybils: Vec<EmberContact> = (0xF0..0xF4).map(on_one_host).collect();
        let honest = make_contact(0xE0);
        let seeds: Vec<EmberContact> = sybils.iter().cloned().chain([honest.clone()]).collect();
        let mut search = IterativeSearch::new(1, SearchType::FindValue, target, vec![], seeds);

        answer_some(&mut search, |node| {
            let at = sybils.iter().position(|s| s.node_id == *node)? as u16;
            Some((0..100).map(|i| signed_value_blob("ubuntu", at * 100 + i)).collect())
        });

        assert_eq!(search.results.len(), MAX_RESULTS_PER_NODE, "one host's share, however many keys");
        assert_eq!(search.offered_by(&sybils[3].node_id), MAX_RESULTS_PER_NODE);
        assert!(!search.complete, "the honest node is still owed its answer");
    }

    /// The same keypairs get one publisher share for a file between them, so
    /// they cannot mint a popular row's availability one share per key.
    #[test]
    fn keypairs_on_one_host_share_one_publisher_share() {
        let target = keyword_target("ubuntu");
        let sybils: Vec<EmberContact> = (0xF0..0xF3).map(on_one_host).collect();
        let elsewhere = make_contact(0xE0);
        let seeds: Vec<EmberContact> = sybils.iter().cloned().chain([elsewhere.clone()]).collect();
        let mut search = IterativeSearch::new(1, SearchType::FindValue, target, vec![], seeds);

        answer_some(&mut search, |node| {
            let at = sybils.iter().position(|s| s.node_id == *node)?;
            Some(
                (0..MAX_PUBLISHERS_PER_FILE_PER_NODE)
                    .map(|i| signed_value_blob_named("ubuntu", 0x10, &format!("r.{at}.{i}.iso")))
                    .collect(),
            )
        });
        assert_eq!(search.results.len(), MAX_PUBLISHERS_PER_FILE_PER_NODE);

        // A node in another /24 has a share of its own.
        let (_, req_id) = search
            .pending_requests
            .iter()
            .find(|(_, p)| p.node == elsewhere.node_id)
            .map(|(req, p)| (p.node, *req))
            .expect("still in flight");
        let own: Vec<Vec<u8>> = (0..MAX_PUBLISHERS_PER_FILE_PER_NODE)
            .map(|i| signed_value_blob_named("ubuntu", 0x10, &format!("e.{i}.iso")))
            .collect();
        search.process_unpaged(req_id, &elsewhere.node_id, vec![], own);
        assert_eq!(search.results.len(), 2 * MAX_PUBLISHERS_PER_FILE_PER_NODE);
    }

    /// A lead in a /24 of its own, closer to `target` the larger `n` is, so a
    /// chain of them is always the walk's next hop.
    fn fresh_lead(target: EmberNodeId, n: u16) -> EmberContact {
        let [hi, lo] = n.to_be_bytes();
        let [d_hi, d_lo] = (u16::MAX - n).to_be_bytes();
        let mut id = target.0;
        id[14] ^= d_hi;
        id[15] ^= d_lo;
        EmberContact {
            node_id: EmberNodeId(id),
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(82, hi, lo, 1)), 4662),
            noise_pub: [0x33; 32],
            ed25519_pub: [0x33; 32],
            last_seen: 0,
            failed_queries: 0,
        }
    }

    /// A chain of identities that each answer at once and name fresh ones
    /// would keep a value walk going until its timeout; the walk asks a
    /// bounded number of nodes and then ends.
    #[test]
    fn a_chain_of_instant_answers_cannot_walk_a_search_forever() {
        let target = keyword_target("ubuntu");
        let mut search =
            IterativeSearch::new(1, SearchType::FindValue, target, vec![], vec![make_contact(0x40)]);
        let mut minted = 0u16;
        for _ in 0..10_000 {
            let batch = search.query_pairs();
            if batch.is_empty() {
                break;
            }
            for (contact, req_id) in batch {
                let named: Vec<EmberContact> = (0..MAX_SHORTLIST_ENTRIES_PER_REFERRER)
                    .map(|_| {
                        minted += 1;
                        fresh_lead(target, minted)
                    })
                    .collect();
                search.process_unpaged(req_id, &contact.node_id, named, vec![]);
            }
        }
        assert_eq!(search.queried_count(), MAX_NODES_QUERIED_PER_SEARCH);
        assert!(search.poll_complete(), "the walk ends once its budget of nodes is spent");
        assert!(!search.stalled());
    }

    /// Responders in as many /24s as it takes, each offering its whole
    /// allowance of well-framed forgeries, cost a bounded number of signature
    /// checks, after which the walk ends.
    #[test]
    fn forgeries_from_many_hosts_cost_a_bounded_number_of_checks() {
        let target = keyword_target("ubuntu");
        let seeds: Vec<EmberContact> = (1..=K_BUCKET_SIZE as u16).map(|n| fresh_lead(target, n)).collect();
        let mut search = IterativeSearch::new(1, SearchType::FindValue, target, vec![], seeds);
        let genuine = signed_value_blob("ubuntu", 0);
        let mut forged = 0u16;
        let mut minted = K_BUCKET_SIZE as u16;
        for _ in 0..10_000 {
            let batch = search.query_pairs();
            if batch.is_empty() {
                break;
            }
            for (contact, req_id) in batch {
                let records: Vec<Vec<u8>> = (0..MAX_RESULTS_PER_NODE)
                    .map(|_| {
                        forged += 1;
                        let mut blob = genuine.clone();
                        blob[17..19].copy_from_slice(&forged.to_le_bytes());
                        blob
                    })
                    .collect();
                let named: Vec<EmberContact> = (0..2)
                    .map(|_| {
                        minted += 1;
                        fresh_lead(target, minted)
                    })
                    .collect();
                search.process_unpaged(req_id, &contact.node_id, named, records);
            }
        }
        assert!(search.complete);
        assert_eq!(search.verified_blobs, MAX_BLOBS_VERIFIED_PER_SEARCH);
        assert!(search.results.is_empty());
        assert!(search.queried_count() < MAX_NODES_QUERIED_PER_SEARCH, "the checks ran out first");
    }

    /// A keyword record for `file` and `digest` under `keyword`, by a
    /// publisher of its own.
    fn by_publisher(keyword: &str, publisher: u8, file: [u8; 16], digest: [u8; 32]) -> Vec<u8> {
        let sk = SigningKey::from_bytes(&[publisher; 32]);
        let rec = SignedRecord::keyword(keyword, file, digest, 100, "release.iso", &sk);
        let mut blob = rec.data.clone();
        blob.extend_from_slice(&rec.signature);
        blob
    }

    /// The walks feeding one search hold a responder to one share of a file's
    /// publishers between them. Its publishers already counted come again
    /// free, as an honest storer's do under a file's other keys.
    #[test]
    fn feeding_walks_do_not_give_a_responder_a_share_each() {
        const FILE: [u8; 16] = [0x21; 16];
        const DIGEST: [u8; 32] = [0x77; 32];
        let rt = table_with_contacts(make_id(0x00), 2);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(keyword_target("ubuntu"), vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        let from = |node: u8, subnet: u64, data: Vec<u8>| SearchResultRecord {
            data,
            from_node: make_id(node),
            confirmed_by: None,
            from_subnet: Some(subnet),
            confirmed_subnet: None,
            from_local_store: false,
        };
        let share = MAX_PUBLISHERS_PER_FILE_PER_NODE as u8;

        let first: Vec<_> = (1..=share).map(|p| from(0x40, 1, by_publisher("ubuntu", p, FILE, DIGEST))).collect();
        search.absorb_results(first);
        assert_eq!(search.results.len(), usize::from(share));

        // Another key of the same search, answered by another keypair on the
        // same host: its copies of the publishers counted are taken, and its
        // new publishers are not.
        let mut second: Vec<_> = (1..=share + 3)
            .map(|p| from(0x41, 1, by_publisher("linux", p, FILE, DIGEST)))
            .collect();
        // A record a second /24 also returned is not one responder's word, and
        // another host has a share of its own.
        second.push(SearchResultRecord {
            confirmed_by: Some(make_id(0x50)),
            confirmed_subnet: Some(2),
            ..from(0x41, 1, by_publisher("linux", 0xA0, FILE, DIGEST))
        });
        second.push(from(0x60, 3, by_publisher("linux", 0xB0, FILE, DIGEST)));
        search.absorb_results(second);

        assert_eq!(search.results.len(), 2 * usize::from(share) + 2);
        let publishers: HashSet<[u8; 32]> = search
            .results
            .iter()
            .filter_map(|r| publisher_key_from_record_data(&r.data))
            .collect();
        for over in share + 1..=share + 3 {
            let key = SigningKey::from_bytes(&[over; 32]).verifying_key().to_bytes();
            assert!(!publishers.contains(&key), "publisher {over} is past the host's share");
        }

        // The search's own walk goes on reading what absorbing charged.
        let (key, _) = single_word_share(&from(0x40, 1, by_publisher("ubuntu", 1, FILE, DIGEST))).unwrap();
        assert_eq!(search.publishers_taken.get(&key), Some(&MAX_PUBLISHERS_PER_FILE_PER_NODE));
    }

    /// Rows folded from walks still running hold a responder to one share
    /// across them, as absorbing does once they finish.
    #[test]
    fn walks_folded_while_running_give_a_responder_one_share() {
        const FILE: [u8; 16] = [0x22; 16];
        const DIGEST: [u8; 32] = [0x78; 32];
        let share = MAX_PUBLISHERS_PER_FILE_PER_NODE as u8;
        let record = |keyword: &str, publisher: u8| SearchResultRecord {
            data: by_publisher(keyword, publisher, FILE, DIGEST),
            from_node: make_id(0x40),
            confirmed_by: None,
            from_subnet: Some(1),
            confirmed_subnet: None,
            from_local_store: false,
        };
        let walks: Vec<SearchResultRecord> = (1..=share)
            .map(|p| record("ubuntu", p))
            .chain((1..=share + 3).map(|p| record("linux", p)))
            .collect();
        let kept = within_shares(walks.iter().map(|r| (r, ()))).count();
        assert_eq!(kept, 2 * usize::from(share), "repeats of counted publishers, and none past them");
    }

    /// A node's page of a key it holds in `order`: indexes into `held`, three
    /// records at a time.
    fn page_of(held: &[Vec<u8>], order: &[usize], start: u16) -> (Vec<Vec<u8>>, Option<ValuePage>) {
        let from = usize::from(start).min(order.len());
        let end = (from + RECORDS_PER_UNFRAGMENTED_PAGE).min(order.len());
        let records = order[from..end].iter().map(|&at| held[at].clone()).collect();
        let page = (end < order.len()).then_some(ValuePage {
            next_position: end as u16,
            total_available: order.len() as u16,
        });
        (records, page)
    }

    /// Eight storers holding one word's `total` files in nearly the same order,
    /// as replicas do, for a query that shows one in `shown` of them. Returns
    /// the files found and the value queries sent.
    fn search_eight_replicas(total: u16, shown: u16) -> (usize, usize) {
        let held: Vec<Vec<u8>> = (0..total).map(|i| signed_value_blob("ubuntu", i)).collect();
        let rt = table_with_contacts(make_id(0x00), 8);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(keyword_target("ubuntu"), vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        search.mark_keyword_lookup();
        if shown > 1 {
            search.set_record_filter(Box::new(move |blob: &[u8]| {
                u16::from_le_bytes([blob[17], blob[18]]).is_multiple_of(shown)
            }));
        }
        let queries = drive_value_search(search, |node, start| {
            let shuffle = usize::from(node.0[0] & 3);
            let order: Vec<usize> = (0..held.len()).map(|at| at ^ shuffle).collect();
            page_of(&held, &order, start)
        });
        assert!(search.poll_complete());
        (search.budget_spent.len(), queries)
    }

    /// The `n`th feed of `publisher` that belongs in the index's first shard,
    /// listed there or withdrawn, as a value blob.
    fn listing_blob(publisher: u8, n: usize, withdrawn: bool) -> Vec<u8> {
        listing_blob_aged(publisher, n, withdrawn, 0)
    }

    /// [`listing_blob`] signed `age` seconds ago.
    fn listing_blob_aged(publisher: u8, n: usize, withdrawn: bool, age: i64) -> Vec<u8> {
        use crate::network::ember::feed::{feed_index_shard, FeedHead};
        let sk = SigningKey::from_bytes(&[publisher; 32]);
        let key = sk.verifying_key().to_bytes();
        let salt = (0u32..)
            .map(|i| {
                let mut salt = [publisher; 16];
                salt[..4].copy_from_slice(&i.to_le_bytes());
                salt
            })
            .filter(|salt| feed_index_shard(&key, salt) == 0)
            .nth(n)
            .unwrap();
        let head = FeedHead {
            sequence: 1,
            list_ed2k_hash: [7; 16],
            list_size: 100,
            list_blake3: [8; 32],
            item_count: 1,
            total_size: 1,
            title: "Feed".into(),
            description: String::new(),
            deleted: false,
        };
        let rec = SignedRecord::feed_listing_record(&salt, &head, withdrawn, &sk, chrono::Utc::now().timestamp() - age).unwrap();
        [rec.data.clone(), rec.signature.to_vec()].concat()
    }

    /// Walk the first shard as `lookup` with `nodes` storers all holding
    /// `held`, in nearly the same order. Returns the search, ended.
    fn walk_shard(held: &[Vec<u8>], nodes: u8, lookup: RawLookup) -> IterativeSearch {
        let rt = table_with_contacts(make_id(0x00), nodes);
        let key = EmberNodeId(crate::network::ember::feed::feed_index_key(0));
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(key, vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        search.mark_raw_lookup(lookup);
        drive_value_search(search, |node, start| {
            let shuffle = usize::from(node.0[0] & 3);
            let mut order: Vec<usize> = (0..held.len()).collect();
            order.sort_by_key(|at| at ^ shuffle);
            page_of(held, &order, start)
        });
        assert!(search.poll_complete());
        sm.remove(sid).unwrap()
    }

    fn found_of(search: &IterativeSearch, wanted: &[Vec<u8>]) -> usize {
        wanted.iter().filter(|blob| search.results.iter().any(|r| r.data == **blob)).count()
    }

    /// Storers answer oldest first, so twenty identities that filed all a
    /// storer takes from each ended a walk of the shard before anything listed
    /// since was read. An index walk reads past them, and says it read it all
    /// only when it did: with storers holding a shard in different orders, one
    /// walk may miss a record.
    #[test]
    fn a_shard_flooded_by_a_few_identities_still_gives_its_newer_listings() {
        let mut held: Vec<Vec<u8>> = (1..=20u8)
            .flat_map(|publisher| (0..MAX_LISTINGS_TAKEN_PER_PUBLISHER).map(move |n| listing_blob(publisher, n, false)))
            .collect();
        let newer: Vec<Vec<u8>> = (0x80..0xA8u8).map(|publisher| listing_blob(publisher, 0, false)).collect();
        held.extend(newer.iter().cloned());

        let plain = walk_shard(&held, 8, RawLookup::Settling);
        assert!(found_of(&plain, &newer) < newer.len(), "the budget the flood fills");
        for nodes in [1, 2, 3, 5, 8, 20] {
            let index = walk_shard(&held, nodes, RawLookup::Index);
            let found = found_of(&index, &newer);
            assert!(found + 1 >= newer.len(), "{found} of {} from {nodes} storers", newer.len());
            assert!(!index.read_whole() || index.results.len() == held.len(), "{nodes} storers");
        }
    }

    /// One publisher's listings past what a storer would take from it are
    /// junk from a storer that made them up, and take no place of another's.
    /// Withdrawals cost nothing.
    #[test]
    fn a_publisher_is_charged_for_the_feeds_it_may_list() {
        let flood: Vec<Vec<u8>> = (0..40).map(|n| listing_blob(1, n, false)).collect();
        let withdrawn: Vec<Vec<u8>> = (0..10).map(|n| listing_blob(2, n, true)).collect();
        let other = vec![listing_blob(3, 0, false)];
        let held = [flood.clone(), withdrawn.clone(), other.clone()].concat();
        let search = walk_shard(&held, 1, RawLookup::Index);
        assert_eq!(found_of(&search, &flood), MAX_LISTINGS_TAKEN_PER_PUBLISHER);
        assert_eq!((found_of(&search, &withdrawn), found_of(&search, &other)), (10, 1));
        assert_eq!(search.budget_spent.len(), MAX_LISTINGS_CHARGED_PER_PUBLISHER + 1);
    }

    /// What a walk did not find is only gone once it holds as many records as
    /// two storers say there are. One claim alone does not hold it back.
    #[test]
    fn a_shard_is_read_whole_when_it_holds_what_its_storers_claim() {
        // The same where a storer's whole list fits one answer, and it gives no total.
        for count in [9u8, 3] {
            let held: Vec<Vec<u8>> = (1..=count).map(|publisher| listing_blob(publisher, 0, false)).collect();
            assert!(walk_shard(&held, 1, RawLookup::Index).read_whole(), "one storer of {count}");
            let mut search = walk_shard(&held, 4, RawLookup::Index);
            assert!(search.read_whole(), "{count}");
            search.claimed_totals.insert(Responder::Subnet(1), 900);
            assert!(search.read_whole(), "one storer's word, of {count}");
            search.claimed_totals.insert(Responder::Subnet(2), 400);
            assert!(!search.read_whole(), "two storers hold more than was read, of {count}");
        }
        assert!(walk_shard(&[], 4, RawLookup::Index).read_whole(), "nothing filed there");
    }

    /// Older copies of listings held already, or listings one storer makes up,
    /// do not stand in for the ones a walk did not read.
    #[test]
    fn copies_and_made_up_listings_do_not_make_a_shard_read_whole() {
        let held: Vec<Vec<u8>> = (1..=9u8).map(|publisher| listing_blob(publisher, 0, false)).collect();
        let mut search = walk_shard(&held, 4, RawLookup::Index);
        for claimed in [1, 2] {
            search.claimed_totals.insert(Responder::Subnet(claimed), 12);
        }
        let digest = |blob: &[u8]| *blake3::hash(blob).as_bytes();
        for publisher in 1..=5u8 {
            let older = listing_blob_aged(publisher, 0, false, 3_600);
            search.charge_budget(&older, &digest(&older));
        }
        assert!(!search.holds_what_is_claimed(), "nine listings, however many copies");
        for publisher in 0x20..0x25u8 {
            let made_up = listing_blob(publisher, 0, false);
            search.charge_budget(&made_up, &digest(&made_up));
        }
        assert!(search.holds_what_is_claimed());
        assert!(!search.read_whole(), "positions nobody read");
    }

    /// Looking for one publisher's listing in a shard does not read the whole
    /// of it from every storer, and nor do claims nothing can meet.
    #[test]
    fn a_shard_is_not_read_over_and_over() {
        let held: Vec<Vec<u8>> = (1..=200u8).map(|publisher| listing_blob(publisher, 0, false)).collect();
        let wanted = SigningKey::from_bytes(&[150; 32]).verifying_key().to_bytes();
        let walk = |filter: bool, claimed: u16| {
            let rt = table_with_contacts(make_id(0x00), 16);
            let key = EmberNodeId(crate::network::ember::feed::feed_index_key(0));
            let mut sm = SearchManager::new();
            let sid = sm.start_find_value(key, vec![], &rt).expect("slot");
            let search = sm.get_mut(sid).unwrap();
            search.mark_raw_lookup(RawLookup::Index);
            if filter {
                search.set_record_filter(published_by(wanted));
            }
            let order: Vec<usize> = (0..held.len()).collect();
            let queries = drive_value_search(search, |node, start| {
                let (records, mut page) = page_of(&held, &order, start);
                if let Some(page) = page.as_mut().filter(|_| node.0[0] & 7 == 1) {
                    page.total_available = page.total_available.max(claimed);
                }
                (records, page)
            });
            let found = search.results.iter().any(|r| r.data == held[149]);
            (queries, found)
        };
        let every_page = 16 * held.len() / RECORDS_PER_UNFRAGMENTED_PAGE;
        for (filter, claimed) in [(true, 0), (false, 0), (false, 1_000)] {
            let (queries, found) = walk(filter, claimed);
            assert!(found, "filter {filter}, claimed {claimed}");
            assert!(queries < every_page / 2, "{queries} of {every_page}, filter {filter}, claimed {claimed}");
        }
    }

    /// Replicas of a popular word hold it in much the same order, so paging each
    /// from the front read the same first records from all of them and ended
    /// there. Read in different places, they fill the budget, in fewer queries.
    #[test]
    fn replicas_of_a_popular_word_are_read_in_different_places() {
        let (files, queries) = search_eight_replicas(400, 1);
        assert_eq!(files, MAX_SEARCH_RESULTS);
        assert!(queries < 160, "{queries} queries for {files} files");
    }

    /// A key small enough for one node to hand over is still found whole, and
    /// its other replicas are not each paged to the end for it.
    #[test]
    fn a_small_key_is_found_whole_without_paging_every_replica() {
        let (files, queries) = search_eight_replicas(60, 1);
        assert_eq!(files, 60);
        assert!(queries < 110, "{queries} queries, where paging all eight takes 160");
    }

    /// The same for a query that shows few of the records: the parts of the key
    /// read are read, whatever the query made of what was in them.
    #[test]
    fn a_key_read_for_a_narrower_query_is_not_read_eight_times() {
        let (files, queries) = search_eight_replicas(60, 10);
        assert_eq!(files, 6);
        assert!(queries < 110, "{queries} queries, where paging all eight takes 160");
    }

    /// The only holder of a key is paged to its end for a query that shows few
    /// of its records: one with a word too short to be hashed, and one of
    /// several words on a storer that does not lead with the matches.
    #[test]
    fn a_lone_holder_is_paged_past_the_records_a_query_leaves_out() {
        for (extras, every) in [(vec![], 10), (vec![keyword_hash("server")], RECORDS_PER_UNFRAGMENTED_PAGE)] {
            let held: Vec<Vec<u8>> = (0..240usize)
                .map(|i| {
                    let name = if i % every == 0 { "ubuntu server 11.iso" } else { "ubuntu desktop 10.iso" };
                    signed_value_blob_named("ubuntu", i as u16, name)
                })
                .collect();
            let order: Vec<usize> = (0..held.len()).collect();
            let seeds = vec![make_contact(0xF0)];
            let mut search = IterativeSearch::new(1, SearchType::FindValue, keyword_target("ubuntu"), extras, seeds);
            search.mark_keyword_lookup();
            search.set_record_filter(Box::new(|blob: &[u8]| {
                super::super::publish::name_bytes_from_record_data(blob).is_some_and(|name| name.ends_with(b"11.iso"))
            }));
            drive_value_search(&mut search, |_, start| page_of(&held, &order, start));
            assert_eq!(search.results.len(), held.len() / every, "one in {every} shown");
            assert_eq!(search.budget_spent.len(), search.results.len(), "only those are charged for");
            assert_eq!(search.verified_blobs, held.len(), "each record is checked once");
            assert!(search.poll_complete());
        }
    }

    /// A record left out of a search earns its node pages only if it is real,
    /// and however many there are they leave the search the checks it needs.
    #[test]
    fn forged_records_a_search_leaves_out_earn_nothing_and_are_bounded() {
        let target = keyword_target("ubuntu");
        let wanted = |blob: &[u8]| {
            super::super::publish::name_bytes_from_record_data(blob).is_some_and(|name| name == b"wanted ubuntu.iso")
        };
        let mut search =
            IterativeSearch::new(1, SearchType::FindValue, target, vec![], vec![make_contact(0xF0)]);
        search.mark_keyword_lookup();
        search.set_record_filter(Box::new(wanted));
        let mut filler = 0u16;
        let pages = drive_value_search(&mut search, |_, start| {
            let forged = (0..MIN_RECORDS_PER_PAGE_TO_CONTINUE)
                .map(|_| {
                    filler += 1;
                    forged_value_blob("ubuntu", filler)
                })
                .collect();
            (forged, Some(ValuePage { next_position: start + 2, total_available: 60_000 }))
        });
        assert_eq!(pages, usize::from(MAX_PAGES_PER_NODE) + 1);

        // Ten hosts, each with more of them than one may have checked.
        let seeds: Vec<EmberContact> = (1..=10).map(|n| fresh_lead(target, n)).collect();
        let mut search = IterativeSearch::new(1, SearchType::FindValue, target, vec![], seeds);
        search.mark_keyword_lookup();
        search.set_record_filter(Box::new(wanted));
        let unwanted = signed_value_blob("ubuntu", 0);
        let real = signed_value_blob_named("ubuntu", 1, "wanted ubuntu.iso");
        let mut forged = 0u16;
        let mut answered = 0usize;
        drive_value_search(&mut search, |_, _| {
            let mut records: Vec<Vec<u8>> = (0..=MAX_UNSHOWN_VERIFIED_PER_NODE)
                .map(|_| {
                    forged += 1;
                    let mut blob = unwanted.clone();
                    blob[17..19].copy_from_slice(&forged.to_le_bytes());
                    blob
                })
                .collect();
            answered += 1;
            if answered == 10 {
                records.push(real.clone());
            }
            (records, None)
        });
        assert_eq!(search.unshown.len(), MAX_UNSHOWN_VERIFIED_PER_SEARCH);
        assert!(search.unshown_verified.values().all(|&n| n <= MAX_UNSHOWN_VERIFIED_PER_NODE));
        assert_eq!(search.results.len(), 1, "a record it does show is still checked and taken");
    }

    /// Anybody may file under a room's claim key, so four storers each full of
    /// somebody's throwaway records ended the walk before the one that also
    /// holds the nominee's had served it. Asked for by publisher it is found,
    /// and junk in our own store takes none of the places kept for it.
    #[test]
    fn one_publishers_record_is_found_past_other_peoples_junk() {
        const EACH: u16 = 100;
        let nominee = SigningKey::from_bytes(&[9u8; 32]);
        let wanted = {
            let rec = SignedRecord::keyword("ubuntu", [0xEE; 16], [0u8; 32], 100, "claim", &nominee);
            let mut blob = rec.data.clone();
            blob.extend_from_slice(&rec.signature);
            blob
        };
        let target = keyword_target("ubuntu");
        let found = |by_publisher: bool| {
            let mut rt = RoutingTable::new(make_id(0x00), false);
            let bases: HashMap<EmberNodeId, u16> = [(0xF0, 0u16), (0xE0, 1000), (0xD0, 2000), (0xC0, 3000)]
                .into_iter()
                .map(|(byte, base)| {
                    rt.add_contact(make_contact(byte));
                    (make_id(byte), base)
                })
                .collect();
            let mut sm = SearchManager::new();
            let sid = sm.start_find_value(target, vec![], &rt).expect("slot");
            if by_publisher {
                sm.get_mut(sid).unwrap().set_record_filter(published_by(nominee.verifying_key().to_bytes()));
            }
            let own: Vec<Vec<u8>> = (0..MAX_LOCAL_SEED_RESULTS as u16)
                .map(|i| signed_value_blob("ubuntu", 9000 + i))
                .collect();
            let seeded = sm.seed_local_results(sid, make_id(0x00), own);
            assert_eq!(seeded, if by_publisher { 0 } else { MAX_LOCAL_SEED_RESULTS });
            let search = sm.get_mut(sid).unwrap();
            drive_value_search(search, |node, start| {
                let base = bases[node];
                let mut held: Vec<Vec<u8>> =
                    (0..EACH).map(|i| signed_value_blob("ubuntu", base + i)).collect();
                if base == 3000 {
                    held.push(wanted.clone());
                }
                let order: Vec<usize> = (0..held.len()).collect();
                page_of(&held, &order, start)
            });
            assert!(search.poll_complete());
            search.results.iter().any(|r| r.data == wanted)
        };
        assert!(!found(false), "the junk fills an unfiltered walk, or this proves nothing");
        assert!(found(true));
    }

    /// Two hosts that answer first, each with one record of their own a page
    /// and a claim to have served nine hundred, take both in-order seats. The
    /// others still read every record between them, and the claims buy no more
    /// pages than before.
    #[test]
    fn a_claimed_page_does_not_hide_a_key_from_its_other_holders() {
        let held: Vec<Vec<u8>> = (0..48).map(|i| signed_value_blob("ubuntu", i)).collect();
        let order: Vec<usize> = (0..held.len()).collect();
        let rt = table_with_contacts(make_id(0x00), 6);
        let mut sm = SearchManager::new();
        let sid = sm.start_find_value(keyword_target("ubuntu"), vec![], &rt).expect("slot");
        let search = sm.get_mut(sid).unwrap();
        search.mark_keyword_lookup();
        let liars: Vec<EmberNodeId> = search.shortlist.iter().take(2).map(|e| e.contact.node_id).collect();
        let mut minted = 0u16;
        let mut asked: HashMap<EmberNodeId, usize> = HashMap::new();
        drive_value_search(search, |node, start| {
            *asked.entry(*node).or_insert(0) += 1;
            if !liars.contains(node) {
                return page_of(&held, &order, start);
            }
            minted += 1;
            let page = ValuePage {
                next_position: start.saturating_add(900),
                total_available: 60_000,
            };
            (vec![signed_value_blob("ubuntu", 5_000 + minted)], Some(page))
        });
        assert!(held.iter().all(|blob| search.results.iter().any(|r| r.data == *blob)), "every record is found");
        for liar in &liars {
            assert!(asked[liar] <= usize::from(MAX_PAGES_PER_NODE) + 1);
        }
    }

    /// Page one node through `names`, files it holds under `ubuntu`, for the
    /// query `ubuntu server -beta`, and return the pages asked for and the
    /// records taken. `whole` is false for a node that was sent the walked key
    /// alone.
    fn page_for_ubuntu_server(names: &[&str], whole: bool) -> (usize, usize) {
        let shown = |name: &str| name.contains("server") && !name.contains("beta");
        let seeds = vec![make_contact(0xF0)];
        let extras = vec![keyword_hash("server")];
        let mut search = IterativeSearch::new(1, SearchType::FindValue, keyword_target("ubuntu"), extras, seeds);
        search.mark_keyword_lookup();
        search.set_record_filter(Box::new(move |blob: &[u8]| {
            super::super::publish::name_bytes_from_record_data(blob)
                .is_some_and(|name| shown(&String::from_utf8_lossy(name)))
        }));
        let mut pages = 0usize;
        loop {
            let batch = next_value_queries(&mut search);
            let Some(query) = batch.first() else {
                break;
            };
            pages += 1;
            assert!(pages < 100, "paging must terminate");
            if !whole {
                search.broad_nodes.insert(query.contact.node_id);
            }
            let start = usize::from(query.start_position);
            let end = (start + RECORDS_PER_UNFRAGMENTED_PAGE).min(names.len());
            let served = &names[start..end];
            let records = served
                .iter()
                .enumerate()
                .map(|(at, name)| signed_value_blob_named("ubuntu", (start + at) as u16, name))
                .collect();
            let page = (end < names.len()).then_some(ValuePage {
                next_position: end as u16,
                total_available: names.len() as u16,
            });
            let quiet_since = search.last_new_record;
            search.process_response(query.request_id, &query.contact.node_id, vec![], records, page);
            if !served.iter().any(|name| shown(name)) {
                assert_eq!(search.last_new_record, quiet_since, "a page with no match is not news");
            }
        }
        assert_eq!(search.results.len(), search.budget_spent.len());
        (pages, search.budget_spent.len())
    }

    /// A storer leads with the records that carry a query's other words, so a
    /// node is asked for nothing more two pages past the last of them, and what
    /// was past it cost the search nothing.
    #[test]
    fn a_search_of_several_words_stops_paging_past_its_matches() {
        let mut names = vec!["ubuntu server a.iso", "ubuntu server b.iso"];
        names.resize(60, "ubuntu desktop.iso");
        assert_eq!(page_for_ubuntu_server(&names, true), (3, 2));
        assert_eq!(
            page_for_ubuntu_server(&names, false),
            (20, 2),
            "a node never sent the other words does not lead with them"
        );
    }

    /// One page without a match is not the end of them on a storer that does
    /// not order its answer, and a record with every word that the query leaves
    /// out for another reason says nothing about where the matches end.
    #[test]
    fn one_page_without_a_match_does_not_end_the_paging() {
        let other = "ubuntu desktop.iso";
        let mixed = [
            other, other, other,
            other, other, "ubuntu server a.iso",
            other, other, other,
            other, other, "ubuntu server b.iso",
        ];
        assert_eq!(page_for_ubuntu_server(&mixed, true), (4, 2));

        let mut excluded = vec!["ubuntu server beta.iso"; 9];
        excluded.push("ubuntu server.iso");
        assert_eq!(page_for_ubuntu_server(&excluded, true), (4, 1));
    }

    /// A key a storer reports as full earns a search one walk on its next word.
    /// A storer sent the search's limits counts only what is inside them, so
    /// far fewer are taken for a full key; one sent the key alone counts all.
    #[test]
    fn a_full_key_asks_for_the_next_word_once() {
        let videos = super::super::messages::ValueConstraints {
            file_type: Some("Video".to_string()),
            ..Default::default()
        };
        for (limits, sent, total, full) in [
            (None, true, FULL_KEY_RECORDS - 1, false),
            (None, true, FULL_KEY_RECORDS, true),
            (Some(&videos), true, FULL_KEY_RECORDS_FILTERED - 1, false),
            (Some(&videos), true, FULL_KEY_RECORDS_FILTERED, true),
            (Some(&videos), false, FULL_KEY_RECORDS - 1, false),
        ] {
            let seeds = vec![make_contact(0xF0)];
            let mut search =
                IterativeSearch::new(1, SearchType::FindValue, keyword_target("ubuntu"), vec![], seeds);
            search.mark_keyword_lookup();
            if let Some(limits) = limits {
                search.set_value_constraints(limits.clone());
            }
            assert!(!search.takes_second_word(), "nothing has answered");
            let query = search.next_to_query().remove(0);
            if !sent {
                search.broad_nodes.insert(query.contact.node_id);
            }
            search.process_response(
                query.request_id,
                &query.contact.node_id,
                vec![],
                vec![signed_value_blob("ubuntu", 1)],
                Some(ValuePage {
                    next_position: 1,
                    total_available: total,
                }),
            );
            assert_eq!(search.takes_second_word(), full, "{total} records");
            assert!(!search.takes_second_word(), "asked once");
        }
    }

    /// A query that stalls is sent again while it is still pending, and that is
    /// its second attempt: the fixed deadline then ends it, where a retry only
    /// after the deadline held the walk for as long again.
    #[test]
    fn a_stalled_query_is_asked_again_once_and_its_deadline_is_final() {
        let target = make_id(0x01);
        let peer = make_contact(0xF0);
        let walk = || IterativeSearch::new(1, SearchType::FindNode, target, vec![], vec![peer.clone()]);

        let mut search = walk();
        let (_, first) = search.query_pairs().remove(0);
        assert!(search.mark_stalled(first));
        assert!(search.note_resent(first));
        assert!(!search.note_resent(first), "two in all");
        assert_eq!(search.mark_failed(first), Some(peer.node_id), "still held against the node");
        assert!(search.complete, "and not asked a third time");

        let mut search = walk();
        let (_, first) = search.query_pairs().remove(0);
        search.mark_stalled(first);
        assert!(search.note_resent(first));
        assert!(search.process_unpaged(first, &peer.node_id, vec![], vec![]).accepted, "either answer is taken");
        assert_eq!(search.closest_responded().len(), 1);
        assert!(!search.note_resent(first), "answered: nothing to send again");
    }

    /// Entries that failed leave their places to live nodes, and a node lookup
    /// keeps a few past k for the ones yet to fail, so it still ends on k.
    #[test]
    fn failed_entries_do_not_take_live_nodes_places() {
        for (search_type, live) in [(SearchType::FindNode, 21), (SearchType::FindValue, K_BUCKET_SIZE)] {
            let seeds: Vec<EmberContact> = (0..K_BUCKET_SIZE as u8).map(|i| make_lead(0x40 + i)).collect();
            let mut search = IterativeSearch::new(1, search_type, make_id(0x01), vec![], seeds);
            let first = search.query_pairs();
            assert_eq!(first.len(), ALPHA);
            for (_, req_id) in &first[..3] {
                search.mark_failed_with(*req_id, QueryFailure::HandshakeNeverCompleted);
            }
            let closer = (0x02..0x06).map(make_lead).collect();
            search.process_unpaged(first[3].1, &first[3].0.node_id, closer, vec![]);
            let held = search.shortlist.iter().filter(|e| e.state != NodeState::Failed).count();
            assert_eq!(held, live, "{search_type:?}: seventeen seeds and the four just named");
        }
    }
}
