//! A feed's files are fetched from their publisher first, over the feed
//! stream: the same request, chunk list and BLAKE3-checked chunks a chat
//! file crosses, on QUIC pinned to the publisher's identity or, when its QUIC
//! port does not answer, a secure stream on its TCP upload port. Nobody need
//! be a friend: a feed is public to whoever has its link, and the request
//! names the file by what only the link and list let one compute (see
//! `ember::attach::feed_stream_id`).
//!
//! While a feed download is held here, the only source looked for is the
//! publisher: KAD, the servers and other publishers' Ember records wait. The
//! publisher is found by its own signed Ember source record for the file; a
//! friend publisher's last address is tried at once, before any lookup. The
//! stream is a source of the download like a web mirror is, inside its worker
//! (`ed2k::multi_source::feed_worker`), so progress, pause, cancel and the
//! final checks are the download's own. The hold ends, and every network is
//! asked, as soon as the publisher is found not to be there, the stream
//! fails, or nothing has arrived for [`HOLD_IDLE`] once the lookup has
//! answered ([`LOOKUP_MAX`] before then). Time paused or waiting for a
//! download slot is not counted.
//!
//! Held in memory only, and held again when a feed's download is restored
//! after a restart (see `network::event_loop::resume_downloads`). Every
//! download held is watched by the feeds service, which ends its hold when
//! it is due and forgets it once the download ends (see [`watched`]).
//!
//! The publisher's half is here too: which files a follower may ask for,
//! and how many are served at once.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::ember::attach::{feed_stream_capability, feed_stream_id, AttachStreamStatus, FEED_STREAM_MAX_BYTES};
use super::ember::dht::publish::DiscoveredSource;

/// A friend publisher's last address as its feed downloads dial it: an IPv4
/// address and a port that can be dialled.
pub fn friend_tcp(ip: &str, port: u16) -> Option<SocketAddr> {
    ip.parse::<std::net::Ipv4Addr>()
        .ok()
        .filter(|ip| port != 0 && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast())
        .map(|ip| SocketAddr::from((ip, port)))
}

/// How long a held download may go without a byte before the rest of the
/// network is asked: from the lookup's answer, and again whenever the
/// publisher stops sending.
pub const HOLD_IDLE: Duration = Duration::from_secs(45);
/// How long the first lookup may take to answer. One on a cold routing table
/// can run most of its 60-second cap.
pub const LOOKUP_MAX: Duration = Duration::from_secs(75);
/// More feed downloads than every followed feed's auto-download starts; past
/// it a download is simply not held, and looks everywhere at once.
const MAX_HOLDS: usize = 16_384;
/// Feed files a publisher streams at once. Each is a priority upload, ahead
/// of the eD2K queue, so a few rather than every follower who asks: one
/// refused is told it is busy, and asks again later.
const MAX_SERVES: usize = 8;

/// Why a download stopped waiting on its publisher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// A lookup for the file found no record of the publisher's that the
    /// stream could reach, and none was tried.
    NotFound,
    /// The stream to the publisher failed, or was refused.
    StreamFailed,
    /// Nothing arrived for [`HOLD_IDLE`].
    Idle,
}

/// Who publishes the feed a download is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Publisher {
    pub key: [u8; 32],
    pub salt: [u8; 16],
    /// The publisher's last address and TCP upload port, when they are a
    /// friend: their stream is tried there at once.
    pub friend_tcp: Option<SocketAddr>,
}

/// Where and how to stream a file from its publisher.
#[derive(Debug, Clone)]
pub struct StreamSource {
    /// The publisher's node id, which the QUIC certificate and the secure
    /// stream must prove.
    pub publisher: [u8; 16],
    pub xfer_id: [u8; 16],
    pub capability: [u8; 32],
    pub quic: Option<SocketAddr>,
    pub tcp: Option<SocketAddr>,
    pub endpoint: Option<Arc<quinn::Endpoint>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dial {
    None,
    /// A stream source is registered; the download's worker dials it.
    Registered,
    Connected,
}

#[derive(Debug)]
struct Hold {
    file_hash: [u8; 16],
    size: u64,
    publisher: [u8; 16],
    key: [u8; 32],
    salt: [u8; 16],
    dial: Dial,
    /// A lookup for the file has answered.
    looked: bool,
    last_bytes: u64,
    last_progress: Instant,
    released: Option<Release>,
}

#[derive(Default)]
struct Registry {
    holds: HashMap<String, Hold>,
    /// Kept apart from the holds: a stream outlives the hold that found it,
    /// and a run of the download started again picks it up again.
    streams: HashMap<String, StreamSource>,
    /// Every download begun here and not yet forgotten, with when it was
    /// begun: what the feeds service watches.
    watched: HashMap<String, Instant>,
    /// The feed and file of each, for a publisher reached by a hole punch
    /// once its hold has ended (see [`punched`]).
    feeds: HashMap<String, WatchedFile>,
}

#[derive(Debug, Clone, Copy)]
struct WatchedFile {
    key: [u8; 32],
    salt: [u8; 16],
    file_hash: [u8; 16],
    size: u64,
}

fn registry() -> &'static parking_lot::Mutex<Registry> {
    static REGISTRY: std::sync::OnceLock<parking_lot::Mutex<Registry>> = std::sync::OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

/// Whether the stream carries a file of `size` bytes.
fn streamable(size: u64) -> bool {
    size > 0 && size <= FEED_STREAM_MAX_BYTES
}

/// Hold `transfer_id`, a download of `file_hash` (`size` bytes) from a feed
/// `publisher` publishes, until its publisher has had the first go. Whether
/// it is held: past [`MAX_HOLDS`], or for a key that is no identity, not.
pub fn begin(transfer_id: &str, file_hash: [u8; 16], size: u64, publisher: Publisher) -> bool {
    let Some(node) = super::ember::crypto::node_id_from_ed25519_bytes(&publisher.key) else {
        return false;
    };
    let mut reg = registry().lock();
    if reg.holds.len() >= MAX_HOLDS && !reg.holds.contains_key(transfer_id) {
        return false;
    }
    reg.watched.insert(transfer_id.to_string(), Instant::now());
    reg.feeds.insert(
        transfer_id.to_string(),
        WatchedFile { key: publisher.key, salt: publisher.salt, file_hash, size },
    );
    let tcp = publisher.friend_tcp.filter(|_| streamable(size));
    reg.holds.insert(
        transfer_id.to_string(),
        Hold {
            file_hash,
            size,
            publisher: node,
            key: publisher.key,
            salt: publisher.salt,
            dial: if tcp.is_some() { Dial::Registered } else { Dial::None },
            looked: false,
            last_bytes: 0,
            last_progress: Instant::now(),
            released: None,
        },
    );
    match tcp {
        Some(tcp) => {
            let source = StreamSource {
                publisher: node,
                xfer_id: feed_stream_id(&publisher.key, &publisher.salt, &file_hash),
                capability: feed_stream_capability(&publisher.key, &publisher.salt, &file_hash),
                quic: None,
                tcp: Some(tcp),
                endpoint: None,
            };
            reg.streams.insert(transfer_id.to_string(), source);
        }
        None => {
            reg.streams.remove(transfer_id);
        }
    }
    true
}

/// Stop holding `transfer_id`, whatever it was waiting on, and forget its
/// stream.
pub fn forget(transfer_id: &str) {
    let mut reg = registry().lock();
    reg.holds.remove(transfer_id);
    reg.streams.remove(transfer_id);
    reg.watched.remove(transfer_id);
    reg.feeds.remove(transfer_id);
}

/// The publisher key and feed salt of `transfer_id`, when nothing streams it
/// from its publisher and its hold has ended: its publisher placed no record
/// the stream could reach, so may be reached by a hole punch instead.
pub fn needs_publisher(transfer_id: &str) -> Option<([u8; 32], [u8; 16])> {
    let reg = registry().lock();
    let file = reg.feeds.get(transfer_id)?;
    let held = reg.holds.get(transfer_id).is_some_and(|hold| hold.released.is_none());
    (!held && !reg.streams.contains_key(transfer_id) && streamable(file.size)).then_some((file.key, file.salt))
}

/// Whether a download of a feed the publisher with `key` publishes still
/// [`needs_publisher`].
pub fn awaits_publisher(key: &[u8; 32]) -> bool {
    let ids: Vec<String> = {
        let reg = registry().lock();
        reg.feeds.iter().filter(|(_, file)| file.key == *key).map(|(id, _)| id.clone()).collect()
    };
    ids.iter().any(|id| needs_publisher(id).is_some())
}

/// The publisher with `key` was reached by a hole punch at `addr`, through
/// our `endpoint`: stream every watched download of its feeds that has no
/// stream from there.
pub fn punched(key: &[u8; 32], addr: SocketAddr, endpoint: Arc<quinn::Endpoint>) {
    let Some(node) = super::ember::crypto::node_id_from_ed25519_bytes(key) else {
        return;
    };
    let mut reg = registry().lock();
    let Registry { streams, feeds, .. } = &mut *reg;
    for (transfer_id, file) in feeds.iter().filter(|(_, file)| file.key == *key && streamable(file.size)) {
        let stream = streams.entry(transfer_id.clone()).or_insert_with(|| StreamSource {
            publisher: node,
            xfer_id: feed_stream_id(&file.key, &file.salt, &file.file_hash),
            capability: feed_stream_capability(&file.key, &file.salt, &file.file_hash),
            quic: None,
            tcp: None,
            endpoint: None,
        });
        // One known by TCP alone (a friend's last address) gains the
        // punched QUIC address, which the worker dials first.
        if stream.quic.is_none() {
            stream.quic = Some(addr);
            stream.endpoint = Some(endpoint.clone());
        }
    }
}

/// The downloads begun and not forgotten, with when each was begun: to be
/// [`poll`]ed while they run and [`forget`]ten when they end.
pub fn watched() -> Vec<(String, Instant)> {
    registry().lock().watched.iter().map(|(id, at)| (id.clone(), *at)).collect()
}

/// Whether `transfer_id` is still waiting on its publisher, so no other
/// network is to be asked for its sources.
pub fn holds(transfer_id: &str) -> bool {
    registry()
        .lock()
        .holds
        .get(transfer_id)
        .is_some_and(|hold| hold.released.is_none())
}

/// [`holds`], for the download of `file_hash`.
pub fn holds_file(file_hash: &[u8; 16]) -> bool {
    registry()
        .lock()
        .holds
        .values()
        .any(|hold| hold.released.is_none() && hold.file_hash == *file_hash)
}

/// The sources a finished Ember lookup for `file_hash` may hand on.
///
/// For a held download: none while its publisher can be streamed from. A
/// record the stream can reach becomes the download's stream source (the
/// QUIC port added to one already known by TCP alone), and the publisher's
/// other records go the ordinary routes. When the publisher has no record
/// and no stream is under way, the hold ends and every source found is
/// handed on.
pub fn take_lookup(
    file_hash: [u8; 16],
    sources: Vec<DiscoveredSource>,
    endpoint: Option<Arc<quinn::Endpoint>>,
) -> Vec<DiscoveredSource> {
    let mut reg = registry().lock();
    let Registry { holds, streams, .. } = &mut *reg;
    let Some((transfer_id, hold)) = holds
        .iter_mut()
        .find(|(_, hold)| hold.released.is_none() && hold.file_hash == file_hash)
    else {
        return sources;
    };
    if !hold.looked {
        hold.looked = true;
        hold.last_progress = Instant::now();
    }
    let (theirs, others): (Vec<_>, Vec<_>) =
        sources.into_iter().partition(|src| src.publisher_id == hold.publisher);
    // One naming a QUIC port first: QUIC is what the stream tries first.
    let reachable = theirs
        .iter()
        .position(|src| directly_dialable(src) && quic_addr(src).is_some())
        .or_else(|| theirs.iter().position(directly_dialable))
        .filter(|_| streamable(hold.size));
    if let Some(stream) = streams.get_mut(transfer_id) {
        if let Some(src) = reachable.map(|at| &theirs[at]).filter(|_| stream.quic.is_none()) {
            stream.quic = quic_addr(src);
            // A friend's last address that has not answered gives way to the
            // one they placed on the network since.
            let placed = SocketAddr::from((src.ip, src.tcp_port));
            let answered = hold.dial == Dial::Connected;
            stream.tcp = stream.tcp.filter(|_| answered).or(Some(placed));
            stream.endpoint = stream.endpoint.clone().or(endpoint);
        }
        return Vec::new();
    }
    if theirs.is_empty() {
        if hold.dial == Dial::None {
            hold.released = Some(Release::NotFound);
            return others;
        }
        return Vec::new();
    }
    match reachable {
        Some(at) => {
            let src = theirs[at];
            hold.dial = Dial::Registered;
            streams.insert(
                transfer_id.clone(),
                StreamSource {
                    publisher: hold.publisher,
                    xfer_id: feed_stream_id(&hold.key, &hold.salt, &file_hash),
                    capability: feed_stream_capability(&hold.key, &hold.salt, &file_hash),
                    quic: quic_addr(&src),
                    tcp: Some(SocketAddr::from((src.ip, src.tcp_port))),
                    endpoint,
                },
            );
            theirs.into_iter().filter(|other| other.ip != src.ip).collect()
        }
        // Reached over eD2K TCP, or by asking its buddy to have it call us:
        // the publisher still, by the ordinary routes.
        None => theirs,
    }
}

/// No Ember lookup could be started for `transfer_id`, so its publisher
/// cannot be found that way: the hold ends unless a stream is under way.
pub fn lookup_unavailable(transfer_id: &str) {
    let mut reg = registry().lock();
    if let Some(hold) = reg.holds.get_mut(transfer_id) {
        if hold.released.is_none() && hold.dial == Dial::None {
            hold.released = Some(Release::NotFound);
        }
    }
}

/// A record the stream can reach the publisher at: a reachable address,
/// which an honest storer bound to the address the record came from, with a
/// TCP port, and a QUIC port when the record names one. A firewalled record
/// names an address nobody vouched for, and is left to the buddy callback.
fn directly_dialable(src: &DiscoveredSource) -> bool {
    src.flags & super::ember::SOURCE_FLAG_FIREWALLED == 0
        && src.tcp_port != 0
        && !crate::security::is_special_use_v4(src.ip)
}

/// The QUIC address a record names, if it names a port.
fn quic_addr(src: &DiscoveredSource) -> Option<SocketAddr> {
    src.quic_port.filter(|port| *port != 0).map(|port| SocketAddr::from((src.ip, port)))
}

/// The stream `transfer_id` is to be fetched over, if any.
pub fn stream_for(transfer_id: &str) -> Option<StreamSource> {
    registry().lock().streams.get(transfer_id).cloned()
}

/// Whether `transfer_id` has a stream to fetch over: its download can start
/// on that alone.
pub fn stream_ready(transfer_id: &str) -> bool {
    registry().lock().streams.contains_key(transfer_id)
}

/// [`stream_ready`], for a held download of `file_hash`.
pub fn stream_ready_for_file(file_hash: &[u8; 16]) -> bool {
    let reg = registry().lock();
    reg.holds
        .iter()
        .any(|(id, hold)| hold.file_hash == *file_hash && reg.streams.contains_key(id))
}

/// The stream for `transfer_id` connected and the publisher answered.
pub fn stream_connected(transfer_id: &str) {
    let mut reg = registry().lock();
    if let Some(hold) = reg.holds.get_mut(transfer_id) {
        hold.dial = Dial::Connected;
        hold.last_progress = Instant::now();
    }
}

/// The stream for `transfer_id` is over: the file came whole, or the stream
/// failed for good. One that failed ends the hold, so the rest of the
/// network is asked at once.
pub fn stream_finished(transfer_id: &str, complete: bool) {
    let mut reg = registry().lock();
    reg.streams.remove(transfer_id);
    if let Some(hold) = reg.holds.get_mut(transfer_id) {
        if !complete && hold.released.is_none() {
            hold.dial = Dial::None;
            hold.released = Some(Release::StreamFailed);
        }
    }
}

/// What a download being watched should do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll {
    /// Still waiting on its publisher.
    Holding,
    /// No longer: ask every network for its sources now.
    Released(Release),
    /// Not held.
    Gone,
}

/// Look at `transfer_id` again, with `transferred` bytes so far. `counting`
/// is false while the download is paused or waiting for a download slot,
/// which does not use up its wait.
pub fn poll(transfer_id: &str, transferred: u64, counting: bool, now: Instant) -> Poll {
    let mut reg = registry().lock();
    let Some(hold) = reg.holds.get_mut(transfer_id) else {
        return Poll::Gone;
    };
    if let Some(release) = hold.released {
        reg.holds.remove(transfer_id);
        return Poll::Released(release);
    }
    if transferred > hold.last_bytes || !counting {
        hold.last_bytes = hold.last_bytes.max(transferred);
        hold.last_progress = now;
    }
    let wait = if hold.looked { HOLD_IDLE } else { LOOKUP_MAX };
    if now.saturating_duration_since(hold.last_progress) >= wait {
        reg.holds.remove(transfer_id);
        return Poll::Released(Release::Idle);
    }
    Poll::Holding
}

/// A file of ours a follower may stream, by the id they ask for it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    pub path: PathBuf,
    pub size: u64,
    pub capability: [u8; 32],
    /// The feed and file it is, for counting who downloaded it.
    pub salt: [u8; 16],
    pub ed2k: [u8; 16],
    /// Its BLAKE3 as the feed's list names it.
    pub blake3: [u8; 32],
    /// For a feed's list itself: the app folder it is kept in, which it is
    /// opened within. A list is never in the Library, so none of the
    /// Library's checks apply to it.
    pub list_folder: Option<PathBuf>,
}

/// A follower who read a file of one of our feeds to its end from us, and
/// said they had it: `(salt, ed2k, follower node id)`.
pub type FeedDownload = ([u8; 16], [u8; 16], [u8; 16]);

/// Downloads waiting for the feeds service to record. Far more than a minute
/// of them; past it the oldest are dropped rather than the service held up.
const MAX_PENDING_DOWNLOADS: usize = 4096;

fn pending_downloads() -> &'static parking_lot::Mutex<std::collections::VecDeque<FeedDownload>> {
    static PENDING: std::sync::OnceLock<parking_lot::Mutex<std::collections::VecDeque<FeedDownload>>> =
        std::sync::OnceLock::new();
    PENDING.get_or_init(Default::default)
}

/// Woken when a download is noted, for the feeds service to record it.
pub fn downloads_noted() -> &'static tokio::sync::Notify {
    static NOTED: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    NOTED.get_or_init(tokio::sync::Notify::new)
}

/// Followers' tallies past which the least lately added to are dropped.
const MAX_SERVED_TALLIES: usize = 8192;

/// Bytes of each served file sent to each follower, `(follower, xfer id)`,
/// over every stream of it. A download is counted once they come to a whole
/// file's worth, not when one stream reaches the file's end, which one asking
/// for its last chunk alone would.
fn served_tallies() -> &'static parking_lot::Mutex<HashMap<([u8; 16], [u8; 16]), (u64, Instant)>> {
    static TALLIES: std::sync::OnceLock<parking_lot::Mutex<HashMap<([u8; 16], [u8; 16]), (u64, Instant)>>> =
        std::sync::OnceLock::new();
    TALLIES.get_or_init(Default::default)
}

/// `follower` was sent `bytes` of the file served as `xfer_id`. Whether they
/// have now been sent a whole file's worth of it.
pub fn note_served(xfer_id: &[u8; 16], follower: [u8; 16], bytes: u64) -> bool {
    let Some(size) = served_files().read().get(xfer_id).map(|file| file.size) else {
        return false;
    };
    let key = (follower, *xfer_id);
    let mut tallies = served_tallies().lock();
    if tallies.len() >= MAX_SERVED_TALLIES && !tallies.contains_key(&key) {
        if let Some(oldest) = tallies.iter().min_by_key(|(_, (_, at))| *at).map(|(key, _)| *key) {
            tallies.remove(&oldest);
        }
    }
    let (sent, at) = tallies.entry(key).or_insert((0, Instant::now()));
    *sent = sent.saturating_add(bytes).min(size);
    *at = Instant::now();
    *sent >= size
}

/// `follower` was sent the whole file served as `xfer_id` (see
/// [`note_served`]), and said they had it.
pub fn note_downloaded(xfer_id: &[u8; 16], follower: [u8; 16]) {
    served_tallies().lock().remove(&(follower, *xfer_id));
    let Some((salt, ed2k)) = served_files().read().get(xfer_id).map(|file| (file.salt, file.ed2k)) else {
        return;
    };
    let mut pending = pending_downloads().lock();
    if pending.len() >= MAX_PENDING_DOWNLOADS {
        pending.pop_front();
    }
    pending.push_back((salt, ed2k, follower));
    drop(pending);
    downloads_noted().notify_one();
}

/// The downloads noted since the last call.
pub fn take_downloads() -> Vec<FeedDownload> {
    pending_downloads().lock().drain(..).collect()
}

/// Put back `downloads` taken but not recorded, ahead of any noted since,
/// for the next try. Past [`MAX_PENDING_DOWNLOADS`] the oldest go.
pub fn requeue_downloads(downloads: Vec<FeedDownload>) {
    let mut pending = pending_downloads().lock();
    for download in downloads.into_iter().rev() {
        pending.push_front(download);
    }
    while pending.len() > MAX_PENDING_DOWNLOADS {
        pending.pop_front();
    }
}

fn served_files() -> &'static parking_lot::RwLock<HashMap<[u8; 16], Served>> {
    static SERVED: std::sync::OnceLock<parking_lot::RwLock<HashMap<[u8; 16], Served>>> = std::sync::OnceLock::new();
    SERVED.get_or_init(Default::default)
}

/// The files of our feeds a follower may stream, replacing any before.
pub fn set_served(files: HashMap<[u8; 16], Served>) {
    *served_files().write() = files;
}

/// The entry of [`set_served`] for `(publisher, salt, ed2k)`.
pub fn served_entry(
    publisher: &[u8; 32],
    salt: &[u8; 16],
    ed2k: &[u8; 16],
    blake3: [u8; 32],
    path: PathBuf,
    size: u64,
) -> ([u8; 16], Served) {
    (
        feed_stream_id(publisher, salt, ed2k),
        Served {
            path,
            size,
            capability: feed_stream_capability(publisher, salt, ed2k),
            salt: *salt,
            ed2k: *ed2k,
            blake3,
            list_folder: None,
        },
    )
}

/// [`served_entry`] for a feed's list, kept in `folder`.
pub fn served_list_entry(
    publisher: &[u8; 32],
    salt: &[u8; 16],
    ed2k: &[u8; 16],
    blake3: [u8; 32],
    path: PathBuf,
    size: u64,
    folder: PathBuf,
) -> ([u8; 16], Served) {
    let (id, mut served) = served_entry(publisher, salt, ed2k, blake3, path, size);
    served.list_folder = Some(folder);
    (id, served)
}

/// What a follower's request is checked against when it comes, as an eMule
/// upload is (`ed2k::upload::UploadHandler::resolve_upload_file`): the table
/// of served files is rebuilt only every minute, and a file made
/// friends-only, unshared, or moved out of every shared and download folder
/// since is not to be streamed meanwhile.
pub struct ServeChecks {
    pub local_index: Arc<tokio::sync::RwLock<crate::search::index::LocalIndex>>,
    pub friends_only: crate::network::ed2k::upload::SharedFriendsOnlyHashes,
    pub shared_folders: Arc<tokio::sync::RwLock<Vec<String>>>,
    pub download_folders: crate::storage::part_folders::SharedDownloadFolders,
}

fn serve_checks() -> &'static parking_lot::RwLock<Option<Arc<ServeChecks>>> {
    static CHECKS: std::sync::OnceLock<parking_lot::RwLock<Option<Arc<ServeChecks>>>> = std::sync::OnceLock::new();
    CHECKS.get_or_init(Default::default)
}

/// Check requests against `checks` from now on. Until this is called, as
/// when the network has not started, nothing is streamed.
pub fn set_serve_checks(checks: ServeChecks) {
    *serve_checks().write() = Some(Arc::new(checks));
}

/// Whether `ed2k` is not everyone's to have, whatever its Library row says:
/// friends-only, unshared, or not yet settled as either.
fn withheld(snapshot: &crate::network::ed2k::upload::SharedFriendsOnlyHashes, ed2k: &[u8; 16]) -> bool {
    use crate::network::ed2k::upload::{friends_only_snapshot_contains, unshared_snapshot_contains};
    friends_only_snapshot_contains(snapshot, ed2k) || unshared_snapshot_contains(snapshot, ed2k)
}

/// What a feed's list may name, by the snapshot its files are served by.
pub struct PublishGate {
    snapshot: crate::network::ed2k::upload::SharedFriendsOnlyHashes,
}

impl PublishGate {
    pub(crate) fn over(snapshot: &crate::network::ed2k::upload::SharedFriendsOnlyHashes) -> Option<Self> {
        use crate::network::ed2k::upload::{friends_only_snapshot_ready, unshared_snapshot_is_settled};
        // Not while every file counts as unshared for want of an answer: a
        // publish drops for good what it may not name.
        (friends_only_snapshot_ready(snapshot) && unshared_snapshot_is_settled(snapshot))
            .then(|| Self { snapshot: snapshot.clone() })
    }

    /// Whether the file of this eD2K hash, in hex, has to stay off a list.
    pub fn withholds(&self, ed2k: &str) -> bool {
        let mut hash = [0u8; 16];
        hex::decode_to_slice(ed2k, &mut hash).is_err() || withheld(&self.snapshot, &hash)
    }
}

impl PublishGate {
    /// Whether the user restricted the file of this eD2K hash, in hex, to
    /// friends.
    pub fn friends_only(&self, ed2k: &str) -> bool {
        let mut hash = [0u8; 16];
        hex::decode_to_slice(ed2k, &mut hash).is_ok()
            && crate::network::ed2k::upload::friends_only_snapshot_contains(&self.snapshot, &hash)
    }
}

/// The gate to publish by, or `None` while it cannot be told which files are
/// restricted: the network has not started, or not read known.met.
pub fn publish_gate() -> Option<PublishGate> {
    let checks = serve_checks().read().clone()?;
    PublishGate::over(&checks.friends_only)
}

/// A follower's request for `xfer_id`: the file, if it is one of ours a feed
/// lists that may be streamed now. Still shared with everyone by the Library
/// when the Library can be read without waiting (it was when the table was
/// built), not friends-only by known.met, and opened within the folders
/// returned. Otherwise the status the follower is refused with: busy while
/// what decides it cannot be read yet, which the follower asks again after,
/// and unknown for a file not ours to stream. A feed's list is served as it
/// is kept; with `lists_only`, as over the server relay, nothing else is.
pub fn served(xfer_id: &[u8; 16], lists_only: bool) -> Result<super::ember::attach_stream::FeedGrant, AttachStreamStatus> {
    use crate::network::ed2k::upload::friends_only_snapshot_ready;
    let file = served_file(xfer_id).ok_or(AttachStreamStatus::Unknown)?;
    if let Some(folder) = &file.list_folder {
        return Ok(super::ember::attach_stream::FeedGrant {
            path: file.path,
            size: file.size,
            blake3: file.blake3,
            capability: file.capability,
            roots: vec![folder.to_string_lossy().into_owned()],
        });
    }
    if lists_only {
        return Err(AttachStreamStatus::Unknown);
    }
    let checks = serve_checks().read().clone().ok_or(AttachStreamStatus::Busy)?;
    if !friends_only_snapshot_ready(&checks.friends_only) {
        return Err(AttachStreamStatus::Busy);
    }
    if withheld(&checks.friends_only, &file.ed2k) {
        return Err(AttachStreamStatus::Unknown);
    }
    // Asked of the name too, for when the Library cannot be read just now.
    let never_shared = |name: &std::ffi::OsStr| crate::sharing::never_shared::is_never_shared(&name.to_string_lossy());
    if file.path.file_name().is_some_and(never_shared) {
        return Err(AttachStreamStatus::Unknown);
    }
    if let Ok(index) = checks.local_index.try_read() {
        let listed = index.get_by_hash(&hex::encode(file.ed2k)).ok_or(AttachStreamStatus::Unknown)?;
        if !listed.is_public_listable() || std::path::Path::new(&listed.path) != file.path {
            return Err(AttachStreamStatus::Unknown);
        }
    }
    let mut roots = checks.shared_folders.try_read().map_err(|_| AttachStreamStatus::Busy)?.clone();
    roots.extend(checks.download_folders.read().file_roots());
    Ok(super::ember::attach_stream::FeedGrant {
        path: file.path,
        size: file.size,
        blake3: file.blake3,
        capability: file.capability,
        roots,
    })
}

/// The table's entry for `xfer_id`, if it is a file the stream carries.
fn served_file(xfer_id: &[u8; 16]) -> Option<Served> {
    served_files().read().get(xfer_id).filter(|file| streamable(file.size)).cloned()
}

/// Whether `xfer_id` is the list of a feed of ours, which is served from
/// slots of its own.
pub fn is_list(xfer_id: &[u8; 16]) -> bool {
    served_files().read().get(xfer_id).is_some_and(|file| file.list_folder.is_some())
}

/// Of the [`MAX_SERVES`], how many one follower may hold: one fetching every
/// file of a feed at once would otherwise take them all.
const MAX_SERVES_PER_FOLLOWER: usize = 2;

/// Of the [`MAX_SERVES`], how many may go to one address: node ids are free,
/// so a few made up at one address would otherwise take them all.
const MAX_SERVES_PER_ADDRESS: usize = 4;

/// How many streams of one kind may be served at once.
struct ServeLimits {
    total: usize,
    per_follower: usize,
    per_address: usize,
}

const FILE_SERVES: ServeLimits =
    ServeLimits { total: MAX_SERVES, per_follower: MAX_SERVES_PER_FOLLOWER, per_address: MAX_SERVES_PER_ADDRESS };

/// Lists have slots of their own: a follower with two files on the way was
/// told we were busy when it asked for the feed's new list, and asked again
/// only some 20 minutes later. A list is 2 MiB at most.
const LIST_SERVES: ServeLimits = ServeLimits { total: 6, per_follower: 2, per_address: 3 };

/// Who asks for a feed stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    /// Their proven node id, `None` for one whose identity was not proven.
    pub node: Option<[u8; 16]>,
    /// Where they ask from, `None` when it is not known, as over the server
    /// relay.
    pub address: Option<IpAddr>,
}

impl From<Option<[u8; 16]>> for Caller {
    fn from(node: Option<[u8; 16]>) -> Self {
        Self { node, address: None }
    }
}

/// The feed streams of one kind being served, in all, to each follower and to
/// each address.
#[derive(Default)]
struct Serving {
    total: usize,
    by_follower: HashMap<Option<[u8; 16]>, usize>,
    by_address: HashMap<IpAddr, usize>,
}

impl Serving {
    fn take(&mut self, caller: Caller, limits: &ServeLimits) -> bool {
        let theirs = self.by_follower.get(&caller.node).copied().unwrap_or(0);
        let there = caller.address.and_then(|address| self.by_address.get(&address)).copied().unwrap_or(0);
        if self.total >= limits.total || theirs >= limits.per_follower || there >= limits.per_address {
            return false;
        }
        self.total += 1;
        *self.by_follower.entry(caller.node).or_default() += 1;
        if let Some(address) = caller.address {
            *self.by_address.entry(address).or_default() += 1;
        }
        true
    }

    fn give_back(&mut self, caller: Caller) {
        self.total = self.total.saturating_sub(1);
        release_one(&mut self.by_follower, &caller.node);
        if let Some(address) = caller.address {
            release_one(&mut self.by_address, &address);
        }
    }
}

/// Take one off `key`'s count, and the key once none is left.
fn release_one<K: std::hash::Hash + Eq>(counts: &mut HashMap<K, usize>, key: &K) {
    if let Some(held) = counts.get_mut(key) {
        *held = held.saturating_sub(1);
        if *held == 0 {
            counts.remove(key);
        }
    }
}

/// The streams being served: of lists, or of files.
fn serving(list: bool) -> &'static parking_lot::Mutex<Serving> {
    static FILES: std::sync::OnceLock<parking_lot::Mutex<Serving>> = std::sync::OnceLock::new();
    static LISTS: std::sync::OnceLock<parking_lot::Mutex<Serving>> = std::sync::OnceLock::new();
    let kind = if list { &LISTS } else { &FILES };
    kind.get_or_init(Default::default)
}

/// One of the feed streams served at once, while held.
pub struct ServeSlot {
    caller: Caller,
    list: bool,
}

impl Drop for ServeSlot {
    fn drop(&mut self) {
        serving(self.list).lock().give_back(self.caller);
    }
}

/// A slot to serve `caller` a feed's list or one of its files in, or `None`
/// while as many of that kind run as may, in all, for them, or for their
/// address.
pub fn serve_slot(caller: Caller, list: bool) -> Option<ServeSlot> {
    let caller = Caller { address: caller.address.map(|address| address.to_canonical()), ..caller };
    let limits = if list { &LIST_SERVES } else { &FILE_SERVES };
    // Made only once taken: one dropped gives back what it never held.
    let taken = serving(list).lock().take(caller, limits);
    taken.then(|| ServeSlot { caller, list })
}

/// Streams a follower opens to one publisher at once: as many as one serves
/// a follower. More would only be told it is busy, and past four connections
/// from an address the publisher closes them unheard.
const STREAMS_PER_PUBLISHER: usize = MAX_SERVES_PER_FOLLOWER;

/// Where a publisher is dialled: its QUIC and its TCP address.
pub type DialledAt = [Option<SocketAddr>; 2];

/// What our downloads from one publisher share: whose turn it is to stream
/// from it, and whether anyone is there.
pub struct PublisherLine {
    places: Arc<tokio::sync::Semaphore>,
    /// Downloads waiting for a turn.
    waiting: std::sync::atomic::AtomicUsize,
    found: parking_lot::Mutex<Found>,
}

#[derive(Default)]
struct Found {
    /// Turns whose dial connected and has not failed since.
    connected: usize,
    /// Dials in a row that reached nobody at `at`.
    missed: usize,
    at: DialledAt,
}

/// The line for `publisher`, shared by every download holding it now.
pub fn line_to(publisher: &[u8; 16]) -> Arc<PublisherLine> {
    type Lines = HashMap<[u8; 16], Arc<PublisherLine>>;
    static LINES: std::sync::OnceLock<parking_lot::Mutex<Lines>> = std::sync::OnceLock::new();
    let mut lines = LINES.get_or_init(Default::default).lock();
    lines.retain(|_, line| Arc::strong_count(line) > 1);
    lines.entry(*publisher).or_insert_with(|| Arc::new(PublisherLine::new())).clone()
}

impl PublisherLine {
    fn new() -> Self {
        Self {
            places: Arc::new(tokio::sync::Semaphore::new(STREAMS_PER_PUBLISHER)),
            waiting: Default::default(),
            found: Default::default(),
        }
    }

    fn turn_in(self: &Arc<Self>, place: tokio::sync::OwnedSemaphorePermit) -> Turn {
        Turn { line: self.clone(), connected: false, _place: place }
    }

    /// A turn to stream from the publisher, if one is free now.
    pub fn try_turn(self: &Arc<Self>) -> Option<Turn> {
        let place = self.places.clone().try_acquire_owned().ok()?;
        Some(self.turn_in(place))
    }

    /// A turn to stream from the publisher, first come first served. Always
    /// one in the end, as the line is never closed.
    pub async fn turn(self: &Arc<Self>) -> Option<Turn> {
        // Counted down however the wait ends, as when the download stops.
        struct InLine<'a>(&'a std::sync::atomic::AtomicUsize);
        impl Drop for InLine<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        self.waiting.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _in_line = InLine(&self.waiting);
        let place = self.places.clone().acquire_owned().await.ok()?;
        Some(self.turn_in(place))
    }

    /// Whether every turn has found nobody at `at`, `dials` times each, with
    /// no stream connected: those still waiting need not each dial to learn
    /// it.
    pub fn deserted(&self, at: DialledAt, dials: u32) -> bool {
        let found = self.found.lock();
        found.connected == 0 && found.at == at && found.missed >= dials as usize * STREAMS_PER_PUBLISHER
    }
}

/// One of the [`STREAMS_PER_PUBLISHER`] places in a publisher's line, while
/// held.
pub struct Turn {
    line: Arc<PublisherLine>,
    connected: bool,
    _place: tokio::sync::OwnedSemaphorePermit,
}

impl Turn {
    /// Whether another download waits for a turn.
    pub fn wanted(&self) -> bool {
        self.line.waiting.load(std::sync::atomic::Ordering::Relaxed) > 0
    }

    /// The publisher answered.
    pub fn reached(&mut self) {
        let mut found = self.line.found.lock();
        found.missed = 0;
        if !self.connected {
            self.connected = true;
            found.connected += 1;
        }
    }

    /// A dial reached nobody at `at`.
    pub fn missed(&mut self, at: DialledAt) {
        let mut found = self.line.found.lock();
        if self.connected {
            self.connected = false;
            found.connected -= 1;
        }
        if found.at != at {
            (found.at, found.missed) = (at, 0);
        }
        found.missed += 1;
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        if self.connected {
            self.line.found.lock().connected -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const SALT: [u8; 16] = [3; 16];

    #[test]
    fn a_friends_last_address_is_dialled_only_when_it_can_be() {
        assert_eq!(friend_tcp("203.0.113.7", 4662), Some(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 4662))));
        assert_eq!(friend_tcp("203.0.113.7", 0), None, "no port");
        for ip in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "host", ""] {
            assert_eq!(friend_tcp(ip, 4662), None, "{ip}");
        }
    }

    fn key() -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes()
    }

    fn node() -> [u8; 16] {
        super::super::ember::crypto::node_id_from_ed25519_bytes(&key()).expect("node id")
    }

    fn publisher(friend_tcp: Option<SocketAddr>) -> Publisher {
        Publisher { key: key(), salt: SALT, friend_tcp }
    }

    fn source(publisher: [u8; 16], ip: [u8; 4], flags: u8, quic: Option<u16>) -> DiscoveredSource {
        DiscoveredSource {
            ip: Ipv4Addr::from(ip),
            tcp_port: 4662,
            udp_port: 4672,
            flags,
            user_hash: None,
            buddy: None,
            callback_token: None,
            publisher_id: publisher,
            quic_port: quic,
        }
    }

    #[test]
    fn a_reachable_record_of_the_publisher_becomes_the_stream() {
        let (id, hash) = ("feed-direct-stream", [0x31; 16]);
        begin(id, hash, 1_000, publisher(None));
        assert!(holds(id) && holds_file(&hash) && !stream_ready(id));
        let found = vec![source([1; 16], [8, 8, 8, 8], 0, Some(4672)), source(node(), [9, 9, 9, 9], 0, Some(4673))];
        assert!(take_lookup(hash, found, None).is_empty(), "nobody is dialled over eD2K meanwhile");
        let stream = stream_for(id).expect("a stream");
        assert_eq!(stream.publisher, node());
        assert_eq!(stream.quic, Some(SocketAddr::from(([9, 9, 9, 9], 4673))));
        assert_eq!(stream.tcp, Some(SocketAddr::from(([9, 9, 9, 9], 4662))));
        assert_eq!(stream.xfer_id, feed_stream_id(&key(), &SALT, &hash));
        assert!(holds(id), "still held while the stream runs");
        stream_finished(id, false);
        assert!(!holds(id) && !stream_ready(id));
        assert_eq!(poll(id, 0, true, Instant::now()), Poll::Released(Release::StreamFailed));
        assert_eq!(poll(id, 0, true, Instant::now()), Poll::Gone);
    }

    #[test]
    fn a_publisher_with_no_record_releases_everything_found() {
        let (id, hash) = ("feed-direct-absent", [0x32; 16]);
        begin(id, hash, 1_000, publisher(None));
        let found = vec![source([1; 16], [8, 8, 8, 8], 0, None)];
        assert_eq!(take_lookup(hash, found, None).len(), 1);
        assert!(!holds(id));
        assert_eq!(poll(id, 0, true, Instant::now()), Poll::Released(Release::NotFound));
    }

    #[test]
    fn a_friend_is_streamed_from_at_once_and_gains_the_quic_port_from_a_lookup() {
        let (id, hash) = ("feed-direct-friend", [0x33; 16]);
        let tcp = SocketAddr::from(([9, 9, 9, 9], 4662));
        begin(id, hash, 1_000, publisher(Some(tcp)));
        let stream = stream_for(id).expect("streamed before any lookup");
        assert_eq!((stream.tcp, stream.quic), (Some(tcp), None));
        lookup_unavailable(id);
        assert!(holds(id), "the stream is under way");
        let found = vec![source([1; 16], [8, 8, 8, 8], 0, None)];
        assert!(take_lookup(hash, found, None).is_empty(), "held for the stream, not released");
        let theirs = vec![source(node(), [9, 9, 9, 9], 0, Some(4673))];
        assert!(take_lookup(hash, theirs, None).is_empty());
        assert_eq!(stream_for(id).and_then(|s| s.quic), Some(SocketAddr::from(([9, 9, 9, 9], 4673))));
        stream_finished(id, true);
        assert!(holds(id), "a whole file leaves the hold to end with the download");
        forget(id);
    }

    /// A friend whose address changed was found at the new one, and the file
    /// still asked for at the old.
    #[test]
    fn a_friend_found_elsewhere_is_streamed_from_there_unless_the_old_address_answered() {
        let old = SocketAddr::from(([9, 9, 9, 9], 4662));
        let placed = || vec![source(node(), [8, 8, 4, 4], 0, Some(4673))];
        for (id, hash, answered) in [("feed-direct-moved", [0x3B; 16], false), ("feed-direct-stayed", [0x3C; 16], true)] {
            begin(id, hash, 1_000, publisher(Some(old)));
            if answered {
                stream_connected(id);
            }
            assert!(take_lookup(hash, placed(), None).is_empty());
            let stream = stream_for(id).expect("a stream");
            assert_eq!(stream.quic, Some(SocketAddr::from(([8, 8, 4, 4], 4673))));
            let expected = if answered { old } else { SocketAddr::from(([8, 8, 4, 4], 4662)) };
            assert_eq!(stream.tcp, Some(expected));
            forget(id);
        }
    }

    #[test]
    fn a_record_with_no_quic_port_is_streamed_from_over_tcp() {
        let (id, hash) = ("feed-direct-tcp-only", [0x3A; 16]);
        begin(id, hash, 1_000, publisher(None));
        assert!(take_lookup(hash, vec![source(node(), [9, 9, 9, 9], 0, None)], None).is_empty());
        let stream = stream_for(id).expect("a stream");
        assert_eq!((stream.quic, stream.tcp), (None, Some(SocketAddr::from(([9, 9, 9, 9], 4662)))));
        forget(id);
    }

    #[test]
    fn a_firewalled_publisher_is_left_to_its_buddy() {
        let (id, hash) = ("feed-direct-firewalled", [0x34; 16]);
        begin(id, hash, 1_000, publisher(None));
        let theirs = vec![source(node(), [9, 9, 9, 9], super::super::ember::SOURCE_FLAG_FIREWALLED, Some(4672))];
        assert_eq!(take_lookup(hash, theirs, None).len(), 1);
        assert!(!stream_ready(id));
        assert!(holds(id));
        forget(id);
    }

    #[test]
    fn a_file_past_the_stream_limit_goes_the_ordinary_routes() {
        let (id, hash) = ("feed-direct-large", [0x39; 16]);
        begin(id, hash, FEED_STREAM_MAX_BYTES + 1, publisher(Some(SocketAddr::from(([9, 9, 9, 9], 4662)))));
        assert!(!stream_ready(id));
        let theirs = vec![source(node(), [9, 9, 9, 9], 0, Some(4672))];
        assert_eq!(take_lookup(hash, theirs, None).len(), 1);
        assert!(!stream_ready(id));
        forget(id);
    }

    #[test]
    fn the_first_lookup_is_given_longer_than_the_idle_wait() {
        let (id, hash) = ("feed-direct-lookup-wait", [0x38; 16]);
        begin(id, hash, 1_000, publisher(None));
        let start = Instant::now();
        assert_eq!(poll(id, 0, true, start + HOLD_IDLE + Duration::from_secs(5)), Poll::Holding);
        assert_eq!(poll(id, 0, false, start + Duration::from_secs(300)), Poll::Holding, "waiting for a slot");
        assert_eq!(
            poll(id, 0, true, start + Duration::from_secs(300) + LOOKUP_MAX),
            Poll::Released(Release::Idle)
        );
    }

    #[test]
    fn the_hold_lasts_while_bytes_arrive_and_ends_when_they_stop() {
        let (id, hash) = ("feed-direct-idle", [0x35; 16]);
        begin(id, hash, 1_000, publisher(None));
        let firewalled = super::super::ember::SOURCE_FLAG_FIREWALLED;
        assert_eq!(take_lookup(hash, vec![source(node(), [9, 9, 9, 9], firewalled, None)], None).len(), 1);
        let start = Instant::now();
        assert_eq!(poll(id, 0, true, start + Duration::from_secs(30)), Poll::Holding);
        assert_eq!(poll(id, 1_000, true, start + Duration::from_secs(40)), Poll::Holding);
        assert_eq!(poll(id, 1_000, true, start + Duration::from_secs(80)), Poll::Holding);
        assert_eq!(poll(id, 1_000, false, start + Duration::from_secs(200)), Poll::Holding, "paused");
        assert_eq!(
            poll(id, 1_000, true, start + Duration::from_secs(200) + HOLD_IDLE),
            Poll::Released(Release::Idle)
        );
        assert!(!holds_file(&hash));
    }

    #[test]
    fn no_lookup_releases_unless_a_stream_is_under_way() {
        let (id, hash) = ("feed-direct-no-lookup", [0x37; 16]);
        begin(id, hash, 1_000, publisher(None));
        lookup_unavailable(id);
        assert!(!holds(id));
        assert_eq!(poll(id, 0, true, Instant::now()), Poll::Released(Release::NotFound));
    }

    #[test]
    fn a_download_not_held_keeps_every_source() {
        let found = vec![source([1; 16], [8, 8, 8, 8], 0, Some(4672))];
        assert_eq!(take_lookup([0x36; 16], found, None).len(), 1);
        assert_eq!(poll("feed-direct-never", 0, true, Instant::now()), Poll::Gone);
    }

    #[test]
    fn a_list_names_no_withheld_or_unshared_file_and_none_before_the_catalog_is_read() {
        use crate::network::ed2k::upload::{
            replace_friends_only_hashes, replace_unshared_hashes, set_friends_only_snapshot_ready,
            SharedFriendsOnlyHashes,
        };
        let snapshot: SharedFriendsOnlyHashes = Arc::new(std::sync::RwLock::new(Default::default()));
        assert!(PublishGate::over(&snapshot).is_none());
        set_friends_only_snapshot_ready(&snapshot, true);
        let gate = PublishGate::over(&snapshot).expect("ready");
        let (restricted, unshared, public) = ([0x61; 16], [0x62; 16], [0x63; 16]);
        replace_friends_only_hashes(&snapshot, [restricted]);
        replace_unshared_hashes(&snapshot, crate::storage::share_intent::DeniedHashes::of(&[unshared]));
        assert!(gate.withholds(&hex::encode(restricted)));
        assert!(gate.withholds(&hex::encode(unshared)));
        assert!(!gate.withholds(&hex::encode(public)));
        assert!(gate.withholds("not a hash"));
        replace_unshared_hashes(&snapshot, crate::storage::share_intent::DeniedHashes::everything());
        assert!(PublishGate::over(&snapshot).is_none(), "which files are unshared is not known");
    }

    #[test]
    fn a_served_file_is_found_by_the_id_a_follower_computes() {
        let (key, ed2k) = (key(), [0x44; 16]);
        let (id, entry) = served_entry(&key, &SALT, &ed2k, [0x46; 32], PathBuf::from("f"), 10);
        set_served(HashMap::from([(id, entry)]));
        let file = served_file(&feed_stream_id(&key, &SALT, &ed2k)).expect("served");
        assert_eq!((file.path, file.size, file.blake3), (PathBuf::from("f"), 10, [0x46; 32]));
        assert_eq!(file.capability, feed_stream_capability(&key, &SALT, &ed2k));
        assert!(served_file(&feed_stream_id(&key, &[4; 16], &ed2k)).is_none(), "another feed's id");

        take_downloads();
        note_downloaded(&feed_stream_id(&key, &SALT, &ed2k), [9; 16]);
        note_downloaded(&feed_stream_id(&key, &[4; 16], &ed2k), [8; 16]);
        assert_eq!(take_downloads(), vec![(SALT, ed2k, [9; 16])], "only a file of ours is counted");
        assert!(take_downloads().is_empty());

        // A follower comes to the whole file over every stream of it.
        let (id, entry) = served_entry(&key, &[5; 16], &[0x45; 16], [0x47; 32], PathBuf::from("g"), 1_000);
        set_served(HashMap::from([(id, entry)]));
        assert!(!note_served(&id, [1; 16], 300), "the end alone is not the file");
        assert!(!note_served(&id, [2; 16], 900), "another follower's bytes are theirs");
        assert!(note_served(&id, [1; 16], 700));
        assert!(note_served(&id, [1; 16], 0), "still whole until counted");
        note_downloaded(&id, [1; 16]);
        assert!(!note_served(&id, [1; 16], 0), "counted, and begun again");
        assert!(!note_served(&[0x99; 16], [1; 16], 5_000), "not a file of ours");

        // A list is served as kept, from its own folder, and is the only
        // thing a relayed stream may have.
        let (list_id, list) =
            served_list_entry(&key, &SALT, &[0x48; 16], [0x49; 32], PathBuf::from("lists/l"), 300, PathBuf::from("lists"));
        set_served(HashMap::from([(list_id, list), (id, served_file(&id).expect("still served"))]));
        let grant = served(&list_id, true).expect("a list is served even when only lists are");
        assert_eq!((grant.path, grant.size, grant.roots), (PathBuf::from("lists/l"), 300, vec!["lists".to_string()]));
        assert_eq!(served(&id, true), Err(AttachStreamStatus::Unknown), "an item is never served when only lists are");
        set_served(HashMap::new());
    }

    #[tokio::test]
    async fn a_punched_publisher_streams_its_downloads_that_have_none() {
        // A publisher of its own: a punch reaches every download of its
        // publisher's feeds, those of the tests running beside this one too.
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]).verifying_key().to_bytes();
        let id = "punched-publisher-test";
        assert!(begin(id, [0x51; 16], 1_000, Publisher { key, salt: SALT, friend_tcp: None }));
        assert_eq!(needs_publisher(id), None, "still held for a lookup");
        lookup_unavailable(id);
        assert_eq!(needs_publisher(id), Some((key, SALT)), "let go with no stream");

        let endpoint = Arc::new(quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap());
        let addr = SocketAddr::from(([203, 0, 113, 7], 4672));
        punched(&[0x77; 32], addr, endpoint.clone());
        assert!(!stream_ready(id), "another publisher's punch");
        punched(&key, addr, endpoint);
        let source = stream_for(id).expect("streamed from the punched address");
        assert_eq!((source.quic, source.tcp), (Some(addr), None));
        assert_eq!(source.xfer_id, feed_stream_id(&key, &SALT, &[0x51; 16]));
        assert_eq!(needs_publisher(id), None, "it has a stream now");
        forget(id);
        assert_eq!(needs_publisher(id), None);
    }

    #[test]
    fn serve_slots_run_out_and_come_back() {
        let slot = |follower: u8| serve_slot(Some([follower; 16]).into(), false);
        let held: Vec<_> = (0..MAX_SERVES as u8).filter_map(slot).collect();
        assert_eq!(held.len(), MAX_SERVES);
        assert!(slot(0xEE).is_none(), "every slot is taken");
        drop(held);
        assert!(slot(0xEE).is_some());

        let theirs: Vec<_> = (0..MAX_SERVES).filter_map(|_| slot(0xAA)).collect();
        assert_eq!(theirs.len(), MAX_SERVES_PER_FOLLOWER, "one follower holds only their share");
        assert!(slot(0xBB).is_some(), "another is still served");

        // Lists have slots of their own, bounded for one follower too.
        let list = || serve_slot(Some([0xAA; 16]).into(), true);
        let lists: Vec<_> = (0..MAX_SERVES).filter_map(|_| list()).collect();
        assert_eq!(lists.len(), LIST_SERVES.per_follower, "a list is served beside their files");
        drop(lists);
        assert!(list().is_some());
    }

    #[test]
    fn one_address_holds_only_its_share_whatever_ids_it_makes_up() {
        let from = |node: u8, address: u8| Caller {
            node: Some([node; 16]),
            address: Some(IpAddr::from([203, 0, 113, address])),
        };
        for limits in [&FILE_SERVES, &LIST_SERVES] {
            let mut serving = Serving::default();
            let taken = (0..20).filter(|node| serving.take(from(*node, 1), limits)).count();
            assert_eq!(taken, limits.per_address);
            assert!(serving.take(from(30, 2), limits), "another address is still served");
            assert!(serving.take(Some([31; 16]).into(), limits), "and one whose address is not known");
            serving.give_back(from(0, 1));
            assert!(serving.take(from(32, 1), limits), "given back");
        }
    }

    #[tokio::test]
    async fn a_publisher_is_streamed_from_a_few_at_a_time() {
        let line = line_to(&[0xD1; 16]);
        let mut held: Vec<_> = (0..10).filter_map(|_| line_to(&[0xD1; 16]).try_turn()).collect();
        assert_eq!(held.len(), STREAMS_PER_PUBLISHER);
        assert!(line_to(&[0xD2; 16]).try_turn().is_some(), "another publisher has its own line");
        assert!(!held[0].wanted());
        {
            let waiting = line.turn();
            tokio::pin!(waiting);
            assert!(futures::poll!(&mut waiting).is_pending());
            assert!(held[0].wanted());
        }
        assert!(!held[0].wanted(), "it stopped waiting");
        let waiting = line.turn();
        tokio::pin!(waiting);
        assert!(futures::poll!(&mut waiting).is_pending());
        held.pop();
        assert!(waiting.await.is_some(), "the next in line has its turn");
        assert!(!held[0].wanted());
    }

    #[test]
    fn a_line_is_deserted_only_once_every_turn_found_nobody() {
        let line = Arc::new(PublisherLine::new());
        let at = [None, Some(SocketAddr::from(([203, 0, 113, 7], 4662)))];
        let (mut a, mut b) = (line.try_turn().expect("a turn"), line.try_turn().expect("a turn"));
        for _ in 0..3 {
            assert!(!line.deserted(at, 3));
            a.missed(at);
            b.missed(at);
        }
        assert!(line.deserted(at, 3));
        assert!(!line.deserted([at[1], None], 3), "nothing is known of another address");
        a.reached();
        assert!(!line.deserted(at, 3));
        for _ in 0..6 {
            b.missed(at);
        }
        assert!(!line.deserted(at, 3), "a stream is connected");
        drop(a);
        assert!(line.deserted(at, 3));
    }

    #[test]
    fn a_begun_download_is_watched_until_forgotten() {
        let (id, hash) = ("feed-direct-watched", [0x3B; 16]);
        assert!(begin(id, hash, 1_000, publisher(None)));
        assert!(watched().iter().any(|(watched, _)| watched == id));
        assert_eq!(poll(id, 0, true, Instant::now()), Poll::Holding);
        forget(id);
        assert!(!watched().iter().any(|(watched, _)| watched == id));
    }
}
