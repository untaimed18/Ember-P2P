//! Friend browse-request queueing and dispatch.
//!
//! What belongs here: the per-friend FIFO of outstanding browse requests and
//! everything that manipulates it — enqueue, complete, cancel, session
//! rebinding, and the dispatcher that puts the queue head on the wire.
//!
//! What does not belong here: Ember session lifecycle (`retire_ember_session`
//! and friends live in the parent module because friend removal and transfer
//! paths retire sessions for reasons unrelated to browsing), and the command
//! handlers that decide *when* to browse.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::host::Emitter;

use super::ed2k;
use super::ed2k::messages::OP_EMULEPROT;
use super::{retire_ember_session, NetworkState};

/// A browse request is correlated to the exact authenticated friend TCP
/// session that carried its wire request. The ED2K browse response has no
/// request ID, so a per-friend FIFO alone is unsafe after a reconnect: an old
/// session's delayed response could otherwise be rendered as a new request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingBrowseRequest {
    pub(crate) request_id: String,
    pub(crate) session_id: u64,
    /// True once the wire request has been queued on `session_id`. A later
    /// enqueue must not transmit the current queue head a second time.
    pub(crate) dispatched: bool,
    /// Friends-only hashes the friend announced (`EMBER_EXT_BROWSE_SCOPE`)
    /// ahead of this request's answer. `None` when none arrived, which is
    /// what a peer that predates the scope frame always produces.
    pub(crate) scope: Option<HashSet<[u8; 16]>>,
    /// Distinct files the friend would list without the answer's size cap
    /// (`EMBER_EXT_BROWSE_SUMMARY`). `None` from a peer that predates it.
    pub(crate) total: Option<u32>,
    /// When the wire request was queued. Bounds how long an abandoned request
    /// may wait for its answer.
    pub(crate) dispatched_at: Option<std::time::Instant>,
    /// Set when the user cancelled this request after it was sent. It stays at
    /// the head to absorb the answer already on its way, which would otherwise
    /// be taken for the next request's, until [`ABANDONED_BROWSE_HOLD`] after
    /// it was sent, in case that answer never comes.
    pub(crate) abandoned: bool,
    /// What the user asked the friend to filter by, if anything.
    pub(crate) filter: Option<ed2k::multi_source::BrowseFilter>,
    /// The filter went out with the request (`EBR2`), so the answer is
    /// already narrowed to it. False for a friend that predates it.
    pub(crate) filtered: bool,
}

/// How long after sending a cancelled request still holds the head for its
/// answer. Matches the dialog's own browse timeout: a request cancelled by
/// that timeout is past the hold already and goes at once, so a retry is not
/// stuck behind an answer that is never coming.
const ABANDONED_BROWSE_HOLD: std::time::Duration = std::time::Duration::from_secs(30);

fn past_abandoned_hold(request: &PendingBrowseRequest) -> bool {
    request
        .dispatched_at
        .is_some_and(|at| at.elapsed() >= ABANDONED_BROWSE_HOLD)
}

/// What [`complete_browse_request`] did with an answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BrowseCompletion {
    /// The answer is for this live request.
    Deliver(String),
    /// The answer was for a request the user had cancelled; nobody is waiting.
    Absorbed,
}

pub(crate) type PendingBrowseRequests = HashMap<[u8; 16], VecDeque<PendingBrowseRequest>>;

/// Outstanding browse requests one friend may have queued at once.
///
/// A browse is one dialog against one friend, so a queue this deep already means
/// something is retrying rather than someone is browsing. The dedup on
/// `request_id` stops the same request being queued twice but says nothing about
/// how many *distinct* ones can pile up, and the dispatcher walks this queue
/// looking for a live head — so an unbounded one costs memory and lengthens
/// every dispatch.
const MAX_PENDING_BROWSE_PER_FRIEND: usize = 8;

pub(crate) fn enqueue_browse_request(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    request_id: String,
    session_id: u64,
) -> Result<(), ()> {
    let queue = pending.entry(friend).or_default();
    if queue.iter().any(|request| request.request_id == request_id) {
        return Err(());
    }
    if queue.len() >= MAX_PENDING_BROWSE_PER_FRIEND {
        return Err(());
    }
    queue.push_back(PendingBrowseRequest {
        request_id,
        session_id,
        dispatched: false,
        scope: None,
        total: None,
        dispatched_at: None,
        abandoned: false,
        filter: None,
        filtered: false,
    });
    Ok(())
}

/// Give a request just queued the filter the user asked for.
pub(crate) fn set_browse_filter(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    request_id: &str,
    filter: Option<ed2k::multi_source::BrowseFilter>,
) {
    if let Some(request) = pending
        .get_mut(&friend)
        .and_then(|queue| queue.iter_mut().find(|request| request.request_id == request_id))
    {
        request.filter = filter.filter(|filter| !filter.is_empty());
    }
}

/// Attach a scope frame to the request it precedes: the dispatched head bound
/// to the session that carried it. Anything else is unsolicited and dropped.
pub(crate) fn attach_browse_scope(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    session_id: u64,
    restricted: Vec<[u8; 16]>,
) -> bool {
    let Some(head) = pending.get_mut(&friend).and_then(|queue| queue.front_mut()) else {
        return false;
    };
    if head.session_id != session_id || !head.dispatched {
        return false;
    }
    head.scope = Some(restricted.into_iter().collect());
    true
}

/// The scope announced for the head request, if the answer came from the
/// session that request is bound to. Read before [`complete_browse_request`].
pub(crate) fn take_browse_scope(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    session_id: u64,
) -> Option<HashSet<[u8; 16]>> {
    let head = pending.get_mut(&friend)?.front_mut()?;
    if head.session_id != session_id {
        return None;
    }
    head.scope.take()
}

/// [`attach_browse_scope`] for a summary frame: same head, same session rule.
pub(crate) fn attach_browse_summary(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    session_id: u64,
    total: u32,
) -> bool {
    let Some(head) = pending.get_mut(&friend).and_then(|queue| queue.front_mut()) else {
        return false;
    };
    if head.session_id != session_id || !head.dispatched {
        return false;
    }
    head.total = Some(total);
    true
}

/// [`take_browse_scope`] for the summary total.
pub(crate) fn take_browse_total(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    session_id: u64,
) -> Option<u32> {
    let head = pending.get_mut(&friend)?.front_mut()?;
    if head.session_id != session_id {
        return None;
    }
    head.total.take()
}

/// Summary body version understood by [`parse_browse_summary`].
const BROWSE_SUMMARY_V1: u8 = 0x01;

/// `EMBER_EXT_BROWSE_SUMMARY` body: a version byte, then the total as a
/// little-endian `u32`.
pub(crate) fn encode_browse_summary(total: u32) -> Vec<u8> {
    let mut out = vec![BROWSE_SUMMARY_V1];
    out.extend_from_slice(&total.to_le_bytes());
    out
}

/// `None` for an unknown version or a short body. Bytes past the total are
/// ignored so a later version can append fields without breaking this one.
pub(crate) fn parse_browse_summary(body: &[u8]) -> Option<u32> {
    let (&version, rest) = body.split_first()?;
    if version != BROWSE_SUMMARY_V1 {
        return None;
    }
    let total: [u8; 4] = rest.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(total))
}

/// Scope body version understood by [`parse_browse_scope`].
const BROWSE_SCOPE_V1: u8 = 0x01;

/// Most hashes one scope frame may carry: a browse answer never lists more.
pub(crate) const MAX_BROWSE_SCOPE_HASHES: usize = 1_000;

/// `EMBER_EXT_BROWSE_SCOPE` body: a version byte, then the 16-byte ED2K hash
/// of every friends-only entry in the answer that follows.
pub(crate) fn encode_browse_scope<'a, I>(restricted: I) -> Vec<u8>
where
    I: IntoIterator<Item = &'a [u8; 16]>,
{
    let mut out = vec![BROWSE_SCOPE_V1];
    for hash in restricted.into_iter().take(MAX_BROWSE_SCOPE_HASHES) {
        out.extend_from_slice(hash);
    }
    out
}

/// `None` for an unknown version, a ragged body, or more hashes than any
/// browse answer can hold.
pub(crate) fn parse_browse_scope(body: &[u8]) -> Option<Vec<[u8; 16]>> {
    let (&version, hashes) = body.split_first()?;
    if version != BROWSE_SCOPE_V1
        || hashes.len() % 16 != 0
        || hashes.len() / 16 > MAX_BROWSE_SCOPE_HASHES
    {
        return None;
    }
    Some(hashes.as_chunks::<16>().0.to_vec())
}

/// Per friend, the hashes that friend last told us are friends-only on their
/// side, learned from browse scopes and file offers.
///
/// Consulted when a download names that friend as its origin, so the copy we
/// build inherits the restriction. Process-wide rather than on
/// `NetworkState` because it is written by the upload-event handler and read
/// by the start-download handler, and holds nothing that must survive a
/// restart: the flag it produces is persisted on the transfer itself.
fn friend_restricted_files() -> &'static std::sync::Mutex<FriendScopes> {
    static REGISTRY: std::sync::OnceLock<std::sync::Mutex<FriendScopes>> =
        std::sync::OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

fn with_friend_scopes<R>(apply: impl FnOnce(&mut FriendScopes) -> R) -> R {
    let mut registry = match friend_restricted_files().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    apply(&mut registry)
}

const MAX_TRACKED_FRIEND_SCOPES: usize = 1_024;
const MAX_RESTRICTED_PER_FRIEND: usize = 8_192;

/// Bounded, and failing closed at the bounds: a restriction that does not fit
/// widens to "everything from this friend" (or, when no more friends fit,
/// "everything from any untracked friend") rather than being dropped, since a
/// dropped entry would let the copy be republished.
#[derive(Default)]
struct FriendScopes {
    friends: HashMap<[u8; 16], FriendScope>,
    overflowed: bool,
}

#[derive(Default)]
struct FriendScope {
    restricted: HashSet<[u8; 16]>,
    overflowed: bool,
}

impl FriendScopes {
    fn record(&mut self, friend: [u8; 16], updates: impl IntoIterator<Item = ([u8; 16], bool)>) {
        for (hash, friends_only) in updates {
            if !friends_only {
                if let Some(scope) = self.friends.get_mut(&friend) {
                    scope.restricted.remove(&hash);
                }
                continue;
            }
            if !self.friends.contains_key(&friend) && self.friends.len() >= MAX_TRACKED_FRIEND_SCOPES
            {
                self.overflowed = true;
                return;
            }
            let scope = self.friends.entry(friend).or_default();
            if scope.restricted.len() >= MAX_RESTRICTED_PER_FRIEND {
                scope.overflowed = true;
            } else {
                scope.restricted.insert(hash);
            }
        }
        if self
            .friends
            .get(&friend)
            .is_some_and(|scope| scope.restricted.is_empty() && !scope.overflowed)
        {
            self.friends.remove(&friend);
        }
    }

    fn marks(&self, friend: [u8; 16], file_hash: &[u8; 16]) -> bool {
        match self.friends.get(&friend) {
            Some(scope) => scope.overflowed || scope.restricted.contains(file_hash),
            None => self.overflowed,
        }
    }

    fn forget(&mut self, friend: [u8; 16]) {
        self.friends.remove(&friend);
    }
}

/// Fold one browse answer into the registry: every listed hash takes the
/// restriction the friend just announced, and unlisted hashes keep theirs.
pub(crate) fn record_friend_listing<'a, I>(
    friend: [u8; 16],
    listed: I,
    restricted: &HashSet<[u8; 16]>,
) where
    I: IntoIterator<Item = &'a [u8; 16]>,
{
    with_friend_scopes(|scopes| {
        scopes.record(
            friend,
            listed.into_iter().map(|hash| (*hash, restricted.contains(hash))),
        )
    });
}

pub(crate) fn record_friend_offer(friend: [u8; 16], file_hash: [u8; 16], friends_only: bool) {
    with_friend_scopes(|scopes| scopes.record(friend, [(file_hash, friends_only)]));
}

/// Whether `friend` told us `file_hash` is friends-only on their side.
pub(crate) fn friend_marked_friends_only(friend: [u8; 16], file_hash: &[u8; 16]) -> bool {
    with_friend_scopes(|scopes| scopes.marks(friend, file_hash))
}

/// Whether any friend told us `file_hash` is friends-only on their side, for a
/// download that names none of them: started again from its history, or from a
/// copied link.
pub(crate) fn any_friend_marked_friends_only(file_hash: &[u8; 16]) -> bool {
    with_friend_scopes(|scopes| scopes.friends.values().any(|scope| scope.restricted.contains(file_hash)))
}

/// Drop what a removed or blocked friend told us. The global overflow flag is
/// deliberately left set: it stands for restrictions already lost.
pub(crate) fn forget_friend_scope(friend: [u8; 16]) {
    with_friend_scopes(|scopes| scopes.forget(friend));
}

/// Take the queue head only when the response came from the same session that
/// sent it. The caller must always run [`dispatch_browse_head`] afterward:
/// the next head may belong to a newer session.
pub(crate) fn complete_browse_request(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    session_id: u64,
) -> Option<BrowseCompletion> {
    let queue = pending.get_mut(&friend)?;
    if queue
        .front()
        .is_none_or(|request| request.session_id != session_id)
    {
        return None;
    }
    let head = queue.pop_front()?;
    if queue.is_empty() {
        pending.remove(&friend);
    }
    Some(if head.abandoned {
        BrowseCompletion::Absorbed
    } else {
        BrowseCompletion::Deliver(head.request_id)
    })
}

pub(crate) fn remove_browse_requests_for_session(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    session_id: u64,
) -> Vec<String> {
    let Some(queue) = pending.get_mut(&friend) else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    queue.retain(|request| {
        if request.session_id == session_id {
            removed.push(request.request_id.clone());
            false
        } else {
            true
        }
    });
    if queue.is_empty() {
        pending.remove(&friend);
    }
    removed
}

/// Cancel a request. `false` when there was no such request.
///
/// A request already sent stays at the head, marked abandoned, to absorb its
/// answer: the wire answer carries no request id, so it would otherwise be
/// shown as the next request's. Anything not yet on the wire just goes. The
/// session is left alone either way — closing it would drop the friend's chat
/// and everything else it carries just because a dialog was closed.
pub(crate) fn cancel_browse_request(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    request_id: &str,
) -> bool {
    let Some(queue) = pending.get_mut(&friend) else {
        return false;
    };
    let Some(position) = queue
        .iter()
        .position(|request| request.request_id == request_id)
    else {
        return false;
    };
    let request = &mut queue[position];
    if position == 0 && request.dispatched && !past_abandoned_hold(request) {
        request.abandoned = true;
        return true;
    }
    queue.remove(position);
    if queue.is_empty() {
        pending.remove(&friend);
    }
    true
}

/// Bind an on-demand browse placeholder (session ID 0) to the freshly opened
/// session before its first wire packet is queued.
pub(crate) fn bind_browse_request_to_session(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    request_id: &str,
    session_id: u64,
) -> Option<()> {
    let queue = pending.get_mut(&friend)?;
    let position = queue
        .iter()
        .position(|request| request.request_id == request_id)?;
    let request = queue.get_mut(position)?;
    if request.session_id != 0 {
        return None;
    }
    request.session_id = session_id;
    Some(())
}

pub(crate) fn remove_browse_request(
    pending: &mut PendingBrowseRequests,
    friend: [u8; 16],
    request_id: &str,
) -> Option<PendingBrowseRequest> {
    let queue = pending.get_mut(&friend)?;
    let position = queue
        .iter()
        .position(|request| request.request_id == request_id)?;
    let removed = queue.remove(position)?;
    if queue.is_empty() {
        pending.remove(&friend);
    }
    Some(removed)
}

pub(crate) fn browse_request_is_pending(
    pending: &PendingBrowseRequests,
    friend: [u8; 16],
    request_id: &str,
) -> bool {
    pending
        .get(&friend)
        .is_some_and(|queue| queue.iter().any(|request| request.request_id == request_id))
}

/// Tell a friend whose session just came up which `EMBER_FEATURE_*` this
/// build answers, so it sends a filtered browse only to a build that reads one.
pub(crate) async fn announce_ember_features(state: &NetworkState, friend: [u8; 16]) {
    let sessions = state.ember_sessions.read().await;
    if let Some(session) = sessions.get(&friend).filter(|h| h.is_fresh() && h.is_secure_v2()) {
        let _ = session.tx.try_send(ed2k::messages::build_ember_ext_frame(
            ed2k::messages::EMBER_EXT_FEATURES,
            &ed2k::messages::EMBER_FEATURES.to_le_bytes(),
        ));
    }
}

/// Browse answers one friend draws in [`BROWSE_SERVE_WINDOW`]. Each is a walk
/// of every shared file, and a filtered request costs its sender nothing, so a
/// friend typing into the filter box must not become a loop of walks here.
/// Far past what someone looking through a friend's files asks for.
const BROWSE_SERVES_PER_WINDOW: usize = 10;
const BROWSE_SERVE_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);
/// Ours to one friend are held to their limit over a longer window, so the
/// gaps they see after transit jitter never put one past it: a request over
/// it goes unanswered, and the dialog would wait out its timeout.
const BROWSE_ASK_WINDOW: std::time::Duration = std::time::Duration::from_secs(35);
const _: () = assert!(BROWSE_ASK_WINDOW.as_secs() > BROWSE_SERVE_WINDOW.as_secs());

type BrowseTimes = HashMap<[u8; 16], VecDeque<std::time::Instant>>;

fn take_browse_slot(
    slots: &'static std::sync::OnceLock<std::sync::Mutex<BrowseTimes>>,
    friend: &[u8; 16],
    window: std::time::Duration,
) -> bool {
    const MAX_FRIENDS: usize = 4096;
    let mut times = slots.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    if times.len() >= MAX_FRIENDS {
        times.retain(|_, times| times.back().is_some_and(|at| now.saturating_duration_since(*at) < window));
    }
    let times = times.entry(*friend).or_default();
    super::ember::channel::rate_window_allow(times, now, window, BROWSE_SERVES_PER_WINDOW)
}

/// Whether `friend` may have another browse answer now, taking it if so.
/// Taken before the walk, not after a send, as a friend's contact ask is.
pub(crate) fn browse_serve_allowed(friend: &[u8; 16]) -> bool {
    static SERVED: std::sync::OnceLock<std::sync::Mutex<BrowseTimes>> = std::sync::OnceLock::new();
    take_browse_slot(&SERVED, friend, BROWSE_SERVE_WINDOW)
}

/// The folder a friend's browse shows the file at `path` in: the name of the
/// deepest of `roots` holding it, then the folders between, `/`-separated.
/// Nothing above the shared folder, which would name the drive and the user.
/// Empty for a file in none of them.
pub(crate) fn browse_folder_of(path: &str, roots: &[String]) -> String {
    use crate::commands::share_browser::display_fs_path;
    use crate::search::index::normalize_path_key;
    let file = display_fs_path(std::path::Path::new(path));
    let Some(root) = roots
        .iter()
        .map(|root| display_fs_path(std::path::Path::new(root)))
        .filter(|root| crate::security::path_within_dir(&file, root))
        .max_by_key(String::len)
    else {
        return String::new();
    };
    let root_path = std::path::Path::new(&root);
    let name = root_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| unnamed_root_label(root_path));
    let mut below = match std::path::Path::new(&file).parent() {
        Some(parent) => parent.components(),
        None => return name,
    };
    let same = |a: std::path::Component, b: std::path::Component| {
        normalize_path_key(&a.as_os_str().to_string_lossy()) == normalize_path_key(&b.as_os_str().to_string_lossy())
    };
    for part in root_path.components() {
        if !below.next().is_some_and(|ours| same(ours, part)) {
            return name;
        }
    }
    std::iter::once(name)
        .chain(below.map(|part| part.as_os_str().to_string_lossy().into_owned()))
        .collect::<Vec<_>>()
        .join("/")
}

/// What a shared folder with no name of its own is shown as: a drive's letter
/// (`D:`), a network share's name (`media` for `\\nas\media`), never the
/// machine it is on.
fn unnamed_root_label(root: &std::path::Path) -> String {
    use std::path::{Component, Prefix};
    match root.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::UNC(_, share) | Prefix::VerbatimUNC(_, share) => share.to_string_lossy().into_owned(),
            Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => format!("{}:", char::from(letter)),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// A folder a friend's browse answer named, made safe to show: each part
/// stripped of what reorders or hides text, and parts that are empty, `.` or
/// `..` dropped.
pub(crate) fn clean_browse_folder(folder: &str) -> String {
    folder
        .split('/')
        .map(|part| crate::security::sanitize_remote_text(part, 128))
        .filter(|part| !part.is_empty() && part != "." && part != "..")
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether another browse request may go to `friend` now, taking it if so.
fn browse_ask_allowed(friend: &[u8; 16]) -> bool {
    static ASKED: std::sync::OnceLock<std::sync::Mutex<BrowseTimes>> = std::sync::OnceLock::new();
    take_browse_slot(&ASKED, friend, BROWSE_ASK_WINDOW)
}

pub(crate) fn send_browse_response_to_origin(
    reply_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    packet: Vec<u8>,
) -> Result<(), tokio::sync::mpsc::error::TrySendError<Vec<u8>>> {
    reply_tx.try_send(packet)
}

pub(crate) async fn dispatch_browse_head(
    state: &mut NetworkState,
    app_handle: &crate::host::AppHandle,
    friend: [u8; 16],
) {
    loop {
        let Some(head) = state
            .pending_browse_requests
            .get(&friend)
            .and_then(|queue| queue.front())
            .cloned()
        else {
            return;
        };
        if head.abandoned && past_abandoned_hold(&head) {
            // Its answer never came. Nobody is waiting on it, so no event.
            let _ =
                remove_browse_request(&mut state.pending_browse_requests, friend, &head.request_id);
            continue;
        }
        // Session ID 0 is a placeholder while an on-demand dial is in
        // progress. Its `EmberBrowseSessionReady` event will re-enter this
        // dispatcher after binding the real session ID.
        if head.session_id == 0 || head.dispatched {
            return;
        }

        let current = state.ember_sessions.read().await.get(&friend).cloned();
        let reason = match current {
            Some(handle) if handle.session_id() == head.session_id && handle.is_fresh() && !browse_ask_allowed(&friend) => {
                crate::commands::errors::coded(
                    "browse_too_fast",
                    "Asked for this friend's files too often; try again in a moment",
                )
            }
            Some(handle) if handle.session_id() == head.session_id && handle.is_fresh() => {
                let scope_aware = ed2k::messages::build_ember_ext_frame(
                    ed2k::messages::EMBER_EXT_BROWSE_SCOPE_AWARE,
                    &[],
                );
                // The filter only to a friend that said it reads one: to any
                // other, a request that is not exactly `EBR1` is a pre-v1 one.
                // That friend's answer is filtered here instead, by the dialog.
                let filter = head
                    .filter
                    .as_ref()
                    .filter(|_| handle.has_feature(ed2k::messages::EMBER_FEATURE_FILTERED_BROWSE));
                let request = match filter {
                    Some(filter) => ed2k::multi_source::encode_browse_request_v2(filter),
                    None => ed2k::multi_source::BROWSE_RESPONSE_V1_MAGIC.to_vec(),
                };
                let filtered = filter.is_some();
                let mut packet = Vec::with_capacity(6 + request.len());
                packet.push(OP_EMULEPROT);
                packet.extend_from_slice(&((1 + request.len()) as u32).to_le_bytes());
                packet.push(ed2k::messages::OP_EMBER_BROWSE_REQ);
                packet.extend_from_slice(&request);
                // Both or neither: the frame alone would take the request's
                // slot, and the request alone would get a listing without its
                // friends-only files. Same channel, so the frame arrives first.
                let sent = if handle.tx.capacity() < 2 && !handle.tx.is_closed() {
                    Err(tokio::sync::mpsc::error::TrySendError::Full(packet))
                } else {
                    handle.tx.try_send(scope_aware).and_then(|()| handle.tx.try_send(packet))
                };
                match sent {
                    Ok(()) => {
                        if let Some(request) = state
                            .pending_browse_requests
                            .get_mut(&friend)
                            .and_then(|queue| queue.front_mut())
                            .filter(|request| {
                                request.request_id == head.request_id
                                    && request.session_id == head.session_id
                            })
                        {
                            request.dispatched = true;
                            request.dispatched_at = Some(std::time::Instant::now());
                            request.filtered = filtered;
                        }
                        return;
                    }
                    // Full is a burst (a chat backlog flushed on reconnect),
                    // not a dead session: fail just this request.
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        crate::commands::errors::coded(
                            "browse_session_busy",
                            "Friend session is busy; try again in a moment",
                        )
                    }
                    Err(error) => {
                        let _ =
                            retire_ember_session(&state.ember_sessions, friend, head.session_id)
                                .await;
                        format!("Browse request could not be queued: {error}")
                    }
                }
            }
            Some(_) => "Browse session was replaced before the request was sent".into(),
            None => "Friend disconnected before the browse request was sent".into(),
        };

        // A stale head must never block a request already associated with the
        // current replacement session. Drop it and immediately inspect the
        // new head in the next loop iteration.
        let _ = remove_browse_request(&mut state.pending_browse_requests, friend, &head.request_id);
        let _ = app_handle.emit(
            "ember:browse-error",
            serde_json::json!({
                "user_hash": hex::encode(friend),
                "request_id": head.request_id,
                "reason": reason,
            }),
        );
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    fn dispatched_head(pending: &mut PendingBrowseRequests, friend: [u8; 16], session_id: u64) {
        enqueue_browse_request(pending, friend, "req".into(), session_id).unwrap();
        pending.get_mut(&friend).unwrap().front_mut().unwrap().dispatched = true;
    }

    #[test]
    fn a_browse_folder_starts_at_the_shared_folder_and_is_cleaned_when_read() {
        let sep = |path: &str| path.replace('/', std::path::MAIN_SEPARATOR_STR);
        let roots = vec![sep("/home/ann/Music"), sep("/home/ann/Music/Live"), sep("/data/Films")];
        assert_eq!(browse_folder_of(&sep("/home/ann/Music/Rock/Album/a.mp3"), &roots), "Music/Rock/Album");
        assert_eq!(browse_folder_of(&sep("/home/ann/Music/Live/2019/b.mp3"), &roots), "Live/2019", "the deepest share");
        assert_eq!(browse_folder_of(&sep("/data/Films/c.mkv"), &roots), "Films");
        assert_eq!(browse_folder_of(&sep("/elsewhere/d.mkv"), &roots), "");
        assert_eq!(browse_folder_of(&sep("/home/ann/Music/a.mp3"), &[]), "", "folders not shown");
        #[cfg(windows)]
        {
            let unc = vec![r"\\nas\media".to_string(), r"D:\".to_string()];
            assert_eq!(browse_folder_of(r"\\nas\media\Movies\a.mkv", &unc), "media/Movies", "not the machine's name");
            assert_eq!(browse_folder_of(r"D:\Films\b.mkv", &unc), "D:/Films");
        }

        assert_eq!(clean_browse_folder("Music/../Rock/./\u{202E}gpj.exe/"), "Music/Rock/gpj.exe");
        assert_eq!(clean_browse_folder(""), "");
    }

    #[test]
    fn requests_to_a_friend_stop_where_their_answers_would() {
        let friend = [0xB7; 16];
        for _ in 0..BROWSE_SERVES_PER_WINDOW {
            assert!(browse_ask_allowed(&friend));
        }
        assert!(!browse_ask_allowed(&friend));
        assert!(browse_ask_allowed(&[0xB8; 16]), "counted per friend");
    }

    #[test]
    fn browse_scope_round_trips_with_and_without_hashes() {
        let hashes = [[0x11u8; 16], [0x22u8; 16]];
        let body = encode_browse_scope(hashes.iter());
        assert_eq!(body.len(), 1 + 32);
        assert_eq!(parse_browse_scope(&body), Some(hashes.to_vec()));

        let empty = encode_browse_scope(std::iter::empty());
        assert_eq!(parse_browse_scope(&empty), Some(Vec::new()));
    }

    #[test]
    fn browse_scope_rejects_malformed_bodies() {
        assert_eq!(parse_browse_scope(&[]), None);
        let mut ragged = encode_browse_scope([[0x33u8; 16]].iter());
        ragged.push(0);
        assert_eq!(parse_browse_scope(&ragged), None);
        let mut future = encode_browse_scope([[0x33u8; 16]].iter());
        future[0] = 0x02;
        assert_eq!(parse_browse_scope(&future), None);
        let mut oversized = vec![BROWSE_SCOPE_V1];
        oversized.resize(1 + (MAX_BROWSE_SCOPE_HASHES + 1) * 16, 0xAA);
        assert_eq!(parse_browse_scope(&oversized), None);
    }

    #[test]
    fn browse_scope_attaches_only_to_the_dispatched_head_of_its_session() {
        let friend = [0x40u8; 16];
        let mut pending = PendingBrowseRequests::new();
        enqueue_browse_request(&mut pending, friend, "req".into(), 7).unwrap();
        assert!(!attach_browse_scope(&mut pending, friend, 7, vec![[1u8; 16]]));

        pending.get_mut(&friend).unwrap().front_mut().unwrap().dispatched = true;
        assert!(!attach_browse_scope(&mut pending, friend, 8, vec![[1u8; 16]]));
        assert!(attach_browse_scope(&mut pending, friend, 7, vec![[1u8; 16]]));

        assert_eq!(take_browse_scope(&mut pending, friend, 8), None);
        let scope = take_browse_scope(&mut pending, friend, 7).unwrap();
        assert!(scope.contains(&[1u8; 16]));
        assert_eq!(take_browse_scope(&mut pending, friend, 7), None);
    }

    #[test]
    fn browse_summary_round_trips_and_tolerates_appended_fields() {
        assert_eq!(parse_browse_summary(&encode_browse_summary(4_213)), Some(4_213));
        let mut extended = encode_browse_summary(9);
        extended.extend_from_slice(&[0xFF; 6]);
        assert_eq!(parse_browse_summary(&extended), Some(9));
    }

    #[test]
    fn browse_summary_rejects_short_or_unknown_bodies() {
        assert_eq!(parse_browse_summary(&[]), None);
        assert_eq!(parse_browse_summary(&[BROWSE_SUMMARY_V1, 1, 2, 3]), None);
        let mut future = encode_browse_summary(5);
        future[0] = 0x02;
        assert_eq!(parse_browse_summary(&future), None);
    }

    #[test]
    fn browse_summary_attaches_only_to_the_dispatched_head_of_its_session() {
        let friend = [0x44u8; 16];
        let mut pending = PendingBrowseRequests::new();
        enqueue_browse_request(&mut pending, friend, "req".into(), 7).unwrap();
        assert!(!attach_browse_summary(&mut pending, friend, 7, 10));

        pending.get_mut(&friend).unwrap().front_mut().unwrap().dispatched = true;
        assert!(!attach_browse_summary(&mut pending, friend, 8, 10));
        assert!(attach_browse_summary(&mut pending, friend, 7, 10));

        assert_eq!(take_browse_total(&mut pending, friend, 8), None);
        assert_eq!(take_browse_total(&mut pending, friend, 7), Some(10));
        assert_eq!(take_browse_total(&mut pending, friend, 7), None);
    }

    #[test]
    fn answer_without_a_scope_frame_reads_as_unrestricted() {
        let friend = [0x41u8; 16];
        let mut pending = PendingBrowseRequests::new();
        dispatched_head(&mut pending, friend, 3);
        assert_eq!(take_browse_scope(&mut pending, friend, 3), None);
    }

    #[test]
    fn friend_listing_marks_and_clears_restrictions() {
        let friend = [0x42u8; 16];
        let private = [0xA1u8; 16];
        let public = [0xA2u8; 16];
        let restricted: HashSet<[u8; 16]> = [private].into_iter().collect();
        record_friend_listing(friend, [private, public].iter(), &restricted);
        assert!(friend_marked_friends_only(friend, &private));
        assert!(!friend_marked_friends_only(friend, &public));
        assert!(!friend_marked_friends_only([0x43u8; 16], &private));

        // Relisted without the scope (an older build, or the owner made it
        // public): the restriction is lifted.
        record_friend_listing(friend, [private].iter(), &HashSet::new());
        assert!(!friend_marked_friends_only(friend, &private));
    }

    #[test]
    fn a_full_friend_scope_restricts_everything_from_that_friend() {
        let friend = [0x50u8; 16];
        let other = [0x51u8; 16];
        let mut scopes = FriendScopes::default();
        scopes.record(
            friend,
            (0..MAX_RESTRICTED_PER_FRIEND as u32).map(|i| {
                let mut hash = [0u8; 16];
                hash[..4].copy_from_slice(&i.to_le_bytes());
                (hash, true)
            }),
        );
        let never_listed = [0xFFu8; 16];
        assert!(!scopes.marks(friend, &never_listed));

        scopes.record(friend, [([0xFEu8; 16], true)]);
        assert!(scopes.marks(friend, &never_listed), "overflow fails closed");
        assert!(!scopes.marks(other, &never_listed), "other friends are unaffected");

        scopes.forget(friend);
        assert!(!scopes.marks(friend, &never_listed));
    }

    #[test]
    fn a_full_registry_restricts_every_untracked_friend() {
        let mut scopes = FriendScopes::default();
        for i in 0..MAX_TRACKED_FRIEND_SCOPES as u32 {
            let mut friend = [0u8; 16];
            friend[..4].copy_from_slice(&i.to_le_bytes());
            scopes.record(friend, [([0xA0u8; 16], true)]);
        }
        let tracked = [0u8; 16];
        let untracked = [0xEEu8; 16];
        assert!(!scopes.marks(untracked, &[0xA1u8; 16]));
        assert!(!scopes.marks(tracked, &[0xA1u8; 16]));

        // An unrestricted-only update needs no slot and changes nothing.
        scopes.record(untracked, [([0xA1u8; 16], false)]);
        assert!(!scopes.marks(untracked, &[0xA1u8; 16]));

        scopes.record(untracked, [([0xA1u8; 16], true)]);
        assert!(scopes.marks(untracked, &[0xA2u8; 16]), "lost restriction fails closed");
        assert!(!scopes.marks(tracked, &[0xA1u8; 16]), "tracked friends keep exact answers");
        assert!(scopes.marks(tracked, &[0xA0u8; 16]));

        scopes.forget(tracked);
        assert!(scopes.marks(tracked, &[0xA1u8; 16]), "overflow outlives a forget");
    }

    #[test]
    fn forgetting_a_friend_drops_their_restrictions() {
        let friend = [0x52u8; 16];
        let file = [0xC1u8; 16];
        record_friend_offer(friend, file, true);
        assert!(friend_marked_friends_only(friend, &file));
        forget_friend_scope(friend);
        assert!(!friend_marked_friends_only(friend, &file));
    }

    #[test]
    fn friend_offer_marks_and_clears_restrictions() {
        let friend = [0x44u8; 16];
        let file = [0xB1u8; 16];
        record_friend_offer(friend, file, true);
        assert!(friend_marked_friends_only(friend, &file));
        record_friend_offer(friend, file, false);
        assert!(!friend_marked_friends_only(friend, &file));
    }
}
