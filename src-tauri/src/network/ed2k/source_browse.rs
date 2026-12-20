//! Browsing the shared files of an eD2K download source: eMule's "View Files"
//! (`CUpDownClient::RequestSharedFileList`), asked of any client, not only
//! friends.
//!
//! What belongs here: the asking side of `OP_ASKSHAREDDIRS` /
//! `OP_ASKSHAREDFILES` and the reading of their answers, the per-peer record
//! of whether a peer allows it, and the three ways a request reaches the peer —
//! over a download connection already open to it, over one dialed for it, or
//! over the connection a firewalled peer opens when it calls us back.
//!
//! What does not: answering those requests (`upload.rs`), and browsing a
//! friend, which is Ember's own protocol over the friend session
//! (`network::browse`).
//!
//! eMule keeps one socket per client and drops the older one when a second
//! arrives (see `peer_sessions`), so a peer we are already connected to has to
//! be asked on that connection. A [`Tap`] sits under the download side's
//! reader and writer: it slips our request in between the download side's own
//! frames and takes the answers out before the download side reads them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::task::{ready, Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;
use tracing::{debug, info};

use crate::commands::errors::coded;
use crate::host::Emitter;

use super::messages::{
    PeerCapabilities, OP_ASKSHAREDDENIEDANS, OP_ASKSHAREDDIRS, OP_ASKSHAREDDIRSANS,
    OP_ASKSHAREDFILES, OP_ASKSHAREDFILESANSWER, OP_ASKSHAREDFILESDIR, OP_ASKSHAREDFILESDIRANS,
    OP_EDONKEYHEADER, OP_EMULEPROT,
};
use super::peer_sessions::{self, PeerSession};

type DynRead = Box<dyn AsyncRead + Unpin + Send>;
type DynWrite = Box<dyn AsyncWrite + Unpin + Send>;

const OP_PACKEDPROT: u8 = 0xD4;

/// Most files one browse lists. High enough for large eMule shares, bounded
/// for memory; the dialog windows the table so every row stays responsive.
pub(crate) const MAX_LISTED_FILES: usize = 25_000;
/// Most folders asked about. eMule lists one per shared folder and category.
const MAX_FOLDERS: usize = 256;
/// Longest folder name echoed back in `OP_ASKSHAREDFILESDIR`. Caps the total
/// bytes written back to a peer from a single `OP_ASKSHAREDDIRSANS` reply.
const MAX_FOLDER_NAME_BYTES: usize = 512;
/// How long a pre-start `cancel(request_id)` stays remembered so an in-flight
/// `NetworkCommand::BrowseSource` arriving right behind it does not start.
const CANCEL_MEMORY: Duration = Duration::from_secs(60);
const MAX_CANCELLED_IDS: usize = 256;
/// Largest answer frame taken off a connection; the download side's own
/// limit, so anything bigger fails there exactly as it did before.
const MAX_ANSWER_FRAME: usize = 2 * 1024 * 1024;
/// How long a reachable peer has to connect and answer.
const DIRECT_DEADLINE: Duration = Duration::from_secs(45);
/// How long a firewalled peer has to call back and answer. The callback goes
/// out on the next five-second source sweep and the buddy or server relays it.
const CALLBACK_DEADLINE: Duration = Duration::from_secs(100);
/// Time a peer is given to answer once a connection to it is found, however
/// late in the wait for that connection it came.
const MIN_ANSWER_TIME: Duration = Duration::from_secs(30);
/// How long a download connection closing mid-browse is kept open for the
/// rest of the answer.
const LINGER: Duration = Duration::from_secs(30);
/// How often a browse waiting on a busy peer looks again.
const BUSY_POLL: Duration = Duration::from_millis(500);
/// Gap kept between two browses of one peer.
const MIN_BROWSE_GAP: Duration = Duration::from_secs(15);
/// Browses running at once.
const MAX_CONCURRENT: usize = 4;
/// Peers whose Hello is remembered for the "B" badge and for routing.
const MAX_DIRECTORY: usize = 8_192;
/// eMule's `SO_MLDONKEY`, which answers no folder requests.
const SO_MLDONKEY: u8 = 10;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// What each peer said about itself

#[derive(Clone, Copy, Debug)]
pub(crate) struct PeerRecord {
    pub ip: Ipv4Addr,
    pub listen_port: u16,
    remote_port: u16,
    pub high_id: bool,
    pub connect_options: u8,
    pub view_shared_files: Option<bool>,
    /// The peer refused a browse with `OP_ASKSHAREDDENIEDANS` this session
    /// (typically "Friends only" in eMule, whose Hello still advertises
    /// `m_fNoViewSharedFiles == 0`). Kept across later Hellos so the "B"
    /// badge stays off instead of lighting up again on the next re-ask.
    denied: bool,
    seen: Instant,
}

/// Keyed by `(ip, user_hash)` rather than `user_hash` alone: an unverified
/// `OP_HELLO` from another IP claiming a peer's public hash writes its own
/// row and cannot overwrite, redirect, or poison the real peer's entry.
fn directory() -> MutexGuard<'static, HashMap<(Ipv4Addr, [u8; 16]), PeerRecord>> {
    static DIRECTORY: OnceLock<Mutex<HashMap<(Ipv4Addr, [u8; 16]), PeerRecord>>> = OnceLock::new();
    lock(DIRECTORY.get_or_init(Mutex::default))
}

/// Remember what a peer's Hello said, from a connection at `addr`.
pub(crate) fn note_peer(user_hash: [u8; 16], addr: SocketAddr, caps: &PeerCapabilities) {
    let IpAddr::V4(ip) = addr.ip() else {
        return;
    };
    // `0.0.0.0/8` is unspecified or a relayed upload session's stand-in IP.
    if user_hash == [0u8; 16] || ip.octets()[0] == 0 {
        return;
    }
    let key = (ip, user_hash);
    let mut peers = directory();
    if peers.len() >= MAX_DIRECTORY && !peers.contains_key(&key) {
        let drop_n = (peers.len() / 8).max(1);
        let mut oldest: Vec<(Instant, (Ipv4Addr, [u8; 16]))> =
            peers.iter().map(|(k, p)| (p.seen, *k)).collect();
        oldest.sort_unstable_by_key(|(seen, _)| *seen);
        for (_, k) in oldest.into_iter().take(drop_n) {
            peers.remove(&k);
        }
    }
    let existing = peers.get(&key).copied();
    let denied = existing.is_some_and(|p| p.denied);
    let prev_opts = existing.map(|p| p.connect_options).unwrap_or(0);
    peers.insert(
        key,
        PeerRecord {
            ip,
            listen_port: caps.tcp_port,
            remote_port: addr.port(),
            high_id: reachable(caps),
            connect_options: prev_opts | caps.crypt_options_byte(),
            view_shared_files: if denied { Some(false) } else { caps.view_shared_files },
            denied,
            seen: Instant::now(),
        },
    );
}

/// Remember that this peer refused our browse, so its "B" badge clears and
/// stays off for the rest of the session even if it greets us again.
pub(crate) fn mark_denied(user_hash: Option<[u8; 16]>, ip: Ipv4Addr, port: u16) -> Option<[u8; 16]> {
    let mut peers = directory();
    let key = match (ip.octets()[0] != 0, user_hash.filter(|h| *h != [0u8; 16])) {
        (true, Some(hash)) => Some((ip, hash)),
        (true, None) if port != 0 => peers
            .iter()
            .filter(|((p_ip, _), p)| *p_ip == ip && (p.listen_port == port || p.remote_port == port))
            .max_by_key(|(_, p)| p.seen)
            .map(|(k, _)| *k),
        (false, Some(hash)) => peers
            .iter()
            .filter(|((_, h), _)| *h == hash)
            .max_by_key(|(_, p)| p.seen)
            .map(|(k, _)| *k),
        _ => None,
    };
    if let Some(key) = key {
        if let Some(record) = peers.get_mut(&key) {
            record.denied = true;
            record.view_shared_files = Some(false);
        }
        return Some(key.1);
    }
    user_hash.filter(|h| *h != [0u8; 16])
}

/// Whether a peer accepts connections, by its Hello. An ID of 0 is a client
/// on no server and no Kad, or one that sent none; eMule dials those as
/// HighID (`BaseClient.cpp` `TryToConnect`), given a port to dial.
fn reachable(caps: &PeerCapabilities) -> bool {
    if caps.client_id == 0 {
        return caps.tcp_port != 0;
    }
    caps.is_high_id()
}

/// Where a browsed peer can be dialed to download from, when it can be.
fn dial_address(target: &Target) -> Option<SocketAddrV4> {
    known_peer(target.user_hash, target.ip, target.port)
        .filter(|(_, peer)| peer.high_id && peer.listen_port != 0 && peer.ip.octets()[0] != 0)
        .map(|(_, peer)| SocketAddrV4::new(peer.ip, peer.listen_port))
}

/// The peer a source row names. When `ip` is concrete (outside `0.0.0.0/8`),
/// only records at that IP match — a stranger at another IP claiming the same
/// unverified user hash cannot shadow it. Only an unspecified-IP LowID target
/// falls back to matching by user hash across IPs.
pub(crate) fn known_peer(
    user_hash: Option<[u8; 16]>,
    ip: Ipv4Addr,
    port: u16,
) -> Option<([u8; 16], PeerRecord)> {
    let peers = directory();
    let hash = user_hash.filter(|h| *h != [0u8; 16]);
    if ip.octets()[0] != 0 {
        if let Some(hash) = hash {
            if let Some(record) = peers.get(&(ip, hash)) {
                return Some((hash, *record));
            }
        }
        if port != 0 {
            return peers
                .iter()
                .filter(|((p_ip, _), p)| {
                    *p_ip == ip && (p.listen_port == port || p.remote_port == port)
                })
                .max_by_key(|(_, p)| p.seen)
                .map(|((_, h), p)| (*h, *p));
        }
        return None;
    }
    hash.and_then(|hash| {
        peers
            .iter()
            .filter(|((_, h), _)| *h == hash)
            .max_by_key(|(_, p)| p.seen)
            .map(|((_, h), p)| (*h, *p))
    })
}

/// Whether the source at `ip:port` lets others view its files, for its row.
pub fn peer_browsable(user_hash: Option<[u8; 16]>, ip: &str, port: u16) -> Option<bool> {
    let ip = ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
    known_peer(user_hash, ip, port).and_then(|(_, p)| p.view_shared_files)
}

/// Listening port this peer advertised in its Hello this session, if known.
pub fn peer_listen_port(user_hash: Option<[u8; 16]>, ip: &str) -> Option<u16> {
    let ip = ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
    known_peer(user_hash, ip, 0)
        .map(|(_, p)| p.listen_port)
        .filter(|port| *port != 0)
}

/// Whether to ask a peer folder by folder, as eMule decides
/// (`BaseClient.cpp:540`, `:671`, `:768`): any client whose Hello names its
/// eMule version (`0x99 >= 0x28`), or whose EmuleInfo is from 0.28 on, unless
/// it is MLDonkey (`SO_MLDONKEY` clears `m_fSharedDirectories` in `BaseClient.cpp:671`).
fn asks_by_folder(caps: &PeerCapabilities) -> bool {
    caps.emule_version_byte >= 0x28 && caps.compatible_client != SO_MLDONKEY
}

// ---------------------------------------------------------------------------
// The answer

/// One file a peer listed, as the browse dialog shows it.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub(crate) struct ListedFile {
    pub hash: String,
    pub size: u64,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bitrate: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
}

#[derive(Debug, Default)]
pub(crate) struct Listing {
    pub files: Vec<ListedFile>,
    seen: HashSet<[u8; 16]>,
    /// Records the answers declared beyond those that could be read.
    unread: usize,
}

impl Listing {
    /// Distinct files the peer listed, kept or not.
    pub fn total(&self) -> usize {
        self.seen.len() + self.unread
    }

    /// Fold in one answer's records: `<count 4>(<HASH 16><ID 4><PORT 2><tags>)`,
    /// the layout of a server search result (`SearchList.cpp`).
    fn add(&mut self, records: &[u8], folder: Option<&str>) {
        let declared = records
            .get(..4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
            .unwrap_or(0);
        // Once the file cap is reached, count the remaining declared entries
        // without parsing or inserting into `self.seen` so memory stays
        // strictly bounded by `MAX_LISTED_FILES`.
        if self.files.len() >= MAX_LISTED_FILES {
            self.unread = self.unread.saturating_add(declared.min(1_000_000));
            return;
        }
        let Ok((results, _)) = super::server::parse_offered_files(records, MAX_LISTED_FILES) else {
            return;
        };
        let parsed = results.len();
        self.unread = self
            .unread
            .saturating_add(declared.saturating_sub(parsed).min(1_000_000));
        for (idx, record) in results.into_iter().enumerate() {
            if self.files.len() >= MAX_LISTED_FILES {
                self.unread = self.unread.saturating_add(parsed - idx);
                break;
            }
            let name = crate::security::sanitize_remote_text(&record.file_name, 255);
            if name.is_empty() {
                continue;
            }
            if !self.seen.insert(record.file_hash) {
                continue;
            }
            self.files.push(ListedFile {
                hash: hex::encode(record.file_hash),
                size: record.file_size,
                name,
                folder: folder.filter(|f| !f.is_empty()).map(str::to_owned),
                duration: record.media.duration,
                bitrate: record.media.bitrate,
                codec: record
                    .media
                    .codec
                    .map(|codec| crate::security::sanitize_remote_text(&codec, 32))
                    .filter(|codec| !codec.is_empty()),
            });
        }
    }
}

/// How a folder an eMule peer named is shown: eMule's own pseudo-names (a
/// folder's last part, `!Incomplete Files`, `!Other`) as they are, and only
/// the last part of a full path, which older clients send.
fn shown_folder(raw: &[u8]) -> String {
    let text = super::server::decode_wire_text(raw);
    let trimmed = text.trim_end_matches(['\\', '/']);
    let last = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    crate::network::browse::clean_browse_folder(last)
}

/// An eD2K string: `<len 2><bytes>`, read from the front of `data`.
fn read_string(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u16::from_le_bytes([*data.first()?, *data.get(1)?]) as usize;
    let text = data.get(2..2 + len)?;
    Some((text, &data[2 + len..]))
}

/// `OP_ASKSHAREDDIRSANS`: `<count 4>(<string>)[count]`, raw so each can be
/// sent back exactly as it came (`ListenSocket.cpp:781`).
fn parse_folder_list(payload: &[u8]) -> Vec<Vec<u8>> {
    let Some(count) = payload.get(..4) else {
        return Vec::new();
    };
    let count = u32::from_le_bytes([count[0], count[1], count[2], count[3]]) as usize;
    let mut rest = &payload[4..];
    let mut folders = Vec::new();
    let mut seen = HashSet::new();
    for _ in 0..count.min(MAX_FOLDERS) {
        let Some((folder, tail)) = read_string(rest) else {
            break;
        };
        rest = tail;
        if !folder.is_empty()
            && folder.len() <= MAX_FOLDER_NAME_BYTES
            && seen.insert(folder.to_vec())
        {
            folders.push(folder.to_vec());
        }
    }
    folders
}

fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload.len());
    out.push(OP_EDONKEYHEADER);
    out.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
    out.push(opcode);
    out.extend_from_slice(payload);
    out
}

fn folder_request(folder: &[u8]) -> Vec<u8> {
    let len = folder.len().min(u16::MAX as usize);
    let mut payload = Vec::with_capacity(2 + len);
    payload.extend_from_slice(&(len as u16).to_le_bytes());
    payload.extend_from_slice(&folder[..len]);
    frame(OP_ASKSHAREDFILESDIR, &payload)
}

fn is_browse_answer(opcode: u8) -> bool {
    matches!(
        opcode,
        OP_ASKSHAREDFILESANSWER
            | OP_ASKSHAREDDIRSANS
            | OP_ASKSHAREDFILESDIRANS
            | OP_ASKSHAREDDENIEDANS
    )
}

#[derive(Debug, PartialEq)]
enum Step {
    Ignore,
    Send(Vec<Vec<u8>>),
    /// `false` when the peer refused.
    Done(bool),
}

/// One browse's progress through the peer's answers.
#[derive(Debug)]
struct BrowseState {
    by_folder: bool,
    folders_listed: bool,
    folders_owed: usize,
    listing: Listing,
}

impl BrowseState {
    fn new(by_folder: bool) -> Self {
        Self {
            by_folder,
            folders_listed: false,
            folders_owed: 0,
            listing: Listing::default(),
        }
    }

    fn request(&self) -> Vec<u8> {
        frame(if self.by_folder { OP_ASKSHAREDDIRS } else { OP_ASKSHAREDFILES }, &[])
    }

    fn on_answer(&mut self, opcode: u8, payload: &[u8]) -> Step {
        match opcode {
            OP_ASKSHAREDDENIEDANS => Step::Done(false),
            OP_ASKSHAREDFILESANSWER => {
                self.listing.add(payload, None);
                Step::Done(true)
            }
            OP_ASKSHAREDDIRSANS if self.by_folder && !self.folders_listed => {
                self.folders_listed = true;
                let folders = parse_folder_list(payload);
                if folders.is_empty() {
                    return Step::Done(true);
                }
                self.folders_owed = folders.len();
                Step::Send(folders.iter().map(|f| folder_request(f)).collect())
            }
            OP_ASKSHAREDFILESDIRANS if self.folders_owed > 0 => {
                if let Some((folder, records)) = read_string(payload) {
                    self.listing.add(records, Some(&shown_folder(folder)));
                }
                self.folders_owed -= 1;
                if self.folders_owed == 0 {
                    Step::Done(true)
                } else {
                    Step::Ignore
                }
            }
            _ => Step::Ignore,
        }
    }
}

// ---------------------------------------------------------------------------
// Asking on a connection the download side owns

/// How a browse over a tapped connection ended.
#[derive(Debug, PartialEq, Eq)]
enum TapOutcome {
    Complete,
    Refused,
    Closed,
}

struct TapEnd {
    outcome: TapOutcome,
    listing: Listing,
}

struct TapSession {
    state: BrowseState,
    done: oneshot::Sender<TapEnd>,
}

impl TapSession {
    fn finish(self, outcome: TapOutcome) {
        let _ = self.done.send(TapEnd {
            outcome,
            listing: self.state.listing,
        });
    }
}

#[derive(Default)]
struct TapSessionState {
    active: Option<TapSession>,
    /// True once a browse on this connection was cancelled or timed out while
    /// waiting for peer replies; keeps swallowing late `OP_ASKSHARED*` frames
    /// until the next `begin()` so replies larger than `upload.rs`'s 512 KiB
    /// packet cap can never leak into the upload reader even if the socket was
    /// backpressured longer than a fixed wall-clock window.
    abandoned: bool,
}

/// The writer half: the connection owner's writer, our frames waiting for a
/// gap between its own, and where its current frame stands.
struct WriterSide {
    inner: DynWrite,
    header: [u8; 5],
    header_len: usize,
    remaining: usize,
    /// Bytes of the single browse frame currently mid-write.
    current_out: VecDeque<u8>,
    /// Whole unsent browse frames; dropped cleanly on `abandon()`.
    queued_out: VecDeque<Vec<u8>>,
    unflushed: bool,
    /// Set while the writer task itself is awaiting write readiness on `inner`.
    /// `Tap::pump` backs off while this is `Some` so it never overwrites the
    /// writer task's socket readiness registration.
    writer_waker: Option<Waker>,
}

impl WriterSide {
    /// Whether the connection owner is between frames.
    fn at_boundary(&self) -> bool {
        self.header_len == 0 && self.remaining == 0
    }

    fn has_outbound(&self) -> bool {
        !self.current_out.is_empty() || !self.queued_out.is_empty()
    }

    fn drop_unsent(&mut self) {
        self.queued_out.clear();
    }

    fn track(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.remaining > 0 {
                let n = self.remaining.min(bytes.len());
                self.remaining -= n;
                bytes = &bytes[n..];
                continue;
            }
            let n = (self.header.len() - self.header_len).min(bytes.len());
            self.header[self.header_len..self.header_len + n].copy_from_slice(&bytes[..n]);
            self.header_len += n;
            bytes = &bytes[n..];
            if self.header_len == self.header.len() {
                self.remaining = u32::from_le_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]) as usize;
                self.header_len = 0;
            }
        }
    }

    /// Write every frame of ours that is waiting. Once one has started the
    /// owner waits for all of them, so its frames never split ours.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.current_out.is_empty() {
                let Some(next) = self.queued_out.pop_front() else {
                    return Poll::Ready(Ok(()));
                };
                self.current_out = next.into();
            }
            let (chunk, _) = self.current_out.as_slices();
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, chunk))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.current_out.drain(..n);
            self.unflushed = true;
        }
    }
}

/// One live peer connection a browse can be asked over. Shared by its
/// [`TapReader`] and [`TapWriter`]; gone when both are.
pub(crate) struct Tap {
    id: u64,
    user_hash: [u8; 16],
    ip: Ipv4Addr,
    listen_port: u16,
    remote_port: u16,
    /// True for connections owned by `multi_source.rs` (dialed by us or
    /// admitted via a pending KAD/server callback); false for unsolicited
    /// inbound upload connections. Only `from_download` taps may match a
    /// callback target across IPs, so an unauthenticated stranger connecting
    /// to our upload listener cannot hijack another peer's browse by claiming
    /// its public `user_hash`.
    from_download: bool,
    by_folder: bool,
    view_shared_files: Option<bool>,
    writer: Mutex<WriterSide>,
    reader_waker: Mutex<Option<Waker>>,
    session: Mutex<TapSessionState>,
}

impl Tap {
    fn serves(&self, target: &Target) -> bool {
        if target.ip.octets()[0] != 0 {
            if self.ip == target.ip {
                if let Some(hash) = target.user_hash {
                    return hash == self.user_hash;
                }
                return target.port != 0
                    && (target.port == self.listen_port || target.port == self.remote_port);
            }
            return self.from_download
                && target.allow_nat_change
                && target.user_hash.is_some_and(|hash| hash == self.user_hash);
        }
        self.from_download && target.user_hash.is_some_and(|hash| hash == self.user_hash)
    }

    /// Whether a browse is actively waiting on this connection's answers.
    pub(crate) fn capturing(&self) -> bool {
        lock(&self.session).active.is_some()
    }

    /// Whether `TapReader` should swallow browse answers (active browse or
    /// post-cancel drain).
    fn should_capture(&self) -> bool {
        let session = lock(&self.session);
        session.active.is_some() || session.abandoned
    }

    fn enqueue(&self, frames: Vec<Vec<u8>>) {
        {
            let mut writer = lock(&self.writer);
            writer.queued_out.extend(frames);
        }
        if let Some(waker) = lock(&self.reader_waker).as_ref() {
            waker.wake_by_ref();
        }
    }

    /// Put waiting frames on the wire from the read side when the writer task
    /// is idle. If the writer task is already awaiting write readiness on
    /// `inner` (`writer_waker.is_some()`), back off so we never steal its
    /// reactor waker — `TapWriter` drains `queued_out` itself once writable.
    fn pump(&self, cx: &mut Context<'_>) {
        let mut writer = lock(&self.writer);
        if (!writer.has_outbound() && !writer.unflushed)
            || !writer.at_boundary()
            || writer.writer_waker.is_some()
        {
            return;
        }
        match writer.poll_drain(cx) {
            Poll::Ready(Ok(())) => {}
            // The owner meets the same error on its next write.
            Poll::Ready(Err(_)) => {
                writer.current_out.clear();
                writer.queued_out.clear();
                return;
            }
            Poll::Pending => return,
        }
        if writer.unflushed {
            if let Poll::Ready(result) = Pin::new(&mut writer.inner).poll_flush(cx) {
                writer.unflushed = false;
                let _ = result;
            }
        }
    }

    /// Start a browse, or `None` while another is running here.
    fn begin(&self) -> Option<oneshot::Receiver<TapEnd>> {
        let (done, rx) = oneshot::channel();
        let state = BrowseState::new(self.by_folder);
        let request = state.request();
        {
            let mut session = lock(&self.session);
            if session.active.is_some() {
                return None;
            }
            session.abandoned = false;
            session.active = Some(TapSession { state, done });
        }
        self.enqueue(vec![request]);
        Some(rx)
    }

    /// Stop waiting for answers, keeping what has come, cancelling any unsent
    /// queued folder asks, and draining late replies already in flight.
    fn abandon(&self) -> Option<Listing> {
        lock(&self.writer).drop_unsent();
        let mut session = lock(&self.session);
        let taken = session.active.take().map(|s| s.state.listing);
        if taken.is_some() {
            session.abandoned = true;
        }
        taken
    }

    fn on_answer(&self, opcode: u8, payload: &[u8]) {
        let mut session = lock(&self.session);
        let Some(current) = session.active.as_mut() else {
            return;
        };
        match current.state.on_answer(opcode, payload) {
            Step::Ignore => {}
            Step::Send(frames) => {
                drop(session);
                self.enqueue(frames);
            }
            Step::Done(answered) => {
                if let Some(done) = session.active.take() {
                    drop(session);
                    done.finish(if answered { TapOutcome::Complete } else { TapOutcome::Refused });
                }
            }
        }
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        if let Some(session) = lock(&self.session).active.take() {
            session.finish(TapOutcome::Closed);
        }
        lock(registry()).taps.remove(&self.id);
    }
}

enum TapRead {
    Header,
    Forward { header_sent: usize, remaining: usize },
    Capture { opcode: u8, body: Vec<u8>, remaining: usize },
    Transparent,
}

const HEADER_LEN: usize = 6;

/// Reader under the download side's: passes every frame through, except the
/// answers to a browse running here.
pub(crate) struct TapReader {
    inner: DynRead,
    tap: Arc<Tap>,
    header: [u8; HEADER_LEN],
    header_len: usize,
    state: TapRead,
    replay: Vec<u8>,
    replay_pos: usize,
}

impl TapReader {
    /// Decide what to do with the frame whose header was just read, and
    /// return an empty answer to hand over at once.
    fn begin_frame(&mut self) -> Option<u8> {
        self.header_len = 0;
        let proto = self.header[0];
        let len = u32::from_le_bytes([self.header[1], self.header[2], self.header[3], self.header[4]])
            as usize;
        let opcode = self.header[5];
        if !matches!(proto, OP_EDONKEYHEADER | OP_EMULEPROT | OP_PACKEDPROT) || len == 0 {
            // Not framing we can follow; the download side fails on it as it
            // would have without us.
            self.replay = self.header.to_vec();
            self.replay_pos = 0;
            self.state = TapRead::Transparent;
            return None;
        }
        let body = len - 1;
        if proto == OP_EDONKEYHEADER
            && is_browse_answer(opcode)
            && body <= MAX_ANSWER_FRAME
            && self.tap.should_capture()
        {
            if body == 0 {
                self.state = TapRead::Header;
                return Some(opcode);
            }
            self.state = TapRead::Capture {
                opcode,
                body: Vec::with_capacity(body.min(64 * 1024)),
                remaining: body,
            };
        } else {
            self.state = TapRead::Forward {
                header_sent: 0,
                remaining: body,
            };
        }
        None
    }
}

impl AsyncRead for TapReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        {
            let mut waker = lock(&this.tap.reader_waker);
            if !waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *waker = Some(cx.waker().clone());
            }
        }
        this.tap.pump(cx);
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.replay_pos < this.replay.len() {
                let n = (this.replay.len() - this.replay_pos).min(buf.remaining());
                buf.put_slice(&this.replay[this.replay_pos..this.replay_pos + n]);
                this.replay_pos += n;
                return Poll::Ready(Ok(()));
            }
            match &mut this.state {
                TapRead::Transparent => return Pin::new(&mut this.inner).poll_read(cx, buf),
                TapRead::Header => {
                    let mut rb = ReadBuf::new(&mut this.header[this.header_len..]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        // End of stream: a partial header still reaches the
                        // download side, which reports the short frame.
                        this.replay = this.header[..this.header_len].to_vec();
                        this.replay_pos = 0;
                        this.header_len = 0;
                        this.state = TapRead::Transparent;
                        if this.replay.is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        continue;
                    }
                    this.header_len += n;
                    if this.header_len == HEADER_LEN {
                        if let Some(opcode) = this.begin_frame() {
                            this.tap.on_answer(opcode, &[]);
                            this.tap.pump(cx);
                        }
                    }
                }
                TapRead::Forward {
                    header_sent,
                    remaining,
                } => {
                    if *header_sent < HEADER_LEN {
                        let n = (HEADER_LEN - *header_sent).min(buf.remaining());
                        buf.put_slice(&this.header[*header_sent..*header_sent + n]);
                        *header_sent += n;
                        if *header_sent == HEADER_LEN && *remaining == 0 {
                            this.state = TapRead::Header;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    let want = (*remaining).min(buf.remaining());
                    let mut rb = ReadBuf::new(buf.initialize_unfilled_to(want));
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    buf.advance(n);
                    if n == 0 {
                        this.state = TapRead::Transparent;
                        return Poll::Ready(Ok(()));
                    }
                    *remaining -= n;
                    if *remaining == 0 {
                        this.state = TapRead::Header;
                    }
                    return Poll::Ready(Ok(()));
                }
                TapRead::Capture {
                    opcode,
                    body,
                    remaining,
                } => {
                    let mut chunk = [0u8; 4096];
                    let want = (*remaining).min(chunk.len());
                    let mut rb = ReadBuf::new(&mut chunk[..want]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        // Cut off mid-answer: the download side gets the
                        // partial frame and reports it, as without us.
                        let mut replay = this.header.to_vec();
                        replay.extend_from_slice(body);
                        this.replay = replay;
                        this.replay_pos = 0;
                        this.state = TapRead::Transparent;
                        continue;
                    }
                    body.extend_from_slice(&chunk[..n]);
                    *remaining -= n;
                    if *remaining == 0 {
                        let opcode = *opcode;
                        let body = std::mem::take(body);
                        this.state = TapRead::Header;
                        this.tap.on_answer(opcode, &body);
                        this.tap.pump(cx);
                    }
                }
            }
        }
    }
}

/// Writer under the download side's: its frames go out as written, ours in
/// the gaps between them.
pub(crate) struct TapWriter {
    tap: Arc<Tap>,
}

impl AsyncWrite for TapWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut writer = lock(&self.tap.writer);
        writer.writer_waker = None;
        if writer.at_boundary() && writer.has_outbound() {
            match writer.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    writer.writer_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
        }
        match Pin::new(&mut writer.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                writer.track(&buf[..n]);
                let wake_reader = writer.at_boundary() && writer.has_outbound();
                drop(writer);
                if wake_reader {
                    if let Some(waker) = lock(&self.tap.reader_waker).as_ref() {
                        waker.wake_by_ref();
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                writer.writer_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut writer = lock(&self.tap.writer);
        writer.writer_waker = None;
        if writer.at_boundary() && writer.has_outbound() {
            match writer.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    writer.writer_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
        }
        match Pin::new(&mut writer.inner).poll_flush(cx) {
            Poll::Ready(result) => {
                if result.is_ok() {
                    writer.unflushed = false;
                }
                let wake_reader = writer.at_boundary() && writer.has_outbound();
                drop(writer);
                if wake_reader {
                    if let Some(waker) = lock(&self.tap.reader_waker).as_ref() {
                        waker.wake_by_ref();
                    }
                }
                Poll::Ready(result)
            }
            Poll::Pending => {
                writer.writer_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut writer = lock(&self.tap.writer);
        writer.writer_waker = None;
        match Pin::new(&mut writer.inner).poll_shutdown(cx) {
            Poll::Ready(r) => Poll::Ready(r),
            Poll::Pending => {
                writer.writer_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

/// Put a [`Tap`] under a peer connection whose Hello exchange is done,
/// and hand it to a browse waiting for this peer, if one is.
pub(crate) fn tap_connection(
    reader: DynRead,
    writer: DynWrite,
    addr: SocketAddr,
    user_hash: [u8; 16],
    caps: &PeerCapabilities,
    from_download: bool,
) -> (DynRead, DynWrite, Arc<Tap>) {
    note_peer(user_hash, addr, caps);
    let ip = match addr.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    let view_shared_files = known_peer(Some(user_hash), ip, caps.tcp_port)
        .and_then(|(_, p)| p.view_shared_files)
        .or(caps.view_shared_files);
    let tap = Arc::new(Tap {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        user_hash,
        ip,
        listen_port: caps.tcp_port,
        remote_port: addr.port(),
        from_download,
        by_folder: asks_by_folder(caps),
        view_shared_files,
        writer: Mutex::new(WriterSide {
            inner: writer,
            header: [0; 5],
            header_len: 0,
            remaining: 0,
            current_out: VecDeque::new(),
            queued_out: VecDeque::new(),
            unflushed: false,
            writer_waker: None,
        }),
        reader_waker: Mutex::new(None),
        session: Mutex::new(TapSessionState::default()),
    });
    {
        let mut reg = lock(registry());
        reg.taps.insert(tap.id, Arc::downgrade(&tap));
        let mut i = 0;
        while i < reg.waiters.len() {
            if tap.serves(&reg.waiters[i].target) {
                let waiter = reg.waiters.swap_remove(i);
                let _ = waiter.tx.send(tap.clone());
            } else {
                i += 1;
            }
        }
    }
    let reader = TapReader {
        inner: reader,
        tap: tap.clone(),
        header: [0; HEADER_LEN],
        header_len: 0,
        state: TapRead::Header,
        replay: Vec::new(),
        replay_pos: 0,
    };
    (Box::new(reader), Box::new(TapWriter { tap: tap.clone() }), tap)
}

/// Keep a download connection that is closing open until the browse running
/// on it has its answer, reading only to let the tap take it.
pub(crate) fn linger(
    tap: Arc<Tap>,
    mut reader: DynRead,
    writer: DynWrite,
    session: Option<PeerSession>,
) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let tap = Arc::downgrade(&tap);
    runtime.spawn(async move {
        let _keep = (writer, session);
        let deadline = tokio::time::Instant::now() + LINGER;
        let mut buf = vec![0u8; 8 * 1024];
        while tap.upgrade().is_some_and(|t| t.capturing()) {
            let tick = tokio::time::sleep(Duration::from_secs(1));
            tokio::select! {
                read = reader.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                },
                _ = tick => {}
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
    });
}

/// If a browse is currently waiting on a callback from this peer, attach a
/// [`Tap`] and keep the stream alive long enough for the browse to finish,
/// even when the download itself cannot start right now (paused or slot-full).
pub(crate) fn serve_callback_for_waiter(
    reader: DynRead,
    writer: DynWrite,
    addr: SocketAddr,
    user_hash: [u8; 16],
    caps: &PeerCapabilities,
) {
    let ip = match addr.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    let matches_waiter = {
        let reg = lock(registry());
        reg.waiters.iter().any(|w| {
            let t = &w.target;
            if t.ip.octets()[0] != 0 {
                if ip == t.ip {
                    if let Some(hash) = t.user_hash {
                        return hash == user_hash;
                    }
                    return t.port != 0 && (t.port == caps.tcp_port || t.port == addr.port());
                }
                return t.allow_nat_change && t.user_hash.is_some_and(|hash| hash == user_hash);
            }
            t.user_hash.is_some_and(|hash| hash == user_hash)
        })
    };
    if !matches_waiter {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let (mut reader, writer, tap) = tap_connection(reader, writer, addr, user_hash, caps, true);
    let tap = Arc::downgrade(&tap);
    runtime.spawn(async move {
        let _keep = writer;
        let grace = tokio::time::Instant::now() + Duration::from_secs(2);
        let deadline = tokio::time::Instant::now() + LINGER;
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            let Some(live) = tap.upgrade() else {
                break;
            };
            let now = tokio::time::Instant::now();
            if now >= deadline || (!live.capturing() && now >= grace) {
                break;
            }
            drop(live);
            let tick = tokio::time::sleep(Duration::from_millis(200));
            tokio::select! {
                read = reader.read(&mut buf) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                },
                _ = tick => {}
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Connections waited for

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The source a browse is for, as its row names it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Target {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub user_hash: Option<[u8; 16]>,
    /// True for a firewalled callback browse: a KAD callback can arrive from
    /// a different NAT egress IP than the published `TAG_SOURCEIP`, so a
    /// download-admitted callback tap may match by `user_hash` across IPs.
    pub allow_nat_change: bool,
}

struct Waiter {
    id: u64,
    target: Target,
    tx: oneshot::Sender<Arc<Tap>>,
}

#[derive(Default)]
struct Registry {
    taps: HashMap<u64, Weak<Tap>>,
    waiters: Vec<Waiter>,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}

/// Whether a download connection to the peer is open now.
pub(crate) fn connected(target: &Target) -> bool {
    live_tap(target).is_some()
}

fn live_tap(target: &Target) -> Option<Arc<Tap>> {
    // Upgraded under the lock but dropped after it: the last reference to a
    // tap going here would run its `Drop`, which takes the lock again.
    let taps: Vec<Arc<Tap>> = lock(registry()).taps.values().filter_map(Weak::upgrade).collect();
    taps.into_iter().find(|tap| tap.serves(target))
}

/// Removes its waiter when the browse stops waiting.
struct WaiterGuard(u64);

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        lock(registry()).waiters.retain(|w| w.id != self.0);
    }
}

fn wait_for_tap(target: Target) -> (oneshot::Receiver<Arc<Tap>>, WaiterGuard) {
    let (tx, rx) = oneshot::channel();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    lock(registry()).waiters.push(Waiter { id, target, tx });
    (rx, WaiterGuard(id))
}

// ---------------------------------------------------------------------------
// Running a browse

/// What our Hello says, for a connection dialed to browse.
#[derive(Debug, Clone)]
pub(crate) struct DialContext {
    pub user_hash: [u8; 16],
    pub nickname: String,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub obfuscation: bool,
    pub server_addr: Option<SocketAddr>,
    pub ember_hash: [u8; 16],
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Route {
    /// Dial the peer here, unless a connection to it is already open.
    Direct { addr: SocketAddrV4, connect_options: u8 },
    /// Wait for the peer to connect: it was asked to call back, or is busy
    /// on a connection that is about to carry the browse.
    Callback,
}

#[derive(Debug, Clone)]
pub(crate) struct BrowseRequest {
    pub request_id: String,
    pub target: Target,
    pub route: Route,
    pub dial: DialContext,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PeerId {
    Hash([u8; 16]),
    Addr(Ipv4Addr, u16),
}

impl PeerId {
    fn of(target: &Target) -> Self {
        match target.user_hash {
            Some(hash) => PeerId::Hash(hash),
            None => PeerId::Addr(target.ip, target.port),
        }
    }
}

struct Running {
    peer: PeerId,
    abort: Option<tokio::task::AbortHandle>,
}

#[derive(Default)]
struct Inflight {
    running: HashMap<String, Running>,
    started: HashMap<PeerId, Instant>,
    cancelled: HashMap<String, Instant>,
}

fn inflight() -> MutexGuard<'static, Inflight> {
    static INFLIGHT: OnceLock<Mutex<Inflight>> = OnceLock::new();
    lock(INFLIGHT.get_or_init(Mutex::default))
}

struct InflightGuard(String);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        inflight().running.remove(&self.0);
    }
}

/// Start a browse. Its answer arrives as `source-browse:result` or
/// `source-browse:error`, with `source-browse:status` along the way.
pub(crate) fn start(
    request: BrowseRequest,
    app: crate::host::AppHandle,
    transfer_manager: Arc<tokio::sync::RwLock<crate::sharing::manager::TransferManager>>,
) -> Result<(), String> {
    let peer = PeerId::of(&request.target);
    {
        let mut state = inflight();
        let now = Instant::now();
        state
            .cancelled
            .retain(|_, at| now.saturating_duration_since(*at) < CANCEL_MEMORY);
        if state.cancelled.remove(&request.request_id).is_some() {
            return Ok(());
        }
        if state.running.contains_key(&request.request_id) {
            return Err(coded("source_browse_duplicate", "This browse is already running"));
        }
        if state.running.values().any(|r| r.peer == peer) {
            return Err(coded(
                "source_browse_too_soon",
                "Already browsing this user. Wait a moment and try again.",
            ));
        }
        if state.running.len() >= MAX_CONCURRENT {
            return Err(coded(
                "source_browse_too_many",
                "Too many browses are running. Wait for one to finish.",
            ));
        }
        state
            .started
            .retain(|_, at| now.saturating_duration_since(*at) < MIN_BROWSE_GAP);
        if state.started.contains_key(&peer) {
            return Err(coded(
                "source_browse_too_soon",
                "Already browsing this user. Wait a moment and try again.",
            ));
        }
        state.started.insert(peer, now);
        state
            .running
            .insert(request.request_id.clone(), Running { peer, abort: None });
    }
    let request_id = request.request_id.clone();
    let task = tokio::spawn(run(request, app, transfer_manager));
    match inflight().running.get_mut(&request_id) {
        Some(running) => running.abort = Some(task.abort_handle()),
        None => task.abort(),
    }
    Ok(())
}

/// Stop a browse; nothing more is emitted for it.
pub(crate) fn cancel(request_id: &str) {
    if request_id.is_empty() || request_id.len() > 128 {
        return;
    }
    let abort = {
        let mut state = inflight();
        let now = Instant::now();
        state
            .cancelled
            .retain(|_, at| now.saturating_duration_since(*at) < CANCEL_MEMORY);
        match state.running.remove(request_id) {
            Some(running) => running.abort,
            None => {
                if state.cancelled.len() >= MAX_CANCELLED_IDS
                    && !state.cancelled.contains_key(request_id)
                {
                    if let Some(oldest) = state
                        .cancelled
                        .iter()
                        .min_by_key(|(_, at)| *at)
                        .map(|(k, _)| k.clone())
                    {
                        state.cancelled.remove(&oldest);
                    }
                }
                state.cancelled.insert(request_id.to_owned(), now);
                None
            }
        }
    };
    if let Some(abort) = abort {
        abort.abort();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Denied,
    Disabled,
    Unreachable,
    TimedOut,
    NoCallback,
    Busy,
    Closed,
}

impl Failure {
    pub(crate) fn coded(&self) -> String {
        match self {
            Failure::Denied => coded(
                "source_browse_denied",
                "This user only shows their files to friends, or to nobody.",
            ),
            Failure::Disabled => coded(
                "source_browse_disabled",
                "This user doesn't let others see their shared files.",
            ),
            Failure::Unreachable => coded("source_browse_unreachable", "Couldn't connect to this user."),
            Failure::TimedOut => coded("source_browse_timed_out", "This user didn't send their file list in time."),
            Failure::NoCallback => coded(
                "source_browse_no_callback",
                "This user is behind a firewall and didn't connect back in time. Try again later.",
            ),
            Failure::Busy => coded(
                "source_browse_busy",
                "This user is busy on another connection with you right now. Try again in a moment.",
            ),
            Failure::Closed => coded(
                "source_browse_closed",
                "The connection closed before the file list arrived.",
            ),
        }
    }
}

/// What a browse brought back. `partial` when it stopped before the peer had
/// answered for every folder.
struct Answer {
    listing: Listing,
    partial: bool,
}

/// What came before a failure, if anything did, or the failure.
fn partial_or(listing: Option<Listing>, failure: Failure) -> Result<Answer, Failure> {
    match listing {
        Some(listing) if !listing.files.is_empty() => Ok(Answer {
            listing,
            partial: true,
        }),
        _ => Err(failure),
    }
}

/// Told each stage a browse reaches, for the dialog's progress line.
type Stage<'a> = &'a (dyn Fn(&'static str) + Send + Sync);

async fn run(
    request: BrowseRequest,
    app: crate::host::AppHandle,
    transfer_manager: Arc<tokio::sync::RwLock<crate::sharing::manager::TransferManager>>,
) {
    let _running = InflightGuard(request.request_id.clone());
    let stage = |name: &'static str| {
        let _ = app.emit(
            "source-browse:status",
            serde_json::json!({ "request_id": request.request_id, "stage": name }),
        );
    };
    let result = browse(&request, &stage).await;
    match result {
        Ok(answer) => {
            info!(
                "Browsed {} files of source {}:{} ({} listed{})",
                answer.listing.files.len(),
                request.target.ip,
                request.target.port,
                answer.listing.total(),
                if answer.partial { ", partial" } else { "" },
            );
            let _ = app.emit(
                "source-browse:result",
                serde_json::json!({
                    "request_id": request.request_id,
                    "files": answer.listing.files,
                    "total": answer.listing.total(),
                    "partial": answer.partial,
                    "dial_address": dial_address(&request.target).map(|addr| addr.to_string()),
                }),
            );
        }
        Err(failure) => {
            debug!(
                "Browse of source {}:{} failed: {failure:?}",
                request.target.ip, request.target.port
            );
            if matches!(failure, Failure::Denied | Failure::Disabled) {
                let hash = mark_denied(
                    request.target.user_hash,
                    request.target.ip,
                    request.target.port,
                );
                transfer_manager.write().await.mark_peer_not_browsable(
                    hash,
                    request.target.ip,
                    request.target.port,
                );
                let _ = app.emit(
                    "source-browse:denied",
                    serde_json::json!({
                        "user_hash": hash.map(hex::encode),
                        "ip": request.target.ip.to_string(),
                        "port": request.target.port,
                    }),
                );
            }
            let _ = app.emit(
                "source-browse:error",
                serde_json::json!({
                    "request_id": request.request_id,
                    "reason": failure.coded(),
                }),
            );
        }
    }
}

async fn browse(request: &BrowseRequest, stage: Stage<'_>) -> Result<Answer, Failure> {
    let deadline = Instant::now()
        + match request.route {
            Route::Direct { .. } => DIRECT_DEADLINE,
            Route::Callback => CALLBACK_DEADLINE,
        };
    stage(match request.route {
        Route::Direct { .. } => "connecting",
        Route::Callback => "waiting_callback",
    });
    let (waiter, _waiting) = wait_for_tap(request.target);
    let mut waiter = Some(waiter);
    loop {
        if let Some(tap) = live_tap(&request.target) {
            return over_tap(tap, deadline, stage).await;
        }
        if let Route::Direct {
            addr,
            connect_options,
        } = request.route
        {
            if let Some(session) =
                peer_sessions::try_reserve(request.target.user_hash, *addr.ip(), addr.port())
            {
                return dial(request, addr, connect_options, session, deadline, stage).await;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(match request.route {
                Route::Direct { .. } => Failure::Busy,
                Route::Callback => Failure::NoCallback,
            });
        }
        let nap = tokio::time::sleep(BUSY_POLL.min(deadline - now));
        let mut handed = None;
        match waiter.as_mut() {
            Some(rx) => {
                tokio::select! {
                    tap = rx => handed = Some(tap.ok()),
                    _ = nap => {}
                }
            }
            None => nap.await,
        }
        match handed {
            Some(Some(tap)) => return over_tap(tap, deadline, stage).await,
            Some(None) => waiter = None,
            None => {}
        }
    }
}

/// Ends the session on a tap if the browse stops waiting for it.
struct AbandonOnDrop(Weak<Tap>);

impl Drop for AbandonOnDrop {
    fn drop(&mut self) {
        if let Some(tap) = self.0.upgrade() {
            tap.abandon();
        }
    }
}

async fn over_tap(tap: Arc<Tap>, deadline: Instant, stage: Stage<'_>) -> Result<Answer, Failure> {
    let (tap_hash, tap_ip, tap_port) = (tap.user_hash, tap.ip, tap.listen_port.max(tap.remote_port));
    if tap.view_shared_files == Some(false) {
        mark_denied(Some(tap_hash), tap_ip, tap_port);
        return Err(Failure::Disabled);
    }
    let Some(done) = tap.begin() else {
        return Err(Failure::Busy);
    };
    stage("receiving");
    // Only a weak hold: the tap owns the connection's writer, which must close
    // with the download side rather than when this browse gives up.
    let weak = Arc::downgrade(&tap);
    drop(tap);
    let _abandon = AbandonOnDrop(weak.clone());
    let deadline = deadline.max(Instant::now() + MIN_ANSWER_TIME);
    match tokio::time::timeout_at(deadline.into(), done).await {
        Ok(Ok(end)) => match end.outcome {
            TapOutcome::Complete => Ok(Answer {
                listing: end.listing,
                partial: false,
            }),
            TapOutcome::Refused => {
                mark_denied(Some(tap_hash), tap_ip, tap_port);
                partial_or(Some(end.listing), Failure::Denied)
            }
            TapOutcome::Closed => partial_or(Some(end.listing), Failure::Closed),
        },
        Ok(Err(_)) => Err(Failure::Closed),
        Err(_) => partial_or(weak.upgrade().and_then(|t| t.abandon()), Failure::TimedOut),
    }
}

/// A connection dialed to browse, after the Hello exchange.
struct Dialed {
    reader: DynRead,
    writer: DynWrite,
    peer_hash: [u8; 16],
    caps: PeerCapabilities,
}

async fn handshake(
    ctx: &DialContext,
    addr: SocketAddrV4,
    peer_hash: Option<[u8; 16]>,
    obfuscate: bool,
) -> anyhow::Result<Dialed> {
    use super::messages::{
        build_emule_info, build_hello_with_buddy_opts, dialer_needs_mule_info, hello_client_id,
        merge_caps, parse_emule_info, parse_hello_answer, HelloOptions, OP_EMULEINFO,
        OP_EMULEINFOANSWER, OP_HELLO, OP_HELLOANSWER,
    };
    use super::multi_source::{
        read_packet_within_ms, tune_peer_stream, write_packet_async_ms, HANDSHAKE_READ_TIMEOUT_SECS,
        PEER_CONNECT_TIMEOUT_SECS,
    };
    use super::tcp_obfuscation::{negotiate_outgoing, Rc4Reader, Rc4Writer};

    let stream = tokio::time::timeout(
        Duration::from_secs(PEER_CONNECT_TIMEOUT_SECS),
        crate::net_bind::tcp_connect(SocketAddr::V4(addr)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect timed out"))??;
    tune_peer_stream(&stream);
    let (raw_r, raw_w) = stream.into_split();
    let (mut reader, mut writer): (DynRead, DynWrite) = match peer_hash.filter(|_| obfuscate) {
        Some(hash) => {
            let mut buf_r = tokio::io::BufReader::new(raw_r);
            let mut buf_w = tokio::io::BufWriter::new(raw_w);
            let (recv_key, send_key) = negotiate_outgoing(&mut buf_r, &mut buf_w, &hash).await?;
            (
                Box::new(tokio::io::BufReader::new(Rc4Reader::new(buf_r, recv_key))),
                Box::new(tokio::io::BufWriter::new(Rc4Writer::new(buf_w, send_key))),
            )
        }
        None => (
            Box::new(tokio::io::BufReader::new(raw_r)),
            Box::new(tokio::io::BufWriter::new(raw_w)),
        ),
    };

    let (server_ip, server_port) = match ctx.server_addr {
        Some(SocketAddr::V4(server)) => (u32::from_le_bytes(server.ip().octets()), server.port()),
        _ => (0, 0),
    };
    let hello = build_hello_with_buddy_opts(
        &ctx.user_hash,
        hello_client_id(),
        peer_sessions::advertised_tcp_port_or(ctx.tcp_port),
        &ctx.nickname,
        None,
        &HelloOptions {
            udp_port: ctx.udp_port,
            kad_port: ctx.udp_port,
            supports_crypt_layer: ctx.obfuscation,
            requests_crypt_layer: ctx.obfuscation,
            requires_crypt_layer: false,
            supports_direct_udp_callback:
                crate::network::kad::firewall::advertised_direct_udp_callback(),
            supports_captcha: false,
            server_ip,
            server_port,
            kad_version: 0x09,
        },
    );
    let bound = Duration::from_secs(HANDSHAKE_READ_TIMEOUT_SECS);
    tokio::time::timeout(
        bound,
        write_packet_async_ms(&mut *writer, OP_EDONKEYHEADER, OP_HELLO, &hello),
    )
    .await
    .map_err(|_| anyhow::anyhow!("hello write timed out"))??;
    let (proto, opcode, answer) = read_packet_within_ms(&mut *reader, bound, bound)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no HelloAnswer"))?;
    if proto != OP_EDONKEYHEADER || opcode != OP_HELLOANSWER {
        anyhow::bail!("expected HelloAnswer, got proto=0x{proto:02X} op=0x{opcode:02X}");
    }
    let (peer_hash, mut caps) = parse_hello_answer(&answer)?;
    if dialer_needs_mule_info(&peer_hash, &caps) {
        let info = build_emule_info(ctx.udp_port, ctx.obfuscation, Some(&ctx.ember_hash), None);
        tokio::time::timeout(
            bound,
            write_packet_async_ms(&mut *writer, OP_EMULEPROT, OP_EMULEINFO, &info),
        )
        .await
        .map_err(|_| anyhow::anyhow!("emule info write timed out"))??;
        if let Ok(Some((OP_EMULEPROT, OP_EMULEINFOANSWER | OP_EMULEINFO, payload))) =
            read_packet_within_ms(&mut *reader, bound, bound).await
        {
            merge_caps(&mut caps, parse_emule_info(&payload));
        }
    }
    Ok(Dialed {
        reader,
        writer,
        peer_hash,
        caps,
    })
}

async fn dial(
    request: &BrowseRequest,
    addr: SocketAddrV4,
    connect_options: u8,
    session: PeerSession,
    deadline: Instant,
    stage: Stage<'_>,
) -> Result<Answer, Failure> {
    let ctx = &request.dial;
    let peer_hash = request.target.user_hash;
    // As the download side dials (`multi_source.rs`, eMule `Connect()`):
    // obfuscated first when the peer asks for it and we know its hash, with
    // one retry the other way when the first is reset.
    let crypt_capable = peer_hash.is_some() && ctx.obfuscation;
    let first = crypt_capable && connect_options & 0x07 != 0;
    let mut attempts = vec![first];
    if first && connect_options & 0x04 == 0 {
        attempts.push(false);
    } else if !first && crypt_capable {
        attempts.push(true);
    }
    let mut dialed = None;
    for (i, obfuscate) in attempts.iter().enumerate() {
        match handshake(ctx, addr, peer_hash, *obfuscate).await {
            Ok(connection) => {
                dialed = Some(connection);
                break;
            }
            Err(e) => {
                let retry = i + 1 < attempts.len() && super::multi_source::is_connection_reset(&e);
                debug!("Browse dial to {addr} failed (obfuscated={obfuscate}): {e}");
                if !retry {
                    break;
                }
            }
        }
    }
    let Some(Dialed {
        mut reader,
        mut writer,
        peer_hash,
        caps,
    }) = dialed
    else {
        return Err(Failure::Unreachable);
    };
    note_peer(peer_hash, SocketAddr::V4(addr), &caps);
    if request
        .target
        .user_hash
        .is_some_and(|expected| peer_hash != expected)
    {
        return Err(Failure::Unreachable);
    }
    session.identify(peer_hash);
    if caps.view_shared_files == Some(false) {
        mark_denied(Some(peer_hash), *addr.ip(), addr.port());
        return Err(Failure::Disabled);
    }

    let mut state = BrowseState::new(asks_by_folder(&caps));
    let request_frame = state.request();
    let deadline = deadline.max(Instant::now() + MIN_ANSWER_TIME);
    match tokio::time::timeout_at(deadline.into(), async {
        writer.write_all(&request_frame).await?;
        writer.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Err(Failure::Closed),
        Err(_) => return Err(Failure::TimedOut),
    }
    stage("receiving");
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return partial_or(Some(state.listing), Failure::TimedOut);
        }
        let packet = super::multi_source::read_packet_within_ms(
            &mut *reader,
            left,
            left.max(Duration::from_secs(10)),
        )
        .await;
        let (proto, opcode, payload) = match packet {
            Ok(Some(packet)) => packet,
            Ok(None) => return partial_or(Some(state.listing), Failure::TimedOut),
            Err(_) => return partial_or(Some(state.listing), Failure::Closed),
        };
        if proto != OP_EDONKEYHEADER || !is_browse_answer(opcode) {
            continue;
        }
        match state.on_answer(opcode, &payload) {
            Step::Ignore => {}
            Step::Send(frames) => {
                let wrote = tokio::time::timeout_at(deadline.into(), async {
                    for frame in frames {
                        writer.write_all(&frame).await?;
                    }
                    writer.flush().await
                })
                .await;
                match wrote {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return partial_or(Some(state.listing), Failure::Closed),
                    Err(_) => return partial_or(Some(state.listing), Failure::TimedOut),
                }
            }
            Step::Done(true) => {
                return Ok(Answer {
                    listing: state.listing,
                    partial: false,
                })
            }
            Step::Done(false) => {
                mark_denied(Some(peer_hash), *addr.ip(), addr.port());
                return partial_or(Some(state.listing), Failure::Denied);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn tagged_record(hash: u8, name: &str, size: u32) -> Vec<u8> {
        let mut out = vec![hash; 16];
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&2u32.to_le_bytes());
        // FT_FILENAME, old-format string tag.
        out.push(0x02);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.push(0x01);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        // FT_FILESIZE, uint32.
        out.push(0x03);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.push(0x02);
        out.extend_from_slice(&size.to_le_bytes());
        out
    }

    fn records(files: &[(u8, &str, u32)]) -> Vec<u8> {
        let mut out = (files.len() as u32).to_le_bytes().to_vec();
        for (hash, name, size) in files {
            out.extend(tagged_record(*hash, name, *size));
        }
        out
    }

    fn string(text: &str) -> Vec<u8> {
        let mut out = (text.len() as u16).to_le_bytes().to_vec();
        out.extend_from_slice(text.as_bytes());
        out
    }

    fn folders(names: &[&str]) -> Vec<u8> {
        let mut out = (names.len() as u32).to_le_bytes().to_vec();
        for name in names {
            out.extend(string(name));
        }
        out
    }

    fn folder_answer(folder: &str, files: &[(u8, &str, u32)]) -> Vec<u8> {
        let mut out = string(folder);
        out.extend(records(files));
        out
    }

    #[test]
    fn a_folder_browse_asks_for_each_folder_and_ends_with_the_last() {
        let mut state = BrowseState::new(true);
        assert_eq!(state.request(), frame(OP_ASKSHAREDDIRS, &[]));
        let Step::Send(asks) = state.on_answer(OP_ASKSHAREDDIRSANS, &folders(&["Music", "!Other"]))
        else {
            panic!("folders should be asked for");
        };
        assert_eq!(asks, vec![folder_request(b"Music"), folder_request(b"!Other")]);
        assert_eq!(
            state.on_answer(OP_ASKSHAREDFILESDIRANS, &folder_answer("Music", &[(1, "a.mp3", 10)])),
            Step::Ignore
        );
        assert_eq!(
            state.on_answer(
                OP_ASKSHAREDFILESDIRANS,
                &folder_answer("!Other", &[(2, "b.iso", 20), (1, "a.mp3", 10)])
            ),
            Step::Done(true)
        );
        let files = &state.listing.files;
        assert_eq!(files.len(), 2, "a file in two folders is listed once");
        assert_eq!(files[0].folder.as_deref(), Some("Music"));
        assert_eq!(files[1].folder.as_deref(), Some("!Other"));
        assert_eq!(files[1].size, 20);
        assert_eq!(state.listing.total(), 2);
    }

    #[test]
    fn a_flat_browse_ends_with_its_one_answer() {
        let mut state = BrowseState::new(false);
        assert_eq!(state.request(), frame(OP_ASKSHAREDFILES, &[]));
        assert_eq!(
            state.on_answer(OP_ASKSHAREDFILESANSWER, &records(&[(7, "x.avi", 5)])),
            Step::Done(true)
        );
        assert_eq!(state.listing.files[0].name, "x.avi");
        assert_eq!(state.listing.files[0].folder, None);
    }

    #[test]
    fn a_refusal_or_no_folders_ends_the_browse() {
        assert_eq!(BrowseState::new(true).on_answer(OP_ASKSHAREDDENIEDANS, &[]), Step::Done(false));
        assert_eq!(
            BrowseState::new(true).on_answer(OP_ASKSHAREDDIRSANS, &folders(&[])),
            Step::Done(true)
        );
    }

    #[test]
    fn answers_nobody_asked_for_are_ignored() {
        let mut state = BrowseState::new(true);
        assert_eq!(
            state.on_answer(OP_ASKSHAREDFILESDIRANS, &folder_answer("Music", &[(1, "a", 1)])),
            Step::Ignore,
            "no folder was asked about yet"
        );
        assert!(matches!(
            state.on_answer(OP_ASKSHAREDDIRSANS, &folders(&["A"])),
            Step::Send(_)
        ));
        assert_eq!(
            state.on_answer(OP_ASKSHAREDDIRSANS, &folders(&["B"])),
            Step::Ignore,
            "a second folder list is not asked about again"
        );
    }

    #[test]
    fn folders_from_full_paths_show_only_their_last_part() {
        assert_eq!(shown_folder(br"C:\Users\ann\Downloads\Music\"), "Music");
        assert_eq!(shown_folder(b"/home/ann/Shared"), "Shared");
        assert_eq!(shown_folder(b"Films"), "Films");
        assert_eq!(shown_folder(b"!Incomplete Files"), "!Incomplete Files");
        assert_eq!(shown_folder(b".."), "");
    }

    #[test]
    fn a_long_listing_is_cut_but_counted() {
        let mut listing = Listing::default();
        let batch_size = 500usize;
        let batches = MAX_LISTED_FILES / batch_size + 1;
        for chunk in 0..batches {
            let mut out = (batch_size as u32).to_le_bytes().to_vec();
            for i in 0..batch_size {
                let mut record = tagged_record((i & 0xFF) as u8, "f", 1);
                record[12..16].copy_from_slice(&((chunk * batch_size + i) as u32).to_le_bytes());
                out.extend(record);
            }
            listing.add(&out, None);
        }
        assert_eq!(listing.files.len(), MAX_LISTED_FILES);
        assert!(listing.seen.len() <= MAX_LISTED_FILES, "seen set stays bounded at the cap");
        assert_eq!(listing.total(), batches * batch_size);
    }

    #[test]
    fn folder_lists_skip_empty_oversized_and_truncated_names() {
        let huge = "x".repeat(MAX_FOLDER_NAME_BYTES + 1);
        let mut payload = folders(&["A", "", &huge, "B"]);
        payload.extend_from_slice(&[9, 0, b'x']);
        let mut declared = payload.clone();
        declared[..4].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(parse_folder_list(&declared), vec![b"A".to_vec(), b"B".to_vec()]);
    }

    fn test_tap(by_folder: bool) -> (Arc<Tap>, tokio::io::DuplexStream, DynRead, DynWrite) {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(ours);
        let mut caps = PeerCapabilities {
            tcp_port: 4662,
            ..Default::default()
        };
        if by_folder {
            caps.emule_version_byte = 0x99;
        }
        let (reader, writer, tap) = tap_connection(
            Box::new(r),
            Box::new(w),
            "203.0.113.9:50000".parse().unwrap(),
            [0x5A; 16],
            &caps,
            true,
        );
        (tap, theirs, reader, writer)
    }

    fn wire(proto: u8, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![proto];
        out.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
        out.push(opcode);
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn an_idle_tap_passes_every_frame_through_untouched() {
        let (_tap, mut peer, mut reader, mut writer) = test_tap(true);
        let mut sent = wire(OP_EDONKEYHEADER, OP_ASKSHAREDDIRSANS, &folders(&["A"]));
        sent.extend(wire(OP_EMULEPROT, 0x40, &[1, 2, 3]));
        peer.write_all(&sent).await.unwrap();
        let mut got = vec![0u8; sent.len()];
        reader.read_exact(&mut got).await.unwrap();
        assert_eq!(got, sent, "answers nobody asked for reach the download side");

        let ours = wire(OP_EDONKEYHEADER, 0x58, &[9; 20]);
        writer.write_all(&ours).await.unwrap();
        writer.flush().await.unwrap();
        let mut echoed = vec![0u8; ours.len()];
        peer.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, ours);
    }

    #[tokio::test]
    async fn a_tapped_browse_slips_between_frames_and_takes_only_its_answers() {
        let (tap, mut peer, mut reader, mut writer) = test_tap(true);

        // The download side is mid-frame: the request must wait for its end.
        let theirs = wire(OP_EDONKEYHEADER, 0x58, &[7; 30]);
        writer.write_all(&theirs[..10]).await.unwrap();
        let done = tap.begin().expect("first browse");
        writer.write_all(&theirs[10..]).await.unwrap();
        writer.flush().await.unwrap();
        let mut got = vec![0u8; theirs.len() + 6];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..theirs.len()], &theirs[..]);
        assert_eq!(&got[theirs.len()..], &frame(OP_ASKSHAREDDIRS, &[])[..]);

        // The peer answers between two frames the download side reads.
        let before = wire(OP_EMULEPROT, 0x40, &[1]);
        let after = wire(OP_EDONKEYHEADER, 0x59, &[2, 2]);
        let mut stream = before.clone();
        stream.extend(wire(OP_EDONKEYHEADER, OP_ASKSHAREDDIRSANS, &folders(&["Music"])));
        stream.extend(after.clone());
        peer.write_all(&stream).await.unwrap();
        let mut read = vec![0u8; before.len() + after.len()];
        let reading = tokio::spawn(async move {
            reader.read_exact(&mut read).await.unwrap();
            (reader, read)
        });

        // The folder request goes out from the read side, with no write by
        // the download side to carry it.
        let ask = folder_request(b"Music");
        let mut asked = vec![0u8; ask.len()];
        peer.read_exact(&mut asked).await.unwrap();
        assert_eq!(asked, ask);
        let (mut reader, read) = reading.await.unwrap();
        let mut expected = before.clone();
        expected.extend(after);
        assert_eq!(read, expected, "the download side sees its own frames only");

        peer.write_all(&wire(
            OP_EDONKEYHEADER,
            OP_ASKSHAREDFILESDIRANS,
            &folder_answer("Music", &[(3, "song.mp3", 99)]),
        ))
        .await
        .unwrap();
        peer.write_all(&wire(OP_EMULEPROT, 0x41, &[])).await.unwrap_or(());
        let mut tail = [0u8; 6];
        let _ = tokio::time::timeout(Duration::from_millis(200), reader.read_exact(&mut tail)).await;
        let end = tokio::time::timeout(Duration::from_secs(2), done)
            .await
            .expect("answered")
            .unwrap();
        assert_eq!(end.outcome, TapOutcome::Complete);
        assert_eq!(end.listing.files[0].name, "song.mp3");
        assert_eq!(end.listing.files[0].folder.as_deref(), Some("Music"));
        assert!(!tap.capturing());
    }

    #[tokio::test]
    async fn a_closed_connection_ends_the_browse_on_it() {
        let (tap, _peer, reader, writer) = test_tap(false);
        let done = tap.begin().unwrap();
        assert!(tap.begin().is_none(), "one browse at a time");
        drop(tap);
        drop((reader, writer));
        let end = done.await.unwrap();
        assert_eq!(end.outcome, TapOutcome::Closed);
    }

    #[tokio::test]
    async fn a_waiting_browse_gets_the_next_connection_to_its_peer() {
        let target = Target {
            ip: Ipv4Addr::new(198, 51, 100, 1),
            port: 4662,
            user_hash: Some([0x6B; 16]),
            allow_nat_change: true,
        };
        let (rx, _guard) = wait_for_tap(target);
        // An unsolicited inbound upload connection from another IP claiming
        // the same hash must NOT capture the callback waiter.
        let (u_ours, _u_theirs) = tokio::io::duplex(1024);
        let (ur, uw) = tokio::io::split(u_ours);
        let (_ur, _uw, _spoof_tap) = tap_connection(
            Box::new(ur),
            Box::new(uw),
            "192.0.2.99:55555".parse().unwrap(),
            [0x6B; 16],
            &PeerCapabilities::default(),
            false,
        );
        assert!(live_tap(&target).is_none(), "inbound upload from another IP cannot hijack");

        // A download-admitted callback connection DOES match across NAT egress IP.
        let (ours, _theirs) = tokio::io::duplex(1024);
        let (r, w) = tokio::io::split(ours);
        let (_reader, _writer, tap) = tap_connection(
            Box::new(r),
            Box::new(w),
            "192.0.2.77:61000".parse().unwrap(),
            [0x6B; 16],
            &PeerCapabilities::default(),
            true,
        );
        let handed = rx.await.unwrap();
        assert!(Arc::ptr_eq(&handed, &tap), "callback tap matched by user hash across NAT IP");
        assert!(live_tap(&target).is_some());
    }

    #[tokio::test]
    async fn split_task_upload_under_backpressure_does_not_deadlock() {
        // Tiny duplex buffer forces Poll::Pending on writes while the reader
        // task runs concurrently and a browse enqueues frames.
        let (ours, mut peer) = tokio::io::duplex(64);
        let (r, w) = tokio::io::split(ours);
        let caps = PeerCapabilities {
            tcp_port: 4662,
            emule_version_byte: 0x99,
            ..Default::default()
        };
        let (mut reader, mut writer, tap) = tap_connection(
            Box::new(r),
            Box::new(w),
            "203.0.113.44:50000".parse().unwrap(),
            [0x44; 16],
            &caps,
            false,
        );

        let reader_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = reader.read(&mut buf).await;
        });
        let payload = vec![0xAB; 256];
        let upload_frame = wire(OP_EDONKEYHEADER, 0x46, &payload);
        let writer_task = tokio::spawn(async move {
            for _ in 0..8 {
                writer.write_all(&upload_frame).await.unwrap();
                writer.flush().await.unwrap();
            }
        });

        let _done = tap.begin().unwrap();
        let expected_bytes = 8 * (6 + 256) + 6;
        let drain_peer = tokio::spawn(async move {
            let mut got = vec![0u8; expected_bytes];
            peer.read_exact(&mut got).await.unwrap();
            got
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            writer_task.await.unwrap();
            let got = drain_peer.await.unwrap();
            assert_eq!(got.len(), expected_bytes);
        })
        .await
        .expect("split-task upload must finish without write-waker deadlock");
        reader_task.abort();
    }

    #[tokio::test]
    async fn abandoned_browse_swallows_late_oversized_replies_from_upload_reader() {
        let (tap, mut peer, mut reader, _writer) = test_tap(true);
        let _done = tap.begin().unwrap();
        let _ = tap.abandon();
        assert!(!tap.capturing(), "abandoned tap will not linger on drop");

        // A >512 KiB late browse reply followed by a normal peer packet: the
        // abandoned tap must swallow the reply so upload.rs never sees >512 KiB.
        let big_reply = wire(OP_EDONKEYHEADER, OP_ASKSHAREDFILESDIRANS, &vec![0u8; 600 * 1024]);
        let normal = wire(OP_EMULEPROT, 0x40, &[1, 2, 3]);
        let peer_write = tokio::spawn(async move {
            peer.write_all(&big_reply).await.unwrap();
            peer.write_all(&normal).await.unwrap();
        });
        let mut got = vec![0u8; 9];
        tokio::time::timeout(Duration::from_secs(3), reader.read_exact(&mut got))
            .await
            .expect("normal packet arrives")
            .unwrap();
        assert_eq!(got, wire(OP_EMULEPROT, 0x40, &[1, 2, 3]));
        peer_write.await.unwrap();
    }

    /// A HelloAnswer as eMule writes one: hash, ID, port, tags, server.
    fn hello_answer(user_hash: [u8; 16], misc_options1: u32) -> Vec<u8> {
        let mut out = user_hash.to_vec();
        out.extend_from_slice(&0x0A00_0001u32.to_le_bytes());
        out.extend_from_slice(&4662u16.to_le_bytes());
        out.extend_from_slice(&3u32.to_le_bytes());
        out.push(0x02);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.push(0x01);
        out.extend(string("peer"));
        for (name, value) in [(0xFAu8, misc_options1), (0xFB, 50 << 10)] {
            out.push(0x03);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.push(name);
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&[0; 6]);
        out
    }

    async fn read_frame(stream: &mut tokio::net::TcpStream) -> Option<(u8, u8, Vec<u8>)> {
        let mut header = [0u8; 6];
        stream.read_exact(&mut header).await.ok()?;
        let len = u32::from_le_bytes([header[1], header[2], header[3], header[4]]) as usize;
        let mut body = vec![0u8; len - 1];
        stream.read_exact(&mut body).await.ok()?;
        Some((header[0], header[5], body))
    }

    /// A peer at a local port that greets, then answers each request with
    /// `answer` until it has no more to say.
    /// Each test's peer has a hash of its own: the peer directory is shared
    /// by every test in the process.
    async fn fake_emule(
        user_hash: [u8; 16],
        misc_options1: u32,
        answer: impl Fn(u8, &[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> SocketAddrV4 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let Some((_, super::super::messages::OP_HELLO, _)) = read_frame(&mut stream).await else {
                return;
            };
            stream
                .write_all(&wire(
                    OP_EDONKEYHEADER,
                    super::super::messages::OP_HELLOANSWER,
                    &hello_answer(user_hash, misc_options1),
                ))
                .await
                .unwrap();
            while let Some((_, opcode, payload)) = read_frame(&mut stream).await {
                let replies = answer(opcode, &payload);
                if replies.is_empty() {
                    break;
                }
                for reply in replies {
                    stream.write_all(&reply).await.unwrap();
                }
            }
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
        });
        addr
    }

    fn dial_request(addr: SocketAddrV4) -> BrowseRequest {
        BrowseRequest {
            request_id: "test".into(),
            target: Target {
                ip: *addr.ip(),
                port: addr.port(),
                user_hash: None,
                allow_nat_change: false,
            },
            route: Route::Direct {
                addr,
                connect_options: 0,
            },
            dial: DialContext {
                user_hash: [0x11; 16],
                nickname: "ember".into(),
                tcp_port: 4662,
                udp_port: 4672,
                obfuscation: false,
                server_addr: None,
                ember_hash: [0x22; 16],
            },
        }
    }

    #[tokio::test]
    async fn a_dialed_browse_lists_the_peer_folder_by_folder() {
        let addr = fake_emule([0x2C; 16], 0, |opcode, payload| match opcode {
            OP_ASKSHAREDDIRS => vec![wire(OP_EDONKEYHEADER, OP_ASKSHAREDDIRSANS, &folders(&["Films"]))],
            OP_ASKSHAREDFILESDIR => {
                assert_eq!(payload, &string("Films")[..], "the folder is sent back as it came");
                vec![wire(
                    OP_EDONKEYHEADER,
                    OP_ASKSHAREDFILESDIRANS,
                    &folder_answer("Films", &[(4, "film.mkv", 700)]),
                )]
            }
            _ => Vec::new(),
        })
        .await;
        let stages = Mutex::new(Vec::new());
        let stage = |name: &'static str| lock(&stages).push(name);
        let answer = browse(&dial_request(addr), &stage).await.expect("listed");
        assert!(!answer.partial);
        assert_eq!(answer.listing.files.len(), 1);
        assert_eq!(answer.listing.files[0].name, "film.mkv");
        assert_eq!(answer.listing.files[0].folder.as_deref(), Some("Films"));
        assert_eq!(*lock(&stages), vec!["connecting", "receiving"]);
        assert_eq!(peer_browsable(Some([0x2C; 16]), "", 0), Some(true));
    }

    #[tokio::test]
    async fn a_refusing_peer_is_reported_as_one() {
        let hash = [0x2D; 16];
        let addr = fake_emule(hash, 0, |opcode, _| match opcode {
            OP_ASKSHAREDDIRS => vec![wire(OP_EDONKEYHEADER, OP_ASKSHAREDDENIEDANS, &[])],
            _ => Vec::new(),
        })
        .await;
        let result = browse(&dial_request(addr), &|_| {}).await;
        assert_eq!(result.err(), Some(Failure::Denied));
        assert_eq!(peer_browsable(Some(hash), "", 0), Some(false), "refusal clears the B badge");
        // A later Hello from the same peer (eMule "Friends only" still clears
        // NoViewSharedFiles in Hello) must not re-light the badge.
        let hello_again = PeerCapabilities {
            tcp_port: 4662,
            client_id: 0x0A00_0001,
            view_shared_files: Some(true),
            ..Default::default()
        };
        note_peer(hash, SocketAddr::V4(addr), &hello_again);
        assert_eq!(peer_browsable(Some(hash), "", 0), Some(false));
    }

    #[tokio::test]
    async fn a_peer_that_lets_nobody_browse_is_not_asked() {
        let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let noted = asked.clone();
        let addr = fake_emule([0x2E; 16], 1 << 2, move |_, _| {
            noted.store(true, Ordering::Relaxed);
            Vec::new()
        })
        .await;
        let result = browse(&dial_request(addr), &|_| {}).await;
        assert_eq!(result.err(), Some(Failure::Disabled));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!asked.load(Ordering::Relaxed), "a peer that said no is not asked");
    }

    #[test]
    fn a_peer_with_no_id_is_dialable_and_a_lowid_is_not() {
        let no_id = PeerCapabilities {
            tcp_port: 4662,
            ..Default::default()
        };
        assert!(reachable(&no_id), "ID 0 with a port is dialed, as eMule does");
        assert!(!reachable(&PeerCapabilities::default()), "nothing to dial without a port");
        let low_id = PeerCapabilities {
            client_id: 1234,
            tcp_port: 4662,
            ..Default::default()
        };
        assert!(!reachable(&low_id));

        let hash = [0x72; 16];
        let target = Target {
            ip: Ipv4Addr::new(198, 51, 100, 72),
            port: 52000,
            user_hash: Some(hash),
            allow_nat_change: false,
        };
        note_peer(hash, "198.51.100.72:52000".parse().unwrap(), &no_id);
        assert_eq!(dial_address(&target), Some("198.51.100.72:4662".parse().unwrap()));
        note_peer(hash, "198.51.100.72:52000".parse().unwrap(), &low_id);
        assert_eq!(dial_address(&target), None, "a callback's ephemeral port is never handed on");
    }

    #[test]
    fn another_ip_claiming_a_peers_hash_cannot_poison_its_directory_record() {
        let hash = [0x73; 16];
        let victim_caps = PeerCapabilities {
            tcp_port: 4662,
            client_id: 0x0A00_0001,
            view_shared_files: Some(true),
            ..Default::default()
        };
        let spoof_caps = PeerCapabilities {
            tcp_port: 9999,
            client_id: 0x0A00_0002,
            view_shared_files: Some(false),
            ..Default::default()
        };
        note_peer(hash, "198.51.100.73:4662".parse().unwrap(), &victim_caps);
        note_peer(hash, "203.0.113.99:9999".parse().unwrap(), &spoof_caps);
        // Relayed `0.0.0.x` stand-in address must be ignored outright.
        note_peer(hash, "0.0.0.7:1234".parse().unwrap(), &spoof_caps);
        mark_denied(Some(hash), Ipv4Addr::new(203, 0, 113, 99), 9999);

        let target = Target {
            ip: Ipv4Addr::new(198, 51, 100, 73),
            port: 4662,
            user_hash: Some(hash),
            allow_nat_change: false,
        };
        assert_eq!(peer_browsable(Some(hash), "198.51.100.73", 4662), Some(true));
        assert_eq!(dial_address(&target), Some("198.51.100.73:4662".parse().unwrap()));
        assert_eq!(peer_browsable(Some(hash), "203.0.113.99", 9999), Some(false));
    }

    #[test]
    fn the_directory_answers_by_hash_or_by_either_port() {
        let caps = PeerCapabilities {
            tcp_port: 4662,
            client_id: 0x0100_0000,
            view_shared_files: Some(true),
            ..Default::default()
        };
        let hash = [0x71; 16];
        note_peer(hash, "198.51.100.71:51234".parse().unwrap(), &caps);
        assert_eq!(peer_browsable(Some(hash), "", 0), Some(true));
        assert_eq!(peer_browsable(None, "198.51.100.71", 4662), Some(true));
        assert_eq!(peer_browsable(None, "198.51.100.71", 51234), Some(true));
        assert_eq!(peer_browsable(None, "198.51.100.71", 1), None);
        let (_, record) = known_peer(Some(hash), Ipv4Addr::UNSPECIFIED, 0).unwrap();
        assert!(record.high_id);
        assert_eq!(record.listen_port, 4662);
    }
}
