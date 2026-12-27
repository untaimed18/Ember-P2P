//! Ember Transfer: one member hands a file to one other member.
//!
//! This is the first working piece of the Ember transfer system. It carries
//! files between two people who met in a channel, over the authenticated
//! Noise/UDP session the room already gives them, and it is deliberately
//! nothing like the broadcast attachment path it replaced:
//!
//! - **Addressed, not flooded.** Every frame names one recipient. Asking for
//!   a file costs the room nothing.
//! - **Accepted before it starts.** No bytes move until the recipient says
//!   yes, so nobody has files pushed onto their disk.
//! - **Receiver-driven.** The receiver asks for the blocks it is missing and
//!   the sender only answers. That is the flow control, and it is also why a
//!   dropped block is simply asked for again instead of ending the transfer.
//! - **Authenticated to the pair.** Every frame carries a tag under a key only
//!   the two ends can derive, so a third member of the room cannot put either
//!   name on a transfer frame even though they hold the same content key. See
//!   `channel::derive_xfer_key`.
//!
//! The state machine here is deliberately transport-agnostic: it decides
//! *which* blocks to ask for and *which* to answer with, and knows nothing
//! about sockets. [`super::channel`] owns the wire format, and the network
//! task owns the sending. A later QUIC implementation should be able to keep
//! this file as-is.
//!
//! # Disk work
//!
//! The network task never reads, writes or closes a transfer's file itself: a
//! sleeping share would stall every peer. Each transfer has one open handle,
//! and a disk job takes it to the blocking pool and brings it back through a
//! oneshot the network task polls without waiting. Whoever has the handle is
//! the only one touching the file, so a transfer has at most one read or one
//! write under way, and a result for a transfer that has ended goes nowhere:
//! its receiver went with the transfer.
//!
//! - Sending: [`SendState::pump_reads`] fetches a window at a time. What was
//!   asked for stays queued until [`SendState::take_ready`] has its bytes.
//! - Receiving: [`RecvState::write_block`] takes a block into memory and
//!   [`RecvState::poll_writes`] sends a window's worth to disk. Once
//!   [`XFER_WRITE_BACKLOG_BLOCKS`] are waiting no more are asked for.
//! - The part file's name belongs to a [`PartClaim`] until every handle on the
//!   file is closed. [`discard_part`] deletes it then, and a transfer
//!   restarted under the same id waits for that before it opens the name.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use super::channel::{
    xfer_block_count, XFER_BLOCK_SIZE, XFER_BLOCK_TIMEOUT_MS, XFER_OFFER_TTL_SECS, XFER_STALL_SECS,
    XFER_WINDOW_BLOCKS,
};

/// Most blocks a receive holds in memory, being written or waiting to be. Far
/// enough above the request window that a disk keeping up never narrows it.
pub const XFER_WRITE_BACKLOG_BLOCKS: usize = XFER_WINDOW_BLOCKS * 4;

/// Windows a send keeps read: the one being sent and the one after it.
const READ_WINDOWS_HELD: usize = 2;

/// Run disk work on the blocking pool, or here when there is no runtime to
/// hold up (plain tests).
fn off_loop(work: impl FnOnce() + Send + 'static) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            runtime.spawn_blocking(work);
        }
        Err(_) => work(),
    }
}

/// A file handle that is closed on the blocking pool, since closing one on a
/// share or behind a virus scanner can take as long as writing to it.
struct OffLoop<T: Send + 'static>(Option<T>);

impl<T: Send + 'static> OffLoop<T> {
    fn new(held: T) -> Self {
        Self(Some(held))
    }
}

impl<T: Send + 'static> std::ops::Deref for OffLoop<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.as_ref().expect("held until dropped")
    }
}

impl<T: Send + 'static> std::ops::DerefMut for OffLoop<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("held until dropped")
    }
}

impl<T: Send + 'static> Drop for OffLoop<T> {
    fn drop(&mut self) {
        if let Some(held) = self.0.take() {
            off_loop(move || drop(held));
        }
    }
}

struct ClaimedPart {
    /// Delete the file here once the claim is let go.
    discard: Option<PathBuf>,
    /// Dropped with the entry, which is what wakes a claim waiting its turn.
    released: tokio::sync::watch::Sender<()>,
}

impl ClaimedPart {
    fn new(discard: Option<PathBuf>) -> Self {
        Self { discard, released: tokio::sync::watch::channel(()).0 }
    }
}

/// Part files in use, by file name.
fn claimed_parts() -> &'static parking_lot::Mutex<HashMap<String, ClaimedPart>> {
    static CLAIMED: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, ClaimedPart>>> =
        std::sync::OnceLock::new();
    CLAIMED.get_or_init(Default::default)
}

/// The right to use one part file name. Shared by everything that holds the
/// file open, and let go when the last of them has closed it: a write still
/// out on a slow disk keeps the name from being deleted under it, or opened
/// again by a transfer restarted with the same id.
pub struct PartClaim {
    name: String,
}

impl PartClaim {
    /// Claim `name`, once any transfer that had it is done with the file.
    pub async fn acquire(name: String) -> Arc<Self> {
        loop {
            let mut released = {
                let mut claimed = claimed_parts().lock();
                match claimed.get(&name) {
                    Some(part) => part.released.subscribe(),
                    None => {
                        claimed.insert(name.clone(), ClaimedPart::new(None));
                        return Arc::new(Self { name });
                    }
                }
            };
            // Only ever ends by the sender going, with the entry.
            let _ = released.changed().await;
        }
    }
}

impl Drop for PartClaim {
    fn drop(&mut self) {
        let name = std::mem::take(&mut self.name);
        off_loop(move || release_part(&name));
    }
}

/// Delete the part if that was asked for, then give up its name. Looks again
/// after deleting, as a discard may be asked for up to the last moment.
fn release_part(name: &str) {
    loop {
        let path = {
            let mut claimed = claimed_parts().lock();
            match claimed.get_mut(name).and_then(|part| part.discard.take()) {
                Some(path) => path,
                None => {
                    claimed.remove(name);
                    return;
                }
            }
        };
        if let Err(e) = std::fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::debug!("Could not delete an unfinished transfer's part file: {e}");
            }
        }
    }
}

/// Delete a part file without waiting for it: once everything using it has
/// closed it, or straight away on the blocking pool if nothing is.
pub fn discard_part(path: PathBuf) {
    let Some(name) = path.file_name().map(|name| name.to_string_lossy().into_owned()) else {
        return;
    };
    {
        let mut claimed = claimed_parts().lock();
        if let Some(part) = claimed.get_mut(&name) {
            part.discard = Some(path);
            return;
        }
        claimed.insert(name.clone(), ClaimedPart::new(Some(path)));
    }
    drop(PartClaim { name });
}

/// Where finished room transfers land, beside `Downloads` and `Chat Files`
/// under the download folder. Not `Downloads`: that folder is shared by
/// default, and a file a member handed you in a room is not one you chose to
/// publish to the network.
pub const CHANNEL_FILES_DIR: &str = "Channel Files";

/// What Windows records on a file that came from the Internet zone.
#[cfg(windows)]
const ZONE_IDENTIFIER_INTERNET: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// Mark a file another person sent us as downloaded from the Internet, the way
/// a browser does, so Windows warns before running it and Office opens it in
/// Protected View. Best-effort: a volume without alternate data streams (FAT,
/// some network shares) simply does not get the mark, and the file is kept.
pub fn mark_received_from_internet(path: &std::path::Path) {
    #[cfg(windows)]
    {
        // Opening the stream of a file that is not there creates the file.
        if !path.is_file() {
            return;
        }
        let mut stream = path.as_os_str().to_os_string();
        stream.push(":Zone.Identifier");
        if let Err(e) = std::fs::write(&stream, ZONE_IDENTIFIER_INTERNET) {
            tracing::debug!("Could not mark a received file as from the Internet: {e}");
        }
    }
    #[cfg(not(windows))]
    let _ = path;
}

/// Progress is reported to the UI in steps this many percent apart.
///
/// A 2 GiB file is two million blocks; emitting an IPC message per
/// block would cost more than the transfer.
const PROGRESS_STEP_PCT: u8 = 1;

/// ...and at least this often while bytes are moving, however little. The UI
/// works out the transfer speed from successive reports, and a percent of a
/// large file on a slow link can be minutes apart.
const PROGRESS_MIN_INTERVAL: Duration = Duration::from_secs(1);

/// When a transfer's progress is next worth telling the UI.
#[derive(Default)]
struct ProgressReporter {
    pct: u8,
    bytes: u64,
    at: Option<Instant>,
}

impl ProgressReporter {
    /// `Some(pct)` when a whole step has passed, when a second has passed with
    /// bytes moved, or on `always`.
    fn due(&mut self, pct: u8, bytes: u64, always: bool) -> Option<u8> {
        let stepped = pct / PROGRESS_STEP_PCT > self.pct / PROGRESS_STEP_PCT;
        let timely = bytes > self.bytes
            && self.at.is_none_or(|at| at.elapsed() >= PROGRESS_MIN_INTERVAL);
        if !(stepped || timely || always) {
            return None;
        }
        self.pct = self.pct.max(pct);
        self.bytes = bytes;
        self.at = Some(Instant::now());
        Some(pct)
    }
}

/// How much longer than the recipient's prompt the sender holds an unanswered
/// offer open. See [`SendState::is_stalled`].
const OFFER_GRACE_SECS: u64 = 30;

/// A transfer the QUIC accept loop may serve as a stream.
///
/// Kept apart from [`SendState`] because the accept loop runs on its own task
/// and cannot reach `NetworkState`. The event loop keeps the map in step with
/// `xfer_send`, so a transfer that ends stops being servable within a tick.
pub struct StreamGrant {
    /// The member the file was offered to. The accept loop compares this with
    /// the key the dialer's certificate proved, never with anything it says.
    pub peer: [u8; 32],
    pub path: PathBuf,
    pub size: u64,
    pub root: [u8; 32],
    /// See `channel::derive_xfer_stream_capability`.
    pub capability: [u8; 32],
    pub progress: Arc<StreamProgress>,
}

/// How far a served stream has got, written by the accept loop and read back
/// by the event loop for the progress bar and the stall timer.
#[derive(Default)]
pub struct StreamProgress {
    /// Absolute bytes handed to the stream.
    pub position: AtomicU64,
    /// A stream has opened for the transfer, which only its recipient can do
    /// after accepting — so it stands in for an accept that was lost.
    pub opened: AtomicBool,
    /// We have punched toward the recipient. Once per transfer: the address
    /// can be one the recipient only claims, and a repeated request must not
    /// turn us into a source of traffic aimed wherever it likes.
    pub punched: AtomicBool,
    /// How far completed serves have counted against the recipient.
    pub counted: AtomicU64,
}

impl StreamProgress {
    /// Of a serve that sent the file from `from` to `to`, the bytes no earlier
    /// serve of the transfer counted: one served to the end again after a drop
    /// re-sends what the first one counted.
    pub fn count_served(&self, from: u64, to: u64) -> u64 {
        use std::sync::atomic::Ordering;
        let before = self.counted.fetch_max(to, Ordering::Relaxed);
        to.saturating_sub(from.max(before))
    }
}

pub type StreamGrants = Arc<parking_lot::Mutex<HashMap<[u8; 16], StreamGrant>>>;

/// What to serve for `xfer_id` to the member whose key the QUIC handshake
/// proved: `(path, size, root, capability)` and the grant's progress, or
/// nothing when the transfer was offered to someone else or has ended.
pub fn stream_grant_for(
    grants: &StreamGrants,
    xfer_id: &[u8; 16],
    peer: &[u8; 32],
) -> Option<((PathBuf, u64, [u8; 32], [u8; 32]), Arc<StreamProgress>)> {
    let map = grants.lock();
    let grant = map.get(xfer_id).filter(|g| g.peer == *peer)?;
    Some((
        (grant.path.clone(), grant.size, grant.root, grant.capability),
        grant.progress.clone(),
    ))
}

/// Record how far a served stream has got. False once the grant is gone,
/// which ends a stream already running; a contended lock is not an ending,
/// and the next chunk looks again.
pub fn note_stream_served(
    grants: &StreamGrants,
    xfer_id: &[u8; 16],
    peer: &[u8; 32],
    position: u64,
) -> bool {
    use std::sync::atomic::Ordering;
    let Some(map) = grants.try_lock() else {
        return true;
    };
    match map.get(xfer_id).filter(|g| g.peer == *peer) {
        Some(grant) => {
            grant.progress.opened.store(true, Ordering::Relaxed);
            grant.progress.position.fetch_max(position, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// A file we have offered, or are sending.
pub struct SendState {
    pub channel_id: [u8; 16],
    pub peer: [u8; 32],
    /// Authenticator key for this transfer, derived once at setup rather than
    /// per frame — a static DH per block would be the most expensive thing in
    /// the send path. See `channel::derive_xfer_key`.
    pub key: [u8; 32],
    pub name: String,
    pub size: u64,
    pub path: PathBuf,
    /// The recipient has accepted. Until then nothing is read from disk.
    pub accepted: bool,
    /// Blocks asked for and not yet answered, oldest first.
    queue: VecDeque<u64>,
    /// Mirrors `queue` so a repeated request cannot enqueue the same block
    /// twice. A receiver re-asking after a timeout is normal, not abuse.
    queued: HashSet<u64>,
    pub sent_blocks: u64,
    pub updated_at: Instant,
    /// Held open once the transfer starts, rather than reopened per read.
    /// `None` before the first read, and while `reading` has it.
    handle: Option<OffLoop<std::fs::File>>,
    /// The read under way on the blocking pool. At most one.
    reading: Option<oneshot::Receiver<std::io::Result<SourceRead>>>,
    /// Windows read and not yet let go, at most [`READ_WINDOWS_HELD`].
    windows: VecDeque<ReadWindow>,
    /// Why a read failed, until [`Self::take_source_error`] ends the transfer.
    source_error: Option<std::io::Error>,
    /// Bytes served over a QUIC stream, when the transfer went that way.
    streamed: u64,
    reporter: ProgressReporter,
    /// When the stall timer fired on a transfer that had sent everything, and
    /// the recipient was asked how it ended. See [`SendState::stall_verdict`].
    asked_at: Option<Instant>,
    /// The file as offered; see [`SourceStamp`]. `None` serves unchecked.
    source: Option<SourceStamp>,
}

/// Consecutive blocks of an offered file, read together.
struct ReadWindow {
    first: u64,
    data: Vec<u8>,
}

impl ReadWindow {
    fn block(&self, block: u64) -> Option<&[u8]> {
        let index = usize::try_from(block.checked_sub(self.first)?).ok()?;
        self.data.chunks(XFER_BLOCK_SIZE).nth(index)
    }
}

/// A finished read: what it read, and the handle it borrowed.
struct SourceRead {
    file: OffLoop<std::fs::File>,
    window: ReadWindow,
}

/// How long a sender that has sent everything waits, once its stall timer
/// fires, for the recipient to repeat a verdict it may have missed.
pub const XFER_VERDICT_WAIT_SECS: u64 = 30;

/// Which file an offer was made from: its identity on disk, size and
/// modification time, taken when it was offered.
///
/// The block path opens the file by name on the first request, which can be
/// minutes later. Without this it would send whatever was at the path by then
/// — a newer save of the file, or something a link now points at — and the
/// recipient would hold those bytes before its final hash check threw them out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceStamp {
    object: crate::security::filesystem::ObjectIdentity,
    size: u64,
    modified: Option<std::time::SystemTime>,
}

impl SourceStamp {
    pub fn of(file: &std::fs::File) -> std::io::Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            object: crate::security::filesystem::opened_file_identity(file)?,
            size: meta.len(),
            modified: meta.modified().ok(),
        })
    }

    /// Open `path` and stamp it.
    pub fn of_path(path: &std::path::Path) -> std::io::Result<Self> {
        Self::of(&std::fs::File::open(path)?)
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

/// Why a file could not be readied to offer.
#[derive(Debug, PartialEq, Eq)]
pub enum OfferPrepareError {
    /// It was saved over or replaced while it was read.
    Changed,
    Unreadable(String),
}

/// Run `read` over the file at `path` and stamp the file it read, for
/// [`SendState::with_source_stamp`]. Taken here, where the file is hashed,
/// because opening one can stall on a share or a scanner and the network task
/// must not wait for that. Blocking pool only.
pub fn read_stamped<T>(
    path: &std::path::Path,
    read: impl FnOnce() -> Result<T, String>,
) -> Result<(T, SourceStamp), OfferPrepareError> {
    let stamp = || SourceStamp::of_path(path).map_err(|e| OfferPrepareError::Unreadable(e.to_string()));
    let before = stamp()?;
    let value = read().map_err(OfferPrepareError::Unreadable)?;
    if stamp()? != before {
        return Err(OfferPrepareError::Changed);
    }
    Ok((value, before))
}

fn source_changed() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "the offered file changed or was replaced",
    )
}

/// Open an offered file to serve, refusing one that is not as `stamp` has it.
fn open_source(
    path: &std::path::Path,
    stamp: Option<&SourceStamp>,
) -> std::io::Result<std::fs::File> {
    let file = std::fs::File::open(path)?;
    if stamp.is_some_and(|stamp| SourceStamp::of(&file).ok().as_ref() != Some(stamp)) {
        return Err(source_changed());
    }
    Ok(file)
}

/// Read the window starting at block `first`, on the blocking pool, opening
/// the file if this is the first read. Checked against `stamp` again once the
/// bytes are in, so a window is only ever served from the file offered.
fn read_window(
    held: Option<OffLoop<std::fs::File>>,
    path: &std::path::Path,
    stamp: Option<&SourceStamp>,
    first: u64,
    size: u64,
) -> std::io::Result<SourceRead> {
    let mut file = match held {
        Some(file) => file,
        None => OffLoop::new(open_source(path, stamp)?),
    };
    let offset = first.saturating_mul(XFER_BLOCK_SIZE as u64);
    let len = size.saturating_sub(offset).min((XFER_WINDOW_BLOCKS * XFER_BLOCK_SIZE) as u64);
    let mut data = vec![0u8; len as usize];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut data)?;
    if stamp.is_some_and(|stamp| SourceStamp::of(&file).ok().as_ref() != Some(stamp)) {
        return Err(source_changed());
    }
    Ok(SourceRead { file, window: ReadWindow { first, data } })
}

/// What the stall sweep should do with a send that has gone quiet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendStall {
    /// Every byte went out, so the recipient's "done" may simply have been
    /// lost. Ask it once — the stall cancel it would get anyway, which a
    /// current recipient that finished answers with its verdict — and wait.
    AskFirst,
    /// Asked, and still inside [`XFER_VERDICT_WAIT_SECS`].
    Waiting,
    /// Report it stalled.
    GiveUp,
}

impl SendState {
    pub fn new(
        channel_id: [u8; 16],
        peer: [u8; 32],
        key: [u8; 32],
        name: String,
        size: u64,
        path: PathBuf,
    ) -> Self {
        Self {
            channel_id,
            peer,
            key,
            name,
            size,
            path,
            accepted: false,
            queue: VecDeque::new(),
            queued: HashSet::new(),
            sent_blocks: 0,
            updated_at: Instant::now(),
            handle: None,
            reading: None,
            windows: VecDeque::new(),
            source_error: None,
            streamed: 0,
            reporter: ProgressReporter::default(),
            asked_at: None,
            source: None,
        }
    }

    /// What to do now that [`Self::is_stalled`] holds.
    pub fn stall_verdict(&mut self, now: Instant) -> SendStall {
        match self.asked_at {
            Some(at)
                if now.saturating_duration_since(at)
                    <= Duration::from_secs(XFER_VERDICT_WAIT_SECS) =>
            {
                SendStall::Waiting
            }
            Some(_) => SendStall::GiveUp,
            None if self.accepted && self.bytes_sent() >= self.size => {
                self.asked_at = Some(now);
                SendStall::AskFirst
            }
            None => SendStall::GiveUp,
        }
    }

    /// Record where a served stream has got to. A stream only opens after the
    /// recipient accepted, so it also counts as the accept. Only movement
    /// feeds the stall timer: this is called every tick while a stream is
    /// open, and one whose recipient vanished must still time out.
    pub fn note_streamed(&mut self, position: u64) {
        if !self.accepted {
            self.accepted = true;
            self.updated_at = Instant::now();
        }
        if position > self.streamed {
            self.streamed = position.min(self.size);
            self.updated_at = Instant::now();
        }
    }

    /// Only serve the file as it was when offered; see [`SourceStamp`].
    pub fn with_source_stamp(mut self, stamp: SourceStamp) -> Self {
        self.source = Some(stamp);
        self
    }

    /// Take in a read that has finished, and start one for the oldest block
    /// asked for that is not in memory. Never waits for the disk.
    ///
    /// Blocks stay in the queue meanwhile, so one asked for again is not read
    /// or answered twice. A failure, which includes the file no longer being
    /// the one offered, is kept for [`Self::take_source_error`].
    pub fn pump_reads(&mut self) {
        use oneshot::error::TryRecvError;
        if let Some(reading) = self.reading.as_mut() {
            let done = match reading.try_recv() {
                Ok(done) => done,
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Closed) => Err(std::io::Error::other("the file could not be read")),
            };
            self.reading = None;
            match done {
                Ok(read) => {
                    self.handle = Some(read.file);
                    self.windows.push_back(read.window);
                }
                Err(e) => self.source_error = Some(e),
            }
        }
        if !self.accepted || self.source_error.is_some() {
            return;
        }
        let Some(first) = self.queue.iter().copied().find(|block| self.cached(*block).is_none())
        else {
            return;
        };
        if self.windows.len() >= READ_WINDOWS_HELD {
            // Only one nothing queued needs makes way. With both still wanted
            // there is enough to send until one of them is.
            let spent = self
                .windows
                .iter()
                .position(|window| !self.queue.iter().any(|block| window.block(*block).is_some()));
            let Some(spent) = spent else {
                return;
            };
            self.windows.remove(spent);
        }
        let (tx, rx) = oneshot::channel();
        let (held, path, source, size) =
            (self.handle.take(), self.path.clone(), self.source.clone(), self.size);
        off_loop(move || {
            let _ = tx.send(read_window(held, &path, source.as_ref(), first, size));
        });
        self.reading = Some(rx);
    }

    /// Why the file can no longer be served, once. The transfer ends on it.
    pub fn take_source_error(&mut self) -> Option<std::io::Error> {
        self.source_error.take()
    }

    fn cached(&self, block: u64) -> Option<&[u8]> {
        self.windows.iter().find_map(|window| window.block(block))
    }

    /// The oldest block asked for whose bytes are in memory. It stays queued
    /// until [`Self::take_ready`] takes it.
    pub fn next_ready(&self) -> Option<u64> {
        if !self.accepted {
            return None;
        }
        self.queue.iter().copied().find(|block| self.cached(*block).is_some())
    }

    /// Take `block`'s bytes to send, and it off the queue.
    pub fn take_ready(&mut self, block: u64) -> Option<Vec<u8>> {
        let data = self.cached(block)?.to_vec();
        self.queue.retain(|queued| *queued != block);
        self.queued.remove(&block);
        Some(data)
    }

    pub fn bytes_sent(&self) -> u64 {
        self.sent_blocks
            .saturating_mul(XFER_BLOCK_SIZE as u64)
            .max(self.streamed)
            .min(self.size)
    }

    /// What went as blocks, to count against the recipient once it has the
    /// file, with `stream_position` the furthest a served stream has got.
    ///
    /// A stream that reached the end was counted where it was served, from
    /// where it started. Blocks only follow a stream that fell back, from what
    /// it had verified, so after one that reached the end they re-sent bytes
    /// it already counted.
    pub fn block_bytes_to_count(&self, stream_position: u64) -> u64 {
        if self.streamed.max(stream_position) >= self.size {
            return 0;
        }
        self.sent_blocks
            .saturating_mul(XFER_BLOCK_SIZE as u64)
            .min(self.size)
    }

    /// Percentage to report, if it is due. See [`ProgressReporter::due`].
    pub fn progress_step(&mut self) -> Option<u8> {
        let bytes = self.bytes_sent();
        let pct = bytes
            .saturating_mul(100)
            .checked_div(self.size)
            .unwrap_or(100)
            .min(100) as u8;
        self.reporter.due(pct, bytes, false)
    }

    pub fn total_blocks(&self) -> u64 {
        xfer_block_count(self.size)
    }

    /// Take a request for `count` blocks starting at `start`.
    ///
    /// Out-of-range blocks are dropped rather than rejecting the whole run: a
    /// receiver that asks past the end of the file gets nothing back for those
    /// blocks, which is all the answer that request deserves. The queue is
    /// capped at one window so a peer cannot make us buffer without bound.
    pub fn enqueue(&mut self, start: u64, count: u16) {
        let total = self.total_blocks();
        for block in start..start.saturating_add(count as u64) {
            if block >= total || self.queued.contains(&block) {
                continue;
            }
            if self.queue.len() >= XFER_WINDOW_BLOCKS {
                break;
            }
            self.queue.push_back(block);
            self.queued.insert(block);
        }
        self.updated_at = Instant::now();
        self.asked_at = None;
    }

    /// [`Self::enqueue`] for a request as it arrived. A recipient asks for
    /// blocks only once it has accepted, so one for blocks the file has is the
    /// accept too: it goes out once, and lost, every request after it was
    /// ignored until both ends gave up. Returns whether it was.
    pub fn take_request(&mut self, start: u64, count: u16) -> bool {
        let accepts = !self.accepted && count > 0 && start < self.total_blocks();
        if accepts {
            self.accepted = true;
        }
        if self.accepted {
            self.enqueue(start, count);
        }
        accepts
    }

    pub fn has_work(&self) -> bool {
        self.accepted && !self.queue.is_empty()
    }

    pub fn note_sent(&mut self) {
        self.sent_blocks = self.sent_blocks.saturating_add(1);
        self.updated_at = Instant::now();
    }

    /// Whether the peer has gone quiet for long enough to give up on.
    ///
    /// Measured from the last request *or* the last block we answered, so a
    /// slow but live receiver is never mistaken for a dead one.
    ///
    /// An offer nobody has answered yet gets the longer offer window instead.
    /// The stall timeout is about a transfer that has gone silent mid-flight;
    /// applying it to an unanswered offer would have this side give up while
    /// the prompt was still on the other person's screen, and their accept
    /// would then arrive to find nothing waiting for it.
    ///
    /// The grace margin keeps that ordering strict. Both ends run the same
    /// [`XFER_OFFER_TTL_SECS`], but the recipient's clock starts when the
    /// offer lands rather than when it was sent, so without it an accept at
    /// the very edge of the window could still race the sender's cleanup.
    pub fn is_stalled(&self, now: Instant) -> bool {
        let window = if self.accepted {
            Duration::from_secs(XFER_STALL_SECS)
        } else {
            Duration::from_secs(XFER_OFFER_TTL_SECS.max(0) as u64 + OFFER_GRACE_SECS)
        };
        now.saturating_duration_since(self.updated_at) > window
    }
}

/// Blocks one transfer sends before the next has its turn. With as many
/// transfers as may run, sixteen, everyone still has one each second of
/// [`super::channel::XFER_BLOCKS_OUT_PER_SEC`].
pub const XFER_SEND_TURN_BLOCKS: usize = 8;

/// Whose block goes next. The upload allowance often runs out before every
/// transfer has sent what it was asked for; sending all of one's before the
/// next gave the first of them everything, and the rest timed out.
pub struct SendTurns {
    ids: Vec<[u8; 16]>,
    at: usize,
    taken: usize,
}

impl SendTurns {
    /// Turns among `ids`, from the one after `last`, who sent the last block.
    pub fn new(mut ids: Vec<[u8; 16]>, last: Option<[u8; 16]>) -> Self {
        ids.sort_unstable();
        let at = last.map_or(0, |last| ids.partition_point(|id| *id <= last));
        let at = if at == ids.len() { 0 } else { at };
        Self { ids, at, taken: 0 }
    }

    /// Whose block goes now, of those `ready` with one. `None` once nobody is.
    pub fn next(&mut self, ready: impl Fn(&[u8; 16]) -> bool) -> Option<[u8; 16]> {
        // Once round, and back to the first in case only its turn had ended.
        for _ in 0..=self.ids.len() {
            let id = *self.ids.get(self.at)?;
            if self.taken < XFER_SEND_TURN_BLOCKS && ready(&id) {
                self.taken += 1;
                return Some(id);
            }
            self.at = (self.at + 1) % self.ids.len();
            self.taken = 0;
        }
        None
    }

    /// The one whose turn it is sends no more this time.
    pub fn drop_current(&mut self) {
        if self.at < self.ids.len() {
            self.ids.remove(self.at);
        }
        if self.at >= self.ids.len() {
            self.at = 0;
        }
        self.taken = 0;
    }
}

/// A file we have accepted and are pulling in.
pub struct RecvState {
    pub channel_id: [u8; 16],
    pub peer: [u8; 32],
    /// Authenticator key for this transfer. See `channel::derive_xfer_key`.
    pub key: [u8; 32],
    pub name: String,
    pub size: u64,
    pub root: [u8; 32],
    /// Where bytes land while the transfer runs.
    pub part_path: PathBuf,
    /// Where the finished file is moved to.
    pub final_path: PathBuf,
    /// The approved download root both of the above must stay inside.
    ///
    /// Carried so completion can re-verify rather than renaming by pathname:
    /// the `.part` name is derived from a wire-supplied `xfer_id`, so the paths
    /// here are partly peer-chosen, and the download root's approval can be
    /// revoked between the offer and the last block.
    pub download_root: PathBuf,
    /// What the `.part` was when it was opened, so a swap underneath the
    /// transfer is refused at completion instead of moved into place.
    pub part_identity: crate::security::filesystem::ObjectIdentity,
    /// The open part file. `None` while `writing` has it, and after a write
    /// failed, which ends the transfer.
    part: Option<OffLoop<PartHandle>>,
    /// The write under way on the blocking pool, bringing the handle back.
    writing: Option<oneshot::Receiver<PartDone>>,
    /// Blocks that write covers.
    writing_blocks: usize,
    /// Blocks taken in and not yet handed to a write, neighbours joined.
    pending: Vec<PendingRun>,
    pending_blocks: usize,
    /// Kept here as well as with the handle, to pass on to a stream.
    claim: Option<Arc<PartClaim>>,
    /// One bit per block received. Not a promise that it is on disk: a write
    /// that fails later fails the whole transfer, and [`Self::finish`] has
    /// everything written before the file is checked.
    have: Vec<u64>,
    have_blocks: u64,
    total_blocks: u64,
    /// Blocks asked for, and when. Used to re-ask rather than to give up.
    inflight: HashMap<u64, Instant>,
    pub updated_at: Instant,
    /// A QUIC stream is writing the part file. No blocks are asked for until
    /// it ends: it writes through its own handle onto the same file cursor, so
    /// the two must never write at once.
    streaming: bool,
    /// Bytes the stream has brought in, for the progress bar. Not all of them
    /// have verified; what a fallback resumes from is reported separately.
    streamed: u64,
    /// Every chunk a stream wrote was checked against the offered root, so
    /// completion need not read the whole file back to hash it.
    pub stream_verified: bool,
    /// No block below this is missing, so [`Self::next_requests`] starts
    /// here rather than walking every block already received each tick.
    first_missing: u64,
    /// When blocks were first asked for, and how often the accept has been
    /// said again since. See [`Self::accept_again`].
    first_asked: Option<Instant>,
    accept_repeats: u32,
    reporter: ProgressReporter,
}

/// After blocks were first asked for with none coming, the accept is said
/// again this often, and this many times.
const ACCEPT_REPEAT_AFTER: Duration = Duration::from_secs(4);
const ACCEPT_REPEATS: u32 = 2;

/// The part file, and the claim on its name. In this order: the file is
/// closed before the claim is let go.
struct PartHandle {
    file: std::fs::File,
    _claim: Option<Arc<PartClaim>>,
}

/// How a write ended: the handle back, or why it failed.
type PartDone = std::io::Result<OffLoop<PartHandle>>;

/// Bytes waiting to be written at `offset`.
struct PendingRun {
    offset: u64,
    data: Vec<u8>,
}

fn write_runs(file: &mut std::fs::File, runs: &[PendingRun]) -> std::io::Result<()> {
    for run in runs {
        file.seek(SeekFrom::Start(run.offset))?;
        file.write_all(&run.data)?;
    }
    Ok(())
}

/// The part file, from where it is held or from the write that has it, which
/// is waited for. Blocking pool only.
fn join_part(
    held: Option<OffLoop<PartHandle>>,
    writing: Option<oneshot::Receiver<PartDone>>,
) -> PartDone {
    if let Some(part) = held {
        return Ok(part);
    }
    writing
        .and_then(|writing| writing.blocking_recv().ok())
        .unwrap_or_else(|| Err(part_writer_gone()))
}

fn part_writer_gone() -> std::io::Error {
    std::io::Error::other("the part file's writer stopped")
}

impl RecvState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        channel_id: [u8; 16],
        peer: [u8; 32],
        key: [u8; 32],
        name: String,
        size: u64,
        root: [u8; 32],
        part_path: PathBuf,
        final_path: PathBuf,
        download_root: PathBuf,
        part_identity: crate::security::filesystem::ObjectIdentity,
        file: std::fs::File,
    ) -> Self {
        let total_blocks = xfer_block_count(size);
        let words = (total_blocks as usize).div_ceil(64).max(1);
        Self {
            channel_id,
            peer,
            key,
            name,
            size,
            root,
            part_path,
            final_path,
            download_root,
            part_identity,
            part: Some(OffLoop::new(PartHandle { file, _claim: None })),
            writing: None,
            writing_blocks: 0,
            pending: Vec::new(),
            pending_blocks: 0,
            claim: None,
            have: vec![0u64; words],
            have_blocks: 0,
            total_blocks,
            inflight: HashMap::new(),
            updated_at: Instant::now(),
            streaming: false,
            streamed: 0,
            stream_verified: false,
            first_missing: 0,
            first_asked: None,
            accept_repeats: 0,
            reporter: ProgressReporter::default(),
        }
    }

    /// Hold `claim` for as long as this transfer has the part file open.
    pub fn with_claim(mut self, claim: Arc<PartClaim>) -> Self {
        if let Some(part) = self.part.as_mut() {
            part._claim = Some(claim.clone());
        }
        self.claim = Some(claim);
        self
    }

    /// The claim on the part file's name, for a stream that writes it too.
    pub fn part_claim(&self) -> Option<Arc<PartClaim>> {
        self.claim.clone()
    }

    /// Hand everything pending to a write on the blocking pool, behind the
    /// one under way if there is one. With `handover`, a clone of the file's
    /// handle goes there once all of it is written.
    fn start_write(&mut self, handover: Option<oneshot::Sender<std::io::Result<std::fs::File>>>) {
        let runs = std::mem::take(&mut self.pending);
        self.writing_blocks += std::mem::take(&mut self.pending_blocks);
        let (held, earlier) = (self.part.take(), self.writing.take());
        let (tx, rx) = oneshot::channel();
        off_loop(move || {
            let done = join_part(held, earlier).and_then(|mut part| {
                write_runs(&mut part.file, &runs)?;
                Ok(part)
            });
            if let Some(handover) = handover {
                let _ = handover.send(match &done {
                    Ok(part) => part.file.try_clone(),
                    Err(e) => Err(std::io::Error::new(e.kind(), e.to_string())),
                });
            }
            let _ = tx.send(done);
        });
        self.writing = Some(rx);
    }

    /// Take in a write that has finished, and start the next once a window's
    /// worth is waiting. Never waits for the disk. An error ends the transfer.
    pub fn poll_writes(&mut self) -> std::io::Result<()> {
        use oneshot::error::TryRecvError;
        if let Some(writing) = self.writing.as_mut() {
            let done = match writing.try_recv() {
                Ok(done) => done,
                Err(TryRecvError::Empty) => return Ok(()),
                Err(TryRecvError::Closed) => Err(part_writer_gone()),
            };
            self.writing = None;
            self.writing_blocks = 0;
            self.part = Some(done?);
        }
        if self.pending_blocks >= XFER_WINDOW_BLOCKS {
            self.start_write(None);
        }
        Ok(())
    }

    /// Blocks held in memory: waiting to be written, or being written.
    fn buffered_blocks(&self) -> usize {
        self.pending_blocks + self.writing_blocks
    }

    /// Whether to tell the sender again that we accepted, `asked` being whether
    /// blocks were asked for just now. A sender on 1.9.2 or earlier answers no
    /// request until it has heard the accept, which goes out once; heard twice,
    /// it is ignored. Counts it if so.
    pub fn accept_again(&mut self, asked: bool, now: Instant) -> bool {
        if self.streaming || self.streamed > 0 || self.have_blocks > 0 || self.accept_repeats >= ACCEPT_REPEATS {
            return false;
        }
        let Some(first) = self.first_asked else {
            if asked {
                self.first_asked = Some(now);
            }
            return false;
        };
        if now.saturating_duration_since(first) < ACCEPT_REPEAT_AFTER * (self.accept_repeats + 1) {
            return false;
        }
        self.accept_repeats += 1;
        true
    }

    fn advance_first_missing(&mut self) {
        while self.first_missing < self.total_blocks && self.has(self.first_missing) {
            self.first_missing += 1;
        }
    }

    pub fn bytes_received(&self) -> u64 {
        self.have_blocks
            .saturating_mul(XFER_BLOCK_SIZE as u64)
            .max(self.streamed)
            .min(self.size)
    }

    /// Give the part file over to a stream: marks this streaming, and sends a
    /// clone of the handle once every block already taken in is written.
    ///
    /// The clone shares this handle's cursor, so the two must never write at
    /// once: block requests and writes stop until the stream has ended, and
    /// the stream must wait for the clone before it starts.
    pub fn hand_to_stream(&mut self) -> oneshot::Receiver<std::io::Result<std::fs::File>> {
        self.set_streaming(true);
        let (tx, rx) = oneshot::channel();
        self.start_write(Some(tx));
        rx
    }

    pub fn set_streaming(&mut self, streaming: bool) {
        self.streaming = streaming;
        self.updated_at = Instant::now();
    }

    /// Bytes a running stream has brought in, for the progress bar and the
    /// stall timer.
    pub fn note_streamed(&mut self, arrived: u64) {
        if arrived > self.streamed {
            self.streamed = arrived.min(self.size);
            self.updated_at = Instant::now();
        }
    }

    /// A stream is still running. It can go quiet for longer than the stall
    /// window without being stuck — the sender hashing a large file before its
    /// first byte, or a link capped to a trickle — and it enforces its own
    /// silence timeouts, so while its task lives the transfer is not stalled.
    pub fn note_stream_alive(&mut self) {
        if self.streaming {
            self.updated_at = Instant::now();
        }
    }

    /// Take over what a stream verified before it stopped, so the block
    /// protocol asks only for the rest. `verified` is a prefix of the file;
    /// a block counts only if it lies wholly inside it.
    pub fn adopt_verified_prefix(&mut self, verified: u64) {
        let verified = verified.min(self.size);
        let whole = verified / XFER_BLOCK_SIZE as u64;
        let tail_done = verified == self.size && self.total_blocks > 0;
        let upto = if tail_done { self.total_blocks } else { whole.min(self.total_blocks) };
        for block in 0..upto {
            if !self.has(block) {
                self.set(block);
                self.have_blocks = self.have_blocks.saturating_add(1);
            }
        }
        self.advance_first_missing();
        self.inflight.clear();
        self.updated_at = Instant::now();
    }

    fn has(&self, block: u64) -> bool {
        let (word, bit) = ((block / 64) as usize, block % 64);
        self.have.get(word).is_some_and(|w| w & (1u64 << bit) != 0)
    }

    fn set(&mut self, block: u64) {
        let (word, bit) = ((block / 64) as usize, block % 64);
        if let Some(w) = self.have.get_mut(word) {
            *w |= 1u64 << bit;
        }
    }

    /// Take in one block's payload, to be written by [`Self::poll_writes`].
    /// Returns whether it was new. An error is an earlier write's.
    ///
    /// A duplicate is written off as normal rather than treated as an error:
    /// re-requesting after a timeout races with the original arriving late,
    /// and both copies are identical.
    pub fn write_block(&mut self, offset: u64, data: &[u8]) -> std::io::Result<bool> {
        // A late answer to a request made before the stream took over. The
        // stream writes the same bytes, and writing these on the shared cursor
        // while it runs could land either one at the wrong offset.
        if self.streaming {
            return Ok(false);
        }
        if data.is_empty() || offset >= self.size {
            return Ok(false);
        }
        if !offset.is_multiple_of(XFER_BLOCK_SIZE as u64) {
            return Ok(false);
        }
        let end = offset.saturating_add(data.len() as u64);
        if end > self.size {
            return Ok(false);
        }
        let block = offset / XFER_BLOCK_SIZE as u64;
        // The last block is short; every other one has to be full, or the
        // bitmap would count a partial write as a complete block.
        let expected = if block + 1 == self.total_blocks {
            (self.size - offset) as usize
        } else {
            XFER_BLOCK_SIZE
        };
        if data.len() != expected {
            return Ok(false);
        }
        self.inflight.remove(&block);
        self.updated_at = Instant::now();
        if self.has(block) {
            return Ok(false);
        }
        self.poll_writes()?;
        // [`Self::next_requests`] leaves room for all it asks for, so only a
        // block that came after its request had lapsed, or was never asked
        // for, finds none. It is not marked received, so it is asked for
        // again once there is.
        if self.buffered_blocks() >= XFER_WRITE_BACKLOG_BLOCKS {
            tracing::debug!("Ember Transfer: the disk is behind; block {block} will be asked for again");
            return Ok(false);
        }
        match self.pending.last_mut() {
            Some(run) if run.offset + run.data.len() as u64 == offset => {
                run.data.extend_from_slice(data);
            }
            _ => self.pending.push(PendingRun { offset, data: data.to_vec() }),
        }
        self.pending_blocks += 1;
        self.set(block);
        self.have_blocks = self.have_blocks.saturating_add(1);
        self.advance_first_missing();
        self.poll_writes()?;
        Ok(true)
    }

    pub fn is_complete(&self) -> bool {
        self.have_blocks >= self.total_blocks
    }

    /// Wait out the write under way, write what is left and commit it all.
    /// Blocking pool only.
    ///
    /// The verify pass that follows reopens the part file by path, so every
    /// block has to be in it by then.
    pub fn finish(&mut self) -> std::io::Result<()> {
        let mut part = join_part(self.part.take(), self.writing.take())?;
        self.writing_blocks = 0;
        write_runs(&mut part.file, &std::mem::take(&mut self.pending))?;
        self.pending_blocks = 0;
        part.file.sync_all()?;
        self.part = Some(part);
        Ok(())
    }

    /// Percentage to report, if it is due. See [`ProgressReporter::due`].
    pub fn progress_step(&mut self) -> Option<u8> {
        let bytes = self.bytes_received();
        let pct = bytes
            .saturating_mul(100)
            .checked_div(self.size)
            .unwrap_or(100)
            .min(100) as u8;
        self.reporter.due(pct, bytes, pct >= 100)
    }

    /// Blocks to ask for now, grouped into contiguous runs.
    ///
    /// Keeps [`XFER_WINDOW_BLOCKS`] outstanding. A block whose request has
    /// gone unanswered past [`XFER_BLOCK_TIMEOUT_MS`] is eligible again, which
    /// is the whole of the loss recovery: nothing is lost, it is just late.
    ///
    /// Asks for no more than there is memory to take in, so a disk that has
    /// stopped taking writes stops the requests rather than losing answers.
    pub fn next_requests(&mut self, now: Instant) -> Vec<(u64, u16)> {
        if self.streaming {
            return Vec::new();
        }
        let timeout = Duration::from_millis(XFER_BLOCK_TIMEOUT_MS);
        self.inflight
            .retain(|_, at| now.saturating_duration_since(*at) <= timeout);
        let room = XFER_WRITE_BACKLOG_BLOCKS
            .saturating_sub(self.buffered_blocks() + self.inflight.len());
        let mut budget = XFER_WINDOW_BLOCKS.saturating_sub(self.inflight.len()).min(room);
        if budget == 0 {
            return Vec::new();
        }
        let mut runs: Vec<(u64, u16)> = Vec::new();
        let mut run: Option<(u64, u16)> = None;
        for block in self.first_missing..self.total_blocks {
            if budget == 0 {
                break;
            }
            if self.has(block) || self.inflight.contains_key(&block) {
                if let Some(pending) = run.take() {
                    runs.push(pending);
                }
                continue;
            }
            self.inflight.insert(block, now);
            budget -= 1;
            run = match run {
                Some((start, count)) if count < XFER_WINDOW_BLOCKS as u16 => {
                    Some((start, count + 1))
                }
                Some(pending) => {
                    runs.push(pending);
                    Some((block, 1))
                }
                None => Some((block, 1)),
            };
        }
        if let Some(pending) = run {
            runs.push(pending);
        }
        runs
    }

    pub fn is_stalled(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.updated_at) > Duration::from_secs(XFER_STALL_SECS)
    }
}

/// An offer waiting on the user to accept or decline.
pub struct PendingOffer {
    pub channel_id: [u8; 16],
    pub peer: [u8; 32],
    /// Authenticator key for this transfer. See `channel::derive_xfer_key`.
    pub key: [u8; 32],
    pub name: String,
    pub size: u64,
    pub root: [u8; 32],
    pub received_at: Instant,
}

/// How long a recipient remembers how a transfer ended, to tell a sender that
/// missed it. Past the sender's stall timer and its wait for a verdict, after
/// which nothing is left on that side to tell.
pub const XFER_FINISHED_REMEMBER: Duration =
    Duration::from_secs(XFER_STALL_SECS + XFER_VERDICT_WAIT_SECS + 60);
/// Transfers remembered at once. Far above what `XFER_MAX_ACTIVE` lets finish
/// inside [`XFER_FINISHED_REMEMBER`].
pub const XFER_FINISHED_CAP: usize = 64;
/// When the verdict is sent again unasked, after the first send. Two more
/// datagrams, spaced so one loss burst does not take all three.
const XFER_VERDICT_REPEATS: [Duration; 2] = [Duration::from_secs(3), Duration::from_secs(15)];
/// Least gap between two answers to later frames about one transfer, so a
/// sender's retransmits cannot make us send one reply each.
const XFER_VERDICT_ANSWER_GAP: Duration = Duration::from_secs(2);

struct FinishedXfer {
    channel_id: [u8; 16],
    peer: [u8; 32],
    /// The frame that told the sender how it ended, ready to send again.
    verdict: Vec<u8>,
    finished_at: Instant,
    repeats_sent: usize,
    last_sent: Instant,
}

/// Transfers this node received that have ended, with the frame that told the
/// sender so.
///
/// That frame is a single datagram. When it is lost the sender has nothing
/// else to go on: it answers requests and then hears nothing, and its stall
/// timer reports a finished transfer as stalled. So the verdict is sent twice
/// more unasked, and again whenever the sender says anything more about the
/// transfer.
#[derive(Default)]
pub struct FinishedXfers {
    entries: HashMap<[u8; 16], FinishedXfer>,
}

impl FinishedXfers {
    /// Remember that `verdict` has just been sent to `peer` for `xfer_id`.
    pub fn record(
        &mut self,
        xfer_id: [u8; 16],
        channel_id: [u8; 16],
        peer: [u8; 32],
        verdict: Vec<u8>,
        now: Instant,
    ) {
        self.prune(now);
        if self.entries.len() >= XFER_FINISHED_CAP && !self.entries.contains_key(&xfer_id) {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.finished_at)
                .map(|(id, _)| *id)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(
            xfer_id,
            FinishedXfer {
                channel_id,
                peer,
                verdict,
                finished_at: now,
                repeats_sent: 0,
                last_sent: now,
            },
        );
    }

    /// The verdict to send back to `peer`, who has just sent another frame
    /// about `xfer_id`, as `(channel_id, frame)`. `None` for a transfer not
    /// remembered here, a frame from anyone else, or one inside the answer gap.
    pub fn answer(
        &mut self,
        xfer_id: &[u8; 16],
        peer: &[u8; 32],
        now: Instant,
    ) -> Option<([u8; 16], Vec<u8>)> {
        let entry = self.entries.get_mut(xfer_id).filter(|entry| entry.peer == *peer)?;
        if now.saturating_duration_since(entry.finished_at) > XFER_FINISHED_REMEMBER
            || now.saturating_duration_since(entry.last_sent) < XFER_VERDICT_ANSWER_GAP
        {
            return None;
        }
        entry.last_sent = now;
        Some((entry.channel_id, entry.verdict.clone()))
    }

    /// Whether `xfer_id` from `peer` is a transfer remembered here, answered
    /// or not: a frame about it, even inside the answer gap, is never a new
    /// offer.
    pub fn remembers(&self, xfer_id: &[u8; 16], peer: &[u8; 32], now: Instant) -> bool {
        self.entries.get(xfer_id).is_some_and(|entry| {
            entry.peer == *peer
                && now.saturating_duration_since(entry.finished_at) <= XFER_FINISHED_REMEMBER
        })
    }

    /// Verdicts due to be sent again unasked, as `(channel_id, peer, frame)`.
    pub fn due(&mut self, now: Instant) -> Vec<([u8; 16], [u8; 32], Vec<u8>)> {
        self.prune(now);
        let mut due = Vec::new();
        for entry in self.entries.values_mut() {
            let Some(after) = XFER_VERDICT_REPEATS.get(entry.repeats_sent) else {
                continue;
            };
            if now.saturating_duration_since(entry.finished_at) >= *after {
                entry.repeats_sent += 1;
                entry.last_sent = now;
                due.push((entry.channel_id, entry.peer, entry.verdict.clone()));
            }
        }
        due
    }

    fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, entry| {
            now.saturating_duration_since(entry.finished_at) <= XFER_FINISHED_REMEMBER
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Removes its directory when the test drops it, so a failing assert
    /// cannot leave stray part files behind in the temp dir.
    struct TempDir(PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl SendState {
        /// The first `len` bytes of the block at `offset`, asked for and read
        /// as the network task does it. With no runtime the disk job runs in
        /// place, so the second look has its result.
        fn read_block(&mut self, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
            let block = offset / XFER_BLOCK_SIZE as u64;
            self.accepted = true;
            self.enqueue(block, 1);
            for _ in 0..2 {
                self.pump_reads();
                if let Some(e) = self.take_source_error() {
                    return Err(e);
                }
                if let Some(data) = self.take_ready(block) {
                    return Ok(data[..len].to_vec());
                }
            }
            panic!("block {block} was never read");
        }

        fn next_block(&mut self) -> Option<u64> {
            let block = self.queue.pop_front()?;
            self.queued.remove(&block);
            Some(block)
        }
    }

    /// Put `recv` in the middle of a write that ends only when the test says
    /// so: the handle as the disk job holds it, and where that job reports.
    fn stall_write(recv: &mut RecvState) -> (OffLoop<PartHandle>, oneshot::Sender<PartDone>) {
        let part = recv.part.take().expect("no write under way");
        let (tx, rx) = oneshot::channel();
        recv.writing = Some(rx);
        (part, tx)
    }

    fn take_in(recv: &mut RecvState, blocks: std::ops::Range<u64>) {
        for block in blocks {
            let offset = block * XFER_BLOCK_SIZE as u64;
            assert!(recv.write_block(offset, &block_bytes(block, XFER_BLOCK_SIZE)).unwrap());
        }
    }

    fn expected_file(blocks: u64) -> Vec<u8> {
        (0..blocks).flat_map(|block| block_bytes(block, XFER_BLOCK_SIZE)).collect()
    }

    async fn finish_off_loop(mut recv: RecvState) -> RecvState {
        tokio::task::spawn_blocking(move || {
            recv.finish().unwrap();
            recv
        })
        .await
        .unwrap()
    }

    /// Jobs queued behind a write still going run after it and in order: the
    /// last bytes given for an offset are the ones left there.
    #[tokio::test]
    async fn writes_land_in_the_order_they_were_made() {
        let (mut recv, _dir) = temp_recv(XFER_BLOCK_SIZE as u64);
        let (part, tx) = stall_write(&mut recv);
        for value in 1..=5u8 {
            recv.pending.push(PendingRun { offset: 0, data: vec![value; XFER_BLOCK_SIZE] });
            recv.pending_blocks += 1;
            recv.start_write(None);
        }
        assert!(tx.send(Ok(part)).is_ok());
        let recv = finish_off_loop(recv).await;
        assert_eq!(std::fs::read(&recv.part_path).unwrap(), vec![5u8; XFER_BLOCK_SIZE]);
    }

    /// While a write is stuck, blocks are taken in without waiting until the
    /// backlog is full, and no more are asked for than fit in it. One too many
    /// is refused, not lost, and asked for once the disk is back.
    #[test]
    fn a_stalled_disk_stops_requests_and_loses_nothing() {
        let backlog = XFER_WRITE_BACKLOG_BLOCKS as u64;
        let blocks = backlog + 10;
        let (mut recv, _dir) = temp_recv(blocks * XFER_BLOCK_SIZE as u64);
        let now = Instant::now();
        let (part, tx) = stall_write(&mut recv);
        take_in(&mut recv, 0..backlog - 5);
        assert!(recv.writing.is_some(), "still the one write under way");
        assert_eq!(recv.next_requests(now), vec![(backlog - 5, 5)], "only what there is room for");
        take_in(&mut recv, backlog - 5..backlog);
        assert!(recv.next_requests(now).is_empty());

        let extra = block_bytes(backlog, XFER_BLOCK_SIZE);
        assert!(!recv.write_block(backlog * XFER_BLOCK_SIZE as u64, &extra).unwrap());
        assert!(!recv.has(backlog), "a refused block is still missing");

        assert!(tx.send(Ok(part)).is_ok());
        recv.poll_writes().unwrap();
        recv.poll_writes().unwrap();
        assert_eq!(recv.next_requests(now), vec![(backlog, 10)]);
        take_in(&mut recv, backlog..blocks);
        assert!(recv.is_complete());
        recv.finish().unwrap();
        assert_eq!(std::fs::read(&recv.part_path).unwrap(), expected_file(blocks));
    }

    /// A write that failed fails the transfer at the next look, as a failed
    /// flush did, and it cannot be finished either.
    #[test]
    fn a_failed_write_is_reported() {
        let (mut recv, _dir) = temp_recv(XFER_BLOCK_SIZE as u64 * 2);
        let (_part, tx) = stall_write(&mut recv);
        assert!(tx.send(Err(std::io::Error::other("disk full"))).is_ok());
        assert!(recv.poll_writes().is_err());
        assert!(recv.finish().is_err());
    }

    /// The bytes still in memory, and the write under way, are both in the
    /// file before it is checked.
    #[tokio::test]
    async fn everything_is_written_before_the_file_is_checked() {
        let blocks = XFER_WINDOW_BLOCKS as u64 + 3;
        let (mut recv, _dir) = temp_recv(blocks * XFER_BLOCK_SIZE as u64);
        let (part, tx) = stall_write(&mut recv);
        take_in(&mut recv, 0..blocks);
        assert!(recv.is_complete());
        let finishing = tokio::spawn(finish_off_loop(recv));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!finishing.is_finished(), "waits for the write under way");
        assert!(tx.send(Ok(part)).is_ok());
        let recv = finishing.await.unwrap();
        assert_eq!(std::fs::read(&recv.part_path).unwrap(), expected_file(blocks));
    }

    /// The stream gets the file only once the blocks already taken in are in
    /// it, behind a write still going.
    #[tokio::test]
    async fn a_stream_is_given_the_file_after_the_writes_before_it() {
        let (mut recv, _dir) = temp_recv(XFER_BLOCK_SIZE as u64 * 3);
        let (part, tx) = stall_write(&mut recv);
        take_in(&mut recv, 0..2);
        let mut handover = recv.hand_to_stream();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(handover.try_recv().is_err(), "the earlier write still has the file");
        assert!(tx.send(Ok(part)).is_ok());
        let file = handover.await.unwrap().unwrap();
        assert_eq!(file.metadata().unwrap().len(), XFER_BLOCK_SIZE as u64 * 2);
        assert_eq!(std::fs::read(&recv.part_path).unwrap(), expected_file(2));
    }

    fn reopen(from: &std::path::Path, size: u64, claim: Arc<PartClaim>) -> RecvState {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .truncate(true)
            .open(from)
            .unwrap();
        let identity = crate::security::filesystem::object_identity_from_file(&file).unwrap();
        let dir = from.parent().unwrap().to_path_buf();
        RecvState::new(
            [1u8; 16],
            [2u8; 32],
            [3u8; 32],
            "x.bin".into(),
            size,
            [0u8; 32],
            from.to_path_buf(),
            dir.join("x.bin"),
            dir,
            identity,
            file,
        )
        .with_claim(claim)
    }

    /// Cancelled with a write still going, a transfer leaves no file, and one
    /// restarted under the same id opens the name only after that: the old
    /// write reaches neither the new transfer nor its file.
    #[tokio::test]
    async fn a_cancel_during_a_write_leaves_no_file_and_a_restart_waits_for_it() {
        let size = XFER_BLOCK_SIZE as u64 * 2;
        let (unused, dir) = temp_recv(size);
        drop(unused);
        let name = format!("ember-xfer-cancel-{}.part", rand::random::<u64>());
        let path = dir.0.join(&name);
        let mut old = reopen(&path, size, PartClaim::acquire(name.clone()).await);
        let (mut part, tx) = stall_write(&mut old);

        discard_part(old.part_path.clone());
        drop(old);
        let restart = tokio::spawn(PartClaim::acquire(name));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!restart.is_finished(), "the name is still in use");
        assert!(path.exists(), "not deleted under the write");

        part.file.write_all(b"late").unwrap();
        assert!(tx.send(Ok(part)).is_err(), "nobody is left to take the result");
        let claim = tokio::time::timeout(Duration::from_secs(10), restart)
            .await
            .expect("the name is let go once the write ends")
            .unwrap();
        assert!(!path.exists(), "nothing is left of the cancelled transfer");

        let mut new = reopen(&path, size, claim);
        take_in(&mut new, 0..2);
        let new = finish_off_loop(new).await;
        assert_eq!(std::fs::read(&new.part_path).unwrap(), expected_file(2));
    }

    /// Nothing deletes a part file its transfer merely let go of.
    #[tokio::test]
    async fn a_part_file_is_kept_unless_it_is_discarded() {
        let (unused, dir) = temp_recv(1);
        drop(unused);
        let name = format!("ember-xfer-kept-{}.part", rand::random::<u64>());
        let path = dir.0.join(&name);
        drop(reopen(&path, 1, PartClaim::acquire(name.clone()).await));
        let again = tokio::time::timeout(Duration::from_secs(10), PartClaim::acquire(name.clone()))
            .await
            .expect("let go");
        assert!(path.exists());

        drop(again);
        discard_part(path.clone());
        let _claim = tokio::time::timeout(Duration::from_secs(10), PartClaim::acquire(name))
            .await
            .expect("let go");
        assert!(!path.exists(), "with nothing using it, it goes at once");
    }

    /// While a read is stuck, a block asked for stays queued, once, and no
    /// second read starts.
    #[test]
    fn a_stalled_read_keeps_its_blocks_queued() {
        let (mut send, _dir, contents) = temp_send(3);
        send.accepted = true;
        let (tx, rx) = oneshot::channel();
        send.reading = Some(rx);
        for _ in 0..3 {
            send.enqueue(1, 1);
            send.pump_reads();
        }
        assert_eq!(send.queue.len(), 1);
        assert_eq!(send.next_ready(), None);
        assert!(send.handle.is_none(), "nothing else opened the file");

        let read = read_window(None, &send.path, None, 1, send.size);
        assert!(tx.send(read).is_ok());
        send.pump_reads();
        assert!(send.reading.is_none(), "the window had all that was asked for");
        assert_eq!(send.next_ready(), Some(1));
        assert_eq!(send.queue.len(), 1, "queued until it is taken");
        assert_eq!(send.take_ready(1).unwrap(), contents[XFER_BLOCK_SIZE..XFER_BLOCK_SIZE * 2]);
        assert!(!send.has_work());
    }

    /// Two windows still being sent from are not given up for a third.
    #[test]
    fn a_window_with_blocks_still_queued_is_kept() {
        let window = XFER_WINDOW_BLOCKS as u64;
        let (mut send, _dir, _) = temp_send(window * 3);
        send.accepted = true;
        for block in [0, window, window * 2] {
            send.enqueue(block, 1);
        }
        for _ in 0..5 {
            send.pump_reads();
        }
        assert_eq!(send.windows.len(), READ_WINDOWS_HELD);
        assert!(send.take_ready(0).is_some());
        assert!(send.take_ready(window * 2).is_none());
        send.pump_reads();
        send.pump_reads();
        assert!(send.take_ready(window).is_some());
        assert!(send.take_ready(window * 2).is_some());
    }

    fn temp_recv(size: u64) -> (RecvState, TempDir) {
        let dir = std::env::temp_dir().join(format!(
            "ember-xfer-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let part = dir.join("x.part");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .truncate(true)
            .open(&part)
            .unwrap();
        let part_identity =
            crate::security::filesystem::object_identity_from_file(&file).unwrap();
        let state = RecvState::new(
            [1u8; 16],
            [2u8; 32],
            [3u8; 32],
            "x.bin".into(),
            size,
            [0u8; 32],
            part.clone(),
            dir.join("x.bin"),
            dir.clone(),
            part_identity,
            file,
        );
        (state, TempDir(dir))
    }

    /// A lost "done" is repeated twice unasked, and again when the sender
    /// speaks up about the transfer — to that sender only, never faster than
    /// the answer gap, and not once the transfer is long past.
    #[test]
    fn a_finished_receive_repeats_its_verdict_to_the_sender() {
        let (xfer, room, sender, stranger) = ([7u8; 16], [8u8; 16], [9u8; 32], [10u8; 32]);
        let t0 = Instant::now();
        let mut finished = FinishedXfers::default();
        finished.record(xfer, room, sender, b"done".to_vec(), t0);

        assert!(finished.due(t0 + Duration::from_secs(1)).is_empty());
        let first = finished.due(t0 + Duration::from_secs(3));
        assert_eq!(first, vec![(room, sender, b"done".to_vec())]);
        assert!(finished.due(t0 + Duration::from_secs(4)).is_empty(), "each repeat once");
        assert_eq!(finished.due(t0 + Duration::from_secs(15)).len(), 1);
        assert!(finished.due(t0 + Duration::from_secs(60)).is_empty(), "then no more unasked");

        let later = t0 + Duration::from_secs(95);
        assert!(
            finished.answer(&xfer, &stranger, later).is_none(),
            "only its sender is answered"
        );
        assert_eq!(finished.answer(&xfer, &sender, later), Some((room, b"done".to_vec())));
        assert!(finished.answer(&xfer, &sender, later + Duration::from_secs(1)).is_none());
        assert!(
            finished.remembers(&xfer, &sender, later + Duration::from_secs(1)),
            "inside the gap it is still no new offer"
        );
        assert!(!finished.remembers(&xfer, &stranger, later));
        assert!(finished.answer(&xfer, &sender, later + Duration::from_secs(3)).is_some());
        assert!(finished.answer(&[0u8; 16], &sender, later).is_none());
        assert!(finished
            .answer(&xfer, &sender, t0 + XFER_FINISHED_REMEMBER + Duration::from_secs(1))
            .is_none());
        assert!(!finished.remembers(&xfer, &sender, t0 + XFER_FINISHED_REMEMBER + Duration::from_secs(1)));
    }

    #[test]
    fn remembered_verdicts_are_bounded() {
        let t0 = Instant::now();
        let mut finished = FinishedXfers::default();
        for i in 0..XFER_FINISHED_CAP + 5 {
            let mut xfer = [0u8; 16];
            xfer[..8].copy_from_slice(&(i as u64).to_le_bytes());
            let at = t0 + Duration::from_millis(i as u64);
            finished.record(xfer, [0; 16], [1; 32], Vec::new(), at);
        }
        assert_eq!(finished.entries.len(), XFER_FINISHED_CAP);
        assert!(!finished.entries.contains_key(&[0u8; 16]), "the oldest made way");
    }

    /// A send whose every byte went out asks once before it is called stalled;
    /// one that never got that far, or was already asked, is given up on.
    #[test]
    fn a_fully_sent_transfer_asks_before_it_reports_a_stall() {
        let size = XFER_BLOCK_SIZE as u64 * 2;
        let mut send =
            SendState::new([1; 16], [2; 32], [3; 32], "a.bin".into(), size, PathBuf::new());
        let now = Instant::now();
        send.accepted = true;
        assert_eq!(send.stall_verdict(now), SendStall::GiveUp, "bytes still owed");

        send.note_streamed(size);
        assert_eq!(send.stall_verdict(now), SendStall::AskFirst);
        assert_eq!(send.stall_verdict(now + Duration::from_secs(5)), SendStall::Waiting);
        let lapsed = now + Duration::from_secs(XFER_VERDICT_WAIT_SECS + 1);
        assert_eq!(send.stall_verdict(lapsed), SendStall::GiveUp);

        // The recipient asking again means it was alive, so the next stall
        // gets its own question.
        send.enqueue(0, 1);
        assert_eq!(send.stall_verdict(lapsed), SendStall::AskFirst);
    }

    #[cfg(windows)]
    #[test]
    fn a_received_file_is_marked_as_from_the_internet() {
        let dir = std::env::temp_dir().join(format!(
            "ember-motw-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let _cleanup = TempDir(dir.clone());
        let file = dir.join("report.pdf");
        std::fs::write(&file, b"%PDF").unwrap();
        mark_received_from_internet(&file);
        let mut stream = file.as_os_str().to_os_string();
        stream.push(":Zone.Identifier");
        assert_eq!(std::fs::read(&stream).unwrap(), ZONE_IDENTIFIER_INTERNET);
        assert_eq!(std::fs::read(&file).unwrap(), b"%PDF", "the file itself is untouched");
        let missing = dir.join("missing.bin");
        mark_received_from_internet(&missing);
        assert!(!missing.exists(), "marking a file that is gone must not create it");
    }

    /// While a stream writes the part file, nothing is asked for and a late
    /// block is dropped rather than written over it.
    #[test]
    fn a_streaming_receive_asks_for_nothing_and_writes_no_blocks() {
        let size = XFER_BLOCK_SIZE as u64 * 3;
        let (mut recv, _dir) = temp_recv(size);
        recv.set_streaming(true);
        assert!(recv.next_requests(Instant::now()).is_empty());
        assert!(!recv
            .write_block(0, &block_bytes(0, XFER_BLOCK_SIZE))
            .unwrap());
        assert_eq!(recv.bytes_received(), 0);
        recv.note_streamed(XFER_BLOCK_SIZE as u64 + 10);
        assert_eq!(recv.bytes_received(), XFER_BLOCK_SIZE as u64 + 10);
        recv.set_streaming(false);
        assert!(!recv.next_requests(Instant::now()).is_empty());
    }

    /// A stream that stopped partway hands its verified prefix over: whole
    /// blocks inside it count as received, the one it cut through does not.
    #[test]
    fn a_verified_prefix_becomes_received_blocks() {
        let size = XFER_BLOCK_SIZE as u64 * 4 + 7;
        let (mut recv, _dir) = temp_recv(size);
        recv.adopt_verified_prefix(XFER_BLOCK_SIZE as u64 * 2 + 100);
        assert_eq!(recv.have_blocks, 2);
        let runs = recv.next_requests(Instant::now());
        assert_eq!(runs.first().map(|r| r.0), Some(2), "asks from the block it cut through");

        let (mut whole, _dir2) = temp_recv(size);
        whole.adopt_verified_prefix(size);
        assert!(whole.is_complete(), "the short tail counts once the prefix is the file");
    }

    fn grant_table(peer: [u8; 32]) -> StreamGrants {
        let grants = StreamGrants::default();
        grants.lock().insert(
            [9u8; 16],
            StreamGrant {
                peer,
                path: PathBuf::from("offered.bin"),
                size: 10,
                root: [4u8; 32],
                capability: [5u8; 32],
                progress: Default::default(),
            },
        );
        grants
    }

    /// Only the member the file was offered to is served, and only while the
    /// transfer holds a grant.
    #[test]
    fn a_stream_grant_is_served_only_to_its_member() {
        let grants = grant_table([1u8; 32]);
        assert_eq!(
            stream_grant_for(&grants, &[9u8; 16], &[1u8; 32]).map(|(grant, _)| grant),
            Some((PathBuf::from("offered.bin"), 10, [4u8; 32], [5u8; 32]))
        );
        assert!(stream_grant_for(&grants, &[9u8; 16], &[2u8; 32]).is_none());
        assert!(stream_grant_for(&grants, &[8u8; 16], &[1u8; 32]).is_none());
    }

    /// A transfer streamed to the end twice, after a drop or a second dial,
    /// counts its bytes against the recipient once.
    #[test]
    fn a_stream_served_to_the_end_again_counts_only_new_bytes() {
        let progress = StreamProgress::default();
        assert_eq!(progress.count_served(0, 100), 100);
        assert_eq!(progress.count_served(0, 100), 0, "the whole file again");
        assert_eq!(progress.count_served(40, 100), 0, "resumed inside what was counted");

        let progress = StreamProgress::default();
        assert_eq!(progress.count_served(60, 100), 40, "resumed past a stream that failed");
        assert_eq!(progress.count_served(0, 100), 0);
    }

    #[test]
    fn serving_records_progress_and_stops_once_the_grant_is_gone() {
        use std::sync::atomic::Ordering;
        let grants = grant_table([1u8; 32]);
        assert!(!note_stream_served(&grants, &[9u8; 16], &[2u8; 32], 4));
        assert!(note_stream_served(&grants, &[9u8; 16], &[1u8; 32], 6));
        assert!(note_stream_served(&grants, &[9u8; 16], &[1u8; 32], 3), "never walks back");
        {
            let map = grants.lock();
            let progress = &map[&[9u8; 16]].progress;
            assert!(progress.opened.load(Ordering::Relaxed));
            assert_eq!(progress.position.load(Ordering::Relaxed), 6);
        }
        grants.lock().clear();
        assert!(!note_stream_served(&grants, &[9u8; 16], &[1u8; 32], 8));
    }

    /// Requests start at the first block still missing, and a block that
    /// arrived out of order does not move that point past the gap before it.
    #[test]
    fn requests_start_at_the_first_missing_block() {
        let size = XFER_BLOCK_SIZE as u64 * 6;
        let (mut recv, _dir) = temp_recv(size);
        for block in [0u64, 1, 3] {
            let offset = block * XFER_BLOCK_SIZE as u64;
            assert!(recv.write_block(offset, &block_bytes(block, XFER_BLOCK_SIZE)).unwrap());
        }
        assert_eq!(recv.first_missing, 2);
        let runs = recv.next_requests(Instant::now());
        assert_eq!(runs, vec![(2, 1), (4, 2)]);
        let offset = 2 * XFER_BLOCK_SIZE as u64;
        assert!(recv.write_block(offset, &block_bytes(2, XFER_BLOCK_SIZE)).unwrap());
        assert_eq!(recv.first_missing, 4, "skips the block that was already there");
    }

    #[test]
    fn a_served_stream_counts_as_accepted_progress() {
        let (mut send, _dir, _) = temp_send(4);
        assert!(!send.accepted);
        send.note_streamed(XFER_BLOCK_SIZE as u64 * 2);
        assert!(send.accepted);
        assert_eq!(send.bytes_sent(), XFER_BLOCK_SIZE as u64 * 2);
        assert_eq!(send.progress_step(), Some(50));
    }

    /// Within a percent, progress still reaches the UI once a second while
    /// bytes are moving — the speed shown is worked out from these reports —
    /// and never when nothing moved.
    #[test]
    fn progress_is_reported_each_second_while_bytes_move() {
        let mut reporter = ProgressReporter::default();
        assert_eq!(reporter.due(0, 10, false), Some(0));
        assert_eq!(reporter.due(0, 20, false), None, "not twice inside a second");
        reporter.at = Instant::now().checked_sub(Duration::from_millis(1_100));
        assert_eq!(reporter.due(0, 30, false), Some(0));
        reporter.at = Instant::now().checked_sub(Duration::from_millis(1_100));
        assert_eq!(reporter.due(0, 30, false), None, "nothing moved");
        assert_eq!(reporter.due(1, 31, false), Some(1), "a whole step is reported at once");
    }

    /// Blocks count against the recipient unless a stream reached the end,
    /// which was counted where it was served and covers what the blocks
    /// re-sent after it fell back; blocks re-sent on their own stay capped at
    /// the file.
    #[test]
    fn blocks_after_a_stream_that_reached_the_end_are_not_counted_again() {
        let (mut send, _dir, _) = temp_send(4);
        let size = send.size;
        send.sent_blocks = 3;
        assert_eq!(send.block_bytes_to_count(0), XFER_BLOCK_SIZE as u64 * 3);
        send.sent_blocks = 9;
        assert_eq!(send.block_bytes_to_count(0), size, "re-sent blocks stay within the file");

        send.note_streamed(size / 2);
        assert_eq!(send.block_bytes_to_count(0), size, "a stream that fell back counted nothing");
        assert_eq!(send.block_bytes_to_count(size), 0, "read from the grant at the end");
        send.note_streamed(size);
        assert_eq!(send.block_bytes_to_count(0), 0);
    }

    /// A stream that stopped moving is not kept alive by being looked at.
    #[test]
    fn a_stuck_stream_still_stalls() {
        let (mut send, _dir, _) = temp_send(4);
        send.note_streamed(100);
        send.updated_at = Instant::now()
            .checked_sub(Duration::from_secs(XFER_STALL_SECS + 1))
            .expect("clock far enough along");
        send.note_streamed(100);
        assert!(send.is_stalled(Instant::now()));
        send.note_streamed(200);
        assert!(!send.is_stalled(Instant::now()));
    }

    /// Position-dependent bytes, so a block written or read at the wrong
    /// offset cannot coincidentally match the expected content.
    fn block_bytes(block: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (block as u8).wrapping_mul(31).wrapping_add(i as u8))
            .collect()
    }

    fn temp_send(blocks: u64) -> (SendState, TempDir, Vec<u8>) {
        let dir = std::env::temp_dir().join(format!(
            "ember-xfer-send-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("src.bin");
        let mut contents = Vec::new();
        for block in 0..blocks {
            contents.extend_from_slice(&block_bytes(block, XFER_BLOCK_SIZE));
        }
        std::fs::write(&path, &contents).unwrap();
        let state = SendState::new(
            [1u8; 16],
            [2u8; 32],
            [3u8; 32],
            "src.bin".into(),
            contents.len() as u64,
            path,
        );
        (state, TempDir(dir), contents)
    }

    /// The sequential case, which is the one that skips the `seek` so the
    /// buffering actually batches.
    #[test]
    fn sequential_buffered_writes_reproduce_the_file() {
        let size = XFER_BLOCK_SIZE as u64 * 5;
        let (mut recv, _dir) = temp_recv(size);
        let mut expected = Vec::new();
        for block in 0..5u64 {
            let data = block_bytes(block, XFER_BLOCK_SIZE);
            assert!(recv
                .write_block(block * XFER_BLOCK_SIZE as u64, &data)
                .unwrap());
            expected.extend_from_slice(&data);
        }
        assert!(recv.is_complete());
        recv.finish().unwrap();
        assert_eq!(std::fs::read(&recv.part_path).unwrap(), expected);
    }

    /// Out-of-order arrival, including a short final block. Skipping a
    /// redundant seek must never let a jump write at the previous cursor.
    #[test]
    fn out_of_order_buffered_writes_land_at_their_offsets() {
        let size = XFER_BLOCK_SIZE as u64 * 2 + 100;
        let (mut recv, _dir) = temp_recv(size);
        let b0 = block_bytes(0, XFER_BLOCK_SIZE);
        let b1 = block_bytes(1, XFER_BLOCK_SIZE);
        let b2 = block_bytes(2, 100);

        assert!(recv.write_block(XFER_BLOCK_SIZE as u64, &b1).unwrap());
        assert!(recv.write_block(0, &b0).unwrap());
        assert!(recv.write_block(XFER_BLOCK_SIZE as u64 * 2, &b2).unwrap());
        // A block already held is refused, and must leave the cursor alone.
        assert!(!recv.write_block(0, &b0).unwrap());
        assert!(recv.is_complete());
        recv.finish().unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(&b0);
        expected.extend_from_slice(&b1);
        expected.extend_from_slice(&b2);
        assert_eq!(std::fs::read(&recv.part_path).unwrap(), expected);
    }

    #[test]
    fn buffered_reads_return_the_right_block_in_any_order() {
        let (mut send, _dir, contents) = temp_send(6);
        let at = |block: u64| {
            let start = (block * XFER_BLOCK_SIZE as u64) as usize;
            contents[start..start + XFER_BLOCK_SIZE].to_vec()
        };
        // Sequential first: the reads that reuse the buffer without seeking.
        for block in 0..3u64 {
            let got = send
                .read_block(block * XFER_BLOCK_SIZE as u64, XFER_BLOCK_SIZE)
                .unwrap();
            assert_eq!(got, at(block), "sequential block {block}");
        }
        // Then jump around, which has to invalidate the buffer and seek.
        for block in [5u64, 0, 4, 1] {
            let got = send
                .read_block(block * XFER_BLOCK_SIZE as u64, XFER_BLOCK_SIZE)
                .unwrap();
            assert_eq!(got, at(block), "seeking block {block}");
        }
    }

    #[test]
    fn requests_cover_every_block_and_respect_the_window() {
        let (mut recv, _dir) = temp_recv(XFER_BLOCK_SIZE as u64 * 200);
        let now = Instant::now();
        let runs = recv.next_requests(now);
        let asked: u64 = runs.iter().map(|(_, count)| *count as u64).sum();
        assert_eq!(asked, XFER_WINDOW_BLOCKS as u64);
        // Contiguous from zero, so one run is enough to describe them.
        assert_eq!(runs, vec![(0, XFER_WINDOW_BLOCKS as u16)]);

        // Nothing more until something is answered or times out.
        assert!(recv.next_requests(now).is_empty());
    }

    #[test]
    fn an_unanswered_block_is_asked_for_again() {
        let (mut recv, _dir) = temp_recv(XFER_BLOCK_SIZE as u64 * 4);
        let now = Instant::now();
        assert_eq!(recv.next_requests(now), vec![(0, 4)]);
        assert!(recv.next_requests(now).is_empty());

        let later = now + Duration::from_millis(XFER_BLOCK_TIMEOUT_MS + 1);
        assert_eq!(recv.next_requests(later), vec![(0, 4)]);
    }

    #[test]
    fn received_blocks_are_not_asked_for_again() {
        let (mut recv, _dir) = temp_recv(XFER_BLOCK_SIZE as u64 * 4);
        let now = Instant::now();
        let _ = recv.next_requests(now);
        let block = vec![7u8; XFER_BLOCK_SIZE];
        assert!(recv.write_block(XFER_BLOCK_SIZE as u64, &block).unwrap());

        let later = now + Duration::from_millis(XFER_BLOCK_TIMEOUT_MS + 1);
        let runs = recv.next_requests(later);
        // Block 1 is held, so the run splits around it.
        assert_eq!(runs, vec![(0, 1), (2, 2)]);
    }

    #[test]
    fn a_duplicate_block_is_accepted_but_counted_once() {
        let (mut recv, _dir) = temp_recv(XFER_BLOCK_SIZE as u64 * 2);
        let block = vec![3u8; XFER_BLOCK_SIZE];
        assert!(recv.write_block(0, &block).unwrap());
        assert!(!recv.write_block(0, &block).unwrap());
        assert_eq!(recv.have_blocks, 1);
    }

    #[test]
    fn misaligned_or_wrong_length_blocks_are_refused() {
        let (mut recv, _dir) = temp_recv(XFER_BLOCK_SIZE as u64 * 2);
        let full = vec![1u8; XFER_BLOCK_SIZE];
        // Not on a block boundary.
        assert!(!recv.write_block(1, &full).unwrap());
        // Short, but not the final block.
        assert!(!recv.write_block(0, &full[..10]).unwrap());
        // Past the end.
        assert!(!recv.write_block(XFER_BLOCK_SIZE as u64 * 2, &full).unwrap());
        assert_eq!(recv.have_blocks, 0);
    }

    #[test]
    fn the_short_final_block_is_accepted_at_its_real_length() {
        let size = XFER_BLOCK_SIZE as u64 + 10;
        let (mut recv, _dir) = temp_recv(size);
        assert!(recv.write_block(0, &vec![1u8; XFER_BLOCK_SIZE]).unwrap());
        // A full-length write for the tail would run past the file.
        assert!(!recv
            .write_block(XFER_BLOCK_SIZE as u64, &vec![2u8; XFER_BLOCK_SIZE])
            .unwrap());
        assert!(recv
            .write_block(XFER_BLOCK_SIZE as u64, &[2u8; 10])
            .unwrap());
        assert!(recv.is_complete());
    }

    #[test]
    fn completion_writes_every_byte_in_order() {
        let size = XFER_BLOCK_SIZE as u64 * 3 + 7;
        let (mut recv, _dir) = temp_recv(size);
        let mut expected = Vec::new();
        // Out of order on purpose: offsets, not arrival order, decide layout.
        for block in [2u64, 0, 3, 1] {
            let offset = block * XFER_BLOCK_SIZE as u64;
            let len = ((size - offset) as usize).min(XFER_BLOCK_SIZE);
            let data = vec![block as u8; len];
            assert!(recv.write_block(offset, &data).unwrap());
        }
        for block in 0..4u64 {
            let offset = block * XFER_BLOCK_SIZE as u64;
            let len = ((size - offset) as usize).min(XFER_BLOCK_SIZE);
            expected.extend(std::iter::repeat_n(block as u8, len));
        }
        recv.finish().unwrap();
        let on_disk = std::fs::read(&recv.part_path).unwrap();
        assert_eq!(on_disk, expected);
        assert!(recv.is_complete());
    }

    #[test]
    fn the_send_queue_ignores_repeats_and_out_of_range_blocks() {
        let mut send = SendState::new(
            [0u8; 16],
            [0u8; 32],
            [3u8; 32],
            "f".into(),
            XFER_BLOCK_SIZE as u64 * 3,
            PathBuf::from("f"),
        );
        send.accepted = true;
        send.enqueue(0, 3);
        send.enqueue(0, 3);
        // Past the end of the file, so nothing is queued for it.
        send.enqueue(99, 4);
        assert_eq!(send.next_block(), Some(0));
        assert_eq!(send.next_block(), Some(1));
        assert_eq!(send.next_block(), Some(2));
        assert_eq!(send.next_block(), None);
        assert!(!send.has_work());
    }

    #[test]
    fn the_send_queue_is_capped_at_one_window() {
        let mut send = SendState::new(
            [0u8; 16],
            [0u8; 32],
            [3u8; 32],
            "f".into(),
            XFER_BLOCK_SIZE as u64 * 10_000,
            PathBuf::from("f"),
        );
        for start in 0..100u64 {
            send.enqueue(start * 64, 64);
        }
        let mut drained = 0;
        while send.next_block().is_some() {
            drained += 1;
        }
        assert_eq!(drained, XFER_WINDOW_BLOCKS);
    }

    /// The bug this pins: an unanswered offer used to age out on the 90s
    /// stall timer while the recipient's prompt lived for 300s, so a slow
    /// "yes" arrived to find the sender had already given up.
    #[test]
    fn an_unanswered_offer_outlives_the_stall_timeout() {
        let mut send = SendState::new(
            [0u8; 16],
            [0u8; 32],
            [3u8; 32],
            "f".into(),
            XFER_BLOCK_SIZE as u64,
            PathBuf::from("f"),
        );
        let now = send.updated_at;
        let past_stall = now + Duration::from_secs(XFER_STALL_SECS + 1);
        assert!(
            !send.is_stalled(past_stall),
            "an offer still waiting for an answer must not be dropped early"
        );
        // Still held at the recipient's own expiry, so a last-moment accept
        // cannot land on a sender that has already cleaned up.
        assert!(!send.is_stalled(now + Duration::from_secs(XFER_OFFER_TTL_SECS as u64)));
        let past_offer =
            now + Duration::from_secs(XFER_OFFER_TTL_SECS as u64 + OFFER_GRACE_SECS + 1);
        assert!(send.is_stalled(past_offer));

        // Once accepted, the tighter stall window applies again.
        send.accepted = true;
        assert!(send.is_stalled(past_stall));
    }

    #[test]
    fn the_source_file_is_opened_once_and_read_by_offset() {
        let dir = std::env::temp_dir().join(format!(
            "ember-xfer-read-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let guard = TempDir(dir.clone());
        let path = dir.join("src.bin");
        let mut body = vec![1u8; XFER_BLOCK_SIZE];
        body.extend(std::iter::repeat_n(2u8, 10));
        std::fs::write(&path, &body).unwrap();

        let mut send = SendState::new(
            [0u8; 16],
            [0u8; 32],
            [3u8; 32],
            "src.bin".into(),
            body.len() as u64,
            path,
        );
        assert_eq!(send.read_block(0, XFER_BLOCK_SIZE).unwrap(), vec![1u8; XFER_BLOCK_SIZE]);
        // Second read reuses the handle and still seeks correctly.
        assert_eq!(
            send.read_block(XFER_BLOCK_SIZE as u64, 10).unwrap(),
            vec![2u8; 10]
        );
        // And re-reading an earlier block seeks backwards rather than
        // continuing from wherever the last read left off.
        assert_eq!(send.read_block(0, 4).unwrap(), vec![1u8; 4]);
        drop(guard);
    }

    /// Read off the caller's thread, the file reads as it does in place, and
    /// one that is missing still fails the first read.
    #[tokio::test]
    async fn the_source_is_opened_and_read_on_another_thread() {
        async fn read(send: &mut SendState, block: u64) -> std::io::Result<Vec<u8>> {
            send.accepted = true;
            send.enqueue(block, 1);
            for _ in 0..500 {
                send.pump_reads();
                if let Some(e) = send.take_source_error() {
                    return Err(e);
                }
                if let Some(data) = send.take_ready(block) {
                    return Ok(data);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("the read never finished");
        }
        let path = std::env::temp_dir().join(format!(
            "ember-xfer-open-{}-{}.bin",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut body = vec![1u8; XFER_BLOCK_SIZE];
        body.extend([2u8; 10]);
        std::fs::write(&path, &body).unwrap();
        let size = body.len() as u64;
        let new = || SendState::new([0u8; 16], [0u8; 32], [3u8; 32], "f".into(), size, path.clone());

        let mut send = new();
        assert_eq!(read(&mut send, 1).await.unwrap(), vec![2u8; 10]);
        assert_eq!(read(&mut send, 0).await.unwrap(), vec![1u8; XFER_BLOCK_SIZE]);
        drop(send);

        std::fs::remove_file(&path).unwrap();
        let mut gone = new();
        assert!(read(&mut gone, 0).await.is_err());
    }

    /// The stamp an offer carries is of the file that was hashed: one that
    /// changed meanwhile, or is not there, is not offered.
    #[test]
    fn a_file_that_changes_while_it_is_hashed_is_not_offered() {
        let (send, _dir, contents) = temp_send(1);
        let path = send.path.clone();
        let (read, stamp) =
            read_stamped(&path, || std::fs::read(&path).map_err(|e| e.to_string())).unwrap();
        assert_eq!(read, contents);
        assert_eq!(stamp, SourceStamp::of_path(&path).unwrap());
        assert_eq!(stamp.size(), send.size);

        let changed = read_stamped(&path, || {
            std::fs::write(&path, b"saved over").map_err(|e| e.to_string())
        });
        assert_eq!(changed.unwrap_err(), OfferPrepareError::Changed);
        let failed = read_stamped(&path, || Err::<(), _>("no".to_string()));
        assert_eq!(failed.unwrap_err(), OfferPrepareError::Unreadable("no".into()));
        let missing = read_stamped(&path.with_extension("missing"), || Ok(()));
        assert!(matches!(missing, Err(OfferPrepareError::Unreadable(_))));
    }

    /// A file saved over after it was offered is not served as the offer: the
    /// recipient would hold the new bytes before its hash check refused them.
    #[test]
    fn a_file_replaced_after_its_offer_is_not_served() {
        let path = std::env::temp_dir().join(format!(
            "ember-xfer-stamp-{}-{}.bin",
            std::process::id(),
            rand::random::<u64>()
        ));
        let size = XFER_BLOCK_SIZE as u64 * 2;
        std::fs::write(&path, vec![1u8; size as usize]).unwrap();
        let stamp = SourceStamp::of_path(&path).unwrap();
        let mut unchanged =
            SendState::new([0u8; 16], [0u8; 32], [3u8; 32], "f".into(), size, path.clone())
                .with_source_stamp(stamp.clone());
        assert_eq!(unchanged.read_block(0, 4).unwrap(), vec![1u8; 4]);
        drop(unchanged);

        let mut send = SendState::new([0u8; 16], [0u8; 32], [3u8; 32], "f".into(), size, path.clone())
            .with_source_stamp(stamp);
        // Moved aside rather than deleted: ext4 and tmpfs hand a just-freed
        // inode straight to the next file, and with no birth time and a
        // modification time in the same clock tick the replacement would be
        // indistinguishable from the original.
        let original = path.with_extension("original");
        std::fs::rename(&path, &original).unwrap();
        std::fs::write(&path, vec![2u8; size as usize]).unwrap();
        assert!(send.read_block(0, XFER_BLOCK_SIZE).is_err());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&original);
    }

    #[test]
    fn send_progress_only_reports_when_it_moves() {
        let mut send = SendState::new(
            [0u8; 16],
            [0u8; 32],
            [3u8; 32],
            "f".into(),
            XFER_BLOCK_SIZE as u64 * 100,
            PathBuf::from("f"),
        );
        assert_eq!(send.progress_step(), None);
        send.note_sent();
        assert_eq!(send.progress_step(), Some(1));
        assert_eq!(send.progress_step(), None);
        for _ in 0..99 {
            send.note_sent();
        }
        assert_eq!(send.progress_step(), Some(100));
    }

    #[test]
    fn nothing_is_sent_before_the_offer_is_accepted() {
        let mut send = SendState::new(
            [0u8; 16],
            [0u8; 32],
            [3u8; 32],
            "f".into(),
            XFER_BLOCK_SIZE as u64,
            PathBuf::from("f"),
        );
        send.enqueue(0, 1);
        assert!(!send.has_work());
        send.accepted = true;
        assert!(send.has_work());
    }

    fn ids(count: u8) -> Vec<[u8; 16]> {
        (1..=count).map(|n| [n; 16]).collect()
    }

    /// Blocks sent by each of `ids`, all of them always ready, over `ticks`
    /// passes of `per_tick` blocks.
    fn served(ids: &[[u8; 16]], per_tick: usize, ticks: usize) -> Vec<usize> {
        let mut sent = vec![0; ids.len()];
        let mut last = None;
        for _ in 0..ticks {
            let mut turns = SendTurns::new(ids.to_vec(), last);
            for _ in 0..per_tick {
                let id = turns.next(|_| true).expect("all ready");
                sent[ids.iter().position(|each| *each == id).unwrap()] += 1;
                last = Some(id);
            }
        }
        sent
    }

    /// Whatever the allowance, everyone asked for blocks sends some.
    #[test]
    fn uploads_take_turns_however_little_there_is_to_share() {
        assert_eq!(served(&ids(4), 1, 40), [10; 4], "less than a turn a pass");
        assert_eq!(served(&ids(4), 5, 40), [50; 4]);
        assert_eq!(served(&ids(3), 3 * XFER_SEND_TURN_BLOCKS, 5), [5 * XFER_SEND_TURN_BLOCKS; 3]);
        assert_eq!(served(&ids(1), 100, 1), [100], "alone, it has everything");
        let full = served(&ids(16), crate::network::ember::channel::XFER_BLOCKS_OUT_PER_SEC, 1);
        assert!(full.iter().all(|sent| *sent >= XFER_SEND_TURN_BLOCKS), "{full:?}");
    }

    #[test]
    fn a_turn_passes_over_those_with_nothing_to_send() {
        let mut turns = SendTurns::new(ids(3), Some([1; 16]));
        assert_eq!(turns.next(|_| true), Some([2; 16]), "after the last one that sent");
        assert_eq!(turns.next(|id| *id == [1; 16]), Some([1; 16]));
        assert_eq!(turns.next(|_| false), None);
        turns.drop_current();
        let mut left: Vec<[u8; 16]> = (0..2 * XFER_SEND_TURN_BLOCKS).filter_map(|_| turns.next(|_| true)).collect();
        left.dedup();
        assert_eq!(left.len(), 2, "one gone, the other two still have turns");
        assert_eq!(SendTurns::new(ids(3), Some([9; 16])).next(|_| true), Some([1; 16]), "one since ended");
        assert_eq!(SendTurns::new(Vec::new(), None).next(|_| true), None);
    }

    /// A request for blocks the file has stands for an accept that was lost.
    #[test]
    fn a_block_request_accepts_an_offer_once() {
        let size = 3 * XFER_BLOCK_SIZE as u64;
        let send = || SendState::new([1; 16], [2; 32], [3; 32], "a.bin".into(), size, PathBuf::from("a.bin"));
        let mut asked = send();
        assert!(!asked.take_request(3, 1), "past the end of the file");
        assert!(!asked.take_request(0, 0));
        assert!(!asked.accepted && !asked.has_work());
        assert!(asked.take_request(0, 2));
        assert!(asked.accepted && asked.has_work());
        assert!(!asked.take_request(2, 1), "only the first says so");
        let mut told = send();
        told.accepted = true;
        assert!(!told.take_request(0, 1));
        assert!(told.has_work());
    }
}
