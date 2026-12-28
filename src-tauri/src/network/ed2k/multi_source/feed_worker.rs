//! The publisher of a feed as a source of one of its files: the file over the
//! feed stream (see `network::feed_direct`), into the shared part file.
//!
//! The stream runs from the first chunk the download lacks to the end, each
//! 256 KiB chunk checked against the publisher's chunk list as it lands, over
//! QUIC pinned to the publisher's identity or a secure stream on its TCP port.
//! Downloads from one publisher take turns, a few at a time, each over a
//! connection of its own: a publisher hears one request to a connection.
//! Like a web source it writes through the reserve, write and commit path a
//! peer does, so bytes peers or mirrors filled meanwhile are not written
//! twice, and the download's own checks judge the file: part hashes when a
//! peer hands a hashset over, and the whole-file eD2K, AICH and BLAKE3 the
//! feed's list names, at the end.

use super::web_worker::{ActiveRequest, Working};
use super::*;
use crate::network::ed2k::secure_stream::SecureStreamParts;
use crate::network::ed2k::transfer::SourceFailureKind;
use crate::network::ember::attach::{
    AttachStreamStatus, ATTACH_CHUNK_SIZE, ATTACH_CLOSE_ABANDONED, ATTACH_CLOSE_RECEIVED, FEED_STREAM_MSG_TYPE,
};
use crate::network::ember::attach_stream::{self, FetchError};
use crate::network::ember::attach_tcp::{self, Dialled};
use crate::network::feed_direct::{self, PublisherLine, StreamSource, Turn};

/// How long the publisher may take to answer a request while another download
/// waits for the turn it holds. It answers late when it has to read a large file
/// through first, which it goes on doing without us: asked again, it is ready.
const SHARED_STATUS_WAIT: std::time::Duration = std::time::Duration::from_secs(if cfg!(test) { 2 } else { 30 });

/// How often the dispatcher looks for a stream registered since it started.
const DISPATCH_RECHECK: std::time::Duration = std::time::Duration::from_secs(2);
/// How long a QUIC dial may take before it counts as failed.
const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
/// Dials or streams in a row that may fail before the publisher is given up
/// on, and every network asked. One that moved bytes resets the count.
const MAX_FAILURES: u32 = 3;
/// How long between them.
const RETRY_PAUSE: std::time::Duration = std::time::Duration::from_secs(2);
/// Times in a row the publisher may say it is busy before it is given up on.
/// The download's hold ends meanwhile once nothing arrives, so the rest of
/// the network is asked while the publisher is asked again.
const MAX_BUSY: u32 = 8;
/// The pause after the first busy answer, doubled after each up to
/// [`BUSY_PAUSE_MAX`]: about ten minutes before it is given up on.
const BUSY_PAUSE: std::time::Duration = std::time::Duration::from_secs(15);
const BUSY_PAUSE_MAX: std::time::Duration = std::time::Duration::from_secs(120);
/// Chunks held already, ahead of the stream, past which it is asked again
/// from the next missing one rather than read on through.
const SKIP_CHUNKS: u64 = 4;

/// The pause after the `busy`th busy answer in a row.
fn busy_pause(busy: u32) -> std::time::Duration {
    BUSY_PAUSE.saturating_mul(1 << busy.saturating_sub(1).min(8)).min(BUSY_PAUSE_MAX)
}

/// Run the publisher's stream for the download once one is registered, until
/// the file is complete or the download stops. `first` is the download's
/// count of a stream registered before it started, taken so the download
/// never sees it idle in between.
pub(super) async fn dispatch(template: FeedWorker, mut first: Option<Working>, total_sources: Arc<AtomicU32>) {
    // With no BLAKE3 to check it against, every chunk list the publisher
    // sends is refused: the hold ends now, and every network is asked,
    // rather than after dialling it only to refuse what it says.
    if template.expected_blake3 == [0u8; 32] {
        feed_direct::stream_finished(&template.transfer_id, false);
        return;
    }
    let mut running: Option<super::super::transfer::AbortOnDrop> = None;
    let mut counted = false;
    loop {
        if check_control(&template.control).await.is_err() || template.tracker.read().await.all_complete() {
            return;
        }
        if running.as_ref().is_none_or(|handle| handle.0.is_finished()) {
            running = None;
            match feed_direct::stream_for(&template.transfer_id) {
                Some(source) => {
                    if !counted {
                        total_sources.fetch_add(1, Ordering::Relaxed);
                        counted = true;
                    }
                    let working = first.take().unwrap_or_else(|| Working::new(&template.working));
                    let worker = template.clone();
                    running = Some(super::super::transfer::AbortOnDrop(tokio::spawn(async move {
                        worker.run(source, working).await;
                    })));
                }
                None => first = None,
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(DISPATCH_RECHECK) => {}
            _ = template.control.wait_cancel_or_pause() => {}
        }
    }
}

/// What the publisher's stream needs from the download it serves.
#[derive(Clone)]
pub(super) struct FeedWorker {
    /// Distinct from every peer and web worker's index.
    pub worker: usize,
    pub transfer_id: String,
    pub file_size: u64,
    /// The file's BLAKE3, as the feed's signed list names it: what the
    /// publisher's chunk list must come to. All zero for none, which no
    /// stream is taken for.
    pub expected_blake3: [u8; 32],
    pub tracker: Arc<RwLock<PartTracker>>,
    pub output: super::super::write_coordinator::PartFileWriter,
    pub bandwidth: Arc<BandwidthLimiter>,
    pub control: Arc<TransferControl>,
    pub progress_tx: mpsc::Sender<(usize, i64)>,
    pub event_tx: mpsc::Sender<DownloadEvent>,
    pub drop_tx: DropReleaseTx,
    pub active_count: Arc<AtomicU32>,
    pub disk_full: Arc<AtomicBool>,
    pub working: Arc<std::sync::atomic::AtomicUsize>,
    pub our_hash: [u8; 16],
    pub our_public_key: [u8; 32],
    pub our_secret_key: [u8; 32],
    pub ip_filter: Option<crate::network::kad::ip_filter::SharedIpFilter>,
    pub banned_ips: Option<super::super::upload::SharedBannedIps>,
    /// Where the publisher is credited for what its stream filled.
    pub credit_manager: Option<Arc<RwLock<CreditManager>>>,
}

/// How a run of the stream ended.
enum End {
    /// The file is whole.
    Complete,
    /// The publisher refused, sent what did not check, or could not be
    /// reached: every network is to be asked.
    Failed,
    /// The download stopped. The stream stays registered, for its next run.
    Stopped,
}

/// Why a dial of the publisher connected nothing.
enum Missed {
    Unreachable,
    /// It turned the dial away, as one with no room for it does.
    NoRoom,
}

/// Why one stream ended short of the file's end.
enum PullError {
    Stopped,
    Fetch(FetchError),
}

impl FeedWorker {
    async fn run(self, source: StreamSource, working: Working) {
        let end = self.run_inner(&source).await;
        drop(working);
        match end {
            End::Complete => feed_direct::stream_finished(&self.transfer_id, true),
            End::Failed => {
                tracing::info!(
                    "Feed download {}: the publisher's stream failed; asking every network",
                    self.transfer_id
                );
                feed_direct::stream_finished(&self.transfer_id, false);
            }
            End::Stopped => {}
        }
    }

    async fn run_inner(&self, first: &StreamSource) -> End {
        let mut source = first.clone();
        let Ok((cert, key)) = crate::network::ember::quic::generate_self_signed_cert(&self.our_secret_key) else {
            return End::Failed;
        };
        self.report(&source, "connecting", 0, 0, None).await;
        let line = feed_direct::line_to(&source.publisher);
        // Kept between streams that follow one another, so a file under way
        // does not go to the back of the line for each.
        let mut turn: Option<Turn> = None;
        let mut failures = 0u32;
        let mut busy = 0u32;
        let mut transferred = 0u64;
        loop {
            if check_control(&self.control).await.is_err() || disk_full_hit(&self.disk_full) {
                return End::Stopped;
            }
            // The publisher may have been found at another address meanwhile,
            // or been reached by a hole punch: that has its own tries.
            if self.find_again(&mut source, transferred).await {
                failures = 0;
            }
            if self.tracker.read().await.all_complete() {
                self.report(&source, "completed", 0, transferred, None).await;
                return End::Complete;
            }
            let mut held = match turn.take() {
                Some(held) => held,
                None => match self.wait_turn(&line, &source, transferred).await {
                    Some(held) => held,
                    None => return End::Stopped,
                },
            };
            // The wait can be long, and those ahead may have found nobody at
            // the address known before it.
            if self.find_again(&mut source, transferred).await {
                failures = 0;
            }
            // Downloads ahead in the line found nobody there: the rest need
            // not each wait out as many dials.
            if line.deserted([source.quic, source.tcp], MAX_FAILURES) {
                self.report(&source, "failed", 0, transferred, Some(SourceFailureKind::Transient)).await;
                return End::Failed;
            }
            // Looked for only now: other sources may have filled some of it
            // during the wait.
            let start = self
                .tracker
                .read()
                .await
                .fillable_subranges(0, self.file_size)
                .first()
                .map(|&(start, _)| start);
            // What is missing is mid-write by another source.
            let Some(start) = start else {
                drop(held);
                self.pause(std::time::Duration::from_secs(1)).await;
                continue;
            };
            let start_chunk = u32::try_from(start / ATTACH_CHUNK_SIZE as u64).unwrap_or(u32::MAX);
            let mut written = 0u64;
            let pulled = self
                .attempt(&source, (&cert, &key), &mut held, start_chunk, &mut transferred, &mut written)
                .await;
            if written > 0 {
                failures = 0;
                busy = 0;
                // Every chunk was checked against the list the feed's signed
                // BLAKE3 names before it was written.
                if let Some(credits) = &self.credit_manager {
                    credits.write().await.add_downloaded_over_ember(&source.publisher, written);
                }
            }
            match pulled {
                // To the end, or stopped to skip what is held: the top of the
                // loop says whether anything is left.
                Ok(_) if written > 0 => {
                    turn = Some(held);
                    continue;
                }
                Ok(_) => failures += 1,
                Err(PullError::Stopped) => return End::Stopped,
                Err(PullError::Fetch(FetchError::Refused(AttachStreamStatus::Busy))) => {
                    busy += 1;
                    if busy >= MAX_BUSY {
                        debug!("Feed download {}: the publisher stayed busy; giving up on it", self.transfer_id);
                        self.report(&source, "failed", 0, transferred, Some(SourceFailureKind::Transient)).await;
                        return End::Failed;
                    }
                    // Another download may be let in meanwhile.
                    drop(held);
                    self.report(&source, "queue_full", 0, transferred, None).await;
                    self.pause(busy_pause(busy)).await;
                    continue;
                }
                Err(PullError::Fetch(error @ (FetchError::Refused(_) | FetchError::Corrupt(_)))) => {
                    debug!("Feed download {}: the publisher's stream ended: {error}", self.transfer_id);
                    self.report(&source, "failed", 0, transferred, Some(SourceFailureKind::Permanent)).await;
                    return End::Failed;
                }
                Err(PullError::Fetch(error)) => {
                    debug!("Feed download {}: the publisher's stream dropped: {error}", self.transfer_id);
                    failures += 1;
                }
            }
            if failures >= MAX_FAILURES && self.find_again(&mut source, transferred).await {
                failures = 0;
            }
            if failures >= MAX_FAILURES {
                self.report(&source, "failed", 0, transferred, Some(SourceFailureKind::Transient)).await;
                return End::Failed;
            }
            turn = Some(held);
            self.report(&source, "connecting", 0, transferred, None).await;
            self.pause(RETRY_PAUSE).await;
        }
    }

    /// Take up where the publisher is known to be now. Whether that has changed:
    /// its old address is then shown as failed.
    async fn find_again(&self, source: &mut StreamSource, transferred: u64) -> bool {
        let Some(latest) = feed_direct::stream_for(&self.transfer_id) else { return false };
        let moved = (latest.quic, latest.tcp) != (source.quic, source.tcp);
        if moved && latest.quic.or(latest.tcp) != source.quic.or(source.tcp) {
            self.report(source, "failed", 0, transferred, Some(SourceFailureKind::Transient)).await;
        }
        *source = latest;
        moved
    }

    /// This download's turn to stream from the publisher, waited for with the
    /// others from it. `None` once the download stops.
    async fn wait_turn(&self, line: &Arc<PublisherLine>, source: &StreamSource, transferred: u64) -> Option<Turn> {
        if let Some(turn) = line.try_turn() {
            return Some(turn);
        }
        self.report(source, "queue_full", 0, transferred, None).await;
        let turn = tokio::select! {
            turn = line.turn() => turn?,
            _ = self.control.wait_cancel_or_pause() => return None,
        };
        self.report(source, "connecting", 0, transferred, None).await;
        Some(turn)
    }

    /// Dial the publisher and [`Self::pull`] over what connects. One with no
    /// room for another connection of ours, which it says by turning the
    /// dial away or closing it unheard, is as busy as one that answers so.
    async fn attempt(
        &self,
        source: &StreamSource,
        (cert, key): (&[u8], &[u8]),
        turn: &mut Turn,
        start_chunk: u32,
        transferred: &mut u64,
        written: &mut u64,
    ) -> Result<bool, PullError> {
        let busy = || PullError::Fetch(FetchError::Refused(AttachStreamStatus::Busy));
        match self.dial(source, cert, key).await {
            Dialled::Quic(conn) => {
                turn.reached();
                let pulled = match conn.open_bi().await {
                    Ok((mut send, mut recv)) => {
                        let pulled = self.pull(source, turn, &mut recv, &mut send, start_chunk, transferred, written).await;
                        let _ = send.finish();
                        pulled
                    }
                    Err(e) => Err(PullError::Fetch(FetchError::Transient(e.into()))),
                };
                // Asked before we close it ourselves.
                let no_room = matches!(pulled, Err(PullError::Fetch(FetchError::Transient(_))))
                    && crate::network::ember::relay::closed_for_capacity(&conn);
                let reason = if matches!(pulled, Ok(true)) { ATTACH_CLOSE_RECEIVED } else { ATTACH_CLOSE_ABANDONED };
                conn.close(0u32.into(), reason);
                if no_room { Err(busy()) } else { pulled }
            }
            Dialled::Tcp(mut parts) => {
                turn.reached();
                let pulled = self
                    .pull(source, turn, &mut parts.reader, &mut parts.writer, start_chunk, transferred, written)
                    .await;
                if matches!(pulled, Ok(true)) {
                    // Best effort: the publisher only uses it to know its side is done.
                    let _ = parts.writer.write_all(&[attach_tcp::TCP_STREAM_RECEIVED]).await;
                    let _ = parts.writer.flush().await;
                }
                pulled
            }
            Dialled::Neither(Missed::NoRoom) => Err(busy()),
            Dialled::Neither(Missed::Unreachable) => {
                turn.missed([source.quic, source.tcp]);
                Err(PullError::Fetch(FetchError::Transient(anyhow::anyhow!("the publisher could not be reached"))))
            }
        }
    }

    /// QUIC with the publisher's identity pinned, and once it has had a head
    /// start, its TCP port beside it; the first to connect is used.
    async fn dial(&self, source: &StreamSource, cert: &[u8], key: &[u8]) -> Dialled<quinn::Connection, SecureStreamParts, Missed> {
        let tcp = source.tcp.filter(|addr| !self.address_refused(addr.ip()));
        let quic = source
            .quic
            .zip(source.endpoint.clone())
            .filter(|(addr, _)| !self.address_refused(addr.ip()));
        let Some((addr, endpoint)) = quic else {
            return match tcp {
                Some(tcp) => {
                    self.dial_tcp(tcp, source.publisher).await.map_or(Dialled::Neither(Missed::Unreachable), Dialled::Tcp)
                }
                None => Dialled::Neither(Missed::Unreachable),
            };
        };
        let quic = async move {
            let dialled = tokio::time::timeout(
                DIAL_TIMEOUT,
                crate::network::ember::quic::connect_pinned(&endpoint, addr, "ember", Some((cert, key, source.publisher))),
            )
            .await;
            match dialled {
                Ok(Ok(conn)) => Ok(conn),
                Ok(Err(e)) if crate::network::ember::relay::handshake_refused(&e) => Err(Missed::NoRoom),
                _ => Err(Missed::Unreachable),
            }
        };
        match tcp {
            Some(tcp) => attach_tcp::dial_quic_or_tcp(quic, || self.dial_tcp(tcp, source.publisher)).await,
            None => quic.await.map_or_else(Dialled::Neither, Dialled::Quic),
        }
    }

    async fn dial_tcp(&self, addr: std::net::SocketAddr, publisher: [u8; 16]) -> Option<SecureStreamParts> {
        attach_tcp::dial_secure(addr, self.our_hash, self.our_public_key, self.our_secret_key, publisher)
            .await
            .ok()
    }

    /// Ask for the file from `start_chunk` and write what is missing of each
    /// chunk as it lands. `Ok(true)` once the last chunk is read, `Ok(false)`
    /// when it stopped to skip chunks held already. Adds the bytes off the
    /// wire to `transferred` and those that filled a gap to `written`.
    #[allow(clippy::too_many_arguments)]
    async fn pull<R, W>(
        &self,
        source: &StreamSource,
        turn: &Turn,
        recv: &mut R,
        send: &mut W,
        start_chunk: u32,
        transferred: &mut u64,
        written: &mut u64,
    ) -> Result<bool, PullError>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let unanswered = async {
            loop {
                tokio::time::sleep(SHARED_STATUS_WAIT).await;
                if turn.wanted() {
                    return;
                }
            }
        };
        let info = tokio::select! {
            info = attach_stream::request_chunks(
                FEED_STREAM_MSG_TYPE,
                recv,
                send,
                &source.xfer_id,
                &source.capability,
                self.file_size,
                start_chunk,
                attach_stream::ATTACH_STATUS_TIMEOUT,
            ) => info.map_err(PullError::Fetch)?,
            _ = self.control.wait_cancel_or_pause() => return Err(PullError::Stopped),
            () = unanswered => return Err(PullError::Fetch(FetchError::Refused(AttachStreamStatus::Busy))),
        };
        // The list must name the file the feed's signed list does, by its
        // BLAKE3, so every chunk checked against it is that file's before it
        // is written; a publisher whose file changed since, or anyone between,
        // is refused before a byte lands.
        let names_the_file = self.expected_blake3 != [0u8; 32]
            && crate::network::ember::feed::root_of_chunk_values(&info.chunk_hashes) == Some(self.expected_blake3);
        if !names_the_file {
            return Err(PullError::Fetch(FetchError::Corrupt("the publisher's chunk list is not the feed's file".into())));
        }
        feed_direct::stream_connected(&self.transfer_id);

        let _active = ActiveRequest::new(&self.active_count);
        let wire = self.tracker.read().await.transferred_counter();
        let mut buf = vec![0u8; ATTACH_CHUNK_SIZE];
        let mut window_start = std::time::Instant::now();
        let mut window_bytes = 0u64;
        let mut reported = false;
        for index in start_chunk as usize..info.chunk_count() {
            let offset = index as u64 * ATTACH_CHUNK_SIZE as u64;
            if self.held_ahead(offset).await {
                return Ok(false);
            }
            let len = info
                .chunk_len(index)
                .ok_or_else(|| PullError::Fetch(FetchError::Corrupt("chunk index past the end".into())))?;
            if !self.bandwidth.acquire_download(len as u64).await {
                return Err(PullError::Stopped);
            }
            tokio::select! {
                read = attach_stream::read_verified_feed_chunk(recv, &info, index, &mut buf) => {
                    read.map_err(PullError::Fetch)?;
                }
                _ = self.control.wait_cancel_or_pause() => return Err(PullError::Stopped),
            }
            wire.fetch_add(len as u64, Ordering::Relaxed);
            *transferred = transferred.saturating_add(len as u64);
            window_bytes = window_bytes.saturating_add(len as u64);
            let outcome = write_gap_subranges_ms(
                &self.tracker,
                &self.output,
                offset,
                &buf[..len],
                self.worker,
                "feed ",
                Some(&self.drop_tx),
            )
            .await;
            if outcome.disk_full.is_some() {
                self.disk_full.store(true, Ordering::Relaxed);
                return Err(PullError::Stopped);
            }
            if !outcome.write_ok {
                return Err(PullError::Stopped);
            }
            *written = written.saturating_add(outcome.newly_written);
            if outcome.newly_written > 0 {
                let _ = self.progress_tx.try_send((self.worker, outcome.newly_written as i64));
            }
            let elapsed = window_start.elapsed();
            if !reported || elapsed >= std::time::Duration::from_secs(1) {
                let speed = (window_bytes as f64 / elapsed.as_secs_f64().max(0.001)) as u64;
                self.report(source, "transferring", speed, *transferred, None).await;
                reported = true;
                window_start = std::time::Instant::now();
                window_bytes = 0;
            }
        }
        Ok(true)
    }

    /// Whether the chunk at `offset` and the [`SKIP_CHUNKS`] after it are
    /// held already, by this stream before or by another source.
    async fn held_ahead(&self, offset: u64) -> bool {
        let end = offset
            .saturating_add(SKIP_CHUNKS * ATTACH_CHUNK_SIZE as u64)
            .min(self.file_size);
        end > offset && self.tracker.read().await.fillable_subranges(offset, end).is_empty()
    }

    /// Whether the IP filter or the ban list refuses `ip`, as they would any
    /// peer at that address.
    fn address_refused(&self, ip: std::net::IpAddr) -> bool {
        super::web_worker::address_refused(ip, self.ip_filter.as_ref(), self.banned_ips.as_ref())
    }

    async fn report(&self, source: &StreamSource, status: &str, speed: u64, transferred: u64, kind: Option<SourceFailureKind>) {
        let addr = source.quic.or(source.tcp);
        let _ = self
            .event_tx
            .send(DownloadEvent::SourceDetail {
                transfer_id: self.transfer_id.clone(),
                ip: addr.map(|addr| addr.ip().to_string()).unwrap_or_default(),
                port: addr.map_or(0, |addr| addr.port()),
                status: status.to_string(),
                queue_rank: None,
                speed,
                transferred,
                client_software: "Ember".to_string(),
                peer_name: String::new(),
                failure_kind: kind,
                available_parts: None,
                total_parts: None,
                country_code: None,
            })
            .await;
    }

    /// Sleep `for_`, waking early if the download stops.
    async fn pause(&self, for_: std::time::Duration) {
        tokio::select! {
            _ = tokio::time::sleep(for_) => {}
            _ = self.control.wait_cancel_or_pause() => {}
        }
    }
}

#[cfg(test)]
// `test_registry_lock` is held across the awaits on purpose: it serialises
// tests that swap the process-global approved-root registry, and the part file
// is opened asynchronously. Current-thread runtimes, so no executor thread is
// stranded.
#[allow(clippy::await_holding_lock)]
mod tests {
    use super::*;

    const CHUNK: u64 = ATTACH_CHUNK_SIZE as u64;

    struct Rig {
        worker: FeedWorker,
        source: StreamSource,
        part: std::path::PathBuf,
        served: std::path::PathBuf,
        base: std::path::PathBuf,
        _events: mpsc::Receiver<DownloadEvent>,
        _progress: mpsc::Receiver<(usize, i64)>,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    /// A download of `data` with an empty part file, and the publisher's copy.
    async fn rig(tag: &str, data: &[u8]) -> Rig {
        let base = std::env::temp_dir().join(format!("ember-feed-worker-{tag}-{}-{}", std::process::id(), rand::random::<u64>()));
        let (root, data_dir) = (base.join("root"), base.join("data"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let root_s = root.to_string_lossy().into_owned();
        crate::security::filesystem::initialize_approved_roots(&data_dir, std::slice::from_ref(&root_s)).unwrap();
        let part = root.join("file.part");
        std::fs::File::create(&part).unwrap().set_len(data.len() as u64).unwrap();
        let served = root.join("published");
        std::fs::write(&served, data).unwrap();
        let output = crate::network::ed2k::write_coordinator::PartFileWriter::open(part.clone(), vec![root_s], None)
            .await
            .unwrap();
        let tracker = Arc::new(RwLock::new(PartTracker::new(data.len() as u64, &part)));
        let drop_tx = spawn_drop_release_worker(tracker.clone(), Arc::new(RwLock::new(ChunkSelector::new(1))));
        let (progress_tx, progress) = mpsc::channel(4096);
        let (event_tx, events) = mpsc::channel(4096);
        let worker = FeedWorker {
            worker: FEED_WORKER_INDEX,
            transfer_id: format!("feed-worker-{tag}"),
            file_size: data.len() as u64,
            expected_blake3: *blake3::hash(data).as_bytes(),
            tracker,
            output,
            bandwidth: Arc::new(BandwidthLimiter::new(0, 0)),
            control: TransferControl::new(),
            progress_tx,
            event_tx,
            drop_tx,
            active_count: Arc::new(AtomicU32::new(0)),
            disk_full: Arc::new(AtomicBool::new(false)),
            working: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            our_hash: [0; 16],
            our_public_key: [0; 32],
            our_secret_key: [0; 32],
            ip_filter: None,
            banned_ips: None,
            credit_manager: None,
        };
        let source = StreamSource {
            publisher: [1; 16],
            xfer_id: [2; 16],
            capability: [3; 32],
            quic: None,
            tcp: None,
            endpoint: None,
        };
        Rig { worker, source, part, served, base, _events: events, _progress: progress }
    }

    fn data(chunks: u64) -> Vec<u8> {
        (0..chunks * CHUNK - 77).map(|i| (i % 251) as u8).collect()
    }

    /// Serve the rig's published copy once, and pull it from `start_chunk`.
    async fn pull_once(rig: &Rig, start_chunk: u32) -> (Result<bool, PullError>, u64) {
        let (mut client_w, mut server_r) = tokio::io::duplex(1 << 20);
        let (mut server_w, mut client_r) = tokio::io::duplex(1 << 20);
        let (served, size, capability) = (rig.served.clone(), rig.worker.file_size, rig.source.capability);
        let roots = vec![rig.base.join("root").to_string_lossy().into_owned()];
        let blake3 = *blake3::hash(&std::fs::read(&served).unwrap()).as_bytes();
        let server = tokio::spawn(async move {
            let mut prefix = [0u8; 7];
            server_r.read_exact(&mut prefix).await?;
            attach_stream::serve_feed_stream(
                &mut server_r,
                &mut server_w,
                &prefix,
                |_| Ok(attach_stream::FeedGrant { path: served, size, blake3, capability, roots }),
                |_| Ok(()),
                |_, _, _| true,
                None,
            )
            .await
        });
        let (mut transferred, mut written) = (0, 0);
        let turn = feed_direct::line_to(&rand::random()).try_turn().expect("a turn");
        let pulled = rig
            .worker
            .pull(&rig.source, &turn, &mut client_r, &mut client_w, start_chunk, &mut transferred, &mut written)
            .await;
        drop((client_r, client_w));
        let _ = server.await;
        (pulled, written)
    }

    async fn first_gap(rig: &Rig) -> Option<u64> {
        rig.worker
            .tracker
            .read()
            .await
            .fillable_subranges(0, rig.worker.file_size)
            .first()
            .map(|&(start, _)| start)
    }

    #[tokio::test]
    async fn the_publishers_stream_fills_the_part_file() {
        let _registry = crate::security::filesystem::test_registry_lock();
        let data = data(3);
        let rig = rig("fill", &data).await;
        let (pulled, written) = pull_once(&rig, 0).await;
        assert!(matches!(pulled, Ok(true)));
        assert_eq!(written, data.len() as u64);
        assert!(rig.worker.tracker.read().await.all_complete());
        assert_eq!(std::fs::read(&rig.part).unwrap(), data);
    }

    /// Chunks another source filled are not read through: the stream stops
    /// short of them and is asked again from the next one missing.
    #[tokio::test]
    async fn chunks_held_already_are_skipped_rather_than_read_through() {
        let _registry = crate::security::filesystem::test_registry_lock();
        let data = data(SKIP_CHUNKS + 2);
        let rig = rig("skip", &data).await;
        let (held_from, held_to) = (CHUNK, (SKIP_CHUNKS + 1) * CHUNK);
        {
            use std::io::{Seek, Write};
            let mut part = std::fs::OpenOptions::new().write(true).open(&rig.part).unwrap();
            part.seek(std::io::SeekFrom::Start(held_from)).unwrap();
            part.write_all(&data[held_from as usize..held_to as usize]).unwrap();
        }
        rig.worker.tracker.write().await.fill_range(held_from, held_to);

        let (pulled, written) = pull_once(&rig, 0).await;
        assert!(matches!(pulled, Ok(false)), "stopped ahead of what is held");
        assert_eq!(written, CHUNK);
        let next = first_gap(&rig).await.expect("the last chunk is missing");
        assert_eq!(next, held_to);
        let (pulled, written) = pull_once(&rig, (next / CHUNK) as u32).await;
        assert!(matches!(pulled, Ok(true)));
        assert_eq!(written, data.len() as u64 - held_to);
        assert!(rig.worker.tracker.read().await.all_complete());
        assert_eq!(std::fs::read(&rig.part).unwrap(), data);
    }

    /// A publisher whose file is not the one the feed names, replaced since
    /// or never it, is refused before a byte is written: its chunk list does
    /// not come to the BLAKE3 the signed list names.
    #[tokio::test]
    async fn a_chunk_list_that_is_not_the_feeds_file_is_refused() {
        let _registry = crate::security::filesystem::test_registry_lock();
        let data = data(2);
        for (tag, expected) in [("changed", [0xAB; 32]), ("unpinned", [0; 32])] {
            let mut rig = rig(tag, &data).await;
            rig.worker.expected_blake3 = expected;
            let (pulled, written) = pull_once(&rig, 0).await;
            assert!(matches!(pulled, Err(PullError::Fetch(FetchError::Corrupt(_)))), "{tag}");
            assert_eq!(written, 0);
            assert!(first_gap(&rig).await == Some(0), "nothing written");
        }
    }

    /// A download with no BLAKE3 for the file takes no stream: its hold ends
    /// at once, rather than after the publisher is dialled and refused.
    #[tokio::test]
    async fn an_unpinned_download_ends_its_hold_without_dialling() {
        let _registry = crate::security::filesystem::test_registry_lock();
        let data = data(2);
        let mut rig = rig("unpinned-dispatch", &data).await;
        rig.worker.expected_blake3 = [0; 32];
        let id = rig.worker.transfer_id.clone();
        let publisher = feed_direct::Publisher {
            key: ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key().to_bytes(),
            salt: [3; 16],
            friend_tcp: Some(std::net::SocketAddr::from(([9, 9, 9, 9], 4662))),
        };
        assert!(feed_direct::begin(&id, [0x3B; 16], data.len() as u64, publisher));
        assert!(feed_direct::stream_ready(&id), "a friend's stream is registered at once");
        let counted = Arc::new(AtomicU32::new(0));
        tokio::time::timeout(std::time::Duration::from_secs(5), dispatch(rig.worker.clone(), None, counted.clone()))
            .await
            .expect("returns at once");
        assert!(!feed_direct::holds(&id) && !feed_direct::stream_ready(&id));
        assert_eq!(counted.load(Ordering::Relaxed), 0, "not counted as a source");
        feed_direct::forget(&id);
    }

    /// A publisher with no room for another connection refuses the handshake,
    /// or closes the connection before the request is read. Either is busy,
    /// asked again after the busy pauses, not a failed dial.
    #[tokio::test]
    async fn a_publisher_with_no_room_for_a_connection_is_busy() {
        use crate::network::ember::{crypto::node_id_from_public_key, quic};
        let _registry = crate::security::filesystem::test_registry_lock();
        let mut rig = rig("no-room", &data(1)).await;
        let secret = [0x5A; 32];
        let (cert, key) = quic::generate_self_signed_cert(&secret).unwrap();
        let (publisher, _) = quic::build_server_client_endpoint(&cert, &key, 0, false).await.unwrap();
        let (our_cert, our_key) = quic::generate_self_signed_cert(&rig.worker.our_secret_key).unwrap();
        let (ours, _) = quic::build_server_client_endpoint(&our_cert, &our_key, 0, false).await.unwrap();
        let port = publisher.local_addr().unwrap().port();
        rig.source.publisher = node_id_from_public_key(&ed25519_dalek::SigningKey::from_bytes(&secret).verifying_key());
        rig.source.quic = Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)));
        rig.source.endpoint = Some(Arc::new(ours));
        let full = tokio::spawn(async move {
            publisher.accept().await.unwrap().refuse();
            let conn = publisher.accept().await.unwrap().await.unwrap();
            conn.close(0u32.into(), b"active principal session cap reached");
            publisher.wait_idle().await;
        });

        let mut turn = feed_direct::line_to(&rig.source.publisher).try_turn().expect("a turn");
        for refused in ["the handshake", "the connection"] {
            let (mut transferred, mut written) = (0, 0);
            let pulled = rig
                .worker
                .attempt(&rig.source, (&our_cert, &our_key), &mut turn, 0, &mut transferred, &mut written)
                .await;
            assert!(
                matches!(pulled, Err(PullError::Fetch(FetchError::Refused(AttachStreamStatus::Busy)))),
                "{refused} was refused"
            );
        }
        let _ = full.await;
    }

    /// A publisher still reading a large file through before it answers holds
    /// up no other download: the turn goes to one that waits.
    #[tokio::test]
    async fn a_late_answer_gives_up_a_turn_another_waits_for() {
        let _registry = crate::security::filesystem::test_registry_lock();
        let rig = rig("late", &data(1)).await;
        let line = feed_direct::line_to(&rand::random());
        let mut held: Vec<_> = std::iter::from_fn(|| line.try_turn()).collect();
        let turn = held.pop().expect("a turn");
        let (mut send, _publisher_reads) = tokio::io::duplex(1024);
        let (_publisher_writes, mut recv) = tokio::io::duplex(1024);
        let waiting = tokio::spawn({
            let line = line.clone();
            async move { line.turn().await.is_some() }
        });
        tokio::task::yield_now().await;
        let asked = std::time::Instant::now();
        let (mut transferred, mut written) = (0, 0);
        let pulled = rig.worker.pull(&rig.source, &turn, &mut recv, &mut send, 0, &mut transferred, &mut written).await;
        assert!(matches!(pulled, Err(PullError::Fetch(FetchError::Refused(AttachStreamStatus::Busy)))));
        assert!(asked.elapsed() < attach_stream::ATTACH_STATUS_TIMEOUT);
        drop(turn);
        assert!(waiting.await.unwrap(), "the one waiting has it");
    }

    /// Downloads past the publisher's few places wait for one, and count
    /// nothing against it meanwhile.
    #[tokio::test]
    async fn a_download_waits_its_turn_until_it_stops() {
        let _registry = crate::security::filesystem::test_registry_lock();
        let mut rig = rig("turns", &data(1)).await;
        rig.source.publisher = [0xC7; 16];
        let line = feed_direct::line_to(&rig.source.publisher);
        let held: Vec<_> = std::iter::from_fn(|| line.try_turn()).collect();
        let wait = rig.worker.wait_turn(&line, &rig.source, 0);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(50), wait).await.is_err(), "no place is free");
        drop(held);
        assert!(rig.worker.wait_turn(&line, &rig.source, 0).await.is_some());

        let _held: Vec<_> = std::iter::from_fn(|| line.try_turn()).collect();
        rig.worker.control.pause();
        assert!(matches!(rig.worker.run_inner(&rig.source).await, End::Stopped));
        assert!(rig.worker.wait_turn(&line, &rig.source, 0).await.is_none(), "a paused download leaves the line");
    }

    #[tokio::test]
    async fn a_paused_download_stops_the_stream() {
        let _registry = crate::security::filesystem::test_registry_lock();
        let data = data(2);
        let rig = rig("paused", &data).await;
        rig.worker.control.pause();
        let (pulled, _) = pull_once(&rig, 0).await;
        assert!(matches!(pulled, Err(PullError::Stopped)));
    }
}
